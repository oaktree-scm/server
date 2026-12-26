use crate::bucket::Bucket;
use crate::config::{Backups, Config};
use crate::{ServerError, now_ns};
use chrono::{DateTime, Utc};
use oaktree_auth::{AuthError, change_root_key};
use oaktree_cluster::command::{decode, encode};
use oaktree_core::{ObjectKind, RawCasWireFrame};
use oaktree_crypto::{HashDomain, ObjectId, RootKey, constant_time_eq, fill_random, hash_domain};
use oaktree_platform::PlatformService;
use oaktree_platform::leftovers::{Worth, worth_saving};
use oaktree_storage::{
    Copies, MvccCatalog, ObjectSource, RecordPage, RedbStore, SegmentCas, SegmentCasConfig,
    StorageError, Transaction, pack_frame, unpack_frame, write_file_atomic,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

const UNFINISHED: &str = "unfinished";
const DROP_AT_ONCE: usize = 10_000;
const PAGE: usize = 1000;
const LARGEST_PIECE: usize = 1 << 20;
const PIECE_ENDS_IN: u8 = 0;
const AT_ONCE: usize = 256;
const FORMAT: u32 = 2;
const NAME: &str = "%Y%m%dT%H%M%SZ";
const DAY: i64 = 24 * 3600;
const TURN_SPACE: &str = "sys.storage";
const TURN: &str = "backup_turn";
const TURN_NS: i64 = 180_000_000_000;
const RENEW_EVERY: Duration = Duration::from_secs(20);
const LEFT_BEHIND: [&str; 2] = ["sys.cluster", "sys.storage"];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Point {
    pub format: u32,
    pub taken_at: DateTime<Utc>,
    pub version: String,
    pub records: u64,
    pub missing: BTreeSet<ObjectId>,
    pub parts: Vec<Vec<ObjectId>>,
}

#[derive(Serialize, Deserialize)]
struct Sealed {
    point: String,
    proof: ObjectId,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Saved {
    pub records: u64,
    pub new_pieces: usize,
    pub new_objects: usize,
    pub missing: BTreeSet<ObjectId>,
}

pub trait Vault: Send + Sync {
    fn missing(&self, ids: Vec<ObjectId>) -> Result<Vec<ObjectId>, StorageError>;
    fn keep(&self, frames: &[RawCasWireFrame]) -> Result<(), StorageError>;
    fn fetch(
        &self,
        ids: &[ObjectId],
        each: &mut dyn FnMut(&[RawCasWireFrame]) -> Result<(), StorageError>,
    ) -> Result<(), StorageError>;
    fn notes(&self) -> Result<Vec<String>, StorageError>;
    fn points(&self) -> Result<Vec<String>, StorageError> {
        let mut names = self.notes()?;
        names.retain(|name| taken_at(name).is_some());
        Ok(names)
    }
    fn read_point(&self, name: &str) -> Result<Vec<u8>, StorageError>;
    fn write_point(&self, name: &str, bytes: Vec<u8>) -> Result<(), StorageError>;
    fn drop_point(&self, name: &str) -> Result<(), StorageError>;
    fn drop_all_but(
        &self,
        wanted: &HashSet<ObjectId>,
        still_ours: &mut dyn FnMut() -> Result<(), StorageError>,
    ) -> Result<usize, StorageError>;
}

struct Folder {
    dir: PathBuf,
    cas: SegmentCas,
}

impl Folder {
    fn open(dir: PathBuf) -> Result<Self, StorageError> {
        oaktree_storage::make_dir(&dir.join("points"))?;
        let cas = SegmentCas::open(dir.join("objects"), SegmentCasConfig::default())?;
        Ok(Self { dir, cas })
    }

    fn point(&self, name: &str) -> PathBuf {
        self.dir.join("points").join(format!("{name}.json"))
    }
}

impl Vault for Folder {
    fn missing(&self, mut ids: Vec<ObjectId>) -> Result<Vec<ObjectId>, StorageError> {
        ids.retain(|id| !self.cas.contains(id));
        Ok(ids)
    }

    fn keep(&self, frames: &[RawCasWireFrame]) -> Result<(), StorageError> {
        self.cas.put_raw_wire_batch_verified(frames)
    }

    fn fetch(
        &self,
        ids: &[ObjectId],
        each: &mut dyn FnMut(&[RawCasWireFrame]) -> Result<(), StorageError>,
    ) -> Result<(), StorageError> {
        for id in ids {
            each(&[self.cas.frame_here(id)?])?;
        }
        Ok(())
    }

    fn notes(&self) -> Result<Vec<String>, StorageError> {
        let mut names = Vec::new();
        for entry in std::fs::read_dir(self.dir.join("points"))? {
            let name = entry?.file_name().to_string_lossy().into_owned();
            names.extend(name.strip_suffix(".json").map(str::to_string));
        }
        names.sort();
        Ok(names)
    }

    fn read_point(&self, name: &str) -> Result<Vec<u8>, StorageError> {
        Ok(std::fs::read(self.point(name))?)
    }

    fn write_point(&self, name: &str, bytes: Vec<u8>) -> Result<(), StorageError> {
        write_file_atomic(&self.point(name), &bytes)
    }

    fn drop_point(&self, name: &str) -> Result<(), StorageError> {
        Ok(std::fs::remove_file(self.point(name))?)
    }

    fn drop_all_but(
        &self,
        wanted: &HashSet<ObjectId>,
        still_ours: &mut dyn FnMut() -> Result<(), StorageError>,
    ) -> Result<usize, StorageError> {
        let unwanted: Vec<ObjectId> =
            self.cas.ids().into_iter().filter(|id| !wanted.contains(id)).collect();
        let mut removed = 0;
        for part in unwanted.chunks(DROP_AT_ONCE) {
            still_ours()?;
            let part = part.iter().copied().collect();
            removed += self.cas.collect(&part, Duration::ZERO)?.removed;
        }
        Ok(removed)
    }
}

impl Vault for Bucket {
    fn missing(&self, ids: Vec<ObjectId>) -> Result<Vec<ObjectId>, StorageError> {
        self.absent(ids)
    }

    fn keep(&self, frames: &[RawCasWireFrame]) -> Result<(), StorageError> {
        Copies::keep(self, frames)
    }

    fn fetch(
        &self,
        ids: &[ObjectId],
        each: &mut dyn FnMut(&[RawCasWireFrame]) -> Result<(), StorageError>,
    ) -> Result<(), StorageError> {
        ObjectSource::fetch(self, ids, each)
    }

    fn notes(&self) -> Result<Vec<String>, StorageError> {
        Self::notes(self)
    }

    fn read_point(&self, name: &str) -> Result<Vec<u8>, StorageError> {
        self.read_note(name)
    }

    fn write_point(&self, name: &str, bytes: Vec<u8>) -> Result<(), StorageError> {
        self.write_note(name, bytes)
    }

    fn drop_point(&self, name: &str) -> Result<(), StorageError> {
        self.drop_note(name)
    }

    fn drop_all_but(
        &self,
        wanted: &HashSet<ObjectId>,
        still_ours: &mut dyn FnMut() -> Result<(), StorageError>,
    ) -> Result<usize, StorageError> {
        self.drop_unlisted(wanted, still_ours)
    }
}

pub async fn open_vault(settings: &Backups) -> Result<Arc<dyn Vault>, ServerError> {
    match (&settings.dir, &settings.bucket) {
        (Some(dir), None) => Ok(Arc::new(Folder::open(dir.clone())?)),
        (None, Some(bucket)) => Ok(Bucket::open(bucket).await?),
        _ => Err(ServerError::Config("set either backup.dir or backup.bucket".to_string())),
    }
}

fn prove(root: &RootKey, point: &str) -> ObjectId {
    root.fingerprint(format!("oaktree.backup.v1\0{point}").as_bytes())
}

fn is_boundary(key: &str) -> bool {
    let digest = hash_domain(HashDomain::Token, key.as_bytes());
    digest.as_bytes()[0] == PIECE_ENDS_IN && digest.as_bytes()[1] & 1 == 0
}

pub struct Turn {
    catalog: Arc<MvccCatalog>,
    owner: String,
    renewed: Option<Instant>,
}

#[derive(Serialize, Deserialize)]
struct Taken {
    owner: String,
    until_ns: i64,
}

impl Turn {
    pub fn new(catalog: Arc<MvccCatalog>) -> Result<Self, ServerError> {
        let mut raw = [0u8; 16];
        fill_random(&mut raw)?;
        Ok(Self {
            catalog,
            owner: ObjectId::from_bytes(*hash_domain(HashDomain::Token, &raw).as_bytes()).to_hex(),
            renewed: None,
        })
    }

    pub fn hold(&mut self) -> Result<(), StorageError> {
        if self.renewed.is_some_and(|at| at.elapsed() < RENEW_EVERY) {
            return Ok(());
        }
        let now = now_ns();
        let taken = Taken {
            owner: self.owner.clone(),
            until_ns: now.saturating_add(TURN_NS),
        };
        self.catalog.transact(|tx| {
            let held = tx.get::<Taken>(TURN_SPACE, TURN)?;
            let is_ours = held.as_ref().is_some_and(|held| held.owner == self.owner);
            if self.renewed.is_some() && !is_ours {
                return Err(StorageError::StoreBusy(
                    "this backup took so long that another node took over".to_string(),
                ));
            }
            if !is_ours && held.is_some_and(|held| held.until_ns > now) {
                return Err(StorageError::StoreBusy("another node is taking a backup".to_string()));
            }
            tx.put(TURN_SPACE, TURN, &taken)
        })?;
        self.renewed = Some(Instant::now());
        Ok(())
    }

    pub fn give_up(self) -> Result<(), ServerError> {
        if self.renewed.is_some() {
            self.catalog.transact(|tx| {
                let held = tx.get::<Taken>(TURN_SPACE, TURN)?;
                if held.is_some_and(|held| held.owner == self.owner) {
                    tx.delete(TURN_SPACE, TURN)?;
                }
                Ok::<_, StorageError>(())
            })?;
        }
        Ok(())
    }
}

enum Doubts {
    Everything,
    These(BTreeSet<ObjectId>),
}

fn doubts(vault: &dyn Vault, root: &RootKey) -> Result<Doubts, StorageError> {
    let notes = vault.notes()?;
    if notes.iter().any(|name| name == UNFINISHED) {
        return Ok(Doubts::Everything);
    }
    let Some(last) = vault.points()?.pop() else {
        return Ok(Doubts::Everything);
    };
    Ok(match read_point(vault, root, &last) {
        Ok(point) => Doubts::These(point.missing),
        Err(error) => {
            tracing::warn!(last, %error, "checking every object, as the last backup is unreadable");
            Doubts::Everything
        }
    })
}

struct Saver<'a> {
    doubts: Doubts,
    turn: &'a mut Turn,
    vault: &'a dyn Vault,
    cas: &'a SegmentCas,
    saved: Saved,
    is_marked: bool,
}

impl Saver<'_> {
    fn copy(&mut self, ids: Vec<ObjectId>) -> Result<(), ServerError> {
        for part in self.vault.missing(ids)?.chunks(AT_ONCE) {
            self.turn.hold()?;
            let mut frames = Vec::with_capacity(part.len());
            if let Err(error) = self.cas.bring(part) {
                tracing::debug!(%error, "copying objects one by one");
            }
            for id in part {
                match self.cas.get_raw_wire_frame(id) {
                    Ok(frame) => frames.push(frame),
                    Err(error) => {
                        tracing::error!(%id, %error, "an object can't be backed up");
                        self.saved.missing.insert(*id);
                    }
                }
            }
            self.vault.keep(&frames)?;
            self.saved.new_objects += frames.len();
        }
        Ok(())
    }

    fn save(&mut self, records: RecordPage) -> Result<ObjectId, ServerError> {
        self.turn.hold()?;
        let piece = pack_frame(ObjectKind::Chunk, &encode(&records)?)?;
        self.saved.records += records.len() as u64;
        let mut wanted = Vec::new();
        for (key, record) in &records {
            if let Worth::SavingWith(id) = worth_saving(key, &record.bytes)? {
                wanted.push(id);
            }
        }
        if self.vault.missing(vec![piece.id])?.is_empty() {
            if let Doubts::These(ids) = &self.doubts {
                wanted.retain(|id| ids.contains(id));
            }
            self.copy(wanted)?;
            return Ok(piece.id);
        }
        self.copy(wanted.clone())?;
        if !self.is_marked && wanted.iter().any(|id| self.saved.missing.contains(id)) {
            self.vault.write_point(UNFINISHED, Vec::new())?;
            self.is_marked = true;
        }
        self.vault.keep(std::slice::from_ref(&piece))?;
        self.saved.new_pieces += 1;
        Ok(piece.id)
    }
}

#[derive(Default)]
struct Part {
    after: Option<String>,
    waiting: RecordPage,
    size: usize,
    pieces: Vec<ObjectId>,
    is_over: bool,
}

pub fn take_backup(
    service: &PlatformService,
    vault: &dyn Vault,
    root: &RootKey,
    turn: &mut Turn,
) -> Result<(String, Saved), ServerError> {
    turn.hold()?;
    let taken_at = DateTime::from_timestamp_nanos(now_ns());
    let view = service.catalog().consistent_snapshot()?;
    let mut saver = Saver {
        doubts: doubts(vault, root)?,
        turn,
        vault,
        cas: service.cas(),
        saved: Saved::default(),
        is_marked: vault.notes()?.iter().any(|name| name == UNFINISHED),
    };
    let mut parts: Vec<Part> = (0..view.parts()).map(|_| Part::default()).collect();
    while parts.iter().any(|part| !part.is_over) {
        for (number, part) in (0..).zip(&mut parts).filter(|(_, part)| !part.is_over) {
            let page = view.scan_part(number, part.after.as_deref(), PAGE)?;
            part.is_over = page.len() < PAGE;
            part.after = page.last().map(|(key, _)| key.clone());
            for (key, record) in page {
                if worth_saving(&key, &record.bytes)? == Worth::Nothing {
                    continue;
                }
                part.size += key.len() + record.bytes.len();
                let ends = is_boundary(&key) || part.size > LARGEST_PIECE;
                part.waiting.push((key, record));
                if ends {
                    part.size = 0;
                    part.pieces.push(saver.save(std::mem::take(&mut part.waiting))?);
                }
            }
            if part.is_over && !part.waiting.is_empty() {
                part.pieces.push(saver.save(std::mem::take(&mut part.waiting))?);
            }
        }
    }
    drop(view);
    let (saved, is_marked) = (saver.saved, saver.is_marked);
    let point = Point {
        format: FORMAT,
        taken_at,
        version: env!("CARGO_PKG_VERSION").to_string(),
        records: saved.records,
        missing: saved.missing.clone(),
        parts: parts.into_iter().map(|part| part.pieces).collect(),
    };
    let point = serde_json::to_string(&point).map_err(StorageError::from)?;
    let sealed = Sealed {
        proof: prove(root, &point),
        point,
    };
    let name = taken_at.format(NAME).to_string();
    vault.write_point(&name, serde_json::to_vec(&sealed).map_err(StorageError::from)?)?;
    if is_marked {
        vault.drop_point(UNFINISHED)?;
    }
    Ok((name, saved))
}

pub fn read_point(vault: &dyn Vault, root: &RootKey, name: &str) -> Result<Point, ServerError> {
    let sealed: Sealed =
        serde_json::from_slice(&vault.read_point(name)?).map_err(StorageError::from)?;
    let wanted = prove(root, &sealed.point);
    if !constant_time_eq(wanted.as_bytes(), sealed.proof.as_bytes()) {
        return Err(ServerError::Config(format!(
            "backup {name} was not made with this root key, or it was changed"
        )));
    }
    let point: Point = serde_json::from_str(&sealed.point).map_err(StorageError::from)?;
    if point.format != FORMAT {
        return Err(ServerError::Config(format!("backup {name} has an unknown format")));
    }
    Ok(point)
}

fn taken_at(name: &str) -> Option<DateTime<Utc>> {
    Some(chrono::NaiveDateTime::parse_from_str(name, NAME).ok()?.and_utc())
}

pub fn over(names: &[String], settings: &Backups, now: DateTime<Utc>) -> Vec<String> {
    let mut last_of_day: BTreeMap<i64, &String> = BTreeMap::new();
    let mut over = Vec::new();
    for name in names {
        let Some(at) = taken_at(name) else {
            continue;
        };
        let age = (now - at).num_seconds();
        if age <= i64::from(settings.keep_hours) * 3600 {
            continue;
        }
        if age > i64::from(settings.keep_days) * DAY {
            over.push(name.clone());
        } else if let Some(earlier) = last_of_day.insert(at.timestamp().div_euclid(DAY), name) {
            over.push(earlier.clone());
        }
    }
    let is_kept = |name: &String| !over.contains(name);
    if !names.is_empty() && !names.iter().any(is_kept) {
        over.pop();
    }
    over
}

pub fn prune_backups(
    vault: &dyn Vault,
    root: &RootKey,
    settings: &Backups,
    turn: &mut Turn,
) -> Result<usize, ServerError> {
    let names = vault.points()?;
    let over = over(&names, settings, DateTime::from_timestamp_nanos(now_ns()));
    if over.is_empty() {
        return Ok(0);
    }
    let mut wanted = HashSet::new();
    for name in names.iter().filter(|name| !over.contains(name)) {
        let point = read_point(vault, root, name)?;
        let fresh: Vec<ObjectId> =
            point.parts.into_iter().flatten().filter(|id| wanted.insert(*id)).collect();
        each_piece(vault, &fresh, |records| {
            turn.hold()?;
            for (key, record) in records {
                if let Worth::SavingWith(id) = worth_saving(&key, &record.bytes)? {
                    wanted.insert(id);
                }
            }
            Ok(())
        })?;
    }
    for name in &over {
        vault.drop_point(name)?;
    }
    vault.drop_all_but(&wanted, &mut || turn.hold())?;
    Ok(over.len())
}

fn each_piece(
    vault: &dyn Vault,
    ids: &[ObjectId],
    mut each: impl FnMut(RecordPage) -> Result<(), ServerError>,
) -> Result<(), ServerError> {
    for part in ids.chunks(AT_ONCE / 8) {
        let mut found = Vec::with_capacity(part.len());
        vault.fetch(part, &mut |frames| {
            found.extend_from_slice(frames);
            Ok(())
        })?;
        for frame in found {
            each(decode(&unpack_frame(&frame)?)?)?;
        }
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Restored {
    pub name: String,
    pub records: u64,
    pub objects: usize,
    pub missing: BTreeSet<ObjectId>,
}

pub fn restore_backup(
    config: &Config,
    vault: &dyn Vault,
    root: &RootKey,
    new_root: Option<&RootKey>,
    until: Option<DateTime<Utc>>,
) -> Result<Restored, ServerError> {
    let catalog = config.data_dir.join("catalog.redb");
    if catalog.exists() || config.data_dir.join("cluster").exists() {
        return Err(ServerError::Config(format!(
            "{} already holds a server; restore into an empty data_dir",
            config.data_dir.display()
        )));
    }
    let is_wanted = |name: &String| {
        taken_at(name).is_some_and(|at| until.is_none_or(|until| at <= until))
    };
    let name = vault.points()?.into_iter().rfind(is_wanted).ok_or_else(|| {
        ServerError::Config("there is no backup from that time or before".to_string())
    })?;
    let point = read_point(vault, root, &name)?;
    let cas = crate::backing::open_objects(config)?;
    let unfinished = config.data_dir.join("catalog.restoring.redb");
    if unfinished.exists() {
        std::fs::remove_file(&unfinished).map_err(StorageError::from)?;
    }
    let store = RedbStore::open(&unfinished)?;
    let (mut records, mut objects) = (0, 0);
    let mut lost = BTreeSet::new();
    for pieces in &point.parts {
        each_piece(vault, pieces, |mut page| {
            page.retain(|(key, _)| !LEFT_BEHIND.iter().any(|space| {
                key.strip_prefix(space).is_some_and(|rest| rest.starts_with('\0'))
            }));
            let mut wanted = Vec::new();
            for (key, record) in &page {
                if let Worth::SavingWith(id) = worth_saving(key, &record.bytes)?
                    && !cas.contains(&id)
                {
                    wanted.push(id);
                }
            }
            let absent: BTreeSet<ObjectId> = vault.missing(wanted.clone())?.into_iter().collect();
            wanted.retain(|id| !absent.contains(id));
            for part in wanted.chunks(AT_ONCE) {
                vault.fetch(part, &mut |frames| cas.put_raw_wire_batch_verified(frames))?;
            }
            lost.extend(absent);
            objects += wanted.len();
            records += page.len() as u64;
            Ok(store.load(&page)?)
        })?;
    }
    let store = MvccCatalog::with_store(Arc::new(store));
    if let Some(new_root) = new_root {
        let change = |tx: &mut Transaction| change_root_key(tx, root, new_root);
        store.transact(change).map_err(|error: AuthError| ServerError::Config(error.to_string()))?;
    }
    drop(store);
    std::fs::rename(&unfinished, &catalog).map_err(StorageError::from)?;
    oaktree_storage::sync_dir(&config.data_dir)?;
    Ok(Restored {
        name,
        records,
        objects,
        missing: lost,
    })
}
