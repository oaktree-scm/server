use crate::{PlatformError, PlatformService};
use crate::breakages::REPAIR_ORDERS;
use crate::directory::validate_slug;
use crate::merge_queue::{QUEUES, QUEUE_ENTRIES};
use crate::objects::{ADMITTED, KEPT, POOL, PROOFS, VOUCHED};
use crate::operation::{Cx, Run, emit_event};
use crate::pipelines::EVERY_LANE;
use crate::repos::{Repo, adopt_repo, load_repo, require_repo};
use oaktree_api::admin::{DistrustServer, ListTrustedServers, TrustServer};
use oaktree_auth::{AdminRepo, Caller, OrgName, OrgRef, RepoName, RepoRef, audit_permit, random_id};
use oaktree_core::{ObjectKind, RawCasWireFrame};
use oaktree_crypto::{ContentHasher, HybridSignature, ObjectId};
use oaktree_storage::{EVENTS, OPLOG, Snapshot, StorageError, counter_key};
use serde::{Deserialize, Serialize};
use serde::de::DeserializeOwned;
use serde_json::json;
use std::collections::BTreeMap;
use std::io::{ErrorKind, Read, Seek, SeekFrom, Write};
pub use oaktree_api::archive::*;

const FORMAT: u32 = 1;
const SIGNATURE_DOMAIN: &[u8] = b"oaktree.archive.v1";
const IMPORTS: &str = "sys.imports";
const TRUSTED: &str = "sys.trusted_servers";
pub const REPO_SPACES: &str = "repo.";
const SHARED: [&str; 4] = [POOL, ADMITTED, VOUCHED, PROOFS];
const LEFT_OUT: [&str; 9] = [
    QUEUES,
    QUEUE_ENTRIES,
    REPAIR_ORDERS,
    "repo.secrets",
    "repo.webhooks",
    "repo.webhook_deliveries",
    "repo.image_uploads",
    "repo.leases",
    OPLOG,
];

const STREAMS: [&str; 2] = [OPLOG, EVENTS];
const PAGE: usize = 1000;
const BATCH_BYTES: usize = 8 << 20;
const LARGEST_FRAME: u32 = 256 << 20;
const HEAD: u8 = b'H';
const RECORD: u8 = b'R';
const ENTRY: u8 = b'S';
const OBJECT: u8 = b'O';
const TRAILER: u8 = b'T';

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ArchiveHead {
    pub format: u32,
    pub repo: Repo,
    pub org: String,
    pub exported_by: String,
    pub exported_at_ns: i64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArchiveCounts {
    pub records: u64,
    pub entries: u64,
    pub objects: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Trailer {
    counts: ArchiveCounts,
    signature: HybridSignature,
}

fn broken(reason: impl std::fmt::Display) -> PlatformError {
    PlatformError::Validation(format!("this archive is damaged: {reason}"))
}

fn signed_message(digest: &str, counts: &ArchiveCounts) -> Result<Vec<u8>, PlatformError> {
    let mut message = digest.as_bytes().to_vec();
    message.push(0);
    message.extend(serde_json::to_vec(counts)?);
    Ok(message)
}

struct FrameWriter<'a> {
    sink: &'a mut dyn Write,
    hasher: ContentHasher,
    counts: ArchiveCounts,
}

impl FrameWriter<'_> {
    fn frame(&mut self, tag: u8, parts: &[&[u8]]) -> Result<(), PlatformError> {
        let length: usize = parts.iter().map(|part| part.len()).sum();
        let length = u32::try_from(length)
            .ok()
            .filter(|length| *length <= LARGEST_FRAME)
            .ok_or_else(|| broken("a record is too large"))?;
        let head = [&[tag][..], &length.to_le_bytes()].concat();
        for part in [head.as_slice()].iter().chain(parts) {
            if tag != TRAILER {
                self.hasher.update(part);
            }
            self.sink.write_all(part).map_err(StorageError::from)?;
        }
        Ok(())
    }

    fn keyed(&mut self, tag: u8, key: &str, value: &[u8]) -> Result<(), PlatformError> {
        let length = u32::try_from(key.len()).map_err(broken)?;
        self.frame(tag, &[&length.to_le_bytes(), key.as_bytes(), value])
    }
}

struct FrameReader<R> {
    source: R,
    hasher: ContentHasher,
}

impl<R: Read> FrameReader<R> {
    fn next(&mut self) -> Result<(u8, Vec<u8>), PlatformError> {
        let mut head = [0u8; 5];
        self.source.read_exact(&mut head).map_err(|e| match e.kind() {
            ErrorKind::UnexpectedEof => broken("it ends too early"),
            _ => StorageError::from(e).into(),
        })?;
        let [tag, a, b, c, d] = head;
        let length = u32::from_le_bytes([a, b, c, d]);
        if length > LARGEST_FRAME {
            return Err(broken("a record is too large"));
        }
        let mut body = Vec::new();
        let read = (&mut self.source)
            .take(u64::from(length))
            .read_to_end(&mut body)
            .map_err(StorageError::from)?;
        if read != length as usize {
            return Err(broken("it ends too early"));
        }
        if tag != TRAILER {
            self.hasher.update(&head);
            self.hasher.update(&body);
        }
        Ok((tag, body))
    }
}

fn split_keyed(body: &[u8]) -> Result<(&str, &[u8]), PlatformError> {
    let (length, rest) = body
        .split_first_chunk::<4>()
        .ok_or_else(|| broken("a record has no key"))?;
    let (key, value) = rest
        .split_at_checked(u32::from_le_bytes(*length) as usize)
        .ok_or_else(|| broken("a record's key is cut off"))?;
    Ok((std::str::from_utf8(key).map_err(broken)?, value))
}

fn split_object(body: Vec<u8>) -> Result<RawCasWireFrame, PlatformError> {
    let bad = || broken("an object is cut off");
    let (id, rest) = body.split_first_chunk::<32>().ok_or_else(bad)?;
    let ([kind, compressed, a, b, c, d], payload) =
        rest.split_first_chunk::<6>().ok_or_else(bad)?;
    Ok(RawCasWireFrame {
        id: ObjectId::from_bytes(*id),
        kind: ObjectKind::from_tag(*kind).ok_or_else(|| {
            StorageError::CorruptFrame(format!("invalid object kind tag: {kind}"))
        })?,
        raw_len: u32::from_le_bytes([*a, *b, *c, *d]),
        compressed: *compressed == 1,
        payload: payload.to_vec(),
    })
}

fn spaces_under(snapshot: &dyn Snapshot, kind: &str) -> Result<Vec<String>, StorageError> {
    let mut spaces = Vec::new();
    let mut after: Option<String> = None;
    while let Some((key, _)) = snapshot.scan(kind, after.as_deref(), 1)?.pop() {
        let space = key.split('\0').next().unwrap_or_default().to_string();
        after = Some(format!("{space}\u{1}"));
        spaces.push(space);
    }
    Ok(spaces)
}

fn each_record(
    snapshot: &dyn Snapshot,
    prefix: &str,
    mut visit: impl FnMut(&str, u64, &[u8]) -> Result<(), PlatformError>,
) -> Result<(), PlatformError> {
    let mut after: Option<String> = None;
    loop {
        let page = snapshot.scan(prefix, after.as_deref(), PAGE)?;
        for (key, held) in &page {
            visit(&key[prefix.len()..], held.version, &held.bytes)?;
        }
        match page.last() {
            Some((key, _)) if page.len() == PAGE => after = Some(key.clone()),
            _ => return Ok(()),
        }
    }
}

fn read_json<T: DeserializeOwned>(
    snapshot: &dyn Snapshot,
    space: &str,
    key: &str,
) -> Result<Option<T>, PlatformError> {
    let held = snapshot.read(&format!("{space}\0{key}"))?;
    Ok(held.map(|held| serde_json::from_slice(&held.bytes)).transpose()?)
}

impl PlatformService {
    pub fn export_repo(
        &self,
        caller: &Caller,
        name: RepoName<'_>,
        sink: &mut dyn Write,
        now_ns: i64,
    ) -> Result<ArchiveCounts, PlatformError> {
        let (head, _) = self.catalog().transact(|tx| -> Result<_, PlatformError> {
            let permit = self
                .auth()
                .authorize::<AdminRepo, RepoRef>(tx, caller, name, now_ns)?;
            permit.check_full_view()?;
            audit_permit(tx, &permit, "repo.export", json!({}), now_ns)?;
            Ok(ArchiveHead {
                format: FORMAT,
                repo: require_repo(tx, &permit.target().id)?,
                org: permit.target().org.slug.clone(),
                exported_by: permit.actor().to_string(),
                exported_at_ns: now_ns,
            })
        })?;
        let snapshot = self.catalog().snapshot()?;
        let snapshot = snapshot.as_ref();
        let mut out = FrameWriter {
            sink,
            hasher: ContentHasher::default(),
            counts: ArchiveCounts::default(),
        };
        out.frame(HEAD, &[&serde_json::to_vec(&head)?])?;
        let id = &head.repo.id;
        for space in spaces_under(snapshot, REPO_SPACES)? {
            if LEFT_OUT.contains(&space.as_str()) || SHARED.contains(&space.as_str()) {
                continue;
            }
            for mark in ['/', '\0'] {
                each_record(snapshot, &format!("{space}\0{id}{mark}"), |rest, _, bytes| {
                    out.counts.records += 1;
                    out.keyed(RECORD, &format!("{space}\0{mark}{rest}"), bytes)?;
                    if space == KEPT {
                        self.export_object(&mut out, rest)?;
                    }
                    Ok(())
                })?;
            }
            if let Some(held) = snapshot.read(&format!("{space}\0{id}"))? {
                out.counts.records += 1;
                out.keyed(RECORD, &format!("{space}\0"), &held.bytes)?;
            }
        }
        for stream in STREAMS {
            each_record(snapshot, &format!("{stream}\0{id}\0"), |_, _, bytes| {
                out.counts.entries += 1;
                out.keyed(ENTRY, stream, bytes)
            })?;
        }
        let mut lineage = Some((id.clone(), u64::MAX));
        while let Some((owner, up_to)) = lineage {
            for space in SHARED {
                each_record(snapshot, &format!("{space}\0{owner}/"), |rest, version, bytes| {
                    if version > up_to {
                        return Ok(());
                    }
                    out.counts.records += 1;
                    out.keyed(RECORD, &format!("{space}\0/{rest}"), bytes)?;
                    if space == POOL {
                        self.export_object(&mut out, rest)?;
                    }
                    Ok(())
                })?;
            }
            lineage = read_json::<Repo>(snapshot, crate::repos::REPOS, &owner)?
                .and_then(|repo| repo.fork)
                .map(|fork| (fork.repo_id, up_to.min(fork.revision)));
        }
        let digest = std::mem::take(&mut out.hasher).finish().blake3;
        let counts = out.counts.clone();
        let trailer = Trailer {
            signature: self
                .keys()
                .sign(SIGNATURE_DOMAIN, &signed_message(&digest, &counts)?),
            counts: counts.clone(),
        };
        out.frame(TRAILER, &[&serde_json::to_vec(&trailer)?])?;
        out.sink.flush().map_err(StorageError::from)?;
        Ok(counts)
    }

    fn export_object(&self, out: &mut FrameWriter<'_>, id: &str) -> Result<(), PlatformError> {
        let frame = self.cas().get_raw_wire_frame(&id.parse()?)?;
        out.counts.objects += 1;
        out.frame(
            OBJECT,
            &[
                frame.id.as_bytes(),
                &[frame.kind.to_tag(), u8::from(frame.compressed)],
                &frame.raw_len.to_le_bytes(),
                &frame.payload,
            ],
        )
    }

    fn check_archive(&self, source: &mut dyn Read) -> Result<ArchiveHead, PlatformError> {
        let mut frames = FrameReader {
            source,
            hasher: ContentHasher::default(),
        };
        let (HEAD, head) = frames.next()? else {
            return Err(PlatformError::Validation("this is not an archive".to_string()));
        };
        let head: ArchiveHead = serde_json::from_slice(&head).map_err(broken)?;
        if head.format != FORMAT {
            return Err(PlatformError::Validation(format!(
                "this archive has format {}, and this server reads {FORMAT}",
                head.format
            )));
        }
        let mut counts = ArchiveCounts::default();
        let trailer: Trailer = loop {
            match frames.next()? {
                (RECORD, _) => counts.records += 1,
                (ENTRY, _) => counts.entries += 1,
                (OBJECT, _) => counts.objects += 1,
                (TRAILER, body) => break serde_json::from_slice(&body).map_err(broken)?,
                _ => return Err(broken("it holds something unknown")),
            }
        };
        if counts != trailer.counts {
            return Err(broken("something is missing"));
        }
        let message = signed_message(&frames.hasher.finish().blake3, &counts)?;
        let signature = &trailer.signature;
        if self.keys().verify(SIGNATURE_DOMAIN, &message, signature).is_ok() {
            return Ok(head);
        }
        let place = hex::encode(signature.key_id);
        let trusted: Option<TrustedServer> = self.catalog().get_json(TRUSTED, &place)?;
        let trusted = trusted.ok_or_else(|| {
            PlatformError::Blocked(format!(
                "this archive was made by a server this one doesn't trust (key {place}), \
                 or it was changed"
            ))
        })?;
        trusted
            .public_key
            .verify(SIGNATURE_DOMAIN, &message, signature)
            .map_err(|_| broken("its signature is wrong"))?;
        Ok(head)
    }

    pub fn import_repo(
        &self,
        caller: &Caller,
        org: OrgName<'_>,
        rename_to: Option<&str>,
        source: &mut (impl Read + Seek),
        now_ns: i64,
    ) -> Result<Repo, PlatformError> {
        let allowed = |tx: &mut _| {
            self.auth()
                .authorize::<AdminRepo, OrgRef>(tx, caller, org, now_ns)
        };
        self.catalog().look(allowed)?;
        let head = self.check_archive(source)?;
        let id = head.repo.id.as_str();
        let exists = || {
            PlatformError::Conflict(format!(
                "'{}/{}' is already on this server",
                head.org, head.repo.name
            ))
        };
        let claim = random_id()?;
        self.catalog().transact(|tx| -> Result<(), PlatformError> {
            allowed(tx)?;
            if load_repo(tx, id)?.is_some() {
                return Err(exists());
            }
            Ok(tx.put(IMPORTS, id, &claim)?)
        })?;
        self.erase_records(REPO_SPACES, id)?;
        source.seek(SeekFrom::Start(0)).map_err(StorageError::from)?;
        self.import_frames(id, &claim, source)?;
        let (repo, _) = self.catalog().transact(|tx| -> Result<Repo, PlatformError> {
            let permit = allowed(tx)?;
            self.check_claim(tx, id, &claim)?;
            if load_repo(tx, id)?.is_some() {
                return Err(exists());
            }
            let mut repo = Repo {
                org_id: permit.target().id.clone(),
                collaborators: BTreeMap::new(),
                fork: None,
                deleted_at_ns: None,
                ..head.repo.clone()
            };
            if let Some(name) = rename_to {
                repo.name = name.to_string();
            }
            validate_slug(&repo.name)?;
            adopt_repo(tx, &repo)?;
            tx.delete(IMPORTS, id)?;
            let reason = "the repository moved to this server";
            self.scheduler(tx).cancel_matching(&repo, EVERY_LANE, |_| true, reason, now_ns)?;
            let detail = json!({ "repo": repo.name, "from": head.org, "id": repo.id });
            emit_event(tx, &permit, "repo.imported", detail.clone(), now_ns)?;
            audit_permit(tx, &permit, "repo.import", detail, now_ns)?;
            Ok(repo)
        })?;
        Ok(repo)
    }

    fn check_claim(
        &self,
        tx: &mut oaktree_storage::Transaction,
        id: &str,
        claim: &str,
    ) -> Result<(), PlatformError> {
        if tx.get::<String>(IMPORTS, id)?.as_deref() == Some(claim) {
            Ok(())
        } else {
            Err(PlatformError::Conflict("another import of this repository took over".to_string()))
        }
    }

    fn import_frames(
        &self,
        id: &str,
        claim: &str,
        source: &mut dyn Read,
    ) -> Result<(), PlatformError> {
        let mut frames = FrameReader {
            source,
            hasher: ContentHasher::default(),
        };
        let mut records: Vec<(u8, String, Vec<u8>)> = Vec::new();
        let mut objects: Vec<RawCasWireFrame> = Vec::new();
        let mut held = 0;
        loop {
            let (tag, body) = frames.next()?;
            held += body.len() + 64;
            match tag {
                HEAD | TRAILER => {}
                OBJECT => objects.push(split_object(body)?),
                _ => {
                    let (key, value) = split_keyed(&body)?;
                    let key = if tag == ENTRY {
                        if !STREAMS.contains(&key) {
                            return Err(broken("it holds an unknown log"));
                        }
                        format!("{key}\0{id}")
                    } else {
                        let (space, rest) =
                            key.split_once('\0').ok_or_else(|| broken("a key is wrong"))?;
                        let fits = rest.is_empty() || rest.starts_with(['/', '\0']);
                        if !space.starts_with("repo.") || LEFT_OUT.contains(&space) || !fits {
                            return Err(broken("a record is in the wrong place"));
                        }
                        format!("{space}\0{id}{rest}")
                    };
                    records.push((tag, key, value.to_vec()));
                }
            }
            if held >= BATCH_BYTES || records.len() >= PAGE || tag == TRAILER {
                self.cas().put_raw_wire_batch_verified(&objects)?;
                self.catalog().transact(|tx| -> Result<(), PlatformError> {
                    self.check_claim(tx, id, claim)?;
                    for (tag, key, value) in &records {
                        if *tag == ENTRY {
                            tx.append(key.clone(), value.clone());
                        } else {
                            tx.write_raw(key.clone(), Some(value.clone()));
                        }
                    }
                    Ok(())
                })?;
                records.clear();
                objects.clear();
                held = 0;
            }
            if tag == TRAILER {
                return Ok(());
            }
        }
    }

    pub fn erase_records(&self, kind: &str, id: &str) -> Result<usize, PlatformError> {
        let spaces = spaces_under(self.catalog().snapshot()?.as_ref(), kind)?;
        let mut erased = 0;
        for space in spaces.iter().map(String::as_str).chain([EVENTS]) {
            for prefix in [format!("{space}\0{id}/"), format!("{space}\0{id}\0")] {
                loop {
                    let page = self.catalog().snapshot()?.scan(&prefix, None, PAGE)?;
                    if page.is_empty() {
                        break;
                    }
                    self.catalog().transact(|tx| -> Result<(), PlatformError> {
                        for (key, _) in &page {
                            tx.write_raw(key.clone(), None);
                        }
                        Ok(())
                    })?;
                    erased += page.len();
                }
            }
            self.catalog().transact(|tx| -> Result<(), PlatformError> {
                let whole = format!("{space}\0{id}");
                if tx.read_raw(&whole)?.is_some() {
                    tx.write_raw(whole.clone(), None);
                }
                if STREAMS.contains(&space) && tx.last_sequence(&whole)? > 0 {
                    tx.write_raw(counter_key(&whole), None);
                }
                Ok(())
            })?;
        }
        Ok(erased)
    }
}

pub fn trust_server(
    tx: &mut oaktree_storage::Transaction,
    server: &TrustedServer,
) -> Result<(), PlatformError> {
    Ok(tx.put(TRUSTED, &server.public_key.key_id_hex(), server)?)
}

pub fn distrust_server(
    tx: &mut oaktree_storage::Transaction,
    key_id: &str,
) -> Result<(), PlatformError> {
    if tx.get::<TrustedServer>(TRUSTED, key_id)?.is_none() {
        return Err(PlatformError::NotFound(format!("trusted server {key_id}")));
    }
    Ok(tx.delete(TRUSTED, key_id)?)
}

pub fn trusted_servers(
    tx: &mut oaktree_storage::Transaction,
) -> Result<Vec<TrustedServer>, PlatformError> {
    let all: Vec<(String, TrustedServer)> = tx.list(TRUSTED, "", None, PAGE)?;
    Ok(all.into_iter().map(|(_, server)| server).collect())
}

impl Run<PlatformService> for TrustServer {
    fn run(&self, cx: &mut Cx<'_, Self>) -> Result<TrustedServer, PlatformError> {
        let server = TrustedServer {
            name: self.name.clone(),
            public_key: self.public_key.clone(),
        };
        trust_server(cx.tx, &server)?;
        Ok(server)
    }
}

impl Run<PlatformService> for DistrustServer {
    fn run(&self, cx: &mut Cx<'_, Self>) -> Result<(), PlatformError> {
        distrust_server(cx.tx, &self.key_id)
    }
}

impl Run<PlatformService> for ListTrustedServers {
    fn run(&self, cx: &mut Cx<'_, Self>) -> Result<Vec<TrustedServer>, PlatformError> {
        trusted_servers(cx.tx)
    }
}
