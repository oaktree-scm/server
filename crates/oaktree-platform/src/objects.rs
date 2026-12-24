use crate::orgs::require_org;
use crate::repos::{ForkPoint, Repo, load_repo, require_repo};
use crate::{PlatformError, PlatformService};
use oaktree_auth::{Action, AuthError, Permissions, Permit, ReadRepo, RepoRef};
use oaktree_core::{BlobDescriptor, Changeset, RepoPath};
use oaktree_crypto::ObjectId;
use oaktree_derive::{DirEntry, TreeStager};
use oaktree_storage::{DerivedSlot, ObjectKind, RawCasWireFrame, Transaction};
use std::collections::{BTreeMap, HashSet};

pub const POOL: &str = "repo.pool";
pub const ADMITTED: &str = "repo.changesets";
pub const VOUCHED: &str = "repo.vouched";
pub const PROOFS: &str = "repo.proofs";
pub const KEPT: &str = "repo.kept";
pub const STORED: &str = "repo.stored_bytes";
const UPLOADED: &str = "sys.uploaded_bytes";
const NANOS_PER_DAY: i64 = 86_400_000_000_000;
const DEEPEST_FORK: usize = 64;
pub const LARGEST_FETCH: usize = 4096;
pub const LARGEST_SENT_ALONG: u64 = 8 << 20;

fn place(repo_id: &str, id: &ObjectId) -> String {
    format!("{repo_id}/{}", id.to_hex())
}

fn visible_in(
    tx: &mut Transaction,
    space: &str,
    repo_id: &str,
    id: &ObjectId,
) -> Result<bool, PlatformError> {
    let mut repo_id = repo_id.to_string();
    let mut up_to = u64::MAX;
    for _ in 0..DEEPEST_FORK {
        if let Some(version) = tx.version_of(space, &place(&repo_id, id))?
            && (version <= up_to || up_to == u64::MAX)
        {
            return Ok(true);
        }
        let Some(fork) = load_repo(tx, &repo_id)?.and_then(|repo| repo.fork) else {
            return Ok(false);
        };
        up_to = up_to.min(fork.revision);
        repo_id = fork.repo_id;
    }
    Ok(false)
}

pub fn in_pool(tx: &mut Transaction, repo_id: &str, id: &ObjectId) -> Result<bool, PlatformError> {
    visible_in(tx, POOL, repo_id, id)
}

pub fn is_admitted(
    tx: &mut Transaction,
    repo_id: &str,
    changeset: &ObjectId,
) -> Result<bool, PlatformError> {
    visible_in(tx, ADMITTED, repo_id, changeset)
}

pub fn require_admitted(
    tx: &mut Transaction,
    repo_id: &str,
    changeset: &ObjectId,
) -> Result<(), PlatformError> {
    if is_admitted(tx, repo_id, changeset)? {
        Ok(())
    } else {
        Err(PlatformError::NotFound(format!("change {changeset}")))
    }
}

pub fn is_vouched(
    tx: &mut Transaction,
    repo_id: &str,
    changeset: &ObjectId,
) -> Result<bool, PlatformError> {
    visible_in(tx, VOUCHED, repo_id, changeset)
}

pub fn vouch(
    tx: &mut Transaction,
    repo_id: &str,
    changesets: impl IntoIterator<Item = ObjectId>,
) -> Result<(), PlatformError> {
    for id in changesets {
        let key = place(repo_id, &id);
        if tx.version_of(VOUCHED, &key)?.is_none() {
            tx.put(VOUCHED, &key, &())?;
        }
    }
    Ok(())
}

pub fn vouch_for_stack(
    tx: &mut Transaction,
    repo_id: &str,
    stack: &[Changeset],
) -> Result<(), PlatformError> {
    for changeset in stack {
        for parent in &changeset.parents {
            if !is_vouched(tx, repo_id, parent)? {
                return Ok(());
            }
        }
        vouch(tx, repo_id, [changeset.changeset_id()])?;
    }
    Ok(())
}

pub fn admitted_with_prefix(
    tx: &mut Transaction,
    repo_id: &str,
    prefix: &str,
) -> Result<Vec<ObjectId>, PlatformError> {
    let found: Vec<(String, ())> = tx.list(ADMITTED, &format!("{repo_id}/{prefix}"), None, 2)?;
    found
        .into_iter()
        .map(|(key, ())| Ok(key[repo_id.len() + 1..].parse::<ObjectId>()?))
        .collect()
}

pub fn share_pool(tx: &mut Transaction, source: &Repo) -> Result<ForkPoint, PlatformError> {
    let mut depth = 0;
    let mut parent = source.fork.clone();
    while let Some(fork) = parent {
        depth += 1;
        parent = load_repo(tx, &fork.repo_id)?.and_then(|repo| repo.fork);
    }
    if depth + 1 >= DEEPEST_FORK {
        return Err(PlatformError::Conflict(
            "this is a fork of a fork too many times over; fork the original".to_string(),
        ));
    }
    Ok(ForkPoint {
        repo_id: source.id.clone(),
        revision: tx.revision_for(POOL, &format!("{}/", source.id))?,
    })
}

pub fn add_to_pool(
    tx: &mut Transaction,
    repo_id: &str,
    objects: &[ObjectId],
    now_ns: i64,
) -> Result<(), PlatformError> {
    for id in objects {
        let key = place(repo_id, id);
        if tx.version_of(POOL, &key)?.is_none() {
            tx.put(POOL, &key, &now_ns)?;
        }
    }
    Ok(())
}

pub fn admit(
    tx: &mut Transaction,
    repo_id: &str,
    changesets: impl IntoIterator<Item = ObjectId>,
) -> Result<(), PlatformError> {
    for id in changesets {
        let key = place(repo_id, &id);
        if tx.version_of(ADMITTED, &key)?.is_none() {
            tx.put(ADMITTED, &key, &())?;
        }
        if tx.version_of(POOL, &key)?.is_none() {
            add_to_pool(tx, repo_id, &[id], 0)?;
        }
    }
    Ok(())
}

fn check_blob_is_whole(
    service: &PlatformService,
    tx: &mut Transaction,
    repo_id: &str,
    blob_id: &ObjectId,
    size: u64,
) -> Result<(), PlatformError> {
    let missing = |id: &ObjectId| {
        PlatformError::Validation(format!("object {id} has not been uploaded to this repository"))
    };
    if !in_pool(tx, repo_id, blob_id)? {
        return Err(missing(blob_id));
    }
    let descriptor = service.cas().blob_descriptor(blob_id)?;
    if descriptor.total_size() != size {
        return Err(PlatformError::Validation(format!(
            "file {blob_id} is {} bytes, not {size}",
            descriptor.total_size()
        )));
    }
    for chunk in descriptor.chunk_ids() {
        if !in_pool(tx, repo_id, &chunk)? {
            return Err(missing(&chunk));
        }
    }
    Ok(())
}

pub fn tree_of(
    tx: &mut Transaction,
    service: &PlatformService,
    changeset: &ObjectId,
) -> Result<ObjectId, PlatformError> {
    match tx.derived(DerivedSlot::TreeManifest, changeset, "")? {
        Some(tree) => Ok(tree),
        None => Ok(service.engine().derive_tree_manifest(changeset)?),
    }
}

pub struct Item {
    pub id: ObjectId,
    pub path: Option<RepoPath>,
}

#[derive(Clone, Copy)]
pub struct Wanted<'a> {
    pub changeset: Option<&'a ObjectId>,
    pub items: &'a [Item],
    pub with_contents: bool,
    pub held: &'a HashSet<ObjectId>,
    pub byte_limit: u64,
}

#[derive(Default)]
pub struct Fetched {
    pub held: Vec<ObjectId>,
    pub frames: Vec<RawCasWireFrame>,
    pub missing: Vec<ObjectId>,
    pub handled: usize,
}

pub fn uploaded_to(tx: &mut Transaction, repo_id: &str) -> Result<u64, PlatformError> {
    Ok(tx.get(STORED, repo_id)?.unwrap_or(0))
}

impl PlatformService {
    pub fn parts_of(&self, blobs: &[ObjectId]) -> Result<Vec<(ObjectId, u64)>, PlatformError> {
        let mut parts = Vec::new();
        for blob in blobs {
            match self.cas().blob_descriptor(blob)? {
                BlobDescriptor::Inline { chunk_id, size } => parts.push((chunk_id, size)),
                BlobDescriptor::Chunked { chunks, .. } => {
                    parts.extend(chunks.iter().map(|c| (c.chunk_id, u64::from(c.len))));
                }
            }
        }
        Ok(parts)
    }

    pub fn load_stack(
        &self,
        tx: &mut Transaction,
        repo_id: &str,
        ids: &[ObjectId],
    ) -> Result<Vec<Changeset>, PlatformError> {
        if ids.is_empty() {
            return Err(PlatformError::Validation("no changes were given".to_string()));
        }
        let mut stack: Vec<Changeset> = Vec::with_capacity(ids.len());
        for (index, id) in ids.iter().enumerate() {
            if !in_pool(tx, repo_id, id)? {
                return Err(PlatformError::Validation(format!(
                    "change {id} has not been uploaded to this repository"
                )));
            }
            let changeset = self.cas().get_changeset(id)?;
            for parent in &changeset.parents {
                let below = index > 0 && *parent == ids[index - 1];
                if !below {
                    require_admitted(tx, repo_id, parent)?;
                }
            }
            if index > 0 && changeset.parents.first() != Some(&ids[index - 1]) {
                return Err(PlatformError::Validation(format!(
                    "change {id} does not build on the one before it"
                )));
            }
            let depth = self.engine().depth_above(&changeset.parents)?;
            if changeset.depth != depth {
                return Err(PlatformError::Validation(format!(
                    "change {id} says it is {} changes deep, but it is {depth}",
                    changeset.depth
                )));
            }
            stack.push(changeset);
        }
        Ok(stack)
    }

    pub fn check_contents<A: Action>(
        &self,
        tx: &mut Transaction,
        permit: &Permit<A, RepoRef>,
        stack: &[Changeset],
    ) -> Result<(), PlatformError> {
        let repo_id = &permit.target().id;
        let mut seen = HashSet::new();
        for changeset in stack {
            for (path, mutation) in &changeset.mutations {
                let Some((blob_id, _, size)) = mutation.file_entry() else {
                    continue;
                };
                if !seen.insert(blob_id) {
                    continue;
                }
                check_blob_is_whole(self, tx, repo_id, &blob_id, size)?;
                if !permit.unreadable_paths().is_empty() {
                    let proof = format!("{}/{}", place(repo_id, &blob_id), permit.sponsor());
                    let proven = tx.version_of(PROOFS, &proof)?.is_some()
                        || self.is_already_there(changeset, path, &blob_id, permit)?;
                    if !proven {
                        return Err(PlatformError::Validation(format!(
                            "upload the contents of '{path}' again before using them"
                        )));
                    }
                }
            }
        }
        Ok(())
    }

    fn is_already_there<A: Action>(
        &self,
        changeset: &Changeset,
        path: &RepoPath,
        blob_id: &ObjectId,
        permit: &Permit<A, RepoRef>,
    ) -> Result<bool, PlatformError> {
        let Some(parent) = changeset.parents.first() else {
            return Ok(false);
        };
        if !permit.can_read(path) {
            return Ok(false);
        }
        let tree = self.engine().derive_tree_manifest(parent)?;
        let held = TreeStager::new(self.cas()).file_at(Some(&tree), path)?;
        Ok(held.is_some_and(|file| file.blob_id == *blob_id))
    }

    pub fn admit_stack(
        &self,
        tx: &mut Transaction,
        repo_id: &str,
        stack: &[Changeset],
        now_ns: i64,
    ) -> Result<(), PlatformError> {
        let mut stager = TreeStager::new(self.cas());
        let mut trees: BTreeMap<ObjectId, ObjectId> = BTreeMap::new();
        for changeset in stack {
            let base = match changeset.parents.first() {
                Some(parent) => Some(match trees.get(parent) {
                    Some(tree) => *tree,
                    None => self.engine().derive_tree_manifest(parent)?,
                }),
                None => None,
            };
            let tree = stager.apply(base, &changeset.mutations)?;
            let id = changeset.changeset_id();
            tx.put_derived(DerivedSlot::TreeManifest, &id, "", &tree)?;
            trees.insert(id, tree);
        }
        let nodes = self.cas().put_batch(&stager.take_pending())?;
        add_to_pool(tx, repo_id, &nodes, now_ns)?;
        admit(tx, repo_id, stack.iter().map(Changeset::changeset_id))
    }

    pub fn keep_blobs(
        &self,
        tx: &mut Transaction,
        repo_id: &str,
        blobs: &[ObjectId],
        now_ns: i64,
    ) -> Result<(), PlatformError> {
        for blob in blobs {
            let descriptor = self.cas().blob_descriptor(blob)?;
            for id in descriptor.chunk_ids().iter().chain([blob]) {
                tx.put(KEPT, &place(repo_id, id), &now_ns)?;
            }
        }
        Ok(())
    }

    pub fn forget_old_upload_counts(&self, now_ns: i64) -> Result<usize, PlatformError> {
        let today = now_ns.div_euclid(NANOS_PER_DAY);
        Ok(self.catalog().sweep(UPLOADED, |place, _: &u64| {
            let day = place.rsplit_once('/').and_then(|(_, day)| day.parse::<i64>().ok());
            day.is_none_or(|day| day < today)
        })?)
    }

    pub fn count_upload(
        &self,
        tx: &mut Transaction,
        sponsor: &str,
        bytes: u64,
        now_ns: i64,
    ) -> Result<(), PlatformError> {
        let today = format!("{sponsor}/{}", now_ns.div_euclid(NANOS_PER_DAY));
        let total = tx.get::<u64>(UPLOADED, &today)?.unwrap_or(0).saturating_add(bytes);
        if total > self.settings().upload_bytes_per_day {
            return Err(AuthError::RateLimited {
                retry_after_ms: 3_600_000,
            }
            .into());
        }
        Ok(tx.put(UPLOADED, &today, &total)?)
    }

    pub fn store_upload<A: Action>(
        &self,
        permit: &Permit<A, RepoRef>,
        frames: &[RawCasWireFrame],
        now_ns: i64,
    ) -> Result<usize, PlatformError> {
        if let Some(frame) = frames.iter().find(|frame| {
            !matches!(
                frame.kind,
                ObjectKind::Chunk | ObjectKind::BlobDescriptor | ObjectKind::Changeset
            )
        }) {
            return Err(PlatformError::Validation(format!(
                "object {} is of a kind only the server creates",
                frame.id
            )));
        }
        let repo_id = &permit.target().id;
        let sponsor = permit.sponsor();
        let incoming: u64 = frames.iter().map(|f| u64::from(f.raw_len)).sum();
        self.catalog().look(|tx| self.count_upload(tx, &sponsor, incoming, now_ns))?;
        self.cas().put_raw_wire_batch_verified(frames)?;
        let (added, _) = self.catalog().transact(|tx| -> Result<_, PlatformError> {
            let repo = require_repo(tx, repo_id)?;
            let hidden = repo.has_hidden_paths();
            let (mut added, mut bytes) = (0usize, 0u64);
            for frame in frames {
                let key = place(repo_id, &frame.id);
                if hidden {
                    tx.put(PROOFS, &format!("{key}/{sponsor}"), &now_ns)?;
                }
                if tx.version_of(POOL, &key)?.is_none() {
                    tx.put(POOL, &key, &now_ns)?;
                    added += 1;
                    bytes += frame.payload.len() as u64;
                }
            }
            if bytes > 0 {
                let total = uploaded_to(tx, repo_id)?.saturating_add(bytes);
                let quota = require_org(tx, &repo.org_id)?.quota.most_bytes_per_repo;
                let most = quota.unwrap_or(self.settings().bytes_per_repo);
                if total > most {
                    return Err(PlatformError::Conflict(format!(
                        "{} already keeps the most it may, {most} bytes",
                        repo.name
                    )));
                }
                tx.put(STORED, repo_id, &total)?;
            }
            self.count_upload(tx, &sponsor, incoming, now_ns)?;
            Ok(added)
        })?;
        Ok(added)
    }

    pub fn missing_objects<A: Action>(
        &self,
        tx: &mut Transaction,
        permit: &Permit<A, RepoRef>,
        ids: &[ObjectId],
    ) -> Result<Vec<ObjectId>, PlatformError> {
        let mut missing = Vec::new();
        let repo_id = &permit.target().id;
        let hidden = !permit.unreadable_paths().is_empty();
        for id in ids {
            let held = if hidden {
                let proof = format!("{}/{}", place(repo_id, id), permit.sponsor());
                tx.version_of(PROOFS, &proof)?.is_some()
            } else {
                in_pool(tx, repo_id, id)?
            };
            if !held || !self.cas().can_reach(id) {
                missing.push(*id);
            }
        }
        Ok(missing)
    }

    pub fn fetch_objects(
        &self,
        tx: &mut Transaction,
        permit: &Permit<ReadRepo, RepoRef>,
        wanted: &Wanted<'_>,
    ) -> Result<Fetched, PlatformError> {
        let Wanted {
            changeset,
            items,
            with_contents,
            held,
            byte_limit,
        } = *wanted;
        if items.len() > LARGEST_FETCH {
            return Err(PlatformError::Validation(format!(
                "ask for at most {LARGEST_FETCH} objects at a time"
            )));
        }
        let repo_id = &permit.target().id;
        let mut location = None;
        if !permit.unreadable_paths().is_empty()
            && let Some(changeset) = changeset
        {
            require_admitted(tx, repo_id, changeset)?;
            location = Some(self.engine().derive_tree_manifest(changeset)?);
        }
        let mut stager = Located {
            stager: TreeStager::new(self.cas()),
            root: location,
            parts: None,
        };
        let mut fetched = Fetched::default();
        let mut sent = 0u64;
        for item in items {
            if sent >= byte_limit {
                break;
            }
            fetched.handled += 1;
            let allowed = in_pool(tx, repo_id, &item.id)?
                && (permit.unreadable_paths().is_empty()
                    || stager.confirms(self, tx, permit, item)?);
            if !allowed {
                fetched.missing.push(item.id);
                continue;
            }
            if held.contains(&item.id) {
                fetched.held.push(item.id);
                continue;
            }
            let frame = self.cas().get_raw_wire_frame(&item.id)?;
            sent += frame.payload.len() as u64;
            let is_blob = frame.kind == ObjectKind::BlobDescriptor;
            fetched.frames.push(frame);
            if with_contents && is_blob {
                let descriptor = self.cas().blob_descriptor(&item.id)?;
                if descriptor.total_size() > LARGEST_SENT_ALONG {
                    continue;
                }
                for chunk in descriptor.chunk_ids() {
                    let frame = self.cas().get_raw_wire_frame(&chunk)?;
                    sent += frame.payload.len() as u64;
                    fetched.frames.push(frame);
                }
            }
        }
        Ok(fetched)
    }
}

struct Located<'a> {
    stager: TreeStager<'a>,
    root: Option<ObjectId>,
    parts: Option<(ObjectId, HashSet<ObjectId>)>,
}

impl Located<'_> {
    fn confirms(
        &mut self,
        service: &PlatformService,
        tx: &mut Transaction,
        permit: &Permit<ReadRepo, RepoRef>,
        item: &Item,
    ) -> Result<bool, PlatformError> {
        if is_admitted(tx, &permit.target().id, &item.id)? {
            let change = service.cas().get_changeset(&item.id)?;
            return Ok(change.mutations.keys().all(|path| permit.can_read(path)));
        }
        let Some(root) = self.root else {
            return Ok(false);
        };
        let Some(path) = &item.path else {
            return Ok(item.id == root);
        };
        if !permit.can_read(path) {
            return Ok(false);
        }
        Ok(match self.stager.entry_at(Some(&root), path.as_str())? {
            Some(DirEntry::Subdir { tree_id }) => tree_id == item.id,
            Some(DirEntry::File(file)) => {
                file.blob_id == item.id || self.is_part_of(service, &file.blob_id, &item.id)?
            }
            None => false,
        })
    }

    fn is_part_of(
        &mut self,
        service: &PlatformService,
        blob: &ObjectId,
        part: &ObjectId,
    ) -> Result<bool, PlatformError> {
        if let Some((held, parts)) = &self.parts
            && held == blob
        {
            return Ok(parts.contains(part));
        }
        let parts: HashSet<ObjectId> =
            service.cas().blob_descriptor(blob)?.chunk_ids().into_iter().collect();
        let found = parts.contains(part);
        self.parts = Some((*blob, parts));
        Ok(found)
    }
}

pub fn require_full_view<A: Action>(permit: &Permit<A, RepoRef>) -> Result<(), PlatformError> {
    if permit.unreadable_paths().is_empty() || permit.may(Permissions::ADMIN_REPO) {
        Ok(())
    } else {
        Err(AuthError::NotVisible("part of this repository".to_string()).into())
    }
}
