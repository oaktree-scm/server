use crate::objects::require_admitted;
use crate::operation::{Cx, Page, Run};
use crate::refs::resolve;
use crate::{PlatformError, PlatformService, operation};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use oaktree_auth::{Action, Permit, RepoRef};
use oaktree_core::{Changeset, DiffHunk, FileMode, RepoPath, unified_hunks};
use oaktree_crypto::ObjectId;
use oaktree_derive::{
    BlameArtifact, CodeSearchHit, Copied, Copies, DirEntry, FileEntry, TreeDiffChange,
    TreeManifestEngine, TreeStager, View, find_copies,
};
use oaktree_storage::Transaction;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

const LARGEST_DIFFED_FILE: u64 = 4 * 1024 * 1024;
const LARGEST_INLINE_READ: u64 = 16 * 1024 * 1024;
const MOST_SEARCH_HITS: u32 = 500;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FileStatus {
    Added,
    Modified,
    Deleted,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileDiff {
    pub path: RepoPath,
    pub status: FileStatus,
    pub old_blob: Option<ObjectId>,
    pub new_blob: Option<ObjectId>,
    pub old_mode: Option<FileMode>,
    pub new_mode: Option<FileMode>,
    pub binary_or_large: bool,
    #[serde(default)]
    pub copied: Option<Copied>,
    pub hunks: Vec<DiffHunk>,
}

fn copies_between(
    service: &PlatformService,
    from: Option<&ObjectId>,
    to: Option<&ObjectId>,
    old_root: Option<&ObjectId>,
    changes: &BTreeMap<RepoPath, TreeDiffChange>,
) -> Result<Copies, PlatformError> {
    let grew = changes.values().any(|change| matches!(change, TreeDiffChange::Added(_)));
    let (Some(from), Some(to), true) = (from, to, grew) else {
        return Ok(Copies::new());
    };
    if service.engine().position(to)?.parents.first() == Some(from) {
        return Ok(service.engine().copies_of(to)?);
    }
    Ok(find_copies(&TreeStager::new(service.cas()), old_root, changes, &|_| None)?)
}

pub fn diff_trees<A: Action>(
    service: &PlatformService,
    permit: &Permit<A, RepoRef>,
    from: Option<&ObjectId>,
    to: Option<&ObjectId>,
    paths: &[RepoPath],
) -> Result<Vec<FileDiff>, PlatformError> {
    let tree = |id: Option<&ObjectId>| id.map(|id| service.engine().derive_tree_manifest(id));
    let old_root = tree(from).transpose()?;
    let new_root = tree(to).transpose()?;
    let changes = TreeManifestEngine::diff_trees(service.cas(), old_root.as_ref(), new_root.as_ref())?;
    let mut copies = copies_between(service, from, to, old_root.as_ref(), &changes)?;
    let mut files = Vec::new();
    for (path, change) in changes {
        let wanted = paths.is_empty() || paths.iter().any(|prefix| path.matches_prefix(prefix));
        if !wanted || !permit.can_read(&path) {
            continue;
        }
        let (status, old, new) = match change {
            TreeDiffChange::Added(new) => (FileStatus::Added, None, Some(new)),
            TreeDiffChange::Deleted(old) => (FileStatus::Deleted, Some(old), None),
            TreeDiffChange::Modified { old, new } => (FileStatus::Modified, Some(old), Some(new)),
        };
        let copied = copies.remove(&path).filter(|copied| permit.can_read(&copied.source));
        let earlier = match (&copied, &old_root) {
            (Some(copied), Some(root)) => {
                TreeManifestEngine::lookup_path(service.cas(), root, &copied.source)?
            }
            _ => old,
        };
        let small = [earlier, new].iter().flatten().all(|file| file.size <= LARGEST_DIFFED_FILE);
        let mut hunks = Vec::new();
        let mut opaque = !small;
        if small {
            let read = |file: Option<oaktree_derive::FileEntry>| match file {
                Some(file) => service.cas().get_blob_bytes(&file.blob_id),
                None => Ok(Vec::new()),
            };
            let (before, after) = (read(earlier)?, read(new)?);
            opaque = before.contains(&0) || after.contains(&0);
            if !opaque {
                hunks = unified_hunks(&before, &after, 3);
            }
        }
        files.push(FileDiff {
            path,
            status,
            old_blob: old.map(|file| file.blob_id),
            new_blob: new.map(|file| file.blob_id),
            old_mode: old.map(|file| file.mode),
            new_mode: new.map(|file| file.mode),
            binary_or_large: opaque,
            copied,
            hunks,
        });
    }
    Ok(files)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChangeDetail {
    pub id: ObjectId,
    pub tree: ObjectId,
    pub change: Changeset,
}

fn hide_paths<A: Action>(permit: &Permit<A, RepoRef>, mut change: Changeset) -> Changeset {
    change.mutations.retain(|path, _| permit.can_read(path));
    change
}

operation! {
    "change.get" Get "/v1/repos/{org}/{repo}/changes/{revision}" "Show one change"
    struct GetChange { revision: String }
    repo ReadRepo => ChangeDetail
}

impl Run for GetChange {
    fn run(&self, cx: &mut Cx<'_, Self>) -> Result<ChangeDetail, PlatformError> {
        let repo_id = cx.target().id.clone();
        let id = resolve(cx.tx, &repo_id, &self.revision)?;
        Ok(ChangeDetail {
            id,
            tree: cx.service.engine().derive_tree_manifest(&id)?,
            change: hide_paths(cx.permit, cx.service.cas().get_changeset(&id)?),
        })
    }
}

operation! {
    "change.diff" Get "/v1/repos/{org}/{repo}/diff" "Compare two revisions"
    struct DiffRevisions {
        #[serde(default)]
        #[schemars(description = "Where to start; the parent of 'to' if left out")]
        from: Option<String>,
        to: String,
        #[serde(default)]
        paths: Vec<RepoPath>,
    }
    repo ReadRepo => Vec<FileDiff>
}

impl Run for DiffRevisions {
    fn run(&self, cx: &mut Cx<'_, Self>) -> Result<Vec<FileDiff>, PlatformError> {
        let repo_id = cx.target().id.clone();
        let to = resolve(cx.tx, &repo_id, &self.to)?;
        let from = match &self.from {
            Some(revision) => Some(resolve(cx.tx, &repo_id, revision)?),
            None => cx.service.cas().get_changeset(&to)?.parents.first().copied(),
        };
        diff_trees(cx.service, cx.permit, from.as_ref(), Some(&to), &self.paths)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum TreeItem {
    Directory { name: String, tree: ObjectId },
    File { name: String, blob: ObjectId, mode: FileMode, size: u64 },
}

operation! {
    "tree.list" Get "/v1/repos/{org}/{repo}/tree" "List a directory at a revision"
    struct ListTree {
        revision: String,
        #[serde(default)]
        path: Option<RepoPath>,
    }
    repo ReadRepo => Vec<TreeItem>
}

impl Run for ListTree {
    fn run(&self, cx: &mut Cx<'_, Self>) -> Result<Vec<TreeItem>, PlatformError> {
        let repo_id = cx.target().id.clone();
        let change = resolve(cx.tx, &repo_id, &self.revision)?;
        let root = cx.service.engine().derive_tree_manifest(&change)?;
        let stager = TreeStager::new(cx.service.cas());
        let tree = match &self.path {
            None => root,
            Some(path) => {
                cx.permit.check_readable(path)?;
                match stager.entry_at(Some(&root), path.as_str())? {
                    Some(DirEntry::Subdir { tree_id }) => tree_id,
                    _ => return Err(PlatformError::NotFound(format!("directory {path}"))),
                }
            }
        };
        let mut items = Vec::new();
        for (name, entry) in &stager.directory(&tree)?.entries {
            let full = match &self.path {
                Some(path) => RepoPath::new(format!("{path}/{name}"))?,
                None => RepoPath::new(name)?,
            };
            if !cx.permit.can_read(&full) {
                continue;
            }
            items.push(match entry {
                DirEntry::Subdir { tree_id } => TreeItem::Directory {
                    name: name.clone(),
                    tree: *tree_id,
                },
                DirEntry::File(file) => TreeItem::File {
                    name: name.clone(),
                    blob: file.blob_id,
                    mode: file.mode,
                    size: file.size,
                },
            });
        }
        Ok(items)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileContent {
    pub blob: ObjectId,
    pub mode: FileMode,
    pub size: u64,
    pub text: Option<String>,
    pub base64: Option<String>,
}

operation! {
    "file.read" Get "/v1/repos/{org}/{repo}/file" "Read a file at a revision"
    struct ReadFile {
        revision: String,
        path: RepoPath,
    }
    repo ReadRepo => FileContent
}

impl PlatformService {
    pub fn locate_file<A: Action>(
        &self,
        tx: &mut Transaction,
        permit: &Permit<A, RepoRef>,
        revision: &str,
        path: &RepoPath,
    ) -> Result<FileEntry, PlatformError> {
        permit.check_readable(path)?;
        let change = resolve(tx, &permit.target().id, revision)?;
        let root = self.engine().derive_tree_manifest(&change)?;
        TreeManifestEngine::lookup_path(self.cas(), &root, path)?
            .ok_or_else(|| PlatformError::NotFound(format!("file {path}")))
    }
}

impl Run for ReadFile {
    fn run(&self, cx: &mut Cx<'_, Self>) -> Result<FileContent, PlatformError> {
        let file = cx.service.locate_file(cx.tx, cx.permit, &self.revision, &self.path)?;
        if file.size > LARGEST_INLINE_READ {
            return Err(PlatformError::Validation(format!(
                "'{}' is {} bytes; fetch it as an object instead",
                self.path, file.size
            )));
        }
        let bytes = cx.service.cas().get_blob_bytes(&file.blob_id)?;
        let (text, base64) = match String::from_utf8(bytes) {
            Ok(text) => (Some(text), None),
            Err(raw) => (None, Some(STANDARD.encode(raw.as_bytes()))),
        };
        Ok(FileContent {
            blob: file.blob_id,
            mode: file.mode,
            size: file.size,
            text,
            base64,
        })
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LogEntry {
    pub id: ObjectId,
    pub parents: Vec<ObjectId>,
    pub author: String,
    pub message: String,
    pub timestamp_ns: i64,
    pub files: usize,
}

operation! {
    "change.log" Get "/v1/repos/{org}/{repo}/log"
    "List changes, newest first, for the repository or one path"
    struct ShowLog {
        revision: String,
        #[serde(default)]
        path: Option<RepoPath>,
        #[serde(default)]
        #[schemars(description = "Continue with the file this path was copied or moved from")]
        follow: bool,
        #[serde(default)]
        #[schemars(description = "Continue from the 'next' of the previous page")]
        after: Option<String>,
        #[serde(default)]
        limit: Option<u32>,
    }
    repo ReadRepo => Page<LogEntry>
}

impl Run for ShowLog {
    fn run(&self, cx: &mut Cx<'_, Self>) -> Result<Page<LogEntry>, PlatformError> {
        let repo_id = cx.target().id.clone();
        let tip = resolve(cx.tx, &repo_id, &self.revision)?;
        let size = Page::<LogEntry>::size(self.limit);
        let cas = cx.service.cas();
        if self.follow && self.after.is_some() {
            return Err(PlatformError::Validation(
                "'follow' starts at a revision and cannot continue a page; ask again with the \
                 older path and the last change as the revision"
                    .to_string(),
            ));
        }
        let mut places = vec![tip];
        if let Some(after) = &self.after {
            places = after.split('.').map(str::parse).collect::<Result<_, _>>()?;
            for place in &places {
                require_admitted(cx.tx, &repo_id, place)?;
            }
        }
        let mut ids = Vec::new();
        let mut next: Vec<String> = Vec::new();
        match (&self.path, places.as_slice()) {
            (Some(path), [start]) => {
                cx.permit.check_readable(path)?;
                let permit = cx.permit;
                let follow = |source: &RepoPath| self.follow && permit.can_read(source);
                ids = cx.service.engine().log_for_path(start, path, size + 1, &follow)?;
                next.extend(ids.split_off(size.min(ids.len())).iter().map(ObjectId::to_hex));
            }
            (Some(_), _) => {
                return Err(PlatformError::Validation(
                    "'after' is not from a page about this path".to_string(),
                ));
            }
            (None, _) => {
                let mut walk = cx.service.engine().newest_first(&places)?;
                while ids.len() < size
                    && let Some(id) = walk.advance()?
                {
                    ids.push(id);
                }
                next.extend(walk.waiting().map(ObjectId::to_hex));
            }
        }
        let mut items = Vec::with_capacity(ids.len());
        for id in ids {
            let change = hide_paths(cx.permit, cas.get_changeset(&id)?);
            items.push(LogEntry {
                id,
                parents: change.parents.to_vec(),
                author: change.author,
                message: change.message,
                timestamp_ns: change.timestamp_ns,
                files: change.mutations.len(),
            });
        }
        Ok(Page {
            items,
            next: (!next.is_empty()).then(|| next.join(".")),
        })
    }
}

operation! {
    "file.blame" Get "/v1/repos/{org}/{repo}/blame" "Show who last changed each line of a file"
    struct BlameFile {
        revision: String,
        path: RepoPath,
    }
    repo ReadRepo => BlameArtifact
}

impl Run for BlameFile {
    fn run(&self, cx: &mut Cx<'_, Self>) -> Result<BlameArtifact, PlatformError> {
        cx.permit.check_readable(&self.path)?;
        let repo_id = cx.target().id.clone();
        let change = resolve(cx.tx, &repo_id, &self.revision)?;
        Ok(cx.service.engine().derive_blame(&change, &self.path)?)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FoundFile {
    pub path: RepoPath,
    pub blob: ObjectId,
    pub size: u64,
}

operation! {
    "file.find" Get "/v1/repos/{org}/{repo}/files" "Find files by their path at a revision"
    struct FindFiles {
        #[schemars(description = "Part of a path in any case, or a pattern such as 'src/**/*.rs'")]
        query: String,
        #[serde(default = "default_branch")]
        revision: String,
        #[serde(default)]
        limit: Option<u32>,
    }
    repo ReadRepo => Vec<FoundFile>
}

const PATTERN_SIGNS: [char; 9] = ['*', '?', '[', ']', '{', '}', '!', ',', '\\'];

impl Run for FindFiles {
    fn run(&self, cx: &mut Cx<'_, Self>) -> Result<Vec<FoundFile>, PlatformError> {
        let repo_id = cx.target().id.clone();
        let change = resolve(cx.tx, &repo_id, &self.revision)?;
        let limit = self.limit.unwrap_or(50).clamp(1, MOST_SEARCH_HITS) as usize;
        let permit = cx.permit;
        let lowered = self.query.to_ascii_lowercase();
        let pattern = if self.query.contains(PATTERN_SIGNS) {
            let glob = globset::GlobBuilder::new(&self.query)
                .literal_separator(true)
                .build()
                .map_err(|error| PlatformError::Validation(error.to_string()))?;
            Some(glob.compile_matcher())
        } else {
            None
        };
        let choices = self.query.contains(['[', '{', '\\']);
        let fragments: Vec<&str> = match &pattern {
            None => vec![&self.query],
            Some(_) if choices => Vec::new(),
            Some(_) => self.query.split(PATTERN_SIGNS).collect(),
        };
        let fits = |path: &RepoPath| {
            let named = match &pattern {
                Some(pattern) => pattern.is_match(path.as_str()),
                None => path.as_str().to_ascii_lowercase().contains(&lowered),
            };
            named && permit.can_read(path)
        };
        let enters = |directory: &RepoPath| permit.can_read(directory);
        let found =
            cx.service.engine().find_paths(&change, &fragments, limit, &fits, &enters)?;
        Ok(found
            .into_iter()
            .map(|(path, file)| FoundFile {
                path,
                blob: file.blob_id,
                size: file.size,
            })
            .collect())
    }
}

operation! {
    "code.search" Get "/v1/repos/{org}/{repo}/search" "Search file contents at a revision"
    struct SearchCode {
        query: String,
        #[serde(default = "default_branch")]
        revision: String,
        #[serde(default)]
        path: Option<RepoPath>,
        #[serde(default)]
        limit: Option<u32>,
    }
    repo ReadRepo => Vec<CodeSearchHit>
}

fn default_branch() -> String {
    "main".to_string()
}

impl Run for SearchCode {
    fn run(&self, cx: &mut Cx<'_, Self>) -> Result<Vec<CodeSearchHit>, PlatformError> {
        let repo_id = cx.target().id.clone();
        let change = resolve(cx.tx, &repo_id, &self.revision)?;
        let limit = self.limit.unwrap_or(50).clamp(1, MOST_SEARCH_HITS) as usize;
        let permit = cx.permit;
        Ok(cx.service.engine().search_code(
            &change,
            &self.query,
            &View {
                cones: self.path.as_slice(),
                hidden: permit.unreadable_paths(),
            },
            limit,
            &|path| permit.can_read(path),
        )?)
    }
}
