use crate::landing::{LandReport, StackLanding, Via};
use crate::objects::{add_to_pool, vouch_for_stack};
use crate::operation::{Cx, Operation, Run};
use crate::refs::resolve;
use crate::repos::{Repo, branch_ref, require_repo};
use crate::{PlatformError, PlatformService, operation};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use oaktree_auth::{Permissions, RepoRef, require_signature};
use oaktree_core::{Changeset, FileMode, FileMutation, RepoPath};
use oaktree_crypto::ObjectId;
use oaktree_derive::TreeStager;
use oaktree_merge::{
    MAX_STACK_CHANGESETS, MergeOutcome, PathConflict, RebaseStackOutcome, Signer, ThreeWayMerger,
    rebase_changeset_stack, touched_paths,
};
use oaktree_storage::Transaction;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum EditReport {
    Created {
        changes: Vec<ObjectId>,
        landing: Option<Box<LandReport>>,
    },
    Conflicted {
        conflicts: Vec<PathConflict>,
    },
    NothingToDo,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "do", rename_all = "snake_case", deny_unknown_fields)]
pub enum FileEdit {
    Write {
        path: RepoPath,
        content: String,
        #[serde(default)]
        #[schemars(description = "Set when the content is base64 instead of plain text")]
        base64: bool,
        #[serde(default)]
        executable: Option<bool>,
    },
    Replace {
        path: RepoPath,
        #[schemars(description = "Text that appears exactly once in the file")]
        old: String,
        new: String,
    },
    Move {
        from: RepoPath,
        to: RepoPath,
    },
    Copy {
        from: RepoPath,
        to: RepoPath,
    },
    Delete {
        path: RepoPath,
    },
}

struct NewChange<'a> {
    repo: &'a Repo,
    branch: &'a str,
    brings: Vec<Changeset>,
    parents: Vec<ObjectId>,
    message: String,
    mutations: BTreeMap<RepoPath, FileMutation>,
    land: bool,
}

pub enum Undone {
    Mutations(BTreeMap<RepoPath, FileMutation>),
    Nothing,
    Conflicts(Vec<PathConflict>),
}

pub fn undo(
    service: &PlatformService,
    tip: &ObjectId,
    target: &ObjectId,
    before: Option<&ObjectId>,
) -> Result<Undone, PlatformError> {
    Ok(match ThreeWayMerger::revert_back_to(service.engine(), tip, target, before)? {
        MergeOutcome::Conflicted { conflicts, .. } => Undone::Conflicts(conflicts),
        MergeOutcome::Clean {
            mutations_from_ours,
            ..
        } if mutations_from_ours.is_empty() => Undone::Nothing,
        MergeOutcome::Clean {
            mutations_from_ours,
            ..
        } => Undone::Mutations(mutations_from_ours),
    })
}

impl PlatformService {
    pub fn sign_change(
        &self,
        author: &str,
        parents: Vec<ObjectId>,
        message: String,
        mutations: BTreeMap<RepoPath, FileMutation>,
        now_ns: i64,
    ) -> Result<Changeset, PlatformError> {
        let mut changeset = Changeset {
            depth: self.engine().depth_above(&parents)?,
            parents: parents.into_iter().collect(),
            author: author.to_string(),
            author_key_id: [0; 16],
            timestamp_ns: now_ns,
            message,
            metadata: BTreeMap::new(),
            mutations,
            signature: None,
        };
        changeset.sign(&self.keys().current().signer);
        changeset.validate_hygiene()?;
        Ok(changeset)
    }

    pub fn keep_stack(
        &self,
        tx: &mut Transaction,
        repo_id: &str,
        stack: &[Changeset],
        now_ns: i64,
    ) -> Result<(), PlatformError> {
        let mut objects = Vec::new();
        for changeset in stack {
            objects.push(self.cas().put_changeset(changeset)?);
            let files = changeset.mutations.values().filter_map(FileMutation::file_entry);
            for (blob_id, _, _) in files {
                objects.push(blob_id);
                objects.extend(self.cas().blob_descriptor(&blob_id)?.chunk_ids());
            }
        }
        add_to_pool(tx, repo_id, &objects, now_ns)?;
        self.admit_stack(tx, repo_id, stack, now_ns)
    }
}

fn publish<O>(cx: &mut Cx<'_, O>, new: NewChange<'_>) -> Result<EditReport, PlatformError>
where
    O: Operation<Scope = RepoRef>,
{
    let (author, now_ns) = (cx.actor(), cx.now_ns);
    let changeset =
        cx.service.sign_change(author, new.parents, new.message, new.mutations, now_ns)?;
    let mut stack = new.brings;
    stack.push(changeset);
    admit_and_land(cx, new.repo, new.branch, stack, new.land)
}

fn admit_and_land<O>(
    cx: &mut Cx<'_, O>,
    repo: &Repo,
    branch: &str,
    stack: Vec<Changeset>,
    land: bool,
) -> Result<EditReport, PlatformError>
where
    O: Operation<Scope = RepoRef>,
{
    cx.permit.check_writable(&touched_paths(cx.service.engine(), &stack)?)?;
    for changeset in &stack {
        require_signature(changeset, repo.policy.signed_changes)?;
    }
    let changes: Vec<ObjectId> = stack.iter().map(Changeset::changeset_id).collect();
    if cx.dry_run {
        return Ok(EditReport::Created {
            changes,
            landing: None,
        });
    }
    cx.service.catalog().transact(|tx| -> Result<(), PlatformError> {
        cx.service.keep_stack(tx, &repo.id, &stack, cx.now_ns)?;
        if cx.permit.may(Permissions::LAND) {
            vouch_for_stack(tx, &repo.id, &stack)?;
        }
        let detail = serde_json::json!({ "changes": changes, "branch": branch });
        Ok(oaktree_auth::audit_permit(tx, cx.permit, O::SPEC.name, detail, cx.now_ns)?)
    })?;
    let landing = if land {
        let landing = StackLanding {
            org: cx.target().org.slug.clone(),
            repo: repo.name.clone(),
            target_ref: branch.to_string(),
            stack,
            submitted_by: cx.actor().to_string(),
            review: None,
            via: Via::Request,
            dry_run: false,
        };
        Some(Box::new(cx.service.land(cx.caller, &landing, cx.now_ns)?))
    } else {
        None
    };
    Ok(EditReport::Created { changes, landing })
}

struct Base {
    branch: String,
    tip: Option<ObjectId>,
}

fn find_base<O>(cx: &mut Cx<'_, O>, repo: &Repo, branch: Option<&String>) -> Result<Base, PlatformError>
where
    O: Operation<Scope = RepoRef>,
{
    let branch = branch_ref(branch.unwrap_or(&repo.default_branch))?;
    let tip = cx.tx.ref_target(&repo.id, &branch)?;
    Ok(Base { branch, tip })
}

impl Base {
    fn tip(&self) -> Result<ObjectId, PlatformError> {
        self.tip
            .ok_or_else(|| PlatformError::NotFound(format!("branch '{}'", self.branch)))
    }
}

operation! {
    "change.commit" Post "/v1/repos/{org}/{repo}/commits"
    "Make a change without a working copy; land it or put it in a review"
    struct CommitFiles {
        message: String,
        edits: Vec<FileEdit>,
        #[serde(default)]
        #[schemars(description = "The default branch if left out")]
        branch: Option<String>,
        #[serde(default)]
        #[schemars(description = "Build on this change instead of the branch's newest one")]
        base: Option<ObjectId>,
        #[serde(default)]
        #[schemars(description = "Land it right away")]
        land: bool,
    }
    repo WriteRepo => EditReport, ByItself
}

impl CommitFiles {
    fn mutations(
        &self,
        cx: &Cx<'_, Self>,
        tree: Option<&ObjectId>,
    ) -> Result<BTreeMap<RepoPath, FileMutation>, PlatformError> {
        let cas = cx.service.cas();
        let stager = TreeStager::new(cas);
        let mut mutations: BTreeMap<RepoPath, FileMutation> = BTreeMap::new();
        let current = |mutations: &BTreeMap<RepoPath, FileMutation>, path: &RepoPath| {
            cx.permit.check_readable(path)?;
            let held = match mutations.get(path) {
                Some(mutation) => mutation.file_entry(),
                None => stager
                    .file_at(tree, path)?
                    .map(|file| (file.blob_id, file.mode, file.size)),
            };
            held.ok_or_else(|| PlatformError::NotFound(format!("file '{path}'")))
        };
        let upsert = |bytes: &[u8], mode: FileMode| -> Result<FileMutation, PlatformError> {
            Ok(FileMutation::Upsert {
                blob_id: cas.put_blob_bytes(bytes)?,
                mode,
                size: bytes.len() as u64,
            })
        };
        for edit in &self.edits {
            match edit {
                FileEdit::Write {
                    path,
                    content,
                    base64,
                    executable,
                } => {
                    let bytes = if *base64 {
                        STANDARD.decode(content).map_err(|e| {
                            PlatformError::Validation(format!("'{path}' is not base64: {e}"))
                        })?
                    } else {
                        content.clone().into_bytes()
                    };
                    let mode = match executable {
                        Some(true) => FileMode::Executable,
                        Some(false) => FileMode::Regular,
                        None => stager
                            .file_at(tree, path)?
                            .map(|file| file.mode)
                            .filter(|mode| *mode != FileMode::Symlink)
                            .unwrap_or(FileMode::Regular),
                    };
                    mutations.insert(path.clone(), upsert(&bytes, mode)?);
                }
                FileEdit::Replace { path, old, new } => {
                    let (blob_id, mode, _) = current(&mutations, path)?;
                    let text = String::from_utf8(cas.get_blob_bytes(&blob_id)?)
                        .map_err(|_| PlatformError::Validation(format!("'{path}' is not text")))?;
                    let count = text.matches(old.as_str()).count();
                    if old.is_empty() || count != 1 {
                        return Err(PlatformError::Conflict(format!(
                            "the text to replace appears {count} times in '{path}', not once"
                        )));
                    }
                    let text = text.replacen(old.as_str(), new, 1);
                    mutations.insert(path.clone(), upsert(text.as_bytes(), mode)?);
                }
                FileEdit::Move { from, to } | FileEdit::Copy { from, to } => {
                    let (blob_id, mode, size) = current(&mutations, from)?;
                    if current(&mutations, to).is_ok() {
                        return Err(PlatformError::Conflict(format!(
                            "'{to}' already exists; delete it first"
                        )));
                    }
                    mutations.insert(
                        to.clone(),
                        FileMutation::Copy {
                            source: from.clone(),
                            blob_id,
                            mode,
                            size,
                        },
                    );
                    if matches!(edit, FileEdit::Move { .. }) {
                        mutations.insert(from.clone(), FileMutation::Delete);
                    }
                }
                FileEdit::Delete { path } => {
                    current(&mutations, path)?;
                    mutations.insert(path.clone(), FileMutation::Delete);
                }
            }
        }
        let mut wanted = BTreeMap::new();
        for (path, mutation) in mutations {
            let before = stager.file_at(tree, &path)?.map(|f| (f.blob_id, f.mode, f.size));
            if before != mutation.file_entry() {
                wanted.insert(path, mutation);
            }
        }
        Ok(wanted)
    }
}

impl Run for CommitFiles {
    fn run(&self, cx: &mut Cx<'_, Self>) -> Result<EditReport, PlatformError> {
        let repo = require_repo(cx.tx, &cx.permit.target().id)?;
        let base = find_base(cx, &repo, self.branch.as_ref())?;
        let parent = match self.base {
            Some(id) => Some(resolve(cx.tx, &repo.id, &id.to_hex())?),
            None => base.tip,
        };
        let tree = match &parent {
            Some(parent) => Some(cx.service.engine().derive_tree_manifest(parent)?),
            None => None,
        };
        let mutations = self.mutations(cx, tree.as_ref())?;
        if mutations.is_empty() {
            return Ok(EditReport::NothingToDo);
        }
        let new = NewChange {
            repo: &repo,
            branch: &base.branch,
            brings: Vec::new(),
            parents: parent.into_iter().collect(),
            message: self.message.clone(),
            mutations,
            land: self.land,
        };
        publish(cx, new)
    }
}

fn publish_merge<O>(
    cx: &mut Cx<'_, O>,
    outcome: MergeOutcome,
    new: NewChange<'_>,
) -> Result<EditReport, PlatformError>
where
    O: Operation<Scope = RepoRef>,
{
    match outcome {
        MergeOutcome::Conflicted { conflicts, .. } => Ok(EditReport::Conflicted {
            conflicts: conflicts
                .into_iter()
                .filter(|conflict| cx.permit.can_read(conflict.path()))
                .collect(),
        }),
        MergeOutcome::Clean {
            mutations_from_ours,
            ..
        } if mutations_from_ours.is_empty() && new.parents.len() == 1 => {
            Ok(EditReport::NothingToDo)
        }
        MergeOutcome::Clean {
            mutations_from_ours,
            ..
        } => publish(
            cx,
            NewChange {
                mutations: mutations_from_ours,
                ..new
            },
        ),
    }
}

operation! {
    "change.revert" Post "/v1/repos/{org}/{repo}/reverts"
    "Undo an earlier change on a branch with a new change"
    struct RevertChange {
        change: String,
        #[serde(default)]
        branch: Option<String>,
        #[serde(default)]
        message: Option<String>,
        #[serde(default)]
        land: bool,
    }
    repo WriteRepo => EditReport, ByItself
}

impl Run for RevertChange {
    fn run(&self, cx: &mut Cx<'_, Self>) -> Result<EditReport, PlatformError> {
        let repo = require_repo(cx.tx, &cx.permit.target().id)?;
        let base = find_base(cx, &repo, self.branch.as_ref())?;
        let tip = base.tip()?;
        let bad = resolve(cx.tx, &repo.id, &self.change)?;
        if !cx.service.engine().is_ancestor(&bad, &tip)? {
            return Err(PlatformError::Conflict(format!(
                "{} is not on '{}'",
                bad.short_hex(),
                base.branch
            )));
        }
        let subject = cx.service.cas().get_changeset(&bad)?.message;
        let subject = subject.lines().next().unwrap_or_default().to_string();
        let outcome = ThreeWayMerger::revert_changeset(cx.service.engine(), &tip, &bad)?;
        let new = NewChange {
            repo: &repo,
            branch: &base.branch,
            brings: Vec::new(),
            parents: vec![tip],
            message: self
                .message
                .clone()
                .unwrap_or_else(|| format!("revert: {subject}\n\nThis undoes {bad}.")),
            mutations: BTreeMap::new(),
            land: self.land,
        };
        publish_merge(cx, outcome, new)
    }
}

operation! {
    "change.pick" Post "/v1/repos/{org}/{repo}/picks"
    "Apply an existing change to another branch"
    struct PickChange {
        change: String,
        branch: String,
        #[serde(default)]
        land: bool,
    }
    repo WriteRepo => EditReport, ByItself
}

impl Run for PickChange {
    fn run(&self, cx: &mut Cx<'_, Self>) -> Result<EditReport, PlatformError> {
        let repo = require_repo(cx.tx, &cx.permit.target().id)?;
        let base = find_base(cx, &repo, Some(&self.branch))?;
        let tip = base.tip()?;
        let picked = resolve(cx.tx, &repo.id, &self.change)?;
        let changeset = cx.service.cas().get_changeset(&picked)?;
        let before = match changeset.parents.first() {
            Some(parent) => Some(cx.service.engine().derive_tree_manifest(parent)?),
            None => None,
        };
        let theirs = cx.service.engine().derive_tree_manifest(&picked)?;
        let ours = cx.service.engine().derive_tree_manifest(&tip)?;
        let mut stager = TreeStager::new(cx.service.cas());
        let outcome =
            ThreeWayMerger::merge_trees(&mut stager, before.as_ref(), &ours, &theirs, None)?;
        cx.service.cas().put_batch(&stager.take_pending())?;
        let new = NewChange {
            repo: &repo,
            branch: &base.branch,
            brings: Vec::new(),
            parents: vec![tip],
            message: format!("{}\n\nPicked from {picked}.", changeset.message.trim_end()),
            mutations: BTreeMap::new(),
            land: self.land,
        };
        publish_merge(cx, outcome, new)
    }
}

operation! {
    "change.merge" Post "/v1/repos/{org}/{repo}/merges" "Merge one branch or change into a branch"
    struct MergeChange {
        from: String,
        into: String,
        #[serde(default)]
        message: Option<String>,
        #[serde(default)]
        land: bool,
    }
    repo WriteRepo => EditReport, ByItself
}

impl Run for MergeChange {
    fn run(&self, cx: &mut Cx<'_, Self>) -> Result<EditReport, PlatformError> {
        let repo = require_repo(cx.tx, &cx.permit.target().id)?;
        let base = find_base(cx, &repo, Some(&self.into))?;
        let tip = base.tip()?;
        let from = resolve(cx.tx, &repo.id, &self.from)?;
        if cx.service.engine().is_ancestor(&from, &tip)? {
            return Ok(EditReport::NothingToDo);
        }
        let ahead = cx.service.engine().ahead_of(&from, &[tip])?;
        if ahead.len() >= MAX_STACK_CHANGESETS {
            return Err(PlatformError::Validation(format!(
                "'{}' is {} changes ahead of '{}', and at most {} can be merged at once; merge \
                 an older change of it first",
                self.from,
                ahead.len(),
                self.into,
                MAX_STACK_CHANGESETS - 1
            )));
        }
        let brings = ahead
            .iter()
            .map(|id| cx.service.cas().get_changeset(id))
            .collect::<Result<Vec<_>, _>>()?;
        let outcome = ThreeWayMerger::merge_changesets(cx.service.engine(), &tip, &from)?;
        let new = NewChange {
            repo: &repo,
            branch: &base.branch,
            brings,
            parents: vec![tip, from],
            message: self
                .message
                .clone()
                .unwrap_or_else(|| format!("merge {} into {}", self.from, self.into)),
            mutations: BTreeMap::new(),
            land: self.land,
        };
        publish_merge(cx, outcome, new)
    }
}

operation! {
    "change.rebase" Post "/v1/repos/{org}/{repo}/rebases"
    "Rebuild uploaded changes on top of a branch, keeping their authors"
    struct RebaseChanges {
        #[schemars(description = "Change ids, oldest first")]
        changes: Vec<ObjectId>,
        #[serde(default)]
        onto: Option<String>,
    }
    repo WriteRepo => EditReport, ByItself
}

impl Run for RebaseChanges {
    fn run(&self, cx: &mut Cx<'_, Self>) -> Result<EditReport, PlatformError> {
        let repo = require_repo(cx.tx, &cx.permit.target().id)?;
        let base = find_base(cx, &repo, self.onto.as_ref())?;
        let stack = cx.service.load_stack(cx.tx, &repo.id, &self.changes)?;
        cx.service.check_contents(cx.tx, cx.permit, &stack)?;
        for changeset in &stack {
            cx.service.auth().verify_authorship(
                cx.tx,
                cx.permit.actor(),
                changeset,
                repo.policy.signed_changes,
                cx.now_ns,
            )?;
        }
        let keys = cx.service.keys().current();
        let outcome = rebase_changeset_stack(
            cx.service.engine(),
            &self.changes,
            &base.tip()?,
            Some(Signer {
                key: &keys.signer,
                author: None,
            }),
            cx.now_ns,
        )?;
        match outcome {
            RebaseStackOutcome::HaltedOnConflict { conflicts, .. } => Ok(EditReport::Conflicted {
                conflicts: conflicts
                    .into_iter()
                    .filter(|conflict| cx.permit.can_read(conflict.path()))
                    .collect(),
            }),
            RebaseStackOutcome::Rebased { mapping, .. } => {
                let mut rebased: Vec<ObjectId> = mapping.into_iter().map(|(_, new)| new).collect();
                rebased.dedup();
                rebased.retain(|id| Some(*id) != base.tip);
                if rebased.is_empty() {
                    return Ok(EditReport::NothingToDo);
                }
                let stack = rebased
                    .iter()
                    .map(|id| cx.service.cas().get_changeset(id))
                    .collect::<Result<Vec<_>, _>>()?;
                admit_and_land(cx, &repo, &base.branch, stack, false)
            }
        }
    }
}
