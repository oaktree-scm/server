use crate::breakages::allow_repairs;
use crate::archive::REPO_SPACES;
use crate::directory::{
    claim_repo_name, find_org, forward_repo_name, load_repo_grant, release_repo_name, validate_slug,
};
use crate::objects::share_pool;
use crate::operation::{Changes, Cx, Page, Run, list_page};
use crate::orgs::{Role, require_org};
use crate::pipeline_spec::{check_patterns, matches_any};
use crate::{PlatformError, PlatformService, operation};
use oaktree_auth::{
    AdminOrg, OrgName, OrgRef, Permissions, ReadOrg, ReadRepo, RepoName, RepoRef, Ttl, active_account,
    random_id,
};
use oaktree_core::{RepoPath, validate_clean_text, validate_ref_name};
use oaktree_merge::LandingPolicy;
use oaktree_storage::{RefCasRequest, Transaction};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::BTreeMap;

pub const REPOS: &str = "sys.repos";
const ORG_REPOS: &str = "sys.org_repos";
const FORKS: &str = "sys.forks";
const DELETED: &str = "sys.deleted_repos";
const RESTORE_WINDOW: Ttl = Ttl::days(30);
const LONGEST_TEXT: usize = 4096;
const MOST_TOGETHER: usize = 256;

#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum Visibility {
    Public,
    Internal,
    #[default]
    Private,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct PathRule {
    pub path: RepoPath,
    #[serde(default)]
    #[schemars(description = "Only these accounts, 'team:<name>' and 'pipelines' may read here")]
    pub readers: Option<Vec<String>>,
    #[serde(default)]
    #[schemars(description = "Only these accounts and 'team:<name>' may change files here")]
    pub writers: Option<Vec<String>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct PathApproval {
    pub path: RepoPath,
    #[schemars(description = "Accounts and 'team:<name>' whose approval counts")]
    pub approvers: Vec<String>,
    pub needed: usize,
    #[serde(default)]
    pub person_required: bool,
    #[serde(default)]
    #[schemars(description = "Skip this rule when only comments or blank lines change")]
    pub skip_comment_only: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields, default)]
pub struct RepoPolicy {
    #[schemars(description = "Branches that only change by landing; the default branch always is")]
    pub protected_branches: Vec<String>,
    #[schemars(description = "Pipelines that must pass")]
    pub required_checks: Vec<String>,
    #[schemars(description = "Wait for the checks before landing, instead of testing after")]
    pub checks_before_landing: bool,
    #[schemars(description = "Test reviews together, in order, before they reach a protected branch")]
    pub merge_queue: bool,
    #[schemars(description = "How many reviews the merge queue tests at once")]
    pub queue_batch: usize,
    #[schemars(
        description = "Find and undo the landing that broke a protected branch, in your name"
    )]
    pub revert_broken: bool,
    #[schemars(description = "How many people have to approve a change")]
    pub approvals_needed: usize,
    #[schemars(description = "Every comment has to be resolved before landing")]
    pub resolve_comments_first: bool,
    #[schemars(description = "Someone else has to approve, not an agent of the author")]
    pub independent_reviewer: bool,
    #[schemars(description = "Only take changes that are signed")]
    pub signed_changes: bool,
    #[schemars(description = "Only take approvals that are signed")]
    pub signed_approvals: bool,
    #[schemars(description = "Keep both sides when two changes add lines at the same place")]
    pub automerge_additions: bool,
    #[schemars(description = "Critical paths: never merged automatically, need a person's approval")]
    pub fenced_paths: Vec<RepoPath>,
    #[schemars(description = "Who has to approve changes under a path")]
    pub path_approvals: Vec<PathApproval>,
    #[schemars(description = "Run pipelines on outside changes without a member approving first")]
    pub run_outside_changes: bool,
    #[schemars(description = "Paths that may hold made-up keys, such as test data")]
    pub example_secrets: Vec<RepoPath>,
}

impl Default for RepoPolicy {
    fn default() -> Self {
        Self {
            protected_branches: Vec::new(),
            required_checks: Vec::new(),
            checks_before_landing: false,
            merge_queue: false,
            queue_batch: 16,
            revert_broken: false,
            approvals_needed: 0,
            resolve_comments_first: true,
            independent_reviewer: false,
            signed_changes: true,
            signed_approvals: false,
            automerge_additions: false,
            fenced_paths: Vec::new(),
            path_approvals: Vec::new(),
            run_outside_changes: false,
            example_secrets: Vec::new(),
        }
    }
}

impl RepoPolicy {
    pub fn landing_policy(&self) -> LandingPolicy {
        LandingPolicy {
            allow_additive_block_automerge: self.automerge_additions,
            fenced_prefixes: self.fenced_paths.clone(),
            sign_every_copy: self.signed_changes,
            ..LandingPolicy::default()
        }
    }

    fn check(&self) -> Result<(), PlatformError> {
        check_patterns(&self.protected_branches)?;
        if !(1..=MOST_TOGETHER).contains(&self.queue_batch) {
            return Err(PlatformError::Validation(format!(
                "queue_batch must be from 1 to {MOST_TOGETHER}"
            )));
        }
        match self.path_approvals.iter().find(|rule| rule.needed == 0) {
            Some(rule) => Err(PlatformError::Validation(format!(
                "the approval rule for '{}' needs at least one approval",
                rule.path
            ))),
            None => Ok(()),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ForkPoint {
    pub repo_id: String,
    pub revision: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct Repo {
    pub id: String,
    pub org_id: String,
    pub name: String,
    pub description: String,
    pub visibility: Visibility,
    pub default_branch: String,
    pub created_by: String,
    pub created_at_ns: i64,
    pub archived: bool,
    pub deleted_at_ns: Option<i64>,
    pub fork: Option<ForkPoint>,
    pub collaborators: BTreeMap<String, Role>,
    pub path_rules: Vec<PathRule>,
    pub policy: RepoPolicy,
}

impl Repo {
    pub fn is_protected(&self, ref_name: &str) -> bool {
        ref_name.strip_prefix("heads/").is_some_and(|branch| {
            let patterns = &self.policy.protected_branches;
            branch == self.default_branch
                || (!patterns.is_empty() && matches_any(patterns, ref_name))
        })
    }

    pub fn has_hidden_paths(&self) -> bool {
        self.path_rules.iter().any(|rule| rule.readers.is_some())
    }
}

pub fn load_repo(tx: &mut Transaction, id: &str) -> Result<Option<Repo>, PlatformError> {
    Ok(tx.get_known(REPOS, id)?)
}

pub fn require_repo(tx: &mut Transaction, id: &str) -> Result<Repo, PlatformError> {
    load_repo(tx, id)?.ok_or_else(|| PlatformError::NotFound("that repository".to_string()))
}

fn deleted_place(at_ns: i64, id: &str) -> String {
    format!("{at_ns:020}/{id}")
}

pub fn repos_of(
    tx: &mut Transaction,
    org_id: &str,
    limit: usize,
) -> Result<Vec<(String, String)>, PlatformError> {
    let prefix = format!("{org_id}/");
    let held: Vec<(String, String)> = tx.list(ORG_REPOS, &prefix, None, limit)?;
    Ok(held.into_iter().map(|(key, name)| (key[prefix.len()..].to_string(), name)).collect())
}

pub fn live_repos(
    tx: &mut Transaction,
    org_id: &str,
    limit: usize,
) -> Result<Vec<String>, PlatformError> {
    let mut live = Vec::new();
    for (id, name) in repos_of(tx, org_id, usize::MAX)? {
        if live.len() < limit && require_repo(tx, &id)?.deleted_at_ns.is_none() {
            live.push(name);
        }
    }
    Ok(live)
}

pub fn adopt_repo(tx: &mut Transaction, repo: &Repo) -> Result<(), PlatformError> {
    claim_repo_name(tx, &repo.org_id, &repo.name, &repo.id)?;
    save_repo(tx, repo)
}

impl PlatformService {
    pub fn purge_deleted_repos(&self, now_ns: i64) -> Result<usize, PlatformError> {
        let mut purged = 0;
        let mut after: Option<String> = None;
        loop {
            let page: Vec<(String, String)> =
                self.catalog().look(|tx| tx.list(DELETED, "", after.as_deref(), 100))?;
            for (place, id) in &page {
                let deleted_at = place.split_once('/').and_then(|(at, _)| at.parse().ok());
                if RESTORE_WINDOW.after(deleted_at.unwrap_or(0)) >= now_ns {
                    return Ok(purged);
                }
                purged += usize::from(self.purge_repo(place, id)?);
            }
            match page.last() {
                Some((place, _)) if page.len() == 100 => after = Some(place.clone()),
                _ => return Ok(purged),
            }
        }
    }

    fn purge_repo(&self, place: &str, id: &str) -> Result<bool, PlatformError> {
        let children = format!("{id}/");
        if !self.catalog().look(|tx| tx.list::<()>(FORKS, &children, None, 1))?.is_empty() {
            return Ok(false);
        }
        self.erase_records(REPO_SPACES, id)?;
        self.catalog().transact(|tx| -> Result<(), PlatformError> {
            if let Some(repo) = load_repo(tx, id)? {
                tx.delete(ORG_REPOS, &format!("{}/{id}", repo.org_id))?;
                tx.delete(REPOS, id)?;
                if let Some(fork) = &repo.fork {
                    tx.delete(FORKS, &format!("{}/{id}", fork.repo_id))?;
                }
            }
            Ok(tx.delete(DELETED, place)?)
        })?;
        Ok(true)
    }
}

fn save_repo(tx: &mut Transaction, repo: &Repo) -> Result<(), PlatformError> {
    tx.put(ORG_REPOS, &format!("{}/{}", repo.org_id, repo.id), &repo.name)?;
    Ok(tx.put(REPOS, &repo.id, repo)?)
}

pub fn branch_ref(branch: &str) -> Result<String, PlatformError> {
    let name = branch.strip_prefix("heads/").unwrap_or(branch);
    let full = format!("heads/{name}");
    validate_ref_name(&full)?;
    Ok(full)
}

fn check_text(text: &str) -> Result<(), PlatformError> {
    validate_clean_text(text, LONGEST_TEXT)?;
    Ok(())
}

struct Founding<'a> {
    org_id: &'a str,
    name: &'a str,
    description: String,
    visibility: Visibility,
    default_branch: String,
    fork: Option<ForkPoint>,
    signed_changes: bool,
    creator: &'a str,
    now_ns: i64,
}

fn found_repo(tx: &mut Transaction, new: Founding<'_>) -> Result<Repo, PlatformError> {
    check_text(&new.description)?;
    branch_ref(&new.default_branch)?;
    let repo = Repo {
        id: format!("r_{}", random_id()?),
        org_id: new.org_id.to_string(),
        name: new.name.to_string(),
        description: new.description,
        visibility: new.visibility,
        default_branch: new.default_branch,
        created_by: new.creator.to_string(),
        created_at_ns: new.now_ns,
        archived: false,
        deleted_at_ns: None,
        fork: new.fork,
        collaborators: BTreeMap::new(),
        path_rules: Vec::new(),
        policy: RepoPolicy {
            signed_changes: new.signed_changes,
            ..RepoPolicy::default()
        },
    };
    claim_repo_name(tx, new.org_id, new.name, &repo.id)?;
    save_repo(tx, &repo)?;
    Ok(repo)
}

fn main_branch() -> String {
    "main".to_string()
}

operation! {
    "repo.create" Post "/v1/orgs/{org}/repos" "Create a repository"
    struct CreateRepo {
        name: String,
        #[serde(default)]
        description: String,
        #[serde(default)]
        visibility: Visibility,
        #[serde(default = "main_branch")]
        default_branch: String,
    }
    org AdminRepo => Repo
}

impl Run for CreateRepo {
    fn run(&self, cx: &mut Cx<'_, Self>) -> Result<Repo, PlatformError> {
        let org_id = cx.target().id.clone();
        cx.service.check_room_for_repo(&require_org(cx.tx, &org_id)?)?;
        let creator = cx.actor().to_string();
        let repo = found_repo(
            cx.tx,
            Founding {
                org_id: &org_id,
                name: &self.name,
                description: self.description.clone(),
                visibility: self.visibility,
                default_branch: self.default_branch.clone(),
                fork: None,
                signed_changes: true,
                creator: &creator,
                now_ns: cx.now_ns,
            },
        )?;
        cx.emit("repo.created", json!({ "repo": repo.name, "repo_id": repo.id }))?;
        Ok(repo)
    }
}

operation! {
    "repo.list" Get "/v1/orgs/{org}/repos" "List an organization's repositories that you can read"
    struct ListRepos {
        org: String,
        #[serde(default)]
        after: Option<String>,
        #[serde(default)]
        limit: Option<u32>,
        #[serde(default)]
        #[schemars(description = "Show deleted repositories that can still be restored")]
        deleted: bool,
    }
    TokenScope UseToken => Page<Repo>
}

impl Run for ListRepos {
    fn run(&self, cx: &mut Cx<'_, Self>) -> Result<Page<Repo>, PlatformError> {
        let org = find_org(cx.tx, OrgName(&self.org))?;
        let prefix = format!("{}/", org.id);
        let size = Page::<Repo>::size(self.limit);
        let needed = if self.deleted {
            Permissions::ADMIN_REPO
        } else {
            Permissions::READ_REPO
        };
        let token = cx.permit.token().clone();
        let mut found = Vec::new();
        let mut after = self.after.as_ref().map(|key| format!("{prefix}{key}"));
        loop {
            let batch: Vec<(String, String)> =
                cx.tx.list(ORG_REPOS, &prefix, after.as_deref(), size + 1)?;
            let last = batch.len() <= size;
            after = batch.last().map(|(key, _)| key.clone());
            for (key, _) in batch {
                let id = key[prefix.len()..].to_string();
                let mut repo = require_repo(cx.tx, &id)?;
                if repo.deleted_at_ns.is_some() != self.deleted {
                    continue;
                }
                let grant = load_repo_grant(cx.tx, &token, &repo)?;
                if !grant.contains(Permissions::READ_ORG) {
                    repo.collaborators.clear();
                }
                if grant.contains(needed) {
                    found.push((id, repo));
                }
            }
            if last || found.len() > size {
                break;
            }
        }
        if found.is_empty() {
            cx.permit_for::<ReadOrg, OrgRef>(OrgName(&self.org))?;
        }
        Ok(Page::from_keyed(found, size))
    }
}

operation! {
    "repo.get" Get "/v1/repos/{org}/{repo}" "Show a repository and its rules"
    struct GetRepo {}
    repo ReadRepo => Repo
}

impl Run for GetRepo {
    fn run(&self, cx: &mut Cx<'_, Self>) -> Result<Repo, PlatformError> {
        let id = cx.target().id.clone();
        let mut repo = require_repo(cx.tx, &id)?;
        if !cx.permit.may(Permissions::READ_ORG) {
            repo.collaborators.clear();
        }
        Ok(repo)
    }
}

operation! {
    "repo.update" Patch "/v1/repos/{org}/{repo}"
    "Rename or archive a repository, or change its description, visibility or default branch"
    struct UpdateRepo {
        #[serde(default)]
        #[schemars(description = "New name; the old one keeps forwarding here")]
        rename: Option<String>,
        #[serde(default)]
        description: Option<String>,
        #[serde(default)]
        visibility: Option<Visibility>,
        #[serde(default)]
        default_branch: Option<String>,
        #[serde(default)]
        archived: Option<bool>,
    }
    repo AdminRepo => Repo
}

impl Run for UpdateRepo {
    fn run(&self, cx: &mut Cx<'_, Self>) -> Result<Repo, PlatformError> {
        let id = cx.target().id.clone();
        let mut repo = require_repo(cx.tx, &id)?;
        if let Some(name) = self.rename.as_ref().filter(|name| **name != repo.name) {
            claim_repo_name(cx.tx, &repo.org_id, name, &repo.id)?;
            forward_repo_name(cx.tx, &repo.org_id, &repo.name, &repo.id)?;
            repo.name.clone_from(name);
        }
        if let Some(description) = &self.description {
            check_text(description)?;
            repo.description.clone_from(description);
        }
        if let Some(branch) = &self.default_branch {
            let full = branch_ref(branch)?;
            if cx.tx.ref_target(&repo.id, &full)?.is_none() {
                return Err(PlatformError::NotFound(format!("branch {branch}")));
            }
            repo.default_branch = full["heads/".len()..].to_string();
        }
        if let Some(visibility) = self.visibility {
            if visibility != repo.visibility && !cx.permit.is_person() {
                return Err(PlatformError::Blocked(
                    "a person has to change who can see a repository".to_string(),
                ));
            }
            repo.visibility = visibility;
        }
        let was_archived = repo.archived;
        repo.archived = self.archived.unwrap_or(was_archived);
        save_repo(cx.tx, &repo)?;
        match (was_archived, repo.archived) {
            (false, true) => cx.service.scheduler(cx.tx).set_aside(&repo)?,
            (true, false) => cx.service.scheduler(cx.tx).take_up(&repo, cx.now_ns)?,
            _ => {}
        }
        cx.emit("repo.updated", json!({ "repo": repo.name }))?;
        Ok(repo)
    }
}

operation! {
    "repo.set_policy" Patch "/v1/repos/{org}/{repo}/policy"
    "Change the rules for landing: approvals, required checks, protected branches, merge queue"
    struct SetPolicy { policy: Changes<RepoPolicy> }
    repo AdminRepo => Repo
}

impl Run for SetPolicy {
    fn run(&self, cx: &mut Cx<'_, Self>) -> Result<Repo, PlatformError> {
        let id = cx.target().id.clone();
        let mut repo = require_repo(cx.tx, &id)?;
        repo.policy = self.policy.apply(&repo.policy)?;
        repo.policy.check()?;
        save_repo(cx.tx, &repo)?;
        allow_repairs(cx.tx, cx.caller, &repo, cx.now_ns)?;
        cx.emit("repo.policy_changed", json!({ "policy": repo.policy }))?;
        Ok(repo)
    }
}

operation! {
    "repo.set_path_rules" Put "/v1/repos/{org}/{repo}/path-rules"
    "Limit who can read or change parts of a repository"
    struct SetPathRules { rules: Vec<PathRule> }
    repo AdminRepo => Repo
}

impl Run for SetPathRules {
    fn run(&self, cx: &mut Cx<'_, Self>) -> Result<Repo, PlatformError> {
        let id = cx.target().id.clone();
        let mut repo = require_repo(cx.tx, &id)?;
        let unreadable = |rule: &&PathRule| rule.readers.as_ref().is_some_and(Vec::is_empty);
        if let Some(rule) = self.rules.iter().find(unreadable) {
            return Err(PlatformError::Validation(format!(
                "nobody could read '{}'; name at least one reader",
                rule.path
            )));
        }
        repo.path_rules.clone_from(&self.rules);
        save_repo(cx.tx, &repo)?;
        cx.emit("repo.path_rules_changed", json!({ "rules": repo.path_rules.len() }))?;
        Ok(repo)
    }
}

pub fn add_collaborator(
    tx: &mut Transaction,
    repo_id: &str,
    account: &str,
    role: Role,
) -> Result<(), PlatformError> {
    let mut repo = require_repo(tx, repo_id)?;
    repo.collaborators.insert(account.to_string(), role);
    save_repo(tx, &repo)
}

operation! {
    "collaborator.set" Put "/v1/repos/{org}/{repo}/collaborators/{account}"
    "Give an account a role on one repository, or remove it by leaving out the role"
    struct SetCollaborator {
        account: String,
        #[serde(default)]
        role: Option<Role>,
    }
    repo AdminRepo => Repo
}

impl Run for SetCollaborator {
    fn run(&self, cx: &mut Cx<'_, Self>) -> Result<Repo, PlatformError> {
        let id = cx.target().id.clone();
        let mut repo = require_repo(cx.tx, &id)?;
        match self.role {
            Some(Role::Owner | Role::Member) => {
                return Err(PlatformError::Validation(
                    "collaborators can have 'read', 'triage', 'write' or 'maintainer'".to_string(),
                ));
            }
            Some(role) => {
                active_account(cx.tx, &self.account)?;
                repo.collaborators.insert(self.account.clone(), role);
            }
            None => {
                if repo.collaborators.remove(&self.account).is_none() {
                    let who = &self.account;
                    return Err(PlatformError::NotFound(format!("collaborator {who}")));
                }
            }
        }
        save_repo(cx.tx, &repo)?;
        cx.emit("collaborator.changed", json!({ "account": self.account, "role": self.role }))?;
        Ok(repo)
    }
}

operation! {
    "repo.transfer" Post "/v1/repos/{org}/{repo}/transfer"
    "Move a repository to another organization you administer"
    struct TransferRepo { to_org: String }
    repo AdminRepo => Repo
}

impl Run for TransferRepo {
    fn run(&self, cx: &mut Cx<'_, Self>) -> Result<Repo, PlatformError> {
        cx.permit_for::<AdminOrg, OrgRef>(OrgName(&self.org))?;
        let to = cx.permit_for::<AdminOrg, OrgRef>(OrgName(&self.to_org))?;
        let id = cx.target().id.clone();
        let mut repo = require_repo(cx.tx, &id)?;
        let limits = repo.path_rules.iter().flat_map(|rule| {
            let names = [&rule.readers, &rule.writers].into_iter().flatten().flatten();
            names.map(|name| (&rule.path, name))
        });
        let approvals = repo.policy.path_approvals.iter();
        let approvals =
            approvals.flat_map(|rule| rule.approvers.iter().map(|name| (&rule.path, name)));
        if let Some((path, _)) = limits.chain(approvals).find(|(_, name)| name.starts_with("team:")) {
            return Err(PlatformError::Conflict(format!(
                "the rule for '{path}' names a team that the new organization doesn't have; \
                 change it first"
            )));
        }
        cx.service.check_room_for_repo(&require_org(cx.tx, &to.target().id)?)?;
        claim_repo_name(cx.tx, &to.target().id, &repo.name, &repo.id)?;
        forward_repo_name(cx.tx, &repo.org_id, &repo.name, &repo.id)?;
        cx.tx.delete(ORG_REPOS, &format!("{}/{}", repo.org_id, repo.id))?;
        cx.service.scheduler(cx.tx).set_aside(&repo)?;
        repo.org_id.clone_from(&to.target().id);
        save_repo(cx.tx, &repo)?;
        cx.service.scheduler(cx.tx).take_up(&repo, cx.now_ns)?;
        cx.emit("repo.transferred", json!({ "to": to.target().slug }))?;
        Ok(repo)
    }
}

operation! {
    "repo.delete" Delete "/v1/repos/{org}/{repo}"
    "Delete a repository; it can be restored for 30 days"
    struct DeleteRepo {}
    repo AdminRepo => Repo
}

impl Run for DeleteRepo {
    fn run(&self, cx: &mut Cx<'_, Self>) -> Result<Repo, PlatformError> {
        if !cx.permit.is_person() {
            return Err(PlatformError::Blocked(
                "a person has to delete a repository".to_string(),
            ));
        }
        let id = cx.target().id.clone();
        let mut repo = require_repo(cx.tx, &id)?;
        cx.service.scheduler(cx.tx).set_aside(&repo)?;
        repo.deleted_at_ns = Some(cx.now_ns);
        release_repo_name(cx.tx, &repo.org_id, &repo.name)?;
        save_repo(cx.tx, &repo)?;
        cx.tx.put(DELETED, &deleted_place(cx.now_ns, &repo.id), &repo.id)?;
        cx.emit("repo.deleted", json!({ "repo": repo.name }))?;
        Ok(repo)
    }
}

operation! {
    "repo.restore" Post "/v1/orgs/{org}/deleted-repos/{repo_id}"
    "Restore a deleted repository"
    struct RestoreRepo {
        repo_id: String,
        #[serde(default)]
        #[schemars(description = "Restore under another name")]
        name: Option<String>,
    }
    org AdminRepo => Repo
}

impl Run for RestoreRepo {
    fn run(&self, cx: &mut Cx<'_, Self>) -> Result<Repo, PlatformError> {
        let org_id = cx.target().id.clone();
        let mut repo = load_repo(cx.tx, &self.repo_id)?
            .filter(|repo| repo.org_id == org_id)
            .filter(|repo| {
                repo.deleted_at_ns
                    .is_some_and(|at| cx.now_ns <= RESTORE_WINDOW.after(at))
            })
            .ok_or_else(|| PlatformError::NotFound(format!("deleted repository {}", self.repo_id)))?;
        if let Some(name) = &self.name {
            repo.name.clone_from(name);
        }
        claim_repo_name(cx.tx, &org_id, &repo.name, &repo.id)?;
        if let Some(at) = repo.deleted_at_ns {
            cx.tx.delete(DELETED, &deleted_place(at, &repo.id))?;
        }
        repo.deleted_at_ns = None;
        save_repo(cx.tx, &repo)?;
        if !repo.archived {
            cx.service.scheduler(cx.tx).take_up(&repo, cx.now_ns)?;
        }
        cx.emit("repo.restored", json!({ "repo": repo.name }))?;
        Ok(repo)
    }
}

operation! {
    "repo.fork" Post "/v1/orgs/{org}/forks"
    "Make your own copy of a repository; nothing is duplicated on disk"
    struct ForkRepo {
        from_org: String,
        from_repo: String,
        #[serde(default)]
        name: Option<String>,
    }
    org AdminRepo => Repo
}

impl Run for ForkRepo {
    fn run(&self, cx: &mut Cx<'_, Self>) -> Result<Repo, PlatformError> {
        let from = cx.permit_for::<ReadRepo, RepoRef>(RepoName {
            org: &self.from_org,
            repo: &self.from_repo,
        })?;
        if !from.unreadable_paths().is_empty() {
            return Err(PlatformError::Blocked(
                "you can't read all of this repository, so you can't fork it".to_string(),
            ));
        }
        let source = require_repo(cx.tx, &from.target().id)?;
        let org_id = cx.target().id.clone();
        let leaves = source.visibility != Visibility::Public && source.org_id != org_id;
        if (leaves || source.has_hidden_paths()) && !from.may(Permissions::ADMIN_REPO) {
            return Err(PlatformError::Blocked(
                "only an administrator can copy a private repository to another organization, or \
                 one with hidden folders"
                    .to_string(),
            ));
        }
        let visibility = match source.has_hidden_paths() {
            true => Visibility::Private,
            false => source.visibility,
        };
        let creator = cx.actor().to_string();
        let name = self.name.as_ref().unwrap_or(&source.name);
        validate_slug(name)?;
        cx.service.check_room_for_repo(&require_org(cx.tx, &org_id)?)?;
        let fork = share_pool(cx.tx, &source)?;
        let repo = found_repo(
            cx.tx,
            Founding {
                org_id: &org_id,
                name,
                description: source.description.clone(),
                visibility,
                default_branch: source.default_branch.clone(),
                fork: Some(fork),
                signed_changes: source.policy.signed_changes,
                creator: &creator,
                now_ns: cx.now_ns,
            },
        )?;
        cx.tx.put(FORKS, &format!("{}/{}", source.id, repo.id), &())?;
        for (ref_name, target) in crate::refs::all_refs(cx.tx, &source.id, "")? {
            cx.tx.move_ref(RefCasRequest {
                repo_ns: &repo.id,
                ref_name: &ref_name,
                expected: None,
                new_target: Some(target),
                principal: &creator,
                timestamp_ns: cx.now_ns,
                reason: "fork",
            })?;
        }
        cx.emit(
            "repo.forked",
            json!({ "repo": repo.name, "from": from.target().full_name() }),
        )?;
        Ok(repo)
    }
}

operation! {
    "repo.search" Get "/v1/repos" "Find public repositories by name"
    struct SearchRepos {
        #[serde(default)]
        name: String,
        #[serde(default)]
        after: Option<String>,
        #[serde(default)]
        limit: Option<u32>,
    }
    TokenScope UseToken => Page<Repo>
}

impl Run for SearchRepos {
    fn run(&self, cx: &mut Cx<'_, Self>) -> Result<Page<Repo>, PlatformError> {
        list_page(cx.tx, REPOS, "", self.after.as_deref(), self.limit, |repo: &Repo| {
            repo.visibility == Visibility::Public
                && repo.deleted_at_ns.is_none()
                && repo.name.contains(&self.name)
        })
        .map(|page| {
            page.map(|mut repo| {
                repo.collaborators.clear();
                repo
            })
        })
    }
}
