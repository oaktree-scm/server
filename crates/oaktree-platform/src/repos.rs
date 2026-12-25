use crate::{PlatformError, PlatformService};
use crate::archive::REPO_SPACES;
use crate::breakages::allow_repairs;
use crate::directory::{
    Resource, Resources, claim_repo_name, find_org, forward_repo_name, permissions_on,
    release_repo_name, validate_slug,
};
use crate::objects::share_pool;
use crate::operation::{Cx, Page, Run, list_page};
use crate::orgs::{Role, require_org};
use oaktree_auth::{
    AdminOrg, OrgName, OrgRef, Permissions, ReadOrg, ReadRepo, RepoName, RepoRef, Ttl,
    active_account, random_id,
};
use oaktree_core::{validate_clean_text, validate_ref_name};
use oaktree_iam::IamError;
use oaktree_merge::LandingPolicy;
use oaktree_storage::{RefCasRequest, Transaction};
use serde_json::json;
use std::collections::BTreeMap;
pub use oaktree_api::repos::*;

pub const REPOS: &str = "sys.repos";
const ORG_REPOS: &str = "sys.org_repos";
const FORKS: &str = "sys.forks";
const DELETED: &str = "sys.deleted_repos";
const RESTORE_WINDOW: Ttl = Ttl::days(30);
const LONGEST_TEXT: usize = 4096;

pub fn landing_policy(policy: &RepoPolicy) -> LandingPolicy {
    LandingPolicy {
        allow_additive_block_automerge: policy.automerge_additions,
        fenced_prefixes: policy.fenced_paths.clone(),
        sign_every_copy: policy.signed_changes,
        ..LandingPolicy::default()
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

impl Run<PlatformService> for CreateRepo {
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

impl Run<PlatformService> for ListRepos {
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
                let grant = permissions_on(cx.tx, &token, &as_resource(&repo))?;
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

impl Run<PlatformService> for GetRepo {
    fn run(&self, cx: &mut Cx<'_, Self>) -> Result<Repo, PlatformError> {
        let id = cx.target().id.clone();
        let mut repo = require_repo(cx.tx, &id)?;
        if !cx.permit.may(Permissions::READ_ORG) {
            repo.collaborators.clear();
        }
        Ok(repo)
    }
}

impl Run<PlatformService> for UpdateRepo {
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

impl Run<PlatformService> for SetPolicy {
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

impl Run<PlatformService> for SetPathRules {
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

impl Run<PlatformService> for SetCollaborator {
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

impl Run<PlatformService> for TransferRepo {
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

impl Run<PlatformService> for DeleteRepo {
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

impl Run<PlatformService> for RestoreRepo {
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

impl Run<PlatformService> for ForkRepo {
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

impl Run<PlatformService> for SearchRepos {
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

pub fn as_resource(repo: &Repo) -> Resource<'_> {
    Resource {
        id: &repo.id,
        name: &repo.name,
        org_id: &repo.org_id,
        visibility: repo.visibility,
        archived: repo.archived,
        collaborators: &repo.collaborators,
        path_rules: &repo.path_rules,
    }
}

pub struct Repositories;

impl Resources for Repositories {
    fn with(
        &self,
        tx: &mut Transaction,
        id: &str,
        look: &mut dyn FnMut(&mut Transaction, &Resource<'_>) -> Result<(), IamError>,
    ) -> Result<bool, IamError> {
        let held: Option<Repo> = tx.get_known(REPOS, id)?;
        match held.filter(|repo| repo.deleted_at_ns.is_none()) {
            Some(repo) => look(tx, &as_resource(&repo)).map(|()| true),
            None => Ok(false),
        }
    }
}
