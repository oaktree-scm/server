use crate::{PlatformError, PlatformService};
use crate::landing::require_signed_line;
use crate::objects::{admitted_with_prefix, require_admitted};
use crate::operation::{Cx, Operation, Page, Run};
use crate::repos::{Repo, require_repo};
use oaktree_auth::{Permissions, RepoRef};
use oaktree_core::validate_ref_name;
use oaktree_crypto::ObjectId;
use oaktree_storage::{LARGEST_PAGE, REFS, RefCasRequest, Transaction, parse_object_id};
use serde_json::json;
use std::collections::BTreeMap;
pub use oaktree_api::refs::*;

const TAGS: &str = "tags/";
const BRANCHES: &str = "heads/";
const SHORTEST_ID: usize = 6;

fn scan_refs(
    tx: &mut Transaction,
    repo_id: &str,
    prefix: &str,
    after: Option<&str>,
    limit: usize,
) -> Result<Vec<(String, ObjectId)>, PlatformError> {
    let space = format!("{REFS}\0{repo_id}\0");
    let after = after.map(|name| format!("{space}{name}"));
    tx.scan_raw(&format!("{space}{prefix}"), after.as_deref(), limit)?
        .into_iter()
        .map(|(key, bytes)| Ok((key[space.len()..].to_string(), parse_object_id(&bytes)?)))
        .collect()
}

pub fn protected_tips(
    tx: &mut Transaction,
    repo: &Repo,
) -> Result<Vec<(String, ObjectId)>, PlatformError> {
    let usual = format!("{BRANCHES}{}", repo.default_branch);
    let mut others = BTreeMap::new();
    for pattern in &repo.policy.protected_branches {
        let fixed = pattern.split(['*', '?', '[', '{', '\\']).next().unwrap_or_default();
        others.extend(all_refs(tx, &repo.id, &format!("{BRANCHES}{fixed}"))?);
        if fixed.starts_with(BRANCHES) {
            others.extend(all_refs(tx, &repo.id, fixed)?);
        } else if BRANCHES.starts_with(fixed) {
            others.extend(all_refs(tx, &repo.id, BRANCHES)?);
        }
    }
    others.retain(|name, _| *name != usual && repo.is_protected(name));
    let tip = tx.ref_target(&repo.id, &usual)?;
    Ok(tip.map(|tip| (usual, tip)).into_iter().chain(others).collect())
}

pub fn all_refs(
    tx: &mut Transaction,
    repo_id: &str,
    prefix: &str,
) -> Result<Vec<(String, ObjectId)>, PlatformError> {
    let mut all = Vec::new();
    loop {
        let after = all.last().map(|(name, _): &(String, ObjectId)| name.clone());
        let page = scan_refs(tx, repo_id, prefix, after.as_deref(), LARGEST_PAGE)?;
        let done = page.len() < LARGEST_PAGE;
        all.extend(page);
        if done {
            return Ok(all);
        }
    }
}

pub fn resolve(
    tx: &mut Transaction,
    repo_id: &str,
    revision: &str,
) -> Result<ObjectId, PlatformError> {
    if let Ok(id) = revision.parse::<ObjectId>() {
        require_admitted(tx, repo_id, &id)?;
        return Ok(id);
    }
    let candidates = [
        revision.to_string(),
        format!("{BRANCHES}{revision}"),
        format!("{TAGS}{revision}"),
    ];
    for name in candidates {
        if (name.starts_with(BRANCHES) || name.starts_with(TAGS))
            && validate_ref_name(&name).is_ok()
            && let Some(id) = tx.ref_target(repo_id, &name)?
        {
            return Ok(id);
        }
    }
    let abbreviated = revision.len() >= SHORTEST_ID && revision.bytes().all(|b| b.is_ascii_hexdigit());
    if abbreviated {
        match admitted_with_prefix(tx, repo_id, &revision.to_ascii_lowercase())?.as_slice() {
            [one] => return Ok(*one),
            [] => {}
            _ => {
                return Err(PlatformError::Conflict(format!(
                    "several changes start with '{revision}'; give more of the id"
                )));
            }
        }
    }
    Err(PlatformError::NotFound(format!("branch, tag or change '{revision}'")))
}

impl Run<PlatformService> for ListRefs {
    fn run(&self, cx: &mut Cx<'_, Self>) -> Result<Page<RefInfo>, PlatformError> {
        let id = cx.target().id.clone();
        let repo = require_repo(cx.tx, &id)?;
        let size = Page::<RefInfo>::size(self.limit);
        let found = scan_refs(cx.tx, &id, &self.prefix, self.after.as_deref(), size + 1)?
            .into_iter()
            .map(|(name, target)| {
                let info = RefInfo {
                    protected: repo.is_protected(&name) || name.starts_with(TAGS),
                    name: name.clone(),
                    target,
                };
                (name, info)
            })
            .collect();
        Ok(Page::from_keyed(found, size))
    }
}

impl Run<PlatformService> for ResolveRevision {
    fn run(&self, cx: &mut Cx<'_, Self>) -> Result<ObjectId, PlatformError> {
        let id = cx.target().id.clone();
        resolve(cx.tx, &id, &self.revision)
    }
}

fn may_force(wanted: &SetRef, cx: &Cx<'_, SetRef>) -> bool {
    wanted.force && cx.permit.may(Permissions::ADMIN_REPO) && cx.permit.is_person()
}

fn is_on_protected<O>(
    cx: &mut Cx<'_, O>,
    repo: &Repo,
    target: &ObjectId,
) -> Result<bool, PlatformError>
where
    O: Operation<Scope = RepoRef>,
{
    for (_, tip) in protected_tips(cx.tx, repo)? {
        if cx.service.engine().is_ancestor(target, &tip)? {
            return Ok(true);
        }
    }
    Ok(false)
}

impl Run<PlatformService> for SetRef {
    fn run(&self, cx: &mut Cx<'_, Self>) -> Result<Option<RefInfo>, PlatformError> {
        let is_tag = self.name.starts_with(TAGS);
        if !is_tag && !self.name.starts_with(BRANCHES) {
            return Err(PlatformError::Validation(format!(
                "'{}' must start with 'heads/' or 'tags/'",
                self.name
            )));
        }
        let id = cx.target().id.clone();
        let repo = require_repo(cx.tx, &id)?;
        let held = cx.tx.ref_target(&id, &self.name)?;
        let limited = !cx.permit.token().claims.limits.write_paths.is_empty();
        if limited && (is_tag || held.is_some()) {
            return Err(PlatformError::Blocked(
                "this token may only change some paths, so it can't tag, move or delete".to_string(),
            ));
        }
        let protected = repo.is_protected(&self.name) || is_tag;
        if protected && held.is_some() {
            if !may_force(self, cx) {
                return Err(PlatformError::Blocked(format!(
                    "'{}' is protected; an administrator can use 'force'",
                    self.name
                )));
            }
            if is_tag {
                cx.tx.unlock_ref(&id, &self.name)?;
            }
        }
        let target = match &self.target {
            Some(revision) => Some(resolve(cx.tx, &id, revision)?),
            None => None,
        };
        if let (true, None, Some(target)) = (protected && !is_tag, held, target)
            && !may_force(self, cx)
            && !is_on_protected(cx, &repo, &target)?
        {
            return Err(PlatformError::Blocked(format!(
                "'{}' is protected, so it has to start from a change that is on a protected \
                 branch; land the change first, or an administrator can use 'force'",
                self.name
            )));
        }
        if let Some(target) = &target
            && !is_tag
            && !may_force(self, cx)
        {
            require_signed_line(cx.service.engine(), cx.tx, &repo, target, held)?;
        }
        let actor = cx.actor().to_string();
        cx.tx.move_ref(RefCasRequest {
            repo_ns: &id,
            ref_name: &self.name,
            expected: self.expected,
            new_target: target,
            principal: &actor,
            timestamp_ns: cx.now_ns,
            reason: if self.force { "forced" } else { "set" },
        })?;
        if is_tag && target.is_some() {
            cx.tx.lock_ref(&id, &self.name, "tag")?;
        }
        cx.emit(
            "ref.changed",
            json!({ "name": self.name, "from": held, "to": target, "forced": self.force }),
        )?;
        Ok(target.map(|target| RefInfo {
            name: self.name.clone(),
            target,
            protected,
        }))
    }
}

impl Run<PlatformService> for RefHistory {
    fn run(
        &self,
        cx: &mut Cx<'_, Self>,
    ) -> Result<Vec<oaktree_storage::RefOpLogEntry>, PlatformError> {
        let size = Page::<()>::size(self.limit);
        Ok(cx
            .service
            .catalog()
            .read_oplog(&cx.target().id, self.after, size)?)
    }
}
