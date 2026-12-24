use crate::operation::{Cx, Page, Run, list_page};
use crate::{PlatformError, operation};
use oaktree_auth::{Permissions, Ttl, random_id};
use oaktree_core::RepoPath;
use oaktree_storage::Transaction;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::json;

const LEASES: &str = "repo.leases";
const LONGEST: Ttl = Ttl::hours(8);

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Lease {
    pub id: String,
    pub holder: String,
    pub sponsor: String,
    pub paths: Vec<RepoPath>,
    pub exclusive: bool,
    pub objective: String,
    pub taken_at_ns: i64,
    pub expires_at_ns: i64,
}

fn active_leases(
    tx: &mut Transaction,
    repo_id: &str,
    now_ns: i64,
) -> Result<Vec<Lease>, PlatformError> {
    let all: Vec<(String, Lease)> = tx.list(LEASES, &format!("{repo_id}/"), None, usize::MAX)?;
    let mut active = Vec::with_capacity(all.len());
    for (key, lease) in all {
        if lease.expires_at_ns > now_ns {
            active.push(lease);
        } else {
            tx.delete(LEASES, &key)?;
        }
    }
    Ok(active)
}

pub fn blocking_lease(
    tx: &mut Transaction,
    repo_id: &str,
    actor: &str,
    paths: &[RepoPath],
    now_ns: i64,
) -> Result<Option<Lease>, PlatformError> {
    Ok(active_leases(tx, repo_id, now_ns)?.into_iter().find(|lease| {
        lease.exclusive && lease.holder != actor && cones_overlap(&lease.paths, paths)
    }))
}

operation! {
    "lease.take" Post "/v1/repos/{org}/{repo}/leases"
    "Tell others you are working on some paths, or keep others from landing there"
    struct TakeLease {
        paths: Vec<RepoPath>,
        objective: String,
        #[serde(default)]
        exclusive: bool,
        #[serde(default = "one_hour")]
        ttl_seconds: Ttl,
    }
    repo WriteRepo => Lease
}

fn one_hour() -> Ttl {
    Ttl::hours(1)
}

impl Run for TakeLease {
    fn run(&self, cx: &mut Cx<'_, Self>) -> Result<Lease, PlatformError> {
        if self.paths.is_empty() {
            return Err(PlatformError::Validation("name at least one path".to_string()));
        }
        cx.permit.check_writable(&self.paths)?;
        let repo_id = cx.target().id.clone();
        let actor = cx.actor().to_string();
        let clash = active_leases(cx.tx, &repo_id, cx.now_ns)?.into_iter().find(|held| {
            held.holder != actor
                && (held.exclusive || self.exclusive)
                && cones_overlap(&held.paths, &self.paths)
        });
        if let Some(held) = clash {
            return Err(PlatformError::Conflict(format!(
                "'{}' is working there until {} on: {}",
                held.holder, held.expires_at_ns, held.objective
            )));
        }
        let lease = Lease {
            id: random_id()?,
            holder: actor,
            sponsor: cx.permit.sponsor(),
            paths: self.paths.clone(),
            exclusive: self.exclusive,
            objective: self.objective.clone(),
            taken_at_ns: cx.now_ns,
            expires_at_ns: self.ttl_seconds.min(LONGEST).after(cx.now_ns),
        };
        cx.tx.put(LEASES, &format!("{repo_id}/{}", lease.id), &lease)?;
        cx.emit("lease.taken", json!({ "lease": lease }))?;
        Ok(lease)
    }
}

operation! {
    "lease.renew" Post "/v1/repos/{org}/{repo}/leases/{id}" "Extend a lease you hold"
    struct RenewLease {
        id: String,
        #[serde(default = "one_hour")]
        ttl_seconds: Ttl,
    }
    repo WriteRepo => Lease
}

fn held_lease(
    tx: &mut Transaction,
    key: &str,
    now_ns: i64,
) -> Result<Lease, PlatformError> {
    tx.get::<Lease>(LEASES, key)?
        .filter(|lease| lease.expires_at_ns > now_ns)
        .ok_or_else(|| PlatformError::NotFound("that lease".to_string()))
}

impl Run for RenewLease {
    fn run(&self, cx: &mut Cx<'_, Self>) -> Result<Lease, PlatformError> {
        let key = format!("{}/{}", cx.target().id, self.id);
        let mut lease = held_lease(cx.tx, &key, cx.now_ns)?;
        if lease.holder != cx.actor() {
            return Err(PlatformError::Blocked(format!("'{}' holds this lease", lease.holder)));
        }
        lease.expires_at_ns = self.ttl_seconds.min(LONGEST).after(cx.now_ns);
        cx.tx.put(LEASES, &key, &lease)?;
        Ok(lease)
    }
}

operation! {
    "lease.release" Delete "/v1/repos/{org}/{repo}/leases/{id}"
    "Give up a lease; its sponsor and administrators can end it too"
    struct ReleaseLease { id: String }
    repo WriteRepo => Lease
}

impl Run for ReleaseLease {
    fn run(&self, cx: &mut Cx<'_, Self>) -> Result<Lease, PlatformError> {
        let key = format!("{}/{}", cx.target().id, self.id);
        let lease = held_lease(cx.tx, &key, cx.now_ns)?;
        let sponsors = cx.permit.is_person() && lease.sponsor == cx.permit.sponsor();
        if lease.holder != cx.actor() && !sponsors && !cx.permit.may(Permissions::ADMIN_REPO) {
            return Err(PlatformError::Blocked(format!("'{}' holds this lease", lease.holder)));
        }
        cx.tx.delete(LEASES, &key)?;
        cx.emit("lease.released", json!({ "id": lease.id }))?;
        Ok(lease)
    }
}

operation! {
    "lease.list" Get "/v1/repos/{org}/{repo}/leases" "See who is working where"
    struct ListLeases {
        #[serde(default)]
        after: Option<String>,
        #[serde(default)]
        limit: Option<u32>,
    }
    repo ReadRepo => Page<Lease>
}

impl Run for ListLeases {
    fn run(&self, cx: &mut Cx<'_, Self>) -> Result<Page<Lease>, PlatformError> {
        let prefix = format!("{}/", cx.target().id);
        let now = cx.now_ns;
        list_page(
            cx.tx,
            LEASES,
            &prefix,
            self.after.as_deref(),
            self.limit,
            |lease: &Lease| lease.expires_at_ns > now,
        )
    }
}

fn cones_overlap(left: &[RepoPath], right: &[RepoPath]) -> bool {
    left.is_empty()
        || right.is_empty()
        || left
            .iter()
            .any(|a| right.iter().any(|b| a.matches_prefix(b) || b.matches_prefix(a)))
}
