use crate::operation::{Cx, Page, Run, list_page};
use crate::{PlatformError, operation};
use oaktree_auth::{Permissions, Ttl, random_id};
use oaktree_core::{RepoPath, validate_clean_text};
use oaktree_storage::Transaction;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::BTreeSet;
use std::ops::ControlFlow;

const LEASES: &str = "repo.leases";
const LONGEST: Ttl = Ttl::hours(8);
const LONGEST_OBJECTIVE: usize = 2000;
const LARGEST_LEASE: usize = 8 * 1024;
const MOST_PATHS: usize = 100;
const MOST_LEASES: usize = 5000;
const MOST_FOR_ONE: usize = 1000;
const NS_PER_MINUTE: i64 = 60_000_000_000;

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

fn find_active(
    tx: &mut Transaction,
    repo_id: &str,
    now_ns: i64,
    mut wanted: impl FnMut(&Lease) -> bool,
) -> Result<Option<Lease>, PlatformError> {
    let (mut found, mut ended) = (None, Vec::new());
    tx.each(LEASES, &format!("{repo_id}/"), None, usize::MAX, |key, lease: Lease, _| {
        if lease.expires_at_ns <= now_ns {
            ended.push(key);
        } else if wanted(&lease) {
            found = Some(lease);
            return ControlFlow::Break(());
        }
        ControlFlow::Continue(())
    })?;
    for key in ended {
        tx.delete(LEASES, &key)?;
    }
    Ok(found)
}

pub fn blocking_lease(
    tx: &mut Transaction,
    repo_id: &str,
    actor: &str,
    paths: &Places<'_>,
    now_ns: i64,
) -> Result<Option<Lease>, PlatformError> {
    find_active(tx, repo_id, now_ns, |lease| {
        lease.exclusive && lease.holder != actor && paths.meet(&lease.paths)
    })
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
        validate_clean_text(&self.objective, LONGEST_OBJECTIVE)?;
        cx.permit.check_writable(&self.paths)?;
        let repo_id = cx.target().id.clone();
        let (actor, sponsor) = (cx.actor().to_string(), cx.permit.sponsor());
        let paths = outermost(&self.paths);
        if paths.len() > MOST_PATHS {
            return Err(PlatformError::Validation(format!(
                "a lease can name {MOST_PATHS} paths; name folders instead of their files"
            )));
        }
        let wanted = Places::new(&paths);
        let (mut all, mut for_one) = (0, 0);
        let clash = find_active(cx.tx, &repo_id, cx.now_ns, |held| {
            all += 1;
            for_one += usize::from(held.sponsor == sponsor);
            held.holder != actor
                && (held.exclusive || self.exclusive)
                && wanted.meet(&held.paths)
        })?;
        if let Some(held) = clash {
            let minutes = (held.expires_at_ns - cx.now_ns).div_euclid(NS_PER_MINUTE) + 1;
            return Err(PlatformError::Conflict(format!(
                "'{}' is working there for up to {minutes} more minutes on: {}",
                held.holder, held.objective
            )));
        }
        if for_one >= MOST_FOR_ONE || all >= MOST_LEASES {
            return Err(PlatformError::Conflict(format!(
                "a repository can have {MOST_LEASES} leases at once, and {MOST_FOR_ONE} for one account; \
                 release some first"
            )));
        }
        let lease = Lease {
            id: random_id()?,
            holder: actor,
            sponsor,
            paths: paths.clone(),
            exclusive: self.exclusive,
            objective: self.objective.clone(),
            taken_at_ns: cx.now_ns,
            expires_at_ns: self.ttl_seconds.min(LONGEST).after(cx.now_ns),
        };
        if serde_json::to_vec(&lease)?.len() > LARGEST_LEASE {
            return Err(PlatformError::Validation(
                "that is too much for one lease; name folders instead of their files".to_string(),
            ));
        }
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

fn outermost(paths: &[RepoPath]) -> Vec<RepoPath> {
    let all: BTreeSet<&RepoPath> = paths.iter().collect();
    let places = Places::new(paths);
    all.into_iter().filter(|path| !places.hold_a_folder_of(path)).cloned().collect()
}

pub struct Places<'a>(BTreeSet<&'a str>);

impl<'a> Places<'a> {
    pub fn new(paths: impl IntoIterator<Item = &'a RepoPath>) -> Self {
        Self(paths.into_iter().map(RepoPath::as_str).collect())
    }

    fn hold_a_folder_of(&self, path: &RepoPath) -> bool {
        let path = path.as_str();
        path.match_indices('/').any(|(end, _)| self.0.contains(&path[..end]))
    }

    fn meet(&self, paths: &[RepoPath]) -> bool {
        let holds_something_in = |path: &RepoPath| {
            let folder = format!("{path}/");
            self.0.range(folder.as_str()..).next().is_some_and(|next| next.starts_with(&folder))
        };
        self.0.is_empty()
            || paths.is_empty()
            || paths.iter().any(|path| {
                self.0.contains(path.as_str()) || self.hold_a_folder_of(path) || holds_something_in(path)
            })
    }
}
