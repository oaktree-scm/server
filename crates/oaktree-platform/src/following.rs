use crate::objects::require_full_view;
use crate::{PlatformError, PlatformService};
use oaktree_auth::{
    Action, Caller, OrgName, OrgRef, Permissions, Permit, ReadOrg, ReadRepo, RepoName, RepoRef, Scope,
};
use oaktree_storage::{Event, Transaction, event_stream};
use serde_json::Value;

const FOR_ADMINS: [&str; 11] = [
    "app.",
    "collaborator.",
    "environment.",
    "federation.",
    "installation.",
    "repo.path_rules_changed",
    "repo.policy_changed",
    "runner.",
    "secret.",
    "sso.",
    "webhook.",
];

#[derive(Debug, Clone, Copy)]
pub enum Followed<'a> {
    Repo(RepoName<'a>),
    Org(OrgName<'a>),
}

#[derive(Debug, Default)]
pub struct News {
    pub owner: String,
    pub events: Vec<Event>,
    pub seen: u64,
}

fn collect<A: Action, S: Scope>(
    service: &PlatformService,
    tx: &Transaction,
    permit: &Permit<A, S>,
    is_admin: bool,
    whole: bool,
    after: Option<u64>,
    limit: usize,
) -> Result<News, PlatformError> {
    let owner = permit.target().audit_owner().to_string();
    let Some(after) = after else {
        let seen = tx.last_sequence(&event_stream(&owner)?)?;
        return Ok(News {
            owner,
            events: Vec::new(),
            seen,
        });
    };
    let mut events = service.catalog().read_events(&owner, after, limit)?;
    let seen = events.last().map_or(after, |event| event.seq);
    events.retain(|held| {
        is_admin || !FOR_ADMINS.iter().any(|kind| held.event.kind.starts_with(kind))
    });
    if !whole {
        for held in &mut events {
            held.event.detail = Value::Null;
        }
    }
    Ok(News {
        owner,
        events,
        seen,
    })
}

impl PlatformService {
    pub fn news(
        &self,
        caller: &Caller,
        followed: Followed<'_>,
        after: Option<u64>,
        limit: usize,
        now_ns: i64,
    ) -> Result<News, PlatformError> {
        self.catalog().look(|tx| match followed {
            Followed::Repo(name) => {
                let permit =
                    self.auth().authorize::<ReadRepo, RepoRef>(tx, caller, name, now_ns)?;
                let whole = require_full_view(&permit).is_ok();
                let is_admin = permit.may(Permissions::ADMIN_REPO);
                collect(self, tx, &permit, is_admin, whole, after, limit)
            }
            Followed::Org(name) => {
                let permit =
                    self.auth().authorize::<ReadOrg, OrgRef>(tx, caller, name, now_ns)?;
                let is_admin = permit.may(Permissions::ADMIN_ORG);
                collect(self, tx, &permit, is_admin, true, after, limit)
            }
        })
    }
}
