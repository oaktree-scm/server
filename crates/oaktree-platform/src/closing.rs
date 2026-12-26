use crate::{PlatformError, PlatformService};
use crate::accounts::{AccountView, close_account, own_account};
use crate::operation::{Cx, Run};
use crate::orgs::{
    CLOSED, Org, close_org, invitations_of, load_org, memberships_of, require_org,
};
use crate::repos::{live_repos, repos_of};
use oaktree_auth::{TOKEN_RECORDS, TokenRecord, Ttl};
use oaktree_iam::IamError;
use oaktree_storage::Transaction;
use serde_json::Value;
pub use oaktree_api::closing::*;

const KEEP_CLOSED: Ttl = Ttl::days(30);
const PAGE: usize = 100;
const OWNED_BY_ORG: [(&str, &str); 3] = [
    ("sys.apps", "owner_org_id"),
    ("sys.installations", "org_id"),
    ("sys.oidc_policies", "org_id"),
];

fn check_repos(tx: &mut Transaction, org_id: &str) -> Result<Vec<String>, IamError> {
    live_repos(tx, org_id, 5).map_err(|error| match error {
        PlatformError::Storage(inner) => IamError::Storage(inner),
        PlatformError::NotFound(what) => IamError::NotFound(what),
        other => IamError::Conflict(other.to_string()),
    })
}

impl Run<PlatformService> for DeleteOrg {
    fn run(&self, cx: &mut Cx<'_, Self>) -> Result<Org, PlatformError> {
        cx.permit.check_person("a person has to do this")?;
        let org = require_org(cx.tx, &cx.target().id.clone())?;
        Ok(close_org(cx.tx, org, Some(&self.confirm), cx.now_ns, check_repos)?)
    }
}

impl Run<PlatformService> for ShowUsage {
    fn run(&self, cx: &mut Cx<'_, Self>) -> Result<OrgUsage, PlatformError> {
        let org = require_org(cx.tx, &cx.target().id.clone())?;
        let mut largest = Vec::new();
        for (id, name) in repos_of(cx.tx, &org.id, usize::MAX)? {
            let bytes = crate::objects::uploaded_to(cx.tx, &id)?;
            largest.push(RepoUsage { repo: name, bytes });
        }
        largest.sort_by_key(|one| std::cmp::Reverse(one.bytes));
        let settings = cx.service.settings();
        let usage = OrgUsage {
            repos: largest.len(),
            most_repos: org.quota.most_repos.unwrap_or(settings.repos_per_org),
            bytes: largest.iter().map(|one| one.bytes).sum(),
            most_bytes_per_repo: org
                .quota
                .most_bytes_per_repo
                .unwrap_or(settings.bytes_per_repo),
            largest: largest.into_iter().take(20).collect(),
        };
        Ok(usage)
    }
}

impl Run<PlatformService> for ExportAccount {
    fn run(&self, cx: &mut Cx<'_, Self>) -> Result<AccountExport, PlatformError> {
        let account = own_account(cx.tx, cx.permit.subject())?;
        let organizations = memberships_of(cx.tx, &account.id)?;
        let mut repositories = Vec::new();
        for held in organizations.iter().filter(|held| held.org.personal) {
            let names = live_repos(cx.tx, &held.org.id, usize::MAX)?;
            repositories.extend(names.iter().map(|name| format!("{}/{name}", held.org.slug)));
        }
        let mine = format!("{}/", cx.permit.sponsor());
        let tokens: Vec<(String, TokenRecord)> =
            cx.tx.list(TOKEN_RECORDS, &mine, None, usize::MAX)?;
        Ok(AccountExport {
            invitations: invitations_of(cx.tx, &account.id)?,
            account: account.into(),
            organizations,
            tokens: tokens.into_iter().map(|(_, token)| token).collect(),
            repositories,
        })
    }
}

impl Run<PlatformService> for DeleteAccount {
    fn run(&self, cx: &mut Cx<'_, Self>) -> Result<AccountView, PlatformError> {
        cx.permit.check_person("only you can do this yourself")?;
        Ok(close_account(
            cx.service.auth(),
            cx.tx,
            cx.permit.subject(),
            &self.confirm,
            cx.now_ns,
            check_repos,
        )?)
    }
}

impl PlatformService {
    pub fn check_room_for_repo(&self, org: &Org) -> Result<(), PlatformError> {
        let most = org.quota.most_repos.unwrap_or(self.settings().repos_per_org);
        let held = self.catalog().look(|tx| repos_of(tx, &org.id, most))?;
        if held.len() < most {
            return Ok(());
        }
        Err(PlatformError::Conflict(format!(
            "{} already has the most repositories it may have, {most}",
            org.slug
        )))
    }

    pub fn erase_closed_orgs(&self, now_ns: i64) -> Result<usize, PlatformError> {
        let marks: Vec<(String, String)> =
            self.catalog().look(|tx| tx.list(CLOSED, "", None, PAGE))?;
        let mut erased = 0;
        for (place, slug) in marks {
            let Some((at, id)) = place.split_once('/') else {
                continue;
            };
            if KEEP_CLOSED.after(at.parse().unwrap_or(0)) >= now_ns {
                break;
            }
            let (org, repos) = self.catalog().look(|tx| -> Result<_, PlatformError> {
                Ok((load_org(tx, id)?, repos_of(tx, id, 1)?))
            })?;
            if !repos.is_empty() {
                continue;
            }
            for (space, owner) in OWNED_BY_ORG {
                self.catalog().sweep(space, |_, record: &Value| {
                    record.get(owner).and_then(Value::as_str) == Some(id)
                })?;
            }
            self.erase_records("sys.", id)?;
            self.catalog().transact(|tx| -> Result<(), PlatformError> {
                if org.as_ref().is_some_and(|org| !org.personal) {
                    crate::directory::release_org_name(tx, &slug, id)?;
                }
                Ok(tx.delete(CLOSED, &place)?)
            })?;
            erased += 1;
        }
        Ok(erased)
    }
}
