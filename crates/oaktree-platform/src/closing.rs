use crate::accounts::{AccountView, own_account};
use crate::operation::{Cx, Run};
use crate::orgs::{
    Closed, Invitation, Org, OrgMembership, disband, drop_member, invitations_of, load_org, memberships_of,
    require_org, save_org, withdraw_invitation,
};
use crate::repos::{live_repos, repos_of};
use crate::{PlatformError, PlatformService, operation};
use oaktree_auth::{OrgName, TOKEN_RECORDS, TokenRecord, Ttl, list_accounts, save_account};
use oaktree_storage::Transaction;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;

const CLOSED: &str = "sys.closed_orgs";
const KEEP_CLOSED: Ttl = Ttl::days(30);
const PAGE: usize = 100;
const OWNED_BY_ORG: [(&str, &str); 3] = [
    ("sys.apps", "owner_org_id"),
    ("sys.installations", "org_id"),
    ("sys.oidc_policies", "org_id"),
];

fn check_name(said: &str, name: &str) -> Result<(), PlatformError> {
    if said == name {
        return Ok(());
    }
    Err(PlatformError::Validation(format!("to confirm, repeat the name '{name}'")))
}

fn check_empty(tx: &mut Transaction, org: &Org) -> Result<(), PlatformError> {
    let left = live_repos(tx, &org.id, 5)?;
    if left.is_empty() {
        return Ok(());
    }
    let names: Vec<String> = left.iter().map(|name| format!("{}/{name}", org.slug)).collect();
    Err(PlatformError::Conflict(format!(
        "delete or transfer the repositories first: {}",
        names.join(", ")
    )))
}

fn close(tx: &mut Transaction, mut org: Org, now_ns: i64) -> Result<Org, PlatformError> {
    check_empty(tx, &org)?;
    org.closed = Some(Closed {
        at_ns: now_ns,
        reason: "it was deleted".to_string(),
    });
    save_org(tx, &org)?;
    disband(tx, &org.id)?;
    tx.put(CLOSED, &format!("{now_ns:020}/{}", org.id), &org.slug)?;
    Ok(org)
}

operation! {
    "org.delete" Delete "/v1/orgs/{org}"
    "Delete an organization that has no repositories; its name is free again after 30 days"
    struct DeleteOrg {
        #[schemars(description = "The organization's name again, to be sure")]
        confirm: String,
    }
    org AdminOrg => Org
}

impl Run for DeleteOrg {
    fn run(&self, cx: &mut Cx<'_, Self>) -> Result<Org, PlatformError> {
        if !cx.permit.is_person() {
            return Err(PlatformError::Blocked("a person has to do this".to_string()));
        }
        let org = require_org(cx.tx, &cx.target().id.clone())?;
        check_name(&self.confirm, &org.slug)?;
        if org.personal {
            return Err(PlatformError::Conflict(
                "this goes away together with its account: oak account delete".to_string(),
            ));
        }
        close(cx.tx, org, cx.now_ns)
    }
}

operation! {
    "org.administer" Patch "/v1/admin/orgs/{org}"
    "Close an organization to everyone, open it again, or change how much it may keep"
    struct AdministerOrg {
        org: String,
        #[serde(default)]
        #[schemars(description = "Close it, for this reason; its members are told")]
        suspend: Option<String>,
        #[serde(default)]
        #[schemars(description = "Open it again")]
        resume: bool,
        #[serde(default)]
        #[schemars(description = "Most repositories it may have")]
        most_repos: Option<usize>,
        #[serde(default)]
        #[schemars(description = "Most bytes each of its repositories may keep")]
        most_bytes_per_repo: Option<u64>,
    }
    PlatformScope AdminPlatform => Org
}

impl Run for AdministerOrg {
    fn run(&self, cx: &mut Cx<'_, Self>) -> Result<Org, PlatformError> {
        let mut org = crate::directory::find_org(cx.tx, OrgName(&self.org))?;
        if self.resume && self.suspend.is_some() {
            return Err(PlatformError::Validation("either suspend or resume".to_string()));
        }
        if self.resume {
            org.closed = None;
            let marks: Vec<(String, String)> = cx.tx.list(CLOSED, "", None, usize::MAX)?;
            for (place, _) in marks.iter().filter(|(place, _)| place.ends_with(&org.id)) {
                cx.tx.delete(CLOSED, place)?;
            }
        }
        if let Some(reason) = &self.suspend {
            oaktree_core::validate_clean_text(reason, 500)?;
            org.closed = Some(Closed {
                at_ns: cx.now_ns,
                reason: reason.clone(),
            });
        }
        org.quota.most_repos = self.most_repos.or(org.quota.most_repos);
        org.quota.most_bytes_per_repo =
            self.most_bytes_per_repo.or(org.quota.most_bytes_per_repo);
        save_org(cx.tx, &org)?;
        Ok(org)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct OrgUsage {
    pub repos: usize,
    pub most_repos: usize,
    pub bytes: u64,
    pub most_bytes_per_repo: u64,
    #[schemars(description = "The largest repositories, with the bytes uploaded to each")]
    pub largest: Vec<RepoUsage>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct RepoUsage {
    pub repo: String,
    pub bytes: u64,
}

operation! {
    "org.usage" Get "/v1/orgs/{org}/usage" "Show how much an organization keeps and may keep"
    struct ShowUsage {}
    org AdminOrg => OrgUsage
}

impl Run for ShowUsage {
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

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct AccountExport {
    pub account: AccountView,
    pub organizations: Vec<OrgMembership>,
    pub invitations: Vec<Invitation>,
    pub tokens: Vec<TokenRecord>,
    #[schemars(description = "Repositories of your own organization; 'oak export' saves each")]
    pub repositories: Vec<String>,
}

operation! {
    "account.export" Get "/v1/account/export" "Get everything this server keeps about you"
    struct ExportAccount {}
    AccountScope ManageAccount => AccountExport
}

impl Run for ExportAccount {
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

operation! {
    "account.delete" Delete "/v1/account"
    "Delete your account; changes, reviews and comments you wrote keep your account name"
    struct DeleteAccount {
        #[schemars(description = "Your account name again, to be sure")]
        confirm: String,
    }
    AccountScope ManageAccount => AccountView
}

impl Run for DeleteAccount {
    fn run(&self, cx: &mut Cx<'_, Self>) -> Result<AccountView, PlatformError> {
        if !cx.permit.is_person() {
            return Err(PlatformError::Blocked("only you can do this yourself".to_string()));
        }
        let mut account = own_account(cx.tx, cx.permit.subject())?;
        check_name(&self.confirm, &account.id)?;
        if account.platform_admin {
            let all = list_accounts(cx.tx, None, usize::MAX)?;
            if !all.iter().any(|one| one.platform_admin && !one.disabled && one.id != account.id) {
                return Err(PlatformError::Conflict(
                    "you are the only administrator of this server; appoint another first"
                        .to_string(),
                ));
            }
        }
        for held in memberships_of(cx.tx, &account.id)? {
            if held.org.personal && held.org.slug == account.id {
                close(cx.tx, held.org, cx.now_ns)?;
            } else {
                drop_member(cx.service.auth(), cx.tx, &held.org.id, &account.id)?;
            }
        }
        for invitation in invitations_of(cx.tx, &account.id)? {
            withdraw_invitation(cx.tx, &account.id, &invitation.org_id)?;
        }
        account.display_name.clone_from(&account.id);
        account.platform_admin = false;
        account.disabled = true;
        for key in &mut account.keys {
            key.label = "removed".to_string();
            key.removed_at_ns.get_or_insert(cx.now_ns);
        }
        save_account(cx.tx, &account)?;
        cx.service.auth().revoke_all(cx.tx, &format!("account:{}", account.id))?;
        Ok(account.into())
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
