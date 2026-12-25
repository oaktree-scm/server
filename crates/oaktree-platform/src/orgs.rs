use crate::directory::{
    check_note, check_shown_name, claim_org_name, forward_org_name, repo_id_by_name, repo_ids_by_name,
    validate_slug,
};
use crate::operation::{Changes, Cx, Page, Run, list_page};
use crate::proposals::check_guard_list;
use crate::{PlatformError, operation};
use oaktree_auth::{AuthEngine, 
    IssuedToken, Narrowing, NewToken, Permissions, Subject, Ttl, active_account, random_id,
};
use oaktree_core::RepoPath;
use oaktree_storage::Transaction;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::{BTreeMap, BTreeSet};

const ORGS: &str = "sys.orgs";
const MEMBERS: &str = "sys.members";
const MEMBERSHIPS: &str = "sys.memberships";
const TEAMS: &str = "sys.teams";
const TEAM_MEMBERSHIPS: &str = "sys.team_memberships";
const TEAM_ROLES: &str = "sys.team_roles";
const FLEETS: &str = "sys.fleets";
const INVITATIONS: &str = "sys.invitations";
const INVITED: &str = "sys.invited";

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    Member,
    Read,
    Triage,
    Write,
    Maintainer,
    Owner,
}

impl Role {
    pub const ALL: [Self; 6] =
        [Self::Member, Self::Read, Self::Triage, Self::Write, Self::Maintainer, Self::Owner];

    pub const fn name(self) -> &'static str {
        match self {
            Self::Member => "member",
            Self::Read => "read",
            Self::Triage => "triage",
            Self::Write => "write",
            Self::Maintainer => "maintainer",
            Self::Owner => "owner",
        }
    }

    pub const fn permissions(self) -> Permissions {
        const MEMBER: Permissions = Permissions::READ_ORG;
        const READ: Permissions = MEMBER
            .union(Permissions::READ_REPO)
            .union(Permissions::READ_ARTIFACTS);
        const TRIAGE: Permissions = READ
            .union(Permissions::ISSUES)
            .union(Permissions::UPLOAD)
            .union(Permissions::REVIEW);
        const WRITE: Permissions = TRIAGE
            .union(Permissions::WRITE_REPO)
            .union(Permissions::LAND)
            .union(Permissions::APPROVE)
            .union(Permissions::PIPELINES)
            .union(Permissions::EXPERIMENTS)
            .union(Permissions::WRITE_ARTIFACTS);
        const MAINTAINER: Permissions = WRITE
            .union(Permissions::ADMIN_REPO)
            .union(Permissions::SECRETS)
            .union(Permissions::RELEASES)
            .union(Permissions::DEPLOYMENTS)
            .union(Permissions::WEBHOOKS)
            .union(Permissions::READ_AUDIT);
        const OWNER: Permissions = MAINTAINER
            .union(Permissions::ADMIN_ORG)
            .union(Permissions::APPS);
        match self {
            Self::Member => MEMBER,
            Self::Read => READ,
            Self::Triage => TRIAGE,
            Self::Write => WRITE,
            Self::Maintainer => MAINTAINER,
            Self::Owner => OWNER,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AgentPolicy {
    pub max_depth: u8,
    #[serde(default)]
    pub allowed_models: Vec<String>,
    pub ceiling: Permissions,
    #[serde(default)]
    #[schemars(description = "An agent's approval counts; otherwise only a person's does")]
    pub approvals_count: bool,
    #[schemars(description = "An agent can't approve for the person it works for")]
    pub approvals_need_other_sponsor: bool,
    pub fenced_paths_need_person: bool,
}

impl Default for AgentPolicy {
    fn default() -> Self {
        Self {
            max_depth: 4,
            allowed_models: Vec::new(),
            ceiling: Role::Write
                .permissions()
                .union(Permissions::RELEASES)
                .union(Permissions::DEPLOYMENTS),
            approvals_count: false,
            approvals_need_other_sponsor: true,
            fenced_paths_need_person: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct Org {
    pub id: String,
    pub slug: String,
    pub display_name: String,
    pub personal: bool,
    pub created_by: String,
    pub created_at_ns: i64,
    pub agent_policy: AgentPolicy,
    #[serde(default)]
    #[schemars(description = "Operations that one person can't do alone")]
    pub second_person: BTreeSet<String>,
    #[serde(default)]
    pub quota: Quota,
    #[serde(default)]
    pub closed: Option<Closed>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
pub struct Quota {
    pub most_repos: Option<usize>,
    pub most_bytes_per_repo: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct Closed {
    pub at_ns: i64,
    pub reason: String,
}

impl Org {
    pub fn check_open(&self) -> Result<(), PlatformError> {
        match &self.closed {
            None => Ok(()),
            Some(closed) => Err(PlatformError::NotFound(format!(
                "organization {} is closed: {}",
                self.slug, closed.reason
            ))),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct Member {
    pub account: String,
    pub role: Role,
    pub added_by: String,
    pub added_at_ns: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct Invitation {
    pub org_id: String,
    pub org: String,
    pub account: String,
    pub role: Role,
    pub invited_by: String,
    pub invited_at_ns: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct Team {
    pub slug: String,
    pub description: String,
    pub members: BTreeSet<String>,
    pub repos: BTreeMap<String, Role>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct Fleet {
    pub slug: String,
    pub team: String,
    pub repo_ids: Option<BTreeSet<String>>,
    pub write_paths: Vec<RepoPath>,
    pub quarantined: bool,
    pub quarantine_reason: Option<String>,
    pub created_at_ns: i64,
}

pub fn load_org(tx: &mut Transaction, id: &str) -> Result<Option<Org>, PlatformError> {
    Ok(tx.get_known(ORGS, id)?)
}

pub fn save_org(tx: &mut Transaction, org: &Org) -> Result<(), PlatformError> {
    Ok(tx.put(ORGS, &org.id, org)?)
}

pub fn require_org(tx: &mut Transaction, id: &str) -> Result<Org, PlatformError> {
    load_org(tx, id)?.ok_or_else(|| PlatformError::NotFound("that organization".to_string()))
}

pub fn load_member(
    tx: &mut Transaction,
    org_id: &str,
    account: &str,
) -> Result<Option<Member>, PlatformError> {
    Ok(tx.get_known(MEMBERS, &format!("{org_id}/{account}"))?)
}

pub fn enroll_member(
    tx: &mut Transaction,
    org_id: &str,
    member: &Member,
) -> Result<(), PlatformError> {
    tx.put(MEMBERS, &format!("{org_id}/{}", member.account), member)?;
    Ok(tx.put(MEMBERSHIPS, &format!("{}/{org_id}", member.account), &member.role)?)
}

fn owners(tx: &mut Transaction, org_id: &str) -> Result<usize, PlatformError> {
    let members: Vec<(String, Member)> =
        tx.list(MEMBERS, &format!("{org_id}/"), None, usize::MAX)?;
    Ok(members.iter().filter(|(_, m)| m.role == Role::Owner).count())
}

fn check_owner_remains(
    tx: &mut Transaction,
    org_id: &str,
    leaving: &Member,
) -> Result<(), PlatformError> {
    if leaving.role == Role::Owner && owners(tx, org_id)? <= 1 {
        return Err(PlatformError::Conflict(
            "an organization needs at least one owner; make someone else an owner first"
                .to_string(),
        ));
    }
    Ok(())
}

pub fn load_team(
    tx: &mut Transaction,
    org_id: &str,
    slug: &str,
) -> Result<Option<Team>, PlatformError> {
    Ok(tx.get(TEAMS, &format!("{org_id}/{slug}"))?)
}

pub fn teams_of(
    tx: &mut Transaction,
    org_id: &str,
    account: &str,
) -> Result<Vec<String>, PlatformError> {
    let prefix = format!("{account}/{org_id}/");
    let joined: Vec<(String, String)> = tx.list(TEAM_MEMBERSHIPS, &prefix, None, usize::MAX)?;
    Ok(joined.into_iter().map(|(_, slug)| slug).collect())
}

fn team_role_place(org_id: &str, team: &str, repo_id: &str) -> String {
    format!("{org_id}/{team}/{repo_id}")
}

pub fn team_role(
    tx: &mut Transaction,
    org_id: &str,
    team: &str,
    repo_id: &str,
) -> Result<Option<Role>, PlatformError> {
    Ok(tx.get(TEAM_ROLES, &team_role_place(org_id, team, repo_id))?)
}

pub fn load_fleet(
    tx: &mut Transaction,
    org_id: &str,
    slug: &str,
) -> Result<Option<Fleet>, PlatformError> {
    Ok(tx.get(FLEETS, &format!("{org_id}/{slug}"))?)
}

pub fn found_org(
    tx: &mut Transaction,
    slug: &str,
    display_name: String,
    owner: &str,
    personal: bool,
    now_ns: i64,
) -> Result<Org, PlatformError> {
    let org = Org {
        id: format!("o_{}", random_id()?),
        slug: slug.to_string(),
        display_name,
        personal,
        created_by: owner.to_string(),
        created_at_ns: now_ns,
        agent_policy: AgentPolicy::default(),
        second_person: BTreeSet::new(),
        quota: Quota::default(),
        closed: None,
    };
    claim_org_name(tx, slug, &org.id)?;
    save_org(tx, &org)?;
    enroll_member(
        tx,
        &org.id,
        &Member {
            account: owner.to_string(),
            role: Role::Owner,
            added_by: owner.to_string(),
            added_at_ns: now_ns,
        },
    )?;
    Ok(org)
}

fn account_of(subject: &Subject) -> Result<&str, PlatformError> {
    match subject {
        Subject::Account { id } => Ok(id),
        _ => Err(PlatformError::Blocked("only an account can do this".to_string())),
    }
}

operation! {
    "org.create" Post "/v1/orgs" "Create an organization that you own"
    struct CreateOrg {
        slug: String,
        #[serde(default)]
        display_name: Option<String>,
    }
    AccountScope ManageAccount => Org
}

impl Run for CreateOrg {
    fn run(&self, cx: &mut Cx<'_, Self>) -> Result<Org, PlatformError> {
        let owner = account_of(cx.permit.subject())?;
        let name = self.display_name.clone().unwrap_or_else(|| self.slug.clone());
        check_shown_name(&name)?;
        found_org(cx.tx, &self.slug, name, owner, false, cx.now_ns)
    }
}

operation! {
    "org.list" Get "/v1/orgs" "List the organizations you belong to"
    struct ListOrgs {
        #[serde(default)]
        after: Option<String>,
        #[serde(default)]
        limit: Option<u32>,
    }
    AccountScope UseAccount => Page<OrgMembership>
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct OrgMembership {
    pub org: Org,
    pub role: Role,
}

pub fn memberships_of(
    tx: &mut Transaction,
    account: &str,
) -> Result<Vec<OrgMembership>, PlatformError> {
    Ok(memberships_from(tx, account, None, usize::MAX)?.into_iter().map(|(_, held)| held).collect())
}

fn memberships_from(
    tx: &mut Transaction,
    account: &str,
    after: Option<&str>,
    limit: usize,
) -> Result<Vec<(String, OrgMembership)>, PlatformError> {
    let prefix = format!("{account}/");
    let after = after.map(|key| format!("{prefix}{key}"));
    let joined: Vec<(String, Role)> = tx.list(MEMBERSHIPS, &prefix, after.as_deref(), limit)?;
    let mut found = Vec::with_capacity(joined.len());
    for (key, role) in joined {
        let id = key[prefix.len()..].to_string();
        let org = require_org(tx, &id)?;
        found.push((id, OrgMembership { org, role }));
    }
    Ok(found)
}

pub fn disband(tx: &mut Transaction, org_id: &str) -> Result<(), PlatformError> {
    let whole = format!("{org_id}/");
    let teams: Vec<(String, Team)> = tx.list(TEAMS, &whole, None, usize::MAX)?;
    for (_, team) in teams {
        for account in &team.members {
            tx.delete(TEAM_MEMBERSHIPS, &format!("{account}/{org_id}/{}", team.slug))?;
        }
        for repo_id in team.repos.keys() {
            tx.delete(TEAM_ROLES, &team_role_place(org_id, &team.slug, repo_id))?;
        }
    }
    let members: Vec<(String, Member)> = tx.list(MEMBERS, &whole, None, usize::MAX)?;
    for (key, member) in members {
        tx.delete(MEMBERS, &key)?;
        tx.delete(MEMBERSHIPS, &format!("{}/{org_id}", member.account))?;
    }
    Ok(())
}

fn invite(tx: &mut Transaction, invitation: &Invitation) -> Result<(), PlatformError> {
    let Invitation { account, org_id, .. } = invitation;
    tx.put(INVITATIONS, &format!("{account}/{org_id}"), invitation)?;
    Ok(tx.put(INVITED, &format!("{org_id}/{account}"), invitation)?)
}

pub fn invitations_of(
    tx: &mut Transaction,
    account: &str,
) -> Result<Vec<Invitation>, PlatformError> {
    let open: Vec<(String, Invitation)> =
        tx.list(INVITATIONS, &format!("{account}/"), None, usize::MAX)?;
    Ok(open.into_iter().map(|(_, invitation)| invitation).collect())
}

pub fn withdraw_invitation(
    tx: &mut Transaction,
    account: &str,
    org_id: &str,
) -> Result<(), PlatformError> {
    tx.delete(INVITED, &format!("{org_id}/{account}"))?;
    Ok(tx.delete(INVITATIONS, &format!("{account}/{org_id}"))?)
}

impl Run for ListOrgs {
    fn run(&self, cx: &mut Cx<'_, Self>) -> Result<Page<OrgMembership>, PlatformError> {
        let account = account_of(cx.permit.subject())?.to_string();
        let size = Page::<Role>::size(self.limit);
        let found = memberships_from(cx.tx, &account, self.after.as_deref(), size + 1)?;
        Ok(Page::from_keyed(found, size))
    }
}

operation! {
    "org.get" Get "/v1/orgs/{org}" "Show an organization"
    struct GetOrg {}
    org ReadOrg => Org
}

impl Run for GetOrg {
    fn run(&self, cx: &mut Cx<'_, Self>) -> Result<Org, PlatformError> {
        let id = cx.target().id.clone();
        require_org(cx.tx, &id)
    }
}

operation! {
    "org.update" Patch "/v1/orgs/{org}" "Rename an organization or change its agent rules"
    struct UpdateOrg {
        #[serde(default)]
        #[schemars(description = "New name; the old one keeps forwarding here")]
        rename: Option<String>,
        #[serde(default)]
        display_name: Option<String>,
        #[serde(default)]
        agent_policy: Option<Changes<AgentPolicy>>,
        #[serde(default)]
        #[schemars(description = "Operations that need a second person, such as 'repo.set_policy'")]
        second_person: Option<BTreeSet<String>>,
    }
    org AdminOrg => Org
}

impl Run for UpdateOrg {
    fn run(&self, cx: &mut Cx<'_, Self>) -> Result<Org, PlatformError> {
        let id = cx.target().id.clone();
        let mut org = require_org(cx.tx, &id)?;
        if let Some(slug) = self.rename.as_ref().filter(|slug| **slug != org.slug) {
            if org.personal {
                return Err(PlatformError::Conflict(
                    "a personal organization keeps its account's name".to_string(),
                ));
            }
            claim_org_name(cx.tx, slug, &org.id)?;
            forward_org_name(cx.tx, &org.slug, &org.id)?;
            org.slug.clone_from(slug);
        }
        if let Some(name) = &self.display_name {
            check_shown_name(name)?;
            org.display_name.clone_from(name);
        }
        if let Some(changes) = &self.agent_policy {
            let policy = changes.apply(&org.agent_policy)?;
            org.agent_policy = AgentPolicy {
                ceiling: policy
                    .ceiling
                    .without(Permissions::PLATFORM.union(Permissions::ACCOUNT)),
                ..policy
            };
        }
        if let Some(names) = &self.second_person {
            check_guard_list(names)?;
            org.second_person.clone_from(names);
        }
        save_org(cx.tx, &org)?;
        cx.emit("org.updated", json!({ "org": org.slug }))?;
        Ok(org)
    }
}

operation! {
    "member.list" Get "/v1/orgs/{org}/members" "List members"
    struct ListMembers {
        #[serde(default)]
        after: Option<String>,
        #[serde(default)]
        limit: Option<u32>,
    }
    org ReadOrg => Page<Member>
}

impl Run for ListMembers {
    fn run(&self, cx: &mut Cx<'_, Self>) -> Result<Page<Member>, PlatformError> {
        let prefix = format!("{}/", cx.target().id);
        list_page(cx.tx, MEMBERS, &prefix, self.after.as_deref(), self.limit, |_| true)
    }
}

operation! {
    "member.set" Put "/v1/orgs/{org}/members/{account}"
    "Change a member's role, or invite an account that isn't a member yet"
    struct SetMember {
        account: String,
        role: Role,
    }
    org AdminOrg => MemberChange
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum MemberChange {
    Changed(Member),
    Invited(Invitation),
}

impl Run for SetMember {
    fn run(&self, cx: &mut Cx<'_, Self>) -> Result<MemberChange, PlatformError> {
        let org = cx.target().clone();
        let account = active_account(cx.tx, &self.account)?;
        if let Some(mut member) = load_member(cx.tx, &org.id, &account.id)? {
            if self.role != Role::Owner {
                check_owner_remains(cx.tx, &org.id, &member)?;
            }
            member.role = self.role;
            enroll_member(cx.tx, &org.id, &member)?;
            cx.emit("member.changed", json!({ "account": account.id, "role": self.role }))?;
            return Ok(MemberChange::Changed(member));
        }
        let owned_here = matches!(
            &account.kind,
            oaktree_auth::AccountKind::Service { org_id } if *org_id == org.id
        );
        if owned_here {
            let member = Member {
                account: account.id,
                role: self.role,
                added_by: cx.actor().to_string(),
                added_at_ns: cx.now_ns,
            };
            enroll_member(cx.tx, &org.id, &member)?;
            return Ok(MemberChange::Changed(member));
        }
        let invitation = Invitation {
            org_id: org.id.clone(),
            org: org.slug,
            account: account.id.clone(),
            role: self.role,
            invited_by: cx.actor().to_string(),
            invited_at_ns: cx.now_ns,
        };
        invite(cx.tx, &invitation)?;
        cx.emit("member.invited", json!({ "account": account.id, "role": self.role }))?;
        Ok(MemberChange::Invited(invitation))
    }
}

operation! {
    "member.remove" Delete "/v1/orgs/{org}/members/{account}"
    "Remove a member and their team memberships"
    struct RemoveMember { account: String }
    org AdminOrg => Member
}

impl Run for RemoveMember {
    fn run(&self, cx: &mut Cx<'_, Self>) -> Result<Member, PlatformError> {
        let org_id = cx.target().id.clone();
        let member = drop_member(cx.service.auth(), cx.tx, &org_id, &self.account)?;
        cx.emit("member.removed", json!({ "account": self.account }))?;
        Ok(member)
    }
}

pub fn drop_member(
    auth: &AuthEngine,
    tx: &mut Transaction,
    org_id: &str,
    account: &str,
) -> Result<Member, PlatformError> {
    let member = load_member(tx, org_id, account)?
        .ok_or_else(|| PlatformError::NotFound(format!("member {account}")))?;
    check_owner_remains(tx, org_id, &member)?;
    for slug in teams_of(tx, org_id, account)? {
        if let Some(before) = load_team(tx, org_id, &slug)? {
            let mut team = before.clone();
            team.members.remove(account);
            save_team(auth, tx, org_id, &team, Some(&before))?;
        }
    }
    auth.revoke_all(tx, &membership_name(org_id, account))?;
    tx.delete(MEMBERS, &format!("{org_id}/{account}"))?;
    tx.delete(MEMBERSHIPS, &format!("{account}/{org_id}"))?;
    Ok(member)
}

operation! {
    "org.leave" Post "/v1/orgs/{org}/leave" "Leave an organization"
    struct LeaveOrg {}
    org ReadOrg => Member
}

impl Run for LeaveOrg {
    fn run(&self, cx: &mut Cx<'_, Self>) -> Result<Member, PlatformError> {
        if !cx.permit.is_person() {
            return Err(PlatformError::Blocked("only you can leave for yourself".to_string()));
        }
        let account = account_of(cx.permit.subject())?.to_string();
        let org_id = cx.target().id.clone();
        let member = drop_member(cx.service.auth(), cx.tx, &org_id, &account)?;
        cx.emit("member.left", json!({ "account": account }))?;
        Ok(member)
    }
}

operation! {
    "invitation.list" Get "/v1/invitations" "List your open invitations"
    struct ListInvitations {
        #[serde(default)]
        after: Option<String>,
        #[serde(default)]
        limit: Option<u32>,
    }
    AccountScope UseAccount => Page<Invitation>
}

impl Run for ListInvitations {
    fn run(&self, cx: &mut Cx<'_, Self>) -> Result<Page<Invitation>, PlatformError> {
        let prefix = format!("{}/", account_of(cx.permit.subject())?);
        list_page(cx.tx, INVITATIONS, &prefix, self.after.as_deref(), self.limit, |_| true)
    }
}

operation! {
    "invitation.answer" Post "/v1/invitations/{from}"
    "Join an organization that invited you, or decline"
    struct AnswerInvitation {
        #[schemars(description = "The organization that invited you")]
        from: String,
        #[serde(default = "yes")]
        #[schemars(description = "'--accept false' declines")]
        accept: bool,
    }
    AccountScope ManageAccount => Option<Member>
}

impl Run for AnswerInvitation {
    fn run(&self, cx: &mut Cx<'_, Self>) -> Result<Option<Member>, PlatformError> {
        let account = account_of(cx.permit.subject())?.to_string();
        let mut invitation = None;
        for open in invitations_of(cx.tx, &account)? {
            let is_from = require_org(cx.tx, &open.org_id).is_ok_and(|org| org.slug == self.from);
            if is_from || open.org_id == self.from {
                invitation = Some(open);
            }
        }
        let invitation = invitation.ok_or_else(|| {
            PlatformError::NotFound(format!("an invitation from '{}'", self.from))
        })?;
        withdraw_invitation(cx.tx, &account, &invitation.org_id)?;
        if !self.accept {
            return Ok(None);
        }
        let member = Member {
            account,
            role: invitation.role,
            added_by: invitation.invited_by,
            added_at_ns: cx.now_ns,
        };
        enroll_member(cx.tx, &invitation.org_id, &member)?;
        Ok(Some(member))
    }
}

fn yes() -> bool {
    true
}

operation! {
    "invitation.pending" Get "/v1/orgs/{org}/invitations"
    "List who was invited to an organization and has not answered"
    struct PendingInvitations {
        #[serde(default)]
        after: Option<String>,
        #[serde(default)]
        limit: Option<u32>,
    }
    org ReadOrg => Page<Invitation>
}

impl Run for PendingInvitations {
    fn run(&self, cx: &mut Cx<'_, Self>) -> Result<Page<Invitation>, PlatformError> {
        let prefix = format!("{}/", cx.target().id);
        list_page(cx.tx, INVITED, &prefix, self.after.as_deref(), self.limit, |_| true)
    }
}

operation! {
    "invitation.withdraw" Delete "/v1/orgs/{org}/invitations/{account}" "Take an invitation back"
    struct WithdrawInvitation { account: String }
    org AdminOrg => ()
}

impl Run for WithdrawInvitation {
    fn run(&self, cx: &mut Cx<'_, Self>) -> Result<(), PlatformError> {
        let org_id = cx.target().id.clone();
        if cx.tx.version_of(INVITED, &format!("{org_id}/{}", self.account))?.is_none() {
            return Err(PlatformError::NotFound(format!("an invitation for '{}'", self.account)));
        }
        withdraw_invitation(cx.tx, &self.account, &org_id)?;
        cx.emit("invitation.withdrawn", json!({ "account": self.account }))
    }
}

fn membership_name(org_id: &str, account: &str) -> String {
    format!("member:{org_id}/{account}")
}

fn team_place_name(org_id: &str, team: &str, account: &str) -> String {
    format!("team:{org_id}/{team}/{account}")
}

fn save_team(
    auth: &AuthEngine,
    tx: &mut Transaction,
    org_id: &str,
    team: &Team,
    before: Option<&Team>,
) -> Result<(), PlatformError> {
    let key = |account: &str| format!("{account}/{org_id}/{}", team.slug);
    if let Some(before) = before {
        for account in before.members.difference(&team.members) {
            tx.delete(TEAM_MEMBERSHIPS, &key(account))?;
            auth.revoke_all(tx, &team_place_name(org_id, &team.slug, account))?;
        }
        for repo_id in before.repos.keys().filter(|id| !team.repos.contains_key(*id)) {
            tx.delete(TEAM_ROLES, &team_role_place(org_id, &team.slug, repo_id))?;
        }
    }
    let is_new = |account: &&String| before.is_none_or(|before| !before.members.contains(*account));
    for account in team.members.iter().filter(is_new) {
        tx.put(TEAM_MEMBERSHIPS, &key(account), &team.slug)?;
    }
    for (repo_id, role) in &team.repos {
        tx.put(TEAM_ROLES, &team_role_place(org_id, &team.slug, repo_id), role)?;
    }
    Ok(tx.put(TEAMS, &format!("{org_id}/{}", team.slug), team)?)
}

operation! {
    "team.set" Put "/v1/orgs/{org}/teams/{slug}"
    "Create or replace a team, its members, and its role on repositories"
    struct SetTeam {
        slug: String,
        #[serde(default)]
        description: String,
        members: BTreeSet<String>,
        #[serde(default)]
        #[schemars(description = "Role by repository name")]
        repos: BTreeMap<String, Role>,
    }
    org AdminOrg => Team
}

impl Run for SetTeam {
    fn run(&self, cx: &mut Cx<'_, Self>) -> Result<Team, PlatformError> {
        validate_slug(&self.slug)?;
        check_note(&self.description)?;
        let org = cx.target().clone();
        for account in &self.members {
            if load_member(cx.tx, &org.id, account)?.is_none() {
                return Err(PlatformError::Validation(format!(
                    "'{account}' is not a member of {}",
                    org.slug
                )));
            }
        }
        let mut repos = BTreeMap::new();
        for (name, role) in &self.repos {
            let id = repo_id_by_name(cx.tx, &org.id, name)?
                .ok_or_else(|| PlatformError::NotFound(format!("repository {name}")))?;
            repos.insert(id, *role);
        }
        let before = load_team(cx.tx, &org.id, &self.slug)?;
        let team = Team {
            slug: self.slug.clone(),
            description: self.description.clone(),
            members: self.members.clone(),
            repos,
        };
        save_team(cx.service.auth(), cx.tx, &org.id, &team, before.as_ref())?;
        cx.emit("team.changed", json!({ "team": team.slug }))?;
        Ok(team)
    }
}

operation! {
    "team.list" Get "/v1/orgs/{org}/teams" "List teams"
    struct ListTeams {
        #[serde(default)]
        after: Option<String>,
        #[serde(default)]
        limit: Option<u32>,
    }
    org ReadOrg => Page<Team>
}

impl Run for ListTeams {
    fn run(&self, cx: &mut Cx<'_, Self>) -> Result<Page<Team>, PlatformError> {
        let prefix = format!("{}/", cx.target().id);
        list_page(cx.tx, TEAMS, &prefix, self.after.as_deref(), self.limit, |_| true)
    }
}

operation! {
    "team.delete" Delete "/v1/orgs/{org}/teams/{slug}" "Delete a team"
    struct DeleteTeam { slug: String }
    org AdminOrg => Team
}

impl Run for DeleteTeam {
    fn run(&self, cx: &mut Cx<'_, Self>) -> Result<Team, PlatformError> {
        let org_id = cx.target().id.clone();
        let team = load_team(cx.tx, &org_id, &self.slug)?
            .ok_or_else(|| PlatformError::NotFound(format!("team {}", self.slug)))?;
        let empty = Team {
            members: BTreeSet::new(),
            repos: BTreeMap::new(),
            ..team.clone()
        };
        save_team(cx.service.auth(), cx.tx, &org_id, &empty, Some(&team))?;
        cx.tx.delete(TEAMS, &format!("{org_id}/{}", self.slug))?;
        cx.emit("team.deleted", json!({ "team": self.slug }))?;
        Ok(team)
    }
}

operation! {
    "fleet.set" Put "/v1/orgs/{org}/fleets/{slug}"
    "Create or change an agent fleet that a team answers for"
    struct SetFleet {
        slug: String,
        team: String,
        #[serde(default)]
        #[schemars(description = "Repositories the fleet may use; leave out for all")]
        repos: Option<BTreeSet<String>>,
        #[serde(default)]
        write_paths: Vec<RepoPath>,
        #[serde(default)]
        #[schemars(description = "Stop every agent in the fleet, giving the reason")]
        quarantine: Option<String>,
    }
    org AdminOrg => Fleet
}

impl Run for SetFleet {
    fn run(&self, cx: &mut Cx<'_, Self>) -> Result<Fleet, PlatformError> {
        validate_slug(&self.slug)?;
        let org_id = cx.target().id.clone();
        if load_team(cx.tx, &org_id, &self.team)?.is_none() {
            return Err(PlatformError::NotFound(format!("team {}", self.team)));
        }
        let repo_ids = match &self.repos {
            None => None,
            Some(names) => Some(repo_ids_by_name(cx.tx, &org_id, names)?),
        };
        let before = load_fleet(cx.tx, &org_id, &self.slug)?;
        let fleet = Fleet {
            slug: self.slug.clone(),
            team: self.team.clone(),
            repo_ids,
            write_paths: self.write_paths.clone(),
            quarantined: self.quarantine.is_some(),
            quarantine_reason: self.quarantine.clone(),
            created_at_ns: before.map_or(cx.now_ns, |f| f.created_at_ns),
        };
        let subject = Subject::Fleet {
            org_id: org_id.clone(),
            slug: fleet.slug.clone(),
        };
        cx.service.auth().revoke_all(cx.tx, &subject.key())?;
        cx.tx.put(FLEETS, &format!("{org_id}/{}", fleet.slug), &fleet)?;
        cx.emit(
            "fleet.changed",
            json!({ "fleet": fleet.slug, "quarantined": fleet.quarantined }),
        )?;
        Ok(fleet)
    }
}

operation! {
    "fleet.list" Get "/v1/orgs/{org}/fleets" "List agent fleets"
    struct ListFleets {
        #[serde(default)]
        after: Option<String>,
        #[serde(default)]
        limit: Option<u32>,
    }
    org ReadOrg => Page<Fleet>
}

impl Run for ListFleets {
    fn run(&self, cx: &mut Cx<'_, Self>) -> Result<Page<Fleet>, PlatformError> {
        let prefix = format!("{}/", cx.target().id);
        list_page(cx.tx, FLEETS, &prefix, self.after.as_deref(), self.limit, |_| true)
    }
}

operation! {
    "fleet.token" Post "/v1/orgs/{org}/fleets/{slug}/tokens"
    "Create a token for a fleet's lead agent"
    struct CreateFleetToken {
        slug: String,
        agent: oaktree_auth::AgentSpec,
        #[serde(default = "one_hour")]
        ttl_seconds: Ttl,
        #[serde(default)]
        bound_key: Option<oaktree_crypto::HybridPublicKey>,
    }
    org ReadOrg => IssuedToken, Secret
}

fn one_hour() -> Ttl {
    Ttl::hours(1)
}

impl Run for CreateFleetToken {
    fn run(&self, cx: &mut Cx<'_, Self>) -> Result<IssuedToken, PlatformError> {
        let org_id = cx.target().id.clone();
        let fleet = load_fleet(cx.tx, &org_id, &self.slug)?
            .filter(|fleet| !fleet.quarantined)
            .ok_or_else(|| PlatformError::NotFound(format!("active fleet {}", self.slug)))?;
        let account = account_of(cx.permit.subject())?.to_string();
        let sponsors = load_team(cx.tx, &org_id, &fleet.team)?
            .is_some_and(|team| team.members.contains(&account));
        if !cx.permit.is_person() || !(sponsors || cx.permit.may(Permissions::ADMIN_ORG)) {
            return Err(PlatformError::Blocked(format!(
                "only a member of team '{}' can start this fleet",
                fleet.team
            )));
        }
        let subject = Subject::Fleet {
            org_id: org_id.clone(),
            slug: fleet.slug.clone(),
        };
        let auth = cx.service.auth();
        let own = cx.permit.token();
        let wanted = Narrowing {
            org_id: Some(org_id.clone()),
            repo_id: None,
            permissions: Role::Write.permissions(),
            write_paths: fleet.write_paths,
        };
        if !own.claims.limits.permissions.contains(wanted.permissions) {
            return Err(PlatformError::Blocked(
                "this token may do less than the fleet; start it with a token that may do as much"
                    .to_string(),
            ));
        }
        let mut revocable_by =
            vec![format!("account:{account}"), membership_name(&org_id, &account)];
        if sponsors {
            revocable_by.push(team_place_name(&org_id, &fleet.team, &account));
        }
        let lead = auth.issue(
            cx.tx,
            (!own.claims.ancestors.is_empty()).then_some(own),
            NewToken {
                actor: subject.key(),
                subject,
                agent: None,
                limits: own.claims.limits.narrow(wanted)?,
                via_installation: None,
                bound_key_id: self.bound_key.as_ref().map(|key| key.key_id),
                ttl: self.ttl_seconds,
                revocable_by,
            },
            cx.now_ns,
        )?;
        let lead = auth.open_issued(&lead)?;
        Ok(auth.delegate(
            cx.tx,
            &lead,
            oaktree_auth::Delegation {
                agent: Some(self.agent.clone()),
                limits: lead.claims.limits.clone(),
                ttl: self.ttl_seconds,
                binding: oaktree_auth::Binding::AsBefore,
            },
            cx.now_ns,
        )?)
    }
}
