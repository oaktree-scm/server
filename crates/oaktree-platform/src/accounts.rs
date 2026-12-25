use crate::directory::{check_shown_name, find_org, repo_id_by_name, validate_slug};
use crate::operation::{Cx, Page, Run, list_page};
use crate::orgs::{Member, Role, drop_member, found_org, load_member};
use crate::repos::add_collaborator;
use crate::{PlatformError, PlatformService, operation, public_operation};
use oaktree_auth::{
    Account, AccountKey, AccountKind, AdminRepo, AgentSpec, Binding, Delegation, DeviceLoginStarted, IssuedToken,
    KeyProof, Narrowing, OrgName, Permissions, ProofKeyRequest, RepoName, RepoRef, Subject, Ttl,
    account_key_name, active_account, approve_device_login, check_sign_in, find_device_login, finish_device_login, load_account,
    random_id, save_account, start_device_login,
};
use oaktree_core::RepoPath;
use oaktree_crypto::{HybridKemPublicKey, HybridPublicKey, HybridSignature, SealedEnvelope};
use oaktree_storage::Transaction;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::json;

const CODES: &str = "sys.enrollment_codes";
const OPERATOR: &str = "sys.operator";
const SESSION: Ttl = Ttl::hours(1);

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct KeyView {
    pub key_id: String,
    pub label: String,
    pub permissions: Permissions,
    pub write_paths: Vec<RepoPath>,
    pub org_id: Option<String>,
    pub repo_id: Option<String>,
    pub added_at_ns: i64,
    pub expires_at_ns: Option<i64>,
    pub removed: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct AccountView {
    pub id: String,
    pub display_name: String,
    #[serde(flatten)]
    pub kind: AccountKind,
    pub platform_admin: bool,
    pub disabled: bool,
    pub created_at_ns: i64,
    pub keys: Vec<KeyView>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct Profile {
    pub id: String,
    pub display_name: String,
    #[serde(flatten)]
    pub kind: AccountKind,
    pub signing_keys: Vec<HybridPublicKey>,
}

impl From<&AccountKey> for KeyView {
    fn from(key: &AccountKey) -> Self {
        Self {
            key_id: key.public_key.key_id_hex(),
            label: key.label.clone(),
            permissions: key.limits.permissions,
            write_paths: key.limits.write_paths.clone(),
            org_id: key.limits.org_id.clone(),
            repo_id: key.limits.repo_id.clone(),
            added_at_ns: key.added_at_ns,
            expires_at_ns: key.expires_at_ns,
            removed: key.removed_at_ns.is_some(),
        }
    }
}

impl From<Account> for AccountView {
    fn from(account: Account) -> Self {
        Self {
            keys: account.keys.iter().map(KeyView::from).collect(),
            id: account.id,
            display_name: account.display_name,
            kind: account.kind,
            platform_admin: account.platform_admin,
            disabled: account.disabled,
            created_at_ns: account.created_at_ns,
        }
    }
}

pub(crate) fn own_account(tx: &mut Transaction, subject: &Subject) -> Result<Account, PlatformError> {
    match subject {
        Subject::Account { id } => Ok(active_account(tx, id)?),
        _ => Err(PlatformError::Blocked("this token doesn't belong to an account".to_string())),
    }
}

fn unmanaged_account(tx: &mut Transaction, subject: &Subject) -> Result<Account, PlatformError> {
    let account = own_account(tx, subject)?;
    match account.managed_by {
        Some(_) => Err(PlatformError::Blocked(
            "your organization manages this account; sign in through it on each machine".to_string(),
        )),
        None => Ok(account),
    }
}

pub fn open_account(
    tx: &mut Transaction,
    id: &str,
    display_name: String,
    public_key: HybridPublicKey,
    platform_admin: bool,
    now_ns: i64,
) -> Result<Account, PlatformError> {
    validate_slug(id)?;
    check_shown_name(&display_name)?;
    if id.starts_with("svc.") {
        return Err(PlatformError::Validation(
            "names starting with 'svc.' are kept for service accounts".to_string(),
        ));
    }
    if load_account(tx, id)?.is_some() {
        return Err(PlatformError::Conflict(format!("the name '{id}' is taken")));
    }
    found_org(tx, id, display_name.clone(), id, true, now_ns)?;
    let account = Account {
        id: id.to_string(),
        display_name,
        kind: AccountKind::Person,
        keys: vec![first_key(public_key, "first key", now_ns)],
        platform_admin,
        disabled: false,
        created_at_ns: now_ns,
        managed_by: None,
    };
    save_account(tx, &account)?;
    Ok(account)
}

fn first_key(public_key: HybridPublicKey, label: &str, now_ns: i64) -> AccountKey {
    AccountKey {
        public_key,
        label: label.to_string(),
        limits: Narrowing::unrestricted(Permissions::all()),
        added_at_ns: now_ns,
        expires_at_ns: None,
        removed_at_ns: None,
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Limits {
    #[serde(default)]
    #[schemars(description = "Only this organization")]
    pub org: Option<String>,
    #[serde(default)]
    #[schemars(description = "Only this repository of that organization")]
    pub repo: Option<String>,
    #[serde(default)]
    #[schemars(description = "Only these permissions")]
    pub permissions: Option<Permissions>,
    #[serde(default)]
    #[schemars(description = "Changes only under these paths")]
    pub write_paths: Vec<RepoPath>,
}

impl Limits {
    pub fn resolve(
        &self,
        tx: &mut Transaction,
        held: Permissions,
    ) -> Result<Narrowing, PlatformError> {
        let org_id = match &self.org {
            Some(slug) => Some(find_org(tx, OrgName(slug))?.id),
            None => None,
        };
        let repo_id = match (&org_id, &self.repo) {
            (_, None) => None,
            (Some(org_id), Some(name)) => Some(
                repo_id_by_name(tx, org_id, name)?
                    .ok_or_else(|| PlatformError::NotFound(format!("repository {name}")))?,
            ),
            (None, Some(_)) => {
                return Err(PlatformError::Validation(
                    "name the organization as well as the repository".to_string(),
                ));
            }
        };
        Ok(Narrowing {
            org_id,
            repo_id,
            permissions: self.permissions.unwrap_or(held),
            write_paths: self.write_paths.clone(),
        })
    }
}

operation! {
    "account.show" Get "/v1/account" "Show who you are signed in as and what this token may do"
    struct ShowAccount {}
    TokenScope UseToken => WhoAmI
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct WhoAmI {
    pub actor: String,
    pub sponsor: String,
    pub is_person: bool,
    pub permissions: Permissions,
    pub write_paths: Vec<RepoPath>,
    pub expires_at_ns: i64,
    pub account: Option<AccountView>,
}

impl Run for ShowAccount {
    fn run(&self, cx: &mut Cx<'_, Self>) -> Result<WhoAmI, PlatformError> {
        let claims = &cx.permit.token().claims;
        let account = own_account(cx.tx, &claims.subject).ok();
        let runs_it = account.as_ref().is_some_and(|account| account.platform_admin);
        let hidden = if runs_it { Permissions::NONE } else { Permissions::PLATFORM };
        Ok(WhoAmI {
            actor: claims.actor.clone(),
            sponsor: claims.subject.key(),
            is_person: cx.permit.is_person(),
            permissions: claims.limits.permissions.without(hidden),
            write_paths: claims.limits.write_paths.clone(),
            expires_at_ns: claims.expires_at_ns,
            account: account.map(Into::into),
        })
    }
}

operation! {
    "account.get" Get "/v1/accounts/{account}" "Show someone's public profile and signing keys"
    struct GetAccount { account: String }
    AccountScope UseAccount => Profile
}

impl Run for GetAccount {
    fn run(&self, cx: &mut Cx<'_, Self>) -> Result<Profile, PlatformError> {
        let account = load_account(cx.tx, &self.account)?
            .ok_or_else(|| PlatformError::NotFound(format!("account {}", self.account)))?;
        Ok(Profile {
            id: account.id,
            display_name: account.display_name,
            kind: account.kind,
            signing_keys: account.keys.into_iter().map(|key| key.public_key).collect(),
        })
    }
}

operation! {
    "account.list" Get "/v1/accounts" "List every account"
    struct ListAccounts {
        #[serde(default)]
        after: Option<String>,
        #[serde(default)]
        limit: Option<u32>,
    }
    PlatformScope AdminPlatform => Page<AccountView>
}

impl Run for ListAccounts {
    fn run(&self, cx: &mut Cx<'_, Self>) -> Result<Page<AccountView>, PlatformError> {
        let all = |_: &Account| true;
        let page: Page<Account> =
            list_page(cx.tx, "sys.accounts", "", self.after.as_deref(), self.limit, all)?;
        Ok(page.map(Into::into))
    }
}

operation! {
    "account.update" Patch "/v1/account" "Change your display name"
    struct UpdateAccount { display_name: String }
    AccountScope ManageAccount => AccountView
}

impl Run for UpdateAccount {
    fn run(&self, cx: &mut Cx<'_, Self>) -> Result<AccountView, PlatformError> {
        check_shown_name(&self.display_name)?;
        let mut account = own_account(cx.tx, cx.permit.subject())?;
        account.display_name.clone_from(&self.display_name);
        save_account(cx.tx, &account)?;
        Ok(account.into())
    }
}

operation! {
    "account.administer" Patch "/v1/accounts/{account}"
    "Enable or disable an account, or change its platform administrator status"
    struct AdministerAccount {
        account: String,
        #[serde(default)]
        disabled: Option<bool>,
        #[serde(default)]
        platform_admin: Option<bool>,
    }
    PlatformScope AdminPlatform => AccountView
}

impl Run for AdministerAccount {
    fn run(&self, cx: &mut Cx<'_, Self>) -> Result<AccountView, PlatformError> {
        let mut account = load_account(cx.tx, &self.account)?
            .ok_or_else(|| PlatformError::NotFound(format!("account {}", self.account)))?;
        if account.id == cx.actor() {
            return Err(PlatformError::Conflict(
                "ask another administrator to change your own account".to_string(),
            ));
        }
        account.disabled = self.disabled.unwrap_or(account.disabled);
        account.platform_admin = self.platform_admin.unwrap_or(account.platform_admin);
        save_account(cx.tx, &account)?;
        cx.service
            .auth()
            .revoke_all(cx.tx, &format!("account:{}", account.id))?;
        Ok(account.into())
    }
}

operation! {
    "key.add" Post "/v1/account/keys" "Add a key you can sign in and sign changes with"
    struct AddKey {
        public_key: HybridPublicKey,
        label: String,
        #[serde(default)]
        limits: Limits,
        #[serde(default)]
        ttl_seconds: Option<Ttl>,
    }
    AccountScope ManageAccount => KeyView
}

impl Run for AddKey {
    fn run(&self, cx: &mut Cx<'_, Self>) -> Result<KeyView, PlatformError> {
        check_shown_name(&self.label)?;
        let mut account = unmanaged_account(cx.tx, cx.permit.subject())?;
        let held = &cx.permit.token().claims.limits;
        let wanted = self.limits.resolve(cx.tx, held.permissions)?;
        let claims = &cx.permit.token().claims;
        let used = account.keys.iter().find(|key| Some(key.public_key.key_id) == claims.bound_key_id);
        let longest = used.map_or(Some(claims.expires_at_ns), |key| key.expires_at_ns);
        let asked = self.ttl_seconds.map(|ttl| ttl.after(cx.now_ns));
        let key = AccountKey {
            public_key: self.public_key.clone(),
            label: self.label.clone(),
            limits: held.narrow(wanted)?,
            added_at_ns: cx.now_ns,
            expires_at_ns: asked.into_iter().chain(longest).min(),
            removed_at_ns: None,
        };
        let view = KeyView::from(&key);
        account.add_key(key)?;
        save_account(cx.tx, &account)?;
        Ok(view)
    }
}

operation! {
    "key.remove" Delete "/v1/account/keys/{key_id}"
    "Remove a key and end every session that used it"
    struct RemoveKey { key_id: String }
    AccountScope ManageAccount => KeyView
}

impl Run for RemoveKey {
    fn run(&self, cx: &mut Cx<'_, Self>) -> Result<KeyView, PlatformError> {
        let mut account = own_account(cx.tx, cx.permit.subject())?;
        let usable = account.keys.iter().filter(|k| k.is_usable(cx.now_ns)).count();
        let key = account
            .keys
            .iter_mut()
            .find(|k| k.public_key.key_id_hex() == self.key_id && k.removed_at_ns.is_none())
            .ok_or_else(|| PlatformError::NotFound(format!("key {}", self.key_id)))?;
        if usable <= 1 && key.is_usable(cx.now_ns) {
            return Err(PlatformError::Conflict(
                "this is your only key; add another before removing it".to_string(),
            ));
        }
        key.removed_at_ns = Some(cx.now_ns);
        let view = KeyView::from(&*key);
        let name = account_key_name(&account.id, &key.public_key.key_id);
        save_account(cx.tx, &account)?;
        cx.service.auth().revoke_all(cx.tx, &name)?;
        Ok(view)
    }
}

operation! {
    "device.approve" Post "/v1/account/devices"
    "Approve a sign-in that another machine started, using the code it shows"
    struct ApproveDevice {
        user_code: String,
        #[serde(default)]
        limits: Limits,
    }
    AccountScope ManageAccount => ApprovedDevice
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct ApprovedDevice {
    pub label: String,
    pub key_id: String,
    pub permissions: Permissions,
}

impl Run for ApproveDevice {
    fn run(&self, cx: &mut Cx<'_, Self>) -> Result<ApprovedDevice, PlatformError> {
        if !cx.permit.is_person() {
            return Err(PlatformError::Blocked("a person has to approve this".to_string()));
        }
        let mut account = unmanaged_account(cx.tx, cx.permit.subject())?;
        let (_, login) = find_device_login(cx.tx, &self.user_code, cx.now_ns)?;
        let held = &cx.permit.token().claims.limits;
        let wanted = self.limits.resolve(cx.tx, held.permissions)?;
        let limits = held.narrow(wanted)?;
        approve_device_login(cx.tx, &self.user_code, &mut account, &limits, None, cx.now_ns)?;
        Ok(ApprovedDevice {
            label: login.label,
            key_id: login.public_key.key_id_hex(),
            permissions: limits.permissions.intersect(login.wanted),
        })
    }
}

operation! {
    "token.create" Post "/v1/tokens"
    "Create a narrower token from yours, for example to give to an agent"
    struct CreateToken {
        #[serde(default)]
        #[schemars(description = "Give the token to a new agent that acts under your name")]
        agent: Option<AgentSpec>,
        #[serde(default)]
        limits: Limits,
        #[serde(default = "session")]
        ttl_seconds: Ttl,
        #[serde(default)]
        #[schemars(description = "Only usable together with this key")]
        bound_key: Option<HybridPublicKey>,
        #[serde(default)]
        #[schemars(
            description = "Usable without any key, as container tools need; keep it like a password"
        )]
        loose: bool,
    }
    TokenScope UseToken => IssuedToken, Secret
}

fn session() -> Ttl {
    SESSION
}

impl Run for CreateToken {
    fn run(&self, cx: &mut Cx<'_, Self>) -> Result<IssuedToken, PlatformError> {
        let token = cx.permit.token();
        let limits = self.limits.resolve(cx.tx, token.claims.limits.permissions)?;
        Ok(cx.service.auth().delegate(
            cx.tx,
            token,
            Delegation {
                agent: self.agent.clone(),
                limits,
                ttl: self.ttl_seconds,
                binding: match (&self.bound_key, self.loose) {
                    (Some(_), true) => {
                        return Err(PlatformError::Validation(
                            "a token can't be bound to a key and loose".to_string(),
                        ));
                    }
                    (Some(key), false) => Binding::To(key.key_id),
                    (None, true) => Binding::Loose,
                    (None, false) => Binding::AsBefore,
                },
            },
            cx.now_ns,
        )?)
    }
}

operation! {
    "token.proof_key" Post "/v1/tokens/proof-key"
    "Get a key that proves requests made with this token quickly, sealed so that only you can open it"
    struct AskForProofKey {
        public_key: HybridPublicKey,
        seal_to: HybridKemPublicKey,
        signature: HybridSignature,
    }
    TokenScope UseToken => SealedEnvelope, ByItself
}

impl Run for AskForProofKey {
    fn run(&self, cx: &mut Cx<'_, Self>) -> Result<SealedEnvelope, PlatformError> {
        Ok(cx.service.auth().proof_key(
            cx.permit.token(),
            &ProofKeyRequest {
                public_key: self.public_key.clone(),
                seal_to: self.seal_to.clone(),
                signature: self.signature.clone(),
            },
        )?)
    }
}

operation! {
    "token.list" Get "/v1/tokens" "List tokens that act under your name"
    struct ListTokens {
        #[serde(default)]
        after: Option<String>,
        #[serde(default)]
        limit: Option<u32>,
    }
    TokenScope UseToken => Page<oaktree_auth::TokenRecord>
}

impl Run for ListTokens {
    fn run(&self, cx: &mut Cx<'_, Self>) -> Result<Page<oaktree_auth::TokenRecord>, PlatformError> {
        let prefix = format!("{}/", cx.permit.sponsor());
        let now = cx.now_ns;
        list_page(
            cx.tx,
            oaktree_auth::TOKEN_RECORDS,
            &prefix,
            self.after.as_deref(),
            self.limit,
            |record: &oaktree_auth::TokenRecord| record.expires_at_ns >= now,
        )
    }
}

operation! {
    "token.revoke" Delete "/v1/tokens/{token_id}"
    "Revoke one of your tokens and everything created from it"
    struct RevokeToken { token_id: String }
    TokenScope UseToken => oaktree_auth::TokenRecord
}

impl Run for RevokeToken {
    fn run(&self, cx: &mut Cx<'_, Self>) -> Result<oaktree_auth::TokenRecord, PlatformError> {
        let place = format!("{}/{}", cx.permit.sponsor(), self.token_id);
        let record: oaktree_auth::TokenRecord = cx
            .tx
            .get(oaktree_auth::TOKEN_RECORDS, &place)?
            .ok_or_else(|| PlatformError::NotFound(format!("token {}", self.token_id)))?;
        let mine = &cx.permit.token().claims;
        let agent_may = mine.token_id == self.token_id
            || record.ancestors.contains(&mine.token_id);
        if (mine.agent.is_some() || mine.via_installation.is_some()) && !agent_may {
            return Err(PlatformError::Blocked(
                "an agent or an app can only revoke its own tokens and those it created".to_string(),
            ));
        }
        cx.service
            .auth()
            .revoke_token(cx.tx, &self.token_id, cx.now_ns)?;
        Ok(record)
    }
}

operation! {
    "account.sign_out" Post "/v1/account/sign-out"
    "End every session and revoke every token of your account"
    struct SignOutEverywhere {}
    AccountScope ManageAccount => u64
}

impl Run for SignOutEverywhere {
    fn run(&self, cx: &mut Cx<'_, Self>) -> Result<u64, PlatformError> {
        let sponsor = cx.permit.sponsor();
        Ok(cx.service.auth().revoke_all(cx.tx, &sponsor)?)
    }
}

operation! {
    "service_account.create" Post "/v1/orgs/{org}/service-accounts"
    "Create an account for automation that belongs to an organization"
    struct CreateServiceAccount {
        name: String,
        public_key: HybridPublicKey,
        role: Role,
        #[serde(default)]
        display_name: Option<String>,
        #[serde(default)]
        #[schemars(description = "Only one repository, or only some paths")]
        limits: Limits,
    }
    org AdminOrg => AccountView
}

impl Run for CreateServiceAccount {
    fn run(&self, cx: &mut Cx<'_, Self>) -> Result<AccountView, PlatformError> {
        validate_slug(&self.name)?;
        if self.role >= Role::Maintainer {
            return Err(PlatformError::Validation(
                "a service account can have at most the 'write' role".to_string(),
            ));
        }
        let org = cx.target().clone();
        let id = format!("svc.{}.{}", org.slug, self.name);
        if load_account(cx.tx, &id)?.is_some() {
            return Err(PlatformError::Conflict(format!("'{id}' already exists")));
        }
        let mut key = first_key(self.public_key.clone(), "service key", cx.now_ns);
        if self.limits.org.as_ref().is_some_and(|other| *other != org.slug) {
            return Err(PlatformError::Validation(format!("it can only work in '{}'", org.slug)));
        }
        let own = Limits {
            org: Some(org.slug.clone()),
            ..self.limits.clone()
        };
        let role = match &self.limits.repo {
            Some(name) => {
                let place = RepoName {
                    org: &org.slug,
                    repo: name,
                };
                let repo = cx.permit_for::<AdminRepo, RepoRef>(place)?.target().id.clone();
                add_collaborator(cx.tx, &repo, &id, self.role)?;
                Role::Member
            }
            None => self.role,
        };
        key.limits = own.resolve(cx.tx, self.role.permissions())?;
        if !self.role.permissions().contains(key.limits.permissions) {
            return Err(PlatformError::Validation("the role does not allow that much".to_string()));
        }
        let display_name = self.display_name.clone().unwrap_or_else(|| id.clone());
        check_shown_name(&display_name)?;
        let account = Account {
            display_name,
            id: id.clone(),
            kind: AccountKind::Service {
                org_id: org.id.clone(),
            },
            keys: vec![key],
            platform_admin: false,
            disabled: false,
            created_at_ns: cx.now_ns,
            managed_by: None,
        };
        save_account(cx.tx, &account)?;
        crate::orgs::enroll_member(
            cx.tx,
            &org.id,
            &Member {
                account: id,
                role,
                added_by: cx.actor().to_string(),
                added_at_ns: cx.now_ns,
            },
        )?;
        Ok(account.into())
    }
}

operation! {
    "service_account.remove" Delete "/v1/orgs/{org}/service-accounts/{account}"
    "Stop an account for automation, now and for good"
    struct RemoveServiceAccount {
        #[schemars(description = "Its whole name, such as 'svc.acme.deploy'")]
        account: String,
    }
    org AdminOrg => AccountView
}

impl Run for RemoveServiceAccount {
    fn run(&self, cx: &mut Cx<'_, Self>) -> Result<AccountView, PlatformError> {
        let org_id = cx.target().id.clone();
        let unknown = || PlatformError::NotFound(format!("service account '{}'", self.account));
        let mut account = load_account(cx.tx, &self.account)?.ok_or_else(unknown)?;
        if !matches!(&account.kind, AccountKind::Service { org_id: owner } if *owner == org_id) {
            return Err(unknown());
        }
        account.disabled = true;
        save_account(cx.tx, &account)?;
        cx.service.auth().revoke_all(cx.tx, &format!("account:{}", account.id))?;
        if load_member(cx.tx, &org_id, &account.id)?.is_some() {
            drop_member(cx.service.auth(), cx.tx, &org_id, &account.id)?;
        }
        cx.emit("service_account.removed", json!({ "account": account.id }))?;
        Ok(account.into())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct EnrollmentCode {
    recovers: Option<String>,
    #[serde(default)]
    platform_admin: bool,
    expires_at_ns: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct IssuedCode {
    pub code: String,
    pub expires_at_ns: i64,
}

operation! {
    "account.invite" Post "/v1/accounts/codes"
    "Create a one-time code to open an account, or to recover one that lost its keys"
    struct InviteAccount {
        #[serde(default)]
        recovers: Option<String>,
        #[serde(default = "three_days")]
        ttl_seconds: Ttl,
    }
    PlatformScope AdminPlatform => IssuedCode, Secret
}

fn three_days() -> Ttl {
    Ttl::days(3)
}

impl Run for InviteAccount {
    fn run(&self, cx: &mut Cx<'_, Self>) -> Result<IssuedCode, PlatformError> {
        if let Some(account) = &self.recovers {
            active_account(cx.tx, account)?;
        }
        issue_code(cx.tx, self.recovers.clone(), false, self.ttl_seconds, cx.now_ns)
    }
}

fn issue_code(
    tx: &mut Transaction,
    recovers: Option<String>,
    platform_admin: bool,
    ttl: Ttl,
    now_ns: i64,
) -> Result<IssuedCode, PlatformError> {
    let issued = IssuedCode {
        code: random_id()?,
        expires_at_ns: ttl.after(now_ns),
    };
    let record = EnrollmentCode {
        recovers,
        platform_admin,
        expires_at_ns: issued.expires_at_ns,
    };
    tx.put(CODES, &code_key(&issued.code), &record)?;
    Ok(issued)
}

impl PlatformService {
    pub fn first_operator_code(&self, now_ns: i64) -> Result<Option<IssuedCode>, PlatformError> {
        let (issued, _) = self.catalog().transact(|tx| -> Result<_, PlatformError> {
            if tx.get::<String>(OPERATOR, "first")?.is_some() {
                return Ok(None);
            }
            issue_code(tx, None, true, Ttl::days(7), now_ns).map(Some)
        })?;
        Ok(issued)
    }
}

fn code_key(code: &str) -> String {
    oaktree_crypto::hash_domain(oaktree_crypto::HashDomain::Token, code.trim().as_bytes()).to_hex()
}

fn take_code(
    tx: &mut Transaction,
    code: &str,
    now_ns: i64,
) -> Result<EnrollmentCode, PlatformError> {
    let key = code_key(code);
    let held = tx
        .get::<EnrollmentCode>(CODES, &key)?
        .filter(|held| now_ns <= held.expires_at_ns)
        .ok_or_else(|| PlatformError::Blocked("that code is wrong or has expired".to_string()))?;
    tx.delete(CODES, &key)?;
    Ok(held)
}

public_operation! {
    "account.register" Post "/v1/register"
    "Open an account with your public key"
    struct Register {
        account: String,
        public_key: HybridPublicKey,
        #[serde(default)]
        display_name: Option<String>,
        #[serde(default)]
        #[schemars(description = "Needed unless this installation has open sign-up")]
        code: Option<String>,
    }
    => AccountView, |input, cx| {
        let admin = match &input.code {
            Some(code) => {
                let held = take_code(cx.tx, code, cx.now_ns)?;
                if held.recovers.is_some() {
                    return Err(PlatformError::Validation(
                        "that is a recovery code; use it to recover the account".to_string(),
                    ));
                }
                held.platform_admin
            }
            None if cx.service.settings().open_sign_up => {
                cx.service.count_sign_up(cx.tx, cx.peer, cx.now_ns)?;
                false
            }
            None => {
                return Err(PlatformError::Blocked(
                    "you need an invitation code to open an account here; ask whoever runs this server, \
                     and give it as 'code'"
                        .to_string(),
                ));
            }
        };
        if admin && cx.tx.get::<String>(OPERATOR, "first")?.is_some() {
            return Err(PlatformError::Blocked("this installation has an operator".to_string()));
        }
        if admin {
            cx.tx.put(OPERATOR, "first", &input.account)?;
        }
        let name = input.display_name.clone().unwrap_or_else(|| input.account.clone());
        let key = input.public_key.clone();
        Ok(open_account(cx.tx, &input.account, name, key, admin, cx.now_ns)?.into())
    }
}

public_operation! {
    "account.recover" Post "/v1/recover"
    "Replace all keys of an account using a recovery code"
    struct Recover {
        code: String,
        public_key: HybridPublicKey,
    }
    => AccountView, |input, cx| {
        let id = take_code(cx.tx, &input.code, cx.now_ns)?.recovers.ok_or_else(|| {
            PlatformError::Validation("that code opens an account; it can't recover one".to_string())
        })?;
        let mut account = active_account(cx.tx, &id)?;
        for key in &mut account.keys {
            key.removed_at_ns.get_or_insert(cx.now_ns);
        }
        account.add_key(first_key(input.public_key.clone(), "recovered", cx.now_ns))?;
        save_account(cx.tx, &account)?;
        cx.service.auth().revoke_all(cx.tx, &format!("account:{id}"))?;
        Ok(account.into())
    }
}

public_operation! {
    "session.create" Post "/v1/sessions"
    "Sign in with a registered key"
    struct SignIn {
        proof: KeyProof,
        #[serde(default)]
        limits: Limits,
        #[serde(default = "session")]
        ttl_seconds: Ttl,
    }
    => IssuedToken, |input, cx| {
        let (account, key) = check_sign_in(cx.tx, &input.proof, cx.now_ns)?;
        let wanted = input.limits.resolve(cx.tx, key.limits.permissions)?;
        Ok(cx.service.auth().issue_for_account(
            cx.tx,
            &account,
            &key,
            Some(wanted),
            input.ttl_seconds.min(Ttl::hours(12)),
            cx.now_ns,
        )?)
    }
}

public_operation! {
    "device.start" Post "/v1/devices"
    "Start signing in a new machine; someone signed in approves the code it returns"
    struct StartDevice {
        public_key: HybridPublicKey,
        label: String,
        #[serde(default = "Permissions::everyday")]
        permissions: Permissions,
    }
    => DeviceLoginStarted, |input, cx| {
        check_shown_name(&input.label)?;
        let key = input.public_key.clone();
        Ok(start_device_login(
            cx.tx,
            key,
            input.label.clone(),
            input.permissions,
            cx.now_ns,
        )?)
    }
}

public_operation! {
    "device.finish" Post "/v1/devices/finish"
    "Ask whether the sign-in was approved; returns the account name once it was"
    struct FinishDevice { device_code: String }
    => Option<String>, |input, cx| {
        Ok(finish_device_login(cx.tx, &input.device_code, cx.now_ns)?)
    }
}
