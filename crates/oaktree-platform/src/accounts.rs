use crate::{PlatformError, PlatformService};
use crate::directory::{check_shown_name, find_org, repo_id_by_name, validate_slug};
use crate::operation::{Cx, Page, PublicCx, PublicRun, Run, list_page};
use crate::orgs::{Member, Role, drop_member, found_org, load_member};
use crate::repos::add_collaborator;
use oaktree_auth::{
    AdminRepo, Binding, Delegation, IssuedToken, Narrow, Narrowing, OrgName, Permissions,
    ProofKeyRequest, RepoName, RepoRef, Subject, Ttl, account_key_name, active_account,
    add_account_key, approve_device_login, check_sign_in, find_device_login, finish_device_login,
    load_account, random_id, save_account, start_device_login,
};
use oaktree_crypto::{HybridPublicKey, SealedEnvelope};
use oaktree_storage::Transaction;
use serde::{Deserialize, Serialize};
use serde_json::json;
pub use oaktree_api::accounts::*;

const CODES: &str = "sys.enrollment_codes";
const OPERATOR: &str = "sys.operator";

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

pub fn resolve_limits(
    limits: &Limits,
    tx: &mut Transaction,
    held: Permissions,
) -> Result<Narrowing, PlatformError> {
    let org_id = match &limits.org {
        Some(slug) => Some(find_org(tx, OrgName(slug))?.id),
        None => None,
    };
    let repo_id = match (&org_id, &limits.repo) {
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
        permissions: limits.permissions.unwrap_or(held),
        write_paths: limits.write_paths.clone(),
    })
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

impl Run for ListAccounts {
    fn run(&self, cx: &mut Cx<'_, Self>) -> Result<Page<AccountView>, PlatformError> {
        let all = |_: &Account| true;
        let page: Page<Account> =
            list_page(cx.tx, "sys.accounts", "", self.after.as_deref(), self.limit, all)?;
        Ok(page.map(Into::into))
    }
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

impl Run for AddKey {
    fn run(&self, cx: &mut Cx<'_, Self>) -> Result<KeyView, PlatformError> {
        check_shown_name(&self.label)?;
        let mut account = unmanaged_account(cx.tx, cx.permit.subject())?;
        let held = &cx.permit.token().claims.limits;
        let wanted = resolve_limits(&self.limits, cx.tx, held.permissions)?;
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
        add_account_key(&mut account, key)?;
        save_account(cx.tx, &account)?;
        Ok(view)
    }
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

impl Run for ApproveDevice {
    fn run(&self, cx: &mut Cx<'_, Self>) -> Result<ApprovedDevice, PlatformError> {
        if !cx.permit.is_person() {
            return Err(PlatformError::Blocked("a person has to approve this".to_string()));
        }
        let mut account = unmanaged_account(cx.tx, cx.permit.subject())?;
        let (_, login) = find_device_login(cx.tx, &self.user_code, cx.now_ns)?;
        let held = &cx.permit.token().claims.limits;
        let wanted = resolve_limits(&self.limits, cx.tx, held.permissions)?;
        let limits = held.narrow(wanted)?;
        approve_device_login(cx.tx, &self.user_code, &mut account, &limits, None, cx.now_ns)?;
        Ok(ApprovedDevice {
            label: login.label,
            key_id: login.public_key.key_id_hex(),
            permissions: limits.permissions.intersect(login.wanted),
        })
    }
}

impl Run for CreateToken {
    fn run(&self, cx: &mut Cx<'_, Self>) -> Result<IssuedToken, PlatformError> {
        let token = cx.permit.token();
        let limits = resolve_limits(&self.limits, cx.tx, token.claims.limits.permissions)?;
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

impl Run for SignOutEverywhere {
    fn run(&self, cx: &mut Cx<'_, Self>) -> Result<u64, PlatformError> {
        let sponsor = cx.permit.sponsor();
        Ok(cx.service.auth().revoke_all(cx.tx, &sponsor)?)
    }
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
        key.limits = resolve_limits(&own, cx.tx, self.role.permissions())?;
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

impl PublicRun for Register {
    fn run(&self, cx: &mut PublicCx<'_>) -> Result<AccountView, PlatformError> {
        let input = self;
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

impl PublicRun for Recover {
    fn run(&self, cx: &mut PublicCx<'_>) -> Result<AccountView, PlatformError> {
        let input = self;
        let id = take_code(cx.tx, &input.code, cx.now_ns)?.recovers.ok_or_else(|| {
            PlatformError::Validation("that code opens an account; it can't recover one".to_string())
        })?;
        let mut account = active_account(cx.tx, &id)?;
        for key in &mut account.keys {
            key.removed_at_ns.get_or_insert(cx.now_ns);
        }
        add_account_key(&mut account, first_key(input.public_key.clone(), "recovered", cx.now_ns))?;
        save_account(cx.tx, &account)?;
        cx.service.auth().revoke_all(cx.tx, &format!("account:{id}"))?;
        Ok(account.into())
    }
}

impl PublicRun for SignIn {
    fn run(&self, cx: &mut PublicCx<'_>) -> Result<IssuedToken, PlatformError> {
        let input = self;
        let (account, key) = check_sign_in(cx.tx, &input.proof, cx.now_ns)?;
        let wanted = resolve_limits(&input.limits, cx.tx, key.limits.permissions)?;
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

impl PublicRun for StartDevice {
    fn run(&self, cx: &mut PublicCx<'_>) -> Result<DeviceLoginStarted, PlatformError> {
        let input = self;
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

impl PublicRun for FinishDevice {
    fn run(&self, cx: &mut PublicCx<'_>) -> Result<Option<String>, PlatformError> {
        let input = self;
        Ok(finish_device_login(cx.tx, &input.device_code, cx.now_ns)?)
    }
}
