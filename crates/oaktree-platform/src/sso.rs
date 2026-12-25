use crate::{PlatformError, PlatformService};
use crate::directory::{check_shown_name, find_org, validate_slug};
use crate::operation::{Cx, PublicCx, PublicRun, Run};
use crate::orgs::{Member, Org, Role, enroll_member, load_member, require_org};
use crate::secrets::{open_own_secret, store_own_secret};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use oaktree_auth::{
    Account, AccountKind, AuthError, Narrowing, OrgName, Permissions, Ttl, active_account,
    approve_device_login, find_device_login, link_account, linked_account, load_account, random_id,
    save_account,
};
use oaktree_crypto::{HashDomain, hash_domain, sha256};
use oaktree_storage::Transaction;
use serde::{Deserialize, Serialize};
use serde::de::DeserializeOwned;
use serde_json::{Map, Value, json};
use url::Url;
use url::form_urlencoded::Serializer;
pub use oaktree_api::sso::*;

const CONNECTIONS: &str = "sys.sso_connections";
const WAITING: &str = "sys.sso_waiting";
const CLIENT_SECRET: &str = "OAK_SSO_CLIENT_SECRET";
const TIME_TO_SIGN_IN: Ttl = Ttl::minutes(10);
const LONGEST_SESSION: Ttl = Ttl::days(30);
const ISSUER_GOOD_FOR: Ttl = Ttl::hours(12);
pub const CALLBACK_PATH: &str = "/v1/sso/callback";

#[derive(Serialize, Deserialize)]
struct Asked {
    org_id: String,
    user_code: String,
    verifier: String,
    nonce: String,
    expires_at_ns: i64,
}

#[derive(Serialize, Deserialize)]
struct Answered {
    org_id: String,
    user_code: String,
    account: String,
    expires_at_ns: i64,
}

fn hidden(secret: &str) -> String {
    hash_domain(HashDomain::Token, secret.as_bytes()).to_hex()
}

fn take<T: DeserializeOwned>(tx: &mut Transaction, code: &str) -> Result<T, PlatformError> {
    let place = hidden(code);
    let held = tx.get::<T>(WAITING, &place)?.ok_or_else(|| {
        PlatformError::Blocked("this sign-in is unknown or has expired; start again".to_string())
    })?;
    tx.delete(WAITING, &place)?;
    Ok(held)
}

fn in_time(expires_at_ns: i64, now_ns: i64) -> Result<(), PlatformError> {
    if now_ns <= expires_at_ns {
        Ok(())
    } else {
        Err(PlatformError::Blocked("this sign-in has expired; start again".to_string()))
    }
}

impl Run for SetSso {
    fn run(&self, cx: &mut Cx<'_, Self>) -> Result<Connection, PlatformError> {
        cx.service.settings().egress.check_url(&self.issuer)?;
        if self.role >= Role::Maintainer {
            return Err(PlatformError::Validation(
                "new people get at most the 'write' role; raise it for each person".to_string(),
            ));
        }
        let org_id = cx.target().id.clone();
        let connection = Connection {
            issuer: self.issuer.clone(),
            client_id: self.client_id.clone(),
            role: self.role,
            session_seconds: self.session_seconds.min(LONGEST_SESSION),
            domains: self.domains.iter().map(|d| d.to_ascii_lowercase()).collect(),
            trust_email: self.trust_email,
        };
        if let Some(secret) = &self.client_secret {
            store_own_secret(cx.service, cx.tx, &org_id, CLIENT_SECRET, secret, cx.now_ns)?;
        }
        cx.tx.put(CONNECTIONS, &org_id, &connection)?;
        cx.emit("sso.set", json!({ "connection": connection }))?;
        Ok(connection)
    }
}

impl Run for GetSso {
    fn run(&self, cx: &mut Cx<'_, Self>) -> Result<Option<Connection>, PlatformError> {
        let org_id = cx.target().id.clone();
        Ok(cx.tx.get(CONNECTIONS, &org_id)?)
    }
}

impl Run for RemoveSso {
    fn run(&self, cx: &mut Cx<'_, Self>) -> Result<(), PlatformError> {
        let org_id = cx.target().id.clone();
        cx.tx.delete(CONNECTIONS, &org_id)?;
        cx.emit("sso.removed", json!({}))
    }
}

fn connection_of(tx: &mut Transaction, org: &Org) -> Result<Connection, PlatformError> {
    tx.get(CONNECTIONS, &org.id)?
        .ok_or_else(|| PlatformError::NotFound(format!("company sign-in for '{}'", org.slug)))
}

impl PublicRun for StartSso {
    fn run(&self, cx: &mut PublicCx<'_>) -> Result<SignInPage, PlatformError> {
        let input = self;
        let org = find_org(cx.tx, OrgName(&input.org))?;
        let connection = connection_of(cx.tx, &org)?;
        find_device_login(cx.tx, &input.user_code, cx.now_ns)?;
        let issuer = cx.service.issuer(cx.tx, &connection.issuer, ISSUER_GOOD_FOR, cx.now_ns)?;
        let endpoint = issuer.authorization_endpoint.ok_or_else(|| {
            PlatformError::Unavailable("the identity provider has no sign-in page".to_string())
        })?;
        let mut url = cx.service.settings().egress.check_url(&endpoint)?;
        let state = format!("{}{}", random_id()?, random_id()?);
        let asked = Asked {
            org_id: org.id,
            user_code: input.user_code.clone(),
            verifier: format!("{}{}", random_id()?, random_id()?),
            nonce: random_id()?,
            expires_at_ns: TIME_TO_SIGN_IN.after(cx.now_ns),
        };
        let challenge = URL_SAFE_NO_PAD.encode(sha256(asked.verifier.as_bytes()));
        url.query_pairs_mut()
            .append_pair("response_type", "code")
            .append_pair("scope", "openid email profile")
            .append_pair("client_id", &connection.client_id)
            .append_pair("redirect_uri", &callback(cx.service)?)
            .append_pair("state", &state)
            .append_pair("nonce", &asked.nonce)
            .append_pair("code_challenge", &challenge)
            .append_pair("code_challenge_method", "S256");
        cx.tx.put(WAITING, &hidden(&state), &asked)?;
        Ok(SignInPage {
            url: url.into(),
            expires_at_ns: asked.expires_at_ns,
        })
    }
}

fn callback(service: &PlatformService) -> Result<String, PlatformError> {
    let base = Url::parse(&service.settings().public_url)
        .map_err(|e| PlatformError::Validation(format!("the public address is wrong: {e}")))?;
    Ok(base
        .join(CALLBACK_PATH)
        .map_err(|e| PlatformError::Validation(e.to_string()))?
        .into())
}

#[derive(Deserialize)]
struct TokenReply {
    id_token: String,
}

impl PublicRun for FinishSso {
    fn run(&self, cx: &mut PublicCx<'_>) -> Result<AskToConfirm, PlatformError> {
        let input = self;
        let asked: Asked = take(cx.tx, &input.state)?;
        in_time(asked.expires_at_ns, cx.now_ns)?;
        let org = require_org(cx.tx, &asked.org_id)?;
        let connection = connection_of(cx.tx, &org)?;
        let (_, login) = find_device_login(cx.tx, &asked.user_code, cx.now_ns)?;
        let claims = exchange(cx.service, cx.tx, &connection, &asked, &input.code, cx.now_ns)?;
        let account = account_for(cx.tx, &org, &connection, &claims, cx.now_ns)?;
        let confirm = format!("{}{}", random_id()?, random_id()?);
        let answered = Answered {
            org_id: org.id,
            user_code: asked.user_code.clone(),
            account: account.id.clone(),
            expires_at_ns: asked.expires_at_ns,
        };
        cx.tx.put(WAITING, &hidden(&confirm), &answered)?;
        Ok(AskToConfirm {
            account: account.id,
            label: login.label,
            user_code: login.user_code,
            confirm,
        })
    }
}

fn exchange(
    service: &PlatformService,
    tx: &mut Transaction,
    connection: &Connection,
    asked: &Asked,
    code: &str,
    now_ns: i64,
) -> Result<Map<String, Value>, PlatformError> {
    let issuer = service.issuer(tx, &connection.issuer, ISSUER_GOOD_FOR, now_ns)?;
    let endpoint = issuer.token_endpoint.ok_or_else(|| {
        PlatformError::Unavailable("the identity provider has no token address".to_string())
    })?;
    let mut form = Serializer::new(String::new());
    form.append_pair("grant_type", "authorization_code")
        .append_pair("code", code)
        .append_pair("redirect_uri", &callback(service)?)
        .append_pair("client_id", &connection.client_id)
        .append_pair("code_verifier", &asked.verifier);
    if let Some(secret) = open_own_secret(service, tx, &asked.org_id, CLIENT_SECRET)? {
        form.append_pair("client_secret", &String::from_utf8_lossy(&secret));
    }
    let reply: TokenReply = service.call_json(&endpoint, Some(form.finish().into_bytes()))?;
    let claims = service.verify_from_issuer(
        tx,
        &connection.issuer,
        &connection.client_id,
        &reply.id_token,
        now_ns,
    )?;
    if claims.get("nonce").and_then(Value::as_str) != Some(&asked.nonce) {
        return Err(AuthError::OidcInvalid("it answers another sign-in".to_string()).into());
    }
    Ok(claims)
}

fn account_for(
    tx: &mut Transaction,
    org: &Org,
    connection: &Connection,
    claims: &Map<String, Value>,
    now_ns: i64,
) -> Result<Account, PlatformError> {
    let text = |name: &str| claims.get(name).and_then(Value::as_str).unwrap_or_default();
    let email = text("email").to_ascii_lowercase();
    if !connection.domains.is_empty() {
        let verified = match claims.get("email_verified") {
            Some(Value::Bool(verified)) => *verified,
            Some(Value::String(verified)) => verified == "true",
            _ => connection.trust_email,
        };
        if !verified {
            return Err(PlatformError::Blocked(
                "your identity provider does not say that it verified your email address"
                    .to_string(),
            ));
        }
        let domain = email.rsplit_once('@').map(|(_, domain)| domain);
        if !domain.is_some_and(|d| connection.domains.iter().any(|held| held == d)) {
            return Err(PlatformError::Blocked(
                "your email address is not in a domain this organization accepts".to_string(),
            ));
        }
    }
    let subject = text("sub");
    if let Some(id) = linked_account(tx, &org.id, subject)? {
        let account = active_account(tx, &id)?;
        if load_member(tx, &org.id, &id)?.is_none() {
            return Err(PlatformError::Blocked(format!("'{id}' was removed from this organization")));
        }
        return Ok(account);
    }
    let wanted = [text("preferred_username"), &email]
        .into_iter()
        .find(|name| !name.is_empty())
        .unwrap_or("person")
        .split('@')
        .next()
        .unwrap_or_default()
        .to_ascii_lowercase();
    let clean: String = wanted
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
        .take(40)
        .collect();
    let clean = match clean.trim_matches('-') {
        "" => "person",
        fine => fine,
    };
    let mut id = format!("{clean}.{}", org.slug);
    let mut count = 1;
    while load_account(tx, &id)?.is_some() {
        count += 1;
        id = format!("{clean}-{count}.{}", org.slug);
    }
    validate_slug(&id)?;
    let display_name = match text("name") {
        name if check_shown_name(name).is_ok() => name.to_string(),
        _ => id.clone(),
    };
    let account = Account {
        id: id.clone(),
        display_name,
        kind: AccountKind::Person,
        keys: Vec::new(),
        platform_admin: false,
        disabled: false,
        created_at_ns: now_ns,
        managed_by: Some(org.id.clone()),
    };
    save_account(tx, &account)?;
    link_account(tx, &org.id, subject, &id)?;
    enroll_member(
        tx,
        &org.id,
        &Member {
            account: id,
            role: connection.role,
            added_by: "sso".to_string(),
            added_at_ns: now_ns,
        },
    )?;
    Ok(account)
}

impl PublicRun for ConfirmSso {
    fn run(&self, cx: &mut PublicCx<'_>) -> Result<(), PlatformError> {
        let input = self;
        let answered: Answered = take(cx.tx, &input.confirm)?;
        in_time(answered.expires_at_ns, cx.now_ns)?;
        let org = require_org(cx.tx, &answered.org_id)?;
        let connection = connection_of(cx.tx, &org)?;
        let mut account = active_account(cx.tx, &answered.account)?;
        for key in &mut account.keys {
            if !key.is_usable(cx.now_ns) {
                key.removed_at_ns.get_or_insert(cx.now_ns);
            }
        }
        Ok(approve_device_login(
            cx.tx,
            &answered.user_code,
            &mut account,
            &Narrowing::unrestricted(Permissions::everyday()),
            Some(connection.session_seconds.after(cx.now_ns)),
            cx.now_ns,
        )?)
    }
}

#[derive(Deserialize)]
struct Expiring {
    expires_at_ns: i64,
}

impl PlatformService {
    pub fn forget_old_sign_ins(&self, now_ns: i64) -> Result<usize, PlatformError> {
        let over = |_: &str, held: &Expiring| held.expires_at_ns < now_ns;
        Ok(self.catalog().sweep(WAITING, over)?)
    }
}
