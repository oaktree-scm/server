use crate::egress::Outbound;
use crate::operation::{Cx, Page, Run, list_page};
use crate::pipeline_spec::{check_patterns, matches_any};
use crate::redact::Redactor;
use crate::repos::Repo;
use crate::{PlatformError, PlatformService, operation};
use oaktree_crypto::{
    CryptoError, HybridKemPublicKey, KeyRing, SealedEnvelope, aead_open_dek, aead_seal_dek,
    fill_random,
};
use oaktree_storage::Transaction;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;
use zeroize::Zeroizing;

const SECRETS: &str = "repo.secrets";
const LARGEST_SECRET: usize = 64 * 1024;
const CALL_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct SecretInfo {
    pub name: String,
    pub environment: Option<String>,
    pub branches: Vec<String>,
    pub repo_ids: Option<BTreeSet<String>>,
    pub hosts: BTreeSet<String>,
    pub set_by: String,
    pub set_at_ns: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct StoredSecret {
    info: SecretInfo,
    wrapped_key: SealedEnvelope,
    nonce: [u8; 12],
    #[serde(with = "oaktree_crypto::encoding")]
    sealed: Vec<u8>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct SealedSecret {
    pub name: String,
    pub envelope: SealedEnvelope,
}

pub struct SecretUse<'a> {
    pub repo: &'a Repo,
    pub trusted: bool,
    pub on_branch: Option<&'a str>,
    pub environment: Option<&'a str>,
}

fn context(owner: &str, name: &str, what: &str) -> Vec<u8> {
    format!("oaktree.secret.v3:{what}:{owner}:{name}").into_bytes()
}

fn check_name(name: &str) -> Result<(), PlatformError> {
    let fine = !name.is_empty()
        && name.len() <= 128
        && !name.starts_with(|c: char| c.is_ascii_digit())
        && !name.starts_with("OAK_")
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_');
    if fine {
        Ok(())
    } else {
        Err(PlatformError::Validation(format!(
            "'{name}' can't be a secret name: use letters, digits and '_', and don't start with \
             a digit or 'OAK_'"
        )))
    }
}

fn seal(
    keys: &KeyRing,
    owner: &str,
    info: SecretInfo,
    value: &[u8],
) -> Result<StoredSecret, PlatformError> {
    let mut key = Zeroizing::new([0u8; 32]);
    fill_random(&mut *key)?;
    let (nonce, sealed) = aead_seal_dek(&key, &context(owner, &info.name, "value"), value)?;
    let wrapped_key = keys
        .current()
        .vault
        .public_key()
        .seal(&context(owner, &info.name, "key"), key.as_slice())?;
    Ok(StoredSecret {
        info,
        wrapped_key,
        nonce,
        sealed,
    })
}

impl StoredSecret {
    fn unwrap_key(
        &self,
        keys: &KeyRing,
        owner: &str,
    ) -> Result<Zeroizing<[u8; 32]>, PlatformError> {
        let set = keys
            .vault_by_id(&self.wrapped_key.recipient_key_id)
            .ok_or(CryptoError::KeyIdMismatch)?;
        let aad = context(owner, &self.info.name, "key");
        let raw = Zeroizing::new(set.vault.open(&aad, &self.wrapped_key)?);
        let key: [u8; 32] = raw
            .as_slice()
            .try_into()
            .map_err(|_| CryptoError::InvalidSecretKey)?;
        Ok(Zeroizing::new(key))
    }

    fn open(&self, keys: &KeyRing, owner: &str) -> Result<Zeroizing<Vec<u8>>, PlatformError> {
        let key = self.unwrap_key(keys, owner)?;
        let aad = context(owner, &self.info.name, "value");
        Ok(Zeroizing::new(aead_open_dek(&key, &self.nonce, &aad, &self.sealed)?))
    }

    fn available(&self, wanted: &SecretUse<'_>) -> Result<(), String> {
        let name = &self.info.name;
        if !wanted.trusted {
            return Err(format!("'{name}' is not given to code from outside the project"));
        }
        if let Some(ids) = &self.info.repo_ids
            && !ids.contains(&wanted.repo.id)
        {
            return Err(format!("'{name}' is not shared with this repository"));
        }
        if let Some(environment) = &self.info.environment
            && wanted.environment != Some(environment)
        {
            return Err(format!("'{name}' is only for deployments to '{environment}'"));
        }
        if !self.info.branches.is_empty()
            && !wanted
                .on_branch
                .is_some_and(|branch| matches_any(&self.info.branches, branch))
        {
            return Err(format!(
                "'{name}' is only for changes that landed on {}",
                self.info.branches.join(", ")
            ));
        }
        Ok(())
    }
}

fn find(
    tx: &mut Transaction,
    repo: &Repo,
    name: &str,
) -> Result<Option<(String, StoredSecret)>, PlatformError> {
    for owner in [&repo.id, &repo.org_id] {
        if let Some(secret) = tx.get::<StoredSecret>(SECRETS, &format!("{owner}/{name}"))? {
            return Ok(Some((owner.clone(), secret)));
        }
    }
    Ok(None)
}

pub fn open_secrets(
    tx: &mut Transaction,
    keys: &KeyRing,
    wanted: &SecretUse<'_>,
    names: &BTreeSet<String>,
) -> Result<BTreeMap<String, Zeroizing<Vec<u8>>>, PlatformError> {
    let mut opened = BTreeMap::new();
    for name in names {
        let (owner, secret) = find(tx, wanted.repo, name)?
            .ok_or_else(|| PlatformError::Blocked(format!("there is no secret '{name}'")))?;
        secret.available(wanted).map_err(PlatformError::Blocked)?;
        opened.insert(name.clone(), secret.open(keys, &owner)?);
    }
    Ok(opened)
}

pub fn job_secret_context(repo_id: &str, lease: &str, name: &str) -> Vec<u8> {
    format!("oaktree.job.secret.v1:{repo_id}:{lease}:{name}").into_bytes()
}

pub fn seal_for_runner(
    secrets: &BTreeMap<String, Zeroizing<Vec<u8>>>,
    recipient: &HybridKemPublicKey,
    repo_id: &str,
    lease: &str,
) -> Result<Vec<SealedSecret>, PlatformError> {
    secrets
        .iter()
        .map(|(name, value)| {
            Ok(SealedSecret {
                name: name.clone(),
                envelope: recipient.seal(&job_secret_context(repo_id, lease, name), value)?,
            })
        })
        .collect()
}

pub fn rewrap_secrets(
    tx: &mut Transaction,
    keys: &KeyRing,
    after: Option<&str>,
    limit: usize,
) -> Result<(usize, Option<String>), PlatformError> {
    let current = keys.current();
    let recipient = current.vault.public_key();
    let page: Vec<(String, StoredSecret)> = tx.list(SECRETS, "", after, limit)?;
    let next = (page.len() == limit)
        .then(|| page.last().map(|(key, _)| key.clone()))
        .flatten();
    let mut changed = 0;
    for (place, mut secret) in page {
        if secret.wrapped_key.recipient_key_id == recipient.key_id {
            continue;
        }
        let Some((owner, _)) = place.split_once('/') else {
            continue;
        };
        let key = secret.unwrap_key(keys, owner)?;
        secret.wrapped_key =
            recipient.seal(&context(owner, &secret.info.name, "key"), key.as_slice())?;
        tx.put(SECRETS, &place, &secret)?;
        changed += 1;
    }
    Ok((changed, next))
}

struct Setting<'a> {
    owner: &'a str,
    info: SecretInfo,
    value: &'a str,
}

fn set_secret(
    service: &PlatformService,
    tx: &mut Transaction,
    new: Setting<'_>,
) -> Result<SecretInfo, PlatformError> {
    check_name(&new.info.name)?;
    check_patterns(&new.info.branches)?;
    if new.value.is_empty() || new.value.len() > LARGEST_SECRET {
        return Err(PlatformError::Validation(format!(
            "a secret holds 1 to {LARGEST_SECRET} bytes"
        )));
    }
    let stored = seal(service.keys(), new.owner, new.info, new.value.as_bytes())?;
    tx.put(SECRETS, &format!("{}/{}", new.owner, stored.info.name), &stored)?;
    Ok(stored.info)
}

pub fn store_own_secret(
    service: &PlatformService,
    tx: &mut Transaction,
    owner: &str,
    name: &str,
    value: &str,
    now_ns: i64,
) -> Result<(), PlatformError> {
    let info = SecretInfo {
        name: name.to_string(),
        environment: None,
        branches: Vec::new(),
        repo_ids: None,
        hosts: BTreeSet::new(),
        set_by: "oaktree".to_string(),
        set_at_ns: now_ns,
    };
    let stored = seal(service.keys(), owner, info, value.as_bytes())?;
    Ok(tx.put(SECRETS, &format!("{owner}/{name}"), &stored)?)
}

pub fn open_own_secret(
    service: &PlatformService,
    tx: &mut Transaction,
    owner: &str,
    name: &str,
) -> Result<Option<Zeroizing<Vec<u8>>>, PlatformError> {
    match tx.get::<StoredSecret>(SECRETS, &format!("{owner}/{name}"))? {
        Some(held) => Ok(Some(held.open(service.keys(), owner)?)),
        None => Ok(None),
    }
}

fn list_secrets(
    tx: &mut Transaction,
    owner: &str,
    after: Option<&str>,
    limit: Option<u32>,
) -> Result<Page<SecretInfo>, PlatformError> {
    let page: Page<StoredSecret> =
        list_page(tx, SECRETS, &format!("{owner}/"), after, limit, |held: &StoredSecret| {
            !held.info.name.starts_with("OAK_")
        })?;
    Ok(page.map(|secret| secret.info))
}

fn delete_secret(tx: &mut Transaction, owner: &str, name: &str) -> Result<(), PlatformError> {
    let place = format!("{owner}/{name}");
    if tx.version_of(SECRETS, &place)?.is_none() {
        return Err(PlatformError::NotFound(format!("secret '{name}'")));
    }
    Ok(tx.delete(SECRETS, &place)?)
}

operation! {
    "secret.set" Put "/v1/repos/{org}/{repo}/secrets/{name}"
    "Store a secret for jobs; its value can never be read back"
    struct SetSecret {
        name: String,
        value: String,
        #[serde(default)]
        #[schemars(description = "Only for deployments to this environment")]
        environment: Option<String>,
        #[serde(default)]
        #[schemars(description = "Only for changes that landed on these branches")]
        branches: Vec<String>,
        #[serde(default)]
        #[schemars(description = "Hosts that 'secret call' may send it to")]
        hosts: BTreeSet<String>,
    }
    repo ManageSecrets => SecretInfo, Secret
}

impl Run for SetSecret {
    fn run(&self, cx: &mut Cx<'_, Self>) -> Result<SecretInfo, PlatformError> {
        let repo_id = cx.target().id.clone();
        let info = SecretInfo {
            name: self.name.clone(),
            environment: self.environment.clone(),
            branches: self.branches.clone(),
            repo_ids: None,
            hosts: self.hosts.clone(),
            set_by: cx.actor().to_string(),
            set_at_ns: cx.now_ns,
        };
        let new = Setting {
            owner: &repo_id,
            info,
            value: &self.value,
        };
        let info = set_secret(cx.service, cx.tx, new)?;
        cx.emit("secret.set", json!({ "name": info.name }))?;
        Ok(info)
    }
}

operation! {
    "secret.list" Get "/v1/repos/{org}/{repo}/secrets" "List secret names and who may use them"
    struct ListSecrets {
        #[serde(default)]
        after: Option<String>,
        #[serde(default)]
        limit: Option<u32>,
    }
    repo ManageSecrets => Page<SecretInfo>
}

impl Run for ListSecrets {
    fn run(&self, cx: &mut Cx<'_, Self>) -> Result<Page<SecretInfo>, PlatformError> {
        let repo_id = cx.target().id.clone();
        list_secrets(cx.tx, &repo_id, self.after.as_deref(), self.limit)
    }
}

operation! {
    "secret.delete" Delete "/v1/repos/{org}/{repo}/secrets/{name}" "Delete a secret"
    struct DeleteSecret { name: String }
    repo ManageSecrets => ()
}

impl Run for DeleteSecret {
    fn run(&self, cx: &mut Cx<'_, Self>) -> Result<(), PlatformError> {
        let repo_id = cx.target().id.clone();
        delete_secret(cx.tx, &repo_id, &self.name)?;
        cx.emit("secret.deleted", json!({ "name": self.name }))
    }
}

operation! {
    "org_secret.set" Put "/v1/orgs/{org}/secrets/{name}"
    "Store a secret for several repositories of an organization"
    struct SetOrgSecret {
        name: String,
        value: String,
        #[serde(default)]
        #[schemars(description = "Repositories that may use it; leave out for all")]
        repos: Option<BTreeSet<String>>,
        #[serde(default)]
        environment: Option<String>,
        #[serde(default)]
        branches: Vec<String>,
        #[serde(default)]
        hosts: BTreeSet<String>,
    }
    org AdminOrg => SecretInfo, Secret
}

impl Run for SetOrgSecret {
    fn run(&self, cx: &mut Cx<'_, Self>) -> Result<SecretInfo, PlatformError> {
        let org_id = cx.target().id.clone();
        let repo_ids = match &self.repos {
            Some(names) => Some(crate::directory::repo_ids_by_name(cx.tx, &org_id, names)?),
            None => None,
        };
        let info = SecretInfo {
            name: self.name.clone(),
            environment: self.environment.clone(),
            branches: self.branches.clone(),
            repo_ids,
            hosts: self.hosts.clone(),
            set_by: cx.actor().to_string(),
            set_at_ns: cx.now_ns,
        };
        let new = Setting {
            owner: &org_id,
            info,
            value: &self.value,
        };
        let info = set_secret(cx.service, cx.tx, new)?;
        cx.emit("secret.set", json!({ "name": info.name }))?;
        Ok(info)
    }
}

operation! {
    "org_secret.list" Get "/v1/orgs/{org}/secrets" "List an organization's secrets"
    struct ListOrgSecrets {
        #[serde(default)]
        after: Option<String>,
        #[serde(default)]
        limit: Option<u32>,
    }
    org AdminOrg => Page<SecretInfo>
}

impl Run for ListOrgSecrets {
    fn run(&self, cx: &mut Cx<'_, Self>) -> Result<Page<SecretInfo>, PlatformError> {
        let org_id = cx.target().id.clone();
        list_secrets(cx.tx, &org_id, self.after.as_deref(), self.limit)
    }
}

operation! {
    "org_secret.delete" Delete "/v1/orgs/{org}/secrets/{name}" "Delete an organization's secret"
    struct DeleteOrgSecret { name: String }
    org AdminOrg => ()
}

impl Run for DeleteOrgSecret {
    fn run(&self, cx: &mut Cx<'_, Self>) -> Result<(), PlatformError> {
        let org_id = cx.target().id.clone();
        delete_secret(cx.tx, &org_id, &self.name)?;
        cx.emit("secret.deleted", json!({ "name": self.name }))
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct CallResult {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: String,
}

operation! {
    "secret.call" Post "/v1/repos/{org}/{repo}/secrets/{name}/call"
    "Call an approved web address with a secret, without ever seeing the secret"
    struct CallWithSecret {
        name: String,
        url: String,
        #[serde(default = "get")]
        method: String,
        #[serde(default = "authorization")]
        #[schemars(description = "The header that carries the secret")]
        header: String,
        #[serde(default = "bearer")]
        #[schemars(description = "Text put before the secret in that header")]
        prefix: String,
        #[serde(default)]
        headers: BTreeMap<String, String>,
        #[serde(default)]
        body: String,
    }
    repo WriteRepo => CallResult, ByItself
}

fn get() -> String {
    "GET".to_string()
}

fn authorization() -> String {
    "authorization".to_string()
}

fn bearer() -> String {
    "Bearer ".to_string()
}

impl Run for CallWithSecret {
    fn run(&self, cx: &mut Cx<'_, Self>) -> Result<CallResult, PlatformError> {
        let repo = crate::repos::require_repo(cx.tx, &cx.permit.target().id)?;
        let (owner, secret) = find(cx.tx, &repo, &self.name)?
            .ok_or_else(|| PlatformError::NotFound(format!("secret '{}'", self.name)))?;
        let url = cx.service.settings().egress.check_url(&self.url)?;
        let host = url.host_str().unwrap_or_default().to_ascii_lowercase();
        let shared = secret
            .info
            .repo_ids
            .as_ref()
            .is_none_or(|ids| ids.contains(&repo.id));
        if !shared || !secret.info.hosts.iter().any(|h| h.eq_ignore_ascii_case(&host)) {
            return Err(PlatformError::Blocked(format!(
                "'{}' may not be sent to {host}",
                self.name
            )));
        }
        let is_limited = secret.info.environment.is_some() || !secret.info.branches.is_empty();
        if is_limited && !cx.permit.is_person() {
            return Err(PlatformError::Blocked(format!(
                "'{}' is only for some branches or environments, so only a person can use it here",
                self.name
            )));
        }
        if cx.dry_run {
            return Ok(CallResult {
                status: 0,
                headers: Vec::new(),
                body: String::new(),
            });
        }
        let detail = json!({ "name": self.name, "host": host, "method": self.method });
        cx.service.catalog().transact(|tx| {
            oaktree_auth::audit_permit(tx, cx.permit, "secret.call", detail.clone(), cx.now_ns)
        })?;
        let value = secret.open(cx.service.keys(), &owner)?;
        let text = std::str::from_utf8(&value)
            .map_err(|_| PlatformError::Validation("the secret is not text".to_string()))?;
        let mut headers: Vec<(String, String)> = self
            .headers
            .iter()
            .filter(|(name, _)| !name.eq_ignore_ascii_case(&self.header))
            .map(|(name, value)| (name.clone(), value.clone()))
            .collect();
        headers.push((self.header.clone(), format!("{}{text}", self.prefix)));
        let reply = cx
            .service
            .egress()
            .send(Outbound {
                asked_by: format!("org:{}", repo.org_id),
                url,
                method: self.method.clone(),
                headers,
                body: self.body.clone().into_bytes(),
                timeout: CALL_TIMEOUT,
            })
            .map_err(|e| PlatformError::Unavailable(format!("the call to {host} failed: {e}")))?;
        let hide = |bytes: &[u8]| {
            let clean = Redactor::new([value.as_slice()]).whole(bytes);
            String::from_utf8_lossy(&clean).into_owned()
        };
        Ok(CallResult {
            status: reply.status,
            headers: reply
                .headers
                .iter()
                .map(|(name, value)| (name.clone(), hide(value.as_bytes())))
                .collect(),
            body: hide(&reply.body),
        })
    }
}
