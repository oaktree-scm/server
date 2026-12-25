use crate::directory::{check_note, repo_id_by_name};
use crate::egress::{Inbound, Outbound};
use crate::operation::{Cx, Run};
use crate::{PlatformError, PlatformService, operation, public_operation};
use oaktree_auth::{
    AuthError, FederationPolicy, IssuedToken, Issuer, Permissions, Ttl, delete_policy,
    list_policies, load_issuer, load_policy, random_id, save_issuer, save_policy,
    verify_external_jwt,
};
use oaktree_core::RepoPath;
use oaktree_crypto::JwkSet;
use oaktree_storage::Transaction;
use serde::Deserialize;
use serde::de::DeserializeOwned;
use serde_json::{Map, Value, json};
use std::collections::BTreeMap;
use std::time::Duration;

const KEYS_GOOD_FOR: Ttl = Ttl::hours(12);
const SOONEST_REFRESH: Ttl = Ttl::minutes(1);
const LONGEST_TOKEN: Ttl = Ttl::hours(1);
const FETCH_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Deserialize)]
struct Discovery {
    issuer: String,
    jwks_uri: String,
    #[serde(default)]
    authorization_endpoint: Option<String>,
    #[serde(default)]
    token_endpoint: Option<String>,
}

fn same_issuer(left: &str, right: &str) -> bool {
    left.trim_end_matches('/') == right.trim_end_matches('/')
}

impl PlatformService {
    pub fn call_json<T: DeserializeOwned>(
        &self,
        url: &str,
        form: Option<Vec<u8>>,
    ) -> Result<T, PlatformError> {
        let url = self.settings().egress.check_url(url)?;
        let host = url.host_str().unwrap_or_default().to_string();
        let mut headers = vec![("accept".to_string(), "application/json".to_string())];
        if form.is_some() {
            let kind = "application/x-www-form-urlencoded".to_string();
            headers.push(("content-type".to_string(), kind));
        }
        let failed = |reason: String| PlatformError::Unavailable(format!("{host}: {reason}"));
        let request = Outbound {
            asked_by: host.clone(),
            url,
            method: if form.is_some() { "POST" } else { "GET" }.to_string(),
            headers,
            body: form.unwrap_or_default(),
            timeout: FETCH_TIMEOUT,
        };
        let Inbound { status, body, .. } = self.egress().send(request).map_err(failed)?;
        if status != 200 {
            return Err(failed(format!("it answered with status {status}")));
        }
        serde_json::from_slice(&body).map_err(|e| failed(format!("its answer is unreadable: {e}")))
    }

    fn fetch_issuer(&self, url: &str, now_ns: i64) -> Result<Issuer, PlatformError> {
        let base = url.trim_end_matches('/');
        let found: Discovery =
            self.call_json(&format!("{base}/.well-known/openid-configuration"), None)?;
        if !same_issuer(&found.issuer, url) {
            return Err(PlatformError::Validation(format!(
                "{url} says it is really {}",
                found.issuer
            )));
        }
        let keys: JwkSet = self.call_json(&found.jwks_uri, None)?;
        Ok(Issuer {
            url: found.issuer,
            keys,
            authorization_endpoint: found.authorization_endpoint,
            token_endpoint: found.token_endpoint,
            fetched_at_ns: now_ns,
        })
    }

    pub fn issuer(
        &self,
        tx: &mut Transaction,
        url: &str,
        older_than: Ttl,
        now_ns: i64,
    ) -> Result<Issuer, PlatformError> {
        let held = load_issuer(tx, url)?;
        if let Some(held) = &held
            && now_ns < older_than.after(held.fetched_at_ns)
        {
            return Ok(held.clone());
        }
        match (self.fetch_issuer(url, now_ns), held) {
            (Ok(fresh), _) => {
                save_issuer(tx, &fresh)?;
                Ok(fresh)
            }
            (Err(_), Some(held)) if now_ns < Ttl::days(2).after(held.fetched_at_ns) => Ok(held),
            (Err(error), _) => Err(error),
        }
    }

    pub fn verify_from_issuer(
        &self,
        tx: &mut Transaction,
        issuer: &str,
        audience: &str,
        jwt: &str,
        now_ns: i64,
    ) -> Result<Map<String, Value>, PlatformError> {
        self.issuer(tx, issuer, KEYS_GOOD_FOR, now_ns)?;
        match verify_external_jwt(tx, issuer, audience, jwt, now_ns) {
            Err(AuthError::OidcInvalid(_)) => {
                self.issuer(tx, issuer, SOONEST_REFRESH, now_ns)?;
                Ok(verify_external_jwt(tx, issuer, audience, jwt, now_ns)?)
            }
            other => Ok(other?),
        }
    }
}

operation! {
    "federation.set" Put "/v1/orgs/{org}/federation"
    "Trust workloads that another system vouches for, without giving them a password"
    struct SetFederation {
        #[serde(default)]
        #[schemars(description = "The rule to change; leave out to add one")]
        id: Option<String>,
        #[schemars(description = "Address of the OpenID Connect issuer")]
        issuer: String,
        audience: String,
        #[schemars(description = "Who is trusted, such as 'repo:acme/app:*'")]
        subject: String,
        #[serde(default)]
        required_claims: BTreeMap<String, String>,
        #[serde(default)]
        repo: Option<String>,
        permissions: Permissions,
        #[serde(default)]
        write_paths: Vec<RepoPath>,
    }
    org AdminOrg => FederationPolicy
}

impl Run for SetFederation {
    fn run(&self, cx: &mut Cx<'_, Self>) -> Result<FederationPolicy, PlatformError> {
        cx.service.settings().egress.check_url(&self.issuer)?;
        let org_id = cx.target().id.clone();
        let refused = Permissions::PLATFORM
            .union(Permissions::ACCOUNT)
            .union(Permissions::ADMIN_ORG)
            .union(Permissions::RUNNER)
            .intersect(self.permissions);
        if !refused.is_empty() {
            return Err(PlatformError::Validation(format!("a workload can't have: {refused}")));
        }
        if self.subject.trim_matches(['*', '?']).is_empty() || self.audience.is_empty() {
            return Err(PlatformError::Validation(
                "say who is trusted and for which audience; '*' alone trusts anyone".to_string(),
            ));
        }
        for text in [&self.subject, &self.audience] {
            check_note(text)?;
        }
        let id = match &self.id {
            Some(id) if load_policy(cx.tx, id)?.org_id == org_id => id.clone(),
            Some(id) => return Err(PlatformError::NotFound(format!("federation rule {id}"))),
            None => format!("f_{}", random_id()?),
        };
        let repo_id = match &self.repo {
            Some(name) => Some(
                repo_id_by_name(cx.tx, &org_id, name)?
                    .ok_or_else(|| PlatformError::NotFound(format!("repository {name}")))?,
            ),
            None => None,
        };
        let policy = FederationPolicy {
            id,
            org_id,
            issuer: self.issuer.clone(),
            audience: self.audience.clone(),
            subject_pattern: self.subject.clone(),
            required_claims: self.required_claims.clone(),
            repo_id,
            permissions: self.permissions,
            write_paths: self.write_paths.clone(),
            longest_token: LONGEST_TOKEN,
        };
        save_policy(cx.tx, &policy)?;
        cx.emit("federation.set", json!({ "rule": policy }))?;
        Ok(policy)
    }
}

operation! {
    "federation.list" Get "/v1/orgs/{org}/federation" "List trusted outside workloads"
    struct ListFederation {}
    org AdminOrg => Vec<FederationPolicy>
}

impl Run for ListFederation {
    fn run(&self, cx: &mut Cx<'_, Self>) -> Result<Vec<FederationPolicy>, PlatformError> {
        let org_id = cx.target().id.clone();
        Ok(list_policies(cx.tx, &org_id)?)
    }
}

operation! {
    "federation.remove" Delete "/v1/orgs/{org}/federation/{id}"
    "Stop trusting an outside workload"
    struct RemoveFederation { id: String }
    org AdminOrg => ()
}

impl Run for RemoveFederation {
    fn run(&self, cx: &mut Cx<'_, Self>) -> Result<(), PlatformError> {
        let org_id = cx.target().id.clone();
        if load_policy(cx.tx, &self.id)?.org_id != org_id {
            return Err(PlatformError::NotFound(format!("federation rule {}", self.id)));
        }
        delete_policy(cx.tx, &self.id)?;
        cx.emit("federation.removed", json!({ "rule": self.id }))
    }
}

fn one_hour() -> Ttl {
    LONGEST_TOKEN
}

public_operation! {
    "federation.sign_in" Post "/v1/workload-tokens"
    "Exchange an identity token from another system for a token here"
    struct SignInWorkload {
        #[schemars(description = "Id of the rule that trusts this workload")]
        rule: String,
        identity_token: String,
        #[serde(default = "one_hour")]
        ttl_seconds: Ttl,
    }
    => IssuedToken, |input, cx| {
        let unknown = || AuthError::ImpersonationBlocked(input.rule.clone());
        let policy = load_policy(cx.tx, &input.rule).map_err(|_| unknown())?;
        let claims = cx.service.verify_from_issuer(
            cx.tx,
            &policy.issuer,
            &policy.audience,
            &input.identity_token,
            cx.now_ns,
        )?;
        let auth = cx.service.auth();
        Ok(auth.issue_for_workload(cx.tx, policy, &claims, input.ttl_seconds, cx.now_ns)?)
    }
}
