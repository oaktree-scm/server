use crate::archive::{TrustedServer, distrust_server, trust_server, trusted_servers};
use crate::operation::{Cx, Operation, Page, Run, emit_as};
use crate::orgs::{Member, Role, enroll_member};
use crate::{PlatformError, operation, public_operation};
use oaktree_auth::{
    AuditEntry, AuditRecord, AuditVerification, OrgName, active_account, add_key_set, read_audit,
    verify_audit_log, write_audit,
};
use oaktree_crypto::{HybridPublicKey, JwkSet};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::json;

const PLATFORM: &str = "platform";
const SHORTEST_REASON: usize = 10;

fn audit_page<O: Operation>(
    cx: &mut Cx<'_, O>,
    owner: &str,
    after: Option<&str>,
    limit: Option<u32>,
) -> Result<Page<AuditEntry>, PlatformError> {
    let after = match after {
        Some(text) => text
            .parse()
            .map_err(|_| PlatformError::Validation(format!("'{text}' is not a position")))?,
        None => 0,
    };
    let size = Page::<AuditEntry>::size(limit);
    let found = read_audit(cx.tx, owner, after, size + 1)?;
    let keyed = found.into_iter().map(|entry| (entry.seq.to_string(), entry));
    Ok(Page::from_keyed(keyed.collect(), size))
}

macro_rules! audit_operations {
    ($list:literal $verify:literal $path:literal $verify_path:literal
     $list_op:ident $verify_op:ident $scope:ident $action:ident, |$cx:ident| $owner:expr) => {
        operation! {
            $list Get $path "See who did what, oldest first"
            struct $list_op {
                #[serde(default)]
                after: Option<String>,
                #[serde(default)]
                limit: Option<u32>,
            }
            $scope $action => Page<AuditEntry>
        }

        impl Run for $list_op {
            fn run(&self, $cx: &mut Cx<'_, Self>) -> Result<Page<AuditEntry>, PlatformError> {
                let owner: String = $owner;
                audit_page($cx, &owner, self.after.as_deref(), self.limit)
            }
        }

        operation! {
            $verify Get $verify_path "Check that nobody changed or removed audit entries"
            struct $verify_op {}
            $scope $action => AuditVerification
        }

        impl Run for $verify_op {
            fn run(&self, $cx: &mut Cx<'_, Self>) -> Result<AuditVerification, PlatformError> {
                let owner: String = $owner;
                Ok(verify_audit_log($cx.service.catalog(), $cx.service.keys(), &owner)?)
            }
        }
    };
}

audit_operations! {
    "audit.repo" "audit.verify_repo"
    "/v1/repos/{org}/{repo}/audit" "/v1/repos/{org}/{repo}/audit/verification"
    RepoAudit VerifyRepoAudit repo ReadAudit, |cx| cx.target().id.clone()
}

audit_operations! {
    "audit.org" "audit.verify_org"
    "/v1/orgs/{org}/audit" "/v1/orgs/{org}/audit/verification"
    OrgAudit VerifyOrgAudit org ReadAudit, |cx| cx.target().id.clone()
}

audit_operations! {
    "audit.platform" "audit.verify_platform"
    "/v1/admin/audit" "/v1/admin/audit/verification"
    PlatformAudit VerifyPlatformAudit PlatformScope AdminPlatform, |cx| PLATFORM.to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct KeySetView {
    pub id: u64,
    pub created_at_ns: i64,
    pub distrusted: bool,
    pub signer: HybridPublicKey,
}

fn key_sets<O: Operation>(cx: &Cx<'_, O>) -> Vec<KeySetView> {
    let sets = cx.service.keys().sets();
    sets.iter()
        .map(|set| KeySetView {
            id: set.id,
            created_at_ns: set.created_at_ns,
            distrusted: set.distrusted,
            signer: set.signer.public_key(),
        })
        .collect()
}

operation! {
    "keys.list" Get "/v1/admin/keys" "List this server's own keys"
    struct ListKeySets {}
    PlatformScope AdminPlatform => Vec<KeySetView>
}

impl Run for ListKeySets {
    fn run(&self, cx: &mut Cx<'_, Self>) -> Result<Vec<KeySetView>, PlatformError> {
        Ok(key_sets(cx))
    }
}

operation! {
    "keys.rotate" Post "/v1/admin/keys"
    "Start using new server keys; every server picks them up within seconds"
    struct RotateKeys {
        #[serde(default)]
        #[schemars(description = "The old keys leaked: reject everything they signed")]
        distrust_older: bool,
    }
    PlatformScope AdminPlatform => u64
}

impl Run for RotateKeys {
    fn run(&self, cx: &mut Cx<'_, Self>) -> Result<u64, PlatformError> {
        let root = cx.service.root_key();
        Ok(add_key_set(cx.tx, root, self.distrust_older, cx.now_ns)?.id)
    }
}

operation! {
    "server.trust" Put "/v1/admin/trusted-servers"
    "Accept repository archives made by another server"
    struct TrustServer {
        name: String,
        public_key: HybridPublicKey,
    }
    PlatformScope AdminPlatform => TrustedServer
}

impl Run for TrustServer {
    fn run(&self, cx: &mut Cx<'_, Self>) -> Result<TrustedServer, PlatformError> {
        let server = TrustedServer {
            name: self.name.clone(),
            public_key: self.public_key.clone(),
        };
        trust_server(cx.tx, &server)?;
        Ok(server)
    }
}

operation! {
    "server.distrust" Delete "/v1/admin/trusted-servers/{key_id}"
    "Stop accepting archives made by another server"
    struct DistrustServer { key_id: String }
    PlatformScope AdminPlatform => ()
}

impl Run for DistrustServer {
    fn run(&self, cx: &mut Cx<'_, Self>) -> Result<(), PlatformError> {
        distrust_server(cx.tx, &self.key_id)
    }
}

operation! {
    "server.trusted" Get "/v1/admin/trusted-servers" "List the servers whose archives are accepted"
    struct ListTrustedServers {}
    PlatformScope AdminPlatform => Vec<TrustedServer>
}

impl Run for ListTrustedServers {
    fn run(&self, cx: &mut Cx<'_, Self>) -> Result<Vec<TrustedServer>, PlatformError> {
        trusted_servers(cx.tx)
    }
}

operation! {
    "org.recover" Post "/v1/admin/orgs/{org}/owner"
    "Give an organization that lost all its owners a new one"
    struct RecoverOrg {
        org: String,
        account: String,
        #[schemars(description = "Recorded where the organization's owners can see it")]
        reason: String,
    }
    PlatformScope AdminPlatform => Member
}

impl Run for RecoverOrg {
    fn run(&self, cx: &mut Cx<'_, Self>) -> Result<Member, PlatformError> {
        if self.reason.trim().len() < SHORTEST_REASON {
            return Err(PlatformError::Validation("explain why, in a sentence".to_string()));
        }
        if !cx.permit.is_person() || self.account == cx.actor() {
            return Err(PlatformError::Blocked(
                "a person has to do this, and for somebody else".to_string(),
            ));
        }
        let org = crate::directory::find_org(cx.tx, OrgName(&self.org))?;
        let account = active_account(cx.tx, &self.account)?;
        let member = Member {
            account: account.id,
            role: Role::Owner,
            added_by: cx.actor().to_string(),
            added_at_ns: cx.now_ns,
        };
        enroll_member(cx.tx, &org.id, &member)?;
        let detail = json!({ "account": member.account, "reason": self.reason });
        let record = AuditRecord {
            timestamp_ns: cx.now_ns,
            actor: cx.actor().to_string(),
            sponsor: cx.permit.sponsor(),
            token_id: cx.permit.token().claims.token_id.clone(),
            action: "org.recover".to_string(),
            allowed: true,
            detail: detail.clone(),
        };
        write_audit(cx.tx, &org.id, &record)?;
        emit_as(cx.tx, &org.id, &record.actor, "org.recovered", detail, cx.now_ns)?;
        Ok(member)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct ServerInfo {
    pub version: String,
    pub public_url: String,
    pub open_sign_up: bool,
    #[schemars(description = "Keys that sign changes, releases and archives made here")]
    pub signing_keys: Vec<HybridPublicKey>,
    #[schemars(description = "Keys that sign identity tokens for jobs")]
    pub token_keys: JwkSet,
}

public_operation! {
    "server.info" Get "/v1/server" "Show this server's version and public keys"
    struct ShowServer {}
    => ServerInfo, |_input, cx| {
        let keys = cx.service.keys();
        let settings = cx.service.settings();
        Ok(ServerInfo {
            version: env!("CARGO_PKG_VERSION").to_string(),
            public_url: settings.public_url.clone(),
            open_sign_up: settings.open_sign_up,
            signing_keys: keys.trusted().map(|set| set.signer.public_key()).collect(),
            token_keys: keys.token_keys(),
        })
    }
}
