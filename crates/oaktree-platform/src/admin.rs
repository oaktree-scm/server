use crate::PlatformError;
use crate::archive::{TrustedServer, distrust_server, trust_server, trusted_servers};
use crate::operation::{Cx, Operation, Page, PublicCx, PublicRun, Run, emit_as};
use crate::orgs::{Member, Role, enroll_member};
use oaktree_auth::{
    AuditEntry, AuditRecord, AuditVerification, OrgName, active_account, add_key_set, read_audit,
    verify_audit_log, write_audit,
};
use serde_json::json;
pub use oaktree_api::admin::*;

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
    ($list_op:ident $verify_op:ident, |$cx:ident| $owner:expr) => {
        impl Run for $list_op {
            fn run(&self, $cx: &mut Cx<'_, Self>) -> Result<Page<AuditEntry>, PlatformError> {
                let owner: String = $owner;
                audit_page($cx, &owner, self.after.as_deref(), self.limit)
            }
        }

        impl Run for $verify_op {
            fn run(&self, $cx: &mut Cx<'_, Self>) -> Result<AuditVerification, PlatformError> {
                let owner: String = $owner;
                Ok(verify_audit_log($cx.service.catalog(), $cx.service.keys(), &owner)?)
            }
        }
    };
}

audit_operations! { RepoAudit VerifyRepoAudit, |cx| cx.target().id.clone() }

audit_operations! { OrgAudit VerifyOrgAudit, |cx| cx.target().id.clone() }

audit_operations! { PlatformAudit VerifyPlatformAudit, |cx| PLATFORM.to_string() }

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

impl Run for ListKeySets {
    fn run(&self, cx: &mut Cx<'_, Self>) -> Result<Vec<KeySetView>, PlatformError> {
        Ok(key_sets(cx))
    }
}

impl Run for RotateKeys {
    fn run(&self, cx: &mut Cx<'_, Self>) -> Result<u64, PlatformError> {
        let root = cx.service.root_key();
        Ok(add_key_set(cx.tx, root, self.distrust_older, cx.now_ns)?.id)
    }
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

impl Run for DistrustServer {
    fn run(&self, cx: &mut Cx<'_, Self>) -> Result<(), PlatformError> {
        distrust_server(cx.tx, &self.key_id)
    }
}

impl Run for ListTrustedServers {
    fn run(&self, cx: &mut Cx<'_, Self>) -> Result<Vec<TrustedServer>, PlatformError> {
        trusted_servers(cx.tx)
    }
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

impl PublicRun for ShowServer {
    fn run(&self, cx: &mut PublicCx<'_>) -> Result<ServerInfo, PlatformError> {
        let _input = self;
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
