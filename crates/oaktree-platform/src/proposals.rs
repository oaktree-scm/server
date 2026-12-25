use crate::{PlatformError, registry};
use crate::directory::find_org;
use crate::issues::next_number;
use crate::operation::{Approval, Commits, Cx, Entry, Page, Run, list_page};
use crate::orgs::Org;
use oaktree_auth::{OrgName, Ttl};
use oaktree_core::validate_clean_text;
use oaktree_storage::Transaction;
use serde_json::json;
use std::collections::BTreeSet;
pub use oaktree_api::proposals::*;

const PROPOSALS: &str = "sys.proposals";
const OPEN_FOR: Ttl = Ttl::days(7);
const LONGEST_REASON: usize = 4096;
const MOST_INPUT: usize = 64 * 1024;
const ALWAYS_GUARDED: [&str; 2] = ["org.update", "member.set"];

fn find_operation(name: &str) -> Result<&'static Entry, PlatformError> {
    registry::find(name).ok_or_else(|| PlatformError::NotFound(format!("operation '{name}'")))
}

pub fn check_guard_list(names: &BTreeSet<String>) -> Result<(), PlatformError> {
    for name in names {
        let entry = find_operation(name)?;
        if entry.spec.reads() || entry.spec.commits != Commits::Together {
            return Err(PlatformError::Validation(format!(
                "'{name}' can't wait for a second person"
            )));
        }
    }
    Ok(())
}

pub fn needs_second_person(org: &Org, operation: &str) -> bool {
    let guarded = &org.second_person;
    guarded.contains(operation) || (!guarded.is_empty() && ALWAYS_GUARDED.contains(&operation))
}

fn place(org_id: &str, number: u64) -> String {
    format!("{org_id}/{number:012}")
}

fn load(tx: &mut Transaction, org_id: &str, number: u64) -> Result<Proposal, PlatformError> {
    tx.get(PROPOSALS, &place(org_id, number))?
        .ok_or_else(|| PlatformError::NotFound(format!("proposal {number}")))
}

impl Run for CreateProposal {
    fn run(&self, cx: &mut Cx<'_, Self>) -> Result<Proposal, PlatformError> {
        validate_clean_text(&self.reason, LONGEST_REASON)?;
        if serde_json::to_vec(&self.input)?.len() > MOST_INPUT {
            return Err(PlatformError::Validation("the input is too large".to_string()));
        }
        let org = find_org(cx.tx, OrgName(&self.org))?;
        if !needs_second_person(&org, &self.operation) {
            return Err(PlatformError::Conflict(format!(
                "'{}' doesn't need a second person here; just do it",
                self.operation
            )));
        }
        let entry = find_operation(&self.operation)?;
        let approval = Approval { org_id: &org.id };
        cx.service.catalog().look(|trial| {
            entry.invoke_inside(
                cx.service,
                trial,
                cx.caller,
                self.input.clone(),
                &approval,
                cx.now_ns,
            )
        })?;
        let proposal = Proposal {
            number: next_number(cx.tx, &org.id, "proposal")?,
            operation: self.operation.clone(),
            input: self.input.clone(),
            reason: self.reason.clone(),
            proposed_by: cx.actor().to_string(),
            sponsor: cx.permit.sponsor(),
            state: ProposalState::Open,
            created_at_ns: cx.now_ns,
            expires_at_ns: OPEN_FOR.after(cx.now_ns),
        };
        cx.tx.put(PROPOSALS, &place(&org.id, proposal.number), &proposal)?;
        cx.emit(
            "proposal.created",
            json!({ "proposal": proposal.number, "operation": proposal.operation }),
        )?;
        Ok(proposal)
    }
}

impl Run for ApproveProposal {
    fn run(&self, cx: &mut Cx<'_, Self>) -> Result<Carried, PlatformError> {
        let org_id = cx.target().id.clone();
        let mut proposal = load(cx.tx, &org_id, self.number)?;
        if proposal.state != ProposalState::Open || proposal.expires_at_ns <= cx.now_ns {
            return Err(PlatformError::Conflict("this proposal is no longer open".to_string()));
        }
        if !cx.permit.is_person() || cx.permit.sponsor() == proposal.sponsor {
            return Err(PlatformError::Blocked(
                "a person other than the one who proposed it must approve".to_string(),
            ));
        }
        let entry = find_operation(&proposal.operation)?;
        let approval = Approval { org_id: &org_id };
        let input = proposal.input.clone();
        let result =
            entry.invoke_inside(cx.service, cx.tx, cx.caller, input, &approval, cx.now_ns)?;
        proposal.state = ProposalState::Done {
            approved_by: cx.actor().to_string(),
            at_ns: cx.now_ns,
        };
        cx.tx.put(PROPOSALS, &place(&org_id, self.number), &proposal)?;
        cx.emit(
            "proposal.done",
            json!({
                "proposal": proposal.number,
                "operation": proposal.operation,
                "proposed_by": proposal.proposed_by,
            }),
        )?;
        Ok(Carried { proposal, result })
    }
}

impl Run for WithdrawProposal {
    fn run(&self, cx: &mut Cx<'_, Self>) -> Result<Proposal, PlatformError> {
        let org_id = cx.target().id.clone();
        let mut proposal = load(cx.tx, &org_id, self.number)?;
        if proposal.state != ProposalState::Open {
            return Err(PlatformError::Conflict("this proposal is no longer open".to_string()));
        }
        let own = cx.permit.sponsor() == proposal.sponsor;
        if !own && !cx.permit.may(oaktree_auth::Permissions::ADMIN_ORG) {
            return Err(PlatformError::Blocked(format!("'{}' proposed this", proposal.proposed_by)));
        }
        proposal.state = ProposalState::Withdrawn {
            by: cx.actor().to_string(),
        };
        cx.tx.put(PROPOSALS, &place(&org_id, self.number), &proposal)?;
        cx.emit("proposal.withdrawn", json!({ "proposal": proposal.number }))?;
        Ok(proposal)
    }
}

impl Run for ListProposals {
    fn run(&self, cx: &mut Cx<'_, Self>) -> Result<Page<Proposal>, PlatformError> {
        let prefix = format!("{}/", cx.target().id);
        let now = cx.now_ns;
        list_page(
            cx.tx,
            PROPOSALS,
            &prefix,
            self.after.as_deref(),
            self.limit,
            |one: &Proposal| {
                self.all || (one.state == ProposalState::Open && one.expires_at_ns > now)
            },
        )
    }
}
