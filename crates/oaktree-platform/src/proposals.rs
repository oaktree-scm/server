use crate::directory::find_org;
use crate::issues::next_number;
use crate::operation::{Approval, Commits, Cx, Entry, Page, Run, list_page};
use crate::orgs::Org;
use crate::{PlatformError, operation, registry};
use oaktree_auth::{OrgName, Ttl};
use oaktree_core::validate_clean_text;
use oaktree_storage::Transaction;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use std::collections::BTreeSet;

const PROPOSALS: &str = "sys.proposals";
const OPEN_FOR: Ttl = Ttl::days(7);
const LONGEST_REASON: usize = 4096;
const MOST_INPUT: usize = 64 * 1024;

const ALWAYS_GUARDED: [&str; 2] = ["org.update", "member.set"];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum ProposalState {
    Open,
    Done { approved_by: String, at_ns: i64 },
    Withdrawn { by: String },
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct Proposal {
    pub number: u64,
    pub operation: String,
    pub input: Map<String, Value>,
    pub reason: String,
    pub proposed_by: String,
    pub sponsor: String,
    #[serde(flatten)]
    pub state: ProposalState,
    pub created_at_ns: i64,
    pub expires_at_ns: i64,
}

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

operation! {
    "proposal.create" Post "/v1/orgs/{org}/proposals"
    "Ask a second person to carry out something that needs two people"
    struct CreateProposal {
        #[schemars(description = "Such as 'repo.set_policy'")]
        operation: String,
        #[schemars(description = "What that operation is given")]
        input: Map<String, Value>,
        reason: String,
    }
    org ReadOrg => Proposal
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

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct Carried {
    pub proposal: Proposal,
    pub result: Value,
}

operation! {
    "proposal.approve" Post "/v1/orgs/{org}/proposals/{number}/approve"
    "Agree to a proposal and carry it out; you need the permission for it yourself"
    struct ApproveProposal { number: u64 }
    org ReadOrg => Carried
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

operation! {
    "proposal.withdraw" Delete "/v1/orgs/{org}/proposals/{number}"
    "Close a proposal without carrying it out"
    struct WithdrawProposal { number: u64 }
    org ReadOrg => Proposal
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

operation! {
    "proposal.list" Get "/v1/orgs/{org}/proposals" "List proposals waiting for a second person"
    struct ListProposals {
        #[serde(default)]
        #[schemars(description = "Also show the ones that are done, withdrawn or too old")]
        all: bool,
        #[serde(default)]
        after: Option<String>,
        #[serde(default)]
        limit: Option<u32>,
    }
    org ReadOrg => Page<Proposal>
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
