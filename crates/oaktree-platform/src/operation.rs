use crate::{PlatformError, PlatformService, webhooks};
use crate::accounts::IssuedCode;
use crate::orgs::Role;
use crate::repos::add_collaborator;
use oaktree_api::ErrorKind;
use oaktree_auth::{Action, Caller, Permit, RepoRef, Scope};
use oaktree_iam::Iam;
use oaktree_iam::gate::{Host, self};
use oaktree_storage::{Committed, Transaction};
use serde::de::DeserializeOwned;
use serde_json::Value;
pub use oaktree_api::operation::*;
pub use oaktree_iam::gate::{Approval, Options, Outcome, PublicRun, Requester, Run};

pub type Cx<'a, O> = gate::Cx<'a, O, PlatformService>;
pub type PublicCx<'a> = gate::PublicCx<'a, PlatformService>;
pub type Entry = gate::Entry<PlatformService>;

impl Host for PlatformService {
    type Error = PlatformError;

    fn iam(&self) -> &Iam {
        self.iam()
    }

    fn kind(error: &PlatformError) -> ErrorKind {
        error.kind()
    }

    fn announce(tx: &mut Transaction, owner: &str) -> Result<(), PlatformError> {
        webhooks::announce(tx, owner)
    }

    fn share(
        tx: &mut Transaction,
        repo: &RepoRef,
        account: &str,
        role: Role,
    ) -> Result<(), PlatformError> {
        add_collaborator(tx, &repo.id, account, role)
    }
}

impl PlatformService {
    pub fn invoke<O: Run<Self>>(
        &self,
        caller: &Caller,
        input: &O,
        options: &Options,
        now_ns: i64,
    ) -> Result<(O::Output, Committed), PlatformError> {
        gate::invoke(self, caller, input, options, now_ns)
    }

    pub fn invoke_public<O: PublicRun<Self>>(
        &self,
        peer: &str,
        input: &O,
        dry_run: bool,
        now_ns: i64,
    ) -> Result<(O::Output, Committed), PlatformError> {
        gate::invoke_public(self, peer, input, dry_run, now_ns)
    }

    pub fn first_operator_code(&self, now_ns: i64) -> Result<Option<IssuedCode>, PlatformError> {
        Ok(self.iam().first_operator_code(now_ns)?)
    }

    pub fn forget_old_requests(&self, now_ns: i64) -> Result<usize, PlatformError> {
        Ok(self.iam().forget_old_requests(now_ns)?)
    }
}

pub fn emit_event<A: Action, S: Scope>(
    tx: &mut Transaction,
    permit: &Permit<A, S>,
    kind: &str,
    detail: Value,
    now_ns: i64,
) -> Result<(), PlatformError> {
    gate::emit_event::<PlatformService, _, _>(tx, permit, kind, detail, now_ns)
}

pub fn emit_as(
    tx: &mut Transaction,
    owner: &str,
    actor: &str,
    kind: &str,
    detail: Value,
    now_ns: i64,
) -> Result<(), PlatformError> {
    gate::emit_as::<PlatformService>(tx, owner, actor, kind, detail, now_ns)
}

pub fn list_page<T: DeserializeOwned>(
    tx: &mut Transaction,
    space: &str,
    prefix: &str,
    after: Option<&str>,
    limit: Option<u32>,
    keep: impl FnMut(&T) -> bool,
) -> Result<Page<T>, PlatformError> {
    Ok(gate::list_page(tx, space, prefix, after, limit, keep)?)
}
