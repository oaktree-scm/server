use crate::{PlatformError, PlatformService};
use crate::orgs::require_org;
use crate::proposals::needs_second_person;
use crate::webhooks::announce;
use oaktree_auth::{Action, AuthError, Caller, Granted, Permit, Scope, Ttl, audit_permit};
use oaktree_crypto::{HashDomain, ObjectId, hash_domain};
use oaktree_storage::{Committed, NewEvent, Transaction};
use schemars::Schema;
use serde::{Deserialize, Serialize};
use serde::de::DeserializeOwned;
use serde_json::{Map, Value};
use std::ops::ControlFlow;
pub use oaktree_api::operation::*;

const IDEMPOTENCY: &str = "log.idempotency";
const IDEMPOTENCY_WINDOW: Ttl = Ttl::hours(24);

pub trait Run: Operation<Scope: Granted> {
    fn run(&self, cx: &mut Cx<'_, Self>) -> Result<Self::Output, PlatformError>;
}

pub struct Cx<'a, O: Operation> {
    pub service: &'a PlatformService,
    pub tx: &'a mut Transaction,
    pub caller: &'a Caller,
    pub permit: &'a Permit<O::Action, O::Scope>,
    pub now_ns: i64,
    pub dry_run: bool,
}

impl<O: Operation> Cx<'_, O> {
    pub fn target(&self) -> &O::Scope {
        self.permit.target()
    }

    pub fn actor(&self) -> &str {
        self.permit.actor()
    }

    pub fn permit_for<A: Action, S: Granted>(
        &mut self,
        name: S::Name<'_>,
    ) -> Result<Permit<A, S>, PlatformError> {
        Ok(self
            .service
            .auth()
            .authorize(self.tx, self.caller, name, self.now_ns)?)
    }

    pub fn emit(&mut self, kind: &str, detail: Value) -> Result<(), PlatformError> {
        emit_event(self.tx, self.permit, kind, detail, self.now_ns)
    }
}

pub fn emit_event<A: Action, S: Scope>(
    tx: &mut Transaction,
    permit: &Permit<A, S>,
    kind: &str,
    detail: Value,
    now_ns: i64,
) -> Result<(), PlatformError> {
    emit_as(tx, permit.target().audit_owner(), permit.actor(), kind, detail, now_ns)
}

pub fn emit_as(
    tx: &mut Transaction,
    owner: &str,
    actor: &str,
    kind: &str,
    detail: Value,
    now_ns: i64,
) -> Result<(), PlatformError> {
    debug_assert!(EVENTS.contains(&kind), "'{kind}' is missing from the list of events");
    tx.emit(&NewEvent {
        timestamp_ns: now_ns,
        owner: owner.to_string(),
        kind: kind.to_string(),
        actor: actor.to_string(),
        detail,
    })?;
    announce(tx, owner)
}

pub struct Approval<'a> {
    pub org_id: &'a str,
}

#[derive(Debug, Clone, Default)]
pub struct Options {
    pub dry_run: bool,
    pub idempotency_key: Option<String>,
}

pub struct Outcome {
    pub value: Value,
    pub committed: Committed,
}

#[derive(Serialize, Deserialize)]
struct Remembered {
    request: ObjectId,
    value: Option<Value>,
    forget_after_ns: i64,
}

fn remember_key<O: Operation>(caller: &Caller, owner: &str, key: &str) -> String {
    let identity = format!(
        "{}\0{}\0{}",
        caller.token.claims.actor,
        O::SPEC.name,
        key
    );
    let digest = hash_domain(HashDomain::Token, identity.as_bytes());
    format!("{owner}/{}", digest.to_hex())
}

fn check_trial(spec: &Spec, dry_run: bool) -> Result<(), PlatformError> {
    if dry_run && !spec.reads() && spec.commits == Commits::Secret {
        return Err(PlatformError::Validation(format!(
            "'{}' answers with a secret, so it can't be tried out",
            spec.name
        )));
    }
    Ok(())
}

impl PlatformService {
    pub fn invoke<O: Run>(
        &self,
        caller: &Caller,
        input: &O,
        options: &Options,
        now_ns: i64,
    ) -> Result<(O::Output, Committed), PlatformError> {
        let sponsor = caller.token.claims.subject.key();
        self.auth()
            .charge(&sponsor, <O::Action as Action>::COST, now_ns)?;
        if options.dry_run || O::SPEC.reads() || O::SPEC.commits == Commits::ByItself {
            let look = |tx: &mut _| self.attempt(tx, caller, input, options, None, now_ns);
            return Ok((self.catalog().look(look)?, Committed::default()));
        }
        self.catalog()
            .transact(|tx| self.attempt(tx, caller, input, options, None, now_ns))
    }

    fn attempt<O: Run>(
        &self,
        tx: &mut Transaction,
        caller: &Caller,
        input: &O,
        options: &Options,
        approval: Option<&Approval<'_>>,
        now_ns: i64,
    ) -> Result<O::Output, PlatformError> {
        let permit = self.auth().authorize::<O::Action, O::Scope>(
            tx,
            caller,
            input.scope_name(),
            now_ns,
        )?;
        self.check_second_person::<O>(tx, &permit, approval)?;
        check_trial(&O::SPEC, options.dry_run)?;
        let transactional = !O::SPEC.reads() && O::SPEC.commits != Commits::ByItself;
        let memory = match &options.idempotency_key {
            Some(key) if transactional => {
                let place = remember_key::<O>(caller, permit.target().audit_owner(), key);
                let request = self.root_key().fingerprint(&serde_json::to_vec(input)?);
                let earlier: Option<Remembered> = tx.get(IDEMPOTENCY, &place)?;
                match earlier.filter(|e| now_ns <= e.forget_after_ns) {
                    Some(earlier) if earlier.request == request => {
                        let value = earlier.value.ok_or_else(|| {
                            PlatformError::Conflict(
                                "this was already done, and its secret result is only shown once"
                                    .to_string(),
                            )
                        })?;
                        return Ok(serde_json::from_value(value)?);
                    }
                    Some(_) => {
                        return Err(PlatformError::Conflict(
                            "that idempotency key was used for a different request".to_string(),
                        ));
                    }
                    None => Some((place, request)),
                }
            }
            _ => None,
        };
        let output = input.run(&mut Cx {
            service: self,
            tx,
            caller,
            permit: &permit,
            now_ns,
            dry_run: options.dry_run,
        })?;
        if transactional {
            audit_permit(tx, &permit, O::SPEC.name, audit_detail::<O>(input)?, now_ns)?;
        }
        if let Some((place, request)) = memory {
            tx.put(
                IDEMPOTENCY,
                &place,
                &Remembered {
                    request,
                    value: match O::SPEC.commits {
                        Commits::Secret => None,
                        _ => Some(serde_json::to_value(&output)?),
                    },
                    forget_after_ns: IDEMPOTENCY_WINDOW.after(now_ns),
                },
            )?;
        }
        Ok(output)
    }
}

impl PlatformService {
    fn check_second_person<O: Run>(
        &self,
        tx: &mut Transaction,
        permit: &Permit<O::Action, O::Scope>,
        approval: Option<&Approval<'_>>,
    ) -> Result<(), PlatformError> {
        let org_id = permit.target().org_id();
        if let Some(approval) = approval {
            return if org_id == Some(approval.org_id) {
                Ok(())
            } else {
                Err(PlatformError::Blocked(
                    "a proposal only works inside its own organization".to_string(),
                ))
            };
        }
        let Some(org_id) = org_id.filter(|_| !O::SPEC.reads()) else {
            return Ok(());
        };
        if needs_second_person(&require_org(tx, org_id)?, O::SPEC.name) {
            return Err(PlatformError::Blocked(format!(
                "'{}' needs a second person here; use 'proposal create'",
                O::SPEC.name
            )));
        }
        Ok(())
    }
}

impl PlatformService {
    pub fn forget_old_requests(&self, now_ns: i64) -> Result<usize, PlatformError> {
        let over = |_: &str, held: &Remembered| held.forget_after_ns < now_ns;
        Ok(self.catalog().sweep(IDEMPOTENCY, over)?)
    }
}

fn audit_detail<O: Operation>(input: &O) -> Result<Value, PlatformError> {
    let Value::Object(mut fields) = serde_json::to_value(input)? else {
        return Ok(Value::Null);
    };
    let named: Vec<&str> = O::SPEC.path_parameters().collect();
    fields.retain(|name, _| named.contains(&name.as_str()));
    Ok(Value::Object(fields))
}

pub trait PublicRun: PublicOperation {
    fn run(&self, cx: &mut PublicCx<'_>) -> Result<Self::Output, PlatformError>;
}

pub struct PublicCx<'a> {
    pub service: &'a PlatformService,
    pub tx: &'a mut Transaction,
    pub peer: &'a str,
    pub now_ns: i64,
}

const PUBLIC_COST: u64 = 5;

impl PlatformService {
    pub fn invoke_public<O: PublicRun>(
        &self,
        peer: &str,
        input: &O,
        dry_run: bool,
        now_ns: i64,
    ) -> Result<(O::Output, Committed), PlatformError> {
        check_trial(&O::SPEC, dry_run)?;
        let limits = self.auth().rate_limiter();
        if limits.is_quarantined(peer, now_ns) {
            return Err(AuthError::Quarantined.into());
        }
        self.auth().charge(peer, PUBLIC_COST, now_ns)?;
        let attempt = |tx: &mut Transaction| {
            input.run(&mut PublicCx {
                service: self,
                tx,
                peer,
                now_ns,
            })
        };
        let result = if dry_run || O::SPEC.reads() {
            self.catalog().look(attempt).map(|output| (output, Committed::default()))
        } else {
            self.catalog().transact(attempt)
        };
        result.inspect_err(|error| {
            if error.is_credential_failure() {
                limits.record_auth_strike(peer, now_ns);
            }
        })
    }
}

#[derive(Clone, Copy)]
pub enum Requester<'a> {
    Anyone(&'a str),
    SignedIn(&'a Caller),
}

type InvokeAny = fn(
    &PlatformService,
    Requester<'_>,
    Map<String, Value>,
    &Options,
    i64,
) -> Result<Outcome, PlatformError>;

type InvokeInside = fn(
    &PlatformService,
    &mut Transaction,
    &Caller,
    Map<String, Value>,
    &Approval<'_>,
    i64,
) -> Result<Value, PlatformError>;

pub struct Entry {
    pub spec: Spec,
    pub permission: Option<String>,
    pub scope: &'static str,
    pub schema: fn() -> Schema,
    invoke: InvokeAny,
    invoke_inside: Option<InvokeInside>,
}

fn parse_input<O: DeserializeOwned>(input: Map<String, Value>) -> Result<O, PlatformError> {
    serde_json::from_value(Value::Object(input))
        .map_err(|e| PlatformError::Validation(e.to_string()))
}

fn outcome<T: Serialize>(result: (T, Committed)) -> Result<Outcome, PlatformError> {
    Ok(Outcome {
        value: serde_json::to_value(result.0)?,
        committed: result.1,
    })
}

impl Entry {
    pub fn signed_in<O: Run>() -> Self {
        Self {
            spec: O::SPEC,
            permission: Some(<O::Action as Action>::NEEDS.to_string()),
            scope: <O::Scope as Scope>::KIND,
            schema: || schemars::schema_for!(O),
            invoke: |service, requester, input, options, now_ns| {
                let Requester::SignedIn(caller) = requester else {
                    return Err(AuthError::MissingToken.into());
                };
                let input: O = parse_input(input)?;
                outcome(service.invoke(caller, &input, options, now_ns)?)
            },
            invoke_inside: (O::SPEC.commits == Commits::Together).then_some(
                |service, tx, caller, input, approval, now_ns| {
                    let input: O = parse_input(input)?;
                    let options = Options::default();
                    let output =
                        service.attempt(tx, caller, &input, &options, Some(approval), now_ns)?;
                    Ok(serde_json::to_value(output)?)
                },
            ),
        }
    }

    pub fn anyone<O: PublicRun>() -> Self {
        Self {
            spec: O::SPEC,
            permission: None,
            scope: "none",
            schema: || schemars::schema_for!(O),
            invoke: |service, requester, input, options, now_ns| {
                let peer = match requester {
                    Requester::Anyone(peer) => peer,
                    Requester::SignedIn(caller) => &caller.peer,
                };
                let input: O = parse_input(input)?;
                outcome(service.invoke_public(peer, &input, options.dry_run, now_ns)?)
            },
            invoke_inside: None,
        }
    }

    pub fn invoke(
        &self,
        service: &PlatformService,
        requester: Requester<'_>,
        input: Map<String, Value>,
        options: &Options,
        now_ns: i64,
    ) -> Result<Outcome, PlatformError> {
        (self.invoke)(service, requester, input, options, now_ns)
    }

    pub fn invoke_inside(
        &self,
        service: &PlatformService,
        tx: &mut Transaction,
        caller: &Caller,
        input: Map<String, Value>,
        approval: &Approval<'_>,
        now_ns: i64,
    ) -> Result<Value, PlatformError> {
        let invoke = self.invoke_inside.ok_or_else(|| {
            PlatformError::Validation(format!("'{}' can't be proposed", self.spec.name))
        })?;
        invoke(service, tx, caller, input, approval, now_ns)
    }

    pub fn input_schema(&self) -> Value {
        (self.schema)().to_value()
    }
}

const LARGEST_ANSWER: usize = 8 << 20;

pub fn list_page<T: DeserializeOwned>(
    tx: &mut Transaction,
    space: &str,
    prefix: &str,
    after: Option<&str>,
    limit: Option<u32>,
    mut keep: impl FnMut(&T) -> bool,
) -> Result<Page<T>, PlatformError> {
    let size = Page::<T>::size(limit);
    let after = after.map(|key| format!("{prefix}{key}"));
    let (mut items, mut held) = (Vec::new(), 0);
    let (mut last, mut next) = (None, None);
    tx.each(space, prefix, after.as_deref(), size + 1, |key, item: T, bytes| {
        if !keep(&item) {
            return ControlFlow::Continue(());
        }
        if items.len() == size || (held + bytes > LARGEST_ANSWER && !items.is_empty()) {
            next = last.take();
            return ControlFlow::Break(());
        }
        held += bytes;
        items.push(item);
        last = Some(key[prefix.len()..].to_string());
        ControlFlow::Continue(())
    })?;
    Ok(Page { items, next })
}
