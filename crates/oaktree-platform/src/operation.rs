use crate::orgs::require_org;
use crate::proposals::needs_second_person;
use crate::webhooks::announce;
use crate::{PlatformError, PlatformService};
use oaktree_auth::{Action, AuthError, Caller, Permit, Scope, Ttl, audit_permit};
use oaktree_crypto::{HashDomain, ObjectId, hash_domain};
use oaktree_storage::{Committed, LARGEST_PAGE, NewEvent, Transaction};
use schemars::{JsonSchema, Schema, SchemaGenerator};
use serde::de::{DeserializeOwned, Error};
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::{Map, Value};
use std::borrow::Cow;
use std::marker::PhantomData;
use std::ops::ControlFlow;
use url::form_urlencoded::Serializer;

const IDEMPOTENCY: &str = "log.idempotency";
const IDEMPOTENCY_WINDOW: Ttl = Ttl::hours(24);
const DEFAULT_PAGE: usize = 50;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum Method {
    Get,
    Post,
    Put,
    Patch,
    Delete,
}

impl Method {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Get => "GET",
            Self::Post => "POST",
            Self::Put => "PUT",
            Self::Patch => "PATCH",
            Self::Delete => "DELETE",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Commits {
    Together,
    ByItself,
    Secret,
}

fn escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for byte in text.bytes() {
        match byte {
            b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(char::from(byte));
            }
            _ => out.push_str(&format!("%{byte:02X}")),
        }
    }
    out
}

#[derive(Debug, Clone, Copy, Serialize)]
pub struct Spec {
    pub name: &'static str,
    pub method: Method,
    pub path: &'static str,
    pub summary: &'static str,
    pub commits: Commits,
}

impl Spec {
    pub fn address(&self, input: &mut Map<String, Value>) -> Result<String, PlatformError> {
        let mut path = String::new();
        for segment in self.path.split('/').skip(1) {
            path.push('/');
            let Some(name) = segment.strip_prefix('{').and_then(|rest| rest.strip_suffix('}')) else {
                path.push_str(segment);
                continue;
            };
            let name = name.trim_start_matches('*');
            let value = input
                .remove(name)
                .filter(|value| !value.is_null())
                .ok_or_else(|| PlatformError::Validation(format!("{name} is missing")))?;
            let text = match value {
                Value::String(text) => text,
                other => other.to_string(),
            };
            path.push_str(&escape(&text));
        }
        if self.reads() {
            let mut query = Serializer::new(String::new());
            for (name, value) in std::mem::take(input) {
                match value {
                    Value::Null => {}
                    Value::String(text) => drop(query.append_pair(&name, &text)),
                    other => drop(query.append_pair(&name, &other.to_string())),
                }
            }
            let query = query.finish();
            if !query.is_empty() {
                path = format!("{path}?{query}");
            }
        }
        Ok(path)
    }

    pub const fn reads(&self) -> bool {
        matches!(self.method, Method::Get)
    }

    pub fn path_parameters(&self) -> impl Iterator<Item = &'static str> {
        self.path.split('/').filter_map(|segment| {
            segment
                .strip_prefix("{*")
                .or_else(|| segment.strip_prefix('{'))
                .and_then(|rest| rest.strip_suffix('}'))
        })
    }
}

pub trait Operation:
    Clone + Serialize + DeserializeOwned + JsonSchema + Send + Sync + 'static
{
    type Action: Action;
    type Scope: Scope;
    type Output: Serialize + DeserializeOwned + Send;
    const SPEC: Spec;

    fn scope_name(&self) -> <Self::Scope as Scope>::Name<'_>;
}

pub trait Run: Operation {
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

    pub fn permit_for<A: Action, S: Scope>(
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

pub const EVENTS: [&str; 69] = [
    "app.deleted",
    "app.set",
    "breakage.closed",
    "breakage.opened",
    "change.landed",
    "collaborator.changed",
    "deployment.changed",
    "deployment.wave",
    "environment.removed",
    "environment.set",
    "experiment.started",
    "experiment.stopped",
    "federation.removed",
    "federation.set",
    "fleet.changed",
    "image.deleted",
    "image.pushed",
    "installation.removed",
    "installation.set",
    "invitation.withdrawn",
    "issue.commented",
    "issue.opened",
    "issue.updated",
    "lease.released",
    "lease.taken",
    "member.changed",
    "member.invited",
    "member.left",
    "member.removed",
    "metric.worse",
    "org.recovered",
    "org.updated",
    "pipeline.invalid",
    "proposal.created",
    "proposal.done",
    "proposal.withdrawn",
    "queue.testing",
    "ref.changed",
    "release.published",
    "release.yanked",
    "repo.created",
    "repo.deleted",
    "repo.forked",
    "repo.imported",
    "repo.path_rules_changed",
    "repo.policy_changed",
    "repo.restored",
    "repo.transferred",
    "repo.updated",
    "review.commented",
    "review.opened",
    "review.queued",
    "review.unqueued",
    "review.updated",
    "review.verdict",
    "run.finished",
    "run.started",
    "runner.changed",
    "runner.removed",
    "secret.deleted",
    "secret.set",
    "service_account.removed",
    "sso.removed",
    "sso.set",
    "team.changed",
    "team.deleted",
    "webhook.removed",
    "webhook.set",
    "webhook.switched_off",
];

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

pub trait PublicRun:
    Clone + Serialize + DeserializeOwned + JsonSchema + Send + Sync + 'static
{
    type Output: Serialize + Send;
    const SPEC: Spec;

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
    pub fn of<O: Run>() -> Self {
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

    pub fn public<O: PublicRun>() -> Self {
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

fn accepted_types<'a>(schema: &'a Value, field: &'a Value, found: &mut Vec<&'a str>) {
    if let Some(reference) = field.get("$ref").and_then(Value::as_str)
        && let Some(name) = reference.strip_prefix("#/$defs/")
        && let Some(target) = schema.pointer("/$defs").and_then(|defs| defs.get(name))
    {
        accepted_types(schema, target, found);
    }
    match field.get("type") {
        Some(Value::String(one)) => found.push(one),
        Some(Value::Array(many)) => found.extend(many.iter().filter_map(Value::as_str)),
        _ => {}
    }
    for combined in ["anyOf", "oneOf", "allOf"] {
        for option in field.get(combined).and_then(Value::as_array).into_iter().flatten() {
            accepted_types(schema, option, found);
        }
    }
    if field.get("enum").is_some() && found.is_empty() {
        found.push("string");
    }
}

pub fn add_text_argument(
    schema: &Value,
    into: &mut Map<String, Value>,
    name: &str,
    text: &str,
) -> Result<(), PlatformError> {
    let refuse = |reason: String| PlatformError::Validation(format!("{name}: {reason}"));
    let field = schema
        .pointer("/properties")
        .and_then(|properties| properties.get(name))
        .ok_or_else(|| refuse("there is no such option".to_string()))?;
    let mut types = Vec::new();
    accepted_types(schema, field, &mut types);
    if types.contains(&"array") {
        let items = if text.trim() == "none" {
            Vec::new()
        } else if text.trim_start().starts_with('[') {
            serde_json::from_str(text).map_err(|e| refuse(e.to_string()))?
        } else {
            text.split(',')
                .map(str::trim)
                .filter(|part| !part.is_empty())
                .map(|part| Value::String(part.to_string()))
                .collect()
        };
        let held = into
            .entry(name)
            .or_insert_with(|| Value::Array(Vec::new()));
        if let (Value::Array(held), items) = (held, items) {
            let items: Vec<Value> = items;
            held.extend(items);
        }
        return Ok(());
    }
    let value = if types.contains(&"string") {
        Value::String(text.to_string())
    } else {
        serde_json::from_str(text)
            .map_err(|_| refuse(format!("expected {}, not '{text}'", types.join(" or "))))?
    };
    if into.insert(name.to_string(), value).is_some() {
        return Err(refuse("given more than once".to_string()));
    }
    Ok(())
}

#[derive(Debug, Clone, Serialize)]
#[serde(transparent)]
pub struct Changes<T> {
    fields: Map<String, Value>,
    #[serde(skip)]
    of: PhantomData<T>,
}

impl<T: Serialize + DeserializeOwned> Changes<T> {
    pub fn apply(&self, to: &T) -> Result<T, serde_json::Error> {
        let mut whole = serde_json::to_value(to)?;
        if let Value::Object(whole) = &mut whole {
            whole.extend(self.fields.clone());
        }
        serde_json::from_value(whole)
    }
}

impl<'de, T: Default + Serialize + DeserializeOwned> Deserialize<'de> for Changes<T> {
    fn deserialize<D: Deserializer<'de>>(input: D) -> Result<Self, D::Error> {
        let changes = Self {
            fields: Map::deserialize(input)?,
            of: PhantomData,
        };
        changes.apply(&T::default()).map_err(D::Error::custom)?;
        Ok(changes)
    }
}

impl<T: JsonSchema> JsonSchema for Changes<T> {
    fn schema_name() -> Cow<'static, str> {
        format!("ChangesTo{}", T::schema_name()).into()
    }

    fn json_schema(generator: &mut SchemaGenerator) -> Schema {
        let mut schema = T::json_schema(generator);
        schema.remove("required");
        schema.remove("default");
        if let Some(Value::Object(fields)) = schema.get_mut("properties") {
            for field in fields.values_mut().filter_map(Value::as_object_mut) {
                field.remove("default");
            }
        }
        schema.insert("description".to_string(), "What you leave out stays as it is".into());
        schema
    }
}

const LARGEST_ANSWER: usize = 8 << 20;
const LARGEST_INPUT: usize = 1 << 20;
const LARGE_INPUTS: [&str; 4] =
    ["change.commit", "change.land", "runner.finish", "runner.write_log"];

impl Spec {
    pub fn largest_input(&self) -> usize {
        if LARGE_INPUTS.contains(&self.name) { usize::MAX } else { LARGEST_INPUT }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct Page<T> {
    pub items: Vec<T>,
    pub next: Option<String>,
}

impl<T> Page<T> {
    pub fn size(limit: Option<u32>) -> usize {
        limit.map_or(DEFAULT_PAGE, |n| (n as usize).clamp(1, LARGEST_PAGE))
    }

    pub fn from_keyed(mut found: Vec<(String, T)>, size: usize) -> Self {
        let more = found.len() > size;
        found.truncate(size);
        let next = more
            .then(|| found.last().map(|(key, _)| key.clone()))
            .flatten();
        Self {
            items: found.into_iter().map(|(_, item)| item).collect(),
            next,
        }
    }

    pub fn map<U>(self, change: impl FnMut(T) -> U) -> Page<U> {
        Page {
            items: self.items.into_iter().map(change).collect(),
            next: self.next,
        }
    }
}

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

#[macro_export]
macro_rules! operation {
    ($name:literal $method:ident $path:literal $summary:literal
        $(#[$meta:meta])*
        struct $op:ident { $($(#[$field_meta:meta])* $field:ident : $ty:ty),* $(,)? }
        repo $action:ident => $output:ty $(, $commits:ident)?
    ) => {
        #[derive(Debug, Clone, serde::Serialize, serde::Deserialize, schemars::JsonSchema)]
        #[serde(deny_unknown_fields)]
        $(#[$meta])*
        pub struct $op {
            pub org: String,
            pub repo: String,
            $($(#[$field_meta])* pub $field: $ty),*
        }
        impl $crate::operation::Operation for $op {
            type Action = oaktree_auth::$action;
            type Scope = oaktree_auth::RepoRef;
            type Output = $output;
            const SPEC: $crate::operation::Spec =
                $crate::operation_spec!($name $method $path $summary $($commits)?);
            fn scope_name(&self) -> oaktree_auth::RepoName<'_> {
                oaktree_auth::RepoName { org: &self.org, repo: &self.repo }
            }
        }
    };
    ($name:literal $method:ident $path:literal $summary:literal
        $(#[$meta:meta])*
        struct $op:ident { $($(#[$field_meta:meta])* $field:ident : $ty:ty),* $(,)? }
        org $action:ident => $output:ty $(, $commits:ident)?
    ) => {
        #[derive(Debug, Clone, serde::Serialize, serde::Deserialize, schemars::JsonSchema)]
        #[serde(deny_unknown_fields)]
        $(#[$meta])*
        pub struct $op {
            pub org: String,
            $($(#[$field_meta])* pub $field: $ty),*
        }
        impl $crate::operation::Operation for $op {
            type Action = oaktree_auth::$action;
            type Scope = oaktree_auth::OrgRef;
            type Output = $output;
            const SPEC: $crate::operation::Spec =
                $crate::operation_spec!($name $method $path $summary $($commits)?);
            fn scope_name(&self) -> oaktree_auth::OrgName<'_> {
                oaktree_auth::OrgName(&self.org)
            }
        }
    };
    ($name:literal $method:ident $path:literal $summary:literal
        $(#[$meta:meta])*
        struct $op:ident { $($(#[$field_meta:meta])* $field:ident : $ty:ty),* $(,)? }
        $scope:ident $action:ident => $output:ty $(, $commits:ident)?
    ) => {
        #[derive(Debug, Clone, serde::Serialize, serde::Deserialize, schemars::JsonSchema)]
        #[serde(deny_unknown_fields)]
        $(#[$meta])*
        pub struct $op {
            $($(#[$field_meta])* pub $field: $ty),*
        }
        impl $crate::operation::Operation for $op {
            type Action = oaktree_auth::$action;
            type Scope = oaktree_auth::$scope;
            type Output = $output;
            const SPEC: $crate::operation::Spec =
                $crate::operation_spec!($name $method $path $summary $($commits)?);
            fn scope_name(&self) {}
        }
    };
}

#[macro_export]
macro_rules! operation_spec {
    ($name:literal $method:ident $path:literal $summary:literal) => {
        $crate::operation_spec!($name $method $path $summary Together)
    };
    ($name:literal $method:ident $path:literal $summary:literal $commits:ident) => {
        $crate::operation::Spec {
            name: $name,
            method: $crate::operation::Method::$method,
            path: $path,
            summary: $summary,
            commits: $crate::operation::Commits::$commits,
        }
    };
}

#[macro_export]
macro_rules! public_operation {
    ($name:literal $method:ident $path:literal $summary:literal
        struct $op:ident { $($(#[$field_meta:meta])* $field:ident : $ty:ty),* $(,)? }
        => $output:ty, |$input:ident, $cx:ident| $body:block
    ) => {
        #[derive(Debug, Clone, serde::Serialize, serde::Deserialize, schemars::JsonSchema)]
        #[serde(deny_unknown_fields)]
        pub struct $op {
            $($(#[$field_meta])* pub $field: $ty),*
        }
        impl $crate::operation::PublicRun for $op {
            type Output = $output;
            const SPEC: $crate::operation::Spec =
                $crate::operation_spec!($name $method $path $summary Secret);
            fn run(
                &self,
                $cx: &mut $crate::operation::PublicCx<'_>,
            ) -> Result<$output, $crate::PlatformError> {
                let $input = self;
                $body
            }
        }
    };
}
