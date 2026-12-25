use crate::egress::Outbound;
use crate::fair_queue::Queue;
use crate::issues::next_number;
use crate::operation::{Cx, EVENTS, Page, Run, emit_as, list_page};
use crate::pipeline_spec::check_patterns;
use crate::{PlatformError, PlatformService, operation, public_operation};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use oaktree_auth::{Ttl, random_id};
use oaktree_crypto::{HashDomain, HybridSignature, hash_domain};
use oaktree_storage::Transaction;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::HashMap;
use std::ops::ControlFlow;
use std::sync::{Mutex, MutexGuard};
use std::time::{Duration, Instant};

const HOOKS: &str = "repo.webhooks";
const DELIVERIES: &str = "repo.webhook_deliveries";
const LISTENERS: &str = "sys.webhook_listeners";
const NEWS: &str = "log.webhook_news";
pub const DUE: &str = "sys.webhook_due";
const WEBHOOK_DELIVERY: &[u8] = b"oaktree.webhook.delivery.v1";
const SEND_TIMEOUT: Duration = Duration::from_secs(10);
const CLAIM: Ttl = Ttl::seconds(60);
const KEEP: Ttl = Ttl::days(14);
const GIVE_UP_AFTER: Ttl = Ttl::days(3);
const MOST_ATTEMPTS: u32 = 12;
const MOST_HOOKS: usize = 50;
const BATCH: usize = 100;
const AT_ONCE: usize = 64;
const AT_ONCE_PER_OWNER: usize = 8;
const START_WITHIN: Duration = Duration::from_secs(1);
const LONGEST_REPLY_KEPT: usize = 2048;

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct Webhook {
    pub id: u64,
    pub url: String,
    #[schemars(description = "Kinds of events to send; patterns such as 'review.*' work")]
    pub events: Vec<String>,
    pub active: bool,
    #[schemars(description = "Why it was switched off, if the server did that")]
    pub reason: Option<String>,
    pub created_by: String,
    pub created_at_ns: i64,
    #[schemars(description = "The last event it has looked at")]
    pub seen: u64,
    pub failing_since_ns: Option<i64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum DeliveryState {
    Waiting,
    Delivered,
    GivenUp,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct Delivery {
    pub webhook: u64,
    pub event: u64,
    pub kind: String,
    pub body: String,
    pub state: DeliveryState,
    pub attempts: u32,
    pub next_attempt_at_ns: Option<i64>,
    pub last_status: Option<u16>,
    pub last_reply: Option<String>,
    pub created_at_ns: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Due {
    owner: String,
    webhook: u64,
    event: u64,
}

impl Due {
    fn delivery_place(&self) -> String {
        format!("{}/{:012}/{:020}", self.owner, self.webhook, self.event)
    }

    fn queue_place(&self, at_ns: i64) -> String {
        format!("{}/{at_ns:020}/{:012}/{:020}", self.owner, self.webhook, self.event)
    }
}

fn hook_place(owner: &str, id: u64) -> String {
    format!("{owner}/{id:012}")
}

fn hooks_of(tx: &mut Transaction, owner: &str) -> Result<Vec<Webhook>, PlatformError> {
    let all: Vec<(String, Webhook)> = tx.list(HOOKS, &format!("{owner}/"), None, usize::MAX)?;
    Ok(all.into_iter().map(|(_, hook)| hook).collect())
}

fn load_hook(tx: &mut Transaction, owner: &str, id: u64) -> Result<Webhook, PlatformError> {
    tx.get(HOOKS, &hook_place(owner, id))?
        .ok_or_else(|| PlatformError::NotFound(format!("webhook {id}")))
}

fn save_hook(tx: &mut Transaction, owner: &str, hook: &Webhook) -> Result<(), PlatformError> {
    tx.put(HOOKS, &hook_place(owner, hook.id), hook)?;
    let listening = hooks_of(tx, owner)?.iter().any(|hook| hook.active);
    set_listening(tx, owner, listening)
}

fn set_listening(tx: &mut Transaction, owner: &str, on: bool) -> Result<(), PlatformError> {
    if on {
        tx.put(LISTENERS, owner, &())?;
    } else {
        tx.delete(LISTENERS, owner)?;
    }
    Ok(())
}

pub fn announce(tx: &mut Transaction, owner: &str) -> Result<(), PlatformError> {
    if tx.get::<()>(LISTENERS, owner)?.is_some() {
        tx.put(NEWS, owner, &())?;
    }
    Ok(())
}

fn wants(events: &[String], kind: &str) -> bool {
    events.iter().any(|pattern| {
        globset::Glob::new(pattern).is_ok_and(|glob| glob.compile_matcher().is_match(kind))
    })
}

fn backoff(attempts: u32) -> Ttl {
    Ttl::seconds(30u32.saturating_mul(1 << attempts.min(9)).min(4 * 3600))
}

fn delivery_message(timestamp_ns: i64, delivery: &str, body: &[u8]) -> Vec<u8> {
    let digest = hash_domain(HashDomain::Webhook, body);
    let mut message = timestamp_ns.to_le_bytes().to_vec();
    message.extend_from_slice(delivery.as_bytes());
    message.push(0);
    message.extend_from_slice(digest.as_bytes());
    message
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct Checked {
    #[schemars(description = "Whether this server sent exactly this")]
    pub is_genuine: bool,
    #[schemars(description = "Refuse what is older than a few minutes; it may be a repeat")]
    pub seconds_ago: i64,
}

public_operation! {
    "webhook.check" Post "/v1/webhooks/check"
    "Ask whether this server sent a delivery that you received"
    struct CheckDelivery {
        #[schemars(description = "The header oak-delivery")]
        delivery: String,
        #[schemars(description = "The header oak-timestamp")]
        timestamp: String,
        #[schemars(description = "The header oak-signature")]
        signature: String,
        #[schemars(description = "The body, exactly as it came")]
        body: String,
    }
    => Checked, |input, cx| {
        let sent_ns: i64 = input.timestamp.parse().map_err(|_| {
            PlatformError::Validation("the timestamp is not a number".to_string())
        })?;
        let raw = URL_SAFE_NO_PAD.decode(&input.signature).unwrap_or_default();
        let signature = serde_json::from_slice::<HybridSignature>(&raw).ok();
        let message = delivery_message(sent_ns, &input.delivery, input.body.as_bytes());
        let is_genuine = signature.is_some_and(|signature| {
            let key = cx.service.keys().public_key_by_id(&signature.key_id);
            key.is_some_and(|key| key.verify(WEBHOOK_DELIVERY, &message, &signature).is_ok())
        });
        Ok(Checked {
            is_genuine,
            seconds_ago: cx.now_ns.saturating_sub(sent_ns) / 1_000_000_000,
        })
    }
}

#[derive(Default)]
pub struct Sending(Mutex<HashMap<String, usize>>);

impl Sending {
    fn now(&self) -> MutexGuard<'_, HashMap<String, usize>> {
        self.0.lock().unwrap_or_else(|e| e.into_inner())
    }
}

struct Seat<'a> {
    sending: &'a Sending,
    owner: &'a str,
}

impl Drop for Seat<'_> {
    fn drop(&mut self) {
        let mut sending = self.sending.now();
        if let Some(count) = sending.get_mut(self.owner) {
            *count -= 1;
            if *count == 0 {
                sending.remove(self.owner);
            }
        }
    }
}

struct Claimed {
    due: Due,
    delivery: Delivery,
    url: String,
}

fn claim_for(
    tx: &mut Transaction,
    owner: &str,
    most: usize,
    now_ns: i64,
) -> Result<Vec<Claimed>, PlatformError> {
    let mut claimed = Vec::new();
    let waiting: Vec<(String, Due)> = tx.list(DUE, &format!("{owner}/"), None, most)?;
    for (place, due) in waiting {
        let at: i64 =
            place.split('/').nth(1).and_then(|digits| digits.parse().ok()).unwrap_or_default();
        if at > now_ns {
            break;
        }
        tx.delete(DUE, &place)?;
        let held: Option<Delivery> = tx.get(DELIVERIES, &due.delivery_place())?;
        let hook: Option<Webhook> = tx.get(HOOKS, &hook_place(&due.owner, due.webhook))?;
        let (Some(mut delivery), Some(hook)) = (held, hook) else {
            continue;
        };
        if delivery.state != DeliveryState::Waiting || !hook.active {
            continue;
        }
        delivery.next_attempt_at_ns = Some(CLAIM.after(now_ns));
        tx.put(DUE, &due.queue_place(CLAIM.after(now_ns)), &due)?;
        tx.put(DELIVERIES, &due.delivery_place(), &delivery)?;
        claimed.push(Claimed {
            due,
            delivery,
            url: hook.url,
        });
    }
    Ok(claimed)
}

enum Reply {
    Accepted(u16),
    Refused(Option<u16>, String),
}

impl PlatformService {
    pub fn collect_webhook_news(&self, now_ns: i64) -> Result<usize, PlatformError> {
        let owners: Vec<(String, ())> =
            self.catalog().look(|tx| tx.list(NEWS, "", None, BATCH))?;
        let mut queued = 0;
        for (owner, ()) in owners {
            let work = |tx: &mut Transaction| self.collect_for(tx, &owner, now_ns);
            queued += self.catalog().transact(work)?.0;
        }
        Ok(queued)
    }

    fn collect_for(
        &self,
        tx: &mut Transaction,
        owner: &str,
        now_ns: i64,
    ) -> Result<usize, PlatformError> {
        if tx.version_of(NEWS, owner)?.is_none() {
            return Ok(0);
        }
        let stream = oaktree_storage::event_stream(owner)?;
        let mut more = false;
        let mut queued = 0;
        for mut hook in hooks_of(tx, owner)? {
            if !hook.active {
                continue;
            }
            let news = tx.read_stream(&stream, hook.seen, BATCH)?;
            more |= news.len() == BATCH;
            for (seq, raw) in &news {
                hook.seen = *seq;
                let event: oaktree_storage::NewEvent = serde_json::from_slice(raw)?;
                if !wants(&hook.events, &event.kind) {
                    continue;
                }
                let due = Due {
                    owner: owner.to_string(),
                    webhook: hook.id,
                    event: *seq,
                };
                let delivery = Delivery {
                    webhook: hook.id,
                    event: *seq,
                    kind: event.kind.clone(),
                    body: serde_json::to_string(&oaktree_storage::Event { seq: *seq, event })?,
                    state: DeliveryState::Waiting,
                    attempts: 0,
                    next_attempt_at_ns: Some(now_ns),
                    last_status: None,
                    last_reply: None,
                    created_at_ns: now_ns,
                };
                tx.put(DELIVERIES, &due.delivery_place(), &delivery)?;
                tx.put(DUE, &due.queue_place(now_ns), &due)?;
                queued += 1;
            }
            tx.put(HOOKS, &hook_place(owner, hook.id), &hook)?;
        }
        if !more {
            tx.delete(NEWS, owner)?;
        }
        Ok(queued)
    }

    pub fn send_due_webhooks(&self, now_ns: i64) -> Result<usize, PlatformError> {
        let started = Instant::now();
        let mut sent = 0;
        while started.elapsed() < START_WITHIN {
            let claimed = self.claim_due(now_ns)?;
            if claimed.is_empty() {
                break;
            }
            sent += claimed.len();
            std::thread::scope(|scope| {
                let sending: Vec<_> = claimed
                    .iter()
                    .map(|claim| scope.spawn(|| self.deliver(claim, now_ns)))
                    .collect();
                sending.into_iter().filter_map(|one| one.join().ok()).collect::<Result<(), _>>()
            })?;
        }
        Ok(sent)
    }

    fn deliver(&self, claim: &Claimed, now_ns: i64) -> Result<(), PlatformError> {
        let _seat = Seat {
            sending: self.sending(),
            owner: &claim.due.owner,
        };
        let reply = self.send(claim, now_ns);
        self.catalog().transact(|tx| self.record_reply(tx, &claim.due, &reply, now_ns))?;
        Ok(())
    }

    fn claim_due(&self, now_ns: i64) -> Result<Vec<Claimed>, PlatformError> {
        let mut sending = self.sending().now();
        let start = format!("r_{}", random_id()?);
        let (claimed, _) = self.catalog().transact(|tx| -> Result<_, PlatformError> {
            let mut claimed: Vec<Claimed> = Vec::new();
            let queue = Queue {
                space: DUE,
                within: "",
                start: &start,
                parts_in_group: 1,
            };
            queue.each_group(tx, |tx, owner| {
                let busy = sending.get(owner).copied().unwrap_or(0);
                let free = AT_ONCE_PER_OWNER.saturating_sub(busy).min(AT_ONCE - claimed.len());
                if free > 0 {
                    claimed.extend(claim_for(tx, owner, free, now_ns)?);
                }
                let is_full = claimed.len() >= AT_ONCE;
                Ok(if is_full { ControlFlow::Break(()) } else { ControlFlow::Continue(()) })
            })?;
            Ok(claimed)
        })?;
        for claim in &claimed {
            *sending.entry(claim.due.owner.clone()).or_default() += 1;
        }
        Ok(claimed)
    }

    fn send(&self, claim: &Claimed, now_ns: i64) -> Reply {
        let attempt = || -> Result<_, PlatformError> {
            let id = format!("{}-{}", claim.due.webhook, claim.due.event);
            let body = claim.delivery.body.clone().into_bytes();
            let signature = self
                .keys()
                .sign(WEBHOOK_DELIVERY, &delivery_message(now_ns, &id, &body));
            let header = |name: &str, value: String| (name.to_string(), value);
            let request = Outbound {
                asked_by: format!("webhook:{}", claim.due.webhook),
                url: self.settings().egress.check_url(&claim.url)?,
                method: "POST".to_string(),
                headers: vec![
                    header("content-type", "application/json".to_string()),
                    header("oak-event", claim.delivery.kind.clone()),
                    header("oak-delivery", id),
                    header("oak-timestamp", now_ns.to_string()),
                    header(
                        "oak-signature",
                        URL_SAFE_NO_PAD.encode(serde_json::to_vec(&signature)?),
                    ),
                ],
                body,
                timeout: SEND_TIMEOUT,
            };
            self.egress().send(request).map_err(PlatformError::Unavailable)
        };
        match attempt() {
            Ok(answer) if (200..300).contains(&answer.status) => Reply::Accepted(answer.status),
            Ok(answer) => {
                let kept = answer.body.len().min(LONGEST_REPLY_KEPT);
                let text = String::from_utf8_lossy(&answer.body[..kept]).into_owned();
                Reply::Refused(Some(answer.status), text)
            }
            Err(error) => Reply::Refused(None, error.to_string()),
        }
    }

    fn record_reply(
        &self,
        tx: &mut Transaction,
        due: &Due,
        reply: &Reply,
        now_ns: i64,
    ) -> Result<(), PlatformError> {
        let place = due.delivery_place();
        let Some(mut delivery) = tx.get::<Delivery>(DELIVERIES, &place)? else {
            return Ok(());
        };
        if delivery.state != DeliveryState::Waiting {
            return Ok(());
        }
        if let Some(claimed_until) = delivery.next_attempt_at_ns.take() {
            tx.delete(DUE, &due.queue_place(claimed_until))?;
        }
        delivery.attempts += 1;
        let mut hook = load_hook(tx, &due.owner, due.webhook)?;
        let was_failing = hook.failing_since_ns;
        match reply {
            Reply::Accepted(status) => {
                delivery.state = DeliveryState::Delivered;
                delivery.last_status = Some(*status);
                delivery.last_reply = None;
                hook.failing_since_ns = None;
            }
            Reply::Refused(status, text) => {
                delivery.last_status = *status;
                delivery.last_reply = Some(text.clone());
                let since = *hook.failing_since_ns.get_or_insert(now_ns);
                if delivery.attempts >= MOST_ATTEMPTS {
                    delivery.state = DeliveryState::GivenUp;
                } else {
                    let next = backoff(delivery.attempts).after(now_ns);
                    delivery.next_attempt_at_ns = Some(next);
                    tx.put(DUE, &due.queue_place(next), due)?;
                }
                if GIVE_UP_AFTER.after(since) <= now_ns {
                    hook.active = false;
                    hook.reason = Some("nothing was accepted for three days".to_string());
                    emit_as(
                        tx,
                        &due.owner,
                        "oaktree",
                        "webhook.switched_off",
                        json!({ "webhook": hook.id, "reason": hook.reason }),
                        now_ns,
                    )?;
                }
            }
        }
        tx.put(DELIVERIES, &place, &delivery)?;
        if hook.failing_since_ns != was_failing || !hook.active {
            save_hook(tx, &due.owner, &hook)?;
        }
        Ok(())
    }

    pub fn forget_old_deliveries(&self, now_ns: i64) -> Result<usize, PlatformError> {
        Ok(self.catalog().sweep(DELIVERIES, |_, held: &Delivery| {
            held.state != DeliveryState::Waiting && KEEP.after(held.created_at_ns) < now_ns
        })?)
    }
}

struct NewHook<'a> {
    owner: &'a str,
    id: Option<u64>,
    url: &'a str,
    events: &'a [String],
    active: bool,
    by: &'a str,
    now_ns: i64,
}

fn set_hook(
    service: &PlatformService,
    tx: &mut Transaction,
    new: &NewHook<'_>,
) -> Result<Webhook, PlatformError> {
    service.settings().egress.check_url(new.url)?;
    check_patterns(new.events)?;
    if new.events.is_empty() {
        return Err(PlatformError::Validation(
            "name the events to send, or '*' for all of them".to_string(),
        ));
    }
    for pattern in new.events {
        let one = std::slice::from_ref(pattern);
        if !EVENTS.iter().any(|kind| wants(one, kind)) {
            return Err(PlatformError::Validation(format!(
                "no event is called '{pattern}'; there are {}",
                EVENTS.join(", ")
            )));
        }
    }
    let mut hook = match new.id {
        Some(id) => load_hook(tx, new.owner, id)?,
        None => {
            if hooks_of(tx, new.owner)?.len() >= MOST_HOOKS {
                return Err(PlatformError::Conflict(format!(
                    "there are already {MOST_HOOKS} webhooks"
                )));
            }
            Webhook {
                id: next_number(tx, new.owner, "webhook")?,
                url: String::new(),
                events: Vec::new(),
                active: false,
                reason: None,
                created_by: new.by.to_string(),
                created_at_ns: new.now_ns,
                seen: 0,
                failing_since_ns: None,
            }
        }
    };
    if new.active && !hook.active {
        hook.seen = tx.last_sequence(&oaktree_storage::event_stream(new.owner)?)?;
        hook.reason = None;
        hook.failing_since_ns = None;
    }
    hook.url = new.url.to_string();
    hook.events = new.events.to_vec();
    hook.active = new.active;
    save_hook(tx, new.owner, &hook)?;
    Ok(hook)
}

fn remove_hook(tx: &mut Transaction, owner: &str, id: u64) -> Result<(), PlatformError> {
    load_hook(tx, owner, id)?;
    tx.delete(HOOKS, &hook_place(owner, id))?;
    let listening = hooks_of(tx, owner)?.iter().any(|hook| hook.active);
    set_listening(tx, owner, listening)
}

fn send_again(
    tx: &mut Transaction,
    owner: &str,
    webhook: u64,
    event: u64,
    now_ns: i64,
) -> Result<Delivery, PlatformError> {
    let due = Due {
        owner: owner.to_string(),
        webhook,
        event,
    };
    let place = due.delivery_place();
    let mut delivery: Delivery = tx
        .get(DELIVERIES, &place)?
        .ok_or_else(|| PlatformError::NotFound(format!("delivery {webhook}-{event}")))?;
    if let Some(at) = delivery.next_attempt_at_ns {
        tx.delete(DUE, &due.queue_place(at))?;
    }
    delivery.state = DeliveryState::Waiting;
    delivery.attempts = 0;
    delivery.next_attempt_at_ns = Some(now_ns);
    tx.put(DUE, &due.queue_place(now_ns), &due)?;
    tx.put(DELIVERIES, &place, &delivery)?;
    Ok(delivery)
}

fn yes() -> bool {
    true
}

macro_rules! webhook_operations {
    ($kind:ident $action:ident $base:literal $one:literal $sent:literal $again:literal
        $set:ident $list:ident $remove:ident $deliveries:ident $replay:ident
        $set_name:literal $list_name:literal $remove_name:literal
        $deliveries_name:literal $replay_name:literal) => {
        operation! {
            $set_name Put $base
            "Send events to a web address, signed by this server"
            struct $set {
                #[serde(default)]
                #[schemars(description = "The webhook to change; leave out to add one")]
                id: Option<u64>,
                url: String,
                #[schemars(description = "Such as 'change.landed', 'review.*' or '*'")]
                events: Vec<String>,
                #[serde(default = "yes")]
                active: bool,
            }
            $kind $action => Webhook
        }

        impl Run for $set {
            fn run(&self, cx: &mut Cx<'_, Self>) -> Result<Webhook, PlatformError> {
                let owner = cx.target().id.clone();
                let by = cx.actor().to_string();
                let new = NewHook {
                    owner: &owner,
                    id: self.id,
                    url: &self.url,
                    events: &self.events,
                    active: self.active,
                    by: &by,
                    now_ns: cx.now_ns,
                };
                let hook = set_hook(cx.service, cx.tx, &new)?;
                cx.emit("webhook.set", json!({ "webhook": hook.id, "active": hook.active }))?;
                Ok(hook)
            }
        }

        operation! {
            $list_name Get $base "List webhooks"
            struct $list {
                #[serde(default)]
                after: Option<String>,
                #[serde(default)]
                limit: Option<u32>,
            }
            $kind $action => Page<Webhook>
        }

        impl Run for $list {
            fn run(&self, cx: &mut Cx<'_, Self>) -> Result<Page<Webhook>, PlatformError> {
                let prefix = format!("{}/", cx.target().id);
                list_page(cx.tx, HOOKS, &prefix, self.after.as_deref(), self.limit, |_| true)
            }
        }

        operation! {
            $remove_name Delete $one "Remove a webhook"
            struct $remove { id: u64 }
            $kind $action => ()
        }

        impl Run for $remove {
            fn run(&self, cx: &mut Cx<'_, Self>) -> Result<(), PlatformError> {
                let owner = cx.target().id.clone();
                remove_hook(cx.tx, &owner, self.id)?;
                cx.emit("webhook.removed", json!({ "webhook": self.id }))
            }
        }

        operation! {
            $deliveries_name Get $sent
            "See what a webhook sent and what came back"
            struct $deliveries {
                id: u64,
                #[serde(default)]
                state: Option<DeliveryState>,
                #[serde(default)]
                after: Option<String>,
                #[serde(default)]
                limit: Option<u32>,
            }
            $kind $action => Page<Delivery>
        }

        impl Run for $deliveries {
            fn run(&self, cx: &mut Cx<'_, Self>) -> Result<Page<Delivery>, PlatformError> {
                let prefix = format!("{}/", hook_place(&cx.target().id, self.id));
                list_page(
                    cx.tx,
                    DELIVERIES,
                    &prefix,
                    self.after.as_deref(),
                    self.limit,
                    |delivery: &Delivery| self.state.is_none_or(|state| state == delivery.state),
                )
            }
        }

        operation! {
            $replay_name Post $again
            "Send an event to a webhook again"
            struct $replay { id: u64, event: u64 }
            $kind $action => Delivery
        }

        impl Run for $replay {
            fn run(&self, cx: &mut Cx<'_, Self>) -> Result<Delivery, PlatformError> {
                let owner = cx.target().id.clone();
                send_again(cx.tx, &owner, self.id, self.event, cx.now_ns)
            }
        }
    };
}

webhook_operations! {
    repo ManageWebhooks "/v1/repos/{org}/{repo}/webhooks"
    "/v1/repos/{org}/{repo}/webhooks/{id}"
    "/v1/repos/{org}/{repo}/webhooks/{id}/deliveries"
    "/v1/repos/{org}/{repo}/webhooks/{id}/deliveries/{event}/replay"
    SetWebhook ListWebhooks RemoveWebhook ListDeliveries ReplayDelivery
    "webhook.set" "webhook.list" "webhook.remove" "webhook.deliveries" "webhook.replay"
}

webhook_operations! {
    org AdminOrg "/v1/orgs/{org}/webhooks"
    "/v1/orgs/{org}/webhooks/{id}"
    "/v1/orgs/{org}/webhooks/{id}/deliveries"
    "/v1/orgs/{org}/webhooks/{id}/deliveries/{event}/replay"
    SetOrgWebhook ListOrgWebhooks RemoveOrgWebhook ListOrgDeliveries ReplayOrgDelivery
    "org_webhook.set" "org_webhook.list" "org_webhook.remove" "org_webhook.deliveries"
    "org_webhook.replay"
}
