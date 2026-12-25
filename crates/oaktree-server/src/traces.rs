use crate::ServerError;
use crate::config::Traced;
use crate::egress::Outside;
use crate::now_ns;
use http::HeaderMap;
use oaktree_crypto::{TrustedRoots, fill_random};
use oaktree_platform::egress::{EgressRules, Outbound};
use serde_json::{Value, json};
use std::time::Duration;
use tokio::runtime::Handle;
use tokio::sync::mpsc;
use url::Url;

const PARENT: &str = "traceparent";
const WAITING: usize = 4096;
const SENT_AT_ONCE: usize = 512;
const SEND_EVERY: Duration = Duration::from_secs(1);
const TIME_TO_SEND: Duration = Duration::from_secs(10);
const SERVER_SPAN: u8 = 2;
const FAILED: u8 = 2;

pub struct Traces {
    share: f64,
    out: Option<mpsc::Sender<Span>>,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Trace {
    id: String,
    parent: Option<String>,
    started_ns: i64,
}

struct Span {
    trace: Trace,
    own: String,
    method: String,
    route: String,
    status: u16,
    ended_ns: i64,
}

fn random_hex<const BYTES: usize>() -> Option<String> {
    let mut bytes = [0u8; BYTES];
    fill_random(&mut bytes).ok()?;
    Some(bytes.iter().map(|byte| format!("{byte:02x}")).collect())
}

fn is_name(text: &str, length: usize) -> bool {
    let is_hex = |byte: u8| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte);
    text.len() == length && text.bytes().all(is_hex) && text.bytes().any(|byte| byte != b'0')
}

fn parent_of(headers: &HeaderMap) -> Option<(String, String, bool)> {
    let mut parts = headers.get(PARENT)?.to_str().ok()?.split('-');
    let (_version, trace, parent) = (parts.next()?, parts.next()?, parts.next()?);
    let flags = u8::from_str_radix(parts.next()?, 16).ok()?;
    let is_good = is_name(trace, 32) && is_name(parent, 16);
    is_good.then(|| (trace.to_string(), parent.to_string(), flags & 1 == 1))
}

fn is_picked(share: f64) -> bool {
    let mut bytes = [0u8; 4];
    fill_random(&mut bytes).is_ok()
        && f64::from(u32::from_le_bytes(bytes)) < share * (f64::from(u32::MAX) + 1.0)
}

impl Traces {
    pub fn begin(&self, headers: &HeaderMap) -> Option<Trace> {
        self.out.as_ref()?;
        let (id, parent) = match parent_of(headers) {
            Some((_, _, false)) => return None,
            Some((id, parent, true)) => (id, Some(parent)),
            None if is_picked(self.share) => (random_hex::<16>()?, None),
            None => return None,
        };
        Some(Trace {
            id,
            parent,
            started_ns: now_ns(),
        })
    }

    pub fn end(&self, trace: Option<Trace>, method: &str, route: &str, status: u16) {
        let (Some(trace), Some(out), Some(own)) = (trace, &self.out, random_hex::<8>()) else {
            return;
        };
        drop(out.try_send(Span {
            trace,
            own,
            method: method.to_string(),
            route: route.to_string(),
            status,
            ended_ns: now_ns(),
        }));
    }

    pub fn start(
        settings: Option<&Traced>,
    ) -> Result<(Self, Option<impl Future<Output = ()> + Send + use<>>), ServerError> {
        let Some(settings) = settings else {
            return Ok((Self { share: 0.0, out: None }, None));
        };
        let wrong = |reason: String| ServerError::Config(format!("traces: {reason}"));
        if !(0.0..=1.0).contains(&settings.share) {
            return Err(wrong("share must be between 0 and 1".to_string()));
        }
        let url = Url::parse(&settings.endpoint).map_err(|e| wrong(e.to_string()))?;
        let rules = EgressRules {
            allow_private_networks: true,
        };
        rules.check_url(url.as_str()).map_err(|e| wrong(e.to_string()))?;
        let outside = Outside::new(rules, &TrustedRoots::System, Handle::current())?;
        let (out, waiting) = mpsc::channel(WAITING);
        let own = Self {
            share: settings.share,
            out: Some(out),
        };
        Ok((own, Some(send_all(outside, url, waiting))))
    }
}

fn text(key: &str, value: &str) -> Value {
    json!({ "key": key, "value": { "stringValue": value } })
}

impl Span {
    fn describe(&self) -> Value {
        let mut span = json!({
            "traceId": self.trace.id,
            "spanId": self.own,
            "name": format!("{} {}", self.method, self.route),
            "kind": SERVER_SPAN,
            "startTimeUnixNano": self.trace.started_ns.to_string(),
            "endTimeUnixNano": self.ended_ns.to_string(),
            "attributes": [
                text("http.request.method", &self.method),
                text("http.route", &self.route),
                {
                    "key": "http.response.status_code",
                    "value": { "intValue": self.status.to_string() },
                },
            ],
        });
        if let Some(parent) = &self.trace.parent {
            span["parentSpanId"] = json!(parent);
        }
        if self.status >= 500 {
            span["status"] = json!({ "code": FAILED });
        }
        span
    }
}

fn package(spans: &[Span]) -> Value {
    json!({ "resourceSpans": [{
        "resource": { "attributes": [
            text("service.name", "oak-server"),
            text("service.version", env!("CARGO_PKG_VERSION")),
        ] },
        "scopeSpans": [{
            "scope": { "name": "oak" },
            "spans": spans.iter().map(Span::describe).collect::<Vec<_>>(),
        }],
    }] })
}

async fn send_all(outside: Outside, url: Url, mut waiting: mpsc::Receiver<Span>) {
    let mut spans = Vec::with_capacity(SENT_AT_ONCE);
    while waiting.recv_many(&mut spans, SENT_AT_ONCE).await > 0 {
        let request = Outbound {
            asked_by: "traces".to_string(),
            url: url.clone(),
            method: "POST".to_string(),
            headers: vec![("content-type".to_string(), "application/json".to_string())],
            body: package(&spans).to_string().into_bytes(),
            timeout: TIME_TO_SEND,
        };
        spans.clear();
        match outside.fetch(request).await {
            Ok(answer) if answer.status < 300 => {}
            Ok(answer) => tracing::warn!(status = answer.status, "the collector refused traces"),
            Err(error) => tracing::warn!(error, "could not send traces"),
        }
        tokio::time::sleep(SEND_EVERY).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn headers(parent: &str) -> Result<HeaderMap, http::header::InvalidHeaderValue> {
        Ok(HeaderMap::from_iter([(http::HeaderName::from_static(PARENT), parent.parse()?)]))
    }

    #[test]
    fn a_trace_follows_the_decision_of_its_caller() -> Result<(), http::header::InvalidHeaderValue> {
        let (trace, parent) = ("0af7651916cd43dd8448eb211c80319c", "b7ad6b7169203331");
        let known = parent_of(&headers(&format!("00-{trace}-{parent}-01"))?);
        assert_eq!(known, Some((trace.to_string(), parent.to_string(), true)));
        let not_picked = parent_of(&headers(&format!("00-{trace}-{parent}-00"))?);
        assert_eq!(not_picked.map(|(_, _, picked)| picked), Some(false));
        let zeros = "0".repeat(32);
        for bad in ["", "00", "00-x-y-01", &format!("00-{zeros}-{parent}-01"), &format!("00-{trace}-\"-01")] {
            assert_eq!(parent_of(&headers(bad)?), None, "{bad}");
        }
        assert!(is_picked(1.0));
        assert!(!is_picked(0.0));
        Ok(())
    }
}
