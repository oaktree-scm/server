use crate::buffers::{Buffers, Hold};
use crate::config::Config;
use crate::metrics::{Metrics, method_name};
use crate::now_ns;
use crate::seats::{Seat, Seats, neighborhood};
use crate::tls::Certificates;
use crate::traces::Traces;
use crate::watch::Hub;
use axum::Json;
use axum::body::{Body, HttpBody};
use axum::extract::{MatchedPath, Request, State};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use bytes::Bytes;
use futures_util::FutureExt;
use http::{HeaderMap, HeaderValue, StatusCode, header};
use http::request::Parts;
use http_body_util::BodyExt;
use oaktree_api::ApiError;
use oaktree_auth::{AuthError, Caller, Presented, random_id};
use oaktree_cluster::Cluster;
use oaktree_platform::{ErrorKind, PlatformError, PlatformService};
use oaktree_platform::operation::Options;
use oaktree_protocol::{DRY_RUN, ErrorBody, Failure, IDEMPOTENCY_KEY, PROOF};
use oaktree_storage::freshness::Since;
use std::net::{IpAddr, SocketAddr};
use std::panic::AssertUnwindSafe;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicI64, AtomicU64};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};
use tokio::sync::{Semaphore, watch};
use tokio::time::timeout;

const LONGEST_SILENCE: Duration = Duration::from_secs(30);
const EXPORTS_AT_ONCE: usize = 8;

#[derive(Debug, Clone, Copy)]
pub struct Peer(pub SocketAddr);

pub struct App {
    pub service: Arc<PlatformService>,
    pub cluster: Option<Arc<Cluster>>,
    pub backed_up_at: AtomicI64,
    pub backup_misses: AtomicU64,
    pub config: Config,
    pub metrics: Metrics,
    pub certificates: Arc<Certificates>,
    pub traces: Traces,
    pub hub: Arc<Hub>,
    pub scratch: PathBuf,
    pub transfers: Semaphore,
    pub requests: Arc<Semaphore>,
    pub callers: Arc<Seats<String>>,
    pub addresses: Arc<Seats<String>>,
    pub buffers: Arc<Buffers>,
    pub watchers: Arc<Seats<String>>,
    pub draining: watch::Receiver<bool>,
    pub alt_svc: Option<HeaderValue>,
}

pub fn scratch_dir(config: &Config) -> PathBuf {
    config.data_dir.join("scratch")
}

tokio::task_local! {
    static SINCE: Since;
}

impl App {
    pub fn does_shared_work(&self) -> bool {
        self.cluster.as_ref().is_none_or(|cluster| cluster.leads_shared())
    }

    pub fn new(
        service: Arc<PlatformService>,
        cluster: Option<Arc<Cluster>>,
        config: Config,
        draining: watch::Receiver<bool>,
        alt_svc: Option<HeaderValue>,
        certificates: Arc<Certificates>,
        traces: Traces,
    ) -> Self {
        let limits = &config.limits;
        Self {
            hub: Arc::new(Hub::default()),
            transfers: Semaphore::new(EXPORTS_AT_ONCE),
            requests: Arc::new(Semaphore::new(limits.requests)),
            callers: Seats::new(limits.requests_per_caller),
            addresses: Seats::new(limits.requests_per_address),
            buffers: Buffers::new(limits.buffer_bytes),
            watchers: Seats::new(limits.watches_per_caller),
            metrics: Metrics::default(),
            certificates,
            traces,
            service,
            cluster,
            backed_up_at: AtomicI64::new(0),
            backup_misses: AtomicU64::new(0),
            scratch: scratch_dir(&config),
            config,
            draining,
            alt_svc,
        }
    }

    pub async fn work<T: Send + 'static>(
        &self,
        work: impl FnOnce(&PlatformService) -> Result<T, PlatformError> + Send + 'static,
    ) -> Result<T, Refusal> {
        let service = Arc::clone(&self.service);
        let since = SINCE.try_with(Since::clone).unwrap_or_default();
        match tokio::task::spawn_blocking(move || since.during(|| work(&service))).await {
            Ok(result) => Ok(result?),
            Err(crash) => Err(Refusal::internal(&crash.to_string())),
        }
    }

    fn peer(&self, parts: &Parts) -> String {
        let direct = parts
            .extensions
            .get::<Peer>()
            .map_or(IpAddr::from([0, 0, 0, 0]), |peer| peer.0.ip().to_canonical());
        let behind = self
            .config
            .trusted_proxies
            .contains(&direct)
            .then(|| parts.headers.get_all("x-forwarded-for").iter().next_back())
            .flatten()
            .and_then(|value| value.to_str().ok())
            .and_then(|list| list.rsplit(',').next())
            .and_then(|last| last.trim().parse().ok());
        neighborhood(behind.unwrap_or(direct))
    }
}

#[derive(Debug)]
pub struct Refusal {
    pub status: StatusCode,
    pub failure: Failure,
}

fn kind_name(kind: ErrorKind) -> String {
    serde_json::to_value(kind)
        .ok()
        .and_then(|value| value.as_str().map(str::to_string))
        .unwrap_or_default()
}

impl Refusal {
    pub fn new(kind: ErrorKind, message: impl Into<String>) -> Self {
        Self {
            status: StatusCode::from_u16(kind.status()).unwrap_or(StatusCode::BAD_REQUEST),
            failure: Failure {
                kind: kind_name(kind),
                message: message.into(),
                retry_after_ms: None,
            },
        }
    }

    pub fn invalid(message: impl Into<String>) -> Self {
        Self::new(ErrorKind::Invalid, message)
    }

    pub fn internal(cause: &str) -> Self {
        let reference = random_id().unwrap_or_default();
        tracing::error!(reference, cause, "a request failed");
        Self::new(
            ErrorKind::Internal,
            format!("something went wrong here; tell the operator this reference: {reference}"),
        )
    }

    pub fn wait(kind: ErrorKind, message: &str, retry_after_ms: u64) -> Self {
        let mut refusal = Self::new(kind, message);
        refusal.failure.retry_after_ms = Some(retry_after_ms);
        refusal
    }
}

impl From<ApiError> for Refusal {
    fn from(error: ApiError) -> Self {
        PlatformError::from(error).into()
    }
}

impl From<PlatformError> for Refusal {
    fn from(error: PlatformError) -> Self {
        let kind = error.kind();
        if kind == ErrorKind::Internal {
            return Self::internal(&error.to_string());
        }
        let mut refusal = Self::new(kind, error.to_string());
        refusal.failure.retry_after_ms = error.retry_after_ms();
        refusal
    }
}

impl From<AuthError> for Refusal {
    fn from(error: AuthError) -> Self {
        PlatformError::from(error).into()
    }
}

impl IntoResponse for Refusal {
    fn into_response(self) -> Response {
        let retry = self.failure.retry_after_ms.map(|ms| ms.div_ceil(1000));
        let signed_out = self.status == StatusCode::UNAUTHORIZED;
        let body = ErrorBody {
            error: self.failure,
        };
        let mut response = (self.status, Json(body)).into_response();
        if let Some(seconds) = retry {
            response.headers_mut().insert(header::RETRY_AFTER, seconds.into());
        }
        if signed_out {
            response
                .headers_mut()
                .insert(header::WWW_AUTHENTICATE, HeaderValue::from_static("Bearer"));
        }
        response
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Access {
    SignedIn,
    AnyoneMayRead,
}

pub struct Admitted {
    pub caller: Caller,
    pub seat: Seat<String>,
}

pub fn text_header<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers.get(name).and_then(|value| value.to_str().ok())
}

pub fn bearer(headers: &HeaderMap) -> Option<&str> {
    let (scheme, token) = text_header(headers, "authorization")?.split_once(' ')?;
    scheme.eq_ignore_ascii_case("bearer").then(|| token.trim())
}

pub fn options(headers: &HeaderMap) -> Result<Options, Refusal> {
    let dry_run = match text_header(headers, DRY_RUN) {
        None | Some("false") => false,
        Some("true") => true,
        Some(other) => {
            return Err(Refusal::invalid(format!(
                "{DRY_RUN} must be true or false, not '{other}'"
            )));
        }
    };
    let idempotency_key = text_header(headers, IDEMPOTENCY_KEY).map(str::to_string);
    if idempotency_key.as_ref().is_some_and(|key| key.is_empty() || key.len() > 200) {
        return Err(Refusal::invalid(format!(
            "{IDEMPOTENCY_KEY} must be 1 to 200 characters long"
        )));
    }
    Ok(Options {
        dry_run,
        idempotency_key,
    })
}

impl App {
    pub async fn admit(&self, parts: &Parts, access: Access) -> Result<Admitted, Refusal> {
        self.admit_with(parts, bearer(&parts.headers).map(str::to_string), access).await
    }

    pub async fn admit_with(
        &self,
        parts: &Parts,
        token: Option<String>,
        access: Access,
    ) -> Result<Admitted, Refusal> {
        let peer = self.peer(parts);
        let nobody = token.is_none() && !parts.headers.contains_key(header::AUTHORIZATION);
        let method = parts.method.clone();
        let proof = text_header(&parts.headers, PROOF).map(str::to_string);
        let path = parts
            .uri
            .path_and_query()
            .map_or_else(String::new, |path| path.as_str().to_string());
        let open = access == Access::AnyoneMayRead && self.config.anonymous_reads;
        let caller = self
            .work(move |service| {
                if nobody && open {
                    return Ok(service.auth().admit_anonymous(&peer, now_ns())?);
                }
                let presented = Presented {
                    peer: &peer,
                    bearer: token.as_deref(),
                    proof: proof.as_deref(),
                    method: method.as_str(),
                    path: &path,
                };
                Ok(service.auth().authenticate(&presented, now_ns())?)
            })
            .await?;
        let seat = self
            .callers
            .take(caller.token.claims.subject.key())
            .ok_or_else(too_many)?;
        Ok(Admitted { caller, seat })
    }

    pub fn hold(&self, admitted: &Admitted) -> Hold {
        self.buffers.hold(admitted.caller.token.claims.subject.key())
    }

    pub fn visitor(&self, parts: &Parts) -> Result<(String, Seat<String>), Refusal> {
        let peer = self.peer(parts);
        let seat = self.callers.take(format!("visitor:{peer}")).ok_or_else(too_many)?;
        Ok((peer, seat))
    }
}

pub fn too_many() -> Refusal {
    Refusal::wait(ErrorKind::RateLimited, "too many requests at the same time", 1000)
}

pub async fn next_part(body: &mut Body) -> Result<Option<Bytes>, Refusal> {
    loop {
        let frame = timeout(LONGEST_SILENCE, body.frame())
            .await
            .map_err(|_| Refusal::invalid("the request body stopped arriving"))?;
        match frame {
            None => return Ok(None),
            Some(Err(error)) => return Err(Refusal::invalid(error.to_string())),
            Some(Ok(frame)) => {
                if let Ok(data) = frame.into_data() {
                    return Ok(Some(data));
                }
            }
        }
    }
}

pub struct Held<G> {
    body: Body,
    _guard: G,
}

pub fn holding<G: Send + Unpin + 'static>(response: Response, guard: G) -> Response {
    response.map(|body| {
        Body::new(Held {
            body,
            _guard: guard,
        })
    })
}

impl<G: Unpin> HttpBody for Held<G> {
    type Data = Bytes;
    type Error = axum::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<hyper::body::Frame<Bytes>, Self::Error>>> {
        Pin::new(&mut self.body).poll_frame(cx)
    }

    fn is_end_stream(&self) -> bool {
        self.body.is_end_stream()
    }

    fn size_hint(&self) -> hyper::body::SizeHint {
        self.body.size_hint()
    }
}

pub async fn around(State(app): State<Arc<App>>, request: Request, next: Next) -> Response {
    let started = Instant::now();
    let method = method_name(request.method());
    let trace = app.traces.begin(request.headers());
    let route = request
        .extensions()
        .get::<MatchedPath>()
        .map_or_else(|| "none".to_string(), |path| path.as_str().to_string());
    let (parts, body) = request.into_parts();
    let seat = app.addresses.take(app.peer(&parts));
    let request = Request::from_parts(parts, body);
    let mut response = match (seat, Arc::clone(&app.requests).try_acquire_owned()) {
        (None, _) => too_many().into_response(),
        (_, Err(_)) => {
            Refusal::wait(ErrorKind::Unavailable, "the server is busy", 1000).into_response()
        }
        (Some(seat), Ok(turn)) => match AssertUnwindSafe(SINCE.scope(Since::default(), next.run(request)))
            .catch_unwind()
            .await
        {
            Ok(response) => holding(response, (seat, turn)),
            Err(_) => Refusal::internal("a handler panicked").into_response(),
        },
    };
    let status = response.status().as_u16();
    let took = started.elapsed();
    app.metrics.record(method, &route, status, took);
    app.traces.end(trace, method, &route, status);
    tracing::debug!(method, route, status, took_us = took.as_micros() as u64, "request");
    let headers = response.headers_mut();
    let mut set = |name: &'static str, value: HeaderValue| {
        headers.entry(name).or_insert(value);
    };
    set("x-content-type-options", HeaderValue::from_static("nosniff"));
    set("strict-transport-security", HeaderValue::from_static("max-age=31536000"));
    set("cache-control", HeaderValue::from_static("no-store"));
    if let Some(alt_svc) = &app.alt_svc {
        set("alt-svc", alt_svc.clone());
    }
    response
}
