use crate::buffers::{Buffers, read_body};
use crate::config::{Limits, Tls};
use crate::gate::{Peer, Refusal, bearer, text_header};
use crate::listen::{self, Doors, Greeting};
use crate::seats::{Seats, neighborhood};
use crate::streams::{Flow, HELD_PARTS, flow};
use crate::health::{METRICS_TYPE, certificate_measure, free_measure, live};
use crate::metrics::{Metrics, count, counter, gauge, method_name};
use crate::tls::{CertificateFiles, Certificates};
use crate::{ServerError, first_trouble};
use axum::Router;
use axum::extract::{DefaultBodyLimit, MatchedPath, Path as At, Request, State};
use axum::middleware::{Next, from_fn_with_state};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use http::header;
use oaktree_client::{Call, Client, ClientError, Identity, Payload, Reply, Transport};
use oaktree_core::{ObjectKind, RawCasWireFrame};
use oaktree_crypto::{ObjectId, TrustedRoots, server_config};
use oaktree_platform::ErrorKind;
use oaktree_platform::objects::LARGEST_SENT_ALONG;
use oaktree_protocol::{
    FetchRequest, LARGEST_FETCH, PACK_TYPE, PROOF, PackReader, begin_pack, end_pack,
    write_frame, write_held,
};
use oaktree_storage::{LOCK_FILE, SegmentCas, SegmentCasConfig, StorageError, free_space};
use serde::Deserialize;
use std::collections::HashSet;
use std::fs;
use std::net::SocketAddr;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, RwLock};
use std::time::{Duration, Instant};
use tokio::net::UnixListener;
use tokio::sync::{Semaphore, watch};
use tokio::task::JoinSet;

const REQUEST_BYTES: usize = 32 << 20;
const SEND_AT_ONCE: usize = 1 << 20;
const SHELF: &str = "shelf-";
const ARRIVING: &str = "arriving";
const OBJECTS: &str = "objects";
const FETCH: &str = "/v1/repos/{org}/{repo}/objects/fetch";

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CacheConfig {
    pub upstream: String,
    pub data_dir: PathBuf,
    #[serde(default)]
    pub upstream_certificates: Option<PathBuf>,
    #[serde(default)]
    pub listen: Vec<SocketAddr>,
    #[serde(default)]
    pub socket: Option<PathBuf>,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub tls: Option<Tls>,
    #[serde(default = "largest_size")]
    pub bytes: u64,
    #[serde(default)]
    pub start_from: Option<PathBuf>,
    #[serde(default)]
    pub metrics_listen: Option<SocketAddr>,
    #[serde(default)]
    pub limits: Limits,
}

fn largest_size() -> u64 {
    50 << 30
}

impl CacheConfig {
    pub fn new(upstream: impl Into<String>, data_dir: impl Into<PathBuf>) -> Self {
        Self {
            upstream: upstream.into(),
            data_dir: data_dir.into(),
            upstream_certificates: None,
            listen: Vec::new(),
            socket: None,
            name: None,
            tls: None,
            bytes: largest_size(),
            start_from: None,
            metrics_listen: None,
            limits: Limits::default(),
        }
    }
}

struct Pair {
    number: u64,
    new: Arc<SegmentCas>,
    old: Option<Arc<SegmentCas>>,
}

type Both = (Arc<SegmentCas>, Option<Arc<SegmentCas>>);

struct Shelves {
    dir: PathBuf,
    each: u64,
    pair: RwLock<Pair>,
    turning: Mutex<()>,
}

struct Cache {
    upstream: Client,
    shelves: Shelves,
    requests: Arc<Semaphore>,
    buffers: Arc<Buffers>,
    most_requests: usize,
    metrics: Metrics,
    served: AtomicU64,
    fetched: AtomicU64,
    certificates: OnceLock<Arc<Certificates>>,
}

pub struct CacheNode {
    pub addresses: Vec<SocketAddr>,
    pub metrics_address: Option<SocketAddr>,
    cache: Arc<Cache>,
    stop: watch::Sender<bool>,
    fronts: JoinSet<()>,
    background: JoinSet<()>,
}

fn file<T>(path: &Path, result: std::io::Result<T>) -> Result<T, ServerError> {
    result.map_err(|e| ServerError::File(path.to_path_buf(), e))
}

fn frame_from(shelf: &SegmentCas, id: &ObjectId) -> Result<RawCasWireFrame, StorageError> {
    let read = shelf.get_raw_wire_frame(id);
    if read.as_ref().is_err_and(StorageError::is_damage) {
        shelf.forget(id);
    }
    read
}

impl Shelves {
    fn place(dir: &Path, number: u64) -> PathBuf {
        dir.join(format!("{SHELF}{number:08}"))
    }

    fn numbers(dir: &Path) -> Result<Vec<u64>, ServerError> {
        let mut numbers = Vec::new();
        for entry in file(dir, fs::read_dir(dir))? {
            let name = file(dir, entry)?.file_name();
            numbers.extend(
                name.to_str().and_then(|name| name.strip_prefix(SHELF)?.parse::<u64>().ok()),
            );
        }
        numbers.sort_unstable();
        Ok(numbers)
    }

    fn copy_shelves(from: &Path, dir: &Path) -> Result<(), ServerError> {
        let mut numbers = Self::numbers(from)?;
        for number in numbers.split_off(numbers.len().saturating_sub(2)) {
            let (source, arriving) = (Self::place(from, number), dir.join(ARRIVING));
            file(&arriving, fs::create_dir(&arriving))?;
            let mut names = Vec::new();
            for entry in file(&source, fs::read_dir(&source))? {
                names.push(file(&source, entry)?.file_name());
            }
            names.sort_unstable();
            for name in names.iter().filter(|name| *name != LOCK_FILE) {
                let part = source.join(name);
                file(&part, fs::copy(&part, arriving.join(name)))?;
            }
            file(&arriving, fs::rename(&arriving, Self::place(dir, number)))?;
        }
        Ok(())
    }

    fn open(dir: PathBuf, bytes: u64, start_from: Option<&Path>) -> Result<Self, ServerError> {
        file(&dir, fs::create_dir_all(&dir))?;
        let arriving = dir.join(ARRIVING);
        if arriving.exists() {
            file(&arriving, fs::remove_dir_all(&arriving))?;
        }
        let mut numbers = Self::numbers(&dir)?;
        if let Some(from) = start_from.filter(|_| numbers.is_empty()) {
            if let Err(error) = Self::copy_shelves(&from.join(OBJECTS), &dir) {
                tracing::warn!(%error, "starting without everything the other cache holds");
            }
            numbers = Self::numbers(&dir)?;
        }
        let number = numbers.last().copied().unwrap_or(0);
        for stale in numbers.iter().filter(|held| **held + 1 < number) {
            let place = Self::place(&dir, *stale);
            file(&place, fs::remove_dir_all(&place))?;
        }
        let shelf = |number| SegmentCas::open(Self::place(&dir, number), SegmentCasConfig::default());
        let old = match number.checked_sub(1).filter(|before| numbers.contains(before)) {
            Some(before) => Some(Arc::new(shelf(before)?)),
            None => None,
        };
        let new = Arc::new(shelf(number)?);
        Ok(Self {
            pair: RwLock::new(Pair { number, new, old }),
            dir,
            each: (bytes / 2).max(1),
            turning: Mutex::new(()),
        })
    }

    fn both(&self) -> Both {
        let pair = self.pair.read().unwrap_or_else(|e| e.into_inner());
        (Arc::clone(&pair.new), pair.old.clone())
    }

    fn turn(&self) -> Result<(), StorageError> {
        let Ok(_turning) = self.turning.try_lock() else {
            return Ok(());
        };
        let number = {
            let pair = self.pair.read().unwrap_or_else(|e| e.into_inner());
            if pair.new.total_stored_bytes() < self.each {
                return Ok(());
            }
            pair.number + 1
        };
        let fresh = SegmentCas::open(Self::place(&self.dir, number), SegmentCasConfig::default())?;
        {
            let mut pair = self.pair.write().unwrap_or_else(|e| e.into_inner());
            let last = std::mem::replace(&mut pair.new, Arc::new(fresh));
            pair.old = Some(last);
            pair.number = number;
        }
        if let Some(stale) = number.checked_sub(2) {
            let place = Self::place(&self.dir, stale);
            if place.exists() {
                fs::remove_dir_all(place)?;
            }
        }
        Ok(())
    }

    fn keep(&self, frames: &[RawCasWireFrame]) -> Result<(), StorageError> {
        self.both().0.put_raw_wire_batch_verified(frames)?;
        self.turn()
    }

    fn frames_of(
        &self,
        (new, old): &Both,
        id: &ObjectId,
        with_contents: bool,
    ) -> Result<Option<Vec<RawCasWireFrame>>, StorageError> {
        for (shelf, is_old) in [(Some(new), false), (old.as_ref(), true)] {
            let Some(shelf) = shelf.filter(|shelf| shelf.contains(id)) else {
                continue;
            };
            let first = frame_from(shelf, id)?;
            let mut frames = Vec::new();
            if with_contents && first.kind == ObjectKind::BlobDescriptor {
                let blob = shelf.blob_descriptor(id)?;
                if blob.total_size() <= LARGEST_SENT_ALONG {
                    let parts = blob.chunk_ids();
                    if !parts.iter().all(|part| shelf.contains(part)) {
                        continue;
                    }
                    for part in &parts {
                        frames.push(frame_from(shelf, part)?);
                    }
                }
            }
            frames.insert(0, first);
            if is_old {
                self.keep(&frames)?;
            }
            return Ok(Some(frames));
        }
        Ok(None)
    }

    fn has((new, old): &Both, id: &ObjectId, with_contents: bool) -> bool {
        [Some(new), old.as_ref()].into_iter().flatten().any(|shelf| {
            if !shelf.contains(id) {
                return false;
            }
            let whole = |shelf: &SegmentCas| -> Result<bool, StorageError> {
                if !with_contents || shelf.get(id)?.kind != ObjectKind::BlobDescriptor {
                    return Ok(true);
                }
                let blob = shelf.blob_descriptor(id)?;
                Ok(blob.total_size() > LARGEST_SENT_ALONG
                    || blob.chunk_ids().iter().all(|part| shelf.contains(part)))
            };
            whole(shelf).unwrap_or(false)
        })
    }
}

async fn on_disk<T: Send + 'static>(
    work: impl FnOnce() -> Result<T, StorageError> + Send + 'static,
) -> Result<T, Refusal> {
    match tokio::task::spawn_blocking(work).await {
        Ok(Ok(done)) => Ok(done),
        Ok(Err(error)) => Err(Refusal::internal(&error.to_string())),
        Err(crash) => Err(Refusal::internal(&crash.to_string())),
    }
}

fn passed_on(error: ClientError) -> Refusal {
    match error {
        ClientError::Refused(status, failure) => Refusal { status, failure },
        other => Refusal::new(ErrorKind::Unavailable, format!("the main server: {other}")),
    }
}

async fn fetch(
    State(cache): State<Arc<Cache>>,
    At((org, repo)): At<(String, String)>,
    request: Request,
) -> Result<Response, Refusal> {
    let turn = Arc::clone(&cache.requests)
        .try_acquire_owned()
        .map_err(|_| Refusal::new(ErrorKind::Unavailable, "this cache is busy"))?;
    let (parts, body) = request.into_parts();
    let peer = parts.extensions.get::<Peer>().map(|peer| neighborhood(peer.0.ip()));
    let hold = cache.buffers.hold(peer.unwrap_or_default());
    let (bytes, mut hold) = read_body(hold, body, REQUEST_BYTES).await?;
    hold.more(SEND_AT_ONCE * HELD_PARTS).await?;
    let mut wanted: FetchRequest =
        serde_json::from_slice(&bytes).map_err(|e| Refusal::invalid(e.to_string()))?;
    if wanted.objects.len() > LARGEST_FETCH {
        return Err(Refusal::invalid(format!("ask for at most {LARGEST_FETCH} objects at a time")));
    }
    let theirs = std::mem::take(&mut wanted.held);
    let with_contents = wanted.with_contents;
    let asked: Vec<ObjectId> = wanted.objects.iter().map(|one| one.id).collect();
    let pinned = Arc::new(cache.shelves.both());
    let look = Arc::clone(&pinned);
    wanted.held = on_disk(move || {
        Ok(asked.into_iter().filter(|id| Shelves::has(&look, id, with_contents)).collect())
    })
    .await?;
    let mut headers = vec![("content-type", "application/json".to_string())];
    if let Some(token) = bearer(&parts.headers) {
        headers.push(("authorization", format!("Bearer {token}")));
    }
    headers.extend(text_header(&parts.headers, PROOF).map(|value| (PROOF, value.to_string())));
    if let Some(Peer(peer)) = parts.extensions.get::<Peer>() {
        headers.push(("x-forwarded-for", peer.ip().to_string()));
    }
    let path = format!("/v1/repos/{org}/{repo}/objects/fetch");
    let body = serde_json::to_vec(&wanted).map_err(|e| Refusal::internal(&e.to_string()))?;
    let call = Call {
        headers,
        signed_in: false,
        body: Payload::Held(body.into()),
        ..Call::post(&path, "application/json", Vec::new())
    };
    let answer = cache.upstream.send_as_is(&call).await.map_err(passed_on)?;
    let (flow, body) = flow();
    tokio::spawn(async move {
        let _held = (turn, hold);
        let promise = Promise {
            pinned,
            with_contents,
            theirs: theirs.into_iter().collect(),
        };
        if let Err(refusal) = pass_on(&cache, answer, &promise, &flow).await {
            flow.fail(refusal.failure.message).await;
        }
    });
    Ok(([(header::CONTENT_TYPE, PACK_TYPE)], body).into_response())
}

struct Promise {
    pinned: Arc<Both>,
    with_contents: bool,
    theirs: HashSet<ObjectId>,
}

struct Outgoing<'a> {
    flow: &'a Flow,
    pack: Vec<u8>,
    count: u32,
}

impl Outgoing<'_> {
    async fn add(&mut self, frames: &[RawCasWireFrame]) -> Result<bool, Refusal> {
        for frame in frames {
            write_frame(&mut self.pack, frame).map_err(|e| Refusal::internal(&e.to_string()))?;
            self.count += 1;
        }
        Ok(self.pack.len() < SEND_AT_ONCE || self.flow.send(std::mem::take(&mut self.pack)).await)
    }
}

async fn pass_on(
    cache: &Arc<Cache>,
    mut answer: Reply,
    promise: &Promise,
    flow: &Flow,
) -> Result<(), Refusal> {
    let bad = |error: ClientError| Refusal::internal(&error.to_string());
    let mut reader = PackReader::default();
    let mut out = Outgoing {
        flow,
        pack: begin_pack(),
        count: 0,
    };
    let mut allowed = Vec::new();
    let (mut waiting, mut size, mut is_over) = (Vec::new(), 0, false);
    while !is_over {
        match answer.next().await.map_err(bad)? {
            Some(part) => {
                let frames = reader.push(&part).map_err(|e| Refusal::internal(&e.to_string()))?;
                allowed.extend(reader.take_held());
                size += frames.iter().map(|frame| frame.payload.len()).sum::<usize>();
                waiting.extend(frames);
            }
            None => is_over = true,
        }
        if waiting.is_empty() || (size < SEND_AT_ONCE && !is_over) {
            continue;
        }
        size = 0;
        let frames = Arc::new(std::mem::take(&mut waiting));
        let (shelves, kept) = (Arc::clone(cache), Arc::clone(&frames));
        on_disk(move || shelves.shelves.keep(&kept)).await?;
        cache.fetched.fetch_add(frames.len() as u64, Ordering::Relaxed);
        if !out.add(&frames).await? {
            return Ok(());
        }
    }
    reader.finish().map_err(|e| Refusal::internal(&e.to_string()))?;
    for id in allowed {
        if promise.theirs.contains(&id) {
            write_held(&mut out.pack, &id);
            out.count += 1;
            continue;
        }
        let (shelves, pinned) = (Arc::clone(cache), Arc::clone(&promise.pinned));
        let with_contents = promise.with_contents;
        let frames = on_disk(move || shelves.shelves.frames_of(&pinned, &id, with_contents))
            .await?
            .ok_or_else(|| Refusal::internal(&format!("{id} left the cache too early")))?;
        cache.served.fetch_add(frames.len() as u64, Ordering::Relaxed);
        if !out.add(&frames).await? {
            return Ok(());
        }
    }
    end_pack(&mut out.pack, out.count);
    flow.send(out.pack).await;
    Ok(())
}

async fn around(State(cache): State<Arc<Cache>>, request: Request, next: Next) -> Response {
    let (started, method) = (Instant::now(), method_name(request.method()));
    let route = request.extensions().get::<MatchedPath>().cloned();
    let response = next.run(request).await;
    let route = route.as_ref().map_or("none", MatchedPath::as_str);
    let status = response.status().as_u16();
    cache.metrics.record(method, route, status, started.elapsed());
    response
}

async fn metrics(State(cache): State<Arc<Cache>>) -> Response {
    let (new, old) = cache.shelves.both();
    let bytes = new.total_stored_bytes() + old.map_or(0, |old| old.total_stored_bytes());
    let in_flight = cache.most_requests.saturating_sub(cache.requests.available_permits());
    let read = |counter: &AtomicU64| count(counter.load(Ordering::Relaxed));
    let mut all = vec![
        gauge("oak_requests_in_flight", "Requests being answered", count(in_flight)),
        gauge("oak_requests_limit", "Most requests answered at once", count(cache.most_requests)),
        gauge("oak_buffered_bytes", "Memory held by large requests", count(cache.buffers.total())),
        gauge("oak_buffered_limit", "Most memory large requests may hold", count(cache.buffers.limit())),
        gauge("oak_cache_bytes", "Bytes this cache holds", count(bytes)),
        counter("oak_cache_served_total", "Objects served from this cache", read(&cache.served)),
        counter(
            "oak_cache_fetched_total",
            "Objects that had to come from the main server",
            read(&cache.fetched),
        ),
    ];
    all.extend(free_space(&cache.shelves.dir).ok().map(|free| free_measure(count(free))));
    let certificates = cache.certificates.get();
    all.extend(certificates.and_then(|held| held.ends_at()).map(certificate_measure));
    ([(header::CONTENT_TYPE, METRICS_TYPE)], cache.metrics.render(&all)).into_response()
}

async fn elsewhere() -> Refusal {
    Refusal::new(ErrorKind::NotFound, "this is a cache; it only serves objects/fetch")
}

fn open_socket(path: &Path) -> Result<UnixListener, ServerError> {
    if let Some(folder) = path.parent().filter(|folder| !folder.exists()) {
        file(folder, fs::create_dir_all(folder))?;
        file(folder, fs::set_permissions(folder, fs::Permissions::from_mode(0o700)))?;
    }
    if std::os::unix::net::UnixStream::connect(path).is_ok() {
        return Err(ServerError::Config(format!("{} is already in use", path.display())));
    }
    if path.exists() {
        file(path, fs::remove_file(path))?;
    }
    let listener = file(path, UnixListener::bind(path))?;
    file(path, fs::set_permissions(path, fs::Permissions::from_mode(0o600)))?;
    Ok(listener)
}

impl CacheNode {
    pub async fn start(config: CacheConfig) -> Result<Self, ServerError> {
        let roots = match &config.upstream_certificates {
            Some(path) => TrustedRoots::from_pem(&file(path, fs::read(path))?)?,
            None => TrustedRoots::System,
        };
        if config.listen.is_empty() && config.socket.is_none() {
            return Err(ServerError::Config(
                "say where to listen: 'listen' for the network or 'socket' for this machine"
                    .to_string(),
            ));
        }
        let upstream = Client::new(&config.upstream, &roots, Transport::Http2, Identity::Nobody)
            .map_err(|e| ServerError::Config(e.to_string()))?;
        let (dir, bytes) = (config.data_dir.join(OBJECTS), config.bytes);
        let start_from = config.start_from.clone();
        let shelves = tokio::task::spawn_blocking(move || {
            Shelves::open(dir, bytes, start_from.as_deref())
        })
            .await
            .map_err(|e| ServerError::Config(format!("opening the store crashed: {e}")))??;
        let limits = &config.limits;
        let (stop, draining) = watch::channel(false);
        let doors = Doors {
            all: Arc::new(Semaphore::new(limits.connections)),
            each: Seats::new(limits.connections_per_address),
            idle: Duration::from_secs(limits.idle_seconds),
            drain: Duration::from_secs(limits.drain_seconds),
            stalled: Duration::from_secs(limits.stalled_seconds),
            draining,
        };
        let cache = Arc::new(Cache {
            upstream,
            shelves,
            requests: Arc::new(Semaphore::new(limits.requests)),
            buffers: Buffers::new(limits.buffer_bytes),
            most_requests: limits.requests,
            metrics: Metrics::default(),
            served: AtomicU64::new(0),
            fetched: AtomicU64::new(0),
            certificates: OnceLock::new(),
        });
        let router: Router = Router::new()
            .route(FETCH, post(fetch))
            .route("/health/live", get(live))
            .fallback(elsewhere)
            .layer(DefaultBodyLimit::disable())
            .layer(from_fn_with_state(Arc::clone(&cache), around))
            .with_state(Arc::clone(&cache));
        let mut own = Self {
            addresses: Vec::new(),
            metrics_address: None,
            cache: Arc::clone(&cache),
            stop,
            fronts: JoinSet::new(),
            background: JoinSet::new(),
        };
        if !config.listen.is_empty() {
            let name = config.name.as_deref().unwrap_or("localhost");
            let (files, certificates) =
                CertificateFiles::open(config.tls.as_ref(), &config.data_dir, name)?;
            drop(cache.certificates.set(Arc::clone(&certificates)));
            let greeting = Greeting {
                usual: server_config(Arc::clone(&certificates) as _, &[b"h2"])?,
                challenges: None,
            };
            for address in &config.listen {
                let listener = listen::bind(*address).await?;
                own.addresses.extend(listener.local_addr().ok());
                let tls = Some(greeting.clone());
                own.fronts.spawn(listen::serve(listener, tls, router.clone(), doors.clone()));
            }
            own.background.spawn(files.keep_fresh(certificates));
        }
        if let Some(address) = config.metrics_listen {
            let listener = listen::bind(address).await?;
            own.metrics_address = listener.local_addr().ok();
            let private = Router::new()
                .route("/metrics", get(metrics))
                .route("/health/live", get(live))
                .with_state(cache);
            own.fronts.spawn(listen::serve(listener, None, private, doors.clone()));
        }
        if let Some(path) = &config.socket {
            own.fronts.spawn(listen::serve(open_socket(path)?, None, router, doors));
        }
        Ok(own)
    }

    pub async fn disk_trouble(&self) -> String {
        first_trouble(|| {
            let (new, old) = self.cache.shelves.both();
            new.trouble().or_else(|| old?.trouble())
        })
        .await
    }

    pub async fn stop(mut self) {
        self.stop.send_replace(true);
        while self.fronts.join_next().await.is_some() {}
        self.background.shutdown().await;
    }
}
