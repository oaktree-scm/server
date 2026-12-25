use crate::buffers::STREAM_WINDOW;
use crate::ServerError;
use crate::acme::Challenges;
use crate::gate::{Peer, holding};
use crate::seats::{Seat, Seats, neighborhood};
use crate::stalls::Stalls;
use axum::Router;
use axum::body::Body;
use http::Request;
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use hyper_util::server::conn::auto::Builder;
use oaktree_crypto::CHALLENGE_PROTOCOL;
use rustls::ServerConfig;
use rustls::server::Acceptor;
use std::convert::Infallible;
use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UnixListener, UnixStream};
use tokio::sync::{Semaphore, watch};
use tokio::task::JoinSet;
use tokio::time::timeout;
use tokio_rustls::LazyConfigAcceptor;
use tokio_rustls::server::TlsStream;
use tower::ServiceExt;

const TIME_FOR_HANDSHAKE: Duration = Duration::from_secs(10);
const TIME_FOR_HEADERS: Duration = Duration::from_secs(20);
const PING_EVERY: Duration = Duration::from_secs(20);
const PING_ANSWER: Duration = Duration::from_secs(20);
const STREAMS: u32 = 256;
const LARGEST_HEADERS: u32 = 128 * 1024;

#[derive(Clone)]
pub struct Doors {
    pub all: Arc<Semaphore>,
    pub each: Arc<Seats<String>>,
    pub idle: Duration,
    pub drain: Duration,
    pub stalled: Duration,
    pub draining: watch::Receiver<bool>,
}

pub struct Entered {
    _all: tokio::sync::OwnedSemaphorePermit,
    _own: Seat<String>,
}

impl Doors {
    pub fn enter(&self, peer: SocketAddr) -> Option<Entered> {
        Some(Entered {
            _own: self.each.take(neighborhood(peer.ip()))?,
            _all: Arc::clone(&self.all).try_acquire_owned().ok()?,
        })
    }
}

pub struct Pulse {
    start: Instant,
    busy: AtomicUsize,
    last_ms: AtomicU64,
}

pub struct Beat(Arc<Pulse>);

impl Pulse {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            start: Instant::now(),
            busy: AtomicUsize::new(0),
            last_ms: AtomicU64::new(0),
        })
    }

    fn touch(&self) {
        let now = u64::try_from(self.start.elapsed().as_millis()).unwrap_or(u64::MAX);
        self.last_ms.store(now, Ordering::Relaxed);
    }

    pub fn beat(self: &Arc<Self>) -> Beat {
        self.busy.fetch_add(1, Ordering::Relaxed);
        self.touch();
        Beat(Arc::clone(self))
    }

    pub async fn quiet_for(&self, limit: Duration) {
        loop {
            let last = Duration::from_millis(self.last_ms.load(Ordering::Relaxed));
            let quiet = self.start.elapsed().saturating_sub(last);
            if self.busy.load(Ordering::Relaxed) > 0 {
                tokio::time::sleep(limit).await;
            } else if quiet >= limit {
                return;
            } else {
                tokio::time::sleep(limit - quiet).await;
            }
        }
    }
}

impl Drop for Beat {
    fn drop(&mut self) {
        self.0.touch();
        self.0.busy.fetch_sub(1, Ordering::Relaxed);
    }
}

pub async fn drained(draining: &watch::Receiver<bool>) {
    let mut draining = draining.clone();
    drop(draining.wait_for(|over| *over).await);
}

pub async fn bind(address: SocketAddr) -> Result<TcpListener, ServerError> {
    TcpListener::bind(address).await.map_err(|e| ServerError::Listen(address, e))
}

pub trait Front: Send + Sync + 'static {
    type Stream: AsyncRead + AsyncWrite + Unpin + Send + 'static;

    fn next(&self) -> impl Future<Output = io::Result<(Self::Stream, SocketAddr)>> + Send;
}

impl Front for TcpListener {
    type Stream = TcpStream;

    async fn next(&self) -> io::Result<(TcpStream, SocketAddr)> {
        let (stream, peer) = self.accept().await?;
        drop(stream.set_nodelay(true));
        Ok((stream, peer))
    }
}

impl Front for UnixListener {
    type Stream = UnixStream;

    async fn next(&self) -> io::Result<(UnixStream, SocketAddr)> {
        let (stream, _) = self.accept().await?;
        Ok((stream, SocketAddr::from((Ipv4Addr::LOCALHOST, 0))))
    }
}

#[derive(Clone)]
pub struct Greeting {
    pub usual: Arc<ServerConfig>,
    pub challenges: Option<Arc<Challenges>>,
}

impl Greeting {
    async fn accept<S>(self, stream: S) -> io::Result<Option<TlsStream<S>>>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let start = LazyConfigAcceptor::new(Acceptor::default(), stream).await?;
        let hello = start.client_hello();
        let asks = |name: &[u8]| hello.alpn().is_some_and(|mut all| all.any(|own| own == name));
        if !asks(CHALLENGE_PROTOCOL) {
            return start.into_stream(self.usual).await.map(Some);
        }
        let name = hello.server_name().map(str::to_string);
        if let (Some(challenges), Some(name)) = (self.challenges, name)
            && let Some(config) = challenges.answer(name).await
        {
            start.into_stream(config).await?.shutdown().await?;
        }
        Ok(None)
    }
}

pub async fn serve(listener: impl Front, tls: Option<Greeting>, router: Router, doors: Doors) {
    let mut open = JoinSet::new();
    loop {
        let accepted = tokio::select! {
            accepted = listener.next() => accepted,
            () = drained(&doors.draining) => break,
            Some(_) = open.join_next() => continue,
        };
        let (stream, peer) = match accepted {
            Ok(accepted) => accepted,
            Err(error) => {
                tracing::warn!(%error, "could not accept a connection");
                tokio::time::sleep(Duration::from_millis(50)).await;
                continue;
            }
        };
        let Some(entered) = doors.enter(peer) else {
            continue;
        };
        let (tls, router, doors) = (tls.clone(), router.clone(), doors.clone());
        open.spawn(async move {
            let _entered = entered;
            match tls {
                None => converse(stream, peer, router, &doors).await,
                Some(tls) => {
                    let accepted = timeout(TIME_FOR_HANDSHAKE, tls.accept(stream)).await;
                    if let Ok(Ok(Some(stream))) = accepted {
                        converse(stream, peer, router, &doors).await;
                    }
                }
            }
        });
    }
    drop(listener);
    let finish = async { while open.join_next().await.is_some() {} };
    if timeout(doors.drain, finish).await.is_err() {
        tracing::warn!(left = open.len(), "closed connections that did not finish in time");
    }
}

async fn converse<S>(stream: S, peer: SocketAddr, router: Router, doors: &Doors)
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let pulse = Pulse::new();
    let beats = Arc::clone(&pulse);
    let stalls = Arc::new(Stalls::default());
    let watching = Arc::clone(&stalls);
    let service = service_fn(move |request: Request<Incoming>| {
        let beat = beats.beat();
        let (router, watching) = (router.clone(), Arc::clone(&watching));
        async move {
            let mut request = request.map(Body::new);
            request.extensions_mut().insert(Peer(peer));
            let Ok(response) = router.oneshot(request).await;
            Ok::<_, Infallible>(holding(response, beat).map(|body| watching.watch(body)))
        }
    });
    let mut builder = Builder::new(TokioExecutor::new());
    builder
        .http1()
        .timer(TokioTimer::new())
        .header_read_timeout(TIME_FOR_HEADERS);
    builder
        .http2()
        .timer(TokioTimer::new())
        .max_concurrent_streams(STREAMS)
        .initial_stream_window_size(STREAM_WINDOW)
        .initial_connection_window_size(STREAM_WINDOW * 4)
        .max_header_list_size(LARGEST_HEADERS)
        .keep_alive_interval(PING_EVERY)
        .keep_alive_timeout(PING_ANSWER);
    let connection = builder.serve_connection(TokioIo::new(stream), service);
    let mut connection = std::pin::pin!(connection);
    tokio::select! {
        ended = connection.as_mut() => {
            if let Err(error) = ended {
                tracing::debug!(%error, "a connection ended early");
            }
            return;
        }
        () = pulse.quiet_for(doors.idle) => {}
        () = stalls.keep_dropping(doors.stalled) => {}
        () = drained(&doors.draining) => {}
    }
    connection.as_mut().graceful_shutdown();
    drop(timeout(doors.drain, connection).await);
}
