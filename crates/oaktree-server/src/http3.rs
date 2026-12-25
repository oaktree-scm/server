use crate::ServerError;
use crate::gate::{Peer, holding};
use crate::listen::{Beat, Doors, Pulse, drained};
use axum::Router;
use axum::body::Body;
use bytes::{Buf, Bytes};
use futures_util::stream::unfold;
use h3::error::Code;
use h3::server::{RequestResolver, RequestStream};
use h3_quinn::BidiStream;
use http::Response;
use http_body_util::BodyExt;
use quinn::{Endpoint, Incoming, ServerConfig, VarInt};
use std::net::SocketAddr;
use std::time::Duration;
use tokio::task::JoinSet;
use tokio::time::timeout;
use tower::ServiceExt;

const LARGEST_HEADERS: u64 = 128 * 1024;
const TIME_FOR_HANDSHAKE: Duration = Duration::from_secs(10);
const TIME_FOR_HEADERS: Duration = Duration::from_secs(20);
const LONGEST_STALL: Duration = Duration::from_secs(60);
const PIECE: usize = 64 << 10;

type Sending = RequestStream<h3_quinn::SendStream<Bytes>, Bytes>;

pub fn bind(address: SocketAddr, config: ServerConfig) -> Result<Endpoint, ServerError> {
    Endpoint::server(config, address).map_err(|e| ServerError::Listen(address, e))
}

pub async fn serve(endpoint: Endpoint, router: Router, doors: Doors) {
    let mut open = JoinSet::new();
    loop {
        let incoming = tokio::select! {
            incoming = endpoint.accept() => incoming,
            () = drained(&doors.draining) => break,
            Some(_) = open.join_next() => continue,
        };
        let Some(incoming) = incoming else {
            break;
        };
        if !incoming.remote_address_validated() {
            drop(incoming.retry());
            continue;
        }
        let Some(entered) = doors.enter(incoming.remote_address()) else {
            incoming.refuse();
            continue;
        };
        let (router, doors) = (router.clone(), doors.clone());
        open.spawn(async move {
            let _entered = entered;
            if let Err(error) = converse(incoming, router, &doors).await {
                tracing::debug!(error, "an HTTP/3 connection ended early");
            }
        });
    }
    let finish = async { while open.join_next().await.is_some() {} };
    drop(timeout(doors.drain, finish).await);
    endpoint.close(VarInt::from_u32(0), b"stopping");
    drop(timeout(Duration::from_secs(1), endpoint.wait_idle()).await);
}

async fn converse(incoming: Incoming, router: Router, doors: &Doors) -> Result<(), String> {
    let peer = incoming.remote_address();
    let connecting = incoming.accept().map_err(|e| e.to_string())?;
    let connection = timeout(TIME_FOR_HANDSHAKE, connecting)
        .await
        .map_err(|e| e.to_string())?
        .map_err(|e| e.to_string())?;
    let mut requests: h3::server::Connection<h3_quinn::Connection, Bytes> =
        h3::server::builder()
            .max_field_section_size(LARGEST_HEADERS)
            .build(h3_quinn::Connection::new(connection))
            .await
            .map_err(|e| e.to_string())?;
    let pulse = Pulse::new();
    let mut answers = JoinSet::new();
    let ending = async {
        tokio::select! {
            () = pulse.quiet_for(doors.idle) => {}
            () = drained(&doors.draining) => {}
        }
    };
    let mut ending = std::pin::pin!(ending);
    loop {
        tokio::select! {
            next = requests.accept() => match next.map_err(|e| e.to_string())? {
                Some(request) => {
                    let (router, beat) = (router.clone(), pulse.beat());
                    answers.spawn(async move {
                        if let Err(error) = answer(request, peer, router, beat).await {
                            tracing::debug!(error, "an HTTP/3 request ended early");
                        }
                    });
                }
                None => break,
            },
            Some(_) = answers.join_next() => {}
            () = ending.as_mut() => {
                drop(requests.shutdown(0).await);
                break;
            }
        }
    }
    let finish = async { while answers.join_next().await.is_some() {} };
    drop(timeout(doors.drain, finish).await);
    Ok(())
}

async fn answer(
    request: RequestResolver<h3_quinn::Connection, Bytes>,
    peer: SocketAddr,
    router: Router,
    beat: Beat,
) -> Result<(), String> {
    let (head, stream): (_, RequestStream<BidiStream<Bytes>, Bytes>) =
        timeout(TIME_FOR_HEADERS, request.resolve_request())
            .await
            .map_err(|e| e.to_string())?
            .map_err(|e| e.to_string())?;
    let (mut sending, receiving) = stream.split();
    let parts = unfold(receiving, |mut receiving| async move {
        match receiving.recv_data().await {
            Ok(None) => None,
            Ok(Some(mut data)) => {
                let bytes = data.copy_to_bytes(data.remaining());
                Some((Ok(bytes), receiving))
            }
            Err(error) => Some((Err(std::io::Error::other(error.to_string())), receiving)),
        }
    });
    let mut request = head.map(|()| Body::from_stream(parts));
    request.extensions_mut().insert(Peer(peer));
    let Ok(response) = router.oneshot(request).await;
    let sent = send(&mut sending, holding(response, beat)).await;
    if sent.is_err() {
        sending.stop_stream(Code::H3_INTERNAL_ERROR);
    }
    sent
}

async fn send(stream: &mut Sending, response: axum::response::Response) -> Result<(), String> {
    let (head, mut body) = response.into_parts();
    let gone = |e: h3::error::StreamError| e.to_string();
    let slow = |_| "the client stopped reading".to_string();
    stream.send_response(Response::from_parts(head, ())).await.map_err(gone)?;
    while let Some(frame) = body.frame().await {
        if let Ok(mut data) = frame.map_err(|e| e.to_string())?.into_data() {
            while !data.is_empty() {
                let piece = data.split_to(data.len().min(PIECE));
                let sent = timeout(LONGEST_STALL, stream.send_data(piece)).await;
                sent.map_err(slow)?.map_err(gone)?;
            }
        }
    }
    timeout(LONGEST_STALL, stream.finish()).await.map_err(slow)?.map_err(gone)
}
