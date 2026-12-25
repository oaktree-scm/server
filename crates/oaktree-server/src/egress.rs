use crate::seats::Seats;
use bytes::Bytes;
use http::Request;
use http_body_util::{BodyExt, Full};
use hyper::client::conn::http1;
use hyper_util::rt::TokioIo;
use oaktree_client::outside_addresses;
use oaktree_crypto::{CryptoError, TrustedRoots, outside_client_config};
use oaktree_dial::first_to_answer;
use oaktree_platform::egress::{Egress, EgressRules, Inbound, LARGEST_RESPONSE, Outbound};
use rustls::ClientConfig;
use rustls_pki_types::ServerName;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;
use tokio::runtime::Handle;
use tokio::time::timeout;
use tokio_rustls::TlsConnector;
use url::Url;

const CALLS_AT_ONCE: usize = 256;
const CALLS_EACH: usize = 16;
const TIME_TO_CONNECT: Duration = Duration::from_secs(10);

pub struct Outside {
    rules: EgressRules,
    tls: Arc<ClientConfig>,
    runtime: Handle,
    calls: Arc<Seats<String>>,
}

impl Outside {
    pub fn new(
        rules: EgressRules,
        roots: &TrustedRoots,
        runtime: Handle,
    ) -> Result<Self, CryptoError> {
        Ok(Self {
            rules,
            tls: outside_client_config(roots, &[b"http/1.1"])?,
            runtime,
            calls: Seats::new(CALLS_EACH),
        })
    }

    async fn addresses(&self, url: &Url) -> Result<Vec<SocketAddr>, String> {
        let port = url.port_or_known_default().ok_or("the address has no port")?;
        outside_addresses(url.host().ok_or("the address has no host")?, port, self.rules).await
    }

    pub async fn fetch(&self, request: Outbound) -> Result<Inbound, String> {
        let limit = request.timeout;
        timeout(limit, self.call(request))
            .await
            .map_err(|_| "it took too long to answer".to_string())?
    }

    async fn call(&self, request: Outbound) -> Result<Inbound, String> {
        let url = self.rules.check_url(request.url.as_str()).map_err(|e| e.to_string())?;
        let addresses = self.addresses(&url).await?;
        let dial = first_to_answer(addresses, TcpStream::connect);
        let stream = timeout(TIME_TO_CONNECT, dial)
            .await
            .map_err(|_| "it took too long to connect".to_string())?
            .map_err(|error| match error {
                Some(error) => error.to_string(),
                None => "the name has no address".to_string(),
            })?;
        if url.scheme() == "http" {
            return talk(stream, &url, request).await;
        }
        let host = url.host_str().unwrap_or_default().trim_matches(['[', ']']).to_string();
        let name = ServerName::try_from(host).map_err(|e| e.to_string())?;
        let tls = TlsConnector::from(Arc::clone(&self.tls))
            .connect(name, stream)
            .await
            .map_err(|e| e.to_string())?;
        talk(tls, &url, request).await
    }
}

async fn talk<S>(stream: S, url: &Url, outbound: Outbound) -> Result<Inbound, String>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (mut sender, connection) =
        http1::handshake(TokioIo::new(stream)).await.map_err(|e| e.to_string())?;
    let connection = tokio::spawn(connection);
    let authority = match url.port() {
        Some(port) => format!("{}:{port}", url.host_str().unwrap_or_default()),
        None => url.host_str().unwrap_or_default().to_string(),
    };
    let mut target = url.path().to_string();
    if let Some(query) = url.query() {
        target = format!("{target}?{query}");
    }
    let mut request = Request::builder()
        .method(outbound.method.as_str())
        .uri(target)
        .header("host", authority)
        .header("user-agent", "oak");
    for (name, value) in &outbound.headers {
        if !["host", "content-length", "transfer-encoding", "connection"]
            .contains(&name.to_ascii_lowercase().as_str())
            && !name.eq_ignore_ascii_case("user-agent")
        {
            request = request.header(name, value);
        }
    }
    let request =
        request.body(Full::new(Bytes::from(outbound.body))).map_err(|e| e.to_string())?;
    let response = sender.send_request(request).await.map_err(|e| e.to_string())?;
    let (head, mut body) = response.into_parts();
    let mut all = Vec::new();
    while let Some(frame) = body.frame().await {
        if let Ok(data) = frame.map_err(|e| e.to_string())?.into_data() {
            if all.len() + data.len() > LARGEST_RESPONSE {
                return Err(format!("the answer is over {LARGEST_RESPONSE} bytes"));
            }
            all.extend_from_slice(&data);
        }
    }
    connection.abort();
    Ok(Inbound {
        status: head.status.as_u16(),
        headers: head
            .headers
            .iter()
            .filter_map(|(name, value)| Some((name.to_string(), value.to_str().ok()?.to_string())))
            .collect(),
        body: all,
    })
}

impl Egress for Outside {
    fn send(&self, request: Outbound) -> Result<Inbound, String> {
        let busy = || "too many calls are waiting for an answer; try again soon".to_string();
        if self.calls.total() >= CALLS_AT_ONCE {
            return Err(busy());
        }
        let _seat = self.calls.take(request.asked_by.clone()).ok_or_else(busy)?;
        self.runtime.block_on(self.fetch(request))
    }
}
