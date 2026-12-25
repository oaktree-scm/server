use axum::Json;
use axum::Router;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use oaktree_client::{Call, Client, Identity, Transport};
use oaktree_crypto::{CHALLENGE_PROTOCOL, TrustedRoots, sha256_hex};
use oaktree_server::backing::found_cluster;
use oaktree_server::config::{Acme, Config, Tls};
use oaktree_server::{Node, ServerError};
use oaktree_testing::together::clustered;
use oaktree_testing::{Any, free_address};
use rcgen::{BasicConstraints, CertificateParams, CertificateSigningRequestParams, IsCa, Issuer, KeyPair};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::aws_lc_rs;
use rustls::{ClientConfig, DigitallySignedStruct, SignatureScheme};
use rustls_pki_types::{CertificateDer, ServerName, UnixTime};
use serde_json::{Value, json};
use std::net::SocketAddr;
use std::path::Path as FilePath;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

const TOKEN: &str = "a-token-from-the-test-authority";

#[derive(Debug)]
struct TakeAny;

impl ServerCertVerifier for TakeAny {
    fn verify_server_cert(
        &self,
        _: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        aws_lc_rs::default_provider().signature_verification_algorithms.supported_schemes()
    }
}

#[derive(Default)]
struct Seen {
    thumbprint: String,
    ready: bool,
    chain: Option<String>,
    accounts: usize,
    orders: usize,
    proofs: usize,
}

struct Authority {
    url: String,
    server: SocketAddr,
    issuer: Issuer<'static, KeyPair>,
    seen: Mutex<Seen>,
}

type Shared = State<Arc<Authority>>;

fn payload(body: &str) -> Any<(Value, Value)> {
    let body: Value = serde_json::from_str(body)?;
    let part = |name: &str| -> Any<Value> {
        let raw = URL_SAFE_NO_PAD.decode(body[name].as_str().ok_or("no part")?)?;
        Ok(if raw.is_empty() { Value::Null } else { serde_json::from_slice(&raw)? })
    };
    Ok((part("protected")?, part("payload")?))
}

impl Authority {
    fn with<T>(&self, change: impl FnOnce(&mut Seen) -> T) -> T {
        change(&mut self.seen.lock().unwrap_or_else(|e| e.into_inner()))
    }

    fn answer(&self, status: StatusCode, place: &str, body: Value) -> Response {
        let headers = [
            ("replay-nonce", "a-nonce".to_string()),
            ("location", format!("{}/{place}", self.url)),
        ];
        (status, headers, Json(body)).into_response()
    }

    fn order(&self) -> Value {
        let (ready, issued) = self.with(|seen| (seen.ready, seen.chain.is_some()));
        let status = match (ready, issued) {
            (_, true) => "valid",
            (true, false) => "ready",
            (false, false) => "pending",
        };
        json!({
            "status": status,
            "identifiers": [{ "type": "dns", "value": "localhost" }],
            "authorizations": [format!("{}/authorization", self.url)],
            "finalize": format!("{}/finalize", self.url),
            "certificate": issued.then(|| format!("{}/certificate", self.url)),
        })
    }

    async fn check(&self) -> Any<bool> {
        let mut config = ClientConfig::builder_with_provider(Arc::new(rustls::crypto::CryptoProvider {
            kx_groups: vec![aws_lc_rs::kx_group::SECP256R1],
            ..aws_lc_rs::default_provider()
        }))
        .with_safe_default_protocol_versions()?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(TakeAny))
        .with_no_client_auth();
        config.alpn_protocols = vec![CHALLENGE_PROTOCOL.to_vec()];
        let stream = TcpStream::connect(self.server).await?;
        let name = ServerName::try_from("localhost")?;
        let stream = TlsConnector::from(Arc::new(config)).connect(name, stream).await?;
        let (_, session) = stream.get_ref();
        let spoken = session.alpn_protocol() == Some(CHALLENGE_PROTOCOL);
        let shown = session.peer_certificates().ok_or("no certificate")?[0].to_vec();
        let proof = format!("{TOKEN}.{}", self.with(|seen| seen.thumbprint.clone()));
        let wanted = hex::decode(sha256_hex(proof.as_bytes()))?;
        Ok(spoken && shown.windows(wanted.len()).any(|part| part == wanted))
    }
}

async fn directory(State(own): Shared) -> Json<Value> {
    Json(json!({
        "newNonce": format!("{}/nonce", own.url),
        "newAccount": format!("{}/account", own.url),
        "newOrder": format!("{}/order", own.url),
        "revokeCert": format!("{}/revoke", own.url),
        "keyChange": format!("{}/key", own.url),
    }))
}

async fn act(State(own): Shared, Path(what): Path<String>, body: String) -> Response {
    let Ok((head, payload)) = payload(&body) else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    match what.as_str() {
        "account" => {
            let key = &head["jwk"];
            let text = format!(
                r#"{{"crv":{},"kty":{},"x":{},"y":{}}}"#,
                key["crv"], key["kty"], key["x"], key["y"]
            );
            let thumbprint = hex::decode(sha256_hex(text.as_bytes())).unwrap_or_default();
            own.with(|seen| {
                seen.accounts += 1;
                seen.thumbprint = URL_SAFE_NO_PAD.encode(thumbprint);
            });
            own.answer(StatusCode::CREATED, "account/1", json!({ "status": "valid" }))
        }
        "order" => {
            own.with(|seen| {
                seen.orders += 1;
                seen.ready = false;
                seen.chain = None;
            });
            own.answer(StatusCode::CREATED, "order-1", own.order())
        }
        "order-1" => own.answer(StatusCode::OK, "order-1", own.order()),
        "authorization" => own.answer(
            StatusCode::OK,
            "authorization",
            json!({
                "status": "pending",
                "identifier": { "type": "dns", "value": "localhost" },
                "challenges": [{
                    "type": "tls-alpn-01",
                    "url": format!("{}/challenge", own.url),
                    "token": TOKEN,
                    "status": "pending",
                }],
            }),
        ),
        "challenge" => {
            let checked = own.check().await;
            if matches!(checked, Ok(true)) {
                own.with(|seen| {
                    seen.ready = true;
                    seen.proofs += 1;
                });
            }
            own.answer(
                StatusCode::OK,
                "challenge",
                json!({
                    "type": "tls-alpn-01",
                    "url": format!("{}/challenge", own.url),
                    "token": TOKEN,
                    "status": "processing",
                }),
            )
        }
        "finalize" => {
            let made = (|| -> Any<String> {
                let raw = URL_SAFE_NO_PAD.decode(payload["csr"].as_str().ok_or("no request")?)?;
                let request = CertificateSigningRequestParams::from_der(&raw.into())?;
                Ok(request.signed_by(&own.issuer)?.pem())
            })();
            let Ok(chain) = made else {
                return StatusCode::BAD_REQUEST.into_response();
            };
            own.with(|seen| seen.chain = Some(chain));
            own.answer(StatusCode::OK, "order-1", own.order())
        }
        "certificate" => {
            let chain = own.with(|seen| seen.chain.clone()).unwrap_or_default();
            ([("replay-nonce", "a-nonce")], chain).into_response()
        }
        _ => StatusCode::NOT_FOUND.into_response(),
    }
}

fn config(dir: &FilePath, address: SocketAddr, directory: &str) -> Config {
    Config {
        data_dir: dir.join("server"),
        listen: vec![address],
        public_url: Some(format!("https://localhost:{}", address.port())),
        allow_private_networks: true,
        tls: Some(Tls::Acme(Acme {
            directory: directory.to_string(),
            agree_to_terms: true,
            contact: Vec::new(),
            names: Vec::new(),
            trust: None,
        })),
        ..Config::default()
    }
}

async fn answers(address: SocketAddr, roots: &TrustedRoots, transport: Transport) -> Any<()> {
    let url = format!("https://localhost:{}", address.port());
    let mut last = None;
    let start = Instant::now();
    while start.elapsed() < Duration::from_secs(15) {
        match Client::new(&url, roots, transport, Identity::Nobody)?.send(Call::get("/v1/operations")).await {
            Ok(_) => return Ok(()),
            Err(error) => last = Some(error),
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    Err(format!("no answer: {last:?}").into())
}

async fn authority(address: SocketAddr) -> Any<(Arc<Authority>, TrustedRoots, String)> {
    drop(tracing_subscriber::fmt().with_test_writer().try_init());
    let key = KeyPair::generate()?;
    let mut root = CertificateParams::new(Vec::new())?;
    root.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let roots = TrustedRoots::from_pem(root.self_signed(&key)?.pem().as_bytes())?;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let url = format!("http://{}", listener.local_addr()?);
    let authority = Arc::new(Authority {
        url: url.clone(),
        server: address,
        issuer: Issuer::new(root, key),
        seen: Mutex::default(),
    });
    let router = Router::new()
        .route("/directory", get(directory))
        .route("/nonce", get(|| async { [("replay-nonce", "a-nonce")] }))
        .route("/{what}", post(act))
        .with_state(Arc::clone(&authority));
    tokio::spawn(async move { axum::serve(listener, router).await });
    Ok((authority, roots, format!("{url}/directory")))
}

#[tokio::test(flavor = "multi_thread")]
async fn a_server_gets_its_own_certificate_and_keeps_it() -> Any<()> {
    let dir = tempfile::tempdir()?;
    let address = free_address()?;
    let (authority, roots, directory) = authority(address).await?;
    let trying = Config {
        tls: Some(Tls::Development),
        ..config(dir.path(), address, &directory)
    };
    let node = Node::start(trying).await?;
    let from_a_wrong_clock = json!({ "not_before_ns": i64::MAX / 2, "failures": 1 });
    node.app.service.catalog().transact(|tx| tx.put("sys.tls", "turn", &from_a_wrong_clock))?;
    node.stop().await;
    let node = Node::start(config(dir.path(), address, &directory)).await?;
    answers(address, &roots, Transport::Http2).await?;
    answers(address, &roots, Transport::Http3).await?;
    assert_eq!(authority.with(|seen| (seen.accounts, seen.orders, seen.proofs)), (1, 1, 1));
    assert!(!authority.check().await.unwrap_or(false));
    node.stop().await;

    let node = Node::start(config(dir.path(), address, &directory)).await?;
    answers(address, &roots, Transport::Http2).await?;
    assert_eq!(authority.with(|seen| (seen.accounts, seen.orders)), (1, 1));
    node.stop().await;
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn servers_together_get_one_certificate_for_all() -> Any<()> {
    let (first, second) = (tempfile::tempdir()?, tempfile::tempdir()?);
    let (address, other) = (free_address()?, free_address()?);
    let (authority, roots, directory) = authority(address).await?;
    let alone = config(first.path(), address, &directory);
    let trying = Config {
        tls: Some(Tls::Development),
        ..alone.clone()
    };
    Node::start(trying).await?.stop().await;
    let founding = Config {
        cluster: Some(clustered(&[])?),
        ..alone
    };
    found_cluster(&founding).await?;
    let node = Node::start(founding.clone()).await?;
    answers(address, &roots, Transport::Http2).await?;

    let mut together = clustered(&[])?;
    together.join.extend(founding.cluster.as_ref().map(|own| own.listen.to_string()));
    let joining = Config {
        cluster: Some(together),
        public_url: founding.public_url.clone(),
        root_key_file: Some(founding.data_dir.join("root.key")),
        ..config(second.path(), other, &directory)
    };
    let beside = Node::start(joining).await?;
    answers(other, &roots, Transport::Http2).await?;
    assert_eq!(authority.with(|seen| (seen.accounts, seen.orders, seen.proofs)), (1, 1, 1));
    for node in [beside, node] {
        tokio::time::timeout(Duration::from_secs(30), node.stop()).await?;
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn terms_must_be_agreed_to_and_addresses_are_refused() -> Any<()> {
    let dir = tempfile::tempdir()?;
    let address = free_address()?;
    let mut disagreeing = config(dir.path(), address, "http://127.0.0.1:1/directory");
    if let Some(Tls::Acme(settings)) = &mut disagreeing.tls {
        settings.agree_to_terms = false;
    }
    assert!(matches!(Node::start(disagreeing).await, Err(ServerError::Config(_))));
    let mut numeric = config(dir.path(), address, "http://127.0.0.1:1/directory");
    numeric.public_url = Some("https://127.0.0.1".to_string());
    assert!(matches!(Node::start(numeric).await, Err(ServerError::Config(_))));
    Ok(())
}
