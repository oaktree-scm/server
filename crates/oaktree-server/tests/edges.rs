use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use http::Method;
use oaktree_client::{Call, Client, ClientError, Reply, Transport};
use oaktree_crypto::{TrustedRoots, outside_client_config, sha256_hex};
use oaktree_platform::egress::{Egress, EgressRules, Outbound};
use oaktree_server::egress::Outside;
use oaktree_testing::{Any, Server};
use rustls_pki_types::ServerName;
use serde_json::{Value, json};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::runtime::Handle;
use tokio_rustls::TlsConnector;

fn status<T>(result: Result<T, ClientError>) -> Option<u16> {
    result.err().and_then(|error| error.status())
}

struct Docker<'a> {
    client: &'a Client,
    token: String,
}

impl Docker<'_> {
    async fn send(
        &self,
        method: Method,
        path: &str,
        kind: &str,
        body: impl Into<Vec<u8>>,
    ) -> Result<Reply, ClientError> {
        let mut call = Call::post(path, kind, body.into());
        call.method = method;
        call.headers.push(("authorization", format!("Bearer {}", self.token)));
        self.client.send(call).await
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn container_tools_can_push_and_pull() -> Any<()> {
    let server = Server::start().await?;
    let ana = server.person("ana").await?;
    ana.ask("repo.create", json!({ "org": "ana", "name": "app", "visibility": "public" })).await?;
    let limits = json!({ "org": "ana", "permissions": ["repo.read", "artifact.read", "artifact.write"] });
    let made = ana.ask("token.create", json!({ "limits": limits, "loose": true })).await?;
    let token = made["token"].as_str().ok_or("no token")?.to_string();
    let guest = server.visitor(Transport::Http2)?;
    let refused = guest.send(Call::get("/v2/")).await;
    assert_eq!(status(refused), Some(401));
    let mut sign_in = Call::get("/v2/token");
    let basic = STANDARD.encode(format!("ana:{token}"));
    sign_in.headers.push(("authorization", format!("Basic {basic}")));
    let answer = guest.send(sign_in).await?.read(1 << 20).await?;
    let answer: Value = serde_json::from_slice(&answer)?;
    let docker = Docker {
        client: &guest,
        token: answer["token"].as_str().ok_or("no token")?.to_string(),
    };

    let layer: Vec<u8> = (0..9_000_000u32).map(|n| (n / 7) as u8).collect();
    let digest = format!("sha256:{}", sha256_hex(&layer));
    let bytes = "application/octet-stream";
    let started = docker.send(Method::POST, "/v2/ana/app/web/blobs/uploads/", bytes, "").await?;
    let place = started.headers["location"].to_str()?.to_string();
    let (first, rest) = layer.split_at(5_000_000);
    docker.send(Method::PATCH, &place, bytes, first).await?;
    let finish = format!("{place}?digest={digest}");
    let wrong = format!("{place}?digest=sha256:{}", "0".repeat(64));
    docker.send(Method::PATCH, &place, bytes, rest).await?;
    assert_eq!(status(docker.send(Method::PUT, &wrong, bytes, "").await), Some(400));
    docker.send(Method::PUT, &finish, bytes, "").await?;
    let config = b"{}".to_vec();
    let config_digest = format!("sha256:{}", sha256_hex(&config));
    let once = format!("/v2/ana/app/web/blobs/uploads/?digest={config_digest}");
    assert_eq!(docker.send(Method::POST, &once, bytes, config).await?.status.as_u16(), 201);

    let kind = "application/vnd.oci.image.manifest.v1+json";
    let manifest = json!({
        "schemaVersion": 2,
        "mediaType": kind,
        "config": { "mediaType": "application/x-config", "digest": config_digest, "size": 2 },
        "layers": [{ "mediaType": bytes, "digest": digest, "size": layer.len() }],
    });
    let manifest = manifest.to_string();
    docker.send(Method::PUT, "/v2/ana/app/web/manifests/v1", kind, manifest.clone()).await?;

    let anyone = guest.send(Call::get("/v2/token")).await?.read(1 << 20).await?;
    let anyone: Value = serde_json::from_slice(&anyone)?;
    let puller = Docker {
        client: &guest,
        token: anyone["token"].as_str().ok_or("no token")?.to_string(),
    };
    let pulled = puller.send(Method::GET, "/v2/ana/app/web/manifests/v1", kind, "").await?;
    assert_eq!(pulled.headers["content-type"], kind);
    assert_eq!(pulled.read(1 << 20).await?, manifest.as_bytes());
    let blob = format!("/v2/ana/app/web/blobs/{digest}");
    assert!(puller.send(Method::GET, &blob, bytes, "").await?.read(10 << 20).await? == layer);
    let head = puller.send(Method::HEAD, &blob, bytes, "").await?;
    assert_eq!(head.headers["content-length"], "9000000");
    let tags = puller.send(Method::GET, "/v2/ana/app/web/tags/list", bytes, "").await?;
    let tags: Value = serde_json::from_slice(&tags.read(1 << 20).await?)?;
    assert_eq!(tags, json!({ "name": "ana/app/web", "tags": ["v1"] }));
    let push = puller.send(Method::POST, "/v2/ana/app/web/blobs/uploads/", bytes, "").await;
    assert_eq!(status(push), Some(401));
    ana.ask("repo.create", json!({ "org": "ana", "name": "own" })).await?;
    let private = puller.send(Method::GET, "/v2/ana/own/web/manifests/v1", kind, "").await;
    assert!(matches!(status(private), Some(401 | 404)));
    let elsewhere = puller.send(Method::GET, &blob.replace("app", "own"), bytes, "").await;
    assert!(matches!(status(elsewhere), Some(401 | 404)));
    server.node.stop().await;
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn only_post_quantum_connections_get_in() -> Any<()> {
    let server = Server::start().await?;
    let address = server.node.addresses[0];
    let name = ServerName::try_from("localhost")?;
    let modern = outside_client_config(&server.roots, &[b"h2"])?;
    let tcp = TcpStream::connect(address).await?;
    assert!(TlsConnector::from(Arc::clone(&modern)).connect(name.clone(), tcp).await.is_ok());
    let mut old = (*modern).clone();
    let mut provider = (**old.crypto_provider()).clone();
    provider.kx_groups.retain(|group| group.name() == rustls::NamedGroup::X25519);
    old = rustls::ClientConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_root_certificates(roots(&server.roots)?)
        .with_no_client_auth();
    let tcp = TcpStream::connect(address).await?;
    assert!(TlsConnector::from(Arc::new(old)).connect(name, tcp).await.is_err());
    assert!(Client::new("http://localhost", &server.roots, Transport::Http2, oaktree_client::Identity::Nobody).is_err());
    server.node.stop().await;
    Ok(())
}

fn roots(trusted: &TrustedRoots) -> Any<rustls::RootCertStore> {
    let mut store = rustls::RootCertStore::empty();
    if let TrustedRoots::Certificates(held) = trusted {
        for certificate in held {
            store.add(certificate.clone().into())?;
        }
    }
    Ok(store)
}

#[tokio::test(flavor = "multi_thread")]
async fn one_address_cannot_take_every_connection() -> Any<()> {
    let server = Server::start_with(|config| {
        config.limits.connections_per_address = 2;
        config.limits.idle_seconds = 1;
    })
    .await?;
    let address = server.node.addresses[0];
    let mut held = Vec::new();
    for _ in 0..2 {
        held.push(TcpStream::connect(address).await?);
    }
    tokio::time::sleep(Duration::from_millis(200)).await;
    let mut third = TcpStream::connect(address).await?;
    let mut byte = [0u8; 1];
    let closed = tokio::time::timeout(Duration::from_secs(2), third.read(&mut byte)).await?;
    assert_eq!(closed.unwrap_or(0), 0);
    drop(held);
    tokio::time::sleep(Duration::from_millis(200)).await;
    let guest = server.visitor(Transport::Http2)?;
    guest.ask::<Value>("server.info", json!({})).await?;
    tokio::time::sleep(Duration::from_millis(1500)).await;
    guest.ask::<Value>("server.info", json!({})).await?;
    server.node.stop().await;
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn public_pages_describe_the_server_and_escape_input() -> Any<()> {
    let metrics = oaktree_testing::free_address()?;
    let server = Server::start_with(|config| config.metrics_listen = Some(metrics)).await?;
    let guest = server.visitor(Transport::Http2)?;
    let read = async |path: &str| -> Any<(Reply, String)> {
        let mut reply = guest.send(Call::get(path)).await?;
        let mut all = Vec::new();
        while let Some(part) = reply.next().await? {
            all.extend_from_slice(&part);
        }
        Ok((reply, String::from_utf8(all)?))
    };
    let (reply, issuer) = read("/.well-known/openid-configuration").await?;
    assert!(reply.headers.contains_key("strict-transport-security"));
    assert!(reply.headers["alt-svc"].to_str()?.starts_with("h3="));
    let issuer: Value = serde_json::from_str(&issuer)?;
    assert_eq!(issuer["issuer"], server.node.app.service.settings().public_url);
    let (_, keys) = read("/.well-known/jwks.json").await?;
    assert!(serde_json::from_str::<Value>(&keys)?["keys"][0]["kid"].is_string());
    let (_, operations) = read("/v1/operations").await?;
    let operations: Value = serde_json::from_str(&operations)?;
    let known: Vec<&str> =
        oaktree_auth::Permissions::all().names().collect();
    for list in ["operations", "raw"] {
        for entry in operations[list].as_array().ok_or("no list")? {
            for needed in entry["permission"].as_str().unwrap_or_default().split(", ") {
                assert!(needed.is_empty() || known.contains(&needed), "{needed}");
            }
        }
    }
    assert!(read("/llms.txt").await?.1.contains("change.land"));
    assert_eq!(read("/health/ready").await?.1, "ready\n");
    assert_eq!(status(guest.send(Call::get("/metrics")).await), Some(404));

    let script = "/v1/sso/callback?error=%3Cscript%3E";
    let refused = guest.send(Call::get(script)).await;
    assert_eq!(status(refused), Some(403));
    let mut plain = TcpStream::connect(metrics).await?;
    plain.write_all(b"GET /metrics HTTP/1.1\r\nhost: x\r\nconnection: close\r\n\r\n").await?;
    let mut text = String::new();
    plain.read_to_string(&mut text).await?;
    assert!(text.contains("oak_request_seconds_count") && text.contains("oak_revision"));
    server.node.stop().await;
    Ok(())
}

async fn answer_once(listener: TcpListener, answer: &'static [u8]) -> Any<String> {
    let (mut stream, _) = listener.accept().await?;
    let mut request = vec![0; 4096];
    let size = stream.read(&mut request).await?;
    stream.write_all(answer).await?;
    Ok(String::from_utf8_lossy(&request[..size]).to_string())
}

#[tokio::test(flavor = "multi_thread")]
async fn outgoing_calls_stay_off_private_networks() -> Any<()> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let url = format!("http://127.0.0.1:{}/hook?x=1", listener.local_addr()?.port());
    let call = async |private: bool, url: &str| -> Any<Result<u16, String>> {
        let rules = EgressRules {
            allow_private_networks: private,
        };
        let outside = Outside::new(rules, &TrustedRoots::System, Handle::current())?;
        let request = Outbound {
            url: url.parse()?,
            method: "POST".to_string(),
            headers: vec![("Host".to_string(), "evil".to_string())],
            body: b"{}".to_vec(),
            timeout: Duration::from_secs(5),
        };
        let sent = tokio::task::spawn_blocking(move || outside.send(request)).await?;
        Ok(sent.map(|answer| answer.status))
    };
    assert!(call(false, &url).await?.is_err());
    let answered = tokio::spawn(answer_once(
        listener,
        b"HTTP/1.1 302 Found\r\nlocation: http://127.0.0.1/\r\ncontent-length: 0\r\n\r\n",
    ));
    assert_eq!(call(true, &url).await?, Ok(302));
    let request = answered.await??;
    assert!(request.starts_with("POST /hook?x=1 HTTP/1.1") && !request.contains("evil"));
    Ok(())
}
