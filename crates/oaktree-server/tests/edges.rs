use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use http::Method;
use oaktree_client::{Call, Client, ClientError, Identity, Reply, Transport};
use oaktree_crypto::{
    HybridKeypair, SelfSigned, TrustedRoots, certified_key, outside_client_config, self_signed,
    sha256_hex,
};
use oaktree_platform::egress::{Egress, EgressRules, Outbound};
use oaktree_server::egress::Outside;
use oaktree_server::Node;
use oaktree_server::config::{Acme, Config, Tls};
use oaktree_testing::together::founded;
use oaktree_testing::{Any, Server, free_address};
use quinn::crypto::rustls::QuicClientConfig;
use rustls::crypto::{CryptoProvider, aws_lc_rs};
use rustls::sign::SingleCertAndKey;
use rustls::{AlertDescription, NamedGroup};
use rustls_pki_types::ServerName;
use serde_json::{Value, json};
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::runtime::Handle;
use tokio_rustls::{TlsAcceptor, TlsConnector};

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

struct TlsVersion {
    version: &'static rustls::SupportedProtocolVersion,
    groups: &'static [NamedGroup],
}

const EVERY_GROUP: &[NamedGroup] =
    &[NamedGroup::X25519MLKEM768, NamedGroup::X25519, NamedGroup::secp256r1, NamedGroup::secp384r1];

impl TlsVersion {
    fn new(
        version: &'static rustls::SupportedProtocolVersion,
        groups: &'static [NamedGroup],
    ) -> Self {
        Self { version, groups }
    }

    fn provider(&self) -> Arc<CryptoProvider> {
        let mut provider = aws_lc_rs::default_provider();
        provider.kx_groups.retain(|group| self.groups.contains(&group.name()));
        Arc::new(provider)
    }

    fn client(&self, trusted: &TrustedRoots, protocols: &[&[u8]]) -> Any<rustls::ClientConfig> {
        let mut config = rustls::ClientConfig::builder_with_provider(self.provider())
            .with_protocol_versions(&[self.version])?
            .with_root_certificates(roots(trusted)?)
            .with_no_client_auth();
        config.alpn_protocols = protocols.iter().map(|name| name.to_vec()).collect();
        Ok(config)
    }

    fn server(&self, made: &SelfSigned) -> Any<rustls::ServerConfig> {
        let key = certified_key(made.certificate_pem.as_bytes(), made.key_pem.as_bytes())?;
        let mut config = rustls::ServerConfig::builder_with_provider(self.provider())
            .with_protocol_versions(&[self.version])?
            .with_no_client_auth()
            .with_cert_resolver(Arc::new(SingleCertAndKey::from(Arc::unwrap_or_clone(key))));
        config.alpn_protocols = vec![b"h2".to_vec()];
        Ok(config)
    }
}

fn old_clients(trusted: &TrustedRoots) -> Any<[(Arc<rustls::ClientConfig>, AlertDescription); 3]> {
    let client = |version, groups| -> Any<Arc<rustls::ClientConfig>> {
        Ok(Arc::new(TlsVersion::new(version, groups).client(trusted, &[])?))
    };
    let curves = &[NamedGroup::secp256r1, NamedGroup::secp384r1];
    Ok([
        (client(&rustls::version::TLS12, EVERY_GROUP)?, AlertDescription::ProtocolVersion),
        (client(&rustls::version::TLS13, &[NamedGroup::X25519])?, AlertDescription::HandshakeFailure),
        (client(&rustls::version::TLS13, curves)?, AlertDescription::HandshakeFailure),
    ])
}

async fn turned_away(
    address: SocketAddr,
    client: Arc<rustls::ClientConfig>,
) -> Any<Option<rustls::Error>> {
    let tcp = TcpStream::connect(address).await?;
    let name = ServerName::try_from("localhost")?;
    match TlsConnector::from(client).connect(name, tcp).await {
        Ok(_) => Ok(None),
        Err(error) => Ok(Some(error.downcast::<rustls::Error>()?)),
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn nodes_of_a_cluster_link_only_with_post_quantum_keys() -> Any<()> {
    let server = founded().await?;
    let address = server.node.app.config.cluster.as_ref().ok_or("no cluster")?.listen;
    let modern = outside_client_config(&server.roots, &[])?;
    let seen = turned_away(address, modern).await?;
    assert!(matches!(seen, Some(rustls::Error::InvalidCertificate(_))), "{seen:?}");
    for (old, reason) in old_clients(&server.roots)? {
        assert_eq!(turned_away(address, old).await?, Some(rustls::Error::AlertReceived(reason)));
    }
    server.stop().await;
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn a_client_never_settles_for_an_older_connection() -> Any<()> {
    let made = self_signed(vec!["localhost".to_string()])?;
    let trusted = TrustedRoots::from_pem(made.certificate_pem.as_bytes())?;
    let met = async |server: TlsVersion| -> Any<bool> {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let url = format!("https://localhost:{}", listener.local_addr()?.port());
        let acceptor = TlsAcceptor::from(Arc::new(server.server(&made)?));
        let meeting = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await?;
            acceptor.accept(tcp).await.map(drop)
        });
        let client = Client::new(&url, &trusted, Transport::Http2, Identity::Nobody)?;
        assert!(client.ask::<Value>("server.info", json!({})).await.is_err());
        Ok(meeting.await?.is_ok())
    };
    assert!(met(TlsVersion::new(&rustls::version::TLS13, EVERY_GROUP)).await?);
    assert!(!met(TlsVersion::new(&rustls::version::TLS12, EVERY_GROUP)).await?);
    assert!(!met(TlsVersion::new(&rustls::version::TLS13, &[NamedGroup::X25519])).await?);
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn only_post_quantum_connections_get_in() -> Any<()> {
    let server = Server::start().await?;
    let address = server.node.addresses[0];
    let modern = outside_client_config(&server.roots, &[b"h2"])?;
    assert_eq!(turned_away(address, modern).await?, None);
    for (old, reason) in old_clients(&server.roots)? {
        assert_eq!(turned_away(address, old).await?, Some(rustls::Error::AlertReceived(reason)));
    }
    let endpoint = quinn::Endpoint::client((Ipv4Addr::LOCALHOST, 0).into())?;
    let dial = async |tls: Arc<rustls::ClientConfig>| {
        let crypto = Arc::new(QuicClientConfig::try_from(tls)?);
        let config = quinn::ClientConfig::new(crypto);
        Any::Ok(endpoint.connect_with(config, address, "localhost")?.await.err())
    };
    assert!(dial(outside_client_config(&server.roots, &[b"h3"])?).await?.is_none());
    let without = TlsVersion::new(&rustls::version::TLS13, &[NamedGroup::X25519]);
    let refused = dial(Arc::new(without.client(&server.roots, &[b"h3"])?)).await?;
    let Some(quinn::ConnectionError::ConnectionClosed(told)) = refused else {
        return Err(format!("the server did not refuse: {refused:?}").into());
    };
    let reason = u8::from(AlertDescription::HandshakeFailure);
    assert_eq!(told.error_code, quinn::TransportErrorCode::crypto(reason));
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
            asked_by: "ana".to_string(),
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

#[tokio::test(flavor = "multi_thread")]
async fn slow_answers_from_elsewhere_hold_up_only_who_asked() -> Any<()> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let url = format!("http://{}/", listener.local_addr()?);
    let rules = EgressRules { allow_private_networks: true };
    let outside = Arc::new(Outside::new(rules, &TrustedRoots::System, Handle::current())?);
    let call = |who: &str, seconds: u64| {
        let (outside, url, who) = (Arc::clone(&outside), url.clone(), who.to_string());
        tokio::task::spawn_blocking(move || {
            outside.send(Outbound {
                asked_by: who,
                url: url.parse().map_err(|e| format!("{e}"))?,
                method: "GET".to_string(),
                headers: Vec::new(),
                body: Vec::new(),
                timeout: Duration::from_secs(seconds),
            })
        })
    };
    let waiting: Vec<_> = (0..16).map(|_| call("eve", 4)).collect();
    tokio::time::sleep(Duration::from_secs(1)).await;
    let refused = call("eve", 4).await?.err().unwrap_or_default();
    assert!(refused.contains("too many calls"), "{refused}");
    let other = call("ana", 1).await?.err().unwrap_or_default();
    assert!(other.contains("too long"), "{other}");
    for one in waiting {
        assert!(one.await?.is_err());
    }
    let later = call("eve", 1).await?.err().unwrap_or_default();
    assert!(later.contains("too long"), "{later}");
    Ok(())
}

async fn sign_up(server: &Server, name: &str, from: Option<&str>) -> Any<Option<u16>> {
    let key = HybridKeypair::generate()?;
    let input = json!({ "account": name, "public_key": key.public_key(), "code": null });
    let mut call = Call::post("/v1/register", "application/json", input.to_string());
    call.signed_in = false;
    call.headers.extend(from.map(|from| ("x-forwarded-for", from.to_string())));
    Ok(status(server.visitor(Transport::Http2)?.send_as_is(&call).await))
}

#[tokio::test(flavor = "multi_thread")]
async fn only_a_trusted_proxy_says_who_is_asking() -> Any<()> {
    let near = "127.0.0.1".parse()?;
    let behind = Server::start_with(|config| {
        config.trusted_proxies = vec![near];
        config.limits.sign_ups_per_address_per_day = 1;
    })
    .await?;
    assert_eq!(sign_up(&behind, "ana", Some("203.0.113.7")).await?, None);
    assert_eq!(sign_up(&behind, "ben", Some("203.0.113.7")).await?, Some(429));
    assert_eq!(sign_up(&behind, "ben", Some("198.51.100.1, 203.0.113.7")).await?, Some(429));
    assert_eq!(sign_up(&behind, "ben", Some("203.0.113.8")).await?, None);
    behind.stop().await;

    let direct = Server::start_with(|config| config.limits.sign_ups_per_address_per_day = 1).await?;
    assert_eq!(sign_up(&direct, "ana", Some("203.0.113.7")).await?, None);
    assert_eq!(sign_up(&direct, "ben", Some("203.0.113.8")).await?, Some(429));
    direct.stop().await;
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn a_running_server_takes_up_a_new_certificate() -> Any<()> {
    let dir = tempfile::tempdir()?;
    let (certificate, key) = (dir.path().join("certificate.pem"), dir.path().join("key.pem"));
    let renew = || -> Any<TrustedRoots> {
        let made = self_signed(vec!["localhost".to_string()])?;
        std::fs::write(&certificate, &made.certificate_pem)?;
        std::fs::write(&key, &made.key_pem)?;
        Ok(TrustedRoots::from_pem(made.certificate_pem.as_bytes())?)
    };
    let first = renew()?;
    let address = free_address()?;
    let url = format!("https://localhost:{}", address.port());
    let node = Node::start(Config {
        data_dir: dir.path().join("server"),
        listen: vec![address],
        public_url: Some(url.clone()),
        tls: Some(Tls::Files {
            certificate: certificate.clone(),
            key: key.clone(),
        }),
        ..Config::default()
    })
    .await?;
    let reach = async |roots: &TrustedRoots, transport| {
        let client = Client::new(&url, roots, transport, Identity::Nobody)?;
        client.send_as_is(&Call::get("/v1/operations")).await
    };
    reach(&first, Transport::Http2).await?;
    let second = renew()?;
    let deadline = Instant::now() + Duration::from_secs(60);
    while reach(&second, Transport::Http2).await.is_err() {
        assert!(Instant::now() < deadline, "the new certificate was never used");
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    reach(&second, Transport::Http3).await?;
    assert!(reach(&first, Transport::Http2).await.is_err(), "the old certificate is still shown");
    node.stop().await;
    Ok(())
}

struct Authority(std::process::Child);

impl Drop for Authority {
    fn drop(&mut self) {
        drop(self.0.kill());
        drop(self.0.wait());
    }
}

async fn read_https(address: SocketAddr, roots: &TrustedRoots, path: &str) -> Any<String> {
    let connector = TlsConnector::from(outside_client_config(roots, &[b"http/1.1"])?);
    let name = ServerName::try_from("localhost")?;
    let mut stream = connector.connect(name, TcpStream::connect(address).await?).await?;
    let request = format!("GET {path} HTTP/1.1\r\nhost: localhost\r\nconnection: close\r\n\r\n");
    stream.write_all(request.as_bytes()).await?;
    let mut answer = String::new();
    let _ = stream.read_to_string(&mut answer).await;
    Ok(answer.split_once("\r\n\r\n").ok_or("no answer")?.1.to_string())
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs the Pebble certificate authority; docs/proof.md says how to run it"]
async fn a_real_authority_gives_a_certificate_and_renews_it() -> Any<()> {
    let pebble = std::env::var("OAK_TEST_PEBBLE").map_err(|_| "name the program in OAK_TEST_PEBBLE")?;
    let dir = tempfile::tempdir()?;
    let made = self_signed(vec!["localhost".to_string()])?;
    let (certificate, key) = (dir.path().join("authority.pem"), dir.path().join("authority.key"));
    std::fs::write(&certificate, &made.certificate_pem)?;
    std::fs::write(&key, &made.key_pem)?;
    let own_roots = TrustedRoots::from_pem(made.certificate_pem.as_bytes())?;
    let (desk, office, address) = (free_address()?, free_address()?, free_address()?);
    let settings = json!({ "pebble": {
        "listenAddress": desk.to_string(), "managementListenAddress": office.to_string(),
        "certificate": certificate, "privateKey": key,
        "httpPort": 1, "tlsPort": address.port(), "ocspResponderURL": "",
        "profiles": { "default": { "description": "short", "validityPeriod": 80 } },
    } });
    let file = dir.path().join("authority.json");
    std::fs::write(&file, settings.to_string())?;
    let log = std::fs::File::create(dir.path().join("log"))?;
    let _authority = Authority(
        std::process::Command::new(pebble)
            .arg("-config")
            .arg(&file)
            .env("PEBBLE_VA_NOSLEEP", "1")
            .stdout(log.try_clone()?)
            .stderr(log)
            .spawn()?,
    );
    let deadline = Instant::now() + Duration::from_secs(20);
    let root = loop {
        match read_https(office, &own_roots, "/roots/0").await {
            Ok(root) => break TrustedRoots::from_pem(root.as_bytes())?,
            Err(error) if Instant::now() > deadline => return Err(error),
            Err(_) => tokio::time::sleep(Duration::from_millis(50)).await,
        }
    };

    let url = format!("https://localhost:{}", address.port());
    let node = Node::start(Config {
        data_dir: dir.path().join("server"),
        listen: vec![address],
        public_url: Some(url.clone()),
        allow_private_networks: true,
        tls: Some(Tls::Acme(Acme {
            directory: format!("https://localhost:{}/dir", desk.port()),
            agree_to_terms: true,
            contact: Vec::new(),
            names: vec!["localhost".to_string()],
            trust: Some(certificate),
        })),
        ..Config::default()
    })
    .await?;
    let reach = async |transport| {
        let client = Client::new(&url, &root, transport, Identity::Nobody)?;
        client.send_as_is(&Call::get("/v1/operations")).await
    };
    let told = || std::fs::read_to_string(dir.path().join("log")).unwrap_or_default();
    let deadline = Instant::now() + Duration::from_secs(30);
    while reach(Transport::Http2).await.is_err() {
        assert!(Instant::now() < deadline, "no certificate came: {}", told());
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    reach(Transport::Http3).await?;
    let began = Instant::now();
    while began.elapsed() < Duration::from_secs(100) {
        tokio::time::sleep(Duration::from_secs(1)).await;
        let reached = reach(Transport::Http2).await;
        assert!(reached.is_ok(), "after {:?}: {}", began.elapsed(), told());
    }
    node.stop().await;
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn a_layer_is_shared_only_by_those_who_can_read_it() -> Any<()> {
    let server = Server::start().await?;
    let (ana, ben) = (server.person("ana").await?, server.person("ben").await?);
    let guest = server.visitor(Transport::Http2)?;
    let mut both = Vec::new();
    for person in [&ana, &ben] {
        for name in ["app", "copy"] {
            person.ask("repo.create", json!({ "org": person.name, "name": name })).await?;
        }
        let limits = json!({ "org": person.name, "permissions": ["repo.read", "artifact.read", "artifact.write"] });
        let made = person.ask("token.create", json!({ "limits": limits, "loose": true })).await?;
        let mut sign_in = Call::get("/v2/token");
        let basic = STANDARD.encode(format!("{}:{}", person.name, made["token"].as_str().ok_or("no token")?));
        sign_in.headers.push(("authorization", format!("Basic {basic}")));
        let answer: Value = serde_json::from_slice(&guest.send(sign_in).await?.read(1 << 20).await?)?;
        both.push(answer["token"].as_str().ok_or("no token")?.to_string());
    }
    let docker = |who: usize| Docker { client: &guest, token: both[who].clone() };
    let (hers, his) = (docker(0), docker(1));
    let bytes = "application/octet-stream";
    let layer = b"a layer only ana has".to_vec();
    let digest = format!("sha256:{}", sha256_hex(&layer));
    let once = format!("/v2/ana/app/web/blobs/uploads/?digest={digest}");
    assert_eq!(hers.send(Method::POST, &once, bytes, layer.clone()).await?.status.as_u16(), 201);

    let mount = |org: &str| format!("/v2/{org}/copy/web/blobs/uploads/?mount={digest}&from=ana/app/web");
    let shared = hers.send(Method::POST, &mount("ana"), bytes, "").await?;
    assert_eq!(shared.status.as_u16(), 201);
    let copy = format!("/v2/ana/copy/web/blobs/{digest}");
    assert_eq!(hers.send(Method::GET, &copy, bytes, "").await?.read(1 << 20).await?, layer);
    let refused = his.send(Method::POST, &mount("ben"), bytes, "").await?;
    assert_eq!(refused.status.as_u16(), 202, "he has to send what he can't read");
    let stolen = his.send(Method::GET, &format!("/v2/ben/copy/web/blobs/{digest}"), bytes, "").await;
    assert_eq!(status(stolen), Some(404));

    let place = refused.headers["location"].to_str()?.to_string();
    his.send(Method::PATCH, &place, bytes, "half").await?;
    let far = his.send(Method::GET, &place, bytes, "").await?;
    assert_eq!(far.headers["range"], "0-3");
    assert_eq!(status(hers.send(Method::GET, &place, bytes, "").await), Some(404));
    assert_eq!(his.send(Method::DELETE, &place, bytes, "").await?.status.as_u16(), 204);
    assert_eq!(status(his.send(Method::PATCH, &place, bytes, "rest").await), Some(404));
    server.node.stop().await;
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn many_calls_that_must_wait_at_the_same_time_all_get_through() -> Any<()> {
    let server = Server::start_with(|config| {
        config.limits.requests_per_second = 100;
        config.limits.burst = 30;
    })
    .await?;
    let ana = server.person("ana").await?;
    let calls = (0..60).map(|_| ana.ask("org.get", json!({ "org": "ana" })));
    for answer in futures_util::future::join_all(calls).await {
        answer?;
    }
    server.stop().await;
    Ok(())
}
