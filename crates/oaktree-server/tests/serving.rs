use http::Method;
use oaktree_client::{Call, Client, ClientError, HeldSession, Identity, Options, Transport};
use oaktree_crypto::ObjectId;
use oaktree_protocol::{FetchRequest, WantedObject};
use oaktree_testing::{Any, Bench, Person, Server};
use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt, copy};
use tokio::net::{TcpListener, TcpStream};

fn status<T>(result: Result<T, ClientError>) -> Option<u16> {
    result.err().and_then(|error| error.status())
}

async fn travel(transport: Transport) -> Any<()> {
    let server = Server::start().await?;
    let mut ana = server.person("ana").await?;
    ana.client = server.client("ana", &ana.key, transport)?;
    ana.ask("repo.create", json!({ "org": "ana", "name": "app", "visibility": "public" })).await?;
    let bench = Bench::default();
    let big: Vec<u8> = (0..20_000_000u32).map(|n| (n.wrapping_mul(2_654_435_761) >> 13) as u8).collect();
    let files: [(&str, Option<&[u8]>); 2] = [("big.bin", Some(&big)), ("a b/ü.txt", Some(b"hi\n"))];
    let made = bench.change("ana", &ana.key, None, &files, "Add files")?;
    let ids: Vec<_> = made.frames.iter().map(|frame| frame.id).collect();
    assert_eq!(ana.client.missing_objects("ana", "app", &ids).await?.len(), ids.len());
    let change = made.id;
    let landed = ana.land("ana", "app", made).await?;
    assert_eq!(landed, change);
    assert!(ana.client.missing_objects("ana", "app", &ids).await?.is_empty());

    let guest = server.visitor(transport)?;
    let read = json!({ "org": "ana", "repo": "app", "revision": "main", "path": "a b/ü.txt" });
    assert_eq!(guest.ask::<Value>("file.read", read).await?["text"], "hi\n");
    let mut got = Vec::new();
    let request = FetchRequest {
        change: Some(landed),
        objects: ids.iter().map(|id| WantedObject { id: *id, path: None }).collect(),
        with_contents: false,
        held: Vec::new(),
    };
    guest
        .fetch_objects("ana", "app", &request, |frames| {
            got.extend(frames.iter().map(|frame| frame.id));
            Ok(())
        })
        .await?;
    assert_eq!(got.len(), ids.len());
    let mut call = Call::get("/v1/repos/ana/app/raw/big.bin");
    let whole = guest.send(call).await?;
    let etag = whole.headers["etag"].to_str()?.to_string();
    assert!(whole.read(big.len()).await? == big);
    call = Call::get("/v1/repos/ana/app/raw/big.bin?revision=main");
    call.headers.push(("range", "bytes=10000000-15000000".to_string()));
    let part = guest.send(call).await?;
    assert_eq!(part.status.as_u16(), 206);
    assert!(part.read(big.len()).await? == big[10_000_000..=15_000_000]);
    call = Call::get("/v1/repos/ana/app/raw/big.bin");
    call.headers.push(("if-none-match", etag));
    assert_eq!(status(guest.send(call).await), Some(304));
    server.node.stop().await;
    Ok(())
}

async fn breaking_line(listener: TcpListener, to: SocketAddr, lines: Arc<AtomicUsize>) -> Any<()> {
    loop {
        let (near, _) = listener.accept().await?;
        lines.fetch_add(1, Ordering::Relaxed);
        let (from_server, mut to_server) = TcpStream::connect(to).await?.into_split();
        let (mut from_client, mut to_client) = near.into_split();
        tokio::spawn(async move { copy(&mut from_client, &mut to_server).await });
        tokio::spawn(async move {
            copy(&mut from_server.take(1_000_000), &mut to_client).await?;
            to_client.shutdown().await
        });
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn what_arrives_is_kept_in_few_parts_and_not_asked_for_again_when_the_line_breaks() -> Any<()> {
    let mut server = Server::start().await?;
    let ana = server.person("ana").await?;
    ana.ask("repo.create", json!({ "org": "ana", "name": "app" })).await?;
    let big: Vec<u8> = (0..20_000_000u32).map(|n| (n.wrapping_mul(2_654_435_761) >> 13) as u8).collect();
    let small: Vec<(String, Vec<u8>)> =
        (0..1000).map(|n| (format!("f{n}"), format!("line {n}\n").into_bytes())).collect();
    let mut files: Vec<(&str, Option<&[u8]>)> =
        small.iter().map(|(path, content)| (path.as_str(), Some(content.as_slice()))).collect();
    files.push(("big.bin", Some(&big)));
    let made = Bench::default().change("ana", &ana.key, None, &files, "Add files")?;
    let ids: BTreeSet<ObjectId> = made.frames.iter().map(|frame| frame.id).collect();
    let landed = ana.land("ana", "app", made).await?;
    let fetch = async |client: &Client| {
        let request = FetchRequest {
            change: Some(landed),
            objects: ids.iter().map(|id| WantedObject { id: *id, path: None }).collect(),
            with_contents: false,
            held: Vec::new(),
        };
        let (mut calls, mut got) = (0, Vec::new());
        let ended = client.fetch_objects("ana", "app", &request, |frames| {
            calls += 1;
            got.extend(frames.iter().map(|frame| frame.id));
            Ok(())
        });
        let ended = ended.await;
        got.sort_unstable();
        (ended, calls, got)
    };
    let (ended, calls, got) = fetch(&ana.client).await;
    ended?;
    assert!(got.iter().eq(&ids));
    assert!(calls <= 4, "{calls} calls for {} objects", got.len());
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    server.url = format!("https://{}", listener.local_addr()?);
    let lines = Arc::new(AtomicUsize::new(0));
    tokio::spawn(breaking_line(listener, server.node.addresses[0], Arc::clone(&lines)));
    let far = server.client("ana", &ana.key, Transport::Http2)?;
    let (ended, _, got) = fetch(&far).await;
    ended?;
    assert!(got.iter().eq(&ids), "{} objects came for {}", got.len(), ids.len());
    assert!(lines.load(Ordering::Relaxed) > 1, "the line never broke");
    server.node.stop().await;
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn files_travel_over_http2() -> Any<()> {
    travel(Transport::Http2).await
}

#[tokio::test(flavor = "multi_thread")]
async fn files_travel_over_http3() -> Any<()> {
    travel(Transport::Http3).await
}

#[tokio::test(flavor = "multi_thread")]
async fn mistakes_get_clear_answers() -> Any<()> {
    let server = Server::start_with(|config| config.limits.json_bytes = 10_000).await?;
    let ana = server.person("ana").await?;
    let guest = server.visitor(Transport::Http2)?;
    let at = json!({ "org": "ana", "name": "app" });
    assert_eq!(status(guest.ask::<Value>("repo.create", at.clone()).await), Some(401));
    let dry = Options { dry_run: true };
    ana.client.call("repo.create", at.clone(), &dry).await?;
    let get = json!({ "org": "ana", "repo": "app" });
    assert_eq!(status(ana.ask("repo.get", get.clone()).await), Some(404));

    let body = at.to_string();
    let mut again = Vec::new();
    for _ in 0..2 {
        let mut call = Call::post("/v1/orgs/ana/repos", "application/json", r#"{"name":"app"}"#);
        call.headers.push(("x-oak-idempotency-key", "same".to_string()));
        again.push(ana.client.send(call).await?.read(100_000).await?);
    }
    assert_eq!(again[0], again[1]);
    assert_eq!(status(guest.ask::<Value>("repo.get", get).await), Some(404));

    let send = async |method: Method, path: &str, kind: &str, body: String| {
        let call = Call {
            method,
            ..Call::post(path, kind, body)
        };
        status(ana.client.send(call).await)
    };
    let json = "application/json";
    let none = String::new;
    assert_eq!(send(Method::GET, "/v1/nothing", json, none()).await, Some(404));
    assert_eq!(send(Method::DELETE, "/v1/operations", json, none()).await, Some(405));
    assert_eq!(send(Method::GET, "/v1/repos/ana/app?org=eve", json, none()).await, Some(400));
    assert_eq!(send(Method::GET, "/v1/repos/ana/app?nope=1", json, none()).await, Some(400));
    let repos = "/v1/orgs/ana/repos";
    assert_eq!(send(Method::POST, repos, json, body).await, Some(400));
    assert_eq!(send(Method::POST, repos, json, "{".to_string()).await, Some(400));
    assert_eq!(send(Method::POST, repos, "text/plain", "{}".to_string()).await, Some(400));
    let long = format!("{{\"name\":\"{}\"}}", "x".repeat(20_000));
    assert_eq!(send(Method::POST, repos, json, long).await, Some(413));
    let pack = "application/x-oak-pack";
    let objects = "/v1/repos/ana/app/objects";
    assert_eq!(send(Method::POST, objects, pack, "junk".to_string()).await, Some(400));

    let session = ana.client.session().ok_or("no session")?;
    let thief = Identity::Token {
        token: session.issued.token,
        key: None,
    };
    let thief = Client::new(&server.url, &server.roots, Transport::Http2, thief)?;
    assert_eq!(status(thief.ask::<Value>("account.show", json!({})).await), Some(401));
    server.node.stop().await;
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn a_client_soon_proves_its_requests_quickly_and_keeps_doing_so() -> Any<()> {
    let server = Server::start().await?;
    let ana = server.person("ana").await?;
    let show = || ana.ask("account.show", json!({}));
    let held = || -> Any<_> { Ok(ana.client.session().ok_or("no session")?) };
    ana.client.resume_session(None);
    show().await?;
    assert!(held()?.proof_key.is_none(), "one request is not worth a question");
    let many = futures_util::future::join_all((0..40).map(|_| show())).await;
    assert!(many.iter().all(Result::is_ok));
    show().await?;
    let first = held()?;
    assert!(first.proof_key.is_some());
    show().await?;

    let text = serde_json::to_string(&first)?;
    let server = server.restart().await?;
    let again = server.client("ana", &ana.key, Transport::Http2)?;
    again.resume_session(Some(serde_json::from_str(&text)?));
    again.ask::<Value>("account.show", json!({})).await?;
    assert!(again.session().is_some_and(|now| now == first), "it had to start over");
    again.ask::<Value>("account.sign_out", json!({})).await?;
    for _ in 0..4 {
        again.ask::<Value>("account.show", json!({})).await?;
    }
    let after = again.session().ok_or("no session")?;
    assert!(after.issued.token_id != first.issued.token_id);
    assert!(after.proof_key.is_some_and(|key| Some(key) != first.proof_key));
    server.node.stop().await;
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn a_client_signs_again_when_its_quick_key_is_refused_and_resumes_only_its_own_session() -> Any<()> {
    let server = Server::start().await?;
    let (ana, ben) = (server.person("ana").await?, server.person("ben").await?);
    for person in [&ana, &ben] {
        for _ in 0..4 {
            person.ask("account.show", json!({})).await?;
        }
    }
    let held = |person: &Person| person.client.session().ok_or("no session");
    let (anas, bens) = (held(&ana)?, held(&ben)?);

    ben.client.resume_session(Some(anas.clone()));
    assert!(ben.client.session().is_none(), "it took over someone else's session");
    assert_eq!(ben.ask("account.show", json!({})).await?["actor"], json!("ben"));

    let fixed = Identity::Token { token: anas.issued.token.clone(), key: Some(Arc::clone(&ana.key)) };
    let agent = Client::new(&server.url, &server.roots, Transport::Http2, fixed)?;
    agent.resume_session(Some(HeldSession { proof_key: bens.proof_key, ..anas }));
    for _ in 0..6 {
        assert_eq!(agent.ask::<Value>("account.show", json!({})).await?["actor"], json!("ana"));
    }
    server.node.stop().await;
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn a_restart_keeps_everything_and_one_operator() -> Any<()> {
    let server = Server::start().await?;
    let olga = server.operator("olga").await?;
    olga.ask("account.list", json!({})).await?;
    let second = server.operator("eve").await;
    assert!(second.is_err());
    olga.ask("repo.create", json!({ "org": "olga", "name": "app" })).await?;
    let made = Bench::default().change("olga", &olga.key, None, &[("a", Some(b"1\n"))], "One")?;
    let landed = olga.land("olga", "app", made).await?;
    let server = server.restart().await?;
    assert!(server.node.operator_code.is_none());
    let olga = server.client("olga", &olga.key, Transport::Http2)?;
    let at = json!({ "org": "olga", "repo": "app", "revision": "main" });
    let resolved: Value = olga.ask("ref.get", at).await?;
    assert_eq!(resolved, landed.to_hex());
    server.node.stop().await;
    Ok(())
}

async fn next_line(reply: &mut oaktree_client::Reply, held: &mut Vec<u8>) -> Any<Value> {
    loop {
        if let Some(end) = held.iter().position(|byte| *byte == b'\n') {
            let line: Vec<u8> = held.drain(..=end).collect();
            return Ok(serde_json::from_slice(&line)?);
        }
        let part = tokio::time::timeout(Duration::from_secs(10), reply.next()).await??;
        held.extend_from_slice(&part.ok_or("the stream ended")?);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn watchers_hear_news_until_they_lose_access() -> Any<()> {
    let server = Server::start().await?;
    let (ana, ben) = (server.person("ana").await?, server.person("ben").await?);
    ana.ask("repo.create", json!({ "org": "ana", "name": "app" })).await?;
    let path = "/v1/watch?org=ana&repo=app";
    assert_eq!(status(ben.client.send(Call::get(path)).await), Some(404));
    let role = |role: Value| json!({ "org": "ana", "repo": "app", "account": "ben", "role": role });
    ana.ask("collaborator.set", role(json!("read"))).await?;
    let mut stream = ben.client.send(Call::get(path)).await?;
    let mut held = Vec::new();
    assert!(next_line(&mut stream, &mut held).await?["seen"].is_u64());
    let issue = json!({ "org": "ana", "repo": "app", "title": "Fix it" });
    ana.ask("issue.create", issue).await?;
    let event = next_line(&mut stream, &mut held).await?;
    assert_eq!((&event["kind"], &event["detail"]["title"]), (&json!("issue.opened"), &json!("Fix it")));
    next_line(&mut stream, &mut held).await?;
    ana.ask("collaborator.set", role(Value::Null)).await?;
    let last = next_line(&mut stream, &mut held).await?;
    assert_eq!(last["error"]["kind"], "not_found");
    assert!(stream.next().await?.is_none());
    server.node.stop().await;
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn a_repository_moves_between_servers_that_trust_each_other() -> Any<()> {
    let (old, new) = tokio::try_join!(Server::start(), Server::start())?;
    let ana = old.person("ana").await?;
    ana.ask("repo.create", json!({ "org": "ana", "name": "app" })).await?;
    let made = Bench::default().change("ana", &ana.key, None, &[("a", Some(b"1\n"))], "One")?;
    let landed = ana.land("ana", "app", made).await?;
    let archive = ana.client.send(Call::get("/v1/repos/ana/app/archive")).await?;
    let archive = archive.read(100 << 20).await?;
    let olga = new.operator("olga").await?;
    let import = async |body: Vec<u8>| {
        let path = "/v1/orgs/olga/archives?name=moved";
        olga.client.send(Call::post(path, "application/x-oak-archive", body)).await
    };
    assert_eq!(status(import(archive.clone()).await), Some(403));
    let about: Value = old.visitor(Transport::Http2)?.ask("server.info", json!({})).await?;
    let trust = json!({ "name": "old", "public_key": about["signing_keys"][0] });
    olga.ask("server.trust", trust).await?;
    let mut damaged = archive.clone();
    let middle = damaged.len() / 2;
    damaged[middle] ^= 1;
    assert!(import(damaged).await.is_err());
    import(archive).await?;
    let at = json!({ "org": "olga", "repo": "moved", "revision": "main" });
    assert_eq!(olga.ask("ref.get", at).await?, landed.to_hex());
    tokio::join!(old.node.stop(), new.node.stop());
    Ok(())
}

#[tokio::test]
async fn every_operation_answers_at_its_address() -> Any<()> {
    let own = "127.0.0.1".parse()?;
    let server = Server::start_with(|config| config.trusted_proxies = vec![own]).await?;
    let guest = server.visitor(Transport::Http2)?;
    let mut wrong = Vec::new();
    for (number, entry) in oaktree_platform::registry::entries().iter().enumerate() {
        let place = |part: &'static str| if part.starts_with('{') { "1" } else { part };
        let path: Vec<&str> = entry.spec.path.split('/').map(place).collect();
        let path = path.join("/");
        let method = Method::from_bytes(entry.spec.method.as_str().as_bytes())?;
        let reads = method == Method::GET;
        let mut call = Call {
            method,
            ..Call::post(&path, "application/json", if reads { "" } else { "{}" })
        };
        call.headers.push(("x-forwarded-for", format!("10.0.0.{number}")));
        let said = match guest.send_as_is(&call).await {
            Ok(_) => continue,
            Err(error) => error,
        };
        let is_reached = match said.status() {
            Some(400 | 401) => true,
            Some(404) => ["organization", "repository"].iter().any(|what| said.to_string().contains(what)),
            _ => false,
        };
        if !is_reached {
            wrong.push(format!("{} {} {path}: {said}", entry.spec.name, call.method));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
    server.node.stop().await;
    Ok(())
}
