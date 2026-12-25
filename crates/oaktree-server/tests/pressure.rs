use oaktree_client::{Call, Client};
use oaktree_crypto::{ObjectId, TrustedRoots, outside_client_config};
use oaktree_protocol::{begin_pack, write_held};
use oaktree_testing::processes::{Process, Processes, Shape};
use oaktree_testing::scrape::measures;
use oaktree_testing::{Any, Bench, Person};
use rustls_pki_types::ServerName;
use serde_json::{Value, json};
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;
use tokio::task::JoinSet;
use tokio::time::timeout;
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;

const LIMIT: f64 = 128.0 * MIB;
const MIB: f64 = 1048576.0;
const STALLED_EACH: usize = 40;
const SENT: usize = 12 << 20;
const PROMISED: usize = 30 << 20;

fn noise(size: u32) -> Vec<u8> {
    (0..size).map(|n| (n.wrapping_mul(2_654_435_761) >> 13) as u8).collect()
}

fn most_memory(node: &Process) -> Any<f64> {
    let id = node.id().ok_or("it is not running")?;
    let text = std::fs::read_to_string(format!("/proc/{id}/status"))?;
    let line = text.lines().find_map(|line| line.strip_prefix("VmHWM:")).ok_or("no VmHWM")?;
    Ok(line.trim().trim_end_matches(" kB").parse::<f64>()? * 1024.0)
}

async fn loose_token(who: &Person) -> Any<String> {
    let allowed = ["repo.read", "object.upload"];
    let limits = json!({ "org": who.name, "permissions": allowed });
    let made = who.ask("token.create", json!({ "limits": limits, "loose": true })).await?;
    Ok(made["token"].as_str().ok_or("no token")?.to_string())
}

async fn stall(node: &Process, head: String, body: Arc<Vec<u8>>) -> Any<TlsStream<TcpStream>> {
    let roots = TrustedRoots::from_pem(&std::fs::read(node.certificate())?)?;
    let connector = TlsConnector::from(outside_client_config(&roots, &[b"http/1.1"])?);
    let tcp = TcpStream::connect(node.listen).await?;
    let mut stream = connector.connect(ServerName::try_from("localhost")?, tcp).await?;
    stream.write_all(head.as_bytes()).await?;
    let sending = timeout(Duration::from_secs(5), stream.write_all(&body)).await;
    drop(sending);
    Ok(stream)
}

fn get(path: &str) -> String {
    format!("GET {path} HTTP/1.1\r\nhost: localhost\r\n\r\n")
}

#[tokio::test(flavor = "multi_thread")]
async fn answers_nobody_reads_give_their_place_back() -> Any<()> {
    let settings = "[limits]\nrequests = 24\nrequests_per_address = 1000\n\
                    requests_per_caller = 1000\nstalled_seconds = 4\n";
    let shape = Shape {
        nodes: 1,
        settings,
        ..Shape::default()
    };
    let servers = Processes::start(Path::new(env!("CARGO_BIN_EXE_oak-server")), &shape).await?;
    let node = &servers.nodes[0];
    let ana = node.register("ana").await?;
    work(&ana, &ana.client, "app").await?;
    ana.ask("repo.update", json!({ "org": "ana", "repo": "app", "visibility": "public" })).await?;
    let mut held = Vec::new();
    for _ in 0..24 {
        held.push(stall(node, get("/v1/repos/ana/app/raw/big.bin"), Arc::default()).await?);
    }
    let busy = async || -> Any<f64> { Ok(measures(node.metrics).await?["oak_requests_in_flight"]) };
    assert!(busy().await? >= 20.0, "the answers were not held up");
    let deadline = Instant::now() + Duration::from_secs(20);
    while busy().await? > 0.0 {
        assert!(Instant::now() < deadline, "stalled answers keep their places");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    work(&ana, &ana.client, "after").await?;
    drop(held);
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn one_address_cannot_take_every_place() -> Any<()> {
    let settings = "trusted_proxies = [\"127.0.0.1\"]\n[limits]\nrequests = 40\nrequests_per_address = 10\n";
    let shape = Shape {
        nodes: 1,
        settings,
        ..Shape::default()
    };
    let servers = Processes::start(Path::new(env!("CARGO_BIN_EXE_oak-server")), &shape).await?;
    let node = &servers.nodes[0];
    let ana = node.register("ana").await?;
    work(&ana, &ana.client, "app").await?;
    ana.ask("repo.update", json!({ "org": "ana", "repo": "app", "visibility": "public" })).await?;
    let mut held = Vec::new();
    for _ in 0..60 {
        let head = get("/v1/repos/ana/app/raw/big.bin")
            .replacen("host", "x-forwarded-for: 203.0.113.9\r\nhost", 1);
        held.push(stall(node, head, Arc::default()).await?);
    }
    let taken = measures(node.metrics).await?["oak_requests_in_flight"];
    assert!((5.0..=10.0).contains(&taken), "{taken}");
    work(&ana, &ana.client, "meanwhile").await?;
    drop(held);
    Ok(())
}

async fn work(who: &Person, client: &Client, repo: &str) -> Any<()> {
    who.ask("repo.create", json!({ "org": who.name, "name": repo })).await?;
    let content = noise(20_000_000);
    let files: [(&str, Option<&[u8]>); 1] = [("big.bin", Some(&content))];
    let made = Bench::default().change(&who.name, &who.key, None, &files, "Work")?;
    who.land(&who.name, repo, made).await?;
    let path = format!("/v1/repos/{}/{repo}/raw/big.bin", who.name);
    let whole = client.send(Call::get(&path)).await?.read(content.len()).await?;
    assert!(whole == content);
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn stalled_requests_cannot_use_up_the_memory_or_stop_others() -> Any<()> {
    let settings = format!("[limits]\nbuffer_bytes = {LIMIT}\n");
    let shape = Shape {
        nodes: 1,
        settings: &settings,
        ..Shape::default()
    };
    let servers = Processes::start(Path::new(env!("CARGO_BIN_EXE_oak-server")), &shape).await?;
    let node = Arc::new(servers.nodes.into_iter().next().ok_or("no server")?);
    let ana = node.register("ana").await?;
    work(&ana, &ana.client, "before").await?;
    let before = most_memory(&node)?;

    let mut upload = begin_pack();
    upload.extend([1, 0]);
    upload.extend((PROMISED as u32).to_le_bytes());
    upload.extend((PROMISED as u32).to_le_bytes());
    upload.resize(SENT, 7);
    let upload = Arc::new(upload);
    let list = Arc::new([b"[".as_slice(), &b"0,".repeat(SENT / 2)].concat());
    let mut arriving = JoinSet::new();
    for number in 0..6 {
        let eve = node.register(&format!("eve{number}")).await?;
        work(&eve, &eve.client, "app").await?;
        let token = loose_token(&eve).await?;
        for _ in 0..STALLED_EACH {
            let (method, path, kind, body) = match number % 3 {
                0 => ("POST", "objects", "application/x-oak-pack", Arc::clone(&upload)),
                1 => ("POST", "objects/missing", "application/json", Arc::clone(&list)),
                _ => ("GET", "raw/big.bin", "text/plain", Arc::default()),
            };
            let length = if body.is_empty() { 0 } else { PROMISED };
            let head = format!(
                "{method} /v1/repos/{}/app/{path} HTTP/1.1\r\nhost: localhost\r\n\
                 authorization: Bearer {token}\r\ncontent-type: {kind}\r\n\
                 content-length: {length}\r\n\r\n",
                eve.name
            );
            let node = Arc::clone(&node);
            arriving.spawn(async move { stall(&node, head, body).await });
        }
    }
    let mut held = Vec::new();
    let mut most_held = 0f64;
    let started = Instant::now();
    let mut round = 0;
    while !arriving.is_empty() || started.elapsed() < Duration::from_secs(8) {
        while let Some(stalled) = arriving.try_join_next() {
            held.push(stalled??);
        }
        most_held = most_held.max(measures(node.metrics).await?["oak_buffered_bytes"]);
        let small = json!({ "org": "ana", "repo": "before", "revision": "main" });
        timeout(Duration::from_secs(5), ana.ask("tree.list", small)).await??;
        if round < 2 {
            work(&ana, &ana.client, &format!("during{round}")).await?;
        }
        round += 1;
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let peak = most_memory(&node)?;
    eprintln!("held {:.0} MiB, memory {:.0} to {:.0} MiB", most_held / MIB, before / MIB, peak / MIB);
    assert!(most_held > 32.0 * MIB && most_held <= LIMIT, "{most_held}");
    assert!(peak - before < LIMIT * 3.0, "the memory grew from {before} to {peak}");
    drop(held);
    let deadline = Instant::now() + Duration::from_secs(20);
    while measures(node.metrics).await?["oak_buffered_bytes"] > 0.0 {
        assert!(Instant::now() < deadline, "memory is still counted as held");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    work(&ana, &ana.client, "after").await
}

#[tokio::test(flavor = "multi_thread")]
async fn an_upload_without_its_objects_is_refused_at_once() -> Any<()> {
    let server = oaktree_testing::Server::start().await?;
    let ana = server.person("ana").await?;
    ana.ask("repo.create", json!({ "org": "ana", "name": "app" })).await?;
    let mut pack = begin_pack();
    write_held(&mut pack, &ObjectId::from_bytes([1; 32]));
    let call = Call::post("/v1/repos/ana/app/objects", "application/x-oak-pack", pack);
    let refused = ana.client.send(call).await.err().ok_or("it was accepted")?;
    assert_eq!(refused.status(), Some(400));
    assert!(refused.to_string().contains("has to contain its objects"), "{refused}");
    let missing: Value = ana.ask("repo.get", json!({ "org": "ana", "repo": "app" })).await?;
    assert!(missing.is_object());
    server.node.stop().await;
    Ok(())
}
