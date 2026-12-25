use oaktree_server::alerts::{ALERTS, rules};
use oaktree_server::config::Traced;
use oaktree_server::guide::{TOPICS, contents, topic};
use oaktree_server::{CacheConfig, Config};
use oaktree_testing::processes::{Processes, Shape};
use oaktree_testing::scrape::{Measures, check_commands, fenced, measures, read_plain};
use oaktree_testing::together::{founded, join, settle};
use oaktree_testing::{Any, Server, free_address};
use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::path::Path;
use std::process::Command;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

const SCRAPE: Duration = Duration::from_secs(10);

#[tokio::test(flavor = "multi_thread")]
async fn every_alert_watches_something_a_server_reports() -> Any<()> {
    let binary = Path::new(env!("CARGO_BIN_EXE_oak-server"));
    let shape = Shape {
        nodes: 3,
        shards: 2,
        settings: "",
        ..Shape::default()
    };
    let servers = Processes::start(binary, &shape).await?;
    servers.nodes[0].register("ana").await?;
    tokio::time::sleep(Duration::from_millis(2500)).await;
    let mut found = Measures::new();
    for node in &servers.nodes {
        for (name, value) in measures(node.metrics).await? {
            *found.entry(name).or_default() += value;
        }
    }
    let is_part = |c: char| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_';
    let mut watched = BTreeSet::new();
    for alert in ALERTS {
        assert!(topic(alert.topic).is_some(), "{} names no topic", alert.name);
        let names = alert.when.split(|c| !is_part(c)).filter(|word| word.starts_with("oak_"));
        watched.extend(names);
    }
    assert!(watched.len() > 12, "{watched:?}");
    for name in watched {
        let is_reported = found.keys().any(|key| key.split('{').next() == Some(name));
        assert!(is_reported, "{name} is never reported");
    }
    assert_eq!(found["oak_ready"], 3.0);
    assert_eq!((found["oak_shards"], found["oak_shards_led"]), (9.0, 3.0));
    assert!(found["oak_free_bytes"] > 0.0);
    assert!(found.contains_key("oak_chore_worked_time_seconds{chore=\"send webhooks\"}"));
    assert!(found["oak_certificate_end_time_seconds"] > 1.7e9);
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn a_server_cut_off_from_the_others_says_so_before_a_scrape_gives_up() -> Any<()> {
    let shape = Shape {
        nodes: 3,
        shards: 2,
        ..Shape::default()
    };
    let servers = Processes::start(Path::new(env!("CARGO_BIN_EXE_oak-server")), &shape).await?;
    servers.settle().await?;
    let (alone, others) = servers.nodes.split_first().ok_or("no servers")?;
    assert_eq!(read_plain(alone.metrics, "/health/ready").await?, "ready\n");
    for node in others {
        node.kill()?;
    }
    tokio::time::sleep(Duration::from_secs(3)).await;
    let asked = Instant::now();
    let seen = measures(alone.metrics).await?;
    assert!(asked.elapsed() < SCRAPE, "the numbers came after {:?}", asked.elapsed());
    assert_eq!(seen["oak_ready"], 0.0);
    let asked = Instant::now();
    let refused = read_plain(alone.metrics, "/health/ready").await.err().ok_or("it says it is ready")?;
    assert!(refused.to_string().contains("503") && asked.elapsed() < SCRAPE, "{refused}");
    assert_eq!(read_plain(alone.metrics, "/health/live").await?, "alive\n");
    for node in others {
        node.start()?;
    }
    let deadline = Instant::now() + Duration::from_secs(60);
    while read_plain(alone.metrics, "/health/ready").await.is_err() {
        assert!(Instant::now() < deadline, "it never became ready again");
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    assert_eq!(measures(alone.metrics).await?["oak_ready"], 1.0);
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn only_the_server_that_makes_backups_tells_what_they_lack() -> Any<()> {
    let measured = async |server: Server| -> Any<Server> {
        let (dir, mut config) = server.stop().await;
        config.metrics_listen = Some(free_address()?);
        Server::open_in(dir, config).await
    };
    let first = measured(founded().await?).await?;
    let second = measured(join(&first).await?).await?;
    settle(&first, 2).await?;
    let servers = [&first, &second];
    for server in servers {
        server.node.app.backup_misses.store(1, Ordering::Relaxed);
    }
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        let (mut telling, mut leading) = (Vec::new(), Vec::new());
        for server in servers {
            let seen = measures(server.node.metrics_address.ok_or("no metrics")?).await?;
            telling.push(seen.get("oak_backup_missing_objects") == Some(&1.0));
            leading.push(server.node.app.does_shared_work());
        }
        if telling == leading && leading.iter().filter(|leads| **leads).count() == 1 {
            break;
        }
        assert!(Instant::now() < deadline, "leading: {leading:?}, telling: {telling:?}");
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    second.stop().await;
    first.stop().await;
    Ok(())
}

#[test]
fn the_guide_only_says_what_works() -> Any<()> {
    let binary = Path::new(env!("CARGO_BIN_EXE_oak-server"));
    let mut commands = 0;
    for topic in TOPICS {
        assert!(contents().contains(topic.title()) && !topic.title().is_empty());
        for block in fenced(topic.text, "toml server") {
            let config: Config = toml::from_str(block).map_err(|e| format!("{}: {e}", topic.name))?;
            config.settings()?;
        }
        for block in fenced(topic.text, "toml cache") {
            toml::from_str::<CacheConfig>(block).map_err(|e| format!("{}: {e}", topic.name))?;
        }
        commands += check_commands("oak-server", binary, topic.text)?;
        let shown = Command::new(binary).args(["guide", topic.name]).output()?;
        assert_eq!(shown.stdout, topic.text.as_bytes());
    }
    assert!(commands > 10, "only {commands} commands were checked");
    let printed = Command::new(binary).arg("alerts").output()?;
    assert_eq!(serde_json::from_slice::<Value>(&printed.stdout)?, rules());
    Ok(())
}

async fn one_post(listener: &TcpListener) -> Any<Value> {
    let (mut stream, _) = listener.accept().await?;
    let mut held = Vec::new();
    loop {
        let mut part = [0u8; 4096];
        let read = stream.read(&mut part).await?;
        held.extend_from_slice(&part[..read]);
        let text = String::from_utf8_lossy(&held);
        let Some((head, body)) = text.split_once("\r\n\r\n") else {
            continue;
        };
        if let Ok(value) = serde_json::from_str(body) {
            assert!(head.starts_with("POST /v1/traces "), "{head}");
            stream.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\n\r\n").await?;
            return Ok(value);
        }
        if read == 0 {
            return Err("the request ended early".into());
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn requests_are_traced_without_saying_whose_they_are() -> Any<()> {
    let collector = TcpListener::bind(free_address()?).await?;
    let endpoint = format!("http://{}/v1/traces", collector.local_addr()?);
    let server = Server::start_with(|config| {
        config.traces = Some(Traced {
            endpoint,
            share: 1.0,
        });
    })
    .await?;
    let ana = server.person("ana").await?;
    ana.ask("repo.create", json!({ "org": "ana", "name": "hidden-name" })).await?;
    ana.ask("repo.get", json!({ "org": "ana", "repo": "hidden-name" })).await?;
    let mut seen = String::new();
    let look = async {
        while !seen.contains("GET /v1/repos/{org}/{repo}") {
            let sent = one_post(&collector).await?;
            let spans = &sent["resourceSpans"][0]["scopeSpans"][0]["spans"];
            assert!(spans.as_array().is_some_and(|spans| !spans.is_empty()), "{sent}");
            assert_eq!(spans[0]["traceId"].as_str().map(str::len), Some(32));
            seen.push_str(&sent.to_string());
        }
        Any::Ok(())
    };
    tokio::time::timeout(Duration::from_secs(20), look).await??;
    assert!(!seen.contains("hidden-name") && !seen.contains("ana\""), "{seen}");
    Ok(())
}
