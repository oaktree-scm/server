use oaktree_testing::bucket::{FakeBucket, KEY_ID, NAME};
use oaktree_testing::processes::{Process, Processes, Shape};
use oaktree_testing::workload::{Gaps, Writer};
use oaktree_testing::{Any, Bench, Person};
use serde_json::json;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

const TIME_TO_STOP: Duration = Duration::from_secs(20);

async fn alone(settings: &str) -> Any<Processes> {
    let shape = Shape {
        nodes: 1,
        shards: 1,
        settings,
        ..Shape::default()
    };
    Processes::start(Path::new(env!("CARGO_BIN_EXE_oak-server")), &shape).await
}

fn said(node: &Process, words: &[&str]) -> Any<String> {
    Ok(String::from_utf8(node.output(words)?.stdout)?)
}

async fn reads(node: &Process, ana: &Person, path: &str) -> Any<bool> {
    let who = node.person(&ana.name, &ana.key)?;
    let place = json!({ "org": "ana", "repo": "app", "revision": "main", "path": path });
    Ok(who.ask("file.read", place).await.is_ok())
}

#[tokio::test(flavor = "multi_thread")]
async fn an_operator_backs_up_restores_and_moves_to_a_bucket_with_commands() -> Any<()> {
    let (bucket, outside) = (FakeBucket::start().await?, tempfile::tempdir()?);
    let backups = format!("[backup]\ndir = \"{}\"\nevery_minutes = 60\n", outside.path().display());
    let servers = alone(&backups).await?;
    let node = &servers.nodes[0];
    let ana = node.register("ana").await?;
    ana.ask("repo.create", json!({ "org": "ana", "name": "app" })).await?;
    let bench = Bench::default();
    let one = bench.change("ana", &ana.key, None, &[("a.txt", Some(b"one\n"))], "One")?;
    let one = ana.land("ana", "app", one).await?;
    node.finish(TIME_TO_STOP)?;
    let before = said(node, &["backups"])?.lines().count();
    tokio::time::sleep(Duration::from_millis(1100)).await;
    node.start()?;
    node.is_ready().await?;
    let deadline = Instant::now() + Duration::from_secs(30);
    while said(node, &["backups"])?.lines().count() == before {
        assert!(Instant::now() < deadline, "no backup was made after the restart");
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    let two = bench.change("ana", &ana.key, Some(one), &[("b.txt", Some(b"two\n"))], "Two")?;
    ana.land("ana", "app", two).await?;
    assert!(node.output(&["restore"]).is_err(), "it restored over a running server");
    node.finish(TIME_TO_STOP)?;
    assert!(node.output(&["restore"]).is_err(), "it restored over what was there");
    assert!(said(node, &["check"])?.ends_with("objects are intact\n"));

    let kept = node.dir.with_extension("kept");
    std::fs::rename(&node.dir, &kept)?;
    std::fs::create_dir(&node.dir)?;
    for name in ["oak.toml", "root.key"] {
        std::fs::copy(kept.join(name), node.dir.join(name))?;
    }
    assert!(said(node, &["restore"])?.starts_with("restored "));
    node.start()?;
    node.is_ready().await?;
    assert!(reads(node, &ana, "a.txt").await?);
    assert!(!reads(node, &ana, "b.txt").await?);
    node.finish(TIME_TO_STOP)?;

    std::fs::remove_dir_all(&node.dir)?;
    std::fs::rename(&kept, &node.dir)?;
    let secret = outside.path().join("secret");
    std::fs::write(&secret, "not a real secret")?;
    let settings = node.dir.join("oak.toml");
    let mut text = std::fs::read_to_string(&settings)?;
    text.push_str(&format!(
        "[objects]\nbucket = \"{NAME}\"\nendpoint = \"{}\"\naccess_key_id = \"{KEY_ID}\"\n\
         secret_access_key_file = \"{}\"\nallow_http = true\n",
        bucket.url,
        secret.display()
    ));
    std::fs::write(&settings, text)?;
    assert!(said(node, &["move-to-bucket"])?.ends_with("objects are in the bucket\n"));
    assert!(!bucket.keys("").is_empty());
    node.start()?;
    node.is_ready().await?;
    assert!(reads(node, &ana, "b.txt").await?);
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn a_server_told_to_stop_finishes_what_it_started() -> Any<()> {
    let servers = alone("").await?;
    let node = &servers.nodes[0];
    let ana = node.register("ana").await?;
    let (stop, mut working) = (Arc::new(AtomicBool::new(false)), Vec::new());
    for own in 0..8 {
        let repo = format!("r{own}");
        ana.ask("repo.create", json!({ "org": "ana", "name": repo })).await?;
        let writer = Writer {
            org: "ana".to_string(),
            repo,
            people: servers.everywhere(&ana)?,
            pause: Duration::ZERO,
        };
        let stop = Arc::clone(&stop);
        working.push(tokio::spawn(async move {
            let written = writer.write(&stop, &Gaps::default()).await?;
            Any::Ok((writer, written))
        }));
    }
    for _ in 0..3 {
        tokio::time::sleep(Duration::from_secs(2)).await;
        node.finish(TIME_TO_STOP)?;
        node.start()?;
        node.is_ready().await?;
    }
    stop.store(true, Ordering::Relaxed);
    let mut total = 0;
    for work in working {
        let (writer, written) = work.await??;
        total += written.total();
        writer.check(&ana, &written).await?;
    }
    assert!(total > 100, "only {total} writes were accepted");
    let log = std::fs::read_to_string(node.dir.join("log"))?;
    assert!(!log.contains("panicked") && !log.contains("ERROR"), "{log}");
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn a_cluster_backs_up_soon_after_it_starts() -> Any<()> {
    let outside = tempfile::tempdir()?;
    let backups = format!("[backup]\ndir = \"{}\"\nevery_minutes = 60\n", outside.path().display());
    let shape = Shape {
        nodes: 3,
        shards: 2,
        settings: &backups,
        ..Shape::default()
    };
    let servers = Processes::start(Path::new(env!("CARGO_BIN_EXE_oak-server")), &shape).await?;
    let points = || std::fs::read_dir(outside.path().join("points")).map_or(0, Iterator::count);
    let another = async |before: usize| -> Any<()> {
        let deadline = Instant::now() + Duration::from_secs(40);
        while points() == before {
            assert!(Instant::now() < deadline, "the cluster took no backup");
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
        Ok(())
    };
    another(0).await?;
    tokio::time::sleep(Duration::from_secs(1)).await;
    let before = points();
    for node in &servers.nodes {
        node.kill()?;
    }
    tokio::time::sleep(Duration::from_millis(1100)).await;
    for node in &servers.nodes {
        node.start()?;
    }
    another(before).await
}
