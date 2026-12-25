use oaktree_client::{Client, ClientError, Identity, SOCKET, Transport};
use oaktree_crypto::{ObjectId, TrustedRoots};
use oaktree_protocol::{FetchRequest, WantedObject};
use oaktree_server::config::Tls;
use oaktree_server::{CacheConfig, CacheNode};
use oaktree_storage::ObjectKind;
use oaktree_testing::scrape::measures;
use oaktree_testing::{Any, Bench, Made, Person, Server, free_address};
use serde_json::{Value, json};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

struct Started(Child);

impl Drop for Started {
    fn drop(&mut self) {
        drop(self.0.kill());
        drop(self.0.wait());
    }
}

struct Near {
    node: CacheNode,
    url: String,
    roots: TrustedRoots,
    socket: PathBuf,
}

async fn open_cache(server: &Server, dir: &Path, bytes: u64) -> Any<Near> {
    open_cache_from(server, dir, bytes, None).await
}

async fn open_cache_from(
    server: &Server,
    dir: &Path,
    bytes: u64,
    start_from: Option<PathBuf>,
) -> Any<Near> {
    let address = free_address()?;
    let socket = dir.join("run/oak.sock");
    let config = CacheConfig {
        upstream_certificates: Some(server.data_dir().join("development-tls/certificate.pem")),
        listen: vec![address],
        socket: Some(socket.clone()),
        tls: Some(Tls::Development),
        bytes,
        start_from,
        metrics_listen: Some(free_address()?),
        ..CacheConfig::new(&server.url, dir.join("cache"))
    };
    let node = CacheNode::start(config).await?;
    let certificate = fs::read(dir.join("cache/development-tls/certificate.pem"))?;
    Ok(Near {
        node,
        url: format!("https://127.0.0.1:{}", address.port()),
        roots: TrustedRoots::from_pem(&certificate)?,
        socket,
    })
}

fn client(server: &Server, who: &Person) -> Result<Client, ClientError> {
    server.client(&who.name, &who.key, Transport::Http2)
}

async fn fetch(client: &Client, ids: &[ObjectId]) -> Result<Vec<ObjectId>, ClientError> {
    let request = FetchRequest {
        change: None,
        objects: ids.iter().map(|id| WantedObject { id: *id, path: None }).collect(),
        with_contents: true,
        held: Vec::new(),
    };
    let mut found = Vec::new();
    client
        .fetch_objects("ana", "app", &request, |frames| {
            found.extend(frames.iter().map(|frame| frame.id));
            Ok(())
        })
        .await?;
    found.sort_unstable();
    Ok(found)
}

fn blobs(made: &Made) -> Vec<ObjectId> {
    made.frames
        .iter()
        .filter(|frame| frame.kind == ObjectKind::BlobDescriptor)
        .map(|frame| frame.id)
        .collect()
}

fn held_on_disk(dir: &Path) -> Any<u64> {
    let mut total = 0;
    for shelf in fs::read_dir(dir.join("cache/objects"))? {
        for part in fs::read_dir(shelf?.path())? {
            total += part?.metadata()?.len();
        }
    }
    Ok(total)
}

#[tokio::test(flavor = "multi_thread")]
async fn a_cache_answers_only_what_the_main_server_allows() -> Any<()> {
    let server = Server::start().await?;
    let dir = tempfile::tempdir()?;
    let near = open_cache(&server, dir.path(), 1 << 30).await?;
    assert_eq!(fs::metadata(&near.socket)?.permissions().mode() & 0o777, 0o600);
    let (ana, ben) = (server.person("ana").await?, server.person("ben").await?);
    ana.ask("repo.create", json!({ "org": "ana", "name": "app" })).await?;
    let big: Vec<u8> = (0..400_000u32).flat_map(|n| n.wrapping_mul(2_654_435_761).to_le_bytes()).collect();
    let files: [(&str, Option<&[u8]>); 2] = [("big", Some(&big)), ("small", Some(b"hello\n"))];
    let made = Bench::default().change("ana", &ana.key, None, &files, "One")?;
    let ids = blobs(&made);
    ana.land("ana", "app", made).await?;

    let direct = fetch(&ana.client, &ids).await?;
    assert!(direct.len() > 4);
    let over_tls = client(&server, &ana)?.through_cache(&near.url, &near.roots)?;
    let socket = format!("{SOCKET}{}", near.socket.display());
    let over_socket = client(&server, &ana)?.through_cache(&socket, &TrustedRoots::System)?;
    assert_eq!(fetch(&over_tls, &ids).await?, direct);
    let full = held_on_disk(dir.path())?;
    assert!(full > big.len() as u64);
    for _ in 0..3 {
        assert_eq!(fetch(&over_socket, &ids).await?, direct);
        assert_eq!(fetch(&over_tls, &ids).await?, direct);
    }
    for near in [&over_tls, &over_socket] {
        assert!(near.session().is_some_and(|held| held.proof_key.is_some()));
    }
    assert_eq!(held_on_disk(dir.path())?, full);
    let seen = measures(near.node.metrics_address.ok_or("no metrics")?).await?;
    assert_eq!(seen["oak_cache_fetched_total"], direct.len() as f64);
    assert_eq!(seen["oak_cache_served_total"], 6.0 * direct.len() as f64);
    assert!((big.len() as f64..full as f64).contains(&seen["oak_cache_bytes"]));
    assert!(seen["oak_certificate_end_time_seconds"] > 1.7e9);

    let ben_near = client(&server, &ben)?.through_cache(&socket, &TrustedRoots::System)?;
    assert_eq!(fetch(&ben_near, &ids).await.err().and_then(|e| e.status()), Some(404));
    let role = |role: Value| json!({ "org": "ana", "repo": "app", "account": "ben", "role": role });
    ana.ask("collaborator.set", role(json!("read"))).await?;
    assert_eq!(fetch(&ben_near, &ids).await?, direct);
    ana.ask("collaborator.set", role(Value::Null)).await?;
    assert_eq!(fetch(&ben_near, &ids).await.err().and_then(|e| e.status()), Some(404));
    let nobody = Client::new(&near.url, &near.roots, Transport::Http2, Identity::Nobody)?;
    assert_eq!(fetch(&nobody, &ids).await.err().and_then(|e| e.status()), Some(404));

    near.node.stop().await;
    assert_eq!(fetch(&over_tls, &ids).await?, direct);
    assert_eq!(fetch(&over_socket, &ids).await?, direct);
    server.node.stop().await;
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn a_cache_stays_within_its_size_and_survives_a_restart() -> Any<()> {
    const LIMIT: u64 = 2 << 20;
    const PIECE: usize = 300_000;
    let server = Server::start().await?;
    let dir = tempfile::tempdir()?;
    let near = open_cache(&server, dir.path(), LIMIT).await?;
    let ana = server.person("ana").await?;
    ana.ask("repo.create", json!({ "org": "ana", "name": "app" })).await?;
    let pieces: Vec<Vec<u8>> = (0..24u32)
        .map(|seed| {
            (0..PIECE as u32 / 4)
                .flat_map(|n| (n ^ (seed << 20)).wrapping_mul(2_654_435_761).rotate_left(n % 31).to_le_bytes())
                .collect()
        })
        .collect();
    let names: Vec<String> = (0..pieces.len()).map(|n| format!("f{n}")).collect();
    let files: Vec<(&str, Option<&[u8]>)> =
        names.iter().zip(&pieces).map(|(name, piece)| (name.as_str(), Some(piece.as_slice()))).collect();
    let made = Bench::default().change("ana", &ana.key, None, &files, "Many")?;
    let ids = blobs(&made);
    ana.land("ana", "app", made).await?;
    let through = Arc::new(client(&server, &ana)?.through_cache(&near.url, &near.roots)?);
    for id in &ids {
        assert_eq!(fetch(&through, &[*id]).await?, fetch(&ana.client, &[*id]).await?);
    }
    let held = held_on_disk(dir.path())?;
    assert!(held < LIMIT + 3 * PIECE as u64, "{held}");
    near.node.stop().await;
    let near = open_cache(&server, dir.path(), LIMIT).await?;
    let through = client(&server, &ana)?.through_cache(&near.url, &near.roots)?;
    assert_eq!(fetch(&through, &ids).await?, fetch(&ana.client, &ids).await?);
    near.node.stop().await;
    server.node.stop().await;
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn a_new_cache_starts_with_what_another_holds() -> Any<()> {
    const PIECE: u32 = 50_000;
    let server = Server::start().await?;
    let (first, second, third) = (tempfile::tempdir()?, tempfile::tempdir()?, tempfile::tempdir()?);
    let near = open_cache(&server, first.path(), 1 << 30).await?;
    let ana = server.person("ana").await?;
    ana.ask("repo.create", json!({ "org": "ana", "name": "app" })).await?;
    let pieces: Vec<Vec<u8>> = (0..20u32)
        .map(|seed| {
            (0..PIECE / 4)
                .flat_map(|n| (n ^ (seed << 20)).wrapping_mul(2_654_435_761).rotate_left(n % 31).to_le_bytes())
                .collect()
        })
        .collect();
    let names: Vec<String> = (0..pieces.len()).map(|n| format!("f{n}")).collect();
    let files: Vec<(&str, Option<&[u8]>)> =
        names.iter().zip(&pieces).map(|(name, piece)| (name.as_str(), Some(piece.as_slice()))).collect();
    let made = Bench::default().change("ana", &ana.key, None, &files, "Many")?;
    let ids = blobs(&made);
    ana.land("ana", "app", made).await?;
    let direct = fetch(&ana.client, &ids).await?;
    let through = client(&server, &ana)?.through_cache(&near.url, &near.roots)?;
    assert_eq!(fetch(&through, &ids).await?, direct);

    let from = Some(first.path().join("cache"));
    let warm = open_cache_from(&server, second.path(), 1 << 30, from.clone()).await?;
    let held = held_on_disk(second.path())?;
    assert!(held > u64::from(PIECE) * 20, "{held}");
    let through = client(&server, &ana)?.through_cache(&warm.url, &warm.roots)?;
    assert_eq!(fetch(&through, &ids).await?, direct);
    assert_eq!(held_on_disk(second.path())?, held);
    warm.node.stop().await;
    near.node.stop().await;
    let by_command = tempfile::tempdir()?;
    let metrics = free_address()?;
    let _started = Started(
        Command::new(env!("CARGO_BIN_EXE_oak-server"))
            .args(["cache", "--upstream", &server.url, "--metrics-listen", &metrics.to_string()])
            .arg("--trust")
            .arg(server.data_dir().join("development-tls/certificate.pem"))
            .arg("--data-dir")
            .arg(by_command.path().join("cache"))
            .arg("--socket")
            .arg(by_command.path().join("oak.sock"))
            .arg("--start-from")
            .arg(first.path().join("cache"))
            .stderr(Stdio::null())
            .spawn()?,
    );
    let deadline = Instant::now() + Duration::from_secs(20);
    let seen = loop {
        match measures(metrics).await {
            Ok(seen) => break seen,
            Err(error) if Instant::now() > deadline => return Err(error),
            Err(_) => tokio::time::sleep(Duration::from_millis(50)).await,
        }
    };
    assert!(seen["oak_cache_bytes"] > f64::from(PIECE) * 20.0, "{seen:?}");

    let shelf = first.path().join("cache/objects/shelf-00000000");
    for part in fs::read_dir(&shelf)? {
        let part = part?.path();
        if part.extension().is_some_and(|kind| kind == "oakpack") {
            let mut bytes = fs::read(&part)?;
            let middle = bytes.len() / 2;
            bytes[middle] ^= 0xff;
            bytes.truncate(bytes.len() - 9);
            fs::write(&part, bytes)?;
        }
    }
    let warm = open_cache_from(&server, third.path(), 1 << 30, from).await?;
    let through = client(&server, &ana)?.through_cache(&warm.url, &warm.roots)?;
    for _ in 0..3 {
        for id in &ids {
            assert_eq!(fetch(&through, &[*id]).await?, fetch(&ana.client, &[*id]).await?);
        }
    }
    warm.node.stop().await;

    let empty = tempfile::tempdir()?;
    let nowhere = Some(empty.path().join("nothing"));
    let cold = open_cache_from(&server, empty.path(), 1 << 30, nowhere).await?;
    let through = client(&server, &ana)?.through_cache(&cold.url, &cold.roots)?;
    assert_eq!(fetch(&through, &ids).await?, direct);
    cold.node.stop().await;
    server.node.stop().await;
    Ok(())
}
