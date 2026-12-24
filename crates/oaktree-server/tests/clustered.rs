use oaktree_client::Transport;
use oaktree_server::backing::{cluster_operator, found_cluster, move_to_bucket};
use oaktree_server::config::{Bucketed, Clustered, Config};
use oaktree_platform::PlatformError;
use oaktree_server::bucket::Tidied;
use oaktree_server::now_ns;
use oaktree_storage::{Copies, ObjectKind, RawCasWireFrame, StorageError};
use oaktree_testing::bucket::{FakeBucket, KEY_ID, NAME};
use oaktree_testing::{Any, Bench, Person, Server, free_address};
use serde_json::{Value, json};
use std::collections::HashSet;
use std::path::Path;
use std::time::{Duration, Instant};

const DAY: Duration = Duration::from_secs(24 * 3600);

fn clustered(join: &[&Server]) -> Any<Clustered> {
    let addresses = join.iter().filter_map(|server| {
        Some(server.node.app.config.cluster.as_ref()?.listen.to_string())
    });
    Ok(Clustered {
        listen: free_address()?,
        advertise: None,
        join: addresses.collect(),
        shards: 4,
        copies: 3,
    })
}

async fn join(first: &Server) -> Any<Server> {
    let cluster = clustered(&[first])?;
    let config = &first.node.app.config;
    let (public_url, root) = (config.public_url.clone(), config.data_dir.join("root.key"));
    Server::start_with(move |config| {
        config.cluster = Some(cluster);
        config.public_url = public_url;
        config.root_key_file = Some(root);
    })
    .await
}

fn at(server: &Server, who: &Person) -> Any<Person> {
    Ok(Person {
        name: who.name.clone(),
        key: who.key.clone(),
        client: server.client(&who.name, &who.key, Transport::Http2)?,
    })
}

async fn read(who: &Person, path: &str) -> Any<Value> {
    let input = json!({ "org": "ana", "repo": "app", "revision": "main", "path": path });
    Ok(who.ask("file.read", input).await?["text"].clone())
}

async fn settle(server: &Server, nodes: usize) -> Any<()> {
    let operator = cluster_operator(&server.node.app.config)?;
    let started = Instant::now();
    loop {
        let status = operator.status().await?;
        let is_ready = |node: &oaktree_cluster::placement::NodeRecord| {
            !node.leaving && node.settled == status.epoch
        };
        if status.nodes.len() == nodes && status.nodes.iter().all(is_ready) {
            return Ok(());
        }
        if started.elapsed() > Duration::from_secs(60) {
            return Err(format!("the cluster did not settle: {status:?}").into());
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_single_server_grows_into_a_cluster_and_survives_losing_a_node() -> Any<()> {
    let first = Server::start().await?;
    let ana = first.person("ana").await?;
    ana.ask("repo.create", json!({ "org": "ana", "name": "app" })).await?;
    let bench = Bench::default();
    let one = bench.change("ana", &ana.key, None, &[("a.txt", Some(b"one\n"))], "One")?;
    let one = ana.land("ana", "app", one).await?;
    let issue = json!({ "org": "ana", "repo": "app", "title": "Before the cluster" });
    ana.ask("issue.create", issue).await?;

    let (dir, mut config) = first.stop().await;
    config.cluster = Some(clustered(&[])?);
    assert!(Server::open_in(tempfile::tempdir()?, config.clone()).await.is_err());
    assert!(found_cluster(&config).await? > 20);
    assert!(found_cluster(&config).await.is_err());
    let alone = Config { cluster: None, ..config.clone() };
    assert!(Server::open_in(tempfile::tempdir()?, alone).await.is_err());
    let first = Server::open_in(dir, config).await?;
    let ana = at(&first, &ana)?;
    assert_eq!(read(&ana, "a.txt").await?, "one\n");

    let second = join(&first).await?;
    let third = join(&first).await?;
    settle(&first, 3).await?;
    let (there, elsewhere) = (at(&second, &ana)?, at(&third, &ana)?);
    assert_eq!(read(&there, "a.txt").await?, "one\n");
    let two = bench.change("ana", &ana.key, Some(one), &[("b.txt", Some(b"two\n"))], "Two")?;
    let two = there.land("ana", "app", two).await?;
    assert_eq!(read(&elsewhere, "b.txt").await?, "two\n");
    let issues = json!({ "org": "ana", "repo": "app" });
    let listed = elsewhere.ask("issue.list", issues.clone()).await?;
    assert_eq!(listed["items"][0]["title"], "Before the cluster");

    first.stop().await;
    let three = bench.change("ana", &ana.key, Some(two), &[("c.txt", Some(b"three\n"))], "Three")?;
    there.land("ana", "app", three).await?;
    for path in ["a.txt", "b.txt", "c.txt"] {
        assert!(read(&elsewhere, path).await?.is_string(), "{path}");
    }
    let next = json!({ "org": "ana", "repo": "app", "title": "After" });
    let made = elsewhere.ask("issue.create", next).await?;
    assert_eq!(made["number"], 2);
    third.stop().await;
    second.stop().await;
    Ok(())
}

fn bucketed(fake: &FakeBucket, dir: &Path) -> Any<Bucketed> {
    let secret = dir.join("bucket.secret");
    std::fs::write(&secret, "not a real secret\n")?;
    Ok(Bucketed {
        bucket: NAME.to_string(),
        prefix: "oak".to_string(),
        region: "test-1".to_string(),
        endpoint: Some(fake.url.clone()),
        access_key_id: Some(KEY_ID.to_string()),
        secret_access_key_file: Some(secret),
        trust: None,
        allow_http: true,
    })
}

async fn tidy(server: &Server, all_unused: bool) -> Any<Tidied> {
    let bucket = server.node.bucket.as_ref().ok_or("no bucket")?;
    let unreferenced = |among: HashSet<_>| {
        let service = server.node.app.service.clone();
        async move {
            if all_unused {
                return Ok(among);
            }
            tokio::task::spawn_blocking(move || service.unreferenced(among))
                .await
                .map_err(|e| StorageError::StoreUnavailable(e.to_string()))?
        }
    };
    Ok(bucket.tidy::<PlatformError, _>(now_ns(), unreferenced).await?)
}

#[tokio::test(flavor = "multi_thread")]
async fn contents_live_in_a_bucket_and_unused_ones_are_removed_carefully() -> Any<()> {
    let fake = FakeBucket::start().await?;
    let keys = tempfile::tempdir()?;
    let server = Server::start().await?;
    let ana = server.person("ana").await?;
    ana.ask("repo.create", json!({ "org": "ana", "name": "app" })).await?;
    let bench = Bench::default();
    let long = "long line\n".repeat(200_000);
    let files: [(&str, Option<&[u8]>); 2] = [("a.txt", Some(b"one\n")), ("big.txt", Some(long.as_bytes()))];
    let one = ana.land("ana", "app", bench.change("ana", &ana.key, None, &files, "One")?).await?;

    let (dir, mut config) = server.stop().await;
    config.objects = Some(bucketed(&fake, keys.path())?);
    assert!(Server::open_in(tempfile::tempdir()?, config.clone()).await.is_err());
    let moved = move_to_bucket(&config).await?;
    assert_eq!(fake.keys("oak/objects/").len(), moved);
    std::fs::remove_dir_all(config.data_dir.join("objects"))?;
    let server = Server::open_in(dir, config).await?;
    let ana = at(&server, &ana)?;
    assert_eq!(read(&ana, "a.txt").await?, "one\n");

    fake.turn(false);
    let two = || bench.change("ana", &ana.key, Some(one), &[("b.txt", Some(b"two\n"))], "Two");
    assert!(ana.land("ana", "app", two()?).await.is_err(), "nothing is accepted unless it is stored");
    fake.turn(true);
    ana.land("ana", "app", two()?).await?;
    assert_eq!(read(&ana, "b.txt").await?, "two\n");

    let bucket = server.node.bucket.clone().ok_or("no bucket")?;
    let stray = RawCasWireFrame::plain(ObjectKind::Chunk, b"stray".to_vec());
    let frames = vec![stray.clone()];
    tokio::task::spawn_blocking(move || bucket.keep(&frames)).await??;
    let before = fake.keys("oak/objects/").len();
    assert_eq!(tidy(&server, false).await?.trashed, 0, "new objects are left alone");
    fake.age(DAY * 2);
    assert_eq!(tidy(&server, false).await?.trashed, 1);
    assert_eq!(fake.keys("oak/trash/").len(), 1);

    assert_eq!(tidy(&server, true).await?.trashed, before - 1);
    let (dir, config) = server.stop().await;
    std::fs::remove_dir_all(config.data_dir.join("objects"))?;
    let server = Server::open_in(dir, config).await?;
    let ana = at(&server, &ana)?;
    assert_eq!(read(&ana, "a.txt").await?, "one\n", "a wrongly removed object is still found");
    let restored = tidy(&server, false).await?;
    assert_eq!((restored.restored, restored.purged), (before - 1, 0));
    fake.age(DAY * 8);
    assert_eq!(tidy(&server, false).await?.purged, 1);
    assert_eq!((fake.keys("oak/trash/").len(), fake.keys("oak/objects/").len()), (0, before - 1));
    server.stop().await;
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn what_one_server_accepted_every_server_knows_at_once() -> Any<()> {
    let (dir, mut config) = Server::start().await?.stop().await;
    config.cluster = Some(clustered(&[])?);
    found_cluster(&config).await?;
    let first = Server::open_in(dir, config).await?;
    let ana = first.person("ana").await?;
    let ben = first.person("ben").await?;
    ana.ask("repo.create", json!({ "org": "ana", "name": "app", "visibility": "private" })).await?;
    let (second, third) = (join(&first).await?, join(&first).await?);
    settle(&first, 3).await?;
    let everywhere = |who: &Person| -> Any<Vec<Person>> {
        [&first, &second, &third].into_iter().map(|server| at(server, who)).collect()
    };
    let (anas, bens) = (everywhere(&ana)?, everywhere(&ben)?);
    let bench = Bench::default();
    let mut tip = None;
    for round in 0..45 {
        let text = format!("round {round}\n");
        let files = [("a.txt", Some(text.as_bytes()))];
        let change = bench.change("ana", &ana.key, tip, &files, "Next")?;
        tip = Some(anas[round % 3].land("ana", "app", change).await?);
        for person in anas.iter().cycle().skip(round + 1).take(2) {
            assert_eq!(read(person, "a.txt").await?, json!(text), "round {round}");
        }
        let ben_as = |role: Option<&str>| {
            json!({ "org": "ana", "repo": "app", "account": "ben", "role": role })
        };
        let (gives, takes) = (&anas[(round + 1) % 3], &anas[(round + 2) % 3]);
        gives.ask("collaborator.set", ben_as(Some("read"))).await?;
        assert_eq!(read(&bens[round % 3], "a.txt").await?, json!(text), "round {round}");
        takes.ask("collaborator.set", ben_as(None)).await?;
        for person in &bens {
            assert!(read(person, "a.txt").await.is_err(), "round {round}");
        }
    }
    Ok(())
}
