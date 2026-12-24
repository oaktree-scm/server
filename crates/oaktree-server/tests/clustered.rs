use oaktree_client::Transport;
use oaktree_server::backing::{cluster_operator, found_cluster, move_to_bucket};
use oaktree_server::config::{Clustered, Config};
use oaktree_platform::PlatformError;
use oaktree_server::bucket::Tidied;
use oaktree_server::now_ns;
use oaktree_storage::placement::SHARED;
use oaktree_storage::{Copies, ObjectKind, RawCasWireFrame, StorageError};
use oaktree_testing::bucket::{FakeBucket, bucketed, real_bucket};
use oaktree_testing::{Any, Bench, Person, Server, free_address};
use serde_json::{Value, json};
use oaktree_crypto::ObjectId;
use std::collections::{HashMap, HashSet};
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

#[tokio::test(flavor = "multi_thread")]
async fn no_machine_holds_a_full_copy() -> Any<()> {
    const COPIES: usize = 3;
    let (dir, mut config) = Server::start().await?.stop().await;
    config.cluster = Some(clustered(&[])?);
    found_cluster(&config).await?;
    let mut servers = vec![Server::open_in(dir, config).await?];
    for _ in 1..5 {
        servers.push(join(&servers[0]).await?);
        settle(&servers[0], servers.len()).await?;
    }
    let ana = servers[0].person("ana").await?;
    ana.ask("repo.create", json!({ "org": "ana", "name": "app" })).await?;
    let files: Vec<(String, String)> =
        (0..400).map(|n| (format!("d{}/f{n}", n % 10), format!("file {n}\n"))).collect();
    let files: Vec<(&str, Option<&[u8]>)> =
        files.iter().map(|(path, text)| (path.as_str(), Some(text.as_bytes()))).collect();
    let made = Bench::default().change("ana", &ana.key, None, &files, "Many files")?;
    let wanted: HashSet<_> = made.frames.iter().map(|frame| frame.id).collect();
    ana.land("ana", "app", made).await?;
    let started = Instant::now();
    loop {
        let mut held: HashMap<ObjectId, usize> = HashMap::new();
        let mut most = 0;
        for server in &servers {
            let service = server.node.app.service.clone();
            tokio::task::spawn_blocking(move || service.remove_unused_objects(Duration::ZERO)).await??;
            let ids = server.node.app.service.cas().ids();
            let own: Vec<ObjectId> = ids.into_iter().filter(|id| wanted.contains(id)).collect();
            most = most.max(own.len());
            own.into_iter().for_each(|id| *held.entry(id).or_default() += 1);
        }
        let is_even = held.len() == wanted.len() && held.values().all(|copies| *copies == COPIES);
        if is_even {
            assert!(most < wanted.len() * 3 / 4, "one node holds {most} of {}", wanted.len());
            break;
        }
        let few = wanted.iter().filter(|id| held.get(id).is_none_or(|copies| *copies < 2)).count();
        assert_eq!(few, 0, "too few copies");
        assert!(started.elapsed() < Duration::from_secs(60), "the copies never evened out");
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    let layout = servers[0].node.app.cluster.as_ref().ok_or("no cluster")?.layout()?;
    let mut places = layout.places.clone();
    places.remove(&SHARED);
    assert!(places.values().all(|place| place.nodes.len() == COPIES), "{places:?}");
    for node in layout.nodes.keys() {
        let here = places.values().filter(|place| place.nodes.contains(node)).count();
        assert!(here < places.len(), "node {node} has every shard: {places:?}");
    }
    for server in &servers {
        assert_eq!(read(&at(server, &ana)?, "d7/f7").await?, "file 7\n");
    }
    for server in servers {
        server.stop().await;
    }
    Ok(())
}

async fn tidy(server: &Server, all_unused: bool, at_ns: i64) -> Any<Tidied> {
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
    Ok(bucket.tidy::<PlatformError, _>(at_ns, unreferenced).await?)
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
    config.objects = Some(bucketed(&fake.url, keys.path(), "oak")?);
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
    assert_eq!(tidy(&server, false, now_ns()).await?.trashed, 0, "new objects are left alone");
    fake.age(DAY * 2);
    assert_eq!(tidy(&server, false, now_ns()).await?.trashed, 1);
    assert_eq!(fake.keys("oak/trash/").len(), 1);

    assert_eq!(tidy(&server, true, now_ns()).await?.trashed, before - 1);
    let (dir, config) = server.stop().await;
    std::fs::remove_dir_all(config.data_dir.join("objects"))?;
    let server = Server::open_in(dir, config).await?;
    let ana = at(&server, &ana)?;
    assert_eq!(read(&ana, "a.txt").await?, "one\n", "a wrongly removed object is still found");
    let restored = tidy(&server, false, now_ns()).await?;
    assert_eq!((restored.restored, restored.purged), (before - 1, 0));
    fake.age(DAY * 8);
    assert_eq!(tidy(&server, false, now_ns()).await?.purged, 1);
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

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs an S3 server"]
async fn a_real_bucket_holds_contents_and_gives_them_back() -> Any<()> {
    let keys = tempfile::tempdir()?;
    let prefix = format!("contents-{}", std::process::id());
    let bucket = bucketed(&real_bucket()?, keys.path(), &prefix)?;
    let server = Server::start_with(|config| config.objects = Some(bucket)).await?;
    let ana = server.person("ana").await?;
    ana.ask("repo.create", json!({ "org": "ana", "name": "app" })).await?;
    let bench = Bench::default();
    let long = "a long line of text\n".repeat(1_000_000);
    let many: Vec<(String, String)> =
        (0..1500).map(|n| (format!("many/{n}.txt"), format!("file {n}\n"))).collect();
    let mut files: Vec<(&str, Option<&[u8]>)> =
        many.iter().map(|(path, text)| (path.as_str(), Some(text.as_bytes()))).collect();
    files.push(("long.txt", Some(long.as_bytes())));
    let first = ana.land("ana", "app", bench.change("ana", &ana.key, None, &files, "Many")?).await?;

    let (dir, config) = server.stop().await;
    std::fs::remove_dir_all(config.data_dir.join("objects"))?;
    let server = Server::open_in(dir, config).await?;
    let ana = at(&server, &ana)?;
    for (path, text) in many.iter().step_by(100) {
        assert_eq!(read(&ana, path).await?, *text);
    }
    let held = ana.ask("tree.list", json!({ "org": "ana", "repo": "app", "revision": "main" })).await?;
    assert!(held.to_string().contains("long.txt"), "{held}");

    let bucket = server.node.bucket.clone().ok_or("no bucket")?;
    let stray = vec![RawCasWireFrame::plain(ObjectKind::Chunk, b"stray".to_vec())];
    let own = bucket.clone();
    tokio::task::spawn_blocking(move || own.keep(&stray)).await??;
    let kept = tidy(&server, false, now_ns()).await?;
    assert_eq!((kept.trashed, kept.purged), (0, 0), "new objects are left alone");
    let day = i64::try_from(DAY.as_nanos())?;
    assert_eq!(tidy(&server, false, now_ns() + 2 * day).await?.trashed, 1);
    let wrongly = tidy(&server, true, now_ns() + 2 * day).await?.trashed;
    assert!(wrongly > 1500, "{wrongly}");
    let back = tidy(&server, false, now_ns() + 2 * day).await?;
    assert_eq!((back.restored, back.purged), (wrongly, 0));
    assert_eq!(tidy(&server, false, now_ns() + 10 * day).await?.purged, 1);

    let files: [(&str, Option<&[u8]>); 1] = [("after.txt", Some(b"after\n"))];
    ana.land("ana", "app", bench.change("ana", &ana.key, Some(first), &files, "After")?).await?;
    let (dir, config) = server.stop().await;
    std::fs::remove_dir_all(config.data_dir.join("objects"))?;
    let server = Server::open_in(dir, config).await?;
    let ana = at(&server, &ana)?;
    assert_eq!(read(&ana, "after.txt").await?, "after\n");
    assert_eq!(read(&ana, "many/7.txt").await?, "file 7\n");
    server.stop().await;
    Ok(())
}
