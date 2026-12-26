use chrono::{DateTime, TimeDelta, Utc};
use oaktree_client::Transport;
use oaktree_core::{ObjectKind, RawCasWireFrame};
use oaktree_server::backing::root_key;
use oaktree_server::backup::{Vault, open_vault, over, read_point, restore_backup};
use oaktree_server::config::{Backups, Config};
use oaktree_server::node::back_up_once;
use oaktree_testing::bucket::{FakeBucket, bucketed, real_bucket};
use oaktree_testing::safekeeping::backups_to;
use oaktree_testing::together::founded;
use oaktree_testing::{Any, Bench, Person, Server, free_address};
use oaktree_crypto::ObjectId;
use oaktree_storage::{StorageError, pack_frame};
use serde_json::json;
use std::collections::{BTreeSet, HashSet};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

async fn check(server: &Server, who: &Person, files: &[(&str, bool)], issues: usize) -> Any<()> {
    let client = server.client(&who.name, &who.key, Transport::Http2)?;
    for (path, is_there) in files {
        let place = json!({ "org": "ana", "repo": "app", "revision": "main", "path": path });
        let read = client.ask::<serde_json::Value>("file.read", place).await;
        assert_eq!(read.is_ok(), *is_there, "{path}: {read:?}");
    }
    let place = json!({ "org": "ana", "repo": "app" });
    let listed: serde_json::Value = client.ask("issue.list", place.clone()).await?;
    assert_eq!(listed["items"].as_array().map(Vec::len), Some(issues));
    let made = json!({ "org": "ana", "repo": "app", "title": "Made after restoring" });
    let made: serde_json::Value = client.ask("issue.create", made).await?;
    assert_eq!(made["number"], issues + 1);
    Ok(())
}

async fn there_and_back(settings: Backups, is_clustered: bool) -> Any<()> {
    let server = if is_clustered { founded().await? } else { Server::start().await? };
    let ana = server.person("ana").await?;
    ana.ask("repo.create", json!({ "org": "ana", "name": "app" })).await?;
    let bench = Bench::default();
    let files: Vec<(String, Vec<u8>)> =
        (0..300).map(|n| (format!("dir{}/f{n}.txt", n % 7), format!("file {n}\n").into_bytes())).collect();
    let files: Vec<(&str, Option<&[u8]>)> =
        files.iter().map(|(path, text)| (path.as_str(), Some(text.as_slice()))).collect();
    let one = ana.land("ana", "app", bench.change("ana", &ana.key, None, &files, "One")?).await?;
    ana.ask("issue.create", json!({ "org": "ana", "repo": "app", "title": "First" })).await?;
    let (first, pieces, objects) = server.back_up(&settings).await?;
    assert!(pieces > 0 && objects > 600, "{pieces} {objects}");

    tokio::time::sleep(Duration::from_millis(1100)).await;
    let two = bench.change("ana", &ana.key, Some(one), &[("late.txt", Some(b"late\n"))], "Two")?;
    ana.land("ana", "app", two).await?;
    ana.ask("issue.create", json!({ "org": "ana", "repo": "app", "title": "Second" })).await?;
    let (second, later_pieces, later_objects) = server.back_up(&settings).await?;
    assert!(later_pieces < pieces.max(8), "{later_pieces} of {pieces}");
    assert!((3..20).contains(&later_objects), "{later_objects}");
    assert!(first < second);

    let vault = open_vault(&settings).await?;
    let root = root_key(&server.node.app.config, false)?;
    let taken_at = tokio::task::spawn_blocking(move || {
        let wrong = oaktree_crypto::RootKey::generate()?;
        assert!(read_point(vault.as_ref(), &wrong, &first).is_err());
        Ok::<_, oaktree_server::ServerError>(read_point(vault.as_ref(), &root, &first)?.taken_at)
    })
    .await??;
    let latest = server.restored(&settings, None).await?;
    check(&latest, &ana, &[("dir3/f3.txt", true), ("late.txt", true)], 2).await?;
    latest.stop().await;
    let earlier = server.restored(&settings, Some(taken_at)).await?;
    check(&earlier, &ana, &[("dir3/f3.txt", true), ("late.txt", false)], 1).await?;
    earlier.stop().await;
    assert!(server.restored(&settings, Some(taken_at - TimeDelta::hours(1))).await.is_err());
    server.stop().await;
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn a_server_is_restored_as_it_was_at_either_backup() -> Any<()> {
    let dir = tempfile::tempdir()?;
    there_and_back(backups_to(Some(dir.path()), None), false).await
}

#[tokio::test(flavor = "multi_thread")]
async fn a_cluster_is_restored_from_a_bucket() -> Any<()> {
    let (fake, dir) = (FakeBucket::start().await?, tempfile::tempdir()?);
    there_and_back(backups_to(None, Some(bucketed(&fake.url, dir.path(), "backups")?)), true).await
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs an S3 server"]
async fn a_cluster_is_restored_from_a_real_bucket() -> Any<()> {
    let dir = tempfile::tempdir()?;
    let prefix = format!("backups-{}", std::process::id());
    let bucket = bucketed(&real_bucket()?, dir.path(), &prefix)?;
    there_and_back(backups_to(None, Some(bucket)), true).await
}

#[tokio::test(flavor = "multi_thread")]
async fn a_restore_can_bring_a_new_root_key() -> Any<()> {
    let dir = tempfile::tempdir()?;
    let rules = backups_to(Some(&dir.path().join("backups")), None);
    let server = Server::start().await?;
    let ana = server.person("ana").await?;
    ana.ask("repo.create", json!({ "org": "ana", "name": "app" })).await?;
    let bench = Bench::default();
    let one = bench.change("ana", &ana.key, None, &[("a.txt", Some(b"one\n"))], "One")?;
    ana.land("ana", "app", one).await?;
    server.back_up(&rules).await?;
    let old = root_key(&server.node.app.config, false)?;
    let place = dir.path().join("again");
    let config = Config {
        data_dir: place.clone(),
        listen: vec![free_address()?],
        ..server.node.app.config.clone()
    };
    let new = root_key(&config, true)?;
    assert_ne!(new.to_hex(), old.to_hex());
    let (vault, own) = (open_vault(&rules).await?, config.clone());
    tokio::task::spawn_blocking(move || {
        restore_backup(&own, vault.as_ref(), &old, Some(&new), None)
    })
    .await??;
    let again = Server::open_in(dir, config.clone()).await?;
    check(&again, &ana, &[("a.txt", true)], 0).await?;
    let (dir, config) = again.stop().await;
    let old_key = server.node.app.config.data_dir.join("root.key");
    std::fs::copy(old_key, place.join("root.key"))?;
    assert!(Server::open_in(dir, config).await.is_err(), "the old key still opens it");
    server.stop().await;
    Ok(())
}

#[test]
fn old_backups_thin_out_to_one_a_day_and_then_go() -> Any<()> {
    let now: DateTime<Utc> = "2026-12-24T12:00:00Z".parse()?;
    let names: Vec<String> = (0..24 * 40)
        .rev()
        .map(|hours| (now - TimeDelta::hours(hours)).format("%Y%m%dT%H%M%SZ").to_string())
        .collect();
    let rules = backups_to(Some(Path::new("x")), None);
    let gone = over(&names, &rules, now);
    let kept: Vec<&String> = names.iter().filter(|name| !gone.contains(name)).collect();
    assert!((76..=80).contains(&kept.len()), "{}", kept.len());
    assert!(over(&names[..10], &rules, now).len() < 10, "the last backup is never removed");
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn removing_old_backups_keeps_what_the_others_need() -> Any<()> {
    let dir = tempfile::tempdir()?;
    let rules = backups_to(Some(dir.path()), None);
    let server = Server::start().await?;
    let ana = server.person("ana").await?;
    ana.ask("repo.create", json!({ "org": "ana", "name": "app" })).await?;
    let bench = Bench::default();
    let one = bench.change("ana", &ana.key, None, &[("a.txt", Some(b"one\n"))], "One")?;
    ana.land("ana", "app", one).await?;
    let (name, ..) = server.back_up(&rules).await?;
    let points = dir.path().join("points");
    std::fs::rename(points.join(format!("{name}.json")), points.join("20200101T000000Z.json"))?;
    server.back_up(&rules).await?;
    let vault = open_vault(&rules).await?;
    assert_eq!(vault.points()?.len(), 1);
    drop(vault);
    let again = server.restored(&rules, None).await?;
    check(&again, &ana, &[("a.txt", true)], 0).await?;
    again.stop().await;
    server.stop().await;
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn old_backups_leave_a_bucket_without_what_the_others_need() -> Any<()> {
    let (fake, dir) = (FakeBucket::start().await?, tempfile::tempdir()?);
    let settings = bucketed(&fake.url, dir.path(), "backups")?;
    let rules = backups_to(None, Some(settings.clone()));
    let server = Server::start().await?;
    let ana = server.person("ana").await?;
    ana.ask("repo.create", json!({ "org": "ana", "name": "app" })).await?;
    let one = Bench::default().change("ana", &ana.key, None, &[("a.txt", Some(b"one\n"))], "One")?;
    ana.land("ana", "app", one).await?;
    let (name, ..) = server.back_up(&rules).await?;
    let note = |name: &str| format!("backups/notes/{name}.json");
    fake.put(&note("20200101T000000Z"), fake.take(&note(&name)).ok_or("no backup")?);
    let needed = fake.keys("backups/objects/").len();
    let strays = |names: std::ops::Range<u32>| -> Vec<RawCasWireFrame> {
        let stray = |n: u32| RawCasWireFrame::plain(ObjectKind::Chunk, n.to_le_bytes().to_vec());
        names.map(stray).collect()
    };
    let keep = async |frames: Vec<RawCasWireFrame>| -> Any<()> {
        let vault = open_vault(&rules).await?;
        Ok(tokio::task::spawn_blocking(move || vault.keep(&frames)).await??)
    };
    keep(strays(0..150)).await?;
    fake.age(Duration::from_secs(2 * 24 * 3600));
    keep(strays(150..153)).await?;

    let (name, pieces, _) = server.back_up(&rules).await?;
    assert_eq!(fake.keys("backups/notes/"), [note(&name)]);
    let left = fake.keys("backups/objects/");
    let is_left = |frame: &RawCasWireFrame| left.iter().any(|key| key.ends_with(&frame.id.to_hex()));
    assert!(!strays(0..150).iter().any(is_left), "what nothing needs is still there");
    assert!(strays(150..153).iter().all(is_left), "something new was removed");
    assert!(left.len() <= needed + pieces + 3, "{} of {needed} and {pieces}", left.len());
    let again = server.restored(&rules, None).await?;
    check(&again, &ana, &[("a.txt", true)], 0).await?;
    again.stop().await;
    server.stop().await;
    Ok(())
}

struct StopsBeforeTheEnd(Arc<dyn Vault>);

impl Vault for StopsBeforeTheEnd {
    fn missing(&self, ids: Vec<ObjectId>) -> Result<Vec<ObjectId>, StorageError> {
        self.0.missing(ids)
    }

    fn keep(&self, frames: &[RawCasWireFrame]) -> Result<(), StorageError> {
        self.0.keep(frames)
    }

    fn fetch(
        &self,
        ids: &[ObjectId],
        each: &mut dyn FnMut(&[RawCasWireFrame]) -> Result<(), StorageError>,
    ) -> Result<(), StorageError> {
        self.0.fetch(ids, each)
    }

    fn notes(&self) -> Result<Vec<String>, StorageError> {
        self.0.notes()
    }

    fn read_point(&self, name: &str) -> Result<Vec<u8>, StorageError> {
        self.0.read_point(name)
    }

    fn write_point(&self, name: &str, bytes: Vec<u8>) -> Result<(), StorageError> {
        if name.starts_with(char::is_numeric) {
            return Err(StorageError::StoreUnavailable("the power went out".to_string()));
        }
        self.0.write_point(name, bytes)
    }

    fn drop_point(&self, name: &str) -> Result<(), StorageError> {
        self.0.drop_point(name)
    }

    fn drop_all_but(
        &self,
        wanted: &HashSet<ObjectId>,
        still_ours: &mut dyn FnMut() -> Result<(), StorageError>,
    ) -> Result<usize, StorageError> {
        self.0.drop_all_but(wanted, still_ours)
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_backup_that_stopped_midway_leaves_no_gap_in_the_next() -> Any<()> {
    let dir = tempfile::tempdir()?;
    let rules = backups_to(Some(dir.path()), None);
    let server = Server::start().await?;
    let ana = server.person("ana").await?;
    ana.ask("repo.create", json!({ "org": "ana", "name": "app" })).await?;
    server.back_up(&rules).await?;
    tokio::time::sleep(Duration::from_millis(1100)).await;
    let one = Bench::default().change("ana", &ana.key, None, &[("a.txt", Some(b"one\n"))], "One")?;
    ana.land("ana", "app", one).await?;
    let cas = Arc::clone(server.node.app.service.cas());
    let (_, parts) = cas.encode_blob(b"one\n");
    let frames = parts.iter().map(|(kind, bytes)| pack_frame(*kind, bytes));
    let frames: Vec<RawCasWireFrame> = frames.collect::<Result<_, _>>()?;
    cas.collect(&frames.iter().map(|frame| frame.id).collect(), Duration::ZERO)?;

    let root = Arc::new(root_key(&server.node.app.config, false)?);
    let service = Arc::clone(&server.node.app.service);
    let (own, again) = (rules.clone(), Arc::clone(&root));
    let vault = StopsBeforeTheEnd(open_vault(&rules).await?);
    let work = move || {
        let stopped = back_up_once(&service, &vault, &again, &own);
        (stopped, vault)
    };
    let (stopped, vault) = tokio::task::spawn_blocking(work).await?;
    assert!(stopped.is_err());
    assert_eq!(vault.points()?.len(), 1, "a backup that stopped is not listed");
    drop(vault);
    cas.put_raw_wire_batch_verified(&frames)?;
    server.back_up(&rules).await?;
    let restored = server.restored(&rules, None).await?;
    check(&restored, &ana, &[("a.txt", true)], 0).await?;
    restored.stop().await;
    let vault = open_vault(&rules).await?;
    assert_eq!((vault.points()?.len(), vault.notes()?.len()), (2, 2), "nothing is left unfinished");
    server.stop().await;
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn what_one_backup_could_not_read_the_next_one_saves() -> Any<()> {
    let dir = tempfile::tempdir()?;
    let rules = backups_to(Some(dir.path()), None);
    let server = Server::start().await?;
    let ana = server.person("ana").await?;
    ana.ask("repo.create", json!({ "org": "ana", "name": "app" })).await?;
    let files: [(&str, Option<&[u8]>); 2] = [("a.txt", Some(b"one\n")), ("b.txt", Some(b"two\n"))];
    let one = Bench::default().change("ana", &ana.key, None, &files, "One")?;
    ana.land("ana", "app", one).await?;

    let cas = Arc::clone(server.node.app.service.cas());
    let (_, parts) = cas.encode_blob(b"one\n");
    let chunk = parts
        .iter()
        .find(|(kind, _)| *kind == ObjectKind::Chunk)
        .map(|(kind, bytes)| pack_frame(*kind, bytes))
        .ok_or("no chunk")??;
    cas.collect(&HashSet::from([chunk.id]), Duration::ZERO)?;
    let root = Arc::new(root_key(&server.node.app.config, false)?);
    let service = Arc::clone(&server.node.app.service);
    let back_up = || {
        let (service, root, rules) = (Arc::clone(&service), Arc::clone(&root), rules.clone());
        async move {
            tokio::time::sleep(Duration::from_millis(1100)).await;
            let vault = open_vault(&rules).await?;
            let work = move || back_up_once(&service, vault.as_ref(), &root, &rules);
            Any::Ok(tokio::task::spawn_blocking(work).await??.1)
        }
    };
    for _ in 0..2 {
        assert_eq!(back_up().await?.missing, BTreeSet::from([chunk.id]));
    }
    let again = server.restored(&rules, None).await?;
    check(&again, &ana, &[("a.txt", false), ("b.txt", true)], 0).await?;
    again.stop().await;
    cas.put_raw_wire_batch_verified(std::slice::from_ref(&chunk))?;
    let saved = back_up().await?;
    assert_eq!((saved.missing.len(), saved.new_objects), (0, 1));
    let again = server.restored(&rules, None).await?;
    check(&again, &ana, &[("a.txt", true), ("b.txt", true)], 0).await?;
    again.stop().await;
    server.stop().await;
    Ok(())
}
