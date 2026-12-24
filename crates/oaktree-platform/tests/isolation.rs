use std::collections::HashSet;
mod support;

use oaktree_auth::{ReadRepo, RepoName};
use oaktree_core::RepoPath;
use oaktree_platform::ErrorKind;
use oaktree_platform::objects::{Item, Wanted};
use oaktree_storage::{ObjectKind, RawCasWireFrame};
use serde_json::json;
use support::{Person, TestResult, World, kind_of};

fn can_fetch(
    world: &World,
    who: &Person,
    org: &str,
    repo: &str,
    id: oaktree_crypto::ObjectId,
    at: Option<(oaktree_crypto::ObjectId, &str)>,
) -> Result<bool, Box<dyn std::error::Error>> {
    let mut tx = world.service.catalog().begin()?;
    let permit = world.service.auth().authorize::<ReadRepo, _>(
        &mut tx,
        &who.caller,
        RepoName { org, repo },
        world.now(),
    )?;
    let item = Item {
        id,
        path: at.map(|(_, path)| RepoPath::new(path)).transpose()?,
    };
    let change = at.map(|(change, _)| change);
    let fetch = |held: &HashSet<oaktree_crypto::ObjectId>, tx: &mut oaktree_storage::Transaction| {
        let wanted = Wanted {
            changeset: change.as_ref(),
            items: std::slice::from_ref(&item),
            with_contents: false,
            held,
            byte_limit: u64::MAX,
        };
        world.service.fetch_objects(tx, &permit, &wanted)
    };
    let sent = fetch(&HashSet::new(), &mut tx)?.frames.len() == 1;
    let confirmed = fetch(&HashSet::from([id]), &mut tx)?.held.len() == 1;
    assert_eq!(sent, confirmed);
    Ok(sent)
}

#[test]
fn knowing_an_objects_id_does_not_reveal_it_from_another_repository() -> TestResult {
    let world = World::new()?;
    let ana = world.person("ana")?;
    let eve = world.person("eve")?;
    world.call(&ana, "repo.create", json!({ "org": "ana", "name": "private" }))?;
    world.call(&eve, "repo.create", json!({ "org": "eve", "name": "own" }))?;
    let secret = "the launch date is tuesday\n";
    let change = world.change(&ana, "ana", "private", None, &[("plan", Some(secret))])?;
    let land = json!({ "org": "ana", "repo": "private", "branch": "main", "changes": [change] });
    world.call(&ana, "change.land", land)?;
    let (blob, _) = world.service.cas().encode_blob(secret.as_bytes());
    assert!(can_fetch(&world, &ana, "ana", "private", blob, None)?);
    assert!(!can_fetch(&world, &eve, "eve", "own", blob, None)?);
    let hidden = world.call(&eve, "repo.get", json!({ "org": "ana", "repo": "private" }));
    let absent = world.call(&eve, "repo.get", json!({ "org": "ana", "repo": "nothing" }));
    let shown = |result: Result<_, oaktree_platform::PlatformError>, name: &str| {
        result.err().map(|e| (e.kind(), e.to_string().replace(name, "it")))
    };
    assert_eq!(shown(hidden, "private"), shown(absent, "nothing"));
    let peek = json!({ "org": "eve", "repo": "own", "revision": change.to_hex() });
    assert_eq!(kind_of(world.call(&eve, "change.get", peek)), Some(ErrorKind::NotFound));

    let forged = RawCasWireFrame {
        id: blob,
        kind: ObjectKind::BlobDescriptor,
        raw_len: world.service.cas().get_raw_wire_frame(&blob)?.raw_len,
        compressed: false,
        payload: vec![0; world.service.cas().get_raw_wire_frame(&blob)?.raw_len as usize],
    };
    let now = world.now();
    let mut tx = world.service.catalog().begin()?;
    let name = RepoName { org: "eve", repo: "own" };
    let permit = world
        .service
        .auth()
        .authorize::<oaktree_auth::WriteRepo, _>(&mut tx, &eve.caller, name, now)?;
    assert!(world.service.store_upload(&permit, &[forged], now).is_err());
    assert!(!can_fetch(&world, &eve, "eve", "own", blob, None)?);
    Ok(())
}

#[test]
fn restricted_paths_stay_hidden_everywhere() -> TestResult {
    let world = World::new()?;
    let ana = world.person("ana")?;
    let bob = world.person("bob")?;
    world.call(&ana, "repo.create", json!({ "org": "ana", "name": "app" }))?;
    let set = json!({ "org": "ana", "repo": "app", "account": "bob", "role": "write" });
    world.call(&ana, "collaborator.set", set)?;
    let rules = json!({
        "org": "ana", "repo": "app",
        "rules": [{ "path": "keys", "readers": ["ana"], "writers": ["ana"] }],
    });
    world.call(&ana, "repo.set_path_rules", rules)?;
    let hidden = "needle hidden\n";
    let files = [("keys/k", Some(hidden)), ("src/a", Some("needle open\n"))];
    let change = world.change(&ana, "ana", "app", None, &files)?;
    let land = json!({ "org": "ana", "repo": "app", "branch": "main", "changes": [change] });
    let landed = world.call(&ana, "change.land", land)?;
    let tip: oaktree_crypto::ObjectId =
        serde_json::from_value(landed["receipt"]["landed_changeset_id"].clone())?;
    let cas = world.service.cas();
    let (hidden_blob, _) = cas.encode_blob(hidden.as_bytes());
    let (open_blob, _) = cas.encode_blob(b"needle open\n");

    let at = |path: &'static str| Some((tip, path));
    assert!(can_fetch(&world, &ana, "ana", "app", hidden_blob, None)?);
    assert!(!can_fetch(&world, &bob, "ana", "app", hidden_blob, None)?);
    assert!(!can_fetch(&world, &bob, "ana", "app", hidden_blob, at("keys/k"))?);
    assert!(!can_fetch(&world, &bob, "ana", "app", hidden_blob, at("src/a"))?);
    assert!(can_fetch(&world, &bob, "ana", "app", open_blob, at("src/a"))?);

    let base = json!({ "org": "ana", "repo": "app", "revision": "main" });
    let tree = world.call(&bob, "tree.list", base.clone())?;
    assert_eq!(tree.as_array().map(Vec::len), Some(1));
    let shown = world.call(&bob, "change.get", base)?;
    assert!(!shown.to_string().contains("keys/k"));
    let read = json!({ "org": "ana", "repo": "app", "revision": "main", "path": "keys/k" });
    assert_eq!(kind_of(world.call(&bob, "file.read", read.clone())), Some(ErrorKind::NotFound));
    assert_eq!(kind_of(world.call(&bob, "file.blame", read)), Some(ErrorKind::NotFound));
    let search = json!({ "org": "ana", "repo": "app", "query": "needle" });
    assert_eq!(world.call(&bob, "code.search", search.clone())?.as_array().map(Vec::len), Some(1));
    assert_eq!(world.call(&ana, "code.search", search)?.as_array().map(Vec::len), Some(2));
    let diff = json!({ "org": "ana", "repo": "app", "to": "main" });
    assert!(!world.call(&bob, "change.diff", diff)?.to_string().contains("hidden"));

    let steal = world.change(&bob, "ana", "app", Some(tip), &[("keys/k2", Some("x\n"))])?;
    let land = json!({ "org": "ana", "repo": "app", "branch": "main", "changes": [steal] });
    assert_eq!(kind_of(world.call(&bob, "change.land", land)), Some(ErrorKind::Forbidden));
    let fork = json!({ "org": "bob", "from_org": "ana", "from_repo": "app" });
    assert_eq!(kind_of(world.call(&bob, "repo.fork", fork)), Some(ErrorKind::Forbidden));
    Ok(())
}

#[test]
fn a_fork_sees_its_past_but_not_the_originals_future() -> TestResult {
    let world = World::new()?;
    let ana = world.person("ana")?;
    let bob = world.person("bob")?;
    let public = json!({ "org": "ana", "name": "lib", "visibility": "public" });
    world.call(&ana, "repo.create", public)?;
    let one = world.change(&ana, "ana", "lib", None, &[("a", Some("one\n"))])?;
    let land = |id| json!({ "org": "ana", "repo": "lib", "branch": "main", "changes": [id] });
    let landed = world.call(&ana, "change.land", land(one))?;
    let tip = serde_json::from_value(landed["receipt"]["landed_changeset_id"].clone())?;
    world.call(&bob, "repo.fork", json!({ "org": "bob", "from_org": "ana", "from_repo": "lib" }))?;
    let read = json!({ "org": "bob", "repo": "lib", "revision": "main", "path": "a" });
    assert_eq!(world.call(&bob, "file.read", read)?["text"], "one\n");

    world.call(&ana, "repo.update", json!({ "org": "ana", "repo": "lib", "visibility": "private" }))?;
    let two = world.change(&ana, "ana", "lib", Some(tip), &[("a", Some("two\n"))])?;
    world.call(&ana, "change.land", land(two))?;
    let (new_blob, _) = world.service.cas().encode_blob(b"two\n");
    let (old_blob, _) = world.service.cas().encode_blob(b"one\n");
    assert!(can_fetch(&world, &bob, "bob", "lib", old_blob, None)?);
    assert!(!can_fetch(&world, &bob, "bob", "lib", new_blob, None)?);

    let more = world.change(&bob, "bob", "lib", Some(tip), &[("b", Some("mine\n"))])?;
    let land = json!({ "org": "bob", "repo": "lib", "branch": "main", "changes": [more] });
    assert_eq!(world.call(&bob, "change.land", land)?["status"], "landed");
    Ok(())
}

#[test]
fn agents_stay_inside_what_they_were_given() -> TestResult {
    let world = World::new()?;
    let ana = world.person("ana")?;
    world.call(&ana, "repo.create", json!({ "org": "ana", "name": "app" }))?;
    world.call(&ana, "repo.create", json!({ "org": "ana", "name": "other" }))?;
    let made = world.call(
        &ana,
        "token.create",
        json!({
            "agent": { "name": "helper" },
            "limits": { "org": "ana", "repo": "app", "permissions": ["repo.read", "issue.write"] },
        }),
    )?;
    let agent = world.caller(made["token"].as_str().unwrap_or_default())?;
    world.call_as(&agent, "repo.get", json!({ "org": "ana", "repo": "app" }))?;
    let other = world.call_as(&agent, "repo.get", json!({ "org": "ana", "repo": "other" }));
    assert_eq!(kind_of(other), Some(ErrorKind::NotFound));
    let listed = world.call_as(&agent, "repo.list", json!({ "org": "ana" }))?;
    assert_eq!(listed["items"].as_array().map(Vec::len), Some(1));
    for (name, input) in [
        ("repo.delete", json!({ "org": "ana", "repo": "app" })),
        ("account.sign_out", json!({})),
        ("account.list", json!({})),
    ] {
        assert_eq!(kind_of(world.call_as(&agent, name, input)), Some(ErrorKind::Forbidden));
    }
    let wider = json!({ "limits": { "permissions": ["repo.admin"] } });
    assert_eq!(kind_of(world.call_as(&agent, "token.create", wider)), Some(ErrorKind::Invalid));

    let id = made["token_id"].clone();
    world.call(&ana, "token.revoke", json!({ "token_id": id }))?;
    let after = world.call_as(&agent, "repo.get", json!({ "org": "ana", "repo": "app" }));
    assert_eq!(kind_of(after), Some(ErrorKind::Unauthenticated));
    Ok(())
}

#[test]
fn signed_out_people_can_only_read_public_repositories() -> TestResult {
    let world = World::new()?;
    let ana = world.person("ana")?;
    for (name, visibility) in [("open", "public"), ("inside", "internal"), ("shut", "private")] {
        let new = json!({ "org": "ana", "name": name, "visibility": visibility });
        world.call(&ana, "repo.create", new)?;
        let change = world.change(&ana, "ana", name, None, &[("a", Some("one\n"))])?;
        let land = json!({ "org": "ana", "repo": name, "branch": "main", "changes": [change] });
        world.call(&ana, "change.land", land)?;
    }
    let caller = world.service.auth().admit_anonymous("203.0.113.9", world.now())?;
    let ask = |name: &str, input| world.call_as(&caller, name, input);
    let read = |repo: &str| json!({ "org": "ana", "repo": repo, "revision": "main", "path": "a" });
    assert_eq!(ask("file.read", read("open"))?["text"], "one\n");
    for repo in ["inside", "shut", "absent"] {
        assert_eq!(kind_of(ask("file.read", read(repo))), Some(ErrorKind::NotFound));
    }
    let signed_out = Some(ErrorKind::Unauthenticated);
    let issue = json!({ "org": "ana", "repo": "open", "title": "hello" });
    assert_eq!(kind_of(ask("issue.create", issue)), signed_out);
    assert_eq!(kind_of(ask("account.show", json!({}))), signed_out);
    assert_eq!(kind_of(ask("org.list", json!({}))), signed_out);
    assert_eq!(kind_of(ask("org.get", json!({ "org": "ana" }))), signed_out);
    let token = json!({ "permissions": ["read_repo"], "ttl_seconds": 60 });
    assert!(ask("token.create", token).is_err());
    Ok(())
}
