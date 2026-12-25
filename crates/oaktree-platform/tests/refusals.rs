mod support;

use oaktree_core::{FileMode, FileMutation, RepoPath};
use oaktree_crypto::ObjectId;
use oaktree_platform::ErrorKind;
use oaktree_platform::operation::Options;
use oaktree_storage::ObjectKind;
use serde_json::json;
use std::collections::BTreeMap;
use support::office::Office;
use support::{Any, TestResult, kind_of};

#[test]
fn a_secret_never_lands_and_a_token_that_was_shown_stops_working() -> TestResult {
    let office = Office::open("maintainer")?;
    let line = "MIIEvQIBADANBgkqhkiG9w0BAQEFAASC".repeat(2);
    let key = format!("-----{} PRIVATE KEY-----\n{line}\n", "BEGIN");
    let leaks = office.change(office.base, &[("src/key.pem", Some(&key))])?;
    let refused = office.land(&office.ana, leaks);
    let told = format!("{refused:?}");
    assert!(told.contains("line 1 of src/key.pem holds a private key"), "{told}");
    assert_eq!(kind_of(refused), Some(ErrorKind::Forbidden));
    let removed = office.change(leaks, &[("src/key.pem", None)])?;
    let both = json!({ "org": "acme", "repo": "app", "branch": "main", "changes": [leaks, removed] });
    let refused = office.world.call(&office.ana, "change.land", both);
    assert_eq!(kind_of(refused), Some(ErrorKind::Forbidden), "it would stay in the history");
    let edit = json!([{ "do": "write", "path": "src/key.pem", "content": key }]);
    let refused = office.ask("change.commit", json!({ "message": "key", "edits": edit, "land": true }));
    assert_eq!(kind_of(refused), Some(ErrorKind::Forbidden));

    office.ask("repo.set_policy", json!({ "policy": { "example_secrets": ["tests/data"] } }))?;
    let example = office.change(office.base, &[("tests/data/key.pem", Some(&key))])?;
    office.land(&office.ana, example)?;
    let two = [("tests/data/more.pem", Some(key.as_str())), ("zeal/key.pem", Some(key.as_str()))];
    let hidden = office.change(example, &two)?;
    assert_eq!(kind_of(office.land(&office.ana, hidden)), Some(ErrorKind::Forbidden));

    let token = &office.ben.token;
    let shown = office.change(example, &[("tests/data/run.sh", Some(&format!("T={token}\n")))])?;
    let tried = json!({ "org": "acme", "repo": "app", "branch": "main", "changes": [shown] });
    let trial = Options { dry_run: true, ..Options::default() };
    let refused = office.world.call_with(&office.ana.caller, "change.land", tried, &trial);
    assert_eq!(kind_of(refused), Some(ErrorKind::Forbidden));
    office.world.call(&office.ben, "account.show", json!({}))?;
    assert_eq!(kind_of(office.land(&office.ana, shown)), Some(ErrorKind::Forbidden));
    let ended = office.world.call(&office.ben, "account.show", json!({}));
    assert_eq!(kind_of(ended), Some(ErrorKind::Unauthenticated));
    office.world.call(&office.ana, "account.show", json!({}))?;
    Ok(())
}

#[test]
fn what_is_uploaded_must_be_what_it_says() -> TestResult {
    let office = Office::open("write")?;
    let world = &office.world;
    let who = &office.ana;
    let (blob_id, parts) = world.service.cas().encode_blob(b"twelve bytes");
    world.upload(who, "acme", "app", parts)?;
    let try_landing = |size: u64, deeper: u64, base: ObjectId| -> Any<_> {
        let mut change = world.service.cas().get_changeset(&office.base)?;
        change.parents = [base].into_iter().collect();
        change.depth = world.service.engine().depth_above(&change.parents)? + deeper;
        let file = FileMutation::Upsert { blob_id, mode: FileMode::Regular, size };
        change.mutations = BTreeMap::from([(RepoPath::new("b.txt")?, file)]);
        change.sign(&who.key);
        let id = change.changeset_id();
        world.upload(who, "acme", "app", vec![(ObjectKind::Changeset, change.encode_canonical())])?;
        Ok(office.land(who, id))
    };
    for (size, deeper, why) in [(11, 0, "is 12 bytes, not 11"), (12, 1, "changes deep")] {
        let refused = try_landing(size, deeper, office.base)?;
        assert!(format!("{refused:?}").contains(why), "{refused:?}");
        assert_eq!(kind_of(refused), Some(ErrorKind::Invalid));
    }
    assert_eq!(try_landing(12, 0, office.base)??["status"], "landed");

    let tree = world.service.engine().derive_tree_manifest(&office.base)?;
    let raw = world.service.cas().get(&tree)?;
    let forged = world.upload(who, "acme", "app", vec![(ObjectKind::TreeNode, raw.data)]);
    assert_eq!(kind_of(forged), Some(ErrorKind::Invalid), "only the server makes trees");
    Ok(())
}

#[test]
fn a_private_repository_is_only_copied_away_by_an_administrator() -> TestResult {
    let office = Office::open("write")?;
    let copy = |org: &str| json!({ "org": org, "from_org": "acme", "from_repo": "app" });
    let refused = office.world.call(&office.ben, "repo.fork", copy("ben"));
    assert_eq!(kind_of(refused), Some(ErrorKind::Forbidden));
    let found = office.world.call(&office.ben, "repo.get", json!({ "org": "ben", "repo": "app" }));
    assert_eq!(kind_of(found), Some(ErrorKind::NotFound));
    office.world.call(&office.ana, "repo.fork", copy("ana"))?;
    let read = json!({ "org": "ana", "repo": "app", "revision": "main", "path": "a.txt" });
    assert_eq!(office.world.call(&office.ana, "file.read", read)?["text"], "one\n");
    Ok(())
}

#[test]
fn only_a_person_can_vouch_for_a_change() -> TestResult {
    let office = Office::open("write")?;
    let world = &office.world;
    let project = "[pipelines.test.jobs.unit]\nrun = ['make test']\n";
    let tip = office.change(office.base, &[("oak.toml", Some(project))])?;
    office.land(&office.ana, tip)?;
    let made = world.call(&office.ana, "token.create", json!({ "agent": { "name": "helper" } }))?;
    let agent = world.caller(made["token"].as_str().unwrap_or_default())?;
    let start = |trust: bool| json!({ "org": "acme", "repo": "app", "trust": trust });
    world.call_as(&agent, "run.start", start(false))?;
    let refused = world.call_as(&agent, "run.start", start(true));
    assert_eq!(kind_of(refused), Some(ErrorKind::Forbidden));
    world.call(&office.ana, "run.start", start(true))?;
    Ok(())
}

#[test]
fn a_release_keeps_its_name_and_its_change() -> TestResult {
    let office = Office::open("write")?;
    let create = |tag: &str, more: serde_json::Value| {
        let mut input = json!({ "tag": tag });
        if let (Some(input), Some(more)) = (input.as_object_mut(), more.as_object()) {
            input.extend(more.clone());
        }
        office.ask("release.create", input)
    };
    for name in ["-v1", "v 1", "a/latest", "a//b", "../up", "v1\n", "naïve"] {
        assert_eq!(kind_of(create(name, json!({}))), Some(ErrorKind::Invalid), "{name:?}");
    }
    let next = office.change(office.base, &[("b.txt", Some("two\n"))])?;
    office.land(&office.ana, next)?;
    office.ask("ref.set", json!({ "name": "tags/v1", "target": office.base }))?;
    let elsewhere = create("v1", json!({ "revision": "main" }));
    assert_eq!(kind_of(elsewhere), Some(ErrorKind::Conflict));
    assert_eq!(create("v1", json!({}))?["change"], json!(office.base), "the tag names the change");

    create("v2", json!({}))?;
    office.ask("ref.set", json!({ "name": "tags/v2", "target": office.base }))?;
    let moved = office.ask("release.publish", json!({ "tag": "v2" }));
    assert_eq!(kind_of(moved), Some(ErrorKind::Conflict));
    office.ask("release.publish", json!({ "tag": "v1" }))?;
    for replacement in ["v1", "v2"] {
        let yank = json!({ "tag": "v1", "reason": "broken", "replacement": replacement });
        let refused = office.ask("release.yank", yank);
        assert_eq!(kind_of(refused), Some(ErrorKind::Conflict), "{replacement} can't replace it");
    }
    office.ask("release.yank", json!({ "tag": "v1", "reason": "broken" }))?;
    let twice = office.ask("release.yank", json!({ "tag": "v1", "reason": "broken" }));
    assert_eq!(kind_of(twice), Some(ErrorKind::Conflict));
    Ok(())
}

#[test]
fn rules_that_would_shut_everyone_out_or_mean_nothing_are_refused() -> TestResult {
    let office = Office::open("write")?;
    let before = office.ask("repo.get", json!({}))?;
    let approvals = json!([{ "path": "src", "needed": 0, "approvers": ["ana"] }]);
    for policy in [json!({ "path_approvals": approvals }), json!({ "queue_batch": 0 })] {
        let refused = office.ask("repo.set_policy", json!({ "policy": policy }));
        assert_eq!(kind_of(refused), Some(ErrorKind::Invalid));
    }
    let nobody = office.ask("repo.set_path_rules", json!({ "rules": [{ "path": "src", "readers": [] }] }));
    assert_eq!(kind_of(nobody), Some(ErrorKind::Invalid));
    assert_eq!(office.ask("repo.get", json!({}))?, before);
    Ok(())
}
