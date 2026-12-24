mod support;

use oaktree_core::{Contribution, ContributorRole};
use oaktree_crypto::{HybridKeypair, ObjectId};
use oaktree_platform::ErrorKind;
use oaktree_storage::{DerivedSlot, ObjectKind};
use serde_json::{Value, json};
use support::{Any, Person, TestResult, World, kind_of};

const LONG: &str = "alpha line one\nbravo line two\ncharlie line three\ndelta line four\necho line five\n";

fn land(world: &World, who: &Person, change: ObjectId) -> Any<ObjectId> {
    let input = json!({ "org": "ana", "repo": "app", "branch": "main", "changes": [change] });
    let landed = world.call(who, "change.land", input)?;
    Ok(serde_json::from_value(landed["receipt"]["landed_changeset_id"].clone())?)
}

fn shared(world: &World) -> Any<(Person, Person)> {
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
    Ok((ana, bob))
}

fn texts(list: &Value, field: &str) -> Vec<String> {
    let mut found: Vec<String> = list
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|one| one[field].as_str().map(str::to_string))
        .collect();
    found.sort();
    found
}

#[test]
fn files_are_found_by_name_and_hidden_ones_are_not() -> TestResult {
    let world = World::new()?;
    let (ana, bob) = shared(&world)?;
    let files = [
        ("keys/Server.pem", Some("secret\n")),
        ("src/server.rs", Some("a\n")),
        ("src/deep/other.rs", Some("b\n")),
        ("docs/SERVER.md", Some("c\n")),
    ];
    land(&world, &ana, world.change(&ana, "ana", "app", None, &files)?)?;
    let find = |who: &Person, query: &str| -> Any<Vec<String>> {
        let input = json!({ "org": "ana", "repo": "app", "query": query });
        Ok(texts(&world.call(who, "file.find", input)?, "path"))
    };
    assert_eq!(find(&ana, "server")?, ["docs/SERVER.md", "keys/Server.pem", "src/server.rs"]);
    assert_eq!(find(&bob, "server")?, ["docs/SERVER.md", "src/server.rs"]);
    assert_eq!(find(&bob, "src/*.rs")?, ["src/server.rs"]);
    assert_eq!(find(&bob, "src/**/*.rs")?, ["src/deep/other.rs", "src/server.rs"]);
    assert_eq!(find(&bob, "keys/*")?, Vec::<String>::new());
    assert_eq!(find(&ana, "keys/*")?, ["keys/Server.pem"]);
    let broken = json!({ "org": "ana", "repo": "app", "query": "src/[" });
    assert_eq!(kind_of(world.call(&ana, "file.find", broken)), Some(ErrorKind::Invalid));
    Ok(())
}

#[test]
fn moves_and_copies_are_followed_only_where_the_reader_may_look() -> TestResult {
    let world = World::new()?;
    let (ana, bob) = shared(&world)?;
    let first = [("old.txt", Some(LONG)), ("keys/plan.txt", Some("one\ntwo\nthree\nfour secret\n"))];
    let first = land(&world, &ana, world.change(&ana, "ana", "app", None, &first)?)?;
    let second = [
        ("old.txt", None),
        ("new.txt", Some(LONG)),
        ("keys/plan.txt", Some("replaced\n")),
        ("open.txt", Some("one\ntwo\nthree\nfour secret\n")),
    ];
    let second = land(&world, &ana, world.change(&ana, "ana", "app", Some(first), &second)?)?;

    let log = |who: &Person, path: &str, follow: bool| -> Any<Vec<String>> {
        let input = json!({
            "org": "ana", "repo": "app", "revision": "main", "path": path, "follow": follow,
        });
        Ok(texts(&world.call(who, "change.log", input)?["items"], "id"))
    };
    let mut both = vec![first.to_hex(), second.to_hex()];
    both.sort();
    assert_eq!(log(&bob, "new.txt", false)?, [second.to_hex()]);
    assert_eq!(log(&bob, "new.txt", true)?, both);
    assert_eq!(log(&ana, "open.txt", true)?, both);
    assert_eq!(log(&bob, "open.txt", true)?, [second.to_hex()]);

    let source_of = |who: &Person, path: &str| -> Any<Value> {
        let input = json!({ "org": "ana", "repo": "app", "to": "main" });
        let shown = world.call(who, "change.diff", input)?;
        let files = shown.as_array().or_else(|| shown["files"].as_array()).ok_or("no files")?;
        let file = files.iter().find(|file| file["path"] == json!(path)).ok_or("not shown")?;
        Ok(file["copied"].clone())
    };
    let moved = source_of(&bob, "new.txt")?;
    assert_eq!((&moved["source"], &moved["moved"]), (&json!("old.txt"), &json!(true)));
    assert_eq!(source_of(&ana, "open.txt")?["source"], json!("keys/plan.txt"));
    assert_eq!(source_of(&bob, "open.txt")?, Value::Null);
    let input = json!({ "org": "ana", "repo": "app", "to": "main" });
    assert!(!world.call(&bob, "change.diff", input)?.to_string().contains("keys/"));
    Ok(())
}

#[test]
fn a_landing_is_made_ready_before_anyone_asks() -> TestResult {
    let world = World::new()?;
    let (ana, _) = shared(&world)?;
    let first = world.change(&ana, "ana", "app", None, &[("a.txt", Some(LONG))])?;
    let tip = land(&world, &ana, first)?;
    let tree = world.service.engine().derive_tree_manifest(&tip)?;
    let ready = || -> Any<bool> {
        let catalog = world.service.catalog();
        Ok(catalog.get_derived(DerivedSlot::PathIndex, &tree, "")?.is_some())
    };
    assert!(!ready()?);
    assert_eq!(world.service.get_landings_ready(world.now())?, 1);
    assert!(ready()?);
    assert_eq!(world.service.get_landings_ready(world.now())?, 0);
    Ok(())
}

#[test]
fn nobody_is_credited_without_having_signed() -> TestResult {
    let world = World::new()?;
    let (ana, bob) = shared(&world)?;
    let plain = world.change(&ana, "ana", "app", None, &[("a.txt", Some("a\n"))])?;
    let credited = |sponsor: &str, key: &HybridKeypair| -> Any<ObjectId> {
        let mut change = world.service.cas().get_changeset(&plain)?;
        let contribution = Contribution {
            contributor_id: "bob".to_string(),
            root_sponsor: sponsor.to_string(),
            role: ContributorRole::HumanAuthor,
            model_id: None,
            harness_id: None,
        };
        change.cosign(contribution, key)?;
        change.sign(&ana.key);
        let object = (ObjectKind::Changeset, change.encode_canonical());
        world.upload(&ana, "ana", "app", vec![object])?;
        Ok(change.changeset_id())
    };
    let me = world.call(&bob, "account.show", json!({}))?;
    let sponsor = format!("account:{}", me["account"]["id"].as_str().ok_or("no id")?);
    for (sponsor, key) in [(sponsor.as_str(), &ana.key), ("account:other", &bob.key)] {
        let input = json!({
            "org": "ana", "repo": "app", "branch": "main", "changes": [credited(sponsor, key)?],
        });
        assert_eq!(kind_of(world.call(&ana, "change.land", input)), Some(ErrorKind::Forbidden));
    }
    land(&world, &ana, credited(&sponsor, &bob.key)?)?;
    Ok(())
}
