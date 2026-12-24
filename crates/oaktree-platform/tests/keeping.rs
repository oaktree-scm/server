mod support;

use oaktree_auth::{OrgName, RepoName};
use oaktree_platform::maintenance::{CHORES, Pace};
use oaktree_platform::ErrorKind;
use serde_json::{Value, json};
use std::io::Cursor;
use support::{Any, Person, TestResult, World, kind_of};

const APP: RepoName<'static> = RepoName {
    org: "acme",
    repo: "app",
};

fn at(extra: Value) -> Value {
    let mut all = json!({ "org": "acme", "repo": "app" });
    if let (Value::Object(all), Value::Object(extra)) = (&mut all, extra) {
        all.extend(extra);
    }
    all
}

fn landed(world: &World, who: &Person, parent: Option<&Value>, text: &str) -> Any<Value> {
    let parent = parent.and_then(Value::as_str).map(str::parse).transpose()?;
    let change = world.change(who, "acme", "app", parent, &[("a.txt", Some(text))])?;
    world.call(who, "change.land", at(json!({ "branch": "main", "changes": [change] })))?;
    Ok(json!(change))
}

fn started(name: &str) -> Any<(World, Person)> {
    let world = World::new()?;
    let ana = world.person(name)?;
    world.call(&ana, "org.create", json!({ "slug": "acme" }))?;
    Ok((world, ana))
}

fn read_file(world: &World, who: &Person, repo: &str) -> Any<Value> {
    let input = json!({ "org": "acme", "repo": repo, "revision": "main", "path": "a.txt" });
    Ok(world.call(who, "file.read", input)?)
}

fn run_everything(world: &World) -> TestResult {
    for pace in Pace::ALL {
        for chore in CHORES.iter().filter(|chore| chore.pace == pace) {
            (chore.work)(&world.service, world.now()).map_err(|e| format!("{}: {e}", chore.name))?;
        }
    }
    Ok(())
}

#[test]
fn a_repository_moves_whole_between_servers() -> TestResult {
    let (old, ana) = started("ana")?;
    old.call(&ana, "repo.create", json!({ "org": "acme", "name": "app" }))?;
    let first = landed(&old, &ana, None, "one\n")?;
    landed(&old, &ana, Some(&first), "two\n")?;
    old.call(&ana, "issue.create", at(json!({ "title": "Remember this" })))?;
    let secret = at(json!({ "name": "TOKEN", "value": "do-not-copy-me" }));
    old.call(&ana, "secret.set", secret)?;
    let mut archive = Vec::new();
    let counts = old.service.export_repo(&ana.caller, APP, &mut archive, old.now())?;
    assert!(counts.objects > 3 && counts.records > 3 && counts.entries > 2, "{counts:?}");

    let (new, bo) = started("bo")?;
    let import = |who: &Person, bytes: &[u8], name: Option<&str>| {
        let mut source = Cursor::new(bytes);
        let org = OrgName("acme");
        new.service.import_repo(&who.caller, org, name, &mut source, new.now())
    };
    assert_eq!(kind_of(import(&bo, &archive, None)), Some(ErrorKind::Forbidden));
    let info = old.call_public("server.info", Default::default())?;
    let trust = json!({ "name": "old", "public_key": info["signing_keys"][0] });
    assert!(new.call(&bo, "server.trust", trust.clone()).is_err());
    let root = new.admin("olga")?;
    new.call(&root, "server.trust", trust)?;

    for position in [10, archive.len() / 3, archive.len() / 2, archive.len() - 20] {
        let mut changed = archive.clone();
        changed[position] ^= 1;
        assert!(import(&bo, &changed, None).is_err(), "byte {position}");
    }
    assert!(import(&bo, &archive[..archive.len() / 2], None).is_err());
    assert!(import(&root, &archive, None).is_err());

    let moved = import(&bo, &archive, Some("app2"))?;
    assert_eq!(moved.name, "app2");
    assert_eq!(read_file(&new, &bo, "app2")?["text"], "two\n");
    let place = json!({ "org": "acme", "repo": "app2", "revision": "main" });
    let log = new.call(&bo, "change.log", place)?;
    assert!(log.to_string().contains(first.as_str().unwrap_or_default()));
    let issues = new.call(&bo, "issue.list", json!({ "org": "acme", "repo": "app2" }))?;
    assert_eq!(issues["items"][0]["title"], "Remember this");
    let secrets = new.call(&bo, "secret.list", json!({ "org": "acme", "repo": "app2" }))?;
    assert_eq!(secrets["items"].as_array().map(Vec::len), Some(0));
    assert_eq!(kind_of(import(&bo, &archive, Some("app3"))), Some(ErrorKind::Conflict));
    Ok(())
}

#[test]
fn a_fork_is_exported_with_everything_it_shares() -> TestResult {
    let (world, ana) = started("ana")?;
    world.call(&ana, "repo.create", json!({ "org": "acme", "name": "app" }))?;
    landed(&world, &ana, None, "shared\n")?;
    let fork = json!({ "org": "acme", "from_org": "acme", "from_repo": "app", "name": "mine" });
    world.call(&ana, "repo.fork", fork)?;
    let mut archive = Vec::new();
    let mine = RepoName {
        org: "acme",
        repo: "mine",
    };
    world.service.export_repo(&ana.caller, mine, &mut archive, world.now())?;

    let mut person = ana;
    for name in ["mine", "app"] {
        world.call(&person, "repo.delete", json!({ "org": "acme", "repo": name }))?;
    }
    world.advance(31 * 86_400);
    run_everything(&world)?;
    run_everything(&world)?;
    world.renew(&mut person)?;
    let deleted = json!({ "org": "acme", "deleted": true });
    let left = world.call(&person, "repo.list", deleted)?;
    assert_eq!(left["items"].as_array().map(Vec::len), Some(0));

    let mut source = Cursor::new(&archive);
    let org = OrgName("acme");
    world.service.import_repo(&person.caller, org, None, &mut source, world.now())?;
    assert_eq!(read_file(&world, &person, "mine")?["text"], "shared\n");
    Ok(())
}

#[test]
fn administrators_can_audit_rotate_and_recover() -> TestResult {
    let (world, ana) = started("ana")?;
    let root = world.admin("olga")?;
    let bo = world.person("bo")?;
    world.call(&ana, "repo.create", json!({ "org": "acme", "name": "app" }))?;
    run_everything(&world)?;
    let log = world.call(&ana, "audit.org", json!({ "org": "acme" }))?;
    assert!(log.to_string().contains("repo.create"), "{log}");
    let checked = world.call(&ana, "audit.verify_org", json!({ "org": "acme" }))?;
    assert_eq!(checked["unsealed_entries"], 0);
    let checked = world.call(&ana, "audit.verify_repo", at(json!({})))?;
    assert_eq!(checked["unsealed_entries"], 0);
    let checked = world.call(&root, "audit.verify_platform", json!({}))?;
    assert_eq!(checked["unsealed_entries"], 0);
    assert!(world.call(&ana, "audit.verify_platform", json!({})).is_err());
    assert!(world.call(&bo, "audit.org", json!({ "org": "acme" })).is_err());
    assert!(world.call(&ana, "audit.platform", json!({})).is_err());

    let recover = |account: &str, reason: &str| {
        json!({ "org": "acme", "account": account, "reason": reason })
    };
    let reason = "The only owner left the company";
    assert!(world.call(&ana, "org.recover", recover("bo", reason)).is_err());
    assert!(world.call(&root, "org.recover", recover("olga", reason)).is_err());
    assert!(world.call(&root, "org.recover", recover("bo", "because")).is_err());
    assert!(world.call(&root, "repo.get", at(json!({}))).is_err());
    world.call(&root, "org.recover", recover("bo", reason))?;
    let log = world.call(&bo, "audit.org", json!({ "org": "acme" }))?;
    assert!(log.to_string().contains(reason));

    assert!(world.call(&bo, "keys.rotate", json!({})).is_err());
    assert_eq!(world.call(&root, "keys.rotate", json!({}))?, 2);
    assert!(world.service.refresh_keys()?);
    world.caller(&bo.token)?;
    world.call(&root, "keys.rotate", json!({ "distrust_older": true }))?;
    assert!(world.service.refresh_keys()?);
    assert!(world.caller(&bo.token).is_err());
    let sets = world.service.keys().sets();
    assert_eq!(sets.iter().filter(|set| set.distrusted).count(), 2);
    Ok(())
}

#[test]
fn every_chore_runs_on_an_empty_server() -> TestResult {
    let world = World::new()?;
    assert!(CHORES.len() > 10);
    run_everything(&world)
}

#[test]
fn an_experiment_ranks_attempts_and_lands_the_winner() -> TestResult {
    let (mut world, ana) = started("ana")?;
    world.call(&ana, "repo.create", json!({ "org": "acme", "name": "app" }))?;
    let base = landed(&world, &ana, None, "slow\n")?;
    let start = at(json!({
        "title": "Make it fast", "branch": "main",
        "goals": [
            { "name": "ms", "better": "lower", "limit": 90.0 },
            { "name": "size", "better": "lower" },
        ],
        "budget": { "attempts": 5 },
    }));
    let number = world.call(&ana, "experiment.start", start)?["number"].clone();
    let parent = base.as_str().unwrap_or_default().parse()?;
    let mut attempts = vec![json!({ "idea": "use a table", "failure": "Out of memory" })];
    for (text, ms, size) in [("a\n", 80.0, 9.0), ("b\n", 50.0, 5.0), ("c\n", 95.0, 1.0)] {
        let files = [("a.txt", Some(text))];
        let change = world.change(&ana, "acme", "app", Some(parent), &files)?;
        attempts.push(json!({
            "idea": format!("try {text}").trim(), "changes": [change],
            "measured": { "ms": ms, "size": size },
        }));
    }
    let submit = at(json!({ "number": number, "attempts": attempts }));
    let state = world.call(&ana, "experiment.submit", submit)?;
    assert_eq!(state["experiment"]["leaders"].as_array().map(Vec::len), Some(1));
    assert_eq!(state["experiment"]["leaders"][0]["attempt"], 3);
    assert_eq!(state["dead_ends"][0]["failure"], "Out of memory");
    world.restart()?;
    let again = at(json!({
        "number": number, "attempts": [{ "idea": "bigger table", "failure": "out of memory" }],
    }));
    let state = world.call(&ana, "experiment.submit", again.clone())?;
    assert_eq!(state["dead_ends"][0]["times"], 2);
    assert_eq!(state["experiment"]["state"], "stopped");
    assert!(world.call(&ana, "experiment.submit", again).is_err());
    let slow = at(json!({ "number": number, "attempt": 4 }));
    assert!(world.call(&ana, "experiment.land", slow).is_err());
    world.call(&ana, "experiment.land", at(json!({ "number": number })))?;
    assert_eq!(read_file(&world, &ana, "app")?["text"], "b\n");
    Ok(())
}

#[test]
fn only_what_nothing_refers_to_is_removed() -> TestResult {
    let (world, mut ana) = started("ana")?;
    for name in ["app", "gone"] {
        world.call(&ana, "repo.create", json!({ "org": "acme", "name": name }))?;
    }
    let first = landed(&world, &ana, None, "one\n")?;
    landed(&world, &ana, Some(&first), "two\n")?;
    let change = world.change(&ana, "acme", "gone", None, &[("only/here.txt", Some("here\n"))])?;
    let input = json!({ "org": "acme", "repo": "gone", "branch": "main", "changes": [change] });
    world.call(&ana, "change.land", input)?;
    let history = |who: &Person, repo: &str, path: &str| {
        let place = json!({ "org": "acme", "repo": repo, "revision": "main", "path": path });
        world.call(who, "change.log", place.clone())?;
        world.call(who, "file.blame", place)
    };
    history(&ana, "app", "a.txt")?;
    history(&ana, "gone", "only/here.txt")?;
    let stray = world.service.cas().put_blob_bytes(b"nobody refers to this")?;
    let held = world.service.cas().ids().len();
    let nothing = std::time::Duration::ZERO;
    let removed = world.service.remove_unused_objects(nothing)?.removed;
    assert!(!world.service.cas().contains(&stray));
    assert_eq!(world.service.cas().ids().len(), held - removed);
    assert_eq!(removed, 2, "a file and its one chunk");
    history(&ana, "app", "a.txt")?;
    history(&ana, "gone", "only/here.txt")?;

    world.call(&ana, "repo.delete", json!({ "org": "acme", "repo": "gone" }))?;
    world.advance(31 * 86_400);
    run_everything(&world)?;
    let removed = world.service.remove_unused_objects(nothing)?.removed;
    assert!(removed > 5, "{removed}");
    assert!(!world.service.cas().contains(&change));
    world.renew(&mut ana)?;
    history(&ana, "app", "a.txt")?;
    assert_eq!(read_file(&world, &ana, "app")?["text"], "two\n");
    assert_eq!(world.service.remove_unused_objects(nothing)?.removed, 0);
    Ok(())
}
