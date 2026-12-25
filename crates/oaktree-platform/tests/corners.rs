mod support;

use oaktree_auth::{Caller, prove_installation};
use oaktree_crypto::HybridKeypair;
use oaktree_platform::refs::{all_refs, protected_tips};
use oaktree_platform::repos::Repo;
use oaktree_platform::{ErrorKind, PlatformError, Settings};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use support::office::{Office, at, names};
use support::runner::{hosted, runner};
use support::{Any, TestResult, World, kind_of};

fn paths(office: &Office, revision: &str) -> Any<Vec<String>> {
    let all = office.ask("tree.list", json!({ "revision": revision }))?;
    Ok(names(&all, "name").into_iter().map(str::to_string).collect())
}

#[test]
fn moving_and_copying_on_the_server_never_loses_a_file() -> TestResult {
    let office = Office::open("write")?;
    let commit = |edits: Value| {
        office.ask("change.commit", json!({ "message": "tidy", "edits": edits, "land": true }))
    };
    let write = |path: &str, text: &str| json!({ "do": "write", "path": path, "content": text });
    commit(json!([write("b.txt", "two\n"), write("c.txt", "three\n")]))?;
    let step = |how: &str, from: &str, to: &str| json!({ "do": how, "from": from, "to": to });
    for (how, from, to) in [("move", "a.txt", "a.txt"), ("copy", "a.txt", "a.txt"), ("move", "a.txt", "b.txt"), ("copy", "a.txt", "b.txt")] {
        assert_eq!(kind_of(commit(json!([step(how, from, to)]))), Some(ErrorKind::Conflict), "{how} {from} {to}");
    }
    assert_eq!(kind_of(commit(json!([step("move", "none", "new")]))), Some(ErrorKind::NotFound));
    let swap = [step("move", "a.txt", "t"), step("move", "b.txt", "a.txt"), step("move", "t", "b.txt")];
    commit(json!(swap))?;
    assert_eq!((office.read("main", "a.txt")?, office.read("main", "b.txt")?), (json!("two\n"), json!("one\n")));
    commit(json!([step("copy", "c.txt", "d.txt"), { "do": "delete", "path": "a.txt" }, step("move", "c.txt", "a.txt")]))?;
    assert_eq!(paths(&office, "main")?, ["a.txt", "b.txt", "d.txt"]);
    assert_eq!((office.read("main", "a.txt")?, office.read("main", "d.txt")?), (json!("three\n"), json!("three\n")));
    Ok(())
}

#[test]
fn undoing_and_merging_refuse_what_makes_no_sense() -> TestResult {
    let office = Office::open("write")?;
    office.ask("ref.set", json!({ "name": "heads/side", "target": office.base }))?;
    let edits = json!([{ "do": "write", "path": "side.txt", "content": "side\n" }]);
    let made = json!({ "message": "side", "branch": "side", "edits": edits, "land": true });
    let side = office.ask("change.commit", made)?["changes"][0].clone();
    let elsewhere = office.ask("change.revert", json!({ "change": side, "branch": "main" }));
    assert_eq!(kind_of(elsewhere), Some(ErrorKind::Conflict), "it is not on that branch");
    let merge = |from: &str, into: &str| {
        office.ask("change.merge", json!({ "from": from, "into": into, "land": true }))
    };
    assert_eq!(merge("main", "side")?["status"], "nothing_to_do");
    assert_eq!(merge("side", "main")?["status"], "created");
    assert_eq!(merge("side", "main")?["status"], "nothing_to_do");
    assert_eq!(paths(&office, "main")?, ["a.txt", "side.txt"]);
    Ok(())
}

#[test]
fn a_repository_only_moves_where_its_rules_and_the_limits_still_hold() -> TestResult {
    let office = Office::open("write")?;
    let world = &office.world;
    let olga = world.admin("olga")?;
    world.call(&office.ana, "org.create", json!({ "slug": "beta" }))?;
    world.call(&office.ana, "team.set", json!({ "org": "acme", "slug": "core", "members": ["ana"] }))?;
    let transfer = || office.ask("repo.transfer", json!({ "to_org": "beta" }));
    let secret = |readers: Value| json!({ "rules": [{ "path": "secret", "readers": readers }] });
    assert_eq!(kind_of(office.ask("repo.set_path_rules", secret(json!([])))), Some(ErrorKind::Invalid));
    office.ask("repo.set_path_rules", secret(json!(["team:core"])))?;
    assert_eq!(kind_of(transfer()), Some(ErrorKind::Conflict));
    office.ask("repo.set_path_rules", json!({ "rules": [] }))?;
    let approval = |needed: usize| {
        let rule = json!({ "path": "infra", "approvers": ["team:core"], "needed": needed });
        json!({ "policy": { "path_approvals": [rule] } })
    };
    assert_eq!(kind_of(office.ask("repo.set_policy", approval(0))), Some(ErrorKind::Invalid));
    office.ask("repo.set_policy", approval(1))?;
    assert_eq!(kind_of(transfer()), Some(ErrorKind::Conflict));
    office.ask("repo.set_policy", json!({ "policy": { "path_approvals": [] } }))?;
    world.call(&office.ana, "repo.create", json!({ "org": "beta", "name": "own" }))?;
    let limit = |most: usize| world.call(&olga, "org.administer", json!({ "org": "beta", "most_repos": most }));
    limit(1)?;
    assert_eq!(kind_of(transfer()), Some(ErrorKind::Conflict), "beta has as many as it may have");
    limit(2)?;
    transfer()?;
    let moved = world.call(&office.ana, "repo.get", json!({ "org": "beta", "repo": "app" }))?;
    assert_eq!(moved["id"], office.ask("repo.get", json!({}))?["id"], "the old address must still work");
    Ok(())
}

#[test]
fn the_default_branch_can_only_be_one_that_exists() -> TestResult {
    let office = Office::open("write")?;
    let choose = |name: &str| office.ask("repo.update", json!({ "default_branch": name }));
    assert_eq!(kind_of(choose("next")), Some(ErrorKind::NotFound));
    office.ask("ref.set", json!({ "name": "heads/next", "target": office.base }))?;
    assert_eq!(choose("next")?["default_branch"], "next");
    let gone = json!({ "name": "heads/next", "expected": office.base });
    assert_eq!(kind_of(office.ask("ref.set", gone)), Some(ErrorKind::Forbidden), "it is protected now");
    office.ask("ref.set", json!({ "name": "heads/main", "expected": office.base }))?;
    Ok(())
}

#[test]
fn a_tag_only_moves_when_an_administrator_insists() -> TestResult {
    let office = Office::open("write")?;
    let next = office.change(office.base, &[("a.txt", Some("two\n"))])?;
    office.land(&office.ana, next)?;
    office.ask("ref.set", json!({ "name": "tags/v1", "target": office.base }))?;
    let moved = |force: bool| json!({ "name": "tags/v1", "target": next, "expected": office.base, "force": force });
    assert_eq!(kind_of(office.ask("ref.set", moved(false))), Some(ErrorKind::Forbidden));
    let refused = office.world.call(&office.ben, "ref.set", at(moved(true)));
    assert_eq!(kind_of(refused), Some(ErrorKind::Forbidden));
    office.ask("ref.set", moved(true))?;
    assert_eq!(office.read("tags/v1", "a.txt")?, "two\n");
    let again = office.ask("ref.set", json!({ "name": "tags/v1", "target": office.base, "expected": next }));
    assert_eq!(kind_of(again), Some(ErrorKind::Forbidden), "it must be locked again");
    let other = json!({ "tag": "v1", "revision": office.base });
    assert_eq!(kind_of(office.ask("release.create", other)), Some(ErrorKind::Conflict));
    Ok(())
}

#[test]
fn an_app_that_loses_a_key_loses_its_tokens() -> TestResult {
    let office = Office::open("write")?;
    let world = &office.world;
    let (one, two) = (HybridKeypair::generate()?, HybridKeypair::generate()?);
    let set = |id: Option<&Value>, keys: Vec<&HybridKeypair>| {
        let keys: Vec<_> = keys.iter().map(|key| key.public_key()).collect();
        world.call(&office.ana, "app.set", json!({ "org": "acme", "id": id, "display_name": "Bot", "public_keys": keys, "permissions": ["repo.read"] }))
    };
    let id = set(None, vec![&one])?["id"].clone();
    let id = Some(&id);
    let install = json!({ "org": "acme", "app": id, "permissions": ["repo.read"] });
    let place = world.call(&office.ana, "installation.set", install)?["id"].clone();
    let sign_in = |key: &HybridKeypair| {
        let proof = prove_installation(key, place.as_str().unwrap_or_default(), world.now())?;
        let mut input = serde_json::Map::new();
        input.insert("proof".to_string(), serde_json::to_value(proof)?);
        let issued = world.call_public("app.sign_in", input)?;
        Any::Ok(world.caller(issued["token"].as_str().unwrap_or_default())?)
    };
    let read = |caller: &Caller| world.call_as(caller, "repo.get", at(json!({})));
    let token = sign_in(&one)?;
    read(&token)?;
    set(id, vec![&one, &two])?;
    read(&token)?;
    set(id, vec![&two])?;
    assert_eq!(kind_of(read(&token)), Some(ErrorKind::Unauthenticated));
    assert!(sign_in(&one).is_err(), "a removed key still signs in");
    read(&sign_in(&two)?)?;
    Ok(())
}

#[test]
fn the_last_administrator_of_a_server_cannot_leave() -> TestResult {
    let world = World::new()?;
    let olga = world.admin("olga")?;
    let leave = || world.call(&olga, "account.delete", json!({ "confirm": "olga" }));
    assert_eq!(kind_of(leave()), Some(ErrorKind::Conflict));
    let mut ana = world.person("ana")?;
    let appoint = json!({ "account": "ana", "platform_admin": true });
    world.call(&olga, "account.administer", appoint)?;
    leave()?;
    world.renew(&mut ana)?;
    let left = world.call(&ana, "account.list", json!({}))?;
    assert!(names(&left["items"], "id").contains(&"ana"), "{left}");
    Ok(())
}

#[test]
fn a_service_account_joins_its_own_organization_without_an_invitation() -> TestResult {
    let office = Office::open("write")?;
    let world = &office.world;
    let key = HybridKeypair::generate()?;
    let made = json!({ "org": "acme", "name": "robot", "public_key": key.public_key(), "role": "write" });
    let robot = world.call(&office.ana, "service_account.create", made)?["id"].clone();
    let set = |org: &str, role: &str| {
        world.call(&office.ana, "member.set", json!({ "org": org, "account": robot, "role": role }))
    };
    world.call(&office.ana, "member.remove", json!({ "org": "acme", "account": robot }))?;
    assert_eq!(set("acme", "read")?["status"], "changed");
    world.call(&office.ana, "org.create", json!({ "slug": "beta" }))?;
    assert_ne!(set("beta", "read").map(|done| done["status"].clone()).ok(), Some(json!("changed")));
    let robot = world.sign_in(robot.as_str().unwrap_or_default(), key)?;
    world.call(&robot, "repo.get", at(json!({})))?;
    let write = json!({ "name": "heads/x", "target": office.base });
    assert_eq!(kind_of(world.call(&robot, "ref.set", at(write))), Some(ErrorKind::Forbidden));
    Ok(())
}

#[test]
fn a_pipeline_for_some_paths_is_skipped_for_the_others() -> TestResult {
    let office = Office::open("write")?;
    let project = "[pipelines.docs]\npaths = ['docs']\n[pipelines.docs.jobs.build]\nrun = ['make docs']\n\
                   [pipelines.code]\npaths = ['src']\n[pipelines.code.jobs.test]\nrun = ['make test']\n";
    let set_up = office.change(office.base, &[("oak.toml", Some(project)), ("docs/a.md", Some("a\n"))])?;
    office.land(&office.ana, set_up)?;
    let runs = |change: Value| -> Any<Vec<String>> {
        let all = office.ask("run.list", json!({ "change": change }))?;
        Ok(names(&all["items"], "pipeline").into_iter().map(str::to_string).collect())
    };
    assert_eq!(runs(json!(set_up))?, ["docs"]);
    let code = office.change(set_up, &[("src/a.rs", Some("fn a() {}\n"))])?;
    office.land(&office.ana, code)?;
    assert_eq!(runs(json!(code))?, ["code"]);
    let neither = office.change(code, &[("a.txt", Some("other\n"))])?;
    office.land(&office.ana, neither)?;
    assert_eq!(runs(json!(neither))?, Vec::<String>::new());
    let started = office.ask("run.start", json!({ "pipelines": ["docs"] }))?;
    assert_eq!(names(&started, "pipeline"), ["docs"], "someone who asks for it gets it");
    Ok(())
}

#[test]
fn hosted_runners_share_their_time_between_organizations() -> TestResult {
    let world = World::with(Settings { hosted_jobs_per_org: 1, ..Settings::default() })?;
    let (olga, ana) = (world.admin("olga")?, world.person("ana")?);
    let project = "[pipelines.test.jobs.a]\nrun = ['a']\n[pipelines.test.jobs.b]\nrun = ['b']\n";
    for org in ["acme", "beta"] {
        world.call(&ana, "org.create", json!({ "slug": org }))?;
        world.call(&ana, "repo.create", json!({ "org": org, "name": "app" }))?;
        let change = world.change(&ana, org, "app", None, &[("oak.toml", Some(project))])?;
        let land = json!({ "org": org, "repo": "app", "branch": "main", "changes": [change] });
        world.call(&ana, "change.land", land)?;
    }
    let hosted = hosted(&world, &olga, "big")?;
    let (first, second) = (hosted.need(&world)?, hosted.need(&world)?);
    assert_ne!(first.repo_id, second.repo_id, "one organization took both places");
    assert!(hosted.lease(&world)?.is_none(), "more ran at once than allowed");
    hosted.end(&world, &first, 0)?;
    assert_eq!(hosted.need(&world)?.repo_id, first.repo_id);
    let own = runner(&world, &ana, "own", false)?;
    let given = own.lease(&world)?.map(|job| job.repo_id);
    let left = (second.org == "acme").then_some(second.repo_id);
    assert_eq!(given, left, "a runner of acme takes what acme has left, and nothing else");
    Ok(())
}

#[test]
fn a_very_long_branch_is_merged_in_parts_and_never_in_half() -> TestResult {
    let office = Office::open("write")?;
    office.ask("ref.set", json!({ "name": "heads/side", "target": office.base }))?;
    let count = oaktree_merge::MAX_STACK_CHANGESETS + 5;
    let ids = office.world.chain(&office.ana, ["acme", "app", "long.txt"], office.base, count)?;
    let land = |changes: &[oaktree_crypto::ObjectId]| {
        office.ask("change.land", json!({ "branch": "side", "changes": changes }))
    };
    assert_eq!(kind_of(land(&ids)), Some(ErrorKind::Invalid));
    for part in ids.chunks(3_000) {
        land(part)?;
    }
    let merge = |from: &Value| {
        office.ask("change.merge", json!({ "from": from, "into": "main", "land": true }))
    };
    let refused = merge(&json!("side"));
    assert_eq!(kind_of(refused), Some(ErrorKind::Invalid));
    assert_eq!(paths(&office, "main")?, ["a.txt"], "part of it was merged");
    assert_eq!(merge(&json!(ids[49]))?["status"], "created");
    assert_eq!(office.read("main", "long.txt")?, json!("49\n"));
    assert_eq!(merge(&json!("side"))?["status"], "created");
    let end = format!("{}\n", ids.len() - 1);
    assert_eq!(office.read("main", "long.txt")?, json!(end));
    assert_eq!(merge(&json!("side"))?["status"], "nothing_to_do");
    Ok(())
}

#[test]
fn every_protected_branch_is_found_whatever_its_pattern() -> TestResult {
    let office = Office::open("write")?;
    for name in ["release/1", "release/2/a", "rel", "stable", "side", "heads/odd", "[x]"] {
        office.ask("ref.set", json!({ "name": format!("heads/{name}"), "target": office.base }))?;
    }
    office.ask("ref.set", json!({ "name": "tags/release/9", "target": office.base }))?;
    for patterns in [
        json!([]),
        json!(["release/*"]),
        json!(["stable", "rel"]),
        json!(["heads/stable"]),
        json!(["heads/rel*"]),
        json!(["{stable,side}"]),
        json!(["h*"]),
        json!(["*"]),
        json!(["s?*", "release/**"]),
        json!(["\\[x]"]),
        json!(["heads/heads/odd", "missing"]),
    ] {
        office.ask("repo.set_policy", json!({ "policy": { "protected_branches": patterns } }))?;
        let repo: Repo = serde_json::from_value(office.ask("repo.get", json!({}))?)?;
        let (found, wanted) = office.world.service.catalog().look(|tx| -> Result<_, PlatformError> {
            let found = protected_tips(tx, &repo)?;
            let mut wanted = all_refs(tx, &repo.id, "")?;
            wanted.retain(|(name, _)| repo.is_protected(name));
            Ok((found, wanted))
        })?;
        assert_eq!(found.first().map(|(name, _)| name.as_str()), Some("heads/main"));
        let sorted: BTreeMap<_, _> = found.iter().cloned().collect();
        assert_eq!(sorted.len(), found.len(), "{patterns}");
        assert_eq!(sorted, wanted.into_iter().collect(), "{patterns}");
    }
    Ok(())
}

#[test]
fn a_list_of_long_texts_comes_in_parts_and_misses_nothing() -> TestResult {
    let office = Office::open("write")?;
    let body = "long words ".repeat(23_000);
    for number in 0..45 {
        let body = if number % 9 == 8 { "short" } else { &body };
        office.ask("issue.create", json!({ "title": format!("issue {number}"), "body": body }))?;
    }
    let (mut seen, mut after) = (Vec::new(), Value::Null);
    let mut pages = 0;
    loop {
        let page = office.ask("issue.list", json!({ "limit": 1000, "after": after }))?;
        assert!(page.to_string().len() < 9 << 20);
        seen.extend(names(&page["items"], "title").into_iter().map(str::to_string));
        after = page["next"].clone();
        pages += 1;
        if after.is_null() {
            break;
        }
    }
    seen.sort();
    seen.dedup();
    assert_eq!((seen.len(), pages), (45, 2));
    let few = office.ask("issue.list", json!({ "limit": 45 }))?;
    assert!(few["next"].is_string(), "the end was announced too early");
    Ok(())
}
