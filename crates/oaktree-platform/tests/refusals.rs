mod support;

use oaktree_core::{FileMode, FileMutation, RepoPath};
use oaktree_crypto::ObjectId;
use oaktree_platform::ErrorKind;
use oaktree_platform::operation::Options;
use oaktree_storage::ObjectKind;
use serde_json::{Value, json};
use std::collections::BTreeMap;
use support::office::{Office, at};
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
    let create = |tag: &str, more: Value| {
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

#[test]
fn an_agent_deploys_and_goes_back_only_where_agents_may() -> TestResult {
    let office = Office::open("write")?;
    let world = &office.world;
    let made = world.call(&office.ana, "token.create", json!({ "agent": { "name": "helper" } }))?;
    let agent = world.caller(made["token"].as_str().unwrap_or_default())?;
    let as_agent = |name: &str, input| world.call_as(&agent, name, at(input));
    let goals = json!({ "max_error_rate": 0.01, "max_p99_ms": 200.0, "min_samples": 100 });
    for (name, agents, goals) in [("live", false, json!(null)), ("trial", true, goals)] {
        let rules = json!({ "allow_agents": agents, "goals": goals });
        office.ask("environment.set", json!({ "name": name, "rules": rules }))?;
    }
    let next = office.change(office.base, &[("b.txt", Some("two\n"))])?;
    office.land(&office.ana, next)?;
    let start = |place: &str, change: ObjectId| json!({ "environment": place, "revision": change });
    let done = |number: &Value| office.ask("deployment.report", json!({ "number": number, "percent": 100 }));

    assert_eq!(kind_of(as_agent("deployment.start", start("live", office.base))), Some(ErrorKind::Forbidden));
    let mut numbers = Vec::new();
    for change in [office.base, next] {
        let number = office.ask("deployment.start", start("live", change))?["number"].clone();
        assert_eq!(done(&number)?["state"], "live");
        numbers.push(number);
    }
    let back = json!({ "number": numbers[0] });
    assert_eq!(kind_of(as_agent("deployment.roll_back", back.clone())), Some(ErrorKind::Forbidden));
    let seen = |number: &Value, samples: u64, rate: f64| {
        let sent = json!({ "number": number, "samples": samples, "error_rate": rate, "p99_ms": 1.0 });
        office.ask("deployment.report_metrics", sent)
    };
    assert_eq!(kind_of(seen(&numbers[1], 5, 0.0)), Some(ErrorKind::Conflict), "it has no goals");
    office.ask("deployment.roll_back", back)?;

    let number = as_agent("deployment.start", start("trial", office.base))?["number"].clone();
    for (samples, rate) in [(0, 0.0), (5, 1.5), (5, -0.1)] {
        assert_eq!(kind_of(seen(&number, samples, rate)), Some(ErrorKind::Invalid));
    }
    done(&number)?;
    assert_eq!(seen(&number, 500, 0.0)?["state"], "live");
    let newer = as_agent("deployment.start", start("trial", next))?["number"].clone();
    done(&newer)?;
    assert_eq!(kind_of(seen(&number, 500, 0.9)), Some(ErrorKind::Conflict), "it is over");
    let returned = as_agent("deployment.roll_back", json!({ "number": number }))?["number"].clone();
    assert_eq!(done(&returned)?["change"], json!(office.base));
    Ok(())
}

#[test]
fn a_review_is_changed_by_its_author_or_an_administrator_until_it_lands() -> TestResult {
    let office = Office::open("write")?;
    let world = &office.world;
    let made = office.change(office.base, &[("b.txt", Some("two\n"))])?;
    let review = json!({ "title": "Add b", "branch": "main", "changes": [made] });
    let number = office.ask("review.create", review)?["number"].clone();
    let rename = at(json!({ "number": number, "title": "Mine now" }));
    let refused = world.call(&office.ben, "review.update", rename);
    assert_eq!(kind_of(refused), Some(ErrorKind::Forbidden));
    assert_eq!(office.ask("review.get", json!({ "number": number }))?["review"]["title"], "Add b");
    office.ask("review.update", json!({ "number": number, "title": "Add b.txt" }))?;
    office.ask("review.land", json!({ "number": number }))?;
    let late = office.ask("review.update", json!({ "number": number, "title": "Late" }));
    assert_eq!(kind_of(late), Some(ErrorKind::Conflict));
    Ok(())
}

#[test]
fn an_experiment_needs_goals_that_can_be_judged() -> TestResult {
    let office = Office::open("write")?;
    let goal = |name: &str| json!({ "name": name, "better": "lower" });
    let start = |goals: Value, gain: f64| {
        let budget = json!({ "smallest_gain": gain });
        office.ask("experiment.start", json!({ "title": "Faster", "branch": "main", "goals": goals, "budget": budget }))
    };
    for goals in [json!([]), json!([goal("")]), json!([goal("ms"), goal("ms")])] {
        assert_eq!(kind_of(start(goals, 0.0)), Some(ErrorKind::Invalid));
    }
    assert_eq!(kind_of(start(json!([goal("ms")]), -0.5)), Some(ErrorKind::Invalid));
    start(json!([goal("ms")]), 0.5)?;
    Ok(())
}

#[test]
fn reading_says_when_it_cannot_answer_whole() -> TestResult {
    let office = Office::open("write")?;
    let mixed = json!({ "revision": "main", "path": "a.txt", "follow": true, "after": office.base });
    assert_eq!(kind_of(office.ask("change.log", mixed)), Some(ErrorKind::Invalid));
    let large = "0123456789abcdef\n".repeat(1_000_000);
    let made = office.change(office.base, &[("large.txt", Some(&large))])?;
    office.land(&office.ana, made)?;
    let refused = office.read("main", "large.txt");
    assert!(format!("{refused:?}").contains("17000000 bytes"), "{refused:?}");
    assert_eq!(office.read("main", "a.txt")?, "one\n");
    Ok(())
}

#[test]
fn a_protected_name_moves_only_when_an_administrator_insists() -> TestResult {
    let office = Office::open("write")?;
    let next = office.change(office.base, &[("b.txt", Some("two\n"))])?;
    office.land(&office.ana, next)?;
    let again = office.ask("change.merge", json!({ "from": office.base, "into": "main", "land": true }))?;
    assert!(again.to_string().contains("nothing"), "{again}");
    let back = |force: bool| at(json!({ "name": "heads/main", "target": office.base, "force": force }));
    for force in [false, true] {
        let refused = office.world.call(&office.ben, "ref.set", back(force));
        assert_eq!(kind_of(refused), Some(ErrorKind::Forbidden));
    }
    assert_eq!(kind_of(office.world.call(&office.ana, "ref.set", back(false))), Some(ErrorKind::Forbidden));
    assert_eq!(office.read("main", "b.txt")?, "two\n");
    let blind = office.world.call(&office.ana, "ref.set", back(true));
    assert_eq!(kind_of(blind), Some(ErrorKind::Conflict), "it has to say what it replaces");
    let mut knowing = back(true);
    knowing["expected"] = json!(next);
    office.world.call(&office.ana, "ref.set", knowing)?;
    assert_eq!(kind_of(office.read("main", "b.txt")), Some(ErrorKind::NotFound));
    Ok(())
}

#[test]
fn a_secret_is_sent_only_where_and_by_whom_it_may_be() -> TestResult {
    let office = Office::open("write")?;
    let world = &office.world;
    for name in ["", "1ST", "OAK_KEY", "a-b", "a b", "ключ"] {
        let refused = office.ask("secret.set", json!({ "name": name, "value": "v" }));
        assert_eq!(kind_of(refused), Some(ErrorKind::Invalid), "{name:?}");
    }
    let secret = json!({ "name": "KEY", "value": "hush", "hosts": ["api.example.com"], "branches": ["main"] });
    office.ask("secret.set", secret)?;
    let made = world.call(&office.ana, "token.create", json!({ "agent": { "name": "helper" } }))?;
    let agent = world.caller(made["token"].as_str().unwrap_or_default())?;
    let call = |host: &str| at(json!({ "name": "KEY", "url": format!("https://{host}/v1") }));
    let refused = world.call(&office.ana, "secret.call", call("api.example.com.evil.net"));
    assert_eq!(kind_of(refused), Some(ErrorKind::Forbidden));
    let refused = world.call_as(&agent, "secret.call", call("api.example.com"));
    assert_eq!(kind_of(refused), Some(ErrorKind::Forbidden), "it is only for one branch");
    let trial = Options { dry_run: true, ..Options::default() };
    let tried = world.call_with(&office.ana.caller, "secret.call", call("API.example.com"), &trial)?;
    assert_eq!((&tried["status"], &tried["body"]), (&json!(0), &json!("")), "nothing was sent");
    Ok(())
}

#[test]
fn a_fleet_is_started_only_by_its_team() -> TestResult {
    let office = Office::open("write")?;
    let world = &office.world;
    world.call(&office.ana, "team.set", json!({ "org": "acme", "slug": "core", "members": ["ana"] }))?;
    let fleet = json!({ "org": "acme", "slug": "bots", "team": "core", "repos": ["app"] });
    world.call(&office.ana, "fleet.set", fleet)?;
    let ask = json!({ "org": "acme", "slug": "bots", "agent": { "name": "lead" } });
    let refused = world.call(&office.ben, "fleet.token", ask.clone());
    assert_eq!(kind_of(refused), Some(ErrorKind::Forbidden));
    world.call(&office.ana, "fleet.token", ask)?;
    Ok(())
}

#[test]
fn a_fleet_token_gives_no_more_than_its_maker_holds_and_ends_with_their_place() -> TestResult {
    let office = Office::open("write")?;
    let world = &office.world;
    let team = |members: Value| {
        let input = json!({ "org": "acme", "slug": "core", "members": members });
        world.call(&office.ana, "team.set", input)
    };
    team(json!(["ben"]))?;
    let fleet = json!({ "org": "acme", "slug": "bots", "team": "core", "repos": ["app"] });
    world.call(&office.ana, "fleet.set", fleet)?;
    let ask = json!({ "org": "acme", "slug": "bots", "agent": { "name": "lead" }, "ttl_seconds": 8_640_000 });
    let limits = json!({ "org": "acme", "permissions": ["org.read"] });
    let narrow = world.call(&office.ben, "token.create", json!({ "limits": limits }))?;
    let narrow = world.caller(narrow["token"].as_str().unwrap_or_default())?;
    let refused = world.call_as(&narrow, "fleet.token", ask.clone());
    assert_eq!(kind_of(refused), Some(ErrorKind::Forbidden), "a narrow token gave a wide one");

    let start = || -> Any<_> {
        let made = world.call(&office.ben, "fleet.token", ask.clone())?;
        Ok(world.caller(made["token"].as_str().unwrap_or_default())?)
    };
    let bot = start()?;
    world.call_as(&bot, "repo.get", at(json!({})))?;
    team(json!(["ana"]))?;
    assert!(world.call_as(&bot, "repo.get", at(json!({}))).is_err(), "ben left the team");
    team(json!(["ana", "ben"]))?;
    let bot = start()?;
    world.call_as(&bot, "repo.get", at(json!({})))?;
    world.call(&office.ana, "member.remove", json!({ "org": "acme", "account": "ben" }))?;
    assert!(world.call_as(&bot, "repo.get", at(json!({}))).is_err(), "ben left the organization");
    Ok(())
}

#[test]
fn a_copy_never_shows_what_the_original_hides() -> TestResult {
    let office = Office::open("write")?;
    let world = &office.world;
    let made = office.change(office.base, &[("secret/plan.txt", Some("hush\n"))])?;
    office.land(&office.ana, made)?;
    office.ask("repo.update", json!({ "visibility": "public" }))?;
    office.ask("repo.set_path_rules", json!({ "rules": [{ "path": "secret", "readers": ["ana", "ben"] }] }))?;
    let copy = |org: &str, name: &str| {
        json!({ "org": org, "from_org": "acme", "from_repo": "app", "name": name })
    };
    let refused = world.call(&office.ben, "repo.fork", copy("ben", "app"));
    assert_eq!(kind_of(refused), Some(ErrorKind::Forbidden));
    let own = world.call(&office.ana, "repo.fork", copy("ana", "app"))?;
    assert_eq!(own["visibility"], "private");
    let eve = world.person("eve")?;
    let read = json!({ "org": "ana", "repo": "app", "revision": "main", "path": "secret/plan.txt" });
    assert_eq!(kind_of(world.call(&eve, "file.read", read)), Some(ErrorKind::NotFound));
    Ok(())
}

#[test]
fn outsiders_do_not_see_who_works_on_a_repository() -> TestResult {
    let office = Office::open("write")?;
    let world = &office.world;
    world.person("eve")?;
    office.ask("repo.update", json!({ "visibility": "public" }))?;
    office.ask("collaborator.set", json!({ "account": "eve", "role": "read" }))?;
    let guest = world.person("guest")?;
    let list = world.call(&guest, "repo.list", json!({ "org": "acme" }))?;
    assert_eq!(list["items"][0]["collaborators"], json!({}), "{list}");
    assert_eq!(world.call(&guest, "repo.get", at(json!({})))?["collaborators"], json!({}));
    let list = world.call(&office.ana, "repo.list", json!({ "org": "acme" }))?;
    assert_eq!(list["items"][0]["collaborators"], json!({ "eve": "read" }));
    Ok(())
}

#[test]
fn a_key_of_the_wrong_size_is_not_kept() -> TestResult {
    let office = Office::open("write")?;
    let mut key = serde_json::to_value(office.ana.key.public_key())?;
    let start = |key: &Value| {
        let input = json!({ "public_key": key, "label": "laptop" });
        office.world.call_public("device.start", input.as_object().cloned().unwrap_or_default())
    };
    start(&key)?;
    for size in [0, 1951, 1953, 100_000] {
        key["ml_dsa_65"] = json!(base64_of_nothing(size));
        assert_eq!(kind_of(start(&key)), Some(ErrorKind::Invalid), "{size}");
    }
    Ok(())
}

fn base64_of_nothing(size: usize) -> String {
    let whole = "A".repeat(size / 3 * 4);
    whole + ["", "AA", "AAA"][size % 3]
}

#[test]
fn work_taken_off_a_branch_is_not_called_landed_and_can_land_again() -> TestResult {
    let office = Office::open("write")?;
    let made = office.change(office.base, &[("b.txt", Some("two\n"))])?;
    assert_eq!(office.land(&office.ana, made)?["status"], "landed");
    assert_eq!(office.land(&office.ana, made)?["status"], "already_landed");
    let landed = || office.ask("change.history", json!({ "revision": "main", "have": [made] }));
    assert_eq!(landed()?["landed"].as_array().map(Vec::len), Some(1));
    office.ask(
        "ref.set",
        json!({ "name": "heads/main", "target": office.base, "expected": made, "force": true }),
    )?;
    assert_eq!(landed()?["landed"], json!([]), "it is no longer on the branch");
    assert_eq!(office.land(&office.ana, made)?["status"], "landed");
    assert_eq!(office.read("main", "b.txt")?, "two\n");

    office.ask("ref.set", json!({ "name": "heads/side", "target": office.base }))?;
    let onto_side = json!({ "branch": "side", "changes": [made] });
    assert_eq!(office.ask("change.land", onto_side.clone())?["status"], "landed");
    office.ask("ref.set", json!({ "name": "heads/side", "expected": made }))?;
    office.ask("ref.set", json!({ "name": "heads/side", "target": office.base }))?;
    assert_eq!(office.ask("change.land", onto_side)?["status"], "landed", "a new branch of that name");
    Ok(())
}
