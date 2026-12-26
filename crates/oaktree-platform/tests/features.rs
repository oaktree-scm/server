mod support;

use oaktree_crypto::{ObjectId, sha256_hex};
use oaktree_platform::ErrorKind;
use oaktree_platform::images::ImageName;
use serde_json::{Value, json};
use support::office::{Office, at, items, names};
use support::runner::{report, runner};
use support::{Any, TestResult, World, kind_of};

const PROJECT: &str = "[pipelines.test.jobs.unit]\nrun = ['make test']\noutputs = ['app']\n";

fn id_of(value: &Value) -> Any<ObjectId> {
    Ok(value.as_str().unwrap_or_default().parse()?)
}

#[test]
fn a_change_is_picked_onto_another_branch() -> TestResult {
    let office = Office::open("write")?;
    let start = json!({ "name": "heads/stable", "target": "main" });
    office.ask("ref.set", start)?;
    let fix = office.change(office.base, &[("fix.txt", Some("fixed\n"))])?;
    office.land(&office.ana, fix)?;
    let picked = office.ask("change.pick", json!({ "change": fix, "branch": "stable", "land": true }))?;
    assert_eq!((&picked["status"], &picked["landing"]["status"]), (&json!("created"), &json!("landed")));
    assert_eq!(office.read("stable", "fix.txt")?, "fixed\n");
    assert_eq!(office.read("stable", "a.txt")?, "one\n");
    let shown = office.ask("change.get", json!({ "revision": "stable" }))?;
    assert!(shown.to_string().contains(&format!("Picked from {fix}")), "{shown}");
    let again = office.ask("change.pick", json!({ "change": fix, "branch": "stable", "land": true }))?;
    assert_eq!(again["status"], "nothing_to_do");

    let ours = office.change(fix, &[("a.txt", Some("main\n"))])?;
    office.land(&office.ana, ours)?;
    let tip = id_of(&office.ask("ref.get", json!({ "revision": "stable" }))?)?;
    let theirs = office.change(tip, &[("a.txt", Some("stable\n"))])?;
    let land = json!({ "branch": "stable", "changes": [theirs] });
    office.ask("change.land", land)?;
    let clash = office.ask("change.pick", json!({ "change": ours, "branch": "stable", "land": true }))?;
    assert_eq!(clash["status"], "conflicted");
    assert_eq!(office.read("stable", "a.txt")?, "stable\n", "a conflict changed the branch");
    Ok(())
}

#[test]
fn uploaded_work_is_rebased_with_its_author() -> TestResult {
    let office = Office::open("write")?;
    let one = office.change(office.base, &[("b.txt", Some("b\n"))])?;
    let two = office.change(one, &[("c.txt", Some("c\n"))])?;
    let other = office.change(office.base, &[("a.txt", Some("two\n"))])?;
    office.land(&office.ana, other)?;
    let moved = office.ask("change.rebase", json!({ "changes": [one, two], "onto": "main" }))?;
    let new = items(&moved["changes"]);
    assert_eq!((&moved["status"], new.len()), (&json!("created"), 2));
    let last = new[1].as_str().unwrap_or_default();
    for (path, text) in [("a.txt", "two\n"), ("b.txt", "b\n"), ("c.txt", "c\n")] {
        assert_eq!(office.read(last, path)?, text);
    }
    let shown = office.ask("change.get", json!({ "revision": last }))?;
    assert!(shown.to_string().contains("\"ana\""), "the author was lost: {shown}");
    office.ask("change.land", json!({ "branch": "main", "changes": new }))?;

    let clash = office.change(office.base, &[("a.txt", Some("three\n"))])?;
    let halted = office.ask("change.rebase", json!({ "changes": [clash], "onto": "main" }))?;
    assert_eq!((&halted["status"], items(&halted["conflicts"]).len()), (&json!("conflicted"), 1));
    Ok(())
}

#[test]
fn history_lists_only_what_is_missing_and_goes_on_where_it_stopped() -> TestResult {
    let office = Office::open("read")?;
    let mut all = vec![office.base];
    for number in 0..7 {
        let text = format!("{number}\n");
        let next = office.change(all[number], &[("a.txt", Some(&text))])?;
        office.land(&office.ana, next)?;
        all.push(next);
    }
    let missing = office.ask("change.history", json!({ "revision": "main", "have": [all[4]] }))?;
    let ids = names(&missing["changes"], "id");
    assert_eq!(ids, [all[7].to_hex(), all[6].to_hex(), all[5].to_hex()]);
    assert_eq!(missing["older"], json!([]));
    let mut seen = Vec::new();
    let mut from = "main".to_string();
    loop {
        let part = office.ask("change.history", json!({ "revision": from, "limit": 3 }))?;
        seen.extend(names(&part["changes"], "id").iter().map(|id| (*id).to_string()));
        match items(&part["older"]).first().and_then(Value::as_str) {
            Some(older) => from = older.to_string(),
            None => break,
        }
    }
    let expected: Vec<String> = all.iter().rev().map(ObjectId::to_hex).collect();
    assert_eq!(seen, expected);
    Ok(())
}

#[test]
fn every_move_of_a_branch_is_written_down() -> TestResult {
    let office = Office::open("write")?;
    let next = office.change(office.base, &[("a.txt", Some("two\n"))])?;
    office.land(&office.ben, next)?;
    for name in ["heads/one", "heads/two", "tags/v1"] {
        office.ask("ref.set", json!({ "name": name, "target": "main" }))?;
    }
    office.ask("ref.set", json!({ "name": "heads/one", "expected": next }))?;
    let mut found = Vec::new();
    let mut after = Value::Null;
    loop {
        let page = office.ask("ref.list", json!({ "limit": 1, "after": after }))?;
        found.extend(names(&page["items"], "name").iter().map(|name| (*name).to_string()));
        after = page["next"].clone();
        if after.is_null() {
            break;
        }
    }
    assert_eq!(found, ["heads/main", "heads/two", "tags/v1"]);
    let tags = office.ask("ref.list", json!({ "prefix": "tags/" }))?;
    assert_eq!((names(&tags["items"], "name"), &tags["items"][0]["protected"]), (vec!["tags/v1"], &json!(true)));

    let log = office.ask("ref.history", json!({}))?;
    assert_eq!(names(&log, "ref_name"), ["heads/main", "heads/main", "heads/one", "heads/two", "tags/v1", "heads/one"]);
    assert_eq!(names(&log, "principal")[1], "ben");
    assert_eq!((&log[1]["old_target"], &log[1]["new_target"]), (&json!(office.base), &json!(next)));
    assert_eq!((&log[5]["old_target"], &log[5]["new_target"]), (&json!(next), &Value::Null));
    let rest = office.ask("ref.history", json!({ "after": log[3]["seq"] }))?;
    assert_eq!(items(&rest).len(), 2);
    Ok(())
}

#[test]
fn a_lease_keeps_others_out_until_it_ends() -> TestResult {
    let office = Office::open("write")?;
    let world = &office.world;
    let take = json!({ "paths": ["src"], "objective": "Rewrite the parser", "exclusive": true, "ttl_seconds": 600 });
    let lease = office.ask("lease.take", take.clone())?;
    let blocked = office.change(office.base, &[("src/a.rs", Some("x\n"))])?;
    assert!(office.land(&office.ben, blocked).is_err(), "someone landed where another works alone");
    let elsewhere = office.change(office.base, &[("docs/a.md", Some("x\n"))])?;
    office.land(&office.ben, elsewhere)?;
    let clash = world.call(&office.ben, "lease.take", at(json!({ "paths": ["src/a.rs"], "objective": "Fix" })));
    let said = clash.err().map(|error| error.to_string()).unwrap_or_default();
    assert!(said.contains("up to 10 more minutes on: Rewrite the parser"), "{said}");
    let place = json!({ "id": lease["id"], "ttl_seconds": 1200 });
    assert!(world.call(&office.ben, "lease.renew", at(place.clone())).is_err());
    assert!(world.call(&office.ben, "lease.release", at(json!({ "id": lease["id"] }))).is_err());
    let renewed = office.ask("lease.renew", place.clone())?;
    assert!(renewed["expires_at_ns"].as_i64() > lease["expires_at_ns"].as_i64());
    assert_eq!(items(&office.ask("lease.list", json!({}))?["items"]).len(), 1);
    office.ask("lease.release", json!({ "id": lease["id"] }))?;
    assert_eq!(office.ask("lease.list", json!({}))?["items"], json!([]));
    office.land(&office.ben, blocked)?;

    let short = office.ask("lease.take", take)?;
    world.advance(700);
    assert_eq!(office.ask("lease.list", json!({}))?["items"], json!([]), "an ended lease is listed");
    let late = json!({ "id": short["id"] });
    assert_eq!(kind_of(office.ask("lease.renew", late)), Some(ErrorKind::NotFound));
    let again = office.change(office.base, &[("src/b.rs", Some("x\n"))])?;
    office.land(&office.ben, again)?;
    Ok(())
}

#[test]
fn a_lease_holds_its_folders_and_nothing_beside_them() -> TestResult {
    let office = Office::open("write")?;
    let take = json!({ "paths": ["src", "docs/deep/a.md"], "objective": "Alone", "exclusive": true });
    office.ask("lease.take", take)?;
    let cases: [(&[&str], bool); 6] = [
        (&["src-old/a", "srcs"], true),
        (&["src-old/b", "src/a", "srcs2"], false),
        (&["docs/deep/b.md", "docs/a.md"], true),
        (&["docs/deep/a.md"], false),
        (&["docs/deep/a.md/below"], false),
        (&["src"], false),
    ];
    for (paths, is_free) in cases {
        let edits: Vec<(&str, Option<&str>)> = paths.iter().map(|path| (*path, Some("x\n"))).collect();
        let change = office.change(office.base, &edits)?;
        assert_eq!(office.land(&office.ben, change).is_ok(), is_free, "{paths:?}");
        let ask = json!({ "paths": paths, "objective": "Beside" });
        assert_eq!(office.world.call(&office.ben, "lease.take", at(ask)).is_ok(), is_free, "{paths:?}");
    }
    let above = json!({ "paths": ["docs"], "objective": "Above" });
    assert!(office.world.call(&office.ben, "lease.take", at(above)).is_err());
    Ok(())
}

#[test]
fn a_release_is_compared_with_the_last_one_of_the_same_part() -> TestResult {
    let office = Office::open("write")?;
    let release = |tag: &str, revision: &ObjectId, prerelease: bool| -> Any<String> {
        let new = json!({ "tag": tag, "revision": revision, "prerelease": prerelease });
        let notes = office.ask("release.create", new)?["notes"].as_str().unwrap_or_default().to_string();
        office.ask("release.publish", json!({ "tag": tag }))?;
        Ok(notes)
    };
    let latest = || -> Any<Value> { Ok(office.ask("release.get", json!({ "tag": "latest" }))?["tag"].clone()) };
    assert!(latest().is_err(), "nothing was released yet");
    release("web/v1", &office.base, false)?;
    release("api/v1", &office.base, false)?;
    let two = office.change(office.base, &[("a.txt", Some("two\n"))])?;
    office.land(&office.ana, two)?;
    let aside = office.change(office.base, &[("aside.txt", Some("x\n"))])?;
    office.ask("ref.set", json!({ "name": "heads/aside", "target": office.base }))?;
    office.ask("change.land", json!({ "branch": "aside", "changes": [aside] }))?;
    release("web/v1.1", &aside, true)?;
    assert_eq!(latest()?, "api/v1", "a prerelease or an older release was the latest");
    let notes = release("web/v2", &two, false)?;
    assert!(notes.contains("since web/v1"), "{notes}");
    assert!(!notes.contains("web/v1.1") && !notes.contains("api/"), "{notes}");
    assert_eq!(latest()?, "web/v2");
    let first = release("v1", &two, false)?;
    assert!(!first.contains("since"), "{first}");
    office.ask("release.yank", json!({ "tag": "web/v2", "reason": "broken" }))?;
    office.ask("release.yank", json!({ "tag": "v1", "reason": "broken" }))?;
    assert_eq!(latest()?, "api/v1");
    Ok(())
}

#[test]
fn nobody_can_slow_a_repository_down_with_leases() -> TestResult {
    let office = Office::open("write")?;
    let files: Vec<String> = (0..1000).map(|n| format!("src/file{n}.rs")).collect();
    let long = json!({ "paths": files, "objective": "Everything" });
    assert_eq!(kind_of(office.ask("lease.take", long)), Some(ErrorKind::Invalid));
    let short: Vec<String> = (0..101).map(|n| n.to_string()).collect();
    let many = |count: usize| json!({ "paths": short[..count], "objective": "Numbers" });
    assert_eq!(kind_of(office.ask("lease.take", many(101))), Some(ErrorKind::Invalid));
    let held = office.ask("lease.take", many(100))?;
    office.ask("lease.release", json!({ "id": held["id"] }))?;
    let twice = json!({ "paths": ["src/a", "src", "docs", "src/a/b", "docs"], "objective": "Twice" });
    let held = office.ask("lease.take", twice)?;
    assert_eq!(held["paths"], json!(["docs", "src"]));
    office.ask("lease.release", json!({ "id": held["id"] }))?;
    let wordy = json!({ "paths": ["src"], "objective": "x".repeat(3000) });
    assert_eq!(kind_of(office.ask("lease.take", wordy)), Some(ErrorKind::Invalid));
    let take = json!({ "paths": ["src"], "objective": "Look around", "ttl_seconds": 1800 });
    let mut taken = 0;
    let refused = loop {
        match office.ask("lease.take", take.clone()) {
            Ok(_) => taken += 1,
            refused => break kind_of(refused),
        }
        assert!(taken < 5000, "one account took every lease");
    };
    assert_eq!((taken, refused), (1000, Some(ErrorKind::Conflict)));
    office.world.call(&office.ben, "lease.take", at(take.clone()))?;
    office.world.advance(1800);
    office.ask("lease.take", take)?;
    Ok(())
}

#[test]
fn a_measurement_is_compared_with_the_ones_before() -> TestResult {
    let office = Office::open("write")?;
    let (mut tip, mut last) = (office.base, Value::Null);
    for (number, value) in [100.0, 101.0, 99.0, 100.0, 180.0].into_iter().enumerate() {
        let text = format!("{number}\n");
        tip = office.change(tip, &[("a.txt", Some(&text))])?;
        office.land(&office.ana, tip)?;
        let one = json!({
            "name": "startup", "change": tip, "better": "lower", "unit": "ms",
            "samples": [value, value + 1.0, value - 1.0],
        });
        last = office.ask("metric.record", one)?;
        assert_eq!(last["worse"], json!(number == 4), "{last}");
    }
    assert_eq!((&last["median"], &last["usual"], &last["landed"]), (&json!(180.0), &json!(100.0), &json!(true)));
    let listed = office.ask("metric.list", json!({ "name": "startup", "limit": 3 }))?;
    assert_eq!(items(&listed["items"]).len(), 3);
    let rest = office.ask("metric.list", json!({ "name": "startup", "after": listed["next"] }))?;
    assert_eq!((items(&rest["items"]).len(), &rest["next"]), (2, &Value::Null));
    assert_eq!(office.ask("metric.list", json!({ "name": "start" }))?["items"], json!([]));
    let unknown = json!({ "name": "startup", "change": ObjectId::ZERO, "better": "lower", "samples": [1.0] });
    assert_eq!(kind_of(office.ask("metric.record", unknown)), Some(ErrorKind::NotFound));
    let none = json!({ "name": "startup", "change": tip, "better": "lower", "samples": [] });
    assert_eq!(kind_of(office.ask("metric.record", none)), Some(ErrorKind::Invalid));
    Ok(())
}

#[test]
fn a_campaign_groups_work_that_exists() -> TestResult {
    let office = Office::open("write")?;
    let issue = office.ask("issue.create", json!({ "title": "Slow start" }))?["number"].clone();
    let set = json!({ "title": "Make it fast", "objective": "Start in a second", "issues": [issue] });
    let made = office.ask("campaign.set", set)?;
    assert_eq!(made["coordinator"], "ana");
    let more = json!({ "number": made["number"], "title": "Make it faster", "issues": [issue] });
    let changed = office.world.call(&office.ben, "campaign.set", at(more))?;
    assert_eq!(changed["coordinator"], "ana", "whoever edits it does not take it over");
    let listed = office.ask("campaign.list", json!({}))?;
    assert_eq!(names(&listed["items"], "title"), ["Make it faster"]);
    for wrong in [json!({ "issues": [99] }), json!({ "reviews": [99] })] {
        let mut set = json!({ "title": "Nothing" });
        if let (Value::Object(set), Value::Object(wrong)) = (&mut set, wrong) {
            set.extend(wrong);
        }
        assert_eq!(kind_of(office.ask("campaign.set", set)), Some(ErrorKind::NotFound));
    }
    let missing = json!({ "number": 99, "title": "Nothing" });
    assert_eq!(kind_of(office.ask("campaign.set", missing)), Some(ErrorKind::NotFound));
    Ok(())
}

#[test]
fn an_experiment_shows_what_failed_most_and_only_that() -> TestResult {
    let office = Office::open("write")?;
    let start = json!({ "title": "Make it small", "branch": "main", "goals": [{ "name": "size", "better": "lower" }] });
    let number = office.ask("experiment.start", start)?["number"].clone();
    let attempts: Vec<Value> = (1..=12)
        .flat_map(|kind| (0..kind).map(move |n| (kind, n)))
        .map(|(kind, n)| json!({ "idea": format!("idea {kind} {n}"), "failure": format!("failure {kind}") }))
        .collect();
    office.ask("experiment.submit", json!({ "number": number, "attempts": attempts }))?;
    let shown = office.ask("experiment.get", json!({ "number": number }))?;
    let dead_ends = shown["dead_ends"].as_array().ok_or("no list")?;
    let times: Vec<u64> = dead_ends.iter().filter_map(|one| one["times"].as_u64()).collect();
    assert_eq!(times, [12, 11, 10, 9, 8, 7, 6, 5, 4, 3]);
    assert_eq!(dead_ends[0]["failure"], "failure 12");
    Ok(())
}

#[test]
fn an_experiment_can_be_followed_and_stopped() -> TestResult {
    let office = Office::open("write")?;
    let start = json!({ "title": "Make it small", "branch": "main", "goals": [{ "name": "size", "better": "lower" }] });
    let number = office.ask("experiment.start", start)?["number"].clone();
    let attempts: Vec<Value> =
        (0..5).map(|n| json!({ "idea": format!("idea {n}"), "failure": "too big" })).collect();
    office.ask("experiment.submit", json!({ "number": number, "attempts": attempts }))?;
    let shown = office.ask("experiment.get", json!({ "number": number }))?;
    assert_eq!((&shown["experiment"]["attempts"], &shown["dead_ends"][0]["times"]), (&json!(5), &json!(5)));
    let first = office.ask("experiment.attempts", json!({ "number": number, "limit": 3 }))?;
    let rest = office.ask("experiment.attempts", json!({ "number": number, "after": first["next"] }))?;
    let ideas = [names(&first["items"], "idea"), names(&rest["items"], "idea")].concat();
    assert_eq!(ideas, ["idea 0", "idea 1", "idea 2", "idea 3", "idea 4"]);
    let place = json!({ "number": number });
    let other = office.world.call(&office.ben, "experiment.stop", at(place.clone()));
    assert_eq!(kind_of(other), Some(ErrorKind::Forbidden));
    assert_eq!(office.ask("experiment.stop", place.clone())?["state"], "stopped");
    assert_eq!(kind_of(office.ask("experiment.stop", place)), Some(ErrorKind::Conflict));
    let late = json!({ "number": number, "attempts": [{ "idea": "late", "failure": "x" }] });
    assert!(office.ask("experiment.submit", late).is_err(), "a stopped experiment took an attempt");
    assert_eq!(names(&office.ask("experiment.list", json!({}))?["items"], "state"), ["stopped"]);
    Ok(())
}

#[test]
fn reviews_and_their_comments_are_found() -> TestResult {
    let office = Office::open("write")?;
    let world = &office.world;
    let mut made = Vec::new();
    for (who, path) in [(&office.ana, "x.txt"), (&office.ben, "y.txt")] {
        let change = world.change(who, "acme", "app", Some(office.base), &[(path, Some("x\n"))])?;
        let ask = json!({ "title": format!("Add {path}"), "branch": "main", "changes": [change], "reviewers": ["ana"] });
        let ask = if who.name == "ana" { json!({ "title": "Add x.txt", "branch": "main", "changes": [change] }) } else { ask };
        made.push(world.call(who, "review.create", at(ask))?["number"].clone());
    }
    let found = |filter: Value| -> Any<Vec<String>> {
        let list = office.ask("review.list", filter)?;
        Ok(names(&list["items"], "title").iter().map(|title| (*title).to_string()).collect())
    };
    assert_eq!(found(json!({}))?.len(), 2);
    assert_eq!(found(json!({ "author": "ben" }))?, ["Add y.txt"]);
    assert_eq!(found(json!({ "reviewer": "ana" }))?, ["Add y.txt"]);
    let close = at(json!({ "number": made[1], "state": "closed" }));
    world.call(&office.ben, "review.update", close)?;
    assert_eq!(found(json!({ "state": "open" }))?, ["Add x.txt"]);
    for text in ["first", "second", "third"] {
        let comment = at(json!({ "number": made[0], "body": text }));
        world.call(&office.ben, "review.comment", comment)?;
    }
    let one = office.ask("review.list_comments", json!({ "number": made[0], "limit": 2 }))?;
    let two = office.ask("review.list_comments", json!({ "number": made[0], "after": one["next"] }))?;
    let said = [names(&one["items"], "body"), names(&two["items"], "body")].concat();
    assert_eq!(said, ["first", "second", "third"]);
    Ok(())
}

#[test]
fn a_run_is_started_by_hand_retried_and_given_back() -> TestResult {
    let office = Office::open("write")?;
    let world = &office.world;
    let tip = office.change(office.base, &[("oak.toml", Some(PROJECT))])?;
    assert_eq!(office.ask("pipeline.show", json!({}))?["pipelines"], json!({}));
    assert_eq!(kind_of(office.ask("run.start", json!({}))), Some(ErrorKind::NotFound));
    office.land(&office.ana, tip)?;
    let shown = office.ask("pipeline.show", json!({ "revision": tip }))?;
    assert_eq!(shown["pipelines"]["test"]["jobs"]["unit"]["run"], json!(["make test"]));

    let (one, two) = (runner(world, &office.ana, "one", false)?, runner(world, &office.ana, "two", false)?);
    let first = one.need(world)?;
    let back = json!({ "place": one.place(&first), "reason": "no disk left" });
    assert_eq!(world.call(&one.who, "runner.give_back", back.clone())?, "waiting");
    assert!(world.call(&one.who, "runner.give_back", back).is_err(), "a job was given back twice");
    assert!(one.end(world, &first, 0).is_err(), "a job was finished after it was given back");
    let second = two.need(world)?;
    assert_eq!((second.job.run, second.job.attempt), (first.job.run, first.job.attempt + 1));
    two.end(world, &second, 1)?;
    let run = |number: u64| office.ask("run.get", json!({ "number": number }));
    let number = first.job.run;
    assert_eq!(run(number)?["state"], "failed");

    office.ask("run.retry", json!({ "number": number }))?;
    assert_eq!(kind_of(office.ask("run.retry", json!({ "number": number }))), Some(ErrorKind::Conflict));
    let third = one.need(world)?;
    one.end(world, &third, 0)?;
    assert_eq!(run(number)?["state"], "passed");

    let missing = json!({ "pipelines": ["deploy"] });
    assert_eq!(kind_of(office.ask("run.start", missing)), Some(ErrorKind::NotFound));
    let started = office.ask("run.start", json!({ "pipelines": ["test"] }))?;
    let again = started[0]["number"].as_u64().unwrap_or_default();
    assert!(again > number);
    if let Some(job) = one.lease(world)? {
        one.end(world, &job, 0)?;
    }
    assert_eq!(run(again)?["state"], "passed");
    Ok(())
}

#[test]
fn a_built_file_names_its_builder() -> TestResult {
    let office = Office::open("write")?;
    let world = &office.world;
    let tip = office.change(office.base, &[("oak.toml", Some(PROJECT))])?;
    office.land(&office.ana, tip)?;
    let worker = runner(world, &office.ana, "one", false)?;
    let job = worker.need(world)?;
    let blob = world.upload_blob(&world.caller(&job.token.token)?, "acme", "app", b"binary")?;
    let mut done = report(0);
    done.outputs.push(serde_json::from_value(json!({ "path": "app", "blob": blob, "size": 6 }))?);
    worker.finish(world, &job, &done, &worker.who.key)?;
    let proof = office.ask("provenance.get", json!({ "blob": blob, "name": "app-linux" }))?;
    let subject = &proof["statement"]["subject"][0];
    assert_eq!((&subject["name"], &subject["digest"]["sha256"]), (&json!("app-linux"), &json!(sha256_hex(b"binary"))));
    let other = world.upload_blob(&office.ana.caller, "acme", "app", b"made by hand")?;
    let nothing = office.ask("provenance.get", json!({ "blob": other }));
    assert_eq!(kind_of(nothing), Some(ErrorKind::NotFound));
    Ok(())
}

#[test]
fn an_organizations_secret_reaches_only_the_repositories_it_names() -> TestResult {
    let office = Office::open("write")?;
    let world = &office.world;
    let project = "[pipelines.push.jobs.go]\nrun = ['push']\nsecrets = ['KEY']\n";
    world.call(&office.ana, "repo.create", json!({ "org": "acme", "name": "other" }))?;
    let set = json!({ "org": "acme", "name": "KEY", "value": "swordfish-9000", "repos": ["app"] });
    let told = world.call(&office.ana, "org_secret.set", set)?;
    assert!(!told.to_string().contains("swordfish"));
    let listed = world.call(&office.ana, "org_secret.list", json!({ "org": "acme" }))?;
    assert!(!listed.to_string().contains("swordfish"));
    assert!(world.call(&office.ben, "org_secret.list", json!({ "org": "acme" })).is_err());

    let worker = runner(world, &office.ana, "one", false)?;
    let tip = office.change(office.base, &[("oak.toml", Some(project))])?;
    office.land(&office.ana, tip)?;
    let job = worker.need(world)?;
    assert_eq!(job.secrets.len(), 1);
    worker.end(world, &job, 0)?;
    let change = world.change(&office.ana, "acme", "other", None, &[("oak.toml", Some(project))])?;
    let land = json!({ "org": "acme", "repo": "other", "branch": "main", "changes": [change] });
    world.call(&office.ana, "change.land", land)?;
    assert!(worker.lease(world)?.is_none(), "a job ran without the secret it needs");
    let run = world.call(&office.ana, "run.get", json!({ "org": "acme", "repo": "other", "number": 1 }))?;
    assert_eq!(run["state"], "failed");

    office.ask("secret.set", json!({ "name": "KEY", "value": "of its own" }))?;
    office.ask("secret.delete", json!({ "name": "KEY" }))?;
    assert_eq!(kind_of(office.ask("secret.delete", json!({ "name": "KEY" }))), Some(ErrorKind::NotFound));
    let gone = json!({ "org": "acme", "name": "KEY" });
    world.call(&office.ana, "org_secret.delete", gone.clone())?;
    assert_eq!(kind_of(world.call(&office.ana, "org_secret.delete", gone)), Some(ErrorKind::NotFound));
    let next = office.change(tip, &[("a.txt", Some("two\n"))])?;
    office.land(&office.ana, next)?;
    assert!(worker.lease(world)?.is_none(), "a deleted secret still reached a job");
    Ok(())
}

#[test]
fn a_deployment_is_stopped_and_its_place_removed() -> TestResult {
    let office = Office::open("write")?;
    let rules = json!({ "waves": [10, 100] });
    office.ask("environment.set", json!({ "name": "live", "rules": rules }))?;
    let listed = office.ask("environment.list", json!({}))?;
    assert_eq!(names(&listed["items"], "name"), ["live"]);
    let start = json!({ "environment": "live", "revision": "main" });
    let number = office.ask("deployment.start", start.clone())?["number"].clone();
    let busy = office.ask("environment.remove", json!({ "name": "live" }));
    assert_eq!(kind_of(busy), Some(ErrorKind::Conflict));
    let place = json!({ "number": number });
    let stopped = office.ask("deployment.stop", place.clone())?;
    assert!(stopped.to_string().contains("ana stopped it"), "{stopped}");
    assert_eq!(kind_of(office.ask("deployment.stop", place.clone())), Some(ErrorKind::Conflict));
    let late = json!({ "number": number, "percent": 10 });
    assert!(office.ask("deployment.report", late).is_err(), "a stopped deployment went on");
    office.ask("environment.remove", json!({ "name": "live" }))?;
    assert_eq!(office.ask("environment.list", json!({}))?["items"], json!([]));
    assert_eq!(office.ask("deployment.get", place)?["number"], number, "its history is gone");
    assert_eq!(kind_of(office.ask("deployment.start", start)), Some(ErrorKind::NotFound));
    Ok(())
}

#[test]
fn a_draft_release_can_be_changed_until_it_is_published() -> TestResult {
    let office = Office::open("read")?;
    let world = &office.world;
    let fix = office.world.change_saying(&office.ana, "acme", "app", [office.base], &[("a.txt", Some("two\n"))], "Fix the start")?;
    office.land(&office.ana, fix)?;
    let notes = office.ask("release.notes", json!({ "revision": "main" }))?;
    assert!(notes["text"].as_str().unwrap_or_default().contains("Fix the start"), "{notes}");
    let tag = json!({ "tag": "v1.0.0" });
    office.ask("release.create", tag.clone())?;
    let edit = json!({ "tag": "v1.0.0", "title": "First", "notes": "Hello", "prerelease": true });
    office.ask("release.update", edit)?;
    let blob = world.upload_blob(&office.ana.caller, "acme", "app", b"tool")?;
    let add = json!({ "tag": "v1.0.0", "name": "tool", "from": { "blob": blob } });
    office.ask("release.add_asset", add)?;
    let gone = json!({ "tag": "v1.0.0", "name": "tool" });
    office.ask("release.remove_asset", gone.clone())?;
    assert_eq!(kind_of(office.ask("release.remove_asset", gone)), Some(ErrorKind::NotFound));
    let shown = office.ask("release.get", tag.clone())?;
    assert_eq!((&shown["title"], &shown["prerelease"], &shown["assets"]), (&json!("First"), &json!(true), &json!({})));
    let seen = world.call(&office.ben, "release.list", at(json!({})))?;
    assert_eq!(seen["items"], json!([]), "a reader sees a draft");

    office.ask("release.create", json!({ "tag": "v2.0.0" }))?;
    office.ask("release.delete", json!({ "tag": "v2.0.0" }))?;
    assert_eq!(kind_of(office.ask("release.get", json!({ "tag": "v2.0.0" }))), Some(ErrorKind::NotFound));
    office.ask("release.publish", tag.clone())?;
    let seen = world.call(&office.ben, "release.list", at(json!({})))?;
    assert_eq!(names(&seen["items"], "tag"), ["v1.0.0"]);
    assert_eq!(kind_of(office.ask("release.delete", tag)), Some(ErrorKind::Conflict));
    let late = json!({ "tag": "v1.0.0", "prerelease": false });
    assert_eq!(kind_of(office.ask("release.update", late)), Some(ErrorKind::Conflict));
    office.ask("release.update", json!({ "tag": "v1.0.0", "notes": "Hello again" }))?;
    Ok(())
}

#[test]
fn only_public_repositories_are_found_by_strangers() -> TestResult {
    let office = Office::open("read")?;
    let world = &office.world;
    for name in ["tool-one", "tool-two", "hidden-tool"] {
        let shown = if name == "hidden-tool" { "private" } else { "public" };
        world.call(&office.ana, "repo.create", json!({ "org": "acme", "name": name, "visibility": shown }))?;
    }
    let give = json!({ "org": "acme", "repo": "tool-one", "account": "ben", "role": "read" });
    world.call(&office.ana, "collaborator.set", give)?;
    let eve = world.person("eve")?;
    let mut found = Vec::new();
    let mut after = Value::Null;
    loop {
        let page = world.call(&eve, "repo.search", json!({ "name": "tool", "limit": 1, "after": after }))?;
        assert!(!page.to_string().contains("ben"), "a stranger sees who works there: {page}");
        found.extend(names(&page["items"], "name").iter().map(|name| (*name).to_string()));
        after = page["next"].clone();
        if after.is_null() {
            break;
        }
    }
    found.sort();
    assert_eq!(found, ["tool-one", "tool-two"]);
    world.call(&office.ana, "repo.delete", json!({ "org": "acme", "repo": "tool-one" }))?;
    let left = world.call(&eve, "repo.search", json!({ "name": "tool" }))?;
    assert_eq!(names(&left["items"], "name"), ["tool-two"]);
    Ok(())
}

#[test]
fn a_search_finds_what_can_be_opened_and_looks_only_so_far() -> TestResult {
    let world = World::new()?;
    let (olga, eve) = (world.admin("olga")?, world.person("eve")?);
    let (ana, spam) = (world.person("ana")?, world.person("spam")?);
    let public = |org: &str, name: &str| json!({ "org": org, "name": name, "visibility": "public" });
    for number in 0..40 {
        world.call(&spam, "repo.create", public("spam", &format!("tool-{number}")))?;
    }
    world.call(&ana, "repo.create", public("ana", "tool"))?;
    let search = |limit: usize| -> Any<(Vec<String>, usize, usize)> {
        let (mut found, mut pages, mut most, mut after) = (Vec::new(), 0, 0, Value::Null);
        loop {
            world.reads.take();
            let ask = json!({ "name": "tool", "limit": limit, "after": after });
            let page = world.call(&eve, "repo.search", ask)?;
            most = most.max(world.reads.take().values().sum());
            pages += 1;
            assert!(items(&page["items"]).len() <= limit);
            found.extend(names(&page["items"], "name").iter().map(|name| (*name).to_string()));
            after = page["next"].clone();
            if after.is_null() {
                return Ok((found, pages, most));
            }
        }
    };
    assert_eq!(search(50)?.0.len(), 41);
    let suspend = json!({ "org": "spam", "suspend": "it sent spam" });
    world.call(&olga, "org.administer", suspend)?;
    let get = json!({ "org": "spam", "repo": "tool-1" });
    assert_eq!(kind_of(world.call(&eve, "repo.get", get)), Some(ErrorKind::NotFound));
    let (found, pages, _) = search(50)?;
    assert_eq!((found.len(), pages), (1, 1), "repositories of a suspended organization: {found:?}");
    let (found, _, most) = search(1)?;
    assert_eq!(found.len(), 1);
    assert!(most <= 100, "one page read {most} records");
    world.call(&olga, "org.administer", json!({ "org": "spam", "resume": true }))?;
    assert_eq!(search(7)?.0.len(), 41);
    Ok(())
}

#[test]
fn image_tags_and_versions_are_listed_page_by_page() -> TestResult {
    let office = Office::open("write")?;
    let (world, who) = (&office.world, &office.ana.caller);
    let service = &world.service;
    for image in ["main", "tools/cli"] {
        let name = ImageName { org: "acme", repo: "app", image };
        let id = service.start_image_upload(who, name, world.now())?;
        service.append_image_upload(who, name, &id, 0, b"{}", world.now())?;
        let digest = format!("sha256:{}", sha256_hex(b"{}"));
        service.finish_image_upload(who, name, &id, &digest, world.now())?;
        for tag in ["v1", "v2", "v3"] {
            let raw = json!({
                "schemaVersion": 2, "mediaType": "application/vnd.oci.image.manifest.v1+json",
                "config": { "mediaType": "x/config", "digest": digest, "size": 2 },
                "layers": [], "annotations": { "tag": tag },
            });
            service.put_image_manifest(who, name, tag, None, raw.to_string().as_bytes(), world.now())?;
        }
    }
    let mut found = Vec::new();
    let mut after = Value::Null;
    loop {
        let page = office.ask("image.list", json!({ "limit": 2, "after": after }))?;
        for one in items(&page["items"]) {
            found.push(format!("{}:{}", one["image"].as_str().unwrap_or("?"), one["tag"].as_str().unwrap_or("?")));
        }
        after = page["next"].clone();
        if after.is_null() {
            break;
        }
    }
    found.sort();
    assert_eq!(found, ["main:v1", "main:v2", "main:v3", "tools/cli:v1", "tools/cli:v2", "tools/cli:v3"]);
    let versions = office.ask("image.manifests", json!({ "image": "tools/cli" }))?;
    assert_eq!(items(&versions["items"]).len(), 3);
    office.ask("image.delete", json!({ "image": "tools/cli", "reference": "v2" }))?;
    let versions = office.ask("image.manifests", json!({ "image": "tools/cli" }))?;
    assert_eq!(items(&versions["items"]).len(), 3, "a version went away with its tag");
    Ok(())
}

#[test]
fn a_webhook_for_an_event_that_does_not_exist_is_refused() -> TestResult {
    let office = Office::open("write")?;
    let hook = |events: Value| json!({ "url": "https://example.com/hook", "events": events });
    for good in [json!(["*"]), json!(["review.*", "ref.changed"])] {
        office.ask("webhook.set", hook(good))?;
    }
    for wrong in [json!([]), json!(["reviews.*"]), json!(["ref.changed", "pushed"])] {
        let refused = office.ask("webhook.set", hook(wrong.clone()));
        assert_eq!(kind_of(refused), Some(ErrorKind::Invalid), "{wrong} was taken");
    }
    Ok(())
}

#[test]
fn a_stopped_run_ends_at_once_and_a_removed_runner_loses_its_job() -> TestResult {
    let office = Office::open("write")?;
    let world = &office.world;
    let (one, two) = (runner(world, &office.ana, "one", false)?, runner(world, &office.ana, "two", false)?);
    let tip = office.change(office.base, &[("oak.toml", Some(PROJECT))])?;
    office.land(&office.ana, tip)?;
    let job = one.need(world)?;
    let number = json!({ "number": job.job.run });
    assert_eq!(office.ask("run.cancel", number.clone())?["state"], "cancelled");
    let told = world.call(&one.who, "runner.renew", json!({ "place": one.place(&job) }));
    assert!(told.is_err() || told.is_ok_and(|told| told["keep_going"] == false), "it was not told to stop");
    assert!(one.end(world, &job, 0).is_err(), "a stopped run was finished");
    assert_eq!(office.ask("run.get", number.clone())?["state"], "cancelled");
    assert_eq!(office.ask("run.cancel", number.clone())?["state"], "cancelled");

    office.ask("run.retry", number.clone())?;
    let job = one.need(world)?;
    let listed = world.call(&office.ana, "runner.list", json!({ "org": "acme" }))?;
    assert_eq!(names(&listed["items"], "name"), ["one", "two"]);
    let place = json!({ "org": "acme", "name": "one" });
    world.call(&office.ana, "runner.remove", place.clone())?;
    assert!(one.lease(world).is_err(), "a removed runner still gets work");
    assert!(one.end(world, &job, 0).is_err(), "a removed runner finished a job");
    world.advance(600);
    world.service.reclaim_lost_jobs(world.now())?;
    let again = two.need(world)?;
    assert_eq!(again.job.run, job.job.run);
    two.end(world, &again, 0)?;
    assert_eq!(office.ask("run.get", number)?["state"], "passed");
    assert_eq!(kind_of(world.call(&office.ana, "runner.remove", place)), Some(ErrorKind::NotFound));
    Ok(())
}

#[test]
fn a_hosted_runner_belongs_to_the_operator() -> TestResult {
    let office = Office::open("write")?;
    let world = &office.world;
    let olga = world.admin("olga")?;
    let key = oaktree_crypto::HybridKeypair::generate()?.public_key();
    let set = json!({ "name": "big", "public_key": key, "labels": ["linux"], "paused": true });
    assert_eq!(kind_of(world.call(&office.ana, "hosted_runner.set", set.clone())), Some(ErrorKind::Forbidden));
    let made = world.call(&olga, "hosted_runner.set", set)?;
    assert_eq!((&made["org_id"], &made["paused"]), (&Value::Null, &json!(true)));
    let listed = world.call(&olga, "hosted_runner.list", json!({}))?;
    assert_eq!(names(&listed["items"], "name"), ["big"]);
    let own = world.call(&office.ana, "runner.list", json!({ "org": "acme" }))?;
    assert_eq!(own["items"], json!([]), "an organization sees the operator's runners");
    world.call(&olga, "hosted_runner.remove", json!({ "name": "big" }))?;
    assert_eq!(world.call(&olga, "hosted_runner.list", json!({}))?["items"], json!([]));
    Ok(())
}
