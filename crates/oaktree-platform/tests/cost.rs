mod support;

use oaktree_crypto::ObjectId;
use oaktree_platform::Settings;
use serde_json::json;
use support::office::{Office, at};
use support::{Any, TestResult, World};

const ROUNDS: usize = 8;
const CROWD: usize = 32;
const CROWD_ROUNDS: usize = 4;

struct Most {
    commits: usize,
    records: usize,
    bytes: usize,
    reads: usize,
}

fn check(world: &World, what: &str, most: &Most) {
    let (kept, read) = (world.writes.take(), world.reads.take());
    let records: usize = kept.records.values().sum();
    let reads: usize = read.values().sum();
    assert!(kept.most_shards <= 1, "{what} writes in several shards at once: {kept:#?}");
    let fits = kept.commits <= most.commits
        && records <= most.records
        && kept.bytes <= most.bytes
        && reads <= most.reads;
    assert!(fits, "{what} read {reads} records {read:#?} and wrote {records}: {kept:#?}");
}

#[test]
fn a_landing_costs_no_more_than_it_has_to() -> TestResult {
    let Office { world, ana, .. } = Office::open("write")?;
    let tip = || -> Any<ObjectId> {
        let tip = world.call(&ana, "ref.get", at(json!({ "revision": "main" })))?;
        Ok(serde_json::from_value(tip)?)
    };
    for round in 0..ROUNDS {
        let text = format!("{round}\n");
        let paths = [0, 1, 2].map(|part| format!("src/part{part}/file{round}.rs"));
        let files = paths.each_ref().map(|path| (path.as_str(), Some(text.as_str())));
        let parent = tip()?;
        world.writes.take();
        world.reads.take();
        let made = world.change(&ana, "acme", "app", [parent], &files)?;
        check(&world, "an upload", &Most { commits: 1, records: 4, bytes: 1_000, reads: 24 });
        world.call(&ana, "change.land", at(json!({ "branch": "main", "changes": [made] })))?;
        check(&world, "a landing", &Most { commits: 2, records: 16, bytes: 5_500, reads: 90 });
    }
    Ok(())
}

#[test]
fn everyday_work_in_a_repository_stays_in_one_shard() -> TestResult {
    let Office { world, ana, .. } = Office::open("write")?;
    let first = world.call(&ana, "ref.get", at(json!({ "revision": "main" })))?;
    let base: ObjectId = serde_json::from_value(first.clone())?;
    let made = world.change(&ana, "acme", "app", [base], &[("src/new.rs", Some("new\n"))])?;
    let next = world.change(&ana, "acme", "app", [made], &[("src/new.rs", Some("newer\n"))])?;
    let steps = [
        ("review.create", json!({ "title": "New", "branch": "main", "changes": [made] })),
        ("review.comment", json!({ "number": 1, "body": "Good" })),
        ("review.resolve_comment", json!({ "number": 1, "id": 1 })),
        ("review.update", json!({ "number": 1, "changes": [made, next] })),
        ("review.land", json!({ "number": 1 })),
        ("issue.create", json!({ "title": "Broken" })),
        ("issue.comment", json!({ "number": 1, "body": "Still broken" })),
        ("ref.set", json!({ "name": "heads/work", "target": first })),
        ("change.revert", json!({ "branch": "main", "change": next, "land": true })),
    ];
    for (name, input) in steps {
        world.writes.take();
        world.call(&ana, name, at(input)).map_err(|error| format!("{name}: {error}"))?;
        let kept = world.writes.take();
        assert_eq!(kept.most_shards, 1, "{name} writes in several shards at once: {kept:#?}");
    }
    Ok(())
}

#[test]
fn a_crowded_repository_refuses_nobody() -> TestResult {
    let mut settings = Settings::default();
    settings.rates.burst_capacity = 10_000_000;
    let office = Office::with("write", settings)?;
    let work = |person: usize| -> Any<()> {
        for round in 0..CROWD_ROUNDS {
            let name = format!("{person}-{round}");
            let path = format!("d{person}/{round}.txt");
            let landed = office.change(office.base, &[(&path, Some(name.as_str()))])?;
            office.land(&office.ana, landed)?;
            let path = format!("r{person}/{round}.txt");
            let made = office.change(office.base, &[(&path, Some(name.as_str()))])?;
            let review = json!({ "title": name, "branch": "main", "changes": [made] });
            office.ask("review.create", review)?;
            office.ask("issue.create", json!({ "title": name }))?;
            let branch = json!({ "name": format!("heads/work/{name}"), "target": office.base });
            office.ask("ref.set", branch)?;
        }
        Ok(())
    };
    let work = &work;
    let failures: Vec<String> = std::thread::scope(|scope| {
        let crowd: Vec<_> = (0..CROWD)
            .map(|person| scope.spawn(move || work(person).map_err(|error| error.to_string())))
            .collect();
        crowd
            .into_iter()
            .filter_map(|one| one.join().unwrap_or_else(|_| Err("a panic".to_string())).err())
            .collect()
    });
    assert!(failures.is_empty(), "{failures:#?}");
    let all = CROWD * CROWD_ROUNDS;
    for kind in ["issue", "review"] {
        office.ask(&format!("{kind}.get"), json!({ "number": all }))?;
        assert!(office.ask(&format!("{kind}.get"), json!({ "number": all + 1 })).is_err());
    }
    for (person, round) in (0..CROWD).flat_map(|one| (0..CROWD_ROUNDS).map(move |round| (one, round))) {
        let path = format!("d{person}/{round}.txt");
        assert_eq!(office.read("main", &path)?, json!(format!("{person}-{round}")), "{path}");
    }
    Ok(())
}
