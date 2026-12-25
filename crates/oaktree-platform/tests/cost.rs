mod support;

use oaktree_crypto::ObjectId;
use serde_json::json;
use support::office::{Office, at};
use support::{Any, TestResult, World};

const ROUNDS: usize = 8;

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
