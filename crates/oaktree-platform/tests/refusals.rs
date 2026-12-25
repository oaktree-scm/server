mod support;

use oaktree_platform::ErrorKind;
use oaktree_platform::operation::Options;
use serde_json::json;
use support::office::Office;
use support::{TestResult, kind_of};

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
