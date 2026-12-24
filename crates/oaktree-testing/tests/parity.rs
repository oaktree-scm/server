use oaktree_testing::Any;
use serde::Deserialize;
use std::fs;
use std::path::Path;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Parity {
    source: String,
    about: String,
    rows: Vec<Row>,
}

#[derive(Deserialize)]
#[serde(rename_all = "lowercase")]
enum State {
    Met,
    Partly,
    Excluded,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Row {
    #[serde(default)]
    area: Option<String>,
    needs: String,
    state: State,
    tests: Vec<String>,
    limits: Option<String>,
}

fn read_all(folder: &Path, into: &mut String) -> Any<()> {
    for entry in fs::read_dir(folder)? {
        let path = entry?.path();
        if path.is_dir() {
            read_all(&path, into)?;
        } else if path.extension().is_some_and(|kind| kind == "rs") {
            into.push_str(&fs::read_to_string(path)?);
        }
    }
    Ok(())
}

fn is_a_test(source: &str, name: &str) -> bool {
    let called = format!("fn {name}(");
    let mut before = "";
    let mut attributed = false;
    for line in source.lines() {
        if before.starts_with("#[test]") || before.starts_with("#[tokio::test") {
            attributed = true;
        }
        if attributed && line.contains(&called) {
            return true;
        }
        before = line.trim();
        if !before.starts_with("#[") {
            attributed = false;
        }
    }
    false
}

fn check(list: &str) -> Any<()> {
    let crates = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let parity: Parity = serde_json::from_str(&fs::read_to_string(crates.join("..").join(list))?)?;
    assert!(!parity.source.is_empty() && !parity.about.is_empty() && !parity.rows.is_empty());
    let mut wrong = Vec::new();
    for row in &parity.rows {
        let explained = row.limits.is_some();
        let sound = match row.state {
            State::Met => !row.tests.is_empty(),
            State::Partly => !row.tests.is_empty() && explained,
            State::Excluded => row.tests.is_empty() && explained,
        };
        if !sound || row.area.as_ref().is_some_and(String::is_empty) {
            wrong.push(row.needs.clone());
        }
        for test in &row.tests {
            let (package, name) = test.split_once("::").ok_or("name a package and a test")?;
            let mut source = String::new();
            read_all(&crates.join(package), &mut source)?;
            if !is_a_test(&source, name) {
                wrong.push(test.clone());
            }
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
    Ok(())
}

#[test]
fn everything_said_to_be_met_names_tests_that_exist() -> Any<()> {
    check("parity.json")
}

#[test]
fn every_audit_finding_has_a_test() -> Any<()> {
    check("audit.json")
}
