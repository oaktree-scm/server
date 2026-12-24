use oaktree_testing::Any;
use serde::Deserialize;
use std::fs;
use std::collections::HashMap;
use std::path::{Path, PathBuf};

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

struct Source {
    path: PathBuf,
    text: String,
}

fn shipped(folder: &Path, into: &mut Vec<Source>) -> Any<()> {
    for entry in fs::read_dir(folder)? {
        let path = entry?.path();
        let name = path.file_name().unwrap_or_default().to_string_lossy().into_owned();
        if path.is_dir() {
            if !["target", "tests", "oaktree-testing", "oaktree-bench"].contains(&name.as_str()) {
                shipped(&path, into)?;
            }
        } else if name.ends_with(".rs") {
            let text = fs::read_to_string(&path)?;
            let text = text.split("#[cfg(test)]\nmod ").next().unwrap_or_default().to_string();
            into.push(Source { path, text });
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

#[test]
fn nothing_public_is_used_by_tests_alone() -> Any<()> {
    let mut sources = Vec::new();
    shipped(&Path::new(env!("CARGO_MANIFEST_DIR")).join(".."), &mut sources)?;
    let kinds = ["const", "async", "fn", "struct", "enum", "trait", "static", "type"];
    let mut defined: HashMap<&str, (usize, &Path)> = HashMap::new();
    let mut seen: HashMap<&str, usize> = HashMap::new();
    for source in &sources {
        let between = |letter: char| !letter.is_alphanumeric() && letter != '_';
        let words: Vec<&str> =
            source.text.split(between).filter(|word| !word.is_empty()).collect();
        for (at, word) in words.iter().enumerate() {
            *seen.entry(word).or_default() += 1;
            let after = &words[at + 1..];
            let skipped = after.iter().take_while(|word| kinds.contains(word)).count();
            if *word == "pub" && skipped > 0 {
                let name = after.get(skipped).ok_or("no name")?;
                defined.entry(name).or_insert((0, &source.path)).0 += 1;
            }
        }
    }
    assert!(defined.len() > 500, "only {} public names were found", defined.len());
    let mut unused: Vec<String> = defined
        .iter()
        .filter(|(name, (times, _))| seen.get(*name).is_none_or(|seen| seen <= times))
        .map(|(name, (_, path))| format!("{name} in {}", path.display()))
        .collect();
    unused.sort();
    assert!(unused.is_empty(), "{unused:#?}");
    Ok(())
}
