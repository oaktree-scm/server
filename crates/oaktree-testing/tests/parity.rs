use oaktree_testing::Any;
use serde::Deserialize;
use std::fs;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::process::Command;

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

#[derive(Deserialize)]
struct Metadata {
    packages: Vec<Package>,
}

#[derive(Deserialize)]
struct Package {
    name: String,
    manifest_path: PathBuf,
}

fn crates_in(folder: &Path) -> Any<BTreeMap<String, PathBuf>> {
    let mut found = BTreeMap::new();
    for repo in fs::read_dir(folder)? {
        let crates = repo?.path().join("crates");
        if crates.is_dir() {
            for one in fs::read_dir(crates)? {
                let one = one?;
                found.insert(one.file_name().to_string_lossy().into_owned(), one.path());
            }
        }
    }
    Ok(found)
}

fn crates() -> Any<BTreeMap<String, PathBuf>> {
    if let Some(folder) = std::env::var_os("OAK_CHECKOUTS") {
        return crates_in(Path::new(&folder));
    }
    let told = Command::new(env!("CARGO"))
        .args(["metadata", "--locked", "--format-version", "1"])
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .output()?;
    if !told.status.success() {
        return Err(String::from_utf8_lossy(&told.stderr).into());
    }
    let all: Metadata = serde_json::from_slice(&told.stdout)?;
    let ours = all.packages.into_iter().filter(|package| package.name.starts_with("oaktree-"));
    let folder = |file: PathBuf| file.parent().map(Path::to_path_buf).unwrap_or_default();
    Ok(ours.map(|package| (package.name, folder(package.manifest_path))).collect())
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
            if !["target", "tests"].contains(&name.as_str()) {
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
    let (crates, root) = (crates()?, Path::new(env!("CARGO_MANIFEST_DIR")).join("../.."));
    let parity: Parity = serde_json::from_str(&fs::read_to_string(root.join(list))?)?;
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
            let folder = crates.get(package).ok_or_else(|| format!("there is no {package}"))?;
            read_all(folder, &mut source)?;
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

fn without_imports(text: &str) -> String {
    let mut out = String::new();
    let mut is_import = false;
    for line in text.lines() {
        let start = line.trim_start();
        let start = start.strip_prefix("pub ").or(start.strip_prefix("pub(crate) ")).unwrap_or(start);
        is_import |= start.starts_with("use ");
        if !is_import {
            out.push_str(line);
            out.push('\n');
        }
        is_import &= !line.trim_end().ends_with(';');
    }
    out
}

fn is_word(letter: char) -> bool {
    letter.is_alphanumeric() || letter == '_'
}

fn is_called(before: &str, name: &str, after: &str) -> bool {
    let is_defined = before.trim_end().ends_with("fn");
    let is_named_fully = before.ends_with("::") || after.starts_with("::<");
    let is_passed_on = !before.ends_with('.')
        && (after.starts_with(')') || after.starts_with(',') || after.starts_with(';'));
    let is_a_word_in_text = before.rsplit('\n').next().is_some_and(|line| {
        line.matches('"').count() % 2 == 1 && !line.contains('{')
    });
    let is_kept_in_a_value = name.len() < 4 && is_passed_on;
    !is_defined
        && !is_a_word_in_text
        && !is_kept_in_a_value
        && (after.starts_with('(') || is_named_fully || is_passed_on)
}

#[test]
fn nothing_public_is_used_by_tests_alone() -> Any<()> {
    let mut sources = Vec::new();
    for (name, folder) in crates()? {
        if !["oaktree-testing", "oaktree-bench"].contains(&name.as_str()) {
            shipped(&folder, &mut sources)?;
        }
    }
    for source in &mut sources {
        source.text = without_imports(&source.text);
    }
    let mut functions: BTreeMap<&str, &Path> = BTreeMap::new();
    let mut others: BTreeMap<&str, &Path> = BTreeMap::new();
    let mut called: HashSet<&str> = HashSet::new();
    let mut seen: HashMap<&str, usize> = HashMap::new();
    for source in &sources {
        let mut at = 0;
        let mut before_name = ["", "", ""];
        while let Some(start) = source.text[at..].find(is_word).map(|found| at + found) {
            let rest = &source.text[start..];
            let end = start + rest.find(|letter| !is_word(letter)).unwrap_or(rest.len());
            let word = &source.text[start..end];
            *seen.entry(word).or_default() += 1;
            if is_called(&source.text[..start], word, &source.text[end..]) {
                called.insert(word);
            }
            match before_name {
                [_, "pub", "fn"] | ["pub", "async" | "const", "fn"] => {
                    functions.insert(word, &source.path);
                }
                [_, "pub", "const" | "struct" | "enum" | "trait" | "static" | "type"]
                    if word != "fn" =>
                {
                    others.insert(word, &source.path);
                }
                _ => {}
            }
            before_name = [before_name[1], before_name[2], word];
            at = end;
        }
    }
    assert!(functions.len() > 300 && others.len() > 200, "too few public names were found");
    let uncalled = functions.iter().filter(|(name, _)| !called.contains(*name));
    let unused = others.iter().filter(|(name, _)| seen.get(*name).is_none_or(|seen| *seen < 2));
    let left: Vec<String> =
        uncalled.chain(unused).map(|(name, path)| format!("{name} in {}", path.display())).collect();
    assert!(left.is_empty(), "{left:#?}");
    Ok(())
}
