use http::StatusCode;
use oaktree_client::{ClientError, now_ns};
use oaktree_crypto::ObjectId;
use oaktree_platform::maintenance::CHORES;
use oaktree_server::config::Config;
use oaktree_testing::disk::{Dice, seed};
use oaktree_testing::safekeeping::backups_to;
use oaktree_testing::together::{at, founded, join, settle};
use oaktree_testing::{Any, Bench, Person, Server};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

const PEOPLE: [&str; 5] = ["ana", "ben", "cho", "dia", "eli"];
const ORGS: [&str; 2] = ["acme", "beta"];
const LEVELS: [&str; 5] = ["read", "triage", "write", "maintainer", "owner"];
const READ: usize = 1;
const TRIAGE: usize = 2;
const WRITE: usize = 3;
const MAINTAIN: usize = 4;
const OWN: usize = 5;
const CHECKS: usize = 10;
const UNUSED_FOR: Duration = Duration::from_secs(3);
const BACKUP_LAST: &str = "restored from the cluster";

type Files = BTreeMap<String, String>;

#[derive(Debug, Clone)]
struct Commit {
    id: ObjectId,
    parent: Option<usize>,
    files: Files,
}

#[derive(Debug, Clone)]
struct Issue {
    title: String,
    is_open: bool,
    comments: Vec<String>,
}

#[derive(Debug)]
struct Repo {
    id: String,
    org: usize,
    name: String,
    visibility: &'static str,
    is_archived: bool,
    is_deleted: bool,
    helpers: BTreeMap<usize, usize>,
    commits: Vec<Commit>,
    branches: BTreeMap<String, usize>,
    issues: Vec<Issue>,
}

struct Model {
    members: [BTreeMap<usize, usize>; 2],
    repos: Vec<Repo>,
    named: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Fate {
    Fine,
    Refused(StatusCode),
}

struct Trial {
    servers: Vec<Server>,
    away: Option<(tempfile::TempDir, Config)>,
    people: Vec<Vec<Person>>,
    turn: AtomicUsize,
    model: Model,
    dice: Dice,
    bench: Bench,
    done: BTreeMap<&'static str, usize>,
}

impl Model {
    fn owners(&self, org: usize) -> usize {
        self.members[org].values().filter(|level| **level == OWN).count()
    }

    fn level(&self, who: usize, repo: &Repo) -> usize {
        let member = self.members[repo.org].get(&who).copied().unwrap_or(0);
        member.max(repo.helpers.get(&who).copied().unwrap_or(0))
    }

    fn may(&self, who: usize, repo: &Repo, needed: usize) -> Fate {
        let level = self.level(who, repo);
        let is_member = self.members[repo.org].contains_key(&who);
        let sees = match repo.visibility {
            "public" => TRIAGE,
            "internal" if is_member => READ,
            _ => 0,
        };
        let held = level.max(sees);
        if repo.is_deleted || held == 0 {
            return Fate::Refused(StatusCode::NOT_FOUND);
        }
        let is_frozen = repo.is_archived && !(needed == READ || needed == MAINTAIN);
        if held < needed || is_frozen {
            return Fate::Refused(StatusCode::FORBIDDEN);
        }
        Fate::Fine
    }

    fn may_in(&self, who: usize, org: usize, needed: usize) -> Fate {
        match self.members[org].get(&who) {
            None => Fate::Refused(StatusCode::NOT_FOUND),
            Some(level) if *level < needed => Fate::Refused(StatusCode::FORBIDDEN),
            Some(_) => Fate::Fine,
        }
    }

    fn new_name(&mut self, kind: &str) -> String {
        self.named += 1;
        format!("{kind}{}", self.named)
    }
}

fn some_edits(dice: &mut Dice, step: usize) -> Vec<(String, Option<String>)> {
    let mut edits = BTreeMap::new();
    for number in 0..1 + dice.below(3) {
        let path = format!("d{}/f{}.txt", dice.below(3), dice.below(5));
        let is_gone = dice.below(5) == 0;
        edits.insert(path, (!is_gone).then(|| format!("step {step}, {number}\n")));
    }
    edits.into_iter().collect()
}

fn merged(base: &Files, tip: &Files, edits: &[(String, Option<String>)]) -> Option<Files> {
    let mut all = tip.clone();
    for (path, new) in edits {
        let (was, is) = (base.get(path), tip.get(path));
        if was == new.as_ref() || is == new.as_ref() {
            continue;
        }
        if was != is {
            return None;
        }
        match new {
            Some(text) => all.insert(path.clone(), text.clone()),
            None => all.remove(path),
        };
    }
    Some(all)
}

fn is_as_expected(told: &str, answer: &Result<Value, ClientError>, fate: Fate) -> Any<bool> {
    match (answer, fate) {
        (Ok(_), Fate::Fine) => Ok(true),
        (Err(error), Fate::Refused(status)) if error.status() == Some(status.as_u16()) => Ok(false),
        _ => Err(format!("{told}: expected {fate:?}, got {answer:?}").into()),
    }
}

fn landed_id(answer: &Value) -> Any<ObjectId> {
    let receipt = &answer["receipt"]["landed_changeset_id"];
    serde_json::from_value(receipt.clone()).map_err(|_| format!("not landed: {answer}").into())
}

impl Trial {
    async fn open(servers: Vec<Server>, seed: u64) -> Any<Self> {
        let mut people = Vec::new();
        for name in PEOPLE {
            people.push(servers[0].person(name).await?);
        }
        for (org, slug) in ORGS.iter().enumerate() {
            people[org].ask("org.create", json!({ "slug": slug })).await?;
        }
        let mut trial = Self {
            servers,
            away: None,
            people: vec![people],
            turn: AtomicUsize::new(0),
            model: Model {
                members: [BTreeMap::from([(0, OWN)]), BTreeMap::from([(1, OWN)])],
                repos: Vec::new(),
                named: 0,
            },
            dice: Dice::new(seed),
            bench: Bench::default(),
            done: BTreeMap::new(),
        };
        trial.renew()?;
        Ok(trial)
    }

    fn renew(&mut self) -> Any<()> {
        let everywhere = |server| self.people[0].iter().map(|who| at(server, who)).collect();
        self.people = self.servers.iter().map(everywhere).collect::<Any<_>>()?;
        Ok(())
    }

    fn person(&self, who: usize) -> &Person {
        let turn = self.turn.fetch_add(1, Ordering::Relaxed);
        &self.people[turn % self.people.len()][who]
    }

    async fn ask(&self, who: usize, name: &str, repo: usize, extra: Value) -> Result<Value, ClientError> {
        let repo = &self.model.repos[repo];
        let mut input = json!({ "org": ORGS[repo.org], "repo": repo.name });
        if let (Value::Object(input), Value::Object(extra)) = (&mut input, extra) {
            input.extend(extra);
        }
        self.person(who).ask(name, input).await
    }

    async fn step(&mut self, step: usize) -> Any<()> {
        let mut who = self.dice.below(PEOPLE.len());
        let kind = self.dice.below(200);
        if self.model.repos.is_empty() || kind < 4 {
            return self.make_repo(who).await;
        }
        if kind < 14 {
            return self.change_members(who).await;
        }
        let repo = self.dice.below(self.model.repos.len());
        let able: Vec<usize> = (0..PEOPLE.len())
            .filter(|who| self.model.may(*who, &self.model.repos[repo], WRITE) == Fate::Fine)
            .collect();
        if !able.is_empty() && self.dice.below(4) != 0 {
            who = able[self.dice.below(able.len())];
        }
        let told = format!("step {step}, {}, {}", PEOPLE[who], self.model.repos[repo].name);
        match kind {
            14..32 => self.change_repo(who, repo, &told).await,
            32..90 => self.commit(who, repo, step, &told).await,
            90..125 => self.land_late(who, repo, step, &told).await,
            125..142 => self.revert(who, repo, &told).await,
            142..160 => self.change_branches(who, repo, &told).await,
            160..196 => self.change_issues(who, repo, step, &told).await,
            _ => self.shake().await,
        }
    }

    async fn make_repo(&mut self, who: usize) -> Any<()> {
        let org = self.dice.below(ORGS.len());
        let name = self.model.new_name("r");
        let visibility = ["public", "internal", "private"][self.dice.below(3)];
        let input = json!({ "org": ORGS[org], "name": name, "visibility": visibility });
        let answer = self.person(who).ask("repo.create", input).await;
        if is_as_expected("repo.create", &answer, self.model.may_in(who, org, MAINTAIN))? {
            self.model.repos.push(Repo {
                id: answer?["id"].as_str().ok_or("no id")?.to_string(),
                org,
                name,
                visibility,
                is_archived: false,
                is_deleted: false,
                helpers: BTreeMap::new(),
                commits: Vec::new(),
                branches: BTreeMap::new(),
                issues: Vec::new(),
            });
        }
        Ok(())
    }

    async fn change_members(&mut self, who: usize) -> Any<()> {
        let org = self.dice.below(ORGS.len());
        let whom = self.dice.below(PEOPLE.len());
        let level = 1 + self.dice.below(LEVELS.len());
        let held = self.model.members[org].get(&whom).copied();
        let is_last = held == Some(OWN) && self.model.owners(org) == 1;
        let mut fate = self.model.may_in(who, org, OWN);
        let place = json!({ "org": ORGS[org], "account": PEOPLE[whom] });
        if self.dice.below(3) == 0 {
            if fate == Fate::Fine {
                fate = match held {
                    None => Fate::Refused(StatusCode::NOT_FOUND),
                    Some(_) if is_last => Fate::Refused(StatusCode::CONFLICT),
                    Some(_) => Fate::Fine,
                };
            }
            let answer = self.person(who).ask("member.remove", place).await;
            if is_as_expected("member.remove", &answer, fate)? {
                self.model.members[org].remove(&whom);
            }
            return Ok(());
        }
        if fate == Fate::Fine && is_last && level != OWN {
            fate = Fate::Refused(StatusCode::CONFLICT);
        }
        let mut input = place;
        input["role"] = json!(LEVELS[level - 1]);
        let answer = self.person(who).ask("member.set", input).await;
        if is_as_expected("member.set", &answer, fate)? {
            if held.is_none() {
                let from = json!({ "from": ORGS[org] });
                self.person(whom).ask("invitation.answer", from).await?;
            }
            self.model.members[org].insert(whom, level);
        }
        Ok(())
    }

    async fn change_repo(&mut self, who: usize, at: usize, told: &str) -> Any<()> {
        let fate = self.model.may(who, &self.model.repos[at], MAINTAIN);
        match self.dice.below(6) {
            0 => {
                let visibility = ["public", "internal", "private"][self.dice.below(3)];
                let answer = self.ask(who, "repo.update", at, json!({ "visibility": visibility })).await;
                if is_as_expected(&format!("{told}: visibility"), &answer, fate)? {
                    self.model.repos[at].visibility = visibility;
                }
            }
            1 => {
                let is_archived = self.dice.below(3) == 0;
                let answer = self.ask(who, "repo.update", at, json!({ "archived": is_archived })).await;
                if is_as_expected(&format!("{told}: archive"), &answer, fate)? {
                    self.model.repos[at].is_archived = is_archived;
                }
            }
            2 => {
                let name = self.model.new_name("n");
                let answer = self.ask(who, "repo.update", at, json!({ "rename": name })).await;
                if is_as_expected(&format!("{told}: rename"), &answer, fate)? {
                    let old = std::mem::replace(&mut self.model.repos[at].name, name);
                    let place = json!({ "org": ORGS[self.model.repos[at].org], "repo": old });
                    let found = self.person(who).ask("repo.get", place).await?;
                    assert_eq!(found["id"], json!(self.model.repos[at].id), "{told}: old name");
                }
            }
            3 => {
                if self.model.repos[at].is_deleted {
                    return self.bring_back(who, at, told).await;
                }
                if self.dice.below(2) == 0 {
                    let answer = self.ask(who, "repo.delete", at, json!({})).await;
                    if is_as_expected(&format!("{told}: delete"), &answer, fate)? {
                        self.model.repos[at].is_deleted = true;
                    }
                }
            }
            _ => {
                let whom = self.dice.below(PEOPLE.len());
                let level = self.dice.below(MAINTAIN + 1);
                let has_one = self.model.repos[at].helpers.contains_key(&whom);
                let role = level.checked_sub(1).map(|level| LEVELS[level]);
                let fate = match fate {
                    Fate::Fine if role.is_none() && !has_one => Fate::Refused(StatusCode::NOT_FOUND),
                    other => other,
                };
                let input = json!({ "account": PEOPLE[whom], "role": role });
                let answer = self.ask(who, "collaborator.set", at, input).await;
                if is_as_expected(&format!("{told}: collaborator"), &answer, fate)? {
                    let helpers = &mut self.model.repos[at].helpers;
                    match level {
                        0 => helpers.remove(&whom),
                        level => helpers.insert(whom, level),
                    };
                }
            }
        }
        Ok(())
    }

    async fn bring_back(&mut self, who: usize, at: usize, told: &str) -> Any<()> {
        let repo = &self.model.repos[at];
        let fate = self.model.may_in(who, repo.org, MAINTAIN);
        let input = json!({ "org": ORGS[repo.org], "repo_id": repo.id });
        let answer = self.person(who).ask("repo.restore", input).await;
        if is_as_expected(&format!("{told}: restore"), &answer, fate)? {
            self.model.repos[at].is_deleted = false;
        }
        Ok(())
    }

    fn some_branch(&mut self, at: usize) -> String {
        let all: Vec<String> = self.model.repos[at].branches.keys().cloned().collect();
        all.get(self.dice.below(all.len())).cloned().unwrap_or_else(|| "main".to_string())
    }

    fn note_landed(&mut self, at: usize, branch: &str, id: ObjectId, files: Files) {
        let repo = &mut self.model.repos[at];
        let parent = repo.branches.get(branch).copied();
        repo.commits.push(Commit { id, parent, files });
        repo.branches.insert(branch.to_string(), repo.commits.len() - 1);
    }

    fn tip(&self, at: usize, branch: &str) -> Option<&Commit> {
        let repo = &self.model.repos[at];
        repo.branches.get(branch).map(|tip| &repo.commits[*tip])
    }

    async fn commit(&mut self, who: usize, at: usize, step: usize, told: &str) -> Any<()> {
        let branch = self.some_branch(at);
        let before = self.tip(at, &branch).map(|tip| tip.files.clone()).unwrap_or_default();
        let mut edits = some_edits(&mut self.dice, step);
        edits.retain(|(path, text)| text.is_some() || before.contains_key(path));
        if edits.is_empty() {
            return Ok(());
        }
        let told = format!("{told}: commit {edits:?} to {branch}");
        let wanted: Vec<Value> = edits
            .iter()
            .map(|(path, text)| match text {
                Some(text) => json!({ "do": "write", "path": path, "content": text }),
                None => json!({ "do": "delete", "path": path }),
            })
            .collect();
        let input = json!({ "message": told, "edits": wanted, "branch": branch, "land": true });
        let answer = self.ask(who, "change.commit", at, input).await;
        if is_as_expected(&told, &answer, self.model.may(who, &self.model.repos[at], WRITE))? {
            let id = landed_id(&answer?["landing"]).map_err(|e| format!("{told}: {e}"))?;
            let files = merged(&before, &before, &edits).ok_or("a conflict with itself")?;
            self.note_landed(at, &branch, id, files);
        }
        Ok(())
    }

    async fn land_late(&mut self, who: usize, at: usize, step: usize, told: &str) -> Any<()> {
        let Some(mut base) = self.model.repos[at].branches.get("main").copied() else {
            return Ok(());
        };
        for _ in 0..self.dice.below(5) {
            base = self.model.repos[at].commits[base].parent.unwrap_or(base);
        }
        let base = self.model.repos[at].commits[base].clone();
        let mut edits = some_edits(&mut self.dice, step);
        edits.retain(|(path, text)| text.is_some() || base.files.contains_key(path));
        if edits.is_empty() {
            return Ok(());
        }
        let told = format!("{told}: land {edits:?} on {}", base.id);
        let fate = self.model.may(who, &self.model.repos[at], WRITE);
        let files: Vec<(&str, Option<&[u8]>)> =
            edits.iter().map(|(path, text)| (path.as_str(), text.as_ref().map(String::as_bytes))).collect();
        let person = self.person(who);
        self.bench.know(base.id, self.depth_of(at, base.id));
        let made = self.bench.change(&person.name, &person.key, Some(base.id), &files, &told)?;
        let repo = &self.model.repos[at];
        let sent = person
            .client
            .upload_objects(ORGS[repo.org], &repo.name, made.frames.into_iter().map(Ok))
            .await;
        if let Err(error) = sent {
            let may_send = self.model.may(who, repo, TRIAGE);
            is_as_expected(&format!("{told}: upload"), &Err(error), may_send)?;
            return Ok(());
        }
        let answer = self.ask(who, "change.land", at, json!({ "branch": "main", "changes": [made.id] })).await;
        if !is_as_expected(&told, &answer, fate)? {
            return Ok(());
        }
        let answer = answer?;
        let tip = self.tip(at, "main").ok_or("no tip")?.files.clone();
        match merged(&base.files, &tip, &edits) {
            Some(files) if files != tip => {
                self.count("late landings");
                let id = landed_id(&answer).map_err(|e| format!("{told}: {e}"))?;
                self.note_landed(at, "main", id, files);
            }
            Some(_) => {
                if let Ok(id) = landed_id(&answer) {
                    self.note_landed(at, "main", id, tip);
                }
            }
            None => {
                self.count("conflicts");
                assert_eq!(answer["status"], "conflicted", "{told}");
            }
        }
        Ok(())
    }

    fn depth_of(&self, at: usize, id: ObjectId) -> u64 {
        let commits = &self.model.repos[at].commits;
        let start = commits.iter().position(|commit| commit.id == id);
        let parents = std::iter::successors(start, |at| commits[*at].parent);
        parents.count() as u64 - 1
    }

    async fn revert(&mut self, who: usize, at: usize, told: &str) -> Any<()> {
        let branch = self.some_branch(at);
        let Some(mut bad) = self.model.repos[at].branches.get(&branch).copied() else {
            return Ok(());
        };
        for _ in 0..self.dice.below(4) {
            bad = self.model.repos[at].commits[bad].parent.unwrap_or(bad);
        }
        let repo = &self.model.repos[at];
        let bad = repo.commits[bad].clone();
        let before = bad.parent.map(|at| repo.commits[at].files.clone()).unwrap_or_default();
        let paths = before.keys().chain(bad.files.keys());
        let mut undo: Vec<(String, Option<String>)> = paths
            .filter(|path| before.get(*path) != bad.files.get(*path))
            .map(|path| (path.clone(), before.get(path).cloned()))
            .collect();
        undo.sort();
        undo.dedup();
        let told = format!("{told}: revert {} on {branch}", bad.id);
        let input = json!({ "change": bad.id, "branch": branch, "land": true });
        let answer = self.ask(who, "change.revert", at, input).await;
        if !is_as_expected(&told, &answer, self.model.may(who, repo, WRITE))? {
            return Ok(());
        }
        let answer = answer?;
        let tip = self.tip(at, &branch).ok_or("no tip")?.files.clone();
        let expected = merged(&bad.files, &tip, &undo);
        let status = answer["status"].as_str().unwrap_or_default();
        match expected {
            None => assert_eq!(status, "conflicted", "{told}: {answer}"),
            Some(files) if files == tip => assert_eq!(status, "nothing_to_do", "{told}: {answer}"),
            Some(files) => {
                self.count("reverts");
                let id = landed_id(&answer["landing"]).map_err(|e| format!("{told}: {e}"))?;
                self.note_landed(at, &branch, id, files);
            }
        }
        Ok(())
    }

    async fn change_branches(&mut self, who: usize, at: usize, told: &str) -> Any<()> {
        let fate = self.model.may(who, &self.model.repos[at], WRITE);
        let branch = self.some_branch(at);
        if branch != "main" && self.dice.below(2) == 0 {
            let held = self.tip(at, &branch).map(|tip| tip.id);
            let input = json!({ "name": format!("heads/{branch}"), "expected": held });
            let answer = self.ask(who, "ref.set", at, input).await;
            if is_as_expected(&format!("{told}: delete {branch}"), &answer, fate)? {
                self.model.repos[at].branches.remove(&branch);
            }
            return Ok(());
        }
        let commits = self.model.repos[at].commits.len();
        if commits == 0 {
            return Ok(());
        }
        let from = self.dice.below(commits);
        let name = self.model.new_name("b");
        let target = self.model.repos[at].commits[from].id;
        let input = json!({ "name": format!("heads/{name}"), "target": target });
        let answer = self.ask(who, "ref.set", at, input).await;
        if is_as_expected(&format!("{told}: branch at {target}"), &answer, fate)? {
            self.model.repos[at].branches.insert(name, from);
        }
        Ok(())
    }

    async fn change_issues(&mut self, who: usize, at: usize, step: usize, told: &str) -> Any<()> {
        let fate = self.model.may(who, &self.model.repos[at], TRIAGE);
        let count = self.model.repos[at].issues.len();
        let which = self.dice.below(count);
        let number = json!(which + 1);
        match self.dice.below(3) {
            1 if count > 0 => {
                let body = format!("comment {step}");
                let input = json!({ "number": number, "body": body });
                let answer = self.ask(who, "issue.comment", at, input).await;
                if is_as_expected(&format!("{told}: comment"), &answer, fate)? {
                    self.model.repos[at].issues[which].comments.push(body);
                }
            }
            2 if count > 0 && fate != Fate::Fine => {
                let answer = self.ask(who, "issue.update", at, json!({ "number": number, "state": "closed" })).await;
                is_as_expected(&format!("{told}: close"), &answer, fate)?;
            }
            2 if count > 0 && self.model.level(who, &self.model.repos[at]) >= TRIAGE => {
                let is_open = self.dice.below(2) == 0;
                let state = if is_open { "open" } else { "closed" };
                let answer = self.ask(who, "issue.update", at, json!({ "number": number, "state": state })).await;
                is_as_expected(&format!("{told}: {state}"), &answer, fate)?;
                self.model.repos[at].issues[which].is_open = is_open;
            }
            _ => {
                let title = format!("issue {step}");
                let answer = self.ask(who, "issue.create", at, json!({ "title": title })).await;
                if is_as_expected(&format!("{told}: issue"), &answer, fate)? {
                    assert_eq!(answer?["number"], json!(count + 1), "{told}");
                    self.model.repos[at].issues.push(Issue {
                        title,
                        is_open: true,
                        comments: Vec::new(),
                    });
                }
            }
        }
        Ok(())
    }

    fn count(&mut self, what: &'static str) {
        *self.done.entry(what).or_default() += 1;
    }

    async fn shake(&mut self) -> Any<()> {
        if self.servers.len() + usize::from(self.away.is_some()) > 1 && self.dice.below(2) == 0 {
            self.count("nodes gone or back");
            return self.change_nodes().await;
        }
        let kind = self.dice.below(if self.servers.len() == 1 && self.away.is_none() { 4 } else { 2 });
        self.count(["collections", "chores", "restarts", "restores"][kind]);
        let which = self.dice.below(self.servers.len());
        match kind {
            0 => {
                for wait in [UNUSED_FOR, Duration::ZERO] {
                    let service = Arc::clone(&self.servers[which].node.app.service);
                    let work = move || service.remove_unused_objects(UNUSED_FOR).map(drop);
                    tokio::task::spawn_blocking(work).await??;
                    tokio::time::sleep(wait).await;
                }
            }
            1 => {
                let service = Arc::clone(&self.servers[which].node.app.service);
                let work = move || CHORES.iter().try_for_each(|chore| (chore.work)(&service, now_ns()).map(drop));
                tokio::task::spawn_blocking(work).await??;
            }
            2 => return self.replace_server(false).await,
            _ => return self.replace_server(true).await,
        }
        Ok(())
    }

    async fn change_nodes(&mut self) -> Any<()> {
        match self.away.take() {
            Some((dir, config)) => self.servers.push(Server::open_in(dir, config).await?),
            None => {
                let which = self.dice.below(self.servers.len());
                self.away = Some(self.servers.remove(which).stop().await);
            }
        }
        self.renew()
    }

    async fn replace_server(&mut self, from_backup: bool) -> Any<()> {
        let server = self.servers.pop().ok_or("no server")?;
        let next = if from_backup {
            let place = tempfile::tempdir()?;
            let rules = backups_to(Some(place.path()), None);
            server.back_up(&rules).await?;
            let next = server.restored(&rules, None).await?;
            self.servers.push(server);
            for server in self.servers.drain(..) {
                server.stop().await;
            }
            next
        } else {
            server.restart().await?
        };
        self.servers.push(next);
        self.renew()
    }

    async fn check(&self) -> Any<()> {
        for (at, repo) in self.model.repos.iter().enumerate() {
            let mut reader = None;
            for (who, name) in PEOPLE.iter().enumerate() {
                let answer = self.ask(who, "repo.get", at, json!({})).await;
                let told = format!("{name} looks at {}", repo.name);
                if is_as_expected(&told, &answer, self.model.may(who, repo, READ))? {
                    reader = Some(who);
                    assert_eq!(answer?["id"], json!(repo.id), "{told}");
                }
            }
            if let Some(reader) = reader {
                self.check_contents(reader, at).await.map_err(|e| format!("{}: {e}", repo.name))?;
            }
        }
        Ok(())
    }

    async fn check_contents(&self, who: usize, at: usize) -> Any<()> {
        let repo = &self.model.repos[at];
        let refs = self.ask(who, "ref.list", at, json!({ "prefix": "heads/" })).await?;
        let seen: BTreeMap<&str, &Value> = refs["items"]
            .as_array()
            .ok_or("no list")?
            .iter()
            .filter_map(|one| Some((one["name"].as_str()?.strip_prefix("heads/")?, &one["target"])))
            .collect();
        let expected: BTreeMap<&str, Value> =
            repo.branches.iter().map(|(name, tip)| (name.as_str(), json!(repo.commits[*tip].id))).collect();
        assert_eq!(seen, expected.iter().map(|(name, id)| (*name, id)).collect(), "{}", repo.name);
        let middle = repo.commits.len() / 2;
        for tip in repo.branches.values().copied().chain((!repo.commits.is_empty()).then_some(middle)) {
            self.check_commit(who, at, tip).await?;
        }
        let listed = self.ask(who, "issue.list", at, json!({ "limit": 100 })).await?;
        assert_eq!(listed["items"].as_array().map(Vec::len), Some(repo.issues.len().min(100)));
        for (number, issue) in repo.issues.iter().enumerate() {
            let number = json!(number + 1);
            let seen = self.ask(who, "issue.get", at, json!({ "number": number })).await?;
            let state = if issue.is_open { "open" } else { "closed" };
            assert_eq!((&seen["title"], &seen["state"]), (&json!(issue.title), &json!(state)));
            let comments = self.ask(who, "issue.list_comments", at, json!({ "number": number })).await?;
            let bodies: Vec<&str> = comments["items"]
                .as_array()
                .ok_or("no list")?
                .iter()
                .filter_map(|comment| comment["body"].as_str())
                .collect();
            assert_eq!(bodies, issue.comments);
        }
        Ok(())
    }

    async fn check_commit(&self, who: usize, at: usize, commit: usize) -> Any<()> {
        let commits = &self.model.repos[at].commits;
        let commit = &commits[commit];
        let mut seen = Files::new();
        let mut folders = vec![None::<String>];
        while let Some(folder) = folders.pop() {
            let place = json!({ "revision": commit.id, "path": folder });
            let Value::Array(items) = self.ask(who, "tree.list", at, place).await? else {
                return Err("no list".into());
            };
            for item in items {
                let name = item["name"].as_str().ok_or("no name")?;
                let path = folder.as_ref().map_or(name.to_string(), |folder| format!("{folder}/{name}"));
                if item.get("tree").is_some() {
                    folders.push(Some(path));
                    continue;
                }
                let place = json!({ "revision": commit.id, "path": path });
                let read = self.ask(who, "file.read", at, place).await?;
                seen.insert(path, read["text"].as_str().ok_or("no text")?.to_string());
            }
        }
        if seen != commit.files {
            return Err(format!("{}: wanted {:?}, found {seen:?}", commit.id, commit.files).into());
        }
        let log = self.ask(who, "change.log", at, json!({ "revision": commit.id, "limit": 100 })).await?;
        let own = std::iter::successors(Some(commit), |commit| commit.parent.map(|at| &commits[at]));
        let expected: Vec<Value> = own.take(100).map(|commit| json!(commit.id)).collect();
        let found: Vec<&Value> =
            log["items"].as_array().ok_or("no log")?.iter().map(|entry| &entry["id"]).collect();
        if found != expected.iter().collect::<Vec<_>>() {
            return Err(format!("{}: the log differs: {found:?} {expected:?}", commit.id).into());
        }
        Ok(())
    }
}

async fn run(servers: Vec<Server>, steps: usize, needed: &[&str]) -> Any<()> {
    let mut trial = Trial::open(servers, seed()).await?;
    for step in 1..=steps {
        trial.step(step).await?;
        if step % (steps / CHECKS) == 0 {
            trial.check().await.map_err(|e| format!("after step {step}: {e}"))?;
        }
    }
    if needed.contains(&BACKUP_LAST) {
        trial.count(BACKUP_LAST);
        trial.replace_server(true).await?;
        trial.check().await.map_err(|e| format!("from the backup: {e}"))?;
    }
    let commits: usize = trial.model.repos.iter().map(|repo| repo.commits.len()).sum();
    let issues: usize = trial.model.repos.iter().map(|repo| repo.issues.len()).sum();
    println!("{} repositories, {commits} changes, {issues} issues, {:?}", trial.model.repos.len(), trial.done);
    for what in ["late landings", "conflicts", "reverts"].iter().chain(needed) {
        assert!(trial.done.contains_key(what), "no {what}");
    }
    for server in trial.servers {
        server.stop().await;
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn random_work_by_many_people_always_matches_a_simple_model() -> Any<()> {
    let needed = ["collections", "chores", "restarts", "restores"];
    run(vec![Server::start().await?], 1500, &needed).await
}

#[tokio::test(flavor = "multi_thread")]
async fn random_work_through_any_node_always_matches_a_simple_model() -> Any<()> {
    let first = founded().await?;
    let others = [join(&first).await?, join(&first).await?];
    settle(&first, 3).await?;
    let servers = std::iter::once(first).chain(others).collect();
    run(servers, 800, &["collections", "nodes gone or back", BACKUP_LAST]).await
}
