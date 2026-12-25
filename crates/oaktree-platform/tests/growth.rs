mod support;

use serde_json::{Value, json};
use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use support::counted::ByKind;
use support::office::{Office, at};
use support::runner::{TestRunner, runner};
use support::{Any, TestResult};

const ROUNDS: usize = 40;
const WARM: usize = 4;
const SLACK: usize = 5;
const UP_TO_THE_QUOTA: [(&str, &str); 1] = [("repo.create", "sys.org_repos")];

struct Work<'a> {
    office: &'a Office,
    runner: &'a TestRunner,
    round: usize,
    read: &'a RefCell<BTreeMap<String, Vec<ByKind>>>,
}

impl Work<'_> {
    fn measured<T>(&self, name: &str, work: impl FnOnce() -> Any<T>) -> Any<T> {
        self.office.world.reads.take();
        let made = work().map_err(|error| format!("{name} in round {}: {error}", self.round))?;
        let mut all = self.read.borrow_mut();
        let rounds = all.entry(name.to_string()).or_default();
        rounds.resize(self.round + 1, ByKind::new());
        for (kind, count) in self.office.world.reads.take() {
            let most = rounds[self.round].entry(kind).or_default();
            *most = count.max(*most);
        }
        Ok(made)
    }

    fn call(&self, name: &str, input: Value) -> Any<Value> {
        self.measured(name, || Ok(self.office.world.call(&self.office.ana, name, input)?))
    }

    fn ask(&self, name: &str, input: Value) -> Any<Value> {
        self.call(name, at(input))
    }

    fn ben(&self, name: &str, input: Value) -> Any<Value> {
        self.measured(name, || Ok(self.office.world.call(&self.office.ben, name, at(input))?))
    }

    fn tip(&self) -> Any<Value> {
        self.ask("ref.get", json!({ "revision": "main" }))
    }

    fn changed(&self, path: &str) -> Any<Value> {
        let text = format!("{} {path}\n", self.round);
        let edits = json!([{ "do": "write", "path": path, "content": text }]);
        let message = format!("Change {path} in round {}", self.round);
        let made = self.ask("change.commit", json!({ "message": message, "edits": edits }))?;
        Ok(made["changes"].clone())
    }

    fn a_review(&self, path: &str) -> Any<(Value, Value)> {
        let changes = self.changed(path)?;
        let review = json!({ "title": path, "branch": "main", "changes": changes, "reviewers": ["ben"] });
        let number = self.ask("review.create", review)?["number"].clone();
        Ok((number, changes))
    }

    fn issues_and_plans(&self) -> TestResult {
        let round = self.round;
        let issue = json!({ "title": format!("Issue {round}"), "labels": ["bug"], "assignees": ["ben"] });
        let number = self.ask("issue.create", issue)?["number"].clone();
        let one = json!({ "number": number });
        let said = self.ask("issue.comment", json!({ "number": number, "body": "Seen it" }))?;
        self.ask("issue.edit_comment", json!({ "number": number, "id": said["id"], "body": "Fixed it" }))?;
        self.ask("issue.list_comments", json!({ "number": number, "limit": 3 }))?;
        self.ask("issue.update", json!({ "number": number, "labels": ["bug", "slow"] }))?;
        self.ask("issue.get", one)?;
        for filter in [json!({}), json!({ "label": "bug" }), json!({ "assignee": "ben" })] {
            let mut list = filter;
            list["limit"] = json!(3);
            self.ask("issue.list", list)?;
        }
        self.ask("campaign.set", json!({ "title": format!("Plan {round}"), "issues": [number] }))?;
        self.ask("campaign.list", json!({ "limit": 3 }))?;
        Ok(())
    }

    fn reviews(&self) -> TestResult {
        let round = self.round;
        self.a_review(&format!("open/{round}.txt"))?;
        let (number, changes) = self.a_review(&format!("done/{round}.txt"))?;
        let one = json!({ "number": number });
        let comment = json!({ "number": number, "body": "Why?", "path": format!("done/{round}.txt"), "line": 1 });
        let said = self.ben("review.comment", comment)?;
        self.ben("review.resolve_comment", json!({ "number": number, "id": said["id"], "resolved": true }))?;
        self.ask("review.list_comments", json!({ "number": number, "limit": 3 }))?;
        let verdict = json!({ "number": number, "verdict": "approve", "head": changes[0] });
        self.ben("review.verdict", verdict)?;
        self.ask("review.get", one.clone())?;
        self.ask("review.diff", one.clone())?;
        self.ask("review.list", json!({ "state": "open", "limit": 3 }))?;
        self.ask("review.list", json!({ "author": "ana", "limit": 3 }))?;
        self.ask("review.land", one)?;
        let (closed, _) = self.a_review(&format!("closed/{round}.txt"))?;
        self.ask("review.update", json!({ "number": closed, "state": "closed" }))?;
        let (queued, _) = self.a_review(&format!("queued/{round}.txt"))?;
        let queue = |on: bool| self.ask("repo.set_policy", json!({ "policy": { "merge_queue": on } }));
        queue(true)?;
        self.ask("review.queue", json!({ "number": queued }))?;
        self.ask("review.show_queue", json!({}))?;
        self.measured("the queue", || {
            Ok(self.office.world.service.work_on_branches(self.office.world.now())?)
        })?;
        queue(false)?;
        Ok(())
    }

    fn landings(&self) -> TestResult {
        let round = self.round;
        let changes = self.changed(&format!("work/{round}.txt"))?;
        self.ask("change.land", json!({ "branch": "main", "changes": changes }))?;
        let tip = self.tip()?;
        let revision = json!({ "revision": "main", "limit": 3 });
        self.ask("change.log", revision.clone())?;
        self.ask("change.history", revision)?;
        self.ask("change.get", json!({ "revision": tip }))?;
        self.ask("change.log", json!({ "revision": "main", "path": "a.txt", "limit": 3 }))?;
        self.ask("tree.list", json!({ "revision": "main", "path": "work" }))?;
        self.ask("file.read", json!({ "revision": "main", "path": "a.txt" }))?;
        self.ask("file.blame", json!({ "revision": "main", "path": "a.txt" }))?;
        self.ask("ref.set", json!({ "name": format!("heads/side{round}"), "target": tip }))?;
        self.ask("ref.set", json!({ "name": format!("tags/t{round}"), "target": tip }))?;
        self.ask("ref.list", json!({ "prefix": "heads/", "limit": 3 }))?;
        self.ask("ref.history", json!({ "limit": 3 }))?;
        self.ask("change.revert", json!({ "change": tip, "land": true }))?;
        self.ask("contribution.list", json!({ "actor": "ana", "limit": 3 }))?;
        Ok(())
    }

    fn runs(&self) -> TestResult {
        let world = &self.office.world;
        let run = self.ask("run.start", json!({}))?[0]["number"].clone();
        self.ask("run.get", json!({ "number": run }))?;
        let leased = self.measured("runner.lease", || self.runner.need(world))?;
        self.measured("runner.renew", || {
            let place = json!({ "place": self.runner.place(&leased) });
            Ok(world.call(&self.runner.who, "runner.renew", place)?)
        })?;
        self.measured("runner.finish", || Ok(self.runner.end(world, &leased, 0)?))?;
        self.ask("run.list", json!({ "limit": 3 }))?;
        self.ask("job.stats", json!({ "limit": 3 }))?;
        self.ask("run.cancel", json!({ "number": run }))?;
        self.measured("lost jobs", || Ok(world.service.reclaim_lost_jobs(world.now())?))?;
        Ok(())
    }

    fn releases(&self) -> TestResult {
        let tag = format!("v1.{}.0", self.round);
        let one = json!({ "tag": tag });
        self.ask("release.create", one.clone())?;
        self.ask("release.publish", one.clone())?;
        self.ask("release.get", one)?;
        self.ask("release.get", json!({ "tag": "latest" }))?;
        self.ask("release.list", json!({ "limit": 3 }))?;
        let samples = json!({
            "name": "startup", "change": self.tip()?, "better": "lower", "unit": "ms", "samples": [5.0],
        });
        self.ask("metric.record", samples)?;
        self.ask("metric.list", json!({ "limit": 3 }))?;
        Ok(())
    }

    fn deployments(&self) -> TestResult {
        self.ask("environment.set", json!({ "name": format!("place{}", self.round), "rules": {} }))?;
        self.ask("environment.list", json!({ "limit": 3 }))?;
        let started = self.ask("deployment.start", json!({ "environment": "live" }))?["number"].clone();
        self.ask("deployment.get", json!({ "number": started }))?;
        self.ask("deployment.report", json!({ "number": started, "percent": 100 }))?;
        self.ask("deployment.list", json!({ "limit": 3 }))?;
        Ok(())
    }

    fn agents(&self) -> TestResult {
        let round = self.round;
        let lease = json!({ "paths": [format!("lease/{round}")], "objective": "Tidy" });
        let lease = self.ask("lease.take", lease)?["id"].clone();
        self.ask("lease.renew", json!({ "id": lease }))?;
        self.ask("lease.release", json!({ "id": lease }))?;
        let goals = json!([{ "name": "size", "better": "lower" }]);
        let start = json!({ "title": "Make it small", "branch": "main", "goals": goals });
        let number = self.ask("experiment.start", start)?["number"].clone();
        let tried = json!([{ "idea": "less", "failure": format!("too big {round}") }]);
        self.ask("experiment.submit", json!({ "number": number, "attempts": tried }))?;
        self.ask("experiment.get", json!({ "number": number }))?;
        self.ask("experiment.list", json!({ "limit": 3 }))?;
        self.call("token.create", json!({ "ttl_seconds": 7200 }))?;
        self.call("token.list", json!({ "limit": 3 }))?;
        Ok(())
    }

    fn organizations(&self) -> TestResult {
        let round = self.round;
        self.office.world.person(&format!("p{round}"))?;
        let invite = json!({ "org": "acme", "account": format!("p{round}"), "role": "read" });
        self.call("member.set", invite)?;
        self.call("member.list", json!({ "org": "acme", "limit": 3 }))?;
        self.call("invitation.pending", json!({ "org": "acme", "limit": 3 }))?;
        let team = json!({ "org": "acme", "slug": format!("team{round}"), "members": [] });
        self.call("team.set", team)?;
        self.call("team.list", json!({ "org": "acme", "limit": 3 }))?;
        self.call("repo.create", json!({ "org": "acme", "name": format!("r{round}") }))?;
        self.call("repo.list", json!({ "org": "acme", "limit": 3 }))?;
        self.ask("repo.get", json!({}))?;
        self.ask("repo.update", json!({ "description": format!("round {round}") }))?;
        self.call("org.create", json!({ "slug": format!("org{round}") }))?;
        self.call("org.list", json!({ "limit": 3 }))?;
        let secret = json!({ "name": format!("KEY{round}"), "value": "a long enough value" });
        self.ask("secret.set", secret)?;
        self.ask("secret.list", json!({ "limit": 3 }))?;
        Ok(())
    }
}

#[test]
fn everyday_work_costs_the_same_however_much_there_already_is() -> TestResult {
    let mut office = Office::open("write")?;
    let project = "[pipelines.test]\non = ['review', 'land', 'manual']\n\
                   [pipelines.test.jobs.unit]\nrun = ['true']\n\
                   [pipelines.ship]\non = ['deploy']\n[pipelines.ship.jobs.ship]\nrun = ['true']\n";
    let base = office.change(office.base, &[("oak.toml", Some(project))])?;
    office.land(&office.ana, base)?;
    office.ask("environment.set", json!({ "name": "live", "rules": {} }))?;
    let read = RefCell::new(BTreeMap::new());
    for round in 0..ROUNDS {
        office.world.renew(&mut office.ana)?;
        office.world.renew(&mut office.ben)?;
        let runner = runner(&office.world, &office.ana, "worker", false)?;
        let work = Work { office: &office, runner: &runner, round, read: &read };
        work.issues_and_plans()?;
        work.landings()?;
        work.reviews()?;
        work.runs()?;
        work.releases()?;
        work.deployments()?;
        work.agents()?;
        work.organizations()?;
        let world = &office.world;
        oaktree_auth::sweep_expired(world.service.catalog(), world.now())?;
    }
    let read = read.into_inner();
    let most = |rounds: &[ByKind], kind: &str| {
        rounds.iter().filter_map(|round| round.get(kind)).max().copied().unwrap_or(0)
    };
    let mut slower = Vec::new();
    for (name, rounds) in &read {
        let (early, late) = (&rounds[WARM..WARM * 2], &rounds[ROUNDS - WARM..]);
        let kinds: BTreeSet<&String> = late.iter().flat_map(BTreeMap::keys).collect();
        for kind in kinds {
            let (before, after) = (most(early, kind), most(late, kind));
            if after > before + SLACK && !UP_TO_THE_QUOTA.contains(&(name, kind)) {
                slower.push(format!("{name}: {before} records of {kind}, later {after}"));
            }
        }
    }
    assert!(slower.is_empty(), "these read more the more there is:\n{}", slower.join("\n"));
    assert!(read.len() > 70, "only {} operations were tried", read.len());
    Ok(())
}
