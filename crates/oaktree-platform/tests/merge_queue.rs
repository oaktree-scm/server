mod support;

use oaktree_crypto::ObjectId;
use oaktree_derive::TreeStager;
use oaktree_platform::{ErrorKind, PlatformError};
use oaktree_storage::ObjectKind;
use serde_json::{Value, json};
use support::runner::{TestRunner, runner};
use support::{Any, Person, TestResult, World, kind_of};

const PROJECT: &str = "[pipelines.test.jobs.unit]\nrun = ['make test']\n";

struct Setup {
    world: World,
    alice: Person,
    bob: Person,
    worker: TestRunner,
    base: ObjectId,
}

fn at(mut input: Value) -> Value {
    input["org"] = json!("acme");
    input["repo"] = json!("core");
    input
}

fn setup(policy: Value) -> Any<Setup> {
    let world = World::new()?;
    let alice = world.person("alice")?;
    let bob = world.person("bob")?;
    world.call(&alice, "org.create", json!({ "slug": "acme", "display_name": "Acme" }))?;
    world.call(&alice, "repo.create", json!({ "org": "acme", "name": "core" }))?;
    let member = json!({ "account": "bob", "role": "maintainer" });
    world.call(&alice, "collaborator.set", at(member))?;
    let files = [("oak.toml", Some(PROJECT)), ("shared", Some("one\n"))];
    let base = world.change(&alice, "acme", "core", None, &files)?;
    let setup = Setup {
        worker: runner(&world, &alice, "one", false)?,
        world,
        alice,
        bob,
        base,
    };
    setup.land(&setup.alice, base)?;
    setup.settle(|_| false)?;
    setup.world.call(&setup.alice, "repo.set_policy", at(json!({ "policy": policy })))?;
    Ok(setup)
}

impl Setup {
    fn land(&self, who: &Person, change: ObjectId) -> Result<Value, PlatformError> {
        self.world.call(who, "change.land", at(json!({ "branch": "main", "changes": [change] })))
    }

    fn review(&self, who: &Person, files: &[(&str, Option<&str>)]) -> Any<u64> {
        let change = self.world.change(who, "acme", "core", Some(self.base), files)?;
        let review = json!({ "title": "t", "branch": "main", "changes": [change] });
        let review = self.world.call(who, "review.create", at(review))?;
        Ok(review["number"].as_u64().unwrap_or_default())
    }

    fn queue(&self, who: &Person, number: u64) -> Result<Value, PlatformError> {
        self.world.call(who, "review.queue", at(json!({ "number": number })))
    }

    fn state(&self, number: u64) -> Any<(String, String)> {
        let found = self.world.call(&self.alice, "review.get", at(json!({ "number": number })))?;
        let text = |value: &Value| value.as_str().unwrap_or_default().to_string();
        Ok((text(&found["review"]["state"]), text(&found["queue"]["removed_because"])))
    }

    fn holds(&self, tree: &ObjectId, path: &str) -> Any<bool> {
        let path = oaktree_core::RepoPath::new(path)?;
        Ok(TreeStager::new(self.world.service.cas()).file_at(Some(tree), &path)?.is_some())
    }

    fn settle(&self, fails: impl Fn(&dyn Fn(&str) -> bool) -> bool) -> Any<Vec<ObjectId>> {
        let mut tested = Vec::new();
        loop {
            let mut moved = self.world.service.work_on_branches(self.world.now())? > 0;
            while let Some(job) = self.worker.lease(&self.world)? {
                let tree = job.job.tree;
                let bad = fails(&|path| self.holds(&tree, path).unwrap_or(false));
                self.worker.end(&self.world, &job, i32::from(bad))?;
                tested.push(tree);
                moved = true;
            }
            if !moved {
                return Ok(tested);
            }
        }
    }

    fn tip(&self) -> Any<(ObjectId, ObjectId)> {
        let repo = self.world.call(&self.alice, "repo.get", at(json!({})))?;
        let id = repo["id"].as_str().or(repo["repo"]["id"].as_str()).unwrap_or_default();
        let tip = self.world.service.catalog().get_ref(id, "heads/main")?.ok_or("no tip")?;
        Ok((tip, self.world.service.engine().derive_tree_manifest(&tip)?))
    }
}

#[test]
fn reviews_are_tested_together_and_what_lands_is_exactly_what_passed() -> TestResult {
    let setup = setup(json!({ "merge_queue": true }))?;
    let direct = setup.world.change(&setup.alice, "acme", "core", Some(setup.base), &[("x", Some("x"))])?;
    assert_eq!(kind_of(setup.land(&setup.alice, direct)), Some(ErrorKind::Forbidden));
    let mut numbers = Vec::new();
    for index in 0..6 {
        let name = if index == 4 { "broken".to_string() } else { format!("file-{index}") };
        numbers.push(setup.review(&setup.bob, &[(&name, Some("text\n"))])?);
    }
    setup.settle(|holds| holds("broken"))?;
    assert_eq!(setup.tip()?.0, setup.base, "a review landed without being queued");
    for number in &numbers {
        setup.queue(&setup.bob, *number)?;
    }
    let tested = setup.settle(|holds| holds("broken"))?;
    for (index, number) in numbers.iter().enumerate() {
        let (state, reason) = setup.state(*number)?;
        if index == 4 {
            assert_eq!(state, "open");
            assert!(reason.contains("'test' failed in run"), "{reason}");
        } else {
            assert_eq!((state.as_str(), reason.as_str()), ("landed", ""), "review {number}");
        }
    }
    let (_, tree) = setup.tip()?;
    assert!(tested.contains(&tree), "the branch holds files that were never tested");
    assert!(!setup.holds(&tree, "broken")?);
    assert!(tested.len() <= 6, "{} runs for six reviews", tested.len());
    let queue = setup.world.call(&setup.bob, "review.show_queue", at(json!({})))?;
    assert_eq!((&queue["testing"], &queue["waiting"]), (&Value::Null, &json!([])));
    Ok(())
}

#[test]
fn a_conflict_with_a_failing_review_costs_the_next_one_nothing() -> TestResult {
    let setup = setup(json!({ "merge_queue": true }))?;
    let failing = setup.review(&setup.bob, &[("shared", Some("bad\n")), ("broken", Some("x"))])?;
    let good = setup.review(&setup.alice, &[("shared", Some("good\n"))])?;
    let late = setup.review(&setup.bob, &[("shared", Some("late\n"))])?;
    for (who, number) in [(&setup.bob, failing), (&setup.alice, good), (&setup.bob, late)] {
        setup.queue(who, number)?;
    }
    setup.settle(|holds| holds("broken"))?;
    assert!(setup.state(failing)?.1.contains("failed"));
    assert_eq!(setup.state(good)?.0, "landed");
    let (state, reason) = setup.state(late)?;
    assert_eq!(state, "open");
    assert!(reason.contains("conflicts"), "{reason}");
    Ok(())
}

#[test]
fn a_queued_review_lands_only_while_everything_about_it_still_holds() -> TestResult {
    let mut setup = setup(json!({ "merge_queue": true, "approvals_needed": 1 }))?;
    let mut numbers = Vec::new();
    for name in ["a", "b", "c", "d"] {
        numbers.push(setup.review(&setup.bob, &[(name, Some("text\n"))])?);
    }
    let [kept, unapproved, changed, taken] = numbers[..] else {
        return Err("four reviews were expected".into());
    };
    assert_eq!(kind_of(setup.queue(&setup.bob, kept)), Some(ErrorKind::Forbidden));
    let verdict = |number: u64, verdict: &str| -> TestResult {
        let found = setup.world.call(&setup.alice, "review.get", at(json!({ "number": number })))?;
        let head = found["review"]["iterations"][0]["changes"][0].clone();
        let input = at(json!({ "number": number, "verdict": verdict, "head": head }));
        setup.world.call(&setup.alice, "review.verdict", input)?;
        Ok(())
    };
    for number in &numbers {
        verdict(*number, "approve")?;
        setup.queue(&setup.bob, *number)?;
    }
    setup.world.service.work_on_branches(setup.world.now())?;
    verdict(unapproved, "request_changes")?;
    let newer = setup.world.change(&setup.bob, "acme", "core", Some(setup.base), &[("c", Some("other\n"))])?;
    let update = json!({ "number": changed, "changes": [newer] });
    setup.world.call(&setup.bob, "review.update", at(update))?;
    setup.world.call(&setup.bob, "review.unqueue", at(json!({ "number": taken })))?;
    setup.settle(|_| false)?;
    assert_eq!(setup.state(kept)?.0, "landed");
    assert!(setup.state(unapproved)?.1.contains("requested changes"));
    assert_eq!(setup.state(changed)?, ("open".to_string(), "the review changed".to_string()));
    assert_eq!(setup.state(taken)?.1, "bob took it out");

    let last = setup.review(&setup.bob, &[("e", Some("text\n"))])?;
    let found = setup.world.call(&setup.alice, "review.get", at(json!({ "number": last })))?;
    let head = found["review"]["iterations"][0]["changes"][0].clone();
    let input = at(json!({ "number": last, "verdict": "approve", "head": head }));
    setup.world.call(&setup.alice, "review.verdict", input)?;
    setup.queue(&setup.bob, last)?;
    setup.world.service.work_on_branches(setup.world.now())?;
    setup.world.renew(&mut setup.bob)?;
    setup.world.call(&setup.bob, "account.sign_out", json!({}))?;
    setup.settle(|_| false)?;
    let (state, reason) = setup.state(last)?;
    assert_eq!(state, "open", "it landed for someone who ended all their sessions");
    assert!(!reason.is_empty());
    Ok(())
}

#[test]
fn a_branch_that_moved_is_tested_again() -> TestResult {
    let setup = setup(json!({ "merge_queue": true }))?;
    let number = setup.review(&setup.bob, &[("a", Some("text\n"))])?;
    setup.queue(&setup.bob, number)?;
    setup.world.service.work_on_branches(setup.world.now())?;
    let moved = setup.world.change(&setup.alice, "acme", "core", Some(setup.base), &[("b", Some("b\n"))])?;
    setup.world.call(&setup.alice, "repo.set_policy", at(json!({ "policy": { "merge_queue": false } })))?;
    setup.land(&setup.alice, moved)?;
    setup.world.call(&setup.alice, "repo.set_policy", at(json!({ "policy": { "merge_queue": true } })))?;
    let tested = setup.settle(|_| false)?;
    let (_, tree) = setup.tip()?;
    assert_eq!(setup.state(number)?.0, "landed");
    assert!(setup.holds(&tree, "a")? && setup.holds(&tree, "b")?);
    assert!(tested.contains(&tree), "the combination was never tested");
    Ok(())
}

fn land_several(setup: &Setup, broken: usize) -> TestResult {
    for index in 0..7 {
        let name = if index == broken { "broken".to_string() } else { format!("file-{index}") };
        let change =
            setup.world.change(&setup.bob, "acme", "core", Some(setup.base), &[(&name, Some("x\n"))])?;
        setup.land(&setup.bob, change)?;
    }
    Ok(())
}

fn breakage(setup: &Setup, who: &Person) -> Result<Value, PlatformError> {
    setup.world.call(who, "breakage.get", at(json!({ "number": 1 })))
}

#[test]
fn the_landing_that_broke_a_branch_is_found_and_undone() -> TestResult {
    let setup = setup(json!({ "revert_broken": true }))?;
    land_several(&setup, 2)?;
    let tested = setup.settle(|holds| holds("broken"))?;
    let found = breakage(&setup, &setup.bob)?;
    assert_eq!(found["state"], "found");
    let culprit: ObjectId = serde_json::from_value(found["culprit"]["head"].clone())?;
    let guilty = setup.world.service.engine().derive_tree_manifest(&culprit)?;
    let parent: ObjectId = serde_json::from_value(found["culprit"]["parent"].clone())?;
    let before = setup.world.service.engine().derive_tree_manifest(&parent)?;
    assert!(setup.holds(&guilty, "broken")? && !setup.holds(&before, "broken")?);
    let (tip, tree) = setup.tip()?;
    assert_eq!(found["undone_by"], json!(tip));
    assert!(!setup.holds(&tree, "broken")? && setup.holds(&tree, "file-6")?);
    let undo = setup.world.service.cas().get_changeset(&tip)?;
    assert_eq!(undo.author, "alice/auto-revert");
    assert!(tested.contains(&tree), "the repaired branch was not tested");
    assert!(tested.len() <= 6, "{} runs to search seven landings", tested.len());
    Ok(())
}

#[test]
fn a_flaky_failure_undoes_nothing() -> TestResult {
    let setup = setup(json!({ "revert_broken": true }))?;
    land_several(&setup, 9)?;
    let first = std::cell::Cell::new(true);
    setup.settle(|_| first.replace(false))?;
    let found = breakage(&setup, &setup.alice)?;
    assert_eq!((&found["state"], &found["undone_by"]), (&json!("flaky"), &Value::Null));
    assert!(setup.holds(&setup.tip()?.1, "file-6")?);
    Ok(())
}

#[test]
fn nothing_is_undone_in_the_name_of_someone_who_lost_access() -> TestResult {
    let setup = setup(json!({}))?;
    let owner = json!({ "org": "acme", "account": "bob", "role": "owner" });
    setup.world.call(&setup.alice, "member.set", owner)?;
    let org = setup.world.call(&setup.alice, "org.get", json!({ "org": "acme" }))?;
    let org = org["org"]["id"].as_str().or(org["id"].as_str()).unwrap_or_default();
    let joined = json!({ "from": org });
    setup.world.call(&setup.bob, "invitation.answer", joined)?;
    let policy = json!({ "policy": { "revert_broken": true } });
    setup.world.call(&setup.bob, "repo.set_policy", at(policy))?;
    land_several(&setup, 3)?;
    let removed = json!({ "account": "bob", "role": null });
    setup.world.call(&setup.alice, "collaborator.set", at(removed))?;
    let leaving = json!({ "org": "acme", "account": "bob" });
    setup.world.call(&setup.alice, "member.remove", leaving)?;
    setup.settle(|holds| holds("broken"))?;
    let found = breakage(&setup, &setup.alice)?;
    assert_eq!((&found["state"], &found["undone_by"]), (&json!("found"), &Value::Null));
    let note = found["note"].as_str().unwrap_or_default();
    assert!(note.contains("it was not undone"), "{note}");
    assert!(setup.holds(&setup.tip()?.1, "broken")?);
    Ok(())
}

#[test]
fn anyone_who_may_run_pipelines_can_search_for_a_breakage() -> TestResult {
    let setup = setup(json!({}))?;
    land_several(&setup, 5)?;
    let ask = |good: ObjectId| {
        let input = json!({ "pipeline": "test", "good": good, "bad": "main" });
        setup.world.call(&setup.bob, "breakage.find", at(input))
    };
    assert_eq!(kind_of(ask(setup.tip()?.0)), Some(ErrorKind::Conflict));
    let started = ask(setup.base)?;
    setup.settle(|holds| holds("broken"))?;
    let input = at(json!({ "number": started["number"] }));
    let found = setup.world.call(&setup.bob, "breakage.get", input)?;
    assert_eq!(found["state"], "found");
    let culprit: ObjectId = serde_json::from_value(found["culprit"]["head"].clone())?;
    let guilty = setup.world.service.engine().derive_tree_manifest(&culprit)?;
    assert!(setup.holds(&guilty, "broken")? && !setup.holds(&guilty, "file-6")?);
    assert_eq!(found["undone_by"], Value::Null);
    let list = |state: &str| setup.world.call(&setup.bob, "breakage.list", at(json!({ "state": state })));
    assert_eq!(list("found")?["items"][0]["number"], started["number"]);
    assert_eq!(list("searching")?["items"], json!([]));
    Ok(())
}

#[test]
fn runs_on_single_changes_of_a_stack_do_not_mislead_a_search() -> TestResult {
    for first in [0, 1] {
        let setup = setup(json!({ "revert_broken": true }))?;
        let stack = land_stack(&setup)?;
        let run = json!({ "revision": stack[first] });
        setup.world.call(&setup.bob, "run.start", at(run))?;
        let mut jobs = Vec::new();
        while let Some(job) = setup.worker.lease(&setup.world)? {
            jobs.push(job);
        }
        jobs.sort_by_key(|job| job.job.change != stack[first]);
        for job in jobs {
            let bad = setup.holds(&job.job.tree, "broken")?;
            setup.worker.end(&setup.world, &job, i32::from(bad))?;
            setup.world.service.work_on_branches(setup.world.now())?;
        }
        setup.settle(|holds| holds("broken"))?;
        let found = breakage(&setup, &setup.bob)?;
        assert_eq!(found["state"], "found", "{found}");
        assert_eq!(found["culprit"]["head"], json!(stack[2]), "{found}");
        assert!(!setup.holds(&setup.tip()?.1, "broken")?, "it was not undone");
    }
    Ok(())
}

fn land_stack(setup: &Setup) -> Any<Vec<ObjectId>> {
    let mut stack = Vec::new();
    let mut last = setup.base;
    for name in ["one", "broken", "three"] {
        last = setup.world.change(&setup.bob, "acme", "core", Some(last), &[(name, Some("x\n"))])?;
        stack.push(last);
    }
    setup.world.call(&setup.bob, "change.land", at(json!({ "branch": "main", "changes": stack })))?;
    Ok(stack)
}

#[test]
fn a_search_that_is_stopped_blames_nobody() -> TestResult {
    let setup = setup(json!({}))?;
    let stack = land_stack(&setup)?;
    setup.settle(|holds| holds("broken"))?;
    let find = |good: ObjectId, bad: ObjectId| {
        let input = json!({ "pipeline": "test", "good": good, "bad": bad });
        setup.world.call(&setup.bob, "breakage.find", at(input))
    };
    let get = |started: &Value| {
        setup.world.call(&setup.bob, "breakage.get", at(json!({ "number": started["number"] })))
    };
    assert_eq!(kind_of(find(setup.base, stack[1])), Some(ErrorKind::Conflict));
    let halted = find(setup.base, stack[2])?;
    setup.world.service.work_on_branches(setup.world.now())?;
    let run = get(&halted)?["runs"][0].clone();
    setup.world.call(&setup.bob, "run.cancel", at(json!({ "number": run })))?;
    setup.settle(|holds| holds("broken"))?;
    let found = get(&halted)?;
    assert_eq!((&found["state"], &found["undone_by"]), (&json!("gave_up"), &Value::Null), "{found}");
    assert_eq!(found["note"], json!(format!("run {run} was stopped")));
    assert_eq!(setup.tip()?.0, stack[2], "something was undone without proof");
    Ok(())
}

#[test]
fn a_stopped_test_or_a_check_nobody_ran_keeps_a_review_out() -> TestResult {
    let setup = setup(json!({ "merge_queue": true }))?;
    let number = setup.review(&setup.bob, &[("a", Some("text\n"))])?;
    let other = setup.review(&setup.bob, &[("b", Some("text\n"))])?;
    setup.queue(&setup.bob, number)?;
    setup.world.service.work_on_branches(setup.world.now())?;
    setup.queue(&setup.bob, other)?;
    let shown = setup.world.call(&setup.bob, "review.show_queue", at(json!({})))?;
    assert_eq!(shown["testing"]["reviews"], json!([number]), "{shown}");
    assert_eq!(shown["waiting"][0]["review"], json!(other), "{shown}");
    let run = shown["testing"]["runs"][0].clone();
    setup.world.call(&setup.bob, "run.cancel", at(json!({ "number": run })))?;
    setup.settle(|_| false)?;
    let (state, reason) = setup.state(number)?;
    assert_eq!((state.as_str(), reason), ("open", format!("run {run} was stopped")));
    assert_eq!(setup.state(other)?.0, "landed");

    let policy = json!({ "merge_queue": true, "required_checks": ["audit"] });
    setup.world.call(&setup.alice, "repo.set_policy", at(json!({ "policy": policy })))?;
    let before = setup.tip()?.0;
    let refused = setup.queue(&setup.bob, number).map(|_| ());
    setup.settle(|_| false)?;
    let reason = match refused {
        Err(error) => error.to_string(),
        Ok(()) => setup.state(number)?.1,
    };
    assert!(reason.contains("audit"), "{reason}");
    assert_eq!((setup.state(number)?.0.as_str(), setup.tip()?.0), ("open", before));
    Ok(())
}

#[test]
fn a_branch_that_moved_back_is_still_looked_after() -> TestResult {
    for was_broken in [false, true] {
        let setup = setup(json!({ "revert_broken": true }))?;
        let ahead = setup.world.change(&setup.bob, "acme", "core", Some(setup.base), &[("x", Some("x\n"))])?;
        setup.land(&setup.bob, ahead)?;
        setup.settle(|holds| was_broken && holds("x"))?;
        let tip = setup.tip()?.0;
        let back = json!({ "name": "heads/main", "target": setup.base, "expected": tip, "force": true });
        setup.world.call(&setup.alice, "ref.set", at(back))?;
        for name in ["fine", "broken"] {
            let change = setup.world.change(&setup.bob, "acme", "core", Some(setup.base), &[(name, Some("x\n"))])?;
            setup.land(&setup.bob, change)?;
            setup.settle(|holds| holds("broken"))?;
        }
        let (_, tree) = setup.tip()?;
        assert!(setup.holds(&tree, "fine")?);
        assert!(!setup.holds(&tree, "broken")?, "it was not undone; broken before: {was_broken}");
    }
    Ok(())
}

#[test]
fn a_queue_goes_on_after_its_repository_was_put_away() -> TestResult {
    let setup = setup(json!({ "merge_queue": true }))?;
    let numbers = [
        setup.review(&setup.bob, &[("a", Some("text\n"))])?,
        setup.review(&setup.bob, &[("b", Some("text\n"))])?,
    ];
    for number in numbers {
        setup.queue(&setup.bob, number)?;
        setup.world.service.work_on_branches(setup.world.now())?;
    }
    for archived in [true, false] {
        setup.world.call(&setup.alice, "repo.update", at(json!({ "archived": archived })))?;
        if archived {
            assert_eq!(setup.settle(|_| false)?, []);
        }
    }
    setup.settle(|_| false)?;
    for number in numbers {
        assert_eq!(setup.state(number)?, ("landed".to_string(), String::new()));
    }
    Ok(())
}

#[test]
fn what_the_queue_lands_is_signed_even_when_that_is_demanded_halfway() -> TestResult {
    let setup = setup(json!({ "merge_queue": true, "signed_changes": false }))?;
    let signed = [
        setup.review(&setup.bob, &[("a", Some("1\n"))])?,
        setup.review(&setup.bob, &[("b", Some("2\n"))])?,
    ];
    let made = setup.world.change(&setup.bob, "acme", "core", Some(setup.base), &[("c", Some("3\n"))])?;
    let mut made = setup.world.service.cas().get_changeset(&made)?;
    made.signature = None;
    let frame = (ObjectKind::Changeset, made.encode_canonical());
    setup.world.upload(&setup.bob, "acme", "core", vec![frame])?;
    let review = json!({ "title": "t", "branch": "main", "changes": [made.changeset_id()] });
    let review = setup.world.call(&setup.bob, "review.create", at(review))?;
    let unsigned = review["number"].as_u64().ok_or("no number")?;
    for number in signed.into_iter().chain([unsigned]) {
        setup.queue(&setup.bob, number)?;
    }
    setup.world.service.work_on_branches(setup.world.now())?;
    let demand = json!({ "policy": { "signed_changes": true } });
    setup.world.call(&setup.alice, "repo.set_policy", at(demand))?;
    setup.settle(|_| false)?;
    for number in signed {
        assert_eq!(setup.state(number)?.0, "landed");
    }
    let (state, reason) = setup.state(unsigned)?;
    assert_eq!(state, "open");
    assert!(reason.contains("only accepts signed changes"), "{reason}");
    let mut at = Some(setup.tip()?.0);
    let mut count = 0;
    while let Some(id) = at {
        let change = setup.world.service.cas().get_changeset(&id)?;
        assert!(change.signature.is_some(), "{} is unsigned", change.message);
        count += 1;
        at = change.parents.first().copied();
    }
    assert_eq!(count, 3);
    Ok(())
}
