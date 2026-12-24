mod support;

use oaktree_platform::ErrorKind;
use oaktree_platform::operation::Options;
use serde_json::{Value, json};
use support::{Any, Person, TestResult, World, kind_of};

fn at(extra: Value) -> Value {
    let mut all = json!({ "org": "ana", "repo": "app" });
    if let (Value::Object(all), Value::Object(extra)) = (&mut all, extra) {
        all.extend(extra);
    }
    all
}

fn shared() -> Any<(World, Person, Person)> {
    let world = World::new()?;
    let (ana, ben) = (world.person("ana")?, world.person("ben")?);
    world.call(&ana, "repo.create", json!({ "org": "ana", "name": "app" }))?;
    world.call(&ana, "collaborator.set", at(json!({ "account": "ben", "role": "write" })))?;
    Ok((world, ana, ben))
}

#[test]
fn landing_a_reviewed_stack_lands_its_review() -> TestResult {
    let (world, ana, ben) = shared()?;
    world.call(&ana, "repo.set_policy", at(json!({ "policy": { "approvals_needed": 1 } })))?;
    let one = world.change(&ben, "ana", "app", None, &[("a", Some("1\n"))])?;
    let land = |who: &Person, dry_run: bool| {
        let options = Options {
            dry_run,
            idempotency_key: None,
        };
        let input = at(json!({ "branch": "main", "changes": [one] }));
        world.call_with(&who.caller, "change.land", input, &options)
    };
    let refused = land(&ben, true).err().ok_or("a trial said yes to what is not allowed")?;
    assert!(refused.to_string().contains("'propose'"), "{refused}");
    let review = at(json!({ "title": "t", "branch": "main", "changes": [one] }));
    world.call(&ben, "review.create", review)?;
    let refused = land(&ben, false).err().ok_or("it landed without an approval")?;
    assert!(refused.to_string().contains("review 1 has 0 of the 1"), "{refused}");
    let approve = at(json!({ "number": 1, "verdict": "approve", "head": one }));
    world.call(&ana, "review.verdict", approve)?;
    assert_eq!(land(&ben, true)?["status"], "ready");
    assert_eq!(land(&ana, false)?["status"], "landed");
    let review = world.call(&ana, "review.get", at(json!({ "number": 1 })))?;
    assert_eq!(review["review"]["state"], "landed");
    Ok(())
}

#[test]
fn an_agents_approval_counts_only_if_the_organization_says_so() -> TestResult {
    let (world, ana, ben) = shared()?;
    world.call(&ana, "repo.set_policy", at(json!({ "policy": { "approvals_needed": 1 } })))?;
    let one = world.change(&ben, "ana", "app", None, &[("a", Some("1\n"))])?;
    let review = at(json!({ "title": "t", "branch": "main", "changes": [one] }));
    world.call(&ben, "review.create", review)?;
    let made = world.call(&ana, "token.create", json!({ "agent": { "name": "helper" } }))?;
    let agent = world.caller(made["token"].as_str().unwrap_or_default())?;
    let approve = at(json!({ "number": 1, "verdict": "approve", "head": one }));
    world.call_as(&agent, "review.verdict", approve)?;
    let land = || world.call(&ben, "review.land", at(json!({ "number": 1 })));
    assert_eq!(kind_of(land()), Some(ErrorKind::Forbidden));
    let policy = json!({ "org": "ana", "agent_policy": { "approvals_count": true } });
    let org = world.call(&ana, "org.update", policy)?;
    assert_eq!(org["agent_policy"]["max_depth"], 4, "what was left out changed");
    assert_eq!(land()?["status"], "landed");
    Ok(())
}

#[test]
fn rules_that_are_left_out_stay() -> TestResult {
    let (world, ana, _) = shared()?;
    let set = |policy: Value| world.call(&ana, "repo.set_policy", at(json!({ "policy": policy })));
    set(json!({ "approvals_needed": 2 }))?;
    let repo = set(json!({ "independent_reviewer": true }))?;
    assert_eq!(repo["policy"]["approvals_needed"], 2);
    assert_eq!(repo["policy"]["independent_reviewer"], true);
    for wrong in [json!({ "approvals_neded": 1 }), json!({ "queue_batch": 0 })] {
        assert!(set(wrong).is_err());
    }
    assert_eq!(set(json!({}))?["policy"]["queue_batch"], 16);
    Ok(())
}

#[test]
fn a_token_for_some_paths_leaves_branches_and_tags_alone() -> TestResult {
    let (world, ana, _) = shared()?;
    let one = world.change(&ana, "ana", "app", None, &[("a", Some("1\n"))])?;
    world.call(&ana, "change.land", at(json!({ "branch": "main", "changes": [one] })))?;
    world.call(&ana, "ref.set", at(json!({ "name": "heads/other", "target": "main" })))?;
    let limits = json!({ "limits": { "org": "ana", "repo": "app", "write_paths": ["docs"] } });
    let made = world.call(&ana, "token.create", limits)?;
    let narrow = world.caller(made["token"].as_str().unwrap_or_default())?;
    let at_main = world.call(&ana, "ref.get", at(json!({ "revision": "main" })))?;
    for (name, target, expected) in [
        ("heads/other", Value::Null, at_main.clone()),
        ("heads/other", json!("main"), at_main),
        ("tags/v1", json!("main"), Value::Null),
    ] {
        let set = at(json!({ "name": name, "target": target, "expected": expected }));
        assert_eq!(kind_of(world.call_as(&narrow, "ref.set", set)), Some(ErrorKind::Forbidden));
    }
    world.call_as(&narrow, "ref.set", at(json!({ "name": "heads/mine", "target": "main" })))?;
    let stale = at(json!({ "name": "heads/other", "expected": one }));
    let refused = world.call(&ana, "ref.set", at(json!({ "name": "heads/other" })));
    let text = refused.err().ok_or("it deleted without the expected change")?.to_string();
    assert!(text.contains("not to nothing") && !text.contains("ObjectId"), "{text}");
    world.call(&ana, "ref.set", stale)?;
    Ok(())
}

#[test]
fn invitations_are_seen_withdrawn_and_answered_by_name() -> TestResult {
    let (world, ana, ben) = shared()?;
    world.call(&ana, "org.create", json!({ "slug": "acme" }))?;
    let invite = json!({ "org": "acme", "account": "ben", "role": "write" });
    let pending = || world.call(&ana, "invitation.pending", json!({ "org": "acme" }));
    world.call(&ana, "member.set", invite.clone())?;
    assert_eq!(pending()?["items"][0]["account"], "ben");
    world.call(&ana, "invitation.withdraw", json!({ "org": "acme", "account": "ben" }))?;
    let answer = json!({ "from": "acme" });
    assert_eq!(kind_of(world.call(&ben, "invitation.answer", answer.clone())), Some(ErrorKind::NotFound));
    world.call(&ana, "member.set", invite)?;
    assert_eq!(world.call(&ben, "invitation.answer", answer)?["role"], "write");
    assert_eq!(pending()?["items"], json!([]));
    Ok(())
}

#[test]
fn a_comment_is_about_something_in_the_review() -> TestResult {
    let (world, ana, ben) = shared()?;
    let one = world.change(&ana, "ana", "app", None, &[("old.txt", Some("a\nb\n"))])?;
    world.call(&ana, "change.land", at(json!({ "branch": "main", "changes": [one] })))?;
    let files = [("old.txt", None), ("new.txt", Some("x\n"))];
    let two = world.change(&ben, "ana", "app", Some(one), &files)?;
    let review = at(json!({ "title": "t", "branch": "main", "changes": [two] }));
    world.call(&ben, "review.create", review)?;
    let comment = |path: &str, line: usize| {
        let input = at(json!({ "number": 1, "body": "why?", "path": path, "line": line }));
        world.call(&ana, "review.comment", input)
    };
    comment("new.txt", 1)?;
    comment("old.txt", 2)?;
    for (path, line) in [("new.txt", 2), ("new.txt", 0), ("old.txt", 3), ("none.txt", 1)] {
        assert_eq!(kind_of(comment(path, line)), Some(ErrorKind::Invalid), "{path}:{line}");
    }
    Ok(())
}

#[test]
fn a_job_says_why_it_waits_and_an_issue_who_closed_it() -> TestResult {
    let (world, ana, ben) = shared()?;
    let project = "[pipelines.test.jobs.unit]\nrun = ['true']\nlabels = ['gpu']\n";
    let one = world.change(&ana, "ana", "app", None, &[("oak.toml", Some(project))])?;
    world.call(&ana, "change.land", at(json!({ "branch": "main", "changes": [one] })))?;
    let why = || -> Any<String> {
        let run = world.call(&ana, "run.get", at(json!({ "number": 1 })))?;
        Ok(run["details"][0]["reason"].as_str().unwrap_or_default().to_string())
    };
    assert!(why()?.starts_with("there is no runner yet"));
    let key = oaktree_crypto::HybridKeypair::generate()?.public_key();
    let mut runner = json!({ "org": "ana", "name": "one", "public_key": key, "labels": [] });
    world.call(&ana, "runner.set", runner.clone())?;
    assert_eq!(why()?, "no runner fits; it needs the labels gpu");
    runner["labels"] = json!(["gpu"]);
    world.call(&ana, "runner.set", runner)?;
    assert_eq!(why()?, "");

    world.call(&ana, "issue.create", at(json!({ "title": "t" })))?;
    let issue = world.call(&ben, "issue.update", at(json!({ "number": 1, "state": "closed" })))?;
    assert_eq!((&issue["closed_by"], &issue["fixed_by"]), (&json!("ben"), &json!([])));
    let issue = world.call(&ben, "issue.update", at(json!({ "number": 1, "state": "open" })))?;
    assert_eq!(issue["closed_by"], Value::Null);
    Ok(())
}
