mod support;

use oaktree_core::{Changeset, ObjectKind};
use oaktree_crypto::{HybridKeypair, ObjectId};
use oaktree_platform::ErrorKind;
use oaktree_platform::landing::{StackLanding, Via};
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
    let given = world.call_as(&agent, "review.verdict", approve)?;
    assert!(given["does_not_count"].as_str().is_some_and(|why| why.contains("agents")), "{given}");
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

#[test]
fn landing_starts_a_new_branch_unless_it_is_protected() -> TestResult {
    let (world, ana, ben) = shared()?;
    let rules = json!({ "protected_branches": ["release/*"], "approvals_needed": 1 });
    let land = |who: &Person, branch: &str, change| {
        world.call(who, "change.land", at(json!({ "branch": branch, "changes": [change] })))
    };
    let one = world.change(&ana, "ana", "app", None, &[("a", Some("1\n"))])?;
    land(&ana, "main", one)?;
    let two = world.change(&ben, "ana", "app", Some(one), &[("a", Some("2\n"))])?;
    let three = world.change(&ben, "ana", "app", Some(two), &[("a", Some("3\n"))])?;
    assert_eq!(kind_of(land(&ben, "side", three)), Some(ErrorKind::NotFound), "its base is unknown");
    let review = at(json!({ "title": "t", "branch": "main", "changes": [two, three] }));
    world.call(&ben, "review.create", review)?;
    assert_eq!(land(&ben, "side", three)?["status"], "landed");
    let read = |branch: &str| world.call(&ana, "ref.get", at(json!({ "revision": branch })));
    assert_eq!((read("side")?, read("main")?), (json!(three), json!(one)));

    world.call(&ana, "repo.set_policy", at(json!({ "policy": rules })))?;
    assert_eq!(kind_of(land(&ben, "release/1", three)), Some(ErrorKind::Forbidden));
    let open = json!({ "policy": { "approvals_needed": 0 } });
    world.call(&ana, "repo.set_policy", at(open))?;
    let refused = land(&ben, "release/1", three)?;
    assert_eq!(refused["status"], "conflicted", "what nobody landed would have come along");
    assert!(read("release/1").is_err());
    Ok(())
}

#[test]
fn an_account_for_automation_keeps_to_its_place_and_can_be_stopped() -> TestResult {
    let (world, ana, _) = shared()?;
    world.call(&ana, "repo.create", json!({ "org": "ana", "name": "other" }))?;
    let key = HybridKeypair::generate()?;
    let wanted = |org: &str, limits: Value| {
        json!({ "org": org, "name": "deploy", "role": "write", "limits": limits, "public_key": key.public_key() })
    };
    let create = |input: Value| world.call(&ana, "service_account.create", input);
    assert_eq!(kind_of(create(wanted("ana", json!({ "org": "ben" })))), Some(ErrorKind::Invalid));
    let more = json!({ "permissions": ["repo.admin"] });
    assert!(create(wanted("ana", more)).is_err(), "it may do more than its role");
    create(wanted("ana", json!({ "repo": "app", "write_paths": ["charts"] })))?;

    let bot = world.sign_in("svc.ana.deploy", key)?;
    let seen = |repo: &str| world.call(&bot, "repo.get", json!({ "org": "ana", "repo": repo }));
    assert!(seen("app").is_ok());
    assert_eq!(kind_of(seen("other")), Some(ErrorKind::NotFound));
    let land = |change| world.call(&bot, "change.land", at(json!({ "branch": "main", "changes": [change] })));
    let inside = world.change(&bot, "ana", "app", None, &[("charts/a", Some("1\n"))])?;
    land(inside)?;
    let outside = world.change(&bot, "ana", "app", Some(inside), &[("src/a", Some("1\n"))])?;
    assert_eq!(kind_of(land(outside)), Some(ErrorKind::Forbidden));

    let stop = json!({ "org": "ana", "account": "svc.ana.deploy" });
    let other = json!({ "org": "ana", "account": "ben" });
    assert_eq!(kind_of(world.call(&ana, "service_account.remove", other)), Some(ErrorKind::NotFound));
    assert!(world.call(&bot, "service_account.remove", stop.clone()).is_err());
    world.call(&ana, "service_account.remove", stop)?;
    assert!(seen("app").is_err());
    assert!(world.sign_in("svc.ana.deploy", bot.key).is_err());
    Ok(())
}

#[test]
fn an_approval_that_does_not_count_says_why() -> TestResult {
    let (world, ana, ben) = shared()?;
    world.call(&ana, "repo.set_policy", at(json!({ "policy": { "approvals_needed": 1 } })))?;
    let one = world.change(&ana, "ana", "app", None, &[("a", Some("1\n"))])?;
    let review = |changes: Value| at(json!({ "title": "t", "branch": "main", "changes": changes }));
    world.call(&ana, "review.create", review(json!([one])))?;
    let two = world.change(&ben, "ana", "app", Some(one), &[("b", Some("1\n"))])?;
    world.call(&ana, "review.update", at(json!({ "number": 1, "changes": [one, two] })))?;
    let approve = at(json!({ "number": 1, "verdict": "approve", "head": two }));
    let given = world.call(&ben, "review.verdict", approve)?;
    let why = given["does_not_count"].as_str().unwrap_or_default();
    assert!(why.contains("'ben' wrote part"), "{given}");
    let shown = world.call(&ana, "review.get", at(json!({ "number": 1 })))?;
    assert_eq!(shown["verdicts"][0]["does_not_count"], given["does_not_count"]);
    let refused = world.call(&ana, "review.land", at(json!({ "number": 1 }))).err().ok_or("it landed")?;
    assert!(refused.to_string().contains("0 of the 1 approval"), "{refused}");

    let again = world.call(&ana, "review.create", review(json!([one, two])));
    assert!(again.is_err_and(|error| error.to_string().contains("propose --review 1")));
    let mut separate = review(json!([one]));
    separate["separate"] = json!(true);
    world.call(&ana, "review.create", separate)?;
    let cat = world.person("cat")?;
    world.call(&ana, "collaborator.set", at(json!({ "account": "cat", "role": "write" })))?;
    let approve = at(json!({ "number": 1, "verdict": "approve", "head": two }));
    assert_eq!(world.call(&cat, "review.verdict", approve)?["does_not_count"], Value::Null);
    let ready = world.call_with(
        &cat.caller,
        "review.land",
        at(json!({ "number": 1 })),
        &Options { dry_run: true, idempotency_key: None },
    )?;
    assert_eq!(ready["changes"], 2);
    world.call(&cat, "review.land", at(json!({ "number": 1 })))?;
    let other = world.call(&ana, "review.get", at(json!({ "number": 2 })))?;
    assert_eq!(other["review"]["state"], "landed", "its changes landed with the other review");
    Ok(())
}

#[test]
fn a_broken_pipeline_file_says_what_is_wrong_with_it() -> TestResult {
    let (world, ana, _) = shared()?;
    let one = world.change(&ana, "ana", "app", None, &[("oak.toml", Some("[pipelines.x]\nwhat = 1\n"))])?;
    let review = at(json!({ "title": "t", "branch": "main", "changes": [one] }));
    world.call(&ana, "review.create", review)?;
    let shown = world.call(&ana, "review.get", at(json!({ "number": 1 })))?;
    let reason = shown["checks"][0]["reason"].as_str().unwrap_or_default();
    assert!(reason.contains("what"), "{shown}");
    Ok(())
}

#[test]
fn a_merge_answers_only_for_what_it_changes_itself() -> TestResult {
    let (world, ana, ben) = shared()?;
    let land = |who: &Person, changes: &[ObjectId]| {
        world.call(who, "change.land", at(json!({ "branch": "main", "changes": changes })))
    };
    let base = world.change(&ana, "ana", "app", None, &[("core/a", Some("0\n")), ("b", Some("0\n"))])?;
    land(&ana, &[base])?;
    let mine = world.change(&ben, "ana", "app", [base], &[("b", Some("mine\n"))])?;
    let tip = world.change(&ana, "ana", "app", [base], &[("core/a", Some("tip\n"))])?;
    land(&ana, &[tip])?;
    let rule = json!({ "path": "core", "approvers": ["ana"], "needed": 1 });
    world.call(&ana, "repo.set_policy", at(json!({ "policy": { "path_approvals": [rule] } })))?;

    let sly = world.change(&ben, "ana", "app", [mine, tip], &[("core/a", Some("sly\n"))])?;
    assert_eq!(kind_of(land(&ben, &[mine, sly])), Some(ErrorKind::Forbidden));
    let quiet = world.change(&ben, "ana", "app", [mine, tip], &[])?;
    let refused = land(&ben, &[mine, quiet])?;
    assert_eq!(refused["status"], "conflicted", "{refused}");
    let merge = world.change(&ben, "ana", "app", [mine, tip], &[("core/a", Some("tip\n"))])?;
    let review = at(json!({ "title": "t", "branch": "main", "changes": [mine, merge] }));
    let review = world.call(&ben, "review.create", review)?;
    let diff = world.call(&ana, "review.diff", at(json!({ "number": review["number"] })))?;
    let shown: Vec<&str> =
        diff.as_array().into_iter().flatten().filter_map(|file| file["path"].as_str()).collect();
    assert_eq!(shown, ["b"]);
    assert_eq!(land(&ben, &[mine, merge])?["status"], "landed");
    let log = world.call(&ana, "change.log", at(json!({ "revision": "main", "limit": 2 })))?;
    let more = at(json!({ "revision": "main", "after": log["next"] }));
    let rest = world.call(&ana, "change.log", more)?;
    let ids: Vec<&Value> = [&log, &rest]
        .iter()
        .flat_map(|page| page["items"].as_array().into_iter().flatten())
        .map(|entry| &entry["id"])
        .collect();
    assert_eq!(ids.len(), 5, "{ids:?}");
    for id in [base, mine, tip, merge] {
        assert!(ids.contains(&&json!(id)), "{id} is missing");
    }
    Ok(())
}

#[test]
fn an_approval_rule_can_let_comments_through_but_never_logic() -> TestResult {
    let (world, ana, ben) = shared()?;
    let land = |who: &Person, change: ObjectId| {
        world.call(who, "change.land", at(json!({ "branch": "main", "changes": [change] })))
    };
    let file = |parent: Option<ObjectId>, who: &Person, text: &str| {
        world.change(who, "ana", "app", parent, &[("core/a.rs", Some(text))])
    };
    let base = file(None, &ana, "// adds\nfn add() {}\n")?;
    land(&ana, base)?;
    let set = |skip: bool| {
        let rule = json!({ "path": "core", "approvers": ["ana"], "needed": 1, "skip_comment_only": skip });
        world.call(&ana, "repo.set_policy", at(json!({ "policy": { "path_approvals": [rule] } })))
    };
    let comment = file(Some(base), &ben, "// adds two numbers\nfn add() {}\n")?;
    set(false)?;
    assert_eq!(kind_of(land(&ben, comment)), Some(ErrorKind::Forbidden));
    set(true)?;
    for logic in ["// adds\nfn take() {}\n", "// adds two numbers\nfn take() {}\n"] {
        let change = file(Some(base), &ben, logic)?;
        assert_eq!(kind_of(land(&ben, change)), Some(ErrorKind::Forbidden), "{logic}");
    }
    assert_eq!(land(&ben, comment)?["status"], "landed");
    Ok(())
}

#[test]
fn a_whole_branch_is_merged_into_another_on_the_server() -> TestResult {
    let (world, ana, ben) = shared()?;
    let land = |who: &Person, branch: &str, changes: &[ObjectId]| {
        world.call(who, "change.land", at(json!({ "branch": branch, "changes": changes })))
    };
    let base = world.change(&ana, "ana", "app", None, &[("a", Some("0\n"))])?;
    land(&ana, "main", &[base])?;
    let one = world.change(&ben, "ana", "app", [base], &[("b", Some("1\n"))])?;
    let two = world.change(&ben, "ana", "app", [one], &[("b", Some("2\n"))])?;
    assert_eq!(land(&ben, "side", &[one, two])?["status"], "landed");
    let tip = world.change(&ana, "ana", "app", [base], &[("a", Some("1\n"))])?;
    land(&ana, "main", &[tip])?;
    world.call(&ana, "collaborator.set", at(json!({ "account": "ben" })))?;
    let merge = at(json!({ "from": "side", "into": "main", "land": true }));
    let done = world.call(&ana, "change.merge", merge)?;
    assert_eq!(done["landing"]["status"], "landed", "{done}");
    let file = world.call(&ana, "file.read", at(json!({ "revision": "main", "path": "b" })))?;
    assert_eq!(file["text"], "2\n");
    let blame = world.call(&ana, "file.blame", at(json!({ "revision": "main", "path": "b" })))?;
    assert_eq!(blame["spans"][0]["origin_changeset"], json!(two));
    Ok(())
}

#[test]
fn an_approval_counts_only_for_the_branch_it_was_given_for() -> TestResult {
    let (world, ana, ben) = shared()?;
    let policy = json!({ "approvals_needed": 1, "protected_branches": ["release/*"] });
    world.call(&ana, "repo.set_policy", at(json!({ "policy": policy })))?;
    let one = world.change(&ben, "ana", "app", None, &[("a", Some("1\n"))])?;
    let review = at(json!({ "title": "t", "branch": "side", "changes": [one] }));
    world.call(&ben, "review.create", review)?;
    let approve = at(json!({ "number": 1, "verdict": "approve", "head": one }));
    world.call(&ana, "review.verdict", approve.clone())?;
    world.call(&ben, "review.update", at(json!({ "number": 1, "branch": "main" })))?;
    let shown = world.call(&ana, "review.get", at(json!({ "number": 1 })))?;
    let why = shown["verdicts"][0]["does_not_count"].as_str().unwrap_or_default();
    assert!(why.contains("meant for 'side'"), "{shown}");
    let land = || world.call(&ben, "review.land", at(json!({ "number": 1 })));
    assert_eq!(kind_of(land()), Some(ErrorKind::Forbidden));
    world.call(&ana, "review.verdict", approve)?;
    assert_eq!(land()?["status"], "landed");
    Ok(())
}

#[test]
fn a_protected_branch_starts_only_from_what_was_landed() -> TestResult {
    let (world, ana, ben) = shared()?;
    let policy = json!({ "approvals_needed": 1, "protected_branches": ["release/*"] });
    let one = world.change(&ana, "ana", "app", None, &[("a", Some("1\n"))])?;
    let set = |who: &Person, name: &str, target: ObjectId, force: bool| {
        world.call(who, "ref.set", at(json!({ "name": name, "target": target, "force": force })))
    };
    let review = at(json!({ "title": "t", "branch": "main", "changes": [one] }));
    world.call(&ana, "review.create", review)?;
    assert_eq!(kind_of(set(&ben, "heads/main", one, false)), Some(ErrorKind::Forbidden));
    world.call(&ana, "change.land", at(json!({ "branch": "main", "changes": [one] })))?;
    world.call(&ana, "repo.set_policy", at(json!({ "policy": policy })))?;
    let two = world.change(&ben, "ana", "app", [one], &[("a", Some("2\n"))])?;
    let review = at(json!({ "title": "t", "branch": "main", "changes": [two] }));
    world.call(&ben, "review.create", review)?;
    assert_eq!(kind_of(set(&ben, "heads/release/1", two, true)), Some(ErrorKind::Forbidden));
    assert_eq!(kind_of(set(&ana, "heads/release/1", two, false)), Some(ErrorKind::Forbidden));
    set(&ben, "heads/release/1", one, false)?;
    set(&ben, "heads/try", two, false)?;
    set(&ana, "heads/release/2", two, true)?;
    Ok(())
}

#[test]
fn landing_on_work_nobody_vouched_for_does_not_vouch_for_it() -> TestResult {
    let (world, ana, _) = shared()?;
    let base = world.change(&ana, "ana", "app", None, &[("a", Some("1\n"))])?;
    world.call(&ana, "change.land", at(json!({ "branch": "main", "changes": [base] })))?;
    let outsider = world.person("cat")?;
    let grant = |role: &str| at(json!({ "account": "cat", "role": role }));
    world.call(&ana, "collaborator.set", grant("write"))?;
    let theirs = world.change(&outsider, "ana", "app", [base], &[("a", Some("2\n"))])?;
    world.call(&ana, "collaborator.set", grant("triage"))?;
    let review = at(json!({ "title": "t", "branch": "main", "changes": [theirs] }));
    world.call(&outsider, "review.create", review)?;
    let mine = world.change(&ana, "ana", "app", [theirs], &[("b", Some("1\n"))])?;
    let land = at(json!({ "branch": "side", "changes": [mine] }));
    let landed = world.call(&ana, "change.land", land.clone())?;
    assert_eq!(landed["status"], "conflicted", "{landed}");
    let start = at(json!({ "name": "heads/side", "target": theirs }));
    world.call(&ana, "ref.set", start)?;
    assert_eq!(world.call(&ana, "change.land", land)?["status"], "landed");
    let repo = world.call(&ana, "repo.get", at(json!({})))?;
    let repo_id = repo["id"].as_str().ok_or("no id")?;
    let vouched = |id: &ObjectId| -> Any<bool> {
        Ok(world.service.catalog().look(|tx| oaktree_platform::objects::is_vouched(tx, repo_id, id))?)
    };
    assert!(vouched(&base)?);
    assert!(!vouched(&theirs)? && !vouched(&mine)?);
    Ok(())
}

#[test]
fn what_answers_with_a_secret_cannot_be_tried_out() -> TestResult {
    let (world, ana, _) = shared()?;
    let options = Options {
        dry_run: true,
        idempotency_key: None,
    };
    let tried = world.call_with(&ana.caller, "token.create", json!({}), &options);
    assert!(tried.is_err_and(|error| error.to_string().contains("can't be tried out")));
    Ok(())
}

#[test]
fn unsigned_changes_stay_off_every_branch_once_signatures_are_demanded() -> TestResult {
    let (world, ana, _) = shared()?;
    let ask = |name: &str, input: Value| world.call(&ana, name, at(input));
    let demand = |wanted: bool| {
        ask("repo.set_policy", json!({ "policy": { "signed_changes": wanted } }))
    };
    let refused = |name: &str, input: Value| -> TestResult {
        assert_eq!(kind_of(ask(name, input)), Some(ErrorKind::Forbidden), "{name}");
        Ok(())
    };
    let fork = |name: &str| {
        let input = json!({ "org": "ana", "from_org": "ana", "from_repo": "app", "name": name });
        world.call(&ana, "repo.fork", input)
    };
    let base = world.change(&ana, "ana", "app", None, &[("a", Some("1\n"))])?;
    ask("change.land", json!({ "branch": "main", "changes": [base] }))?;
    let made = world.change(&ana, "ana", "app", [base], &[("b", Some("2\n"))])?;
    let mut made = world.service.cas().get_changeset(&made)?;
    made.signature = None;
    let unsigned = made.changeset_id();
    world.upload(&ana, "ana", "app", vec![(ObjectKind::Changeset, made.encode_canonical())])?;
    let ahead = world.change(&ana, "ana", "app", [base], &[("c", Some("3\n"))])?;

    demand(false)?;
    ask("review.create", json!({ "title": "B", "branch": "main", "changes": [unsigned] }))?;
    ask("ref.set", json!({ "name": "heads/loose", "target": unsigned }))?;
    let loose = fork("copy")?;
    assert_eq!(loose["policy"]["signed_changes"], json!(false));
    demand(true)?;
    let strict = fork("strict")?;
    assert_eq!(strict["policy"]["signed_changes"], json!(true));

    ask("change.land", json!({ "branch": "main", "changes": [ahead] }))?;
    for land in [true, false] {
        refused("change.merge", json!({ "from": unsigned, "into": "main", "land": land }))?;
    }
    refused("ref.set", json!({ "name": "heads/other", "target": unsigned }))?;
    let after = world.change(&ana, "ana", "app", [unsigned], &[("d", Some("4\n"))])?;
    refused("change.land", json!({ "branch": "side", "changes": [after] }))?;
    ask("ref.set", json!({ "name": "heads/other", "target": ahead }))?;

    demand(false)?;
    let merged = ask("change.merge", json!({ "from": unsigned, "into": "main", "land": true }))?;
    assert_eq!(merged["status"], json!("created"));
    assert_eq!(merged["landing"]["status"], json!("landed"), "{merged}");
    Ok(())
}

#[test]
fn only_changes_signed_by_their_author_land() -> TestResult {
    let (world, ana, ben) = shared()?;
    let other = HybridKeypair::generate()?;
    let honest = world.change(&ana, "ana", "app", None, &[("a", Some("1\n"))])?;
    let honest = world.service.cas().get_changeset(&honest)?;
    let changed = |change: &dyn Fn(&mut Changeset)| -> Any<ObjectId> {
        let mut made = honest.clone();
        change(&mut made);
        world.upload(&ana, "ana", "app", vec![(ObjectKind::Changeset, made.encode_canonical())])?;
        Ok(made.changeset_id())
    };
    let unsigned = changed(&|made| made.signature = None)?;
    let cases = [
        ("altered after signing", changed(&|made| made.message.push('!'))?),
        ("signed with an unknown key", changed(&|made| made.sign(&other))?),
        ("signed by someone else", changed(&|made| made.sign(&ben.key))?),
        ("in someone else's name", changed(&|made| {
            made.author = "ben".to_string();
            made.sign(&ana.key);
        })?),
    ];
    let land = |change: ObjectId, dry_run: bool| {
        let input = at(json!({ "branch": "main", "changes": [change] }));
        let options = Options { dry_run, ..Options::default() };
        world.call_with(&ana.caller, "change.land", input, &options)
    };
    for signed_changes in [true, false] {
        let policy = json!({ "policy": { "signed_changes": signed_changes } });
        world.call(&ana, "repo.set_policy", at(policy))?;
        for (what, change) in cases {
            for dry_run in [true, false] {
                let kind = kind_of(land(change, dry_run));
                assert_eq!(kind, Some(ErrorKind::Forbidden), "{what}, demanded {signed_changes}");
            }
        }
        assert_eq!(land(unsigned, false).is_ok(), !signed_changes);
    }
    Ok(())
}

#[test]
fn a_new_branch_never_starts_from_what_the_rules_refuse_whatever_changes_meanwhile() -> TestResult {
    let (world, ana, _) = shared()?;
    let ask = |name: &str, input: Value| world.call(&ana, name, at(input));
    let rule = |policy: Value| ask("repo.set_policy", json!({ "policy": policy }));
    let base = world.change(&ana, "ana", "app", None, &[("a", Some("1\n"))])?;
    ask("change.land", json!({ "branch": "main", "changes": [base] }))?;
    let made = world.change(&ana, "ana", "app", [base], &[("b", Some("2\n"))])?;
    let mut made = world.service.cas().get_changeset(&made)?;
    made.signature = None;
    let unsigned = made.changeset_id();
    world.upload(&ana, "ana", "app", vec![(ObjectKind::Changeset, made.encode_canonical())])?;
    rule(json!({ "signed_changes": false }))?;
    ask("review.create", json!({ "title": "B", "branch": "main", "changes": [unsigned] }))?;
    let signed = world.change(&ana, "ana", "app", [unsigned], &[("c", Some("3\n"))])?;
    let stack = vec![world.service.cas().get_changeset(&signed)?];
    let land = |branch: &str, meanwhile: &dyn Fn() -> Any<Value>| -> Any<Option<ErrorKind>> {
        let landing = StackLanding {
            org: "ana".to_string(),
            repo: "app".to_string(),
            target_ref: format!("heads/{branch}"),
            stack: stack.clone(),
            submitted_by: "ana".to_string(),
            via: Via::Request,
            review: None,
            dry_run: false,
        };
        let examined = world.service.examine(&ana.caller, &landing, world.now())?;
        meanwhile()?;
        Ok(kind_of(world.service.land_examined(&ana.caller, &landing, examined, world.now())))
    };
    let exists = |branch: &str| -> Any<bool> {
        let all = ask("ref.list", json!({ "prefix": format!("heads/{branch}") }))?;
        Ok(all["items"].as_array().is_some_and(|items| !items.is_empty()))
    };

    assert_eq!(land("fine", &|| Ok(Value::Null))?, None);
    assert!(exists("fine")?);
    assert_eq!(land("signed", &|| Ok(rule(json!({ "signed_changes": true }))?))?, Some(ErrorKind::Forbidden));
    ask("ref.set", json!({ "name": "heads/removed", "target": base }))?;
    let remove = || Ok(ask("ref.set", json!({ "name": "heads/removed", "target": null, "expected": base }))?);
    assert_eq!(land("removed", &remove)?, Some(ErrorKind::Forbidden));
    rule(json!({ "signed_changes": false }))?;
    let protect = || Ok(rule(json!({ "protected_branches": ["protected"] }))?);
    assert_eq!(land("protected", &protect)?, Some(ErrorKind::Forbidden));
    for branch in ["signed", "removed", "protected"] {
        assert!(!exists(branch)?, "{branch} was made");
    }
    Ok(())
}

#[test]
fn an_approval_given_through_an_app_stops_counting_when_the_app_is_suspended() -> TestResult {
    let (world, ana, ben) = shared()?;
    world.call(&ana, "repo.set_policy", at(json!({ "policy": { "approvals_needed": 1 } })))?;
    let policy = json!({ "org": "ana", "agent_policy": { "approvals_count": true } });
    world.call(&ana, "org.update", policy)?;
    let one = world.change(&ben, "ana", "app", None, &[("a", Some("1\n"))])?;
    let review = at(json!({ "title": "t", "branch": "main", "changes": [one] }));
    world.call(&ben, "review.create", review)?;
    let key = HybridKeypair::generate()?;
    let app = json!({
        "org": "ana",
        "display_name": "Reviewer",
        "public_keys": [key.public_key()],
        "permissions": ["repo.read", "review.approve"],
    });
    let app = world.call(&ana, "app.set", app)?;
    let install = |suspended: bool| {
        json!({
            "org": "ana",
            "app": app["id"],
            "permissions": ["repo.read", "review.approve"],
            "suspended": suspended,
        })
    };
    let installed = world.call(&ana, "installation.set", install(false))?;
    let id = installed["id"].as_str().unwrap_or_default();
    let proof = oaktree_auth::prove_installation(&key, id, world.now())?;
    let made = world.call(&ana, "app.act_for_me", json!({ "proof": proof, "repo": "app" }))?;
    let through_app = world.caller(made["token"].as_str().unwrap_or_default())?;
    let approve = at(json!({ "number": 1, "verdict": "approve", "head": one }));
    let given = world.call_as(&through_app, "review.verdict", approve)?;
    assert_eq!(given["does_not_count"], Value::Null, "{given}");

    world.call(&ana, "installation.set", install(true))?;
    let shown = world.call(&ana, "review.get", at(json!({ "number": 1 })))?;
    assert!(
        shown["verdicts"][0]["does_not_count"]
            .as_str()
            .is_some_and(|why| why.contains("no longer approve")),
        "{shown}"
    );
    let refused = world.call(&ben, "review.land", at(json!({ "number": 1 })));
    assert_eq!(kind_of(refused), Some(ErrorKind::Forbidden));

    world.call(&ana, "installation.set", install(false))?;
    assert_eq!(world.call(&ben, "review.land", at(json!({ "number": 1 })))?["status"], "landed");
    Ok(())
}
