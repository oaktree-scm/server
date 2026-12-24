mod support;

use oaktree_platform::ErrorKind;
use oaktree_platform::operation::Options;
use serde_json::{Value, json};
use support::{TestResult, World, kind_of};

fn id(value: &Value) -> Result<oaktree_crypto::ObjectId, Box<dyn std::error::Error>> {
    Ok(serde_json::from_value(value.clone())?)
}

#[test]
fn every_operation_in_the_source_is_registered_once() -> TestResult {
    let source = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut declared = 0usize;
    for file in std::fs::read_dir(source)? {
        let text = std::fs::read_to_string(file?.path())?;
        let count = |wanted: &dyn Fn(&str) -> bool| text.lines().filter(|l| wanted(l)).count();
        let direct = |line: &str| matches!(line, "operation! {" | "public_operation! {");
        let in_macro = count(&|line| line.starts_with(' ') && line.trim() == "operation! {");
        let uses = count(&|line| line.ends_with("_operations! {") && !line.starts_with("macro"));
        declared += count(&direct) + in_macro * uses;
    }
    let entries = oaktree_platform::registry::entries();
    assert_eq!(entries.len(), declared);
    let mut routes: Vec<_> = entries.iter().map(|e| (e.spec.method.as_str(), e.spec.path)).collect();
    routes.sort_unstable();
    routes.dedup();
    assert_eq!(routes.len(), entries.len());
    for entry in entries {
        let schema = entry.input_schema();
        for name in entry.spec.path_parameters() {
            assert!(
                schema.pointer("/properties").and_then(|p| p.get(name)).is_some(),
                "{} has no input for path parameter {name}",
                entry.spec.name
            );
        }
    }
    Ok(())
}

#[test]
fn two_people_review_and_land_a_stack() -> TestResult {
    let world = World::new()?;
    let ana = world.person("ana")?;
    let ben = world.person("ben")?;
    world.call(&ana, "org.create", json!({ "slug": "acme" }))?;
    world.call(&ana, "repo.create", json!({ "org": "acme", "name": "app" }))?;
    let at = json!({ "org": "acme", "repo": "app" });
    let with = |extra: Value| {
        let mut all = at.clone();
        if let (Value::Object(all), Value::Object(extra)) = (&mut all, extra) {
            all.extend(extra);
        }
        all
    };
    assert_eq!(kind_of(world.call(&ben, "repo.get", at.clone())), Some(ErrorKind::NotFound));

    world.call(&ana, "member.set", json!({ "org": "acme", "account": "ben", "role": "write" }))?;
    assert_eq!(kind_of(world.call(&ben, "repo.get", at.clone())), Some(ErrorKind::NotFound));
    let invited = world.call(&ben, "invitation.list", json!({}))?;
    let org_id = &invited["items"][0]["org_id"];
    world.call(&ben, "invitation.answer", json!({ "from": org_id }))?;
    world.call(&ben, "repo.get", at.clone())?;

    let first = world.change(&ana, "acme", "app", None, &[("src/a.rs", Some("fn a() {}\n"))])?;
    let landed = world.call(&ana, "change.land", with(json!({ "branch": "main", "changes": [first] })))?;
    assert_eq!(landed["status"], "landed");
    let tip = id(&landed["receipt"]["landed_changeset_id"])?;
    let again = world.call(&ana, "change.land", with(json!({ "branch": "main", "changes": [first] })))?;
    assert_eq!(again["status"], "already_landed");

    world.call(
        &ana,
        "repo.set_policy",
        with(json!({ "policy": { "approvals_needed": 1, "fenced_paths": ["infra"] } })),
    )?;
    let one = world.change(&ben, "acme", "app", Some(tip), &[("src/b.rs", Some("fn b() {}\n"))])?;
    let two = world.change(&ben, "acme", "app", Some(one), &[("src/c.rs", Some("fn c() {}\n"))])?;
    let direct = world.call(&ben, "change.land", with(json!({ "branch": "main", "changes": [one, two] })));
    assert_eq!(kind_of(direct), Some(ErrorKind::Forbidden));

    let issue = world.call(&ana, "issue.create", with(json!({ "title": "needs b" })))?;
    let review = world.call(
        &ben,
        "review.create",
        with(json!({
            "title": "Add b and c",
            "description": format!("Fixes #{}", issue["number"]),
            "branch": "main",
            "changes": [one, two],
        })),
    )?;
    let number = &review["number"];
    let unapproved = world.call(&ben, "review.land", with(json!({ "number": number })));
    assert_eq!(kind_of(unapproved), Some(ErrorKind::Forbidden));
    let own = world.call(
        &ben,
        "review.verdict",
        with(json!({ "number": number, "verdict": "approve", "head": two })),
    );
    assert_eq!(kind_of(own), Some(ErrorKind::Forbidden));

    let comment = world.call(
        &ana,
        "review.comment",
        with(json!({ "number": number, "body": "why?", "path": "src/b.rs", "line": 1 })),
    )?;
    world.call(
        &ana,
        "review.verdict",
        with(json!({ "number": number, "verdict": "approve", "head": two })),
    )?;
    let unresolved = world.call(&ben, "review.land", with(json!({ "number": number })));
    assert_eq!(kind_of(unresolved), Some(ErrorKind::Forbidden));
    world.call(
        &ben,
        "review.resolve_comment",
        with(json!({ "number": number, "id": comment["id"] })),
    )?;
    let dry = Options {
        dry_run: true,
        idempotency_key: None,
    };
    let plan = world.call_with(&ben.caller, "review.land", with(json!({ "number": number })), &dry)?;
    assert_eq!(plan["status"], "ready");
    let landed = world.call(&ben, "review.land", with(json!({ "number": number })))?;
    assert_eq!(landed["status"], "landed");

    let detail = world.call(&ana, "review.get", with(json!({ "number": number })))?;
    assert_eq!(detail["review"]["state"], "landed");
    let issue = world.call(&ana, "issue.get", with(json!({ "number": issue["number"] })))?;
    assert_eq!(issue["state"], "closed");
    let log = world.call(&ana, "change.log", with(json!({ "revision": "main", "limit": 2 })))?;
    assert_eq!(log["items"].as_array().map(Vec::len), Some(2));
    let rest = world.call(
        &ana,
        "change.log",
        with(json!({ "revision": "main", "after": log["next"] })),
    )?;
    assert_eq!(rest["items"].as_array().map(Vec::len), Some(1));
    let file = world.call(&ana, "file.read", with(json!({ "revision": "main", "path": "src/c.rs" })))?;
    assert_eq!(file["text"], "fn c() {}\n");
    let done = world.call(&ana, "contribution.list", with(json!({ "actor": "ben" })))?;
    assert_eq!(done["items"].as_array().map(Vec::len), Some(2));
    Ok(())
}

#[test]
fn a_new_version_cancels_earlier_approvals() -> TestResult {
    let world = World::new()?;
    let ana = world.person("ana")?;
    let ben = world.person("ben")?;
    world.call(&ana, "repo.create", json!({ "org": "ana", "name": "app" }))?;
    let set = json!({ "org": "ana", "repo": "app", "account": "ben", "role": "write" });
    world.call(&ana, "collaborator.set", set)?;
    let policy = json!({ "org": "ana", "repo": "app", "policy": { "approvals_needed": 1 } });
    world.call(&ana, "repo.set_policy", policy)?;
    let one = world.change(&ben, "ana", "app", None, &[("a", Some("1\n"))])?;
    let review = json!({ "org": "ana", "repo": "app", "title": "t", "branch": "main", "changes": [one] });
    world.call(&ben, "review.create", review)?;
    let approve = |head| json!({ "org": "ana", "repo": "app", "number": 1, "verdict": "approve", "head": head });
    world.call(&ana, "review.verdict", approve(one))?;
    let two = world.change(&ben, "ana", "app", None, &[("a", Some("evil\n"))])?;
    let update = json!({ "org": "ana", "repo": "app", "number": 1, "changes": [two] });
    world.call(&ben, "review.update", update)?;
    let land = json!({ "org": "ana", "repo": "app", "number": 1 });
    assert_eq!(kind_of(world.call(&ben, "review.land", land.clone())), Some(ErrorKind::Forbidden));
    assert_eq!(kind_of(world.call(&ana, "review.verdict", approve(one))), Some(ErrorKind::Conflict));
    world.call(&ana, "review.verdict", approve(two))?;
    let landed = world.call(&ben, "review.land", land)?;
    assert_eq!(landed["status"], "landed");
    Ok(())
}

#[test]
fn dry_runs_and_repeats_change_nothing_extra() -> TestResult {
    let world = World::new()?;
    let ana = world.person("ana")?;
    let dry = Options {
        dry_run: true,
        idempotency_key: None,
    };
    let create = json!({ "org": "ana", "name": "app" });
    world.call_with(&ana.caller, "repo.create", create.clone(), &dry)?;
    let at = json!({ "org": "ana", "repo": "app" });
    assert_eq!(kind_of(world.call(&ana, "repo.get", at.clone())), Some(ErrorKind::NotFound));

    let once = Options {
        dry_run: false,
        idempotency_key: Some("k1".to_string()),
    };
    let first = world.call_with(&ana.caller, "repo.create", create.clone(), &once)?;
    let second = world.call_with(&ana.caller, "repo.create", create, &once)?;
    assert_eq!(first["id"], second["id"]);
    let other = json!({ "org": "ana", "name": "other" });
    let reused = world.call_with(&ana.caller, "repo.create", other, &once);
    assert_eq!(kind_of(reused), Some(ErrorKind::Conflict));

    let token = world.call_with(&ana.caller, "token.create", json!({}), &once)?;
    assert!(token["token"].is_string());
    let repeat = world.call_with(&ana.caller, "token.create", json!({}), &once);
    assert_eq!(kind_of(repeat), Some(ErrorKind::Conflict));
    Ok(())
}

#[test]
fn renamed_repositories_forward_and_deleted_ones_can_come_back() -> TestResult {
    let world = World::new()?;
    let ana = world.person("ana")?;
    let made = world.call(&ana, "repo.create", json!({ "org": "ana", "name": "old" }))?;
    world.call(&ana, "repo.update", json!({ "org": "ana", "repo": "old", "rename": "new" }))?;
    let through_old = world.call(&ana, "repo.get", json!({ "org": "ana", "repo": "old" }))?;
    assert_eq!(through_old["name"], "new");
    world.call(&ana, "repo.delete", json!({ "org": "ana", "repo": "new" }))?;
    let gone = world.call(&ana, "repo.get", json!({ "org": "ana", "repo": "new" }));
    assert_eq!(kind_of(gone), Some(ErrorKind::NotFound));
    let restore = json!({ "org": "ana", "repo_id": made["id"] });
    world.call(&ana, "repo.restore", restore)?;
    world.call(&ana, "repo.get", json!({ "org": "ana", "repo": "new" }))?;
    world.call(&ana, "repo.delete", json!({ "org": "ana", "repo": "new" }))?;
    world.advance(31 * 86_400);
    let ana = world.sign_in("ana", ana.key)?;
    let late = world.call(&ana, "repo.restore", json!({ "org": "ana", "repo_id": made["id"] }));
    assert_eq!(kind_of(late), Some(ErrorKind::NotFound));
    Ok(())
}

#[test]
fn organizations_are_renamed_hand_over_repositories_and_come_back() -> TestResult {
    let world = World::new()?;
    let (olga, ana, ben) = (world.admin("olga")?, world.person("ana")?, world.person("ben")?);
    let made = world.call(&ana, "org.create", json!({ "slug": "acme" }))?;
    world.call(&ana, "repo.create", json!({ "org": "acme", "name": "app" }))?;
    world.call(&ana, "org.update", json!({ "org": "acme", "rename": "apex" }))?;
    let renamed = world.call(&ana, "org.get", json!({ "org": "apex" }))?;
    assert_eq!((&renamed["id"], &renamed["slug"]), (&made["id"], &json!("apex")));

    let change = world.change(&ana, "apex", "app", None, &[("a.txt", Some("kept\n"))])?;
    let app = |org: &str| json!({ "org": org, "repo": "app" });
    let land = json!({ "org": "apex", "repo": "app", "branch": "main", "changes": [change] });
    world.call(&ana, "change.land", land)?;
    world.call(&ben, "org.create", json!({ "slug": "bolt" }))?;
    let to = |org: &str| json!({ "org": "apex", "repo": "app", "to_org": org });
    assert!(world.call(&ana, "repo.transfer", to("bolt")).is_err());
    world.call(&ana, "repo.transfer", to("ana"))?;
    for org in ["ana", "apex"] {
        let mut file = app(org);
        file["revision"] = json!("main");
        file["path"] = json!("a.txt");
        assert_eq!(world.call(&ana, "file.read", file)?["text"], "kept\n", "{org}");
    }

    world.call(&ana, "org.delete", json!({ "org": "apex", "confirm": "apex" }))?;
    let gone = |who| kind_of(world.call(who, "org.get", json!({ "org": "apex" })));
    assert_eq!(gone(&ana), Some(ErrorKind::NotFound));
    world.call(&olga, "org.administer", json!({ "org": "apex", "resume": true }))?;
    let again = json!({ "org": "apex", "account": "ana", "reason": "It was deleted by mistake" });
    world.call(&olga, "org.recover", again)?;
    assert_eq!(world.call(&ana, "org.get", json!({ "org": "apex" }))?["id"], made["id"]);
    Ok(())
}

#[test]
fn every_operation_is_used_by_a_test_of_what_it_does() -> TestResult {
    let tests = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests");
    let mut text = String::new();
    for folder in [tests.clone(), tests.join("support")] {
        for file in std::fs::read_dir(folder)? {
            let path = file?.path();
            if path.extension().is_some_and(|kind| kind == "rs") && !path.ends_with("authorization.rs") {
                text.push_str(&std::fs::read_to_string(path)?);
            }
        }
    }
    let entries = oaktree_platform::registry::entries().iter();
    let unused: Vec<&str> =
        entries.map(|entry| entry.spec.name).filter(|name| !text.contains(&format!("\"{name}\""))).collect();
    assert!(unused.is_empty(), "nothing shows what these do: {unused:#?}");
    Ok(())
}
