mod support;

use oaktree_auth::RepoName;
use oaktree_platform::egress::{Egress, Inbound, Outbound};
use oaktree_platform::maintenance::CHORES;
use oaktree_platform::{ErrorKind, Settings};
use serde_json::{Value, json};
use std::sync::{Arc, Mutex};
use support::{Any, TestResult, World, kind_of};

const TOKEN: &str = "do-not-show-me";

struct Echo(Mutex<Vec<Outbound>>);

impl Egress for Echo {
    fn send(&self, request: Outbound) -> Result<Inbound, String> {
        let said = request.headers.iter().map(|(name, value)| format!("{name}: {value}\n"));
        let body = said.collect::<String>().into_bytes();
        let header = request.headers.iter().find(|(name, _)| name == "authorization");
        let headers = vec![("x-seen".to_string(), header.map_or(String::new(), |held| held.1.clone()))];
        self.0.lock().map_err(|e| e.to_string())?.push(request);
        Ok(Inbound {
            status: 200,
            headers,
            body,
        })
    }
}

fn app(extra: Value) -> Value {
    let mut all = json!({ "org": "ana", "repo": "app" });
    if let (Value::Object(all), Value::Object(extra)) = (&mut all, extra) {
        all.extend(extra);
    }
    all
}

#[test]
fn a_secret_is_sent_only_where_it_may_go_and_never_shown() -> TestResult {
    let echo = Arc::new(Echo(Mutex::new(Vec::new())));
    let world = World::with_egress(Settings::default(), echo.clone())?;
    let ana = world.person("ana")?;
    let bob = world.person("bob")?;
    world.call(&ana, "repo.create", json!({ "org": "ana", "name": "app" }))?;
    let set = json!({ "name": "API", "value": TOKEN, "hosts": ["api.example.com"] });
    world.call(&ana, "secret.set", app(set))?;
    let call = |url: &str| app(json!({ "name": "API", "url": url }));
    let answer = world.call(&ana, "secret.call", call("https://api.example.com/v1"))?;
    assert_eq!(answer["status"], json!(200));
    assert!(!answer.to_string().contains(TOKEN), "{answer}");
    let sent = std::mem::take(&mut *echo.0.lock().map_err(|_| "poisoned")?);
    let held = ("authorization".to_string(), format!("Bearer {TOKEN}"));
    assert!(sent.len() == 1 && sent[0].headers.contains(&held));

    for elsewhere in [
        "https://example.com/v1",
        "https://api.example.com.evil.test/",
        "http://api.example.com/",
        "https://127.0.0.1/",
    ] {
        let refused = kind_of(world.call(&ana, "secret.call", call(elsewhere)));
        assert!(matches!(refused, Some(ErrorKind::Forbidden | ErrorKind::Invalid)), "{elsewhere}");
    }
    let olga = world.admin("olga")?;
    world.call(&olga, "keys.rotate", json!({ "distrust_older": true }))?;
    assert!(world.service.refresh_keys()?);
    let rewrap = CHORES.iter().find(|one| one.name == "rewrap secrets").ok_or("no such chore")?;
    assert_eq!((rewrap.work)(&world.service, world.now())?, 1);
    assert_eq!((rewrap.work)(&world.service, world.now())?, 0);
    let ana = world.sign_in("ana", ana.key)?;
    world.call(&ana, "secret.call", call("https://api.example.com/v1"))?;
    let sent = std::mem::take(&mut *echo.0.lock().map_err(|_| "poisoned")?);
    assert!(sent.len() == 1 && sent[0].headers.contains(&held), "the secret outlives the keys");
    let bob = world.sign_in("bob", bob.key)?;

    let set = app(json!({ "account": "bob", "role": "triage" }));
    world.call(&ana, "collaborator.set", set)?;
    let refused = world.call(&bob, "secret.call", call("https://api.example.com/v1"));
    assert_eq!(kind_of(refused), Some(ErrorKind::Forbidden));
    assert!(echo.0.lock().map_err(|_| "poisoned")?.is_empty());
    assert!(!world.call(&ana, "secret.list", app(json!({})))?.to_string().contains(TOKEN));
    assert!(!world.call(&ana, "audit.repo", app(json!({})))?.to_string().contains(TOKEN));
    Ok(())
}

#[test]
fn an_exported_repository_holds_nothing_of_anyone_else() -> TestResult {
    let world = World::new()?;
    let ana = world.person("ana")?;
    let bob = world.person("bob")?;
    let public = |org: &str| json!({ "org": org, "name": "app", "visibility": "public" });
    world.call(&ana, "repo.create", public("ana"))?;
    world.call(&bob, "repo.create", public("bob"))?;
    let hidden = "only bob knows";
    let issue = json!({ "org": "bob", "repo": "app", "title": hidden });
    world.call(&bob, "issue.create", issue)?;
    let change = world.change(&bob, "bob", "app", None, &[("b", Some("only bob has\n"))])?;
    let land = json!({ "org": "bob", "repo": "app", "branch": "main", "changes": [change] });
    world.call(&bob, "change.land", land)?;
    let name = |org| RepoName { org, repo: "app" };
    let mut archive = Vec::new();
    let denied = world.service.export_repo(&ana.caller, name("bob"), &mut archive, world.now());
    assert_eq!(kind_of(denied), Some(ErrorKind::Forbidden));
    assert!(archive.is_empty());
    let kept = world.service.export_repo(&ana.caller, name("ana"), &mut archive, world.now())?;
    assert_eq!(kept.objects, 0);
    for strange in [hidden, "only bob has", &change.to_hex(), "account:bob"] {
        assert!(!archive.windows(strange.len()).any(|part| part == strange.as_bytes()), "{strange}");
    }
    Ok(())
}

#[test]
fn an_issue_is_discussed_edited_closed_and_reopened() -> TestResult {
    let world = World::new()?;
    let ana = world.person("ana")?;
    let bob = world.person("bob")?;
    let carl = world.person("carl")?;
    let public = json!({ "org": "ana", "name": "app", "visibility": "public" });
    world.call(&ana, "repo.create", public)?;
    let opened = world.call(&bob, "issue.create", app(json!({ "title": "It breaks" })))?;
    let number = opened["number"].clone();
    let with = |extra: Value| -> Value {
        let mut input = app(json!({ "number": number }));
        if let (Value::Object(input), Value::Object(extra)) = (&mut input, extra) {
            input.extend(extra);
        }
        input
    };
    let said = world.call(&bob, "issue.comment", with(json!({ "body": "Look" })))?;
    let edit = |body: &str| with(json!({ "id": said["id"], "body": body }));
    world.call(&bob, "issue.edit_comment", edit("Look here"))?;
    assert!(world.call(&carl, "issue.edit_comment", edit("Not mine")).is_err());
    let labels = with(json!({ "labels": ["bug"], "assignees": ["ana"] }));
    assert!(world.call(&carl, "issue.update", labels.clone()).is_err());
    world.call(&ana, "issue.update", labels)?;
    let listed = |extra: Value| -> Any<usize> {
        let page = world.call(&carl, "issue.list", app(extra))?;
        Ok(page["items"].as_array().map_or(0, Vec::len))
    };
    assert_eq!(listed(json!({ "label": "bug", "assignee": "ana" }))?, 1);
    assert_eq!(listed(json!({ "label": "other" }))?, 0);
    assert!(world.call(&carl, "issue.update", with(json!({ "state": "closed" }))).is_err());
    world.call(&bob, "issue.update", with(json!({ "state": "closed", "title": "It broke" })))?;
    assert_eq!(listed(json!({ "state": "open" }))?, 0);
    world.call(&ana, "issue.update", with(json!({ "state": "open" })))?;
    assert_eq!(listed(json!({ "state": "open" }))?, 1);
    let comments = world.call(&carl, "issue.list_comments", with(json!({})))?;
    assert_eq!(comments["items"][0]["body"], json!("Look here"));
    Ok(())
}

#[test]
fn sorting_and_editing_issues_of_others_needs_triage() -> TestResult {
    let world = World::new()?;
    let ana = world.person("ana")?;
    let (bob, eve) = (world.person("bob")?, world.person("eve")?);
    world.call(&ana, "org.create", json!({ "slug": "acme" }))?;
    let join = json!({ "org": "acme", "account": "bob", "role": "member" });
    world.call(&ana, "member.set", join)?;
    world.call(&bob, "invitation.answer", json!({ "from": "acme" }))?;
    let new = json!({ "org": "acme", "name": "app", "visibility": "public" });
    world.call(&ana, "repo.create", new)?;
    let at = |extra: Value| {
        let mut all = app(extra);
        all["org"] = json!("acme");
        all
    };
    world.call(&ana, "issue.create", at(json!({ "title": "Mine" })))?;
    let give = |role: &str| {
        world.call(&ana, "collaborator.set", at(json!({ "account": "eve", "role": role })))
    };
    let others = [
        ("issue.update", json!({ "number": 1, "state": "closed", "title": "Changed" })),
        ("issue.update", json!({ "number": 1, "labels": ["bug"] })),
        ("issue.create", json!({ "title": "Sorted", "labels": ["bug"] })),
        ("campaign.set", json!({ "title": "Plan", "issues": [1] })),
    ];
    give("read")?;
    for who in [&eve, &bob] {
        for (name, input) in &others {
            let refused = kind_of(world.call(who, name, at(input.clone())));
            assert_eq!(refused, Some(ErrorKind::Forbidden), "{} {name} {input}", who.name);
        }
        let own = world.call(who, "issue.create", at(json!({ "title": "Broken" })))?;
        let number = &own["number"];
        let edit = json!({ "number": number, "title": "Still broken", "state": "closed" });
        world.call(who, "issue.update", at(edit))?;
        let sort = json!({ "number": number, "labels": ["bug"] });
        assert_eq!(kind_of(world.call(who, "issue.update", at(sort))), Some(ErrorKind::Forbidden));
    }
    let kept = world.call(&ana, "issue.get", at(json!({ "number": 1 })))?;
    assert_eq!((&kept["title"], &kept["state"]), (&json!("Mine"), &json!("open")));
    give("triage")?;
    for (name, input) in &others {
        world.call(&eve, name, at(input.clone())).map_err(|error| format!("{name} {input}: {error}"))?;
    }
    Ok(())
}
