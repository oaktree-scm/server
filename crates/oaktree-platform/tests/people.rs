mod support;

use oaktree_auth::{KeyProof, ProofKey, ProofKeyRequest, prove_installation};
use oaktree_crypto::{HybridKemKeypair, HybridKeypair};
use oaktree_platform::ErrorKind;
use serde_json::{Map, Value, json};
use support::office::{Office, at, items, names};
use support::{Any, TestResult, World, kind_of};

fn fields(value: Value) -> Map<String, Value> {
    match value {
        Value::Object(fields) => fields,
        _ => Map::new(),
    }
}

fn text(value: &Value) -> &str {
    value.as_str().unwrap_or_default()
}

#[test]
fn a_name_can_change_but_not_into_something_misleading() -> TestResult {
    let world = World::new()?;
    let (olga, ana, ben) = (world.admin("olga")?, world.person("ana")?, world.person("ben")?);
    world.call(&ana, "account.update", json!({ "display_name": "\u{0645}\u{06cc}\u{200c}\u{062e}\u{0648}\u{0627}\u{0647}\u{0645}" }))?;
    world.call(&ana, "account.update", json!({ "display_name": "Ana Ruiz" }))?;
    let seen = world.call(&ben, "account.get", json!({ "account": "ana" }))?;
    assert_eq!((&seen["id"], &seen["display_name"]), (&json!("ana"), &json!("Ana Ruiz")));
    assert_eq!(items(&seen["signing_keys"]).len(), 1);
    for bad in ["", "   ", "Ana\0", "Ana\u{202e}nimda", "two\nlines", &"x".repeat(10_000)] {
        let refused = world.call(&ana, "account.update", json!({ "display_name": bad }));
        assert_eq!(kind_of(refused), Some(ErrorKind::Invalid), "{bad:?} was taken as a name");
        let key = HybridKeypair::generate()?.public_key();
        let code = world.call(&olga, "account.invite", json!({}))?["code"].clone();
        let opened = json!({ "account": "eve", "public_key": key, "display_name": bad, "code": code });
        let refused = world.call_public("account.register", fields(opened));
        assert_eq!(kind_of(refused), Some(ErrorKind::Invalid), "{bad:?} was taken for a new account");
    }
    let unknown = world.call(&ben, "account.get", json!({ "account": "nobody" }));
    assert_eq!(kind_of(unknown), Some(ErrorKind::NotFound));
    Ok(())
}

#[test]
fn removing_a_key_ends_what_it_opened_and_the_last_one_stays() -> TestResult {
    let world = World::new()?;
    let ana = world.person("ana")?;
    let only = ana.key.public_key().key_id_hex();
    let refused = world.call(&ana, "key.remove", json!({ "key_id": only }));
    assert_eq!(kind_of(refused), Some(ErrorKind::Conflict));

    let second = HybridKeypair::generate()?;
    let id = second.public_key().key_id_hex();
    world.call(&ana, "key.add", json!({ "public_key": second.public_key(), "label": "laptop" }))?;
    let laptop = world.sign_in("ana", second)?;
    world.call(&laptop, "account.show", json!({}))?;
    let gone = world.call(&ana, "key.remove", json!({ "key_id": id }))?;
    assert_eq!((&gone["label"], &gone["removed"]), (&json!("laptop"), &json!(true)));
    let ended = world.call(&laptop, "account.show", json!({}));
    assert_eq!(kind_of(ended), Some(ErrorKind::Unauthenticated));
    assert!(world.sign_in("ana", laptop.key).is_err(), "a removed key still signs in");
    let twice = world.call(&ana, "key.remove", json!({ "key_id": id }));
    assert_eq!(kind_of(twice), Some(ErrorKind::NotFound));
    world.call(&ana, "account.show", json!({}))?;
    Ok(())
}

#[test]
fn another_machine_signs_in_with_the_code_it_shows() -> TestResult {
    let world = World::new()?;
    let ana = world.person("ana")?;
    let key = HybridKeypair::generate()?;
    let start = json!({ "public_key": key.public_key(), "label": "desk" });
    let started = world.call_public("device.start", fields(start))?;
    let finish = || {
        let code = json!({ "device_code": started["device_code"] });
        world.call_public("device.finish", fields(code))
    };
    assert_eq!(finish()?, Value::Null);
    let wrong = world.call(&ana, "device.approve", json!({ "user_code": "AAAA-AAAA" }));
    assert!(wrong.is_err());
    let approve = json!({ "user_code": started["user_code"] });
    assert_eq!(world.call(&ana, "device.approve", approve.clone())?["label"], "desk");
    assert_eq!(finish()?, "ana");
    assert!(world.call(&ana, "device.approve", approve).is_err(), "a code worked twice");
    let desk = world.sign_in("ana", key)?;
    assert_eq!(world.call(&desk, "account.show", json!({}))?["account"]["id"], "ana");

    let late = HybridKeypair::generate()?;
    let start = json!({ "public_key": late.public_key(), "label": "late" });
    let started = world.call_public("device.start", fields(start))?;
    world.advance(3600);
    let approve = json!({ "user_code": started["user_code"] });
    assert!(world.call(&ana, "device.approve", approve).is_err(), "an old code still worked");
    Ok(())
}

#[test]
fn a_recovery_code_replaces_every_key_once() -> TestResult {
    let world = World::new()?;
    let olga = world.admin("olga")?;
    let ana = world.person("ana")?;
    let code = world.call(&olga, "account.invite", json!({ "recovers": "ana" }))?["code"].clone();
    let key = HybridKeypair::generate()?;
    let recover = fields(json!({ "code": code, "public_key": key.public_key() }));
    world.call_public("account.recover", recover.clone())?;
    let old = world.call(&ana, "account.show", json!({}));
    assert_eq!(kind_of(old), Some(ErrorKind::Unauthenticated));
    assert!(world.sign_in("ana", ana.key).is_err(), "a lost key still signs in");
    let back = world.sign_in("ana", key)?;
    world.call(&back, "account.show", json!({}))?;
    assert!(world.call_public("account.recover", recover).is_err(), "a code worked twice");
    let opens = world.call(&olga, "account.invite", json!({}))?["code"].clone();
    let other = HybridKeypair::generate()?.public_key();
    let misused = fields(json!({ "code": opens, "public_key": other }));
    assert!(world.call_public("account.recover", misused).is_err());
    Ok(())
}

#[test]
fn an_account_can_be_stopped_and_opened_again() -> TestResult {
    let world = World::new()?;
    let olga = world.admin("olga")?;
    let mut ana = world.person("ana")?;
    let set = |disabled: bool| json!({ "account": "ana", "disabled": disabled });
    world.call(&olga, "account.administer", set(true))?;
    assert!(world.call(&ana, "account.show", json!({})).is_err());
    assert!(world.renew(&mut ana).is_err(), "a stopped account signed in");
    world.call(&olga, "account.administer", set(false))?;
    world.renew(&mut ana)?;
    world.call(&ana, "account.show", json!({}))?;
    let own = json!({ "account": "olga", "platform_admin": false });
    assert_eq!(kind_of(world.call(&olga, "account.administer", own)), Some(ErrorKind::Conflict));
    assert!(world.call(&ana, "account.administer", set(true)).is_err());
    Ok(())
}

#[test]
fn tokens_are_listed_until_they_end() -> TestResult {
    let world = World::new()?;
    let (ana, ben) = (world.person("ana")?, world.person("ben")?);
    let make = json!({ "agent": { "name": "helper" }, "ttl_seconds": 600 });
    let made = world.call(&ana, "token.create", make)?;
    let has = |who| -> Any<bool> {
        let listed = world.call(who, "token.list", json!({ "limit": 100 }))?;
        Ok(items(&listed["items"]).iter().any(|one| one["token_id"] == made["token_id"]))
    };
    assert!(has(&ana)?, "a new token is not listed");
    assert!(!has(&ben)?, "someone else sees it");
    assert!(world.call(&ben, "token.revoke", json!({ "token_id": made["token_id"] })).is_err());
    world.advance(700);
    assert!(!has(&ana)?, "a token that ended is still listed");
    Ok(())
}

#[test]
fn a_team_gives_access_and_takes_it_away() -> TestResult {
    let Office { world, ana, ben, .. } = Office::open("read")?;
    let commit = |text: &str| {
        at(json!({ "message": text, "branch": format!("try-{text}"), "base": Value::Null,
                   "edits": [{ "do": "write", "path": "b.txt", "content": text }] }))
    };
    assert_eq!(kind_of(world.call(&ben, "change.commit", commit("one"))), Some(ErrorKind::Forbidden));
    let team = json!({ "org": "acme", "slug": "core", "members": ["ben"], "repos": { "app": "write" } });
    world.call(&ana, "team.set", team.clone())?;
    world.call(&ben, "change.commit", commit("two"))?;
    let listed = world.call(&ben, "team.list", json!({ "org": "acme" }))?;
    assert_eq!(listed["items"][0]["members"], json!(["ben"]));
    let mut empty = team.clone();
    empty["members"] = json!([]);
    world.call(&ana, "team.set", empty)?;
    assert_eq!(kind_of(world.call(&ben, "change.commit", commit("three"))), Some(ErrorKind::Forbidden));
    world.call(&ana, "team.set", team.clone())?;
    world.call(&ben, "change.commit", commit("four"))?;
    world.call(&ana, "team.delete", json!({ "org": "acme", "slug": "core" }))?;
    assert_eq!(kind_of(world.call(&ben, "change.commit", commit("five"))), Some(ErrorKind::Forbidden));
    let listed = world.call(&ana, "team.list", json!({ "org": "acme" }))?;
    assert_eq!(listed["items"], json!([]));
    let mut stranger = team;
    stranger["members"] = json!(["nobody"]);
    assert_eq!(kind_of(world.call(&ana, "team.set", stranger)), Some(ErrorKind::Invalid));
    Ok(())
}

#[test]
fn people_leave_but_the_last_owner_stays() -> TestResult {
    let Office { world, ana, ben, .. } = Office::open("write")?;
    world.call(&ana, "team.set", json!({ "org": "acme", "slug": "core", "members": ["ben"] }))?;
    let left = world.call(&ben, "org.leave", json!({ "org": "acme" }))?;
    assert_eq!(left["account"], "ben");
    assert_eq!(kind_of(world.call(&ben, "repo.get", at(json!({})))), Some(ErrorKind::NotFound));
    let teams = world.call(&ana, "team.list", json!({ "org": "acme" }))?;
    assert_eq!(teams["items"][0]["members"], json!([]), "a team kept someone who left");
    let last = world.call(&ana, "org.leave", json!({ "org": "acme" }));
    assert_eq!(kind_of(last), Some(ErrorKind::Conflict));
    world.call(&ana, "repo.get", at(json!({})))?;
    Ok(())
}

#[test]
fn a_fleet_works_where_it_may_until_it_is_stopped() -> TestResult {
    let Office { world, ana, ben, .. } = Office::open("write")?;
    world.call(&ana, "team.set", json!({ "org": "acme", "slug": "core", "members": ["ben"] }))?;
    let fleet = json!({
        "org": "acme", "slug": "bots", "team": "core", "repos": ["app"], "write_paths": ["docs"],
    });
    world.call(&ana, "fleet.set", fleet.clone())?;
    let ask = json!({ "org": "acme", "slug": "bots", "agent": { "name": "lead" } });
    let made = world.call(&ben, "fleet.token", ask.clone())?;
    let bot = world.caller(text(&made["token"]))?;
    let commit = |path: &str| {
        at(json!({ "message": "x", "branch": "main",
                   "edits": [{ "do": "write", "path": path, "content": "text\n" }] }))
    };
    world.call_as(&bot, "change.commit", commit("docs/a.md"))?;
    let outside = world.call_as(&bot, "change.commit", commit("src/a.rs"));
    assert_eq!(kind_of(outside), Some(ErrorKind::Forbidden));
    world.call(&ana, "repo.create", json!({ "org": "acme", "name": "other" }))?;
    let other = world.call_as(&bot, "repo.get", json!({ "org": "acme", "repo": "other" }));
    assert_eq!(kind_of(other), Some(ErrorKind::NotFound));

    let mut stopped = fleet;
    stopped["quarantine"] = json!("it deleted something");
    world.call(&ana, "fleet.set", stopped)?;
    assert!(world.call_as(&bot, "repo.get", at(json!({}))).is_err(), "a stopped agent goes on");
    assert!(world.call(&ben, "fleet.token", ask).is_err(), "a stopped fleet started an agent");
    let shown = world.call(&ben, "fleet.list", json!({ "org": "acme" }))?;
    assert_eq!(shown["items"][0]["quarantine_reason"], "it deleted something");
    Ok(())
}

#[test]
fn an_app_acts_for_someone_only_as_far_as_both_may_go() -> TestResult {
    let Office { world, ana, ben, .. } = Office::open("read")?;
    let key = HybridKeypair::generate()?;
    let app = json!({
        "org": "acme", "display_name": "Helper", "public_keys": [key.public_key()],
        "permissions": ["repo.read", "issue.write"],
    });
    let app = world.call(&ana, "app.set", app)?;
    let listed = world.call(&ana, "app.list", json!({ "org": "acme" }))?;
    assert_eq!(listed["items"][0]["id"], app["id"]);
    let install = json!({ "org": "acme", "app": app["id"], "permissions": ["repo.read"] });
    let installed = world.call(&ana, "installation.set", install)?;
    let shown = world.call(&ben, "installation.list", json!({ "org": "acme" }))?;
    assert_eq!(shown[0]["id"], installed["id"]);

    let proof = || prove_installation(&key, text(&installed["id"]), world.now());
    let made = world.call(&ben, "app.act_for_me", json!({ "proof": proof()?, "repo": "app" }))?;
    let bot = world.caller(text(&made["token"]))?;
    let own = &ben.caller.token.claims.token_id;
    let refused = world.call_as(&bot, "token.revoke", json!({ "token_id": own }));
    assert_eq!(kind_of(refused), Some(ErrorKind::Forbidden), "an app ended its user's session");
    let both = world.caller(text(&made["token"]))?;
    world.call_as(&both, "repo.get", at(json!({})))?;
    let issue = at(json!({ "title": "Hello there" }));
    assert_eq!(kind_of(world.call_as(&both, "issue.create", issue)), Some(ErrorKind::Forbidden));
    let eve = world.person("eve")?;
    let outsider = world.call(&eve, "app.act_for_me", json!({ "proof": proof()? }));
    if let Ok(made) = outsider {
        let caller = world.caller(text(&made["token"]))?;
        assert!(world.call_as(&caller, "repo.get", at(json!({}))).is_err(), "an app let someone in");
    }

    world.call(&ana, "app.delete", json!({ "org": "acme", "id": app["id"] }))?;
    assert!(world.call_as(&both, "repo.get", at(json!({}))).is_err(), "a deleted app goes on");
    assert!(world.call(&ben, "app.act_for_me", json!({ "proof": proof()? })).is_err());
    let listed = world.call(&ana, "app.list", json!({ "org": "acme" }))?;
    assert_eq!(listed["items"], json!([]));
    Ok(())
}

#[test]
fn an_operator_sees_the_servers_keys_and_whom_it_trusts() -> TestResult {
    let world = World::new()?;
    let (olga, ana) = (world.admin("olga")?, world.person("ana")?);
    let before = items(&world.call(&olga, "keys.list", json!({}))?).len();
    world.call(&olga, "keys.rotate", json!({}))?;
    world.service.refresh_keys()?;
    assert_eq!(items(&world.call(&olga, "keys.list", json!({}))?).len(), before + 1);

    let other = HybridKeypair::generate()?.public_key();
    world.call(&olga, "server.trust", json!({ "name": "west", "public_key": other }))?;
    let trusted = world.call(&olga, "server.trusted", json!({}))?;
    assert_eq!(names(&trusted, "name"), ["west"]);
    world.call(&olga, "server.distrust", json!({ "key_id": other.key_id_hex() }))?;
    assert_eq!(world.call(&olga, "server.trusted", json!({}))?, json!([]));
    let twice = world.call(&olga, "server.distrust", json!({ "key_id": other.key_id_hex() }));
    assert_eq!(kind_of(twice), Some(ErrorKind::NotFound));
    for name in ["keys.list", "server.trusted"] {
        assert_eq!(kind_of(world.call(&ana, name, json!({}))), Some(ErrorKind::Forbidden));
    }
    Ok(())
}

#[test]
fn trusted_outside_workloads_are_listed_until_removed() -> TestResult {
    let Office { world, ana, ben, .. } = Office::open("read")?;
    let rule = json!({
        "org": "acme", "issuer": "https://ci.example", "audience": "oak",
        "subject": "build:main", "repo": "app", "permissions": ["repo.read"],
    });
    let made = world.call(&ana, "federation.set", rule)?;
    let list = || world.call(&ana, "federation.list", json!({ "org": "acme" }));
    assert_eq!(list()?[0]["subject_pattern"], "build:main");
    assert!(world.call(&ben, "federation.list", json!({ "org": "acme" })).is_err());
    world.call(&ana, "federation.remove", json!({ "org": "acme", "id": made["id"] }))?;
    assert_eq!(list()?, json!([]));
    Ok(())
}

#[test]
fn a_proposal_can_be_seen_and_taken_back() -> TestResult {
    let Office { world, ana, ben, .. } = Office::open("owner")?;
    let guard = json!({ "org": "acme", "second_person": ["repo.set_policy"] });
    world.call(&ana, "org.update", guard)?;
    let ask = json!({
        "org": "acme", "operation": "repo.set_policy", "reason": "safer",
        "input": at(json!({ "policy": { "approvals_needed": 2 } })),
    });
    let made = world.call(&ana, "proposal.create", ask.clone())?;
    let list = |all: bool| world.call(&ben, "proposal.list", json!({ "org": "acme", "all": all }));
    assert_eq!(list(false)?["items"][0]["reason"], "safer");
    let place = json!({ "org": "acme", "number": made["number"] });
    let gone = world.call(&ana, "proposal.withdraw", place.clone())?;
    assert_eq!((&gone["state"], &gone["by"]), (&json!("withdrawn"), &json!("ana")));
    assert_eq!(list(false)?["items"], json!([]));
    assert_eq!(items(&list(true)?["items"]).len(), 1);
    assert!(world.call(&ben, "proposal.approve", place).is_err(), "a withdrawn proposal was used");
    let repo = world.call(&ana, "repo.get", at(json!({})))?;
    assert_eq!(repo["policy"]["approvals_needed"], 0);

    let late = world.call(&ana, "proposal.create", ask)?;
    world.advance(60 * 24 * 3600);
    let (mut ana, mut ben) = (ana, ben);
    world.renew(&mut ana)?;
    world.renew(&mut ben)?;
    let place = json!({ "org": "acme", "number": late["number"] });
    assert!(world.call(&ben, "proposal.approve", place).is_err(), "an old proposal was used");
    Ok(())
}

#[test]
fn a_session_needs_a_fresh_proof_and_never_exceeds_it() -> TestResult {
    let world = World::new()?;
    let ana = world.person("ana")?;
    let start = |proof: &KeyProof, more: Value| {
        let mut input = fields(json!({ "proof": proof }));
        input.extend(fields(more));
        world.call_public("session.create", input)
    };
    let proof = KeyProof::sign_in("ana", &ana.key, world.now())?;
    let only = json!({ "limits": { "permissions": ["repo.read", "org.read"] }, "ttl_seconds": 600 });
    let made = start(&proof, only)?;
    let narrow = world.caller(text(&made["token"]))?;
    world.call_as(&narrow, "repo.list", json!({ "org": "ana" }))?;
    let create = json!({ "org": "ana", "name": "app" });
    assert_eq!(kind_of(world.call_as(&narrow, "repo.create", create)), Some(ErrorKind::Forbidden));
    assert!(start(&proof, json!({})).is_err(), "a proof worked twice");
    world.advance(700);
    assert!(world.call_as(&narrow, "repo.list", json!({ "org": "ana" })).is_err());

    let other = KeyProof::sign_in("ana", &HybridKeypair::generate()?, world.now())?;
    assert!(start(&other, json!({})).is_err(), "a stranger's key signed in");
    let old = KeyProof::sign_in("ana", &ana.key, world.now())?;
    world.advance(3600);
    assert!(start(&old, json!({})).is_err(), "an old proof worked");
    Ok(())
}

#[test]
fn a_proof_key_goes_only_to_whoever_the_token_belongs_to() -> TestResult {
    let world = World::new()?;
    let (ana, ben) = (world.person("ana")?, world.person("ben")?);
    let ours = HybridKemKeypair::generate()?;
    let asked = ProofKeyRequest::sign(&ana.key, &ana.token, ours.public_key())?;
    let asked = serde_json::to_value(asked)?;
    assert!(world.call(&ben, "token.proof_key", asked.clone()).is_err());
    let sealed = world.call(&ana, "token.proof_key", asked.clone())?;
    ProofKey::open(&ana.token, &ours, &serde_json::from_value(sealed)?)?;
    world.call(&ana, "account.sign_out", json!({}))?;
    assert_eq!(kind_of(world.call(&ana, "token.proof_key", asked)), Some(ErrorKind::Unauthenticated));
    Ok(())
}
