mod support;

use oaktree_auth::{KeyProof, prove_installation};
use oaktree_crypto::{HybridKeypair, JwkSet, JwtSigner};
use oaktree_platform::egress::{Egress, Inbound, Outbound};
use oaktree_platform::{ErrorKind, Settings};
use serde_json::{Map, Value, json};
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use support::{Any, Person, TestResult, World, kind_of};

const ISSUER: &str = "https://login.example.com";
const PUBLIC: &str = "https://oak.example.com";

struct Provider {
    signer: JwtSigner,
    claims: Mutex<Value>,
    asked: Mutex<Vec<BTreeMap<String, String>>>,
}

impl Provider {
    fn answers(&self, claims: Value) -> Any<()> {
        *self.claims.lock().map_err(|e| e.to_string())? = claims;
        Ok(())
    }

    fn token(&self, claims: &Value) -> Result<String, String> {
        self.signer.sign(claims).map_err(|e| e.to_string())
    }
}

impl Egress for Provider {
    fn send(&self, request: Outbound) -> Result<Inbound, String> {
        let body = match request.url.path() {
            "/.well-known/openid-configuration" => json!({
                "issuer": ISSUER,
                "jwks_uri": format!("{ISSUER}/keys"),
                "authorization_endpoint": format!("{ISSUER}/authorize"),
                "token_endpoint": format!("{ISSUER}/token"),
            }),
            "/keys" => json!(JwkSet {
                keys: vec![self.signer.jwk()]
            }),
            "/token" => {
                let form = url::form_urlencoded::parse(&request.body).into_owned().collect();
                self.asked.lock().map_err(|e| e.to_string())?.push(form);
                let claims = self.claims.lock().map_err(|e| e.to_string())?;
                json!({ "id_token": self.token(&claims)? })
            }
            other => return Err(format!("no page {other}")),
        };
        Ok(Inbound {
            status: 200,
            headers: Vec::new(),
            body: body.to_string().into_bytes(),
        })
    }
}

fn world() -> Any<(World, Arc<Provider>, Person)> {
    let provider = Arc::new(Provider {
        signer: JwtSigner::generate()?,
        claims: Mutex::new(Value::Null),
        asked: Mutex::new(Vec::new()),
    });
    let settings = Settings {
        public_url: PUBLIC.to_string(),
        ..Settings::default()
    };
    let world = World::with_egress(settings, provider.clone())?;
    let ana = world.person("ana")?;
    world.call(&ana, "org.create", json!({ "slug": "acme" }))?;
    world.call(&ana, "repo.create", json!({ "org": "acme", "name": "app" }))?;
    world.call(&ana, "repo.create", json!({ "org": "acme", "name": "other" }))?;
    Ok((world, provider, ana))
}

#[test]
fn one_address_opens_only_so_many_accounts_a_day() -> TestResult {
    let world = World::with(Settings {
        open_sign_up: true,
        sign_ups_per_address_per_day: 2,
        ..Settings::default()
    })?;
    let ana = world.admin("ana")?;
    let sign_up = |name: &str, code: Option<&Value>| -> Any<Option<ErrorKind>> {
        let key = HybridKeypair::generate()?.public_key();
        let asked = json!({ "account": name, "public_key": key, "code": code });
        Ok(kind_of(world.call_public("account.register", fields(asked))))
    };
    assert_eq!(sign_up("one", None)?, None);
    assert_eq!(sign_up("one", None)?, Some(ErrorKind::Conflict));
    assert_eq!(sign_up("two", None)?, None);
    assert_eq!(sign_up("three", None)?, Some(ErrorKind::RateLimited));
    let invited = world.call(&ana, "account.invite", json!({}))?;
    assert_eq!(sign_up("four", Some(&invited["code"]))?, None);
    world.advance(24 * 3600);
    world.service.forget_old_counts(world.now())?;
    assert_eq!(sign_up("three", None)?, None);
    Ok(())
}

fn fields(value: Value) -> Map<String, Value> {
    match value {
        Value::Object(fields) => fields,
        _ => Map::new(),
    }
}

fn connect(world: &World, ana: &Person) -> TestResult {
    let connection = json!({
        "org": "acme", "issuer": ISSUER, "client_id": "oak", "client_secret": "hunter2-hunter2",
        "role": "write", "session_seconds": 3600, "domains": ["Example.com"],
    });
    world.call(ana, "sso.set", connection)?;
    Ok(())
}

struct Attempt {
    key: HybridKeypair,
    device: Value,
    nonce: String,
    state: String,
}

fn begin(world: &World) -> Any<Attempt> {
    let key = HybridKeypair::generate()?;
    let device = world.call_public(
        "device.start",
        fields(json!({ "public_key": key.public_key(), "label": "laptop" })),
    )?;
    let page = world.call_public(
        "sso.start",
        fields(json!({ "org": "acme", "user_code": device["user_code"] })),
    )?;
    let url = url::Url::parse(page["url"].as_str().unwrap_or_default())?;
    let sent: BTreeMap<String, String> = url.query_pairs().into_owned().collect();
    assert_eq!(sent["redirect_uri"], format!("{PUBLIC}/v1/sso/callback"));
    assert_eq!(sent["code_challenge_method"], "S256");
    Ok(Attempt {
        key,
        device,
        nonce: sent["nonce"].clone(),
        state: sent["state"].clone(),
    })
}

fn person_claims(world: &World, nonce: &str, sub: &str, email: &str) -> Value {
    json!({
        "iss": ISSUER, "aud": "oak", "sub": sub, "email": email, "nonce": nonce,
        "email_verified": true,
        "name": "Bo Li", "exp": world.now() / 1_000_000_000 + 300,
    })
}

#[test]
fn people_sign_in_through_their_company() -> TestResult {
    let (world, provider, ana) = world()?;
    connect(&world, &ana)?;
    let shown = world.call(&ana, "sso.get", json!({ "org": "acme" }))?;
    assert!(!shown.to_string().contains("hunter2"));
    let secrets = world.call(&ana, "org_secret.list", json!({ "org": "acme" }))?;
    assert!(!secrets.to_string().contains("OAK_"), "{secrets}");

    let first = begin(&world)?;
    provider.answers(person_claims(&world, &first.nonce, "77", "ana@example.com"))?;
    let finish = fields(json!({ "state": first.state, "code": "c1" }));
    let asked = world.call_public("sso.finish", finish.clone())?;
    assert_eq!(asked["account"], "ana.acme");
    assert_eq!(asked["user_code"], first.device["user_code"]);
    assert!(world.call_public("sso.finish", finish).is_err());
    let form = provider.asked.lock().map_err(|e| e.to_string())?[0].clone();
    assert_eq!(form["client_secret"], "hunter2-hunter2");
    assert!(form.contains_key("code_verifier"));

    let confirm = fields(json!({ "confirm": asked["confirm"] }));
    world.call_public("sso.confirm", confirm.clone())?;
    assert!(world.call_public("sso.confirm", confirm).is_err());

    let bo = world.sign_in("ana.acme", first.key)?;
    world.call(&bo, "repo.get", json!({ "org": "acme", "repo": "app" }))?;
    let extra = HybridKeypair::generate()?.public_key();
    let keep = world.call(&bo, "key.add", json!({ "public_key": extra, "label": "mine" }));
    assert_eq!(kind_of(keep), Some(ErrorKind::Forbidden));

    let again = begin(&world)?;
    provider.answers(person_claims(&world, &again.nonce, "77", "ana@example.com"))?;
    let input = fields(json!({ "state": again.state, "code": "c2" }));
    assert_eq!(world.call_public("sso.finish", input)?["account"], "ana.acme");

    world.advance(3700);
    let proof = KeyProof::sign_in(&bo.name, &bo.key, world.now())?;
    assert!(world.call_public("token.sign_in", fields(json!({ "proof": proof }))).is_err());
    Ok(())
}

#[test]
fn company_sign_in_refuses_strangers_and_replays() -> TestResult {
    let (world, provider, ana) = world()?;
    connect(&world, &ana)?;
    let attempt = begin(&world)?;
    let input = fields(json!({ "state": attempt.state, "code": "c" }));

    provider.answers(person_claims(&world, "another-nonce", "1", "x@example.com"))?;
    assert!(world.call_public("sso.finish", input.clone()).is_err());
    provider.answers(person_claims(&world, &attempt.nonce, "1", "x@elsewhere.com"))?;
    assert!(world.call_public("sso.finish", input.clone()).is_err());
    let mut unverified = person_claims(&world, &attempt.nonce, "1", "x@example.com");
    for said in [json!(false), Value::Null, json!("false")] {
        unverified["email_verified"] = said;
        provider.answers(unverified.clone())?;
        let refused = world.call_public("sso.finish", input.clone());
        assert!(refused.is_err_and(|error| error.to_string().contains("verified your email")));
    }
    let mut other_audience = person_claims(&world, &attempt.nonce, "1", "x@example.com");
    other_audience["aud"] = json!("somebody-else");
    provider.answers(other_audience)?;
    assert!(world.call_public("sso.finish", input.clone()).is_err());

    world.call(&ana, "sso.remove", json!({ "org": "acme" }))?;
    provider.answers(person_claims(&world, &attempt.nonce, "1", "x@example.com"))?;
    assert!(world.call_public("sso.finish", input).is_err());
    let found = world.call(&ana, "member.list", json!({ "org": "acme" }))?;
    assert_eq!(found["items"].as_array().map(Vec::len), Some(1));
    Ok(())
}

#[test]
fn outside_workloads_get_only_what_their_rule_allows() -> TestResult {
    let (world, provider, ana) = world()?;
    let rule = json!({
        "org": "acme", "issuer": ISSUER, "audience": "oak", "subject": "repo:acme/*",
        "repo": "app", "permissions": ["repo.read"],
    });
    let mut anyone = rule.clone();
    anyone["subject"] = json!("*");
    assert!(world.call(&ana, "federation.set", anyone).is_err());
    let mut strong = rule.clone();
    strong["permissions"] = json!(["org.admin"]);
    assert!(world.call(&ana, "federation.set", strong).is_err());
    let rule = world.call(&ana, "federation.set", rule)?;

    let claims = |sub: &str| {
        json!({
            "iss": ISSUER, "aud": "oak", "sub": sub,
            "exp": world.now() / 1_000_000_000 + 300,
        })
    };
    let sign_in = |jwt: String| {
        let input = json!({ "rule": rule["id"], "identity_token": jwt });
        world.call_public("federation.sign_in", fields(input))
    };
    assert!(sign_in(provider.token(&claims("repo:evil/app"))?).is_err());
    assert!(sign_in(JwtSigner::generate()?.sign(&claims("repo:acme/app"))?).is_err());
    let good = provider.token(&claims("repo:acme/app"))?;
    let token = sign_in(good.clone())?;
    assert!(sign_in(good).is_err());
    let robot = world.caller(token["token"].as_str().unwrap_or_default())?;
    world.call_as(&robot, "repo.get", json!({ "org": "acme", "repo": "app" }))?;
    let other = json!({ "org": "acme", "repo": "other" });
    assert_eq!(kind_of(world.call_as(&robot, "repo.get", other)), Some(ErrorKind::NotFound));

    let place = json!({ "org": "acme", "id": rule["id"] });
    world.call(&ana, "federation.remove", place)?;
    assert!(sign_in(provider.token(&claims("repo:acme/app"))?).is_err());
    Ok(())
}

#[test]
fn apps_stay_inside_their_installation() -> TestResult {
    let (world, _, ana) = world()?;
    let eve = world.person("eve")?;
    world.call(&eve, "org.create", json!({ "slug": "tools" }))?;
    let key = HybridKeypair::generate()?;
    let app = json!({
        "org": "tools", "display_name": "Linter", "public_keys": [key.public_key()],
        "permissions": ["repo.read", "issue.write"],
    });
    let app = world.call(&eve, "app.set", app)?;
    let install = json!({
        "org": "acme", "app": app["id"], "permissions": ["repo.read"], "repos": ["app"],
    });
    assert!(world.call(&eve, "installation.set", install.clone()).is_err());
    let mut greedy = install.clone();
    greedy["permissions"] = json!(["repo.write"]);
    assert!(world.call(&ana, "installation.set", greedy).is_err());
    let installed = world.call(&ana, "installation.set", install)?;
    let id = installed["id"].as_str().unwrap_or_default().to_string();

    let sign_in = |key: &HybridKeypair| -> Any<_> {
        let proof = prove_installation(key, &id, world.now())?;
        Ok(world.call_public("app.sign_in", fields(json!({ "proof": proof })))?)
    };
    assert!(sign_in(&HybridKeypair::generate()?).is_err());
    let token = sign_in(&key)?;
    let bot = world.caller(token["token"].as_str().unwrap_or_default())?;
    world.call_as(&bot, "repo.get", json!({ "org": "acme", "repo": "app" }))?;
    assert!(world.call_as(&bot, "repo.get", json!({ "org": "acme", "repo": "other" })).is_err());
    let issue = json!({ "org": "acme", "repo": "app", "title": "Hello there" });
    assert!(world.call_as(&bot, "issue.create", issue).is_err());

    world.call(&ana, "installation.remove", json!({ "org": "acme", "id": id }))?;
    assert!(world.call_as(&bot, "repo.get", json!({ "org": "acme", "repo": "app" })).is_err());
    assert!(sign_in(&key).is_err());
    Ok(())
}

#[test]
fn an_account_and_its_organizations_can_be_deleted() -> TestResult {
    const DAY: i64 = 86_400;
    let world = World::new()?;
    let _operator = world.admin("olga")?;
    let mut ana = world.person("ana")?;
    let bob = world.person("bob")?;
    world.call(&ana, "org.create", json!({ "slug": "acme" }))?;
    let set = json!({ "org": "acme", "account": "bob", "role": "write" });
    world.call(&ana, "member.set", set)?;
    let invited = world.call(&bob, "invitation.list", json!({}))?;
    let org_id = invited["items"][0]["org_id"].clone();
    world.call(&bob, "invitation.answer", json!({ "from": org_id }))?;
    world.call(&ana, "repo.create", json!({ "org": "acme", "name": "app" }))?;
    world.call(&ana, "repo.create", json!({ "org": "ana", "name": "own" }))?;

    let key = HybridKeypair::generate()?.public_key();
    let app = json!({
        "org": "acme", "display_name": "Helper", "public_keys": [key], "permissions": ["repo.read"],
    });
    world.call(&ana, "app.set", app)?;
    let apps = || -> Any<usize> {
        let held: Vec<(String, Value)> =
            world.service.catalog().look(|tx| tx.list("sys.apps", "", None, 10))?;
        Ok(held.len())
    };
    assert_eq!(apps()?, 1);

    let kept = world.call(&ana, "account.export", json!({}))?;
    assert_eq!(kept["account"]["id"], json!("ana"));
    assert_eq!(kept["organizations"].as_array().map(Vec::len), Some(2));
    assert_eq!(kept["repositories"], json!(["ana/own"]));

    let gone = |confirm: &str| json!({ "confirm": confirm });
    assert_eq!(kind_of(world.call(&ana, "account.delete", gone("bob"))), Some(ErrorKind::Invalid));
    let blocked = world.call(&ana, "account.delete", gone("ana"));
    assert_eq!(kind_of(blocked), Some(ErrorKind::Conflict));
    let close = json!({ "org": "acme", "confirm": "acme" });
    assert_eq!(kind_of(world.call(&bob, "org.delete", close.clone())), Some(ErrorKind::Forbidden));
    let blocked = world.call(&ana, "org.delete", close.clone());
    assert_eq!(kind_of(blocked), Some(ErrorKind::Conflict));
    world.call(&ana, "repo.delete", json!({ "org": "acme", "repo": "app" }))?;
    world.call(&ana, "org.delete", close)?;
    assert_eq!(kind_of(world.call(&bob, "org.get", json!({ "org": "acme" }))), Some(ErrorKind::NotFound));
    assert_eq!(world.call(&bob, "org.list", json!({}))?["items"].as_array().map(Vec::len), Some(1));
    let taken = world.call(&bob, "org.create", json!({ "slug": "acme" }));
    assert_eq!(kind_of(taken), Some(ErrorKind::Conflict));

    world.call(&ana, "repo.delete", json!({ "org": "ana", "repo": "own" }))?;
    world.call(&ana, "account.delete", gone("ana"))?;
    assert_eq!(kind_of(world.call(&ana, "account.show", json!({}))), Some(ErrorKind::Unauthenticated));
    assert!(world.renew(&mut ana).is_err());

    assert_eq!(world.service.erase_closed_orgs(world.now())?, 0);
    world.advance(31 * DAY);
    assert_eq!(world.service.erase_closed_orgs(world.now())?, 0);
    assert_eq!(world.service.purge_deleted_repos(world.now())?, 2);
    assert_eq!(world.service.erase_closed_orgs(world.now())?, 2);
    assert_eq!(apps()?, 0);
    let mut bob = bob;
    world.renew(&mut bob)?;
    world.call(&bob, "org.create", json!({ "slug": "acme" }))?;
    let taken = world.call(&bob, "org.create", json!({ "slug": "ana" }));
    assert_eq!(kind_of(taken), Some(ErrorKind::Conflict));
    assert!(world.person("ana").is_err());
    Ok(())
}

#[test]
fn an_operator_can_suspend_an_organization_and_limit_what_it_keeps() -> TestResult {
    let world = World::new()?;
    let olga = world.admin("olga")?;
    let ana = world.person("ana")?;
    let public = json!({ "org": "ana", "name": "app", "visibility": "public" });
    world.call(&ana, "repo.create", public)?;
    let change = world.change(&ana, "ana", "app", None, &[("a", Some("some text\n"))])?;
    let land = json!({ "org": "ana", "repo": "app", "branch": "main", "changes": [change] });
    world.call(&ana, "change.land", land)?;
    let used = world.call(&ana, "org.usage", json!({ "org": "ana" }))?;
    assert_eq!(used["repos"], json!(1));
    let bytes = used["bytes"].as_u64().ok_or("no bytes")?;
    assert!(bytes > 0);

    let rule = |more: Value| -> Value {
        let mut input = json!({ "org": "ana" });
        if let (Value::Object(input), Value::Object(more)) = (&mut input, more) {
            input.extend(more);
        }
        input
    };
    let limits = rule(json!({ "most_repos": 1, "most_bytes_per_repo": bytes + 10 }));
    assert_eq!(kind_of(world.call(&ana, "org.administer", limits.clone())), Some(ErrorKind::Forbidden));
    world.call(&olga, "org.administer", limits)?;
    let more = world.call(&ana, "repo.create", json!({ "org": "ana", "name": "more" }));
    assert_eq!(kind_of(more), Some(ErrorKind::Conflict));
    let large = "x".repeat(100);
    let more = world.change(&ana, "ana", "app", None, &[("b", Some(&large))]);
    assert_eq!(kind_of(more), Some(ErrorKind::Conflict));

    let read = json!({ "org": "ana", "repo": "app" });
    world.call(&olga, "org.administer", rule(json!({ "suspend": "it sent spam" })))?;
    for who in [&ana, &olga] {
        let shown = world.call(who, "repo.get", read.clone());
        assert!(shown.as_ref().is_err_and(|error| error.to_string().contains("it sent spam")));
        assert_eq!(kind_of(shown), Some(ErrorKind::NotFound));
    }
    world.call(&olga, "org.administer", rule(json!({ "resume": true })))?;
    world.call(&ana, "repo.get", read)?;
    Ok(())
}

#[test]
fn a_key_that_ends_cannot_add_one_that_lasts() -> TestResult {
    let world = World::new()?;
    let ana = world.person("ana")?;
    let add = |who: &Person, ttl: Option<u64>| -> Any<(HybridKeypair, i64)> {
        let key = HybridKeypair::generate()?;
        let input = json!({ "public_key": key.public_key(), "label": "k", "ttl_seconds": ttl });
        let view = world.call(who, "key.add", input)?;
        Ok((key, view["expires_at_ns"].as_i64().unwrap_or(i64::MAX)))
    };
    let (short, ends) = add(&ana, Some(3600))?;
    let guest = world.sign_in("ana", short)?;
    assert_eq!(add(&guest, None)?.1, ends);
    assert_eq!(add(&guest, Some(999_999))?.1, ends);
    assert!(add(&guest, Some(60))?.1 < ends);
    assert_eq!(add(&ana, None)?.1, i64::MAX);
    Ok(())
}

#[test]
fn a_provider_that_claims_to_be_another_is_not_believed() -> TestResult {
    let (world, _, ana) = world()?;
    let connect = |issuer: &str| {
        let connection = json!({
            "org": "acme", "issuer": issuer, "client_id": "oak", "client_secret": "hunter2-hunter2",
            "role": "write", "session_seconds": 3600, "domains": ["example.com"],
        });
        world.call(&ana, "sso.set", connection)
    };
    let refused = connect("https://login.example.net");
    assert_eq!(kind_of(refused), None, "it is asked only when someone signs in");
    let refused = begin(&world).err().map(|e| e.to_string()).unwrap_or_default();
    assert!(refused.contains("says it is really"), "{refused}");
    connect(&format!("{ISSUER}/"))?;
    begin(&world)?;
    Ok(())
}
