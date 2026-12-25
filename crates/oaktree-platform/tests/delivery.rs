mod support;

use oaktree_platform::egress::{Egress, Inbound, Outbound};
use oaktree_platform::{ErrorKind, Settings};
use serde_json::{Value, json};
use std::sync::atomic::{AtomicU16, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use support::runner::runner;
use support::{Any, Person, TestResult, World, kind_of};

const PROJECT: &str = "[pipelines.ship]\non = ['deploy']\n[pipelines.ship.jobs.go]\nrun = ['./deploy']\n";

struct Receiver {
    status: AtomicU16,
    got: Mutex<Vec<Outbound>>,
}

impl Egress for Receiver {
    fn send(&self, request: Outbound) -> Result<Inbound, String> {
        self.got.lock().map_err(|e| e.to_string())?.push(request);
        Ok(Inbound {
            status: self.status.load(Ordering::Relaxed),
            headers: Vec::new(),
            body: b"thanks".to_vec(),
        })
    }
}

struct Shop {
    world: World,
    ana: Person,
    ben: Person,
    inbox: Arc<Receiver>,
}

fn at(extra: Value) -> Value {
    let mut all = json!({ "org": "acme", "repo": "app" });
    if let (Value::Object(all), Value::Object(extra)) = (&mut all, extra) {
        all.extend(extra);
    }
    all
}

fn shop() -> Any<Shop> {
    let inbox = Arc::new(Receiver {
        status: AtomicU16::new(200),
        got: Mutex::new(Vec::new()),
    });
    let world = World::with_egress(Settings::default(), inbox.clone())?;
    let ana = world.person("ana")?;
    let ben = world.person("ben")?;
    world.call(&ana, "org.create", json!({ "slug": "acme" }))?;
    world.call(&ana, "repo.create", json!({ "org": "acme", "name": "app" }))?;
    world.call(&ana, "member.set", json!({ "org": "acme", "account": "ben", "role": "owner" }))?;
    let invited = world.call(&ben, "invitation.list", json!({}))?;
    let org = &invited["items"][0]["org_id"];
    world.call(&ben, "invitation.answer", json!({ "from": org }))?;
    Ok(Shop {
        world,
        ana,
        ben,
        inbox,
    })
}

impl Shop {
    fn landed(&self, parent: Option<&str>, text: &str) -> Any<String> {
        let parent = parent.map(str::parse).transpose()?;
        let files = [("oak.toml", Some(PROJECT)), ("app.txt", Some(text))];
        let change = self.world.change(&self.ana, "acme", "app", parent, &files)?;
        let land = at(json!({ "branch": "main", "changes": [change] }));
        self.world.call(&self.ana, "change.land", land)?;
        Ok(change.to_hex())
    }

    fn deploy(&self, change: &str) -> Any<Value> {
        let input = at(json!({ "environment": "live", "revision": change }));
        Ok(self.world.call(&self.ana, "deployment.start", input)?)
    }

    fn shown(&self, number: &Value) -> Any<Value> {
        Ok(self.world.call(&self.ana, "deployment.get", at(json!({ "number": number })))?)
    }

    fn report(&self, number: &Value, percent: u8, problem: Option<&str>) -> Any<Value> {
        let input = at(json!({ "number": number, "percent": percent, "problem": problem }));
        Ok(self.world.call(&self.ana, "deployment.report", input)?)
    }

    fn deliver(&self) -> Any<usize> {
        self.world.service.collect_webhook_news(self.world.now())?;
        Ok(self.world.service.send_due_webhooks(self.world.now())?)
    }

    fn inbox_size(&self) -> usize {
        self.inbox.got.lock().map_or(0, |got| got.len())
    }
}

#[test]
fn webhooks_are_signed_retried_and_can_be_sent_again() -> TestResult {
    let shop = shop()?;
    let Shop { world, ana, .. } = &shop;
    let bad = at(json!({ "url": "https://169.254.169.254/x", "events": ["*"] }));
    assert_eq!(kind_of(world.call(ana, "webhook.set", bad)), Some(ErrorKind::Invalid));
    let hook = at(json!({ "url": "https://hooks.example.com/x", "events": ["change.*"] }));
    let hook = world.call(ana, "webhook.set", hook)?;

    shop.inbox.status.store(503, Ordering::Relaxed);
    shop.landed(None, "one")?;
    assert_eq!(shop.deliver()?, 1);
    assert_eq!(shop.deliver()?, 0, "it must wait before trying again");
    world.advance(120);
    shop.inbox.status.store(204, Ordering::Relaxed);
    assert_eq!(shop.deliver()?, 1);
    world.advance(600);
    assert_eq!(shop.deliver()?, 0, "an accepted delivery was sent again");

    let sent = shop.inbox.got.lock().map_err(|e| e.to_string())?.pop().ok_or("nothing came")?;
    let header = |name: &str| {
        let found = sent.headers.iter().find(|(held, _)| held == name);
        found.map(|(_, value)| value.clone()).unwrap_or_default()
    };
    assert_eq!(header("oak-event"), "change.landed");
    let got = serde_json::Map::from_iter([
        ("delivery".to_string(), json!(header("oak-delivery"))),
        ("timestamp".to_string(), json!(header("oak-timestamp"))),
        ("signature".to_string(), json!(header("oak-signature"))),
        ("body".to_string(), json!(String::from_utf8(sent.body)?)),
    ]);
    let check = |field: &str, value: &str| {
        let mut asked = got.clone();
        if !field.is_empty() {
            asked.insert(field.to_string(), json!(value));
        }
        world.call_public("webhook.check", asked)
    };
    let genuine = check("", "")?;
    assert_eq!(genuine["is_genuine"], true);
    assert!((600..660).contains(&genuine["seconds_ago"].as_i64().unwrap_or_default()));
    for (field, value) in
        [("delivery", "1-1000"), ("timestamp", "1"), ("signature", "AAAA"), ("body", "{}")]
    {
        assert_eq!(check(field, value)?["is_genuine"], false, "{field}");
    }
    assert!(check("timestamp", "yesterday").is_err());

    let list = at(json!({ "id": hook["id"] }));
    let page = world.call(ana, "webhook.deliveries", list)?;
    assert_eq!(page["items"][0]["state"], "delivered");
    assert_eq!(page["items"][0]["attempts"], 2);
    let event = page["items"][0]["event"].clone();
    let again = at(json!({ "id": hook["id"], "event": event }));
    world.call(ana, "webhook.replay", again)?;
    assert_eq!(shop.deliver()?, 1);
    Ok(())
}

#[test]
fn a_webhook_that_never_answers_is_switched_off() -> TestResult {
    let mut shop = shop()?;
    let Shop { world, ana, .. } = &shop;
    let hook = at(json!({ "url": "https://hooks.example.com/x", "events": ["change.*"] }));
    world.call(ana, "webhook.set", hook)?;
    shop.inbox.status.store(500, Ordering::Relaxed);
    let mut tip = shop.landed(None, "0")?;
    for round in 1..8 {
        shop.deliver()?;
        shop.world.advance(12 * 3600);
        shop.world.renew(&mut shop.ana)?;
        tip = shop.landed(Some(&tip), &round.to_string())?;
    }
    shop.deliver()?;
    let Shop { world, ana, .. } = &shop;
    let hooks = world.call(ana, "webhook.list", at(json!({})))?;
    assert_eq!(hooks["items"][0]["active"], false);
    let before = shop.inbox_size();
    world.advance(60);
    shop.landed(Some(&tip), "last")?;
    shop.deliver()?;
    assert_eq!(shop.inbox_size(), before);
    Ok(())
}

#[test]
fn a_bad_wave_rolls_back_to_what_was_live() -> TestResult {
    let shop = shop()?;
    let Shop { world, ana, .. } = &shop;
    let goals = json!({ "max_error_rate": 0.01, "max_p99_ms": 200.0, "min_samples": 100 });
    let rules = json!({ "branches": ["main"], "waves": [10, 100], "goals": goals });
    world.call(ana, "environment.set", at(json!({ "name": "live", "rules": rules })))?;
    let one = shop.landed(None, "one")?;
    let two = shop.landed(Some(&one), "two")?;
    let healthy = |number: &Value, error_rate: f64| {
        let input = json!({
            "number": number, "samples": 200, "error_rate": error_rate, "p99_ms": 20.0,
        });
        world.call(ana, "deployment.report_metrics", at(input))
    };

    let first = shop.deploy(&one)?["number"].clone();
    assert!(shop.report(&first, 100, None).is_err(), "a wave was skipped");
    assert_eq!(shop.report(&first, 10, None)?["state"], "watching");
    assert_eq!(healthy(&first, 0.0)?["percent"], 100);
    assert_eq!(shop.report(&first, 100, None)?["state"], "live");

    let second = shop.deploy(&two)?["number"].clone();
    assert!(shop.deploy(&two).is_err(), "two deployments ran at once");
    shop.report(&second, 10, None)?;
    let bad = healthy(&second, 0.2)?;
    assert_eq!(bad["state"], "rolled_back");
    let back = bad["by"].clone();
    let restoring = shop.shown(&back)?;
    assert_eq!((&restoring["restores"], &restoring["change"]), (&first, &json!(one)));
    assert_eq!(shop.report(&back, 100, None)?["state"], "live");
    assert_eq!(shop.shown(&first)?["state"], "superseded");

    let never = world.call(ana, "deployment.roll_back", at(json!({ "number": second })));
    assert_eq!(kind_of(never), Some(ErrorKind::Forbidden));
    let third = shop.deploy(&two)?["number"].clone();
    shop.report(&third, 10, None)?;
    healthy(&third, 0.0)?;
    shop.report(&third, 100, None)?;
    assert!(shop.deploy(&one).is_err(), "an older change replaced a newer one");
    let late = healthy(&third, 0.5)?;
    assert_eq!(late["state"], "rolled_back", "trouble after going live is ignored");
    Ok(())
}

#[test]
fn a_pipeline_deploys_after_someone_else_agrees() -> TestResult {
    let shop = shop()?;
    let Shop { world, ana, ben, .. } = &shop;
    let rules = json!({ "pipeline": "ship", "approvals_needed": 1 });
    world.call(ana, "environment.set", at(json!({ "name": "live", "rules": rules })))?;
    let one = shop.landed(None, "one")?;
    let worker = runner(world, ana, "w", false)?;
    let started = shop.deploy(&one)?;
    assert_eq!(started["state"], "waiting_for_approval");
    assert!(worker.lease(world)?.is_none());
    let number = at(json!({ "number": started["number"] }));
    let own = world.call(ana, "deployment.approve", number.clone());
    assert_eq!(kind_of(own), Some(ErrorKind::Forbidden));
    world.call(ben, "deployment.approve", number)?;

    let job = worker.need(world)?;
    assert_eq!(job.env["OAK_ENVIRONMENT"], "live");
    assert_eq!(job.env["OAK_DEPLOY_PERCENT"], "100");
    let claimed = shop.report(&started["number"], 100, None);
    assert!(claimed.is_err(), "a claim was believed over the pipeline");
    worker.end(world, &job, 0)?;
    assert_eq!(shop.shown(&started["number"])?["state"], "live");
    Ok(())
}

#[test]
fn previews_live_side_by_side_and_expire() -> TestResult {
    let mut shop = shop()?;
    let Shop { world, ana, .. } = &shop;
    let rules = json!({ "pipeline": "ship", "lifetime_seconds": 3600 });
    world.call(ana, "environment.set", at(json!({ "name": "live", "rules": rules })))?;
    let one = shop.landed(None, "one")?;
    let worker = runner(world, ana, "w", false)?;
    for slot in ["a", "b"] {
        let input = json!({ "environment": "live", "revision": one, "slot": slot });
        world.call(ana, "deployment.start", at(input))?;
        let job = worker.need(world)?;
        worker.end(world, &job, 0)?;
    }
    let live = at(json!({ "live": true }));
    let shown = world.call(ana, "deployment.list", live.clone())?;
    assert_eq!(shown["items"].as_array().map(Vec::len), Some(2));
    assert_eq!(world.service.remove_expired_previews(world.now())?, 0);
    shop.world.restart()?;
    let Shop { world, .. } = &shop;
    world.advance(4000);
    assert_eq!(world.service.remove_expired_previews(world.now())?, 2);
    shop.world.renew(&mut shop.ana)?;
    let Shop { world, ana, .. } = &shop;
    let worker = runner(world, ana, "x", false)?;
    let job = worker.need(world)?;
    assert_eq!(job.env["OAK_DEPLOY_ACTION"], "remove");
    worker.end(world, &job, 0)?;
    Ok(())
}

#[test]
fn guarded_operations_need_a_second_person() -> TestResult {
    let shop = shop()?;
    let Shop { world, ana, ben, .. } = &shop;
    let guard = json!({ "org": "acme", "second_person": ["repo.set_policy"] });
    world.call(ana, "org.update", guard)?;
    let policy = json!({ "approvals_needed": 2 });
    let change = at(json!({ "policy": policy }));
    let alone = world.call(ana, "repo.set_policy", change.clone());
    assert_eq!(kind_of(alone), Some(ErrorKind::Forbidden));
    let undo = world.call(ana, "org.update", json!({ "org": "acme", "second_person": [] }));
    assert_eq!(kind_of(undo), Some(ErrorKind::Forbidden));

    let ask = json!({
        "org": "acme", "operation": "repo.set_policy", "input": change, "reason": "safer",
    });
    let proposal = world.call(ana, "proposal.create", ask)?;
    let approve = json!({ "org": "acme", "number": proposal["number"] });
    let own = world.call(ana, "proposal.approve", approve.clone());
    assert_eq!(kind_of(own), Some(ErrorKind::Forbidden));
    let outsider = world.person("eve")?;
    let unseen = world.call(&outsider, "proposal.approve", approve.clone());
    assert_eq!(kind_of(unseen), Some(ErrorKind::NotFound));
    let done = world.call(ben, "proposal.approve", approve.clone())?;
    assert_eq!(done["proposal"]["state"], "done");
    let repo = world.call(ana, "repo.get", at(json!({})))?;
    assert_eq!(repo["policy"]["approvals_needed"], 2);
    let twice = world.call(ben, "proposal.approve", approve);
    assert_eq!(kind_of(twice), Some(ErrorKind::Conflict));

    world.call(ben, "org.create", json!({ "slug": "other" }))?;
    let elsewhere = json!({
        "org": "acme", "operation": "org.update",
        "input": { "org": "other", "display_name": "x" }, "reason": "x",
    });
    let crossing = world.call(ben, "proposal.create", elsewhere);
    assert_eq!(kind_of(crossing), Some(ErrorKind::Forbidden));
    Ok(())
}

struct Stuck {
    held: Mutex<bool>,
    freed: Condvar,
    slow: AtomicUsize,
    quick: AtomicUsize,
}

impl Egress for Stuck {
    fn send(&self, request: Outbound) -> Result<Inbound, String> {
        if request.url.host_str() == Some("slow.example.com") {
            self.slow.fetch_add(1, Ordering::SeqCst);
            let held = self.held.lock().map_err(|e| e.to_string())?;
            drop(self.freed.wait_while(held, |held| *held).map_err(|e| e.to_string())?);
        } else {
            self.quick.fetch_add(1, Ordering::SeqCst);
        }
        Ok(Inbound {
            status: 200,
            headers: Vec::new(),
            body: Vec::new(),
        })
    }
}

#[test]
fn one_slow_receiver_does_not_hold_up_the_others() -> TestResult {
    let egress = Arc::new(Stuck {
        held: Mutex::new(true),
        freed: Condvar::new(),
        slow: AtomicUsize::new(0),
        quick: AtomicUsize::new(0),
    });
    let world = World::with_egress(Settings::default(), egress.clone())?;
    for (name, host) in [("ana", "slow.example.com"), ("ben", "quick.example.com")] {
        let who = world.person(name)?;
        world.call(&who, "repo.create", json!({ "org": name, "name": "app" }))?;
        let hook = json!({
            "org": name, "repo": "app", "url": format!("https://{host}/x"), "events": ["issue.*"],
        });
        world.call(&who, "webhook.set", hook)?;
        for number in 0..30 {
            let issue = json!({ "org": name, "repo": "app", "title": format!("Issue {number}") });
            world.call(&who, "issue.create", issue)?;
        }
    }
    let service = &world.service;
    service.collect_webhook_news(world.now())?;
    let sent = std::thread::scope(|scope| -> Any<(usize, usize)> {
        let stuck = scope.spawn(|| service.send_due_webhooks(world.now()));
        for _ in 0..500 {
            if egress.slow.load(Ordering::SeqCst) == 8 {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        let mut rounds = Ok(());
        for _ in 0..500 {
            if rounds.is_err() || egress.quick.load(Ordering::SeqCst) == 30 {
                break;
            }
            rounds = service.send_due_webhooks(world.now()).map(|_| ());
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        let sent = (egress.quick.load(Ordering::SeqCst), egress.slow.load(Ordering::SeqCst));
        *egress.held.lock().map_err(|e| e.to_string())? = false;
        egress.freed.notify_all();
        rounds?;
        stuck.join().map_err(|_| "a round crashed")??;
        Ok(sent)
    })?;
    assert_eq!(sent, (30, 8));
    while service.send_due_webhooks(world.now())? > 0 {}
    assert_eq!(egress.slow.load(Ordering::SeqCst), 30, "some were sent twice or never");
    Ok(())
}

#[test]
fn an_organizations_webhook_hears_what_happens_to_the_organization() -> TestResult {
    let shop = shop()?;
    let Shop { world, ana, ben, .. } = &shop;
    let hook = json!({ "org": "acme", "url": "https://hooks.example.com/org", "events": ["team.*"] });
    let id = world.call(ana, "org_webhook.set", hook)?["id"].clone();
    let own = at(json!({ "url": "https://hooks.example.com/app", "events": ["issue.*"] }));
    let own = world.call(ana, "webhook.set", own)?["id"].clone();
    let teams = |slug: &str| json!({ "org": "acme", "slug": slug, "members": ["ben"] });
    world.call(ana, "team.set", teams("one"))?;
    world.call(ana, "issue.create", at(json!({ "title": "Slow start" })))?;
    assert_eq!(shop.deliver()?, 2);
    let mut heard: Vec<String> = Vec::new();
    for sent in shop.inbox.got.lock().map_err(|e| e.to_string())?.iter() {
        let kind = sent.headers.iter().find(|(name, _)| name == "oak-event");
        heard.push(format!("{} {}", sent.url, kind.map_or("?", |(_, kind)| kind)));
    }
    heard.sort();
    assert_eq!(heard, [
        "https://hooks.example.com/app issue.opened",
        "https://hooks.example.com/org team.changed",
    ]);
    let place = json!({ "org": "acme", "id": id });
    let log = world.call(ana, "org_webhook.deliveries", place.clone())?;
    let again = json!({ "org": "acme", "id": id, "event": log["items"][0]["event"] });
    world.call(ana, "org_webhook.replay", again)?;
    assert_eq!(shop.deliver()?, 1);
    let listed = world.call(ana, "org_webhook.list", json!({ "org": "acme" }))?;
    assert_eq!(listed["items"].as_array().map(Vec::len), Some(1));
    let eve = world.person("eve")?;
    assert!(world.call(&eve, "org_webhook.list", json!({ "org": "acme" })).is_err());

    world.call(ana, "org_webhook.remove", place.clone())?;
    world.call(ana, "webhook.remove", at(json!({ "id": own })))?;
    let before = shop.inbox_size();
    world.call(ana, "team.set", teams("two"))?;
    world.call(ben, "issue.create", at(json!({ "title": "Slower start" })))?;
    assert_eq!((shop.deliver()?, shop.inbox_size()), (0, before), "a removed webhook still sends");
    let gone = world.call(ana, "org_webhook.remove", place);
    assert_eq!(kind_of(gone), Some(ErrorKind::NotFound));
    Ok(())
}

#[test]
fn a_slow_deployment_goes_back_and_a_person_can_go_back_too() -> TestResult {
    let shop = shop()?;
    let Shop { world, ana, .. } = &shop;
    let set = |rules: Value| world.call(ana, "environment.set", at(json!({ "name": "live", "rules": rules })));
    set(json!({ "waves": [100] }))?;
    let one = shop.landed(None, "one")?;
    let two = shop.landed(Some(&one), "two")?;
    let slot = at(json!({ "environment": "live", "revision": one, "slot": "a" }));
    assert_eq!(kind_of(world.call(ana, "deployment.start", slot)), Some(ErrorKind::Invalid));
    let metrics = |number: &Value, samples: u64, p99_ms: f64| {
        let input = json!({ "number": number, "samples": samples, "error_rate": 0.0, "p99_ms": p99_ms });
        world.call(ana, "deployment.report_metrics", at(input))
    };
    let first = shop.deploy(&one)?["number"].clone();
    assert_eq!(kind_of(metrics(&first, 10, 5.0)), Some(ErrorKind::Conflict), "there is no goal");
    assert_eq!(shop.report(&first, 100, None)?["state"], "live");
    let second = shop.deploy(&two)?["number"].clone();
    assert_eq!(shop.report(&second, 100, None)?["state"], "live");

    let back = world.call(ana, "deployment.roll_back", at(json!({ "number": first })))?;
    assert_eq!((&back["change"], &back["restores"]), (&json!(one), &first));
    assert_eq!(shop.report(&back["number"], 100, None)?["state"], "live");
    assert_eq!(shop.shown(&second)?["state"], "superseded");

    let goals = json!({ "max_error_rate": 0.01, "max_p99_ms": 200.0, "min_samples": 100 });
    set(json!({ "waves": [50, 100], "goals": goals }))?;
    let third = shop.deploy(&two)?["number"].clone();
    shop.report(&third, 50, None)?;
    assert_eq!(metrics(&third, 99, 900.0)?["state"], "watching", "too few to judge");
    let slow = metrics(&third, 1, 900.0)?;
    assert_eq!(slow["state"], "rolled_back");
    assert!(slow.to_string().contains("slow requests took 900 ms"), "{slow}");
    let restoring = shop.shown(&slow["by"])?;
    assert_eq!(restoring["change"], json!(one));
    shop.report(&slow["by"], 100, None)?;

    let fourth = shop.deploy(&two)?["number"].clone();
    shop.report(&fourth, 50, None)?;
    let input = json!({ "number": fourth, "samples": 100, "error_rate": 0.05, "p99_ms": 9.0 });
    let failing = world.call(ana, "deployment.report_metrics", at(input))?;
    assert_eq!(failing["state"], "rolled_back");
    assert!(failing.to_string().contains("5.00% of requests failed"), "{failing}");
    Ok(())
}
