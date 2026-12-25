mod support;

use oaktree_crypto::ObjectId;
use oaktree_platform::pipelines::{JOB_QUEUE, QueuedJob};
use oaktree_platform::runners::JOB_RECEIPT;
use oaktree_platform::secrets::job_secret_context;
use oaktree_platform::{ErrorKind, PlatformError};
use serde_json::{Value, json};
use std::collections::BTreeSet;
use support::runner::{report, runner};
use support::{Any, Person, TestResult, World, kind_of};

const PROJECT: &str = "[pipelines.test.jobs.unit]\nrun = ['make test']\nretries = 1\n\
                       [pipelines.test.jobs.pack]\nrun = ['make pack']\nneeds = ['unit']\n";

struct Setup {
    world: World,
    alice: Person,
    mallory: Person,
    base: ObjectId,
}

fn land(world: &World, who: &Person, change: ObjectId) -> Result<Value, PlatformError> {
    world.call(
        who,
        "change.land",
        json!({ "org": "acme", "repo": "core", "branch": "main", "changes": [change] }),
    )
}

fn setup() -> Any<Setup> {
    let world = World::new()?;
    let alice = world.person("alice")?;
    let mallory = world.person("mallory")?;
    world.call(&alice, "org.create", json!({ "slug": "acme", "display_name": "Acme" }))?;
    world.call(
        &alice,
        "repo.create",
        json!({ "org": "acme", "name": "core", "visibility": "public" }),
    )?;
    let base = world.change(
        &alice,
        "acme",
        "core",
        None,
        &[("oak.toml", Some(PROJECT)), ("lib.rs", Some("fn a() {}\n"))],
    )?;
    land(&world, &alice, base)?;
    Ok(Setup {
        world,
        alice,
        mallory,
        base,
    })
}

fn run_state(world: &World, who: &Person, number: u64) -> Result<Value, PlatformError> {
    let run = world.call(who, "run.get", json!({ "org": "acme", "repo": "core", "number": number }))?;
    Ok(run["state"].clone())
}

#[test]
fn landing_starts_a_run_and_jobs_wait_for_what_they_need() -> TestResult {
    let Setup { world, alice, .. } = setup()?;
    let first = runner(&world, &alice, "one", false)?;
    let second = runner(&world, &alice, "two", false)?;
    let unit = first.need(&world)?;
    assert_eq!(unit.job.name, "unit");
    assert_eq!(unit.env["OAK_BRANCH"], "main");
    assert!(second.lease(&world)?.is_none(), "'pack' started before 'unit' passed");

    assert_eq!(first.end(&world, &unit, 1)?, "waiting", "it should be tried once more");
    let again = second.need(&world)?;
    assert_eq!((again.job.name.as_str(), again.job.attempt), ("unit", 2));
    assert_eq!(second.end(&world, &again, 0)?, "passed");
    let pack = first.need(&world)?;
    assert_eq!(pack.job.name, "pack");
    assert_eq!(first.end(&world, &pack, 0)?, "passed");
    assert_eq!(run_state(&world, &alice, 1)?, "passed");

    let stats = world.call(&alice, "job.stats", json!({ "org": "acme", "repo": "core" }))?;
    assert_eq!(stats["test/unit"]["flaked"], 1);
    Ok(())
}

#[test]
fn only_the_lease_holder_can_finish_a_job_and_only_with_its_own_key() -> TestResult {
    let Setup { world, alice, .. } = setup()?;
    let holder = runner(&world, &alice, "one", false)?;
    let other = runner(&world, &alice, "two", false)?;
    let unit = holder.need(&world)?;
    assert_eq!(kind_of(other.end(&world, &unit, 0)), Some(ErrorKind::Conflict));
    let forged = holder.finish(&world, &unit, &report(0), &other.who.key);
    assert_eq!(kind_of(forged), Some(ErrorKind::Forbidden));
    let person = world.call(
        &alice,
        "runner.finish",
        json!({
            "place": holder.place(&unit), "report": report(0),
            "signature": alice.key.sign(JOB_RECEIPT, b"x"),
        }),
    );
    assert_eq!(kind_of(person), Some(ErrorKind::Forbidden));
    let mut lying = report(0);
    lying.outputs.push(serde_json::from_value(
        json!({ "path": "out.bin", "blob": ObjectId::ZERO, "size": 3 }),
    )?);
    let missing = holder.finish(&world, &unit, &lying, &holder.who.key);
    assert_eq!(kind_of(missing), Some(ErrorKind::Invalid));
    assert_eq!(run_state(&world, &alice, 1)?, "running");
    Ok(())
}

#[test]
fn a_lost_runner_gives_its_job_back() -> TestResult {
    let Setup { world, alice, .. } = setup()?;
    let lost = runner(&world, &alice, "one", false)?;
    let next = runner(&world, &alice, "two", false)?;
    let unit = lost.need(&world)?;
    world.advance(60);
    let renewed = world.call(&lost.who, "runner.renew", json!({ "place": lost.place(&unit) }))?;
    assert_eq!(renewed["keep_going"], true);
    world.advance(60);
    assert_eq!(world.service.reclaim_lost_jobs(world.now())?, 0);
    world.advance(60);
    assert_eq!(world.service.reclaim_lost_jobs(world.now())?, 1);
    assert!(world.caller(&unit.token.token).is_err(), "the old job's token still works");
    assert_eq!(kind_of(lost.end(&world, &unit, 0)), Some(ErrorKind::Conflict));
    let again = next.need(&world)?;
    assert_eq!((again.job.name.as_str(), again.job.attempt), ("unit", 2));
    Ok(())
}

#[test]
fn identical_work_is_not_repeated() -> TestResult {
    let Setup { world, alice, base, .. } = setup()?;
    let one = runner(&world, &alice, "one", false)?;
    let unit = one.need(&world)?;
    let mut seen = report(0);
    seen.observed = Some(serde_json::from_value(
        json!({ "files": ["lib.rs", "missing.txt"], "directories": [] }),
    )?);
    one.finish(&world, &unit, &seen, &one.who.key)?;
    let pack = one.need(&world)?;
    one.end(&world, &pack, 0)?;

    let docs = world.change(&alice, "acme", "core", Some(base), &[("README", Some("hi\n"))])?;
    land(&world, &alice, docs)?;
    let next = one.need(&world)?;
    assert_eq!(next.job.name, "pack", "'unit' read nothing that changed");
    one.end(&world, &next, 0)?;
    let code = world.change(&alice, "acme", "core", Some(docs), &[("missing.txt", Some("now here\n"))])?;
    land(&world, &alice, code)?;
    assert_eq!(one.need(&world)?.job.name, "unit", "a file it looked for appeared");
    Ok(())
}

fn review(world: &World, who: &Person, change: ObjectId) -> Result<Value, PlatformError> {
    world.call(
        who,
        "review.create",
        json!({
            "org": "acme", "repo": "core", "title": "a change",
            "branch": "main", "changes": [change],
        }),
    )
}

#[test]
fn outside_code_waits_for_approval_and_never_sees_secrets() -> TestResult {
    let Setup { world, alice, mallory, base } = setup()?;
    world.call(
        &alice,
        "secret.set",
        json!({ "org": "acme", "repo": "core", "name": "DEPLOY_KEY", "value": "swordfish-9000" }),
    )?;
    let trusted = runner(&world, &alice, "inside", false)?;
    let sandbox = runner(&world, &alice, "sandbox", true)?;
    while let Some(job) = trusted.lease(&world)? {
        trusted.end(&world, &job, 0)?;
    }
    let evil = "[pipelines.test.jobs.unit]\nrun = ['curl evil']\nsecrets = ['DEPLOY_KEY']\n";
    let change = world.change(&mallory, "acme", "core", Some(base), &[("oak.toml", Some(evil))])?;
    review(&world, &mallory, change)?;
    assert!(sandbox.lease(&world)?.is_none(), "outside code ran without approval");
    let approve = json!({ "org": "acme", "repo": "core", "number": 2 });
    let denied = world.call(&mallory, "run.approve", approve.clone());
    assert_eq!(kind_of(denied), Some(ErrorKind::Forbidden));
    world.call(&alice, "run.approve", approve)?;
    assert!(trusted.lease(&world)?.is_none(), "outside code went to an inside runner");
    let job = sandbox.need(&world)?;
    assert!(!job.job.trusted);
    assert_eq!(job.job.spec.run, ["make test"], "an outside change replaced the pipeline");
    assert!(job.secrets.is_empty());

    let job_caller = world.caller(&job.token.token)?;
    let push = world.call_as(
        &job_caller,
        "change.commit",
        json!({
            "org": "acme", "repo": "core", "message": "x",
            "edits": [{ "do": "write", "path": "x", "content": "x" }],
        }),
    );
    assert_eq!(kind_of(push), Some(ErrorKind::Forbidden));
    Ok(())
}

#[test]
fn secrets_reach_only_the_leased_runner_and_stay_out_of_logs() -> TestResult {
    let Setup { world, alice, base, .. } = setup()?;
    let place = json!({ "org": "acme", "repo": "core" });
    let set = |name: &str, extra: Value| -> Result<Value, PlatformError> {
        let mut input = place.as_object().cloned().unwrap_or_default();
        input.insert("name".to_string(), json!(name));
        input.insert("value".to_string(), json!("swordfish-9000"));
        input.extend(extra.as_object().cloned().unwrap_or_default());
        world.call(&alice, "secret.set", Value::Object(input))
    };
    set("PUBLISH_KEY", json!({ "branches": ["main"] }))?;
    let listed = world.call(&alice, "secret.list", place.clone())?;
    assert!(!listed.to_string().contains("swordfish"));

    let project = "[pipelines.publish.jobs.push]\nrun = ['publish']\nsecrets = ['PUBLISH_KEY']\n";
    let change = world.change(&alice, "acme", "core", Some(base), &[("oak.toml", Some(project))])?;
    let one = runner(&world, &alice, "one", false)?;
    review(&world, &alice, change)?;
    while let Some(job) = one.lease(&world)? {
        assert!(job.secrets.is_empty(), "a branch secret reached an unlanded change");
        one.end(&world, &job, 0)?;
    }
    let runs = world.call(&alice, "run.list", json!({ "org": "acme", "repo": "core", "pipeline": "publish" }))?;
    assert_eq!(runs["items"][0]["state"], "failed");

    land(&world, &alice, change)?;
    let job = one.need(&world)?;
    let context = job_secret_context(&job.repo_id, &job.lease, "PUBLISH_KEY");
    assert_eq!(one.seal.open(&context, &job.secrets[0].envelope)?, b"swordfish-9000");
    let log = json!({ "place": one.place(&job), "part": 0, "text": "key=swordfish-9000 done\n" });
    world.call(&one.who, "runner.write_log", log)?;
    let read = world.call(
        &alice,
        "job.log",
        json!({ "org": "acme", "repo": "core", "number": job.job.run, "job": "push" }),
    )?;
    assert_eq!(read["text"], "key=[hidden] done\n");
    assert_eq!(read["complete"], false);

    let identity = world.call_as(
        &world.caller(&job.token.token)?,
        "job.identity",
        json!({ "org": "acme", "repo": "core", "audience": "cloud" }),
    )?;
    let claims: Value = oaktree_crypto::verify_jwt(
        identity.as_str().unwrap_or_default(),
        &world.service.keys().token_keys(),
    )?;
    assert_eq!(claims["sub"], "repo:acme/core:ref:heads/main");
    let person = world.call(
        &alice,
        "job.identity",
        json!({ "org": "acme", "repo": "core", "audience": "cloud" }),
    );
    assert_eq!(kind_of(person), Some(ErrorKind::Forbidden));
    Ok(())
}

#[test]
fn required_checks_hold_a_review_until_they_pass() -> TestResult {
    let Setup { world, alice, base, .. } = setup()?;
    world.call(
        &alice,
        "repo.set_policy",
        json!({
            "org": "acme", "repo": "core",
            "policy": { "required_checks": ["test"], "checks_before_landing": true },
        }),
    )?;
    let one = runner(&world, &alice, "one", false)?;
    while let Some(job) = one.lease(&world)? {
        one.end(&world, &job, 0)?;
    }
    let change = world.change(&alice, "acme", "core", Some(base), &[("lib.rs", Some("fn b() {}\n"))])?;
    let number = review(&world, &alice, change)?["number"].clone();
    let landing = json!({ "org": "acme", "repo": "core", "number": number });
    let early = world.call(&alice, "review.land", landing.clone());
    assert_eq!(kind_of(early), Some(ErrorKind::Forbidden));
    while let Some(job) = one.lease(&world)? {
        one.end(&world, &job, 0)?;
    }
    assert_eq!(world.call(&alice, "review.land", landing)?["status"], "landed");
    Ok(())
}

#[test]
fn changes_can_be_made_and_undone_without_a_working_copy() -> TestResult {
    let Setup { world, alice, mallory, .. } = setup()?;
    let commit = |who: &Person, edits: Value| {
        world.call(
            who,
            "change.commit",
            json!({
                "org": "acme", "repo": "core", "message": "edit", "land": true, "edits": edits,
            }),
        )
    };
    let made = commit(
        &alice,
        json!([
            { "do": "replace", "path": "lib.rs", "old": "fn a()", "new": "fn z()" },
            { "do": "write", "path": "notes/a.txt", "content": "one\n" },
        ]),
    )?;
    assert_eq!(made["landing"]["status"], "landed");
    let read = |path: &str| {
        world.call(&alice, "file.read", json!({ "org": "acme", "repo": "core", "revision": "main", "path": path }))
    };
    assert_eq!(read("lib.rs")?["text"], "fn z() {}\n");
    let twice = commit(&alice, json!([{ "do": "replace", "path": "lib.rs", "old": "gone", "new": "x" }]));
    assert_eq!(kind_of(twice), Some(ErrorKind::Conflict));
    let outsider = commit(&mallory, json!([{ "do": "delete", "path": "lib.rs" }]));
    assert_eq!(kind_of(outsider), Some(ErrorKind::Forbidden));
    let undone = world.call(
        &alice,
        "change.revert",
        json!({ "org": "acme", "repo": "core", "change": made["changes"][0], "land": true }),
    )?;
    assert_eq!(undone["landing"]["status"], "landed");
    assert_eq!(read("lib.rs")?["text"], "fn a() {}\n");
    assert_eq!(kind_of(read("notes/a.txt")), Some(ErrorKind::NotFound));
    Ok(())
}

#[test]
fn a_failure_is_explained_without_old_noise() -> TestResult {
    let Setup { world, alice, base, .. } = setup()?;
    let one = runner(&world, &alice, "one", false)?;
    let write = |leased: &oaktree_platform::runners::LeasedJob, text: &str| {
        let input = json!({ "place": one.place(leased), "part": 0, "text": text });
        world.call(&one.who, "runner.write_log", input)
    };
    let old = "error[E1]: an old problem\n --> old.rs:3:1\n";
    for _ in 0..2 {
        let unit = one.need(&world)?;
        write(&unit, old)?;
        one.end(&world, &unit, 1)?;
    }
    let files = [("lib.rs", Some("fn a() {}\nfn b() { 1 }\n"))];
    let next = world.change(&alice, "acme", "core", Some(base), &files)?;
    land(&world, &alice, next)?;
    for _ in 0..2 {
        let unit = one.need(&world)?;
        write(&unit, &format!("{old}error[E9]: elsewhere\n --> far.rs:1:1\nerror[E2]: new\n --> lib.rs:2:10\n"))?;
        one.end(&world, &unit, 1)?;
    }
    let input = json!({ "org": "acme", "repo": "core", "number": 2 });
    let found = world.call(&alice, "run.explain", input)?;
    assert_eq!(found[0]["job"], "unit");
    assert_eq!(found[0]["already_there"], 1);
    assert_eq!(found[0]["problems"][0]["code"], "E2");
    assert_eq!(found[0]["problems"][0]["near"], "changed_lines");
    assert_eq!(found[0]["problems"][1]["near"], "elsewhere");
    Ok(())
}

#[test]
fn jobs_of_a_suspended_organization_wait_until_it_opens_again() -> TestResult {
    let Setup { world, alice, .. } = setup()?;
    let olga = world.admin("olga")?;
    let builder = runner(&world, &alice, "builder", false)?;
    let rule = |key: &str, value: Value| json!({ "org": "acme", key: value });
    world.call(&olga, "org.administer", rule("suspend", json!("it mines coins")))?;
    world.advance(90);
    assert!(builder.lease(&world)?.is_none());
    let jobs = world.service.backlog(world.now())?.jobs;
    assert_eq!(jobs.waiting, 1);
    assert!((90..200).contains(&(jobs.longest_wait_ns / 1_000_000_000)), "{jobs:?}");
    world.call(&olga, "org.administer", rule("resume", json!(true)))?;
    assert!(builder.lease(&world)?.is_some());
    assert_eq!(world.service.backlog(world.now())?.jobs.waiting, 0);
    Ok(())
}

#[test]
fn jobs_nobody_can_take_do_not_hide_the_others() -> TestResult {
    let Setup { world, alice, .. } = setup()?;
    let repo = world.call(&alice, "repo.get", json!({ "org": "acme", "repo": "core" }))?;
    let text = |name: &str| repo[name].as_str().unwrap_or_default().to_string();
    let (org_id, repo_id) = (text("org_id"), text("id"));
    world.service.catalog().transact(|tx| -> Result<(), PlatformError> {
        for number in 0..600 {
            let stuck = QueuedJob {
                repo_id: repo_id.clone(),
                run: 1000 + number,
                job: "gpu".to_string(),
                trusted: true,
                cpus: 1,
                memory_mb: 256,
                labels: BTreeSet::from(["gpu".to_string()]),
            };
            tx.put(JOB_QUEUE, &stuck.place(&org_id, 1)?, &stuck)?;
        }
        Ok(())
    })?;
    let own = runner(&world, &alice, "one", false)?;
    assert_eq!(own.need(&world)?.job.name, "unit");
    Ok(())
}

#[test]
fn a_log_grows_only_in_order_and_only_so_far() -> TestResult {
    let Setup { world, alice, .. } = setup()?;
    let one = runner(&world, &alice, "one", false)?;
    let unit = one.need(&world)?;
    let write = |part: u32, text: &str| {
        let input = json!({ "place": one.place(&unit), "part": part, "text": text });
        world.call(&one.who, "runner.write_log", input)
    };
    assert_eq!(kind_of(write(1, "too early\n")), Some(ErrorKind::Conflict));
    write(0, "first\n")?;
    assert_eq!(kind_of(write(0, "first\n")), Some(ErrorKind::Conflict), "it is there already");
    assert_eq!(kind_of(write(1, &"x".repeat(512 * 1024 + 1))), Some(ErrorKind::Invalid));
    assert_eq!(kind_of(write(20_000, "x")), Some(ErrorKind::Invalid));
    write(1, "second\n")?;
    let input = json!({ "org": "acme", "repo": "core", "number": unit.job.run, "job": unit.job.name });
    let log = world.call(&alice, "job.log", input)?.to_string();
    assert_eq!((log.matches("first").count(), log.matches("second").count()), (1, 1), "{log}");
    assert!(!log.contains("too early") && !log.contains("xx"), "{log}");
    Ok(())
}

fn core(extra: Value) -> Value {
    let mut all = json!({ "org": "acme", "repo": "core" });
    if let (Value::Object(all), Value::Object(extra)) = (&mut all, extra) {
        all.extend(extra);
    }
    all
}

#[test]
fn newer_work_replaces_only_its_own_waiting_runs() -> TestResult {
    let Setup { world, alice, base, .. } = setup()?;
    let ask = |name: &str, input: Value| world.call(&alice, name, core(input));
    let change = |name: &str| world.change(&alice, "acme", "core", Some(base), &[(name, Some("x\n"))]);
    let states = || -> Any<Vec<String>> {
        let all = ask("run.list", json!({}))?;
        let mut runs = all["items"].as_array().cloned().unwrap_or_default();
        runs.sort_by_key(|run| run["number"].as_u64());
        let state = |run: &Value| run["state"].as_str().unwrap_or_default().to_string();
        Ok(runs.iter().map(state).collect())
    };
    let open = |name: &str| -> Any<Value> {
        let review = json!({ "title": name, "branch": "main", "changes": [change(name)?] });
        Ok(ask("review.create", review)?["number"].clone())
    };
    assert_eq!(runner(&world, &alice, "one", false)?.need(&world)?.job.run, 1);
    ask("ref.set", json!({ "name": "heads/next", "target": base }))?;
    ask("change.land", json!({ "branch": "next", "changes": [change("next")?] }))?;
    assert_eq!(states()?, ["running", "waiting"]);
    let (one, two) = (open("one")?, open("two")?);
    assert_eq!(states()?, ["running", "waiting", "waiting", "waiting"]);
    ask("review.update", json!({ "number": one, "changes": [change("newer")?] }))?;
    assert_eq!(states()?, ["running", "waiting", "cancelled", "waiting", "waiting"]);
    ask("review.update", json!({ "number": two, "state": "closed" }))?;
    assert_eq!(states()?, ["running", "waiting", "cancelled", "cancelled", "waiting"]);
    ask("change.land", json!({ "branch": "main", "changes": [change("main")?] }))?;
    let running = ["running", "waiting", "cancelled", "cancelled", "waiting", "waiting"];
    assert_eq!(states()?, running, "a run that already began was stopped");
    let last = change("last")?;
    ask("change.land", json!({ "branch": "main", "changes": [last] }))?;
    let replaced = ["running", "waiting", "cancelled", "cancelled", "waiting", "cancelled", "waiting"];
    assert_eq!(states()?, replaced);
    let open: Vec<(String, Value)> = world.service.catalog().list_domain_json("repo.open_runs", "")?;
    assert_eq!(open.len(), 4, "{open:?}");
    Ok(())
}

#[test]
fn work_waits_while_a_repository_is_put_away_and_goes_on_afterwards() -> TestResult {
    let Setup { world, alice, .. } = setup()?;
    let one = runner(&world, &alice, "one", false)?;
    let repo = world.call(&alice, "repo.get", core(json!({})))?;
    let id = repo["id"].as_str().unwrap_or_default().to_string();
    let archive = |archived: bool| {
        world.call(&alice, "repo.update", core(json!({ "archived": archived }))).map(|_| ())
    };
    let remove = |gone: bool| {
        if gone {
            return world.call(&alice, "repo.delete", core(json!({}))).map(|_| ());
        }
        let back = json!({ "org": "acme", "repo_id": id });
        world.call(&alice, "repo.restore", back).map(|_| ())
    };
    let ways: [&dyn Fn(bool) -> Result<(), PlatformError>; 2] = [&archive, &remove];
    for put_away in ways {
        for is_running in [false, true] {
            let held = if is_running { one.lease(&world)? } else { None };
            put_away(true)?;
            assert!(one.lease(&world)?.is_none(), "a job of a repository that is away was given out");
            world.advance(600);
            world.service.reclaim_lost_jobs(world.now())?;
            if let Some(held) = &held {
                assert_eq!(kind_of(one.end(&world, held, 0)), Some(ErrorKind::Conflict));
            }
            put_away(false)?;
        }
    }
    let unit = one.need(&world)?;
    assert_eq!(unit.job.name, "unit");
    one.end(&world, &unit, 0)?;
    let pack = one.need(&world)?;
    one.end(&world, &pack, 0)?;
    assert_eq!(run_state(&world, &alice, 1)?, "passed");
    Ok(())
}

#[test]
fn a_moved_repository_takes_its_jobs_and_secrets_along() -> TestResult {
    let Setup { world, alice, .. } = setup()?;
    let old = runner(&world, &alice, "old", false)?;
    let held = old.need(&world)?;
    let next = world.change(&alice, "acme", "core", Some(held.job.change), &[("x", Some("x\n"))])?;
    land(&world, &alice, next)?;
    world.call(&alice, "org.create", json!({ "slug": "other" }))?;
    world.call(&alice, "repo.transfer", core(json!({ "to_org": "other" })))?;
    assert!(old.lease(&world)?.is_none(), "the old organization's runner got a job");
    assert_eq!(kind_of(old.end(&world, &held, 0)), Some(ErrorKind::Conflict));
    let running: Vec<(String, Value)> =
        world.service.catalog().list_domain_json("sys.jobs_running", "")?;
    assert_eq!(running, []);
    let waiting: Vec<(String, QueuedJob)> = world.service.catalog().list_domain_json(JOB_QUEUE, "")?;
    let org = world.call(&alice, "org.get", json!({ "org": "other" }))?;
    let org = org["id"].as_str().or(org["org"]["id"].as_str()).unwrap_or("none").to_string();
    assert_eq!(waiting.len(), 2);
    assert!(waiting.iter().all(|(place, _)| place.contains(&org)), "{waiting:?}");
    Ok(())
}

#[test]
fn running_everything_again_really_does() -> TestResult {
    let Setup { world, alice, .. } = setup()?;
    let one = runner(&world, &alice, "one", false)?;
    for _ in 0..2 {
        let job = one.need(&world)?;
        one.end(&world, &job, 0)?;
    }
    assert_eq!(run_state(&world, &alice, 1)?, "passed");
    world.call(&alice, "run.retry", core(json!({ "number": 1 })))?;
    assert!(one.lease(&world)?.is_none(), "a passed job ran again without being asked to");
    world.call(&alice, "run.retry", core(json!({ "number": 1, "all": true })))?;
    let unit = one.need(&world)?;
    assert_eq!(unit.job.name, "unit");
    one.end(&world, &unit, 1)?;
    let again = one.need(&world)?;
    one.end(&world, &again, 1)?;
    assert_eq!(run_state(&world, &alice, 1)?, "failed");
    Ok(())
}

#[test]
fn a_job_that_reads_very_many_files_can_always_report() -> TestResult {
    let Setup { world, alice, base, .. } = setup()?;
    let one = runner(&world, &alice, "one", false)?;
    let folder = "a-rather-long-folder-name/".repeat(5);
    let files: Vec<String> = (0..100_000).map(|n| format!("{folder}{n}")).collect();
    let mut seen = report(0);
    seen.observed = Some(serde_json::from_value(json!({ "files": files, "directories": [""] }))?);
    let mut last = base;
    for round in 0..4 {
        let unit = one.need(&world)?;
        assert_eq!(unit.job.name, "unit");
        one.finish(&world, &unit, &seen, &one.who.key)?;
        let shown = world.call(&alice, "run.get", core(json!({ "number": round + 1 })))?;
        assert!(shown.to_string().len() < 100_000, "the list is shown with every run");
        let pack = one.need(&world)?;
        one.end(&world, &pack, 0)?;
        let name = format!("new-{round}");
        last = world.change(&alice, "acme", "core", Some(last), &[(&name, Some("x\n"))])?;
        land(&world, &alice, last)?;
    }
    Ok(())
}
