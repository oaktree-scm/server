use crate::checks::CheckState;
use crate::directory::{check_shown_name, validate_slug};
use crate::fair_queue::Queue;
use crate::job_cache::{MOST_OBSERVED, Observed};
use crate::objects::in_pool;
use crate::operation::{Cx, Page, Run, list_page};
use crate::orgs::{load_org, require_org};
use crate::pipelines::{
    JOB_QUEUE, Job, JobLease, JobResult, LogPart, PipelineRun, Purpose, QueuedJob, Scheduler,
    load_job, load_run, repo_of_job, save_job,
};
use crate::redact::Redactor;
use crate::repos::{Repo, require_repo};
use crate::secrets::{SealedSecret, SecretUse, open_secrets, seal_for_runner};
use crate::{PlatformError, PlatformService, operation, public_operation};
use oaktree_auth::{
    AuthEngine, AuthError, IssuedToken, JobIdentity, KeyProof, Narrowing, NewToken, Permissions,
    Subject, Ttl, WorkloadIdentity, issue_workload_jwt, random_id,
};
use oaktree_core::RepoPath;
use oaktree_crypto::{
    HashDomain, HybridKemPublicKey, HybridPublicKey, HybridSignature, ObjectId, hash_domain,
};
use oaktree_storage::Transaction;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::{BTreeMap, BTreeSet};
use std::ops::ControlFlow;

const RUNNERS: &str = "sys.runners";
const POOLS: &str = "sys.runner_pools";
const RUNNING: &str = "sys.jobs_running";
const HOSTED: &str = "hosted";
const LEASE: Ttl = Ttl::seconds(90);
const SESSION: Ttl = Ttl::hours(1);
const GRACE: Ttl = Ttl::minutes(10);
const SPREAD: usize = 8;
const MOST_LOST_RUNNERS: u32 = 3;
const MOST_LOOKED_AT: u32 = 100;
const LARGEST_LOG_PART: usize = 512 * 1024;
const MOST_LOG_PARTS: u32 = 20_000;
const LONGEST_REASON: usize = 4096;
pub const MOST_OUTPUTS: usize = 10_000;
const LARGEST_REPORT: usize = 4 << 20;
pub const RUNNER_SIGN_IN: &[u8] = b"oaktree.runner.sign-in.v1";
pub const JOB_RECEIPT: &[u8] = b"oaktree.job.receipt.v1";

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct Runner {
    pub id: String,
    pub name: String,
    #[schemars(description = "The organization it belongs to; none for the shared pool")]
    pub org_id: Option<String>,
    pub public_key: HybridPublicKey,
    pub labels: BTreeSet<String>,
    #[schemars(description = "Whether it isolates jobs well enough for code from strangers")]
    pub accepts_untrusted: bool,
    pub paused: bool,
    pub added_by: String,
    pub added_at_ns: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct OutputFile {
    pub path: RepoPath,
    pub blob: ObjectId,
    pub size: u64,
    #[serde(default)]
    pub executable: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct JobReport {
    pub exit_code: i32,
    #[serde(default)]
    #[schemars(description = "Why the job could not finish, such as running out of time")]
    pub failure: Option<String>,
    pub duration_ms: u64,
    #[serde(default)]
    pub cpu_ms: u64,
    #[serde(default)]
    pub highest_memory_mb: u32,
    #[serde(default)]
    pub outputs: Vec<OutputFile>,
    #[serde(default)]
    pub observed: Option<Observed>,
}

#[derive(Debug, Clone, Serialize)]
pub struct JobReceipt<'a> {
    pub repo_id: &'a str,
    pub run: u64,
    pub job: &'a str,
    pub attempt: u32,
    pub lease: &'a str,
    pub change: ObjectId,
    pub tree: ObjectId,
    pub report: &'a JobReport,
}

impl JobReceipt<'_> {
    pub fn signing_bytes(&self) -> Result<Vec<u8>, PlatformError> {
        let (report, observed) = self.report.without_observed()?;
        let short = JobReceipt {
            report: &report,
            ..*self
        };
        Ok(serde_json::to_vec(&(short, observed))?)
    }
}

impl JobReport {
    pub fn without_observed(&self) -> Result<(Self, Option<ObjectId>), PlatformError> {
        let digest = |observed: &Observed| -> Result<ObjectId, PlatformError> {
            Ok(hash_domain(HashDomain::ActionCache, &serde_json::to_vec(observed)?))
        };
        let short = Self {
            exit_code: self.exit_code,
            failure: self.failure.clone(),
            outputs: self.outputs.clone(),
            observed: None,
            ..*self
        };
        Ok((short, self.observed.as_ref().map(digest).transpose()?))
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct LeasedJob {
    pub org: String,
    pub repo: String,
    pub repo_id: String,
    pub job: Job,
    pub lease: String,
    pub expires_at_ns: i64,
    pub token: IssuedToken,
    pub env: BTreeMap<String, String>,
    pub secrets: Vec<SealedSecret>,
    #[schemars(description = "Files kept by the jobs this one needs")]
    pub inputs: Vec<OutputFile>,
}

fn load_runner(tx: &mut Transaction, id: &str) -> Result<Option<Runner>, PlatformError> {
    Ok(tx.get(RUNNERS, id)?)
}

fn pool_of(org_id: Option<&str>) -> &str {
    org_id.unwrap_or(HOSTED)
}

fn running_place(org_id: &str, repo_id: &str, job: &Job) -> String {
    format!("{org_id}/{repo_id}/{:012}/{}", job.run, job.name)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Running {
    hosted: bool,
    expires_at_ns: i64,
}

pub fn end_lease(
    tx: &mut Transaction,
    auth: &AuthEngine,
    repo: &Repo,
    job: &mut Job,
) -> Result<(), PlatformError> {
    if job.lease.take().is_some() {
        tx.delete(RUNNING, &running_place(&repo.org_id, &repo.id, job))?;
        auth.revoke_all(tx, &identity(&repo.id, job).key())?;
    }
    Ok(())
}

fn identity(repo_id: &str, job: &Job) -> JobIdentity {
    JobIdentity {
        repo_id: repo_id.to_string(),
        run: job.run,
        job: job.name.clone(),
        trusted: job.trusted,
    }
}

struct NewRunner<'a> {
    name: &'a str,
    org_id: Option<&'a str>,
    public_key: &'a HybridPublicKey,
    labels: &'a BTreeSet<String>,
    accepts_untrusted: bool,
    paused: bool,
    by: &'a str,
    now_ns: i64,
}

fn set_runner(
    service: &PlatformService,
    tx: &mut Transaction,
    new: NewRunner<'_>,
) -> Result<Runner, PlatformError> {
    validate_slug(new.name)?;
    for label in new.labels {
        check_shown_name(label)?;
    }
    let place = format!("{}/{}", pool_of(new.org_id), new.name);
    let held: Option<String> = tx.get(POOLS, &place)?;
    let earlier = match &held {
        Some(id) => load_runner(tx, id)?,
        None => None,
    };
    let runner = Runner {
        id: match held {
            Some(id) => id,
            None => format!("rn_{}", random_id()?),
        },
        name: new.name.to_string(),
        org_id: new.org_id.map(str::to_owned),
        public_key: new.public_key.clone(),
        labels: new.labels.clone(),
        accepts_untrusted: new.accepts_untrusted,
        paused: new.paused,
        added_by: new.by.to_string(),
        added_at_ns: earlier.as_ref().map_or(new.now_ns, |runner| runner.added_at_ns),
    };
    if earlier.is_some_and(|earlier| earlier.public_key != runner.public_key) {
        service.auth().revoke_all(tx, &format!("runner:{}", runner.id))?;
    }
    tx.put(POOLS, &place, &runner.id)?;
    tx.put(RUNNERS, &runner.id, &runner)?;
    Ok(runner)
}

fn list_pool(
    tx: &mut Transaction,
    pool: &str,
    after: Option<&str>,
    limit: Option<u32>,
) -> Result<Page<Runner>, PlatformError> {
    let page: Page<String> = list_page(tx, POOLS, &format!("{pool}/"), after, limit, |_| true)?;
    let mut items = Vec::with_capacity(page.items.len());
    for id in &page.items {
        items.extend(load_runner(tx, id)?);
    }
    Ok(Page {
        items,
        next: page.next,
    })
}

fn remove_runner(
    service: &PlatformService,
    tx: &mut Transaction,
    pool: &str,
    name: &str,
) -> Result<(), PlatformError> {
    let place = format!("{pool}/{name}");
    let id: String = tx
        .get(POOLS, &place)?
        .ok_or_else(|| PlatformError::NotFound(format!("runner '{name}'")))?;
    service.auth().revoke_all(tx, &format!("runner:{id}"))?;
    tx.delete(POOLS, &place)?;
    Ok(tx.delete(RUNNERS, &id)?)
}

macro_rules! runner_operations {
    ($set:ident $set_name:literal, $list:ident $list_name:literal, $remove:ident $remove_name:literal,
     $path:literal, $one:literal, $scope:ident $action:ident, |$cx:ident| $org_id:expr, $whose:literal) => {
        operation! {
            $set_name Put $one $whose
            struct $set {
                name: String,
                public_key: HybridPublicKey,
                #[serde(default)]
                labels: BTreeSet<String>,
                #[serde(default)]
                #[schemars(description = "Whether it isolates jobs well enough for code from strangers")]
                accepts_untrusted: bool,
                #[serde(default)]
                paused: bool,
            }
            $scope $action => Runner
        }

        impl Run for $set {
            fn run(&self, $cx: &mut Cx<'_, Self>) -> Result<Runner, PlatformError> {
                let org_id: Option<String> = $org_id;
                let by = $cx.actor().to_string();
                let runner = set_runner(
                    $cx.service,
                    $cx.tx,
                    NewRunner {
                        name: &self.name,
                        org_id: org_id.as_deref(),
                        public_key: &self.public_key,
                        labels: &self.labels,
                        accepts_untrusted: self.accepts_untrusted,
                        paused: self.paused,
                        by: &by,
                        now_ns: $cx.now_ns,
                    },
                )?;
                $cx.emit("runner.changed", json!({ "runner": runner.id, "name": runner.name }))?;
                Ok(runner)
            }
        }

        operation! {
            $list_name Get $path "List runners"
            struct $list {
                #[serde(default)]
                after: Option<String>,
                #[serde(default)]
                limit: Option<u32>,
            }
            $scope $action => Page<Runner>
        }

        impl Run for $list {
            fn run(&self, $cx: &mut Cx<'_, Self>) -> Result<Page<Runner>, PlatformError> {
                let org_id: Option<String> = $org_id;
                list_pool($cx.tx, pool_of(org_id.as_deref()), self.after.as_deref(), self.limit)
            }
        }

        operation! {
            $remove_name Delete $one "Remove a runner; its jobs go back to the queue"
            struct $remove { name: String }
            $scope $action => ()
        }

        impl Run for $remove {
            fn run(&self, $cx: &mut Cx<'_, Self>) -> Result<(), PlatformError> {
                let org_id: Option<String> = $org_id;
                remove_runner($cx.service, $cx.tx, pool_of(org_id.as_deref()), &self.name)?;
                $cx.emit("runner.removed", json!({ "name": self.name }))
            }
        }
    };
}

runner_operations! {
    SetRunner "runner.set", ListRunners "runner.list", RemoveRunner "runner.remove",
    "/v1/orgs/{org}/runners", "/v1/orgs/{org}/runners/{name}", org AdminOrg,
    |cx| Some(cx.target().id.clone()), "Add or change a machine that runs your organization's jobs"
}

runner_operations! {
    SetHostedRunner "hosted_runner.set", ListHostedRunners "hosted_runner.list",
    RemoveHostedRunner "hosted_runner.remove",
    "/v1/runners", "/v1/runners/{name}", PlatformScope AdminPlatform,
    |cx| None, "Add or change a machine that runs jobs for everyone"
}

public_operation! {
    "runner.sign_in" Post "/v1/runner/sessions" "Start a runner's session with its key"
    struct SignInRunner { proof: KeyProof }
    => IssuedToken, |input, cx| {
        let refused = || AuthError::ImpersonationBlocked(input.proof.subject.clone());
        let runner = load_runner(cx.tx, &input.proof.subject)?.ok_or_else(refused)?;
        input.proof.verify(cx.tx, RUNNER_SIGN_IN, &runner.public_key, cx.now_ns)?;
        let subject = Subject::Runner { id: runner.id };
        Ok(cx.service.auth().issue(
            cx.tx,
            None,
            NewToken {
                actor: subject.key(),
                subject,
                agent: None,
                limits: Narrowing {
                    org_id: runner.org_id,
                    ..Narrowing::unrestricted(Permissions::RUNNER)
                },
                via_installation: None,
                bound_key_id: Some(runner.public_key.key_id),
                ttl: SESSION,
                revocable_by: Vec::new(),
            },
            cx.now_ns,
        )?)
    }
}

fn this_runner<O>(cx: &mut Cx<'_, O>) -> Result<Runner, PlatformError>
where
    O: crate::operation::Operation,
{
    let Subject::Runner { id } = cx.permit.subject() else {
        return Err(PlatformError::Blocked("only a runner can do this".to_string()));
    };
    load_runner(cx.tx, id)?.ok_or_else(|| PlatformError::NotFound("this runner".to_string()))
}

operation! {
    "runner.lease" Post "/v1/runner/leases" "Take the next job this runner can do"
    struct LeaseJob {
        cpus: u16,
        memory_mb: u32,
        #[serde(default)]
        #[schemars(description = "Whether it can give each job a virtual machine of its own")]
        isolates: bool,
        #[schemars(description = "A fresh key that only this lease uses, to seal secrets to")]
        seal_to: HybridKemPublicKey,
    }
    TokenScope WorkAsRunner => Option<LeasedJob>, Secret
}

fn fits(offer: &LeaseJob, runner: &Runner, queued: &QueuedJob) -> bool {
    let from_its_own_people = queued.trusted && runner.org_id.is_some();
    queued.cpus <= offer.cpus
        && queued.memory_mb <= offer.memory_mb
        && queued.labels.is_subset(&runner.labels)
        && (from_its_own_people || (runner.accepts_untrusted && offer.isolates))
}

pub fn explain_waiting(
    tx: &mut Transaction,
    org_id: &str,
    jobs: &mut [Job],
) -> Result<(), PlatformError> {
    let mut known: Option<Vec<Runner>> = None;
    for job in jobs.iter_mut().filter(|job| job.state == CheckState::Waiting) {
        let Some(place) = &job.queued_as else {
            continue;
        };
        let Some(queued) = tx.get::<QueuedJob>(JOB_QUEUE, place)? else {
            continue;
        };
        let known = match &known {
            Some(known) => known,
            None => {
                let mut found = Vec::new();
                for pool in [org_id, HOSTED] {
                    let page = list_pool(tx, pool, None, Some(MOST_LOOKED_AT))?;
                    if page.next.is_some() {
                        return Ok(());
                    }
                    found.extend(page.items.into_iter().filter(|runner| !runner.paused));
                }
                &*known.insert(found)
            }
        };
        if let Some(reason) = why_waiting(known, &queued) {
            job.reason = Some(reason);
        }
    }
    Ok(())
}

fn why_waiting(known: &[Runner], queued: &QueuedJob) -> Option<String> {
    if known.is_empty() {
        return Some("there is no runner yet; 'oak-server guide runners' explains how to add one".to_string());
    }
    let could = |runner: &Runner| {
        queued.labels.is_subset(&runner.labels)
            && (runner.accepts_untrusted || (queued.trusted && runner.org_id.is_some()))
    };
    (!known.iter().any(could)).then(|| {
        let labels: Vec<&str> = queued.labels.iter().map(String::as_str).collect();
        match labels.is_empty() {
            true => "no runner here may run code from outside".to_string(),
            false => format!("no runner fits; it needs the labels {}", labels.join(", ")),
        }
    })
}

fn is_open(tx: &mut Transaction, org_id: &str) -> Result<bool, PlatformError> {
    Ok(load_org(tx, org_id)?.is_some_and(|org| org.closed.is_none()))
}

fn hosted_jobs(tx: &mut Transaction, org_id: &str) -> Result<usize, PlatformError> {
    let running: Vec<(String, Running)> =
        tx.list(RUNNING, &format!("{org_id}/"), None, usize::MAX)?;
    Ok(running.iter().filter(|(_, job)| job.hosted).count())
}

impl LeaseJob {
    fn candidates(
        &self,
        cx: &mut Cx<'_, Self>,
        runner: &Runner,
    ) -> Result<Vec<(String, QueuedJob)>, PlatformError> {
        if let Some(org_id) = &runner.org_id {
            if !is_open(cx.tx, org_id)? {
                return Ok(Vec::new());
            }
            let mut waiting = Vec::new();
            let own = Queue {
                space: JOB_QUEUE,
                within: &format!("{org_id}/"),
                start: "",
                parts_in_group: 2,
            };
            own.each_group(cx.tx, |tx, group| {
                waiting.extend(self.fitting(tx, runner, group)?);
                Ok(ControlFlow::Continue(()))
            })?;
            let since = |place: &str| place.split('/').nth(2).unwrap_or_default().to_string();
            waiting.sort_by_cached_key(|(place, _)| since(place));
            return Ok(waiting);
        }
        let limit = cx.service.settings().hosted_jobs_per_org;
        let mut allowed: BTreeMap<String, bool> = BTreeMap::new();
        let mut found = Vec::new();
        let shared = Queue {
            space: JOB_QUEUE,
            within: "",
            start: &format!("o_{}", random_id()?),
            parts_in_group: 2,
        };
        shared.each_group(cx.tx, |tx, group| {
            let org_id = group.split('/').next().unwrap_or_default().to_string();
            let free = match allowed.get(&org_id) {
                Some(free) => *free,
                None => {
                    let free = is_open(tx, &org_id)? && hosted_jobs(tx, &org_id)? < limit;
                    allowed.insert(org_id, free);
                    free
                }
            };
            if free {
                found.extend(self.fitting(tx, runner, group)?);
            }
            Ok(if found.len() >= SPREAD { ControlFlow::Break(()) } else { ControlFlow::Continue(()) })
        })?;
        Ok(found)
    }

    fn fitting(
        &self,
        tx: &mut Transaction,
        runner: &Runner,
        group: &str,
    ) -> Result<Vec<(String, QueuedJob)>, PlatformError> {
        let mut waiting: Vec<(String, QueuedJob)> =
            tx.list(JOB_QUEUE, &format!("{group}/"), None, SPREAD)?;
        waiting.retain(|(_, queued)| fits(self, runner, queued));
        Ok(waiting)
    }
}

impl Run for LeaseJob {
    fn run(&self, cx: &mut Cx<'_, Self>) -> Result<Option<LeasedJob>, PlatformError> {
        let runner = this_runner(cx)?;
        if runner.paused {
            return Ok(None);
        }
        let mut waiting = self.candidates(cx, &runner)?;
        waiting.truncate(SPREAD);
        while !waiting.is_empty() {
            let mut pick = [0u8; 1];
            oaktree_crypto::fill_random(&mut pick)?;
            let (place, queued) = waiting.remove(usize::from(pick[0]) % waiting.len());
            if let Some(leased) = give(cx, &runner, &place, &queued, &self.seal_to)? {
                return Ok(Some(leased));
            }
        }
        Ok(None)
    }
}

fn give(
    cx: &mut Cx<'_, LeaseJob>,
    runner: &Runner,
    place: &str,
    queued: &QueuedJob,
    seal_to: &HybridKemPublicKey,
) -> Result<Option<LeasedJob>, PlatformError> {
    let Some(repo) = repo_of_job(cx.tx, &queued.repo_id)? else {
        cx.tx.delete(JOB_QUEUE, place)?;
        return Ok(None);
    };
    let mut job = load_job(cx.tx, &repo.id, queued.run, &queued.job)?;
    let mut run = load_run(cx.tx, &repo.id, queued.run)?;
    let environment = match &run.purpose {
        Purpose::Deployment { environment, .. } => Some(environment.as_str()),
        _ => None,
    };
    let wanted = SecretUse {
        repo: &repo,
        trusted: job.trusted,
        on_branch: run.landed.then_some(run.branch.as_str()),
        environment,
    };
    let opened = match open_secrets(cx.tx, cx.service.keys(), &wanted, &job.spec.secrets) {
        Ok(opened) => opened,
        Err(PlatformError::Blocked(reason)) => {
            let mut scheduler = cx.service.scheduler(cx.tx);
            scheduler.settle(&repo, &mut job, CheckState::Failed, Some(reason), cx.now_ns)?;
            return Ok(None);
        }
        Err(other) => return Err(other),
    };
    let lease = JobLease {
        id: random_id()?,
        runner: runner.id.clone(),
        runner_name: runner.name.clone(),
        hosted: runner.org_id.is_none(),
        expires_at_ns: LEASE.after(cx.now_ns),
        deadline_ns: GRACE.after(job.spec.timeout_seconds.after(cx.now_ns)),
    };
    let secrets = seal_for_runner(&opened, seal_to, &repo.id, &lease.id)?;
    cx.tx.delete(JOB_QUEUE, place)?;
    job.queued_as = None;
    job.state = CheckState::Running;
    job.attempt += 1;
    job.log_parts = 0;
    let running = Running {
        hosted: lease.hosted,
        expires_at_ns: lease.expires_at_ns,
    };
    cx.tx.put(RUNNING, &running_place(&repo.org_id, &repo.id, &job), &running)?;
    let token = job_token(cx.service, cx.tx, &repo, &job, cx.now_ns)?;
    let org = require_org(cx.tx, &repo.org_id)?.slug;
    let inputs = inputs_of(cx.tx, &repo.id, &job)?;
    let env = job_env(cx.service, &org, &repo, &run, &job);
    let expires_at_ns = lease.expires_at_ns;
    let lease_id = lease.id.clone();
    job.lease = Some(lease);
    save_job(cx.tx, &repo.id, &job)?;
    cx.service.scheduler(cx.tx).advance(&repo, &mut run, cx.now_ns)?;
    Ok(Some(LeasedJob {
        org,
        repo: repo.name,
        repo_id: repo.id,
        job,
        lease: lease_id,
        expires_at_ns,
        token,
        env,
        secrets,
        inputs,
    }))
}

fn job_token(
    service: &PlatformService,
    tx: &mut Transaction,
    repo: &Repo,
    job: &Job,
    now_ns: i64,
) -> Result<IssuedToken, PlatformError> {
    let identity = identity(&repo.id, job);
    let permissions = Permissions::READ_REPO
        .union(Permissions::READ_ARTIFACTS)
        .union(Permissions::WRITE_ARTIFACTS)
        .union(Permissions::UPLOAD);
    let lifetime = job
        .spec
        .timeout_seconds
        .as_seconds()
        .saturating_add(GRACE.as_seconds());
    Ok(service.auth().issue(
        tx,
        None,
        NewToken {
            actor: identity.key(),
            subject: Subject::Job(identity),
            agent: None,
            limits: Narrowing {
                org_id: Some(repo.org_id.clone()),
                repo_id: Some(repo.id.clone()),
                permissions,
                write_paths: Vec::new(),
            },
            via_installation: None,
            bound_key_id: None,
            ttl: Ttl::seconds(lifetime),
            revocable_by: Vec::new(),
        },
        now_ns,
    )?)
}

pub fn inputs_of(
    tx: &mut Transaction,
    repo_id: &str,
    job: &Job,
) -> Result<Vec<OutputFile>, PlatformError> {
    let mut inputs = Vec::new();
    for need in &job.spec.needs {
        let earlier = load_job(tx, repo_id, job.run, need)?;
        inputs.extend(earlier.result.into_iter().flat_map(|result| result.report.outputs));
    }
    Ok(inputs)
}

fn job_env(
    service: &PlatformService,
    org: &str,
    repo: &Repo,
    run: &PipelineRun,
    job: &Job,
) -> BTreeMap<String, String> {
    let mut env = job.spec.env.clone();
    let mut set = |name: &str, value: String| env.insert(name.to_string(), value);
    set("CI", "true".to_string());
    set("OAK_SERVER", service.settings().public_url.clone());
    set("OAK_REPO", format!("{org}/{}", repo.name));
    set("OAK_CHANGE", job.change.to_hex());
    set("OAK_BRANCH", run.branch.strip_prefix("heads/").unwrap_or(&run.branch).to_string());
    set("OAK_PIPELINE", job.pipeline.clone());
    set("OAK_JOB", job.name.clone());
    set("OAK_RUN", job.run.to_string());
    set("OAK_ATTEMPT", job.attempt.to_string());
    set("OAK_TRUSTED", job.trusted.to_string());
    match &run.purpose {
        Purpose::Review { number } => {
            set("OAK_REVIEW", number.to_string());
        }
        Purpose::Deployment {
            number,
            environment,
            percent,
            remove,
        } => {
            set("OAK_DEPLOYMENT", number.to_string());
            set("OAK_ENVIRONMENT", environment.clone());
            set("OAK_DEPLOY_PERCENT", percent.to_string());
            set("OAK_DEPLOY_ACTION", if *remove { "remove" } else { "deploy" }.to_string());
        }
        Purpose::Check | Purpose::Queue { .. } | Purpose::Breakage { .. } => {}
    }
    env
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct LeasePlace {
    pub repo_id: String,
    pub run: u64,
    pub job: String,
    pub lease: String,
}

fn held_job<O>(cx: &mut Cx<'_, O>, place: &LeasePlace) -> Result<Option<(Repo, Job)>, PlatformError>
where
    O: crate::operation::Operation,
{
    let runner = this_runner(cx)?;
    let Some(repo) = repo_of_job(cx.tx, &place.repo_id)? else {
        return Ok(None);
    };
    let job = load_job(cx.tx, &repo.id, place.run, &place.job)?;
    let held = job.lease.as_ref().is_some_and(|lease| {
        lease.id == place.lease && lease.runner == runner.id && lease.expires_at_ns >= cx.now_ns
    });
    Ok(held.then_some((repo, job)))
}

fn lost() -> PlatformError {
    PlatformError::Conflict("this lease has ended; stop the job".to_string())
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct LeaseAnswer {
    #[schemars(description = "False when the job was cancelled or given to another runner")]
    pub keep_going: bool,
    pub expires_at_ns: i64,
}

operation! {
    "runner.renew" Post "/v1/runner/leases/renew" "Keep a job while it is still running"
    struct RenewJobLease { place: LeasePlace }
    TokenScope WorkAsRunner => LeaseAnswer
}

impl Run for RenewJobLease {
    fn run(&self, cx: &mut Cx<'_, Self>) -> Result<LeaseAnswer, PlatformError> {
        let stop = LeaseAnswer {
            keep_going: false,
            expires_at_ns: cx.now_ns,
        };
        let Some((repo, mut job)) = held_job(cx, &self.place)? else {
            return Ok(stop);
        };
        let place = running_place(&repo.org_id, &repo.id, &job);
        let Some(lease) = &mut job.lease else {
            return Ok(stop);
        };
        if cx.now_ns > lease.deadline_ns {
            return Ok(stop);
        }
        lease.expires_at_ns = LEASE.after(cx.now_ns);
        let running = Running {
            hosted: lease.hosted,
            expires_at_ns: lease.expires_at_ns,
        };
        let answer = LeaseAnswer {
            keep_going: true,
            expires_at_ns: lease.expires_at_ns,
        };
        cx.tx.put(RUNNING, &place, &running)?;
        save_job(cx.tx, &repo.id, &job)?;
        Ok(answer)
    }
}

operation! {
    "runner.write_log" Post "/v1/runner/leases/log" "Add what a job printed to its log"
    struct WriteLog {
        place: LeasePlace,
        #[schemars(description = "Counts up from 0, so a repeated request changes nothing")]
        part: u32,
        text: String,
    }
    TokenScope WorkAsRunner => LogPart
}

impl Run for WriteLog {
    fn run(&self, cx: &mut Cx<'_, Self>) -> Result<LogPart, PlatformError> {
        let (repo, mut job) = held_job(cx, &self.place)?.ok_or_else(lost)?;
        if self.text.len() > LARGEST_LOG_PART || self.part >= MOST_LOG_PARTS {
            return Err(PlatformError::Validation("the log is too large".to_string()));
        }
        if self.part != job.log_parts {
            return Err(PlatformError::Conflict(format!(
                "part {} comes next, not {}",
                job.log_parts, self.part
            )));
        }
        let run = load_run(cx.tx, &repo.id, job.run)?;
        let wanted = SecretUse {
            repo: &repo,
            trusted: job.trusted,
            on_branch: run.landed.then_some(run.branch.as_str()),
            environment: match &run.purpose {
                Purpose::Deployment { environment, .. } => Some(environment.as_str()),
                _ => None,
            },
        };
        let secrets = open_secrets(cx.tx, cx.service.keys(), &wanted, &job.spec.secrets)?;
        let text = Redactor::new(secrets.values().map(|value| value.as_slice()))
            .whole(self.text.as_bytes());
        let part = cx.service.append_log(cx.tx, &repo.id, &mut job, &text, cx.now_ns)?;
        save_job(cx.tx, &repo.id, &job)?;
        Ok(part)
    }
}

operation! {
    "runner.finish" Post "/v1/runner/leases/finish" "Report how a job ended, signed by the runner"
    struct FinishJob {
        place: LeasePlace,
        report: JobReport,
        signature: HybridSignature,
    }
    TokenScope WorkAsRunner => CheckState
}

impl Run for FinishJob {
    fn run(&self, cx: &mut Cx<'_, Self>) -> Result<CheckState, PlatformError> {
        let runner = this_runner(cx)?;
        let (repo, mut job) = held_job(cx, &self.place)?.ok_or_else(lost)?;
        let receipt = JobReceipt {
            repo_id: &repo.id,
            run: job.run,
            job: &job.name,
            attempt: job.attempt,
            lease: &self.place.lease,
            change: job.change,
            tree: job.tree,
            report: &self.report,
        };
        runner
            .public_key
            .verify(JOB_RECEIPT, &receipt.signing_bytes()?, &self.signature)?;
        if self.report.outputs.len() > MOST_OUTPUTS {
            return Err(PlatformError::Validation(format!(
                "a job can keep at most {MOST_OUTPUTS} files"
            )));
        }
        if let Some(observed) = &self.report.observed
            && observed.files.len() + observed.directories.len() > MOST_OBSERVED
        {
            return Err(PlatformError::Validation("too many observed files".to_string()));
        }
        for output in &self.report.outputs {
            let held = in_pool(cx.tx, &repo.id, &output.blob)?
                && cx.service.cas().blob_size(&output.blob)? == output.size;
            if !held {
                return Err(PlatformError::Validation(format!(
                    "'{}' was not uploaded",
                    output.path
                )));
            }
        }
        let (report, observed) = self.report.without_observed()?;
        if serde_json::to_vec(&report)?.len() > LARGEST_REPORT {
            return Err(PlatformError::Validation(format!(
                "a report can take at most {LARGEST_REPORT} bytes besides the files it read"
            )));
        }
        let result = JobResult {
            report,
            observed,
            runner: runner.id,
            lease: self.place.lease.clone(),
            signature: self.signature.clone(),
            finished_at_ns: cx.now_ns,
        };
        let observed = self.report.observed.as_ref();
        cx.service.scheduler(cx.tx).finish(&repo, &mut job, result, observed, cx.now_ns)?;
        Ok(load_job(cx.tx, &repo.id, job.run, &job.name)?.state)
    }
}

operation! {
    "runner.give_back" Post "/v1/runner/leases/give-back"
    "Give a job back that this runner could not do, so another one can try"
    struct GiveBackJob {
        place: LeasePlace,
        reason: String,
    }
    TokenScope WorkAsRunner => CheckState
}

impl Run for GiveBackJob {
    fn run(&self, cx: &mut Cx<'_, Self>) -> Result<CheckState, PlatformError> {
        let (repo, mut job) = held_job(cx, &self.place)?.ok_or_else(lost)?;
        let reason: String = self.reason.chars().take(LONGEST_REASON).collect();
        try_elsewhere(cx.service.scheduler(cx.tx), &repo, &mut job, reason, cx.now_ns)?;
        Ok(job.state)
    }
}

fn try_elsewhere(
    mut scheduler: Scheduler<'_>,
    repo: &Repo,
    job: &mut Job,
    reason: String,
    now_ns: i64,
) -> Result<(), PlatformError> {
    if job.attempt - job.retries_since >= MOST_LOST_RUNNERS {
        scheduler.settle(repo, job, CheckState::Failed, Some(reason), now_ns)?;
        return Ok(());
    }
    scheduler.requeue(repo, job, now_ns)
}

operation! {
    "job.identity" Post "/v1/repos/{org}/{repo}/identity-tokens"
    "Get a signed identity token for a running job, for other services to check"
    struct IssueJobIdentity { audience: String }
    repo ReadRepo => String, Secret
}

impl Run for IssueJobIdentity {
    fn run(&self, cx: &mut Cx<'_, Self>) -> Result<String, PlatformError> {
        let Subject::Job(who) = cx.permit.subject().clone() else {
            return Err(PlatformError::Blocked("only a running job has an identity".to_string()));
        };
        let repo = require_repo(cx.tx, &cx.permit.target().id)?;
        let job = load_job(cx.tx, &repo.id, who.run, &who.job)?;
        let run = load_run(cx.tx, &repo.id, who.run)?;
        let active = job.lease.as_ref().is_some_and(|lease| lease.expires_at_ns >= cx.now_ns);
        if !active {
            return Err(PlatformError::Conflict("this job is not running".to_string()));
        }
        let target_ref = if run.landed {
            run.branch.clone()
        } else {
            format!("unlanded/{}", run.change.to_hex())
        };
        let identity = WorkloadIdentity {
            issuer: cx.service.settings().public_url.clone(),
            audience: self.audience.clone(),
            org: cx.target().org.slug.clone(),
            repo: repo.name,
            repo_id: repo.id,
            target_ref,
            changeset: run.change.to_hex(),
            environment: match run.purpose {
                Purpose::Deployment { environment, .. } => Some(environment),
                _ => None,
            },
            job: format!("{}/{}", job.pipeline, job.name),
            trusted: job.trusted,
        };
        let signer = cx.service.keys().current();
        Ok(issue_workload_jwt(&signer.tokens, identity, Ttl::minutes(15), cx.now_ns)?)
    }
}

impl PlatformService {
    pub fn reclaim_lost_jobs(&self, now_ns: i64) -> Result<usize, PlatformError> {
        let running: Vec<(String, Running)> = self.catalog().list_domain_json(RUNNING, "")?;
        let mut reclaimed = 0;
        for (place, _) in running.iter().filter(|(_, job)| job.expires_at_ns < now_ns) {
            let mut parts = place.splitn(4, '/').skip(1);
            let (Some(repo_id), Some(Ok(run)), Some(name)) =
                (parts.next(), parts.next().map(str::parse::<u64>), parts.next())
            else {
                continue;
            };
            let (moved, _) = self.catalog().transact(|tx| -> Result<bool, PlatformError> {
                let current: Option<Running> = tx.get(RUNNING, place)?;
                if current.is_none_or(|job| job.expires_at_ns >= now_ns) {
                    return Ok(false);
                }
                let Some(repo) = repo_of_job(tx, repo_id)? else {
                    tx.delete(RUNNING, place)?;
                    return Ok(true);
                };
                let mut job = load_job(tx, repo_id, run, name)?;
                let overdue = job.lease.as_ref().is_some_and(|lease| now_ns > lease.deadline_ns);
                let mut scheduler = self.scheduler(tx);
                if overdue {
                    let reason = Some("it ran out of time".to_string());
                    scheduler.settle(&repo, &mut job, CheckState::Failed, reason, now_ns)?;
                } else {
                    let reason = "its runners kept disappearing".to_string();
                    try_elsewhere(scheduler, &repo, &mut job, reason, now_ns)?;
                }
                Ok(true)
            })?;
            reclaimed += usize::from(moved);
        }
        Ok(reclaimed)
    }
}
