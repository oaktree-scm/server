use crate::breakages::take_up_breakages;
use crate::checks::{Check, CheckState, record_check};
use crate::issues::next_number;
use crate::job_cache::{JobPlace, JobShape, Observed, find_identical, remember};
use crate::merge_queue::take_up_queues;
use crate::objects::{is_vouched, require_admitted, vouch};
use crate::operation::{Cx, Page, Run, emit_as, list_page};
use crate::pipeline_spec::{JobSpec, PROJECT_FILE, Pipeline, ProjectFile, Trigger};
use crate::provenance::record_outputs;
use crate::refs::resolve;
use crate::repos::{Repo, branch_ref, load_repo, require_repo};
use crate::runners::{JobReport, end_lease, inputs_of, why_waiting};
use crate::{PlatformError, PlatformService, operation};
use oaktree_auth::{AuthEngine, Permissions};
use oaktree_core::RepoPath;
use oaktree_crypto::{HashDomain, HybridSignature, ObjectId, hash_domain};
use oaktree_derive::{TreeManifestEngine, TreeStager};
use oaktree_storage::{SegmentCas, Transaction};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::{BTreeMap, BTreeSet};

const RUNS: &str = "repo.runs";
const JOBS: &str = "repo.jobs";
const OPEN_RUNS: &str = "repo.open_runs";
const LOGS: &str = "repo.job_logs";
const JOB_STATS: &str = "repo.job_stats";
pub const JOB_QUEUE: &str = "sys.job_queue";
const MOST_LOG_BYTES: usize = 1024 * 1024;
const RUNS_LOOKED_AT: usize = 200;
pub const EVERY_LANE: &str = "";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Purpose {
    Check,
    Review {
        number: u64,
    },
    Queue {
        batch: u64,
    },
    Breakage {
        number: u64,
    },
    Deployment {
        number: u64,
        environment: String,
        percent: u8,
        remove: bool,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct PipelineRun {
    pub number: u64,
    pub pipeline: String,
    pub change: ObjectId,
    pub tree: ObjectId,
    pub trigger: Trigger,
    pub branch: String,
    #[schemars(description = "Whether the change was already on the branch")]
    pub landed: bool,
    pub purpose: Purpose,
    pub trusted: bool,
    pub needs_approval: bool,
    pub state: CheckState,
    pub jobs: BTreeMap<String, CheckState>,
    pub started_by: String,
    pub created_at_ns: i64,
    pub finished_at_ns: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct JobLease {
    pub id: String,
    pub runner: String,
    pub runner_name: String,
    pub hosted: bool,
    pub expires_at_ns: i64,
    pub deadline_ns: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct JobResult {
    pub report: JobReport,
    #[serde(default)]
    #[schemars(description = "Digest of the list of files it read, which the signature covers")]
    pub observed: Option<ObjectId>,
    pub runner: String,
    pub lease: String,
    pub signature: HybridSignature,
    pub finished_at_ns: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct Job {
    pub run: u64,
    pub name: String,
    pub pipeline: String,
    pub change: ObjectId,
    pub tree: ObjectId,
    pub trusted: bool,
    pub spec: JobSpec,
    pub state: CheckState,
    pub reason: Option<String>,
    pub attempt: u32,
    pub retries_since: u32,
    pub lease: Option<JobLease>,
    pub queued_as: Option<String>,
    pub result: Option<JobResult>,
    pub reused_from: Option<JobPlace>,
    pub log_parts: u32,
    #[serde(default)]
    #[schemars(description = "Someone asked to really run it again, not to reuse a result")]
    pub again: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QueuedJob {
    pub repo_id: String,
    pub run: u64,
    pub job: String,
    pub trusted: bool,
    pub cpus: u16,
    pub memory_mb: u32,
    pub labels: BTreeSet<String>,
}

impl QueuedJob {
    pub fn place(&self, org_id: &str, now_ns: i64) -> Result<String, PlatformError> {
        let needs = serde_json::to_vec(&(self.trusted, self.cpus, self.memory_mb, &self.labels))?;
        let needs = hash_domain(HashDomain::Token, &needs).short_hex();
        Ok(format!(
            "{org_id}/{needs}/{now_ns:020}-{}-{:012}-{}",
            self.repo_id, self.run, self.job
        ))
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct LogPart {
    pub part: u32,
    pub blob: ObjectId,
    pub bytes: usize,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
pub struct JobStats {
    pub passed: u64,
    pub failed: u64,
    #[schemars(description = "How often it failed and then passed on the very same files")]
    pub flaked: u64,
    pub typical_ms: u64,
    pub highest_memory_mb: u32,
}

fn run_place(repo_id: &str, number: u64) -> String {
    format!("{repo_id}/{number:012}")
}

fn job_place(repo_id: &str, run: u64, job: &str) -> String {
    format!("{}/{job}", run_place(repo_id, run))
}

fn log_place(repo_id: &str, run: u64, job: &str, attempt: u32) -> String {
    format!("{}/{attempt:04}/", job_place(repo_id, run, job))
}

pub fn load_run(
    tx: &mut Transaction,
    repo_id: &str,
    number: u64,
) -> Result<PipelineRun, PlatformError> {
    tx.get(RUNS, &run_place(repo_id, number))?
        .ok_or_else(|| PlatformError::NotFound(format!("run {number}")))
}

pub fn lane(trigger: Trigger, purpose: &Purpose, branch: &str) -> String {
    match (trigger, purpose) {
        (Trigger::Land, Purpose::Check) => format!("landed/{branch}/"),
        (_, Purpose::Review { number }) => format!("review/{number}/"),
        (_, Purpose::Queue { batch }) => format!("queue/{batch}/"),
        _ => "other/".to_string(),
    }
}

fn save_run(tx: &mut Transaction, repo_id: &str, run: &PipelineRun) -> Result<(), PlatformError> {
    let lane = lane(run.trigger, &run.purpose, &run.branch);
    let open = format!("{repo_id}/{lane}{:012}", run.number);
    if run.state.is_final() {
        tx.delete(OPEN_RUNS, &open)?;
    } else {
        tx.put(OPEN_RUNS, &open, &())?;
    }
    Ok(tx.put(RUNS, &run_place(repo_id, run.number), run)?)
}

pub fn load_job(
    tx: &mut Transaction,
    repo_id: &str,
    run: u64,
    job: &str,
) -> Result<Job, PlatformError> {
    tx.get(JOBS, &job_place(repo_id, run, job))?
        .ok_or_else(|| PlatformError::NotFound(format!("job '{job}' of run {run}")))
}

pub fn save_job(tx: &mut Transaction, repo_id: &str, job: &Job) -> Result<(), PlatformError> {
    Ok(tx.put(JOBS, &job_place(repo_id, job.run, &job.name), job)?)
}

pub fn jobs_of(tx: &mut Transaction, repo_id: &str, run: u64) -> Result<Vec<Job>, PlatformError> {
    let prefix = format!("{}/", run_place(repo_id, run));
    let all: Vec<(String, Job)> = tx.list(JOBS, &prefix, None, usize::MAX)?;
    Ok(all.into_iter().map(|(_, job)| job).collect())
}

#[derive(Clone)]
pub struct Start<'a> {
    pub repo: &'a Repo,
    pub change: ObjectId,
    pub tree: ObjectId,
    pub trigger: Trigger,
    pub branch: &'a str,
    pub landed: bool,
    pub purpose: Purpose,
    pub trusted: bool,
    pub needs_approval: bool,
    pub by: &'a str,
    pub now_ns: i64,
}

pub struct Scheduler<'a> {
    pub tx: &'a mut Transaction,
    pub cas: &'a SegmentCas,
    pub auth: &'a AuthEngine,
}

impl Scheduler<'_> {
    pub fn start_matching(
        &mut self,
        start: &Start<'_>,
        definitions: Option<&ObjectId>,
        before: Option<&ObjectId>,
    ) -> Result<Vec<PipelineRun>, PlatformError> {
        let file = match ProjectFile::load(self.cas, definitions) {
            Ok(file) => file,
            Err(PlatformError::Validation(reason)) => {
                let check = Check {
                    name: PROJECT_FILE.to_string(),
                    state: CheckState::Failed,
                    run: 0,
                    reason: Some(reason.clone()),
                    at_ns: start.now_ns,
                };
                record_check(self.tx, &start.repo.id, &start.change, &check)?;
                emit_as(
                    self.tx,
                    &start.repo.id,
                    start.by,
                    "pipeline.invalid",
                    json!({ "change": start.change, "reason": reason }),
                    start.now_ns,
                )?;
                return Ok(Vec::new());
            }
            Err(other) => return Err(other),
        };
        let mut touched: Option<Vec<RepoPath>> = None;
        let mut runs = Vec::new();
        for (name, pipeline) in &file.pipelines {
            if !pipeline.wants(start.trigger, start.branch) {
                continue;
            }
            if !pipeline.paths.is_empty() {
                let touched = match &mut touched {
                    Some(touched) => touched,
                    None => touched.insert(
                        TreeManifestEngine::diff_trees(self.cas, before, Some(&start.tree))?
                            .into_keys()
                            .collect(),
                    ),
                };
                let concerned = touched
                    .iter()
                    .any(|path| pipeline.paths.iter().any(|cone| path.matches_prefix(cone)));
                if !concerned {
                    self.report_check(start, name, CheckState::Skipped, 0)?;
                    continue;
                }
            }
            runs.push(self.start(start, name, pipeline)?);
        }
        Ok(runs)
    }

    fn report_check(
        &mut self,
        start: &Start<'_>,
        pipeline: &str,
        state: CheckState,
        run: u64,
    ) -> Result<(), PlatformError> {
        let check = Check {
            name: pipeline.to_string(),
            state,
            run,
            reason: None,            at_ns: start.now_ns,
        };
        record_check(self.tx, &start.repo.id, &start.change, &check)
    }

    pub fn start(
        &mut self,
        start: &Start<'_>,
        name: &str,
        pipeline: &Pipeline,
    ) -> Result<PipelineRun, PlatformError> {
        let repo_id = &start.repo.id;
        let number = next_number(self.tx, repo_id, "run")?;
        let mut run = PipelineRun {
            number,
            pipeline: name.to_string(),
            change: start.change,
            tree: start.tree,
            trigger: start.trigger,
            branch: start.branch.to_string(),
            landed: start.landed,
            purpose: start.purpose.clone(),
            trusted: start.trusted,
            needs_approval: start.needs_approval,
            state: CheckState::Waiting,
            jobs: pipeline
                .jobs
                .keys()
                .map(|job| (job.clone(), CheckState::Waiting))
                .collect(),
            started_by: start.by.to_string(),
            created_at_ns: start.now_ns,
            finished_at_ns: None,
        };
        for (job, spec) in &pipeline.jobs {
            let mut spec = spec.clone();
            spec.always_run |= start.trigger == Trigger::Deploy;
            let job = Job {
                run: number,
                name: job.clone(),
                pipeline: name.to_string(),
                change: start.change,
                tree: start.tree,
                trusted: start.trusted,
                spec,
                state: CheckState::Waiting,
                reason: None,
                attempt: 0,
                retries_since: 0,
                lease: None,
                queued_as: None,
                result: None,
                reused_from: None,
                log_parts: 0,
                again: false,
            };
            save_job(self.tx, repo_id, &job)?;
        }
        self.report_check(start, name, CheckState::Waiting, number)?;
        emit_as(
            self.tx,
            repo_id,
            start.by,
            "run.started",
            json!({
                "run": number,
                "pipeline": name,
                "change": start.change,
                "needs_approval": start.needs_approval,
            }),
            start.now_ns,
        )?;
        self.advance(start.repo, &mut run, start.now_ns)?;
        Ok(run)
    }

    pub fn advance(
        &mut self,
        repo: &Repo,
        run: &mut PipelineRun,
        now_ns: i64,
    ) -> Result<(), PlatformError> {
        if run.state.is_final() {
            return Ok(());
        }
        let mut jobs = jobs_of(self.tx, &repo.id, run.number)?;
        if !run.needs_approval {
            while self.queue_ready_jobs(repo, &mut jobs, now_ns)? {}
        }
        run.jobs = jobs.iter().map(|job| (job.name.clone(), job.state)).collect();
        let before = run.state;
        let all = |wanted: fn(CheckState) -> bool| run.jobs.values().all(|state| wanted(*state));
        let any = |wanted: CheckState| run.jobs.values().any(|state| *state == wanted);
        run.state = if all(CheckState::is_final) {
            if any(CheckState::Failed) {
                CheckState::Failed
            } else if all(CheckState::is_good) {
                CheckState::Passed
            } else {
                CheckState::Cancelled
            }
        } else if any(CheckState::Running) || any(CheckState::Passed) {
            CheckState::Running
        } else {
            CheckState::Waiting
        };
        if run.state.is_final() {
            run.finished_at_ns = Some(now_ns);
        }
        save_run(self.tx, &repo.id, run)?;
        if run.state != before {
            let check = Check {
                name: run.pipeline.clone(),
                state: run.state,
                run: run.number,
                reason: None,                at_ns: now_ns,
            };
            record_check(self.tx, &repo.id, &run.change, &check)?;
        }
        if run.state.is_final() {
            emit_as(
                self.tx,
                &repo.id,
                &run.started_by,
                "run.finished",
                json!({
                    "run": run.number,
                    "pipeline": run.pipeline,
                    "change": run.change,
                    "state": run.state,
                }),
                now_ns,
            )?;
            self.deployment_run_finished(repo, run, now_ns)?;
            self.branch_run_finished(repo, run)?;
        }
        Ok(())
    }

    fn queue_ready_jobs(
        &mut self,
        repo: &Repo,
        jobs: &mut [Job],
        now_ns: i64,
    ) -> Result<bool, PlatformError> {
        let states: BTreeMap<String, CheckState> =
            jobs.iter().map(|job| (job.name.clone(), job.state)).collect();
        let mut settled = false;
        for job in jobs.iter_mut() {
            if job.state != CheckState::Waiting || job.queued_as.is_some() {
                continue;
            }
            let needs: Vec<CheckState> = job
                .spec
                .needs
                .iter()
                .filter_map(|need| states.get(need).copied())
                .collect();
            if needs.iter().any(|state| state.is_final() && !state.is_good()) {
                job.state = CheckState::Cancelled;
                job.reason = Some("a job it needs did not pass".to_string());
                save_job(self.tx, &repo.id, job)?;
                settled = true;
            } else if needs.iter().all(|state| state.is_good()) {
                let inputs = inputs_of(self.tx, &repo.id, job)?;
                let shape = JobShape {
                    repo_id: &repo.id,
                    pipeline: &job.pipeline,
                    job: &job.name,
                    spec: &job.spec,
                    inputs: &inputs,
                    trusted: job.trusted,
                };
                let stager = TreeStager::new(self.cas);
                let known = match job.again {
                    true => None,
                    false => find_identical(self.tx, &stager, &shape, &job.tree)?,
                };
                if let Some(place) = known {
                    let source = load_job(self.tx, &repo.id, place.run, &place.job)?;
                    job.state = CheckState::Passed;
                    job.result = source.result;
                    job.reused_from = Some(place);
                    settled = true;
                } else {
                    self.enqueue(repo, job, now_ns)?;
                }
                save_job(self.tx, &repo.id, job)?;
            }
        }
        Ok(settled)
    }

    fn enqueue(&mut self, repo: &Repo, job: &mut Job, now_ns: i64) -> Result<(), PlatformError> {
        let entry = QueuedJob {
            repo_id: repo.id.clone(),
            run: job.run,
            job: job.name.clone(),
            trusted: job.trusted,
            cpus: job.spec.cpus,
            memory_mb: job.spec.memory_mb,
            labels: job.spec.labels.clone(),
        };
        let place = entry.place(&repo.org_id, now_ns)?;
        self.tx.put(JOB_QUEUE, &place, &entry)?;
        job.queued_as = Some(place);
        job.state = CheckState::Waiting;
        Ok(())
    }

    pub fn requeue(&mut self, repo: &Repo, job: &mut Job, now_ns: i64) -> Result<(), PlatformError> {
        end_lease(self.tx, self.auth, repo, job)?;
        self.enqueue(repo, job, now_ns)?;
        save_job(self.tx, &repo.id, job)?;
        let mut run = load_run(self.tx, &repo.id, job.run)?;
        self.advance(repo, &mut run, now_ns)
    }

    pub fn settle(
        &mut self,
        repo: &Repo,
        job: &mut Job,
        state: CheckState,
        reason: Option<String>,
        now_ns: i64,
    ) -> Result<PipelineRun, PlatformError> {
        end_lease(self.tx, self.auth, repo, job)?;
        if let Some(place) = job.queued_as.take() {
            self.tx.delete(JOB_QUEUE, &place)?;
        }
        job.state = state;
        job.reason = reason;
        save_job(self.tx, &repo.id, job)?;
        let mut run = load_run(self.tx, &repo.id, job.run)?;
        self.advance(repo, &mut run, now_ns)?;
        Ok(run)
    }

    pub fn finish(
        &mut self,
        repo: &Repo,
        job: &mut Job,
        result: JobResult,
        observed: Option<&Observed>,
        now_ns: i64,
    ) -> Result<PipelineRun, PlatformError> {
        let report = result.report.clone();
        let passed = report.exit_code == 0 && report.failure.is_none();
        self.count(repo, job, &report, passed)?;
        job.result = Some(result);
        if passed {
            if let Some(result) = &job.result {
                record_outputs(self.tx, &repo.id, job, result)?;
            }
            let inputs = inputs_of(self.tx, &repo.id, job)?;
            let shape = JobShape {
                repo_id: &repo.id,
                pipeline: &job.pipeline,
                job: &job.name,
                spec: &job.spec,
                inputs: &inputs,
                trusted: job.trusted,
            };
            let source = JobPlace {
                run: job.run,
                job: job.name.clone(),
            };
            let stager = TreeStager::new(self.cas);
            remember(self.tx, &stager, &shape, &job.tree, source, observed)?;
            return self.settle(repo, job, CheckState::Passed, None, now_ns);
        }
        if job.attempt - job.retries_since <= u32::from(job.spec.retries) {
            self.requeue(repo, job, now_ns)?;
            return load_run(self.tx, &repo.id, job.run);
        }
        let reason = report
            .failure
            .unwrap_or_else(|| format!("it ended with exit code {}", report.exit_code));
        self.settle(repo, job, CheckState::Failed, Some(reason), now_ns)
    }

    fn count(
        &mut self,
        repo: &Repo,
        job: &Job,
        report: &JobReport,
        passed: bool,
    ) -> Result<(), PlatformError> {
        let place = format!("{}/{}/{}", repo.id, job.pipeline, job.name);
        let mut stats: JobStats = self.tx.get(JOB_STATS, &place)?.unwrap_or_default();
        if passed {
            stats.passed += 1;
            stats.flaked += u64::from(job.attempt > 1 && job.result.is_some());
        } else {
            stats.failed += 1;
        }
        stats.typical_ms = match stats.typical_ms {
            0 => report.duration_ms,
            typical => (typical * 7 + report.duration_ms) / 8,
        };
        stats.highest_memory_mb = stats.highest_memory_mb.max(report.highest_memory_mb);
        Ok(self.tx.put(JOB_STATS, &place, &stats)?)
    }

    pub fn cancel(
        &mut self,
        repo: &Repo,
        number: u64,
        reason: &str,
        now_ns: i64,
    ) -> Result<PipelineRun, PlatformError> {
        for mut job in jobs_of(self.tx, &repo.id, number)? {
            if job.state.is_final() {
                continue;
            }
            end_lease(self.tx, self.auth, repo, &mut job)?;
            if let Some(place) = job.queued_as.take() {
                self.tx.delete(JOB_QUEUE, &place)?;
            }
            job.state = CheckState::Cancelled;
            job.reason = Some(reason.to_string());
            save_job(self.tx, &repo.id, &job)?;
        }
        let mut run = load_run(self.tx, &repo.id, number)?;
        self.advance(repo, &mut run, now_ns)?;
        Ok(run)
    }

    pub fn cancel_matching(
        &mut self,
        repo: &Repo,
        lane: &str,
        matching: impl Fn(&PipelineRun) -> bool,
        reason: &str,
        now_ns: i64,
    ) -> Result<(), PlatformError> {
        for run in self.open_runs(&repo.id, lane)? {
            if matching(&run) {
                self.cancel(repo, run.number, reason, now_ns)?;
            }
        }
        Ok(())
    }

    fn open_runs(&mut self, repo_id: &str, lane: &str) -> Result<Vec<PipelineRun>, PlatformError> {
        let open: Vec<(String, ())> =
            self.tx.list(OPEN_RUNS, &format!("{repo_id}/{lane}"), None, usize::MAX)?;
        let mut runs = Vec::new();
        for (place, ()) in open {
            let number = place.rsplit('/').next().unwrap_or_default();
            let run: Option<PipelineRun> = self.tx.get(RUNS, &format!("{repo_id}/{number}"))?;
            runs.extend(run.filter(|run| !run.state.is_final()));
        }
        Ok(runs)
    }

    pub fn set_aside(&mut self, repo: &Repo) -> Result<(), PlatformError> {
        for run in self.open_runs(&repo.id, EVERY_LANE)? {
            for mut job in jobs_of(self.tx, &repo.id, run.number)? {
                if job.state.is_final() {
                    continue;
                }
                end_lease(self.tx, self.auth, repo, &mut job)?;
                if let Some(place) = job.queued_as.take() {
                    self.tx.delete(JOB_QUEUE, &place)?;
                }
                job.state = CheckState::Waiting;
                job.retries_since = job.attempt;
                save_job(self.tx, &repo.id, &job)?;
            }
        }
        Ok(())
    }

    pub fn take_up(&mut self, repo: &Repo, now_ns: i64) -> Result<(), PlatformError> {
        for mut run in self.open_runs(&repo.id, EVERY_LANE)? {
            self.advance(repo, &mut run, now_ns)?;
        }
        take_up_queues(self.tx, &repo.id)?;
        take_up_breakages(self.tx, &repo.id)
    }
}

impl PlatformService {
    pub fn scheduler<'a>(&'a self, tx: &'a mut Transaction) -> Scheduler<'a> {
        Scheduler {
            tx,
            cas: self.cas(),
            auth: self.auth(),
        }
    }

    pub fn append_log(
        &self,
        tx: &mut Transaction,
        repo_id: &str,
        job: &mut Job,
        text: &[u8],
        now_ns: i64,
    ) -> Result<LogPart, PlatformError> {
        let part = LogPart {
            part: job.log_parts,
            blob: self.cas().put_blob_bytes(text)?,
            bytes: text.len(),
        };
        job.log_parts += 1;
        self.keep_blobs(tx, repo_id, &[part.blob], now_ns)?;
        let place = log_place(repo_id, job.run, &job.name, job.attempt);
        tx.put(LOGS, &format!("{place}{:08}", part.part), &part)?;
        Ok(part)
    }
}

pub struct ReviewVersion<'a> {
    pub repo: &'a Repo,
    pub number: u64,
    pub branch: &'a str,
    pub base: Option<&'a ObjectId>,
    pub head: ObjectId,
    pub by: &'a str,
    pub now_ns: i64,
}

impl PlatformService {
    pub fn start_review_runs(
        &self,
        tx: &mut Transaction,
        version: &ReviewVersion<'_>,
    ) -> Result<Vec<PipelineRun>, PlatformError> {
        let repo = version.repo;
        let tree = crate::objects::tree_of(tx, self, &version.head)?;
        let before = match version.base {
            Some(base) => Some(crate::objects::tree_of(tx, self, base)?),
            None => None,
        };
        let trusted = is_vouched(tx, &repo.id, &version.head)?;
        let definitions = if trusted {
            Some(tree)
        } else {
            match tx.ref_target(&repo.id, version.branch)? {
                Some(tip) => Some(crate::objects::tree_of(tx, self, &tip)?),
                None => None,
            }
        };
        let mut scheduler = self.scheduler(tx);
        let purpose = Purpose::Review {
            number: version.number,
        };
        scheduler.cancel_matching(
            repo,
            &lane(Trigger::Review, &purpose, version.branch),
            |run| run.change != version.head,
            "a newer version replaced it",
            version.now_ns,
        )?;
        let start = Start {
            repo,
            change: version.head,
            tree,
            trigger: Trigger::Review,
            branch: version.branch,
            landed: false,
            purpose,
            trusted,
            needs_approval: !trusted && !repo.policy.run_outside_changes,
            by: version.by,
            now_ns: version.now_ns,
        };
        scheduler.start_matching(&start, definitions.as_ref(), before.as_ref())
    }
}

operation! {
    "pipeline.show" Get "/v1/repos/{org}/{repo}/pipelines"
    "Show the pipelines defined in oak.toml at a revision"
    struct ShowPipelines {
        #[serde(default)]
        revision: Option<String>,
    }
    repo ReadRepo => ProjectFile
}

impl Run for ShowPipelines {
    fn run(&self, cx: &mut Cx<'_, Self>) -> Result<ProjectFile, PlatformError> {
        cx.permit.check_readable(&RepoPath::new(PROJECT_FILE)?)?;
        let repo = require_repo(cx.tx, &cx.permit.target().id)?;
        let revision = self.revision.as_ref().unwrap_or(&repo.default_branch);
        let change = resolve(cx.tx, &repo.id, revision)?;
        let tree = cx.service.engine().derive_tree_manifest(&change)?;
        ProjectFile::load(cx.service.cas(), Some(&tree))
    }
}

operation! {
    "run.start" Post "/v1/repos/{org}/{repo}/runs" "Run pipelines on a change"
    struct StartRun {
        #[serde(default)]
        #[schemars(description = "A branch, tag or change; the default branch if left out")]
        revision: Option<String>,
        #[serde(default)]
        #[schemars(description = "Which pipelines; all of them if left out")]
        pipelines: BTreeSet<String>,
        #[serde(default)]
        #[schemars(description = "Vouch for an outside change, so its jobs may use secrets")]
        trust: bool,
    }
    repo RunPipelines => Vec<PipelineRun>
}

impl Run for StartRun {
    fn run(&self, cx: &mut Cx<'_, Self>) -> Result<Vec<PipelineRun>, PlatformError> {
        let repo = require_repo(cx.tx, &cx.permit.target().id)?;
        let revision = self.revision.as_ref().unwrap_or(&repo.default_branch);
        let change = resolve(cx.tx, &repo.id, revision)?;
        require_admitted(cx.tx, &repo.id, &change)?;
        if self.trust {
            if !cx.permit.is_person() || !cx.permit.may(Permissions::LAND) {
                return Err(PlatformError::Blocked(
                    "only a person who may land changes can vouch for one".to_string(),
                ));
            }
            vouch(cx.tx, &repo.id, [change])?;
        }
        let trusted = is_vouched(cx.tx, &repo.id, &change)?;
        let branch = match cx.tx.ref_target(&repo.id, &branch_ref(revision)?) {
            Ok(Some(_)) => branch_ref(revision)?,
            _ => branch_ref(&repo.default_branch)?,
        };
        let tip = cx.tx.ref_target(&repo.id, &branch)?;
        let landed = match tip {
            Some(tip) => cx.service.engine().is_ancestor(&change, &tip)?,
            None => false,
        };
        let tree = cx.service.engine().derive_tree_manifest(&change)?;
        let definitions = match tip {
            Some(tip) if !trusted => cx.service.engine().derive_tree_manifest(&tip)?,
            _ => tree,
        };
        let file = ProjectFile::load(cx.service.cas(), Some(&definitions))?;
        if let Some(missing) = self.pipelines.iter().find(|p| !file.pipelines.contains_key(*p)) {
            return Err(PlatformError::NotFound(format!("pipeline '{missing}'")));
        }
        if file.pipelines.is_empty() {
            return Err(PlatformError::NotFound(format!("a pipeline in {PROJECT_FILE}")));
        }
        let start = Start {
            repo: &repo,
            change,
            tree,
            trigger: Trigger::Manual,
            branch: &branch,
            landed,
            purpose: Purpose::Check,
            trusted,
            needs_approval: false,
            by: cx.permit.actor(),
            now_ns: cx.now_ns,
        };
        file.pipelines
            .iter()
            .filter(|(name, _)| self.pipelines.is_empty() || self.pipelines.contains(*name))
            .map(|(name, pipeline)| cx.service.scheduler(cx.tx).start(&start, name, pipeline))
            .collect()
    }
}

operation! {
    "run.list" Get "/v1/repos/{org}/{repo}/runs" "List pipeline runs"
    struct ListRuns {
        #[serde(default)]
        change: Option<ObjectId>,
        #[serde(default)]
        pipeline: Option<String>,
        #[serde(default)]
        state: Option<CheckState>,
        #[serde(default)]
        after: Option<String>,
        #[serde(default)]
        limit: Option<u32>,
    }
    repo ReadRepo => Page<PipelineRun>
}

impl Run for ListRuns {
    fn run(&self, cx: &mut Cx<'_, Self>) -> Result<Page<PipelineRun>, PlatformError> {
        let prefix = format!("{}/", cx.target().id);
        list_page(
            cx.tx,
            RUNS,
            &prefix,
            self.after.as_deref(),
            self.limit,
            |run: &PipelineRun| {
                self.change.is_none_or(|change| run.change == change)
                    && self.pipeline.as_ref().is_none_or(|name| run.pipeline == *name)
                    && self.state.is_none_or(|state| run.state == state)
            },
        )
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct RunDetail {
    #[serde(flatten)]
    pub run: PipelineRun,
    pub details: Vec<Job>,
}

operation! {
    "run.get" Get "/v1/repos/{org}/{repo}/runs/{number}" "Show a run and its jobs"
    struct GetRun { number: u64 }
    repo ReadRepo => RunDetail
}

impl Run for GetRun {
    fn run(&self, cx: &mut Cx<'_, Self>) -> Result<RunDetail, PlatformError> {
        let repo = cx.target().clone();
        let mut details = jobs_of(cx.tx, &repo.id, self.number)?;
        for job in &mut details {
            if let Some(reason) = why_waiting(cx.tx, &repo.org.id, job)? {
                job.reason = Some(reason);
            }
        }
        Ok(RunDetail {
            run: load_run(cx.tx, &repo.id, self.number)?,
            details,
        })
    }
}

operation! {
    "run.cancel" Post "/v1/repos/{org}/{repo}/runs/{number}/cancel" "Stop a run"
    struct CancelRun { number: u64 }
    repo RunPipelines => PipelineRun
}

impl Run for CancelRun {
    fn run(&self, cx: &mut Cx<'_, Self>) -> Result<PipelineRun, PlatformError> {
        let repo = require_repo(cx.tx, &cx.permit.target().id)?;
        let reason = format!("{} stopped it", cx.actor());
        cx.service.scheduler(cx.tx).cancel(&repo, self.number, &reason, cx.now_ns)
    }
}

operation! {
    "run.retry" Post "/v1/repos/{org}/{repo}/runs/{number}/retry"
    "Run a finished run again on the same change"
    struct RetryRun {
        number: u64,
        #[serde(default)]
        #[schemars(description = "Run every job again, not only the ones that did not pass")]
        all: bool,
    }
    repo RunPipelines => PipelineRun
}

impl Run for RetryRun {
    fn run(&self, cx: &mut Cx<'_, Self>) -> Result<PipelineRun, PlatformError> {
        let repo = require_repo(cx.tx, &cx.permit.target().id)?;
        let mut run = load_run(cx.tx, &repo.id, self.number)?;
        if !run.state.is_final() {
            return Err(PlatformError::Conflict("this run has not finished".to_string()));
        }
        if !matches!(run.purpose, Purpose::Check | Purpose::Review { .. }) {
            return Err(PlatformError::Conflict(
                "something larger is waiting for this run; start that again instead".to_string(),
            ));
        }
        for mut job in jobs_of(cx.tx, &repo.id, run.number)? {
            if self.all || !job.state.is_good() {
                job.state = CheckState::Waiting;
                job.reason = None;
                job.retries_since = job.attempt;
                job.reused_from = None;
                job.again = self.all;
                save_job(cx.tx, &repo.id, &job)?;
            }
        }
        run.state = CheckState::Waiting;
        run.finished_at_ns = None;
        cx.service.scheduler(cx.tx).advance(&repo, &mut run, cx.now_ns)?;
        Ok(run)
    }
}

operation! {
    "run.approve" Post "/v1/repos/{org}/{repo}/runs/{number}/approve"
    "Let a run of an outside change start; it still gets no secrets"
    struct ApproveRun { number: u64 }
    repo RunPipelines => PipelineRun
}

impl Run for ApproveRun {
    fn run(&self, cx: &mut Cx<'_, Self>) -> Result<PipelineRun, PlatformError> {
        let repo = require_repo(cx.tx, &cx.permit.target().id)?;
        let mut run = load_run(cx.tx, &repo.id, self.number)?;
        run.needs_approval = false;
        cx.service.scheduler(cx.tx).advance(&repo, &mut run, cx.now_ns)?;
        Ok(run)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct LogText {
    pub state: CheckState,
    pub attempt: u32,
    pub text: String,
    pub next: u32,
    pub complete: bool,
}

operation! {
    "job.log" Get "/v1/repos/{org}/{repo}/runs/{number}/jobs/{job}/log"
    "Read what a job printed"
    struct ReadJobLog {
        number: u64,
        job: String,
        #[serde(default)]
        #[schemars(description = "The latest attempt if left out")]
        attempt: Option<u32>,
        #[serde(default)]
        #[schemars(description = "Continue from the 'next' value of the previous answer")]
        from: u32,
    }
    repo ReadRepo => LogText
}

impl Run for ReadJobLog {
    fn run(&self, cx: &mut Cx<'_, Self>) -> Result<LogText, PlatformError> {
        let repo_id = cx.target().id.clone();
        let mut job = load_job(cx.tx, &repo_id, self.number, &self.job)?;
        if let Some(place) = job.reused_from.take() {
            job = load_job(cx.tx, &repo_id, place.run, &place.job)?;
        }
        let attempt = self.attempt.unwrap_or(job.attempt);
        let prefix = log_place(&repo_id, job.run, &job.name, attempt);
        let after = self.from.checked_sub(1).map(|part| format!("{prefix}{part:08}"));
        let parts: Vec<(String, LogPart)> = cx.tx.list(LOGS, &prefix, after.as_deref(), 1000)?;
        let mut text = Vec::new();
        let mut next = self.from;
        let mut complete = parts.len() < 1000;
        for (_, part) in parts {
            if !text.is_empty() && text.len() + part.bytes > MOST_LOG_BYTES {
                complete = false;
                break;
            }
            text.extend(cx.service.cas().get_blob_bytes(&part.blob)?);
            next = part.part + 1;
        }
        let over = job.state.is_final() || attempt < job.attempt;
        Ok(LogText {
            state: job.state,
            attempt,
            text: String::from_utf8_lossy(&text).into_owned(),
            next,
            complete: complete && over,
        })
    }
}

operation! {
    "job.stats" Get "/v1/repos/{org}/{repo}/job-stats"
    "See how often jobs fail, how long they take, and which ones are flaky"
    struct ListJobStats {
        #[serde(default)]
        after: Option<String>,
        #[serde(default)]
        limit: Option<u32>,
    }
    repo ReadRepo => BTreeMap<String, JobStats>
}

impl Run for ListJobStats {
    fn run(&self, cx: &mut Cx<'_, Self>) -> Result<BTreeMap<String, JobStats>, PlatformError> {
        let prefix = format!("{}/", cx.target().id);
        let after = self.after.as_ref().map(|key| format!("{prefix}{key}"));
        let size = Page::<JobStats>::size(self.limit);
        let all: Vec<(String, JobStats)> =
            cx.tx.list(JOB_STATS, &prefix, after.as_deref(), size)?;
        Ok(all
            .into_iter()
            .map(|(key, stats)| (key[prefix.len()..].to_string(), stats))
            .collect())
    }
}

pub fn recent_landed_run(
    tx: &mut Transaction,
    repo_id: &str,
    than: &PipelineRun,
) -> Result<Option<PipelineRun>, PlatformError> {
    for number in (1..than.number).rev().take(RUNS_LOOKED_AT) {
        if let Some(run) = tx.get::<PipelineRun>(RUNS, &run_place(repo_id, number))?
            && run.landed
            && run.pipeline == than.pipeline
            && run.change != than.change
            && run.state.is_final()
        {
            return Ok(Some(run));
        }
    }
    Ok(None)
}

pub fn read_log(
    service: &PlatformService,
    tx: &mut Transaction,
    repo_id: &str,
    job: &Job,
) -> Result<String, PlatformError> {
    let job = match &job.reused_from {
        Some(place) => &load_job(tx, repo_id, place.run, &place.job)?,
        None => job,
    };
    let prefix = log_place(repo_id, job.run, &job.name, job.attempt);
    let all: Vec<(String, LogPart)> = tx.list(LOGS, &prefix, None, usize::MAX)?;
    let mut size = 0;
    let first = all
        .iter()
        .rposition(|(_, part)| {
            size += part.bytes;
            size > MOST_LOG_BYTES * 8
        })
        .map_or(0, |index| index + 1);
    let mut text = Vec::new();
    for (_, part) in &all[first..] {
        text.extend(service.cas().get_blob_bytes(&part.blob)?);
    }
    Ok(String::from_utf8_lossy(&text).into_owned())
}

pub fn job_stats(
    tx: &mut Transaction,
    repo_id: &str,
    job: &Job,
) -> Result<Option<JobStats>, PlatformError> {
    Ok(tx.get(JOB_STATS, &format!("{repo_id}/{}/{}", job.pipeline, job.name))?)
}

pub fn repo_of_job(tx: &mut Transaction, repo_id: &str) -> Result<Option<Repo>, PlatformError> {
    Ok(load_repo(tx, repo_id)?.filter(|repo| repo.deleted_at_ns.is_none() && !repo.archived))
}
