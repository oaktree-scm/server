use crate::issues::{check_body, check_title, next_number};
use crate::landing::{LandReport, StackLanding, Via};
use crate::operation::{Cx, Operation, Page, Run, list_page};
use crate::repos::branch_ref;
use crate::reviews::admit_changes;
use crate::{PlatformError, operation};
use oaktree_auth::Permissions;
use oaktree_core::validate_clean_text;
use oaktree_crypto::ObjectId;
use oaktree_storage::Transaction;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::cmp::Ordering;
use std::collections::BTreeMap;
use std::ops::ControlFlow;

const EXPERIMENTS: &str = "repo.experiments";
const ATTEMPTS: &str = "repo.attempts";
const DEAD_ENDS: &str = "repo.dead_ends";
const MOST_GOALS: usize = 16;
const MOST_LEADERS: usize = 64;
const MOST_AT_ONCE: usize = 100;
const LONGEST_NOTE: usize = 2000;
const DEAD_ENDS_SHOWN: usize = 10;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum Better {
    Higher,
    Lower,
}

impl Better {
    pub fn compare(self, left: f64, right: f64) -> Ordering {
        match self {
            Self::Higher => left.total_cmp(&right),
            Self::Lower => right.total_cmp(&left),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Goal {
    pub name: String,
    pub better: Better,
    #[serde(default)]
    #[schemars(description = "Attempts worse than this don't count")]
    pub limit: Option<f64>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields, default)]
pub struct Budget {
    pub attempts: Option<u64>,
    pub tokens: Option<u64>,
    pub cpu_ms: Option<u64>,
    #[schemars(description = "Stop after this many attempts in a row without progress")]
    pub without_progress: Option<u64>,
    #[schemars(description = "Smallest relative gain that counts as progress, such as 0.01")]
    pub smallest_gain: f64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum Outcome {
    Running,
    Stopped { reason: String },
    Won { attempt: u64, changes: Vec<ObjectId> },
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct Leader {
    pub attempt: u64,
    pub by: String,
    pub idea: String,
    pub measured: BTreeMap<String, f64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct Experiment {
    pub number: u64,
    pub title: String,
    pub description: String,
    pub branch: String,
    pub goals: Vec<Goal>,
    pub budget: Budget,
    #[serde(flatten)]
    pub outcome: Outcome,
    pub attempts: u64,
    pub tokens: u64,
    pub cpu_ms: u64,
    pub since_progress: u64,
    pub best: BTreeMap<String, f64>,
    #[schemars(description = "Attempts that no other attempt beats on every goal")]
    pub leaders: Vec<Leader>,
    pub created_by: String,
    pub sponsor: String,
    pub created_at_ns: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Try {
    #[schemars(description = "What was tried and why it might help")]
    pub idea: String,
    #[serde(default)]
    #[schemars(description = "Uploaded change ids, oldest first; leave out if it went nowhere")]
    pub changes: Vec<ObjectId>,
    #[serde(default)]
    pub measured: BTreeMap<String, f64>,
    #[serde(default)]
    #[schemars(description = "Why it failed, in a few words others can recognize")]
    pub failure: Option<String>,
    #[serde(default)]
    pub tokens: u64,
    #[serde(default)]
    pub cpu_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct Attempt {
    pub number: u64,
    #[serde(flatten)]
    pub tried: Try,
    pub by: String,
    pub counts: bool,
    pub at_ns: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct DeadEnd {
    pub failure: String,
    pub times: u64,
    pub example: String,
}

fn place(repo_id: &str, number: u64) -> String {
    format!("{repo_id}/{number:012}")
}

fn load(tx: &mut Transaction, repo_id: &str, number: u64) -> Result<Experiment, PlatformError> {
    tx.get(EXPERIMENTS, &place(repo_id, number))?
        .ok_or_else(|| PlatformError::NotFound(format!("experiment {number}")))
}

fn save(tx: &mut Transaction, repo_id: &str, one: &Experiment) -> Result<(), PlatformError> {
    Ok(tx.put(EXPERIMENTS, &place(repo_id, one.number), one)?)
}

fn beats(goals: &[Goal], left: &BTreeMap<String, f64>, right: &BTreeMap<String, f64>) -> bool {
    let mut ahead = false;
    for goal in goals {
        let (Some(l), Some(r)) = (left.get(&goal.name), right.get(&goal.name)) else {
            return false;
        };
        match goal.better.compare(*l, *r) {
            Ordering::Less => return false,
            Ordering::Greater => ahead = true,
            Ordering::Equal => {}
        }
    }
    ahead
}

impl Experiment {
    fn counts(&self, tried: &Try) -> bool {
        tried.failure.is_none()
            && !tried.changes.is_empty()
            && self.goals.iter().all(|goal| {
                tried.measured.get(&goal.name).is_some_and(|value| {
                    goal.limit
                        .is_none_or(|limit| goal.better.compare(*value, limit) != Ordering::Less)
                })
            })
    }

    fn progress(&mut self, measured: &BTreeMap<String, f64>) -> bool {
        let mut progress = false;
        for goal in &self.goals {
            let Some(value) = measured.get(&goal.name) else {
                continue;
            };
            let better = match self.best.get(&goal.name) {
                None => true,
                Some(best) => {
                    let gain = (value - best).abs() / best.abs().max(f64::MIN_POSITIVE);
                    goal.better.compare(*value, *best) == Ordering::Greater
                        && gain >= self.budget.smallest_gain
                }
            };
            if better {
                self.best.insert(goal.name.clone(), *value);
                progress = true;
            }
        }
        progress
    }

    fn rank(&mut self, leader: Leader) {
        if self.leaders.iter().any(|held| beats(&self.goals, &held.measured, &leader.measured)) {
            return;
        }
        let goals = &self.goals;
        self.leaders.retain(|held| !beats(goals, &leader.measured, &held.measured));
        self.leaders.push(leader);
        self.leaders.sort_by(|a, b| {
            goals
                .iter()
                .map(|goal| {
                    let value = |one: &Leader| one.measured.get(&goal.name).copied();
                    match (value(a), value(b)) {
                        (Some(a), Some(b)) => goal.better.compare(b, a),
                        _ => Ordering::Equal,
                    }
                })
                .find(|order| order.is_ne())
                .unwrap_or_else(|| a.attempt.cmp(&b.attempt))
        });
        self.leaders.truncate(MOST_LEADERS);
    }

    fn take(&mut self, tried: &Try, number: u64, by: &str) -> bool {
        self.attempts += 1;
        self.tokens = self.tokens.saturating_add(tried.tokens);
        self.cpu_ms = self.cpu_ms.saturating_add(tried.cpu_ms);
        let counts = self.counts(tried);
        if counts && self.progress(&tried.measured) {
            self.since_progress = 0;
        } else {
            self.since_progress += 1;
        }
        if counts {
            self.rank(Leader {
                attempt: number,
                by: by.to_string(),
                idea: tried.idea.clone(),
                measured: tried.measured.clone(),
            });
        }
        let spent = |limit: Option<u64>, used: u64| limit.is_some_and(|limit| used >= limit);
        let reason = if spent(self.budget.attempts, self.attempts) {
            Some("all attempts were used")
        } else if spent(self.budget.tokens, self.tokens) {
            Some("the token budget was used up")
        } else if spent(self.budget.cpu_ms, self.cpu_ms) {
            Some("the processor budget was used up")
        } else if spent(self.budget.without_progress, self.since_progress) {
            Some("the last attempts made no progress")
        } else {
            None
        };
        if let Some(reason) = reason {
            self.outcome = Outcome::Stopped {
                reason: reason.to_string(),
            };
        }
        counts
    }
}

operation! {
    "experiment.start" Post "/v1/repos/{org}/{repo}/experiments"
    "Let many agents try different ideas against the same goals"
    struct StartExperiment {
        title: String,
        #[serde(default)]
        description: String,
        branch: String,
        #[schemars(description = "What to measure, most important first")]
        goals: Vec<Goal>,
        #[serde(default)]
        budget: Budget,
    }
    repo RunExperiments => Experiment
}

impl Run for StartExperiment {
    fn run(&self, cx: &mut Cx<'_, Self>) -> Result<Experiment, PlatformError> {
        check_title(&self.title)?;
        check_body(&self.description)?;
        if self.goals.is_empty() || self.goals.len() > MOST_GOALS {
            return Err(PlatformError::Validation(format!("set 1 to {MOST_GOALS} goals")));
        }
        for (index, goal) in self.goals.iter().enumerate() {
            let repeated = self.goals[..index].iter().any(|held| held.name == goal.name);
            if goal.name.is_empty() || repeated || goal.limit.is_some_and(|limit| !limit.is_finite()) {
                return Err(PlatformError::Validation(format!(
                    "goal '{}' needs a name of its own and a sensible limit",
                    goal.name
                )));
            }
        }
        if !self.budget.smallest_gain.is_finite() || self.budget.smallest_gain < 0.0 {
            return Err(PlatformError::Validation("the smallest gain can't be negative".to_string()));
        }
        let repo_id = cx.target().id.clone();
        let experiment = Experiment {
            number: next_number(cx.tx, &repo_id, "experiment")?,
            title: self.title.clone(),
            description: self.description.clone(),
            branch: branch_ref(&self.branch)?,
            goals: self.goals.clone(),
            budget: self.budget.clone(),
            outcome: Outcome::Running,
            attempts: 0,
            tokens: 0,
            cpu_ms: 0,
            since_progress: 0,
            best: BTreeMap::new(),
            leaders: Vec::new(),
            created_by: cx.actor().to_string(),
            sponsor: cx.permit.sponsor(),
            created_at_ns: cx.now_ns,
        };
        save(cx.tx, &repo_id, &experiment)?;
        cx.emit("experiment.started", json!({ "experiment": experiment.number }))?;
        Ok(experiment)
    }
}

operation! {
    "experiment.submit" Post "/v1/repos/{org}/{repo}/experiments/{number}/attempts"
    "Report what you tried and what you measured, including dead ends"
    struct SubmitAttempts {
        number: u64,
        attempts: Vec<Try>,
    }
    repo RunExperiments => Briefing
}

impl Run for SubmitAttempts {
    fn run(&self, cx: &mut Cx<'_, Self>) -> Result<Briefing, PlatformError> {
        if self.attempts.is_empty() || self.attempts.len() > MOST_AT_ONCE {
            return Err(PlatformError::Validation(format!("send 1 to {MOST_AT_ONCE} attempts")));
        }
        let repo_id = cx.target().id.clone();
        let mut experiment = load(cx.tx, &repo_id, self.number)?;
        let by = cx.actor().to_string();
        for tried in &self.attempts {
            if let Outcome::Stopped { reason } = &experiment.outcome {
                return Err(PlatformError::Conflict(format!("this experiment is over: {reason}")));
            }
            if experiment.outcome != Outcome::Running {
                return Err(PlatformError::Conflict("this experiment is over".to_string()));
            }
            validate_clean_text(&tried.idea, LONGEST_NOTE)?;
            if tried.measured.values().any(|value| !value.is_finite()) {
                return Err(PlatformError::Validation("a measurement is not a number".to_string()));
            }
            if !tried.changes.is_empty() {
                admit_changes(cx, &tried.changes)?;
            }
            let number = experiment.attempts + 1;
            let counts = experiment.take(tried, number, &by);
            if let Some(failure) = &tried.failure {
                note_dead_end(cx.tx, &repo_id, self.number, failure, &tried.idea)?;
            }
            let attempt = Attempt {
                number,
                tried: tried.clone(),
                by: by.clone(),
                counts,
                at_ns: cx.now_ns,
            };
            let held = format!("{}/{number:012}", place(&repo_id, self.number));
            cx.tx.put(ATTEMPTS, &held, &attempt)?;
            if experiment.outcome != Outcome::Running {
                break;
            }
        }
        save(cx.tx, &repo_id, &experiment)?;
        if let Outcome::Stopped { reason } = &experiment.outcome {
            cx.emit(
                "experiment.stopped",
                json!({ "experiment": self.number, "reason": reason }),
            )?;
        }
        briefing(cx.tx, &repo_id, experiment)
    }
}

fn note_dead_end(
    tx: &mut Transaction,
    repo_id: &str,
    number: u64,
    failure: &str,
    idea: &str,
) -> Result<(), PlatformError> {
    validate_clean_text(failure, LONGEST_NOTE)?;
    let same = failure.trim().to_lowercase();
    let digest = oaktree_crypto::hash_domain(oaktree_crypto::HashDomain::Experiment, same.as_bytes());
    let key = format!("{}/{}", place(repo_id, number), digest.to_hex());
    let mut held = tx.get::<DeadEnd>(DEAD_ENDS, &key)?.unwrap_or_else(|| DeadEnd {
        failure: failure.trim().to_string(),
        times: 0,
        example: idea.to_string(),
    });
    held.times += 1;
    Ok(tx.put(DEAD_ENDS, &key, &held)?)
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct Briefing {
    pub experiment: Experiment,
    #[schemars(description = "What failed most often; don't try these again")]
    pub dead_ends: Vec<DeadEnd>,
}

fn briefing(
    tx: &mut Transaction,
    repo_id: &str,
    experiment: Experiment,
) -> Result<Briefing, PlatformError> {
    let prefix = format!("{}/", place(repo_id, experiment.number));
    let mut dead_ends: Vec<DeadEnd> = Vec::new();
    tx.each(DEAD_ENDS, &prefix, None, usize::MAX, |_, one: DeadEnd, _| {
        let rank = dead_ends.partition_point(|held| held.times >= one.times);
        dead_ends.insert(rank, one);
        dead_ends.truncate(DEAD_ENDS_SHOWN);
        ControlFlow::Continue(())
    })?;
    Ok(Briefing {
        experiment,
        dead_ends,
    })
}

operation! {
    "experiment.get" Get "/v1/repos/{org}/{repo}/experiments/{number}"
    "Show the best attempts so far and the dead ends to avoid"
    struct GetExperiment { number: u64 }
    repo ReadRepo => Briefing
}

impl Run for GetExperiment {
    fn run(&self, cx: &mut Cx<'_, Self>) -> Result<Briefing, PlatformError> {
        let repo_id = cx.target().id.clone();
        let experiment = load(cx.tx, &repo_id, self.number)?;
        briefing(cx.tx, &repo_id, experiment)
    }
}

operation! {
    "experiment.list" Get "/v1/repos/{org}/{repo}/experiments" "List experiments"
    struct ListExperiments {
        #[serde(default)]
        after: Option<String>,
        #[serde(default)]
        limit: Option<u32>,
    }
    repo ReadRepo => Page<Experiment>
}

impl Run for ListExperiments {
    fn run(&self, cx: &mut Cx<'_, Self>) -> Result<Page<Experiment>, PlatformError> {
        let prefix = format!("{}/", cx.target().id);
        list_page(cx.tx, EXPERIMENTS, &prefix, self.after.as_deref(), self.limit, |_| true)
    }
}

operation! {
    "experiment.attempts" Get "/v1/repos/{org}/{repo}/experiments/{number}/attempts"
    "List everything that was tried"
    struct ListAttempts {
        number: u64,
        #[serde(default)]
        after: Option<String>,
        #[serde(default)]
        limit: Option<u32>,
    }
    repo ReadRepo => Page<Attempt>
}

impl Run for ListAttempts {
    fn run(&self, cx: &mut Cx<'_, Self>) -> Result<Page<Attempt>, PlatformError> {
        let prefix = format!("{}/", place(&cx.target().id, self.number));
        list_page(cx.tx, ATTEMPTS, &prefix, self.after.as_deref(), self.limit, |_| true)
    }
}

fn check_owner<O>(cx: &Cx<'_, O>, experiment: &Experiment) -> Result<(), PlatformError>
where
    O: Operation,
{
    if experiment.sponsor == cx.permit.sponsor() || cx.permit.may(Permissions::ADMIN_REPO) {
        return Ok(());
    }
    let by = &experiment.created_by;
    Err(PlatformError::Blocked(format!("'{by}' runs this experiment")))
}

operation! {
    "experiment.stop" Post "/v1/repos/{org}/{repo}/experiments/{number}/stop"
    "End an experiment"
    struct StopExperiment { number: u64 }
    repo RunExperiments => Experiment
}

impl Run for StopExperiment {
    fn run(&self, cx: &mut Cx<'_, Self>) -> Result<Experiment, PlatformError> {
        let repo_id = cx.target().id.clone();
        let mut experiment = load(cx.tx, &repo_id, self.number)?;
        check_owner(cx, &experiment)?;
        if experiment.outcome != Outcome::Running {
            return Err(PlatformError::Conflict("this experiment is already over".to_string()));
        }
        experiment.outcome = Outcome::Stopped {
            reason: format!("{} stopped it", cx.actor()),
        };
        save(cx.tx, &repo_id, &experiment)?;
        Ok(experiment)
    }
}

operation! {
    "experiment.land" Post "/v1/repos/{org}/{repo}/experiments/{number}/land"
    "Land the winner, with the same checks as any other change"
    struct LandWinner {
        number: u64,
        #[serde(default)]
        #[schemars(description = "Which attempt; the leading one if left out")]
        attempt: Option<u64>,
    }
    repo Land => LandReport, ByItself
}

impl Run for LandWinner {
    fn run(&self, cx: &mut Cx<'_, Self>) -> Result<LandReport, PlatformError> {
        let repo_id = cx.target().id.clone();
        let experiment = load(cx.tx, &repo_id, self.number)?;
        check_owner(cx, &experiment)?;
        let winner = self
            .attempt
            .or_else(|| experiment.leaders.first().map(|leader| leader.attempt))
            .ok_or_else(|| PlatformError::Conflict("no attempt met the goals".to_string()))?;
        let held = format!("{}/{winner:012}", place(&repo_id, self.number));
        let attempt: Attempt = cx
            .tx
            .get(ATTEMPTS, &held)?
            .ok_or_else(|| PlatformError::NotFound(format!("attempt {winner}")))?;
        if !attempt.counts {
            return Err(PlatformError::Conflict(format!("attempt {winner} did not meet the goals")));
        }
        let landing = StackLanding {
            org: self.org.clone(),
            repo: self.repo.clone(),
            target_ref: experiment.branch.clone(),
            stack: cx.service.load_stack(cx.tx, &repo_id, &attempt.tried.changes)?,
            submitted_by: attempt.by,
            via: Via::Request,
            review: None,
            dry_run: cx.dry_run,
        };
        let report = cx.service.land(cx.caller, &landing, cx.now_ns)?;
        let changes = match &report {
            LandReport::Landed { receipt } => &receipt.landed_stack,
            LandReport::AlreadyLanded { changes } => changes,
            _ => return Ok(report),
        };
        cx.service.catalog().transact(|tx| -> Result<(), PlatformError> {
            let mut experiment = load(tx, &repo_id, self.number)?;
            experiment.outcome = Outcome::Won {
                attempt: winner,
                changes: changes.iter().map(|ids| ids.landed_id).collect(),
            };
            save(tx, &repo_id, &experiment)
        })?;
        Ok(report)
    }
}
