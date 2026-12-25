use crate::{PlatformError, PlatformService};
use crate::issues::{check_body, check_title, next_number};
use crate::landing::{LandReport, StackLanding, Via};
use crate::operation::{Cx, Operation, Page, Run, list_page};
use crate::repos::branch_ref;
use crate::reviews::admit_changes;
use oaktree_auth::Permissions;
use oaktree_core::validate_clean_text;
use oaktree_storage::Transaction;
use serde_json::json;
use std::collections::BTreeMap;
use std::ops::ControlFlow;
pub use oaktree_api::experiments::*;

const EXPERIMENTS: &str = "repo.experiments";
const ATTEMPTS: &str = "repo.attempts";
const DEAD_ENDS: &str = "repo.dead_ends";
const MOST_GOALS: usize = 16;
const MOST_AT_ONCE: usize = 100;
const LONGEST_NOTE: usize = 2000;
const DEAD_ENDS_SHOWN: usize = 10;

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

impl Run<PlatformService> for StartExperiment {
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

impl Run<PlatformService> for SubmitAttempts {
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

impl Run<PlatformService> for GetExperiment {
    fn run(&self, cx: &mut Cx<'_, Self>) -> Result<Briefing, PlatformError> {
        let repo_id = cx.target().id.clone();
        let experiment = load(cx.tx, &repo_id, self.number)?;
        briefing(cx.tx, &repo_id, experiment)
    }
}

impl Run<PlatformService> for ListExperiments {
    fn run(&self, cx: &mut Cx<'_, Self>) -> Result<Page<Experiment>, PlatformError> {
        let prefix = format!("{}/", cx.target().id);
        list_page(cx.tx, EXPERIMENTS, &prefix, self.after.as_deref(), self.limit, |_| true)
    }
}

impl Run<PlatformService> for ListAttempts {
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

impl Run<PlatformService> for StopExperiment {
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

impl Run<PlatformService> for LandWinner {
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
