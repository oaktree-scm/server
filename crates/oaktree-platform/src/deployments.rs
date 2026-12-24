use crate::checks::{CheckState, require_passed};
use crate::directory::validate_slug;
use crate::issues::next_number;
use crate::objects::{is_vouched, require_admitted};
use crate::operation::{Cx, Page, Run, emit_as, list_page};
use crate::pipeline_spec::{PROJECT_FILE, ProjectFile, Trigger, check_patterns, matches_any};
use crate::pipelines::{PipelineRun, Purpose, Scheduler, Start};
use crate::refs::{all_refs, resolve};
use crate::repos::{Repo, load_repo, require_repo};
use crate::{PlatformError, PlatformService, operation};
use oaktree_auth::Ttl;
use oaktree_core::validate_clean_text;
use oaktree_crypto::ObjectId;
use oaktree_storage::Transaction;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::VecDeque;

const ENVIRONMENTS: &str = "repo.environments";
const DEPLOYMENTS: &str = "repo.deployments";
const SLOTS: &str = "repo.deployment_slots";
const EXPIRY: &str = "sys.deployment_expiry";
const LONGEST_PREVIEW: Ttl = Ttl::days(90);
const LONGEST_REASON: usize = 4096;
const BATCH: usize = 100;
const MOST_REMEMBERED: usize = 50;

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Goals {
    #[schemars(description = "Share of failed requests, from 0 to 1")]
    pub max_error_rate: f64,
    pub max_p99_ms: f64,
    #[schemars(description = "How many requests to see before judging")]
    pub min_samples: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Rules {
    #[serde(default)]
    #[schemars(description = "Pipeline in oak.toml that deploys; without one, something outside \
                             listens for 'deployment.wave' events and reports back")]
    pub pipeline: Option<String>,
    #[serde(default)]
    #[schemars(description = "Only changes that landed on these branches")]
    pub branches: Vec<String>,
    #[serde(default)]
    #[schemars(description = "Pipelines that must have passed on the change")]
    pub checks: Vec<String>,
    #[serde(default)]
    #[schemars(description = "People other than the one who starts it that must agree")]
    pub approvals_needed: usize,
    #[serde(default = "everything_at_once")]
    #[schemars(description = "Percentages to go through, such as 1,10,50,100")]
    pub waves: Vec<u8>,
    #[serde(default)]
    #[schemars(description = "Roll back when reported numbers are worse than these")]
    pub goals: Option<Goals>,
    #[serde(default)]
    #[schemars(description = "Remove deployments after this long; makes this a preview \
                             environment, where several can run side by side")]
    pub lifetime_seconds: Option<Ttl>,
    #[serde(default)]
    pub allow_agents: bool,
}

fn everything_at_once() -> Vec<u8> {
    vec![100]
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct Environment {
    pub name: String,
    #[serde(flatten)]
    pub rules: Rules,
}

impl Rules {
    fn check(&self) -> Result<(), PlatformError> {
        let refuse = |reason: &str| Err(PlatformError::Validation(reason.to_string()));
        check_patterns(&self.branches)?;
        if !self.waves.is_sorted_by(|a, b| a < b) || self.waves.last() != Some(&100) {
            return refuse("waves must go up and end at 100");
        }
        if self.waves.first() == Some(&0) {
            return refuse("a wave must reach at least 1 percent");
        }
        if let Some(goals) = &self.goals {
            let sensible = (0.0..=1.0).contains(&goals.max_error_rate)
                && goals.max_p99_ms.is_finite()
                && goals.max_p99_ms > 0.0
                && goals.min_samples > 0;
            if !sensible {
                return refuse(
                    "goals need an error rate from 0 to 1, a time above 0 and at least 1 sample",
                );
            }
        }
        if self.lifetime_seconds.is_some_and(|ttl| ttl > LONGEST_PREVIEW) {
            return refuse("a preview can stay for at most 90 days");
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum Progress {
    WaitingForApproval,
    Rolling,
    #[schemars(description = "The wave is out; waiting for enough numbers to judge it")]
    Watching,
    Live,
    Failed {
        reason: String,
    },
    RolledBack {
        reason: String,
        by: u64,
    },
    Superseded {
        by: u64,
    },
    Removing,
    Removed,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct Observations {
    pub samples: u64,
    pub error_rate: f64,
    pub p99_ms: f64,
}

impl Observations {
    fn add(&mut self, other: &Self) {
        let total = self.samples.saturating_add(other.samples);
        let share = other.samples as f64 / total as f64;
        self.error_rate += (other.error_rate - self.error_rate) * share;
        self.p99_ms += (other.p99_ms - self.p99_ms) * share;
        self.samples = total;
    }

    fn judge(&self, goals: &Goals) -> Option<Result<(), String>> {
        if self.samples < goals.min_samples {
            return None;
        }
        Some(if self.error_rate > goals.max_error_rate {
            Err(format!(
                "{:.2}% of requests failed; the limit is {:.2}%",
                self.error_rate * 100.0,
                goals.max_error_rate * 100.0
            ))
        } else if self.p99_ms > goals.max_p99_ms {
            Err(format!(
                "slow requests took {:.0} ms; the limit is {:.0} ms",
                self.p99_ms, goals.max_p99_ms
            ))
        } else {
            Ok(())
        })
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct Agreement {
    pub by: String,
    pub sponsor: String,
    pub at_ns: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct Deployment {
    pub number: u64,
    pub environment: String,
    pub slot: String,
    pub change: ObjectId,
    pub tree: ObjectId,
    pub branch: String,
    #[serde(flatten)]
    pub progress: Progress,
    pub percent: u8,
    #[schemars(description = "The run that carries out the current wave")]
    pub run: Option<u64>,
    #[schemars(description = "The deployment this one rolls back to")]
    pub restores: Option<u64>,
    pub started_by: String,
    pub sponsor: String,
    pub agreed: Vec<Agreement>,
    pub observed: Observations,
    pub went_live_at_ns: Option<i64>,
    pub expires_at_ns: Option<i64>,
    pub created_at_ns: i64,
    pub updated_at_ns: i64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct Slot {
    rolling: Option<u64>,
    live: Option<u64>,
    before: VecDeque<u64>,
}

fn environment_place(repo_id: &str, name: &str) -> String {
    format!("{repo_id}/{name}")
}

fn deployment_place(repo_id: &str, number: u64) -> String {
    format!("{repo_id}/{number:012}")
}

fn slot_place(repo_id: &str, deployment: &Deployment) -> String {
    format!("{repo_id}/{}/{}", deployment.environment, deployment.slot)
}

fn expiry_place(repo_id: &str, deployment: &Deployment) -> Option<String> {
    let at = deployment.expires_at_ns?;
    Some(format!("{at:020}/{}", deployment_place(repo_id, deployment.number)))
}

fn load_environment(
    tx: &mut Transaction,
    repo_id: &str,
    name: &str,
) -> Result<Environment, PlatformError> {
    tx.get(ENVIRONMENTS, &environment_place(repo_id, name))?
        .ok_or_else(|| PlatformError::NotFound(format!("environment '{name}'")))
}

fn load_deployment(
    tx: &mut Transaction,
    repo_id: &str,
    number: u64,
) -> Result<Deployment, PlatformError> {
    tx.get(DEPLOYMENTS, &deployment_place(repo_id, number))?
        .ok_or_else(|| PlatformError::NotFound(format!("deployment {number}")))
}

impl Scheduler<'_> {
    fn save_deployment(
        &mut self,
        repo: &Repo,
        deployment: &mut Deployment,
        now_ns: i64,
    ) -> Result<(), PlatformError> {
        deployment.updated_at_ns = now_ns;
        let place = deployment_place(&repo.id, deployment.number);
        self.tx.put(DEPLOYMENTS, &place, deployment)?;
        emit_as(
            self.tx,
            &repo.id,
            &deployment.started_by,
            "deployment.changed",
            json!({
                "deployment": deployment.number,
                "environment": deployment.environment,
                "slot": deployment.slot,
                "change": deployment.change,
                "progress": deployment.progress,
                "percent": deployment.percent,
            }),
            now_ns,
        )
    }

    fn slot(&mut self, repo: &Repo, deployment: &Deployment) -> Result<Slot, PlatformError> {
        let place = slot_place(&repo.id, deployment);
        Ok(self.tx.get(SLOTS, &place)?.unwrap_or_default())
    }

    fn save_slot(
        &mut self,
        repo: &Repo,
        deployment: &Deployment,
        slot: &Slot,
    ) -> Result<(), PlatformError> {
        Ok(self.tx.put(SLOTS, &slot_place(&repo.id, deployment), slot)?)
    }

    fn roll(
        &mut self,
        repo: &Repo,
        rules: &Rules,
        deployment: &mut Deployment,
        percent: u8,
        now_ns: i64,
    ) -> Result<(), PlatformError> {
        let remove = percent == 0;
        deployment.progress = if remove { Progress::Removing } else { Progress::Rolling };
        deployment.percent = percent;
        deployment.observed = Observations::default();
        deployment.run = None;
        self.save_deployment(repo, deployment, now_ns)?;
        let Some(pipeline) = &rules.pipeline else {
            return emit_as(
                self.tx,
                &repo.id,
                &deployment.started_by,
                "deployment.wave",
                json!({
                    "deployment": deployment.number,
                    "environment": deployment.environment,
                    "slot": deployment.slot,
                    "change": deployment.change,
                    "percent": percent,
                    "remove": remove,
                }),
                now_ns,
            );
        };
        let file = ProjectFile::load(self.cas, Some(&deployment.tree))?;
        let steps = file.pipelines.get(pipeline).ok_or_else(|| {
            PlatformError::NotFound(format!("pipeline '{pipeline}' in the {PROJECT_FILE} of this change"))
        })?;
        let branch = deployment.branch.clone();
        let by = deployment.started_by.clone();
        let start = Start {
            repo,
            change: deployment.change,
            tree: deployment.tree,
            trigger: Trigger::Deploy,
            branch: &branch,
            landed: !branch.is_empty(),
            purpose: Purpose::Deployment {
                number: deployment.number,
                environment: deployment.environment.clone(),
                percent,
                remove,
            },
            trusted: true,
            needs_approval: false,
            by: &by,
            now_ns,
        };
        let run = self.start(&start, pipeline, steps)?;
        *deployment = load_deployment(self.tx, &repo.id, deployment.number)?;
        if deployment.run.is_none() && !run.state.is_final() {
            deployment.run = Some(run.number);
            let place = deployment_place(&repo.id, deployment.number);
            self.tx.put(DEPLOYMENTS, &place, deployment)?;
        }
        Ok(())
    }

    pub fn deployment_run_finished(
        &mut self,
        repo: &Repo,
        run: &PipelineRun,
        now_ns: i64,
    ) -> Result<(), PlatformError> {
        let Purpose::Deployment { number, percent, remove, .. } = run.purpose else {
            return Ok(());
        };
        let mut deployment = load_deployment(self.tx, &repo.id, number)?;
        let expected = if remove { Progress::Removing } else { Progress::Rolling };
        if deployment.progress != expected || deployment.percent != percent {
            return Ok(());
        }
        let outcome = match run.state {
            CheckState::Passed => Ok(()),
            CheckState::Cancelled => Err(format!("run {} was stopped", run.number)),
            _ => Err(format!("run {} failed", run.number)),
        };
        self.wave_ended(repo, &mut deployment, outcome, now_ns)
    }

    fn wave_ended(
        &mut self,
        repo: &Repo,
        deployment: &mut Deployment,
        outcome: Result<(), String>,
        now_ns: i64,
    ) -> Result<(), PlatformError> {
        if deployment.progress == Progress::Removing {
            return self.removed(repo, deployment, outcome, now_ns);
        }
        let environment = load_environment(self.tx, &repo.id, &deployment.environment)?;
        match outcome {
            Err(reason) => self.give_up(repo, deployment, reason, now_ns),
            Ok(()) if deployment.percent < 100 && environment.rules.goals.is_some() => {
                deployment.progress = Progress::Watching;
                self.save_deployment(repo, deployment, now_ns)
            }
            Ok(()) => self.next_wave(repo, &environment.rules, deployment, now_ns),
        }
    }

    fn next_wave(
        &mut self,
        repo: &Repo,
        rules: &Rules,
        deployment: &mut Deployment,
        now_ns: i64,
    ) -> Result<(), PlatformError> {
        let next = rules.waves.iter().copied().find(|wave| *wave > deployment.percent);
        if let Some(percent) = next.filter(|_| deployment.restores.is_none()) {
            return self.roll(repo, rules, deployment, percent, now_ns);
        }
        let mut slot = self.slot(repo, deployment)?;
        if let Some(earlier) = slot.live.replace(deployment.number)
            && earlier != deployment.number
        {
            let mut earlier = load_deployment(self.tx, &repo.id, earlier)?;
            if earlier.progress == Progress::Live {
                slot.before.push_back(earlier.number);
                if slot.before.len() > MOST_REMEMBERED {
                    slot.before.pop_front();
                }
                earlier.progress = Progress::Superseded {
                    by: deployment.number,
                };
                self.forget_expiry(repo, &mut earlier)?;
                self.save_deployment(repo, &mut earlier, now_ns)?;
            }
        }
        slot.rolling = None;
        self.save_slot(repo, deployment, &slot)?;
        deployment.progress = Progress::Live;
        deployment.observed = Observations::default();
        deployment.went_live_at_ns = Some(now_ns);
        if let Some(lifetime) = rules.lifetime_seconds {
            deployment.expires_at_ns = Some(lifetime.after(now_ns));
            if let Some(place) = expiry_place(&repo.id, deployment) {
                self.tx.put(EXPIRY, &place, &())?;
            }
        }
        self.save_deployment(repo, deployment, now_ns)
    }

    fn forget_expiry(
        &mut self,
        repo: &Repo,
        deployment: &mut Deployment,
    ) -> Result<(), PlatformError> {
        if let Some(place) = expiry_place(&repo.id, deployment) {
            self.tx.delete(EXPIRY, &place)?;
        }
        deployment.expires_at_ns = None;
        Ok(())
    }

    fn give_up(
        &mut self,
        repo: &Repo,
        deployment: &mut Deployment,
        reason: String,
        now_ns: i64,
    ) -> Result<(), PlatformError> {
        let mut slot = self.slot(repo, deployment)?;
        slot.rolling = None;
        let was_live = deployment.progress == Progress::Live;
        let reached_anyone = deployment.percent > 0;
        if was_live {
            slot.live = None;
        }
        self.save_slot(repo, deployment, &slot)?;
        let target = match slot.live {
            Some(number) => Some(load_deployment(self.tx, &repo.id, number)?),
            None if was_live => self.last_good(repo, &slot, &deployment.change)?,
            None => None,
        };
        let restore = target.filter(|_| reached_anyone && deployment.restores.is_none());
        deployment.progress = Progress::Failed {
            reason: reason.clone(),
        };
        self.forget_expiry(repo, deployment)?;
        self.save_deployment(repo, deployment, now_ns)?;
        if let Some(target) = restore {
            let by = "oaktree";
            let restoring = self.restore(repo, &target, by, by, now_ns)?;
            deployment.progress = Progress::RolledBack {
                reason,
                by: restoring.number,
            };
            self.save_deployment(repo, deployment, now_ns)?;
        }
        Ok(())
    }

    fn last_good(
        &mut self,
        repo: &Repo,
        slot: &Slot,
        bad: &ObjectId,
    ) -> Result<Option<Deployment>, PlatformError> {
        for number in slot.before.iter().rev() {
            let earlier = load_deployment(self.tx, &repo.id, *number)?;
            if earlier.change != *bad && matches!(earlier.progress, Progress::Superseded { .. }) {
                return Ok(Some(earlier));
            }
        }
        Ok(None)
    }

    fn restore(
        &mut self,
        repo: &Repo,
        target: &Deployment,
        by: &str,
        sponsor: &str,
        now_ns: i64,
    ) -> Result<Deployment, PlatformError> {
        let environment = load_environment(self.tx, &repo.id, &target.environment)?;
        let mut deployment = Deployment {
            number: next_number(self.tx, &repo.id, "deployment")?,
            restores: Some(target.number),
            started_by: by.to_string(),
            sponsor: sponsor.to_string(),
            agreed: Vec::new(),
            went_live_at_ns: None,
            expires_at_ns: None,
            created_at_ns: now_ns,
            ..target.clone()
        };
        self.occupy(repo, &deployment)?;
        self.roll(repo, &environment.rules, &mut deployment, 100, now_ns)?;
        Ok(deployment)
    }

    fn occupy(&mut self, repo: &Repo, deployment: &Deployment) -> Result<(), PlatformError> {
        let mut slot = self.slot(repo, deployment)?;
        if let Some(busy) = slot.rolling {
            return Err(PlatformError::Conflict(format!(
                "deployment {busy} to '{}' has not finished",
                deployment.environment
            )));
        }
        slot.rolling = Some(deployment.number);
        self.save_slot(repo, deployment, &slot)
    }

    fn removed(
        &mut self,
        repo: &Repo,
        deployment: &mut Deployment,
        outcome: Result<(), String>,
        now_ns: i64,
    ) -> Result<(), PlatformError> {
        self.save_slot(repo, deployment, &Slot::default())?;
        deployment.progress = match outcome {
            Ok(()) => Progress::Removed,
            Err(reason) => Progress::Failed {
                reason: format!("it could not be removed: {reason}"),
            },
        };
        self.save_deployment(repo, deployment, now_ns)
    }

    fn take_down(
        &mut self,
        repo: &Repo,
        deployment: &mut Deployment,
        now_ns: i64,
    ) -> Result<(), PlatformError> {
        let environment = load_environment(self.tx, &repo.id, &deployment.environment)?;
        self.forget_expiry(repo, deployment)?;
        self.occupy(repo, deployment)?;
        self.roll(repo, &environment.rules, deployment, 0, now_ns)
    }
}

impl PlatformService {
    pub fn remove_expired_previews(&self, now_ns: i64) -> Result<usize, PlatformError> {
        let waiting: Vec<(String, ())> =
            self.catalog().look(|tx| tx.list(EXPIRY, "", None, BATCH))?;
        let mut removed = 0;
        for (place, ()) in waiting {
            let mut parts = place.splitn(3, '/');
            let (Some(at), Some(repo_id), Some(number)) = (parts.next(), parts.next(), parts.next())
            else {
                continue;
            };
            if at.parse::<i64>().is_ok_and(|at| at > now_ns) {
                break;
            }
            let number: u64 = number.parse().unwrap_or_default();
            self.catalog().transact(|tx| -> Result<(), PlatformError> {
                tx.delete(EXPIRY, &place)?;
                let Some(repo) = load_repo(tx, repo_id)? else {
                    return Ok(());
                };
                let mut deployment = load_deployment(tx, repo_id, number)?;
                if deployment.progress != Progress::Live {
                    return Ok(());
                }
                let mut scheduler = self.scheduler(tx);
                match scheduler.take_down(&repo, &mut deployment, now_ns) {
                    Err(PlatformError::NotFound(reason) | PlatformError::Validation(reason)) => {
                        scheduler.removed(&repo, &mut deployment, Err(reason), now_ns)
                    }
                    other => other,
                }
            })?;
            removed += 1;
        }
        Ok(removed)
    }
}

operation! {
    "environment.set" Put "/v1/repos/{org}/{repo}/environments/{name}"
    "Create or change a place to deploy to"
    struct SetEnvironment {
        name: String,
        rules: Rules,
    }
    repo AdminRepo => Environment
}

impl Run for SetEnvironment {
    fn run(&self, cx: &mut Cx<'_, Self>) -> Result<Environment, PlatformError> {
        validate_slug(&self.name)?;
        self.rules.check()?;
        let environment = Environment {
            name: self.name.clone(),
            rules: self.rules.clone(),
        };
        let place = environment_place(&cx.target().id, &self.name);
        cx.tx.put(ENVIRONMENTS, &place, &environment)?;
        cx.emit("environment.set", json!({ "environment": environment }))?;
        Ok(environment)
    }
}

operation! {
    "environment.list" Get "/v1/repos/{org}/{repo}/environments" "List places to deploy to"
    struct ListEnvironments {
        #[serde(default)]
        after: Option<String>,
        #[serde(default)]
        limit: Option<u32>,
    }
    repo ReadRepo => Page<Environment>
}

impl Run for ListEnvironments {
    fn run(&self, cx: &mut Cx<'_, Self>) -> Result<Page<Environment>, PlatformError> {
        let prefix = format!("{}/", cx.target().id);
        list_page(cx.tx, ENVIRONMENTS, &prefix, self.after.as_deref(), self.limit, |_| true)
    }
}

operation! {
    "environment.remove" Delete "/v1/repos/{org}/{repo}/environments/{name}"
    "Remove a place to deploy to; its history stays"
    struct RemoveEnvironment { name: String }
    repo AdminRepo => ()
}

impl Run for RemoveEnvironment {
    fn run(&self, cx: &mut Cx<'_, Self>) -> Result<(), PlatformError> {
        let repo_id = cx.target().id.clone();
        load_environment(cx.tx, &repo_id, &self.name)?;
        let prefix = format!("{repo_id}/{}/", self.name);
        let slots: Vec<(String, Slot)> = cx.tx.list(SLOTS, &prefix, None, usize::MAX)?;
        if let Some(busy) = slots.iter().find_map(|(_, slot)| slot.rolling) {
            return Err(PlatformError::Conflict(format!("deployment {busy} has not finished")));
        }
        for (place, _) in slots {
            cx.tx.delete(SLOTS, &place)?;
        }
        cx.tx.delete(ENVIRONMENTS, &environment_place(&repo_id, &self.name))?;
        cx.emit("environment.removed", json!({ "environment": self.name }))
    }
}

operation! {
    "deployment.start" Post "/v1/repos/{org}/{repo}/deployments" "Deploy a change"
    struct StartDeployment {
        environment: String,
        #[serde(default)]
        #[schemars(description = "A branch, tag or change; the default branch if left out")]
        revision: Option<String>,
        #[serde(default)]
        #[schemars(description = "Name of the copy to replace, in a preview environment")]
        slot: Option<String>,
    }
    repo ManageDeployments => Deployment
}

fn landed_on(
    cx: &mut Cx<'_, StartDeployment>,
    repo: &Repo,
    rules: &Rules,
    change: &ObjectId,
) -> Result<Option<String>, PlatformError> {
    for (name, tip) in all_refs(cx.tx, &repo.id)? {
        if name.starts_with("heads/")
            && repo.is_protected(&name)
            && matches_any(&rules.branches, &name)
            && cx.service.engine().is_ancestor(change, &tip)?
        {
            return Ok(Some(name));
        }
    }
    Ok(None)
}

impl Run for StartDeployment {
    fn run(&self, cx: &mut Cx<'_, Self>) -> Result<Deployment, PlatformError> {
        let blocked = |reason: String| Err(PlatformError::Blocked(reason));
        let repo = require_repo(cx.tx, &cx.permit.target().id)?;
        let environment = load_environment(cx.tx, &repo.id, &self.environment)?;
        let rules = &environment.rules;
        if !cx.permit.is_person() && !rules.allow_agents {
            return blocked(format!("only a person can deploy to '{}'", self.environment));
        }
        let slot = match &self.slot {
            Some(slot) if rules.lifetime_seconds.is_some() => slot.clone(),
            Some(_) => {
                return Err(PlatformError::Validation(format!(
                    "'{}' has one copy; only previews can have several",
                    self.environment
                )));
            }
            None => "main".to_string(),
        };
        validate_slug(&slot)?;
        let revision = self.revision.as_ref().unwrap_or(&repo.default_branch);
        let change = resolve(cx.tx, &repo.id, revision)?;
        require_admitted(cx.tx, &repo.id, &change)?;
        if !is_vouched(cx.tx, &repo.id, &change)? {
            return blocked("this change comes from outside and nobody vouched for it".to_string());
        }
        let branch = landed_on(cx, &repo, rules, &change)?;
        if branch.is_none() && !rules.branches.is_empty() {
            return blocked(format!("this change did not land on {}", rules.branches.join(", ")));
        }
        require_passed(cx.tx, &repo.id, &change, &rules.checks)?;
        let mut deployment = Deployment {
            number: next_number(cx.tx, &repo.id, "deployment")?,
            environment: self.environment.clone(),
            slot,
            change,
            tree: cx.service.engine().derive_tree_manifest(&change)?,
            branch: branch.unwrap_or_default(),
            progress: Progress::WaitingForApproval,
            percent: 0,
            run: None,
            restores: None,
            started_by: cx.actor().to_string(),
            sponsor: cx.permit.sponsor(),
            agreed: Vec::new(),
            observed: Observations::default(),
            went_live_at_ns: None,
            expires_at_ns: None,
            created_at_ns: cx.now_ns,
            updated_at_ns: cx.now_ns,
        };
        let now = cx.now_ns;
        let mut scheduler = cx.service.scheduler(cx.tx);
        if let Some(live) = scheduler.slot(&repo, &deployment)?.live {
            let live = load_deployment(scheduler.tx, &repo.id, live)?;
            if live.change != change && cx.service.engine().is_ancestor(&change, &live.change)? {
                return blocked(format!(
                    "deployment {} is newer; use 'deployment roll-back' to go back",
                    live.number
                ));
            }
        }
        scheduler.occupy(&repo, &deployment)?;
        if rules.approvals_needed == 0 {
            scheduler.next_wave(&repo, rules, &mut deployment, now)?;
        } else {
            scheduler.save_deployment(&repo, &mut deployment, now)?;
        }
        Ok(deployment)
    }
}

operation! {
    "deployment.approve" Post "/v1/repos/{org}/{repo}/deployments/{number}/approve"
    "Agree to a deployment someone else started"
    struct ApproveDeployment { number: u64 }
    repo ManageDeployments => Deployment
}

impl Run for ApproveDeployment {
    fn run(&self, cx: &mut Cx<'_, Self>) -> Result<Deployment, PlatformError> {
        let repo = require_repo(cx.tx, &cx.permit.target().id)?;
        let mut deployment = load_deployment(cx.tx, &repo.id, self.number)?;
        if deployment.progress != Progress::WaitingForApproval {
            return Err(PlatformError::Conflict("it isn't waiting for approval".to_string()));
        }
        let sponsor = cx.permit.sponsor();
        if !cx.permit.is_person() || sponsor == deployment.sponsor {
            return Err(PlatformError::Blocked(
                "a person other than the one who started it must agree".to_string(),
            ));
        }
        if deployment.agreed.iter().any(|held| held.sponsor == sponsor) {
            return Ok(deployment);
        }
        deployment.agreed.push(Agreement {
            by: cx.actor().to_string(),
            sponsor,
            at_ns: cx.now_ns,
        });
        let environment = load_environment(cx.tx, &repo.id, &deployment.environment)?;
        let now = cx.now_ns;
        let mut scheduler = cx.service.scheduler(cx.tx);
        if deployment.agreed.len() >= environment.rules.approvals_needed {
            scheduler.next_wave(&repo, &environment.rules, &mut deployment, now)?;
        } else {
            scheduler.save_deployment(&repo, &mut deployment, now)?;
        }
        Ok(deployment)
    }
}

operation! {
    "deployment.report" Post "/v1/repos/{org}/{repo}/deployments/{number}/report"
    "Say how a wave went; for environments without a pipeline"
    struct ReportWave {
        number: u64,
        #[schemars(description = "The wave this is about; 0 when it was removed")]
        percent: u8,
        #[serde(default)]
        #[schemars(description = "What went wrong; leave out if it worked")]
        problem: Option<String>,
    }
    repo ManageDeployments => Deployment
}

impl Run for ReportWave {
    fn run(&self, cx: &mut Cx<'_, Self>) -> Result<Deployment, PlatformError> {
        if let Some(problem) = &self.problem {
            validate_clean_text(problem, LONGEST_REASON)?;
        }
        let repo = require_repo(cx.tx, &cx.permit.target().id)?;
        let mut deployment = load_deployment(cx.tx, &repo.id, self.number)?;
        let environment = load_environment(cx.tx, &repo.id, &deployment.environment)?;
        if environment.rules.pipeline.is_some() {
            return Err(PlatformError::Blocked(
                "a pipeline deploys here, so only its result counts".to_string(),
            ));
        }
        let moving = matches!(deployment.progress, Progress::Rolling | Progress::Removing);
        if !moving || deployment.percent != self.percent {
            return Err(PlatformError::Conflict("that wave is not under way".to_string()));
        }
        let outcome = self.problem.clone().map_or(Ok(()), Err);
        let now = cx.now_ns;
        cx.service
            .scheduler(cx.tx)
            .wave_ended(&repo, &mut deployment, outcome, now)?;
        Ok(deployment)
    }
}

operation! {
    "deployment.report_metrics" Post "/v1/repos/{org}/{repo}/deployments/{number}/metrics"
    "Report how requests are doing, so a bad deployment is rolled back by itself"
    struct ReportMetrics {
        number: u64,
        samples: u64,
        error_rate: f64,
        p99_ms: f64,
    }
    repo ManageDeployments => Deployment
}

impl Run for ReportMetrics {
    fn run(&self, cx: &mut Cx<'_, Self>) -> Result<Deployment, PlatformError> {
        let sensible = self.samples > 0
            && (0.0..=1.0).contains(&self.error_rate)
            && self.p99_ms.is_finite()
            && self.p99_ms >= 0.0;
        if !sensible {
            return Err(PlatformError::Validation(
                "report at least 1 sample, an error rate from 0 to 1 and a time".to_string(),
            ));
        }
        let repo = require_repo(cx.tx, &cx.permit.target().id)?;
        let mut deployment = load_deployment(cx.tx, &repo.id, self.number)?;
        let environment = load_environment(cx.tx, &repo.id, &deployment.environment)?;
        let Some(goals) = environment.rules.goals else {
            return Err(PlatformError::Conflict(format!(
                "'{}' has no goals to compare with",
                deployment.environment
            )));
        };
        let watching = deployment.progress == Progress::Watching;
        if !watching && !matches!(deployment.progress, Progress::Rolling | Progress::Live) {
            return Err(PlatformError::Conflict("this deployment is over".to_string()));
        }
        deployment.observed.add(&Observations {
            samples: self.samples,
            error_rate: self.error_rate,
            p99_ms: self.p99_ms,
        });
        let now = cx.now_ns;
        let verdict = deployment.observed.judge(&goals);
        let mut scheduler = cx.service.scheduler(cx.tx);
        match verdict {
            Some(Err(reason)) => {
                if let Some(run) = deployment.run.take() {
                    let place = deployment_place(&repo.id, deployment.number);
                    let watched = deployment.progress.clone();
                    deployment.progress = Progress::Watching;
                    scheduler.tx.put(DEPLOYMENTS, &place, &deployment)?;
                    scheduler.cancel(&repo, run, &reason, now)?;
                    deployment.progress = watched;
                }
                scheduler.give_up(&repo, &mut deployment, reason, now)?;
            }
            Some(Ok(())) if watching => {
                scheduler.next_wave(&repo, &environment.rules, &mut deployment, now)?;
            }
            verdict => {
                if verdict.is_some() && deployment.progress == Progress::Live {
                    deployment.observed = Observations::default();
                }
                let place = deployment_place(&repo.id, deployment.number);
                scheduler.tx.put(DEPLOYMENTS, &place, &deployment)?;
            }
        }
        Ok(deployment)
    }
}

operation! {
    "deployment.roll_back" Post "/v1/repos/{org}/{repo}/deployments/{number}/roll-back"
    "Go back to a deployment that was live before"
    struct RollBack {
        #[schemars(description = "The deployment to go back to")]
        number: u64,
    }
    repo ManageDeployments => Deployment
}

impl Run for RollBack {
    fn run(&self, cx: &mut Cx<'_, Self>) -> Result<Deployment, PlatformError> {
        let repo = require_repo(cx.tx, &cx.permit.target().id)?;
        let target = load_deployment(cx.tx, &repo.id, self.number)?;
        if target.went_live_at_ns.is_none() {
            return Err(PlatformError::Blocked(format!(
                "deployment {} was never live, so nothing shows that it works",
                self.number
            )));
        }
        let environment = load_environment(cx.tx, &repo.id, &target.environment)?;
        if !cx.permit.is_person() && !environment.rules.allow_agents {
            return Err(PlatformError::Blocked(format!(
                "only a person can deploy to '{}'",
                target.environment
            )));
        }
        let (by, sponsor, now) = (cx.actor().to_string(), cx.permit.sponsor(), cx.now_ns);
        cx.service
            .scheduler(cx.tx)
            .restore(&repo, &target, &by, &sponsor, now)
    }
}

operation! {
    "deployment.stop" Post "/v1/repos/{org}/{repo}/deployments/{number}/stop"
    "Stop a deployment that is under way, or take a preview down"
    struct StopDeployment { number: u64 }
    repo ManageDeployments => Deployment
}

impl Run for StopDeployment {
    fn run(&self, cx: &mut Cx<'_, Self>) -> Result<Deployment, PlatformError> {
        let repo = require_repo(cx.tx, &cx.permit.target().id)?;
        let mut deployment = load_deployment(cx.tx, &repo.id, self.number)?;
        let environment = load_environment(cx.tx, &repo.id, &deployment.environment)?;
        let reason = format!("{} stopped it", cx.actor());
        let now = cx.now_ns;
        let mut scheduler = cx.service.scheduler(cx.tx);
        match (&deployment.progress, deployment.run) {
            (Progress::Live, _) if environment.rules.lifetime_seconds.is_some() => {
                scheduler.take_down(&repo, &mut deployment, now)?;
            }
            (Progress::Rolling, Some(run)) => {
                scheduler.cancel(&repo, run, &reason, now)?;
                deployment = load_deployment(scheduler.tx, &repo.id, self.number)?;
            }
            (Progress::WaitingForApproval | Progress::Rolling | Progress::Watching, _) => {
                scheduler.give_up(&repo, &mut deployment, reason, now)?;
            }
            _ => {
                return Err(PlatformError::Conflict(
                    "this deployment is not under way".to_string(),
                ));
            }
        }
        Ok(deployment)
    }
}

operation! {
    "deployment.get" Get "/v1/repos/{org}/{repo}/deployments/{number}" "Show a deployment"
    struct GetDeployment { number: u64 }
    repo ReadRepo => Deployment
}

impl Run for GetDeployment {
    fn run(&self, cx: &mut Cx<'_, Self>) -> Result<Deployment, PlatformError> {
        let repo_id = cx.target().id.clone();
        load_deployment(cx.tx, &repo_id, self.number)
    }
}

operation! {
    "deployment.list" Get "/v1/repos/{org}/{repo}/deployments" "List deployments"
    struct ListDeployments {
        #[serde(default)]
        environment: Option<String>,
        #[serde(default)]
        change: Option<ObjectId>,
        #[serde(default)]
        #[schemars(description = "Only what is live now")]
        live: bool,
        #[serde(default)]
        after: Option<String>,
        #[serde(default)]
        limit: Option<u32>,
    }
    repo ReadRepo => Page<Deployment>
}

impl Run for ListDeployments {
    fn run(&self, cx: &mut Cx<'_, Self>) -> Result<Page<Deployment>, PlatformError> {
        let prefix = format!("{}/", cx.target().id);
        list_page(
            cx.tx,
            DEPLOYMENTS,
            &prefix,
            self.after.as_deref(),
            self.limit,
            |one: &Deployment| {
                self.environment.as_ref().is_none_or(|name| one.environment == *name)
                    && self.change.is_none_or(|change| one.change == change)
                    && (!self.live || one.progress == Progress::Live)
            },
        )
    }
}
