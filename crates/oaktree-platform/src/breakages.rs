use crate::branch_work::{BranchWork, ask, may_pass};
use crate::checks::CheckState;
use crate::edits::{Undone, undo};
use crate::issues::{next_number, numbered};
use crate::landing::{LandReport, StackLanding, Via};
use crate::objects::require_admitted;
use crate::operation::{Cx, Page, Run, emit_as, list_page};
use crate::orgs::require_org;
use crate::pipeline_spec::{ProjectFile, Trigger};
use crate::pipelines::{PipelineRun, Purpose, Start, load_run, repo_of_job};
use crate::refs::resolve;
use crate::repos::{Repo, branch_ref, require_repo};
use crate::{PlatformError, PlatformService, operation};
use oaktree_auth::{Caller, StandingOrder};
use oaktree_crypto::ObjectId;
use oaktree_storage::Transaction;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::ops::ControlFlow;

const LANDINGS: &str = "repo.landings";
const HEALTH: &str = "repo.branch_health";
const BREAKAGES: &str = "repo.breakages";
pub const REPAIR_ORDERS: &str = "repo.repair_orders";
const MOST_SUSPECTS: usize = 4096;
const REPAIRER: &str = "auto-revert";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct LandingRecord {
    pub branch: String,
    pub head: ObjectId,
    pub parent: Option<ObjectId>,
    pub changes: Vec<ObjectId>,
    pub review: Option<u64>,
    pub by: String,
    pub at_ns: i64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum SearchState {
    Confirming,
    Searching,
    Found,
    #[schemars(description = "The same pipeline passed on the same change the second time")]
    Flaky,
    GaveUp,
}

impl SearchState {
    fn is_over(self) -> bool {
        !matches!(self, Self::Confirming | Self::Searching)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct Breakage {
    pub number: u64,
    pub pipeline: String,
    pub branch: String,
    #[schemars(description = "The newest change known to pass")]
    pub good: ObjectId,
    #[schemars(description = "The oldest change known to fail")]
    pub bad: ObjectId,
    pub state: SearchState,
    pub undo_it: bool,
    pub culprit: Option<LandingRecord>,
    pub undone_by: Option<ObjectId>,
    pub note: Option<String>,
    pub testing: Option<ObjectId>,
    pub runs: Vec<u64>,
    pub started_by: String,
    pub started_at_ns: i64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct Health {
    good: Option<ObjectId>,
    broken: Option<ObjectId>,
}

fn landing_place(repo_id: &str, head: &ObjectId, branch: &str) -> String {
    format!("{repo_id}/{}/{branch}", head.to_hex())
}

pub fn record_landing(
    tx: &mut Transaction,
    repo_id: &str,
    landing: &LandingRecord,
) -> Result<(), PlatformError> {
    Ok(tx.put(LANDINGS, &landing_place(repo_id, &landing.head, &landing.branch), landing)?)
}

pub fn allow_repairs(
    tx: &mut Transaction,
    caller: &Caller,
    repo: &Repo,
    now_ns: i64,
) -> Result<(), PlatformError> {
    if !repo.policy.revert_broken {
        return Ok(tx.delete(REPAIR_ORDERS, &repo.id)?);
    }
    let order = StandingOrder::automatic(caller, REPAIRER, now_ns);
    Ok(tx.put(REPAIR_ORDERS, &repo.id, &order)?)
}

fn load_breakage(
    tx: &mut Transaction,
    repo_id: &str,
    number: u64,
) -> Result<Breakage, PlatformError> {
    tx.get(BREAKAGES, &numbered(repo_id, number))?
        .ok_or_else(|| PlatformError::NotFound(format!("breakage {number}")))
}

fn save_breakage(
    tx: &mut Transaction,
    repo_id: &str,
    breakage: &Breakage,
) -> Result<(), PlatformError> {
    Ok(tx.put(BREAKAGES, &numbered(repo_id, breakage.number), breakage)?)
}

pub fn take_up_breakages(tx: &mut Transaction, repo_id: &str) -> Result<(), PlatformError> {
    let mut open = Vec::new();
    tx.each(BREAKAGES, &format!("{repo_id}/"), None, usize::MAX, |_, held: Breakage, _| {
        let is_undone = held.undone_by.is_some() || held.note.is_some();
        if !held.state.is_over() || (held.undo_it && held.culprit.is_some() && !is_undone) {
            open.push(held.number);
        }
        ControlFlow::Continue(())
    })?;
    open.into_iter().try_for_each(|number| ask(tx, repo_id, &BranchWork::Breakage(number)))
}

fn suspects(
    tx: &mut Transaction,
    repo_id: &str,
    breakage: &Breakage,
) -> Result<Option<Vec<LandingRecord>>, PlatformError> {
    let mut found = Vec::new();
    let mut next = Some(breakage.bad);
    while next != Some(breakage.good) {
        let Some(head) = next.filter(|_| found.len() < MOST_SUSPECTS) else {
            return Ok(None);
        };
        let place = landing_place(repo_id, &head, &breakage.branch);
        let Some(landing) = tx.get::<LandingRecord>(LANDINGS, &place)? else {
            return Ok(None);
        };
        next = landing.parent;
        found.push(landing);
    }
    found.reverse();
    Ok(Some(found))
}

fn open_breakage(
    tx: &mut Transaction,
    repo: &Repo,
    mut breakage: Breakage,
) -> Result<Breakage, PlatformError> {
    breakage.number = next_number(tx, &repo.id, "breakage")?;
    save_breakage(tx, &repo.id, &breakage)?;
    ask(tx, &repo.id, &BranchWork::Breakage(breakage.number))?;
    let detail = json!({
        "number": breakage.number, "pipeline": breakage.pipeline, "branch": breakage.branch,
        "good": breakage.good, "bad": breakage.bad,
    });
    let now_ns = breakage.started_at_ns;
    emit_as(tx, &repo.id, &breakage.started_by, "breakage.opened", detail, now_ns)?;
    Ok(breakage)
}

fn close_breakage(
    tx: &mut Transaction,
    repo_id: &str,
    breakage: &Breakage,
    now_ns: i64,
) -> Result<(), PlatformError> {
    save_breakage(tx, repo_id, breakage)?;
    let culprit = breakage.culprit.as_ref();
    let detail = json!({
        "number": breakage.number, "pipeline": breakage.pipeline, "branch": breakage.branch,
        "state": breakage.state, "note": breakage.note,
        "change": culprit.map(|landing| landing.head),
        "review": culprit.and_then(|landing| landing.review),
        "landed_by": culprit.map(|landing| &landing.by),
        "undone_by": breakage.undone_by,
    });
    emit_as(tx, repo_id, &breakage.started_by, "breakage.closed", detail, now_ns)
}

enum Next {
    Wait,
    Go,
    Undo(Box<LandingRecord>),
}

impl PlatformService {
    pub fn learn_from_run(
        &self,
        repo_id: &str,
        number: u64,
        now_ns: i64,
    ) -> Result<(), PlatformError> {
        self.catalog().transact(|tx| -> Result<(), PlatformError> {
            let Some(repo) = repo_of_job(tx, repo_id)? else {
                return Ok(());
            };
            let run = load_run(tx, repo_id, number)?;
            let place = format!("{repo_id}/{}/{}", run.pipeline, run.branch);
            let mut health: Health = tx.get(HEALTH, &place)?.unwrap_or_default();
            let engine = self.engine();
            let Some(tip) = tx.ref_target(repo_id, &run.branch)? else {
                return Ok(());
            };
            if !engine.is_ancestor(&run.change, &tip)? {
                return Ok(());
            }
            for known in [&mut health.good, &mut health.broken] {
                if let Some(change) = known
                    && !engine.is_ancestor(change, &tip)?
                {
                    *known = None;
                }
            }
            match run.state {
                CheckState::Passed => {
                    if let Some(broken) = &health.broken
                        && engine.is_ancestor(broken, &run.change)?
                    {
                        health.broken = None;
                    }
                    let newer = match &health.good {
                        Some(good) => engine.is_ancestor(good, &run.change)?,
                        None => true,
                    };
                    if newer {
                        health.good = Some(run.change);
                    }
                }
                CheckState::Failed if health.broken.is_none() => {
                    if let Some(good) = health.good {
                        if engine.is_ancestor(&run.change, &good)? {
                            return Ok(());
                        }
                        open_breakage(tx, &repo, broken_by(&repo, &run, good, now_ns))?;
                    }
                    health.broken = Some(run.change);
                }
                _ => return Ok(()),
            }
            Ok(tx.put(HEALTH, &place, &health)?)
        })?;
        Ok(())
    }

    pub fn work_on_breakage(
        &self,
        repo_id: &str,
        number: u64,
        now_ns: i64,
    ) -> Result<(), PlatformError> {
        loop {
            let step = |tx: &mut Transaction| self.step(tx, repo_id, number, now_ns);
            match self.catalog().transact(step)?.0 {
                Next::Wait => return Ok(()),
                Next::Go => {}
                Next::Undo(culprit) => return self.undo_culprit(repo_id, number, *culprit, now_ns),
            }
        }
    }

    fn step(
        &self,
        tx: &mut Transaction,
        repo_id: &str,
        number: u64,
        now_ns: i64,
    ) -> Result<Next, PlatformError> {
        let Some(repo) = repo_of_job(tx, repo_id)? else {
            return Ok(Next::Wait);
        };
        let mut held = load_breakage(tx, repo_id, number)?;
        if held.state.is_over() {
            return Ok(match (&held.culprit, held.undo_it, &held.undone_by, &held.note) {
                (Some(culprit), true, None, None) => Next::Undo(Box::new(culprit.clone())),
                _ => Next::Wait,
            });
        }
        if let (Some(change), Some(run)) = (held.testing, held.runs.last()) {
            let state = load_run(tx, repo_id, *run)?.state;
            if !state.is_final() {
                return Ok(Next::Wait);
            }
            held.testing = None;
            match (held.state, state) {
                (_, CheckState::Cancelled) => {
                    held.state = SearchState::GaveUp;
                    held.note = Some(format!("run {run} was stopped"));
                }
                (SearchState::Confirming, CheckState::Failed) => {
                    held.state = SearchState::Searching;
                }
                (SearchState::Confirming, _) => held.state = SearchState::Flaky,
                (_, CheckState::Failed) => held.bad = change,
                _ => held.good = change,
            }
            if held.state == SearchState::Flaky {
                let place = format!("{repo_id}/{}/{}", held.pipeline, held.branch);
                let mut health: Health = tx.get(HEALTH, &place)?.unwrap_or_default();
                if health.broken == Some(change) {
                    health = Health {
                        good: Some(change),
                        broken: None,
                    };
                    tx.put(HEALTH, &place, &health)?;
                }
            }
            if held.state.is_over() {
                close_breakage(tx, repo_id, &held, now_ns)?;
                return Ok(Next::Wait);
            }
        }
        let Some(suspects) = suspects(tx, repo_id, &held)? else {
            held.state = SearchState::GaveUp;
            held.note = Some("the landings in between are not on record".to_string());
            close_breakage(tx, repo_id, &held, now_ns)?;
            return Ok(Next::Wait);
        };
        let change = match (held.state, &suspects[..]) {
            (SearchState::Confirming, _) => held.bad,
            (_, [only]) => {
                held.state = SearchState::Found;
                held.culprit = Some(only.clone());
                if held.undo_it {
                    save_breakage(tx, repo_id, &held)?;
                } else {
                    close_breakage(tx, repo_id, &held, now_ns)?;
                }
                return Ok(Next::Go);
            }
            (_, all) => all[(all.len() - 1) / 2].head,
        };
        self.test_suspect(tx, &repo, &mut held, change, now_ns)?;
        save_breakage(tx, repo_id, &held)?;
        Ok(Next::Go)
    }

    fn test_suspect(
        &self,
        tx: &mut Transaction,
        repo: &Repo,
        held: &mut Breakage,
        change: ObjectId,
        now_ns: i64,
    ) -> Result<(), PlatformError> {
        let tree = self.engine().derive_tree_manifest(&change)?;
        let pipelines = match ProjectFile::load(self.cas(), Some(&tree)) {
            Ok(file) => file.pipelines,
            Err(PlatformError::Validation(_)) => Default::default(),
            Err(other) => return Err(other),
        };
        let Some(pipeline) = pipelines.get(&held.pipeline) else {
            held.good = change;
            return Ok(());
        };
        let start = Start {
            repo,
            change,
            tree,
            trigger: Trigger::Land,
            branch: &held.branch,
            landed: true,
            purpose: Purpose::Breakage {
                number: held.number,
            },
            trusted: true,
            needs_approval: false,
            by: &held.started_by,
            now_ns,
        };
        let run = self.scheduler(tx).start(&start, &held.pipeline, pipeline)?;
        held.runs.push(run.number);
        held.testing = Some(change);
        Ok(())
    }

    fn undo_culprit(
        &self,
        repo_id: &str,
        number: u64,
        culprit: LandingRecord,
        now_ns: i64,
    ) -> Result<(), PlatformError> {
        let result = match self.land_undo(repo_id, number, &culprit, now_ns) {
            Err(error) if may_pass(&error) => return Err(error),
            Err(error) => Err(error.to_string()),
            Ok(result) => result,
        };
        self.catalog().transact(|tx| -> Result<(), PlatformError> {
            let mut held = load_breakage(tx, repo_id, number)?;
            match &result {
                Ok(change) => held.undone_by = Some(*change),
                Err(reason) => held.note = Some(format!("it was not undone: {reason}")),
            }
            close_breakage(tx, repo_id, &held, now_ns)
        })?;
        Ok(())
    }

    fn land_undo(
        &self,
        repo_id: &str,
        number: u64,
        culprit: &LandingRecord,
        now_ns: i64,
    ) -> Result<Result<ObjectId, String>, PlatformError> {
        let look = |tx: &mut Transaction| -> Result<_, PlatformError> {
            let repo = require_repo(tx, repo_id)?;
            let org = require_org(tx, &repo.org_id)?.slug;
            let tip = tx.ref_target(repo_id, &culprit.branch)?;
            let order: Option<StandingOrder> = tx.get(REPAIR_ORDERS, repo_id)?;
            let held = load_breakage(tx, repo_id, number)?;
            Ok((repo, org, tip, order, held))
        };
        let (repo, org, tip, order, held) = self.catalog().look(look)?;
        let Some(order) = order else {
            return Ok(Err("no one allowed it; set 'revert_broken' again".to_string()));
        };
        let Some(tip) = tip else {
            return Ok(Err("the branch is gone".to_string()));
        };
        let what = match culprit.review {
            Some(review) => format!("review {review}"),
            None => culprit.head.short_hex(),
        };
        let message = format!(
            "revert: {what} broke '{}'\n\nThis undoes {}, which breakage {number} found.",
            held.pipeline, culprit.head
        );
        let undone = undo(self, &tip, &culprit.head, culprit.parent.as_ref())?;
        let changeset = match undone {
            Undone::Mutations(mutations) => {
                self.sign_change(order.actor(), vec![tip], message, mutations, now_ns)?
            }
            Undone::Nothing => return Ok(Ok(tip)),
            Undone::Conflicts(_) => {
                return Ok(Err("later changes touch the same lines".to_string()));
            }
        };
        let stack = vec![changeset];
        self.catalog()
            .transact(|tx| self.keep_stack(tx, repo_id, &stack, now_ns))?;
        let landing = StackLanding {
            org,
            repo: repo.name,
            target_ref: culprit.branch.clone(),
            stack,
            submitted_by: order.actor().to_string(),
            via: Via::Repair,
            review: None,
            dry_run: false,
        };
        Ok(match self.land(&order.caller(), &landing, now_ns)? {
            LandReport::Landed { receipt } => Ok(receipt.landed_changeset_id),
            LandReport::AlreadyLanded { changes } => {
                changes.last().map(|ids| ids.landed_id).ok_or_else(|| "nothing landed".to_string())
            }
            LandReport::Ready { .. } | LandReport::Conflicted { .. } => {
                Err("the branch changed meanwhile".to_string())
            }
        })
    }
}

fn broken_by(repo: &Repo, run: &PipelineRun, good: ObjectId, now_ns: i64) -> Breakage {
    Breakage {
        number: 0,
        pipeline: run.pipeline.clone(),
        branch: run.branch.clone(),
        good,
        bad: run.change,
        state: SearchState::Confirming,
        undo_it: repo.policy.revert_broken,
        culprit: None,
        undone_by: None,
        note: None,
        testing: None,
        runs: Vec::new(),
        started_by: run.started_by.clone(),
        started_at_ns: now_ns,
    }
}

operation! {
    "breakage.find" Post "/v1/repos/{org}/{repo}/breakages"
    "Find which landing broke a pipeline, by running it on the landings in between"
    struct FindBreakage {
        pipeline: String,
        #[schemars(description = "A landed change where it passed")]
        good: String,
        #[serde(default)]
        #[schemars(description = "A landed change where it fails; the branch's newest if left out")]
        bad: Option<String>,
        #[serde(default)]
        #[schemars(description = "The default branch if left out")]
        branch: Option<String>,
    }
    repo RunPipelines => Breakage
}

impl Run for FindBreakage {
    fn run(&self, cx: &mut Cx<'_, Self>) -> Result<Breakage, PlatformError> {
        let repo = require_repo(cx.tx, &cx.permit.target().id)?;
        let branch = branch_ref(self.branch.as_ref().unwrap_or(&repo.default_branch))?;
        let good = resolve(cx.tx, &repo.id, &self.good)?;
        let bad = resolve(cx.tx, &repo.id, self.bad.as_ref().unwrap_or(&branch))?;
        for change in [&good, &bad] {
            require_admitted(cx.tx, &repo.id, change)?;
        }
        let breakage = Breakage {
            number: 0,
            pipeline: self.pipeline.clone(),
            branch,
            good,
            bad,
            state: SearchState::Confirming,
            undo_it: false,
            culprit: None,
            undone_by: None,
            note: None,
            testing: None,
            runs: Vec::new(),
            started_by: cx.actor().to_string(),
            started_at_ns: cx.now_ns,
        };
        if suspects(cx.tx, &repo.id, &breakage)?.is_none_or(|all| all.is_empty()) {
            return Err(PlatformError::Conflict(format!(
                "'{}' must have landed on this branch before '{}'",
                good.short_hex(),
                bad.short_hex()
            )));
        }
        let tree = cx.service.engine().derive_tree_manifest(&bad)?;
        let file = ProjectFile::load(cx.service.cas(), Some(&tree))?;
        if !file.pipelines.contains_key(&self.pipeline) {
            return Err(PlatformError::NotFound(format!("pipeline '{}'", self.pipeline)));
        }
        open_breakage(cx.tx, &repo, breakage)
    }
}

operation! {
    "breakage.get" Get "/v1/repos/{org}/{repo}/breakages/{number}"
    "Show a search for the landing that broke a pipeline"
    struct GetBreakage { number: u64 }
    repo ReadRepo => Breakage
}

impl Run for GetBreakage {
    fn run(&self, cx: &mut Cx<'_, Self>) -> Result<Breakage, PlatformError> {
        let repo_id = cx.target().id.clone();
        load_breakage(cx.tx, &repo_id, self.number)
    }
}

operation! {
    "breakage.list" Get "/v1/repos/{org}/{repo}/breakages"
    "List searches for landings that broke a pipeline"
    struct ListBreakages {
        #[serde(default)]
        state: Option<SearchState>,
        #[serde(default)]
        after: Option<String>,
        #[serde(default)]
        limit: Option<u32>,
    }
    repo ReadRepo => Page<Breakage>
}

impl Run for ListBreakages {
    fn run(&self, cx: &mut Cx<'_, Self>) -> Result<Page<Breakage>, PlatformError> {
        let prefix = format!("{}/", cx.target().id);
        list_page(
            cx.tx,
            BREAKAGES,
            &prefix,
            self.after.as_deref(),
            self.limit,
            |held: &Breakage| self.state.is_none_or(|state| held.state == state),
        )
    }
}
