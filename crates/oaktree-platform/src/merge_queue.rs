use crate::branch_work::{BranchWork, ask, may_pass};
use crate::checks::{CheckState, checks_of};
use crate::issues::{next_number, numbered};
use crate::landing::{Examination, StackLanding, Via};
use crate::objects::{add_to_pool, admit, vouch};
use crate::operation::{Cx, Run, emit_as, emit_event};
use crate::orgs::require_org;
use crate::pipeline_spec::{PROJECT_FILE, Trigger};
use crate::pipelines::{Purpose, Scheduler, Start, lane, load_run, repo_of_job};
use crate::repos::{Repo, branch_ref, require_repo};
use crate::reviews::{Review, ReviewState, load_review};
use crate::{PlatformError, PlatformService, operation};
use oaktree_auth::{Permissions, StandingOrder, Ttl, audit_permit};
use oaktree_crypto::ObjectId;
use oaktree_merge::{
    Attachment, LandedChangeset, LandingStep, LandingTarget, MergeError, PreparedStack,
    StackRejection,
};
use oaktree_storage::{StorageError, Transaction};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::{BTreeSet, VecDeque};

pub const QUEUES: &str = "repo.merge_queues";
pub const QUEUE_ENTRIES: &str = "repo.merge_queue_entries";
const LONGEST_WAIT: Ttl = Ttl::days(7);
const MOST_WAITING: usize = 2000;

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct QueueEntry {
    pub review: u64,
    pub branch: String,
    pub changes: Vec<ObjectId>,
    pub added_by: String,
    pub added_at_ns: i64,
    #[schemars(description = "Why it left the queue without landing")]
    pub removed_because: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Held {
    entry: QueueEntry,
    order: Option<StandingOrder>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Failure {
    tree: ObjectId,
    run: u64,
    reason: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct Group {
    reviews: Vec<u64>,
    known: Option<Failure>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Member {
    review: u64,
    stack: PreparedStack,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Batch {
    number: u64,
    onto: Option<ObjectId>,
    head: ObjectId,
    tree: ObjectId,
    members: Vec<Member>,
    runs: Vec<u64>,
    known: Option<Failure>,
}

impl Batch {
    fn reviews(&self) -> Vec<u64> {
        self.members.iter().map(|member| member.review).collect()
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct Queue {
    revision: u64,
    waiting: VecDeque<u64>,
    again: VecDeque<Group>,
    batch: Option<Batch>,
}

enum Verdict {
    Pending,
    Passed,
    Failed(Failure),
}

fn queue_place(repo_id: &str, branch: &str) -> String {
    format!("{repo_id}/{branch}")
}

fn load_queue(tx: &mut Transaction, repo_id: &str, branch: &str) -> Result<Queue, PlatformError> {
    Ok(tx.get(QUEUES, &queue_place(repo_id, branch))?.unwrap_or_default())
}

pub fn take_up_queues(tx: &mut Transaction, repo_id: &str) -> Result<(), PlatformError> {
    let all: Vec<(String, Queue)> = tx.list(QUEUES, &queue_place(repo_id, ""), None, usize::MAX)?;
    for (place, _) in all {
        let branch = place[repo_id.len() + 1..].to_string();
        ask(tx, repo_id, &BranchWork::Queue(branch))?;
    }
    Ok(())
}

fn save_queue(
    tx: &mut Transaction,
    repo_id: &str,
    branch: &str,
    mut queue: Queue,
) -> Result<(), PlatformError> {
    let place = queue_place(repo_id, branch);
    queue.revision += 1;
    Ok(tx.put(QUEUES, &place, &queue)?)
}

fn load_held(
    tx: &mut Transaction,
    repo_id: &str,
    review: u64,
) -> Result<Option<Held>, PlatformError> {
    Ok(tx.get(QUEUE_ENTRIES, &numbered(repo_id, review))?)
}

pub fn queue_entry(
    tx: &mut Transaction,
    repo_id: &str,
    review: u64,
) -> Result<Option<QueueEntry>, PlatformError> {
    Ok(load_held(tx, repo_id, review)?.map(|held| held.entry))
}

impl Queue {
    fn drop_review(&mut self, review: u64) {
        self.waiting.retain(|held| *held != review);
        for group in &mut self.again {
            let before = group.reviews.len();
            group.reviews.retain(|held| *held != review);
            if group.reviews.len() != before {
                group.known = None;
            }
        }
        self.again.retain(|group| !group.reviews.is_empty());
    }

    fn test_again(&mut self, reviews: Vec<u64>, known: Option<Failure>) {
        if !reviews.is_empty() {
            self.again.push_front(Group { reviews, known });
        }
    }

    fn next_group(&mut self, most: usize) -> Group {
        self.again.pop_front().unwrap_or_else(|| Group {
            reviews: self.waiting.drain(..most.min(self.waiting.len())).collect(),
            known: None,
        })
    }

    fn size(&self) -> usize {
        self.waiting.len() + self.again.iter().map(|group| group.reviews.len()).sum::<usize>()
    }
}

pub fn left_by_landing(
    tx: &mut Transaction,
    repo_id: &str,
    branch: &str,
    batch: u64,
    review: u64,
) -> Result<(), PlatformError> {
    let mut queue = load_queue(tx, repo_id, branch)?;
    let under_test = queue.batch.as_mut().filter(|held| held.number == batch);
    let Some(position) = under_test
        .as_ref()
        .and_then(|held| held.members.iter().position(|member| member.review == review))
    else {
        return Err(PlatformError::Conflict("the merge queue moved on".to_string()));
    };
    if let Some(held) = under_test {
        held.members.remove(position);
        if held.members.is_empty() {
            queue.batch = None;
        }
    }
    tx.delete(QUEUE_ENTRIES, &numbered(repo_id, review))?;
    save_queue(tx, repo_id, branch, queue)
}

fn put_out(
    tx: &mut Transaction,
    repo_id: &str,
    review: u64,
    reason: &str,
    now_ns: i64,
) -> Result<(), PlatformError> {
    let Some(mut held) = load_held(tx, repo_id, review)? else {
        return Ok(());
    };
    if held.entry.removed_because.is_some() {
        return Ok(());
    }
    held.order = None;
    held.entry.removed_because = Some(reason.to_string());
    tx.put(QUEUE_ENTRIES, &numbered(repo_id, review), &held)?;
    emit_as(
        tx,
        repo_id,
        &held.entry.added_by,
        "review.unqueued",
        json!({ "number": review, "branch": held.entry.branch, "reason": reason }),
        now_ns,
    )
}

fn because(rejection: &StackRejection) -> String {
    match &rejection.reason {
        Some(reason) => reason.clone(),
        None => format!(
            "it conflicts with the branch in {} places; rebase it and upload a new version",
            rejection.conflicts.len()
        ),
    }
}

impl Scheduler<'_> {
    pub fn leave_queue(
        &mut self,
        repo: &Repo,
        review: u64,
        reason: &str,
        now_ns: i64,
    ) -> Result<bool, PlatformError> {
        let Some(held) = load_held(self.tx, &repo.id, review)?
            .filter(|held| held.entry.removed_because.is_none())
        else {
            return Ok(false);
        };
        let branch = held.entry.branch;
        let mut queue = load_queue(self.tx, &repo.id, &branch)?;
        queue.drop_review(review);
        if let Some(batch) = queue.batch.take_if(|batch| batch.reviews().contains(&review)) {
            self.stop_testing(repo, batch.number, "the merge queue changed", now_ns)?;
            let rest = batch.reviews().into_iter().filter(|held| *held != review).collect();
            queue.test_again(rest, None);
        }
        put_out(self.tx, &repo.id, review, reason, now_ns)?;
        save_queue(self.tx, &repo.id, &branch, queue)?;
        ask(self.tx, &repo.id, &BranchWork::Queue(branch))?;
        Ok(true)
    }

    fn stop_testing(
        &mut self,
        repo: &Repo,
        batch: u64,
        reason: &str,
        now_ns: i64,
    ) -> Result<(), PlatformError> {
        let ours = lane(Trigger::Queue, &Purpose::Queue { batch }, "");
        self.cancel_matching(repo, &ours, |_| true, reason, now_ns)
    }
}

impl Batch {
    fn verdict(&self, tx: &mut Transaction, repo_id: &str) -> Result<Verdict, PlatformError> {
        if let Some(known) = &self.known {
            return Ok(Verdict::Failed(known.clone()));
        }
        let failed = |run: u64, reason: String| {
            Ok(Verdict::Failed(Failure {
                tree: self.tree,
                run,
                reason,
            }))
        };
        let checks = checks_of(tx, repo_id, &self.head)?;
        if checks.iter().any(|check| check.name == PROJECT_FILE && !check.state.is_good()) {
            return failed(0, format!("{PROJECT_FILE} is not valid"));
        }
        let mut pending = false;
        for number in &self.runs {
            let run = load_run(tx, repo_id, *number)?;
            match run.state {
                CheckState::Passed | CheckState::Skipped => {}
                CheckState::Waiting | CheckState::Running => pending = true,
                CheckState::Failed => {
                    return failed(*number, format!("'{}' failed in run {number}", run.pipeline));
                }
                CheckState::Cancelled => {
                    return failed(*number, format!("run {number} was stopped"));
                }
            }
        }
        Ok(if pending { Verdict::Pending } else { Verdict::Passed })
    }

    fn lacks_check(
        &self,
        tx: &mut Transaction,
        repo: &Repo,
        member: &Member,
    ) -> Result<Option<String>, PlatformError> {
        let mut good: BTreeSet<String> = BTreeSet::new();
        let own = member.stack.changes.last().map(|ids| ids.submitted_id);
        for change in [Some(self.head), own].into_iter().flatten() {
            let checks = checks_of(tx, &repo.id, &change)?;
            good.extend(checks.into_iter().filter(|c| c.state.is_good()).map(|c| c.name));
        }
        Ok(repo
            .policy
            .required_checks
            .iter()
            .find(|name| !good.contains(*name))
            .map(|name| {
                format!("the required check '{name}' does not run in the queue and has not passed")
            }))
    }
}

impl PlatformService {
    fn queued_landing(
        &self,
        tx: &mut Transaction,
        repo: &Repo,
        review: &Review,
        via: Via,
    ) -> Result<StackLanding, PlatformError> {
        if review.state != ReviewState::Open {
            return Err(PlatformError::Conflict("this review is not open".to_string()));
        }
        Ok(StackLanding {
            org: require_org(tx, &repo.org_id)?.slug,
            repo: repo.name.clone(),
            target_ref: review.branch.clone(),
            stack: self.load_stack(tx, &repo.id, &review.latest()?.changes)?,
            submitted_by: review.author.clone(),
            via,
            review: Some(review.number),
            dry_run: false,
        })
    }

    fn examine_queued(
        &self,
        repo: &Repo,
        number: u64,
        via: Via,
        now_ns: i64,
    ) -> Result<(StackLanding, StandingOrder, Examination), PlatformError> {
        let (landing, order) = self.catalog().look(|tx| -> Result<_, PlatformError> {
            let held = load_held(tx, &repo.id, number)?;
            let Some((entry, order)) = held.and_then(|held| Some((held.entry, held.order?))) else {
                return Err(PlatformError::NotFound(format!("review {number} in the queue")));
            };
            let review = load_review(tx, &repo.id, number)?;
            if review.latest()?.changes != entry.changes || review.branch != entry.branch {
                return Err(PlatformError::Conflict("the review changed".to_string()));
            }
            Ok((self.queued_landing(tx, repo, &review, via)?, order))
        })?;
        let examination = self.examine(&order.caller(), &landing, now_ns)?;
        Ok((landing, order, examination))
    }

    pub fn work_on_queue(
        &self,
        repo_id: &str,
        branch: &str,
        now_ns: i64,
    ) -> Result<(), PlatformError> {
        loop {
            let look = |tx: &mut Transaction| -> Result<_, PlatformError> {
                Ok((repo_of_job(tx, repo_id)?, load_queue(tx, repo_id, branch)?))
            };
            let (Some(repo), queue) = self.catalog().look(look)? else {
                return Ok(());
            };
            let moved = match queue.batch.clone() {
                Some(batch) => self.judge(&repo, branch, &queue, &batch, now_ns)?,
                None => self.prepare_batch(&repo, branch, &queue, now_ns)?,
            };
            if !moved {
                return Ok(());
            }
        }
    }

    fn change_queue(
        &self,
        repo: &Repo,
        branch: &str,
        seen: &Queue,
        mut change: impl FnMut(&mut Transaction, &mut Queue) -> Result<(), PlatformError>,
    ) -> Result<bool, PlatformError> {
        self.catalog().transact(|tx| -> Result<(), PlatformError> {
            let mut queue = load_queue(tx, &repo.id, branch)?;
            if queue.revision == seen.revision {
                change(tx, &mut queue)?;
                save_queue(tx, &repo.id, branch, queue)?;
            }
            Ok(())
        })?;
        Ok(true)
    }

    fn prepare_batch(
        &self,
        repo: &Repo,
        branch: &str,
        seen: &Queue,
        now_ns: i64,
    ) -> Result<bool, PlatformError> {
        let mut after = seen.clone();
        let group = after.next_group(repo.policy.queue_batch);
        if group.reviews.is_empty() {
            return Ok(false);
        }
        let onto = self.catalog().get_ref(&repo.id, branch)?;
        let mut out: Vec<(u64, String)> = Vec::new();
        let mut reviews = Vec::new();
        let mut stacks = Vec::new();
        let mut last_by = String::new();
        for number in &group.reviews {
            let via = Via::Queue { batch: 0 };
            match self.examine_queued(repo, *number, via, now_ns) {
                Ok((_, order, Examination::Fine(examined))) => {
                    reviews.push(*number);
                    stacks.push(examined.candidates);
                    last_by = order.actor().to_string();
                }
                Ok((_, _, Examination::AlreadyLanded(_))) => {
                    out.push((*number, "its changes are already on the branch".to_string()));
                }
                Err(error) if may_pass(&error) => return Err(error),
                Err(error) => out.push((*number, error.to_string())),
            }
        }
        let prepared = self.landing().prepare(onto, &stacks, &repo.policy.landing_policy())?;
        let mut members: Vec<Member> = Vec::new();
        let mut later = Vec::new();
        for (review, stack) in reviews.into_iter().zip(prepared.stacks) {
            match stack {
                Ok(stack) => members.push(Member { review, stack }),
                Err(rejection) if members.is_empty() => out.push((review, because(&rejection))),
                Err(_) => later.push(review),
            }
        }
        for review in later.into_iter().rev() {
            after.waiting.push_front(review);
        }
        let before = match &onto {
            Some(tip) => Some(self.engine().derive_tree_manifest(tip)?),
            None => None,
        };
        self.change_queue(repo, branch, seen, |tx, queue| {
            for (review, reason) in &out {
                put_out(tx, &repo.id, *review, reason, now_ns)?;
            }
            *queue = after.clone();
            let Some(last) = members.last() else {
                return Ok(());
            };
            let (head, tree) = (last.stack.head, last.stack.tree);
            for (slot, change, subkey, derived) in &prepared.records {
                tx.put_derived(*slot, change, subkey, derived)?;
            }
            add_to_pool(tx, &repo.id, &prepared.objects, now_ns)?;
            let landed = || {
                members
                    .iter()
                    .flat_map(|member| &member.stack.changes)
                    .map(|ids: &LandedChangeset| ids.landed_id)
            };
            admit(tx, &repo.id, landed())?;
            vouch(tx, &repo.id, landed())?;
            let number = next_number(tx, &repo.id, "queue batch")?;
            let known = group.known.clone().filter(|known| known.tree == tree);
            let mut batch = Batch {
                number,
                onto,
                head,
                tree,
                members: members.clone(),
                runs: Vec::new(),
                known,
            };
            if batch.known.is_none() {
                let start = Start {
                    repo,
                    change: head,
                    tree,
                    trigger: Trigger::Queue,
                    branch,
                    landed: false,
                    purpose: Purpose::Queue { batch: number },
                    trusted: true,
                    needs_approval: false,
                    by: &last_by,
                    now_ns,
                };
                let mut scheduler = self.scheduler(tx);
                let runs = scheduler.start_matching(&start, Some(&tree), before.as_ref())?;
                batch.runs = runs.iter().map(|run| run.number).collect();
            }
            let detail = json!({
                "branch": branch, "batch": number, "reviews": batch.reviews(),
                "change": head, "runs": batch.runs,
            });
            emit_as(tx, &repo.id, &last_by, "queue.testing", detail, now_ns)?;
            queue.batch = Some(batch);
            Ok(())
        })
    }

    fn judge(
        &self,
        repo: &Repo,
        branch: &str,
        seen: &Queue,
        batch: &Batch,
        now_ns: i64,
    ) -> Result<bool, PlatformError> {
        match self.catalog().look(|tx| batch.verdict(tx, &repo.id))? {
            Verdict::Pending => Ok(false),
            Verdict::Passed => self.land_batch(repo, branch, seen, batch, now_ns),
            Verdict::Failed(failure) => self.change_queue(repo, branch, seen, |tx, queue| {
                let mut scheduler = self.scheduler(tx);
                scheduler.stop_testing(repo, batch.number, "the batch failed", now_ns)?;
                queue.batch = None;
                let mut first = batch.reviews();
                if let [only] = first[..] {
                    return put_out(tx, &repo.id, only, &failure.reason, now_ns);
                }
                let second = first.split_off(first.len().div_ceil(2));
                queue.test_again(second, Some(failure.clone()));
                queue.test_again(first, None);
                Ok(())
            }),
        }
    }

    fn land_batch(
        &self,
        repo: &Repo,
        branch: &str,
        seen: &Queue,
        batch: &Batch,
        now_ns: i64,
    ) -> Result<bool, PlatformError> {
        let mut out: Vec<(u64, String)> = Vec::new();
        let mut ready: Vec<(&Member, String, Attachment)> = Vec::new();
        for member in &batch.members {
            let via = Via::Queue {
                batch: batch.number,
            };
            let lacks = self.catalog().look(|tx| batch.lacks_check(tx, repo, member))?;
            if let Some(reason) = lacks {
                out.push((member.review, reason));
                continue;
            }
            match self.examine_queued(repo, member.review, via, now_ns) {
                Ok((landing, order, Examination::Fine(examined))) => {
                    let caller = order.caller();
                    let touched = examined.touched;
                    let attachment = self.landing_attachment(&caller, &landing, touched, now_ns);
                    ready.push((member, order.actor().to_string(), attachment));
                }
                Ok((_, _, Examination::AlreadyLanded(_))) => {
                    out.push((
                        member.review,
                        "its changes are already on the branch".to_string(),
                    ));
                }
                Err(error) if may_pass(&error) => return Err(error),
                Err(error) => out.push((member.review, error.to_string())),
            }
        }
        let start_over = |out: &[(u64, String)]| {
            self.change_queue(repo, branch, seen, |tx, queue| {
                for (review, reason) in out {
                    put_out(tx, &repo.id, *review, reason, now_ns)?;
                }
                queue.batch = None;
                let left = |review: &u64| out.iter().all(|(gone, _)| gone != review);
                queue.test_again(batch.reviews().into_iter().filter(left).collect(), None);
                Ok(())
            })
        };
        if !out.is_empty() {
            return start_over(&out);
        }
        let steps: Vec<LandingStep<'_>> = ready
            .iter()
            .map(|(member, by, attachment)| LandingStep {
                stack: &member.stack,
                principal: by,
                landed_at_ns: now_ns,
                attachment: Some(attachment),
            })
            .collect();
        let target = LandingTarget {
            repo_ns: &repo.id,
            target_ref: branch,
            expected_tip: batch.onto,
        };
        match self.landing().land_prepared(target, &steps) {
            Ok(_) => {
                self.landings().note(&repo.id, branch, batch.onto);
                Ok(true)
            }
            Err(MergeError::Storage(StorageError::CasMismatch { .. })) => start_over(&[]),
            Err(other) => Err(other.into()),
        }
    }
}

operation! {
    "review.queue" Post "/v1/repos/{org}/{repo}/reviews/{number}/queue"
    "Put a review in its branch's merge queue, to land once it passes together with those before it"
    struct QueueReview { number: u64 }
    repo Land => QueueEntry, ByItself
}

impl Run for QueueReview {
    fn run(&self, cx: &mut Cx<'_, Self>) -> Result<QueueEntry, PlatformError> {
        let repo = require_repo(cx.tx, &cx.permit.target().id)?;
        let review = load_review(cx.tx, &repo.id, self.number)?;
        if !repo.policy.merge_queue || !repo.is_protected(&review.branch) {
            return Err(PlatformError::Conflict(
                "this branch has no merge queue; use 'review land'".to_string(),
            ));
        }
        let via = Via::Queue { batch: 0 };
        let landing = cx.service.queued_landing(cx.tx, &repo, &review, via)?;
        if let Examination::AlreadyLanded(_) = cx.service.examine(cx.caller, &landing, cx.now_ns)? {
            return Err(PlatformError::Conflict("this has already landed".to_string()));
        }
        let entry = QueueEntry {
            review: self.number,
            branch: review.branch.clone(),
            changes: review.latest()?.changes.clone(),
            added_by: cx.actor().to_string(),
            added_at_ns: cx.now_ns,
            removed_because: None,
        };
        if cx.dry_run {
            return Ok(entry);
        }
        let held = Held {
            entry: entry.clone(),
            order: Some(StandingOrder::by(cx.caller, LONGEST_WAIT, cx.now_ns)),
        };
        let work = |tx: &mut Transaction| -> Result<QueueEntry, PlatformError> {
            let waiting = queue_entry(tx, &repo.id, self.number)?;
            if let Some(waiting) = waiting.filter(|held| held.removed_because.is_none()) {
                return Ok(waiting);
            }
            let mut queue = load_queue(tx, &repo.id, &entry.branch)?;
            if queue.size() >= MOST_WAITING {
                return Err(PlatformError::Unavailable(format!(
                    "{MOST_WAITING} reviews are already waiting; try again later"
                )));
            }
            queue.waiting.push_back(self.number);
            save_queue(tx, &repo.id, &entry.branch, queue)?;
            tx.put(QUEUE_ENTRIES, &numbered(&repo.id, self.number), &held)?;
            ask(tx, &repo.id, &BranchWork::Queue(entry.branch.clone()))?;
            let detail = json!({ "number": self.number, "branch": entry.branch });
            audit_permit(tx, cx.permit, "review.queue", detail.clone(), cx.now_ns)?;
            emit_event(tx, cx.permit, "review.queued", detail, cx.now_ns)?;
            Ok(entry.clone())
        };
        Ok(cx.service.catalog().transact(work)?.0)
    }
}

operation! {
    "review.unqueue" Delete "/v1/repos/{org}/{repo}/reviews/{number}/queue"
    "Take a review out of the merge queue"
    struct UnqueueReview { number: u64 }
    repo Review => QueueEntry
}

impl Run for UnqueueReview {
    fn run(&self, cx: &mut Cx<'_, Self>) -> Result<QueueEntry, PlatformError> {
        let repo = require_repo(cx.tx, &cx.permit.target().id)?;
        let review = load_review(cx.tx, &repo.id, self.number)?;
        let own = review.author == cx.actor() || review.sponsor == cx.permit.sponsor();
        if !own && !cx.permit.may(Permissions::LAND) {
            return Err(PlatformError::Blocked(
                "only its author, or someone who may land changes, can take it out".to_string(),
            ));
        }
        let reason = format!("{} took it out", cx.actor());
        let now_ns = cx.now_ns;
        cx.service.scheduler(cx.tx).leave_queue(&repo, self.number, &reason, now_ns)?;
        queue_entry(cx.tx, &repo.id, self.number)?
            .ok_or_else(|| PlatformError::NotFound(format!("review {} in the queue", self.number)))
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct TestedBatch {
    pub number: u64,
    pub reviews: Vec<u64>,
    #[schemars(description = "What the branch will be if this passes")]
    pub change: ObjectId,
    pub runs: Vec<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct QueueReport {
    pub branch: String,
    pub testing: Option<TestedBatch>,
    #[schemars(description = "Reviews still to be tested, in order")]
    pub waiting: Vec<QueueEntry>,
}

operation! {
    "review.show_queue" Get "/v1/repos/{org}/{repo}/queue"
    "Show a branch's merge queue"
    struct ShowQueue {
        #[serde(default)]
        #[schemars(description = "The default branch if left out")]
        branch: Option<String>,
    }
    repo ReadRepo => QueueReport
}

impl Run for ShowQueue {
    fn run(&self, cx: &mut Cx<'_, Self>) -> Result<QueueReport, PlatformError> {
        let repo = require_repo(cx.tx, &cx.permit.target().id)?;
        let branch = branch_ref(self.branch.as_ref().unwrap_or(&repo.default_branch))?;
        let queue = load_queue(cx.tx, &repo.id, &branch)?;
        let again = queue.again.iter().flat_map(|group| &group.reviews);
        let mut waiting = Vec::new();
        for review in again.chain(&queue.waiting) {
            waiting.extend(queue_entry(cx.tx, &repo.id, *review)?);
        }
        Ok(QueueReport {
            branch,
            testing: queue.batch.map(|batch| TestedBatch {
                number: batch.number,
                reviews: batch.reviews(),
                change: batch.head,
                runs: batch.runs,
            }),
            waiting,
        })
    }
}
