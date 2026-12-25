use crate::browse::{FileDiff, diff_trees};
use crate::checks::{Check, checks_of};
use crate::issues::{check_body, check_title, next_number, numbered};
use crate::landing::{LandReport, Scales, StackLanding, Via};
use crate::merge_queue::{QueueEntry, queue_entry};
use crate::operation::{Cx, Page, Run, list_page};
use crate::objects::vouch_for_stack;
use crate::pipeline_spec::Trigger;
use crate::pipelines::{Purpose, ReviewVersion, lane};
use crate::repos::{branch_ref, require_repo};
use crate::{PlatformError, PlatformService, operation};
use oaktree_auth::{AgentPassport, Permissions, Subject};
use oaktree_core::{Changeset, RepoPath};
use oaktree_crypto::{HybridSignature, ObjectId};
use oaktree_derive::TreeStager;
use oaktree_merge::{LandedChangeset, base_of, touched_paths};
use oaktree_storage::Transaction;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::BTreeSet;
use std::ops::ControlFlow;

const REVIEWS: &str = "repo.reviews";
const COMMENTS: &str = "repo.review_comments";
const VERDICTS: &str = "repo.verdicts";
const REVIEWED: &str = "repo.reviewed_changes";
const PROPOSED: &str = "repo.proposed_changes";
pub const VERDICT_DOMAIN: &[u8] = b"oaktree.review.verdict.v2";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ReviewState {
    Draft,
    Open,
    Landed,
    Closed,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Iteration {
    pub changes: Vec<ObjectId>,
    pub added_at_ns: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Review {
    pub number: u64,
    pub title: String,
    pub description: String,
    pub author: String,
    pub sponsor: String,
    pub by_agent: bool,
    pub branch: String,
    pub state: ReviewState,
    pub iterations: Vec<Iteration>,
    pub reviewers: BTreeSet<String>,
    pub comments: u64,
    pub landed: Vec<LandedChangeset>,
    pub created_at_ns: i64,
    pub updated_at_ns: i64,
}

impl Review {
    pub fn latest(&self) -> Result<&Iteration, PlatformError> {
        self.iterations
            .last()
            .ok_or_else(|| PlatformError::Conflict("this review has no changes".to_string()))
    }

    pub fn head(&self) -> Result<ObjectId, PlatformError> {
        self.latest()?
            .changes
            .last()
            .copied()
            .ok_or_else(|| PlatformError::Conflict("this review has no changes".to_string()))
    }

    fn iteration(&self, number: usize) -> Result<&Iteration, PlatformError> {
        number
            .checked_sub(1)
            .and_then(|index| self.iterations.get(index))
            .ok_or_else(|| PlatformError::NotFound(format!("version {number} of this review")))
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReviewComment {
    pub id: u64,
    pub author: String,
    pub body: String,
    pub path: Option<RepoPath>,
    pub line: Option<usize>,
    pub reply_to: Option<u64>,
    pub on_change: ObjectId,
    pub resolved_by: Option<String>,
    pub created_at_ns: i64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum VerdictKind {
    Approve,
    RequestChanges,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Verdict {
    pub reviewer: String,
    pub subject: Subject,
    pub agent: Option<AgentPassport>,
    pub is_person: bool,
    pub kind: VerdictKind,
    pub head: ObjectId,
    pub branch: String,
    pub note: String,
    pub signature: Option<HybridSignature>,
    pub given_at_ns: i64,
}

pub fn load_review(
    tx: &mut Transaction,
    repo_id: &str,
    number: u64,
) -> Result<Review, PlatformError> {
    tx.get(REVIEWS, &numbered(repo_id, number))?
        .ok_or_else(|| PlatformError::NotFound(format!("review {number}")))
}

fn proposed_place(repo_id: &str, branch: &str, head: &ObjectId) -> String {
    format!("{repo_id}/{}/{branch}", head.to_hex())
}

pub fn open_review_of(
    tx: &mut Transaction,
    repo_id: &str,
    branch: &str,
    changes: &[ObjectId],
) -> Result<Option<Review>, PlatformError> {
    let Some(head) = changes.last() else {
        return Ok(None);
    };
    let Some(number) = tx.get(PROPOSED, &proposed_place(repo_id, branch, head))? else {
        return Ok(None);
    };
    let review = load_review(tx, repo_id, number)?;
    let is_current = review.state == ReviewState::Open
        && review.branch == branch
        && review.latest()?.changes == changes;
    Ok(is_current.then_some(review))
}

fn save_review(tx: &mut Transaction, repo_id: &str, review: &Review) -> Result<(), PlatformError> {
    if review.state == ReviewState::Open {
        let place = proposed_place(repo_id, &review.branch, &review.head()?);
        tx.put(PROPOSED, &place, &review.number)?;
    }
    Ok(tx.put(REVIEWS, &numbered(repo_id, review.number), review)?)
}

pub fn verdicts(
    tx: &mut Transaction,
    repo_id: &str,
    number: u64,
) -> Result<Vec<Verdict>, PlatformError> {
    let prefix = format!("{}/", numbered(repo_id, number));
    let all: Vec<(String, Verdict)> = tx.list(VERDICTS, &prefix, None, usize::MAX)?;
    Ok(all.into_iter().map(|(_, verdict)| verdict).collect())
}

pub fn open_comments(
    tx: &mut Transaction,
    repo_id: &str,
    number: u64,
) -> Result<usize, PlatformError> {
    let prefix = format!("{}/", numbered(repo_id, number));
    let mut open = 0;
    tx.each(COMMENTS, &prefix, None, usize::MAX, |_, comment: ReviewComment, _| {
        open += usize::from(comment.reply_to.is_none() && comment.resolved_by.is_none());
        ControlFlow::Continue(())
    })?;
    Ok(open)
}

pub fn close_covered(
    tx: &mut Transaction,
    repo_id: &str,
    branch: &str,
    landed_by: Option<u64>,
    landed: &[LandedChangeset],
    now_ns: i64,
) -> Result<(), PlatformError> {
    for ids in landed {
        let place = proposed_place(repo_id, branch, &ids.submitted_id);
        let Some(number) = tx.get::<u64>(PROPOSED, &place)?.filter(|own| Some(*own) != landed_by) else {
            continue;
        };
        let review = load_review(tx, repo_id, number)?;
        let own: Vec<LandedChangeset> = landed
            .iter()
            .filter(|ids| review.latest().is_ok_and(|it| it.changes.contains(&ids.submitted_id)))
            .cloned()
            .collect();
        let is_whole = own.len() == review.latest()?.changes.len();
        if review.state == ReviewState::Open
            && review.branch == branch
            && is_whole
            && queue_entry(tx, repo_id, number)?.is_none()
        {
            mark_landed(tx, repo_id, number, &own, now_ns)?;
        }
    }
    Ok(())
}

pub fn mark_landed(
    tx: &mut Transaction,
    repo_id: &str,
    number: u64,
    landed: &[LandedChangeset],
    now_ns: i64,
) -> Result<Review, PlatformError> {
    let mut review = load_review(tx, repo_id, number)?;
    if review.state != ReviewState::Open {
        return Err(PlatformError::Conflict("this review is no longer open".to_string()));
    }
    review.state = ReviewState::Landed;
    review.landed = landed.to_vec();
    for ids in landed {
        tx.put(REVIEWED, &format!("{repo_id}/{}", ids.landed_id.to_hex()), &number)?;
    }
    review.updated_at_ns = now_ns;
    save_review(tx, repo_id, &review)?;
    Ok(review)
}

pub fn review_of_change(
    tx: &mut Transaction,
    repo_id: &str,
    change: &ObjectId,
) -> Result<Option<u64>, PlatformError> {
    Ok(tx.get(REVIEWED, &format!("{repo_id}/{}", change.to_hex()))?)
}

pub fn verdict_signing_bytes(
    repo_id: &str,
    number: u64,
    branch: &str,
    head: &ObjectId,
    kind: VerdictKind,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(96);
    for text in [repo_id, branch] {
        out.extend_from_slice(text.as_bytes());
        out.push(0);
    }
    out.extend_from_slice(&number.to_le_bytes());
    out.extend_from_slice(head.as_bytes());
    out.push(match kind {
        VerdictKind::Approve => 1,
        VerdictKind::RequestChanges => 2,
    });
    out
}

pub fn admit_changes<O>(cx: &mut Cx<'_, O>, changes: &[ObjectId]) -> Result<(), PlatformError>
where
    O: crate::operation::Operation<Scope = oaktree_auth::RepoRef>,
{
    let repo_id = cx.target().id.clone();
    let repo = require_repo(cx.tx, &repo_id)?;
    let stack = cx.service.load_stack(cx.tx, &repo_id, changes)?;
    cx.service.check_contents(cx.tx, cx.permit, &stack)?;
    cx.permit.check_writable(&touched_paths(cx.service.engine(), &stack)?)?;
    for changeset in &stack {
        cx.service.auth().verify_authorship(
            cx.tx,
            cx.permit.actor(),
            changeset,
            repo.policy.signed_changes,
            cx.now_ns,
        )?;
    }
    cx.service.admit_stack(cx.tx, &repo_id, &stack, cx.now_ns)?;
    if cx.permit.may(Permissions::LAND) {
        vouch_for_stack(cx.tx, &repo_id, &stack)?;
    }
    Ok(())
}

fn start_runs<O>(cx: &mut Cx<'_, O>, review: &Review) -> Result<(), PlatformError>
where
    O: crate::operation::Operation<Scope = oaktree_auth::RepoRef>,
{
    let repo = require_repo(cx.tx, &cx.permit.target().id)?;
    let base = base_of(cx.service.engine(), &review.latest()?.changes)?;
    let version = ReviewVersion {
        repo: &repo,
        number: review.number,
        branch: &review.branch,
        base: base.as_ref(),
        head: review.head()?,
        by: cx.permit.actor(),
        now_ns: cx.now_ns,
    };
    cx.service.start_review_runs(cx.tx, &version)?;
    Ok(())
}

operation! {
    "review.create" Post "/v1/repos/{org}/{repo}/reviews" "Ask for a review of uploaded changes"
    struct CreateReview {
        title: String,
        #[serde(default)]
        description: String,
        branch: String,
        #[schemars(description = "Change ids, oldest first")]
        changes: Vec<ObjectId>,
        #[serde(default)]
        reviewers: BTreeSet<String>,
        #[serde(default)]
        draft: bool,
        #[serde(default)]
        #[schemars(description = "Open it even if one of your reviews has some of these changes")]
        separate: bool,
    }
    repo Review => Review
}

impl Run for CreateReview {
    fn run(&self, cx: &mut Cx<'_, Self>) -> Result<Review, PlatformError> {
        check_title(&self.title)?;
        check_body(&self.description)?;
        let branch = branch_ref(&self.branch)?;
        let repo_id = cx.target().id.clone();
        for change in self.changes.iter().filter(|_| !self.separate) {
            let held = cx.tx.get::<u64>(PROPOSED, &proposed_place(&repo_id, &branch, change))?;
            let Some(number) = held else { continue };
            let other = load_review(cx.tx, &repo_id, number)?;
            if other.state == ReviewState::Open && other.author == cx.actor() && other.branch == branch {
                return Err(PlatformError::Conflict(format!(
                    "your review {number} already has some of these changes; upload a new version with \
                     'propose --review {number}', or open another with '--separate'"
                )));
            }
        }
        admit_changes(cx, &self.changes)?;
        let review = Review {
            number: next_number(cx.tx, &repo_id, "review")?,
            title: self.title.clone(),
            description: self.description.clone(),
            author: cx.actor().to_string(),
            sponsor: cx.permit.sponsor(),
            by_agent: !cx.permit.is_person(),
            branch,
            state: if self.draft {
                ReviewState::Draft
            } else {
                ReviewState::Open
            },
            iterations: vec![Iteration {
                changes: self.changes.clone(),
                added_at_ns: cx.now_ns,
            }],
            reviewers: self.reviewers.clone(),
            comments: 0,
            landed: Vec::new(),
            created_at_ns: cx.now_ns,
            updated_at_ns: cx.now_ns,
        };
        save_review(cx.tx, &repo_id, &review)?;
        cx.emit(
            "review.opened",
            json!({ "number": review.number, "title": review.title, "branch": review.branch }),
        )?;
        start_runs(cx, &review)?;
        Ok(review)
    }
}

operation! {
    "review.update" Patch "/v1/repos/{org}/{repo}/reviews/{number}"
    "Upload a new version of a review, edit it, close it or reopen it"
    struct UpdateReview {
        number: u64,
        #[serde(default)]
        #[schemars(description = "The new version's change ids, oldest first")]
        changes: Option<Vec<ObjectId>>,
        #[serde(default)]
        title: Option<String>,
        #[serde(default)]
        description: Option<String>,
        #[serde(default)]
        branch: Option<String>,
        #[serde(default)]
        reviewers: Option<BTreeSet<String>>,
        #[serde(default)]
        state: Option<ReviewState>,
    }
    repo Review => Review
}

impl Run for UpdateReview {
    fn run(&self, cx: &mut Cx<'_, Self>) -> Result<Review, PlatformError> {
        let repo_id = cx.target().id.clone();
        let mut review = load_review(cx.tx, &repo_id, self.number)?;
        let own = review.author == cx.actor() || review.sponsor == cx.permit.sponsor();
        if !own && !cx.permit.may(Permissions::ADMIN_REPO) {
            return Err(PlatformError::Blocked(format!(
                "only '{}' can change this review",
                review.author
            )));
        }
        if review.state == ReviewState::Landed {
            return Err(PlatformError::Conflict("this review has landed".to_string()));
        }
        if let Some(changes) = &self.changes {
            if !own {
                return Err(PlatformError::Blocked(
                    "only its author can upload a new version".to_string(),
                ));
            }
            admit_changes(cx, changes)?;
            review.iterations.push(Iteration {
                changes: changes.clone(),
                added_at_ns: cx.now_ns,
            });
        }
        if let Some(title) = &self.title {
            check_title(title)?;
            review.title.clone_from(title);
        }
        if let Some(description) = &self.description {
            check_body(description)?;
            review.description.clone_from(description);
        }
        if let Some(branch) = &self.branch {
            review.branch = branch_ref(branch)?;
        }
        if let Some(reviewers) = &self.reviewers {
            review.reviewers.clone_from(reviewers);
        }
        match self.state {
            Some(ReviewState::Landed) => {
                return Err(PlatformError::Validation(
                    "a review is marked as landed when it lands".to_string(),
                ));
            }
            Some(state) => review.state = state,
            None => {}
        }
        review.updated_at_ns = cx.now_ns;
        save_review(cx.tx, &repo_id, &review)?;
        if self.changes.is_some() || self.branch.is_some() || review.state != ReviewState::Open {
            let repo = require_repo(cx.tx, &repo_id)?;
            let now = cx.now_ns;
            let reason = "the review changed";
            cx.service.scheduler(cx.tx).leave_queue(&repo, self.number, reason, now)?;
        }
        cx.emit(
            "review.updated",
            json!({
                "number": review.number,
                "state": review.state,
                "versions": review.iterations.len(),
            }),
        )?;
        if review.state == ReviewState::Closed {
            let repo = require_repo(cx.tx, &repo_id)?;
            let now = cx.now_ns;
            cx.service.scheduler(cx.tx).cancel_matching(
                &repo,
                &lane(Trigger::Review, &Purpose::Review { number: self.number }, &review.branch),
                |_| true,
                "the review was closed",
                now,
            )?;
        } else if self.changes.is_some() || self.branch.is_some() {
            start_runs(cx, &review)?;
        }
        Ok(review)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WeighedVerdict {
    #[serde(flatten)]
    pub verdict: Verdict,
    pub does_not_count: Option<String>,
}

fn weigh<O>(cx: &mut Cx<'_, O>, review: &Review, given: Vec<Verdict>) -> Result<Vec<WeighedVerdict>, PlatformError>
where
    O: crate::operation::Operation<Scope = oaktree_auth::RepoRef>,
{
    if given.is_empty() {
        return Ok(Vec::new());
    }
    let repo_id = cx.target().id.clone();
    let changes = &review.latest()?.changes;
    let stack: Vec<Changeset> =
        changes.iter().map(|id| cx.service.cas().get_changeset(id)).collect::<Result<_, _>>()?;
    let repo = require_repo(cx.tx, &repo_id)?;
    let scales = Scales::new(cx.tx, repo, review, &stack)?;
    given
        .into_iter()
        .map(|verdict| {
            Ok(WeighedVerdict {
                does_not_count: scales.why_not(cx.tx, &verdict)?,
                verdict,
            })
        })
        .collect()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReviewDetail {
    pub review: Review,
    pub verdicts: Vec<WeighedVerdict>,
    pub checks: Vec<Check>,
    pub open_comments: usize,
    pub queue: Option<QueueEntry>,
}

operation! {
    "review.get" Get "/v1/repos/{org}/{repo}/reviews/{number}"
    "Show a review with its verdicts and checks"
    struct GetReview { number: u64 }
    repo ReadRepo => ReviewDetail
}

impl Run for GetReview {
    fn run(&self, cx: &mut Cx<'_, Self>) -> Result<ReviewDetail, PlatformError> {
        let repo_id = cx.target().id.clone();
        let review = load_review(cx.tx, &repo_id, self.number)?;
        let given = verdicts(cx.tx, &repo_id, self.number)?;
        Ok(ReviewDetail {
            verdicts: weigh(cx, &review, given)?,
            checks: checks_of(cx.tx, &repo_id, &review.head()?)?,
            open_comments: open_comments(cx.tx, &repo_id, self.number)?,
            queue: queue_entry(cx.tx, &repo_id, self.number)?,
            review,
        })
    }
}

operation! {
    "review.list" Get "/v1/repos/{org}/{repo}/reviews" "List reviews"
    struct ListReviews {
        #[serde(default)]
        state: Option<ReviewState>,
        #[serde(default)]
        author: Option<String>,
        #[serde(default)]
        reviewer: Option<String>,
        #[serde(default)]
        after: Option<String>,
        #[serde(default)]
        limit: Option<u32>,
    }
    repo ReadRepo => Page<Review>
}

impl Run for ListReviews {
    fn run(&self, cx: &mut Cx<'_, Self>) -> Result<Page<Review>, PlatformError> {
        let prefix = format!("{}/", cx.target().id);
        list_page(
            cx.tx,
            REVIEWS,
            &prefix,
            self.after.as_deref(),
            self.limit,
            |review: &Review| {
                self.state.is_none_or(|state| review.state == state)
                    && self.author.as_ref().is_none_or(|a| review.author == *a)
                    && self.reviewer.as_ref().is_none_or(|r| review.reviewers.contains(r))
            },
        )
    }
}

operation! {
    "review.diff" Get "/v1/repos/{org}/{repo}/reviews/{number}/diff"
    "Show what a review changes, or what changed between two of its versions"
    struct DiffReview {
        number: u64,
        #[serde(default)]
        #[schemars(description = "Compare with this earlier version instead of the base")]
        from_version: Option<usize>,
        #[serde(default)]
        #[schemars(description = "The version to show; the latest if left out")]
        to_version: Option<usize>,
    }
    repo ReadRepo => Vec<FileDiff>
}

impl Run for DiffReview {
    fn run(&self, cx: &mut Cx<'_, Self>) -> Result<Vec<FileDiff>, PlatformError> {
        let repo_id = cx.target().id.clone();
        let review = load_review(cx.tx, &repo_id, self.number)?;
        let to = match self.to_version {
            Some(number) => review.iteration(number)?,
            None => review.latest()?,
        };
        let Some(head) = to.changes.last() else {
            return Ok(Vec::new());
        };
        let base = match self.from_version {
            Some(number) => review.iteration(number)?.changes.last().copied(),
            None => base_of(cx.service.engine(), &to.changes)?,
        };
        diff_trees(cx.service, cx.permit, base.as_ref(), Some(head), &[])
    }
}

operation! {
    "review.comment" Post "/v1/repos/{org}/{repo}/reviews/{number}/comments"
    "Comment on a review, a file or a line"
    struct CommentOnReview {
        number: u64,
        body: String,
        #[serde(default)]
        path: Option<RepoPath>,
        #[serde(default)]
        line: Option<usize>,
        #[serde(default)]
        reply_to: Option<u64>,
    }
    repo Review => ReviewComment
}

impl Run for CommentOnReview {
    fn run(&self, cx: &mut Cx<'_, Self>) -> Result<ReviewComment, PlatformError> {
        check_body(&self.body)?;
        if let Some(path) = &self.path {
            cx.permit.check_readable(path)?;
        }
        let repo_id = cx.target().id.clone();
        let mut review = load_review(cx.tx, &repo_id, self.number)?;
        if let Some(path) = &self.path {
            check_place(cx.service, &review, path, self.line)?;
        }
        let place = numbered(&repo_id, self.number);
        if let Some(earlier) = self.reply_to
            && cx.tx.version_of(COMMENTS, &numbered(&place, earlier))?.is_none()
        {
            return Err(PlatformError::NotFound(format!("comment {earlier}")));
        }
        review.comments += 1;
        review.updated_at_ns = cx.now_ns;
        save_review(cx.tx, &repo_id, &review)?;
        let comment = ReviewComment {
            id: review.comments,
            author: cx.actor().to_string(),
            body: self.body.clone(),
            path: self.path.clone(),
            line: self.line,
            reply_to: self.reply_to,
            on_change: review.head()?,
            resolved_by: None,
            created_at_ns: cx.now_ns,
        };
        cx.tx.put(COMMENTS, &numbered(&place, comment.id), &comment)?;
        cx.emit("review.commented", json!({ "number": self.number, "comment": comment.id }))?;
        Ok(comment)
    }
}

fn check_place(
    service: &PlatformService,
    review: &Review,
    path: &RepoPath,
    line: Option<usize>,
) -> Result<(), PlatformError> {
    let stager = TreeStager::new(service.cas());
    let changes = &review.latest()?.changes;
    let mut sides: Vec<ObjectId> = changes.last().copied().into_iter().collect();
    sides.extend(base_of(service.engine(), changes)?);
    for side in sides {
        let tree = service.engine().derive_tree_manifest(&side)?;
        let Some(file) = stager.file_at(Some(&tree), path)? else {
            continue;
        };
        let Some(line) = line else { return Ok(()) };
        let (mut ended, mut last) = (0, b'\n');
        service.cas().read_blob(&file.blob_id, &mut |part| {
            ended += part.iter().filter(|byte| **byte == b'\n').count();
            last = part.last().copied().unwrap_or(last);
        })?;
        if (1..=ended + usize::from(last != b'\n')).contains(&line) {
            return Ok(());
        }
    }
    Err(PlatformError::Validation(match line {
        Some(line) => format!("this review has no line {line} in '{path}'"),
        None => format!("this review has no file '{path}'"),
    }))
}

operation! {
    "review.resolve_comment" Patch "/v1/repos/{org}/{repo}/reviews/{number}/comments/{id}"
    "Mark a comment as resolved or open again"
    struct ResolveComment {
        number: u64,
        id: u64,
        #[serde(default = "yes")]
        resolved: bool,
    }
    repo Review => ReviewComment
}

fn yes() -> bool {
    true
}

impl Run for ResolveComment {
    fn run(&self, cx: &mut Cx<'_, Self>) -> Result<ReviewComment, PlatformError> {
        let repo_id = cx.target().id.clone();
        let review = load_review(cx.tx, &repo_id, self.number)?;
        let place = numbered(&numbered(&repo_id, self.number), self.id);
        let mut comment: ReviewComment = cx
            .tx
            .get(COMMENTS, &place)?
            .ok_or_else(|| PlatformError::NotFound(format!("comment {}", self.id)))?;
        let involved = [&comment.author, &review.author].contains(&&cx.actor().to_string());
        if !involved && !cx.permit.may(Permissions::WRITE_REPO) {
            return Err(PlatformError::Blocked(
                "only people working on this review can resolve comments".to_string(),
            ));
        }
        comment.resolved_by = self.resolved.then(|| cx.actor().to_string());
        cx.tx.put(COMMENTS, &place, &comment)?;
        Ok(comment)
    }
}

operation! {
    "review.list_comments" Get "/v1/repos/{org}/{repo}/reviews/{number}/comments"
    "Read the comments on a review"
    struct ListReviewComments {
        number: u64,
        #[serde(default)]
        after: Option<String>,
        #[serde(default)]
        limit: Option<u32>,
    }
    repo ReadRepo => Page<ReviewComment>
}

impl Run for ListReviewComments {
    fn run(&self, cx: &mut Cx<'_, Self>) -> Result<Page<ReviewComment>, PlatformError> {
        let prefix = format!("{}/", numbered(&cx.target().id, self.number));
        let permit = cx.permit;
        list_page(
            cx.tx,
            COMMENTS,
            &prefix,
            self.after.as_deref(),
            self.limit,
            |comment: &ReviewComment| comment.path.as_ref().is_none_or(|p| permit.can_read(p)),
        )
    }
}

operation! {
    "review.verdict" Post "/v1/repos/{org}/{repo}/reviews/{number}/verdict"
    "Approve a review or ask for changes"
    struct GiveVerdict {
        number: u64,
        verdict: VerdictKind,
        #[schemars(description = "The newest change you looked at")]
        head: ObjectId,
        #[serde(default)]
        note: String,
        #[serde(default)]
        signature: Option<HybridSignature>,
    }
    repo Approve => WeighedVerdict
}

impl Run for GiveVerdict {
    fn run(&self, cx: &mut Cx<'_, Self>) -> Result<WeighedVerdict, PlatformError> {
        check_body(&self.note)?;
        let repo_id = cx.target().id.clone();
        let repo = require_repo(cx.tx, &repo_id)?;
        let review = load_review(cx.tx, &repo_id, self.number)?;
        if review.state != ReviewState::Open {
            return Err(PlatformError::Conflict("this review is not open".to_string()));
        }
        if review.head()? != self.head {
            return Err(PlatformError::Conflict(
                "a newer version was uploaded; look at it before deciding".to_string(),
            ));
        }
        if self.verdict == VerdictKind::Approve && review.author == cx.actor() {
            return Err(PlatformError::Blocked("you can't approve your own review".to_string()));
        }
        match &self.signature {
            Some(signature) => {
                let bytes = verdict_signing_bytes(
                    &repo_id,
                    self.number,
                    &review.branch,
                    &self.head,
                    self.verdict,
                );
                let actor = cx.actor().to_string();
                let key = cx.service.auth().signing_key_of(
                    cx.tx,
                    &actor,
                    &signature.key_id,
                    cx.now_ns,
                )?;
                key.verify(VERDICT_DOMAIN, &bytes, signature)?;
            }
            None if repo.policy.signed_approvals => {
                return Err(PlatformError::Blocked(
                    "this repository only accepts signed verdicts".to_string(),
                ));
            }
            None => {}
        }
        let verdict = Verdict {
            reviewer: cx.actor().to_string(),
            subject: cx.permit.subject().clone(),
            agent: cx.permit.agent().cloned(),
            is_person: cx.permit.is_person(),
            kind: self.verdict,
            head: self.head,
            branch: review.branch.clone(),
            note: self.note.clone(),
            signature: self.signature.clone(),
            given_at_ns: cx.now_ns,
        };
        let place = format!("{}/{}", numbered(&repo_id, self.number), verdict.reviewer);
        cx.tx.put(VERDICTS, &place, &verdict)?;
        cx.emit(
            "review.verdict",
            json!({ "number": self.number, "verdict": verdict.kind, "head": self.head }),
        )?;
        weigh(cx, &review, vec![verdict])?
            .pop()
            .ok_or_else(|| PlatformError::NotFound("the verdict".to_string()))
    }
}

operation! {
    "review.land" Post "/v1/repos/{org}/{repo}/reviews/{number}/land"
    "Land an approved review"
    struct LandReview { number: u64 }
    repo Land => LandReport, ByItself
}

impl Run for LandReview {
    fn run(&self, cx: &mut Cx<'_, Self>) -> Result<LandReport, PlatformError> {
        let repo_id = cx.target().id.clone();
        let review = load_review(cx.tx, &repo_id, self.number)?;
        if review.state == ReviewState::Landed {
            return Ok(LandReport::AlreadyLanded {
                changes: review.landed,
            });
        }
        if review.state != ReviewState::Open {
            return Err(PlatformError::Conflict("this review is not open".to_string()));
        }
        let stack = cx
            .service
            .load_stack(cx.tx, &repo_id, &review.latest()?.changes)?;
        let landing = StackLanding {
            org: self.org.clone(),
            repo: self.repo.clone(),
            target_ref: review.branch.clone(),
            stack,
            submitted_by: review.author,
            via: Via::Request,
            review: Some(self.number),
            dry_run: cx.dry_run,
        };
        cx.service.land(cx.caller, &landing, cx.now_ns)
    }
}
