use crate::{PlatformError, PlatformService};
use crate::directory::check_shown_name;
use crate::operation::{Cx, Page, Run, list_page};
use crate::reviews::load_review;
use oaktree_auth::{Permissions, active_account};
use oaktree_core::validate_clean_text;
use oaktree_crypto::ObjectId;
use oaktree_storage::Transaction;
use serde_json::json;
use std::collections::BTreeSet;
pub use oaktree_api::issues::*;

const ISSUES: &str = "repo.issues";
const COMMENTS: &str = "repo.issue_comments";
const CAMPAIGNS: &str = "repo.campaigns";
const NUMBERS: &str = "repo.numbers";
const LONGEST_TITLE: usize = 512;
const LONGEST_BODY: usize = 256 * 1024;

pub fn numbered(repo_id: &str, number: u64) -> String {
    format!("{repo_id}/{number:012}")
}

pub fn next_number(
    tx: &mut Transaction,
    repo_id: &str,
    what: &str,
) -> Result<u64, PlatformError> {
    Ok(tx.next_number(NUMBERS, &format!("{repo_id}/{what}"))?)
}

pub fn check_title(title: &str) -> Result<(), PlatformError> {
    if title.trim().is_empty() {
        return Err(PlatformError::Validation("a title is needed".to_string()));
    }
    validate_clean_text(title, LONGEST_TITLE)?;
    if title.contains(['\n', '\r', '\t']) {
        return Err(PlatformError::Validation("a title is one line".to_string()));
    }
    Ok(())
}

pub fn check_body(body: &str) -> Result<(), PlatformError> {
    validate_clean_text(body, LONGEST_BODY)?;
    Ok(())
}

fn load_issue(tx: &mut Transaction, repo_id: &str, number: u64) -> Result<Issue, PlatformError> {
    tx.get(ISSUES, &numbered(repo_id, number))?
        .ok_or_else(|| PlatformError::NotFound(format!("issue {number}")))
}

fn check_assignees(tx: &mut Transaction, names: &BTreeSet<String>) -> Result<(), PlatformError> {
    for name in names {
        active_account(tx, name)?;
    }
    Ok(())
}

impl Run<PlatformService> for CreateIssue {
    fn run(&self, cx: &mut Cx<'_, Self>) -> Result<Issue, PlatformError> {
        check_title(&self.title)?;
        check_body(&self.body)?;
        for name in self.labels.iter().chain(&self.milestone) {
            check_shown_name(name)?;
        }
        let triage = cx.permit.may(Permissions::READ_ORG);
        let sorted = !(self.labels.is_empty() && self.assignees.is_empty() && self.milestone.is_none());
        if sorted && !triage {
            return Err(PlatformError::Blocked(
                "only members can set labels, assignees or milestones".to_string(),
            ));
        }
        check_assignees(cx.tx, &self.assignees)?;
        let repo_id = cx.target().id.clone();
        let issue = Issue {
            number: next_number(cx.tx, &repo_id, "issue")?,
            title: self.title.clone(),
            body: self.body.clone(),
            author: cx.actor().to_string(),
            state: IssueState::Open,
            labels: self.labels.clone(),
            assignees: self.assignees.clone(),
            milestone: self.milestone.clone(),
            closed_by: None,
            fixed_by: Vec::new(),
            comments: 0,
            created_at_ns: cx.now_ns,
            updated_at_ns: cx.now_ns,
            closed_at_ns: None,
        };
        cx.tx.put(ISSUES, &numbered(&repo_id, issue.number), &issue)?;
        cx.emit("issue.opened", json!({ "number": issue.number, "title": issue.title }))?;
        Ok(issue)
    }
}

impl Run<PlatformService> for GetIssue {
    fn run(&self, cx: &mut Cx<'_, Self>) -> Result<Issue, PlatformError> {
        let repo_id = cx.target().id.clone();
        load_issue(cx.tx, &repo_id, self.number)
    }
}

impl Run<PlatformService> for ListIssues {
    fn run(&self, cx: &mut Cx<'_, Self>) -> Result<Page<Issue>, PlatformError> {
        let prefix = format!("{}/", cx.target().id);
        list_page(
            cx.tx,
            ISSUES,
            &prefix,
            self.after.as_deref(),
            self.limit,
            |issue: &Issue| {
                self.state.is_none_or(|state| issue.state == state)
                    && self.label.as_ref().is_none_or(|l| issue.labels.contains(l))
                    && self.assignee.as_ref().is_none_or(|a| issue.assignees.contains(a))
            },
        )
    }
}

impl Run<PlatformService> for UpdateIssue {
    fn run(&self, cx: &mut Cx<'_, Self>) -> Result<Issue, PlatformError> {
        let repo_id = cx.target().id.clone();
        let mut issue = load_issue(cx.tx, &repo_id, self.number)?;
        let member = cx.permit.may(Permissions::READ_ORG);
        let sorting =
            self.labels.is_some() || self.assignees.is_some() || self.milestone.is_some();
        if !member && (issue.author != cx.actor() || sorting) {
            return Err(PlatformError::Blocked(
                "only members can change this issue".to_string(),
            ));
        }
        if let Some(title) = &self.title {
            check_title(title)?;
            issue.title.clone_from(title);
        }
        if let Some(body) = &self.body {
            check_body(body)?;
            issue.body.clone_from(body);
        }
        if let Some(assignees) = &self.assignees {
            check_assignees(cx.tx, assignees)?;
            issue.assignees.clone_from(assignees);
        }
        for name in self.labels.iter().flatten().chain(self.milestone.iter().filter(|m| !m.is_empty())) {
            check_shown_name(name)?;
        }
        if let Some(labels) = &self.labels {
            issue.labels.clone_from(labels);
        }
        if let Some(milestone) = &self.milestone {
            issue.milestone = Some(milestone.clone()).filter(|m| !m.is_empty());
        }
        if let Some(state) = self.state.filter(|state| *state != issue.state) {
            issue.state = state;
            let is_closed = state == IssueState::Closed;
            issue.closed_at_ns = is_closed.then_some(cx.now_ns);
            issue.closed_by = is_closed.then(|| cx.actor().to_string());
        }
        issue.updated_at_ns = cx.now_ns;
        cx.tx.put(ISSUES, &numbered(&repo_id, self.number), &issue)?;
        cx.emit("issue.updated", json!({ "number": issue.number, "state": issue.state }))?;
        Ok(issue)
    }
}

impl Run<PlatformService> for CommentOnIssue {
    fn run(&self, cx: &mut Cx<'_, Self>) -> Result<Comment, PlatformError> {
        check_body(&self.body)?;
        let repo_id = cx.target().id.clone();
        let mut issue = load_issue(cx.tx, &repo_id, self.number)?;
        issue.comments += 1;
        issue.updated_at_ns = cx.now_ns;
        let place = numbered(&repo_id, self.number);
        cx.tx.put(ISSUES, &place, &issue)?;
        let comment = Comment {
            id: issue.comments,
            author: cx.actor().to_string(),
            body: self.body.clone(),
            created_at_ns: cx.now_ns,
            edited_at_ns: None,
        };
        cx.tx.put(COMMENTS, &numbered(&place, comment.id), &comment)?;
        cx.emit("issue.commented", json!({ "number": self.number, "comment": comment.id }))?;
        Ok(comment)
    }
}

impl Run<PlatformService> for EditIssueComment {
    fn run(&self, cx: &mut Cx<'_, Self>) -> Result<Comment, PlatformError> {
        check_body(&self.body)?;
        let place = numbered(&numbered(&cx.target().id, self.number), self.id);
        let mut comment: Comment = cx
            .tx
            .get(COMMENTS, &place)?
            .ok_or_else(|| PlatformError::NotFound(format!("comment {}", self.id)))?;
        if comment.author != cx.actor() {
            return Err(PlatformError::Blocked("you can only edit your own comments".to_string()));
        }
        comment.body.clone_from(&self.body);
        comment.edited_at_ns = Some(cx.now_ns);
        cx.tx.put(COMMENTS, &place, &comment)?;
        Ok(comment)
    }
}

impl Run<PlatformService> for ListIssueComments {
    fn run(&self, cx: &mut Cx<'_, Self>) -> Result<Page<Comment>, PlatformError> {
        let prefix = format!("{}/", numbered(&cx.target().id, self.number));
        list_page(cx.tx, COMMENTS, &prefix, self.after.as_deref(), self.limit, |_| true)
    }
}

pub fn closing_references(text: &str) -> BTreeSet<u64> {
    let lower = text.to_ascii_lowercase();
    ["fixes #", "closes #", "resolves #"]
        .iter()
        .flat_map(|keyword| lower.match_indices(keyword).map(move |(at, _)| at + keyword.len()))
        .filter_map(|start| {
            let digits: String = lower[start..].chars().take_while(char::is_ascii_digit).collect();
            digits.parse().ok()
        })
        .collect()
}

pub fn close_referenced(
    tx: &mut Transaction,
    repo_id: &str,
    text: &str,
    (by, changeset): (&str, ObjectId),
    now_ns: i64,
) -> Result<(), PlatformError> {
    for number in closing_references(text) {
        let place = numbered(repo_id, number);
        let Some(mut issue) = tx.get::<Issue>(ISSUES, &place)? else {
            continue;
        };
        issue.state = IssueState::Closed;
        issue.closed_at_ns = Some(now_ns);
        issue.closed_by = Some(by.to_string());
        issue.updated_at_ns = now_ns;
        if !issue.fixed_by.contains(&changeset) {
            issue.fixed_by.push(changeset);
        }
        tx.put(ISSUES, &place, &issue)?;
    }
    Ok(())
}

impl Run<PlatformService> for SetCampaign {
    fn run(&self, cx: &mut Cx<'_, Self>) -> Result<Campaign, PlatformError> {
        check_title(&self.title)?;
        check_body(&self.objective)?;
        if !cx.permit.may(Permissions::READ_ORG) {
            return Err(PlatformError::Blocked("only members can run campaigns".to_string()));
        }
        let repo_id = cx.target().id.clone();
        for number in &self.issues {
            load_issue(cx.tx, &repo_id, *number)?;
        }
        for number in &self.reviews {
            load_review(cx.tx, &repo_id, *number)?;
        }
        let before: Option<Campaign> = match self.number {
            Some(number) => Some(
                cx.tx
                    .get(CAMPAIGNS, &numbered(&repo_id, number))?
                    .ok_or_else(|| PlatformError::NotFound(format!("campaign {number}")))?,
            ),
            None => None,
        };
        let (number, coordinator, created_at_ns) = match before {
            Some(held) => (held.number, held.coordinator, held.created_at_ns),
            None => (
                next_number(cx.tx, &repo_id, "campaign")?,
                cx.actor().to_string(),
                cx.now_ns,
            ),
        };
        let campaign = Campaign {
            number,
            title: self.title.clone(),
            objective: self.objective.clone(),
            coordinator,
            issues: self.issues.clone(),
            reviews: self.reviews.clone(),
            created_at_ns,
        };
        cx.tx.put(CAMPAIGNS, &numbered(&repo_id, number), &campaign)?;
        Ok(campaign)
    }
}

impl Run<PlatformService> for ListCampaigns {
    fn run(&self, cx: &mut Cx<'_, Self>) -> Result<Page<Campaign>, PlatformError> {
        let prefix = format!("{}/", cx.target().id);
        list_page(cx.tx, CAMPAIGNS, &prefix, self.after.as_deref(), self.limit, |_| true)
    }
}
