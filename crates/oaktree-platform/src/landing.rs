use crate::breakages::{LandingRecord, record_landing};
use crate::checks::{CheckState, require_passed};
use crate::comment_only::only_comments_changed;
use crate::directory::grant_on_repo;
use crate::issues::close_referenced;
use crate::leases::{Places, blocking_lease};
use crate::merge_queue::left_by_landing;
use crate::objects::{add_to_pool, admit, is_vouched, vouch};
use crate::operation::{Cx, Page, Run, emit_event, list_page};
use crate::pipeline_spec::Trigger;
use crate::pipelines::{Purpose, Scheduler, Start, lane};
use crate::orgs::{AgentPolicy, load_team, require_org};
use crate::repos::{Repo, branch_ref, require_repo};
use crate::reviews::{
    Review, Verdict, VerdictKind, close_covered, load_review, mark_landed, open_comments, open_review_of, verdicts,
};
use crate::{PlatformError, PlatformService, operation};
use oaktree_auth::{
    AuthError, Caller, Identity, Land, Permissions, Permit, RepoName, RepoRef, Subject,
    SecretSearch, audit_permit, load_account, require_signature,
};
use oaktree_core::{Changeset, RepoPath};
use oaktree_derive::DerivationEngine;
use oaktree_crypto::{ObjectId};
use oaktree_derive::TreeStager;
use oaktree_merge::{
    Attachment, LandOutcome, LandReceipt, LandRequest, LandedChangeset, MergeError,
    PathConflict, base_of, touched_paths,
};
use oaktree_storage::Transaction;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::sync::Arc;

const LARGEST_COMPARED: u64 = 4 << 20;
const LANDED: &str = "repo.landed";
const CONTRIBUTIONS: &str = "repo.contributions";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Via {
    Request,
    Queue { batch: u64 },
    Repair,
}

#[derive(Clone)]
pub struct StackLanding {
    pub org: String,
    pub repo: String,
    pub target_ref: String,
    pub stack: Vec<Changeset>,
    pub submitted_by: String,
    pub via: Via,
    pub review: Option<u64>,
    pub dry_run: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum LandReport {
    Landed {
        receipt: LandReceipt,
    },
    AlreadyLanded {
        changes: Vec<LandedChangeset>,
    },
    Ready {
        onto: Option<ObjectId>,
        needs_rebase: bool,
        files_changed: usize,
        changes: usize,
    },
    Conflicted {
        tip: Option<ObjectId>,
        conflicts: Vec<PathConflict>,
        reason: Option<String>,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct Contribution {
    pub change: ObjectId,
    pub actor: String,
    pub sponsor: String,
    pub model: Option<String>,
    pub landed_by: String,
    pub branch: String,
    pub files: usize,
    pub message: String,
    pub landed_at_ns: i64,
}

fn approvals_of(needed: usize) -> String {
    if needed == 1 { "1 approval".to_string() } else { format!("{needed} approvals") }
}

fn blocked(reason: impl Into<String>) -> PlatformError {
    PlatformError::Blocked(reason.into())
}

fn landed_place(repo_id: &str, target_ref: &str, id: &ObjectId) -> String {
    format!("{repo_id}/{}/{target_ref}", id.to_hex())
}

struct Branch<'a> {
    engine: &'a DerivationEngine,
    repo_id: &'a str,
    target_ref: &'a str,
    tip: Option<ObjectId>,
}

impl Branch<'_> {
    fn landed(
        &self,
        tx: &mut Transaction,
        submitted: &ObjectId,
    ) -> Result<Option<ObjectId>, PlatformError> {
        let place = landed_place(self.repo_id, self.target_ref, submitted);
        let (Some(tip), Some(landed)) = (self.tip, tx.get::<ObjectId>(LANDED, &place)?) else {
            return Ok(None);
        };
        let is_there = landed == tip || self.engine.is_ancestor(&landed, &tip)?;
        Ok(is_there.then_some(landed))
    }
}

pub fn landed_as(
    engine: &DerivationEngine,
    tx: &mut Transaction,
    repo_id: &str,
    branch: (&str, ObjectId),
    submitted: &ObjectId,
) -> Result<Option<ObjectId>, PlatformError> {
    let (name, tip) = branch;
    let Ok(target) = branch_ref(name) else {
        return Ok(None);
    };
    Branch { engine, repo_id, target_ref: &target, tip: Some(tip) }.landed(tx, submitted)
}

fn already_landed(
    engine: &DerivationEngine,
    tx: &mut Transaction,
    repo_id: &str,
    landing: &StackLanding,
    tip: Option<ObjectId>,
) -> Result<Option<Vec<LandedChangeset>>, PlatformError> {
    let branch = Branch { engine, repo_id, target_ref: &landing.target_ref, tip };
    let mut changes = Vec::with_capacity(landing.stack.len());
    for changeset in &landing.stack {
        let submitted_id = changeset.changeset_id();
        match branch.landed(tx, &submitted_id)? {
            Some(landed_id) => changes.push(LandedChangeset {
                submitted_id,
                landed_id,
            }),
            None => return Ok(None),
        }
    }
    Ok(Some(changes))
}

fn as_merge_error(error: PlatformError) -> MergeError {
    match error {
        PlatformError::Storage(inner) | PlatformError::Auth(AuthError::Storage(inner)) => {
            inner.into()
        }
        PlatformError::Merge(inner) => inner,
        other => MergeError::Refused(other.to_string()),
    }
}

#[derive(Clone, Default)]
pub struct Touched {
    pub paths: BTreeSet<RepoPath>,
    pub comment_only: BTreeSet<RepoPath>,
}

pub struct Examined {
    pub permit: Permit<Land, RepoRef>,
    pub repo: Repo,
    pub touched: Touched,
    pub stack: Vec<Changeset>,
    pub starts_at: Option<ObjectId>,
}

pub enum Examination {
    Fine(Box<Examined>),
    AlreadyLanded(Vec<LandedChangeset>),
}

struct Gate<'a> {
    service: &'a PlatformService,
    permit: &'a Permit<Land, RepoRef>,
    landing: &'a StackLanding,
    repo: &'a Repo,
    now_ns: i64,
}

pub struct Scales {
    repo: Repo,
    agents: AgentPolicy,
    head: ObjectId,
    branch: String,
    authors: BTreeSet<String>,
    sponsor: String,
    by_agent: bool,
}

impl Scales {
    pub fn new(
        tx: &mut Transaction,
        repo: Repo,
        review: &Review,
        stack: &[Changeset],
    ) -> Result<Self, PlatformError> {
        let mut authors = BTreeSet::from([review.author.clone()]);
        for changeset in stack {
            authors.insert(changeset.author.clone());
            for contributor in changeset.decode_contributors()? {
                authors.insert(contributor.contribution.contributor_id);
            }
        }
        Ok(Self {
            agents: require_org(tx, &repo.org_id)?.agent_policy,
            head: review.head()?,
            branch: review.branch.clone(),
            sponsor: review.sponsor.clone(),
            by_agent: review.by_agent,
            authors,
            repo,
        })
    }

    pub fn why_not(
        &self,
        tx: &mut Transaction,
        verdict: &Verdict,
    ) -> Result<Option<String>, PlatformError> {
        if verdict.head != self.head {
            return Ok(Some("a newer version was uploaded since".to_string()));
        }
        if verdict.branch != self.branch {
            let was_for = verdict.branch.trim_start_matches("heads/");
            return Ok(Some(format!("it was given when these changes were meant for '{was_for}'")));
        }
        if verdict.kind != VerdictKind::Approve {
            return Ok(None);
        }
        let who = &verdict.reviewer;
        if !verdict.is_person && !self.agents.approvals_count {
            return Ok(Some("approvals by agents don't count in this organization".to_string()));
        }
        if self.authors.contains(who) {
            return Ok(Some(format!("'{who}' wrote part of these changes; someone else has to approve")));
        }
        let agent_involved = verdict.agent.is_some() || self.by_agent;
        let must_differ = self.repo.policy.independent_reviewer
            || (self.agents.approvals_need_other_sponsor && agent_involved);
        if must_differ && verdict.subject.key() == self.sponsor {
            return Ok(Some(format!(
                "these changes were made in the name of '{who}'; someone else has to approve"
            )));
        }
        let who = Identity {
            subject: &verdict.subject,
            agent: verdict.agent.as_ref(),
            via_installation: None,
        };
        if let Subject::Account { id } = &verdict.subject
            && load_account(tx, id)?.is_none_or(|account| account.disabled)
        {
            return Ok(Some("that account was stopped".to_string()));
        }
        let grant = grant_on_repo(tx, &who, &self.repo)?;
        Ok((!grant.permissions.contains(Permissions::APPROVE))
            .then(|| "they may no longer approve here".to_string()))
    }
}

struct Approvals {
    everyone: BTreeSet<String>,
    people: BTreeSet<String>,
}

pub fn require_signed_line(
    engine: &DerivationEngine,
    tx: &mut Transaction,
    repo: &Repo,
    head: &ObjectId,
    held: Option<ObjectId>,
) -> Result<(), PlatformError> {
    if !repo.policy.signed_changes {
        return Ok(());
    }
    let usual = tx.ref_target(&repo.id, &branch_ref(&repo.default_branch)?)?;
    let known: Vec<ObjectId> = usual.into_iter().chain(held).collect();
    for id in engine.ahead_of(head, &known)? {
        require_signature(&engine.cas().get_changeset(&id)?, true)?;
    }
    Ok(())
}

impl PlatformService {
    pub fn examine(
        &self,
        caller: &Caller,
        landing: &StackLanding,
        now_ns: i64,
    ) -> Result<Examination, PlatformError> {
        self.catalog().look(|tx| {
            let name = RepoName {
                org: &landing.org,
                repo: &landing.repo,
            };
            let permit = self.auth().authorize::<Land, RepoRef>(tx, caller, name, now_ns)?;
            let repo = require_repo(tx, &permit.target().id)?;
            let tip = tx.ref_target(&repo.id, &landing.target_ref)?;
            if let Some(changes) = already_landed(self.engine(), tx, &repo.id, landing, tip)? {
                return Ok(Examination::AlreadyLanded(changes));
            }
            let gate = Gate {
                service: self,
                permit: &permit,
                landing,
                repo: &repo,
                now_ns,
            };
            self.check_contents(tx, &permit, &landing.stack)?;
            gate.check_secrets()?;
            let touched = gate.touched()?;
            gate.check_rules(tx, &touched)?;
            gate.verify_authors(tx)?;
            let ids: Vec<ObjectId> = landing.stack.iter().map(Changeset::changeset_id).collect();
            let starts_at = match base_of(self.engine(), &ids)? {
                Some(base)
                    if !repo.is_protected(&landing.target_ref) && is_vouched(tx, &repo.id, &base)? =>
                {
                    if tip.is_none() {
                        require_signed_line(self.engine(), tx, &repo, &base, None)?;
                    }
                    Some(base)
                }
                _ => None,
            };
            Ok(Examination::Fine(Box::new(Examined {
                permit,
                repo,
                touched,
                stack: landing.stack.clone(),
                starts_at,
            })))
        })
    }

    pub fn land(
        &self,
        caller: &Caller,
        landing: &StackLanding,
        now_ns: i64,
    ) -> Result<LandReport, PlatformError> {
        let examination = self.examine(caller, landing, now_ns)?;
        self.land_examined(caller, landing, examination, now_ns)
    }

    pub fn land_examined(
        &self,
        caller: &Caller,
        landing: &StackLanding,
        examination: Examination,
        now_ns: i64,
    ) -> Result<LandReport, PlatformError> {
        let Examined {
            permit,
            repo,
            touched,
            stack,
            starts_at,
        } = match examination {
            Examination::Fine(examined) => *examined,
            Examination::AlreadyLanded(changes) => {
                return Ok(LandReport::AlreadyLanded { changes });
            }
        };
        let request = LandRequest {
            repo_ns: repo.id.clone(),
            target_ref: landing.target_ref.clone(),
            starts_at,
            stack,
            principal: permit.actor().to_string(),
            landed_at_ns: now_ns,
            dry_run: landing.dry_run,
            attachment: Some(self.landing_attachment(caller, landing, touched, now_ns)),
        };
        let result = self
            .landing()
            .land_with_policy(request, &repo.policy.landing_policy());
        Ok(match result {
            Ok(LandOutcome::Landed(receipt)) => {
                if let Some(first) = receipt.landed_stack.first() {
                    let before = self.engine().position(&first.landed_id)?.parents;
                    self.landings()
                        .note(&repo.id, &landing.target_ref, before.first().copied());
                }
                LandReport::Landed { receipt }
            }
            Ok(LandOutcome::DryRunReady {
                predicted_parent,
                would_auto_rebase,
                touched_paths,
            }) => LandReport::Ready {
                onto: predicted_parent,
                needs_rebase: would_auto_rebase,
                files_changed: touched_paths,
                changes: landing.stack.len(),
            },
            Ok(LandOutcome::Conflicted {
                current_tip,
                conflicts,
                fence_violation,
            }) => LandReport::Conflicted {
                tip: current_tip,
                conflicts: conflicts
                    .into_iter()
                    .filter(|conflict| permit.can_read(conflict.path()))
                    .map(PathConflict::from_the_other_side)
                    .collect(),
                reason: fence_violation,
            },
            Err(MergeError::Refused(reason)) => {
                let landed = self.catalog().look(|tx| {
                    let tip = tx.ref_target(&repo.id, &landing.target_ref)?;
                    already_landed(self.engine(), tx, &repo.id, landing, tip)
                })?;
                match landed {
                    Some(changes) => LandReport::AlreadyLanded { changes },
                    None => return Err(blocked(reason)),
                }
            }
            Err(other) => return Err(other.into()),
        })
    }

    pub fn landing_attachment(
        &self,
        caller: &Caller,
        landing: &StackLanding,
        touched: Touched,
        now_ns: i64,
    ) -> Attachment {
        let auth = Arc::clone(self.auth());
        let engine = Arc::clone(self.engine());
        let caller = caller.clone();
        let landing = landing.clone();
        Arc::new(move |tx, landed| {
            let record = |tx: &mut Transaction| -> Result<(), PlatformError> {
                let name = RepoName {
                    org: &landing.org,
                    repo: &landing.repo,
                };
                let permit = auth.authorize::<Land, RepoRef>(tx, &caller, name, now_ns)?;
                let repo = require_repo(tx, &permit.target().id)?;
                if already_landed(&engine, tx, &repo.id, &landing, landed.parent)?.is_some() {
                    return Err(blocked("this was landed already"));
                }
                for changeset in &landing.stack {
                    require_signature(changeset, repo.policy.signed_changes)?;
                }
                if let Some(base) = &landed.starts_at {
                    if repo.is_protected(&landing.target_ref) || !is_vouched(tx, &repo.id, base)? {
                        return Err(blocked("the branch was removed or protected meanwhile; try again"));
                    }
                    require_signed_line(&engine, tx, &repo, base, None)?;
                }
                Rules {
                    permit: &permit,
                    landing: &landing,
                    repo: &repo,
                    now_ns,
                }
                .check(tx, &touched)?;
                add_to_pool(tx, &repo.id, landed.objects, now_ns)?;
                let ids = || landed.stack.iter().flat_map(|c| [c.submitted_id, c.landed_id]);
                admit(tx, &repo.id, ids())?;
                let has_vouched_base = match &landed.parent {
                    Some(tip) => is_vouched(tx, &repo.id, tip)?,
                    None => true,
                };
                if has_vouched_base {
                    vouch(tx, &repo.id, ids())?;
                }
                record_contributions(tx, &permit, &landing, landed.stack, now_ns)?;
                let Some(last) = landed.stack.last() else {
                    return Ok(());
                };
                let mut text: String = landing
                    .stack
                    .iter()
                    .map(|c| c.message.as_str())
                    .collect::<Vec<_>>()
                    .join("\n");
                close_covered(
                    tx,
                    &repo.id,
                    &landing.target_ref,
                    landing.review,
                    landed.stack,
                    now_ns,
                )?;
                if let Some(number) = landing.review {
                    let review = mark_landed(tx, &repo.id, number, landed.stack, now_ns)?;
                    text = format!("{text}\n{}\n{}", review.title, review.description);
                    if let Via::Queue { batch } = landing.via {
                        left_by_landing(tx, &repo.id, &landing.target_ref, batch, number)?;
                    }
                }
                let step = LandingRecord {
                    branch: landing.target_ref.clone(),
                    head: last.landed_id,
                    parent: landed.parent,
                    changes: landed.stack.iter().map(|ids| ids.landed_id).collect(),
                    review: landing.review,
                    by: permit.actor().to_string(),
                    at_ns: now_ns,
                };
                record_landing(tx, &repo.id, &step)?;
                if landing.target_ref == format!("heads/{}", repo.default_branch) {
                    let by = (permit.actor(), last.landed_id);
                    close_referenced(tx, &repo.id, &text, by, now_ns)?;
                }
                let detail = json!({
                    "branch": landing.target_ref,
                    "changes": landed.stack,
                    "tree": landed.tree_id,
                    "onto": landed.parent,
                    "review": landing.review,
                });
                audit_permit(tx, &permit, "change.land", detail.clone(), now_ns)?;
                emit_event(tx, &permit, "change.landed", detail, now_ns)?;
                let before = match landed.parent {
                    Some(parent) => Some(engine.derive_tree_manifest(&parent)?),
                    None => None,
                };
                let mut scheduler = Scheduler {
                    tx,
                    cas: engine.cas(),
                    auth: &auth,
                };
                scheduler.cancel_matching(
                    &repo,
                    &lane(Trigger::Land, &Purpose::Check, &landing.target_ref),
                    |run| run.branch == landing.target_ref && run.state == CheckState::Waiting,
                    "a newer change replaced it",
                    now_ns,
                )?;
                let start = Start {
                    repo: &repo,
                    change: last.landed_id,
                    tree: landed.tree_id,
                    trigger: Trigger::Land,
                    branch: &landing.target_ref,
                    landed: true,
                    purpose: Purpose::Check,
                    trusted: true,
                    needs_approval: false,
                    by: permit.actor(),
                    now_ns,
                };
                scheduler.start_matching(&start, Some(&landed.tree_id), before.as_ref())?;
                Ok(())
            };
            record(tx).map_err(as_merge_error)
        })
    }
}

fn record_contributions(
    tx: &mut Transaction,
    permit: &Permit<Land, RepoRef>,
    landing: &StackLanding,
    landed: &[LandedChangeset],
    now_ns: i64,
) -> Result<(), PlatformError> {
    let repo_id = &permit.target().id;
    for (changeset, ids) in landing.stack.iter().zip(landed) {
        let place = landed_place(repo_id, &landing.target_ref, &ids.submitted_id);
        tx.put(LANDED, &place, &ids.landed_id)?;
        let mut seen = HashSet::new();
        let contributors = changeset.decode_contributors()?;
        let helpers = contributors
            .iter()
            .map(|c| &c.contribution)
            .map(|c| (c.contributor_id.clone(), c.root_sponsor.clone(), c.model_id.clone()));
        let own_model = permit
            .agent()
            .filter(|_| changeset.author == permit.actor())
            .and_then(|agent| agent.model_id.clone());
        let author = (changeset.author.clone(), permit.sponsor(), own_model);
        for (actor, sponsor, model) in std::iter::once(author).chain(helpers) {
            if !seen.insert(actor.clone()) {
                continue;
            }
            let contribution = Contribution {
                change: ids.landed_id,
                actor: actor.clone(),
                sponsor,
                model,
                landed_by: permit.actor().to_string(),
                branch: landing.target_ref.clone(),
                files: changeset.mutations.len(),
                message: changeset.message.lines().next().unwrap_or_default().to_string(),
                landed_at_ns: now_ns,
            };
            let place = format!("{repo_id}/{actor}/{now_ns:020}-{}", ids.landed_id.to_hex());
            tx.put(CONTRIBUTIONS, &place, &contribution)?;
        }
    }
    Ok(())
}

struct Rules<'a> {
    permit: &'a Permit<Land, RepoRef>,
    landing: &'a StackLanding,
    repo: &'a Repo,
    now_ns: i64,
}

impl Gate<'_> {
    fn check_rules(
        &self,
        tx: &mut Transaction,
        touched: &Touched,
    ) -> Result<(), PlatformError> {
        Rules {
            permit: self.permit,
            landing: self.landing,
            repo: self.repo,
            now_ns: self.now_ns,
        }
        .check(tx, touched)
    }

    fn verify_authors(&self, tx: &mut Transaction) -> Result<(), PlatformError> {
        for changeset in &self.landing.stack {
            let is_acceptable =
                changeset.signature.is_some() || !self.repo.policy.signed_changes;
            if is_acceptable && is_vouched(tx, &self.repo.id, &changeset.changeset_id())? {
                continue;
            }
            self.service.auth().verify_authorship(
                tx,
                &self.landing.submitted_by,
                changeset,
                self.repo.policy.signed_changes,
                self.now_ns,
            )?;
        }
        Ok(())
    }

    fn check_secrets(&self) -> Result<(), PlatformError> {
        let mut scanned = HashSet::new();
        for changeset in &self.landing.stack {
            for (path, mutation) in &changeset.mutations {
                let Some((blob_id, _, _)) = mutation.file_entry() else {
                    continue;
                };
                let examples = &self.repo.policy.example_secrets;
                let may_be_made_up = examples.iter().any(|example| path.matches_prefix(example));
                if !scanned.insert((blob_id, may_be_made_up)) {
                    continue;
                }
                let auth = self.service.auth();
                let mut search = SecretSearch::new(auth);
                self.service.cas().read_blob(&blob_id, &mut |part| search.look(part))?;
                let mut found = search.finish();
                found.retain(|secret| secret.live_token_id.is_some() || !may_be_made_up);
                let Some(first) = found.first() else {
                    continue;
                };
                let live: Vec<&str> =
                    found.iter().filter_map(|secret| secret.live_token_id.as_deref()).collect();
                if !self.landing.dry_run && !live.is_empty() {
                    self.service.catalog().transact(|tx| -> Result<(), PlatformError> {
                        for token_id in &live {
                            auth.revoke_token(tx, token_id, self.now_ns)?;
                        }
                        Ok(())
                    })?;
                }
                let advice = if live.is_empty() {
                    "take it out and replace it where it is used; for made-up keys, an administrator \
                     can allow the path with 'oak repo set-policy --example-secrets <path>'"
                } else {
                    "it no longer works; take it out and sign in again"
                };
                return Err(AuthError::SecretLeakBlocked(format!(
                    "line {} of {path} holds {}: {advice}",
                    first.line, first.kind
                ))
                .into());
            }
        }
        Ok(())
    }

    fn touched(&self) -> Result<Touched, PlatformError> {
        Ok(Touched {
            paths: touched_paths(self.service.engine(), &self.landing.stack)?,
            comment_only: self.comment_only_paths()?,
        })
    }

    fn comment_only_paths(&self) -> Result<BTreeSet<RepoPath>, PlatformError> {
        let rules = &self.repo.policy.path_approvals;
        let mut found = BTreeSet::new();
        let has_merge = self.landing.stack.iter().any(|change| change.parents.len() > 1);
        if has_merge || !rules.iter().any(|rule| rule.skip_comment_only) {
            return Ok(found);
        }
        let Some(first) = self.landing.stack.first() else {
            return Ok(found);
        };
        let base = match first.parents.first() {
            Some(parent) => Some(self.service.engine().derive_tree_manifest(parent)?),
            None => None,
        };
        let stager = TreeStager::new(self.service.cas());
        let mut latest = BTreeMap::new();
        for changeset in &self.landing.stack {
            latest.extend(changeset.mutations.iter());
        }
        for (path, mutation) in latest {
            let (Some(old), Some((new, mode, size))) =
                (stager.file_at(base.as_ref(), path)?, mutation.file_entry())
            else {
                continue;
            };
            if old.size.max(size) > LARGEST_COMPARED {
                continue;
            }
            let same_logic = old.mode == mode
                && only_comments_changed(
                    path,
                    &stager.blob_bytes(&old.blob_id)?,
                    &stager.blob_bytes(&new)?,
                );
            if same_logic {
                found.insert(path.clone());
            }
        }
        Ok(found)
    }
}

impl Rules<'_> {
    fn check(
        &self,
        tx: &mut Transaction,
        touched: &Touched,
    ) -> Result<(), PlatformError> {
        self.permit.check_writable(&touched.paths)?;
        if self.landing.via == Via::Repair {
            return Ok(());
        }
        self.check_leases(tx, &touched.paths)?;
        if !self.repo.is_protected(&self.landing.target_ref) {
            return Ok(());
        }
        let direct = self.landing.via == Via::Request;
        if direct && self.repo.policy.merge_queue {
            return Err(blocked(
                "changes reach this branch through its merge queue; use 'review queue'",
            ));
        }
        let review = match self.landing.review {
            Some(number) => Some(load_review(tx, &self.repo.id, number)?),
            None => None,
        };
        self.check_approvals(tx, review.as_ref(), touched)?;
        let head = self
            .landing
            .stack
            .last()
            .ok_or_else(|| PlatformError::Validation("nothing to land".to_string()))?;
        if direct && self.repo.policy.checks_before_landing {
            require_passed(
                tx,
                &self.repo.id,
                &head.changeset_id(),
                &self.repo.policy.required_checks,
            )?;
        }
        Ok(())
    }

    fn check_leases(
        &self,
        tx: &mut Transaction,
        touched: &BTreeSet<RepoPath>,
    ) -> Result<(), PlatformError> {
        let paths = Places::new(touched);
        let actor = self.permit.actor();
        match blocking_lease(tx, &self.repo.id, actor, &paths, self.now_ns)? {
            Some(lease) => Err(PlatformError::Conflict(format!(
                "'{}' holds these paths for: {}",
                lease.holder, lease.objective
            ))),
            None => Ok(()),
        }
    }

    fn gather_approvals(
        &self,
        tx: &mut Transaction,
        review: &Review,
    ) -> Result<Approvals, PlatformError> {
        let mut approvals = Approvals {
            everyone: BTreeSet::new(),
            people: BTreeSet::new(),
        };
        let scales = Scales::new(tx, self.repo.clone(), review, &self.landing.stack)?;
        for verdict in verdicts(tx, &self.repo.id, review.number)? {
            if verdict.head == scales.head && verdict.kind == VerdictKind::RequestChanges {
                return Err(blocked(format!("'{}' requested changes", verdict.reviewer)));
            }
            if verdict.kind == VerdictKind::Approve && scales.why_not(tx, &verdict)?.is_none() {
                if verdict.is_person {
                    approvals.people.insert(verdict.reviewer.clone());
                }
                approvals.everyone.insert(verdict.reviewer);
            }
        }
        Ok(approvals)
    }

    fn check_approvals(
        &self,
        tx: &mut Transaction,
        review: Option<&Review>,
        touched: &Touched,
    ) -> Result<(), PlatformError> {
        let policy = &self.repo.policy;
        let agents = require_org(tx, &self.repo.org_id)?.agent_policy;
        let approvals = match review {
            Some(review) => {
                let landing: Vec<ObjectId> =
                    self.landing.stack.iter().map(Changeset::changeset_id).collect();
                if review.latest()?.changes != landing {
                    return Err(PlatformError::Conflict(
                        "the review changed while it was landing; look at it again".to_string(),
                    ));
                }
                if policy.resolve_comments_first
                    && open_comments(tx, &self.repo.id, review.number)? > 0
                {
                    return Err(blocked(format!(
                        "review {0} has comments that are not resolved; see 'review list-comments \
                         {0}' and 'review resolve-comment {0} <id>'",
                        review.number
                    )));
                }
                self.gather_approvals(tx, review)?
            }
            None => Approvals {
                everyone: BTreeSet::new(),
                people: BTreeSet::new(),
            },
        };
        let needed = policy
            .approvals_needed
            .max(usize::from(policy.independent_reviewer));
        if approvals.everyone.len() < needed {
            let given = approvals.everyone.len();
            return Err(blocked(match review {
                Some(review) => {
                    format!(
                        "review {0} has {given} of the {1} it needs; 'review get {0}' shows which \
                         ones count",
                        review.number,
                        approvals_of(needed)
                    )
                }
                None => format!(
                    "changes on '{}' need {}; ask with 'propose', or 'propose --review <number>' \
                     for a new version of a review",
                    self.landing.target_ref.trim_start_matches("heads/"),
                    approvals_of(needed)
                ),
            }));
        }
        let fenced = touched
            .paths
            .iter()
            .find(|path| policy.fenced_paths.iter().any(|fence| path.matches_prefix(fence)));
        if let Some(path) = fenced
            && agents.fenced_paths_need_person
            && approvals.people.is_empty()
        {
            return Err(blocked(format!("'{path}' is fenced and needs a person's approval")));
        }
        for rule in &policy.path_approvals {
            let applies = touched.paths.iter().any(|path| {
                path.matches_prefix(&rule.path)
                    && !(rule.skip_comment_only && touched.comment_only.contains(path))
            });
            if !applies {
                continue;
            }
            let mut eligible = BTreeSet::new();
            for approver in &rule.approvers {
                match approver.strip_prefix("team:") {
                    Some(team) => eligible.extend(
                        load_team(tx, &self.repo.org_id, team)?
                            .into_iter()
                            .flat_map(|team| team.members),
                    ),
                    None => {
                        eligible.insert(approver.clone());
                    }
                }
            }
            let pool = if rule.person_required {
                &approvals.people
            } else {
                &approvals.everyone
            };
            let given = eligible.intersection(pool).count();
            if given < rule.needed {
                return Err(blocked(format!(
                    "changes under '{}' need {} approvals from {} and have {given}",
                    rule.path,
                    rule.needed,
                    rule.approvers.join(", ")
                )));
            }
        }
        Ok(())
    }
}

operation! {
    "change.land" Post "/v1/repos/{org}/{repo}/landings"
    "Land uploaded changes on a branch, rebasing them if needed"
    struct LandChanges {
        branch: String,
        #[schemars(description = "Change ids, oldest first")]
        changes: Vec<ObjectId>,
    }
    repo Land => LandReport, ByItself
}

impl Run for LandChanges {
    fn run(&self, cx: &mut Cx<'_, Self>) -> Result<LandReport, PlatformError> {
        let repo_id = cx.target().id.clone();
        let target_ref = branch_ref(&self.branch)?;
        let review = open_review_of(cx.tx, &repo_id, &target_ref, &self.changes)?;
        let landing = StackLanding {
            org: self.org.clone(),
            repo: self.repo.clone(),
            target_ref,
            stack: cx.service.load_stack(cx.tx, &repo_id, &self.changes)?,
            submitted_by: match &review {
                Some(review) => review.author.clone(),
                None => cx.actor().to_string(),
            },
            via: Via::Request,
            review: review.map(|review| review.number),
            dry_run: cx.dry_run,
        };
        cx.service.land(cx.caller, &landing, cx.now_ns)
    }
}

operation! {
    "contribution.list" Get "/v1/repos/{org}/{repo}/contributions"
    "See what a person or agent has landed"
    struct ListContributions {
        #[schemars(description = "An account, or an agent and everything it started")]
        actor: String,
        #[serde(default)]
        after: Option<String>,
        #[serde(default)]
        limit: Option<u32>,
    }
    repo ReadRepo => Page<Contribution>
}

impl Run for ListContributions {
    fn run(&self, cx: &mut Cx<'_, Self>) -> Result<Page<Contribution>, PlatformError> {
        let prefix = format!("{}/{}/", cx.target().id, self.actor);
        list_page(
            cx.tx,
            CONTRIBUTIONS,
            &prefix,
            self.after.as_deref(),
            self.limit,
            |_: &Contribution| true,
        )
    }
}
