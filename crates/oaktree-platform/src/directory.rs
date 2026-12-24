use crate::PlatformError;
use crate::orgs::{Fleet, Org, Role, load_fleet, load_member, load_org, teams_of};
use crate::repos::{Repo, Visibility, load_repo};
use oaktree_auth::{
    AuthError, CapabilityToken, Directory, Grant, Identity, OrgName, OrgRef, Permissions, RepoName, RepoRef,
    Subject, load_account, load_installation, load_policy,
};
use oaktree_core::{RepoPath, contains_forbidden_singleline_char, validate_clean_text};
use oaktree_storage::Transaction;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

const NAMES: &str = "sys.names";
const REPO_NAMES: &str = "sys.repo_names";
const LONGEST_SHOWN_NAME: usize = 200;
const LONGEST_NOTE: usize = 4000;
const RESERVED: [&str; 12] = [
    "admin", "api", "auth", "health", "mcp", "oak", "oaktree", "platform", "root", "system", "v1",
    "v2",
];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NameEntry {
    pub id: String,
    pub forwarded: bool,
}

pub fn check_shown_name(name: &str) -> Result<(), PlatformError> {
    let is_plain = !contains_forbidden_singleline_char(name) && !name.trim().is_empty();
    if is_plain && name.len() <= LONGEST_SHOWN_NAME {
        return Ok(());
    }
    Err(PlatformError::Validation(format!(
        "a name needs 1 to {LONGEST_SHOWN_NAME} letters, on one line and without hidden characters"
    )))
}

pub fn check_note(text: &str) -> Result<(), PlatformError> {
    validate_clean_text(text, LONGEST_NOTE)?;
    Ok(())
}

pub fn validate_slug(slug: &str) -> Result<(), PlatformError> {
    let shaped = !slug.is_empty()
        && slug.len() <= 100
        && slug
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"-_.".contains(&b))
        && slug.as_bytes()[0].is_ascii_alphanumeric()
        && !slug.ends_with('.');
    if !shaped {
        return Err(PlatformError::Validation(format!(
            "'{slug}' is not a valid name: use lowercase letters, digits, '-', '_' or '.', \
             starting with a letter or digit"
        )));
    }
    if RESERVED.contains(&slug) {
        return Err(PlatformError::Validation(format!("the name '{slug}' is reserved")));
    }
    Ok(())
}

pub fn org_id_by_name(tx: &mut Transaction, slug: &str) -> Result<Option<String>, PlatformError> {
    Ok(tx.get::<NameEntry>(NAMES, slug)?.map(|entry| entry.id))
}

pub fn claim_org_name(tx: &mut Transaction, slug: &str, id: &str) -> Result<(), PlatformError> {
    validate_slug(slug)?;
    claim(tx, NAMES, slug, id, slug)
}

pub fn release_org_name(tx: &mut Transaction, slug: &str, id: &str) -> Result<(), PlatformError> {
    if org_id_by_name(tx, slug)?.as_deref() == Some(id) {
        tx.delete(NAMES, slug)?;
    }
    Ok(())
}

pub fn forward_org_name(tx: &mut Transaction, slug: &str, id: &str) -> Result<(), PlatformError> {
    forward(tx, NAMES, slug, id)
}

pub fn repo_id_by_name(
    tx: &mut Transaction,
    org_id: &str,
    name: &str,
) -> Result<Option<String>, PlatformError> {
    Ok(tx
        .get::<NameEntry>(REPO_NAMES, &format!("{org_id}/{name}"))?
        .map(|entry| entry.id))
}

pub fn repo_ids_by_name(
    tx: &mut Transaction,
    org_id: &str,
    names: &BTreeSet<String>,
) -> Result<BTreeSet<String>, PlatformError> {
    names
        .iter()
        .map(|name| {
            repo_id_by_name(tx, org_id, name)?
                .ok_or_else(|| PlatformError::NotFound(format!("repository {name}")))
        })
        .collect()
}

pub fn claim_repo_name(
    tx: &mut Transaction,
    org_id: &str,
    name: &str,
    id: &str,
) -> Result<(), PlatformError> {
    validate_slug(name)?;
    claim(tx, REPO_NAMES, &format!("{org_id}/{name}"), id, name)
}

pub fn forward_repo_name(
    tx: &mut Transaction,
    org_id: &str,
    name: &str,
    id: &str,
) -> Result<(), PlatformError> {
    forward(tx, REPO_NAMES, &format!("{org_id}/{name}"), id)
}

pub fn release_repo_name(
    tx: &mut Transaction,
    org_id: &str,
    name: &str,
) -> Result<(), PlatformError> {
    Ok(tx.delete(REPO_NAMES, &format!("{org_id}/{name}"))?)
}

fn claim(
    tx: &mut Transaction,
    space: &str,
    key: &str,
    id: &str,
    shown: &str,
) -> Result<(), PlatformError> {
    let held: Option<NameEntry> = tx.get(space, key)?;
    if held.is_some_and(|entry| !entry.forwarded && entry.id != id) {
        return Err(PlatformError::Conflict(format!("the name '{shown}' is taken")));
    }
    let entry = NameEntry {
        id: id.to_string(),
        forwarded: false,
    };
    Ok(tx.put(space, key, &entry)?)
}

fn forward(tx: &mut Transaction, space: &str, key: &str, id: &str) -> Result<(), PlatformError> {
    let entry = NameEntry {
        id: id.to_string(),
        forwarded: true,
    };
    Ok(tx.put(space, key, &entry)?)
}

fn auth_error(error: PlatformError) -> AuthError {
    match error {
        PlatformError::Auth(inner) => inner,
        PlatformError::Storage(inner) => inner.into(),
        PlatformError::NotFound(what) => AuthError::NotVisible(what),
        other => AuthError::Refused(other.to_string()),
    }
}

#[derive(Debug, Default)]
pub struct CatalogDirectory;

struct Standing {
    permissions: Permissions,
    teams: BTreeSet<String>,
}

impl Standing {
    fn new(permissions: Permissions) -> Self {
        Self {
            permissions,
            teams: BTreeSet::new(),
        }
    }
}

const PUBLIC: Permissions = Role::Read
    .permissions()
    .without(Permissions::READ_ORG)
    .union(Permissions::ISSUES)
    .union(Permissions::UPLOAD)
    .union(Permissions::REVIEW);

fn fleet_of(
    tx: &mut Transaction,
    org: &Org,
    who: &Identity<'_>,
) -> Result<Option<Fleet>, PlatformError> {
    match who.subject {
        Subject::Fleet { org_id, slug } if *org_id == org.id => {
            Ok(load_fleet(tx, &org.id, slug)?.filter(|fleet| !fleet.quarantined))
        }
        _ => Ok(None),
    }
}

fn org_standing(
    tx: &mut Transaction,
    org: &Org,
    who: &Identity<'_>,
) -> Result<Permissions, PlatformError> {
    Ok(match who.subject {
        Subject::Account { id } => load_member(tx, &org.id, id)?
            .map_or(Permissions::NONE, |member| member.role.permissions()),
        Subject::Fleet { .. } => match fleet_of(tx, org, who)? {
            Some(_) => Permissions::READ_ORG,
            None => Permissions::NONE,
        },
        Subject::Installation { id } => {
            let installation = load_installation(tx, id)?;
            if installation.org_id == org.id
                && !installation.suspended
                && installation.repo_ids.is_none()
            {
                installation.permissions
            } else {
                Permissions::NONE
            }
        }
        Subject::Federated { policy_id, .. } => match load_policy(tx, policy_id) {
            Ok(policy) if policy.org_id == org.id && policy.repo_id.is_none() => policy.permissions,
            _ => Permissions::NONE,
        },
        Subject::Runner { .. } | Subject::Job(_) | Subject::Anonymous { .. } => {
            Permissions::NONE
        }
    })
}

fn repo_standing(
    tx: &mut Transaction,
    org: &Org,
    repo: &Repo,
    who: &Identity<'_>,
) -> Result<Standing, PlatformError> {
    let mut standing = Standing::new(Permissions::NONE);
    match who.subject {
        Subject::Account { id } => {
            let member = load_member(tx, &org.id, id)?;
            if let Some(member) = &member {
                standing.permissions = member.role.permissions();
                if member.role == Role::Member {
                    standing.permissions = Permissions::NONE;
                    if repo.visibility != Visibility::Private {
                        standing.permissions = Role::Read.permissions();
                    }
                }
                for team in teams_of(tx, &org.id, id)? {
                    if let Some(role) = team.repos.get(&repo.id) {
                        standing.permissions = standing.permissions.union(role.permissions());
                    }
                    standing.teams.insert(team.slug);
                }
            }
            if let Some(role) = repo.collaborators.get(id) {
                standing.permissions = standing.permissions.union(role.permissions());
            }
        }
        Subject::Fleet { .. } => {
            if let Some(fleet) = fleet_of(tx, org, who)?
                && fleet.repo_ids.as_ref().is_none_or(|ids| ids.contains(&repo.id))
            {
                standing.permissions = Role::Write.permissions();
            }
        }
        Subject::Installation { id } => {
            let installation = load_installation(tx, id)?;
            if installation.org_id == org.id
                && !installation.suspended
                && installation.covers_repo(&repo.id)
            {
                standing.permissions = installation.permissions;
            }
        }
        Subject::Federated { policy_id, .. } => {
            if let Ok(policy) = load_policy(tx, policy_id)
                && policy.org_id == org.id
                && policy.repo_id.as_ref().is_none_or(|id| *id == repo.id)
            {
                standing.permissions = policy.permissions;
            }
        }
        Subject::Job(job) => {
            if job.repo_id == repo.id {
                standing.permissions = Permissions::READ_REPO
                    .union(Permissions::READ_ARTIFACTS)
                    .union(Permissions::UPLOAD);
                if job.trusted {
                    standing.permissions =
                        standing.permissions.union(Permissions::WRITE_ARTIFACTS);
                }
            }
        }
        Subject::Runner { .. } | Subject::Anonymous { .. } => {}
    }
    if repo.visibility == Visibility::Public {
        standing.permissions = standing.permissions.union(PUBLIC);
    }
    Ok(standing)
}

fn limit_helpers(
    tx: &mut Transaction,
    org: &Org,
    repo: Option<&Repo>,
    who: &Identity<'_>,
    held: Permissions,
) -> Result<Permissions, PlatformError> {
    let mut held = held;
    if let Some(agent) = who.agent {
        let policy = &org.agent_policy;
        let model_allowed = policy.allowed_models.is_empty()
            || agent.model_id.as_ref().is_some_and(|model| {
                policy.allowed_models.iter().any(|prefix| model.starts_with(prefix))
            });
        held = if model_allowed && agent.depth <= policy.max_depth {
            held.intersect(policy.ceiling)
        } else {
            held.intersect(Role::Read.permissions())
        };
    }
    if let Some(id) = who.via_installation {
        let installation = load_installation(tx, id)?;
        let covered = !installation.suspended
            && installation.org_id == org.id
            && match repo {
                Some(repo) => installation.covers_repo(&repo.id),
                None => installation.repo_ids.is_none(),
            };
        held = if covered {
            held.intersect(installation.permissions)
        } else {
            Permissions::NONE
        };
    }
    Ok(held)
}

fn closed_paths(
    repo: &Repo,
    who: &Identity<'_>,
    teams: &BTreeSet<String>,
    allowed: impl Fn(&crate::repos::PathRule) -> Option<&Vec<String>>,
) -> Vec<RepoPath> {
    let subject = who.subject.key();
    let listed = |name: &String| match name.strip_prefix("team:") {
        Some(team) => teams.contains(team),
        None if name == "pipelines" => {
            matches!(who.subject, Subject::Job(job) if job.trusted)
        }
        None => *name == subject || format!("account:{name}") == subject,
    };
    repo.path_rules
        .iter()
        .filter(|rule| allowed(rule).is_some_and(|names| !names.iter().any(listed)))
        .map(|rule| rule.path.clone())
        .collect()
}

pub fn find_org(tx: &mut Transaction, name: OrgName<'_>) -> Result<Org, PlatformError> {
    let missing = || PlatformError::NotFound(format!("organization {}", name.0));
    let id = org_id_by_name(tx, name.0)?.ok_or_else(missing)?;
    load_org(tx, &id)?.ok_or_else(missing)
}

pub fn find_repo(tx: &mut Transaction, org: &Org, name: &str) -> Result<Repo, PlatformError> {
    let missing = || PlatformError::NotFound(format!("repository {}/{name}", org.slug));
    let id = repo_id_by_name(tx, &org.id, name)?.ok_or_else(missing)?;
    load_repo(tx, &id)?
        .filter(|repo| repo.deleted_at_ns.is_none())
        .ok_or_else(missing)
}

pub fn grant_on_repo(
    tx: &mut Transaction,
    who: &Identity<'_>,
    repo: &Repo,
) -> Result<Grant<RepoRef>, PlatformError> {
    let org = load_org(tx, &repo.org_id)?
        .ok_or_else(|| PlatformError::NotFound(format!("repository {}", repo.name)))?;
    org.check_open()?;
    let standing = repo_standing(tx, &org, repo, who)?;
    let mut held = limit_helpers(tx, &org, Some(repo), who, standing.permissions)?;
    if repo.archived {
        held = held.intersect(Role::Read.permissions().union(Permissions::ADMIN_REPO));
    }
    Ok(Grant {
        target: RepoRef {
            id: repo.id.clone(),
            name: repo.name.clone(),
            org: OrgRef {
                id: org.id,
                slug: org.slug,
            },
        },
        permissions: held,
        unreadable: closed_paths(repo, who, &standing.teams, |rule| rule.readers.as_ref()),
        unwritable: closed_paths(repo, who, &standing.teams, |rule| rule.writers.as_ref()),
    })
}

pub fn load_repo_grant(
    tx: &mut Transaction,
    token: &CapabilityToken,
    repo: &Repo,
) -> Result<Permissions, PlatformError> {
    let claims = &token.claims;
    let outside = |held: &Option<String>, id: &str| held.as_ref().is_some_and(|held| held != id);
    if outside(&claims.limits.org_id, &repo.org_id) || outside(&claims.limits.repo_id, &repo.id) {
        return Ok(Permissions::NONE);
    }
    let grant = grant_on_repo(tx, &claims.identity(), repo)?;
    Ok(grant.permissions.intersect(claims.limits.permissions))
}

impl Directory for CatalogDirectory {
    fn org_grant(
        &self,
        tx: &mut Transaction,
        who: &Identity<'_>,
        name: OrgName<'_>,
    ) -> Result<Grant<OrgRef>, AuthError> {
        let grant = |tx: &mut Transaction| -> Result<Grant<OrgRef>, PlatformError> {
            let org = find_org(tx, name)?;
            org.check_open()?;
            let standing = org_standing(tx, &org, who)?;
            let held = limit_helpers(tx, &org, None, who, standing)?;
            let target = OrgRef {
                id: org.id,
                slug: org.slug,
            };
            Ok(Grant::open(target, held))
        };
        grant(tx).map_err(auth_error)
    }

    fn repo_grant(
        &self,
        tx: &mut Transaction,
        who: &Identity<'_>,
        name: RepoName<'_>,
    ) -> Result<Grant<RepoRef>, AuthError> {
        let grant = |tx: &mut Transaction| -> Result<Grant<RepoRef>, PlatformError> {
            let org = find_org(tx, OrgName(name.org))?;
            let repo = find_repo(tx, &org, name.repo)?;
            grant_on_repo(tx, who, &repo)
        };
        grant(tx).map_err(auth_error)
    }

    fn is_platform_admin(
        &self,
        tx: &mut Transaction,
        who: &Identity<'_>,
    ) -> Result<bool, AuthError> {
        match who.subject {
            Subject::Account { id } => Ok(load_account(tx, id)?
                .is_some_and(|account| account.platform_admin && !account.disabled)),
            _ => Ok(false),
        }
    }
}
