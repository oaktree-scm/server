use crate::PlatformError;
use oaktree_crypto::ObjectId;
use oaktree_storage::Transaction;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

const CHECKS: &str = "repo.checks";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum CheckState {
    Waiting,
    Running,
    Passed,
    Failed,
    Cancelled,
    Skipped,
}

impl CheckState {
    pub fn is_final(self) -> bool {
        !matches!(self, Self::Waiting | Self::Running)
    }

    pub fn is_good(self) -> bool {
        matches!(self, Self::Passed | Self::Skipped)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct Check {
    pub name: String,
    pub state: CheckState,
    pub run: u64,
    #[serde(default)]
    pub reason: Option<String>,
    pub at_ns: i64,
}

fn place(repo_id: &str, changeset: &ObjectId, name: &str) -> String {
    format!("{repo_id}/{}/{name}", changeset.to_hex())
}

pub fn record_check(
    tx: &mut Transaction,
    repo_id: &str,
    changeset: &ObjectId,
    check: &Check,
) -> Result<(), PlatformError> {
    let key = place(repo_id, changeset, &check.name);
    let newer: Option<Check> = tx.get(CHECKS, &key)?;
    if newer.is_none_or(|held| held.run <= check.run) {
        tx.put(CHECKS, &key, check)?;
    }
    Ok(())
}

pub fn checks_of(
    tx: &mut Transaction,
    repo_id: &str,
    changeset: &ObjectId,
) -> Result<Vec<Check>, PlatformError> {
    let all: Vec<(String, Check)> =
        tx.list(CHECKS, &place(repo_id, changeset, ""), None, usize::MAX)?;
    Ok(all.into_iter().map(|(_, check)| check).collect())
}

pub fn require_passed(
    tx: &mut Transaction,
    repo_id: &str,
    changeset: &ObjectId,
    names: &[String],
) -> Result<(), PlatformError> {
    for name in names {
        let held: Option<Check> = tx.get(CHECKS, &place(repo_id, changeset, name))?;
        let state = held.map(|check| check.state);
        if !state.is_some_and(CheckState::is_good) {
            return Err(PlatformError::Blocked(match state {
                None => format!("check '{name}' has not run on this change"),
                Some(CheckState::Failed) => format!("check '{name}' failed"),
                Some(CheckState::Cancelled) => format!("check '{name}' was cancelled"),
                Some(_) => format!("check '{name}' has not finished"),
            }));
        }
    }
    Ok(())
}
