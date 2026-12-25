use crate::landing::landed_as;
use crate::objects::is_admitted;
use crate::operation::{Cx, Run};
use crate::refs::resolve;
use crate::{PlatformError, operation};
use oaktree_core::RepoPath;
use oaktree_crypto::ObjectId;
use oaktree_merge::LandedChangeset;
use oaktree_storage::Position;
use serde::{Deserialize, Serialize};
use std::collections::{BinaryHeap, HashSet};

const MOST_HELD: usize = 64;
const MOST_CHANGES: usize = 4000;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct History {
    pub head: ObjectId,
    pub tree: ObjectId,
    pub changes: Vec<Position>,
    pub older: Vec<ObjectId>,
    pub hidden: Vec<RepoPath>,
    pub landed: Vec<LandedChangeset>,
}

operation! {
    "change.history" Get "/v1/repos/{org}/{repo}/history"
    "List the changes behind a revision that you don't have yet"
    struct ShowHistory {
        revision: String,
        #[serde(default)]
        #[schemars(description = "Newest changes you already have; also tells which of them landed on this branch")]
        have: Vec<ObjectId>,
        #[serde(default)]
        limit: Option<u32>,
    }
    repo ReadRepo => History
}

impl Run for ShowHistory {
    fn run(&self, cx: &mut Cx<'_, Self>) -> Result<History, PlatformError> {
        if self.have.len() > MOST_HELD {
            return Err(PlatformError::Validation(format!("name at most {MOST_HELD} changes")));
        }
        let repo_id = cx.target().id.clone();
        let head = resolve(cx.tx, &repo_id, &self.revision)?;
        let engine = cx.service.engine();
        let limit = self.limit.map_or(MOST_CHANGES, |n| (n as usize).clamp(1, MOST_CHANGES));
        let mut landed = Vec::new();
        for id in &self.have {
            if let Some(landed_id) = landed_as(engine, cx.tx, &repo_id, (&self.revision, head), id)? {
                landed.push(LandedChangeset {
                    submitted_id: *id,
                    landed_id,
                });
            }
        }
        let mut have = Vec::new();
        for id in &self.have {
            if is_admitted(cx.tx, &repo_id, id)? {
                have.push(*id);
            }
        }
        let is_held = |id: &ObjectId| -> Result<bool, PlatformError> {
            for held in &have {
                if held == id || engine.is_ancestor(id, held)? {
                    return Ok(true);
                }
            }
            Ok(false)
        };
        let mut seen = HashSet::from([head]);
        let mut waiting = BinaryHeap::from([(engine.position(&head)?.depth, head)]);
        let mut changes = Vec::new();
        while changes.len() < limit
            && let Some((_, id)) = waiting.pop()
        {
            if is_held(&id)? {
                continue;
            }
            let position = engine.position(&id)?;
            for parent in &position.parents {
                if seen.insert(*parent) {
                    waiting.push((engine.position(parent)?.depth, *parent));
                }
            }
            changes.push(position);
        }
        let mut older = Vec::new();
        for (_, id) in waiting {
            if !is_held(&id)? {
                older.push(id);
            }
        }
        Ok(History {
            head,
            tree: engine.derive_tree_manifest(&head)?,
            changes,
            older,
            landed,
            hidden: cx.permit.unreadable_paths().to_vec(),
        })
    }
}
