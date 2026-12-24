use crate::{PlatformError, PlatformService};
use oaktree_crypto::ObjectId;
use std::collections::HashMap;
use std::sync::Mutex;

const MOST_WAITING: usize = 4096;

type Branch = (String, String);

#[derive(Default)]
pub struct Landings(Mutex<HashMap<Branch, Option<ObjectId>>>);

impl Landings {
    pub fn note(&self, repo_id: &str, branch: &str, before: Option<ObjectId>) {
        let mut waiting = self.0.lock().unwrap_or_else(|e| e.into_inner());
        if waiting.len() < MOST_WAITING {
            waiting
                .entry((repo_id.to_string(), branch.to_string()))
                .or_insert(before);
        }
    }

    fn take(&self) -> HashMap<Branch, Option<ObjectId>> {
        std::mem::take(&mut *self.0.lock().unwrap_or_else(|e| e.into_inner()))
    }
}

impl PlatformService {
    pub fn get_landings_ready(&self, _now_ns: i64) -> Result<usize, PlatformError> {
        let mut done = 0;
        let mut failed = None;
        for ((repo_id, branch), before) in self.landings().take() {
            match self.get_branch_ready(&repo_id, &branch, before) {
                Ok(()) => done += 1,
                Err(error) => failed = Some(error),
            }
        }
        failed.map_or(Ok(done), Err)
    }

    fn get_branch_ready(
        &self,
        repo_id: &str,
        branch: &str,
        before: Option<ObjectId>,
    ) -> Result<(), PlatformError> {
        if let Some(tip) = self.catalog().get_ref(repo_id, branch)? {
            self.engine().get_ready(before.as_ref(), &tip)?;
        }
        Ok(())
    }
}
