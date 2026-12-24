use crate::pipeline_spec::Trigger;
use crate::pipelines::{PipelineRun, Purpose, Scheduler};
use crate::repos::Repo;
use crate::{PlatformError, PlatformService};
use oaktree_storage::Transaction;
use serde::{Deserialize, Serialize};
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};

const WORK: &str = "sys.branch_work";
const PAGE: usize = 256;
const AT_ONCE: usize = 8;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BranchWork {
    Queue(String),
    Landed(u64),
    Breakage(u64),
}

pub fn ask(tx: &mut Transaction, repo_id: &str, work: &BranchWork) -> Result<(), PlatformError> {
    let place = match work {
        BranchWork::Queue(branch) => format!("{repo_id}/queue/{branch}"),
        BranchWork::Landed(run) => format!("{repo_id}/landed/{run:012}"),
        BranchWork::Breakage(number) => format!("{repo_id}/breakage/{number:012}"),
    };
    Ok(tx.put(WORK, &place, work)?)
}

impl Scheduler<'_> {
    pub fn branch_run_finished(
        &mut self,
        repo: &Repo,
        run: &PipelineRun,
    ) -> Result<(), PlatformError> {
        let work = match &run.purpose {
            Purpose::Queue { .. } => BranchWork::Queue(run.branch.clone()),
            Purpose::Breakage { number } => BranchWork::Breakage(*number),
            Purpose::Check if run.trigger == Trigger::Land && repo.is_protected(&run.branch) => {
                BranchWork::Landed(run.number)
            }
            _ => return Ok(()),
        };
        ask(self.tx, &repo.id, &work)
    }
}

impl PlatformService {
    pub fn work_on_branches(&self, now_ns: i64) -> Result<usize, PlatformError> {
        let done = AtomicUsize::new(0);
        let trouble = Mutex::new(None);
        let mut after: Option<String> = None;
        loop {
            let page: Vec<(String, BranchWork)> =
                self.catalog().look(|tx| tx.list(WORK, "", after.as_deref(), PAGE))?;
            let next = AtomicUsize::new(0);
            std::thread::scope(|scope| {
                for _ in 0..AT_ONCE.min(page.len()) {
                    scope.spawn(|| {
                        while let Some((place, work)) =
                            page.get(next.fetch_add(1, Ordering::Relaxed))
                        {
                            match self.work_on(place, work, now_ns) {
                                Ok(()) => drop(done.fetch_add(1, Ordering::Relaxed)),
                                Err(error) => {
                                    *trouble.lock().unwrap_or_else(|e| e.into_inner()) =
                                        Some(error);
                                }
                            }
                        }
                    });
                }
            });
            match page.last() {
                Some((place, _)) if page.len() == PAGE => after = Some(place.clone()),
                _ => break,
            }
        }
        match trouble.into_inner().unwrap_or_else(|e| e.into_inner()) {
            Some(error) => Err(error),
            None => Ok(done.into_inner()),
        }
    }

    fn work_on(&self, place: &str, work: &BranchWork, now_ns: i64) -> Result<(), PlatformError> {
        let seen = self.catalog().look(|tx| tx.version_of(WORK, place))?;
        let repo_id = place.split('/').next().unwrap_or(place);
        match work {
            BranchWork::Queue(branch) => self.work_on_queue(repo_id, branch, now_ns)?,
            BranchWork::Landed(run) => self.learn_from_run(repo_id, *run, now_ns)?,
            BranchWork::Breakage(number) => self.work_on_breakage(repo_id, *number, now_ns)?,
        }
        self.catalog().transact(|tx| -> Result<(), PlatformError> {
            if tx.version_of(WORK, place)? == seen {
                tx.delete(WORK, place)?;
            }
            Ok(())
        })?;
        Ok(())
    }
}

pub fn may_pass(error: &PlatformError) -> bool {
    use crate::ErrorKind::{Internal, OutOfSpace, RateLimited, Unavailable};
    matches!(error.kind(), Internal | OutOfSpace | RateLimited | Unavailable)
}
