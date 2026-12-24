use crate::pipelines::JOB_QUEUE;
use crate::webhooks::DUE;
use crate::{PlatformError, PlatformService};
use oaktree_storage::Transaction;
use serde_json::Value;

const COUNTED: usize = 1000;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Line {
    pub waiting: usize,
    pub longest_wait_ns: i64,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Backlog {
    pub jobs: Line,
    pub webhooks: Line,
}

fn line(
    tx: &mut Transaction,
    space: &str,
    now_ns: i64,
    since: impl Fn(&str) -> Option<i64>,
) -> Result<Line, PlatformError> {
    let entries: Vec<(String, Value)> = tx.list(space, "", None, COUNTED)?;
    let waits = entries.iter().filter_map(|(place, _)| Some(now_ns - since(place)?));
    let overdue: Vec<i64> = waits.filter(|wait| *wait >= 0).collect();
    Ok(Line {
        waiting: overdue.len(),
        longest_wait_ns: overdue.into_iter().max().unwrap_or(0),
    })
}

impl PlatformService {
    pub fn backlog(&self, now_ns: i64) -> Result<Backlog, PlatformError> {
        self.catalog().look(|tx| {
            Ok(Backlog {
                jobs: line(tx, JOB_QUEUE, now_ns, |place| {
                    place.split('/').nth(2)?.split('-').next()?.parse().ok()
                })?,
                webhooks: line(tx, DUE, now_ns, |place| place.split('/').nth(1)?.parse().ok())?,
            })
        })
    }
}
