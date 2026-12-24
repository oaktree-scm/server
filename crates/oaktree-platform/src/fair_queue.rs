use crate::PlatformError;
use oaktree_storage::Transaction;
use serde::de::IgnoredAny;
use std::ops::ControlFlow;

const MOST_GROUPS: usize = 5000;

pub struct Queue<'a> {
    pub space: &'a str,
    pub within: &'a str,
    pub start: &'a str,
    pub parts_in_group: usize,
}

fn group_of(place: &str, parts: usize) -> &str {
    match place.match_indices('/').nth(parts - 1) {
        Some((end, _)) => &place[..end],
        None => place,
    }
}

impl Queue<'_> {
    pub fn each_group(
        &self,
        tx: &mut Transaction,
        mut visit: impl FnMut(&mut Transaction, &str) -> Result<ControlFlow<()>, PlatformError>,
    ) -> Result<(), PlatformError> {
        let mut after = (!self.start.is_empty()).then(|| self.start.to_string());
        let mut came_round = after.is_none();
        for _ in 0..MOST_GROUPS {
            let next: Vec<(String, IgnoredAny)> =
                tx.list(self.space, self.within, after.as_deref(), 1)?;
            let Some((place, _)) = next.first() else {
                if came_round {
                    return Ok(());
                }
                came_round = true;
                after = None;
                continue;
            };
            let group = group_of(place, self.parts_in_group);
            let is_back = came_round && !self.start.is_empty() && group > self.start;
            if is_back || visit(tx, group)?.is_break() {
                return Ok(());
            }
            after = Some(format!("{group}0"));
        }
        Ok(())
    }
}
