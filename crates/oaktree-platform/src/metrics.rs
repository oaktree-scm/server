use crate::{PlatformError, PlatformService};
use crate::experiments::Better;
use crate::objects::is_admitted;
use crate::operation::{Cx, Page, Run, list_page};
use crate::repos::{branch_ref, require_repo};
use oaktree_core::validate_clean_text;
use oaktree_crypto::ObjectId;
use serde_json::json;
use std::cmp::Ordering;
pub use oaktree_api::metrics::*;

const METRICS: &str = "repo.metrics";
const RECENT: &str = "repo.metrics_recent";
const MOST_SAMPLES: usize = 1000;
const LONGEST_UNIT: usize = 50;
const COMPARED_WITH: usize = 20;
const FEWEST_TO_COMPARE: usize = 3;
const UNUSUAL: f64 = 3.5;
const SMALLEST_SPREAD: f64 = 0.005;

pub fn median(values: &[f64]) -> f64 {
    let mut sorted = values.to_vec();
    sorted.sort_by(f64::total_cmp);
    match sorted.len() {
        0 => 0.0,
        n if n % 2 == 1 => sorted[n / 2],
        n => f64::midpoint(sorted[n / 2 - 1], sorted[n / 2]),
    }
}

pub fn is_clearly_worse(before: &[f64], now: f64, better: Better) -> bool {
    let usual = median(before);
    let distances: Vec<f64> = before.iter().map(|value| (value - usual).abs()).collect();
    let spread = median(&distances)
        .max(usual.abs() * SMALLEST_SPREAD)
        .max(f64::MIN_POSITIVE);
    better.compare(now, usual) == Ordering::Less && 0.6745 * (now - usual).abs() / spread >= UNUSUAL
}

fn check_name(name: &str) -> Result<(), PlatformError> {
    let fine = !name.is_empty()
        && name.len() <= 200
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || b"-_.:".contains(&b));
    if fine {
        Ok(())
    } else {
        Err(PlatformError::Validation(format!("'{name}' can't be a metric name")))
    }
}

impl Run<PlatformService> for RecordMetric {
    fn run(&self, cx: &mut Cx<'_, Self>) -> Result<Measurement, PlatformError> {
        check_name(&self.name)?;
        validate_clean_text(&self.unit, LONGEST_UNIT)?;
        let sensible = self.samples.iter().all(|value| value.is_finite());
        if self.samples.is_empty() || self.samples.len() > MOST_SAMPLES || !sensible {
            return Err(PlatformError::Validation(format!("send 1 to {MOST_SAMPLES} numbers")));
        }
        let repo = require_repo(cx.tx, &cx.permit.target().id)?;
        if !is_admitted(cx.tx, &repo.id, &self.change)? {
            return Err(PlatformError::NotFound(format!("change {}", self.change)));
        }
        let landed = match cx.tx.ref_target(&repo.id, &branch_ref(&repo.default_branch)?)? {
            Some(tip) => cx.service.engine().is_ancestor(&self.change, &tip)?,
            None => false,
        };
        let prefix = format!("{}/{}", repo.id, self.name);
        let mut recent: Vec<(ObjectId, f64)> = cx.tx.get(RECENT, &prefix)?.unwrap_or_default();
        recent.retain(|(change, _)| *change != self.change);
        let before: Vec<f64> = recent.iter().map(|(_, median)| *median).collect();
        let now = median(&self.samples);
        let comparable = before.len() >= FEWEST_TO_COMPARE;
        let measurement = Measurement {
            name: self.name.clone(),
            change: self.change,
            better: self.better,
            unit: self.unit.clone(),
            median: now,
            samples: self.samples.len(),
            landed,
            usual: comparable.then(|| median(&before)),
            worse: comparable && is_clearly_worse(&before, now, self.better),
            recorded_by: cx.actor().to_string(),
            recorded_at_ns: cx.now_ns,
        };
        let place = format!("{prefix}/{:020}-{}", cx.now_ns, self.change.to_hex());
        cx.tx.put(METRICS, &place, &measurement)?;
        if landed {
            recent.push((self.change, now));
            let extra = recent.len().saturating_sub(COMPARED_WITH);
            recent.drain(..extra);
            cx.tx.put(RECENT, &prefix, &recent)?;
        }
        if measurement.worse {
            cx.emit(
                "metric.worse",
                json!({
                    "name": self.name,
                    "change": self.change,
                    "now": now,
                    "usual": measurement.usual,
                }),
            )?;
        }
        Ok(measurement)
    }
}

impl Run<PlatformService> for ListMetrics {
    fn run(&self, cx: &mut Cx<'_, Self>) -> Result<Page<Measurement>, PlatformError> {
        let mut prefix = format!("{}/", cx.target().id);
        if let Some(name) = &self.name {
            prefix.push_str(name);
            prefix.push('/');
        }
        list_page(cx.tx, METRICS, &prefix, self.after.as_deref(), self.limit, |_| true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_clear_changes_for_the_worse_are_flagged() {
        let steady = [100.0, 101.0, 99.0, 100.5, 99.5];
        assert!(!is_clearly_worse(&steady, 101.5, Better::Lower));
        assert!(is_clearly_worse(&steady, 120.0, Better::Lower));
        assert!(!is_clearly_worse(&steady, 80.0, Better::Lower));
        assert!(is_clearly_worse(&steady, 80.0, Better::Higher));
        assert!(!is_clearly_worse(&[5.0, 5.0, 5.0], 5.0, Better::Lower));
    }
}
