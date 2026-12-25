use http::Method;
use std::collections::BTreeMap;
use std::fmt::Write;
use std::sync::{Mutex, MutexGuard};
use std::time::Duration;

const BOUNDS_MS: [u64; 12] = [1, 2, 5, 10, 25, 50, 100, 250, 500, 1000, 5000, 30_000];
const NS: f64 = 1e9;

#[derive(Default)]
struct Series {
    buckets: [u64; BOUNDS_MS.len()],
    count: u64,
    sum_us: u64,
}

type Key = (&'static str, String, u16);

#[derive(Default)]
struct ChoreRecord {
    failures: u64,
    worked_at_ns: i64,
}

#[derive(Default)]
pub struct Metrics {
    requests: Mutex<BTreeMap<Key, Series>>,
    chores: Mutex<BTreeMap<&'static str, ChoreRecord>>,
}

#[derive(Clone, Copy)]
pub enum Kind {
    Gauge,
    Counter,
}

pub struct Measure {
    pub name: &'static str,
    pub help: &'static str,
    pub kind: Kind,
    pub value: f64,
}

pub fn gauge(name: &'static str, help: &'static str, value: impl Into<f64>) -> Measure {
    Measure {
        name,
        help,
        kind: Kind::Gauge,
        value: value.into(),
    }
}

pub fn counter(name: &'static str, help: &'static str, value: impl Into<f64>) -> Measure {
    Measure {
        kind: Kind::Counter,
        ..gauge(name, help, value)
    }
}

pub fn count(number: impl TryInto<u64>) -> f64 {
    number.try_into().unwrap_or(u64::MAX) as f64
}

pub fn seconds(ns: i64) -> f64 {
    ns as f64 / NS
}

fn head(out: &mut String, name: &str, help: &str, kind: &str) {
    let _ = writeln!(out, "# HELP {name} {help}\n# TYPE {name} {kind}");
}

pub fn method_name(method: &Method) -> &'static str {
    const KNOWN: [&str; 9] =
        ["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "CONNECT", "TRACE"];
    KNOWN.into_iter().find(|known| *known == method.as_str()).unwrap_or("other")
}

fn held<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|e| e.into_inner())
}

pub fn render_measures(measures: &[Measure]) -> String {
    let mut out = String::new();
    for Measure { name, help, kind, value } in measures {
        let kind = match kind {
            Kind::Gauge => "gauge",
            Kind::Counter => "counter",
        };
        head(&mut out, name, help, kind);
        let _ = writeln!(out, "{name} {value}");
    }
    out
}

impl Metrics {
    pub fn record(&self, method: &'static str, route: &str, status: u16, took: Duration) {
        let key = (method, route.to_string(), status);
        let us = u64::try_from(took.as_micros()).unwrap_or(u64::MAX);
        let mut requests = held(&self.requests);
        let series = requests.entry(key).or_default();
        for (bucket, bound) in series.buckets.iter_mut().zip(BOUNDS_MS) {
            *bucket += u64::from(us <= bound * 1000);
        }
        series.count += 1;
        series.sum_us = series.sum_us.saturating_add(us);
    }

    pub fn note_chore(&self, name: &'static str, is_done: bool, now_ns: i64) {
        let mut chores = held(&self.chores);
        let record = chores.entry(name).or_default();
        if is_done {
            record.worked_at_ns = now_ns;
        } else {
            record.failures += 1;
        }
    }

    pub fn render(&self, measures: &[Measure]) -> String {
        let mut out = render_measures(measures);
        self.render_chores(&mut out);
        self.render_requests(&mut out);
        out
    }

    fn render_chores(&self, out: &mut String) {
        let chores = held(&self.chores);
        let (failures, worked) = ("oak_chore_failures_total", "oak_chore_worked_time_seconds");
        head(out, failures, "Times a background chore failed", "counter");
        for (chore, record) in chores.iter() {
            let _ = writeln!(out, "{failures}{{chore=\"{chore}\"}} {}", record.failures);
        }
        head(out, worked, "When a background chore last succeeded on this server", "gauge");
        for (chore, record) in chores.iter() {
            let at = seconds(record.worked_at_ns);
            let _ = writeln!(out, "{worked}{{chore=\"{chore}\"}} {at}");
        }
    }

    fn render_requests(&self, out: &mut String) {
        let name = "oak_request_seconds";
        head(out, name, "Time to answer", "histogram");
        for ((method, route, status), series) in held(&self.requests).iter() {
            let labels = format!("method=\"{method}\",route=\"{route}\",status=\"{status}\"");
            for (bucket, bound) in series.buckets.iter().zip(BOUNDS_MS) {
                let bound = bound as f64 / 1000.0;
                let _ = writeln!(out, "{name}_bucket{{{labels},le=\"{bound}\"}} {bucket}");
            }
            let _ = writeln!(out, "{name}_bucket{{{labels},le=\"+Inf\"}} {}", series.count);
            let _ = writeln!(out, "{name}_sum{{{labels}}} {}", series.sum_us as f64 / 1e6);
            let _ = writeln!(out, "{name}_count{{{labels}}} {}", series.count);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{Metrics, method_name};
    use http::Method;
    use std::time::Duration;

    #[test]
    fn invented_methods_share_one_line() -> Result<(), http::method::InvalidMethod> {
        let metrics = Metrics::default();
        for number in 0..500 {
            let invented = Method::from_bytes(format!("INVENTED{number}").as_bytes())?;
            metrics.record(method_name(&invented), "none", 405, Duration::ZERO);
        }
        metrics.record(method_name(&Method::GET), "none", 200, Duration::ZERO);
        let shown = metrics.render(&[]);
        assert!(!shown.contains("INVENTED"));
        assert!(shown.contains("method=\"other\",route=\"none\",status=\"405\"} 500"), "{shown}");
        assert_eq!(shown.matches("oak_request_seconds_count").count(), 2);
        Ok(())
    }
}
