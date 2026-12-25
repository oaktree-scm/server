use serde_json::{Value, json};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Urgency {
    WakeSomeone,
    WorkingHours,
}

pub struct Alert {
    pub name: &'static str,
    pub when: &'static str,
    pub minutes: u32,
    pub urgency: Urgency,
    pub meaning: &'static str,
    pub topic: &'static str,
}

const fn urgent(
    name: &'static str,
    when: &'static str,
    minutes: u32,
    meaning: &'static str,
    topic: &'static str,
) -> Alert {
    Alert {
        name,
        when,
        minutes,
        urgency: Urgency::WakeSomeone,
        meaning,
        topic,
    }
}

const fn later(
    name: &'static str,
    when: &'static str,
    minutes: u32,
    meaning: &'static str,
    topic: &'static str,
) -> Alert {
    Alert {
        urgency: Urgency::WorkingHours,
        ..urgent(name, when, minutes, meaning, topic)
    }
}

pub const ALERTS: &[Alert] = &[
    urgent(
        "OakServerGone",
        "up{job=~\"oak.*\"} == 0 or absent(oak_ready)",
        2,
        "A server cannot be reached at all",
        "cluster",
    ),
    urgent(
        "OakStoreNotAnswering",
        "oak_ready == 0",
        1,
        "A server cannot read its records",
        "cluster",
    ),
    urgent(
        "OakShardWithoutLeader",
        "max(oak_shards_without_leader) > 0",
        1,
        "Some repositories cannot be used",
        "cluster",
    ),
    urgent(
        "OakErrors",
        "sum(rate(oak_request_seconds_count{status=~\"5..\"}[5m])) \
         / sum(rate(oak_request_seconds_count[5m])) > 0.0144 \
         and sum(rate(oak_request_seconds_count{status=~\"5..\"}[1h])) \
         / sum(rate(oak_request_seconds_count[1h])) > 0.0144",
        2,
        "So many requests fail that a month's allowance for 99.9% would be gone in two days",
        "errors",
    ),
    urgent(
        "OakLandingSlow",
        "histogram_quantile(0.99, sum by (le) \
         (rate(oak_request_seconds_bucket{route=~\".*/land\"}[10m]))) > 1",
        10,
        "One landing in a hundred takes longer than a second",
        "errors",
    ),
    urgent(
        "OakObjectsDamaged",
        "oak_objects_damaged > 0",
        0,
        "Stored contents are damaged and no good copy was found",
        "damage",
    ),
    urgent(
        "OakDiskFilling",
        "predict_linear(oak_free_bytes[6h], 86400) < 0 or oak_free_bytes < 5e9",
        15,
        "A disk will be full within a day",
        "disk",
    ),
    urgent(
        "OakBackupsLate",
        "max(oak_backups_wanted) > 0 and time() - max(oak_backup_time_seconds) > 3600",
        10,
        "There is no backup of the last hour",
        "backups",
    ),
    urgent(
        "OakBackupIncomplete",
        "max(oak_backup_missing_objects) > 0",
        60,
        "The last backup lacks objects that could not be read",
        "backups",
    ),
    urgent(
        "OakCertificateEnding",
        "oak_certificate_end_time_seconds - time() < 5 * 86400",
        60,
        "The TLS certificate expires within five days",
        "certificates",
    ),
    urgent(
        "OakCrowded",
        "oak_requests_in_flight / oak_requests_limit > 0.8",
        5,
        "A server is close to refusing requests",
        "errors",
    ),
    later(
        "OakNoBackups",
        "max(oak_backups_wanted) == 0",
        60,
        "Nobody set up backups",
        "backups",
    ),
    later(
        "OakDiskReturnedWrongData",
        "increase(oak_objects_healed_total[1d]) > 0 or oak_damaged_ranges > 0",
        0,
        "Damaged contents were found on a disk that may be failing",
        "damage",
    ),
    later(
        "OakCopiesMissing",
        "max(oak_nodes_copying) > 0",
        120,
        "Some contents have fewer copies than they should",
        "cluster",
    ),
    later(
        "OakChoreFailing",
        "sum by (chore) (increase(oak_chore_failures_total[30m])) > 5",
        15,
        "A background chore keeps failing",
        "errors",
    ),
    later(
        "OakJobsWaiting",
        "max(oak_job_wait_seconds) > 1800",
        10,
        "A job has waited half an hour for a runner",
        "runners",
    ),
    later(
        "OakWebhooksLate",
        "max(oak_webhook_wait_seconds) > 300",
        10,
        "Webhooks are sent more than five minutes late",
        "errors",
    ),
];

pub fn rules() -> Value {
    let rules: Vec<Value> = ALERTS
        .iter()
        .map(|alert| {
            json!({
                "alert": alert.name,
                "expr": alert.when,
                "for": format!("{}m", alert.minutes),
                "labels": { "severity": match alert.urgency {
                    Urgency::WakeSomeone => "page",
                    Urgency::WorkingHours => "ticket",
                } },
                "annotations": {
                    "summary": alert.meaning,
                    "runbook": format!("oak-server guide {}", alert.topic),
                },
            })
        })
        .collect();
    json!({ "groups": [{ "name": "oak", "rules": rules }] })
}
