use crate::gate::App;
use crate::metrics::{Measure, count, counter, gauge, seconds};
use crate::now_ns;
use axum::extract::State;
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};
use oaktree_platform::{PlatformError, PlatformService};
use oaktree_storage::free_space;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;
use tokio::time::timeout;

pub const METRICS_TYPE: &str = "text/plain; version=0.0.4";
const TIME_TO_ANSWER: Duration = Duration::from_secs(5);

pub async fn live() -> &'static str {
    "alive\n"
}

pub fn free_measure(bytes: f64) -> Measure {
    gauge("oak_free_bytes", "Free space where this server stores data", bytes)
}

pub fn certificate_measure(ends_at_ns: i64) -> Measure {
    let help = "When the TLS certificate in use expires";
    gauge("oak_certificate_end_time_seconds", help, seconds(ends_at_ns))
}

async fn answers(app: &App) -> bool {
    let look = |service: &PlatformService| -> Result<u64, PlatformError> {
        service.catalog().look(|tx| Ok(tx.revision_for("sys.accounts", "")?))
    };
    timeout(TIME_TO_ANSWER, app.work(look)).await.is_ok_and(|answer| answer.is_ok())
}

pub async fn ready(State(app): State<Arc<App>>) -> Response {
    let refuse = |reason: &'static str| (StatusCode::SERVICE_UNAVAILABLE, reason).into_response();
    if *app.draining.borrow() {
        return refuse("stopping\n");
    }
    if !answers(&app).await {
        return refuse("the store does not answer\n");
    }
    "ready\n".into_response()
}

fn of_this_server(app: &App) -> Vec<Measure> {
    let cas = app.service.cas();
    let health = cas.health();
    let limit = app.config.limits.requests;
    let in_flight = limit.saturating_sub(app.requests.available_permits());
    let mut all = vec![
        gauge("oak_requests_in_flight", "Requests being answered", count(in_flight)),
        gauge("oak_requests_limit", "Most requests answered at once", count(limit)),
        gauge("oak_buffered_bytes", "Memory held by large requests", count(app.buffers.total())),
        gauge("oak_buffered_limit", "Most memory large requests may hold", count(app.buffers.limit())),
        gauge("oak_watchers", "Open watch streams", count(app.watchers.total())),
        gauge("oak_revision", "Latest committed revision", count(app.service.catalog().revision())),
        gauge("oak_objects", "Objects stored on this server", count(cas.object_count())),
        gauge(
            "oak_object_bytes",
            "Bytes of objects stored on this server",
            count(cas.total_stored_bytes()),
        ),
        counter(
            "oak_objects_checked_total",
            "Stored objects read again to look for damage",
            count(health.checked),
        ),
        counter(
            "oak_objects_healed_total",
            "Damaged objects replaced with a good copy",
            count(health.healed),
        ),
        gauge(
            "oak_objects_damaged",
            "Damaged objects for which no good copy was found",
            count(health.damaged),
        ),
        gauge(
            "oak_damaged_ranges",
            "Unreadable parts of the object files found at the last start",
            count(cas.recovery_report().damaged_ranges.len()),
        ),
        gauge(
            "oak_branches_landing",
            "Branches that changes are landing on right now",
            count(app.service.landing().active_branch_queues()),
        ),
    ];
    if let Ok(free) = free_space(&app.config.data_dir) {
        all.push(free_measure(count(free)));
    }
    if let Some(at_ns) = app.certificates.ends_at() {
        all.push(certificate_measure(at_ns));
    }
    all
}

fn of_the_cluster(app: &App) -> Vec<Measure> {
    let Some(cluster) = &app.cluster else {
        return Vec::new();
    };
    let replicas = cluster.replicas();
    let led = replicas.iter().filter(|replica| replica.leads()).count();
    let lost = replicas.iter().filter(|replica| replica.leader().is_none()).count();
    let total = count(cluster.shards().all().count());
    let mut all = vec![
        gauge("oak_shards", "Shards in the cluster", total),
        gauge("oak_shards_held", "Shards this server has a copy of", count(replicas.len())),
        gauge("oak_shards_led", "Shards this server decides for", count(led)),
        gauge(
            "oak_shards_without_leader",
            "Shards held here for which nobody can decide right now",
            count(lost),
        ),
    ];
    if let Ok(layout) = cluster.layout() {
        let unsettled = layout.nodes.values().filter(|node| node.settled != layout.epoch()).count();
        all.push(gauge("oak_nodes", "Servers in the cluster", count(layout.nodes.len())));
        all.push(gauge(
            "oak_nodes_copying",
            "Servers that are still copying what they should hold",
            count(unsettled),
        ));
    }
    all
}

fn of_shared_work(app: &App) -> Vec<Measure> {
    let has_backups = app.config.backup.is_some();
    let backed_up_at = app.backed_up_at.load(Ordering::Relaxed);
    let mut all = vec![
        gauge("oak_backups_wanted", "Whether this server is set up to make backups", has_backups),
        gauge(
            "oak_backup_time_seconds",
            "When this server last finished a backup",
            seconds(backed_up_at),
        ),
    ];
    if !app.does_shared_work() {
        return all;
    }
    all.push(gauge(
        "oak_backup_missing_objects",
        "Objects that could not be read for the last backup",
        app.backup_misses.load(Ordering::Relaxed) as f64,
    ));
    match app.service.backlog(now_ns()) {
        Ok(backlog) => all.extend([
            gauge("oak_jobs_waiting", "Jobs waiting for a runner", count(backlog.jobs.waiting)),
            gauge(
                "oak_job_wait_seconds",
                "How long the oldest waiting job has waited",
                seconds(backlog.jobs.longest_wait_ns),
            ),
            gauge(
                "oak_webhooks_waiting",
                "Webhook deliveries that should have been sent",
                count(backlog.webhooks.waiting),
            ),
            gauge(
                "oak_webhook_wait_seconds",
                "How long the oldest of them has waited",
                seconds(backlog.webhooks.longest_wait_ns),
            ),
        ]),
        Err(error) => tracing::warn!(%error, "could not count waiting work"),
    }
    all
}

pub async fn metrics(State(app): State<Arc<App>>) -> Response {
    let is_ready = answers(&app).await;
    let own = Arc::clone(&app);
    let gathered = tokio::task::spawn_blocking(move || {
        let mut all = vec![gauge("oak_ready", "Whether the store answers", is_ready)];
        all.extend(of_this_server(&own));
        all.extend(of_the_cluster(&own));
        if is_ready {
            all.extend(of_shared_work(&own));
        }
        own.metrics.render(&all)
    });
    match gathered.await {
        Ok(text) => ([(header::CONTENT_TYPE, METRICS_TYPE)], text).into_response(),
        Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}
