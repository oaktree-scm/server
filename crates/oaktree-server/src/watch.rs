use crate::gate::{Access, Admitted, App, Refusal, too_many};
use crate::now_ns;
use crate::streams::{Flow, flow};
use axum::extract::{Query, Request, State};
use axum::response::{IntoResponse, Response};
use http::header;
use oaktree_auth::{Caller, OrgName, OrgRef, ReadOrg, ReadRepo, RepoName, RepoRef};
use oaktree_platform::following::{Followed, News};
use oaktree_platform::{PlatformError, PlatformService};
use oaktree_protocol::{ErrorBody, EVENTS_TYPE};
use oaktree_storage::{MvccCatalog, StorageError, event_stream};
use serde::Deserialize;
use serde_json::{Value, json};
use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;
use tokio::sync::watch;

const PAGE: usize = 200;
const HEARTBEAT: Duration = Duration::from_secs(20);
const LOOK_AT_MOST_EVERY: Duration = Duration::from_millis(20);

#[derive(Default)]
pub struct Hub {
    topics: Mutex<HashMap<String, watch::Sender<u64>>>,
}

impl Hub {
    fn topics(&self) -> MutexGuard<'_, HashMap<String, watch::Sender<u64>>> {
        self.topics.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn follow(&self, owner: &str, seen: u64) -> watch::Receiver<u64> {
        self.topics()
            .entry(owner.to_string())
            .or_insert_with(|| watch::channel(seen).0)
            .subscribe()
    }

    fn look(&self, catalog: &MvccCatalog) -> Result<(), StorageError> {
        let owners: Vec<String> = {
            let mut topics = self.topics();
            topics.retain(|_, topic| topic.receiver_count() > 0);
            topics.keys().cloned().collect()
        };
        if owners.is_empty() {
            return Ok(());
        }
        for owner in owners {
            let stream = event_stream(&owner)?;
            let last = catalog.look(|tx| tx.last_sequence(&stream))?;
            if let Some(topic) = self.topics().get(&owner) {
                topic.send_if_modified(|seen| {
                    let newer = last > *seen;
                    *seen = last.max(*seen);
                    newer
                });
            }
        }
        Ok(())
    }

    pub async fn keep_looking(self: Arc<Self>, catalog: Arc<MvccCatalog>) {
        let mut revisions = catalog.revisions();
        while revisions.changed().await.is_ok() {
            let (hub, catalog) = (Arc::clone(&self), Arc::clone(&catalog));
            match tokio::task::spawn_blocking(move || hub.look(&catalog)).await {
                Ok(Ok(())) => {}
                Ok(Err(error)) => tracing::error!(%error, "could not look for new events"),
                Err(error) => tracing::error!(%error, "looking for new events crashed"),
            }
            tokio::time::sleep(LOOK_AT_MOST_EVERY).await;
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WatchQuery {
    org: String,
    #[serde(default)]
    repo: Option<String>,
    #[serde(default)]
    after: Option<u64>,
}

fn look_up(
    service: &PlatformService,
    caller: &Caller,
    query: &WatchQuery,
    after: Option<u64>,
) -> Result<News, PlatformError> {
    let now = now_ns();
    let followed = match &query.repo {
        Some(repo) => {
            let name = RepoName {
                org: &query.org,
                repo,
            };
            service.catalog().look(|tx| {
                service
                    .auth()
                    .authorize_route::<ReadRepo, RepoRef>(tx, caller, name, now)
            })?;
            Followed::Repo(name)
        }
        None => {
            let name = OrgName(&query.org);
            service.catalog().look(|tx| {
                service
                    .auth()
                    .authorize_route::<ReadOrg, OrgRef>(tx, caller, name, now)
            })?;
            Followed::Org(name)
        }
    };
    service.news(caller, followed, after, PAGE, now)
}

pub async fn follow(
    State(app): State<Arc<App>>,
    Query(query): Query<WatchQuery>,
    request: Request,
) -> Result<Response, Refusal> {
    let (parts, _) = request.into_parts();
    let Admitted { caller, seat } = app.admit(&parts, Access::SignedIn).await?;
    let watching = app
        .watchers
        .take(caller.token.claims.subject.key())
        .ok_or_else(too_many)?;
    drop(seat);
    let (first_caller, first_query) = (caller.clone(), query.clone());
    let first = app
        .work(move |service| look_up(service, &first_caller, &first_query, first_query.after))
        .await?;
    let (flow, body) = flow();
    tokio::spawn(async move {
        let _watching = watching;
        if let Err(refusal) = tell(&app, caller, query, first, &flow).await {
            let last = ErrorBody {
                error: refusal.failure,
            };
            flow.send(line(&json!(last))).await;
        }
    });
    Ok(([(header::CONTENT_TYPE, EVENTS_TYPE)], body).into_response())
}

fn line(value: &Value) -> Vec<u8> {
    let mut text = value.to_string().into_bytes();
    text.push(b'\n');
    text
}

async fn tell(
    app: &App,
    caller: Caller,
    query: WatchQuery,
    first: News,
    flow: &Flow,
) -> Result<(), Refusal> {
    let mut newest = app.hub.follow(&first.owner, first.seen);
    let mut draining = app.draining.clone();
    let mut news = first;
    let mut start = true;
    loop {
        let mut out = Vec::new();
        for event in &news.events {
            out.extend(line(&json!(event)));
        }
        if start || !news.events.is_empty() {
            out.extend(line(&json!({ "seen": news.seen })));
        }
        start = false;
        if !out.is_empty() && !flow.send(out).await {
            return Ok(());
        }
        let after = news.seen;
        let (next_caller, next_query) = (caller.clone(), query.clone());
        news = app
            .work(move |service| look_up(service, &next_caller, &next_query, Some(after)))
            .await?;
        if news.seen > after {
            continue;
        }
        tokio::select! {
            changed = async { newest.wait_for(|last| *last > after).await.is_ok() } => {
                if !changed {
                    return Ok(());
                }
            }
            () = tokio::time::sleep(HEARTBEAT) => {
                if !flow.send(line(&json!({ "seen": after }))).await {
                    return Ok(());
                }
            }
            () = async { drop(draining.wait_for(|over| *over).await) } => return Ok(()),
        }
    }
}
