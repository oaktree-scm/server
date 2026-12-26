use crate::api::json_body;
use crate::buffers::Arrivals;
use crate::gate::{Access, App, Refusal};
use crate::now_ns;
use crate::streams::{Flow, HELD_PARTS, SEND_AT_ONCE, flow};
use axum::Json;
use axum::extract::{Path, Request, State};
use axum::response::{IntoResponse, Response};
use http::header;
use oaktree_auth::{Caller, ReadRepo, RepoName, RepoRef, Upload};
use oaktree_core::RawCasWireFrame;
use oaktree_crypto::ObjectId;
use oaktree_platform::PlatformService;
use oaktree_platform::objects::{self, Fetched, Item, LARGEST_FETCH};
use oaktree_protocol::{
    FetchRequest, PACK_TYPE, PackReader, WantedObject, begin_pack, end_pack, write_frame,
    write_held,
};
use serde_json::json;
use std::collections::HashSet;
use std::sync::Arc;

const STORE_AT_ONCE: usize = 16 << 20;
const FRAMES_AT_ONCE: usize = 4096;

type RepoPath = Path<(String, String)>;

pub async fn upload(
    State(app): State<Arc<App>>,
    Path((org, repo)): RepoPath,
    request: Request,
) -> Result<Response, Refusal> {
    let (parts, body) = request.into_parts();
    let admitted = app.admit(&parts, Access::SignedIn).await?;
    let store = |frames: Vec<RawCasWireFrame>| {
        let (caller, org, repo) = (admitted.caller.clone(), org.clone(), repo.clone());
        app.work(move |service| {
            let now = now_ns();
            let name = RepoName {
                org: &org,
                repo: &repo,
            };
            let permit = service
                .catalog()
                .look(|tx| service.auth().authorize_route::<Upload, RepoRef>(tx, &caller, name, now))?;
            if frames.is_empty() {
                return Ok(0);
            }
            service.store_upload(&permit, &frames, now)
        })
    };
    store(Vec::new()).await?;
    let mut body = Arrivals::new(body);
    let mut hold = app.hold(&admitted);
    let mut reader = PackReader::default();
    let mut waiting = Vec::new();
    let mut size = 0;
    let (mut received, mut added) = (0, 0);
    while let Some(part) = body.next().await? {
        if !hold.try_more(part.len()) {
            added += store(std::mem::take(&mut waiting)).await?;
            size = 0;
            hold.set(reader.waiting());
            hold.more(part.len()).await?;
        }
        let frames = reader.push(&part).map_err(|e| Refusal::invalid(e.to_string()))?;
        if !reader.take_held().is_empty() {
            return Err(Refusal::invalid("an upload has to contain its objects"));
        }
        received += frames.len();
        size += frames.iter().map(|frame| frame.payload.len()).sum::<usize>();
        waiting.extend(frames);
        if size >= STORE_AT_ONCE || waiting.len() >= FRAMES_AT_ONCE {
            added += store(std::mem::take(&mut waiting)).await?;
            size = 0;
            hold.set(reader.waiting());
        }
    }
    reader.finish().map_err(|e| Refusal::invalid(e.to_string()))?;
    added += store(waiting).await?;
    Ok(Json(json!({ "received": received, "added": added })).into_response())
}

pub async fn missing(
    State(app): State<Arc<App>>,
    Path((org, repo)): RepoPath,
    request: Request,
) -> Result<Response, Refusal> {
    let (parts, body) = request.into_parts();
    let admitted = app.admit(&parts, Access::SignedIn).await?;
    let (bytes, _hold) =
        json_body(&app, app.hold(&admitted), &parts.headers, body, usize::MAX).await?;
    let ids: Vec<ObjectId> =
        serde_json::from_slice(&bytes).map_err(|e| Refusal::invalid(e.to_string()))?;
    if ids.len() > LARGEST_FETCH {
        return Err(Refusal::invalid(format!("ask about at most {LARGEST_FETCH} objects at a time")));
    }
    let missing = app
        .work(move |service| {
            let name = RepoName {
                org: &org,
                repo: &repo,
            };
            service.catalog().look(|tx| {
                let permit = service.auth().authorize_route::<Upload, RepoRef>(
                    tx,
                    &admitted.caller,
                    name,
                    now_ns(),
                )?;
                service.missing_objects(tx, &permit, &ids)
            })
        })
        .await?;
    Ok(Json(missing).into_response())
}

struct Wanted {
    caller: Caller,
    org: String,
    repo: String,
    request: FetchRequest,
    held: HashSet<ObjectId>,
}

fn fetch_some(
    service: &PlatformService,
    wanted: &Wanted,
    from: usize,
) -> Result<Fetched, oaktree_platform::PlatformError> {
    let name = RepoName {
        org: &wanted.org,
        repo: &wanted.repo,
    };
    let items: Vec<Item> = wanted.request.objects[from..]
        .iter()
        .map(|WantedObject { id, path }| Item {
            id: *id,
            path: path.clone(),
        })
        .collect();
    let request = &wanted.request;
    let asked = objects::Wanted {
        changeset: request.change.as_ref(),
        items: &items,
        with_contents: request.with_contents,
        held: &wanted.held,
        byte_limit: SEND_AT_ONCE,
    };
    service.catalog().look(|tx| {
        let permit = service
            .auth()
            .authorize_route::<ReadRepo, RepoRef>(tx, &wanted.caller, name, now_ns())?;
        service.fetch_objects(tx, &permit, &asked)
    })
}

fn add_fetched(pack: &mut Vec<u8>, fetched: &Fetched) -> Result<u32, Refusal> {
    for frame in &fetched.frames {
        write_frame(pack, frame).map_err(|e| Refusal::internal(&e.to_string()))?;
    }
    for id in &fetched.held {
        write_held(pack, id);
    }
    Ok((fetched.frames.len() + fetched.held.len()) as u32)
}

pub async fn fetch(
    State(app): State<Arc<App>>,
    Path((org, repo)): RepoPath,
    request: Request,
) -> Result<Response, Refusal> {
    let (parts, body) = request.into_parts();
    let admitted = app.admit(&parts, Access::AnyoneMayRead).await?;
    let (bytes, mut hold) =
        json_body(&app, app.hold(&admitted), &parts.headers, body, usize::MAX).await?;
    let mut request: FetchRequest =
        serde_json::from_slice(&bytes).map_err(|e| Refusal::invalid(e.to_string()))?;
    let wanted = Arc::new(Wanted {
        caller: admitted.caller.clone(),
        org,
        repo,
        held: std::mem::take(&mut request.held).into_iter().collect(),
        request,
    });
    let first = Arc::clone(&wanted);
    let fetched = app.work(move |service| fetch_some(service, &first, 0)).await?;
    let mut pack = begin_pack();
    let count = add_fetched(&mut pack, &fetched)?;
    let is_all = fetched.handled >= wanted.request.objects.len();
    hold.more(if is_all { pack.len() } else { SEND_AT_ONCE as usize * HELD_PARTS }).await?;
    let (flow, body) = flow();
    tokio::spawn(async move {
        let _held = (admitted, hold);
        if let Err(refusal) = send_rest(&app, &wanted, pack, count, fetched.handled, &flow).await {
            flow.fail(refusal.failure.message).await;
        }
    });
    Ok(([(header::CONTENT_TYPE, PACK_TYPE)], body).into_response())
}

async fn send_rest(
    app: &App,
    wanted: &Arc<Wanted>,
    mut pack: Vec<u8>,
    mut count: u32,
    mut handled: usize,
    flow: &Flow,
) -> Result<(), Refusal> {
    while handled < wanted.request.objects.len() {
        if !flow.send(std::mem::take(&mut pack)).await {
            return Ok(());
        }
        let next = Arc::clone(wanted);
        let fetched = app.work(move |service| fetch_some(service, &next, handled)).await?;
        handled += fetched.handled.max(1);
        count += add_fetched(&mut pack, &fetched)?;
    }
    end_pack(&mut pack, count);
    flow.send(pack).await;
    Ok(())
}
