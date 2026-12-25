use crate::buffers::{Hold, read_body};
use crate::gate::{Access, App, Refusal, options, text_header};
use crate::now_ns;
use axum::Json;
use axum::Router;
use axum::extract::{RawPathParams, Request, State};
use axum::response::{IntoResponse, Response};
use axum::routing::{MethodFilter, on};
use http::HeaderMap;
use oaktree_platform::ErrorKind;
use oaktree_platform::operation::{Entry, Method, Requester, add_text_argument};
use oaktree_platform::registry::entries;
use serde_json::{Map, Value};
use std::sync::Arc;
use url::form_urlencoded;

struct Mounted {
    entry: &'static Entry,
    schema: Value,
}

fn filter(method: Method) -> MethodFilter {
    match method {
        Method::Get => MethodFilter::GET,
        Method::Post => MethodFilter::POST,
        Method::Put => MethodFilter::PUT,
        Method::Patch => MethodFilter::PATCH,
        Method::Delete => MethodFilter::DELETE,
    }
}

pub fn mount(router: Router<Arc<App>>) -> Router<Arc<App>> {
    entries().iter().fold(router, |router, entry| {
        let mounted = Arc::new(Mounted {
            entry,
            schema: entry.input_schema(),
        });
        let handler = move |State(app): State<Arc<App>>, params: RawPathParams, request: Request| {
            operate(app, Arc::clone(&mounted), params, request)
        };
        router.route(entry.spec.path, on(filter(entry.spec.method), handler))
    })
}

fn is_json(headers: &HeaderMap) -> bool {
    text_header(headers, "content-type").is_some_and(|kind| {
        let kind = kind.split(';').next().unwrap_or_default().trim();
        kind.eq_ignore_ascii_case("application/json")
    })
}

pub async fn json_body(
    app: &App,
    hold: Hold,
    headers: &HeaderMap,
    body: axum::body::Body,
    largest: usize,
) -> Result<(Vec<u8>, Hold), Refusal> {
    let largest = largest.min(app.config.limits.json_bytes);
    let (bytes, hold) = read_body(hold, body, largest).await?;
    if !bytes.is_empty() && !is_json(headers) {
        return Err(Refusal::invalid("send the body as application/json"));
    }
    Ok((bytes, hold))
}

async fn operate(
    app: Arc<App>,
    mounted: Arc<Mounted>,
    params: RawPathParams,
    request: Request,
) -> Result<Response, Refusal> {
    let (parts, body) = request.into_parts();
    let spec = &mounted.entry.spec;
    let mut named = Map::new();
    for (name, value) in &params {
        add_text_argument(&mounted.schema, &mut named, name, value)?;
    }
    if let Some(query) = parts.uri.query() {
        for (name, value) in form_urlencoded::parse(query.as_bytes()) {
            if named.contains_key(name.as_ref()) && spec.path_parameters().any(|p| p == name) {
                return Err(Refusal::invalid(format!("'{name}' is already in the address")));
            }
            add_text_argument(&mounted.schema, &mut named, &name, &value)?;
        }
    }
    let options = options(&parts.headers)?;
    let admitted = if mounted.entry.permission.is_some() {
        let access = if spec.reads() {
            Access::AnyoneMayRead
        } else {
            Access::SignedIn
        };
        Ok(app.admit(&parts, access).await?)
    } else {
        Err(app.visitor(&parts)?)
    };
    let mut hold = match &admitted {
        Ok(admitted) => app.hold(admitted),
        Err((peer, _)) => app.buffers.hold(format!("visitor:{peer}")),
    };
    if !spec.reads() {
        let bytes;
        (bytes, hold) = json_body(&app, hold, &parts.headers, body, spec.largest_input()).await?;
        let sent: Map<String, Value> = if bytes.is_empty() {
            Map::new()
        } else {
            serde_json::from_slice(&bytes).map_err(|e| Refusal::invalid(e.to_string()))?
        };
        for (name, value) in sent {
            if named.contains_key(&name) {
                return Err(Refusal::invalid(format!("'{name}' is already in the address")));
            }
            named.insert(name, value);
        }
    }
    let value = app
        .work(move |service| {
            let _hold = hold;
            let requester = match &admitted {
                Ok(admitted) => Requester::SignedIn(&admitted.caller),
                Err((peer, _)) => Requester::Anyone(peer),
            };
            let entry = mounted.entry;
            Ok(entry.invoke(service, requester, named, &options, now_ns())?.value)
        })
        .await?;
    Ok(Json(value).into_response())
}

pub async fn nothing_here() -> Refusal {
    Refusal::new(ErrorKind::NotFound, "there is nothing at this address; see /v1/operations")
}

pub async fn wrong_method() -> Refusal {
    let mut refusal = Refusal::invalid("this address doesn't accept that method");
    refusal.status = http::StatusCode::METHOD_NOT_ALLOWED;
    refusal
}
