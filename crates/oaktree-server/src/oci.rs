use crate::buffers::{Arrivals, read_body};
use crate::gate::{Access, Admitted, App, Refusal, bearer, text_header};
use crate::now_ns;
use crate::streams::{Contents, send_contents};
use axum::Json;
use axum::body::Body;
use axum::extract::{Request, State};
use axum::response::{IntoResponse, Response};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use http::request::Parts;
use http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use oaktree_auth::{Caller, ReadArtifacts, RepoName, RepoRef, WriteArtifacts};
use oaktree_platform::{ErrorKind, PlatformError};
use oaktree_platform::images::{DEFAULT_IMAGE, INDEX, ImageName, LARGEST_MANIFEST};
use serde_json::json;
use std::collections::HashMap;
use std::sync::Arc;
use url::form_urlencoded;

const NOBODY: &str = "anonymous";
const STORE_AT_ONCE: usize = 8 << 20;
const TAGS_AT_ONCE: usize = 1000;
const VERSION: &str = "docker-distribution-api-version";
const DIGEST: &str = "docker-content-digest";

struct OciRefusal(Refusal, Option<String>);

impl From<Refusal> for OciRefusal {
    fn from(refusal: Refusal) -> Self {
        Self(refusal, None)
    }
}

impl IntoResponse for OciRefusal {
    fn into_response(self) -> Response {
        let Self(refusal, challenge) = self;
        let code = match refusal.status {
            StatusCode::UNAUTHORIZED => "UNAUTHORIZED",
            StatusCode::FORBIDDEN => "DENIED",
            StatusCode::NOT_FOUND => "NAME_UNKNOWN",
            StatusCode::TOO_MANY_REQUESTS => "TOOMANYREQUESTS",
            StatusCode::RANGE_NOT_SATISFIABLE | StatusCode::CONFLICT => "BLOB_UPLOAD_INVALID",
            _ => "UNSUPPORTED",
        };
        let body = json!({ "errors": [{ "code": code, "message": refusal.failure.message }] });
        let mut response = (refusal.status, Json(body)).into_response();
        if let Some(challenge) = challenge.and_then(|text| HeaderValue::from_str(&text).ok()) {
            response.headers_mut().insert(header::WWW_AUTHENTICATE, challenge);
        }
        response
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Name {
    org: String,
    repo: String,
    image: String,
}

impl Name {
    fn parse(text: &str) -> Option<Self> {
        let mut parts = text.splitn(3, '/');
        let (org, repo) = (parts.next()?, parts.next()?);
        Some(Self {
            org: org.to_string(),
            repo: repo.to_string(),
            image: parts.next().unwrap_or(DEFAULT_IMAGE).to_string(),
        })
    }

    fn as_ref(&self) -> ImageName<'_> {
        ImageName {
            org: &self.org,
            repo: &self.repo,
            image: &self.image,
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
enum Place {
    Blob(String),
    Uploads,
    Upload(String),
    Manifest(String),
    Referrers(String),
    Tags,
}

fn locate(path: &str) -> Option<(Name, Place)> {
    let name = |text: &str| Name::parse(text);
    if let Some(own) = path.strip_suffix("/tags/list") {
        return Some((name(own)?, Place::Tags));
    }
    if let Some(own) = path.strip_suffix("/blobs/uploads/").or(path.strip_suffix("/blobs/uploads")) {
        return Some((name(own)?, Place::Uploads));
    }
    let (rest, last) = path.rsplit_once('/')?;
    let last = last.to_string();
    if let Some(own) = rest.strip_suffix("/blobs/uploads") {
        return Some((name(own)?, Place::Upload(last)));
    }
    if let Some(own) = rest.strip_suffix("/blobs") {
        return Some((name(own)?, Place::Blob(last)));
    }
    if let Some(own) = rest.strip_suffix("/manifests") {
        return Some((name(own)?, Place::Manifest(last)));
    }
    let own = rest.strip_suffix("/referrers")?;
    Some((name(own)?, Place::Referrers(last)))
}

fn password(headers: &HeaderMap) -> Option<String> {
    let (scheme, encoded) = text_header(headers, "authorization")?.split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("basic") {
        return None;
    }
    let raw = STANDARD.decode(encoded.trim()).ok()?;
    let text = String::from_utf8(raw).ok()?;
    text.split_once(':').map(|(_, password)| password.to_string())
}

fn token_of(headers: &HeaderMap) -> Option<String> {
    password(headers).or_else(|| bearer(headers).map(str::to_string))
}

async fn admit(app: &App, parts: &mut Parts) -> Result<Admitted, OciRefusal> {
    let reads = [Method::GET, Method::HEAD].contains(&parts.method);
    let access = if reads {
        Access::AnyoneMayRead
    } else {
        Access::SignedIn
    };
    let token = token_of(&parts.headers);
    let nobody = token.as_deref() == Some(NOBODY);
    if nobody {
        parts.headers.remove(header::AUTHORIZATION);
    }
    let token = token.filter(|_| !nobody);
    if token.is_none() && (!nobody || !reads) {
        let refusal = Refusal::new(ErrorKind::Unauthenticated, "sign in first");
        return Err(OciRefusal(refusal, Some(challenge(app))));
    }
    app.admit_with(parts, token, access).await.map_err(|refusal| {
        let again = (refusal.status == StatusCode::UNAUTHORIZED).then(|| challenge(app));
        OciRefusal(refusal, again)
    })
}

fn challenge(app: &App) -> String {
    let base = &app.service.settings().public_url;
    format!("Bearer realm=\"{base}/v2/token\",service=\"oak\"")
}

pub async fn base(State(app): State<Arc<App>>, request: Request) -> Response {
    let (mut parts, _) = request.into_parts();
    match admit(&app, &mut parts).await {
        Ok(_) => ([(VERSION, "registry/2.0")], Json(json!({}))).into_response(),
        Err(refusal) => refusal.into_response(),
    }
}

pub async fn token(State(app): State<Arc<App>>, request: Request) -> Response {
    let (parts, _) = request.into_parts();
    let token = match password(&parts.headers) {
        None => NOBODY.to_string(),
        Some(token) => {
            if let Err(refusal) =
                app.admit_with(&parts, Some(token.clone()), Access::SignedIn).await
            {
                return OciRefusal::from(refusal).into_response();
            }
            token
        }
    };
    Json(json!({ "token": token, "access_token": token, "expires_in": 300 })).into_response()
}

pub async fn registry(State(app): State<Arc<App>>, request: Request) -> Response {
    let (parts, body) = request.into_parts();
    match serve(&app, parts, body).await {
        Ok(response) => response,
        Err(refusal) => refusal.into_response(),
    }
}

struct Visit {
    app: Arc<App>,
    name: Name,
    admitted: Admitted,
    query: HashMap<String, String>,
}

impl Visit {
    fn caller(&self) -> (Caller, Name) {
        (self.admitted.caller.clone(), self.name.clone())
    }

    fn address(&self, rest: &str) -> String {
        let Name { org, repo, image } = &self.name;
        format!("/v2/{org}/{repo}/{image}/{rest}")
    }
}

async fn check_route(visit: &Visit, reads: bool) -> Result<(), Refusal> {
    let (caller, name) = visit.caller();
    visit
        .app
        .work(move |service| {
            let repo = RepoName {
                org: &name.org,
                repo: &name.repo,
            };
            let now = now_ns();
            service.catalog().look(|tx| -> Result<(), PlatformError> {
                if reads {
                    service
                        .auth()
                        .authorize_route::<ReadArtifacts, RepoRef>(tx, &caller, repo, now)?;
                } else {
                    service
                        .auth()
                        .authorize_route::<WriteArtifacts, RepoRef>(tx, &caller, repo, now)?;
                }
                Ok(())
            })
        })
        .await
}

async fn serve(app: &Arc<App>, mut parts: Parts, body: Body) -> Result<Response, OciRefusal> {
    let path = parts.uri.path().strip_prefix("/v2/").unwrap_or_default();
    let (name, place) = locate(path).ok_or_else(|| {
        Refusal::new(ErrorKind::NotFound, "there is nothing at this address")
    })?;
    let query = parts.uri.query().unwrap_or_default();
    let query = form_urlencoded::parse(query.as_bytes()).into_owned().collect();
    let admitted = admit(app, &mut parts).await?;
    let visit = Visit {
        app: Arc::clone(app),
        name,
        admitted,
        query,
    };
    let method = parts.method.clone();
    let reads = [Method::GET, Method::HEAD].contains(&method);
    let read_only = match &place {
        Place::Blob(_) | Place::Manifest(_) | Place::Referrers(_) | Place::Tags if reads => true,
        Place::Uploads if method == Method::POST => false,
        Place::Upload(_)
            if [Method::GET, Method::PATCH, Method::PUT, Method::DELETE].contains(&method) =>
        {
            false
        }
        Place::Manifest(_) if method == Method::PUT => false,
        _ => return Err(crate::api::wrong_method().await.into()),
    };
    check_route(&visit, read_only).await?;
    Ok(match place {
        Place::Blob(digest) if reads => blob(visit, &parts, digest).await?,
        Place::Uploads if method == Method::POST => begin_upload(visit, body).await?,
        Place::Upload(id) if method == Method::GET => upload_status(visit, id).await?,
        Place::Upload(id) if method == Method::PATCH => {
            let at = append(&visit, &id, first_byte(&parts.headers)?, body).await?;
            upload_answer(&visit, &id, at, StatusCode::ACCEPTED)
        }
        Place::Upload(id) if method == Method::PUT => {
            let digest = visit.query.get("digest").cloned().ok_or_else(|| {
                Refusal::invalid("finish an upload with ?digest=sha256:…")
            })?;
            append(&visit, &id, first_byte(&parts.headers)?, body).await?;
            finish(&visit, id, digest).await?
        }
        Place::Upload(id) if method == Method::DELETE => {
            let (caller, name) = visit.caller();
            app.work(move |service| {
                service.cancel_image_upload(&caller, name.as_ref(), &id, now_ns())
            })
            .await?;
            StatusCode::NO_CONTENT.into_response()
        }
        Place::Manifest(reference) if reads => manifest(visit, reference).await?,
        Place::Manifest(reference) if method == Method::PUT => {
            put_manifest(visit, &parts, reference, body).await?
        }
        Place::Referrers(subject) if reads => referrers(visit, subject).await?,
        Place::Tags if reads => tags(visit).await?,
        _ => return Err(crate::api::wrong_method().await.into()),
    })
}

async fn blob(visit: Visit, parts: &Parts, digest: String) -> Result<Response, Refusal> {
    let (caller, name) = visit.caller();
    let wanted = digest.clone();
    let contents = visit
        .app
        .work(move |service| {
            let blob = service.image_blob(&caller, name.as_ref(), &wanted, now_ns())?;
            Ok(Contents {
                parts: service.parts_of(&blob.parts)?,
                size: blob.size,
                content_type: "application/octet-stream".to_string(),
                etag: blob.digest,
                file_name: None,
            })
        })
        .await?;
    let only_head = parts.method == Method::HEAD;
    let mut response =
        send_contents(&visit.app, &parts.headers, contents, only_head, visit.admitted).await?;
    set_digest(&mut response, &digest);
    Ok(response)
}

fn set_digest(response: &mut Response, digest: &str) {
    if let Ok(value) = HeaderValue::from_str(digest) {
        response.headers_mut().insert(DIGEST, value);
    }
}

fn first_byte(headers: &HeaderMap) -> Result<Option<u64>, Refusal> {
    let Some(range) = text_header(headers, "content-range") else {
        return Ok(None);
    };
    let range = range.trim_start_matches("bytes ").trim();
    range
        .split_once('-')
        .and_then(|(from, _)| from.parse().ok())
        .map(Some)
        .ok_or_else(|| Refusal::invalid("that content-range can't be read"))
}

fn upload_answer(visit: &Visit, id: &str, size: u64, status: StatusCode) -> Response {
    let headers = [
        (header::LOCATION.as_str(), visit.address(&format!("blobs/uploads/{id}"))),
        ("docker-upload-uuid", id.to_string()),
        ("range", format!("0-{}", size.saturating_sub(1))),
    ];
    (status, headers).into_response()
}

fn stored(visit: &Visit, digest: &str) -> Response {
    let mut response = (
        StatusCode::CREATED,
        [(header::LOCATION, visit.address(&format!("blobs/{digest}")))],
    )
        .into_response();
    set_digest(&mut response, digest);
    response
}

async fn begin_upload(visit: Visit, body: Body) -> Result<Response, Refusal> {
    if let (Some(digest), Some(from)) = (visit.query.get("mount"), visit.query.get("from"))
        && let Some(from) = Name::parse(from)
    {
        let (caller, name) = visit.caller();
        let wanted = digest.clone();
        let mounted = visit
            .app
            .work(move |service| {
                service.mount_image_blob(&caller, name.as_ref(), from.as_ref(), &wanted, now_ns())
            })
            .await?;
        if mounted {
            return Ok(stored(&visit, digest));
        }
    }
    let (caller, name) = visit.caller();
    let id = visit
        .app
        .work(move |service| service.start_image_upload(&caller, name.as_ref(), now_ns()))
        .await?;
    match visit.query.get("digest").cloned() {
        Some(digest) => {
            append(&visit, &id, Some(0), body).await?;
            finish(&visit, id, digest).await
        }
        None => Ok(upload_answer(&visit, &id, 0, StatusCode::ACCEPTED)),
    }
}

async fn upload_size(visit: &Visit, id: &str) -> Result<u64, Refusal> {
    let (caller, name) = visit.caller();
    let id = id.to_string();
    visit
        .app
        .work(move |service| service.image_upload_size(&caller, name.as_ref(), &id, now_ns()))
        .await
}

async fn upload_status(visit: Visit, id: String) -> Result<Response, Refusal> {
    let size = upload_size(&visit, &id).await?;
    Ok(upload_answer(&visit, &id, size, StatusCode::NO_CONTENT))
}

async fn append(
    visit: &Visit,
    id: &str,
    from: Option<u64>,
    body: Body,
) -> Result<u64, Refusal> {
    let mut at = upload_size(visit, id).await?;
    if from.is_some_and(|from| from != at) {
        let mut refusal = Refusal::invalid(format!("{at} bytes have arrived; continue from there"));
        refusal.status = StatusCode::RANGE_NOT_SATISFIABLE;
        return Err(refusal);
    }
    let mut body = Arrivals::new(body);
    let mut hold = visit.app.hold(&visit.admitted);
    let mut waiting = Vec::new();
    loop {
        let part = body.next().await?;
        let over = part.is_none();
        let part = part.unwrap_or_default();
        waiting.extend_from_slice(&part);
        let is_full = waiting.len() >= STORE_AT_ONCE || !hold.try_more(part.len());
        if is_full || (over && !waiting.is_empty()) {
            let (caller, name) = visit.caller();
            let (id, bytes) = (id.to_string(), std::mem::take(&mut waiting));
            at = visit
                .app
                .work(move |service| {
                    service.append_image_upload(&caller, name.as_ref(), &id, at, &bytes, now_ns())
                })
                .await?;
            hold.set(0);
        }
        if over {
            return Ok(at);
        }
    }
}

async fn finish(visit: &Visit, id: String, digest: String) -> Result<Response, Refusal> {
    let (caller, name) = visit.caller();
    let wanted = digest.clone();
    visit
        .app
        .work(move |service| {
            service.finish_image_upload(&caller, name.as_ref(), &id, &wanted, now_ns())
        })
        .await?;
    Ok(stored(visit, &digest))
}

async fn manifest(visit: Visit, reference: String) -> Result<Response, Refusal> {
    let (caller, name) = visit.caller();
    let (manifest, raw) = visit
        .app
        .work(move |service| service.image_manifest(&caller, name.as_ref(), &reference, now_ns()))
        .await?;
    let mut response = ([(header::CONTENT_TYPE, manifest.media_type)], raw).into_response();
    set_digest(&mut response, &manifest.digest);
    Ok(response)
}

async fn put_manifest(
    visit: Visit,
    parts: &Parts,
    reference: String,
    body: Body,
) -> Result<Response, Refusal> {
    let hold = visit.app.hold(&visit.admitted);
    let (raw, _hold) = read_body(hold, body, LARGEST_MANIFEST).await?;
    let kind = text_header(&parts.headers, "content-type").map(str::to_string);
    let (caller, name) = visit.caller();
    let manifest = visit
        .app
        .work(move |service| {
            let kind = kind.as_deref();
            service.put_image_manifest(&caller, name.as_ref(), &reference, kind, &raw, now_ns())
        })
        .await?;
    let place = visit.address(&format!("manifests/{}", manifest.digest));
    let mut response = (StatusCode::CREATED, [(header::LOCATION, place)]).into_response();
    set_digest(&mut response, &manifest.digest);
    if let Some(subject) = manifest.subject.and_then(|text| HeaderValue::from_str(&text).ok()) {
        response.headers_mut().insert("oci-subject", subject);
    }
    Ok(response)
}

async fn referrers(visit: Visit, subject: String) -> Result<Response, Refusal> {
    let (caller, name) = visit.caller();
    let kind = visit.query.get("artifactType").cloned();
    let after = visit.query.get("last").map(|digest| format!("sha256:{digest}"));
    let (about, wanted) = (subject.clone(), kind.clone());
    let page = visit
        .app
        .work(move |service| {
            let (kind, after) = (wanted.as_deref(), after.as_deref());
            service.image_referrers(&caller, name.as_ref(), &about, kind, after, now_ns())
        })
        .await?;
    let index = json!({ "schemaVersion": 2, "mediaType": INDEX, "manifests": page.items });
    let mut response = ([(header::CONTENT_TYPE, INDEX)], index.to_string()).into_response();
    if kind.is_some() {
        let applied = HeaderValue::from_static("artifactType");
        response.headers_mut().insert("oci-filters-applied", applied);
    }
    if let Some(last) = page.next {
        let mut query = form_urlencoded::Serializer::new(String::new());
        query.append_pair("last", &last);
        if let Some(kind) = &kind {
            query.append_pair("artifactType", kind);
        }
        let next = visit.address(&format!("referrers/{subject}?{}", query.finish()));
        add_next(&mut response, &next);
    }
    Ok(response)
}

fn add_next(response: &mut Response, address: &str) {
    if let Ok(value) = HeaderValue::from_str(&format!("<{address}>; rel=\"next\"")) {
        response.headers_mut().insert(header::LINK, value);
    }
}

async fn tags(visit: Visit) -> Result<Response, Refusal> {
    let limit = match visit.query.get("n") {
        None => TAGS_AT_ONCE,
        Some(text) => {
            text.parse().map_err(|_| Refusal::invalid("n must be a number")).map(
                |wanted: usize| wanted.min(TAGS_AT_ONCE),
            )?
        }
    };
    let (caller, name) = visit.caller();
    let after = visit.query.get("last").cloned();
    let mut tags = visit
        .app
        .work(move |service| {
            service.image_tags(&caller, name.as_ref(), after.as_deref(), limit + 1, now_ns())
        })
        .await?;
    let more = tags.len() > limit;
    tags.truncate(limit);
    let Name { org, repo, image } = &visit.name;
    let shown = if image == DEFAULT_IMAGE {
        format!("{org}/{repo}")
    } else {
        format!("{org}/{repo}/{image}")
    };
    let last = tags.last().cloned().unwrap_or_default();
    let mut response = Json(json!({ "name": shown, "tags": tags })).into_response();
    if more {
        add_next(&mut response, &visit.address(&format!("tags/list?n={limit}&last={last}")));
    }
    Ok(response)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn addresses_are_taken_apart_correctly() {
        let name = |image: &str| Name {
            org: "acme".to_string(),
            repo: "app".to_string(),
            image: image.to_string(),
        };
        for (path, expected) in [
            ("acme/app/tags/list", (name("main"), Place::Tags)),
            ("acme/app/web/api/tags/list", (name("web/api"), Place::Tags)),
            ("acme/app/blobs/uploads/", (name("main"), Place::Uploads)),
            ("acme/app/blobs/uploads/7", (name("main"), Place::Upload("7".to_string()))),
            ("acme/app/blobs/sha256:a", (name("main"), Place::Blob("sha256:a".to_string()))),
            ("acme/app/x/manifests/v1", (name("x"), Place::Manifest("v1".to_string()))),
            ("acme/app/referrers/d", (name("main"), Place::Referrers("d".to_string()))),
        ] {
            assert_eq!(locate(path), Some(expected), "{path}");
        }
        assert_eq!(locate("acme"), None);
        assert_eq!(locate("acme/manifests/v1"), None);
    }
}
