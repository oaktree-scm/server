use crate::Any;
use axum::Router;
use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, State};
use axum::response::{IntoResponse, Response};
use chrono::{DateTime, Utc};
use oaktree_server::config::Bucketed;
use http::{HeaderMap, Method, StatusCode, Uri};
use std::collections::BTreeMap;
use std::fmt::Write;
use std::net::Ipv4Addr;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;
use tokio::net::TcpListener;
use tokio::task::JoinHandle;

const PAGE: usize = 100;
pub const NAME: &str = "contents";
pub const KEY_ID: &str = "oak-test-key";
pub const SECRET: &str = "not a real secret";

pub fn bucketed(url: &str, dir: &Path, prefix: &str) -> Any<Bucketed> {
    let secret = dir.join("bucket.secret");
    std::fs::write(&secret, SECRET)?;
    Ok(Bucketed {
        bucket: NAME.to_string(),
        prefix: prefix.to_string(),
        region: "test-1".to_string(),
        endpoint: Some(url.to_string()),
        access_key_id: Some(KEY_ID.to_string()),
        secret_access_key_file: Some(secret),
        trust: None,
        allow_http: true,
    })
}

pub fn real_bucket() -> Any<String> {
    let reason = "name an S3 server in OAK_TEST_BUCKET; docs/proof.md says how to start one";
    Ok(std::env::var("OAK_TEST_BUCKET").map_err(|_| reason)?)
}

type Files = BTreeMap<String, (Bytes, DateTime<Utc>)>;

#[derive(Default)]
struct Shelf {
    files: Mutex<Files>,
    is_down: AtomicBool,
}

pub struct FakeBucket {
    pub url: String,
    shelf: Arc<Shelf>,
    task: JoinHandle<()>,
}

impl Drop for FakeBucket {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl Shelf {
    fn files(&self) -> MutexGuard<'_, Files> {
        self.files.lock().unwrap_or_else(|e| e.into_inner())
    }
}

fn unescape(text: &str) -> String {
    text.replace("%2F", "/").replace("%2f", "/")
}

fn question<'a>(uri: &'a Uri, name: &str) -> Option<&'a str> {
    uri.query()?.split('&').find_map(|part| part.strip_prefix(name)?.strip_prefix('='))
}

fn list(files: &Files, uri: &Uri) -> String {
    let prefix = unescape(question(uri, "prefix").unwrap_or_default());
    let after = unescape(question(uri, "continuation-token").unwrap_or_default());
    let found: Vec<_> = files
        .iter()
        .filter(|(key, _)| key.starts_with(&prefix) && **key > after)
        .take(PAGE + 1)
        .collect();
    let mut out = format!(
        "<ListBucketResult><Name>{NAME}</Name><IsTruncated>{}</IsTruncated>",
        found.len() > PAGE
    );
    let page = &found[..found.len().min(PAGE)];
    if let (true, Some((last, _))) = (found.len() > PAGE, page.last()) {
        let _ = write!(out, "<NextContinuationToken>{last}</NextContinuationToken>");
    }
    for (key, (bytes, at)) in page {
        let _ = write!(
            out,
            "<Contents><Key>{key}</Key><LastModified>{}</LastModified><ETag>\"1\"</ETag>\
             <Size>{}</Size></Contents>",
            at.to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
            bytes.len()
        );
    }
    out + "</ListBucketResult>"
}

async fn answer(
    State(shelf): State<Arc<Shelf>>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if shelf.is_down.load(Ordering::Relaxed) {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    }
    let signed = headers.get("authorization").and_then(|value| value.to_str().ok());
    if !signed.is_some_and(|text| text.contains(KEY_ID)) {
        return StatusCode::FORBIDDEN.into_response();
    }
    let key_in = |path: &str| {
        let path = unescape(path);
        path.trim_start_matches('/').strip_prefix(NAME).map(|key| key.trim_start_matches('/').to_string())
    };
    let Some(key) = key_in(uri.path()) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let mut files = shelf.files();
    if key.is_empty() {
        return list(&files, &uri).into_response();
    }
    if method == Method::PUT {
        let copied = headers.get("x-amz-copy-source").and_then(|value| value.to_str().ok());
        let bytes = match copied.and_then(key_in) {
            Some(from) => match files.get(&from) {
                Some((bytes, _)) => bytes.clone(),
                None => return StatusCode::NOT_FOUND.into_response(),
            },
            None => body,
        };
        files.insert(key, (bytes, Utc::now()));
        let done = "<CopyObjectResult><ETag>\"1\"</ETag></CopyObjectResult>";
        return ([("etag", "\"1\"")], done).into_response();
    }
    if method == Method::DELETE {
        files.remove(&key);
        return StatusCode::NO_CONTENT.into_response();
    }
    match files.get(&key) {
        None => StatusCode::NOT_FOUND.into_response(),
        Some((bytes, at)) => {
            let at = at.format("%a, %d %b %Y %H:%M:%S GMT").to_string();
            ([("etag", "\"1\"".to_string()), ("last-modified", at)], bytes.clone()).into_response()
        }
    }
}

impl FakeBucket {
    pub async fn start() -> Any<Self> {
        let shelf = Arc::new(Shelf::default());
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let url = format!("http://{}", listener.local_addr()?);
        let app = Router::new()
            .fallback(answer)
            .layer(DefaultBodyLimit::disable())
            .with_state(Arc::clone(&shelf));
        let task = tokio::spawn(async move { drop(axum::serve(listener, app).await) });
        Ok(Self { url, shelf, task })
    }

    pub fn keys(&self, prefix: &str) -> Vec<String> {
        self.shelf.files().keys().filter(|key| key.starts_with(prefix)).cloned().collect()
    }

    pub fn put(&self, key: &str, bytes: impl Into<Bytes>) {
        self.shelf.files().insert(key.to_string(), (bytes.into(), Utc::now()));
    }

    pub fn take(&self, key: &str) -> Option<Bytes> {
        self.shelf.files().remove(key).map(|(bytes, _)| bytes)
    }

    pub fn age(&self, by: Duration) {
        for (_, at) in self.shelf.files().values_mut() {
            *at -= by;
        }
    }

    pub fn turn(&self, on: bool) {
        self.shelf.is_down.store(!on, Ordering::Relaxed);
    }
}
