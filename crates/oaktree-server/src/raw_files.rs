use crate::gate::{Access, Admitted, App, Refusal, next_part};
use crate::now_ns;
use crate::streams::{Contents, flow, send_contents};
use axum::Json;
use axum::extract::{Path, Query, Request, State};
use axum::response::{IntoResponse, Response};
use bytes::Bytes;
use http::{Method, StatusCode, header};
use oaktree_auth::{AdminRepo, OrgName, OrgRef, ReadRepo, RepoName, RepoRef};
use oaktree_core::RepoPath;
use oaktree_platform::{ErrorKind, PlatformError};
use serde::Deserialize;
use std::io::{self, BufWriter, Seek, Write};
use std::sync::Arc;
use tokio::io::AsyncWriteExt;
use tokio::runtime::Handle;

pub const ARCHIVE_TYPE: &str = "application/x-oak-archive";
const PLAIN_BYTES: &str = "application/octet-stream";
const ARCHIVE_BUFFER: usize = 1 << 20;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AtRevision {
    #[serde(default = "main_branch")]
    revision: String,
}

fn main_branch() -> String {
    "main".to_string()
}

pub async fn repo_file(
    State(app): State<Arc<App>>,
    Path((org, repo, path)): Path<(String, String, String)>,
    Query(at): Query<AtRevision>,
    request: Request,
) -> Result<Response, Refusal> {
    let (parts, _) = request.into_parts();
    let admitted = app.admit(&parts, Access::AnyoneMayRead).await?;
    let caller = admitted.caller.clone();
    let contents = app
        .work(move |service| {
            let name = RepoName {
                org: &org,
                repo: &repo,
            };
            let path = RepoPath::new(&path)?;
            let file = service.catalog().look(|tx| {
                let permit = service
                    .auth()
                    .authorize_route::<ReadRepo, RepoRef>(tx, &caller, name, now_ns())?;
                service.locate_file(tx, &permit, &at.revision, &path)
            })?;
            Ok(Contents {
                parts: service.parts_of(&[file.blob_id])?,
                size: file.size,
                content_type: PLAIN_BYTES.to_string(),
                etag: file.blob_id.to_hex(),
                file_name: path.components().last().map(str::to_string),
            })
        })
        .await?;
    send_contents(&app, &parts.headers, contents, parts.method == Method::HEAD, admitted).await
}

pub async fn release_file(
    State(app): State<Arc<App>>,
    Path((org, repo, tag, file)): Path<(String, String, String, String)>,
    request: Request,
) -> Result<Response, Refusal> {
    let (parts, _) = request.into_parts();
    let admitted = app.admit(&parts, Access::AnyoneMayRead).await?;
    let caller = admitted.caller.clone();
    let contents = app
        .work(move |service| {
            let name = RepoName {
                org: &org,
                repo: &repo,
            };
            let (_, asset) = service.catalog().look(|tx| {
                let permit = service
                    .auth()
                    .authorize_route::<ReadRepo, RepoRef>(tx, &caller, name, now_ns())?;
                service.released_file(tx, &permit, &tag, &file)
            })?;
            Ok(Contents {
                parts: service.parts_of(&[asset.blob])?,
                size: asset.size,
                content_type: asset.content_type,
                etag: asset.blob.to_hex(),
                file_name: Some(file),
            })
        })
        .await?;
    send_contents(&app, &parts.headers, contents, parts.method == Method::HEAD, admitted).await
}

struct Outgoing {
    flow: crate::streams::Flow,
    runtime: Handle,
}

impl Write for Outgoing {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let part = Bytes::copy_from_slice(bytes);
        if self.runtime.block_on(self.flow.send(part)) {
            Ok(bytes.len())
        } else {
            Err(io::ErrorKind::BrokenPipe.into())
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn busy_archives() -> Refusal {
    let mut refusal = Refusal::new(ErrorKind::Unavailable, "too many archives are moving right now");
    refusal.failure.retry_after_ms = Some(30_000);
    refusal
}

pub async fn export(
    State(app): State<Arc<App>>,
    Path((org, repo)): Path<(String, String)>,
    request: Request,
) -> Result<Response, Refusal> {
    let (parts, _) = request.into_parts();
    let Admitted { caller, seat } = app.admit(&parts, Access::SignedIn).await?;
    let file_name = format!("attachment; filename=\"{org}-{repo}.oak\"");
    let (allowed_caller, allowed_org, allowed_repo) = (caller.clone(), org.clone(), repo.clone());
    app.work(move |service| {
        let name = RepoName {
            org: &allowed_org,
            repo: &allowed_repo,
        };
        service.catalog().look(|tx| -> Result<(), PlatformError> {
            service
                .auth()
                .authorize_route::<AdminRepo, RepoRef>(tx, &allowed_caller, name, now_ns())?;
            Ok(())
        })
    })
    .await?;
    let (flow, body) = flow();
    let runtime = Handle::current();
    tokio::spawn(async move {
        let _seat = seat;
        let Ok(_turn) = app.transfers.acquire().await else {
            return;
        };
        let service = Arc::clone(&app.service);
        let work = tokio::task::spawn_blocking(move || {
            let name = RepoName {
                org: &org,
                repo: &repo,
            };
            let mut sink = BufWriter::with_capacity(
                ARCHIVE_BUFFER,
                Outgoing {
                    flow,
                    runtime: runtime.clone(),
                },
            );
            let done = service
                .export_repo(&caller, name, &mut sink, now_ns())
                .map_err(|e| e.to_string())
                .and_then(|_| sink.flush().map_err(|e| e.to_string()));
            if let Err(reason) = done {
                tracing::warn!(reason, "an export stopped");
                let (outgoing, _) = sink.into_parts();
                runtime.block_on(outgoing.flow.fail(reason));
            }
        });
        drop(work.await);
    });
    Ok((
        [
            (header::CONTENT_TYPE, ARCHIVE_TYPE.to_string()),
            (header::CONTENT_DISPOSITION, file_name),
        ],
        body,
    )
        .into_response())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ImportAs {
    #[serde(default)]
    name: Option<String>,
}

pub async fn import(
    State(app): State<Arc<App>>,
    Path(org): Path<String>,
    Query(import): Query<ImportAs>,
    request: Request,
) -> Result<Response, Refusal> {
    let (parts, mut body) = request.into_parts();
    let Admitted { caller, seat: _seat } = app.admit(&parts, Access::SignedIn).await?;
    let (allowed_caller, allowed_org) = (caller.clone(), org.clone());
    app.work(move |service| {
        service.catalog().look(|tx| -> Result<(), PlatformError> {
            let org = OrgName(&allowed_org);
            service
                .auth()
                .authorize_route::<AdminRepo, OrgRef>(tx, &allowed_caller, org, now_ns())?;
            Ok(())
        })
    })
    .await?;
    let _turn = app.transfers.try_acquire().map_err(|_| busy_archives())?;
    let broken = |e: io::Error| Refusal::internal(&e.to_string());
    let held = tempfile::tempfile_in(&app.scratch).map_err(broken)?;
    let mut file = tokio::fs::File::from_std(held);
    let limit = app.config.limits.archive_bytes;
    let mut size = 0;
    while let Some(part) = next_part(&mut body).await? {
        size += part.len() as u64;
        if size > limit {
            return Err(Refusal::new(ErrorKind::TooLarge, format!("the archive is over {limit} bytes")));
        }
        file.write_all(&part).await.map_err(broken)?;
    }
    file.flush().await.map_err(broken)?;
    let mut file = file.into_std().await;
    let repo = app
        .work(move |service| {
            file.rewind().map_err(oaktree_storage::StorageError::from)?;
            service.import_repo(&caller, OrgName(&org), import.name.as_deref(), &mut file, now_ns())
        })
        .await?;
    Ok((StatusCode::CREATED, Json(repo)).into_response())
}
