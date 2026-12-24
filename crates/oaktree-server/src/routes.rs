use crate::gate::{App, around};
use crate::{api, health, meta, objects, oci, raw_files, sso_page, watch};
use axum::Router;
use axum::extract::DefaultBodyLimit;
use axum::middleware::from_fn_with_state;
use axum::routing::{MethodRouter, any, get, post};
use oaktree_platform::sso::CALLBACK_PATH;
use std::sync::Arc;

pub struct RawRoute {
    pub method: &'static str,
    pub path: &'static str,
    pub summary: &'static str,
    pub permission: Option<&'static str>,
    serve: fn() -> MethodRouter<Arc<App>>,
}

pub const RAW_ROUTES: &[RawRoute] = &[
    RawRoute {
        method: "POST",
        path: "/v1/repos/{org}/{repo}/objects",
        summary: "Upload a pack of objects",
        permission: Some("object.upload"),
        serve: || post(objects::upload),
    },
    RawRoute {
        method: "POST",
        path: "/v1/repos/{org}/{repo}/objects/missing",
        summary: "Ask which of these objects still have to be uploaded",
        permission: Some("object.upload"),
        serve: || post(objects::missing),
    },
    RawRoute {
        method: "POST",
        path: "/v1/repos/{org}/{repo}/objects/fetch",
        summary: "Download objects as a pack",
        permission: Some("repo.read"),
        serve: || post(objects::fetch),
    },
    RawRoute {
        method: "GET",
        path: "/v1/repos/{org}/{repo}/raw/{*path}",
        summary: "Download one file; takes ?revision= and byte ranges",
        permission: Some("repo.read"),
        serve: || get(raw_files::repo_file),
    },
    RawRoute {
        method: "GET",
        path: "/v1/repos/{org}/{repo}/release-files/{tag}/{name}",
        summary: "Download a file of a release",
        permission: Some("repo.read"),
        serve: || get(raw_files::release_file),
    },
    RawRoute {
        method: "GET",
        path: "/v1/repos/{org}/{repo}/archive",
        summary: "Export a whole repository as a signed archive",
        permission: Some("repo.admin"),
        serve: || get(raw_files::export),
    },
    RawRoute {
        method: "POST",
        path: "/v1/orgs/{org}/archives",
        summary: "Import a repository from a signed archive; takes ?name=",
        permission: Some("repo.admin"),
        serve: || post(raw_files::import),
    },
    RawRoute {
        method: "GET",
        path: "/v1/watch",
        summary: "Follow events as they happen; takes ?org=, ?repo= and ?after=",
        permission: Some("repo.read"),
        serve: || get(watch::follow),
    },
    RawRoute {
        method: "GET",
        path: CALLBACK_PATH,
        summary: "Where an identity provider sends people back to",
        permission: None,
        serve: || get(sso_page::arrive).post(sso_page::confirm),
    },
    RawRoute {
        method: "GET",
        path: "/v2/",
        summary: "Container registry",
        permission: Some("artifact.read"),
        serve: || get(oci::base),
    },
    RawRoute {
        method: "GET",
        path: "/v2/token",
        summary: "Container registry sign-in",
        permission: None,
        serve: || get(oci::token),
    },
    RawRoute {
        method: "*",
        path: "/v2/{*rest}",
        summary: "Images, layers and manifests",
        permission: Some("artifact.read"),
        serve: || any(oci::registry),
    },
    RawRoute {
        method: "GET",
        path: "/v1/operations",
        summary: "Every operation with its input schema",
        permission: None,
        serve: || get(meta::operations),
    },
    RawRoute {
        method: "GET",
        path: "/llms.txt",
        summary: "A short guide to this API",
        permission: None,
        serve: || get(meta::guide),
    },
    RawRoute {
        method: "GET",
        path: "/.well-known/openid-configuration",
        summary: "How to check identity tokens issued to jobs here",
        permission: None,
        serve: || get(meta::issuer),
    },
    RawRoute {
        method: "GET",
        path: "/.well-known/jwks.json",
        summary: "The keys that sign those identity tokens",
        permission: None,
        serve: || get(meta::signing_keys),
    },
    RawRoute {
        method: "GET",
        path: "/health/live",
        summary: "Whether the process runs",
        permission: None,
        serve: || get(health::live),
    },
    RawRoute {
        method: "GET",
        path: "/health/ready",
        summary: "Whether the server can take requests",
        permission: None,
        serve: || get(health::ready),
    },
];

pub fn router(app: Arc<App>) -> Router {
    let raw = RAW_ROUTES
        .iter()
        .fold(Router::new(), |router, route| router.route(route.path, (route.serve)()));
    api::mount(raw)
        .fallback(api::nothing_here)
        .method_not_allowed_fallback(api::wrong_method)
        .layer(DefaultBodyLimit::disable())
        .layer(from_fn_with_state(Arc::clone(&app), around))
        .with_state(app)
}

pub fn private_router(app: Arc<App>) -> Router {
    Router::new()
        .route("/metrics", get(health::metrics))
        .route("/health/live", get(health::live))
        .route("/health/ready", get(health::ready))
        .with_state(app)
}
