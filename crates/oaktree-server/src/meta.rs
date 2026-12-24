use crate::gate::App;
use crate::routes::RAW_ROUTES;
use axum::Json;
use axum::extract::State;
use axum::response::{IntoResponse, Response};
use http::header;
use oaktree_platform::registry::entries;
use serde_json::{Value, json};
use std::fmt::Write;
use std::sync::{Arc, LazyLock};

pub async fn issuer(State(app): State<Arc<App>>) -> Json<Value> {
    let base = &app.service.settings().public_url;
    Json(json!({
        "issuer": base,
        "jwks_uri": format!("{base}/.well-known/jwks.json"),
        "response_types_supported": ["id_token"],
        "subject_types_supported": ["public"],
        "id_token_signing_alg_values_supported": ["ES256"],
    }))
}

pub async fn signing_keys(State(app): State<Arc<App>>) -> Response {
    let keys = Json(app.service.keys().token_keys());
    ([(header::CACHE_CONTROL, "public, max-age=300")], keys).into_response()
}

static OPERATIONS: LazyLock<Value> = LazyLock::new(|| {
    let operations: Vec<Value> = entries()
        .iter()
        .map(|entry| {
            json!({
                "name": entry.spec.name,
                "method": entry.spec.method,
                "path": entry.spec.path,
                "summary": entry.spec.summary,
                "permission": entry.permission,
                "scope": entry.scope,
                "input": entry.input_schema(),
            })
        })
        .collect();
    let raw: Vec<Value> = RAW_ROUTES
        .iter()
        .map(|route| {
            json!({
                "method": route.method,
                "path": route.path,
                "summary": route.summary,
                "permission": route.permission,
            })
        })
        .collect();
    json!({ "operations": operations, "raw": raw })
});

pub async fn operations() -> Json<&'static Value> {
    Json(&OPERATIONS)
}

static GUIDE: LazyLock<String> = LazyLock::new(|| {
    let mut out = String::from(
        "# Oak\n\nOak keeps source code, reviews, issues, pipelines, releases and images.\n\n\
         Send `Authorization: Bearer <token>`. Reads take their options from the query string; \
         everything else takes a JSON object. Errors are `{\"error\": {\"kind\", \"message\"}}`.\n\
         `/v1/operations` has the full input schema of every operation.\n\
         `x-oak-dry-run: true` checks a change without making it. \
         `x-oak-idempotency-key` makes a retry safe.\n\n## Operations\n\n",
    );
    for entry in entries() {
        let spec = &entry.spec;
        let _ = writeln!(
            out,
            "- `{}` {} {}: {}",
            spec.name,
            spec.method.as_str(),
            spec.path,
            spec.summary
        );
    }
    out.push_str("\n## Files and streams\n\n");
    for route in RAW_ROUTES {
        let _ = writeln!(out, "- {} {}: {}", route.method, route.path, route.summary);
    }
    out
});

pub async fn guide() -> Response {
    ([(header::CONTENT_TYPE, "text/plain; charset=utf-8")], GUIDE.as_str()).into_response()
}

