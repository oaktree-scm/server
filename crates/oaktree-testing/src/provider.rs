use crate::Any;
use axum::extract::{Form, Query, State};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use http::StatusCode;
use oaktree_client::now_ns;
use oaktree_crypto::{JwkSet, JwtSigner};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::net::Ipv4Addr;
use std::sync::{Arc, Mutex};
use tokio::net::TcpListener;
use tokio::task::JoinHandle;

pub const CLIENT_ID: &str = "oak";
pub const CLIENT_SECRET: &str = "not a real client secret";
const CODE: &str = "the-code";

type Fields = BTreeMap<String, String>;

struct Desk {
    url: String,
    signer: JwtSigner,
    email: String,
    asked: Mutex<Fields>,
}

pub struct Provider {
    pub url: String,
    task: JoinHandle<()>,
}

impl Drop for Provider {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn describe(State(desk): State<Arc<Desk>>) -> Json<Value> {
    let url = &desk.url;
    Json(json!({
        "issuer": url,
        "jwks_uri": format!("{url}/keys"),
        "authorization_endpoint": format!("{url}/authorize"),
        "token_endpoint": format!("{url}/token"),
    }))
}

async fn authorize(State(desk): State<Arc<Desk>>, Query(asked): Query<Fields>) -> Response {
    let back = format!(
        "{}?state={}&code={CODE}",
        asked.get("redirect_uri").map_or("", String::as_str),
        asked.get("state").map_or("", String::as_str)
    );
    *desk.asked.lock().unwrap_or_else(|e| e.into_inner()) = asked;
    back.into_response()
}

async fn token(State(desk): State<Arc<Desk>>, Form(form): Form<Fields>) -> Response {
    let asked = desk.asked.lock().unwrap_or_else(|e| e.into_inner()).clone();
    let is_right = form.get("code").is_some_and(|code| code == CODE)
        && form.get("client_secret").is_some_and(|secret| secret == CLIENT_SECRET)
        && form.get("redirect_uri") == asked.get("redirect_uri")
        && form.contains_key("code_verifier");
    if !is_right {
        return StatusCode::BAD_REQUEST.into_response();
    }
    let claims = json!({
        "iss": desk.url, "aud": CLIENT_ID, "sub": "77", "email": desk.email,
        "email_verified": true, "name": "Bo Li", "nonce": asked.get("nonce"),
        "exp": now_ns() / 1_000_000_000 + 300,
    });
    match desk.signer.sign(&claims) {
        Ok(signed) => Json(json!({ "id_token": signed })).into_response(),
        Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

impl Provider {
    pub async fn start(email: &str) -> Any<Self> {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let url = format!("http://{}", listener.local_addr()?);
        let desk = Arc::new(Desk {
            url: url.clone(),
            signer: JwtSigner::generate()?,
            email: email.to_string(),
            asked: Mutex::default(),
        });
        let keys = JwkSet {
            keys: vec![desk.signer.jwk()],
        };
        let app = Router::new()
            .route("/.well-known/openid-configuration", get(describe))
            .route("/keys", get(move || async move { Json(json!(keys)) }))
            .route("/authorize", get(authorize))
            .route("/token", post(token))
            .with_state(desk);
        let task = tokio::spawn(async move { drop(axum::serve(listener, app).await) });
        Ok(Self { url, task })
    }
}
