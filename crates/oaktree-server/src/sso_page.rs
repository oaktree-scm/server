use crate::buffers::read_body;
use crate::gate::{App, Refusal};
use axum::extract::{Query, Request, State};
use axum::response::{IntoResponse, Response};
use http::{StatusCode, header};
use oaktree_platform::operation::{Options, Requester};
use oaktree_platform::sso::{AskToConfirm, CALLBACK_PATH};
use oaktree_platform::{ErrorKind, PlatformError, registry};
use serde::Deserialize;
use serde_json::{Map, Value, json};
use std::sync::Arc;
use url::form_urlencoded;

const SAFETY: &str = "default-src 'none'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'";

#[derive(Deserialize)]
pub struct Answer {
    #[serde(default)]
    state: String,
    #[serde(default)]
    code: String,
    #[serde(default)]
    error: Option<String>,
}

fn escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '&' => out.push_str("&amp;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(c),
        }
    }
    out
}

fn page(status: StatusCode, body: &str) -> Response {
    let headers = [
        (header::CONTENT_TYPE.as_str(), "text/html; charset=utf-8"),
        ("content-security-policy", SAFETY),
        ("referrer-policy", "no-referrer"),
        ("x-frame-options", "DENY"),
    ];
    let html = format!(
        "<!doctype html><html lang=\"en\"><meta charset=\"utf-8\"><title>Oak sign-in</title>\
         <main>{body}</main></html>"
    );
    (status, headers, html).into_response()
}

fn failed(refusal: &Refusal) -> Response {
    let reason = escape(&refusal.failure.message);
    page(refusal.status, &format!("<h1>Sign-in did not work</h1><p>{reason}</p>"))
}

async fn call(app: &App, peer: String, name: &'static str, input: Value) -> Result<Value, Refusal> {
    let input = match input {
        Value::Object(input) => input,
        _ => Map::new(),
    };
    app.work(move |service| {
        let entry = registry::find(name)
            .ok_or_else(|| PlatformError::NotFound(format!("operation {name}")))?;
        let who = Requester::Anyone(&peer);
        Ok(entry.invoke(service, who, input, &Options::default(), crate::now_ns())?.value)
    })
    .await
}

pub async fn arrive(
    State(app): State<Arc<App>>,
    Query(answer): Query<Answer>,
    request: Request,
) -> Response {
    let (parts, _) = request.into_parts();
    let asked = async {
        let (peer, _seat) = app.visitor(&parts)?;
        if let Some(error) = &answer.error {
            let reason = format!("your identity provider answered: {error}");
            return Err(Refusal::new(ErrorKind::Forbidden, reason));
        }
        let input = json!({ "state": answer.state, "code": answer.code });
        let asked = call(&app, peer, "sso.finish", input).await?;
        serde_json::from_value::<AskToConfirm>(asked)
            .map_err(|e| Refusal::internal(&e.to_string()))
    };
    let asked = match asked.await {
        Ok(asked) => asked,
        Err(refusal) => return failed(&refusal),
    };
    let (account, label) = (escape(&asked.account), escape(&asked.label));
    let (code, confirm) = (escape(&asked.user_code), escape(&asked.confirm));
    page(
        StatusCode::OK,
        &format!(
            "<h1>Sign in this machine?</h1>\
             <p>Account: <strong>{account}</strong></p><p>Machine: <strong>{label}</strong></p>\
             <p>Only continue if that machine shows this code:</p><p><strong>{code}</strong></p>\
             <form method=\"post\" action=\"{CALLBACK_PATH}\">\
             <input type=\"hidden\" name=\"confirm\" value=\"{confirm}\">\
             <button type=\"submit\">The codes match, sign in</button></form>"
        ),
    )
}

pub async fn confirm(State(app): State<Arc<App>>, request: Request) -> Response {
    let (parts, body) = request.into_parts();
    let done = async {
        let (peer, _seat) = app.visitor(&parts)?;
        let hold = app.buffers.hold(format!("visitor:{peer}"));
        let (form, _hold) = read_body(hold, body, 4096).await?;
        let confirm = form_urlencoded::parse(&form)
            .find(|(name, _)| name == "confirm")
            .map(|(_, value)| value.into_owned())
            .ok_or_else(|| Refusal::invalid("the form was empty"))?;
        call(&app, peer, "sso.confirm", json!({ "confirm": confirm })).await
    };
    match done.await {
        Ok(_) => page(
            StatusCode::OK,
            "<h1>Done</h1><p>The machine is signed in. You can close this page.</p>",
        ),
        Err(refusal) => failed(&refusal),
    }
}
