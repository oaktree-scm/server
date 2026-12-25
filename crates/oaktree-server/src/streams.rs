use crate::gate::{Admitted, App, Refusal, text_header};
use axum::body::Body;
use axum::response::Response;
use bytes::Bytes;
use futures_util::stream::unfold;
use http::{HeaderMap, StatusCode, header};
use oaktree_crypto::ObjectId;
use oaktree_platform::PlatformError;
use std::io;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::mpsc::{Sender, channel};
use tokio::time::timeout;

const LONGEST_STALL: Duration = Duration::from_secs(3600);
const WAITING_PARTS: usize = 1;
pub const HELD_PARTS: usize = WAITING_PARTS + 2;
pub const SEND_AT_ONCE: u64 = 4 << 20;

pub struct Flow(Sender<io::Result<Bytes>>);

impl Flow {
    pub async fn send(&self, bytes: impl Into<Bytes>) -> bool {
        let sent = timeout(LONGEST_STALL, self.0.send(Ok(bytes.into()))).await;
        matches!(sent, Ok(Ok(())))
    }

    pub async fn fail(&self, reason: String) {
        let failure = Err(io::Error::other(reason));
        drop(timeout(LONGEST_STALL, self.0.send(failure)).await);
    }
}

pub fn flow() -> (Flow, Body) {
    let (sender, receiver) = channel(WAITING_PARTS);
    let stream = unfold(receiver, |mut receiver| async move {
        receiver.recv().await.map(|part| (part, receiver))
    });
    (Flow(sender), Body::from_stream(stream))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Span {
    pub from: u64,
    pub to: u64,
}

fn unsatisfiable(size: u64) -> Refusal {
    let mut refusal = Refusal::invalid(format!("that range is outside the {size} bytes there are"));
    refusal.status = StatusCode::RANGE_NOT_SATISFIABLE;
    refusal
}

pub fn wanted_span(headers: &HeaderMap, size: u64) -> Result<Option<Span>, Refusal> {
    let Some(text) = text_header(headers, "range") else {
        return Ok(None);
    };
    let Some((from, to)) = text
        .strip_prefix("bytes=")
        .filter(|rest| !rest.contains(','))
        .and_then(|rest| rest.split_once('-'))
    else {
        return Ok(None);
    };
    let number = |text: &str| text.trim().parse::<u64>().map_err(|_| unsatisfiable(size));
    let span = if from.trim().is_empty() {
        Span {
            from: size.saturating_sub(number(to)?),
            to: size,
        }
    } else {
        Span {
            from: number(from)?,
            to: if to.trim().is_empty() {
                size
            } else {
                number(to)?.saturating_add(1).min(size)
            },
        }
    };
    if span.from >= span.to {
        return Err(unsatisfiable(size));
    }
    Ok(Some(span))
}

pub struct Contents {
    pub parts: Vec<(ObjectId, u64)>,
    pub size: u64,
    pub content_type: String,
    pub etag: String,
    pub file_name: Option<String>,
}

pub async fn send_contents(
    app: &Arc<App>,
    headers: &HeaderMap,
    contents: Contents,
    only_head: bool,
    admitted: Admitted,
) -> Result<Response, Refusal> {
    let etag = format!("\"{}\"", contents.etag);
    let mut response = Response::builder()
        .header(header::ETAG, &etag)
        .header(header::ACCEPT_RANGES, "bytes")
        .header(header::CONTENT_TYPE, &contents.content_type)
        .header(header::CACHE_CONTROL, "private, no-cache");
    if let Some(name) = &contents.file_name {
        let name: String = name
            .chars()
            .map(|c| if c.is_ascii_graphic() && !"\"\\;%".contains(c) { c } else { '_' })
            .collect();
        response = response
            .header(header::CONTENT_DISPOSITION, format!("attachment; filename=\"{name}\""));
    }
    let known = text_header(headers, "if-none-match")
        .is_some_and(|list| list.split(',').any(|one| one.trim() == etag));
    let failed = |e: http::Error| Refusal::internal(&e.to_string());
    if known {
        return response.status(StatusCode::NOT_MODIFIED).body(Body::empty()).map_err(failed);
    }
    let span = wanted_span(headers, contents.size)?;
    let whole = Span {
        from: 0,
        to: contents.size,
    };
    if let Some(span) = span {
        let range = format!("bytes {}-{}/{}", span.from, span.to - 1, contents.size);
        response = response
            .status(StatusCode::PARTIAL_CONTENT)
            .header(header::CONTENT_RANGE, range);
    }
    let span = span.unwrap_or(whole);
    response = response.header(header::CONTENT_LENGTH, span.to - span.from);
    if only_head || span.from == span.to {
        return response.body(Body::empty()).map_err(failed);
    }
    let mut hold = app.hold(&admitted);
    hold.more((span.to - span.from).min(SEND_AT_ONCE * HELD_PARTS as u64) as usize).await?;
    let (flow, body) = flow();
    let app = Arc::clone(app);
    tokio::spawn(async move {
        let _held = (admitted, hold);
        send_parts(&app, contents.parts, span, &flow).await;
    });
    response.body(body).map_err(failed)
}

async fn send_parts(app: &App, parts: Vec<(ObjectId, u64)>, span: Span, flow: &Flow) {
    let mut at = 0;
    let mut wanted: Vec<(ObjectId, usize, usize)> = Vec::new();
    let mut waiting = 0;
    let mut parts = parts.into_iter().peekable();
    while let Some((id, len)) = parts.next() {
        let (start, end) = (at, at + len);
        at = end;
        if end > span.from && start < span.to {
            let skip = span.from.saturating_sub(start) as usize;
            let stop = (span.to.min(end) - start) as usize;
            waiting += (stop - skip) as u64;
            wanted.push((id, skip, stop));
        }
        let over = parts.peek().is_none() || at >= span.to;
        if waiting >= SEND_AT_ONCE || (over && !wanted.is_empty()) {
            let batch = std::mem::take(&mut wanted);
            waiting = 0;
            let read = app.work(move |service| {
                let mut joined = Vec::new();
                for (id, skip, stop) in batch {
                    let part = service.cas().get(&id)?.data;
                    joined.extend_from_slice(part.get(skip..stop).ok_or_else(|| {
                        PlatformError::Unavailable(format!("object {id} has the wrong size"))
                    })?);
                }
                Ok(joined)
            });
            match read.await {
                Ok(bytes) => {
                    if !flow.send(bytes).await {
                        return;
                    }
                }
                Err(refusal) => return flow.fail(refusal.failure.message).await,
            }
        }
        if over {
            return;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use http::HeaderValue;

    #[test]
    fn ranges_are_read_like_the_standard_says() {
        let span = |text: &'static str| {
            let mut headers = HeaderMap::new();
            headers.insert("range", HeaderValue::from_static(text));
            wanted_span(&headers, 100).map(|span| span.map(|s| (s.from, s.to)))
        };
        for (text, expected) in [
            ("bytes=0-9", Some((0, 10))),
            ("bytes=90-", Some((90, 100))),
            ("bytes=-5", Some((95, 100))),
            ("bytes=-500", Some((0, 100))),
            ("bytes=50-1000", Some((50, 100))),
            ("bytes=0-1,5-6", None),
            ("pages=1-2", None),
        ] {
            assert_eq!(span(text).ok(), Some(expected), "{text}");
        }
        for bad in ["bytes=100-", "bytes=9-3", "bytes=x-3", "bytes=-0"] {
            assert!(span(bad).is_err(), "{bad}");
        }
    }
}
