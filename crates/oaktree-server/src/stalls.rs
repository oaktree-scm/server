use axum::body::Body;
use bytes::Bytes;
use hyper::body::{Body as HttpBody, Frame, SizeHint};
use std::collections::HashMap;
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::task::{Context, Poll, ready};
use std::time::{Duration, Instant};

const PIECE: usize = 64 << 10;

#[derive(Default)]
struct Unsent {
    body: Option<Body>,
    offered: Option<Instant>,
}

type Shared = Arc<Mutex<Unsent>>;

#[derive(Default)]
pub struct Stalls {
    open: Mutex<HashMap<u64, Shared>>,
    next: AtomicU64,
}

struct Watched {
    unsent: Shared,
    rest: Bytes,
    is_over: bool,
    stalls: Arc<Stalls>,
    id: u64,
}

fn locked<T>(held: &Mutex<T>) -> MutexGuard<'_, T> {
    held.lock().unwrap_or_else(|e| e.into_inner())
}

impl Stalls {
    pub fn watch(self: &Arc<Self>, body: Body) -> Body {
        let unsent = Arc::new(Mutex::new(Unsent {
            body: Some(body),
            offered: Some(Instant::now()),
        }));
        let id = self.next.fetch_add(1, Ordering::Relaxed);
        locked(&self.open).insert(id, Arc::clone(&unsent));
        Body::new(Watched {
            unsent,
            rest: Bytes::new(),
            is_over: false,
            stalls: Arc::clone(self),
            id,
        })
    }

    fn drop_stalled(&self, limit: Duration) -> usize {
        let all: Vec<Shared> = locked(&self.open).values().cloned().collect();
        let stalled = all.iter().filter_map(|unsent| {
            let mut unsent = locked(unsent);
            let is_stalled = unsent.offered.is_some_and(|at| at.elapsed() >= limit);
            is_stalled.then(|| unsent.body.take()).flatten()
        });
        stalled.count()
    }

    pub async fn keep_dropping(&self, limit: Duration) {
        loop {
            tokio::time::sleep(limit / 4).await;
            let dropped = self.drop_stalled(limit);
            if dropped > 0 {
                tracing::debug!(dropped, "nobody was reading these answers");
            }
        }
    }
}

impl Watched {
    fn piece(&mut self) -> Poll<Option<Result<Frame<Bytes>, axum::Error>>> {
        locked(&self.unsent).offered = Some(Instant::now());
        let size = self.rest.len().min(PIECE);
        Poll::Ready(Some(Ok(Frame::data(self.rest.split_to(size)))))
    }
}

impl HttpBody for Watched {
    type Data = Bytes;
    type Error = axum::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Self::Error>>> {
        if !self.rest.is_empty() {
            return self.piece();
        }
        if self.is_over {
            return Poll::Ready(None);
        }
        let frame = {
            let mut unsent = locked(&self.unsent);
            unsent.offered = None;
            let Some(body) = &mut unsent.body else {
                let error = io::Error::new(io::ErrorKind::TimedOut, "nobody was reading the answer");
                return Poll::Ready(Some(Err(axum::Error::new(error))));
            };
            ready!(Pin::new(body).poll_frame(cx))
        };
        match frame.map(|frame| frame.map(Frame::into_data)) {
            Some(Ok(Ok(data))) => {
                self.rest = data;
                self.piece()
            }
            Some(Ok(Err(other))) => Poll::Ready(Some(Ok(other))),
            Some(Err(error)) => Poll::Ready(Some(Err(error))),
            None => {
                self.is_over = true;
                Poll::Ready(None)
            }
        }
    }

    fn is_end_stream(&self) -> bool {
        self.rest.is_empty()
            && (self.is_over || locked(&self.unsent).body.as_ref().is_some_and(Body::is_end_stream))
    }

    fn size_hint(&self) -> SizeHint {
        let rest = self.rest.len() as u64;
        let mut hint = locked(&self.unsent).body.as_ref().map(Body::size_hint).unwrap_or_default();
        if let Some(upper) = hint.upper() {
            hint.set_upper(upper + rest);
        }
        hint.set_lower(hint.lower() + rest);
        hint
    }
}

impl Drop for Watched {
    fn drop(&mut self) {
        locked(&self.stalls.open).remove(&self.id);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use http_body_util::BodyExt;

    #[tokio::test]
    async fn an_answer_arrives_whole_and_only_an_unread_one_is_dropped() -> Result<(), axum::Error> {
        let stalls = Arc::new(Stalls::default());
        let content: Vec<u8> = (0..300_000u32).map(|n| (n / 7) as u8).collect();
        let watched = stalls.watch(Body::from(content.clone()));
        assert_eq!(watched.size_hint().exact(), Some(300_000));
        assert!(watched.collect().await?.to_bytes() == content);
        assert!(locked(&stalls.open).is_empty());

        let mut read = stalls.watch(Body::from(content.clone()));
        let mut unread = stalls.watch(Body::from(content));
        assert!(read.frame().await.is_some_and(|frame| frame.is_ok()));
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert!(read.frame().await.is_some_and(|frame| frame.is_ok()));
        assert_eq!(stalls.drop_stalled(Duration::from_millis(200)), 1);
        assert!(read.collect().await.is_ok());
        assert!(unread.frame().await.is_some_and(|frame| frame.is_err()));
        assert!(stalls.watch(Body::empty()).is_end_stream());
        Ok(())
    }

    #[test]
    fn waiting_for_the_server_is_not_a_stall() {
        let stalls = Arc::new(Stalls::default());
        let slow = futures_util::stream::pending::<Result<Bytes, io::Error>>();
        let mut watched = stalls.watch(Body::from_stream(slow));
        let mut cx = Context::from_waker(std::task::Waker::noop());
        assert!(Pin::new(&mut watched).poll_frame(&mut cx).is_pending());
        assert_eq!(stalls.drop_stalled(Duration::ZERO), 0);
    }
}
