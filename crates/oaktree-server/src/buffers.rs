use crate::gate::{Refusal, next_part, too_many};
use crate::seats::Seats;
use axum::body::{Body, HttpBody};
use bytes::Bytes;
use oaktree_platform::ErrorKind;
use std::collections::HashMap;
use std::fs;
use std::path::Path;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};
use tokio::sync::Notify;
use tokio::time::timeout_at;

const BLOCK: usize = 64 << 10;
const SHARES: usize = 8;
const PATIENCE: Duration = Duration::from_secs(10);
const SLOW_START: Duration = Duration::from_secs(30);
const SLOWEST_BYTES_A_SECOND: u64 = 4 << 10;
const LEAST: u64 = 128 << 20;
const MOST: u64 = 64 << 30;
const PER_VALUE: usize = 64;
pub const STREAM_WINDOW: u32 = 4 << 20;

#[derive(Default)]
struct Held {
    all: usize,
    callers: HashMap<String, usize>,
}

pub struct Buffers {
    held: Mutex<Held>,
    limit: usize,
    freed: Notify,
    waiting: Arc<Seats<String>>,
    most_waiting: usize,
}

pub struct Hold {
    buffers: Arc<Buffers>,
    who: String,
    size: usize,
    blocks: usize,
}

pub struct Arrivals {
    body: Body,
    waited: Duration,
    arrived: u64,
}

pub fn memory_here() -> u64 {
    let read = |path: &Path| fs::read_to_string(path).unwrap_or_default();
    let about = read(Path::new("/proc/meminfo"));
    let machine = about
        .lines()
        .find_map(|line| line.strip_prefix("MemTotal:")?.trim().strip_suffix("kB")?.trim().parse().ok())
        .map_or(0, |kilobytes: u64| kilobytes << 10);
    let own = read(Path::new("/proc/self/cgroup"));
    let group = own.lines().find_map(|line| line.strip_prefix("0::/")).unwrap_or_default();
    Path::new("/sys/fs/cgroup")
        .join(group)
        .ancestors()
        .take_while(|place| place.starts_with("/sys/fs/cgroup"))
        .filter_map(|place| read(&place.join("memory.max")).trim().parse().ok())
        .fold(machine, u64::min)
}

pub fn usual_limit() -> usize {
    usize::try_from((memory_here() / 8).clamp(LEAST, MOST)).unwrap_or(usize::MAX)
}

fn crowded() -> Refusal {
    let message = "too many large requests are under way; try again soon";
    Refusal::wait(ErrorKind::Unavailable, message, 2000)
}

impl Buffers {
    pub fn new(bytes: usize) -> Arc<Self> {
        let most_waiting = bytes / STREAM_WINDOW as usize;
        Arc::new(Self {
            waiting: Seats::new((most_waiting / SHARES).max(1)),
            most_waiting: most_waiting.max(1),
            held: Mutex::default(),
            limit: (bytes / BLOCK).max(1),
            freed: Notify::new(),
        })
    }

    fn held(&self) -> MutexGuard<'_, Held> {
        self.held.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn limit(&self) -> usize {
        self.limit * BLOCK
    }

    pub fn total(&self) -> usize {
        self.held().all * BLOCK
    }

    pub fn hold(self: &Arc<Self>, who: impl Into<String>) -> Hold {
        Hold {
            buffers: Arc::clone(self),
            who: who.into(),
            size: 0,
            blocks: 0,
        }
    }
}

impl Hold {
    pub fn set(&mut self, size: usize) -> bool {
        let wanted = (size / BLOCK).min(self.buffers.limit);
        let mut held = self.buffers.held();
        if wanted > self.blocks {
            let more = wanted - self.blocks;
            let theirs = held.callers.get(&self.who).copied().unwrap_or(0);
            let share = (self.buffers.limit / SHARES).max(1);
            let shares_it = theirs > self.blocks;
            if held.all + more > self.buffers.limit || (shares_it && theirs + more > share) {
                return false;
            }
            held.all += more;
            *held.callers.entry(self.who.clone()).or_insert(0) += more;
        } else if wanted < self.blocks {
            let less = self.blocks - wanted;
            held.all -= less;
            if let Some(theirs) = held.callers.get_mut(&self.who) {
                *theirs -= less;
                if *theirs == 0 {
                    held.callers.remove(&self.who);
                }
            }
            self.buffers.freed.notify_waiters();
        }
        self.blocks = wanted;
        self.size = size;
        true
    }

    pub fn try_more(&mut self, bytes: usize) -> bool {
        self.set(self.size + bytes)
    }

    pub async fn more(&mut self, bytes: usize) -> Result<(), Refusal> {
        if self.try_more(bytes) {
            return Ok(());
        }
        let buffers = Arc::clone(&self.buffers);
        if buffers.waiting.total() >= buffers.most_waiting {
            return Err(crowded());
        }
        let _place = buffers.waiting.take(self.who.clone()).ok_or_else(too_many)?;
        let deadline = tokio::time::Instant::now() + PATIENCE;
        loop {
            let freed = buffers.freed.notified();
            tokio::pin!(freed);
            freed.as_mut().enable();
            if self.try_more(bytes) {
                return Ok(());
            }
            if timeout_at(deadline, freed).await.is_err() {
                return Err(crowded());
            }
        }
    }
}

impl Drop for Hold {
    fn drop(&mut self) {
        self.set(0);
    }
}

impl Arrivals {
    pub fn new(body: Body) -> Self {
        Self {
            body,
            waited: Duration::ZERO,
            arrived: 0,
        }
    }

    pub async fn next(&mut self) -> Result<Option<Bytes>, Refusal> {
        let asked = Instant::now();
        let part = next_part(&mut self.body).await?;
        self.waited += asked.elapsed();
        self.arrived += part.as_ref().map_or(0, |part| part.len() as u64);
        let expected = self.waited.saturating_sub(SLOW_START).as_secs() * SLOWEST_BYTES_A_SECOND;
        if self.arrived < expected {
            return Err(Refusal::invalid("the request body arrives too slowly"));
        }
        Ok(part)
    }
}

pub async fn read_body(mut hold: Hold, body: Body, limit: usize) -> Result<(Vec<u8>, Hold), Refusal> {
    let too_large =
        || Refusal::new(ErrorKind::TooLarge, format!("the request is over {limit} bytes"));
    if body.size_hint().lower() > limit as u64 {
        return Err(too_large());
    }
    let mut body = Arrivals::new(body);
    let mut all = Vec::new();
    while let Some(part) = body.next().await? {
        if all.len() + part.len() > limit {
            return Err(too_large());
        }
        hold.more(part.len()).await?;
        all.extend_from_slice(&part);
    }
    if all.len() > BLOCK {
        let values = all.iter().filter(|byte| matches!(byte, b',' | b'[' | b'{')).count();
        hold.more(values * PER_VALUE).await?;
    }
    Ok((all, hold))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nobody_can_hold_more_than_their_share_and_all_of_it_comes_back() {
        let buffers = Buffers::new(64 * BLOCK);
        let mut small = buffers.hold("eve");
        assert!(small.set(BLOCK - 1) && buffers.total() == 0);
        let mut first = buffers.hold("eve");
        assert!(first.set(40 * BLOCK), "one request alone may be large");
        let mut second = buffers.hold("eve");
        assert!(!second.set(2 * BLOCK), "a second one is over the share");
        let mut other = buffers.hold("ana");
        assert!(!other.set(30 * BLOCK), "there is not that much left");
        assert!(other.set(8 * BLOCK));
        assert!(first.set(4 * BLOCK) && second.set(4 * BLOCK) && !second.try_more(BLOCK));
        assert_eq!(buffers.total(), 16 * BLOCK);
        drop((small, first, second, other));
        assert!(buffers.total() == 0 && buffers.held().callers.is_empty());
        let mut whole = buffers.hold("ana");
        assert!(whole.set(1000 * BLOCK), "a request over the whole limit waits for all of it");
        assert_eq!(buffers.total(), buffers.limit());
    }

    #[tokio::test(start_paused = true)]
    async fn a_request_waits_for_room_and_is_told_when_there_is_none() -> Result<(), Refusal> {
        let buffers = Buffers::new(16 * BLOCK);
        let mut first = buffers.hold("a");
        first.more(16 * BLOCK).await?;
        let mut second = buffers.hold("b");
        let refused = second.more(4 * BLOCK).await;
        assert_eq!(refused.err().map(|refusal| refusal.status.as_u16()), Some(503));
        let waiting = tokio::spawn(async move { second.more(4 * BLOCK).await.map(|()| second) });
        tokio::time::sleep(Duration::from_secs(1)).await;
        drop(first);
        assert!(waiting.await.is_ok_and(|done| done.is_ok()));
        Ok(())
    }

    #[test]
    fn the_memory_of_this_machine_is_known() {
        assert!(memory_here() > 256 << 20);
    }
}
