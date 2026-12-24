use crate::{Any, Bench, Person};
use oaktree_crypto::ObjectId;
use futures_util::{StreamExt, TryStreamExt};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

const PATIENCE: Duration = Duration::from_secs(4);
const CHECKS_AT_ONCE: usize = 16;

pub struct Gaps {
    last: Mutex<Instant>,
    longest_ms: AtomicU64,
}

impl Default for Gaps {
    fn default() -> Self {
        Self {
            last: Mutex::new(Instant::now()),
            longest_ms: AtomicU64::new(0),
        }
    }
}

impl Gaps {
    fn note(&self) {
        let mut last = self.last.lock().unwrap_or_else(|e| e.into_inner());
        self.longest_ms.fetch_max(last.elapsed().as_millis() as u64, Ordering::Relaxed);
        *last = Instant::now();
    }

    pub fn longest(&self) -> Duration {
        Duration::from_millis(self.longest_ms.load(Ordering::Relaxed))
    }
}

pub struct Writer {
    pub org: String,
    pub repo: String,
    pub people: Vec<Person>,
    pub pause: Duration,
}

#[derive(Default)]
pub struct Written {
    pub issues: BTreeMap<String, u64>,
    pub files: Vec<String>,
}

impl Written {
    pub fn total(&self) -> usize {
        self.issues.len() + self.files.len()
    }
}

impl Writer {
    pub async fn write(&self, stop: &AtomicBool, gaps: &Gaps) -> Any<Written> {
        let bench = Bench::default();
        let mut tip: Option<ObjectId> = None;
        let mut written = Written::default();
        let (mut at, mut count) = (0, 0);
        while !stop.load(Ordering::Relaxed) {
            let who = &self.people[at % self.people.len()];
            count += 1;
            let title = format!("issue {count}");
            let input = json!({ "org": self.org, "repo": self.repo, "title": title });
            match tokio::time::timeout(PATIENCE, who.ask("issue.create", input)).await {
                Ok(Ok(made)) => {
                    gaps.note();
                    written.issues.insert(title, made["number"].as_u64().ok_or("no number")?);
                }
                _ => at += 1,
            }
            let who = &self.people[at % self.people.len()];
            let path = format!("d{}/f{count}.txt", count % 50);
            let files: [(&str, Option<&[u8]>); 1] = [(&path, Some(path.as_bytes()))];
            let made = bench.change(&who.name, &who.key, tip, &files, "Add")?;
            let change = made.id;
            let landed = tokio::time::timeout(PATIENCE, who.land(&self.org, &self.repo, made)).await;
            let is_landed = match landed {
                Ok(Ok(_)) => {
                    gaps.note();
                    true
                }
                _ => self.did_land(&mut at, change, tip.is_none()).await,
            };
            if is_landed {
                tip = Some(change);
                written.files.push(path);
            }
            tokio::time::sleep(self.pause).await;
        }
        gaps.note();
        Ok(written)
    }

    async fn did_land(&self, at: &mut usize, change: ObjectId, is_first: bool) -> bool {
        loop {
            *at += 1;
            let who = &self.people[*at % self.people.len()];
            let place =
                json!({ "org": self.org, "repo": self.repo, "revision": "main", "limit": 5 });
            let seen = tokio::time::timeout(PATIENCE, who.ask("change.log", place)).await;
            match seen {
                Ok(Ok(log)) => return log.to_string().contains(&change.to_string()),
                Ok(Err(error)) if is_first && error.status() == Some(404) => return false,
                _ => tokio::time::sleep(Duration::from_millis(100)).await,
            }
        }
    }

    async fn finds(
        &self,
        who: &Person,
        operation: &str,
        (field, value): (&str, Value),
        (answer, expected): (&str, &str),
    ) -> Any<()> {
        let mut place = json!({ "org": self.org, "repo": self.repo });
        if operation == "file.read" {
            place["revision"] = json!("main");
        }
        place[field] = value;
        let found = who.ask(operation, place.clone()).await?;
        if found[answer] != json!(expected) {
            return Err(format!("{operation} {place}: expected {expected}, found {found}").into());
        }
        Ok(())
    }

    pub async fn check(&self, who: &Person, written: &Written) -> Any<()> {
        futures_util::stream::iter(&written.issues)
            .map(|(title, number)| {
                self.finds(who, "issue.get", ("number", json!(number)), ("title", title))
            })
            .buffer_unordered(CHECKS_AT_ONCE)
            .try_collect::<()>()
            .await?;
        futures_util::stream::iter(&written.files)
            .map(|path| self.finds(who, "file.read", ("path", json!(path)), ("text", path)))
            .buffer_unordered(CHECKS_AT_ONCE)
            .try_collect::<()>()
            .await
    }
}
