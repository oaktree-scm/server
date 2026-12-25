use oaktree_storage::{
    Commit, Committed, Guard, MetaStore, RecordPage, Snapshot, StorageError, Versioned,
};
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, PoisonError};
use tokio::sync::watch;

pub type ByKind = BTreeMap<String, usize>;

#[derive(Clone, Default)]
pub struct Reads(Arc<Mutex<ByKind>>);

#[derive(Debug, Clone, Default)]
pub struct Kept {
    pub commits: usize,
    pub bytes: usize,
    pub records: ByKind,
}

#[derive(Clone, Default)]
pub struct Writes(Arc<Mutex<Kept>>);

impl Writes {
    fn add(&self, commit: &Commit) {
        let mut kept = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        kept.commits += 1;
        kept.bytes += commit.size();
        let records = commit.writes.keys().chain(commit.appends.iter().map(|append| &append.stream));
        for key in records {
            let kind = key.split('\0').next().unwrap_or_default().to_string();
            *kept.records.entry(kind).or_default() += 1;
        }
    }

    pub fn take(&self) -> Kept {
        std::mem::take(&mut *self.0.lock().unwrap_or_else(PoisonError::into_inner))
    }
}

impl Reads {
    fn add(&self, key: &str, count: usize) {
        let kind = key.split('\0').next().unwrap_or_default().to_string();
        *self.0.lock().unwrap_or_else(PoisonError::into_inner).entry(kind).or_default() += count;
    }

    pub fn take(&self) -> ByKind {
        std::mem::take(&mut *self.0.lock().unwrap_or_else(PoisonError::into_inner))
    }
}

pub struct Counted {
    pub store: Arc<dyn MetaStore>,
    pub reads: Reads,
    pub writes: Writes,
}

struct CountedSnapshot {
    snapshot: Box<dyn Snapshot>,
    reads: Reads,
}

impl CountedSnapshot {
    fn page(
        &self,
        prefix: &str,
        page: Result<RecordPage, StorageError>,
    ) -> Result<RecordPage, StorageError> {
        let found = page.as_ref().map_or(0, Vec::len);
        self.reads.add(prefix, found.max(1));
        page
    }
}

impl Snapshot for CountedSnapshot {
    fn revision_for(&self, key: &str) -> Result<u64, StorageError> {
        self.snapshot.revision_for(key)
    }

    fn holds_all_of(&self, prefix: &str) -> bool {
        self.snapshot.holds_all_of(prefix)
    }

    fn read(&self, key: &str) -> Result<Option<Versioned>, StorageError> {
        self.reads.add(key, 1);
        self.snapshot.read(key)
    }

    fn scan(
        &self,
        prefix: &str,
        after: Option<&str>,
        limit: usize,
    ) -> Result<RecordPage, StorageError> {
        self.page(prefix, self.snapshot.scan(prefix, after, limit))
    }

    fn parts(&self) -> u32 {
        self.snapshot.parts()
    }

    fn scan_part(
        &self,
        part: u32,
        after: Option<&str>,
        limit: usize,
    ) -> Result<RecordPage, StorageError> {
        self.page("", self.snapshot.scan_part(part, after, limit))
    }
}

impl Counted {
    fn counted(&self, snapshot: Box<dyn Snapshot>) -> Box<dyn Snapshot> {
        Box::new(CountedSnapshot {
            snapshot,
            reads: self.reads.clone(),
        })
    }
}

impl MetaStore for Counted {
    fn snapshot(&self) -> Result<Box<dyn Snapshot>, StorageError> {
        Ok(self.counted(self.store.snapshot()?))
    }

    fn commit(&self, commit: Commit) -> Result<Committed, StorageError> {
        self.writes.add(&commit);
        self.store.commit(commit)
    }

    fn consistent_snapshot(&self) -> Result<Box<dyn Snapshot>, StorageError> {
        Ok(self.counted(self.store.consistent_snapshot()?))
    }

    fn is_still_true(&self, guards: Vec<Guard>) -> Result<bool, StorageError> {
        self.store.is_still_true(guards)
    }

    fn read_fact(&self, key: &str) -> Result<Option<Versioned>, StorageError> {
        self.reads.add(key, 1);
        self.store.read_fact(key)
    }

    fn commit_facts(
        &self,
        facts: BTreeMap<String, Option<Vec<u8>>>,
    ) -> Result<(), StorageError> {
        let commit = Commit {
            writes: facts,
            ..Commit::default()
        };
        self.writes.add(&commit);
        self.store.commit_facts(commit.writes)
    }

    fn revisions(&self) -> watch::Receiver<u64> {
        self.store.revisions()
    }

    fn trouble(&self) -> Option<String> {
        self.store.trouble()
    }
}
