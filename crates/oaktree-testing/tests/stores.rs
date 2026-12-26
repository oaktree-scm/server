use oaktree_cluster::journal::{Journal, Record, Sizes};
use oaktree_core::ObjectKind;
use oaktree_crypto::ObjectId;
use oaktree_storage::{Commit, MetaStore, RedbStore, SegmentCas, SegmentCasConfig, StorageError};
use oaktree_testing::Any;
use oaktree_testing::disk::{Dice, Disk, seed};
use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

const ROUNDS: usize = 60;
const CHECK_ALL_EVERY: usize = 20;
const LATELY: u64 = 300;
const STAY: u64 = 50;
const WRITERS: usize = 6;

trait Store: Sized + Sync {
    type Key: Ord + Clone + Send + std::fmt::Debug;

    fn open(dir: &Path) -> Result<Self, StorageError>;
    fn write(&self, writer: usize, number: u64, bytes: &[u8]) -> Result<Self::Key, StorageError>;
    fn read(&self, key: &Self::Key) -> Result<Option<Vec<u8>>, StorageError>;
    fn drop_all(&self, keys: &[Self::Key]) -> Result<(), StorageError>;
}

impl Store for SegmentCas {
    type Key = ObjectId;

    fn open(dir: &Path) -> Result<Self, StorageError> {
        let config = SegmentCasConfig {
            max_segment_bytes: 200_000,
            room_bytes: 30_000,
            ..SegmentCasConfig::default()
        };
        Self::open(dir, config)
    }

    fn write(&self, _: usize, _: u64, bytes: &[u8]) -> Result<ObjectId, StorageError> {
        self.put(ObjectKind::Chunk, bytes)
    }

    fn read(&self, key: &ObjectId) -> Result<Option<Vec<u8>>, StorageError> {
        self.get(key).map(|found| Some(found.data))
    }

    fn drop_all(&self, keys: &[ObjectId]) -> Result<(), StorageError> {
        self.collect(&keys.iter().copied().collect(), Duration::ZERO).map(|_| ())
    }
}

impl Store for RedbStore {
    type Key = String;

    fn open(dir: &Path) -> Result<Self, StorageError> {
        Self::open(dir.join("records"))
    }

    fn write(&self, _: usize, number: u64, bytes: &[u8]) -> Result<String, StorageError> {
        let key = format!("k/{number}");
        let writes = BTreeMap::from([(key.clone(), Some(bytes.to_vec()))]);
        self.commit(Commit { writes, ..Commit::default() }).map(|_| key)
    }

    fn read(&self, key: &String) -> Result<Option<Vec<u8>>, StorageError> {
        Ok(self.snapshot()?.read(key)?.map(|found| found.bytes))
    }

    fn drop_all(&self, keys: &[String]) -> Result<(), StorageError> {
        let writes = keys.iter().map(|key| (key.clone(), None)).collect();
        self.commit(Commit { writes, ..Commit::default() }).map(|_| ())
    }
}

struct Log {
    journal: Journal,
    next: Vec<Mutex<u64>>,
}

impl Store for Log {
    type Key = (u32, u64);

    fn open(dir: &Path) -> Result<Self, StorageError> {
        let sizes = Sizes {
            part: 100_000,
            room: 30_000,
            spare: 50_000,
            moved_at_once: 20_000,
        };
        let journal = Journal::open(dir, sizes)?;
        let next = (0..WRITERS as u32)
            .map(|lane| {
                let last = journal.last(lane)?;
                Ok(Mutex::new(last.map_or(0, |raw| number_in(&raw) + 1)))
            })
            .collect::<Result<_, StorageError>>()?;
        Ok(Self { journal, next })
    }

    fn write(&self, writer: usize, _: u64, bytes: &[u8]) -> Result<(u32, u64), StorageError> {
        let lane = writer as u32;
        let mut next = self.next[writer].lock().unwrap_or_else(|e| e.into_inner());
        let mut raw = next.to_le_bytes().to_vec();
        raw.extend_from_slice(bytes);
        self.journal.write(vec![Record::Entry(lane, *next, raw)])?;
        *next += 1;
        Ok((lane, *next - 1))
    }

    fn read(&self, (lane, at): &(u32, u64)) -> Result<Option<Vec<u8>>, StorageError> {
        let found = self.journal.read(*lane, *at, at + 1)?;
        Ok(found.into_iter().next().filter(|raw| number_in(raw) == *at).map(|raw| raw[8..].to_vec()))
    }

    fn drop_all(&self, keys: &[(u32, u64)]) -> Result<(), StorageError> {
        let purges = keys.iter().map(|(lane, at)| Record::Purge(*lane, *at)).collect();
        self.journal.write(purges)
    }
}

fn number_in(raw: &[u8]) -> u64 {
    raw.first_chunk().map_or(u64::MAX, |raw| u64::from_le_bytes(*raw))
}

fn contents(number: u64) -> Vec<u8> {
    let mut dice = Dice::new(number / 2);
    let size = [30, 700, 5_000, 20_000][dice.below(4)] + dice.below(500);
    (0..size).map(|_| dice.below(256) as u8).collect()
}

fn survive<S: Store>(seed: u64) -> Any<()> {
    let (disk, mut dice) = (Disk::new()?, Dice::new(seed));
    let dir = disk.path().join("store");
    std::fs::create_dir(&dir)?;
    let promised: Mutex<BTreeMap<S::Key, u64>> = Mutex::default();
    let count = AtomicU64::new(0);
    let (mut story, mut dropped) = (Vec::new(), 0);
    for round in 0..=ROUNDS {
        let store = S::open(&dir).map_err(|e| format!("round {round}: {e}: {story:?}"))?;
        let since = match round % CHECK_ALL_EVERY {
            0 => 0,
            _ => count.load(Ordering::Relaxed).saturating_sub(LATELY),
        };
        let all = promised.lock().map_err(|_| "poisoned")?.clone();
        for (key, number) in all.iter().filter(|(_, number)| **number >= since) {
            let read = store.read(key).map_err(|e| format!("round {round}: {key:?}: {e}: {story:?}"))?;
            if read != Some(contents(*number)) {
                return Err(format!("round {round}: {key:?} is not what was written: {story:?}").into());
            }
        }
        if round == ROUNDS {
            break;
        }
        let (pause, end) = (dice.below(25) as u64, dice.below(5));
        std::thread::scope(|scope| {
            for writer in 0..WRITERS {
                let (store, promised, count) = (&store, &promised, &count);
                scope.spawn(move || {
                    loop {
                        let number = count.fetch_add(1, Ordering::Relaxed);
                        let Ok(key) = store.write(writer, number, &contents(number)) else {
                            return;
                        };
                        promised.lock().unwrap_or_else(|e| e.into_inner()).insert(key, number);
                    }
                });
            }
            std::thread::sleep(Duration::from_millis(pause));
            if dice.below(3) == 0 {
                let mut all = promised.lock().unwrap_or_else(|e| e.into_inner());
                let mut oldest: Vec<u64> = all.values().copied().collect();
                oldest.sort_unstable();
                let last = count.load(Ordering::Relaxed).saturating_sub(STAY);
                let until = oldest.get(oldest.len() / 2).copied().unwrap_or(0).min(last);
                let gone: Vec<S::Key> =
                    all.iter().filter(|(_, number)| **number < until).map(|(key, _)| key.clone()).collect();
                all.retain(|_, number| *number >= until);
                drop(all);
                dropped += gone.len();
                drop(store.drop_all(&gone));
            }
            match end {
                0 => disk.fail_syncs(1),
                1 => disk.set_full(true),
                _ => {}
            }
            std::thread::sleep(Duration::from_millis(if end < 2 { 5 } else { 0 }));
            disk.cut_power();
        });
        drop(store);
        disk.set_full(false);
        disk.fail_syncs(0);
        if end == 0 {
            disk.forget_failed_writes();
        }
        if end == 2 || (end == 0 && dice.below(2) == 0) {
            disk.go_on_without_loss();
            story.push("killed".to_string());
        } else {
            let loss = disk.power_on(&mut dice);
            story.push(format!("{end}: lost {} writes, {} names", loss.writes, loss.names));
        }
        story.drain(..story.len().saturating_sub(4));
    }
    let total = promised.lock().map_err(|_| "poisoned")?.len();
    println!("{total} promises kept, {dropped} dropped on purpose");
    assert!(total + dropped > 5 * ROUNDS, "only {total} writes were accepted");
    Ok(())
}

#[test]
fn stored_contents_survive_kills_power_cuts_and_failing_disks() -> Any<()> {
    survive::<SegmentCas>(seed())
}

#[test]
fn records_survive_kills_power_cuts_and_failing_disks() -> Any<()> {
    survive::<RedbStore>(seed())
}

#[test]
fn the_log_of_a_shard_survives_kills_power_cuts_and_failing_disks() -> Any<()> {
    survive::<Log>(seed())
}
