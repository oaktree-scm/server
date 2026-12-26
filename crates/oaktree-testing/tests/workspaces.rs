use oaktree_core::{RawCasWireFrame, RepoPath};
use oaktree_crypto::ObjectId;
use oaktree_mount::LiveMount;
use oaktree_storage::{ObjectSource, Past, SegmentCas, SegmentCasConfig, StorageError};
use oaktree_testing::Any;
use oaktree_testing::disk::{Dice, Disk, seed};
use oaktree_workspace::{Act, CommitOptions, Workspace, WorkspaceConfig, WorkspaceError};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::{self, ErrorKind, Write};
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

const ROUNDS: usize = 60;
const TWO_MONTHS_NS: i64 = 60 * 24 * 3600 * 1_000_000_000;

type Files = BTreeMap<String, Vec<u8>>;

#[derive(Debug, Clone, PartialEq, Eq)]
struct Kept {
    refs: Vec<(String, String)>,
    state: String,
}

#[derive(Debug, Clone)]
enum Step {
    Commit,
    Branch(String),
    Switch(String),
    Merge(String),
    Rebase(String),
    Stash,
    Unstash,
    Undo,
    Redo,
    Restore,
    Delete(String),
    Abort,
    Tidy,
    Land,
}

struct Far(SegmentCas);

impl ObjectSource for Far {
    fn fetch(
        &self,
        wanted: &[ObjectId],
        keep: &mut dyn FnMut(&[RawCasWireFrame]) -> Result<(), StorageError>,
    ) -> Result<(), StorageError> {
        let frames: Result<Vec<_>, _> = wanted.iter().map(|id| self.0.get_raw_wire_frame(id)).collect();
        keep(&frames?)
    }

    fn past(&self, _: &ObjectId, _: usize) -> Result<Option<Past>, StorageError> {
        Ok(None)
    }
}

struct Place {
    root: PathBuf,
    far: Option<Arc<Far>>,
    mount: Option<LiveMount>,
}

impl Place {
    fn kept(root: &Path) -> PathBuf {
        root.with_file_name(".work.oak")
    }

    fn new(root: PathBuf, disk: &Path, far: Option<Arc<Far>>) -> Any<Self> {
        if far.is_some() {
            Workspace::create_virtual(&root, &WorkspaceConfig::local("ana"), "main")?;
            let kept = Self::kept(&root);
            copy_all(&kept, &disk.join("kept"))?;
            fs::remove_dir_all(&kept)?;
            symlink(disk.join("kept"), kept)?;
        } else {
            drop(Workspace::init(&root, "ana", "main", false)?);
        }
        Self::at(root, far)
    }

    fn at(root: PathBuf, far: Option<Arc<Far>>) -> Any<Self> {
        let mut place = Self { root, far, mount: None };
        place.start()?;
        Ok(place)
    }

    fn twin(&self, root: PathBuf) -> Any<Self> {
        if self.far.is_some() {
            copy_all(&Self::kept(&self.root), &Self::kept(&root))?;
            fs::create_dir(&root)?;
        } else {
            copy_all(&self.root, &root)?;
        }
        Self::at(root, self.far.clone())
    }

    fn start(&mut self) -> Any<()> {
        let Some(far) = &self.far else {
            return Ok(());
        };
        let view = Self::kept(&self.root).join("view");
        let cas = SegmentCas::open(view.join("objects"), SegmentCasConfig::default())?;
        cas.upstream().install(Arc::clone(far) as Arc<dyn ObjectSource>);
        self.mount = Some(LiveMount::start(Arc::new(cas), &view, &self.root, |_, _| {})?);
        Ok(())
    }

    fn stop(&mut self) {
        if let Some(mount) = self.mount.take() {
            let _after_a_cut = mount.stop();
        }
    }
}

impl Drop for Place {
    fn drop(&mut self) {
        self.stop();
    }
}

fn files_below(root: &Path, dir: &Path, into: &mut Files) -> Any<()> {
    for entry in fs::read_dir(dir)? {
        let path = entry?.path();
        if path == root.join(".oak") {
            continue;
        }
        if path.is_dir() {
            files_below(root, &path, into)?;
        } else {
            into.insert(path.strip_prefix(root)?.display().to_string(), fs::read(&path)?);
        }
    }
    Ok(())
}

fn files_in(root: &Path) -> Any<Files> {
    let mut all = Files::new();
    files_below(root, root, &mut all)?;
    Ok(all)
}

fn copy_all(from: &Path, to: &Path) -> Any<()> {
    fs::create_dir_all(to)?;
    for entry in fs::read_dir(from)? {
        let entry = entry?;
        let what = entry.file_type()?;
        if what.is_dir() {
            copy_all(&entry.path(), &to.join(entry.file_name()))?;
        } else if what.is_symlink() {
            symlink(fs::read_link(entry.path())?, to.join(entry.file_name()))?;
        } else if what.is_file() {
            fs::copy(entry.path(), to.join(entry.file_name()))?;
        }
    }
    Ok(())
}

fn write_all(root: &Path, edits: &Files) -> Any<()> {
    for (path, bytes) in edits {
        let full = root.join(path);
        fs::create_dir_all(full.parent().ok_or("no folder")?)?;
        fs::write(full, bytes)?;
    }
    Ok(())
}

fn kept(workspace: &Workspace) -> Any<Kept> {
    let refs = workspace.list_refs("")?;
    Ok(Kept {
        refs: refs.into_iter().map(|(name, id)| (name, id.to_hex())).collect(),
        state: serde_json::to_string(workspace.state())?,
    })
}

fn branches(kept: &Kept) -> Vec<String> {
    kept.refs.iter().filter_map(|(name, _)| name.strip_prefix("heads/")).map(str::to_string).collect()
}

fn some_edits(files: &Files, round: usize, dice: &mut Dice) -> Files {
    let known: Vec<&String> = files.keys().collect();
    (0..1 + dice.below(5))
        .map(|number| {
            let path = match dice.below(3) {
                0 => known.get(dice.below(known.len())).map(|path| (*path).clone()),
                _ => None,
            };
            let new = format!("d{}/e{}/f{}.txt", dice.below(3), dice.below(40), dice.below(3));
            let size = [40, 900, 30_000][dice.below(3)];
            let mut text = format!("round {round}, file {number}\n");
            while text.len() < size {
                text.push_str(&format!("line {}\n", dice.below(1000)));
            }
            (path.unwrap_or(new), text.into_bytes())
        })
        .collect()
}

fn choose(kept: &Kept, is_pending: bool, sides: usize, round: usize, dice: &mut Dice) -> Step {
    if is_pending {
        return Step::Abort;
    }
    let all = branches(kept);
    let any = |dice: &mut Dice| all.get(dice.below(all.len())).cloned().unwrap_or_default();
    match dice.below(sides) {
        0..=8 => Step::Commit,
        9 | 10 => Step::Branch(format!("b{round}")),
        11..=13 => Step::Switch(any(dice)),
        14 => Step::Merge(any(dice)),
        15 => Step::Rebase(any(dice)),
        16 | 17 => Step::Stash,
        18 => Step::Unstash,
        19 => Step::Undo,
        20 => Step::Redo,
        21 => Step::Restore,
        22 => Step::Delete(any(dice)),
        23 => Step::Tidy,
        _ => Step::Land,
    }
}

fn take(place: &Place, step: &Step, edits: &Files, round: usize) -> Result<Workspace, WorkspaceError> {
    let now = round as i64 + 1;
    let act = Act {
        signer: None,
        timestamp_ns: now,
        dry_run: false,
    };
    let mut ws = Workspace::open(&place.root)?;
    match step {
        Step::Commit => ws.commit(CommitOptions::new(&format!("round {round}"), now)).map(drop),
        Step::Branch(name) => ws.switch(name, true, now, false).map(drop),
        Step::Switch(name) => ws.switch(name, false, now, false).map(drop),
        Step::Merge(name) => ws.merge(name, None, act).map(drop),
        Step::Rebase(name) => ws.rebase(name, act).map(drop),
        Step::Stash => ws.stash("later", now, false).map(drop),
        Step::Unstash => ws.unstash(None, act).map(drop),
        Step::Undo => ws.undo(now).map(drop),
        Step::Redo => ws.redo(now).map(drop),
        Step::Restore => {
            let paths = edits.keys().map(RepoPath::new).collect::<Result<Vec<_>, _>>()?;
            ws.restore(&paths, None, now, false).map(drop)
        }
        Step::Delete(name) => ws.delete_branch(name, true, now, false).map(drop),
        Step::Abort => ws.abort_operation(now, false).map(drop),
        Step::Tidy => ws.tidy(now - TWO_MONTHS_NS).map(drop),
        Step::Land => land(&ws, place, round),
    }?;
    Ok(ws)
}

fn land(ws: &Workspace, place: &Place, round: usize) -> Result<(), WorkspaceError> {
    if let Some(far) = &place.far {
        for id in ws.cas().ids() {
            if !far.0.contains(&id) {
                far.0.receive(&[ws.cas().get_raw_wire_frame(&id)?])?;
            }
        }
    }
    ws.set_tracking_ref(&format!("remote/r{round}"), ws.current_head()?, round as i64)
}

fn check_contents(ws: &Workspace, seen: &Files) -> Any<()> {
    for (name, id) in ws.list_refs("")? {
        let tree = ws.tree_of(Some(id))?;
        for (path, entry) in ws.visible_entries(ws.state(), tree)? {
            ws.cas().get_blob_bytes(&entry.blob_id).map_err(|e| format!("{name}: {path}: {e}"))?;
        }
    }
    let head = ws.visible_entries(ws.state(), ws.tree_of(ws.current_head()?)?)?;
    let changed: BTreeSet<String> =
        ws.status()?.changed_paths().iter().map(ToString::to_string).collect();
    for (path, entry) in head {
        let is_same = seen.get(path.as_str()) == Some(&ws.cas().get_blob_bytes(&entry.blob_id)?);
        if is_same == changed.contains(path.as_str()) {
            return Err(format!("status is wrong about {path}: changed: {}", !is_same).into());
        }
    }
    Ok(())
}

fn differing<'a>(want: &'a Files, seen: &'a Files, loose: impl Fn(&str) -> bool) -> Vec<&'a String> {
    let all: BTreeSet<&String> = want.keys().chain(seen.keys()).collect();
    all.into_iter().filter(|path| want.get(*path) != seen.get(*path) && !loose(path)).collect()
}

fn survive(seed: u64, is_virtual: bool) -> Any<()> {
    let (disk, mut dice) = (Disk::new()?, Dice::new(seed));
    let elsewhere = tempfile::tempdir()?;
    let root = if is_virtual { elsewhere.path() } else { disk.path() }.join("work");
    let far = SegmentCas::open(elsewhere.path().join("far"), SegmentCasConfig::default())?;
    let mut place = Place::new(root.clone(), disk.path(), is_virtual.then(|| Arc::new(Far(far))))?;
    disk.sync_everything();
    let sides = if is_virtual { 29 } else { 24 };
    let first = some_edits(&Files::new(), 0, &mut dice);
    write_all(&root, &first)?;
    drop(take(&place, &Step::Commit, &Files::new(), 0)?);
    let mut typical = Duration::from_millis(40);
    let mut loose: BTreeSet<String> = first.into_keys().collect();
    let (mut done, mut cut_short, mut taken) = (0, 0, 0);
    for round in 1..=ROUNDS {
        let twin = tempfile::tempdir()?;
        let own = twin.path().join("work");
        let double = place.twin(own.clone())?;
        let (before, is_pending) = {
            let ws = Workspace::open(&own)?;
            (kept(&ws)?, ws.state().pending.is_some())
        };
        let step = choose(&before, is_pending, sides, round, &mut dice);
        let edits = match step {
            Step::Commit | Step::Stash | Step::Restore => some_edits(&files_in(&own)?, round, &mut dice),
            _ => Files::new(),
        };
        write_all(&own, &edits)?;
        let files_before = files_in(&own)?;
        let expected = match take(&double, &step, &edits, round) {
            Ok(ws) => Ok(kept(&ws)?),
            Err(refused) => Err(refused.to_string()),
        };
        let files_after = files_in(&own)?;
        write_all(&root, &edits)?;
        loose.extend(edits.keys().cloned());
        let end = dice.below(5);
        let wait = typical.mul_f64(dice.below(1000) as f64 / 900.0);
        let is_over = AtomicBool::new(false);
        let outcome = std::thread::scope(|scope| {
            if end < 3 {
                scope.spawn(|| {
                    let start = Instant::now();
                    while start.elapsed() < wait && !is_over.load(Ordering::Relaxed) {
                        std::thread::sleep(Duration::from_micros(200));
                    }
                    disk.cut_power();
                });
            }
            let started = Instant::now();
            let outcome = take(&place, &step, &edits, round).map(drop);
            typical = (typical * 3 + started.elapsed()) / 4;
            is_over.store(true, Ordering::Relaxed);
            outcome
        });
        let (has_crashed, mut is_settled) = (end < 4, false);
        if end == 3 {
            disk.cut_power();
        }
        let told = format!("seed {seed}, round {round}, {step:?}, end {end}, {outcome:?}");
        if has_crashed {
            is_settled = dice.below(4) != 0;
            if is_settled {
                place.stop();
                disk.power_on(&mut dice);
            } else {
                disk.go_on_without_loss();
                place.stop();
            }
            place.start().map_err(|e| format!("{told}: it does not mount: {e}"))?;
        }
        let ws = Workspace::open(&root).map_err(|e| format!("{told}: it does not open: {e}"))?;
        let (now, seen) = (kept(&ws)?, files_in(&root)?);
        let is_after = expected.as_ref() == Ok(&now);
        match (&outcome, &expected) {
            (Ok(()), Err(refused)) => return Err(format!("{told}: expected {refused}").into()),
            (Ok(()), Ok(_)) if !is_after => {
                return Err(format!("{told}: lost\nwanted {expected:?}\nfound {now:?}").into());
            }
            (Err(_), _) if !is_after && now != before => {
                return Err(format!("{told}: neither\nbefore {before:?}\nafter {expected:?}\nfound {now:?}").into());
            }
            _ => {}
        }
        let is_edit = |path: &str| {
            let is_rewritten = files_before.get(path) != files_after.get(path);
            has_crashed && loose.contains(path) && !(outcome.is_ok() && is_rewritten)
        };
        let whole = match outcome.is_ok() || (is_after && Ok(&before) != expected.as_ref()) {
            true => &files_after,
            false => &files_before,
        };
        let is_unsettled = outcome.is_err() && Ok(&before) == expected.as_ref();
        let wrong = differing(whole, &seen, |path| {
            is_edit(path) || (is_unsettled && files_after.get(path) == seen.get(path))
        });
        if !wrong.is_empty() {
            return Err(format!("{told}: wrong files: {wrong:?}").into());
        }
        check_contents(&ws, &seen).map_err(|e| format!("{told}: {e}"))?;
        if is_settled {
            loose.clear();
        }
        done += usize::from(outcome.is_ok());
        cut_short += usize::from(outcome.is_err() && expected.is_ok());
        taken += usize::from(outcome.is_err() && expected.is_ok() && is_after);
    }
    println!("{done} finished, {cut_short} cut short, {taken} of them finished later");
    Ok(())
}

#[test]
fn a_workspace_survives_kills_and_power_cuts_during_any_command() -> Any<()> {
    survive(seed(), false)
}

#[test]
fn a_full_or_failing_disk_costs_a_virtual_checkout_nothing_it_had() -> Any<()> {
    let (disk, elsewhere) = (Disk::new()?, tempfile::tempdir()?);
    let root = elsewhere.path().join("work");
    let far = SegmentCas::open(elsewhere.path().join("far"), SegmentCasConfig::default())?;
    let mut place = Place::new(root.clone(), disk.path(), Some(Arc::new(Far(far))))?;
    disk.sync_everything();
    let names = ["d/changed", "d/moved", "d/removed", "d/cut"];
    let committed: Files = names.iter().map(|name| (name.to_string(), b"committed\n".to_vec())).collect();
    write_all(&root, &committed)?;
    for step in [Step::Commit, Step::Land, Step::Branch("next".to_string())] {
        drop(take(&place, &step, &Files::new(), 0)?);
    }
    let own = files_in(&oaktree_mount::own_files(&Place::kept(&root).join("view")))?;
    assert!(own.is_empty(), "what landed is still kept here: {own:?}");
    fs::write(root.join("own"), "own\n")?;
    let before = files_in(&root)?;
    let append = |name: &str| -> io::Result<()> {
        let mut file = File::options().append(true).open(root.join(name))?;
        file.write_all(b"more\n")?;
        file.sync_all()
    };
    let kind = |done: io::Result<()>| done.map_err(|error| error.kind());

    disk.set_full(true);
    let full = Err(ErrorKind::StorageFull);
    assert_eq!(kind(append("d/changed")), full);
    assert_eq!(kind(append("own")), full);
    assert_eq!(kind(fs::write(root.join("d/new"), "new\n")), full);
    assert_eq!(kind(fs::create_dir(root.join("folder"))), full);
    assert_eq!(kind(fs::rename(root.join("d/moved"), root.join("d/there"))), full);
    assert_eq!(kind(fs::remove_file(root.join("d/removed"))), full);
    assert_eq!(kind(File::options().write(true).open(root.join("d/cut")).and_then(|file| file.set_len(3))), full);
    assert_eq!(rustix::fs::statvfs(&root)?.f_bavail, 0);
    assert_eq!(files_in(&root)?, before);
    place.stop();
    disk.set_full(false);
    place.start()?;
    assert_eq!(files_in(&root)?, before);

    append("own")?;
    disk.fail_syncs(1);
    assert!(append("own").is_err(), "a sync that failed was called done");
    append("d/changed")?;
    fs::rename(root.join("d/moved"), root.join("d/there"))?;
    disk.fail_syncs(100);
    assert!(File::open(root.join("d"))?.sync_all().is_err(), "a sync that failed was called done");
    disk.fail_syncs(0);
    fs::remove_file(root.join("d/removed"))?;
    disk.fail_syncs(1);
    File::open(root.join("d"))?.sync_all()?;
    disk.cut_power();
    place.stop();
    disk.power_on(&mut Dice::new(seed()));
    place.start()?;
    let after = files_in(&root)?;
    assert_eq!(after.keys().collect::<Vec<_>>(), ["d/changed", "d/cut", "d/there", "own"]);
    assert_eq!(after["d/changed"], b"committed\nmore\n");
    place.stop();
    Ok(())
}

#[test]
fn a_virtual_checkout_survives_kills_and_power_cuts_during_any_command() -> Any<()> {
    survive(seed(), true)
}
