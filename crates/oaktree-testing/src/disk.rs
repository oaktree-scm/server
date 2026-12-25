use crate::Any;
use fuser::{
    BackgroundSession, Config, Errno, FileAttr, FileHandle, FileType, Filesystem, FopenFlags,
    Generation, INodeNo, LockOwner, Mode, MountOption, OpenFlags, Owner, RenameFlags, ReplyAttr,
    ReplyCreate, ReplyData, ReplyDirectory, ReplyEmpty, ReplyEntry, ReplyOpen, ReplyStatfs,
    ReplyWrite, Request, SecurityContext, SetAttr, WriteFlags,
};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::ffi::{OsStr, OsString};
use std::path::Path;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, SystemTime};

const ROOT: u64 = 1;
const BLOCK: usize = 4096;
const SECTOR: usize = 512;
const NOT_KEPT: Duration = Duration::ZERO;
const THREADS: usize = 4;
const BLOCKS: u64 = 1 << 28;

pub fn seed() -> u64 {
    let chosen = std::env::var("OAK_TEST_SEED").ok().and_then(|text| text.parse().ok());
    let seed = chosen.unwrap_or_else(|| u64::from(std::process::id()));
    println!("OAK_TEST_SEED={seed}");
    seed
}

pub struct Dice(u64);

impl Dice {
    pub fn new(seed: u64) -> Self {
        Self(seed)
    }

    pub fn below(&mut self, limit: usize) -> usize {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut mixed = (self.0 ^ (self.0 >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        mixed = (mixed ^ (mixed >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        (mixed ^ (mixed >> 31)) as usize % limit.max(1)
    }
}

enum Write {
    Bytes(usize, Vec<u8>),
    Size(usize),
}

impl Write {
    fn apply(&self, to: &mut Vec<u8>) {
        match self {
            Self::Size(size) => to.resize(*size, 0),
            Self::Bytes(at, bytes) => {
                let end = at + bytes.len();
                to.resize(to.len().max(end), 0);
                to[*at..end].copy_from_slice(bytes);
            }
        }
    }

    fn apply_some(&self, to: &mut Vec<u8>, dice: &mut Dice, percent: usize) -> bool {
        let Self::Bytes(at, bytes) = self else {
            let is_kept = dice.below(100) < percent;
            if is_kept {
                self.apply(to);
            }
            return is_kept;
        };
        let mut is_whole = true;
        let mut from = 0;
        while from < bytes.len() {
            let end = bytes.len().min(from + BLOCK - (at + from) % BLOCK);
            let kept = match dice.below(100) {
                roll if roll < percent => end,
                roll if roll < percent + 5 => {
                    let sectors = (end - from).div_ceil(SECTOR);
                    end.min(from + dice.below(sectors) * SECTOR)
                }
                roll if roll % 4 == 0 => {
                    to.resize(to.len().max(at + end), 0);
                    from
                }
                _ => from,
            };
            Self::Bytes(at + from, bytes[from..kept].to_vec()).apply(to);
            is_whole &= kept == end;
            from = end;
        }
        is_whole
    }
}

struct Node {
    kind: FileType,
    mode: u16,
    changed: SystemTime,
    now: Vec<u8>,
    safe: Vec<u8>,
    waiting: Vec<Write>,
    names: BTreeMap<OsString, u64>,
}

type NameStep = Vec<(u64, OsString, Option<u64>)>;

#[derive(Default)]
struct Files {
    nodes: HashMap<u64, Node>,
    last: u64,
    safe_names: HashMap<u64, BTreeMap<OsString, u64>>,
    waiting_names: Vec<NameStep>,
    is_off: bool,
    is_full: bool,
    failing_syncs: usize,
    syncs: usize,
    owner: (u32, u32),
}

#[derive(Debug, Default, Clone, Copy)]
pub struct Loss {
    pub writes: usize,
    pub names: usize,
}

type Done<T> = Result<T, Errno>;

impl Files {
    fn add(&mut self, kind: FileType, mode: u16) -> u64 {
        self.last += 1;
        let node = Node {
            kind,
            mode: mode & 0o7777,
            changed: SystemTime::now(),
            now: Vec::new(),
            safe: Vec::new(),
            waiting: Vec::new(),
            names: BTreeMap::new(),
        };
        self.nodes.insert(self.last, node);
        self.last
    }

    fn node(&mut self, ino: u64) -> Done<&mut Node> {
        if self.is_off {
            return Err(Errno::EIO);
        }
        self.nodes.get_mut(&ino).ok_or(Errno::ENOENT)
    }

    fn find(&mut self, parent: u64, name: &OsStr) -> Done<u64> {
        self.node(parent)?.names.get(name).copied().ok_or(Errno::ENOENT)
    }

    fn describe(&mut self, ino: u64) -> Done<FileAttr> {
        let (uid, gid) = self.owner;
        let node = self.node(ino)?;
        let size = node.now.len() as u64;
        Ok(FileAttr {
            ino: INodeNo(ino),
            size,
            blocks: size.div_ceil(SECTOR as u64),
            atime: node.changed,
            mtime: node.changed,
            ctime: node.changed,
            crtime: node.changed,
            kind: node.kind,
            perm: node.mode,
            nlink: 1,
            uid,
            gid,
            rdev: 0,
            blksize: BLOCK as u32,
            flags: 0,
        })
    }

    fn rename_all(&mut self, step: NameStep) -> Done<()> {
        for (parent, name, to) in &step {
            let names = &mut self.node(*parent)?.names;
            match to {
                Some(ino) => names.insert(name.clone(), *ino),
                None => names.remove(name),
            };
        }
        self.waiting_names.push(step);
        Ok(())
    }

    fn make(&mut self, parent: u64, name: &OsStr, kind: FileType, mode: u16) -> Done<FileAttr> {
        if self.find(parent, name).is_ok() {
            return Err(Errno::EEXIST);
        }
        if self.is_full {
            return Err(Errno::ENOSPC);
        }
        self.node(parent)?;
        let ino = self.add(kind, mode);
        self.rename_all(vec![(parent, name.to_os_string(), Some(ino))])?;
        self.describe(ino)
    }

    fn change(&mut self, ino: u64, write: Write) -> Done<()> {
        if self.is_full && matches!(write, Write::Bytes(..)) {
            return Err(Errno::ENOSPC);
        }
        let node = self.node(ino)?;
        write.apply(&mut node.now);
        node.waiting.push(write);
        node.changed = SystemTime::now();
        Ok(())
    }

    fn may_sync(&mut self) -> Done<()> {
        self.syncs += 1;
        if self.failing_syncs > 0 {
            self.failing_syncs -= 1;
            return Err(Errno::EIO);
        }
        Ok(())
    }

    fn sync(&mut self, ino: u64) -> Done<()> {
        self.node(ino)?;
        let may = self.may_sync();
        let node = self.node(ino)?;
        let waiting = std::mem::take(&mut node.waiting);
        may?;
        for write in waiting {
            write.apply(&mut node.safe);
        }
        Ok(())
    }

    fn sync_names(&mut self, ino: u64) -> Done<()> {
        self.node(ino)?;
        self.may_sync()?;
        let (own, others) = std::mem::take(&mut self.waiting_names)
            .into_iter()
            .partition(|step: &NameStep| step.iter().any(|(at, ..)| *at == ino));
        self.waiting_names = others;
        self.keep_names(own);
        Ok(())
    }

    fn keep_names(&mut self, steps: Vec<NameStep>) {
        for (parent, name, to) in steps.into_iter().flatten() {
            let names = self.safe_names.entry(parent).or_default();
            match to {
                Some(ino) => names.insert(name, ino),
                None => names.remove(&name),
            };
        }
    }

    fn sync_everything(&mut self) {
        let names = std::mem::take(&mut self.waiting_names);
        self.keep_names(names);
        for node in self.nodes.values_mut() {
            node.waiting.clear();
            node.safe.clone_from(&node.now);
        }
    }

    fn see_only_what_is_safe(&mut self) {
        for node in self.nodes.values_mut() {
            node.now.clone_from(&node.safe);
            for write in &node.waiting {
                write.apply(&mut node.now);
            }
        }
    }

    fn come_back(&mut self, dice: &mut Dice) -> Loss {
        let percent = [0, 20, 50, 80, 100][dice.below(5)];
        let mut steps = std::mem::take(&mut self.waiting_names);
        let waiting = steps.len();
        let names_percent = [0, 50, 100][dice.below(3)];
        steps.retain(|_| dice.below(100) < names_percent);
        let mut loss = Loss {
            writes: 0,
            names: waiting - steps.len(),
        };
        self.keep_names(steps);
        let mut reached = HashSet::from([ROOT]);
        let mut next = vec![ROOT];
        while let Some(ino) = next.pop() {
            for child in self.safe_names.get(&ino).into_iter().flat_map(BTreeMap::values) {
                if reached.insert(*child) {
                    next.push(*child);
                }
            }
        }
        self.nodes.retain(|ino, _| reached.contains(ino));
        self.safe_names.retain(|ino, _| reached.contains(ino));
        let mut inodes: Vec<u64> = self.nodes.keys().copied().collect();
        inodes.sort_unstable();
        for ino in inodes {
            let Some(node) = self.nodes.get_mut(&ino) else {
                continue;
            };
            let before = loss.writes;
            for write in std::mem::take(&mut node.waiting) {
                loss.writes += usize::from(!write.apply_some(&mut node.safe, dice, percent));
            }
            if loss.writes > before {
                node.changed = SystemTime::now();
            }
            node.now.clone_from(&node.safe);
            node.names = self.safe_names.get(&ino).cloned().unwrap_or_default();
        }
        (self.is_off, self.is_full, self.failing_syncs) = (false, false, 0);
        loss
    }
}

#[derive(Clone, Default)]
struct Shared(Arc<Mutex<Files>>);

impl Shared {
    fn files(&self) -> MutexGuard<'_, Files> {
        self.0.lock().unwrap_or_else(|e| e.into_inner())
    }
}

macro_rules! answer {
    ($reply:ident, $result:expr, |$value:pat_param| $done:expr) => {
        match $result {
            Ok($value) => $done,
            Err(error) => $reply.error(error),
        }
    };
}

fn place(offset: u64) -> usize {
    usize::try_from(offset).unwrap_or(usize::MAX)
}

impl Filesystem for Shared {
    fn lookup(&self, _: &Request, parent: INodeNo, name: &OsStr, reply: ReplyEntry) {
        let mut files = self.files();
        let found = files.find(parent.0, name).and_then(|ino| files.describe(ino));
        answer!(reply, found, |attr| reply.entry(&NOT_KEPT, &attr, Generation(0)));
    }

    fn getattr(&self, _: &Request, ino: INodeNo, _: Option<FileHandle>, reply: ReplyAttr) {
        answer!(reply, self.files().describe(ino.0), |attr| reply.attr(&NOT_KEPT, &attr));
    }

    fn setattr(
        &self,
        _: &Request,
        ino: INodeNo,
        changes: SetAttr,
        _: Option<FileHandle>,
        _: bool,
        reply: ReplyAttr,
    ) {
        let mut files = self.files();
        let sized = changes.size.map_or(Ok(()), |size| files.change(ino.0, Write::Size(place(size))));
        let done = sized.and_then(|()| {
            if let Some(mode) = changes.mode {
                files.node(ino.0)?.mode = mode.bits();
            }
            files.describe(ino.0)
        });
        answer!(reply, done, |attr| reply.attr(&NOT_KEPT, &attr));
    }

    fn mknod(
        &self,
        _: &Request,
        parent: INodeNo,
        name: &OsStr,
        kind: FileType,
        mode: Mode,
        _: Mode,
        _: u32,
        _: Owner,
        _: &[SecurityContext<'_>],
        reply: ReplyEntry,
    ) {
        let made = self.files().make(parent.0, name, kind, mode.bits());
        answer!(reply, made, |attr| reply.entry(&NOT_KEPT, &attr, Generation(0)));
    }

    fn mkdir(
        &self,
        _: &Request,
        parent: INodeNo,
        name: &OsStr,
        mode: Mode,
        _: Mode,
        _: Owner,
        _: &[SecurityContext<'_>],
        reply: ReplyEntry,
    ) {
        let made = self.files().make(parent.0, name, FileType::Directory, mode.bits());
        answer!(reply, made, |attr| reply.entry(&NOT_KEPT, &attr, Generation(0)));
    }

    fn create(
        &self,
        _: &Request,
        parent: INodeNo,
        name: &OsStr,
        mode: Mode,
        _: Mode,
        _: OpenFlags,
        _: bool,
        _: Owner,
        _: &[SecurityContext<'_>],
        reply: ReplyCreate,
    ) {
        let made = self.files().make(parent.0, name, FileType::RegularFile, mode.bits());
        answer!(reply, made, |attr| {
            let handle = FileHandle(0);
            reply.created(&NOT_KEPT, &attr, Generation(0), handle, FopenFlags::FOPEN_DIRECT_IO);
        });
    }

    fn symlink(
        &self,
        _: &Request,
        parent: INodeNo,
        name: &OsStr,
        to: &Path,
        _: Owner,
        _: &[SecurityContext<'_>],
        reply: ReplyEntry,
    ) {
        let mut files = self.files();
        let made = files.make(parent.0, name, FileType::Symlink, 0o777).and_then(|made| {
            let node = files.node(made.ino.0)?;
            node.now = to.as_os_str().as_encoded_bytes().to_vec();
            node.safe.clone_from(&node.now);
            files.describe(made.ino.0)
        });
        answer!(reply, made, |attr| reply.entry(&NOT_KEPT, &attr, Generation(0)));
    }

    fn readlink(&self, _: &Request, ino: INodeNo, reply: ReplyData) {
        answer!(reply, self.files().node(ino.0), |node| reply.data(&node.now));
    }

    fn unlink(&self, _: &Request, parent: INodeNo, name: &OsStr, reply: ReplyEmpty) {
        let mut files = self.files();
        let gone = files
            .find(parent.0, name)
            .and_then(|_| files.rename_all(vec![(parent.0, name.to_os_string(), None)]));
        answer!(reply, gone, |()| reply.ok());
    }

    fn rmdir(&self, _: &Request, parent: INodeNo, name: &OsStr, reply: ReplyEmpty) {
        let mut files = self.files();
        let gone = files.find(parent.0, name).and_then(|ino| {
            if !files.node(ino)?.names.is_empty() {
                return Err(Errno::ENOTEMPTY);
            }
            files.rename_all(vec![(parent.0, name.to_os_string(), None)])
        });
        answer!(reply, gone, |()| reply.ok());
    }

    fn rename(
        &self,
        _: &Request,
        parent: INodeNo,
        name: &OsStr,
        new_parent: INodeNo,
        new_name: &OsStr,
        flags: RenameFlags,
        _: Option<Owner>,
        reply: ReplyEmpty,
    ) {
        let mut files = self.files();
        let moved = files.find(parent.0, name).and_then(|ino| {
            let taken = files.find(new_parent.0, new_name).ok();
            if flags.contains(RenameFlags::RENAME_NOREPLACE) && taken.is_some() {
                return Err(Errno::EEXIST);
            }
            let left = taken.filter(|_| flags.contains(RenameFlags::RENAME_EXCHANGE));
            files.rename_all(vec![
                (parent.0, name.to_os_string(), left),
                (new_parent.0, new_name.to_os_string(), Some(ino)),
            ])
        });
        answer!(reply, moved, |()| reply.ok());
    }

    fn open(&self, _: &Request, ino: INodeNo, _: OpenFlags, _: bool, reply: ReplyOpen) {
        let found = self.files().describe(ino.0);
        answer!(reply, found, |_| reply.opened(FileHandle(0), FopenFlags::FOPEN_DIRECT_IO));
    }

    fn read(
        &self,
        _: &Request,
        ino: INodeNo,
        _: FileHandle,
        offset: u64,
        size: u32,
        _: OpenFlags,
        _: Option<LockOwner>,
        reply: ReplyData,
    ) {
        let mut files = self.files();
        answer!(reply, files.node(ino.0), |node| {
            let from = place(offset).min(node.now.len());
            let end = node.now.len().min(from + size as usize);
            reply.data(&node.now[from..end]);
        });
    }

    fn write(
        &self,
        _: &Request,
        ino: INodeNo,
        _: FileHandle,
        offset: u64,
        data: &[u8],
        _: WriteFlags,
        _: OpenFlags,
        _: Option<LockOwner>,
        reply: ReplyWrite,
    ) {
        let done = self.files().change(ino.0, Write::Bytes(place(offset), data.to_vec()));
        answer!(reply, done, |()| reply.written(data.len() as u32));
    }

    fn flush(&self, _: &Request, _: INodeNo, _: FileHandle, _: LockOwner, reply: ReplyEmpty) {
        reply.ok();
    }

    fn fsync(&self, _: &Request, ino: INodeNo, _: FileHandle, _: bool, reply: ReplyEmpty) {
        answer!(reply, self.files().sync(ino.0), |()| reply.ok());
    }

    fn fsyncdir(&self, _: &Request, ino: INodeNo, _: FileHandle, _: bool, reply: ReplyEmpty) {
        answer!(reply, self.files().sync_names(ino.0), |()| reply.ok());
    }

    fn readdir(
        &self,
        _: &Request,
        ino: INodeNo,
        _: FileHandle,
        offset: u64,
        mut reply: ReplyDirectory,
    ) {
        let mut files = self.files();
        let names = match files.node(ino.0) {
            Ok(node) => node.names.clone(),
            Err(error) => return reply.error(error),
        };
        let own = [(OsString::from("."), ino.0), (OsString::from(".."), ino.0)];
        for (at, (name, child)) in own.into_iter().chain(names).enumerate().skip(place(offset)) {
            let kind = files.nodes.get(&child).map_or(FileType::RegularFile, |node| node.kind);
            if reply.add(INodeNo(child), at as u64 + 1, kind, name) {
                break;
            }
        }
        reply.ok();
    }

    fn statfs(&self, _: &Request, _: INodeNo, reply: ReplyStatfs) {
        let free = if self.files().is_full { 0 } else { BLOCKS / 2 };
        reply.statfs(BLOCKS, free, free, BLOCKS, BLOCKS, BLOCK as u32, 255, BLOCK as u32);
    }
}

pub struct Disk {
    shared: Shared,
    session: Option<BackgroundSession>,
    at: tempfile::TempDir,
}

impl Disk {
    pub fn new() -> Any<Self> {
        let shared = Shared::default();
        {
            let mut files = shared.files();
            files.owner =
                (rustix::process::getuid().as_raw(), rustix::process::getgid().as_raw());
            files.add(FileType::Directory, 0o755);
        }
        let at = tempfile::tempdir()?;
        let mut config = Config::default();
        config.mount_options = vec![MountOption::FSName("oak-test-disk".to_string())];
        config.n_threads = Some(THREADS);
        let session = fuser::spawn_mount(shared.clone(), at.path(), &config)?;
        Ok(Self {
            shared,
            session: Some(session),
            at,
        })
    }

    pub fn path(&self) -> &Path {
        self.at.path()
    }

    pub fn sync_everything(&self) {
        self.shared.files().sync_everything();
    }

    pub fn cut_power(&self) {
        self.shared.files().is_off = true;
    }

    pub fn go_on_without_loss(&self) {
        self.shared.files().is_off = false;
    }

    pub fn power_on(&self, dice: &mut Dice) -> Loss {
        self.shared.files().come_back(dice)
    }

    pub fn forget_failed_writes(&self) {
        self.shared.files().see_only_what_is_safe();
    }

    pub fn fail_syncs(&self, count: usize) {
        self.shared.files().failing_syncs = count;
    }

    pub fn failed_all(&self) -> bool {
        self.shared.files().failing_syncs == 0
    }

    pub fn set_full(&self, is_full: bool) {
        self.shared.files().is_full = is_full;
    }

    pub fn syncs(&self) -> usize {
        self.shared.files().syncs
    }
}

impl Drop for Disk {
    fn drop(&mut self) {
        if let Some(session) = self.session.take() {
            drop(session.umount_and_join());
        }
    }
}
