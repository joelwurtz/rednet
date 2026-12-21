//! Mounts a rednet tree as a regular disk on Linux (`docs/design.md` §7.4).
//!
//! Files are read on demand through the local cache. Writes are buffered
//! while a file is open; on close the new content is first written to a
//! local spool (fsync'd), then uploaded in the background: closing returns
//! at once, reads see the new content immediately, and nothing is lost if
//! the daemon stops before the upload completes (the spool is replayed at
//! the next mount).

use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use fuser::{
    Errno, FileAttr, FileHandle, FileType, Filesystem, FopenFlags, Generation, INodeNo, LockOwner,
    MountOption, OpenFlags, RenameFlags, ReplyAttr, ReplyCreate, ReplyData, ReplyDirectory,
    ReplyEmpty, ReplyEntry, ReplyOpen, ReplyStatfs, ReplyWrite, Request, SetAttr, WriteFlags,
};
use rednet_fs::{Backend, Fs, FsError, Kind, Stat};
use tokio::runtime::Handle;

/// Attributes are never cached by the kernel: a file's size changes as soon
/// as a write or a remote update lands, and a stale size truncates reads.
const TTL: Duration = Duration::ZERO;

/// Block size reported to `statfs` (what `df` divides by).
const BLOCK_SIZE: u32 = 4096;
const BLOCK: u64 = BLOCK_SIZE as u64;

/// Size of the disk as shown by `df` and file managers: the user's quota on
/// the network and what they already use. Shared with the daemon, which
/// updates it as the registry changes; zero until the quota is known.
#[derive(Debug, Default)]
pub struct Space {
    total: AtomicU64,
    used: AtomicU64,
}

impl Space {
    /// Sets the quota and the bytes used, in bytes.
    pub fn set(&self, total: u64, used: u64) {
        self.total.store(total, Ordering::Relaxed);
        self.used.store(used, Ordering::Relaxed);
    }

    /// Total and free blocks of [`BLOCK`] bytes (free never below zero).
    #[must_use]
    pub fn blocks(&self) -> (u64, u64) {
        let total = self.total.load(Ordering::Relaxed);
        let used = self.used.load(Ordering::Relaxed);
        (total / BLOCK, total.saturating_sub(used) / BLOCK)
    }
}

fn errno(e: &FsError) -> Errno {
    match e {
        FsError::NotFound => Errno::ENOENT,
        FsError::NotADirectory => Errno::ENOTDIR,
        FsError::IsADirectory => Errno::EISDIR,
        FsError::ReadOnly => Errno::EROFS,
        FsError::Exists => Errno::EEXIST,
        FsError::NotEmpty => Errno::ENOTEMPTY,
        FsError::InvalidName => Errno::EINVAL,
        FsError::Denied => Errno::EACCES,
        FsError::Full => Errno::ENOSPC,
        FsError::Corrupted | FsError::Backend(_) => Errno::EIO,
    }
}

#[derive(Default)]
struct Inodes {
    by_path: BTreeMap<String, u64>,
    by_ino: BTreeMap<u64, String>,
    next: u64,
}

impl Inodes {
    fn ino(&mut self, path: &str) -> u64 {
        if path.is_empty() {
            return INodeNo::ROOT.0;
        }
        if let Some(ino) = self.by_path.get(path) {
            return *ino;
        }
        self.next = self.next.max(INodeNo::ROOT.0) + 1;
        self.by_path.insert(path.to_owned(), self.next);
        self.by_ino.insert(self.next, path.to_owned());
        self.next
    }

    fn path(&self, ino: INodeNo) -> Option<String> {
        if ino == INodeNo::ROOT {
            return Some(String::new());
        }
        self.by_ino.get(&ino.0).cloned()
    }

    fn rename(&mut self, from: &str, to: &str) {
        if let Some(ino) = self.by_path.remove(from) {
            self.by_path.remove(to);
            self.by_path.insert(to.to_owned(), ino);
            self.by_ino.insert(ino, to.to_owned());
        }
    }
}

struct OpenFile {
    path: String,
    /// Full content once modified (loaded on first write).
    buffer: Option<Vec<u8>>,
    dirty: bool,
}

/// FUSE adapter over a [`Fs`].
pub struct FuseFs<B: Backend + 'static> {
    fs: Arc<Fs<B>>,
    runtime: Handle,
    spool: PathBuf,
    inodes: Mutex<Inodes>,
    open: Mutex<BTreeMap<u64, OpenFile>>,
    /// Content closed but not yet uploaded, visible to readers.
    uploading: Arc<Mutex<BTreeMap<String, Arc<Vec<u8>>>>>,
    /// Serializes the uploads of each file.
    upload_locks: Mutex<BTreeMap<String, Arc<tokio::sync::Mutex<()>>>>,
    next_fh: AtomicU64,
    uid: u32,
    gid: u32,
    space: Arc<Space>,
}

fn join(parent: &str, name: &OsStr) -> String {
    let name = name.to_string_lossy();
    if parent.is_empty() {
        name.into_owned()
    } else {
        format!("{parent}/{name}")
    }
}

fn time(ms: u64) -> SystemTime {
    UNIX_EPOCH + Duration::from_millis(ms)
}

impl<B: Backend + 'static> FuseFs<B> {
    /// Wraps a file system; `spool` keeps writes until they are uploaded,
    /// `space` gives the size reported to `statfs`.
    ///
    /// # Errors
    ///
    /// Fails if the spool directory cannot be created.
    pub fn new(
        fs: Arc<Fs<B>>,
        runtime: Handle,
        spool: &Path,
        space: Arc<Space>,
    ) -> std::io::Result<Self> {
        std::fs::create_dir_all(spool)?;
        // Files appear as owned by whoever runs the daemon (the spool owner).
        let meta = std::fs::metadata(spool)?;
        let (uid, gid) = {
            use std::os::unix::fs::MetadataExt;
            (meta.uid(), meta.gid())
        };
        let this = Self {
            fs,
            runtime,
            spool: spool.to_owned(),
            inodes: Mutex::new(Inodes::default()),
            open: Mutex::new(BTreeMap::new()),
            uploading: Arc::new(Mutex::new(BTreeMap::new())),
            upload_locks: Mutex::new(BTreeMap::new()),
            next_fh: AtomicU64::new(1),
            uid,
            gid,
            space,
        };
        this.replay_spool()?;
        Ok(this)
    }

    /// Re-uploads writes interrupted by a previous stop.
    fn replay_spool(&self) -> std::io::Result<()> {
        for entry in std::fs::read_dir(&self.spool)? {
            let file = entry?.path();
            let bytes = std::fs::read(&file)?;
            let Some(split) = bytes.iter().position(|b| *b == 0) else {
                continue;
            };
            let path = String::from_utf8_lossy(&bytes[..split]).into_owned();
            self.upload(path, bytes[split + 1..].to_vec());
        }
        Ok(())
    }

    fn spool_file(&self, path: &str) -> PathBuf {
        self.spool
            .join(blake3::hash(path.as_bytes()).to_hex().as_str())
    }

    /// Spools then uploads `data` as the new content of `path`.
    fn upload(&self, path: String, data: Vec<u8>) {
        let spool = self.spool_file(&path);
        let mut record = path.clone().into_bytes();
        record.push(0);
        record.extend_from_slice(&data);
        let spooled = std::fs::File::create(&spool).and_then(|mut f| {
            use std::io::Write;
            f.write_all(&record)?;
            f.sync_all()
        });
        if let Err(e) = spooled {
            tracing::warn!(error = %e, "cannot spool a write; uploading directly");
        }
        let data = Arc::new(data);
        if let Ok(mut uploading) = self.uploading.lock() {
            uploading.insert(path.clone(), data.clone());
        }
        let (fs, uploading) = (self.fs.clone(), self.uploading.clone());
        let lock = self
            .upload_locks
            .lock()
            .map(|mut l| l.entry(path.clone()).or_default().clone())
            .unwrap_or_default();
        self.runtime.spawn(async move {
            // One upload per file at a time, and only the latest content:
            // an older save finishing after a newer one must not win.
            let _turn = lock.lock().await;
            let is_latest = |uploading: &Mutex<BTreeMap<String, Arc<Vec<u8>>>>| {
                uploading
                    .lock()
                    .is_ok_and(|m| m.get(&path).is_some_and(|d| Arc::ptr_eq(d, &data)))
            };
            if !is_latest(&uploading) {
                return; // superseded: the newer save is (or was) uploaded
            }
            // Retry until durable: the spool keeps the data meanwhile.
            let mut delay = Duration::from_millis(500);
            loop {
                match fs.write(&path, &data).await {
                    Ok(()) => break,
                    Err(e) => {
                        tracing::warn!(error = %e, path, "upload failed, retrying");
                        tokio::time::sleep(delay).await;
                        delay = (delay * 2).min(Duration::from_secs(60));
                    }
                }
            }
            if let Ok(mut map) = uploading.lock()
                && map.get(&path).is_some_and(|d| Arc::ptr_eq(d, &data))
            {
                // Still the latest: nothing newer waits in the spool.
                map.remove(&path);
                let _ = std::fs::remove_file(&spool);
            }
        });
    }

    fn block<T>(&self, future: impl Future<Output = T>) -> T {
        self.runtime.block_on(future)
    }

    fn path(&self, ino: INodeNo) -> Option<String> {
        self.inodes.lock().ok()?.path(ino)
    }

    fn ino(&self, path: &str) -> u64 {
        self.inodes.lock().map_or(0, |mut i| i.ino(path))
    }

    fn attr(&self, path: &str, stat: &Stat) -> FileAttr {
        let size = self.pending(path).map_or(stat.size, |d| d.len() as u64);
        let (kind, perm) = match stat.kind {
            Kind::Dir => (FileType::Directory, 0o755),
            Kind::File => (FileType::RegularFile, 0o644),
        };
        let mtime = time(stat.mtime);
        FileAttr {
            ino: INodeNo(self.ino(path)),
            size,
            blocks: size.div_ceil(512),
            atime: mtime,
            mtime,
            ctime: mtime,
            crtime: mtime,
            kind,
            perm,
            nlink: if stat.kind == Kind::Dir { 2 } else { 1 },
            uid: self.uid,
            gid: self.gid,
            rdev: 0,
            blksize: 4096,
            flags: 0,
        }
    }

    /// Content written but not yet uploaded (open buffers or uploads).
    fn pending(&self, path: &str) -> Option<Arc<Vec<u8>>> {
        let open = self.open.lock().ok()?;
        if let Some(buffer) = open
            .values()
            .filter(|f| f.path == path && f.dirty)
            .find_map(|f| f.buffer.clone())
        {
            return Some(Arc::new(buffer));
        }
        drop(open);
        self.uploading.lock().ok()?.get(path).cloned()
    }

    fn stat(&self, path: &str) -> Result<Stat, FsError> {
        match self.block(self.fs.stat(path)) {
            Err(FsError::NotFound) if self.pending(path).is_some() => {
                let name = path.rsplit('/').next().unwrap_or(path).to_owned();
                let now = u64::try_from(
                    SystemTime::now()
                        .duration_since(UNIX_EPOCH)
                        .map_or(0, |d| d.as_millis()),
                )
                .unwrap_or(0);
                Ok(Stat {
                    name,
                    kind: Kind::File,
                    size: 0,
                    mtime: now,
                })
            }
            other => other,
        }
    }

    fn content(&self, path: &str) -> Result<Vec<u8>, FsError> {
        if let Some(data) = self.pending(path) {
            return Ok((*data).clone());
        }
        self.block(self.fs.read(path))
    }

    /// Waits (at most a minute) until `path` has no upload in progress.
    fn wait_uploaded(&self, path: &str) {
        for _ in 0..3000 {
            if !self.uploading.lock().is_ok_and(|u| u.contains_key(path)) {
                return;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    fn new_handle(&self, path: String, buffer: Option<Vec<u8>>, dirty: bool) -> u64 {
        let fh = self.next_fh.fetch_add(1, Ordering::Relaxed);
        if let Ok(mut open) = self.open.lock() {
            open.insert(
                fh,
                OpenFile {
                    path,
                    buffer,
                    dirty,
                },
            );
        }
        fh
    }
}

impl<B: Backend + 'static> Filesystem for FuseFs<B> {
    fn lookup(&self, _req: &Request, parent: INodeNo, name: &OsStr, reply: ReplyEntry) {
        let Some(parent) = self.path(parent) else {
            return reply.error(Errno::ENOENT);
        };
        let path = join(&parent, name);
        match self.stat(&path) {
            Ok(stat) => reply.entry(&TTL, &self.attr(&path, &stat), Generation(0)),
            Err(e) => reply.error(errno(&e)),
        }
    }

    fn getattr(&self, _req: &Request, ino: INodeNo, _fh: Option<FileHandle>, reply: ReplyAttr) {
        let Some(path) = self.path(ino) else {
            return reply.error(Errno::ENOENT);
        };
        match self.stat(&path) {
            Ok(stat) => reply.attr(&TTL, &self.attr(&path, &stat)),
            Err(e) => reply.error(errno(&e)),
        }
    }

    fn setattr(
        &self,
        _req: &Request,
        ino: INodeNo,
        changes: SetAttr,
        fh: Option<FileHandle>,
        _kill_suid_gid: bool,
        reply: ReplyAttr,
    ) {
        let Some(path) = self.path(ino) else {
            return reply.error(Errno::ENOENT);
        };
        if let Some(size) = changes.size {
            let len = usize::try_from(size).unwrap_or(usize::MAX);
            // Truncation of an open file (often sent without a handle for
            // `open(O_TRUNC)`) goes into its buffer instead of a new version.
            let handled = (|| {
                let mut open = self.open.lock().ok()?;
                let key = fh
                    .map(|fh| fh.0)
                    .filter(|k| open.contains_key(k))
                    .or_else(|| open.iter().find(|(_, f)| f.path == path).map(|(k, _)| *k))?;
                let file = open.get_mut(&key)?;
                if file.buffer.is_none() {
                    file.buffer = Some(Vec::new());
                }
                file.buffer.as_mut()?.resize(len, 0);
                file.dirty = true;
                Some(())
            })();
            if handled.is_none() {
                match self.content(&path) {
                    Ok(mut data) => {
                        data.resize(len, 0);
                        self.upload(path.clone(), data);
                    }
                    Err(e) => return reply.error(errno(&e)),
                }
            }
        }
        match self.stat(&path) {
            Ok(stat) => reply.attr(&TTL, &self.attr(&path, &stat)),
            Err(e) => reply.error(errno(&e)),
        }
    }

    fn mkdir(
        &self,
        _req: &Request,
        parent: INodeNo,
        name: &OsStr,
        _mode: fuser::Mode,
        _umask: fuser::Mode,
        _owner: fuser::Owner,
        _security_contexts: &[fuser::SecurityContext<'_>],
        reply: ReplyEntry,
    ) {
        let Some(parent) = self.path(parent) else {
            return reply.error(Errno::ENOENT);
        };
        let path = join(&parent, name);
        match self
            .block(self.fs.mkdir(&path))
            .and_then(|()| self.stat(&path))
        {
            Ok(stat) => reply.entry(&TTL, &self.attr(&path, &stat), Generation(0)),
            Err(e) => reply.error(errno(&e)),
        }
    }

    fn unlink(&self, _req: &Request, parent: INodeNo, name: &OsStr, reply: ReplyEmpty) {
        let Some(parent) = self.path(parent) else {
            return reply.error(Errno::ENOENT);
        };
        let path = join(&parent, name);
        self.wait_uploaded(&path);
        match self.block(self.fs.remove(&path)) {
            Ok(()) => reply.ok(),
            Err(e) => reply.error(errno(&e)),
        }
    }

    fn rmdir(&self, req: &Request, parent: INodeNo, name: &OsStr, reply: ReplyEmpty) {
        self.unlink(req, parent, name, reply);
    }

    fn rename(
        &self,
        _req: &Request,
        parent: INodeNo,
        name: &OsStr,
        newparent: INodeNo,
        newname: &OsStr,
        _flags: RenameFlags,
        _owner: Option<fuser::Owner>,
        reply: ReplyEmpty,
    ) {
        let (Some(from), Some(to)) = (self.path(parent), self.path(newparent)) else {
            return reply.error(Errno::ENOENT);
        };
        let (from, to) = (join(&from, name), join(&to, newname));
        // A file just written may still be uploading: rename it once it is
        // in the tree.
        self.wait_uploaded(&from);
        match self.block(self.fs.rename(&from, &to)) {
            Ok(()) => {
                if let Ok(mut inodes) = self.inodes.lock() {
                    inodes.rename(&from, &to);
                }
                reply.ok();
            }
            Err(e) => reply.error(errno(&e)),
        }
    }

    fn open(&self, _req: &Request, ino: INodeNo, flags: OpenFlags, _kill: bool, reply: ReplyOpen) {
        let Some(path) = self.path(ino) else {
            return reply.error(Errno::ENOENT);
        };
        let truncate = flags.0 & libc_o_trunc() != 0;
        let fh = self.new_handle(path, truncate.then(Vec::new), truncate);
        reply.opened(FileHandle(fh), FopenFlags::empty());
    }

    fn create(
        &self,
        _req: &Request,
        parent: INodeNo,
        name: &OsStr,
        _mode: fuser::Mode,
        _umask: fuser::Mode,
        _flags: OpenFlags,
        _kill: bool,
        _owner: fuser::Owner,
        _security_contexts: &[fuser::SecurityContext<'_>],
        reply: ReplyCreate,
    ) {
        let Some(parent) = self.path(parent) else {
            return reply.error(Errno::ENOENT);
        };
        let path = join(&parent, name);
        let fh = self.new_handle(path.clone(), Some(Vec::new()), true);
        match self.stat(&path) {
            Ok(stat) => reply.created(
                &TTL,
                &self.attr(&path, &stat),
                Generation(0),
                FileHandle(fh),
                FopenFlags::empty(),
            ),
            Err(e) => reply.error(errno(&e)),
        }
    }

    fn read(
        &self,
        _req: &Request,
        ino: INodeNo,
        fh: FileHandle,
        offset: u64,
        size: u32,
        _flags: OpenFlags,
        _lock: Option<LockOwner>,
        reply: ReplyData,
    ) {
        let buffered = self
            .open
            .lock()
            .ok()
            .and_then(|o| o.get(&fh.0).and_then(|f| f.buffer.clone()));
        let Some(path) = self.path(ino) else {
            return reply.error(Errno::ENOENT);
        };
        let data = match buffered.map(Arc::new).or_else(|| self.pending(&path)) {
            Some(data) => {
                let start = usize::try_from(offset)
                    .unwrap_or(usize::MAX)
                    .min(data.len());
                let end = start.saturating_add(size as usize).min(data.len());
                Ok(data[start..end].to_vec())
            }
            None => self.block(self.fs.read_at(&path, offset, u64::from(size))),
        };
        match data {
            Ok(bytes) => reply.data(&bytes),
            Err(e) => reply.error(errno(&e)),
        }
    }

    fn write(
        &self,
        _req: &Request,
        _ino: INodeNo,
        fh: FileHandle,
        offset: u64,
        data: &[u8],
        _write_flags: WriteFlags,
        _flags: OpenFlags,
        _lock: Option<LockOwner>,
        reply: ReplyWrite,
    ) {
        let needs_load = self
            .open
            .lock()
            .ok()
            .and_then(|o| o.get(&fh.0).map(|f| (f.buffer.is_none(), f.path.clone())));
        let Some((needs_load, path)) = needs_load else {
            return reply.error(Errno::EBADF);
        };
        let loaded = if needs_load {
            match self.content(&path) {
                Ok(content) => Some(content),
                Err(FsError::NotFound) => Some(Vec::new()),
                Err(e) => return reply.error(errno(&e)),
            }
        } else {
            None
        };
        let Ok(mut open) = self.open.lock() else {
            return reply.error(Errno::EIO);
        };
        let Some(file) = open.get_mut(&fh.0) else {
            return reply.error(Errno::EBADF);
        };
        if let Some(content) = loaded {
            file.buffer = Some(content);
        }
        let buffer = file.buffer.get_or_insert_with(Vec::new);
        let start = usize::try_from(offset).unwrap_or(usize::MAX);
        let end = start.saturating_add(data.len());
        if buffer.len() < end {
            buffer.resize(end, 0);
        }
        buffer[start..end].copy_from_slice(data);
        file.dirty = true;
        reply.written(u32::try_from(data.len()).unwrap_or(u32::MAX));
    }

    fn flush(
        &self,
        _req: &Request,
        _ino: INodeNo,
        fh: FileHandle,
        _lock: LockOwner,
        reply: ReplyEmpty,
    ) {
        let dirty = self.open.lock().ok().and_then(|mut o| {
            let file = o.get_mut(&fh.0)?;
            if !file.dirty {
                return None;
            }
            file.dirty = false;
            Some((file.path.clone(), file.buffer.clone().unwrap_or_default()))
        });
        if let Some((path, data)) = dirty {
            self.upload(path, data);
        }
        reply.ok();
    }

    fn release(
        &self,
        req: &Request,
        ino: INodeNo,
        fh: FileHandle,
        _flags: OpenFlags,
        lock: Option<LockOwner>,
        _flush: bool,
        reply: ReplyEmpty,
    ) {
        let dirty = self
            .open
            .lock()
            .ok()
            .and_then(|mut o| o.remove(&fh.0))
            .filter(|f| f.dirty);
        if let Some(file) = dirty {
            self.upload(file.path, file.buffer.unwrap_or_default());
        }
        let _ = (req, ino, lock);
        reply.ok();
    }

    fn statfs(&self, _req: &Request, _ino: INodeNo, reply: ReplyStatfs) {
        let (blocks, free) = self.space.blocks();
        reply.statfs(blocks, free, free, 0, 0, BLOCK_SIZE, 255, BLOCK_SIZE);
    }

    fn readdir(
        &self,
        _req: &Request,
        ino: INodeNo,
        _fh: FileHandle,
        offset: u64,
        mut reply: ReplyDirectory,
    ) {
        let Some(path) = self.path(ino) else {
            return reply.error(Errno::ENOENT);
        };
        let entries = match self.block(self.fs.read_dir(&path)) {
            Ok(entries) => entries,
            Err(e) => return reply.error(errno(&e)),
        };
        let mut all: Vec<(u64, FileType, String)> = vec![
            (ino.0, FileType::Directory, ".".to_owned()),
            (INodeNo::ROOT.0, FileType::Directory, "..".to_owned()),
        ];
        for entry in entries {
            let child = join(&path, OsStr::new(&entry.name));
            let kind = if entry.kind == Kind::Dir {
                FileType::Directory
            } else {
                FileType::RegularFile
            };
            all.push((self.ino(&child), kind, entry.name));
        }
        for (i, (ino, kind, name)) in all
            .into_iter()
            .enumerate()
            .skip(usize::try_from(offset).unwrap_or(0))
        {
            if reply.add(INodeNo(ino), (i + 1) as u64, kind, name) {
                break;
            }
        }
        reply.ok();
    }
}

/// `O_TRUNC` on Linux.
const fn libc_o_trunc() -> i32 {
    0o1000
}

/// Mounts `fs` at `mountpoint` in a background thread, with the size given
/// by `space`. The returned session unmounts when dropped.
///
/// # Errors
///
/// Fails if FUSE is unavailable or the mount point unusable.
pub fn mount<B: Backend + 'static>(
    fs: Arc<Fs<B>>,
    runtime: Handle,
    mountpoint: &Path,
    spool: &Path,
    space: Arc<Space>,
) -> std::io::Result<fuser::BackgroundSession> {
    let adapter = FuseFs::new(fs, runtime, spool, space)?;
    let mut config = fuser::Config::default();
    config.mount_options = vec![
        MountOption::FSName("rednet".into()),
        MountOption::DefaultPermissions,
    ];
    fuser::spawn_mount(adapter, mountpoint, &config)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn space_is_reported_in_blocks_and_never_negative() {
        let space = Space::default();
        assert_eq!(space.blocks(), (0, 0));
        space.set(10 * BLOCK + 100, 3 * BLOCK);
        assert_eq!(space.blocks(), (10, 7));
        // Over quota (e.g. after the capacity shrank): nothing free.
        space.set(2 * BLOCK, 5 * BLOCK);
        assert_eq!(space.blocks(), (2, 0));
    }
}
