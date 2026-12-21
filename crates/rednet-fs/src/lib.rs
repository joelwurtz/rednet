//! rednet file system (`docs/design.md` §7).
//!
//! An encrypted tree of directories ([`dir`]) whose files are lists of
//! content-defined, per-user deduplicated chunks. The storage network is
//! reached through the [`Backend`] trait (the daemon in production, memory
//! in tests). Reads go through a local LRU [`cache::Cache`].

pub mod cache;
pub mod dir;
pub mod memory;

use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::path::Path;
use std::sync::Mutex;

use rednet_core::chunking::Chunker;
use rednet_core::object::{Digest, ObjectKey};
use rednet_core::record::Record;

use crate::cache::Cache;
use crate::dir::{
    Change, ChunkRef, DirCap, DirOp, DirState, Entry, FileVersion, Listing, OpId, Version,
};

/// File system failures.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum FsError {
    /// No such file or directory.
    #[error("no such file or directory")]
    NotFound,
    /// A path component is a file.
    #[error("not a directory")]
    NotADirectory,
    /// The path is a directory.
    #[error("is a directory")]
    IsADirectory,
    /// The capability does not allow writing.
    #[error("read-only")]
    ReadOnly,
    /// The name is already taken.
    #[error("already exists")]
    Exists,
    /// The directory is not empty.
    #[error("directory not empty")]
    NotEmpty,
    /// Invalid name.
    #[error("invalid name")]
    InvalidName,
    /// Data could not be decrypted or parsed.
    #[error("corrupted data")]
    Corrupted,
    /// The storage network failed.
    #[error("storage error: {0}")]
    Backend(String),
}

/// What the file system needs from the storage network.
pub trait Backend: Send + Sync {
    /// Encrypts and stores a chunk; resolves once it is durable.
    fn put_chunk(
        &self,
        plaintext: Vec<u8>,
        key: ObjectKey,
    ) -> impl Future<Output = Result<ChunkRef, FsError>> + Send;
    /// Reads and decrypts a chunk.
    fn get_chunk(&self, chunk: &ChunkRef) -> impl Future<Output = Result<Vec<u8>, FsError>> + Send;
    /// Stores a record version.
    fn put_record(&self, record: Record) -> impl Future<Output = Result<(), FsError>> + Send;
    /// Current versions of a record.
    fn get_records(&self, id: Digest) -> impl Future<Output = Result<Vec<Record>, FsError>> + Send;
    /// The chunk is no longer referenced: it may be deleted after retention.
    fn release(&self, chunk: &ChunkRef) -> impl Future<Output = ()> + Send;
}

/// Kind of a directory entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// Regular file.
    File,
    /// Directory.
    Dir,
}

/// Metadata of an entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Stat {
    /// Displayed name.
    pub name: String,
    /// Kind.
    pub kind: Kind,
    /// Size in bytes (0 for directories).
    pub size: u64,
    /// Last modification (ms since the Unix epoch).
    pub mtime: u64,
}

impl Stat {
    fn of(listing: &Listing) -> Self {
        match &listing.entry {
            Entry::File(file) => Self {
                name: listing.name.clone(),
                kind: Kind::File,
                size: file.size,
                mtime: file.mtime,
            },
            Entry::Dir(_) => Self {
                name: listing.name.clone(),
                kind: Kind::Dir,
                size: 0,
                mtime: listing.time,
            },
        }
    }
}

/// Keys of the local user and device.
#[derive(Debug, Clone)]
pub struct Owner {
    /// This device (vector clock entry).
    pub device: [u8; 32],
    /// The user (audit).
    pub user: [u8; 32],
    /// Key deriving per-chunk keys (deduplication).
    pub dedup: [u8; 32],
    /// Secret keying chunk boundaries.
    pub chunking: [u8; 32],
}

struct CachedDir {
    state: DirState,
    clock: BTreeMap<[u8; 32], u64>,
    fetched: u64,
}

/// A mounted tree.
pub struct Fs<B> {
    backend: B,
    owner: Owner,
    chunker: Chunker,
    root: DirCap,
    cache: Mutex<Cache>,
    dirs: Mutex<BTreeMap<Digest, CachedDir>>,
    offline: Mutex<BTreeSet<String>>,
    /// Directory listings are reused for this long before refetching.
    pub dir_ttl_ms: u64,
}

impl<B> core::fmt::Debug for Fs<B> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Fs")
            .field("root", &self.root.id())
            .finish_non_exhaustive()
    }
}

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

/// Time for a new operation: now, but always after every operation already
/// in the directory (versions stay ordered even within one millisecond or
/// with a clock that went back).
fn stamp(state: &DirState) -> u64 {
    let latest = state.ops().values().map(|op| op.time).max().unwrap_or(0);
    now_ms().max(latest + 1)
}

fn split(path: &str) -> Result<Vec<&str>, FsError> {
    let parts: Vec<&str> = path.split('/').filter(|p| !p.is_empty()).collect();
    if parts
        .iter()
        .any(|p| *p == "." || *p == ".." || p.contains('\0'))
    {
        return Err(FsError::InvalidName);
    }
    Ok(parts)
}

impl<B: Backend> Fs<B> {
    /// Opens a tree rooted at `root`, caching chunks in `cache_dir`.
    ///
    /// # Errors
    ///
    /// Fails if the cache cannot be opened.
    pub fn new(
        backend: B,
        owner: Owner,
        root: DirCap,
        cache_dir: &Path,
        cache_bytes: u64,
    ) -> Result<Self, FsError> {
        let cache =
            Cache::open(cache_dir, cache_bytes).map_err(|e| FsError::Backend(e.to_string()))?;
        Ok(Self {
            chunker: Chunker::keyed(&owner.chunking),
            backend,
            owner,
            root,
            cache: Mutex::new(cache),
            dirs: Mutex::new(BTreeMap::new()),
            offline: Mutex::new(BTreeSet::new()),
            dir_ttl_ms: 1_000,
        })
    }

    /// Root capability.
    #[must_use]
    pub fn root(&self) -> &DirCap {
        &self.root
    }

    /// The storage backend.
    #[must_use]
    pub fn backend(&self) -> &B {
        &self.backend
    }

    /// Changes the local cache size.
    pub fn set_cache_size(&self, bytes: u64) {
        if let Ok(mut cache) = self.cache.lock() {
            cache.set_max_bytes(bytes);
        }
    }

    async fn load(
        &self,
        cap: &DirCap,
        fresh: bool,
    ) -> Result<(DirState, BTreeMap<[u8; 32], u64>), FsError> {
        let id = cap.id();
        if !fresh
            && let Ok(dirs) = self.dirs.lock()
            && let Some(cached) = dirs.get(&id)
            && now_ms().saturating_sub(cached.fetched) < self.dir_ttl_ms
        {
            return Ok((cached.state.clone(), cached.clock.clone()));
        }
        let records = self.backend.get_records(id).await?;
        let (state, clock) = dir::open(cap, &records)?;
        self.remember(id, &state, &clock);
        Ok((state, clock))
    }

    fn remember(&self, id: Digest, state: &DirState, clock: &BTreeMap<[u8; 32], u64>) {
        if let Ok(mut dirs) = self.dirs.lock() {
            dirs.insert(
                id,
                CachedDir {
                    state: state.clone(),
                    clock: clock.clone(),
                    fetched: now_ms(),
                },
            );
        }
    }

    /// Applies `changes` to a directory (re-reading it first) and stores it.
    async fn update(
        &self,
        cap: &DirCap,
        changes: impl FnOnce(&mut DirState) -> Result<(), FsError>,
    ) -> Result<(), FsError> {
        if !cap.can_write() {
            return Err(FsError::ReadOnly);
        }
        let (mut state, mut clock) = self.load(cap, true).await?;
        changes(&mut state)?;
        *clock.entry(self.owner.device).or_default() += 1;
        let record = dir::seal(cap, &state, clock.clone())?;
        self.backend.put_record(record).await?;
        self.remember(cap.id(), &state, &clock);
        Ok(())
    }

    /// Capability of the directory at `path`.
    async fn dir_cap(&self, parts: &[&str]) -> Result<DirCap, FsError> {
        let mut cap = self.root.clone();
        for part in parts {
            let (state, _) = self.load(&cap, false).await?;
            match state.get(part).map(|l| l.entry) {
                Some(Entry::Dir(child)) => cap = child,
                Some(Entry::File(_)) => return Err(FsError::NotADirectory),
                None => return Err(FsError::NotFound),
            }
        }
        Ok(cap)
    }

    async fn lookup(&self, path: &str) -> Result<(DirCap, String, Option<Listing>), FsError> {
        let parts = split(path)?;
        let (name, parents) = parts.split_last().ok_or(FsError::InvalidName)?;
        let parent = self.dir_cap(parents).await?;
        let (state, _) = self.load(&parent, false).await?;
        Ok((parent, (*name).to_owned(), state.get(name)))
    }

    /// Metadata of `path` (the root is a directory).
    ///
    /// # Errors
    ///
    /// Fails if the path does not exist.
    pub async fn stat(&self, path: &str) -> Result<Stat, FsError> {
        if split(path)?.is_empty() {
            return Ok(Stat {
                name: String::new(),
                kind: Kind::Dir,
                size: 0,
                mtime: 0,
            });
        }
        let (_, _, listing) = self.lookup(path).await?;
        listing.as_ref().map(Stat::of).ok_or(FsError::NotFound)
    }

    /// Entries of the directory at `path`.
    ///
    /// # Errors
    ///
    /// Fails if the path is not a directory.
    pub async fn read_dir(&self, path: &str) -> Result<Vec<Stat>, FsError> {
        let cap = self.dir_cap(&split(path)?).await?;
        let (state, _) = self.load(&cap, false).await?;
        Ok(state.list().iter().map(Stat::of).collect())
    }

    async fn file(&self, path: &str) -> Result<FileVersion, FsError> {
        match self.lookup(path).await?.2.map(|l| l.entry) {
            Some(Entry::File(file)) => Ok(file),
            Some(Entry::Dir(_)) => Err(FsError::IsADirectory),
            None => Err(FsError::NotFound),
        }
    }

    async fn chunk(&self, chunk: &ChunkRef) -> Result<Vec<u8>, FsError> {
        if let Some(bytes) = self
            .cache
            .lock()
            .ok()
            .and_then(|mut c| c.get(&chunk.object))
        {
            return Ok(bytes);
        }
        let bytes = self.backend.get_chunk(chunk).await?;
        if bytes.len() != chunk.len as usize {
            return Err(FsError::Corrupted);
        }
        if let Ok(mut cache) = self.cache.lock() {
            cache.put(chunk.object, &bytes);
        }
        Ok(bytes)
    }

    /// Whole content of the file at `path`.
    ///
    /// # Errors
    ///
    /// Fails if the file does not exist or cannot be read.
    pub async fn read(&self, path: &str) -> Result<Vec<u8>, FsError> {
        let file = self.file(path).await?;
        self.read_version(&file, 0, file.size).await
    }

    /// Reads `len` bytes at `offset` (fetching only the chunks needed).
    ///
    /// # Errors
    ///
    /// Fails if the file does not exist or cannot be read.
    pub async fn read_at(&self, path: &str, offset: u64, len: u64) -> Result<Vec<u8>, FsError> {
        let file = self.file(path).await?;
        self.read_version(&file, offset, len).await
    }

    async fn read_version(
        &self,
        file: &FileVersion,
        offset: u64,
        len: u64,
    ) -> Result<Vec<u8>, FsError> {
        let end = offset.saturating_add(len).min(file.size);
        let mut out = Vec::with_capacity(usize::try_from(end.saturating_sub(offset)).unwrap_or(0));
        let mut position = 0u64;
        for chunk in &file.chunks {
            let chunk_end = position + u64::from(chunk.len);
            if chunk_end > offset && position < end {
                let bytes = self.chunk(chunk).await?;
                let from = usize::try_from(offset.saturating_sub(position)).unwrap_or(0);
                let to = usize::try_from(end.min(chunk_end) - position).unwrap_or(0);
                out.extend_from_slice(bytes.get(from..to).ok_or(FsError::Corrupted)?);
            }
            position = chunk_end;
            if position >= end {
                break;
            }
        }
        Ok(out)
    }

    /// Writes a new version of the file at `path` (creating it if needed).
    ///
    /// Resolves once every chunk is durable and the directory updated.
    ///
    /// # Errors
    ///
    /// Fails if the parent is missing, read-only, or storage fails.
    pub async fn write(&self, path: &str, data: &[u8]) -> Result<(), FsError> {
        let (parent, name, existing) = self.lookup(path).await?;
        if matches!(existing.as_ref().map(|l| &l.entry), Some(Entry::Dir(_))) {
            return Err(FsError::IsADirectory);
        }
        if !parent.can_write() {
            return Err(FsError::ReadOnly);
        }
        let offline = self
            .offline
            .lock()
            .is_ok_and(|o| o.contains(path.trim_matches('/')));
        let mut chunks = Vec::new();
        for piece in self.chunker.chunks(data) {
            let key = *blake3::keyed_hash(&self.owner.dedup, piece).as_bytes();
            let chunk = self
                .backend
                .put_chunk(piece.to_vec(), ObjectKey::from_bytes(key))
                .await?;
            if let Ok(mut cache) = self.cache.lock() {
                cache.put(chunk.object, piece);
                if offline {
                    cache.pin([chunk.object], true);
                }
            }
            chunks.push(chunk);
        }
        let file = FileVersion {
            size: data.len() as u64,
            mtime: now_ms(),
            chunks,
        };
        self.put_entry(&parent, &name, Entry::File(file)).await
    }

    async fn put_entry(&self, parent: &DirCap, name: &str, entry: Entry) -> Result<(), FsError> {
        let (device, user) = (self.owner.device, self.owner.user);
        let name = name.to_owned();
        self.update(parent, move |state| {
            let replaces: Vec<OpId> = state.live(&name).into_iter().map(|(id, _)| id).collect();
            state.apply(DirOp {
                time: stamp(state),
                device,
                author: user,
                change: Change::Put {
                    name,
                    entry,
                    replaces,
                },
            });
            Ok(())
        })
        .await
    }

    /// Creates a directory.
    ///
    /// # Errors
    ///
    /// Fails if the name exists or the parent is read-only.
    pub async fn mkdir(&self, path: &str) -> Result<(), FsError> {
        let (parent, name, existing) = self.lookup(path).await?;
        if existing.is_some() {
            return Err(FsError::Exists);
        }
        self.put_entry(&parent, &name, Entry::Dir(DirCap::generate()))
            .await
    }

    /// Removes a file or an empty directory. Its versions stay restorable
    /// until the retention expires.
    ///
    /// # Errors
    ///
    /// Fails if the path is missing, a non-empty directory, or read-only.
    pub async fn remove(&self, path: &str) -> Result<(), FsError> {
        let (parent, name, existing) = self.lookup(path).await?;
        let listing = existing.ok_or(FsError::NotFound)?;
        if let Entry::Dir(cap) = &listing.entry
            && !self.load(cap, true).await?.0.list().is_empty()
        {
            return Err(FsError::NotEmpty);
        }
        let (device, user) = (self.owner.device, self.owner.user);
        let op = listing.op;
        self.update(&parent, move |state| {
            state.apply(DirOp {
                time: stamp(state),
                device,
                author: user,
                change: Change::Remove {
                    name,
                    removes: vec![op],
                },
            });
            Ok(())
        })
        .await
    }

    /// Moves `from` to `to` (replacing a file at `to`).
    ///
    /// # Errors
    ///
    /// Fails if `from` is missing or a directory is involved read-only.
    pub async fn rename(&self, from: &str, to: &str) -> Result<(), FsError> {
        let (from_parent, from_name, existing) = self.lookup(from).await?;
        let listing = existing.ok_or(FsError::NotFound)?;
        let (to_parent, to_name, target) = self.lookup(to).await?;
        if matches!(target.map(|t| t.entry), Some(Entry::Dir(_))) {
            return Err(FsError::Exists);
        }
        let (device, user) = (self.owner.device, self.owner.user);
        let entry = listing.entry.clone();
        let op = listing.op;
        if from_parent.id() == to_parent.id() {
            return self
                .update(&from_parent, move |state| {
                    let replaces: Vec<OpId> =
                        state.live(&to_name).into_iter().map(|(id, _)| id).collect();
                    let time = stamp(state);
                    state.apply(DirOp {
                        time,
                        device,
                        author: user,
                        change: Change::Put {
                            name: to_name,
                            entry,
                            replaces,
                        },
                    });
                    state.apply(DirOp {
                        time,
                        device,
                        author: user,
                        change: Change::Remove {
                            name: from_name,
                            removes: vec![op],
                        },
                    });
                    Ok(())
                })
                .await;
        }
        self.put_entry(&to_parent, &to_name, entry).await?;
        self.update(&from_parent, move |state| {
            state.apply(DirOp {
                time: stamp(state),
                device,
                author: user,
                change: Change::Remove {
                    name: from_name,
                    removes: vec![op],
                },
            });
            Ok(())
        })
        .await
    }

    /// Version history of the file at `path`.
    ///
    /// # Errors
    ///
    /// Fails if the parent directory does not exist.
    pub async fn versions(&self, path: &str) -> Result<Vec<Version>, FsError> {
        let parts = split(path)?;
        let (name, parents) = parts.split_last().ok_or(FsError::InvalidName)?;
        let parent = self.dir_cap(parents).await?;
        Ok(self.load(&parent, false).await?.0.versions(name))
    }

    /// Makes an older version the current one (a new version is written).
    ///
    /// # Errors
    ///
    /// Fails if the version is unknown.
    pub async fn restore(&self, path: &str, version: OpId) -> Result<(), FsError> {
        let old = self
            .versions(path)
            .await?
            .into_iter()
            .find(|v| v.op == version)
            .ok_or(FsError::NotFound)?;
        let (parent, name, _) = self.lookup(path).await?;
        let file = FileVersion {
            mtime: now_ms(),
            ..old.file
        };
        self.put_entry(&parent, &name, Entry::File(file)).await
    }

    /// Keeps `path` (file or directory) always available offline.
    ///
    /// # Errors
    ///
    /// Fails if the path cannot be read.
    pub async fn set_offline(&self, path: &str, offline: bool) -> Result<(), FsError> {
        let key = path.trim_matches('/').to_owned();
        if let Ok(mut set) = self.offline.lock() {
            if offline {
                set.insert(key);
            } else {
                set.remove(&key);
            }
        }
        let mut files = Vec::new();
        self.collect_files(path, &mut files).await?;
        for file in &files {
            if offline {
                for chunk in &file.chunks {
                    self.chunk(chunk).await?;
                }
            }
            if let Ok(mut cache) = self.cache.lock() {
                cache.pin(file.chunks.iter().map(|c| c.object), offline);
            }
        }
        Ok(())
    }

    async fn collect_files(&self, path: &str, out: &mut Vec<FileVersion>) -> Result<(), FsError> {
        match self.stat(path).await?.kind {
            Kind::File => out.push(self.file(path).await?),
            Kind::Dir => {
                for entry in self.read_dir(path).await? {
                    let child = format!("{}/{}", path.trim_end_matches('/'), entry.name);
                    Box::pin(self.collect_files(&child, out)).await?;
                }
            }
        }
        Ok(())
    }

    /// Drops versions older than `retention_ms` (keeping current ones) in
    /// every writable directory, and releases the chunks nothing references
    /// any more. Returns the number of chunks released.
    ///
    /// # Errors
    ///
    /// Fails if a directory cannot be read or written.
    pub async fn collect_garbage(&self, retention_ms: u64) -> Result<usize, FsError> {
        let keep_after = now_ms().saturating_sub(retention_ms);
        let mut dropped: Vec<ChunkRef> = Vec::new();
        let mut referenced: BTreeSet<[u8; 32]> = BTreeSet::new();
        let mut pending = vec![self.root.clone()];
        let mut seen = BTreeSet::new();
        while let Some(cap) = pending.pop() {
            if !seen.insert(cap.id()) {
                continue;
            }
            let (mut state, _) = self.load(&cap, true).await?;
            if cap.can_write() {
                let removed = state.clone().compact(keep_after);
                if !removed.is_empty() {
                    let mut gone = Vec::new();
                    self.update(&cap, |s| {
                        gone = s.compact(keep_after);
                        Ok(())
                    })
                    .await?;
                    for op in gone {
                        if let Change::Put {
                            entry: Entry::File(file),
                            ..
                        } = op.change
                        {
                            dropped.extend(file.chunks);
                        }
                    }
                    state = self.load(&cap, false).await?.0;
                }
            }
            referenced.extend(state.chunks().iter().map(|c| c.object));
            for op in state.ops().values() {
                if let Change::Put {
                    entry: Entry::Dir(child),
                    ..
                } = &op.change
                {
                    pending.push(child.clone());
                }
            }
        }
        let mut released = BTreeSet::new();
        for chunk in dropped {
            if !referenced.contains(&chunk.object) && released.insert(chunk.object) {
                self.backend.release(&chunk).await;
            }
        }
        Ok(released.len())
    }
}
