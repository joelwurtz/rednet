//! rednet file system (`docs/design.md` §7, §8, §9 and §10).
//!
//! An encrypted tree of directories ([`dir`]) whose files are lists of
//! content-defined, per-user deduplicated chunks. The storage network is
//! reached through the [`Backend`] trait (the daemon in production, memory
//! in tests). Reads go through a local LRU [`cache::Cache`].
//!
//! The visible tree has three areas:
//! - the user's own files, at the root;
//! - [`SHARED_DIR`]: files and folders other members shared with the user;
//! - [`PUBLIC_DIR`]: the registry's public space, readable and writable by
//!   every member, where only an entry's author or an admin may change it.

pub mod cache;
pub mod dir;
pub mod memory;
pub mod share;

use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::path::Path;
use std::sync::Mutex;

use rednet_core::chunking::Chunker;
use rednet_core::object::{Digest, ObjectKey};
use rednet_core::record::Record;
use rednet_registry::identity::{DeviceKey, random_bytes};

use crate::cache::Cache;
use crate::dir::{
    BOX_ENTRY, Change, ChunkRef, DirCap, DirOp, DirState, Entry, FileVersion, Listing, OpId,
    Version,
};
use crate::share::{Grant, OutgoingShare, SharedKind};

/// Folder listing what others shared with the user.
pub const SHARED_DIR: &str = "Partagés avec moi";
/// Folder of the registry's public space.
pub const PUBLIC_DIR: &str = "Espace public";
/// Hidden folder of the user's tree holding rednet's own bookkeeping.
const META_DIR: &str = ".rednet";
const SHARES_FILE: &str = ".rednet/shares";
const SETTINGS_FILE: &str = ".rednet/settings";

/// Settings of a user, kept in their tree (shared by all their devices).
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct UserSettings {
    /// Version retention chosen by the user (days), within the registry's
    /// minimum; `None` follows the registry's default.
    pub retention_days: Option<u32>,
}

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
    /// Not allowed (public space rules, sharing someone else's files...).
    #[error("permission denied")]
    Denied,
    /// The public space is full.
    #[error("the public space is full")]
    Full,
    /// Data could not be decrypted or parsed.
    #[error("corrupted data")]
    Corrupted,
    /// The storage network failed.
    #[error("storage error: {0}")]
    Backend(String),
}

/// Whose quota an upload is charged to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Charge {
    /// The uploader's own quota.
    Own,
    /// A folder owner's quota, with their sponsorship token.
    Sponsored {
        /// Owner's user identifier.
        owner: [u8; 32],
        /// Token signed by one of the owner's devices.
        token: Vec<u8>,
    },
}

/// What the file system needs from the storage network.
pub trait Backend: Send + Sync {
    /// Encrypts and stores a chunk; resolves once it is durable.
    fn put_chunk(
        &self,
        plaintext: Vec<u8>,
        key: ObjectKey,
        charge: Charge,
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

/// File operations of a tree, whether it lives in this process ([`Fs`]) or
/// behind the daemon's control channel (`rednet-client`). The virtual-disk
/// adapters (Cloud Files, File Provider) work on any [`Tree`].
pub trait Tree: Send + Sync {
    /// Metadata of `path`.
    fn stat(&self, path: &str) -> impl Future<Output = Result<Stat, FsError>> + Send;
    /// Entries of the directory at `path`.
    fn read_dir(&self, path: &str) -> impl Future<Output = Result<Vec<Stat>, FsError>> + Send;
    /// `len` bytes at `offset`.
    fn read_at(
        &self,
        path: &str,
        offset: u64,
        len: u64,
    ) -> impl Future<Output = Result<Vec<u8>, FsError>> + Send;
    /// Writes a new version.
    fn write(&self, path: &str, data: Vec<u8>) -> impl Future<Output = Result<(), FsError>> + Send;
    /// Creates a directory.
    fn mkdir(&self, path: &str) -> impl Future<Output = Result<(), FsError>> + Send;
    /// Removes a file or empty directory.
    fn remove(&self, path: &str) -> impl Future<Output = Result<(), FsError>> + Send;
    /// Moves or renames.
    fn rename(&self, from: &str, to: &str) -> impl Future<Output = Result<(), FsError>> + Send;
    /// Paths kept available offline on this device, when known.
    fn offline_paths(&self) -> impl Future<Output = Result<Vec<String>, FsError>> + Send {
        async { Ok(Vec::new()) }
    }
    /// Keeps `path` (file or directory) available offline, or not.
    fn keep_offline(
        &self,
        path: &str,
        offline: bool,
    ) -> impl Future<Output = Result<(), FsError>> + Send {
        let _ = (path, offline);
        async { Ok(()) }
    }
}

impl<B: Backend> Tree for Fs<B> {
    async fn stat(&self, path: &str) -> Result<Stat, FsError> {
        Fs::stat(self, path).await
    }

    async fn read_dir(&self, path: &str) -> Result<Vec<Stat>, FsError> {
        Fs::read_dir(self, path).await
    }

    async fn read_at(&self, path: &str, offset: u64, len: u64) -> Result<Vec<u8>, FsError> {
        Fs::read_at(self, path, offset, len).await
    }

    async fn write(&self, path: &str, data: Vec<u8>) -> Result<(), FsError> {
        Fs::write(self, path, &data).await
    }

    async fn mkdir(&self, path: &str) -> Result<(), FsError> {
        Fs::mkdir(self, path).await
    }

    async fn remove(&self, path: &str) -> Result<(), FsError> {
        Fs::remove(self, path).await
    }

    async fn rename(&self, from: &str, to: &str) -> Result<(), FsError> {
        Fs::rename(self, from, to).await
    }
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

/// One line of a folder's audit log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditLine {
    /// When.
    pub time: u64,
    /// Who (user identifier).
    pub author: [u8; 32],
    /// Who, by name when known.
    pub author_name: String,
    /// What happened.
    pub what: String,
}

/// Keys of the local user and device.
#[derive(Debug, Clone)]
pub struct Owner {
    /// This device's secret key (signs directory operations).
    pub device_key: [u8; 32],
    /// The user.
    pub user: [u8; 32],
    /// Key deriving per-chunk keys (deduplication).
    pub dedup: [u8; 32],
    /// Secret keying chunk boundaries.
    pub chunking: [u8; 32],
}

impl Owner {
    fn device(&self) -> [u8; 32] {
        DeviceKey::from_bytes(self.device_key).id().0
    }
}

/// Registry members, to check who wrote what.
#[derive(Debug, Clone, Default)]
pub struct Members {
    /// Device → user.
    pub devices: BTreeMap<[u8; 32], [u8; 32]>,
    /// Admins.
    pub admins: BTreeSet<[u8; 32]>,
    /// User → display name.
    pub names: BTreeMap<[u8; 32], String>,
}

struct CachedDir {
    state: DirState,
    clock: BTreeMap<[u8; 32], u64>,
    fetched: u64,
}

/// Which area of the tree a directory belongs to.
#[derive(Debug, Clone)]
enum Area {
    Own,
    Shared { charge: Charge },
    Public,
}

/// A directory with its area.
#[derive(Debug, Clone)]
struct Ctx {
    cap: DirCap,
    area: Area,
}

impl Ctx {
    fn child(&self, cap: DirCap) -> Self {
        Self {
            cap,
            area: self.area.clone(),
        }
    }

    fn charge(&self) -> Charge {
        match &self.area {
            Area::Shared { charge } => charge.clone(),
            Area::Own | Area::Public => Charge::Own,
        }
    }
}

/// Result of resolving a path: its parent directory (absent for virtual
/// entries such as the members of [`SHARED_DIR`]), its name, and the entry.
struct Resolved {
    parent: Option<Ctx>,
    name: String,
    listing: Option<Listing>,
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
    members: Mutex<Option<Members>>,
    grants: Mutex<BTreeMap<String, Grant>>,
    public: Mutex<Option<(DirCap, u64)>>,
    /// Updates of one directory are serialized within this process, so that
    /// successive saves from this device never look concurrent (which would
    /// create conflict copies).
    locks: Mutex<BTreeMap<Digest, std::sync::Arc<tokio::sync::Mutex<()>>>>,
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

fn stat_of(listing: &Listing, size: u64, mtime: u64) -> Stat {
    let kind = if matches!(listing.entry, Entry::Dir(_)) {
        Kind::Dir
    } else {
        Kind::File
    };
    Stat {
        name: listing.name.clone(),
        kind,
        size,
        mtime,
    }
}

fn virtual_dir(name: &str) -> Stat {
    Stat {
        name: name.to_owned(),
        kind: Kind::Dir,
        size: 0,
        mtime: 0,
    }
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
            members: Mutex::new(None),
            grants: Mutex::new(BTreeMap::new()),
            public: Mutex::new(None),
            locks: Mutex::new(BTreeMap::new()),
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

    /// Registry members: operations not signed by a member device of their
    /// claimed author are ignored from now on.
    pub fn set_members(&self, members: Members) {
        if let Ok(mut m) = self.members.lock() {
            *m = Some(members);
        }
    }

    /// Shares received from other members (expired and revoked ones are
    /// hidden).
    pub fn set_grants(&self, grants: Vec<Grant>) {
        let now = now_ms();
        let mut shown: BTreeMap<String, Grant> = BTreeMap::new();
        for grant in grants.into_iter().filter(|g| g.is_active(now)) {
            let mut name = format!("{} - {}", grant.from_name, grant.name);
            let mut n = 2;
            while shown.get(&name).is_some_and(|g| g.id != grant.id) {
                name = format!("{} - {} ({n})", grant.from_name, grant.name);
                n += 1;
            }
            shown.insert(name, grant);
        }
        if let Ok(mut g) = self.grants.lock() {
            *g = shown;
        }
    }

    /// The registry's public space and its size limit.
    pub fn set_public(&self, public: Option<(DirCap, u64)>) {
        if let Ok(mut p) = self.public.lock() {
            *p = public;
        }
    }

    // ----- directories -----------------------------------------------------

    /// Keeps only valid operations: signed by a device of their author and,
    /// in the public space, changing only the author's own entries (admins
    /// may change anything).
    fn sanitize(&self, area: &Area, state: DirState) -> DirState {
        let Some(members) = self.members.lock().ok().and_then(|m| m.clone()) else {
            return state;
        };
        let signed = state.filtered(|_, op| {
            op.is_signed() && members.devices.get(&op.device) == Some(&op.author)
        });
        if !matches!(area, Area::Public) {
            return signed;
        }
        let authors: BTreeMap<OpId, [u8; 32]> = signed
            .ops()
            .iter()
            .map(|(id, op)| (*id, op.author))
            .collect();
        signed.filtered(|_, op| {
            let targets = match &op.change {
                Change::Put { replaces, .. } => replaces,
                Change::Remove { removes, .. } => removes,
                Change::Note { .. } => return true,
            };
            members.admins.contains(&op.author)
                || targets
                    .iter()
                    .all(|t| authors.get(t).is_none_or(|a| *a == op.author))
        })
    }

    async fn load(
        &self,
        ctx: &Ctx,
        fresh: bool,
    ) -> Result<(DirState, BTreeMap<[u8; 32], u64>), FsError> {
        let id = ctx.cap.id();
        let cached = if fresh {
            None
        } else {
            self.dirs.lock().ok().and_then(|dirs| {
                dirs.get(&id)
                    .filter(|c| now_ms().saturating_sub(c.fetched) < self.dir_ttl_ms)
                    .map(|c| (c.state.clone(), c.clock.clone()))
            })
        };
        let (state, clock) = match cached {
            Some(found) => found,
            None => {
                let records = self.backend.get_records(id).await?;
                let (state, clock) = dir::open(&ctx.cap, &records)?;
                self.remember(id, &state, &clock);
                (state, clock)
            }
        };
        Ok((self.sanitize(&ctx.area, state), clock))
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
    /// `changes` receives the time to give new operations.
    async fn update(
        &self,
        ctx: &Ctx,
        changes: impl FnOnce(&mut DirState, u64) -> Result<(), FsError>,
    ) -> Result<(), FsError> {
        if !ctx.cap.can_write() {
            return Err(FsError::ReadOnly);
        }
        let lock = self
            .locks
            .lock()
            .map(|mut l| l.entry(ctx.cap.id()).or_default().clone())
            .map_err(|_| FsError::Backend("lock poisoned".into()))?;
        let _guard = lock.lock().await;
        // The raw state is extended: others' invalid operations are kept
        // (they are filtered on read; dropping them would not undo them).
        let records = self.backend.get_records(ctx.cap.id()).await?;
        let (mut state, mut clock) = dir::open(&ctx.cap, &records)?;
        let time = stamp(&state);
        changes(&mut state, time)?;
        *clock.entry(self.owner.device()).or_default() += 1;
        let record = dir::seal(&ctx.cap, &state, clock.clone())?;
        self.backend.put_record(record).await?;
        self.remember(ctx.cap.id(), &state, &clock);
        Ok(())
    }

    fn op(&self, time: u64, change: Change) -> DirOp {
        DirOp::signed(&self.owner.device_key, self.owner.user, time, change)
    }

    fn grant(&self, name: &str) -> Option<Grant> {
        self.grants.lock().ok()?.get(name).cloned()
    }

    fn grant_ctx(grant: &Grant) -> Ctx {
        let charge = match &grant.sponsor {
            Some(token) => Charge::Sponsored {
                owner: grant.from,
                token: token.clone(),
            },
            None => Charge::Own,
        };
        Ctx {
            cap: grant.cap.clone(),
            area: Area::Shared { charge },
        }
    }

    fn public_ctx(&self) -> Option<Ctx> {
        let (cap, _) = self.public.lock().ok()?.clone()?;
        Some(Ctx {
            cap,
            area: Area::Public,
        })
    }

    /// Directory at `parts`.
    async fn dir_ctx(&self, parts: &[&str]) -> Result<Ctx, FsError> {
        let (mut ctx, rest) = match parts {
            [first, name, rest @ ..] if *first == SHARED_DIR => {
                let grant = self.grant(name).ok_or(FsError::NotFound)?;
                if grant.kind == SharedKind::File {
                    return Err(FsError::NotADirectory);
                }
                (Self::grant_ctx(&grant), rest)
            }
            [first] if *first == SHARED_DIR => return Err(FsError::ReadOnly),
            [first, rest @ ..] if *first == PUBLIC_DIR => {
                (self.public_ctx().ok_or(FsError::NotFound)?, rest)
            }
            _ => (
                Ctx {
                    cap: self.root.clone(),
                    area: Area::Own,
                },
                parts,
            ),
        };
        for part in rest {
            let (state, _) = self.load(&ctx, false).await?;
            match state.get(part).map(|l| l.entry) {
                Some(Entry::Dir(child)) => ctx = ctx.child(child),
                Some(Entry::File(_) | Entry::FileBox(_)) => return Err(FsError::NotADirectory),
                None => return Err(FsError::NotFound),
            }
        }
        Ok(ctx)
    }

    async fn resolve(&self, path: &str) -> Result<Resolved, FsError> {
        let parts = split(path)?;
        let (name, parents) = parts.split_last().ok_or(FsError::InvalidName)?;
        if let [first] = parents
            && *first == SHARED_DIR
        {
            let listing = self.grant(name).map(|g| Listing {
                name: (*name).to_owned(),
                op: OpId(g.id),
                entry: match g.kind {
                    SharedKind::Folder => Entry::Dir(g.cap.clone()),
                    SharedKind::File => Entry::FileBox(g.cap.clone()),
                },
                time: 0,
            });
            return Ok(Resolved {
                parent: None,
                name: (*name).to_owned(),
                listing,
            });
        }
        let parent = self.dir_ctx(parents).await?;
        let (state, _) = self.load(&parent, false).await?;
        Ok(Resolved {
            listing: state.get(name),
            parent: Some(parent),
            name: (*name).to_owned(),
        })
    }

    /// Directory of a file box: under its parent, or a shared file.
    fn box_ctx(&self, resolved: &Resolved, cap: DirCap) -> Ctx {
        match (&resolved.parent, self.grant(&resolved.name)) {
            (Some(parent), _) => parent.child(cap),
            (None, Some(grant)) => Self::grant_ctx(&grant),
            (None, None) => Ctx {
                cap,
                area: Area::Own,
            },
        }
    }

    /// Current version of the file at `path`, and where it is stored (the
    /// directory and entry name to update for a new version).
    async fn file(&self, path: &str) -> Result<(FileVersion, Ctx, String), FsError> {
        let resolved = self.resolve(path).await?;
        match resolved.listing.clone().map(|l| l.entry) {
            Some(Entry::File(file)) => Ok((
                file,
                resolved.parent.ok_or(FsError::NotFound)?,
                resolved.name,
            )),
            Some(Entry::FileBox(cap)) => {
                let ctx = self.box_ctx(&resolved, cap);
                let (state, _) = self.load(&ctx, false).await?;
                match state.get(BOX_ENTRY).map(|l| l.entry) {
                    Some(Entry::File(file)) => Ok((file, ctx, BOX_ENTRY.to_owned())),
                    _ => Err(FsError::NotFound),
                }
            }
            Some(Entry::Dir(_)) => Err(FsError::IsADirectory),
            None => Err(FsError::NotFound),
        }
    }

    /// Where a new version of `path` must be written.
    async fn target(&self, path: &str) -> Result<(Ctx, String), FsError> {
        let resolved = self.resolve(path).await?;
        match resolved.listing.clone().map(|l| l.entry) {
            Some(Entry::Dir(_)) => Err(FsError::IsADirectory),
            Some(Entry::FileBox(cap)) => Ok((self.box_ctx(&resolved, cap), BOX_ENTRY.to_owned())),
            _ => Ok((resolved.parent.ok_or(FsError::ReadOnly)?, resolved.name)),
        }
    }

    /// Metadata of `path` (the root is a directory).
    ///
    /// # Errors
    ///
    /// Fails if the path does not exist.
    pub async fn stat(&self, path: &str) -> Result<Stat, FsError> {
        let parts = split(path)?;
        match parts.as_slice() {
            [] => return Ok(virtual_dir("")),
            [only] if *only == SHARED_DIR => return Ok(virtual_dir(SHARED_DIR)),
            [only] if *only == PUBLIC_DIR && self.public_ctx().is_some() => {
                return Ok(virtual_dir(PUBLIC_DIR));
            }
            _ => {}
        }
        let resolved = self.resolve(path).await?;
        let listing = resolved.listing.clone().ok_or(FsError::NotFound)?;
        match &listing.entry {
            Entry::Dir(_) => Ok(stat_of(&listing, 0, listing.time)),
            Entry::File(file) => Ok(stat_of(&listing, file.size, file.mtime)),
            Entry::FileBox(_) => {
                let (file, _, _) = self.file(path).await?;
                Ok(stat_of(&listing, file.size, file.mtime))
            }
        }
    }

    /// Entries of the directory at `path`.
    ///
    /// # Errors
    ///
    /// Fails if the path is not a directory.
    pub async fn read_dir(&self, path: &str) -> Result<Vec<Stat>, FsError> {
        let parts = split(path)?;
        if parts.as_slice() == [SHARED_DIR] {
            let grants: Vec<(String, SharedKind)> = self
                .grants
                .lock()
                .map(|g| g.iter().map(|(n, g)| (n.clone(), g.kind)).collect())
                .unwrap_or_default();
            let mut out = Vec::new();
            for (name, kind) in grants {
                match kind {
                    SharedKind::Folder => out.push(virtual_dir(&name)),
                    SharedKind::File => {
                        if let Ok(stat) = self.stat(&format!("/{SHARED_DIR}/{name}")).await {
                            out.push(stat);
                        }
                    }
                }
            }
            return Ok(out);
        }
        let ctx = self.dir_ctx(&parts).await?;
        let (state, _) = self.load(&ctx, false).await?;
        let mut out = Vec::new();
        for listing in state.list() {
            if parts.is_empty() && listing.name == META_DIR {
                continue;
            }
            match &listing.entry {
                Entry::Dir(_) => out.push(stat_of(&listing, 0, listing.time)),
                Entry::File(file) => out.push(stat_of(&listing, file.size, file.mtime)),
                Entry::FileBox(cap) => {
                    let (boxed, _) = self.load(&ctx.child(cap.clone()), false).await?;
                    if let Some(Entry::File(file)) = boxed.get(BOX_ENTRY).map(|l| l.entry) {
                        out.push(stat_of(&listing, file.size, file.mtime));
                    }
                }
            }
        }
        if parts.is_empty() {
            if self.grants.lock().is_ok_and(|g| !g.is_empty()) {
                out.push(virtual_dir(SHARED_DIR));
            }
            if self.public_ctx().is_some() {
                out.push(virtual_dir(PUBLIC_DIR));
            }
        }
        Ok(out)
    }

    // ----- reading ---------------------------------------------------------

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
        let (file, _, _) = self.file(path).await?;
        self.read_version(&file, 0, file.size).await
    }

    /// Reads `len` bytes at `offset` (fetching only the chunks needed).
    ///
    /// # Errors
    ///
    /// Fails if the file does not exist or cannot be read.
    pub async fn read_at(&self, path: &str, offset: u64, len: u64) -> Result<Vec<u8>, FsError> {
        let (file, _, _) = self.file(path).await?;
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

    // ----- writing ---------------------------------------------------------

    /// Writes a new version of the file at `path` (creating it if needed).
    ///
    /// Resolves once every chunk is durable and the directory updated.
    ///
    /// # Errors
    ///
    /// Fails if the parent is missing, read-only, or storage fails.
    pub async fn write(&self, path: &str, data: &[u8]) -> Result<(), FsError> {
        let (ctx, name) = self.target(path).await?;
        if !ctx.cap.can_write() {
            return Err(FsError::ReadOnly);
        }
        if matches!(ctx.area, Area::Public) {
            let (state, _) = self.load(&ctx, false).await?;
            if let Some(existing) = state.get(&name)
                && !self.may_change(&ctx, &existing, &state)
            {
                return Err(FsError::Denied);
            }
            self.check_public_space(data.len() as u64).await?;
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
                .put_chunk(piece.to_vec(), ObjectKey::from_bytes(key), ctx.charge())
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
        self.put_entry(&ctx, &name, Entry::File(file)).await
    }

    async fn check_public_space(&self, extra: u64) -> Result<(), FsError> {
        let Some((cap, max)) = self.public.lock().ok().and_then(|p| p.clone()) else {
            return Err(FsError::NotFound);
        };
        let used = self
            .tree_size(&Ctx {
                cap,
                area: Area::Public,
            })
            .await?;
        if used.saturating_add(extra) > max {
            Err(FsError::Full)
        } else {
            Ok(())
        }
    }

    async fn tree_size(&self, ctx: &Ctx) -> Result<u64, FsError> {
        let (state, _) = self.load(ctx, false).await?;
        let mut total = 0;
        for listing in state.list() {
            total += match listing.entry {
                Entry::File(file) => file.size,
                Entry::Dir(cap) | Entry::FileBox(cap) => {
                    Box::pin(self.tree_size(&ctx.child(cap))).await?
                }
            };
        }
        Ok(total)
    }

    async fn put_entry(&self, ctx: &Ctx, name: &str, entry: Entry) -> Result<(), FsError> {
        let name = name.to_owned();
        self.update(ctx, |state, time| {
            let replaces: Vec<OpId> = state.live(&name).into_iter().map(|(id, _)| id).collect();
            state.apply(self.op(
                time,
                Change::Put {
                    name,
                    entry,
                    replaces,
                },
            ));
            Ok(())
        })
        .await
    }

    /// In the public space, only an entry's author or an admin changes it.
    fn may_change(&self, ctx: &Ctx, listing: &Listing, state: &DirState) -> bool {
        if !matches!(ctx.area, Area::Public) {
            return true;
        }
        let members = self
            .members
            .lock()
            .ok()
            .and_then(|m| m.clone())
            .unwrap_or_default();
        members.admins.contains(&self.owner.user)
            || state
                .author_of(&listing.op)
                .is_none_or(|a| a == self.owner.user)
    }

    /// Creates a directory.
    ///
    /// # Errors
    ///
    /// Fails if the name exists or the parent is read-only.
    pub async fn mkdir(&self, path: &str) -> Result<(), FsError> {
        let resolved = self.resolve(path).await?;
        if resolved.listing.is_some() {
            return Err(FsError::Exists);
        }
        let parent = resolved.parent.ok_or(FsError::ReadOnly)?;
        self.put_entry(&parent, &resolved.name, Entry::Dir(DirCap::generate()))
            .await
    }

    /// Removes a file or an empty directory. Its versions stay restorable
    /// until the retention expires.
    ///
    /// # Errors
    ///
    /// Fails if the path is missing, a non-empty directory, read-only, or
    /// (in the public space) someone else's entry.
    pub async fn remove(&self, path: &str) -> Result<(), FsError> {
        let resolved = self.resolve(path).await?;
        let listing = resolved.listing.ok_or(FsError::NotFound)?;
        let parent = resolved.parent.ok_or(FsError::ReadOnly)?;
        if let Entry::Dir(cap) = &listing.entry
            && !self
                .load(&parent.child(cap.clone()), true)
                .await?
                .0
                .list()
                .is_empty()
        {
            return Err(FsError::NotEmpty);
        }
        let (state, _) = self.load(&parent, false).await?;
        if !self.may_change(&parent, &listing, &state) {
            return Err(FsError::Denied);
        }
        let name = resolved.name;
        self.update(&parent, |state, time| {
            state.apply(self.op(
                time,
                Change::Remove {
                    name,
                    removes: vec![listing.op],
                },
            ));
            Ok(())
        })
        .await
    }

    /// Moves `from` to `to` (replacing a file at `to`).
    ///
    /// # Errors
    ///
    /// Fails if `from` is missing or a directory involved is read-only.
    pub async fn rename(&self, from: &str, to: &str) -> Result<(), FsError> {
        let source = self.resolve(from).await?;
        let listing = source.listing.ok_or(FsError::NotFound)?;
        let from_parent = source.parent.ok_or(FsError::ReadOnly)?;
        let target = self.resolve(to).await?;
        if matches!(
            target.listing.as_ref().map(|t| &t.entry),
            Some(Entry::Dir(_))
        ) {
            return Err(FsError::Exists);
        }
        let to_parent = target.parent.ok_or(FsError::ReadOnly)?;
        let (state, _) = self.load(&from_parent, false).await?;
        if !self.may_change(&from_parent, &listing, &state) {
            return Err(FsError::Denied);
        }
        let (from_name, to_name) = (source.name, target.name);
        let entry = listing.entry.clone();
        let op = listing.op;
        if from_parent.cap.id() == to_parent.cap.id() {
            return self
                .update(&from_parent, |state, time| {
                    let replaces: Vec<OpId> =
                        state.live(&to_name).into_iter().map(|(id, _)| id).collect();
                    state.apply(self.op(
                        time,
                        Change::Put {
                            name: to_name,
                            entry,
                            replaces,
                        },
                    ));
                    state.apply(self.op(
                        time + 1,
                        Change::Remove {
                            name: from_name,
                            removes: vec![op],
                        },
                    ));
                    Ok(())
                })
                .await;
        }
        self.put_entry(&to_parent, &to_name, entry).await?;
        self.update(&from_parent, |state, time| {
            state.apply(self.op(
                time,
                Change::Remove {
                    name: from_name,
                    removes: vec![op],
                },
            ));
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
        let (ctx, name) = self.target(path).await?;
        Ok(self.load(&ctx, false).await?.0.versions(&name))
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
        let file = FileVersion {
            mtime: now_ms(),
            ..old.file
        };
        let (ctx, name) = self.target(path).await?;
        self.put_entry(&ctx, &name, Entry::File(file)).await
    }

    // ----- offline ---------------------------------------------------------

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
            Kind::File => out.push(self.file(path).await?.0),
            Kind::Dir => {
                for entry in self.read_dir(path).await? {
                    let child = format!("{}/{}", path.trim_end_matches('/'), entry.name);
                    Box::pin(self.collect_files(&child, out)).await?;
                }
            }
        }
        Ok(())
    }

    // ----- sharing ----------------------------------------------------------

    async fn outgoing_list(&self) -> Result<Vec<OutgoingShare>, FsError> {
        match self.read(SHARES_FILE).await {
            Ok(bytes) => postcard::from_bytes(&bytes).map_err(|_| FsError::Corrupted),
            Err(FsError::NotFound) => Ok(Vec::new()),
            Err(e) => Err(e),
        }
    }

    async fn save_outgoing(&self, shares: &[OutgoingShare]) -> Result<(), FsError> {
        if self
            .resolve(&format!("/{META_DIR}"))
            .await?
            .listing
            .is_none()
        {
            self.mkdir(&format!("/{META_DIR}")).await?;
        }
        let bytes = postcard::to_stdvec(shares).map_err(|_| FsError::Corrupted)?;
        self.write(SHARES_FILE, &bytes).await
    }

    /// The user's settings.
    ///
    /// # Errors
    ///
    /// Fails if they cannot be read.
    pub async fn settings(&self) -> Result<UserSettings, FsError> {
        match self.read(SETTINGS_FILE).await {
            Ok(bytes) => postcard::from_bytes(&bytes).map_err(|_| FsError::Corrupted),
            Err(FsError::NotFound) => Ok(UserSettings::default()),
            Err(e) => Err(e),
        }
    }

    /// Saves the user's settings.
    ///
    /// # Errors
    ///
    /// Fails if they cannot be written.
    pub async fn set_settings(&self, settings: &UserSettings) -> Result<(), FsError> {
        if self
            .resolve(&format!("/{META_DIR}"))
            .await?
            .listing
            .is_none()
        {
            self.mkdir(&format!("/{META_DIR}")).await?;
        }
        let bytes = postcard::to_stdvec(settings).map_err(|_| FsError::Corrupted)?;
        self.write(SETTINGS_FILE, &bytes).await
    }

    /// Shares this user has granted.
    ///
    /// # Errors
    ///
    /// Fails if the list cannot be read.
    pub async fn outgoing(&self) -> Result<Vec<OutgoingShare>, FsError> {
        self.outgoing_list().await
    }

    /// Capability of the shareable object at `path` (a folder, or a file
    /// turned into a file box). Only the user's own files can be shared.
    async fn shareable(&self, path: &str) -> Result<(DirCap, SharedKind), FsError> {
        let parts = split(path)?;
        if parts
            .first()
            .is_some_and(|p| *p == SHARED_DIR || *p == PUBLIC_DIR || *p == META_DIR)
        {
            return Err(FsError::Denied); // no re-sharing (§8)
        }
        let resolved = self.resolve(path).await?;
        let parent = resolved.parent.ok_or(FsError::Denied)?;
        match resolved.listing.ok_or(FsError::NotFound)?.entry {
            Entry::Dir(cap) => Ok((cap, SharedKind::Folder)),
            Entry::FileBox(cap) => Ok((cap, SharedKind::File)),
            Entry::File(file) => {
                // Move the file into its own box so it can be shared alone.
                let boxed = DirCap::generate();
                self.put_entry(&parent.child(boxed.clone()), BOX_ENTRY, Entry::File(file))
                    .await?;
                self.put_entry(&parent, &resolved.name, Entry::FileBox(boxed.clone()))
                    .await?;
                Ok((boxed, SharedKind::File))
            }
        }
    }

    fn sponsor_for(&self, to: [u8; 32], write: bool, expires: Option<u64>) -> Option<Vec<u8>> {
        write.then(|| {
            rednet_core::sponsor::Sponsor::sign(
                &self.owner.device_key,
                self.owner.user,
                to,
                expires.unwrap_or(0),
            )
            .to_bytes()
        })
    }

    /// Shares `path` with a member. Returns the grant to seal and send.
    ///
    /// # Errors
    ///
    /// Fails if the path is not the user's own file or folder.
    pub async fn share(
        &self,
        path: &str,
        to: &OutgoingRecipient,
        write: bool,
        expires: Option<u64>,
        from_name: &str,
    ) -> Result<Grant, FsError> {
        let (cap, kind) = self.shareable(path).await?;
        let name = split(path)?.last().copied().unwrap_or_default().to_owned();
        let id: [u8; 16] = random_bytes();
        let grant = Grant {
            id,
            from: self.owner.user,
            from_name: from_name.to_owned(),
            name,
            cap: if write { cap.clone() } else { cap.read_only() },
            kind,
            expires,
            sponsor: self.sponsor_for(to.user, write, expires),
            revoked: false,
        };
        let mut shares = self.outgoing_list().await?;
        shares.push(OutgoingShare {
            id,
            path: path.to_owned(),
            to: to.user,
            to_name: to.name.clone(),
            to_exchange: to.exchange,
            write,
            expires,
        });
        self.save_outgoing(&shares).await?;
        let access = if write {
            "lecture et écriture"
        } else {
            "lecture"
        };
        let text = format!("partagé avec {} ({access})", to.name);
        self.update(
            &Ctx {
                cap,
                area: Area::Own,
            },
            |state, time| {
                state.apply(self.op(time, Change::Note { text }));
                Ok(())
            },
        )
        .await?;
        Ok(grant)
    }

    /// Copies a directory under fresh keys (sub-directories and file boxes
    /// included). Returns the new capability.
    async fn rotate(&self, ctx: &Ctx) -> Result<DirCap, FsError> {
        let records = self.backend.get_records(ctx.cap.id()).await?;
        let (mut state, _) = dir::open(&ctx.cap, &records)?;
        let fresh = DirCap::generate();
        let live: Vec<(String, Entry, OpId)> = state
            .list()
            .into_iter()
            .filter(|l| matches!(l.entry, Entry::Dir(_) | Entry::FileBox(_)))
            .map(|l| (l.name, l.entry, l.op))
            .collect();
        for (name, entry, op) in live {
            let entry = match entry {
                Entry::Dir(cap) => Entry::Dir(Box::pin(self.rotate(&ctx.child(cap))).await?),
                Entry::FileBox(cap) => {
                    Entry::FileBox(Box::pin(self.rotate(&ctx.child(cap))).await?)
                }
                Entry::File(_) => continue,
            };
            let time = stamp(&state);
            state.apply(self.op(
                time,
                Change::Put {
                    name,
                    entry,
                    replaces: vec![op],
                },
            ));
        }
        let record = dir::seal(&fresh, &state, BTreeMap::from([(self.owner.device(), 1)]))?;
        self.backend.put_record(record).await?;
        Ok(fresh)
    }

    /// Revokes a share: the shared object gets new keys, so nothing written
    /// from now on is readable by the revoked member. Returns the grants to
    /// send: a revocation notice for the revoked member, and new keys for
    /// the other members sharing the same object.
    ///
    /// # Errors
    ///
    /// Fails if the share is unknown or the object cannot be rotated.
    pub async fn revoke(
        &self,
        id: [u8; 16],
        from_name: &str,
    ) -> Result<Vec<(OutgoingShare, Grant)>, FsError> {
        let mut shares = self.outgoing_list().await?;
        let revoked = shares
            .iter()
            .find(|s| s.id == id)
            .cloned()
            .ok_or(FsError::NotFound)?;
        let resolved = self.resolve(&revoked.path).await?;
        let parent = resolved.parent.clone().ok_or(FsError::NotFound)?;
        let (old, kind) = match resolved.listing.as_ref().map(|l| &l.entry) {
            Some(Entry::Dir(cap)) => (cap.clone(), SharedKind::Folder),
            Some(Entry::FileBox(cap)) => (cap.clone(), SharedKind::File),
            _ => return Err(FsError::NotFound),
        };
        let fresh = self.rotate(&parent.child(old)).await?;
        let entry = match kind {
            SharedKind::Folder => Entry::Dir(fresh.clone()),
            SharedKind::File => Entry::FileBox(fresh.clone()),
        };
        self.put_entry(&parent, &resolved.name, entry).await?;
        let text = format!("partage révoqué pour {}", revoked.to_name);
        self.update(&parent.child(fresh.clone()), |state, time| {
            state.apply(self.op(time, Change::Note { text }));
            Ok(())
        })
        .await?;
        shares.retain(|s| s.id != id);
        self.save_outgoing(&shares).await?;
        let grant = |share: &OutgoingShare, revoked: bool| Grant {
            id: share.id,
            from: self.owner.user,
            from_name: from_name.to_owned(),
            name: resolved.name.clone(),
            cap: if share.write && !revoked {
                fresh.clone()
            } else {
                fresh.read_only()
            },
            kind,
            expires: share.expires,
            sponsor: if revoked {
                None
            } else {
                self.sponsor_for(share.to, share.write, share.expires)
            },
            revoked,
        };
        let mut out = vec![(
            revoked.clone(),
            Grant {
                cap: DirCap::generate().read_only(),
                ..grant(&revoked, true)
            },
        )];
        for share in shares.iter().filter(|s| s.path == revoked.path) {
            out.push((share.clone(), grant(share, false)));
        }
        if let Ok(mut dirs) = self.dirs.lock() {
            dirs.clear();
        }
        Ok(out)
    }

    /// Outgoing shares past their expiry (to revoke).
    ///
    /// # Errors
    ///
    /// Fails if the list cannot be read.
    pub async fn expired_shares(&self) -> Result<Vec<[u8; 16]>, FsError> {
        let now = now_ms();
        Ok(self
            .outgoing_list()
            .await?
            .into_iter()
            .filter(|s| s.expires.is_some_and(|e| e < now))
            .map(|s| s.id)
            .collect())
    }

    // ----- audit -----------------------------------------------------------

    /// Audit log of the folder (or file) at `path`: who created, changed,
    /// removed or shared what, and when (`docs/design.md` §10).
    ///
    /// # Errors
    ///
    /// Fails if the path cannot be read.
    pub async fn history(&self, path: &str) -> Result<Vec<AuditLine>, FsError> {
        let parts = split(path)?;
        let (ctx, only) = match self.stat(path).await?.kind {
            Kind::Dir if parts.as_slice() == [SHARED_DIR] => return Ok(Vec::new()),
            Kind::Dir => match self.resolve(path).await.ok().and_then(|r| r.listing) {
                Some(Listing {
                    entry: Entry::Dir(_),
                    ..
                })
                | None => (self.dir_ctx(&parts).await?, None),
                Some(_) => return Err(FsError::NotADirectory),
            },
            Kind::File => {
                let (ctx, name) = self.target(path).await?;
                (ctx, Some(name))
            }
        };
        let names = self
            .members
            .lock()
            .ok()
            .and_then(|m| m.clone())
            .unwrap_or_default()
            .names;
        let (state, _) = self.load(&ctx, true).await?;
        Ok(state
            .history()
            .into_iter()
            .filter_map(|(_, op)| {
                let what = match &op.change {
                    Change::Put {
                        name,
                        entry,
                        replaces,
                    } => {
                        if only.as_ref().is_some_and(|o| o != name) {
                            return None;
                        }
                        let shown = if name == BOX_ENTRY {
                            "le fichier"
                        } else {
                            name.as_str()
                        };
                        match (entry, replaces.is_empty()) {
                            (Entry::Dir(_), _) => format!("dossier {shown} créé"),
                            (_, true) => format!("{shown} créé"),
                            (_, false) => format!("{shown} modifié"),
                        }
                    }
                    Change::Remove { name, .. } => {
                        if only.as_ref().is_some_and(|o| o != name) {
                            return None;
                        }
                        format!("{name} supprimé")
                    }
                    Change::Note { text } => text.clone(),
                };
                Some(AuditLine {
                    time: op.time,
                    author: op.author,
                    author_name: names.get(&op.author).cloned().unwrap_or_default(),
                    what,
                })
            })
            .collect())
    }

    // ----- garbage collection ---------------------------------------------

    /// Drops versions older than `retention_ms` (keeping current ones) in
    /// the user's own tree, and releases the chunks nothing references any
    /// more. Returns the number of chunks released.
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
            let ctx = Ctx {
                cap: cap.clone(),
                area: Area::Own,
            };
            let (mut state, _) = self.load(&ctx, true).await?;
            if cap.can_write() && !state.clone().compact(keep_after).is_empty() {
                let mut gone = Vec::new();
                self.update(&ctx, |s, _| {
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
                state = self.load(&ctx, false).await?.0;
            }
            referenced.extend(state.chunks().iter().map(|c| c.object));
            for op in state.ops().values() {
                if let Change::Put {
                    entry: Entry::Dir(child) | Entry::FileBox(child),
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

/// Who a share is for.
#[derive(Debug, Clone)]
pub struct OutgoingRecipient {
    /// User identifier.
    pub user: [u8; 32],
    /// Display name.
    pub name: String,
    /// Exchange key.
    pub exchange: [u8; 32],
}
