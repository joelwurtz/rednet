//! Directories as conflict-free replicated sets of operations
//! (`docs/design.md` §7.1 and §7.3).
//!
//! A directory's state is the set of every change ever made to it (until
//! compaction). Merging two replicas is the union of their sets, so devices
//! editing the same directory offline always converge. The visible listing
//! is derived from the set:
//! - a `Put` is *live* until another operation replaces or removes it;
//! - several live `Put`s for one name are a **conflict**: the most recent
//!   keeps the name, the others appear as conflict copies;
//! - replaced `Put`s are the file's **version history**.

use std::collections::{BTreeMap, BTreeSet};

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use rednet_core::object::Digest;
use rednet_core::record::{Record, WriteKey, record_id};
use rednet_registry::identity::random_bytes;
use serde::{Deserialize, Serialize};

use crate::FsError;

/// Identifier of a directory operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct OpId(pub [u8; 16]);

/// One encrypted chunk of a file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChunkRef {
    /// Object identifier.
    pub object: [u8; 32],
    /// Object key (per-user convergent: enables deduplication).
    pub key: [u8; 32],
    /// Plaintext length.
    pub len: u32,
    /// Where the object was placed (encoded), to read it from any device.
    pub located: Vec<u8>,
}

/// One version of a file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileVersion {
    /// Size in bytes.
    pub size: u64,
    /// Modification time (ms since the Unix epoch).
    pub mtime: u64,
    /// Content, in order.
    pub chunks: Vec<ChunkRef>,
}

/// Capability on a directory: its identity and keys.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DirCap {
    /// Public write key (the record identifier derives from it).
    pub writer: [u8; 32],
    /// Key decrypting the directory and naming its records.
    pub read: [u8; 32],
    /// Secret write key, absent from read-only capabilities.
    pub write: Option<[u8; 32]>,
}

impl DirCap {
    /// A new directory with fresh keys.
    #[must_use]
    pub fn generate() -> Self {
        let write = WriteKey::from_bytes(random_bytes());
        Self {
            writer: write.public(),
            read: random_bytes(),
            write: Some(write.to_bytes()),
        }
    }

    /// Deterministic capability derived from a secret (a user's root).
    #[must_use]
    pub fn derive(secret: &[u8; 32]) -> Self {
        let write = WriteKey::from_bytes(blake3::derive_key("rednet 2026-12 dir write v1", secret));
        Self {
            writer: write.public(),
            read: blake3::derive_key("rednet 2026-12 dir read v1", secret),
            write: Some(write.to_bytes()),
        }
    }

    /// Identifier of the directory's records.
    #[must_use]
    pub fn id(&self) -> Digest {
        record_id(&self.writer)
    }

    /// Same directory, without the right to write.
    #[must_use]
    pub fn read_only(&self) -> Self {
        Self {
            write: None,
            ..self.clone()
        }
    }

    /// Whether this capability allows writing.
    #[must_use]
    pub fn can_write(&self) -> bool {
        self.write.is_some()
    }
}

/// What a directory entry points to.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Entry {
    /// A file version.
    File(FileVersion),
    /// A subdirectory.
    Dir(DirCap),
    /// A file whose versions live in their own directory (entry `data`), so
    /// that it can be shared and revoked independently of its parent.
    FileBox(DirCap),
}

/// Name of the single entry of a file box.
pub const BOX_ENTRY: &str = "data";

/// A change to a directory.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Change {
    /// Creates or updates `name`, superseding the listed operations.
    Put {
        /// Entry name.
        name: String,
        /// New content.
        entry: Entry,
        /// Operations this one replaces (previous versions).
        replaces: Vec<OpId>,
    },
    /// Removes `name` (the listed live operations).
    Remove {
        /// Entry name.
        name: String,
        /// Operations removed.
        removes: Vec<OpId>,
    },
    /// An event for the folder's audit log (share granted, revoked...).
    Note {
        /// What happened.
        text: String,
    },
}

/// A change with its author and time.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DirOp {
    /// Time (ms since the Unix epoch).
    pub time: u64,
    /// Authoring device.
    pub device: [u8; 32],
    /// Who wrote it, for the audit log (`docs/design.md` §10).
    pub author: [u8; 32],
    /// The change.
    pub change: Change,
    /// Signature by `device` (authorship cannot be forged).
    pub signature: Vec<u8>,
}

const OP_CONTEXT: &str = "rednet 2026-12 directory op v1";

impl DirOp {
    /// Creates an operation signed by a device key.
    #[must_use]
    pub fn signed(device_key: &[u8; 32], author: [u8; 32], time: u64, change: Change) -> Self {
        let key = rednet_registry::identity::DeviceKey::from_bytes(*device_key);
        let mut op = Self {
            time,
            device: key.id().0,
            author,
            change,
            signature: Vec::new(),
        };
        op.signature = key.sign(OP_CONTEXT, &op.payload()).0;
        op
    }

    fn payload(&self) -> Vec<u8> {
        postcard::to_stdvec(&(self.time, &self.device, &self.author, &self.change))
            .unwrap_or_default()
    }

    /// Whether the signature is by `device`.
    #[must_use]
    pub fn is_signed(&self) -> bool {
        rednet_registry::identity::verify_device(
            rednet_registry::identity::DeviceId(self.device),
            OP_CONTEXT,
            &self.payload(),
            &rednet_registry::identity::Sig(self.signature.clone()),
        )
    }
}

/// A visible directory entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Listing {
    /// Displayed name (conflict copies get a suffix).
    pub name: String,
    /// Operation holding this entry.
    pub op: OpId,
    /// Content.
    pub entry: Entry,
    /// Last change time.
    pub time: u64,
}

/// One version of a file in its history.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Version {
    /// Operation holding the version.
    pub op: OpId,
    /// When it was written.
    pub time: u64,
    /// Device that wrote it.
    pub device: [u8; 32],
    /// The content.
    pub file: FileVersion,
    /// Whether it is the current version.
    pub current: bool,
}

/// State of a directory: every known operation.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DirState {
    ops: BTreeMap<OpId, DirOp>,
}

impl DirState {
    /// Merges another replica into this one.
    pub fn merge(&mut self, other: Self) {
        self.ops.extend(other.ops);
    }

    /// Adds an operation; returns its identifier.
    pub fn apply(&mut self, op: DirOp) -> OpId {
        let id = OpId(random_bytes());
        self.ops.insert(id, op);
        id
    }

    /// Every operation.
    #[must_use]
    pub fn ops(&self) -> &BTreeMap<OpId, DirOp> {
        &self.ops
    }

    fn superseded(&self) -> BTreeSet<OpId> {
        self.ops
            .values()
            .flat_map(|op| match &op.change {
                Change::Put { replaces, .. } => replaces.clone(),
                Change::Remove { removes, .. } => removes.clone(),
                Change::Note { .. } => Vec::new(),
            })
            .collect()
    }

    /// Only the operations `keep` accepts (invalid signatures, rules of the
    /// public space).
    #[must_use]
    pub fn filtered(&self, keep: impl Fn(&OpId, &DirOp) -> bool) -> Self {
        Self {
            ops: self
                .ops
                .iter()
                .filter(|(id, op)| keep(id, op))
                .map(|(id, op)| (*id, op.clone()))
                .collect(),
        }
    }

    /// Author of an operation.
    #[must_use]
    pub fn author_of(&self, op: &OpId) -> Option<[u8; 32]> {
        self.ops.get(op).map(|o| o.author)
    }

    /// Every operation, oldest first (the folder's audit log).
    #[must_use]
    pub fn history(&self) -> Vec<(OpId, &DirOp)> {
        let mut all: Vec<(OpId, &DirOp)> = self.ops.iter().map(|(id, op)| (*id, op)).collect();
        all.sort_by_key(|(id, op)| (op.time, *id));
        all
    }

    /// Live operations for `name`, most recent first.
    #[must_use]
    pub fn live(&self, name: &str) -> Vec<(OpId, &DirOp)> {
        let superseded = self.superseded();
        let mut live: Vec<(OpId, &DirOp)> = self
            .ops
            .iter()
            .filter(|(id, op)| {
                !superseded.contains(id)
                    && matches!(&op.change, Change::Put { name: n, .. } if n == name)
            })
            .map(|(id, op)| (*id, op))
            .collect();
        live.sort_by_key(|(id, op)| (core::cmp::Reverse(op.time), *id));
        live
    }

    /// Visible entries, conflicts expanded into conflict copies.
    #[must_use]
    pub fn list(&self) -> Vec<Listing> {
        let names: BTreeSet<&str> = self
            .ops
            .values()
            .filter_map(|op| match &op.change {
                Change::Put { name, .. } => Some(name.as_str()),
                Change::Remove { .. } | Change::Note { .. } => None,
            })
            .collect();
        let mut listing = Vec::new();
        for name in names {
            for (rank, (id, op)) in self.live(name).into_iter().enumerate() {
                let Change::Put { entry, .. } = &op.change else {
                    continue;
                };
                let shown = if rank == 0 {
                    name.to_owned()
                } else {
                    conflict_name(name, op)
                };
                listing.push(Listing {
                    name: shown,
                    op: id,
                    entry: entry.clone(),
                    time: op.time,
                });
            }
        }
        listing.sort_by(|a, b| a.name.cmp(&b.name));
        listing
    }

    /// Entry currently shown under `name` (conflict copies included).
    #[must_use]
    pub fn get(&self, name: &str) -> Option<Listing> {
        self.list().into_iter().find(|l| l.name == name)
    }

    /// History of the file named `name`, oldest first.
    #[must_use]
    pub fn versions(&self, name: &str) -> Vec<Version> {
        let live: BTreeSet<OpId> = self.live(name).into_iter().map(|(id, _)| id).collect();
        let mut versions: Vec<Version> = self
            .ops
            .iter()
            .filter_map(|(id, op)| match &op.change {
                Change::Put {
                    name: n,
                    entry: Entry::File(file),
                    ..
                } if n == name => Some(Version {
                    op: *id,
                    time: op.time,
                    device: op.device,
                    file: file.clone(),
                    current: live.contains(id),
                }),
                _ => None,
            })
            .collect();
        versions.sort_by_key(|v| (v.time, v.op));
        versions
    }

    /// Drops superseded operations older than `keep_after`, and removals
    /// whose targets are all gone. Returns the dropped operations, whose
    /// chunks may now be unreferenced.
    pub fn compact(&mut self, keep_after: u64) -> Vec<DirOp> {
        let superseded = self.superseded();
        let expired: Vec<OpId> = self
            .ops
            .iter()
            .filter(|(id, op)| superseded.contains(id) && op.time < keep_after)
            .map(|(id, _)| *id)
            .collect();
        let mut dropped: Vec<DirOp> = expired
            .iter()
            .filter_map(|id| self.ops.remove(id))
            .collect();
        // Removals and replacements only matter while their targets exist;
        // keep the reference lists pointing at existing operations.
        let existing: BTreeSet<OpId> = self.ops.keys().copied().collect();
        let mut empty_removals = Vec::new();
        for (id, op) in &mut self.ops {
            match &mut op.change {
                Change::Put { replaces, .. } => replaces.retain(|r| existing.contains(r)),
                Change::Remove { removes, .. } => {
                    removes.retain(|r| existing.contains(r));
                    if removes.is_empty() && op.time < keep_after {
                        empty_removals.push(*id);
                    }
                }
                Change::Note { .. } => {}
            }
        }
        dropped.extend(empty_removals.iter().filter_map(|id| self.ops.remove(id)));
        dropped
    }

    /// Every chunk referenced by any operation.
    #[must_use]
    pub fn chunks(&self) -> Vec<&ChunkRef> {
        self.ops
            .values()
            .filter_map(|op| match &op.change {
                Change::Put {
                    entry: Entry::File(file),
                    ..
                } => Some(file.chunks.iter()),
                _ => None,
            })
            .flatten()
            .collect()
    }
}

fn conflict_name(name: &str, op: &DirOp) -> String {
    let device = hex_short(&op.device);
    let date = format_date(op.time);
    match name.rsplit_once('.') {
        Some((stem, ext)) if !stem.is_empty() => {
            format!("{stem} (conflit – {device} – {date}).{ext}")
        }
        _ => format!("{name} (conflit – {device} – {date})"),
    }
}

fn hex_short(bytes: &[u8; 32]) -> String {
    bytes[..3].iter().map(|b| format!("{b:02x}")).collect()
}

/// `YYYY-MM-DD` of a Unix time in milliseconds (UTC).
fn format_date(ms: u64) -> String {
    let days = i64::try_from(ms / 86_400_000).unwrap_or(0);
    // Civil-from-days (Howard Hinnant).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!("{y:04}-{m:02}-{d:02}")
}

const DIR_AAD: &[u8] = b"rednet 2026-12 directory v1";

/// Encrypts a directory state into a signed record version.
///
/// # Errors
///
/// Fails without a write key.
pub fn seal(
    cap: &DirCap,
    state: &DirState,
    clock: BTreeMap<[u8; 32], u64>,
) -> Result<Record, FsError> {
    let write = cap.write.ok_or(FsError::ReadOnly)?;
    let plain = postcard::to_stdvec(state).map_err(|_| FsError::Corrupted)?;
    let nonce: [u8; 24] = random_bytes();
    let cipher = XChaCha20Poly1305::new(&cap.read.into());
    let sealed = cipher
        .encrypt(
            &XNonce::from(nonce),
            Payload {
                msg: &plain,
                aad: DIR_AAD,
            },
        )
        .map_err(|_| FsError::Corrupted)?;
    let mut payload = nonce.to_vec();
    payload.extend(sealed);
    Ok(Record::sign(&WriteKey::from_bytes(write), clock, payload))
}

/// Decrypts and merges the versions of a directory.
///
/// # Errors
///
/// Fails if a version cannot be decrypted with the capability.
pub fn open(
    cap: &DirCap,
    records: &[Record],
) -> Result<(DirState, BTreeMap<[u8; 32], u64>), FsError> {
    let cipher = XChaCha20Poly1305::new(&cap.read.into());
    let mut state = DirState::default();
    let mut clock: BTreeMap<[u8; 32], u64> = BTreeMap::new();
    for record in records {
        if record.id() != cap.id() || !record.is_valid() {
            continue;
        }
        let (nonce, sealed) = record
            .payload()
            .split_at_checked(24)
            .ok_or(FsError::Corrupted)?;
        let nonce: [u8; 24] = nonce.try_into().map_err(|_| FsError::Corrupted)?;
        let plain = cipher
            .decrypt(
                &XNonce::from(nonce),
                Payload {
                    msg: sealed,
                    aad: DIR_AAD,
                },
            )
            .map_err(|_| FsError::Corrupted)?;
        let replica: DirState = postcard::from_bytes(&plain).map_err(|_| FsError::Corrupted)?;
        state.merge(replica);
        for (device, n) in record.clock() {
            let entry = clock.entry(*device).or_default();
            *entry = (*entry).max(*n);
        }
    }
    Ok((state, clock))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn file(size: u64) -> Entry {
        Entry::File(FileVersion {
            size,
            mtime: 0,
            chunks: Vec::new(),
        })
    }

    fn put(state: &mut DirState, device: u8, time: u64, name: &str, size: u64) -> OpId {
        let replaces = state.live(name).into_iter().map(|(id, _)| id).collect();
        state.apply(DirOp {
            time,
            device: [device; 32],
            author: [device; 32],
            change: Change::Put {
                name: name.into(),
                entry: file(size),
                replaces,
            },
            signature: Vec::new(),
        })
    }

    #[test]
    fn updating_a_file_keeps_its_history() {
        let mut dir = DirState::default();
        put(&mut dir, 1, 10, "notes.txt", 1);
        put(&mut dir, 1, 20, "notes.txt", 2);

        let listing = dir.list();
        let versions = dir.versions("notes.txt");

        assert_eq!(listing.len(), 1);
        assert_eq!(versions.len(), 2);
        assert!(versions[1].current && !versions[0].current);
    }

    #[test]
    fn concurrent_edits_on_two_devices_produce_a_conflict_copy() {
        let mut base = DirState::default();
        put(&mut base, 1, 10, "photo.jpg", 1);
        let mut laptop = base.clone();
        let mut desktop = base;
        put(&mut laptop, 2, 20, "photo.jpg", 2);
        put(&mut desktop, 3, 30, "photo.jpg", 3);

        laptop.merge(desktop);
        let names: Vec<String> = laptop.list().into_iter().map(|l| l.name).collect();

        assert_eq!(names.len(), 2);
        assert!(names.contains(&"photo.jpg".to_owned()));
        assert!(
            names
                .iter()
                .any(|n| n.starts_with("photo (conflit – 020202 – 1970-01-01).jpg"))
        );
        // The most recent edit keeps the name.
        assert_eq!(laptop.get("photo.jpg").map(|l| l.time), Some(30));
    }

    #[test]
    fn merging_is_order_independent() {
        let mut a = DirState::default();
        put(&mut a, 1, 1, "a", 1);
        let mut b = DirState::default();
        put(&mut b, 2, 2, "b", 1);

        let mut ab = a.clone();
        ab.merge(b.clone());
        let mut ba = b;
        ba.merge(a);

        assert_eq!(ab, ba);
    }

    #[test]
    fn removal_hides_the_entry_but_keeps_the_versions_until_compaction() {
        let mut dir = DirState::default();
        let id = put(&mut dir, 1, 10, "tax.pdf", 1);
        dir.apply(DirOp {
            time: 20,
            device: [1; 32],
            author: [1; 32],
            change: Change::Remove {
                name: "tax.pdf".into(),
                removes: vec![id],
            },
            signature: Vec::new(),
        });

        assert!(dir.list().is_empty());
        assert_eq!(dir.versions("tax.pdf").len(), 1);

        let dropped = dir.compact(1_000);

        assert_eq!(dropped.len(), 2);
        assert!(dir.ops().is_empty());
    }

    #[test]
    fn compaction_keeps_recent_versions_and_the_current_one() {
        let mut dir = DirState::default();
        put(&mut dir, 1, 10, "doc", 1);
        put(&mut dir, 1, 500, "doc", 2);
        put(&mut dir, 1, 900, "doc", 3);

        dir.compact(400);

        let sizes: Vec<u64> = dir.versions("doc").iter().map(|v| v.file.size).collect();
        assert_eq!(sizes, [2, 3]);
    }

    #[test]
    fn sealed_directory_opens_only_with_its_capability() {
        let cap = DirCap::generate();
        let mut dir = DirState::default();
        put(&mut dir, 1, 1, "secret", 1);
        let record = seal(&cap, &dir, BTreeMap::from([([1; 32], 1)])).expect("seal");

        let (opened, _) = open(&cap, std::slice::from_ref(&record)).expect("open");
        assert_eq!(opened, dir);

        let mut wrong = cap.clone();
        wrong.read = [9; 32];
        assert_eq!(open(&wrong, &[record]), Err(FsError::Corrupted));
    }

    #[test]
    fn read_only_capability_cannot_write() {
        let cap = DirCap::generate().read_only();

        assert_eq!(
            seal(&cap, &DirState::default(), BTreeMap::new()),
            Err(FsError::ReadOnly)
        );
    }

    #[test]
    fn signed_operations_cannot_be_attributed_to_someone_else() {
        let op = DirOp::signed(
            &[5; 32],
            [1; 32],
            10,
            Change::Note {
                text: "hello".into(),
            },
        );
        assert!(op.is_signed());

        let mut forged = op;
        forged.author = [2; 32];

        assert!(!forged.is_signed());
    }

    #[test]
    fn dates_are_formatted_in_utc() {
        assert_eq!(format_date(0), "1970-01-01");
        assert_eq!(format_date(1_798_243_200_000), "2026-12-26");
    }
}
