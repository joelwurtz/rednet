//! Messages exchanged between nodes.

use rednet_core::object::{Digest, Fragment, Manifest};
use rednet_core::placement::NodeId;
use rednet_core::record::Record;

/// Quota an object counts against: the owner's user identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Default)]
pub struct QuotaId(pub [u8; 32]);

/// Where each fragment of an object lives, at a given epoch.
///
/// Every repair or re-encoding produces a new epoch. Between two records of
/// the same object, the higher epoch wins, then the higher [`Self::tag`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlacementRecord {
    /// Object placed.
    pub object: Digest,
    /// Version of this placement.
    pub epoch: u64,
    /// Node holding each fragment, by fragment index.
    pub holders: Vec<NodeId>,
    /// Node of the object's owner, told about placement changes.
    pub owner: NodeId,
    /// Quota the object counts against (its owner's user identifier).
    pub quota: QuotaId,
    /// Token letting the uploader charge `quota` when it is not their own
    /// (writes into a folder shared with them).
    pub sponsor: Option<Vec<u8>>,
}

impl PlacementRecord {
    /// Tie-breaker between two records of the same epoch.
    #[must_use]
    pub fn tag(&self, manifest: &Manifest) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new_derive_key("rednet 2026-12 placement tag v1");
        hasher.update(&self.epoch.to_be_bytes());
        hasher.update(&self.quota.0);
        if let Some(sponsor) = &self.sponsor {
            hasher.update(sponsor);
        }
        for holder in &self.holders {
            hasher.update(holder.as_bytes());
        }
        for digest in manifest.fragment_digests() {
            hasher.update(digest.as_bytes());
        }
        *hasher.finalize().as_bytes()
    }

    /// Fragment indices held by `node`.
    pub fn indices_of(&self, node: NodeId) -> impl Iterator<Item = u16> + '_ {
        self.holders
            .iter()
            .zip(0u16..)
            .filter(move |(holder, _)| **holder == node)
            .map(|(_, index)| index)
    }
}

/// An object's manifest together with its placement.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Located {
    /// Content-level description of the object.
    pub manifest: Manifest,
    /// Where its fragments live.
    pub placement: PlacementRecord,
}

impl Located {
    /// Whether `self` supersedes `other` (same object assumed).
    #[must_use]
    pub fn is_newer_than(&self, other: &Self) -> bool {
        (self.placement.epoch, self.placement.tag(&self.manifest))
            > (other.placement.epoch, other.placement.tag(&other.manifest))
    }
}

/// Why a host refused a fragment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// The host has no space left.
    Full,
    /// The fragment does not match its manifest or placement.
    Invalid,
    /// The owner's quota is exhausted.
    QuotaExceeded,
}

/// A message between two nodes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Message {
    /// Liveness probe.
    Ping,
    /// Liveness answer, with the sender's free space and what it hosts.
    Pong {
        /// Bytes the sender can still accept.
        free_bytes: u64,
        /// Bytes the sender hosts for each quota.
        usage: Vec<(QuotaId, u64)>,
    },
    /// Asks the receiver to stage a fragment for `located`'s epoch.
    Store {
        /// Object and its placement at the staged epoch.
        located: Located,
        /// The fragment to stage.
        fragment: Fragment,
    },
    /// The fragment is staged.
    Stored {
        /// Object.
        object: Digest,
        /// Staged epoch.
        epoch: u64,
        /// Fragment index.
        index: u16,
    },
    /// The fragment was refused.
    StoreRefused {
        /// Object.
        object: Digest,
        /// Epoch.
        epoch: u64,
        /// Fragment index.
        index: u16,
        /// Why.
        reason: Refusal,
    },
    /// Commits a placement: holders listed keep (or promote) their fragments,
    /// others drop theirs.
    Commit(Located),
    /// Anti-entropy: the sender's current version of an object.
    Version {
        /// Object.
        object: Digest,
        /// Sender's epoch.
        epoch: u64,
        /// Sender's tag at that epoch.
        tag: [u8; 32],
    },
    /// Asks every node about an object's current placement.
    Locate {
        /// Object.
        object: Digest,
    },
    /// Requests a fragment.
    Fetch {
        /// Request identifier, echoed in the reply.
        request: u64,
        /// Object.
        object: Digest,
        /// Fragment index.
        index: u16,
    },
    /// Fragment requested, if held.
    FetchReply {
        /// Request identifier.
        request: u64,
        /// The fragment, if the sender holds it.
        fragment: Option<Fragment>,
    },
    /// Proof-of-storage challenge on one chunk of a fragment.
    Challenge {
        /// Request identifier, echoed in the reply.
        request: u64,
        /// Object.
        object: Digest,
        /// Fragment index.
        index: u16,
        /// Challenged chunk.
        chunk: u64,
    },
    /// Answer to a challenge, if the sender holds the fragment.
    ChallengeReply {
        /// Request identifier.
        request: u64,
        /// Bao slice of the challenged chunk.
        proof: Option<Vec<u8>>,
    },
    /// Stores a version of a mutable record.
    PutRecord {
        /// Request identifier (0: no acknowledgement wanted).
        request: u64,
        /// The record.
        record: Record,
    },
    /// The record version is stored.
    RecordAck {
        /// Request identifier.
        request: u64,
    },
    /// Asks for the current versions of a record.
    GetRecords {
        /// Request identifier.
        request: u64,
        /// Record identifier.
        id: Digest,
    },
    /// Current versions of a record held by the sender.
    RecordsReply {
        /// Request identifier.
        request: u64,
        /// Versions not dominated by another.
        records: Vec<Record>,
    },
    /// The object's owner no longer needs it: holders may delete it once
    /// the minimum retention has elapsed.
    Release {
        /// Object.
        object: Digest,
        /// Owner's master-key signature allowing deletion before the
        /// minimum retention (see `rednet_core::purge`).
        early: Option<Vec<u8>>,
    },
}
