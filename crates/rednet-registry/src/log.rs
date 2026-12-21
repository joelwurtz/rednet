//! The replicated operation log and its synchronisation (`docs/design.md` §4.2).

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::identity::DeviceKey;
use crate::op::{Body, Op, OpHash, SignedOp, Time};
use crate::state::{FoldError, State, fold};

/// Every operation known to this node.
#[derive(Debug, Clone, Default)]
pub struct OpLog {
    ops: BTreeMap<OpHash, SignedOp>,
    first_seen: BTreeMap<OpHash, Time>,
    orphans: BTreeMap<OpHash, SignedOp>,
    registry: Option<[u8; 32]>,
}

impl OpLog {
    /// Empty log.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates a registry: returns the log holding its genesis operation.
    #[must_use]
    pub fn create(genesis: SignedOp, now: Time) -> Self {
        let mut log = Self::new();
        log.insert(genesis, now);
        log
    }

    /// Registry identifier, once the genesis is known.
    #[must_use]
    pub fn registry(&self) -> Option<[u8; 32]> {
        self.registry
    }

    /// Operations with no known child.
    #[must_use]
    pub fn heads(&self) -> Vec<OpHash> {
        let parents: BTreeSet<OpHash> = self
            .ops
            .values()
            .flat_map(|s| s.op.parents.iter().copied())
            .collect();
        self.ops
            .keys()
            .copied()
            .filter(|h| !parents.contains(h))
            .collect()
    }

    /// Number of operations.
    #[must_use]
    pub fn len(&self) -> usize {
        self.ops.len()
    }

    /// Whether the log is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.ops.is_empty()
    }

    /// When this node first saw an operation.
    #[must_use]
    pub fn first_seen(&self, hash: &OpHash) -> Option<Time> {
        self.first_seen.get(hash).copied()
    }

    /// An operation by hash.
    #[must_use]
    pub fn get(&self, hash: &OpHash) -> Option<&SignedOp> {
        self.ops.get(hash)
    }

    /// All operations.
    pub fn iter(&self) -> impl Iterator<Item = &SignedOp> {
        self.ops.values()
    }

    /// Adds an operation received at `now`. Operations whose parents are
    /// unknown wait until the parents arrive. Returns whether the log grew.
    ///
    /// Only structure and signature are checked here; permissions are
    /// checked when folding.
    pub fn insert(&mut self, signed: SignedOp, now: Time) -> bool {
        if !signed.is_signed() {
            return false;
        }
        let hash = signed.hash();
        if self.ops.contains_key(&hash) {
            return false;
        }
        match (signed.op.registry, self.registry) {
            (None, None)
                if matches!(signed.op.body, Body::Genesis { .. })
                    && signed.op.parents.is_empty() =>
            {
                self.registry = Some(hash.0);
            }
            (Some(r), Some(mine)) if r == mine => {}
            (Some(_), None) => {
                self.orphans.insert(hash, signed);
                return false;
            }
            _ => return false,
        }
        if signed.op.parents.iter().all(|p| self.ops.contains_key(p)) {
            self.ops.insert(hash, signed);
            self.first_seen.entry(hash).or_insert(now);
            self.adopt_orphans(now);
            true
        } else {
            self.orphans.insert(hash, signed);
            false
        }
    }

    fn adopt_orphans(&mut self, now: Time) {
        loop {
            let ready: Vec<OpHash> = self
                .orphans
                .iter()
                .filter(|(_, s)| {
                    s.op.registry == self.registry
                        && s.op.parents.iter().all(|p| self.ops.contains_key(p))
                })
                .map(|(h, _)| *h)
                .collect();
            if ready.is_empty() {
                return;
            }
            for hash in ready {
                if let Some(signed) = self.orphans.remove(&hash) {
                    self.ops.insert(hash, signed);
                    self.first_seen.entry(hash).or_insert(now);
                }
            }
        }
    }

    /// Parents of operations waiting in the orphan buffer that are unknown.
    #[must_use]
    pub fn missing(&self) -> Vec<OpHash> {
        self.orphans
            .values()
            .flat_map(|s| s.op.parents.iter().copied())
            .filter(|p| !self.ops.contains_key(p) && !self.orphans.contains_key(p))
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect()
    }

    /// Creates, signs and inserts an operation on top of the current heads.
    pub fn append(&mut self, key: &DeviceKey, time: Time, body: Body) -> SignedOp {
        let signed = Op {
            registry: self.registry,
            parents: self.heads(),
            author: key.id(),
            time,
            body,
        }
        .sign(key);
        self.insert(signed.clone(), time);
        signed
    }

    /// Registry state at `now`.
    ///
    /// # Errors
    ///
    /// Fails if the genesis is missing or invalid.
    pub fn state(&self, now: Time) -> Result<State, FoldError> {
        fold(&self.ops, now, |h| {
            self.first_seen.get(&h).copied().unwrap_or(0)
        })
    }
}

/// Registry synchronisation messages.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum SyncMessage {
    /// The sender's heads.
    Heads(Vec<OpHash>),
    /// Operations the sender lacks.
    Want(Vec<OpHash>),
    /// Requested operations.
    Ops(Vec<SignedOp>),
}

impl OpLog {
    /// Message advertising this log.
    #[must_use]
    pub fn advertise(&self) -> SyncMessage {
        SyncMessage::Heads(self.heads())
    }

    /// Handles a sync message received at `now`; returns the replies.
    pub fn sync(&mut self, message: SyncMessage, now: Time) -> Vec<SyncMessage> {
        match message {
            SyncMessage::Heads(heads) => {
                let unknown: Vec<OpHash> = heads
                    .into_iter()
                    .filter(|h| !self.ops.contains_key(h))
                    .collect();
                if unknown.is_empty() {
                    Vec::new()
                } else {
                    vec![SyncMessage::Want(unknown)]
                }
            }
            SyncMessage::Want(hashes) => {
                let ops: Vec<SignedOp> = hashes
                    .iter()
                    .filter_map(|h| self.ops.get(h).cloned())
                    .collect();
                if ops.is_empty() {
                    Vec::new()
                } else {
                    vec![SyncMessage::Ops(ops)]
                }
            }
            SyncMessage::Ops(ops) => {
                let mut grew = false;
                for op in ops {
                    grew |= self.insert(op, now);
                }
                let missing = self.missing();
                let mut replies = Vec::new();
                if !missing.is_empty() {
                    replies.push(SyncMessage::Want(missing));
                }
                if grew {
                    replies.push(self.advertise());
                }
                replies
            }
        }
    }
}
