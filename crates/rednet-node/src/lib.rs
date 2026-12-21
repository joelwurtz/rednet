//! Sans-IO rednet node (`docs/design.md` §5 and §6).
//!
//! A [`Node`] is a pure state machine: it receives messages and clock ticks,
//! and produces messages to send and events for its user. It never touches
//! the network, the clock or the disk directly (storage goes through the
//! [`Store`] trait), so the very same logic runs in the deterministic
//! simulator and in the real daemon.
//!
//! A node plays every role at once:
//! - **host**: stages, commits and serves fragments, answers challenges;
//! - **auditor**: challenges the other holders of the objects it hosts;
//! - **repairer**: rebuilds lost fragments or re-encodes objects when it is
//!   the elected leader of an object;
//! - **client**: uploads its user's objects and reads them back.

pub mod codec;
pub mod message;
pub mod store;

use std::collections::{BTreeMap, BTreeSet};

use rednet_core::object::{Digest, Fragment, Manifest, RegistryId, rebuild, reencode};
use rednet_core::placement::{self, Candidate, FailureDomain, NodeId, Request};
use rednet_core::proof;
use rednet_core::record::{self, Record};
use rednet_core::redundancy::{RedundancyPlan, RedundancyPolicy, Scheme};

pub use message::{Located, Message, PlacementRecord, QuotaId, Refusal};
pub use store::{MemStore, SlotKey, Store, StoreError};

/// Milliseconds since an arbitrary origin.
pub type Time = u64;

const SECOND: Time = 1000;
const MINUTE: Time = 60 * SECOND;
const HOUR: Time = 60 * MINUTE;
const DAY: Time = 24 * HOUR;

/// Holders of each mutable record.
const RECORD_REPLICAS: usize = 5;
/// Largest record payload accepted (a very large directory).
const MAX_RECORD_LEN: usize = 16 * 1024 * 1024;

/// Tunables of a node. Defaults follow `docs/design.md`.
#[derive(Debug, Clone)]
pub struct NodeConfig {
    /// Registry the node belongs to.
    pub registry: RegistryId,
    /// Registry redundancy policy.
    pub policy: RedundancyPolicy,
    /// Space reserved for other members' fragments.
    pub capacity_bytes: u64,
    /// Interval between liveness probes.
    pub heartbeat_every: Time,
    /// A node unseen for this long is absent (not repaired yet).
    pub absent_after: Time,
    /// A node unseen for this long is dead: its fragments are rebuilt.
    pub dead_after: Time,
    /// Interval between proof-of-storage challenges.
    pub audit_every: Time,
    /// Interval between repair scans.
    pub scan_every: Time,
    /// Time to wait for an answer.
    pub request_timeout: Time,
    /// Staged fragments never committed are dropped after this long.
    pub stage_ttl: Time,
    /// Objects repaired in parallel by this node.
    pub max_concurrent_repairs: usize,
    /// Consecutive failed challenges after which a node is distrusted.
    pub suspect_after_failures: u32,
    /// Measured uptime (%) below which a reliable node is demoted.
    pub reliable_uptime_percent: u8,
    /// Window over which uptime is measured.
    pub uptime_window: Time,
    /// Quota this node's user uploads against.
    pub quota: QuotaId,
    /// Objects cannot be deleted before they were stored this long.
    pub retention_min: Time,
}

impl NodeConfig {
    /// Default configuration for a node of `registry`.
    #[must_use]
    pub fn new(registry: RegistryId) -> Self {
        Self {
            registry,
            policy: RedundancyPolicy::default(),
            capacity_bytes: 0,
            heartbeat_every: MINUTE,
            absent_after: HOUR,
            dead_after: 7 * DAY,
            audit_every: HOUR,
            scan_every: 10 * MINUTE,
            request_timeout: 10 * SECOND,
            stage_ttl: HOUR,
            max_concurrent_repairs: 4,
            suspect_after_failures: 3,
            reliable_uptime_percent: 90,
            uptime_window: 30 * DAY,
            quota: QuotaId::default(),
            retention_min: 7 * DAY,
        }
    }
}

/// A registry member as seen by the node.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Member {
    /// The member's node.
    pub node: NodeId,
    /// Its failure domain.
    pub domain: FailureDomain,
    /// Whether it is a reliable (storage) node, as opposed to a client.
    pub reliable: bool,
    /// End of an announced absence (0: none). While away, the node is
    /// neither repaired nor measured; it is declared dead only once
    /// `dead_after` has elapsed past this time.
    pub away_until: Time,
}

/// Something the node's user should know.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    /// Every fragment of an uploaded object is stored: it is durable.
    Durable {
        /// Object.
        object: Digest,
    },
    /// An upload was refused: the owner's quota is exhausted.
    QuotaExceeded {
        /// Object.
        object: Digest,
    },
    /// An upload could not complete.
    PutFailed {
        /// Object.
        object: Digest,
    },
    /// Enough fragments of a requested object arrived.
    Fetched {
        /// Manifest to decode with.
        manifest: Manifest,
        /// Intact fragments (at least `k`).
        fragments: Vec<Fragment>,
    },
    /// A requested object could not be read.
    FetchFailed {
        /// Object.
        object: Digest,
    },
    /// This node rebuilt lost fragments of an object.
    Repaired {
        /// Object.
        object: Digest,
        /// New placement epoch.
        epoch: u64,
    },
    /// This node re-encoded an object with a new scheme.
    Reencoded {
        /// Object.
        object: Digest,
        /// New scheme.
        scheme: Scheme,
    },
    /// A record version was stored by a majority of its holders.
    RecordStored {
        /// Record.
        id: Digest,
    },
    /// A record version could not be stored.
    RecordFailed {
        /// Record.
        id: Digest,
    },
    /// Current versions of a record, merged from its holders.
    Records {
        /// Record.
        id: Digest,
        /// Versions not dominated by another (empty if none exists).
        records: Vec<Record>,
    },
    /// A holder failed a proof-of-storage challenge.
    AuditFailed {
        /// Holder.
        peer: NodeId,
        /// Object.
        object: Digest,
        /// Fragment index.
        index: u16,
    },
}

/// Output of the state machine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Output {
    /// Message to deliver to another node.
    Send {
        /// Recipient.
        to: NodeId,
        /// Message.
        message: Box<Message>,
    },
    /// Event for the node's user.
    Event(Event),
}

/// Why a client operation could not start.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ClientError {
    /// No redundancy plan can be computed (no reliable node).
    #[error(transparent)]
    Plan(#[from] rednet_core::redundancy::PlanError),
    /// Fragments cannot be placed.
    #[error(transparent)]
    Placement(#[from] rednet_core::placement::PlacementError),
    /// The fragments do not match the manifest.
    #[error("fragments do not match the manifest")]
    InvalidFragments,
    /// The object is not in this node's catalog.
    #[error("unknown object")]
    UnknownObject,
}

#[derive(Debug, Clone, Default)]
struct PeerState {
    last_seen: Time,
    free_bytes: u64,
    failures: u32,
    /// Pings sent and answered, per bucket of `uptime_window / 30`.
    probes: BTreeMap<Time, (u32, u32)>,
    usage: BTreeMap<QuotaId, u64>,
    /// Whether the peer ever answered a probe.
    answered: bool,
    /// Last probe sent to a peer that never answered.
    last_probe: Time,
}

impl PeerState {
    fn uptime_percent(&self) -> Option<u8> {
        let (sent, answered) = self.probes.values().fold((0u64, 0u64), |(s, a), (ps, pa)| {
            (s + u64::from(*ps), a + u64::from(*pa))
        });
        // Too little history (less than half the window): no verdict yet.
        if sent < 10 || self.probes.len() < 15 {
            return None;
        }
        u8::try_from(answered.min(sent) * 100 / sent).ok()
    }
}

#[derive(Debug)]
struct Upload {
    located: Located,
    fragments: Vec<Fragment>,
    pending: BTreeSet<u16>,
    started: Time,
    attempts: u32,
    /// When the upload began.
    first: Time,
    /// How long to wait for acknowledgements before acting: doubles while
    /// the holders answer probes (a slow link, not a lost node).
    wait: Time,
}

/// Longest wait for a slow holder between two resends.
const MAX_UPLOAD_WAIT: Time = 10 * 60 * 1000;

#[derive(Debug)]
enum RepairKind {
    Rebuild { lost: BTreeSet<u16> },
    Reencode { scheme: Scheme },
}

#[derive(Debug)]
enum RepairPhase {
    Collecting {
        collected: BTreeMap<u16, Fragment>,
    },
    Storing {
        next: Box<Located>,
        pending: BTreeSet<u16>,
        previous: Vec<NodeId>,
    },
}

#[derive(Debug)]
struct Repair {
    located: Located,
    kind: RepairKind,
    phase: RepairPhase,
    started: Time,
}

#[derive(Debug)]
struct RecordOp {
    expected: usize,
    answers: usize,
    records: Vec<Record>,
    started: Time,
    write: bool,
}

#[derive(Debug)]
struct Read {
    located: Located,
    got: BTreeMap<u16, Fragment>,
    started: Time,
    located_again: bool,
}

#[derive(Debug, Clone, Copy)]
enum Pending {
    RecordPut {
        id: Digest,
    },
    RecordGet {
        id: Digest,
    },
    RepairFetch {
        object: Digest,
    },
    ReadFetch {
        object: Digest,
    },
    Audit {
        holder: NodeId,
        object: Digest,
        index: u16,
        chunk: u64,
        digest: Digest,
    },
}

/// Deterministic cryptographic RNG (BLAKE3 in keyed mode over a counter).
#[derive(Debug)]
struct Rng {
    key: [u8; 32],
    counter: u64,
}

impl Rng {
    fn next_u64(&mut self) -> u64 {
        self.counter += 1;
        let out = blake3::keyed_hash(&self.key, &self.counter.to_le_bytes());
        let mut bytes = [0; 8];
        bytes.copy_from_slice(&out.as_bytes()[..8]);
        u64::from_le_bytes(bytes)
    }

    fn below(&mut self, bound: u64) -> u64 {
        if bound == 0 {
            0
        } else {
            self.next_u64() % bound
        }
    }
}

/// A rednet node.
#[derive(Debug)]
pub struct Node<S: Store> {
    id: NodeId,
    config: NodeConfig,
    store: S,
    now: Time,
    members: BTreeMap<NodeId, Member>,
    peers: BTreeMap<NodeId, PeerState>,
    objects: BTreeMap<Digest, Located>,
    staged: BTreeMap<(Digest, u64), (Located, Time)>,
    catalog: BTreeMap<Digest, Located>,
    missing: BTreeSet<(Digest, u16)>,
    quotas: Option<BTreeMap<QuotaId, u64>>,
    device_quotas: BTreeMap<NodeId, QuotaId>,
    committed_at: BTreeMap<Digest, Time>,
    records: BTreeMap<Digest, Vec<Record>>,
    record_ops: BTreeMap<Digest, RecordOp>,
    uploads: BTreeMap<Digest, Upload>,
    repairs: BTreeMap<Digest, Repair>,
    reads: BTreeMap<Digest, Read>,
    requests: BTreeMap<u64, (Pending, Time)>,
    next_request: u64,
    rng: Rng,
    last_heartbeat: Time,
    last_audit: Time,
    last_scan: Time,
    outbox: Vec<Output>,
    loopback: Vec<Message>,
}

impl<S: Store> Node<S> {
    /// Creates a node. `seed` feeds its random choices (challenges).
    #[must_use]
    pub fn new(id: NodeId, config: NodeConfig, store: S, seed: [u8; 32], now: Time) -> Self {
        Self {
            id,
            config,
            store,
            now,
            members: BTreeMap::new(),
            peers: BTreeMap::new(),
            objects: BTreeMap::new(),
            staged: BTreeMap::new(),
            catalog: BTreeMap::new(),
            missing: BTreeSet::new(),
            quotas: None,
            device_quotas: BTreeMap::new(),
            committed_at: BTreeMap::new(),
            records: BTreeMap::new(),
            record_ops: BTreeMap::new(),
            uploads: BTreeMap::new(),
            repairs: BTreeMap::new(),
            reads: BTreeMap::new(),
            requests: BTreeMap::new(),
            next_request: 0,
            rng: Rng {
                key: seed,
                counter: 0,
            },
            last_heartbeat: now,
            last_audit: now,
            last_scan: now,
            outbox: Vec::new(),
            loopback: Vec::new(),
        }
    }

    /// This node's identifier.
    #[must_use]
    pub fn id(&self) -> NodeId {
        self.id
    }

    /// Configuration (registry settings may change it at runtime).
    pub fn config_mut(&mut self) -> &mut NodeConfig {
        &mut self.config
    }

    /// The fragment store.
    #[must_use]
    pub fn store(&self) -> &S {
        &self.store
    }

    /// Mutable access to the fragment store.
    pub fn store_mut(&mut self) -> &mut S {
        &mut self.store
    }

    /// Objects this node currently hosts fragments of.
    #[must_use]
    pub fn hosted(&self) -> &BTreeMap<Digest, Located> {
        &self.objects
    }

    /// Objects uploaded by this node's user, with their latest known placement.
    #[must_use]
    pub fn catalog(&self) -> &BTreeMap<Digest, Located> {
        &self.catalog
    }

    /// Persistent state, to restore after a restart.
    #[must_use]
    pub fn snapshot(&self) -> codec::Snapshot {
        codec::Snapshot {
            hosted: self.objects.values().cloned().collect(),
            staged: self.staged.values().cloned().collect(),
            catalog: self.catalog.values().cloned().collect(),
            committed: self.committed_at.iter().map(|(o, t)| (*o, *t)).collect(),
            records: self.records.values().flatten().cloned().collect(),
        }
    }

    /// Restores state saved by [`Self::snapshot`].
    pub fn restore(&mut self, snapshot: codec::Snapshot) {
        for located in snapshot.hosted {
            self.objects.insert(located.placement.object, located);
        }
        for (located, at) in snapshot.staged {
            self.staged.insert(
                (located.placement.object, located.placement.epoch),
                (located, at),
            );
        }
        for located in snapshot.catalog {
            self.catalog.insert(located.placement.object, located);
        }
        self.committed_at.extend(snapshot.committed);
        for record in snapshot.records {
            self.keep_record(record);
        }
    }

    /// Maps registry devices to their user's quota (to authorise releases).
    pub fn set_device_quotas(&mut self, devices: BTreeMap<NodeId, QuotaId>) {
        self.device_quotas = devices;
    }

    /// Record versions held by this node.
    #[must_use]
    pub fn records(&self) -> &BTreeMap<Digest, Vec<Record>> {
        &self.records
    }

    /// Nodes responsible for a record: the best-ranked reliable nodes.
    fn record_holders(&self, id: Digest) -> Vec<NodeId> {
        let mut candidates: Vec<NodeId> = self
            .placement_candidates()
            .into_iter()
            .map(|c| c.node)
            .collect();
        candidates.sort_by_key(|n| core::cmp::Reverse(placement::score(id, *n)));
        candidates.truncate(RECORD_REPLICAS);
        candidates
    }

    /// Adds a version to the local frontier; returns whether it was new.
    fn keep_record(&mut self, record: Record) -> bool {
        if !record.is_valid() || record.payload().len() > MAX_RECORD_LEN {
            return false;
        }
        let versions = self.records.entry(record.id()).or_default();
        if versions
            .iter()
            .any(|v| v == &record || v.dominates(&record))
        {
            return false;
        }
        versions.push(record);
        let merged = record::frontier(core::mem::take(versions));
        *versions = merged;
        true
    }

    /// Stores a new version of a record on its holders.
    ///
    /// Completion is reported by [`Event::RecordStored`] or
    /// [`Event::RecordFailed`].
    pub fn put_record(&mut self, record: Record) {
        let id = record.id();
        let holders = self.record_holders(id);
        if holders.is_empty() {
            self.emit(Event::RecordFailed { id });
            self.flush();
            return;
        }
        self.record_ops.insert(
            id,
            RecordOp {
                expected: holders.len() / 2 + 1,
                answers: 0,
                records: Vec::new(),
                started: self.now,
                write: true,
            },
        );
        for holder in holders {
            let request = self.request(Pending::RecordPut { id });
            self.send(
                holder,
                Message::PutRecord {
                    request,
                    record: record.clone(),
                },
            );
        }
        self.flush();
    }

    /// Fetches the current versions of a record from its holders.
    ///
    /// Completion is reported by [`Event::Records`].
    pub fn get_records(&mut self, id: Digest) {
        let holders = self.record_holders(id);
        if holders.is_empty() {
            let records = self.records.get(&id).cloned().unwrap_or_default();
            self.emit(Event::Records { id, records });
            self.flush();
            return;
        }
        self.record_ops.insert(
            id,
            RecordOp {
                expected: holders.len() / 2 + 1,
                answers: 0,
                records: Vec::new(),
                started: self.now,
                write: false,
            },
        );
        for holder in holders {
            let request = self.request(Pending::RecordGet { id });
            self.send(holder, Message::GetRecords { request, id });
        }
        self.flush();
    }

    /// Tells the holders of an owned object that it is no longer needed.
    /// They delete it once the registry's minimum retention has elapsed.
    pub fn release(&mut self, object: Digest) {
        self.release_with(object, None);
    }

    /// Like [`Self::release`], with the owner's master-key signature to
    /// delete before the minimum retention (`rednet_core::purge`).
    pub fn release_with(&mut self, object: Digest, early: Option<Vec<u8>>) {
        let Some(located) = self.catalog.remove(&object) else {
            return;
        };
        let holders: BTreeSet<NodeId> = located.placement.holders.iter().copied().collect();
        for holder in holders {
            self.send(
                holder,
                Message::Release {
                    object,
                    early: early.clone(),
                },
            );
        }
        self.flush();
    }

    fn on_release(&mut self, from: NodeId, object: Digest, early: Option<&[u8]>) {
        let Some(located) = self.objects.get(&object) else {
            return;
        };
        let owner_quota = located.placement.quota;
        let sender_quota = if from == self.id {
            Some(self.config.quota)
        } else {
            self.device_quotas.get(&from).copied()
        };
        if sender_quota != Some(owner_quota) {
            return; // only the owner's devices may release
        }
        let stored_at = self.committed_at.get(&object).copied().unwrap_or(self.now);
        let purge_proven = early.is_some_and(|proof| {
            rednet_core::purge::verify(&owner_quota.0, self.config.registry, object, proof)
        });
        if self.now.saturating_sub(stored_at) < self.config.retention_min && !purge_proven {
            return; // too early: versions are protected (ransomware)
        }
        for key in self.store.keys().unwrap_or_default() {
            if key.object == object {
                let _ = self.store.remove(&key);
            }
        }
        self.objects.remove(&object);
        self.committed_at.remove(&object);
    }

    fn on_record_answer(&mut self, request: u64, records: Option<Vec<Record>>) {
        let Some((pending, _)) = self.requests.remove(&request) else {
            return;
        };
        let (Pending::RecordPut { id } | Pending::RecordGet { id }) = pending else {
            return;
        };
        let Some(op) = self.record_ops.get_mut(&id) else {
            return;
        };
        op.answers += 1;
        if let Some(records) = records {
            op.records
                .extend(records.into_iter().filter(|r| r.id() == id && r.is_valid()));
        }
        if op.answers >= op.expected
            && let Some(op) = self.record_ops.remove(&id)
        {
            if op.write {
                self.emit(Event::RecordStored { id });
            } else {
                let mut all = op.records;
                all.extend(self.records.get(&id).cloned().unwrap_or_default());
                self.emit(Event::Records {
                    id,
                    records: record::frontier(all),
                });
            }
        }
    }

    /// Replaces the set of registry members.
    pub fn set_members(&mut self, members: Vec<Member>) {
        let now = self.now;
        let new: Vec<NodeId> = members
            .iter()
            .map(|m| m.node)
            .filter(|n| *n != self.id && !self.members.contains_key(n))
            .collect();
        self.members = members.into_iter().map(|m| (m.node, m)).collect();
        // Learn newcomers' free space right away instead of at the next heartbeat.
        for node in new {
            self.send(node, Message::Ping);
        }
        for node in self.members.keys() {
            self.peers.entry(*node).or_insert(PeerState {
                last_seen: now,
                ..PeerState::default()
            });
        }
    }

    /// Redundancy plan for the reliable nodes not known to be dead.
    ///
    /// # Errors
    ///
    /// Fails if no reliable node is alive.
    pub fn plan(&self) -> Result<RedundancyPlan, rednet_core::redundancy::PlanError> {
        // Absent nodes still count: a short outage must not trigger a
        // re-encoding. Only dead or distrusted nodes shrink the plan.
        let alive = self
            .members
            .values()
            .filter(|m| m.reliable && !self.is_dead(m.node) && !self.is_suspect(m.node))
            .count();
        self.config
            .policy
            .plan(u16::try_from(alive).unwrap_or(u16::MAX))
    }

    /// Takes the outputs produced since the last call.
    pub fn drain(&mut self) -> Vec<Output> {
        core::mem::take(&mut self.outbox)
    }

    /// Starts uploading an object encoded with [`Self::plan`]'s scheme.
    ///
    /// Completion is reported by [`Event::Durable`] or [`Event::PutFailed`].
    ///
    /// # Errors
    ///
    /// Fails if the fragments do not match the manifest or cannot be placed.
    pub fn put(&mut self, manifest: Manifest, fragments: Vec<Fragment>) -> Result<(), ClientError> {
        let quota = self.config.quota;
        self.put_for(manifest, fragments, quota, None)
    }

    /// Like [`Self::put`], charging `quota` (with a sponsorship token when
    /// it is not this user's own: writes into a folder shared with them).
    ///
    /// # Errors
    ///
    /// Fails if the fragments do not match the manifest or cannot be placed.
    pub fn put_for(
        &mut self,
        manifest: Manifest,
        fragments: Vec<Fragment>,
        quota: QuotaId,
        sponsor: Option<Vec<u8>>,
    ) -> Result<(), ClientError> {
        let object = manifest.id();
        if fragments.len() != manifest.fragment_digests().len()
            || fragments
                .iter()
                .zip(0u16..)
                .any(|(f, i)| f.index() != i || !manifest.is_intact(f))
        {
            return Err(ClientError::InvalidFragments);
        }
        let holders = self.choose(&manifest, fragments.len(), &[])?;
        let located = Located {
            placement: PlacementRecord {
                object,
                epoch: 1,
                holders,
                owner: self.id,
                quota,
                sponsor,
            },
            manifest,
        };
        let pending = (0..u16::try_from(fragments.len()).unwrap_or(u16::MAX)).collect();
        let upload = Upload {
            located,
            fragments,
            pending,
            started: self.now,
            attempts: 1,
            first: self.now,
            wait: self.config.request_timeout,
        };
        self.send_upload(&upload, None);
        self.uploads.insert(object, upload);
        self.flush();
        Ok(())
    }

    /// Starts reading an object of the catalog.
    ///
    /// Completion is reported by [`Event::Fetched`] or [`Event::FetchFailed`].
    ///
    /// # Errors
    ///
    /// Fails if the object is unknown to this node.
    pub fn get(&mut self, object: Digest) -> Result<(), ClientError> {
        let located = self
            .catalog
            .get(&object)
            .cloned()
            .ok_or(ClientError::UnknownObject)?;
        self.start_read(located, false);
        self.flush();
        Ok(())
    }

    /// Remembers an object owned by this node's user (e.g. after a restore).
    pub fn remember(&mut self, located: Located) {
        self.catalog.insert(located.placement.object, located);
    }

    /// Handles a message from `from`.
    pub fn handle(&mut self, now: Time, from: NodeId, message: Message) {
        self.now = self.now.max(now);
        self.receive(from, message);
        self.flush();
    }

    /// Advances the clock and runs periodic work.
    pub fn tick(&mut self, now: Time) {
        self.now = self.now.max(now);
        if self.now - self.last_heartbeat >= self.config.heartbeat_every {
            self.last_heartbeat = self.now;
            let others: Vec<NodeId> = self
                .members
                .keys()
                .copied()
                .filter(|n| *n != self.id)
                .collect();
            let bucket = self.bucket();
            let window = self.config.uptime_window;
            let now = self.now;
            for node in others {
                // An announced absence does not count against uptime.
                let away = self.is_away(node);
                if let Some(peer) = self.peers.get_mut(&node)
                    && !away
                {
                    peer.probes.entry(bucket).or_default().0 += 1;
                    peer.probes.retain(|b, _| now.saturating_sub(*b) < window);
                }
                self.send(node, Message::Ping);
            }
        }
        // Peers that never answered (address not known yet when the first
        // probe left) are probed more often until they do.
        let silent: Vec<NodeId> = self
            .peers
            .iter()
            .filter(|(n, p)| **n != self.id && !p.answered && self.now - p.last_probe >= 5 * SECOND)
            .map(|(n, _)| *n)
            .collect();
        for node in silent {
            if let Some(peer) = self.peers.get_mut(&node) {
                peer.last_probe = self.now;
            }
            self.send(node, Message::Ping);
        }
        self.expire();
        if self.now - self.last_audit >= self.config.audit_every {
            self.last_audit = self.now;
            self.audit();
        }
        if self.now - self.last_scan >= self.config.scan_every {
            self.last_scan = self.now;
            self.scan();
        }
        self.flush();
    }

    // ----- plumbing -------------------------------------------------------

    fn send(&mut self, to: NodeId, message: Message) {
        if to == self.id {
            self.loopback.push(message);
        } else {
            self.outbox.push(Output::Send {
                to,
                message: Box::new(message),
            });
        }
    }

    fn emit(&mut self, event: Event) {
        self.outbox.push(Output::Event(event));
    }

    fn flush(&mut self) {
        while !self.loopback.is_empty() {
            let messages = core::mem::take(&mut self.loopback);
            for message in messages {
                self.receive(self.id, message);
            }
        }
    }

    fn request(&mut self, pending: Pending) -> u64 {
        self.next_request += 1;
        self.requests.insert(self.next_request, (pending, self.now));
        self.next_request
    }

    fn free_bytes(&self) -> u64 {
        self.config
            .capacity_bytes
            .saturating_sub(self.store.used_bytes())
    }

    fn unseen_for(&self, node: NodeId) -> Time {
        if node == self.id {
            return 0;
        }
        self.peers
            .get(&node)
            .map_or(Time::MAX, |p| self.now.saturating_sub(p.last_seen))
    }

    fn is_alive(&self, node: NodeId) -> bool {
        self.unseen_for(node) < self.config.absent_after
    }

    fn is_dead(&self, node: NodeId) -> bool {
        // An announced absence postpones the verdict: the delay runs from
        // the announced return.
        let away_until = self.members.get(&node).map_or(0, |m| m.away_until);
        if away_until > 0 {
            let last_seen = self.peers.get(&node).map_or(0, |p| p.last_seen);
            let since = self.now.saturating_sub(last_seen.max(away_until));
            return since >= self.config.dead_after;
        }
        self.unseen_for(node) >= self.config.dead_after
    }

    /// Whether `node` is within an announced absence.
    fn is_away(&self, node: NodeId) -> bool {
        self.members
            .get(&node)
            .is_some_and(|m| self.now < m.away_until)
    }

    fn is_suspect(&self, node: NodeId) -> bool {
        self.peers.get(&node).is_some_and(|p| {
            p.failures >= self.config.suspect_after_failures
                || p.uptime_percent()
                    .is_some_and(|u| u < self.config.reliable_uptime_percent)
        })
    }

    fn bucket(&self) -> Time {
        let size = (self.config.uptime_window / 30).max(1);
        self.now / size * size
    }

    /// Bytes this node hosts for each quota (committed and staged).
    fn local_usage(&self) -> BTreeMap<QuotaId, u64> {
        let mut usage = BTreeMap::new();
        let quota_of = |object: &Digest, epoch: u64| {
            self.objects
                .get(object)
                .filter(|l| l.placement.epoch == epoch)
                .or_else(|| self.staged.get(&(*object, epoch)).map(|(l, _)| l))
                .map(|l| l.placement.quota)
        };
        for key in self.store.keys().unwrap_or_default() {
            if let (Some(quota), Ok(Some(fragment))) =
                (quota_of(&key.object, key.epoch), self.store.get(&key))
            {
                *usage.entry(quota).or_default() += fragment.bytes().len() as u64;
            }
        }
        usage
    }

    /// Whether `from` may upload a new object charged to `placement.quota`:
    /// its own quota, or another's with a valid sponsorship token.
    fn may_charge(&self, from: NodeId, placement: &PlacementRecord) -> bool {
        if self.device_quotas.is_empty() || placement.epoch > 1 {
            return true; // no registry information, or a repair
        }
        let sender = if from == self.id {
            Some(self.config.quota)
        } else {
            self.device_quotas.get(&from).copied()
        };
        let Some(sender) = sender else { return false };
        if sender == placement.quota {
            return true;
        }
        let Some(token) = placement
            .sponsor
            .as_deref()
            .and_then(rednet_core::sponsor::Sponsor::from_bytes)
        else {
            return false;
        };
        let signer = self
            .device_quotas
            .get(&NodeId::from_bytes(token.device))
            .copied();
        token.owner == placement.quota.0
            && token.beneficiary == sender.0
            && signer == Some(placement.quota)
            && token.is_valid(self.now)
    }

    /// Registry-wide usage of `quota`, from every node's latest report.
    #[must_use]
    pub fn usage(&self, quota: QuotaId) -> u64 {
        let others: u64 = self
            .peers
            .iter()
            .filter(|(node, _)| **node != self.id)
            .filter_map(|(_, p)| p.usage.get(&quota))
            .sum();
        others + self.local_usage().get(&quota).copied().unwrap_or(0)
    }

    /// Useful bytes new objects can still take on the network with the
    /// current plan: free space of the reliable nodes not known to be dead,
    /// spread as placement spreads fragments (small nodes limit it).
    #[must_use]
    pub fn writable_bytes(&self) -> u64 {
        let Ok(plan) = self.plan() else {
            return 0;
        };
        let (fragments, tolerated) = match plan.scheme() {
            Scheme::ErasureCoding { data, total } => (total, total - data),
            Scheme::Replication { copies } => (copies, copies.saturating_sub(1)),
        };
        // Short absences do not shrink the disk: last known free space.
        let candidates: Vec<Candidate> = self
            .members
            .values()
            .filter(|m| m.reliable && !self.is_dead(m.node) && !self.is_suspect(m.node))
            .map(|m| Candidate {
                node: m.node,
                domain: m.domain.clone(),
                free_bytes: if m.node == self.id {
                    self.free_bytes()
                } else {
                    self.peers.get(&m.node).map_or(0, |p| p.free_bytes)
                },
            })
            .collect();
        let stripe = placement::stripe_capacity(&candidates, fragments, tolerated.max(1));
        plan.usable_bytes(stripe.saturating_mul(u64::from(fragments)))
    }

    /// Space of `quota` as its user sees it, in useful bytes: `(size, used)`.
    /// The size is the useful share of the raw `limit`, but no more than
    /// what is used plus what the network can still take
    /// ([`Self::writable_bytes`]).
    #[must_use]
    pub fn useful_space(&self, quota: QuotaId, limit: u64) -> (u64, u64) {
        let Ok(plan) = self.plan() else {
            return (0, 0);
        };
        let used = plan.usable_bytes(self.usage(quota));
        let size = plan
            .usable_bytes(limit)
            .min(used.saturating_add(self.writable_bytes()))
            .max(used);
        (size, used)
    }

    /// Sets each user's quota (from the registry). `None` disables quotas.
    pub fn set_quotas(&mut self, quotas: Option<BTreeMap<QuotaId, u64>>) {
        self.quotas = quotas;
    }

    /// Probes a peer now (e.g. its address was just learned).
    pub fn probe(&mut self, node: NodeId) {
        if node != self.id && self.members.contains_key(&node) {
            self.send(node, Message::Ping);
            self.flush();
        }
    }

    /// Tells every member this node's free space and hosted usage now (after
    /// its capacity changed), instead of waiting for the next probe.
    pub fn announce(&mut self) {
        let free_bytes = self.free_bytes();
        let usage: Vec<(QuotaId, u64)> = self.local_usage().into_iter().collect();
        let members: Vec<NodeId> = self
            .members
            .keys()
            .copied()
            .filter(|n| *n != self.id)
            .collect();
        for node in members {
            self.send(
                node,
                Message::Pong {
                    free_bytes,
                    usage: usage.clone(),
                },
            );
        }
        self.flush();
    }

    /// What this node knows of a peer: free space it reported, time since
    /// it was last heard from, and whether it ever answered a probe.
    #[must_use]
    pub fn peer_info(&self, node: NodeId) -> Option<(u64, Time, bool)> {
        self.peers.get(&node).map(|p| {
            (
                p.free_bytes,
                self.now.saturating_sub(p.last_seen),
                p.answered,
            )
        })
    }

    /// Measured uptime of a peer, once enough probes were made.
    #[must_use]
    pub fn uptime_percent(&self, node: NodeId) -> Option<u8> {
        self.peers.get(&node).and_then(PeerState::uptime_percent)
    }

    /// Drops every fragment counted against `quota` (purged member).
    pub fn purge_quota(&mut self, quota: QuotaId) {
        let purged: BTreeSet<Digest> = self
            .objects
            .values()
            .chain(self.staged.values().map(|(l, _)| l))
            .filter(|l| l.placement.quota == quota)
            .map(|l| l.placement.object)
            .collect();
        for key in self.store.keys().unwrap_or_default() {
            if purged.contains(&key.object) {
                let _ = self.store.remove(&key);
            }
        }
        self.objects.retain(|o, _| !purged.contains(o));
        self.staged.retain(|(o, _), _| !purged.contains(o));
        self.catalog.retain(|o, _| !purged.contains(o));
    }

    fn placement_candidates(&self) -> Vec<Candidate> {
        self.members
            .values()
            .filter(|m| m.reliable && self.is_alive(m.node) && !self.is_suspect(m.node))
            .map(|m| Candidate {
                node: m.node,
                domain: m.domain.clone(),
                free_bytes: if m.node == self.id {
                    self.free_bytes()
                } else {
                    self.peers.get(&m.node).map_or(0, |p| p.free_bytes)
                },
            })
            .collect()
    }

    /// Chooses holders for `count` fragments of `manifest`, avoiding `keep`.
    fn choose(
        &self,
        manifest: &Manifest,
        count: usize,
        keep: &[NodeId],
    ) -> Result<Vec<NodeId>, ClientError> {
        let tolerated = match manifest.scheme() {
            Scheme::ErasureCoding { data, total } => total - data,
            Scheme::Replication { copies } => copies.saturating_sub(1),
        };
        let placement = placement::place(
            Request {
                object: manifest.id(),
                fragments: u16::try_from(count).unwrap_or(u16::MAX),
                fragment_len: manifest.fragment_len(),
                max_per_domain: tolerated.max(1),
                already_placed: keep,
            },
            &self.placement_candidates(),
        )?;
        Ok(placement.nodes)
    }

    fn data_count(manifest: &Manifest) -> usize {
        match manifest.scheme() {
            Scheme::ErasureCoding { data, .. } => usize::from(data),
            Scheme::Replication { .. } => 1,
        }
    }

    // ----- message handling ----------------------------------------------

    fn receive(&mut self, from: NodeId, message: Message) {
        if let Some(peer) = self.peers.get_mut(&from) {
            peer.last_seen = self.now;
        }
        match message {
            Message::Ping => {
                let free_bytes = self.free_bytes();
                let usage = self.local_usage().into_iter().collect();
                self.send(from, Message::Pong { free_bytes, usage });
            }
            Message::Pong { free_bytes, usage } => {
                let bucket = self.bucket();
                if let Some(peer) = self.peers.get_mut(&from) {
                    peer.free_bytes = free_bytes;
                    peer.usage = usage.into_iter().collect();
                    peer.answered = true;
                    let probe = peer.probes.entry(bucket).or_default();
                    probe.1 = (probe.1 + 1).min(probe.0);
                }
            }
            Message::Store { located, fragment } => self.on_store(from, located, fragment),
            Message::Stored {
                object,
                epoch,
                index,
            } => self.on_stored(from, object, epoch, index),
            Message::StoreRefused {
                object,
                epoch,
                index,
                reason,
            } => {
                self.on_refused(from, object, epoch, index, reason);
            }
            Message::Commit(located) => self.on_commit(from, located),
            Message::Version { object, epoch, tag } => self.on_version(from, object, epoch, tag),
            Message::Locate { object } => {
                if let Some(located) = self
                    .objects
                    .get(&object)
                    .or_else(|| self.catalog.get(&object))
                {
                    let located = located.clone();
                    self.send(from, Message::Commit(located));
                }
            }
            Message::Fetch {
                request,
                object,
                index,
            } => {
                let fragment = self.fragment(object, index);
                self.send(from, Message::FetchReply { request, fragment });
            }
            Message::FetchReply { request, fragment } => self.on_fetch_reply(request, fragment),
            Message::Challenge {
                request,
                object,
                index,
                chunk,
            } => {
                let proof = self
                    .fragment(object, index)
                    .and_then(|f| proof::prove(f.bytes(), chunk).ok());
                self.send(from, Message::ChallengeReply { request, proof });
            }
            Message::PutRecord { request, record } => {
                self.keep_record(record);
                if request != 0 {
                    self.send(from, Message::RecordAck { request });
                }
            }
            Message::RecordAck { request } => self.on_record_answer(request, None),
            Message::GetRecords { request, id } => {
                let records = self.records.get(&id).cloned().unwrap_or_default();
                self.send(from, Message::RecordsReply { request, records });
            }
            Message::RecordsReply { request, records } => {
                self.on_record_answer(request, Some(records))
            }
            Message::Release { object, early } => self.on_release(from, object, early.as_deref()),
            Message::ChallengeReply { request, proof } => {
                self.on_challenge_reply(request, proof.as_deref())
            }
        }
    }

    /// Committed fragment `index` of `object`, if held.
    fn fragment(&self, object: Digest, index: u16) -> Option<Fragment> {
        let located = self.objects.get(&object)?;
        let key = SlotKey {
            object,
            epoch: located.placement.epoch,
            index,
        };
        self.store.get(&key).ok().flatten()
    }

    fn on_store(&mut self, from: NodeId, located: Located, fragment: Fragment) {
        let object = located.placement.object;
        let epoch = located.placement.epoch;
        let index = fragment.index();
        let refuse = |reason| Message::StoreRefused {
            object,
            epoch,
            index,
            reason,
        };
        let valid = located.manifest.registry() == self.config.registry
            && located.manifest.id() == object
            && located.placement.holders.len() == located.manifest.fragment_digests().len()
            && located.placement.holders.get(usize::from(index)) == Some(&self.id)
            && located.manifest.is_intact(&fragment);
        if !valid {
            self.send(from, refuse(Refusal::Invalid));
            return;
        }
        let key = SlotKey {
            object,
            epoch,
            index,
        };
        let already = self.store.get(&key).ok().flatten().is_some();
        // Repairs and re-encodings of existing objects never count as new usage.
        let existing = self.objects.contains_key(&object);
        if !already
            && !existing
            && let Some(quotas) = &self.quotas
        {
            if !self.may_charge(from, &located.placement) {
                self.send(from, refuse(Refusal::QuotaExceeded));
                return;
            }
            let limit = quotas.get(&located.placement.quota).copied().unwrap_or(0);
            // The whole object counts, not only this host's fragment.
            let object_cost =
                located.manifest.fragment_len() * located.manifest.fragment_digests().len() as u64;
            let needed = self.usage(located.placement.quota) + object_cost;
            if needed > limit {
                self.send(from, refuse(Refusal::QuotaExceeded));
                return;
            }
        }
        if !already && fragment.bytes().len() as u64 > self.free_bytes() {
            self.send(from, refuse(Refusal::Full));
            return;
        }
        if self.store.put(key, fragment).is_err() {
            self.send(from, refuse(Refusal::Full));
            return;
        }
        self.staged.insert((object, epoch), (located, self.now));
        self.send(
            from,
            Message::Stored {
                object,
                epoch,
                index,
            },
        );
    }

    fn on_stored(&mut self, from: NodeId, object: Digest, epoch: u64, index: u16) {
        if let Some(upload) = self.uploads.get_mut(&object)
            && upload.located.placement.epoch == epoch
            && upload.located.placement.holders.get(usize::from(index)) == Some(&from)
        {
            upload.pending.remove(&index);
            if upload.pending.is_empty()
                && let Some(upload) = self.uploads.remove(&object)
            {
                self.commit_everywhere(&upload.located, &[]);
                self.catalog.insert(object, upload.located);
                self.emit(Event::Durable { object });
            }
            return;
        }
        let Some(repair) = self.repairs.get_mut(&object) else {
            return;
        };
        let RepairPhase::Storing { next, pending, .. } = &mut repair.phase else {
            return;
        };
        if next.placement.epoch != epoch
            || next.placement.holders.get(usize::from(index)) != Some(&from)
        {
            return;
        }
        pending.remove(&index);
        if pending.is_empty()
            && let Some(repair) = self.repairs.remove(&object)
            && let RepairPhase::Storing { next, previous, .. } = repair.phase
        {
            self.commit_everywhere(&next, &previous);
            match repair.kind {
                RepairKind::Rebuild { .. } => self.emit(Event::Repaired {
                    object,
                    epoch: next.placement.epoch,
                }),
                RepairKind::Reencode { scheme } => self.emit(Event::Reencoded { object, scheme }),
            }
        }
    }

    fn on_refused(
        &mut self,
        from: NodeId,
        object: Digest,
        epoch: u64,
        index: u16,
        reason: Refusal,
    ) {
        if let Some(upload) = self.uploads.get(&object)
            && upload.located.placement.epoch == epoch
            && upload.located.placement.holders.get(usize::from(index)) == Some(&from)
        {
            if reason == Refusal::QuotaExceeded {
                self.uploads.remove(&object);
                self.emit(Event::QuotaExceeded { object });
            } else {
                self.retry_upload(object);
            }
            return;
        }
        if let Some(repair) = self.repairs.get(&object)
            && matches!(&repair.phase, RepairPhase::Storing { next, .. } if next.placement.epoch == epoch)
        {
            // Abandon; the next scan will choose other nodes.
            self.repairs.remove(&object);
        }
    }

    /// Sends a commit to every holder (old and new) and the owner.
    fn commit_everywhere(&mut self, located: &Located, previous: &[NodeId]) {
        let mut recipients: BTreeSet<NodeId> = located.placement.holders.iter().copied().collect();
        recipients.extend(previous.iter().copied());
        recipients.insert(located.placement.owner);
        for node in recipients {
            self.send(node, Message::Commit(located.clone()));
        }
    }

    fn on_commit(&mut self, from: NodeId, located: Located) {
        let object = located.placement.object;
        if located.manifest.registry() != self.config.registry
            || located.manifest.id() != object
            || located.placement.holders.len() != located.manifest.fragment_digests().len()
        {
            return;
        }
        // Owner side: track the latest placement of our own objects.
        if let Some(known) = self.catalog.get(&object)
            && located.is_newer_than(known)
        {
            self.catalog.insert(object, located.clone());
            if self
                .reads
                .get(&object)
                .is_some_and(|r| !r.got.is_empty() || r.located_again)
            {
                self.start_read(located.clone(), true);
            }
        }
        let current = self.objects.get(&object).cloned();
        if let Some(current) = &current {
            if *current == located {
                return;
            }
            if !located.is_newer_than(current) {
                // The sender is behind: bring it up to date.
                self.send(from, Message::Commit(current.clone()));
                return;
            }
        }
        let mine: Vec<u16> = located.placement.indices_of(self.id).collect();
        let staged = self.staged.contains_key(&(object, located.placement.epoch));
        if current.is_none() && !staged && mine.is_empty() {
            return;
        }
        let epoch = located.placement.epoch;
        for index in &mine {
            let key = SlotKey {
                object,
                epoch,
                index: *index,
            };
            if self.store.get(&key).ok().flatten().is_some() {
                continue;
            }
            // Unchanged slot: promote the fragment from the previous epoch.
            let promoted = current.as_ref().and_then(|c| {
                let old = SlotKey {
                    object,
                    epoch: c.placement.epoch,
                    index: *index,
                };
                self.store.get(&old).ok().flatten()
            });
            match promoted {
                Some(fragment) if located.manifest.is_intact(&fragment) => {
                    let _ = self.store.put(key, fragment);
                }
                _ => {
                    self.missing.insert((object, *index));
                }
            }
        }
        for key in self.store.keys().unwrap_or_default() {
            if key.object == object
                && (key.epoch != epoch || !mine.contains(&key.index))
                && key.epoch <= epoch
            {
                let _ = self.store.remove(&key);
            }
        }
        self.staged.retain(|(o, e), _| *o != object || *e > epoch);
        let still_missing: BTreeSet<u16> = mine
            .iter()
            .copied()
            .filter(|i| !self.has(object, epoch, *i))
            .collect();
        self.missing
            .retain(|(o, i)| *o != object || still_missing.contains(i));
        if mine.is_empty() {
            self.objects.remove(&object);
            self.committed_at.remove(&object);
        } else {
            self.committed_at.entry(object).or_insert(self.now);
            self.objects.insert(object, located);
        }
    }

    fn has(&self, object: Digest, epoch: u64, index: u16) -> bool {
        self.store
            .get(&SlotKey {
                object,
                epoch,
                index,
            })
            .ok()
            .flatten()
            .is_some()
    }

    fn on_version(&mut self, from: NodeId, object: Digest, epoch: u64, tag: [u8; 32]) {
        let Some(current) = self
            .objects
            .get(&object)
            .or_else(|| self.catalog.get(&object))
        else {
            return;
        };
        let mine = (
            current.placement.epoch,
            current.placement.tag(&current.manifest),
        );
        if mine > (epoch, tag) {
            let current = current.clone();
            self.send(from, Message::Commit(current));
        } else if mine < (epoch, tag) {
            let (epoch, tag) = mine;
            self.send(from, Message::Version { object, epoch, tag });
        }
    }

    fn on_fetch_reply(&mut self, request: u64, fragment: Option<Fragment>) {
        let Some((pending, _)) = self.requests.remove(&request) else {
            return;
        };
        let Some(fragment) = fragment else { return };
        match pending {
            Pending::ReadFetch { object } => {
                let Some(read) = self.reads.get_mut(&object) else {
                    return;
                };
                if !read.located.manifest.is_intact(&fragment) {
                    return;
                }
                read.got.insert(fragment.index(), fragment);
                if read.got.len() >= Self::data_count(&read.located.manifest)
                    && let Some(read) = self.reads.remove(&object)
                {
                    self.emit(Event::Fetched {
                        manifest: read.located.manifest,
                        fragments: read.got.into_values().collect(),
                    });
                }
            }
            Pending::RepairFetch { object } => {
                let Some(repair) = self.repairs.get_mut(&object) else {
                    return;
                };
                let RepairPhase::Collecting { collected } = &mut repair.phase else {
                    return;
                };
                if !repair.located.manifest.is_intact(&fragment) {
                    return;
                }
                collected.insert(fragment.index(), fragment);
                if collected.len() >= Self::data_count(&repair.located.manifest) {
                    self.advance_repair(object);
                }
            }
            Pending::Audit { .. } | Pending::RecordPut { .. } | Pending::RecordGet { .. } => {}
        }
    }

    fn on_challenge_reply(&mut self, request: u64, proof: Option<&[u8]>) {
        let Some((
            Pending::Audit {
                holder,
                object,
                index,
                chunk,
                digest,
            },
            _,
        )) = self.requests.remove(&request)
        else {
            return;
        };
        let passed = proof.is_some_and(|p| proof::verify(digest, chunk, p));
        if let Some(peer) = self.peers.get_mut(&holder) {
            if passed {
                peer.failures = 0;
            } else {
                peer.failures += 1;
            }
        }
        if !passed {
            self.missing.insert((object, index));
            self.emit(Event::AuditFailed {
                peer: holder,
                object,
                index,
            });
        }
    }

    // ----- client ---------------------------------------------------------

    fn send_upload(&mut self, upload: &Upload, only: Option<&BTreeSet<u16>>) {
        for index in &upload.pending {
            if only.is_some_and(|set| !set.contains(index)) {
                continue;
            }
            let i = usize::from(*index);
            let (Some(holder), Some(fragment)) = (
                upload.located.placement.holders.get(i),
                upload.fragments.get(i),
            ) else {
                continue;
            };
            self.send(
                *holder,
                Message::Store {
                    located: upload.located.clone(),
                    fragment: fragment.clone(),
                },
            );
        }
    }

    /// Moves the pending fragments of an upload to other nodes.
    fn retry_upload(&mut self, object: Digest) {
        let Some(mut upload) = self.uploads.remove(&object) else {
            return;
        };
        // Holders that still answer probes are slow, not gone (e.g. a
        // throttled relay): wait longer and resend, rather than give up or
        // move the fragments, as long as staged fragments are kept.
        let slow = upload.pending.iter().all(|i| {
            upload
                .located
                .placement
                .holders
                .get(usize::from(*i))
                .is_some_and(|h| self.is_alive(*h))
        });
        if slow && self.now - upload.first < self.config.stage_ttl / 2 {
            upload.wait = (upload.wait * 2).min(MAX_UPLOAD_WAIT);
            upload.started = self.now;
            self.send_upload(&upload, None);
            self.uploads.insert(object, upload);
            return;
        }
        if upload.attempts >= 3 {
            self.emit(Event::PutFailed { object });
            return;
        }
        upload.attempts += 1;
        upload.started = self.now;
        let failed: Vec<NodeId> = upload
            .pending
            .iter()
            .filter_map(|i| {
                upload
                    .located
                    .placement
                    .holders
                    .get(usize::from(*i))
                    .copied()
            })
            .collect();
        let keep: Vec<NodeId> = upload
            .located
            .placement
            .holders
            .iter()
            .zip(0u16..)
            .filter(|(_, i)| !upload.pending.contains(i))
            .map(|(n, _)| *n)
            .chain(failed.iter().copied())
            .collect();
        let Ok(replacements) = self.choose(&upload.located.manifest, upload.pending.len(), &keep)
        else {
            self.emit(Event::PutFailed { object });
            return;
        };
        for (index, node) in upload.pending.iter().zip(replacements) {
            if let Some(slot) = upload
                .located
                .placement
                .holders
                .get_mut(usize::from(*index))
            {
                *slot = node;
            }
        }
        self.send_upload(&upload, None);
        self.uploads.insert(object, upload);
    }

    fn start_read(&mut self, located: Located, located_again: bool) {
        let object = located.placement.object;
        for (holder, index) in located.placement.holders.iter().zip(0u16..) {
            let request = self.request(Pending::ReadFetch { object });
            self.send(
                *holder,
                Message::Fetch {
                    request,
                    object,
                    index,
                },
            );
        }
        self.reads.insert(
            object,
            Read {
                located,
                got: BTreeMap::new(),
                started: self.now,
                located_again,
            },
        );
    }

    // ----- periodic work ---------------------------------------------------

    fn expire(&mut self) {
        let now = self.now;
        let timeout = self.config.request_timeout;
        self.requests.retain(|_, (_, sent)| now - *sent < timeout);

        let late: Vec<Digest> = self
            .uploads
            .iter()
            .filter(|(_, u)| now - u.started >= u.wait)
            .map(|(o, _)| *o)
            .collect();
        for object in late {
            self.retry_upload(object);
        }

        let late: Vec<Digest> = self
            .reads
            .iter()
            .filter(|(_, r)| now - r.started >= timeout)
            .map(|(o, _)| *o)
            .collect();
        for object in late {
            let Some(read) = self.reads.remove(&object) else {
                continue;
            };
            if read.located_again {
                self.emit(Event::FetchFailed { object });
            } else {
                // Placement may have changed while we were away: ask around.
                let members: Vec<NodeId> = self
                    .members
                    .keys()
                    .copied()
                    .filter(|n| *n != self.id)
                    .collect();
                for node in members {
                    self.send(node, Message::Locate { object });
                }
                self.reads.insert(
                    object,
                    Read {
                        started: now,
                        located_again: true,
                        ..read
                    },
                );
            }
        }

        self.repairs.retain(|_, r| now - r.started < 3 * timeout);

        let late: Vec<Digest> = self
            .record_ops
            .iter()
            .filter(|(_, op)| now - op.started >= timeout)
            .map(|(id, _)| *id)
            .collect();
        for id in late {
            let Some(op) = self.record_ops.remove(&id) else {
                continue;
            };
            if op.write {
                self.emit(Event::RecordFailed { id });
            } else {
                // Answer with what arrived: an unreachable holder must not
                // make a directory unreadable.
                let mut all = op.records;
                all.extend(self.records.get(&id).cloned().unwrap_or_default());
                self.emit(Event::Records {
                    id,
                    records: record::frontier(all),
                });
            }
        }

        let ttl = self.config.stage_ttl;
        let stale: Vec<(Digest, u64)> = self
            .staged
            .iter()
            .filter(|(_, (_, at))| now - *at >= ttl)
            .map(|(k, _)| *k)
            .collect();
        for (object, epoch) in stale {
            self.staged.remove(&(object, epoch));
            let committed = self.objects.get(&object).map(|l| l.placement.epoch);
            if committed != Some(epoch) {
                for key in self.store.keys().unwrap_or_default() {
                    if key.object == object && key.epoch == epoch {
                        let _ = self.store.remove(&key);
                    }
                }
            }
        }
    }

    fn audit(&mut self) {
        let targets: Vec<(Digest, u16, NodeId, Digest, u64)> = self
            .objects
            .values()
            .flat_map(|l| {
                l.placement
                    .holders
                    .iter()
                    .zip(0u16..)
                    .filter(|(h, _)| **h != self.id)
                    .filter_map(|(h, i)| {
                        let digest = *l.manifest.fragment_digests().get(usize::from(i))?;
                        Some((l.placement.object, i, *h, digest, l.manifest.fragment_len()))
                    })
            })
            .filter(|(_, _, h, _, _)| self.is_alive(*h))
            .collect();
        if targets.is_empty() {
            return;
        }
        let pick = usize::try_from(self.rng.below(targets.len() as u64)).unwrap_or(0);
        let Some(&(object, index, holder, digest, len)) = targets.get(pick) else {
            return;
        };
        let chunk = self.rng.below(proof::chunk_count(len));
        let request = self.request(Pending::Audit {
            holder,
            object,
            index,
            chunk,
            digest,
        });
        self.send(
            holder,
            Message::Challenge {
                request,
                object,
                index,
                chunk,
            },
        );
    }

    /// Pushes the records this node holds to the other holders.
    fn sync_records(&mut self) {
        let ids: Vec<Digest> = self.records.keys().copied().collect();
        for id in ids {
            let holders = self.record_holders(id);
            let versions = self.records.get(&id).cloned().unwrap_or_default();
            let me = self.id;
            for holder in holders.into_iter().filter(|h| *h != me) {
                for record in &versions {
                    self.send(
                        holder,
                        Message::PutRecord {
                            request: 0,
                            record: record.clone(),
                        },
                    );
                }
            }
        }
    }

    /// Whether `node` is still a reliable registry member (not leaving, not
    /// retired). Fragments on other nodes migrate while they are reachable.
    fn is_storage_member(&self, node: NodeId) -> bool {
        self.members.is_empty() || self.members.get(&node).is_some_and(|m| m.reliable)
    }

    /// When this node holds more than its capacity (it was reduced), its
    /// fragments are handed to repair, one object per scan, until it fits.
    /// Whether enough nodes have room for the fragments of `located`
    /// re-encoded with `scheme` (no point starting a re-encoding otherwise).
    fn can_host(&self, located: &Located, scheme: Scheme) -> bool {
        let (data, total) = match scheme {
            Scheme::ErasureCoding { data, total } => (u64::from(data), usize::from(total)),
            Scheme::Replication { copies } => (1, usize::from(copies)),
        };
        // Sealed size ≈ fragment length × current data fragments.
        let sealed = located.manifest.fragment_len() * Self::data_count(&located.manifest) as u64;
        let fragment_len = sealed.div_ceil(data.max(1));
        self.placement_candidates()
            .iter()
            .filter(|c| c.free_bytes >= fragment_len)
            .count()
            >= total
    }

    /// Scheme for the reachable nodes, when the `lost` fragments of
    /// `located` cannot be rebuilt on other nodes.
    fn fallback_scheme(&self, located: &Located, lost: &BTreeSet<u16>) -> Option<Scheme> {
        let fragment_len = located.manifest.fragment_len();
        let candidates = self.placement_candidates();
        let spare = candidates
            .iter()
            .filter(|c| {
                c.free_bytes >= fragment_len && !located.placement.holders.contains(&c.node)
            })
            .count();
        if spare >= lost.len() {
            return None;
        }
        let reachable = u16::try_from(candidates.len()).unwrap_or(u16::MAX);
        let scheme = self.config.policy.plan(reachable).ok()?.scheme();
        (scheme != located.manifest.scheme() && self.can_host(located, scheme)).then_some(scheme)
    }

    fn shed_excess(&mut self) {
        if self.store.used_bytes() <= self.config.capacity_bytes
            || self.repairs.len() >= self.config.max_concurrent_repairs
        {
            return;
        }
        let me = self.id;
        let candidate = self
            .objects
            .values()
            .find(|l| {
                !self.repairs.contains_key(&l.placement.object) && l.placement.holders.contains(&me)
            })
            .cloned();
        let Some(located) = candidate else { return };
        let lost: BTreeSet<u16> = located.placement.indices_of(me).collect();
        // This node still holds its fragments and provides them to the
        // repair; the new placement leaves it out (it has no free space).
        let good: Vec<(u16, NodeId)> = located
            .placement
            .holders
            .iter()
            .zip(0u16..)
            .filter(|(h, _)| **h != me && self.is_alive(**h))
            .map(|(h, i)| (i, *h))
            .collect();
        let fragment_len = located.manifest.fragment_len();
        let spare = self
            .placement_candidates()
            .iter()
            .any(|c| c.free_bytes >= fragment_len && !located.placement.holders.contains(&c.node));
        let kind = if spare {
            RepairKind::Rebuild { lost }
        } else {
            // Every node already holds this object: spread it over one node less.
            let others = u16::try_from(
                located
                    .placement
                    .holders
                    .iter()
                    .filter(|h| **h != me)
                    .count(),
            )
            .unwrap_or(0);
            match self.config.policy.plan(others) {
                Ok(plan) if plan.scheme() != located.manifest.scheme() => RepairKind::Reencode {
                    scheme: plan.scheme(),
                },
                _ => return,
            }
        };
        self.start_repair(located, kind, &good);
    }

    fn scan(&mut self) {
        self.sync_records();
        self.shed_excess();
        let target = self.plan().ok().map(|p| p.scheme());
        let objects: Vec<Located> = self.objects.values().cloned().collect();
        for located in objects {
            let object = located.placement.object;
            // Anti-entropy with the other holders.
            let (epoch, tag) = (
                located.placement.epoch,
                located.placement.tag(&located.manifest),
            );
            let others: BTreeSet<NodeId> = located
                .placement
                .holders
                .iter()
                .copied()
                .filter(|h| *h != self.id)
                .collect();
            for holder in others {
                self.send(holder, Message::Version { object, epoch, tag });
            }

            if self.repairs.contains_key(&object)
                || self.repairs.len() >= self.config.max_concurrent_repairs
            {
                continue;
            }
            let k = Self::data_count(&located.manifest);
            let mut lost = BTreeSet::new();
            let mut absent = BTreeSet::new();
            for (holder, index) in located.placement.holders.iter().zip(0u16..) {
                if self.is_dead(*holder)
                    || self.is_suspect(*holder)
                    || !self.is_storage_member(*holder)
                    || self.missing.contains(&(object, index))
                {
                    lost.insert(index);
                } else if !self.is_alive(*holder) {
                    absent.insert(index);
                }
            }
            let healthy = located.placement.holders.len() - lost.len() - absent.len();
            if healthy <= k {
                lost.extend(absent.iter().copied());
            }
            let good: Vec<(u16, NodeId)> = located
                .placement
                .holders
                .iter()
                .zip(0u16..)
                .filter(|(_, i)| !lost.contains(i))
                .map(|(h, i)| (i, *h))
                .collect();
            let leader = good
                .iter()
                .map(|(_, h)| *h)
                .max_by_key(|h| placement::score(object, *h));
            if leader != Some(self.id) {
                continue;
            }
            let kind = match target {
                Some(scheme)
                    if scheme != located.manifest.scheme() && self.can_host(&located, scheme) =>
                {
                    RepairKind::Reencode { scheme }
                }
                _ if !lost.is_empty() => match self.fallback_scheme(&located, &lost) {
                    // No room to rebuild in place (some nodes are away):
                    // spread the object over the nodes that can be reached.
                    Some(scheme) => RepairKind::Reencode { scheme },
                    None => RepairKind::Rebuild { lost },
                },
                _ => continue,
            };
            self.start_repair(located, kind, &good);
        }
    }

    fn start_repair(&mut self, located: Located, kind: RepairKind, good: &[(u16, NodeId)]) {
        let object = located.placement.object;
        let epoch = located.placement.epoch;
        let mut collected = BTreeMap::new();
        for index in located.placement.indices_of(self.id) {
            if let Ok(Some(fragment)) = self.store.get(&SlotKey {
                object,
                epoch,
                index,
            }) && located.manifest.is_intact(&fragment)
            {
                collected.insert(index, fragment);
            }
        }
        let k = Self::data_count(&located.manifest);
        self.repairs.insert(
            object,
            Repair {
                located,
                kind,
                phase: RepairPhase::Collecting { collected },
                started: self.now,
            },
        );
        let enough = self.repairs.get(&object).is_some_and(
            |r| matches!(&r.phase, RepairPhase::Collecting { collected } if collected.len() >= k),
        );
        if enough {
            self.advance_repair(object);
            return;
        }
        for (index, holder) in good {
            if *holder == self.id {
                continue;
            }
            let request = self.request(Pending::RepairFetch { object });
            self.send(
                *holder,
                Message::Fetch {
                    request,
                    object,
                    index: *index,
                },
            );
        }
    }

    /// Enough fragments collected: rebuild or re-encode, then stage.
    fn advance_repair(&mut self, object: Digest) {
        let Some(mut repair) = self.repairs.remove(&object) else {
            return;
        };
        let RepairPhase::Collecting { collected } = &repair.phase else {
            return;
        };
        let collected: Vec<Fragment> = collected.values().cloned().collect();
        let previous = repair.located.placement.holders.clone();
        let staged = match &repair.kind {
            RepairKind::Rebuild { lost } => self.plan_rebuild(&repair.located, lost, &collected),
            RepairKind::Reencode { scheme } => {
                self.plan_reencode(&repair.located, *scheme, &collected)
            }
        };
        let Some((next, fragments, pending)) = staged else {
            return;
        };
        for index in &pending {
            let i = usize::from(*index);
            if let (Some(holder), Some(fragment)) =
                (next.placement.holders.get(i), fragments.get(i))
            {
                self.send(
                    *holder,
                    Message::Store {
                        located: next.clone(),
                        fragment: fragment.clone(),
                    },
                );
            }
        }
        repair.phase = RepairPhase::Storing {
            next: Box::new(next),
            pending,
            previous,
        };
        repair.started = self.now;
        self.repairs.insert(object, repair);
    }

    fn plan_rebuild(
        &self,
        located: &Located,
        lost: &BTreeSet<u16>,
        collected: &[Fragment],
    ) -> Option<(Located, Vec<Fragment>, BTreeSet<u16>)> {
        let fragments = rebuild(&located.manifest, collected).ok()?;
        let keep: Vec<NodeId> = located
            .placement
            .holders
            .iter()
            .zip(0u16..)
            .filter(|(_, i)| !lost.contains(i))
            .map(|(h, _)| *h)
            .collect();
        let replacements = self.choose(&located.manifest, lost.len(), &keep).ok()?;
        let mut next = located.clone();
        next.placement.epoch += 1;
        for (index, node) in lost.iter().zip(replacements) {
            *next.placement.holders.get_mut(usize::from(*index))? = node;
        }
        Some((next, fragments, lost.clone()))
    }

    fn plan_reencode(
        &self,
        located: &Located,
        scheme: Scheme,
        collected: &[Fragment],
    ) -> Option<(Located, Vec<Fragment>, BTreeSet<u16>)> {
        let (manifest, fragments) = reencode(&located.manifest, collected, scheme).ok()?;
        let holders = self.choose(&manifest, fragments.len(), &[]).ok()?;
        let pending = (0..u16::try_from(fragments.len()).ok()?).collect();
        let next = Located {
            manifest,
            placement: PlacementRecord {
                object: located.placement.object,
                epoch: located.placement.epoch + 1,
                holders,
                owner: located.placement.owner,
                quota: located.placement.quota,
                sponsor: located.placement.sponsor.clone(),
            },
        };
        Some((next, fragments, pending))
    }
}
