//! Deterministic simulation of a rednet registry (`docs/design.md` §13).
//!
//! Dozens of [`Node`]s exchange messages through a simulated network with
//! random latencies, driven by a single seed: a failing scenario replays
//! identically. Nodes can crash, come back, lose their disk, have their
//! fragments corrupted or silently drop what they store.
//!
//! [`Sim::readable`] is an omniscient oracle: it gathers every committed
//! fragment from every running node and checks that the object can still be
//! decrypted. Scenarios assert the central invariant: as long as failures
//! stay below the configured threshold, no data is lost.

use std::cmp::Reverse;
use std::collections::{BTreeMap, BinaryHeap};

use rednet_core::object::{self, Digest, Fragment, ObjectKey, RegistryId};
use rednet_core::placement::{FailureDomain, NodeId};
use rednet_core::record::Record;
use rednet_core::redundancy::RedundancyPolicy;
use rednet_node::{
    Event, Located, MemStore, Member, Message, Node, NodeConfig, Output, QuotaId, SlotKey, Store,
    StoreError, Time,
};

/// Registry every simulated node belongs to.
pub const REGISTRY: RegistryId = RegistryId::from_bytes([0x5e; 32]);

/// Simulated time step.
pub const STEP: Time = 250;

/// Why a simulated upload failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PutError {
    /// The owner's quota is exhausted.
    QuotaExceeded,
    /// The upload did not complete.
    Failed,
}

/// Store that can pretend to keep fragments while dropping them (cheater).
#[derive(Debug, Default)]
pub struct SimStore {
    inner: MemStore,
    black_hole: bool,
    pretended: u64,
}

impl Store for SimStore {
    fn put(&mut self, key: SlotKey, fragment: Fragment) -> Result<(), StoreError> {
        if self.black_hole {
            self.pretended += fragment.bytes().len() as u64;
            return Ok(());
        }
        self.inner.put(key, fragment)
    }

    fn get(&self, key: &SlotKey) -> Result<Option<Fragment>, StoreError> {
        self.inner.get(key)
    }

    fn remove(&mut self, key: &SlotKey) -> Result<(), StoreError> {
        self.inner.remove(key)
    }

    fn keys(&self) -> Result<Vec<SlotKey>, StoreError> {
        self.inner.keys()
    }

    fn used_bytes(&self) -> u64 {
        self.inner.used_bytes() + self.pretended
    }
}

/// Node configuration with timings compressed for simulation.
#[must_use]
pub fn sim_config(policy: RedundancyPolicy) -> NodeConfig {
    NodeConfig {
        policy,
        capacity_bytes: 1 << 30,
        heartbeat_every: 1_000,
        absent_after: 10_000,
        dead_after: 60_000,
        audit_every: 1_000,
        scan_every: 5_000,
        request_timeout: 3_000,
        stage_ttl: 30_000,
        max_concurrent_repairs: 8,
        suspect_after_failures: 3,
        uptime_window: 600_000,
        retention_min: 60_000,
        ..NodeConfig::new(REGISTRY)
    }
}

struct SimNode {
    node: Node<SimStore>,
    member: Member,
    up: bool,
    quota: QuotaId,
}

#[derive(PartialEq, Eq, PartialOrd, Ord)]
struct InFlight {
    at: Time,
    seq: u64,
    from: NodeId,
    to: NodeId,
    message: MessageOrd,
}

/// Wrapper giving messages a (meaningless but total) order for the heap;
/// ties are already broken by `seq`.
struct MessageOrd(Message);

impl PartialEq for MessageOrd {
    fn eq(&self, _: &Self) -> bool {
        true
    }
}
impl Eq for MessageOrd {}
impl PartialOrd for MessageOrd {
    fn partial_cmp(&self, other: &Self) -> Option<core::cmp::Ordering> {
        Some(self.cmp(other))
    }
}
impl Ord for MessageOrd {
    fn cmp(&self, _: &Self) -> core::cmp::Ordering {
        core::cmp::Ordering::Equal
    }
}

/// A simulated registry.
pub struct Sim {
    seed: u64,
    rng: u64,
    now: Time,
    seq: u64,
    policy: RedundancyPolicy,
    nodes: BTreeMap<NodeId, SimNode>,
    queue: BinaryHeap<Reverse<InFlight>>,
    events: Vec<(NodeId, Event)>,
    plaintexts: BTreeMap<Digest, Vec<u8>>,
    key: ObjectKey,
    next_node: u32,
    /// Extra delay of fragment transfers to each slow node.
    slow: BTreeMap<NodeId, Time>,
}

impl Sim {
    /// Creates an empty registry driven by `seed`.
    #[must_use]
    pub fn new(seed: u64, policy: RedundancyPolicy) -> Self {
        Self {
            seed,
            rng: seed ^ 0x9e37_79b9_7f4a_7c15,
            now: 0,
            seq: 0,
            policy,
            nodes: BTreeMap::new(),
            queue: BinaryHeap::new(),
            events: Vec::new(),
            plaintexts: BTreeMap::new(),
            key: ObjectKey::from_bytes([0x42; 32]),
            next_node: 0,
            slow: BTreeMap::new(),
        }
    }

    /// Seed of this run, to replay a failure.
    #[must_use]
    pub fn seed(&self) -> u64 {
        self.seed
    }

    /// Current simulated time.
    #[must_use]
    pub fn now(&self) -> Time {
        self.now
    }

    fn random(&mut self) -> u64 {
        // splitmix64
        self.rng = self.rng.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.rng;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    /// Random number in `0..bound`.
    pub fn below(&mut self, bound: u64) -> u64 {
        if bound == 0 { 0 } else { self.random() % bound }
    }

    /// Adds a node in `domain`; reliable nodes store fragments.
    pub fn add_node(&mut self, domain: &str, reliable: bool) -> NodeId {
        self.next_node += 1;
        let mut bytes = [0; 32];
        bytes[..4].copy_from_slice(&self.next_node.to_be_bytes());
        bytes[4..12].copy_from_slice(&self.seed.to_be_bytes());
        let id = NodeId::from_bytes(bytes);
        let member = Member {
            node: id,
            domain: FailureDomain::new(domain),
            reliable,
            away_until: 0,
        };
        let node = self.fresh_node(id);
        self.nodes.insert(
            id,
            SimNode {
                node,
                member,
                up: true,
                quota: QuotaId(*id.as_bytes()),
            },
        );
        self.broadcast_members();
        id
    }

    /// Adds `count` reliable nodes, each in its own failure domain.
    pub fn add_nodes(&mut self, count: usize) -> Vec<NodeId> {
        (0..count)
            .map(|i| {
                let domain = format!("home-{}-{i}", self.next_node);
                self.add_node(&domain, true)
            })
            .collect()
    }

    fn fresh_node(&mut self, id: NodeId) -> Node<SimStore> {
        let mut seed = [0; 32];
        seed[..8].copy_from_slice(&self.random().to_le_bytes());
        seed[8..].copy_from_slice(&id.as_bytes()[..24]);
        Node::new(
            id,
            NodeConfig {
                quota: QuotaId(*id.as_bytes()),
                ..sim_config(self.policy)
            },
            SimStore::default(),
            seed,
            self.now,
        )
    }

    fn broadcast_members(&mut self) {
        let members: Vec<Member> = self.nodes.values().map(|n| n.member.clone()).collect();
        // Each simulated node is its own user.
        let devices: BTreeMap<NodeId, QuotaId> =
            self.nodes.iter().map(|(n, s)| (*n, s.quota)).collect();
        for sim_node in self.nodes.values_mut() {
            sim_node.node.set_members(members.clone());
            sim_node.node.set_device_quotas(devices.clone());
        }
    }

    /// Stores a record version through `client`; returns whether a majority
    /// of its holders acknowledged it.
    pub fn put_record(&mut self, client: NodeId, record: Record) -> bool {
        let id = record.id();
        let start = self.events.len();
        self.with_node(client, |n| n.put_record(record));
        self.wait(start, 30_000, |node, e| {
            (node == client).then_some(()).and_then(|()| match e {
                Event::RecordStored { id: i } if *i == id => Some(true),
                Event::RecordFailed { id: i } if *i == id => Some(false),
                _ => None,
            })
        })
        .unwrap_or(false)
    }

    /// Reads the current versions of a record through `client`.
    pub fn get_records(&mut self, client: NodeId, id: Digest) -> Vec<Record> {
        let start = self.events.len();
        self.with_node(client, |n| n.get_records(id));
        self.wait(start, 30_000, |node, e| match e {
            Event::Records { id: i, records } if node == client && *i == id => {
                Some(records.clone())
            }
            _ => None,
        })
        .unwrap_or_default()
    }

    /// Whether `node` holds a version of record `id`.
    #[must_use]
    pub fn holds_record(&self, node: NodeId, id: Digest) -> bool {
        self.node(node).records().contains_key(&id)
    }

    /// Puts an object back in `client`'s catalog after a release attempt.
    pub fn remember_again(&mut self, client: NodeId, object: Digest) {
        if let Some(located) = self.latest(object) {
            self.with_node(client, |n| n.remember(located));
        }
    }

    /// Makes `node` send a release for an object it does not own.
    pub fn forge_release(&mut self, node: NodeId, object: Digest) {
        if let Some(located) = self.latest(object) {
            self.with_node(node, |n| {
                n.remember(located);
                n.release(object);
            });
        }
    }

    /// Makes `node`'s user the owner of the master key whose public half is
    /// `owner` (quota identifiers are user identifiers).
    pub fn set_owner(&mut self, node: NodeId, owner: [u8; 32]) {
        if let Some(n) = self.nodes.get_mut(&node) {
            n.quota = QuotaId(owner);
            n.node.config_mut().quota = QuotaId(owner);
        }
        self.broadcast_members();
    }

    /// Releases an owned object with a master-key proof for early deletion.
    pub fn release_early(&mut self, client: NodeId, object: Digest, proof: Vec<u8>) {
        self.with_node(client, |n| n.release_with(object, Some(proof)));
    }

    /// Asks `client`'s holders to delete an object it owns.
    pub fn release(&mut self, client: NodeId, object: Digest) {
        self.with_node(client, |n| n.release(object));
    }

    fn wait<R>(
        &mut self,
        start: usize,
        timeout: Time,
        matcher: impl Fn(NodeId, &Event) -> Option<R>,
    ) -> Option<R> {
        let deadline = self.now + timeout;
        loop {
            if let Some(found) = self.events[start..]
                .iter()
                .find_map(|(n, e)| matcher(*n, e))
            {
                return Some(found);
            }
            if self.now >= deadline {
                return None;
            }
            self.step();
        }
    }

    /// Lets the network settle (nodes learn each other's free space).
    pub fn warm_up(&mut self) {
        self.run_for(3_000);
    }

    /// Gives each listed node's user a quota (in bytes); others get none.
    pub fn set_quotas(&mut self, quotas: &[(NodeId, u64)]) {
        let map: BTreeMap<QuotaId, u64> = quotas
            .iter()
            .map(|(n, q)| (QuotaId(*n.as_bytes()), *q))
            .collect();
        for n in self.nodes.values_mut() {
            n.node.set_quotas(Some(map.clone()));
        }
    }

    /// Like [`Self::put`], but returns failures instead of panicking.
    ///
    /// # Errors
    ///
    /// Returns why the upload did not complete.
    pub fn try_put(&mut self, client: NodeId, plaintext: &[u8]) -> Result<Digest, PutError> {
        self.try_put_within(client, plaintext, 30_000)
    }

    /// Like [`Self::try_put`], waiting up to `timeout` of simulated time.
    ///
    /// # Errors
    ///
    /// Returns why the upload did not complete.
    pub fn try_put_within(
        &mut self,
        client: NodeId,
        plaintext: &[u8],
        timeout: Time,
    ) -> Result<Digest, PutError> {
        let scheme = self.node(client).plan().expect("plan").scheme();
        let (manifest, fragments) =
            object::encode(REGISTRY, plaintext, &self.key, scheme).expect("encode");
        let id = manifest.id();
        self.plaintexts.insert(id, plaintext.to_vec());
        let start = self.events.len();
        // No node with room for a fragment: the network is full.
        if self
            .with_node(client, |n| n.put(manifest, fragments))
            .is_err()
        {
            return Err(PutError::Failed);
        }
        let deadline = self.now + timeout;
        while self.now < deadline {
            self.step();
            for (node, event) in &self.events[start..] {
                if *node != client {
                    continue;
                }
                match event {
                    Event::Durable { object } if *object == id => return Ok(id),
                    Event::QuotaExceeded { object } if *object == id => {
                        return Err(PutError::QuotaExceeded);
                    }
                    Event::PutFailed { object } if *object == id => return Err(PutError::Failed),
                    _ => {}
                }
            }
        }
        Err(PutError::Failed)
    }

    /// Measured uptime of `of`, as seen by `observer`.
    #[must_use]
    pub fn uptime(&self, observer: NodeId, of: NodeId) -> Option<u8> {
        self.node(observer).uptime_percent(of)
    }

    /// Encrypts `plaintext` on `client` and uploads it. Returns the object
    /// once every fragment is durable.
    ///
    /// # Panics
    ///
    /// Panics if the upload does not complete in simulated time.
    pub fn put(&mut self, client: NodeId, plaintext: &[u8]) -> Digest {
        match self.try_put(client, plaintext) {
            Ok(id) => id,
            Err(error) => panic!("seed {}: upload failed: {error:?}", self.seed),
        }
    }

    /// Reads `object` through `client` and decrypts it.
    pub fn get(&mut self, client: NodeId, object: Digest) -> Option<Vec<u8>> {
        let start = self.events.len();
        self.with_node(client, |n| n.get(object)).ok()?;
        let mut result = None;
        let deadline = self.now + 30_000;
        while self.now < deadline && result.is_none() {
            self.step();
            for (node, event) in &self.events[start..] {
                match event {
                    Event::Fetched {
                        manifest,
                        fragments,
                    } if *node == client && manifest.id() == object => {
                        result = Some(object::decode(manifest, fragments, &self.key).ok());
                    }
                    Event::FetchFailed { object: o } if *node == client && *o == object => {
                        result = Some(None);
                    }
                    _ => {}
                }
            }
        }
        result.flatten()
    }

    /// Marks a node as (no longer) a storage node: a leaving member or a
    /// retired node. Its fragments migrate while it is still reachable.
    pub fn set_reliable(&mut self, node: NodeId, reliable: bool) {
        if let Some(n) = self.nodes.get_mut(&node) {
            n.member.reliable = reliable;
        }
        self.broadcast_members();
    }

    /// Makes fragment transfers to `node` take `extra` more time.
    pub fn set_slow(&mut self, node: NodeId, extra: Time) {
        self.slow.insert(node, extra);
    }

    /// Announces that `node` is away until `until` (holidays).
    pub fn set_away(&mut self, node: NodeId, until: Time) {
        if let Some(n) = self.nodes.get_mut(&node) {
            n.member.away_until = until;
        }
        self.broadcast_members();
    }

    /// Changes the space a node gives to the registry.
    pub fn set_capacity(&mut self, node: NodeId, bytes: u64) {
        if let Some(n) = self.nodes.get_mut(&node) {
            n.node.config_mut().capacity_bytes = bytes;
            n.node.announce();
        }
        self.collect(node);
    }

    /// Stops a node: it neither sends nor receives until restarted.
    pub fn crash(&mut self, node: NodeId) {
        if let Some(n) = self.nodes.get_mut(&node) {
            n.up = false;
        }
    }

    /// Restarts a crashed node with its disk intact.
    pub fn restart(&mut self, node: NodeId) {
        if let Some(n) = self.nodes.get_mut(&node) {
            n.up = true;
        }
    }

    /// Replaces a node's disk with an empty one (and forgets its state).
    pub fn wipe(&mut self, node: NodeId) {
        let fresh = self.fresh_node(node);
        if let Some(n) = self.nodes.get_mut(&node) {
            n.node = fresh;
        }
        self.broadcast_members();
    }

    /// Flips a byte in every fragment `node` holds of `object`.
    pub fn corrupt(&mut self, node: NodeId, object: Digest) {
        let Some(n) = self.nodes.get_mut(&node) else {
            return;
        };
        let store = n.node.store_mut();
        for key in store.keys().unwrap_or_default() {
            if key.object != object {
                continue;
            }
            if let Ok(Some(fragment)) = store.get(&key) {
                let mut bytes = fragment.to_bytes();
                if let Some(last) = bytes.last_mut() {
                    *last ^= 0xff;
                }
                if let Ok(bad) = Fragment::from_bytes(&bytes) {
                    let _ = store.put(key, bad);
                }
            }
        }
    }

    /// From now on, `node` acknowledges fragments but drops them.
    pub fn make_cheater(&mut self, node: NodeId) {
        if let Some(n) = self.nodes.get_mut(&node) {
            n.node.store_mut().black_hole = true;
        }
    }

    /// Advances simulated time by `duration`.
    pub fn run_for(&mut self, duration: Time) {
        let end = self.now + duration;
        while self.now < end {
            self.step();
        }
    }

    /// Runs until an event matches `predicate` or `timeout` elapses.
    pub fn run_until(&mut self, timeout: Time, predicate: impl Fn(&Event) -> bool) -> bool {
        let start = self.events.len();
        let end = self.now + timeout;
        while self.now < end {
            self.step();
            if self.events[start..].iter().any(|(_, e)| predicate(e)) {
                return true;
            }
        }
        false
    }

    /// Events emitted so far, with the node that emitted them.
    #[must_use]
    pub fn events(&self) -> &[(NodeId, Event)] {
        &self.events
    }

    fn node(&self, id: NodeId) -> &Node<SimStore> {
        &self.nodes[&id].node
    }

    fn with_node<R>(&mut self, id: NodeId, f: impl FnOnce(&mut Node<SimStore>) -> R) -> R {
        let result = f(&mut self.nodes.get_mut(&id).expect("known node").node);
        self.collect(id);
        result
    }

    fn collect(&mut self, from: NodeId) {
        let outputs = self.nodes.get_mut(&from).expect("known node").node.drain();
        for output in outputs {
            match output {
                Output::Send { to, message } => {
                    let mut latency = 5 + self.below(60);
                    // A throttled link (e.g. a rate-limited relay): bulky
                    // transfers crawl, small messages still pass.
                    if matches!(*message, rednet_node::Message::Store { .. })
                        && let Some(extra) = self.slow.get(&to)
                    {
                        latency += extra;
                    }
                    self.seq += 1;
                    self.queue.push(Reverse(InFlight {
                        at: self.now + latency,
                        seq: self.seq,
                        from,
                        to,
                        message: MessageOrd(*message),
                    }));
                }
                Output::Event(event) => self.events.push((from, event)),
            }
        }
    }

    fn step(&mut self) {
        let end = self.now + STEP;
        while let Some(Reverse(next)) = self.queue.peek() {
            if next.at > end {
                break;
            }
            let Some(Reverse(flight)) = self.queue.pop() else {
                break;
            };
            self.now = self.now.max(flight.at);
            let up = self.nodes.get(&flight.to).is_some_and(|n| n.up)
                && self.nodes.get(&flight.from).is_some_and(|n| n.up);
            if !up {
                continue;
            }
            let now = self.now;
            if let Some(n) = self.nodes.get_mut(&flight.to) {
                n.node.handle(now, flight.from, flight.message.0);
            }
            self.collect(flight.to);
        }
        self.now = end;
        let ids: Vec<NodeId> = self
            .nodes
            .iter()
            .filter(|(_, n)| n.up)
            .map(|(id, _)| *id)
            .collect();
        for id in ids {
            let now = self.now;
            if let Some(n) = self.nodes.get_mut(&id) {
                n.node.tick(now);
            }
            self.collect(id);
        }
    }

    /// Latest committed placement of `object` among running nodes.
    fn latest(&self, object: Digest) -> Option<Located> {
        self.nodes
            .values()
            .filter(|n| n.up)
            .filter_map(|n| n.node.hosted().get(&object))
            .fold(None, |best: Option<&Located>, l| match best {
                Some(b) if !l.is_newer_than(b) => Some(b),
                _ => Some(l),
            })
            .cloned()
    }

    /// Intact committed fragments of `object` held by running nodes, for the
    /// latest placement.
    #[must_use]
    pub fn intact_fragments(&self, object: Digest) -> usize {
        self.fragments_of(object).1.len()
    }

    fn fragments_of(&self, object: Digest) -> (Option<Located>, BTreeMap<u16, Fragment>) {
        let Some(latest) = self.latest(object) else {
            return (None, BTreeMap::new());
        };
        let mut found = BTreeMap::new();
        for n in self.nodes.values().filter(|n| n.up) {
            let Some(located) = n.node.hosted().get(&object) else {
                continue;
            };
            if *located != latest {
                continue;
            }
            for index in located.placement.indices_of(n.member.node) {
                let key = SlotKey {
                    object,
                    epoch: located.placement.epoch,
                    index,
                };
                if let Ok(Some(fragment)) = n.node.store().get(&key)
                    && latest.manifest.is_intact(&fragment)
                {
                    found.insert(index, fragment);
                }
            }
        }
        (Some(latest), found)
    }

    /// Whether `object` can still be rebuilt and decrypted from running nodes.
    #[must_use]
    pub fn readable(&self, object: Digest) -> bool {
        let (Some(latest), found) = self.fragments_of(object) else {
            return false;
        };
        let fragments: Vec<Fragment> = found.into_values().collect();
        object::decode(&latest.manifest, &fragments, &self.key)
            .ok()
            .as_deref()
            == self.plaintexts.get(&object).map(Vec::as_slice)
    }

    /// Whether every fragment of `object`'s latest placement is intact and
    /// held by a running node (fully repaired).
    #[must_use]
    pub fn fully_healthy(&self, object: Digest) -> bool {
        let (Some(latest), found) = self.fragments_of(object) else {
            return false;
        };
        found.len() == latest.placement.holders.len()
    }

    /// Latest scheme of `object`.
    #[must_use]
    pub fn scheme(&self, object: Digest) -> Option<rednet_core::redundancy::Scheme> {
        self.latest(object).map(|l| l.manifest.scheme())
    }

    /// Nodes holding fragments of `object`'s latest placement.
    #[must_use]
    pub fn holders(&self, object: Digest) -> Vec<NodeId> {
        self.latest(object)
            .map(|l| l.placement.holders)
            .unwrap_or_default()
    }

    /// Bytes stored by `node`.
    #[must_use]
    pub fn used_bytes(&self, node: NodeId) -> u64 {
        self.node(node).store().used_bytes()
    }

    /// Raw bytes (every fragment) charged to `user`'s quota, as `observer`
    /// sees them from the usage reports.
    #[must_use]
    pub fn usage(&self, observer: NodeId, user: NodeId) -> u64 {
        self.node(observer).usage(self.nodes[&user].quota)
    }

    /// `(size, used)` of `user`'s space in useful bytes, for a raw quota of
    /// `limit`, as `observer` would display it.
    #[must_use]
    pub fn useful_space(&self, observer: NodeId, user: NodeId, limit: u64) -> (u64, u64) {
        self.node(observer)
            .useful_space(self.nodes[&user].quota, limit)
    }

    /// Redundancy plan `node` would encode new objects with.
    #[must_use]
    pub fn plan(&self, node: NodeId) -> Option<rednet_core::redundancy::RedundancyPlan> {
        self.node(node).plan().ok()
    }
}
