//! Folding the operation log into the registry state (`docs/design.md` §4).
//!
//! The fold is a pure function of the set of operations (plus the current
//! time and when this node first saw each operation): every node holding the
//! same operations computes the same membership, roles, nodes and quotas.
//!
//! - Operations are applied in topological order, ties broken by hash.
//! - **Revocation wins**: an operation by a revoked device is valid only if
//!   it causally precedes the revocation (it is one of its ancestors).
//! - **Destructive admin actions are delayed**: they take effect once the
//!   opposition delay has elapsed since the later of their claimed time and
//!   the moment this node first saw them, unless another admin cancels them.

use std::collections::{BTreeMap, BTreeSet};

use rednet_core::object::RegistryId;

use crate::identity::{
    DeviceCert, DeviceId, SealedShare, UserId, UserProfile, verify, verify_user,
};
use crate::op::{
    Body, OpHash, Params, Role, SignedOp, Time, accept_context, accept_payload, revoke_context,
    revoke_payload,
};

/// Lifecycle of a member.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    /// Joined with an invitation that needs an admin's confirmation.
    Pending,
    /// Full member.
    Active,
    /// Announced departure; data stays reachable until `until`.
    Leaving {
        /// End of the notice period.
        until: Time,
    },
    /// Departed after the notice period.
    Left {
        /// Departure time.
        at: Time,
    },
    /// Excluded by the admins.
    Excluded {
        /// Exclusion time.
        at: Time,
    },
    /// Data purged; the member is gone for good.
    Purged,
}

impl Status {
    /// Whether the member may author operations.
    #[must_use]
    pub fn can_act(self) -> bool {
        matches!(self, Self::Active | Self::Leaving { .. })
    }

    /// Whether the member's data must still be kept.
    #[must_use]
    pub fn keeps_data(self) -> bool {
        !matches!(self, Self::Purged)
    }
}

/// A registry member.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Member {
    /// Signed profile.
    pub profile: UserProfile,
    /// Role.
    pub role: Role,
    /// Lifecycle status.
    pub status: Status,
    /// Certified, non-revoked devices.
    pub devices: BTreeMap<DeviceId, DeviceCert>,
    /// Invitation used to join (to show the verification code to admins).
    pub invite: Option<[u8; 32]>,
}

/// A registered storage node.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StorageNode {
    /// Owner.
    pub owner: UserId,
    /// Failure domain.
    pub domain: String,
    /// Reserved space.
    pub capacity_bytes: u64,
}

/// An outstanding invitation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Invitation {
    /// Role it grants.
    pub role: Role,
    /// Expiry.
    pub expires: Time,
    /// Whether an admin must confirm.
    pub confirm: bool,
    /// Already accepted.
    pub used: bool,
}

/// A quota delegation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Delegation {
    /// Giver.
    pub from: UserId,
    /// Beneficiary.
    pub to: UserId,
    /// Bytes given.
    pub bytes: u64,
}

/// Absences up to this long need no approval.
pub const ABSENCE_FREE_DAYS: u64 = 14;
/// Longest absence that can be announced.
pub const ABSENCE_MAX_DAYS: u64 = 60;
const DAY_MS: Time = 24 * 3_600_000;

/// An announced absence of a storage node (`docs/design.md` §5.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Absence {
    /// The storage node.
    pub device: DeviceId,
    /// Its owner.
    pub owner: UserId,
    /// Start.
    pub from: Time,
    /// Announced return.
    pub until: Time,
    /// In effect (short, or accepted by an admin).
    pub approved: bool,
}

impl Absence {
    /// Whether it still waits for an admin.
    #[must_use]
    pub fn needs_approval(&self) -> bool {
        !self.approved
    }

    fn overlaps(&self, from: Time, until: Time) -> bool {
        self.from < until && from < self.until
    }
}

/// A delayed destructive action.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Destructive {
    /// Exclude a member.
    Exclude(UserId),
    /// Demote an admin.
    Demote(UserId),
    /// Weaken the settings.
    Params(Box<Params>),
    /// Purge a member's data.
    Purge(UserId),
}

/// A destructive action waiting for its opposition delay.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingAction {
    /// The action.
    pub action: Destructive,
    /// Admin who requested it.
    pub by: UserId,
    /// When it takes effect.
    pub effective_at: Time,
}

/// One line of the registry audit log (`docs/design.md` §10).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditEntry {
    /// Operation.
    pub op: OpHash,
    /// Effective time.
    pub time: Time,
    /// Author.
    pub by: UserId,
    /// What happened.
    pub what: String,
}

/// Social-recovery escrow of a member.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Recovery {
    /// Shares needed.
    pub threshold: u8,
    /// Sealed shares.
    pub shares: Vec<SealedShare>,
}

/// A sealed message published in the registry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Mail {
    /// Operation carrying it.
    pub op: OpHash,
    /// Sender.
    pub from: UserId,
    /// Time.
    pub time: Time,
    /// Content sealed to the recipient.
    pub sealed: Vec<u8>,
}

/// The registry state at a point in time.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct State {
    /// Registry identifier (hash of the genesis operation).
    pub id: RegistryId,
    /// Registry name.
    pub name: String,
    /// Current settings.
    pub params: Params,
    /// Members.
    pub members: BTreeMap<UserId, Member>,
    /// Storage nodes, by device.
    pub nodes: BTreeMap<DeviceId, StorageNode>,
    /// Invitations, by public key.
    pub invites: BTreeMap<[u8; 32], Invitation>,
    /// Active delegations.
    pub delegations: BTreeMap<OpHash, Delegation>,
    /// Destructive actions waiting for their delay.
    pub pending: BTreeMap<OpHash, PendingAction>,
    /// Social-recovery escrows.
    pub recovery: BTreeMap<UserId, Recovery>,
    /// Sealed messages, oldest first.
    pub mails: Vec<Mail>,
    /// Announced absences of storage nodes.
    pub absences: BTreeMap<OpHash, Absence>,
    /// Applied operations, in order.
    pub audit: Vec<AuditEntry>,
    /// Operations that were ignored, with the reason.
    pub rejected: Vec<(OpHash, &'static str)>,
}

impl State {
    /// Member owning `device`, if the device is certified and not revoked.
    #[must_use]
    pub fn owner_of(&self, device: DeviceId) -> Option<UserId> {
        self.members
            .iter()
            .find(|(_, m)| m.devices.contains_key(&device))
            .map(|(u, _)| *u)
    }

    /// Whether `user` is an active admin.
    #[must_use]
    pub fn is_admin(&self, user: UserId) -> bool {
        self.members
            .get(&user)
            .is_some_and(|m| m.role == Role::Admin && m.status.can_act())
    }

    /// Active admins.
    #[must_use]
    pub fn admins(&self) -> Vec<UserId> {
        self.members
            .keys()
            .copied()
            .filter(|u| self.is_admin(*u))
            .collect()
    }

    /// End of the absence `device` is in at `now`, if any.
    #[must_use]
    pub fn away_until(&self, device: DeviceId, now: Time) -> Option<Time> {
        self.absences
            .values()
            .filter(|a| a.approved && a.device == device && a.from <= now && now < a.until)
            .map(|a| a.until)
            .max()
    }

    /// End of the latest accepted absence of `device` that started by
    /// `now` (possibly over): a node is declared dead only once the usual
    /// delay has elapsed past its announced return.
    #[must_use]
    pub fn last_return(&self, device: DeviceId, now: Time) -> Option<Time> {
        self.absences
            .values()
            .filter(|a| a.approved && a.device == device && a.from <= now)
            .map(|a| a.until)
            .max()
    }

    /// How many storage nodes may be away at the same time: one less than
    /// the losses the redundancy tolerates, keeping a spare for a real
    /// failure.
    #[must_use]
    pub fn tolerated_absences(&self) -> usize {
        let nodes = self
            .nodes
            .values()
            .filter(|n| {
                self.members
                    .get(&n.owner)
                    .is_some_and(|m| m.status == Status::Active)
            })
            .count();
        rednet_core::redundancy::RedundancyPolicy::new(
            self.params.tolerated_loss_percent,
            self.params.min_tolerated_losses,
        )
        .ok()
        .and_then(|policy| policy.plan(u16::try_from(nodes).unwrap_or(u16::MAX)).ok())
        .map_or(0, |plan| {
            usize::from(plan.tolerated_losses()).saturating_sub(1)
        })
    }

    /// Whether `device` may be away from `from` to `until` given the
    /// absences already in effect.
    fn absence_fits(&self, device: DeviceId, from: Time, until: Time) -> bool {
        let others: BTreeSet<DeviceId> = self
            .absences
            .values()
            .filter(|a| a.approved && a.device != device && a.overlaps(from, until))
            .map(|a| a.device)
            .collect();
        others.len() < self.tolerated_absences()
    }

    /// Whether the registry should warn that it has a single admin.
    #[must_use]
    pub fn has_single_admin(&self) -> bool {
        self.admins().len() < 2
    }

    /// Quota of `user`, in raw bytes (every fragment of every object counts
    /// against it): the space their reliable nodes provide, plus
    /// delegations received, minus delegations given (`docs/design.md` §6.6).
    ///
    /// Usage is measured the same way, so hosts compare the two directly;
    /// the useful share (× k/n) is only computed for display.
    /// `is_reliable` reports measured reliability (known to nodes, not to
    /// the registry).
    #[must_use]
    pub fn quota(&self, user: UserId, is_reliable: impl Fn(DeviceId) -> bool) -> u64 {
        let provided: u64 = self
            .nodes
            .iter()
            .filter(|(device, node)| node.owner == user && is_reliable(**device))
            .map(|(_, node)| node.capacity_bytes)
            .fold(0, u64::saturating_add);
        let received: u64 = self
            .delegations
            .values()
            .filter(|d| d.to == user)
            .map(|d| d.bytes)
            .sum();
        let given: u64 = self
            .delegations
            .values()
            .filter(|d| d.from == user)
            .map(|d| d.bytes)
            .sum();
        provided.saturating_add(received).saturating_sub(given)
    }
}

/// Why the log cannot be folded.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum FoldError {
    /// No valid genesis operation.
    #[error("the log has no valid genesis operation")]
    NoGenesis,
}

/// Effective time of each operation: its claimed time, never earlier than
/// its parents'.
fn effective_times(ops: &BTreeMap<OpHash, SignedOp>, order: &[OpHash]) -> BTreeMap<OpHash, Time> {
    let mut times = BTreeMap::new();
    for hash in order {
        let op = &ops[hash].op;
        let parents = op
            .parents
            .iter()
            .filter_map(|p| times.get(p))
            .copied()
            .max()
            .unwrap_or(0);
        times.insert(*hash, op.time.max(parents));
    }
    times
}

/// Topological order (parents first), ties broken by hash.
#[must_use]
pub fn topological_order(ops: &BTreeMap<OpHash, SignedOp>) -> Vec<OpHash> {
    let mut remaining: BTreeMap<OpHash, usize> = ops
        .iter()
        .map(|(h, s)| {
            (
                *h,
                s.op.parents.iter().filter(|p| ops.contains_key(p)).count(),
            )
        })
        .collect();
    let mut children: BTreeMap<OpHash, Vec<OpHash>> = BTreeMap::new();
    for (hash, signed) in ops {
        for parent in &signed.op.parents {
            children.entry(*parent).or_default().push(*hash);
        }
    }
    let mut ready: BTreeSet<OpHash> = remaining
        .iter()
        .filter(|(_, n)| **n == 0)
        .map(|(h, _)| *h)
        .collect();
    let mut order = Vec::with_capacity(ops.len());
    while let Some(hash) = ready.pop_first() {
        order.push(hash);
        for child in children.get(&hash).into_iter().flatten() {
            if let Some(n) = remaining.get_mut(child) {
                *n -= 1;
                if *n == 0 {
                    ready.insert(*child);
                }
            }
        }
    }
    order
}

fn ancestors(ops: &BTreeMap<OpHash, SignedOp>, of: OpHash) -> BTreeSet<OpHash> {
    let mut seen = BTreeSet::new();
    let mut stack = vec![of];
    while let Some(hash) = stack.pop() {
        if let Some(signed) = ops.get(&hash) {
            for parent in &signed.op.parents {
                if seen.insert(*parent) {
                    stack.push(*parent);
                }
            }
        }
    }
    seen
}

/// Folds `ops` into the state at time `now`.
///
/// `first_seen` tells when this node first saw an operation; destructive
/// actions wait for the opposition delay from the later of that moment and
/// their claimed time.
///
/// # Errors
///
/// Fails if the log has no valid genesis.
pub fn fold(
    ops: &BTreeMap<OpHash, SignedOp>,
    now: Time,
    first_seen: impl Fn(OpHash) -> Time,
) -> Result<State, FoldError> {
    let order = topological_order(ops);
    let times = effective_times(ops, &order);
    // Revocation wins: iterate until the set of revocations is stable.
    let mut revocations: BTreeMap<DeviceId, BTreeSet<OpHash>> = BTreeMap::new();
    for _ in 0..8 {
        let (state, found) = fold_once(ops, &order, &times, &revocations, now, &first_seen)?;
        let found: BTreeMap<DeviceId, BTreeSet<OpHash>> = found
            .into_iter()
            .map(|(device, revoke)| (device, ancestors(ops, revoke)))
            .collect();
        if found == revocations {
            return Ok(state);
        }
        revocations = found;
    }
    fold_once(ops, &order, &times, &revocations, now, &first_seen).map(|(s, _)| s)
}

struct Folder<'a> {
    state: State,
    revoked: &'a BTreeMap<DeviceId, BTreeSet<OpHash>>,
    found_revocations: BTreeMap<DeviceId, OpHash>,
    first_seen: &'a dyn Fn(OpHash) -> Time,
}

fn fold_once(
    ops: &BTreeMap<OpHash, SignedOp>,
    order: &[OpHash],
    times: &BTreeMap<OpHash, Time>,
    revoked: &BTreeMap<DeviceId, BTreeSet<OpHash>>,
    now: Time,
    first_seen: &dyn Fn(OpHash) -> Time,
) -> Result<(State, BTreeMap<DeviceId, OpHash>), FoldError> {
    let genesis = order
        .iter()
        .find(|h| {
            let s = &ops[*h];
            s.op.parents.is_empty()
                && s.op.registry.is_none()
                && matches!(s.op.body, Body::Genesis { .. })
        })
        .ok_or(FoldError::NoGenesis)?;
    let Body::Genesis {
        name,
        founder,
        device,
        params,
    } = &ops[genesis].op.body
    else {
        return Err(FoldError::NoGenesis);
    };
    if !founder.is_valid()
        || !device.is_valid()
        || device.user != founder.user
        || device.device != ops[genesis].op.author
    {
        return Err(FoldError::NoGenesis);
    }
    let id = RegistryId::from_bytes(genesis.0);
    let mut folder = Folder {
        state: State {
            id,
            name: name.clone(),
            params: params.clone(),
            members: BTreeMap::from([(
                founder.user,
                Member {
                    profile: founder.clone(),
                    role: Role::Admin,
                    status: Status::Active,
                    devices: BTreeMap::from([(device.device, device.clone())]),
                    invite: None,
                },
            )]),
            nodes: BTreeMap::new(),
            invites: BTreeMap::new(),
            delegations: BTreeMap::new(),
            pending: BTreeMap::new(),
            recovery: BTreeMap::new(),
            mails: Vec::new(),
            absences: BTreeMap::new(),
            audit: vec![AuditEntry {
                op: *genesis,
                time: times[genesis],
                by: founder.user,
                what: format!("registry \"{name}\" created"),
            }],
            rejected: Vec::new(),
        },
        revoked,
        found_revocations: BTreeMap::new(),
        first_seen,
    };
    for hash in order {
        if hash == genesis {
            continue;
        }
        let signed = &ops[hash];
        let time = times[hash];
        folder.settle(time);
        if let Err(reason) = folder.apply(*hash, signed, time) {
            folder.state.rejected.push((*hash, reason));
        }
    }
    folder.settle(now);
    Ok((folder.state, folder.found_revocations))
}

impl Folder<'_> {
    /// Applies every pending action whose delay elapsed by `time`.
    fn settle(&mut self, time: Time) {
        let due: Vec<OpHash> = self
            .state
            .pending
            .iter()
            .filter(|(_, p)| p.effective_at <= time)
            .map(|(h, _)| *h)
            .collect();
        let mut due: Vec<(Time, OpHash)> = due
            .into_iter()
            .map(|h| (self.state.pending[&h].effective_at, h))
            .collect();
        due.sort();
        for (at, hash) in due {
            let Some(pending) = self.state.pending.remove(&hash) else {
                continue;
            };
            let what = match pending.action {
                Destructive::Exclude(user) => {
                    if let Some(m) = self.state.members.get_mut(&user) {
                        m.status = Status::Excluded { at };
                    }
                    "member excluded".to_owned()
                }
                Destructive::Demote(user) => {
                    if let Some(m) = self.state.members.get_mut(&user) {
                        m.role = Role::User;
                    }
                    "admin demoted".to_owned()
                }
                Destructive::Params(params) => {
                    self.state.params = *params;
                    "settings weakened".to_owned()
                }
                Destructive::Purge(user) => {
                    if let Some(m) = self.state.members.get_mut(&user) {
                        m.status = Status::Purged;
                        m.devices.clear();
                    }
                    self.state.nodes.retain(|_, n| n.owner != user);
                    self.state
                        .delegations
                        .retain(|_, d| d.from != user && d.to != user);
                    "member data purged".to_owned()
                }
            };
            self.state.audit.push(AuditEntry {
                op: hash,
                time: at,
                by: pending.by,
                what,
            });
        }
        // Announced departures end with their notice period.
        for member in self.state.members.values_mut() {
            if let Status::Leaving { until } = member.status
                && until <= time
            {
                member.status = Status::Left { at: until };
            }
        }
    }

    fn delay_from(&self, hash: OpHash, time: Time) -> Time {
        time.max((self.first_seen)(hash))
            .saturating_add(self.state.params.opposition_delay())
    }

    fn apply(&mut self, hash: OpHash, signed: &SignedOp, time: Time) -> Result<(), &'static str> {
        let op = &signed.op;
        if op.registry != Some(*self.state.id.as_bytes()) {
            return Err("wrong registry");
        }
        if !signed.is_signed() {
            return Err("bad signature");
        }
        if let Some(allowed) = self.revoked.get(&op.author)
            && !allowed.contains(&hash)
        {
            return Err("author device revoked");
        }

        // A joining device is not certified yet: it proves itself with the invitation.
        if let Body::Join {
            invite,
            accept,
            profile,
            device,
        } = &op.body
        {
            return self.join(hash, op.author, time, *invite, accept, profile, device);
        }

        // A new device of an existing member certifies itself: the master-key
        // signature on the certificate is the proof.
        if let Body::CertifyDevice(cert) = &op.body
            && self.state.owner_of(op.author).is_none()
        {
            return self.self_certify(hash, op.author, time, cert);
        }

        let author = self
            .state
            .owner_of(op.author)
            .ok_or("unknown author device")?;
        let member = self.state.members.get(&author).ok_or("unknown author")?;
        if !member.status.can_act() {
            return Err("author is not an active member");
        }
        let admin = self.state.is_admin(author);
        let what: String = match &op.body {
            Body::Genesis { .. } => return Err("second genesis"),
            Body::Join { .. } => return Err("join handled separately"),
            Body::CertifyDevice(cert) => {
                if cert.user != author || !cert.is_valid() {
                    return Err("invalid device certificate");
                }
                if let Some(before_revocation) = self.revoked.get(&cert.device)
                    && !before_revocation.contains(&hash)
                {
                    return Err("device was revoked");
                }
                self.member_mut(author)?
                    .devices
                    .insert(cert.device, cert.clone());
                format!("device \"{}\" added", cert.name)
            }
            Body::RevokeDevice {
                user,
                device,
                master,
            } => {
                if !verify_user(
                    *user,
                    revoke_context(),
                    &revoke_payload(self.state.id, *device),
                    master,
                ) {
                    return Err("revocation not signed by the master key");
                }
                self.member_mut(*user)?.devices.remove(device);
                self.state.nodes.remove(device);
                self.found_revocations.entry(*device).or_insert(hash);
                "device revoked".to_owned()
            }
            Body::UpdateProfile(profile) => {
                if profile.user != author || !profile.is_valid() {
                    return Err("invalid profile");
                }
                self.member_mut(author)?.profile = profile.clone();
                "profile updated".to_owned()
            }
            Body::Invite {
                key,
                role,
                expires,
                confirm,
            } => {
                if !admin {
                    return Err("only admins invite");
                }
                if self.state.invites.contains_key(key) {
                    return Err("invitation already exists");
                }
                self.state.invites.insert(
                    *key,
                    Invitation {
                        role: *role,
                        expires: *expires,
                        confirm: *confirm,
                        used: false,
                    },
                );
                "invitation created".to_owned()
            }
            Body::Confirm { user } => {
                if !admin {
                    return Err("only admins confirm");
                }
                let target = self.member_mut(*user)?;
                if target.status != Status::Pending {
                    return Err("member is not pending");
                }
                target.status = Status::Active;
                "member confirmed".to_owned()
            }
            Body::SetRole { user, role } => {
                if !admin {
                    return Err("only admins change roles");
                }
                let current = self.state.members.get(user).ok_or("unknown member")?.role;
                match (current, role) {
                    (Role::User, Role::Admin) => {
                        self.member_mut(*user)?.role = Role::Admin;
                        "admin granted".to_owned()
                    }
                    (Role::Admin, Role::User) => {
                        self.delay(hash, author, time, Destructive::Demote(*user));
                        "admin demotion requested".to_owned()
                    }
                    _ => return Err("role unchanged"),
                }
            }
            Body::Exclude { user } => {
                if !admin {
                    return Err("only admins exclude");
                }
                self.state.members.get(user).ok_or("unknown member")?;
                self.delay(hash, author, time, Destructive::Exclude(*user));
                "exclusion requested".to_owned()
            }
            Body::Leave => {
                let until =
                    time.saturating_add(u64::from(self.state.params.notice_days) * 86_400_000);
                self.member_mut(author)?.status = Status::Leaving { until };
                "departure announced".to_owned()
            }
            Body::Purge { user } => {
                if !admin {
                    return Err("only admins purge");
                }
                let status = self.state.members.get(user).ok_or("unknown member")?.status;
                let keep = u64::from(self.state.params.keep_departed_days) * 86_400_000;
                let since = match status {
                    Status::Left { at } | Status::Excluded { at } => at,
                    _ => return Err("only departed or excluded members can be purged"),
                };
                if time < since.saturating_add(keep) {
                    return Err("data must be kept longer before purging");
                }
                self.delay(hash, author, time, Destructive::Purge(*user));
                "purge requested".to_owned()
            }
            Body::Cancel { op: target } => {
                if !admin {
                    return Err("only admins cancel");
                }
                let pending = self.state.pending.get(target).ok_or("nothing to cancel")?;
                if pending.by == author {
                    return Err("another admin must cancel");
                }
                self.state.pending.remove(target);
                "pending action cancelled".to_owned()
            }
            Body::SetParams(params) => {
                if !admin {
                    return Err("only admins change settings");
                }
                if self.state.params.is_weakened_by(params) {
                    self.delay(
                        hash,
                        author,
                        time,
                        Destructive::Params(Box::new(params.clone())),
                    );
                    "settings weakening requested".to_owned()
                } else {
                    self.state.params = params.clone();
                    "settings changed".to_owned()
                }
            }
            Body::RegisterNode {
                device,
                domain,
                capacity_bytes,
            } => {
                if self.state.owner_of(*device) != Some(author) {
                    return Err("node must be one of the author's devices");
                }
                self.state.nodes.insert(
                    *device,
                    StorageNode {
                        owner: author,
                        domain: domain.clone(),
                        capacity_bytes: *capacity_bytes,
                    },
                );
                format!("storage node registered in \"{domain}\"")
            }
            Body::RetireNode { device } => {
                let owner = self.state.nodes.get(device).ok_or("unknown node")?.owner;
                if owner != author && !admin {
                    return Err("only the owner or an admin retires a node");
                }
                self.state.nodes.remove(device);
                "storage node retired".to_owned()
            }
            Body::Delegate { to, bytes } => {
                if !self
                    .state
                    .members
                    .get(to)
                    .is_some_and(|m| m.status.keeps_data())
                {
                    return Err("unknown beneficiary");
                }
                self.state.delegations.insert(
                    hash,
                    Delegation {
                        from: author,
                        to: *to,
                        bytes: *bytes,
                    },
                );
                "quota delegated".to_owned()
            }
            Body::RevokeDelegation { delegation } => {
                let d = self
                    .state
                    .delegations
                    .get(delegation)
                    .ok_or("unknown delegation")?;
                if d.from != author {
                    return Err("only the giver revokes a delegation");
                }
                self.state.delegations.remove(delegation);
                "delegation revoked".to_owned()
            }
            Body::Mail { sealed } => {
                if sealed.len() > 64 * 1024 {
                    return Err("message too large");
                }
                self.state.mails.push(Mail {
                    op: hash,
                    from: author,
                    time,
                    sealed: sealed.clone(),
                });
                "sealed message sent".to_owned()
            }
            Body::AnnounceAbsence {
                device,
                from,
                until,
            } => {
                if self.state.nodes.get(device).map(|n| n.owner) != Some(author) {
                    return Err("only the owner of a storage node announces its absence");
                }
                if until <= from || *until <= time {
                    return Err("absence ends before it starts");
                }
                let days = (until - from).div_ceil(DAY_MS);
                if days > ABSENCE_MAX_DAYS {
                    return Err("absence too long");
                }
                let approved = days <= ABSENCE_FREE_DAYS;
                if approved && !self.state.absence_fits(*device, *from, *until) {
                    return Err("too many storage nodes away at the same time");
                }
                self.state.absences.insert(
                    hash,
                    Absence {
                        device: *device,
                        owner: author,
                        from: *from,
                        until: *until,
                        approved,
                    },
                );
                if approved {
                    format!("storage node away for {days} days")
                } else {
                    format!("storage node away for {days} days, waiting for an admin")
                }
            }
            Body::ApproveAbsence { absence } => {
                let found = *self.state.absences.get(absence).ok_or("unknown absence")?;
                if !admin {
                    return Err("only admins accept long absences");
                }
                if found.owner == author && self.state.admins().len() > 1 {
                    return Err("another admin must accept this absence");
                }
                if found.approved {
                    return Err("absence already accepted");
                }
                if !self
                    .state
                    .absence_fits(found.device, found.from, found.until)
                {
                    return Err("too many storage nodes away at the same time");
                }
                if let Some(a) = self.state.absences.get_mut(absence) {
                    a.approved = true;
                }
                "long absence accepted".to_owned()
            }
            Body::EndAbsence { absence } => {
                let found = self.state.absences.get(absence).ok_or("unknown absence")?;
                if found.owner != author && !admin {
                    return Err("only the owner or an admin ends an absence");
                }
                self.state.absences.remove(absence);
                "absence ended".to_owned()
            }
            Body::SetRecovery { threshold, shares } => {
                if *threshold == 0 || usize::from(*threshold) > shares.len() {
                    return Err("invalid recovery threshold");
                }
                if shares
                    .iter()
                    .any(|s| !self.state.members.contains_key(&s.holder))
                {
                    return Err("recovery holders must be members");
                }
                self.state.recovery.insert(
                    author,
                    Recovery {
                        threshold: *threshold,
                        shares: shares.clone(),
                    },
                );
                "social recovery configured".to_owned()
            }
        };
        self.state.audit.push(AuditEntry {
            op: hash,
            time,
            by: author,
            what,
        });
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn join(
        &mut self,
        hash: OpHash,
        author: DeviceId,
        time: Time,
        invite: [u8; 32],
        accept: &crate::identity::Sig,
        profile: &UserProfile,
        device: &DeviceCert,
    ) -> Result<(), &'static str> {
        let invitation = self
            .state
            .invites
            .get(&invite)
            .ok_or("unknown invitation")?;
        if invitation.used {
            return Err("invitation already used");
        }
        if time > invitation.expires {
            return Err("invitation expired");
        }
        let mut message = accept_context().as_bytes().to_vec();
        message.push(0);
        message.extend(accept_payload(self.state.id, profile.user));
        if !verify(&invite, &message, accept) {
            return Err("invitation not accepted by its holder");
        }
        if !profile.is_valid()
            || !device.is_valid()
            || device.user != profile.user
            || device.device != author
        {
            return Err("invalid identity");
        }
        if self.state.members.contains_key(&profile.user) {
            return Err("already a member");
        }
        let (role, confirm) = (invitation.role, invitation.confirm);
        if let Some(i) = self.state.invites.get_mut(&invite) {
            i.used = true;
        }
        self.state.members.insert(
            profile.user,
            Member {
                profile: profile.clone(),
                role,
                status: if confirm {
                    Status::Pending
                } else {
                    Status::Active
                },
                devices: BTreeMap::from([(device.device, device.clone())]),
                invite: Some(invite),
            },
        );
        self.state.audit.push(AuditEntry {
            op: hash,
            time,
            by: profile.user,
            what: format!("\"{}\" joined", profile.name),
        });
        Ok(())
    }

    fn self_certify(
        &mut self,
        hash: OpHash,
        author: DeviceId,
        time: Time,
        cert: &DeviceCert,
    ) -> Result<(), &'static str> {
        if cert.device != author || !cert.is_valid() {
            return Err("invalid device certificate");
        }
        if let Some(before_revocation) = self.revoked.get(&cert.device)
            && !before_revocation.contains(&hash)
        {
            return Err("device was revoked");
        }
        let member = self.member_mut(cert.user)?;
        if !member.status.can_act() {
            return Err("author is not an active member");
        }
        member.devices.insert(cert.device, cert.clone());
        self.state.audit.push(AuditEntry {
            op: hash,
            time,
            by: cert.user,
            what: format!("device \"{}\" added", cert.name),
        });
        Ok(())
    }

    fn delay(&mut self, hash: OpHash, by: UserId, time: Time, action: Destructive) {
        let effective_at = self.delay_from(hash, time);
        self.state.pending.insert(
            hash,
            PendingAction {
                action,
                by,
                effective_at,
            },
        );
    }

    fn member_mut(&mut self, user: UserId) -> Result<&mut Member, &'static str> {
        self.state.members.get_mut(&user).ok_or("unknown member")
    }
}
