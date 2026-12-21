//! Signed registry operations (`docs/design.md` §4.2).

use rednet_core::object::RegistryId;
use serde::{Deserialize, Serialize};

use crate::identity::{
    DeviceCert, DeviceId, DeviceKey, SealedShare, Sig, UserId, UserProfile, verify_device,
};

/// Milliseconds since the Unix epoch, as claimed by an operation's author.
pub type Time = u64;

/// Hash identifying an operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct OpHash(pub [u8; 32]);

/// Role of a member.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum Role {
    /// Regular member.
    User,
    /// Can invite members and change the registry.
    Admin,
}

/// Registry-wide settings (`docs/design.md` §4.1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Params {
    /// Percentage of reliable nodes whose loss is tolerated.
    pub tolerated_loss_percent: u8,
    /// Absolute minimum of tolerated node losses.
    pub min_tolerated_losses: u16,
    /// Minimum version retention, in days (ransomware protection).
    pub retention_min_days: u32,
    /// Default version retention, in days.
    pub retention_default_days: u32,
    /// Measured uptime (%) above which a node counts as reliable.
    pub reliable_uptime_percent: u8,
    /// Largest size of the public space.
    pub public_space_max_bytes: u64,
    /// Proof-of-storage challenges per node and per day.
    pub audits_per_day: u32,
    /// Relay URLs used when nodes cannot reach each other directly.
    pub relays: Vec<String>,
    /// Delay before a destructive admin action takes effect, in hours.
    pub opposition_delay_hours: u32,
    /// Notice period of an announced departure, in days.
    pub notice_days: u32,
    /// Days without contact after which a node is considered dead.
    pub dead_after_days: u32,
    /// Days the data of a departed member is kept before it may be purged.
    pub keep_departed_days: u32,
}

impl Default for Params {
    fn default() -> Self {
        Self {
            tolerated_loss_percent: 30,
            min_tolerated_losses: 2,
            retention_min_days: 7,
            retention_default_days: 30,
            reliable_uptime_percent: 90,
            public_space_max_bytes: 100 * 1024 * 1024 * 1024,
            audits_per_day: 24,
            relays: Vec::new(),
            opposition_delay_hours: 72,
            notice_days: 30,
            dead_after_days: 7,
            keep_departed_days: 90,
        }
    }
}

impl Params {
    /// Whether switching from `self` to `next` weakens data protection
    /// (and therefore needs the opposition delay).
    #[must_use]
    pub fn is_weakened_by(&self, next: &Self) -> bool {
        next.tolerated_loss_percent < self.tolerated_loss_percent
            || next.min_tolerated_losses < self.min_tolerated_losses
            || next.retention_min_days < self.retention_min_days
            || next.retention_default_days < self.retention_default_days
            || next.opposition_delay_hours < self.opposition_delay_hours
            || next.keep_departed_days < self.keep_departed_days
            || next.notice_days < self.notice_days
    }

    /// Opposition delay in milliseconds.
    #[must_use]
    pub fn opposition_delay(&self) -> Time {
        u64::from(self.opposition_delay_hours) * 3_600_000
    }
}

/// What an operation does.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Body {
    /// Creates the registry. Must be the only root of the log.
    Genesis {
        /// Registry name.
        name: String,
        /// Founder (first admin).
        founder: UserProfile,
        /// Founder's device (the author).
        device: DeviceCert,
        /// Initial settings.
        params: Params,
    },
    /// Adds a device to its user.
    CertifyDevice(DeviceCert),
    /// Revokes a device; signed by the user's master key.
    RevokeDevice {
        /// Owner.
        user: UserId,
        /// Revoked device.
        device: DeviceId,
        /// Master-key signature over the registry and device.
        master: Sig,
    },
    /// Replaces a user's profile.
    UpdateProfile(UserProfile),
    /// Creates a single-use invitation (admins only).
    Invite {
        /// Public key of the invitation secret.
        key: [u8; 32],
        /// Role given to whoever accepts it.
        role: Role,
        /// Last moment it can be accepted.
        expires: Time,
        /// Whether an admin must confirm the new member (verification code).
        confirm: bool,
    },
    /// Accepts an invitation; authored by the new member's device.
    Join {
        /// Accepted invitation.
        invite: [u8; 32],
        /// Signature by the invitation secret over the registry and user.
        accept: Sig,
        /// New member.
        profile: UserProfile,
        /// New member's device (the author).
        device: DeviceCert,
    },
    /// Admits a member whose invitation required confirmation.
    Confirm {
        /// Member.
        user: UserId,
    },
    /// Changes a member's role. Demoting an admin is delayed.
    SetRole {
        /// Member.
        user: UserId,
        /// New role.
        role: Role,
    },
    /// Excludes a member (delayed).
    Exclude {
        /// Member.
        user: UserId,
    },
    /// The author announces their departure.
    Leave,
    /// Purges a departed or excluded member's data (delayed).
    Purge {
        /// Member.
        user: UserId,
    },
    /// Cancels a pending destructive action (another admin).
    Cancel {
        /// The pending operation.
        op: OpHash,
    },
    /// Changes the settings. Weakening changes are delayed.
    SetParams(Params),
    /// Declares one of the author's devices as a storage node.
    RegisterNode {
        /// The device (it must belong to the author's user).
        device: DeviceId,
        /// Failure domain ("maison-dupont").
        domain: String,
        /// Space reserved for the registry.
        capacity_bytes: u64,
    },
    /// Stops using a storage node (its fragments migrate).
    RetireNode {
        /// The device.
        device: DeviceId,
    },
    /// Gives part of the author's quota to another member.
    Delegate {
        /// Beneficiary.
        to: UserId,
        /// Raw bytes given (fragment space, like quotas: clients convert
        /// the useful amount the user typed with the current k/n).
        bytes: u64,
    },
    /// Takes back a delegation.
    RevokeDelegation {
        /// The `Delegate` operation.
        delegation: OpHash,
    },
    /// A message sealed to one member (share invitations). Only its
    /// recipient can open it; others only learn that a message exists.
    Mail {
        /// Content sealed to the recipient's exchange key.
        sealed: Vec<u8>,
    },
    /// Stores the author's social-recovery shares.
    SetRecovery {
        /// Shares needed to recover.
        threshold: u8,
        /// One sealed share per holder.
        shares: Vec<SealedShare>,
    },
    /// Announces that one of the author's storage nodes will be away
    /// (holidays): it is neither repaired nor measured meanwhile.
    AnnounceAbsence {
        /// The storage node.
        device: DeviceId,
        /// Start of the absence.
        from: Time,
        /// Announced return.
        until: Time,
    },
    /// Accepts a long absence (another admin).
    ApproveAbsence {
        /// The `AnnounceAbsence` operation.
        absence: OpHash,
    },
    /// Ends or cancels an absence (the node is back).
    EndAbsence {
        /// The `AnnounceAbsence` operation.
        absence: OpHash,
    },
}

/// An operation before signing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Op {
    /// Registry identifier (absent only in the genesis operation).
    pub registry: Option<[u8; 32]>,
    /// Latest operations the author knew of.
    pub parents: Vec<OpHash>,
    /// Signing device.
    pub author: DeviceId,
    /// Claimed creation time.
    pub time: Time,
    /// What it does.
    pub body: Body,
}

const OP_CONTEXT: &str = "rednet 2026-12 registry op v1";
const ACCEPT_CONTEXT: &str = "rednet 2026-12 invite accept v1";
const REVOKE_CONTEXT: &str = "rednet 2026-12 device revocation v1";

impl Op {
    /// Canonical bytes of the operation.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        postcard::to_stdvec(self).unwrap_or_default()
    }

    /// Hash identifying the operation.
    #[must_use]
    pub fn hash(&self) -> OpHash {
        OpHash(blake3::derive_key(OP_CONTEXT, &self.to_bytes()))
    }

    /// Signs the operation with its author's device key.
    #[must_use]
    pub fn sign(self, key: &DeviceKey) -> SignedOp {
        let signature = key.sign(OP_CONTEXT, &self.to_bytes());
        SignedOp {
            op: self,
            signature,
        }
    }
}

/// An operation with its author's signature.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedOp {
    /// The operation.
    pub op: Op,
    /// Author device's signature.
    pub signature: Sig,
}

impl SignedOp {
    /// Hash of the operation.
    #[must_use]
    pub fn hash(&self) -> OpHash {
        self.op.hash()
    }

    /// Whether the signature matches the declared author.
    #[must_use]
    pub fn is_signed(&self) -> bool {
        verify_device(
            self.op.author,
            OP_CONTEXT,
            &self.op.to_bytes(),
            &self.signature,
        )
    }

    /// Serializes for storage or the network.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = vec![1u8];
        out.extend(postcard::to_stdvec(self).unwrap_or_default());
        out
    }

    /// Parses an operation from storage or the network.
    ///
    /// # Errors
    ///
    /// Fails on unknown versions or malformed input.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, OpError> {
        match bytes.split_first() {
            Some((1, rest)) => postcard::from_bytes(rest).map_err(|_| OpError::Malformed),
            Some((v, _)) => Err(OpError::UnknownVersion(*v)),
            None => Err(OpError::Malformed),
        }
    }
}

/// Payload signed by an invitation secret to accept it.
#[must_use]
pub fn accept_payload(registry: RegistryId, user: UserId) -> Vec<u8> {
    let mut payload = registry.as_bytes().to_vec();
    payload.extend_from_slice(&user.0);
    payload
}

/// Context of invitation acceptance signatures.
#[must_use]
pub fn accept_context() -> &'static str {
    ACCEPT_CONTEXT
}

/// Payload signed by a master key to revoke a device.
#[must_use]
pub fn revoke_payload(registry: RegistryId, device: DeviceId) -> Vec<u8> {
    let mut payload = registry.as_bytes().to_vec();
    payload.extend_from_slice(&device.0);
    payload
}

/// Context of device revocation signatures.
#[must_use]
pub fn revoke_context() -> &'static str {
    REVOKE_CONTEXT
}

/// Malformed operation.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum OpError {
    /// Cannot be parsed.
    #[error("malformed operation")]
    Malformed,
    /// Written by an unknown format version.
    #[error("unknown operation format version {0}")]
    UnknownVersion(u8),
}
