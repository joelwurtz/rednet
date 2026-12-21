//! Builders for common operations.

use rednet_core::object::RegistryId;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::identity::{DeviceKey, MasterSecret, random_bytes};
use crate::op::{
    Body, Op, Params, Role, SignedOp, Time, accept_context, accept_payload, revoke_context,
    revoke_payload,
};

/// Creates the genesis operation of a new registry.
#[must_use]
pub fn genesis(
    name: &str,
    founder: &MasterSecret,
    founder_name: &str,
    device: &DeviceKey,
    device_name: &str,
    params: Params,
    time: Time,
) -> SignedOp {
    Op {
        registry: None,
        parents: Vec::new(),
        author: device.id(),
        time,
        body: Body::Genesis {
            name: name.to_owned(),
            founder: founder.profile(founder_name),
            device: founder.certify(device.id(), device_name),
            params,
        },
    }
    .sign(device)
}

/// Secret of a single-use invitation, handed out of band (link, QR code).
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct InviteSecret([u8; 32]);

impl core::fmt::Debug for InviteSecret {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("InviteSecret(<redacted>)")
    }
}

impl InviteSecret {
    /// New random invitation secret.
    #[must_use]
    pub fn generate() -> Self {
        Self(random_bytes())
    }

    /// Wraps secret bytes read from an invitation link.
    #[must_use]
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Secret bytes, to put in the invitation link.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    fn key(&self) -> DeviceKey {
        DeviceKey::from_bytes(self.0)
    }

    /// Public key registered by the `Invite` operation.
    #[must_use]
    pub fn public(&self) -> [u8; 32] {
        self.key().id().0
    }

    /// The `Invite` operation body.
    #[must_use]
    pub fn invite(&self, role: Role, expires: Time, confirm: bool) -> Body {
        Body::Invite {
            key: self.public(),
            role,
            expires,
            confirm,
        }
    }

    /// The `Join` operation body for a new member.
    #[must_use]
    pub fn join(
        &self,
        registry: RegistryId,
        member: &MasterSecret,
        name: &str,
        device: &DeviceKey,
        device_name: &str,
    ) -> Body {
        Body::Join {
            invite: self.public(),
            accept: self.key().sign(
                accept_context(),
                &accept_payload(registry, member.user_id()),
            ),
            profile: member.profile(name),
            device: member.certify(device.id(), device_name),
        }
    }
}

/// 6-digit code both sides compare to detect an intercepted invitation.
#[must_use]
pub fn verification_code(invite_public: [u8; 32], user: crate::identity::UserId) -> u32 {
    let hash = blake3::Hasher::new_derive_key("rednet 2026-12 invite verification v1")
        .update(&invite_public)
        .update(&user.0)
        .finalize();
    let mut bytes = [0; 4];
    bytes.copy_from_slice(&hash.as_bytes()[..4]);
    u32::from_le_bytes(bytes) % 1_000_000
}

/// The `RevokeDevice` body, signed by the user's master key.
#[must_use]
pub fn revoke_device(
    registry: RegistryId,
    master: &MasterSecret,
    device: crate::identity::DeviceId,
) -> Body {
    Body::RevokeDevice {
        user: master.user_id(),
        device,
        master: master.sign(revoke_context(), &revoke_payload(registry, device)),
    }
}
