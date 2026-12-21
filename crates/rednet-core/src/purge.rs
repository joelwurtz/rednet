//! Early purge: deleting data before the minimum retention needs the
//! owner's master key (`docs/design.md` §7.2), which never stays on devices.
//!
//! The proof is a signature by the master key — whose public half is the
//! user identifier, hence the quota identifier hosts already know — over the
//! registry and the object.

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};

use crate::object::{Digest, RegistryId};

/// Context, in the format used by registry signatures (context, NUL, payload).
const CONTEXT: &str = "rednet 2026-12 early purge v1";

/// Payload signed for an early purge.
#[must_use]
pub fn payload(registry: RegistryId, object: Digest) -> Vec<u8> {
    let mut p = registry.as_bytes().to_vec();
    p.extend_from_slice(object.as_bytes());
    p
}

/// Signature context.
#[must_use]
pub fn context() -> &'static str {
    CONTEXT
}

fn message(registry: RegistryId, object: Digest) -> Vec<u8> {
    let mut m = CONTEXT.as_bytes().to_vec();
    m.push(0);
    m.extend(payload(registry, object));
    m
}

/// Signs with a raw master signing key (tests; devices use the registry's
/// `MasterSecret::sign` with [`context`] and [`payload`]).
#[must_use]
pub fn sign(master_signing_key: &[u8; 32], registry: RegistryId, object: Digest) -> Vec<u8> {
    SigningKey::from_bytes(master_signing_key)
        .sign(&message(registry, object))
        .to_bytes()
        .to_vec()
}

/// Public half of a raw master signing key (tests).
#[must_use]
pub fn public_of(master_signing_key: &[u8; 32]) -> [u8; 32] {
    SigningKey::from_bytes(master_signing_key)
        .verifying_key()
        .to_bytes()
}

/// Whether `proof` is the owner's master signature for purging `object`.
#[must_use]
pub fn verify(owner: &[u8; 32], registry: RegistryId, object: Digest, proof: &[u8]) -> bool {
    let (Ok(key), Ok(bytes)) = (VerifyingKey::from_bytes(owner), <[u8; 64]>::try_from(proof))
    else {
        return false;
    };
    key.verify_strict(&message(registry, object), &Signature::from_bytes(&bytes))
        .is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_owner_master_key_proves_a_purge() {
        let registry = RegistryId::from_bytes([1; 32]);
        let object = Digest::from_bytes([2; 32]);
        let owner = SigningKey::from_bytes(&[3; 32]).verifying_key().to_bytes();

        let proof = sign(&[3; 32], registry, object);

        assert!(verify(&owner, registry, object, &proof));
        assert!(!verify(
            &owner,
            registry,
            Digest::from_bytes([4; 32]),
            &proof
        ));
        assert!(!verify(
            &owner,
            registry,
            object,
            &sign(&[5; 32], registry, object)
        ));
    }
}
