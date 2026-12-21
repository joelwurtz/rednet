//! Sponsorship: a folder owner lets a member write into a shared folder at
//! the owner's quota (`docs/design.md` §8).
//!
//! The owner's device signs a token naming the beneficiary. Hosts charge an
//! upload to the owner's quota only if it comes with a valid token for the
//! uploading user, signed by one of the owner's devices.

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};

const CONTEXT: &[u8] = b"rednet 2026-12 quota sponsorship v1\0";

/// Permission to upload at someone else's quota.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sponsor {
    /// Quota charged (the owner's user identifier).
    pub owner: [u8; 32],
    /// User allowed to upload (the beneficiary).
    pub beneficiary: [u8; 32],
    /// Expiry (ms since the Unix epoch), 0 for none.
    pub expires: u64,
    /// Owner device that signed.
    pub device: [u8; 32],
    /// Signature.
    pub signature: [u8; 64],
}

impl Sponsor {
    /// Signs a token with one of the owner's device keys.
    #[must_use]
    pub fn sign(
        device_key: &[u8; 32],
        owner: [u8; 32],
        beneficiary: [u8; 32],
        expires: u64,
    ) -> Self {
        let key = SigningKey::from_bytes(device_key);
        let device = key.verifying_key().to_bytes();
        let signature = key.sign(&message(&owner, &beneficiary, expires)).to_bytes();
        Self {
            owner,
            beneficiary,
            expires,
            device,
            signature,
        }
    }

    /// Whether the signature is valid and the token not expired at `now`.
    /// The caller checks that `device` belongs to `owner`.
    #[must_use]
    pub fn is_valid(&self, now: u64) -> bool {
        let Ok(key) = VerifyingKey::from_bytes(&self.device) else {
            return false;
        };
        let fresh = self.expires == 0 || now <= self.expires;
        fresh
            && key
                .verify_strict(
                    &message(&self.owner, &self.beneficiary, self.expires),
                    &Signature::from_bytes(&self.signature),
                )
                .is_ok()
    }

    /// Serializes the token.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(32 * 3 + 8 + 64);
        out.extend_from_slice(&self.owner);
        out.extend_from_slice(&self.beneficiary);
        out.extend_from_slice(&self.expires.to_be_bytes());
        out.extend_from_slice(&self.device);
        out.extend_from_slice(&self.signature);
        out
    }

    /// Parses a token.
    #[must_use]
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != 32 * 3 + 8 + 64 {
            return None;
        }
        Some(Self {
            owner: take(bytes, 0)?,
            beneficiary: take(bytes, 32)?,
            expires: u64::from_be_bytes(take(bytes, 64)?),
            device: take(bytes, 72)?,
            signature: take(bytes, 104)?,
        })
    }
}

fn take<const N: usize>(bytes: &[u8], at: usize) -> Option<[u8; N]> {
    bytes.get(at..at + N)?.try_into().ok()
}

fn message(owner: &[u8; 32], beneficiary: &[u8; 32], expires: u64) -> Vec<u8> {
    let mut m = CONTEXT.to_vec();
    m.extend_from_slice(owner);
    m.extend_from_slice(beneficiary);
    m.extend_from_slice(&expires.to_be_bytes());
    m
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn token_round_trips_and_verifies() {
        let token = Sponsor::sign(&[1; 32], [2; 32], [3; 32], 1000);

        let parsed = Sponsor::from_bytes(&token.to_bytes()).expect("parse");

        assert_eq!(parsed, token);
        assert!(parsed.is_valid(999));
        assert!(!parsed.is_valid(1001), "expired");
    }

    #[test]
    fn changing_the_beneficiary_breaks_the_signature() {
        let mut token = Sponsor::sign(&[1; 32], [2; 32], [3; 32], 0);
        assert!(token.is_valid(u64::MAX));

        token.beneficiary = [4; 32];

        assert!(!token.is_valid(0));
    }
}
