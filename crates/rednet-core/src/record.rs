//! Mutable records: signed, encrypted heads of directories
//! (`docs/design.md` §7.1).
//!
//! Objects are immutable; a directory needs a mutable pointer. A record is
//! identified by the hash of its writer's public key, so a host can check
//! that a new version comes from someone holding the write key without being
//! able to read it. Concurrent writers each bump their own entry of a
//! vector clock; hosts keep every record not dominated by another, and
//! readers merge them.

use std::collections::BTreeMap;

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};

use crate::format::{FORMAT_V1, FormatError, SUITE_V1};
use crate::object::Digest;

const RECORD_MAGIC: &[u8; 4] = b"RNRC";
const SIGN_CONTEXT: &[u8] = b"rednet 2026-12 record v1\0";

/// Secret allowing to write a record (a directory's write key).
#[derive(Clone)]
pub struct WriteKey(SigningKey);

impl core::fmt::Debug for WriteKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "WriteKey({:?})", self.record_id())
    }
}

impl WriteKey {
    /// Wraps secret key bytes.
    #[must_use]
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(SigningKey::from_bytes(&bytes))
    }

    /// Secret bytes.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; 32] {
        self.0.to_bytes()
    }

    /// Public half.
    #[must_use]
    pub fn public(&self) -> [u8; 32] {
        self.0.verifying_key().to_bytes()
    }

    /// Identifier of the records written with this key.
    #[must_use]
    pub fn record_id(&self) -> Digest {
        record_id(&self.public())
    }
}

/// Identifier of records written with the public key `writer`.
#[must_use]
pub fn record_id(writer: &[u8; 32]) -> Digest {
    Digest::from_bytes(blake3::derive_key("rednet 2026-12 record id v1", writer))
}

/// A signed version of a mutable record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Record {
    writer: [u8; 32],
    clock: BTreeMap<[u8; 32], u64>,
    payload: Vec<u8>,
    signature: [u8; 64],
}

impl Record {
    /// Signs a new version. `clock` must dominate the versions it replaces.
    #[must_use]
    pub fn sign(key: &WriteKey, clock: BTreeMap<[u8; 32], u64>, payload: Vec<u8>) -> Self {
        let writer = key.public();
        let message = signed_bytes(&writer, &clock, &payload);
        let signature = key.0.sign(&message).to_bytes();
        Self {
            writer,
            clock,
            payload,
            signature,
        }
    }

    /// Record identifier.
    #[must_use]
    pub fn id(&self) -> Digest {
        record_id(&self.writer)
    }

    /// Vector clock: one counter per writing device.
    #[must_use]
    pub fn clock(&self) -> &BTreeMap<[u8; 32], u64> {
        &self.clock
    }

    /// Encrypted content.
    #[must_use]
    pub fn payload(&self) -> &[u8] {
        &self.payload
    }

    /// Whether the signature matches the writer key.
    #[must_use]
    pub fn is_valid(&self) -> bool {
        let Ok(key) = VerifyingKey::from_bytes(&self.writer) else {
            return false;
        };
        let message = signed_bytes(&self.writer, &self.clock, &self.payload);
        key.verify_strict(&message, &Signature::from_bytes(&self.signature))
            .is_ok()
    }

    /// Whether `self` supersedes `other`: its clock is at least as advanced
    /// on every device and strictly more on one.
    #[must_use]
    pub fn dominates(&self, other: &Self) -> bool {
        let at_least = other
            .clock
            .iter()
            .all(|(device, n)| self.clock.get(device).copied().unwrap_or(0) >= *n);
        at_least && self.clock != other.clock
    }

    /// Serializes the record.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(
            4 + 2 + 32 + 2 + self.clock.len() * 40 + 4 + self.payload.len() + 64,
        );
        out.extend_from_slice(RECORD_MAGIC);
        out.extend_from_slice(&[FORMAT_V1, SUITE_V1]);
        out.extend_from_slice(&self.writer);
        let entries = u16::try_from(self.clock.len()).unwrap_or(u16::MAX);
        out.extend_from_slice(&entries.to_be_bytes());
        for (device, n) in self.clock.iter().take(usize::from(entries)) {
            out.extend_from_slice(device);
            out.extend_from_slice(&n.to_be_bytes());
        }
        let len = u32::try_from(self.payload.len()).unwrap_or(u32::MAX);
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(&self.payload);
        out.extend_from_slice(&self.signature);
        out
    }

    /// Parses a record (structure only; see [`Self::is_valid`]).
    ///
    /// # Errors
    ///
    /// Fails on unknown versions or malformed input.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, FormatError> {
        let take = |rest: &mut &[u8], n: usize| -> Result<Vec<u8>, FormatError> {
            let (head, tail) = rest.split_at_checked(n).ok_or(FormatError::Truncated)?;
            *rest = tail;
            Ok(head.to_vec())
        };
        let mut rest = bytes;
        if take(&mut rest, 4)? != RECORD_MAGIC {
            return Err(FormatError::BadMagic);
        }
        let header = take(&mut rest, 2)?;
        if header[0] != FORMAT_V1 {
            return Err(FormatError::UnknownVersion(header[0]));
        }
        if header[1] != SUITE_V1 {
            return Err(FormatError::UnknownSuite(header[1]));
        }
        let writer: [u8; 32] = take(&mut rest, 32)?
            .try_into()
            .map_err(|_| FormatError::Truncated)?;
        let entries = u16::from_be_bytes(
            take(&mut rest, 2)?
                .try_into()
                .map_err(|_| FormatError::Truncated)?,
        );
        let mut clock = BTreeMap::new();
        for _ in 0..entries {
            let device: [u8; 32] = take(&mut rest, 32)?
                .try_into()
                .map_err(|_| FormatError::Truncated)?;
            let n = u64::from_be_bytes(
                take(&mut rest, 8)?
                    .try_into()
                    .map_err(|_| FormatError::Truncated)?,
            );
            clock.insert(device, n);
        }
        let len = u32::from_be_bytes(
            take(&mut rest, 4)?
                .try_into()
                .map_err(|_| FormatError::Truncated)?,
        );
        let payload = take(
            &mut rest,
            usize::try_from(len).map_err(|_| FormatError::Truncated)?,
        )?;
        let signature: [u8; 64] = take(&mut rest, 64)?
            .try_into()
            .map_err(|_| FormatError::Truncated)?;
        if !rest.is_empty() {
            return Err(FormatError::TrailingBytes);
        }
        Ok(Self {
            writer,
            clock,
            payload,
            signature,
        })
    }
}

fn signed_bytes(writer: &[u8; 32], clock: &BTreeMap<[u8; 32], u64>, payload: &[u8]) -> Vec<u8> {
    let mut message = SIGN_CONTEXT.to_vec();
    message.extend_from_slice(writer);
    for (device, n) in clock {
        message.extend_from_slice(device);
        message.extend_from_slice(&n.to_be_bytes());
    }
    message.extend_from_slice(blake3::hash(payload).as_bytes());
    message
}

/// Keeps only the records of `records` that no other record dominates
/// (duplicates removed). This is the set a host stores and a reader merges.
#[must_use]
pub fn frontier(records: Vec<Record>) -> Vec<Record> {
    let mut kept: Vec<Record> = Vec::new();
    for record in records {
        if kept.iter().any(|k| k.dominates(&record) || *k == record) {
            continue;
        }
        kept.retain(|k| !record.dominates(k));
        kept.push(record);
    }
    kept
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key() -> WriteKey {
        WriteKey::from_bytes([4; 32])
    }

    fn clock(entries: &[(u8, u64)]) -> BTreeMap<[u8; 32], u64> {
        entries.iter().map(|(d, n)| ([*d; 32], *n)).collect()
    }

    #[test]
    fn record_round_trips_and_verifies() {
        let record = Record::sign(&key(), clock(&[(1, 3)]), b"encrypted dir".to_vec());

        let parsed = Record::from_bytes(&record.to_bytes()).expect("parse");

        assert_eq!(parsed, record);
        assert!(parsed.is_valid());
        assert_eq!(parsed.id(), key().record_id());
    }

    #[test]
    fn altered_payload_or_clock_breaks_the_signature() {
        let record = Record::sign(&key(), clock(&[(1, 3)]), b"dir".to_vec());
        let mut payload = record.clone();
        payload.payload = b"evil".to_vec();
        let mut rolled_back = record;
        rolled_back.clock = clock(&[(1, 9)]);

        assert!(!payload.is_valid());
        assert!(!rolled_back.is_valid());
    }

    #[test]
    fn another_key_produces_another_record_id() {
        let mine = Record::sign(&key(), clock(&[(1, 1)]), Vec::new());
        let theirs = Record::sign(&WriteKey::from_bytes([5; 32]), clock(&[(1, 1)]), Vec::new());

        assert_ne!(mine.id(), theirs.id());
    }

    #[test]
    fn frontier_keeps_concurrent_versions_and_drops_old_ones() {
        let base = Record::sign(&key(), clock(&[(1, 1)]), b"v1".to_vec());
        let laptop = Record::sign(&key(), clock(&[(1, 1), (2, 1)]), b"laptop".to_vec());
        let desktop = Record::sign(&key(), clock(&[(1, 2)]), b"desktop".to_vec());

        let kept = frontier(vec![base.clone(), laptop.clone(), desktop.clone(), base]);

        assert_eq!(kept.len(), 2);
        assert!(kept.contains(&laptop) && kept.contains(&desktop));
    }

    #[test]
    fn every_truncation_is_rejected() {
        let bytes = Record::sign(&key(), clock(&[(1, 1)]), b"x".to_vec()).to_bytes();

        for len in 0..bytes.len() {
            assert!(Record::from_bytes(&bytes[..len]).is_err(), "len {len}");
        }
    }
}
