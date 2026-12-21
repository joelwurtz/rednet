//! Object pipeline: plaintext → encrypted, erasure-coded fragments → plaintext
//! (`docs/design.md` §6.1).

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::redundancy::Scheme;

/// Domain separation for objects sealed with format v1.
const SEAL_AAD_V1: &[u8] = b"rednet object v1 xchacha20poly1305";
/// BLAKE3 context used to derive the nonce subkey from an object key.
const NONCE_CONTEXT_V1: &str = "rednet 2026-12 object nonce v1";
const NONCE_LEN: usize = 24;

/// Largest plaintext a single object may hold (64 MiB). Files are split into
/// much smaller content-defined chunks before reaching this layer; the bound
/// keeps every fragment length within the formats' 32-bit length field.
pub const MAX_OBJECT_LEN: usize = 64 * 1024 * 1024;

/// Symmetric key protecting one object (or every object of a dedup domain).
///
/// The bytes are wiped on drop and never printed.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct ObjectKey([u8; 32]);

impl ObjectKey {
    /// Wraps raw key material.
    #[must_use]
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Raw key material (to store it inside an encrypted directory).
    #[must_use]
    pub fn to_bytes(&self) -> [u8; 32] {
        self.0
    }
}

impl core::fmt::Debug for ObjectKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("ObjectKey(<redacted>)")
    }
}

/// Identifier of a registry. Every object is bound to exactly one registry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct RegistryId([u8; 32]);

impl RegistryId {
    /// Wraps a raw registry identifier.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Raw identifier bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

/// BLAKE3 digest identifying a byte string.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Digest(pub(crate) [u8; 32]);

impl Digest {
    /// Wraps a raw digest.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Digest of `bytes`.
    #[must_use]
    pub fn of(bytes: &[u8]) -> Self {
        Self(*blake3::hash(bytes).as_bytes())
    }

    /// Raw digest bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

/// What a host needs to verify and rebuild an object, without learning
/// anything about its content.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Manifest {
    pub(crate) registry: RegistryId,
    pub(crate) id: Digest,
    pub(crate) scheme: Scheme,
    pub(crate) sealed_len: u64,
    pub(crate) fragment_digests: Vec<Digest>,
}

impl Manifest {
    /// Registry the object belongs to.
    #[must_use]
    pub fn registry(&self) -> RegistryId {
        self.registry
    }

    /// Identifier of the object: digest of its sealed (encrypted) bytes.
    #[must_use]
    pub fn id(&self) -> Digest {
        self.id
    }

    /// How the object is spread over nodes.
    #[must_use]
    pub fn scheme(&self) -> Scheme {
        self.scheme
    }

    /// Size in bytes of each of this object's fragments.
    #[must_use]
    pub fn fragment_len(&self) -> u64 {
        match self.scheme {
            Scheme::Replication { .. } => self.sealed_len,
            Scheme::ErasureCoding { data, .. } => {
                let sealed_len = usize::try_from(self.sealed_len).unwrap_or(usize::MAX);
                shard_len(sealed_len, usize::from(data)) as u64
            }
        }
    }

    /// Whether `fragment` is one of this object's fragments, unaltered.
    #[must_use]
    pub fn is_intact(&self, fragment: &Fragment) -> bool {
        fragment.registry == self.registry
            && fragment.object == self.id
            && self
                .fragment_digests
                .get(usize::from(fragment.index))
                .is_some_and(|expected| *expected == Digest::of(&fragment.bytes))
    }

    /// Expected digest of each fragment, by fragment index.
    #[must_use]
    pub fn fragment_digests(&self) -> &[Digest] {
        &self.fragment_digests
    }
}

/// One piece of a sealed object, stored on one node.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Fragment {
    pub(crate) registry: RegistryId,
    pub(crate) object: Digest,
    pub(crate) index: u16,
    pub(crate) bytes: Vec<u8>,
}

impl Fragment {
    /// Registry the fragment's object belongs to.
    #[must_use]
    pub fn registry(&self) -> RegistryId {
        self.registry
    }

    /// Identifier of the object this fragment is part of.
    #[must_use]
    pub fn object(&self) -> Digest {
        self.object
    }

    /// Position of this fragment in the manifest.
    #[must_use]
    pub fn index(&self) -> u16 {
        self.index
    }

    /// Fragment content (opaque, already encrypted).
    #[must_use]
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }
}

/// Encrypts `plaintext` with `key` and splits it according to `scheme`.
///
/// Encoding is deterministic: the same plaintext under the same key always
/// yields the same object, which is what makes per-user deduplication work.
/// The nonce is derived from the key and the plaintext, so two different
/// plaintexts never share a nonce under the same key.
///
/// # Errors
///
/// Fails if the scheme cannot be encoded (unsupported fragment counts) or
/// the object is too large.
pub fn encode(
    registry: RegistryId,
    plaintext: &[u8],
    key: &ObjectKey,
    scheme: Scheme,
) -> Result<(Manifest, Vec<Fragment>), EncodeError> {
    if !scheme.is_valid() {
        return Err(EncodeError::UnsupportedScheme(scheme));
    }
    if plaintext.len() > MAX_OBJECT_LEN {
        return Err(EncodeError::TooLarge);
    }
    let sealed = seal(registry, plaintext, key)?;
    let sealed_len = u64::try_from(sealed.len()).map_err(|_| EncodeError::TooLarge)?;
    let shards = split(&sealed, scheme)?;
    let id = Digest::of(&sealed);
    let fragment_digests = shards.iter().map(|shard| Digest::of(shard)).collect();
    let fragments = into_fragments(registry, id, shards);
    let manifest = Manifest {
        registry,
        id,
        scheme,
        sealed_len,
        fragment_digests,
    };
    Ok((manifest, fragments))
}

/// Rebuilds and decrypts an object from its fragments.
///
/// # Errors
///
/// Fails if the fragments cannot rebuild the object or if decryption fails
/// (wrong key or tampered data).
pub fn decode(
    manifest: &Manifest,
    fragments: &[Fragment],
    key: &ObjectKey,
) -> Result<Vec<u8>, DecodeError> {
    let sealed = unseal_bytes(manifest, fragments)?;
    open(manifest.registry, &sealed, key)
}

/// Rebuilds every fragment of an object from any sufficient subset, without
/// the object key: fragments hold already-encrypted bytes. This is how hosts
/// repair objects whose owner is offline (`docs/design.md` §6.5).
///
/// # Errors
///
/// Fails if the fragments cannot rebuild the object.
pub fn rebuild(manifest: &Manifest, fragments: &[Fragment]) -> Result<Vec<Fragment>, DecodeError> {
    let sealed = unseal_bytes(manifest, fragments)?;
    let shards = split(&sealed, manifest.scheme).map_err(|_| DecodeError::Corrupted)?;
    let rebuilt = into_fragments(manifest.registry, manifest.id, shards);
    if rebuilt.iter().all(|f| manifest.is_intact(f)) {
        Ok(rebuilt)
    } else {
        Err(DecodeError::Corrupted)
    }
}

/// Re-encodes an object with another redundancy scheme, without the object
/// key. The object keeps its identifier; only its fragments change.
///
/// # Errors
///
/// Fails if the fragments cannot rebuild the object or the new scheme is
/// invalid.
pub fn reencode(
    manifest: &Manifest,
    fragments: &[Fragment],
    scheme: Scheme,
) -> Result<(Manifest, Vec<Fragment>), ReencodeError> {
    if !scheme.is_valid() {
        return Err(ReencodeError::Encode(EncodeError::UnsupportedScheme(
            scheme,
        )));
    }
    let sealed = unseal_bytes(manifest, fragments)?;
    let shards = split(&sealed, scheme)?;
    let fragment_digests = shards.iter().map(|shard| Digest::of(shard)).collect();
    let fragments = into_fragments(manifest.registry, manifest.id, shards);
    let manifest = Manifest {
        scheme,
        fragment_digests,
        ..manifest.clone()
    };
    Ok((manifest, fragments))
}

/// Joins intact fragments back into the sealed bytes and checks them against
/// the object identifier.
fn unseal_bytes(manifest: &Manifest, fragments: &[Fragment]) -> Result<Vec<u8>, DecodeError> {
    let sealed_len = usize::try_from(manifest.sealed_len).map_err(|_| DecodeError::Corrupted)?;
    let intact: Vec<&Fragment> = fragments.iter().filter(|f| manifest.is_intact(f)).collect();
    let mut sealed = join(manifest.scheme, &intact)?;
    if sealed.len() < sealed_len {
        return Err(DecodeError::Corrupted);
    }
    sealed.truncate(sealed_len);
    if Digest::of(&sealed) != manifest.id {
        return Err(DecodeError::Corrupted);
    }
    Ok(sealed)
}

fn into_fragments(registry: RegistryId, object: Digest, shards: Vec<Vec<u8>>) -> Vec<Fragment> {
    shards
        .into_iter()
        .zip(0u16..)
        .map(|(bytes, index)| Fragment {
            registry,
            object,
            index,
            bytes,
        })
        .collect()
}

/// Associated data binding a sealed object to its format and registry.
fn seal_aad(registry: RegistryId) -> [u8; SEAL_AAD_V1.len() + 32] {
    let mut aad = [0; SEAL_AAD_V1.len() + 32];
    let (prefix, suffix) = aad.split_at_mut(SEAL_AAD_V1.len());
    prefix.copy_from_slice(SEAL_AAD_V1);
    suffix.copy_from_slice(&registry.0);
    aad
}

fn seal(registry: RegistryId, plaintext: &[u8], key: &ObjectKey) -> Result<Vec<u8>, EncodeError> {
    // The nonce must depend on every input of the AEAD (associated data
    // included): reusing a nonce with different associated data would reuse
    // the one-time Poly1305 key and allow forgeries.
    let aad = seal_aad(registry);
    let nonce_key = blake3::derive_key(NONCE_CONTEXT_V1, &key.0);
    let derived = blake3::Hasher::new_keyed(&nonce_key)
        .update(&aad)
        .update(plaintext)
        .finalize();
    let nonce_bytes: [u8; NONCE_LEN] = derived.as_bytes()[..NONCE_LEN]
        .try_into()
        .map_err(|_| EncodeError::Encryption)?;
    let nonce = XNonce::from(nonce_bytes);
    let cipher = XChaCha20Poly1305::new(&key.0.into());
    let ciphertext = cipher
        .encrypt(
            &nonce,
            Payload {
                msg: plaintext,
                aad: &aad,
            },
        )
        .map_err(|_| EncodeError::Encryption)?;
    let mut sealed = Vec::with_capacity(NONCE_LEN + ciphertext.len());
    sealed.extend_from_slice(&nonce_bytes);
    sealed.extend_from_slice(&ciphertext);
    Ok(sealed)
}

fn open(registry: RegistryId, sealed: &[u8], key: &ObjectKey) -> Result<Vec<u8>, DecodeError> {
    let (nonce_bytes, ciphertext) = sealed
        .split_at_checked(NONCE_LEN)
        .ok_or(DecodeError::Corrupted)?;
    let nonce_bytes: [u8; NONCE_LEN] =
        nonce_bytes.try_into().map_err(|_| DecodeError::Corrupted)?;
    let cipher = XChaCha20Poly1305::new(&key.0.into());
    cipher
        .decrypt(
            &XNonce::from(nonce_bytes),
            Payload {
                msg: ciphertext,
                aad: &seal_aad(registry),
            },
        )
        .map_err(|_| DecodeError::Decryption)
}

/// Splits sealed bytes into equally sized shards: `data` original shards
/// (zero-padded) followed by `total - data` recovery shards. Replication
/// produces identical full copies.
fn split(sealed: &[u8], scheme: Scheme) -> Result<Vec<Vec<u8>>, EncodeError> {
    let (data, total) = match scheme {
        Scheme::Replication { copies } => {
            return Ok(vec![sealed.to_vec(); usize::from(copies)]);
        }
        Scheme::ErasureCoding { data, total } => (usize::from(data), usize::from(total)),
    };
    let shard_len = shard_len(sealed.len(), data);
    let mut shards: Vec<Vec<u8>> = (0..data)
        .map(|i| {
            let start = (i * shard_len).min(sealed.len());
            let end = ((i + 1) * shard_len).min(sealed.len());
            let mut shard = sealed[start..end].to_vec();
            shard.resize(shard_len, 0);
            shard
        })
        .collect();
    let recovery = reed_solomon_simd::encode(data, total - data, &shards)
        .map_err(|_| EncodeError::UnsupportedScheme(scheme))?;
    shards.extend(recovery);
    Ok(shards)
}

/// Inverse of [`split`]: rebuilds the (padded) sealed bytes from any
/// sufficient subset of fragments.
fn join(scheme: Scheme, fragments: &[&Fragment]) -> Result<Vec<u8>, DecodeError> {
    let (data, total) = match scheme {
        Scheme::Replication { .. } => {
            return fragments.first().map(|f| f.bytes.clone()).ok_or(
                DecodeError::NotEnoughFragments {
                    needed: 1,
                    available: 0,
                },
            );
        }
        Scheme::ErasureCoding { data, total } => (usize::from(data), usize::from(total)),
    };
    let mut originals: Vec<Option<&[u8]>> = vec![None; data];
    let mut recovery: Vec<(usize, &[u8])> = Vec::new();
    for fragment in fragments {
        let index = usize::from(fragment.index);
        match originals.get_mut(index) {
            Some(slot) => *slot = Some(&fragment.bytes),
            None if index < total => recovery.push((index - data, &fragment.bytes)),
            None => {}
        }
    }
    recovery.sort_unstable_by_key(|(i, _)| *i);
    recovery.dedup_by_key(|(i, _)| *i);
    let available = originals.iter().flatten().count() + recovery.len();
    if available < data {
        return Err(DecodeError::NotEnoughFragments {
            needed: data,
            available,
        });
    }
    let present = originals
        .iter()
        .enumerate()
        .filter_map(|(i, shard)| shard.map(|s| (i, s)));
    let mut restored = reed_solomon_simd::decode(data, total - data, present, recovery)
        .map_err(|_| DecodeError::Corrupted)?;
    let mut sealed = Vec::new();
    for (i, shard) in originals.iter().enumerate() {
        match shard {
            Some(bytes) => sealed.extend_from_slice(bytes),
            None => sealed.extend(restored.remove(&i).ok_or(DecodeError::Corrupted)?),
        }
    }
    Ok(sealed)
}

/// Shard size: enough to hold `len` bytes over `data` shards, rounded up to
/// an even, non-zero number of bytes (Reed-Solomon requirement).
fn shard_len(len: usize, data: usize) -> usize {
    let per_shard = len.div_ceil(data).max(2);
    per_shard + per_shard % 2
}

/// Why an object could not be encoded.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum EncodeError {
    /// The erasure coding library rejects these fragment counts.
    #[error("unsupported redundancy scheme {0:?}")]
    UnsupportedScheme(Scheme),
    /// The plaintext exceeds [`MAX_OBJECT_LEN`].
    #[error("object too large")]
    TooLarge,
    /// Encryption failed.
    #[error("encryption failed")]
    Encryption,
}

/// Why an object could not be re-encoded.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ReencodeError {
    /// The current fragments cannot rebuild the object.
    #[error(transparent)]
    Decode(#[from] DecodeError),
    /// The object cannot be encoded with the new scheme.
    #[error(transparent)]
    Encode(#[from] EncodeError),
}

/// Why an object could not be decoded.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum DecodeError {
    /// Too few usable fragments to rebuild the object.
    #[error("need {needed} fragments to rebuild the object, only {available} usable")]
    NotEnoughFragments {
        /// Fragments required.
        needed: usize,
        /// Fragments usable.
        available: usize,
    },
    /// The manifest or fragments are inconsistent.
    #[error("object data is corrupted")]
    Corrupted,
    /// Wrong key, or the sealed bytes were tampered with.
    #[error("object could not be decrypted")]
    Decryption,
}

#[cfg(test)]
mod tests {
    use super::*;

    const FOUR_OF_SIX: Scheme = Scheme::ErasureCoding { data: 4, total: 6 };

    const REGISTRY: RegistryId = RegistryId::from_bytes([1; 32]);

    fn key() -> ObjectKey {
        ObjectKey::from_bytes([7; 32])
    }

    #[test]
    fn object_round_trips_through_all_its_fragments() {
        let plaintext = b"family photos, 2026 summer".repeat(100);

        let (manifest, fragments) =
            encode(REGISTRY, &plaintext, &key(), FOUR_OF_SIX).expect("encode");
        let decoded = decode(&manifest, &fragments, &key()).expect("decode");

        assert_eq!(fragments.len(), 6);
        assert_eq!(decoded, plaintext);
    }
    #[test]
    fn object_survives_losing_any_two_of_six_fragments() {
        let plaintext = b"tax return 2025.pdf".repeat(50);
        let (manifest, fragments) =
            encode(REGISTRY, &plaintext, &key(), FOUR_OF_SIX).expect("encode");

        for lost_a in 0..6 {
            for lost_b in (lost_a + 1)..6 {
                let remaining: Vec<Fragment> = fragments
                    .iter()
                    .filter(|f| f.index() != lost_a && f.index() != lost_b)
                    .cloned()
                    .collect();

                let decoded = decode(&manifest, &remaining, &key())
                    .unwrap_or_else(|e| panic!("lost {lost_a} and {lost_b}: {e}"));

                assert_eq!(decoded, plaintext, "lost {lost_a} and {lost_b}");
            }
        }
    }
    fn tamper(fragment: &Fragment) -> Fragment {
        let mut tampered = fragment.clone();
        tampered.bytes[0] ^= 0xff;
        tampered
    }

    #[test]
    fn tampered_fragment_is_ignored_when_enough_intact_ones_remain() {
        let plaintext = b"wedding video".repeat(200);
        let (manifest, mut fragments) =
            encode(REGISTRY, &plaintext, &key(), FOUR_OF_SIX).expect("encode");
        fragments[1] = tamper(&fragments[1]);

        let decoded = decode(&manifest, &fragments, &key()).expect("5 intact fragments");

        assert_eq!(decoded, plaintext);
    }

    #[test]
    fn tampered_fragment_does_not_count_towards_the_minimum() {
        let plaintext = b"wedding video".repeat(200);
        let (manifest, fragments) =
            encode(REGISTRY, &plaintext, &key(), FOUR_OF_SIX).expect("encode");
        let mut four: Vec<Fragment> = fragments[..4].to_vec();
        four[2] = tamper(&four[2]);

        assert_eq!(
            decode(&manifest, &four, &key()),
            Err(DecodeError::NotEnoughFragments {
                needed: 4,
                available: 3
            })
        );
    }
    #[test]
    fn wrong_key_cannot_decrypt_the_object() {
        let (manifest, fragments) =
            encode(REGISTRY, b"private notes", &key(), FOUR_OF_SIX).expect("encode");

        let other = ObjectKey::from_bytes([8; 32]);

        assert_eq!(
            decode(&manifest, &fragments, &other),
            Err(DecodeError::Decryption)
        );
    }

    #[test]
    fn replicated_object_is_readable_from_any_single_copy() {
        let plaintext = b"grandma's recipes".repeat(30);
        let scheme = Scheme::Replication { copies: 3 };
        let (manifest, fragments) = encode(REGISTRY, &plaintext, &key(), scheme).expect("encode");

        for copy in &fragments {
            let decoded = decode(&manifest, std::slice::from_ref(copy), &key()).expect("decode");
            assert_eq!(decoded, plaintext);
        }
    }

    #[test]
    fn same_content_under_same_key_is_the_same_object() {
        let (first, _) = encode(REGISTRY, b"IMG_0001.jpg", &key(), FOUR_OF_SIX).expect("encode");
        let (second, _) = encode(REGISTRY, b"IMG_0001.jpg", &key(), FOUR_OF_SIX).expect("encode");

        assert_eq!(first.id(), second.id());
    }

    #[test]
    fn different_content_under_same_key_are_different_objects() {
        let (first, _) = encode(REGISTRY, b"IMG_0001.jpg", &key(), FOUR_OF_SIX).expect("encode");
        let (second, _) = encode(REGISTRY, b"IMG_0002.jpg", &key(), FOUR_OF_SIX).expect("encode");

        assert_ne!(first.id(), second.id());
    }

    #[test]
    fn empty_object_round_trips() {
        let (manifest, fragments) = encode(REGISTRY, b"", &key(), FOUR_OF_SIX).expect("encode");

        assert_eq!(decode(&manifest, &fragments[2..], &key()), Ok(Vec::new()));
    }

    #[test]
    fn fragments_do_not_reveal_the_plaintext() {
        let plaintext = b"SECRET-MARKER-".repeat(64);
        let (_, fragments) = encode(REGISTRY, &plaintext, &key(), FOUR_OF_SIX).expect("encode");

        for fragment in &fragments {
            assert!(
                !fragment
                    .bytes()
                    .windows(b"SECRET".len())
                    .any(|w| w == b"SECRET"),
                "fragment {} leaks plaintext",
                fragment.index()
            );
        }
    }

    proptest::proptest! {
        #[test]
        fn any_k_intact_fragments_rebuild_any_object(
            plaintext in proptest::collection::vec(proptest::num::u8::ANY, 0..4096),
            total in 4u16..=20,
            losses_seed in proptest::num::u64::ANY,
        ) {
            let data = total / 2;
            let scheme = Scheme::ErasureCoding { data, total };
            let (manifest, fragments) = encode(REGISTRY, &plaintext, &key(), scheme).expect("encode");

            // Keep exactly `data` fragments, chosen pseudo-randomly from the seed.
            let mut kept = fragments;
            let mut seed = losses_seed;
            while kept.len() > usize::from(data) {
                let at = usize::try_from(seed % kept.len() as u64).expect("fits");
                kept.swap_remove(at);
                seed = seed.rotate_left(7) ^ 0x9e37_79b9_7f4a_7c15;
            }

            proptest::prop_assert_eq!(decode(&manifest, &kept, &key()), Ok(plaintext));
        }
    }
    #[test]
    fn object_cannot_be_replayed_in_another_registry() {
        let (manifest, fragments) =
            encode(REGISTRY, b"family album", &key(), FOUR_OF_SIX).expect("encode");

        // The attacker rewrites the registry everywhere it appears in clear.
        let other = RegistryId::from_bytes([2; 32]);
        let replayed = Manifest {
            registry: other,
            ..manifest
        };
        let fragments: Vec<Fragment> = fragments
            .into_iter()
            .map(|f| Fragment {
                registry: other,
                ..f
            })
            .collect();

        assert_eq!(
            decode(&replayed, &fragments, &key()),
            Err(DecodeError::Decryption)
        );
    }
    #[test]
    fn impossible_schemes_are_refused_at_encoding() {
        for scheme in [
            Scheme::Replication { copies: 0 },
            Scheme::ErasureCoding { data: 0, total: 3 },
            Scheme::ErasureCoding { data: 3, total: 3 },
        ] {
            assert_eq!(
                encode(REGISTRY, b"x", &key(), scheme),
                Err(EncodeError::UnsupportedScheme(scheme))
            );
        }
    }
    #[test]
    fn objects_above_the_maximum_size_are_refused() {
        let too_large = vec![0; MAX_OBJECT_LEN + 1];

        assert_eq!(
            encode(REGISTRY, &too_large, &key(), FOUR_OF_SIX),
            Err(EncodeError::TooLarge)
        );
    }
    #[test]
    fn fragments_of_another_object_are_ignored() {
        let (manifest, fragments) =
            encode(REGISTRY, b"a.jpg", &key(), FOUR_OF_SIX).expect("encode");
        let (_, foreign) = encode(REGISTRY, b"b.jpg", &key(), FOUR_OF_SIX).expect("encode");
        let mixed: Vec<Fragment> = fragments[..3]
            .iter()
            .chain(&foreign[3..])
            .cloned()
            .collect();

        assert_eq!(
            decode(&manifest, &mixed, &key()),
            Err(DecodeError::NotEnoughFragments {
                needed: 4,
                available: 3
            })
        );
    }
    #[test]
    fn host_rebuilds_lost_fragments_without_the_key() {
        let plaintext = b"scan of passport".repeat(100);
        let (manifest, fragments) =
            encode(REGISTRY, &plaintext, &key(), FOUR_OF_SIX).expect("encode");

        let rebuilt = rebuild(&manifest, &fragments[2..]).expect("4 fragments are enough");

        assert_eq!(rebuilt, fragments);
    }

    #[test]
    fn host_cannot_rebuild_from_too_few_fragments() {
        let (manifest, fragments) = encode(REGISTRY, b"x", &key(), FOUR_OF_SIX).expect("encode");

        assert_eq!(
            rebuild(&manifest, &fragments[3..]),
            Err(DecodeError::NotEnoughFragments {
                needed: 4,
                available: 3
            })
        );
    }

    #[test]
    fn reencoding_keeps_the_object_and_its_content() {
        let plaintext = b"budget.ods".repeat(300);
        let (manifest, fragments) =
            encode(REGISTRY, &plaintext, &key(), FOUR_OF_SIX).expect("encode");
        let wider = Scheme::ErasureCoding { data: 7, total: 10 };

        let (reencoded, new_fragments) =
            reencode(&manifest, &fragments[1..5], wider).expect("reencode");

        assert_eq!(reencoded.id(), manifest.id());
        assert_eq!(reencoded.scheme(), wider);
        assert_eq!(new_fragments.len(), 10);
        assert_eq!(
            decode(&reencoded, &new_fragments[3..], &key()),
            Ok(plaintext)
        );
    }

    #[test]
    fn reencoding_to_replication_and_back_round_trips() {
        let plaintext = b"notes.md".repeat(10);
        let (manifest, fragments) =
            encode(REGISTRY, &plaintext, &key(), FOUR_OF_SIX).expect("encode");

        let (copies, copy_fragments) =
            reencode(&manifest, &fragments, Scheme::Replication { copies: 2 }).expect("to copies");
        let (back, back_fragments) =
            reencode(&copies, &copy_fragments[1..], FOUR_OF_SIX).expect("back");

        assert_eq!(back, manifest);
        assert_eq!(back_fragments, fragments);
    }

    #[test]
    fn manifest_knows_the_length_of_its_fragments() {
        let (manifest, fragments) =
            encode(REGISTRY, &[5; 1000], &key(), FOUR_OF_SIX).expect("encode");

        for fragment in &fragments {
            assert_eq!(manifest.fragment_len(), fragment.bytes().len() as u64);
        }
    }
}
