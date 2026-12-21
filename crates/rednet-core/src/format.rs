//! Versioned binary formats of everything a node stores or sends
//! (`docs/design.md` §6.8).

use crate::object::{Digest, Fragment, Manifest, RegistryId};
use crate::redundancy::Scheme;

/// Current version of every format in this module.
pub const FORMAT_V1: u8 = 1;
/// Algorithm suite: XChaCha20-Poly1305, BLAKE3, Reed-Solomon over GF(2^16)
/// as implemented by `reed-solomon-simd` 3.
pub const SUITE_V1: u8 = 1;

const MANIFEST_MAGIC: &[u8; 4] = b"RNMF";
const FRAGMENT_MAGIC: &[u8; 4] = b"RNFG";
const SCHEME_ERASURE_CODING: u8 = 0;
const SCHEME_REPLICATION: u8 = 1;

impl Manifest {
    /// Serializes the manifest in the current format.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(84 + 32 * self.fragment_digests.len());
        out.extend_from_slice(MANIFEST_MAGIC);
        out.extend_from_slice(&[FORMAT_V1, SUITE_V1]);
        out.extend_from_slice(self.registry.as_bytes());
        out.extend_from_slice(&self.id.0);
        match self.scheme {
            Scheme::ErasureCoding { data, total } => {
                out.push(SCHEME_ERASURE_CODING);
                out.extend_from_slice(&data.to_be_bytes());
                out.extend_from_slice(&total.to_be_bytes());
            }
            Scheme::Replication { copies } => {
                out.push(SCHEME_REPLICATION);
                out.extend_from_slice(&copies.to_be_bytes());
            }
        }
        out.extend_from_slice(&self.sealed_len.to_be_bytes());
        for digest in &self.fragment_digests {
            out.extend_from_slice(&digest.0);
        }
        out
    }

    /// Parses a manifest received from storage or the network.
    ///
    /// # Errors
    ///
    /// Fails on anything but a complete, consistent manifest in a known
    /// format version and algorithm suite.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, FormatError> {
        let mut r = Reader::new(bytes);
        r.header(MANIFEST_MAGIC)?;
        let registry = RegistryId::from_bytes(r.array()?);
        let id = Digest(r.array()?);
        let scheme = match r.u8()? {
            SCHEME_ERASURE_CODING => Scheme::ErasureCoding {
                data: r.u16()?,
                total: r.u16()?,
            },
            SCHEME_REPLICATION => Scheme::Replication { copies: r.u16()? },
            other => return Err(FormatError::UnknownScheme(other)),
        };
        if !scheme.is_valid() {
            return Err(FormatError::InvalidScheme);
        }
        let sealed_len = r.u64()?;
        let fragment_count = match scheme {
            Scheme::ErasureCoding { total, .. } => total,
            Scheme::Replication { copies } => copies,
        };
        let fragment_digests = (0..fragment_count)
            .map(|_| r.array().map(Digest))
            .collect::<Result<_, _>>()?;
        r.finish()?;
        Ok(Self {
            registry,
            id,
            scheme,
            sealed_len,
            fragment_digests,
        })
    }
}

impl Fragment {
    /// Serializes the fragment in the current format.
    ///
    /// # Panics
    ///
    /// Never: fragments are produced by [`crate::object::encode`], which
    /// refuses objects above [`crate::object::MAX_OBJECT_LEN`], so fragment
    /// lengths always fit the 32-bit length field.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let len = u32::try_from(self.bytes.len()).expect("fragment length fits in u32");
        let mut out = Vec::with_capacity(4 + 2 + 32 + 32 + 2 + 4 + self.bytes.len());
        out.extend_from_slice(FRAGMENT_MAGIC);
        out.extend_from_slice(&[FORMAT_V1, SUITE_V1]);
        out.extend_from_slice(self.registry.as_bytes());
        out.extend_from_slice(&self.object.0);
        out.extend_from_slice(&self.index.to_be_bytes());
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(&self.bytes);
        out
    }

    /// Parses a fragment received from storage or the network.
    ///
    /// Parsing only checks the structure: use
    /// [`Manifest::is_intact`] to check the content.
    ///
    /// # Errors
    ///
    /// Fails on anything but a complete fragment in a known format version
    /// and algorithm suite.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, FormatError> {
        let mut r = Reader::new(bytes);
        r.header(FRAGMENT_MAGIC)?;
        let registry = RegistryId::from_bytes(r.array()?);
        let object = Digest(r.array()?);
        let index = r.u16()?;
        let len = usize::try_from(r.u32()?).map_err(|_| FormatError::Truncated)?;
        let bytes = r.take(len)?.to_vec();
        r.finish()?;
        Ok(Self {
            registry,
            object,
            index,
            bytes,
        })
    }
}

/// Bounds-checked cursor over untrusted bytes.
struct Reader<'a> {
    rest: &'a [u8],
}

impl<'a> Reader<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { rest: bytes }
    }

    fn take(&mut self, len: usize) -> Result<&'a [u8], FormatError> {
        let (head, tail) = self
            .rest
            .split_at_checked(len)
            .ok_or(FormatError::Truncated)?;
        self.rest = tail;
        Ok(head)
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N], FormatError> {
        self.take(N)?.try_into().map_err(|_| FormatError::Truncated)
    }

    fn u8(&mut self) -> Result<u8, FormatError> {
        Ok(u8::from_be_bytes(self.array()?))
    }

    fn u16(&mut self) -> Result<u16, FormatError> {
        Ok(u16::from_be_bytes(self.array()?))
    }

    fn u32(&mut self) -> Result<u32, FormatError> {
        Ok(u32::from_be_bytes(self.array()?))
    }

    fn u64(&mut self) -> Result<u64, FormatError> {
        Ok(u64::from_be_bytes(self.array()?))
    }

    /// Checks magic bytes, format version and algorithm suite.
    fn header(&mut self, magic: &[u8; 4]) -> Result<(), FormatError> {
        if self.array::<4>()? != *magic {
            return Err(FormatError::BadMagic);
        }
        match self.u8()? {
            FORMAT_V1 => {}
            other => return Err(FormatError::UnknownVersion(other)),
        }
        match self.u8()? {
            SUITE_V1 => Ok(()),
            other => Err(FormatError::UnknownSuite(other)),
        }
    }

    fn finish(self) -> Result<(), FormatError> {
        if self.rest.is_empty() {
            Ok(())
        } else {
            Err(FormatError::TrailingBytes)
        }
    }
}

/// Why bytes could not be parsed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum FormatError {
    /// Not a rednet structure of the expected kind.
    #[error("unexpected magic bytes")]
    BadMagic,
    /// Written by a newer (or unknown) format version.
    #[error("unknown format version {0}")]
    UnknownVersion(u8),
    /// Uses algorithms this build does not know.
    #[error("unknown algorithm suite {0}")]
    UnknownSuite(u8),
    /// Unknown redundancy scheme tag.
    #[error("unknown redundancy scheme {0}")]
    UnknownScheme(u8),
    /// Redundancy parameters that cannot describe a stored object.
    #[error("invalid redundancy scheme")]
    InvalidScheme,
    /// Input ends too early.
    #[error("input is truncated")]
    Truncated,
    /// Input continues after the end of the structure.
    #[error("unexpected trailing bytes")]
    TrailingBytes,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::object::{Fragment, ObjectKey, encode};

    const REGISTRY: RegistryId = RegistryId::from_bytes([1; 32]);
    const FOUR_OF_SIX: Scheme = Scheme::ErasureCoding { data: 4, total: 6 };

    fn sample(scheme: Scheme) -> (Manifest, Vec<Fragment>) {
        encode(
            REGISTRY,
            b"holiday.mp4",
            &ObjectKey::from_bytes([7; 32]),
            scheme,
        )
        .expect("encode")
    }

    #[test]
    fn manifest_round_trips_through_bytes() {
        for scheme in [FOUR_OF_SIX, Scheme::Replication { copies: 3 }] {
            let (manifest, _) = sample(scheme);

            let parsed = Manifest::from_bytes(&manifest.to_bytes()).expect("parse");

            assert_eq!(parsed, manifest);
        }
    }
    #[test]
    fn manifest_from_a_newer_format_version_is_rejected() {
        let mut bytes = sample(FOUR_OF_SIX).0.to_bytes();
        bytes[4] = 2;

        assert_eq!(
            Manifest::from_bytes(&bytes),
            Err(FormatError::UnknownVersion(2))
        );
    }

    #[test]
    fn manifest_with_an_unknown_algorithm_suite_is_rejected() {
        let mut bytes = sample(FOUR_OF_SIX).0.to_bytes();
        bytes[5] = 9;

        assert_eq!(
            Manifest::from_bytes(&bytes),
            Err(FormatError::UnknownSuite(9))
        );
    }

    #[test]
    fn fragment_bytes_are_not_mistaken_for_a_manifest() {
        let mut bytes = sample(FOUR_OF_SIX).0.to_bytes();
        bytes[..4].copy_from_slice(b"RNFG");

        assert_eq!(Manifest::from_bytes(&bytes), Err(FormatError::BadMagic));
    }

    #[test]
    fn every_truncation_of_a_manifest_is_rejected() {
        let bytes = sample(FOUR_OF_SIX).0.to_bytes();

        for len in 0..bytes.len() {
            assert_eq!(
                Manifest::from_bytes(&bytes[..len]),
                Err(FormatError::Truncated),
                "truncated to {len} bytes"
            );
        }
    }

    #[test]
    fn manifest_with_trailing_bytes_is_rejected() {
        let mut bytes = sample(FOUR_OF_SIX).0.to_bytes();
        bytes.push(0);

        assert_eq!(
            Manifest::from_bytes(&bytes),
            Err(FormatError::TrailingBytes)
        );
    }

    #[test]
    fn manifest_with_an_impossible_scheme_is_rejected() {
        // Scheme fields start after magic, version, suite, registry and id.
        const SCHEME_AT: usize = 4 + 1 + 1 + 32 + 32;
        let original = sample(FOUR_OF_SIX).0.to_bytes();

        for (data, total) in [(0u16, 6u16), (6, 6), (7, 6)] {
            let mut bytes = original.clone();
            bytes[SCHEME_AT + 1..SCHEME_AT + 3].copy_from_slice(&data.to_be_bytes());
            bytes[SCHEME_AT + 3..SCHEME_AT + 5].copy_from_slice(&total.to_be_bytes());

            assert_eq!(
                Manifest::from_bytes(&bytes),
                Err(FormatError::InvalidScheme),
                "data {data}, total {total}"
            );
        }
    }

    #[test]
    fn manifest_without_any_copy_is_rejected() {
        let mut bytes = sample(Scheme::Replication { copies: 3 }).0.to_bytes();
        const SCHEME_AT: usize = 4 + 1 + 1 + 32 + 32;
        bytes.truncate(SCHEME_AT + 1);
        bytes.extend_from_slice(&0u16.to_be_bytes());
        bytes.extend_from_slice(&0u64.to_be_bytes());

        assert_eq!(
            Manifest::from_bytes(&bytes),
            Err(FormatError::InvalidScheme)
        );
    }
    #[test]
    fn fragment_round_trips_through_bytes() {
        let (manifest, fragments) = sample(FOUR_OF_SIX);

        for fragment in &fragments {
            let parsed = Fragment::from_bytes(&fragment.to_bytes()).expect("parse");

            assert_eq!(&parsed, fragment);
            assert_eq!(parsed.object(), manifest.id());
            assert_eq!(parsed.registry(), REGISTRY);
        }
    }

    #[test]
    fn every_truncation_of_a_fragment_is_rejected() {
        let bytes = sample(FOUR_OF_SIX).1[0].to_bytes();

        for len in 0..bytes.len() {
            assert_eq!(
                Fragment::from_bytes(&bytes[..len]),
                Err(FormatError::Truncated),
                "truncated to {len} bytes"
            );
        }
    }

    #[test]
    fn manifest_bytes_are_not_mistaken_for_a_fragment() {
        let bytes = sample(FOUR_OF_SIX).0.to_bytes();

        assert_eq!(Fragment::from_bytes(&bytes), Err(FormatError::BadMagic));
    }

    proptest::proptest! {
        #[test]
        fn arbitrary_bytes_never_panic_the_parsers(
            bytes in proptest::collection::vec(proptest::num::u8::ANY, 0..512),
        ) {
            let _ = Manifest::from_bytes(&bytes);
            let _ = Fragment::from_bytes(&bytes);
        }
    }
}
