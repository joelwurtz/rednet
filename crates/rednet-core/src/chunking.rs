//! Content-defined chunking: splits files into chunks whose boundaries depend
//! on the content, so that a local edit only changes nearby chunks and the
//! rest deduplicates (`docs/design.md` §6.1).

use fastcdc::v2020::{FastCDC, Normalization};

/// Smallest chunk, except for the last chunk of a file (256 KiB).
pub const MIN_CHUNK_LEN: usize = 256 * 1024;
/// Target average chunk size (1 MiB).
pub const AVG_CHUNK_LEN: usize = 1024 * 1024;
/// Largest chunk (4 MiB), well below [`crate::object::MAX_OBJECT_LEN`].
pub const MAX_CHUNK_LEN: usize = 4 * 1024 * 1024;

/// BLAKE3 context deriving a user's chunking seed from their secret.
const SEED_CONTEXT_V1: &str = "rednet 2026-12 chunking seed v1";

/// Splits files into content-defined chunks.
///
/// Boundaries are keyed by a per-user secret: with a public gear table, the
/// sequence of chunk sizes of a well-known file would let a host recognise
/// that a user stores it.
#[derive(Clone)]
pub struct Chunker {
    seed: u64,
}

impl Chunker {
    /// Creates a chunker whose boundaries are keyed by `secret`.
    #[must_use]
    pub fn keyed(secret: &[u8; 32]) -> Self {
        let derived = blake3::derive_key(SEED_CONTEXT_V1, secret);
        let mut seed_bytes = [0; 8];
        seed_bytes.copy_from_slice(&derived[..8]);
        // fastcdc treats a zero seed as "no seed".
        let seed = u64::from_le_bytes(seed_bytes).max(1);
        Self { seed }
    }

    /// Splits `data` into chunks, in order. Empty input yields no chunk.
    pub fn chunks<'a>(&self, data: &'a [u8]) -> impl Iterator<Item = &'a [u8]> + use<'a> {
        FastCDC::with_level_and_seed(
            data,
            MIN_CHUNK_LEN,
            AVG_CHUNK_LEN,
            MAX_CHUNK_LEN,
            Normalization::Level1,
            self.seed,
        )
        .map(move |chunk| &data[chunk.offset..chunk.offset + chunk.length])
    }
}

impl core::fmt::Debug for Chunker {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Chunker(<keyed>)")
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use super::*;

    /// Deterministic pseudo-random bytes (xorshift64), standing in for a photo.
    fn noise(len: usize, seed: u64) -> Vec<u8> {
        let mut state = seed | 1;
        (0..len)
            .map(|_| {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                state.to_le_bytes()[0]
            })
            .collect()
    }

    fn chunker() -> Chunker {
        Chunker::keyed(&[3; 32])
    }

    #[test]
    fn chunks_reassemble_into_the_original_file() {
        let file = noise(8 * 1024 * 1024, 1);

        let rebuilt: Vec<u8> = chunker().chunks(&file).flatten().copied().collect();

        assert_eq!(rebuilt, file);
    }
    #[test]
    fn chunk_sizes_stay_within_bounds() {
        let file = noise(16 * 1024 * 1024, 2);

        let sizes: Vec<usize> = chunker().chunks(&file).map(<[u8]>::len).collect();

        let (last, others) = sizes.split_last().expect("several chunks");
        assert!(
            others
                .iter()
                .all(|&len| (MIN_CHUNK_LEN..=MAX_CHUNK_LEN).contains(&len))
        );
        assert!(*last <= MAX_CHUNK_LEN);
        assert!(
            sizes.len() >= 4,
            "16 MiB should give several chunks, got {}",
            sizes.len()
        );
    }

    #[test]
    fn inserting_bytes_mid_file_only_changes_nearby_chunks() {
        let original = noise(16 * 1024 * 1024, 3);
        let mut edited = original.clone();
        edited.splice(8 * 1024 * 1024..8 * 1024 * 1024, *b"an inserted caption");

        let before: HashSet<&[u8]> = chunker().chunks(&original).collect();
        let after: Vec<&[u8]> = chunker().chunks(&edited).collect();
        let new_chunks = after.iter().filter(|c| !before.contains(*c)).count();

        assert!(
            new_chunks <= 2,
            "{new_chunks} of {} chunks changed after a local insertion",
            after.len()
        );
    }

    #[test]
    fn different_users_cut_the_same_file_differently() {
        let file = noise(16 * 1024 * 1024, 4);

        let mine: Vec<usize> = chunker().chunks(&file).map(<[u8]>::len).collect();
        let theirs: Vec<usize> = Chunker::keyed(&[4; 32])
            .chunks(&file)
            .map(<[u8]>::len)
            .collect();

        assert_ne!(mine, theirs);
    }

    #[test]
    fn empty_file_has_no_chunk() {
        assert_eq!(chunker().chunks(&[]).count(), 0);
    }
}
