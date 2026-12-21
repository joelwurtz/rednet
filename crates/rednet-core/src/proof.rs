//! Proofs of storage (`docs/design.md` §6.7).
//!
//! A verifier only knows a fragment's BLAKE3 digest (from the manifest). It
//! asks the host for one randomly chosen 1 KiB chunk of the fragment; the
//! host answers with that chunk plus its BLAKE3 tree path (a Bao slice),
//! which the verifier checks against the digest. A host that dropped the
//! fragment cannot answer, and the verifier never needs the data itself.

use std::io::{Cursor, Read};

use crate::object::Digest;

/// Size of the chunk a challenge asks for.
pub const CHUNK_LEN: u64 = 1024;

/// Number of distinct challenges a fragment of `fragment_len` bytes admits.
#[must_use]
pub fn chunk_count(fragment_len: u64) -> u64 {
    fragment_len.div_ceil(CHUNK_LEN).max(1)
}

/// Answers a challenge on `chunk` for a stored fragment.
///
/// # Errors
///
/// Fails if `chunk` is outside the fragment.
pub fn prove(fragment: &[u8], chunk: u64) -> Result<Vec<u8>, ProofError> {
    let len = fragment.len() as u64;
    if chunk >= chunk_count(len) {
        return Err(ProofError::ChunkOutOfRange);
    }
    let (outboard, _) = bao::encode::outboard(fragment);
    let mut extractor = bao::encode::SliceExtractor::new_outboard(
        Cursor::new(fragment),
        Cursor::new(&outboard[..]),
        chunk * CHUNK_LEN,
        CHUNK_LEN,
    );
    let mut proof = Vec::new();
    extractor
        .read_to_end(&mut proof)
        .map_err(|_| ProofError::ChunkOutOfRange)?;
    Ok(proof)
}

/// Checks a host's answer to a challenge on `chunk`.
#[must_use]
pub fn verify(expected: Digest, chunk: u64, proof: &[u8]) -> bool {
    let hash = blake3::Hash::from_bytes(*expected.as_bytes());
    let mut decoder = bao::decode::SliceDecoder::new(proof, &hash, chunk * CHUNK_LEN, CHUNK_LEN);
    let mut content = Vec::new();
    decoder.read_to_end(&mut content).is_ok() && !content.is_empty()
}

/// Why a proof could not be produced.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ProofError {
    /// The challenged chunk does not exist.
    #[error("challenged chunk is outside the fragment")]
    ChunkOutOfRange,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fragment() -> Vec<u8> {
        (0..10_000u32).map(|i| (i % 251) as u8).collect()
    }

    #[test]
    fn host_holding_the_fragment_passes_every_challenge() {
        let fragment = fragment();
        let digest = Digest::of(&fragment);

        for chunk in 0..chunk_count(fragment.len() as u64) {
            let proof = prove(&fragment, chunk).expect("prove");
            assert!(verify(digest, chunk, &proof), "chunk {chunk}");
        }
    }

    #[test]
    fn host_with_altered_data_fails_the_challenge() {
        let mut fragment = fragment();
        let digest = Digest::of(&fragment);
        fragment[5000] ^= 1;

        let proof = prove(&fragment, 4).expect("prove");

        assert!(!verify(digest, 4, &proof));
    }

    #[test]
    fn answer_for_another_chunk_is_rejected() {
        let fragment = fragment();
        let digest = Digest::of(&fragment);

        let proof = prove(&fragment, 2).expect("prove");

        assert!(!verify(digest, 3, &proof));
    }

    #[test]
    fn garbage_answer_is_rejected() {
        let digest = Digest::of(&fragment());

        assert!(!verify(digest, 0, b"not a proof"));
        assert!(!verify(digest, 0, &[]));
    }

    #[test]
    fn proof_is_much_smaller_than_the_fragment() {
        let fragment = vec![7; 1024 * 1024];

        let proof = prove(&fragment, 300).expect("prove");

        assert!(proof.len() < 2 * 1024, "{} bytes", proof.len());
    }

    #[test]
    fn challenge_outside_the_fragment_is_refused() {
        assert_eq!(prove(&fragment(), 10), Err(ProofError::ChunkOutOfRange));
    }
}
