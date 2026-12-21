//! Storage core of rednet.
//!
//! Turns plaintext objects into encrypted, erasure-coded fragments and back,
//! without any network or disk access. See `docs/design.md` §6.

pub mod chunking;
pub mod format;
pub mod object;
pub mod placement;
pub mod proof;
pub mod purge;
pub mod record;
pub mod redundancy;
pub mod sponsor;
