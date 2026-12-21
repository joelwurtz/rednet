//! Sharing files and folders with registry members (`docs/design.md` §8).
//!
//! A [`Grant`] carries a capability on a folder (or a file box): its read
//! key, and its write key for read-write shares. It travels sealed to the
//! recipient's exchange key inside a registry `Mail` operation. Revoking a
//! share rotates the keys of the shared folder (recursively): what the
//! recipient already read may have been copied, but nothing written after
//! the revocation is readable with the old keys.

use rednet_registry::identity::{ExchangeKey, IdentityError, seal_to};
use serde::{Deserialize, Serialize};

use crate::dir::DirCap;

/// What a share points to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SharedKind {
    /// A folder (later additions included).
    Folder,
    /// A single file (later versions included).
    File,
}

/// A share as received by its recipient.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Grant {
    /// Share identifier.
    pub id: [u8; 16],
    /// Owner (user identifier).
    pub from: [u8; 32],
    /// Owner's display name.
    pub from_name: String,
    /// Name of the shared file or folder.
    pub name: String,
    /// Capability (read-only unless shared for writing).
    pub cap: DirCap,
    /// File or folder.
    pub kind: SharedKind,
    /// Expiry (ms since the Unix epoch).
    pub expires: Option<u64>,
    /// Token charging the recipient's writes to the owner's quota.
    pub sponsor: Option<Vec<u8>>,
    /// The share was revoked (sent to the recipient so they drop it).
    pub revoked: bool,
}

impl Grant {
    /// Whether the share can still be used at `now`.
    #[must_use]
    pub fn is_active(&self, now: u64) -> bool {
        !self.revoked && self.expires.is_none_or(|e| now <= e)
    }

    /// Seals the grant for its recipient.
    ///
    /// # Errors
    ///
    /// Fails if encryption fails.
    pub fn seal(&self, to: ExchangeKey) -> Result<Vec<u8>, IdentityError> {
        let mut plain = b"rednet grant v1".to_vec();
        plain.extend(postcard::to_stdvec(self).map_err(|_| IdentityError::Crypto)?);
        seal_to(to, &plain)
    }

    /// Opens a sealed message with the recipient's exchange secret; `None`
    /// if it is not a grant for this recipient.
    #[must_use]
    pub fn open(exchange_secret: &[u8; 32], sealed: &[u8]) -> Option<Self> {
        let plain = crypto_box::SecretKey::from_bytes(*exchange_secret)
            .unseal(sealed)
            .ok()?;
        postcard::from_bytes(plain.strip_prefix(b"rednet grant v1")?).ok()
    }
}

/// A share as remembered by its owner.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutgoingShare {
    /// Share identifier.
    pub id: [u8; 16],
    /// Path of the shared file or folder in the owner's tree.
    pub path: String,
    /// Recipient.
    pub to: [u8; 32],
    /// Recipient's display name.
    pub to_name: String,
    /// Recipient's exchange key (to send new keys after a rotation).
    pub to_exchange: [u8; 32],
    /// Read-write share.
    pub write: bool,
    /// Expiry.
    pub expires: Option<u64>,
}
