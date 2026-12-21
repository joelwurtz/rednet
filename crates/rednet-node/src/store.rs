//! Where a node keeps the fragments it hosts.

use std::collections::BTreeMap;

use rednet_core::object::{Digest, Fragment};

/// Key of a stored fragment: object, placement epoch and fragment index.
///
/// The epoch lets a node hold a new fragment (staged by a repair or a
/// re-encoding) next to the one it replaces until the change is committed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct SlotKey {
    /// Object the fragment belongs to.
    pub object: Digest,
    /// Placement epoch the fragment was stored for.
    pub epoch: u64,
    /// Fragment index in the manifest.
    pub index: u16,
}

/// Fragment storage backend (memory in simulations, disk in the daemon).
pub trait Store {
    /// Stores a fragment, replacing any previous one under the same key.
    ///
    /// # Errors
    ///
    /// Fails on storage errors.
    fn put(&mut self, key: SlotKey, fragment: Fragment) -> Result<(), StoreError>;

    /// Reads a fragment.
    ///
    /// # Errors
    ///
    /// Fails on storage errors.
    fn get(&self, key: &SlotKey) -> Result<Option<Fragment>, StoreError>;

    /// Deletes a fragment if present.
    ///
    /// # Errors
    ///
    /// Fails on storage errors.
    fn remove(&mut self, key: &SlotKey) -> Result<(), StoreError>;

    /// Keys of every stored fragment.
    ///
    /// # Errors
    ///
    /// Fails on storage errors.
    fn keys(&self) -> Result<Vec<SlotKey>, StoreError>;

    /// Bytes currently used by fragments.
    fn used_bytes(&self) -> u64;
}

/// Storage failure.
#[derive(Debug, thiserror::Error)]
#[error("storage error: {0}")]
pub struct StoreError(pub String);

/// In-memory store.
#[derive(Debug, Default, Clone)]
pub struct MemStore {
    fragments: BTreeMap<SlotKey, Fragment>,
    used: u64,
}

impl Store for MemStore {
    fn put(&mut self, key: SlotKey, fragment: Fragment) -> Result<(), StoreError> {
        self.used += fragment.bytes().len() as u64;
        if let Some(old) = self.fragments.insert(key, fragment) {
            self.used -= old.bytes().len() as u64;
        }
        Ok(())
    }

    fn get(&self, key: &SlotKey) -> Result<Option<Fragment>, StoreError> {
        Ok(self.fragments.get(key).cloned())
    }

    fn remove(&mut self, key: &SlotKey) -> Result<(), StoreError> {
        if let Some(old) = self.fragments.remove(key) {
            self.used -= old.bytes().len() as u64;
        }
        Ok(())
    }

    fn keys(&self) -> Result<Vec<SlotKey>, StoreError> {
        Ok(self.fragments.keys().copied().collect())
    }

    fn used_bytes(&self) -> u64 {
        self.used
    }
}
