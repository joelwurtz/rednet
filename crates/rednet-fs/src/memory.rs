//! In-memory backend, for tests and tools.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};

use rednet_core::object::{self, Digest, Fragment, Manifest, ObjectKey, RegistryId};
use rednet_core::record::{Record, frontier};
use rednet_core::redundancy::Scheme;

use crate::dir::ChunkRef;
use crate::{Backend, Charge, FsError};

#[derive(Debug, Default)]
struct Inner {
    objects: BTreeMap<[u8; 32], (Manifest, Vec<Fragment>)>,
    records: BTreeMap<Digest, Vec<Record>>,
    released: BTreeSet<[u8; 32]>,
    puts: usize,
    sponsored: BTreeMap<[u8; 32], usize>,
}

/// Stores everything in memory; clones share the same storage (several
/// devices of one user, or several users of one registry).
#[derive(Debug, Clone, Default)]
pub struct MemoryBackend {
    inner: Arc<Mutex<Inner>>,
}

impl MemoryBackend {
    /// Empty storage.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Number of distinct chunks stored (deduplication shows here).
    #[must_use]
    pub fn chunk_count(&self) -> usize {
        self.inner.lock().map_or(0, |i| i.objects.len())
    }

    /// Number of chunk uploads requested.
    #[must_use]
    pub fn put_count(&self) -> usize {
        self.inner.lock().map_or(0, |i| i.puts)
    }

    /// Loses every chunk (directories are kept), as if the network were down.
    pub fn lose_chunks(&self) {
        if let Ok(mut inner) = self.inner.lock() {
            inner.objects.clear();
        }
    }

    /// Bytes uploaded at each owner's quota by someone else.
    #[must_use]
    pub fn sponsored_bytes(&self, owner: [u8; 32]) -> usize {
        self.inner
            .lock()
            .map_or(0, |i| i.sponsored.get(&owner).copied().unwrap_or(0))
    }

    /// Chunks released for deletion.
    #[must_use]
    pub fn released(&self) -> BTreeSet<[u8; 32]> {
        self.inner
            .lock()
            .map(|i| i.released.clone())
            .unwrap_or_default()
    }

    /// Raw stored versions of a record (to inspect what hosts see).
    #[must_use]
    pub fn raw_records(&self, id: Digest) -> Vec<Record> {
        self.inner
            .lock()
            .ok()
            .and_then(|i| i.records.get(&id).cloned())
            .unwrap_or_default()
    }

    /// Every stored fragment, as hosts would see them.
    #[must_use]
    pub fn raw_fragments(&self) -> Vec<Vec<u8>> {
        self.inner
            .lock()
            .map(|i| {
                i.objects
                    .values()
                    .flat_map(|(_, f)| f.iter().map(Fragment::to_bytes))
                    .collect()
            })
            .unwrap_or_default()
    }
}

const REGISTRY: RegistryId = RegistryId::from_bytes([0x11; 32]);

impl Backend for MemoryBackend {
    async fn put_chunk(
        &self,
        plaintext: Vec<u8>,
        key: ObjectKey,
        charge: Charge,
    ) -> Result<ChunkRef, FsError> {
        if let Charge::Sponsored { owner, .. } = &charge
            && let Ok(mut inner) = self.inner.lock()
        {
            *inner.sponsored.entry(*owner).or_default() += plaintext.len();
        }
        let len = u32::try_from(plaintext.len()).map_err(|_| FsError::Corrupted)?;
        let (manifest, fragments) = object::encode(
            REGISTRY,
            &plaintext,
            &key,
            Scheme::ErasureCoding { data: 2, total: 3 },
        )
        .map_err(|e| FsError::Backend(e.to_string()))?;
        let id = *manifest.id().as_bytes();
        let mut inner = self
            .inner
            .lock()
            .map_err(|_| FsError::Backend("poisoned".into()))?;
        inner.puts += 1;
        inner.objects.insert(id, (manifest.clone(), fragments));
        inner.released.remove(&id);
        Ok(ChunkRef {
            object: id,
            key: key_to_bytes(&key),
            len,
            located: manifest.to_bytes(),
        })
    }

    async fn get_chunk(&self, chunk: &ChunkRef) -> Result<Vec<u8>, FsError> {
        let (manifest, fragments) = self
            .inner
            .lock()
            .map_err(|_| FsError::Backend("poisoned".into()))?
            .objects
            .get(&chunk.object)
            .cloned()
            .ok_or(FsError::NotFound)?;
        object::decode(&manifest, &fragments, &ObjectKey::from_bytes(chunk.key))
            .map_err(|_| FsError::Corrupted)
    }

    async fn put_record(&self, record: Record) -> Result<(), FsError> {
        if !record.is_valid() {
            return Err(FsError::Corrupted);
        }
        let mut inner = self
            .inner
            .lock()
            .map_err(|_| FsError::Backend("poisoned".into()))?;
        let versions = inner.records.entry(record.id()).or_default();
        versions.push(record);
        let merged = frontier(core::mem::take(versions));
        *versions = merged;
        Ok(())
    }

    async fn get_records(&self, id: Digest) -> Result<Vec<Record>, FsError> {
        // Like a network round trip: let other tasks run in between.
        tokio::task::yield_now().await;
        Ok(self.raw_records(id))
    }

    async fn release(&self, chunk: &ChunkRef) {
        if let Ok(mut inner) = self.inner.lock() {
            inner.objects.remove(&chunk.object);
            inner.released.insert(chunk.object);
        }
    }
}

fn key_to_bytes(key: &ObjectKey) -> [u8; 32] {
    key.to_bytes()
}
