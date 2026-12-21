//! Fragment storage on disk: one file per fragment.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use rednet_core::object::{Digest, Fragment};
use rednet_node::{SlotKey, Store, StoreError};

/// Fragments under `<root>/<object hex>/<epoch>-<index>`.
#[derive(Debug)]
pub struct DiskStore {
    root: PathBuf,
    sizes: BTreeMap<SlotKey, u64>,
    used: u64,
}

fn err(e: impl std::fmt::Display) -> StoreError {
    StoreError(e.to_string())
}

impl DiskStore {
    /// Opens (or creates) a store and indexes the fragments it holds.
    ///
    /// # Errors
    ///
    /// Fails if the directory cannot be read or created.
    pub fn open(root: &Path) -> Result<Self, StoreError> {
        fs::create_dir_all(root).map_err(err)?;
        let mut sizes = BTreeMap::new();
        for object_dir in fs::read_dir(root).map_err(err)? {
            let object_dir = object_dir.map_err(err)?;
            let Some(object) = parse_digest(&object_dir.file_name().to_string_lossy()) else {
                continue;
            };
            for file in fs::read_dir(object_dir.path()).map_err(err)? {
                let file = file.map_err(err)?;
                let name = file.file_name().to_string_lossy().into_owned();
                let Some((epoch, index)) = name.split_once('-') else {
                    continue;
                };
                let (Ok(epoch), Ok(index)) = (epoch.parse(), index.parse()) else {
                    continue;
                };
                let len = file.metadata().map_err(err)?.len();
                sizes.insert(
                    SlotKey {
                        object,
                        epoch,
                        index,
                    },
                    len,
                );
            }
        }
        let used = sizes.values().sum();
        Ok(Self {
            root: root.to_owned(),
            sizes,
            used,
        })
    }

    fn path(&self, key: &SlotKey) -> PathBuf {
        self.root
            .join(hex::encode(key.object.as_bytes()))
            .join(format!("{}-{}", key.epoch, key.index))
    }
}

fn parse_digest(name: &str) -> Option<Digest> {
    let bytes: [u8; 32] = hex::decode(name).ok()?.try_into().ok()?;
    Some(Digest::from_bytes(bytes))
}

impl Store for DiskStore {
    fn put(&mut self, key: SlotKey, fragment: Fragment) -> Result<(), StoreError> {
        let path = self.path(&key);
        if let Some(dir) = path.parent() {
            fs::create_dir_all(dir).map_err(err)?;
        }
        let bytes = fragment.to_bytes();
        // Write then rename: a crash never leaves a half-written fragment.
        let tmp = path.with_extension("tmp");
        fs::write(&tmp, &bytes).map_err(err)?;
        fs::rename(&tmp, &path).map_err(err)?;
        let len = bytes.len() as u64;
        self.used += len;
        if let Some(old) = self.sizes.insert(key, len) {
            self.used -= old;
        }
        Ok(())
    }

    fn get(&self, key: &SlotKey) -> Result<Option<Fragment>, StoreError> {
        if !self.sizes.contains_key(key) {
            return Ok(None);
        }
        match fs::read(self.path(key)) {
            // A fragment that does not parse is as good as missing: audits
            // and repairs take over.
            Ok(bytes) => Ok(Fragment::from_bytes(&bytes).ok()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(err(e)),
        }
    }

    fn remove(&mut self, key: &SlotKey) -> Result<(), StoreError> {
        if let Some(len) = self.sizes.remove(key) {
            self.used -= len;
            let path = self.path(key);
            let _ = fs::remove_file(&path);
            if let Some(dir) = path.parent() {
                let _ = fs::remove_dir(dir); // only succeeds once empty
            }
        }
        Ok(())
    }

    fn keys(&self) -> Result<Vec<SlotKey>, StoreError> {
        Ok(self.sizes.keys().copied().collect())
    }

    fn used_bytes(&self) -> u64 {
        self.used
    }
}

#[cfg(test)]
mod tests {
    use rednet_core::object::{ObjectKey, RegistryId, encode};
    use rednet_core::redundancy::Scheme;

    use super::*;

    #[test]
    fn fragments_survive_reopening_the_store() {
        let dir = tempfile::tempdir().expect("tempdir");
        let (manifest, fragments) = encode(
            RegistryId::from_bytes([1; 32]),
            b"on disk",
            &ObjectKey::from_bytes([2; 32]),
            Scheme::ErasureCoding { data: 2, total: 3 },
        )
        .expect("encode");
        let key = SlotKey {
            object: manifest.id(),
            epoch: 1,
            index: 0,
        };

        let mut store = DiskStore::open(dir.path()).expect("open");
        store.put(key, fragments[0].clone()).expect("put");
        let used = store.used_bytes();
        drop(store);

        let mut store = DiskStore::open(dir.path()).expect("reopen");
        assert_eq!(store.get(&key).expect("get"), Some(fragments[0].clone()));
        assert_eq!(store.used_bytes(), used);
        store.remove(&key).expect("remove");
        assert_eq!(store.used_bytes(), 0);
        assert_eq!(store.get(&key).expect("get"), None);
    }
}
