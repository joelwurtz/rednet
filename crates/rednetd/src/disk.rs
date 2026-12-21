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

/// One disk of a [`Disks`] store, for status reports.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiskInfo {
    /// Directory holding the fragments.
    pub path: PathBuf,
    /// Space given to the registry on it.
    pub capacity_bytes: u64,
    /// Space used by fragments.
    pub used_bytes: u64,
}

/// Fragments spread over several disks (directories), each with its own
/// size: the space a node gives is their sum.
#[derive(Debug)]
pub struct Disks {
    disks: Vec<(DiskStore, u64)>,
}

impl Disks {
    /// Opens every disk (`path`, capacity).
    ///
    /// # Errors
    ///
    /// Fails if a directory cannot be read or created.
    pub fn open(disks: &[(PathBuf, u64)]) -> Result<Self, StoreError> {
        let disks = disks
            .iter()
            .map(|(path, capacity)| Ok((DiskStore::open(path)?, *capacity)))
            .collect::<Result<_, StoreError>>()?;
        Ok(Self { disks })
    }

    /// Total space given.
    #[must_use]
    pub fn capacity_bytes(&self) -> u64 {
        self.disks.iter().map(|(_, c)| *c).sum()
    }

    /// Each disk, in order.
    #[must_use]
    pub fn disks(&self) -> Vec<DiskInfo> {
        self.disks
            .iter()
            .map(|(d, c)| DiskInfo {
                path: d.root.clone(),
                capacity_bytes: *c,
                used_bytes: d.used,
            })
            .collect()
    }

    /// Adds a disk.
    ///
    /// # Errors
    ///
    /// Fails if it is already used or cannot be opened.
    pub fn add(&mut self, path: &Path, capacity_bytes: u64) -> Result<(), StoreError> {
        if self.position(path).is_some() {
            return Err(StoreError(format!("{} is already used", path.display())));
        }
        self.disks.push((DiskStore::open(path)?, capacity_bytes));
        Ok(())
    }

    /// Changes the space given on a disk.
    ///
    /// # Errors
    ///
    /// Fails if the disk is unknown.
    pub fn resize(&mut self, path: &Path, capacity_bytes: u64) -> Result<(), StoreError> {
        let i = self.position(path).ok_or_else(|| unknown(path))?;
        self.disks[i].1 = capacity_bytes;
        Ok(())
    }

    /// Removes a disk after moving its fragments to the others.
    ///
    /// # Errors
    ///
    /// Fails, moving nothing, if the other disks lack room.
    pub fn remove_disk(&mut self, path: &Path) -> Result<(), StoreError> {
        let i = self.position(path).ok_or_else(|| unknown(path))?;
        let (leaving, _) = &self.disks[i];
        let free_elsewhere: u64 = self
            .disks
            .iter()
            .enumerate()
            .filter(|(j, _)| *j != i)
            .map(|(_, (d, c))| c.saturating_sub(d.used))
            .sum();
        if leaving.used > free_elsewhere {
            return Err(StoreError(format!(
                "the other disks lack {} bytes to take over {}",
                leaving.used - free_elsewhere,
                path.display()
            )));
        }
        let (mut leaving, _) = self.disks.remove(i);
        for key in leaving.keys()? {
            if let Some(fragment) = leaving.get(&key)? {
                self.put(key, fragment)?;
            }
            leaving.remove(&key)?;
        }
        Ok(())
    }

    fn position(&self, path: &Path) -> Option<usize> {
        self.disks.iter().position(|(d, _)| d.root == path)
    }

    fn holder(&self, key: &SlotKey) -> Option<usize> {
        self.disks
            .iter()
            .position(|(d, _)| d.sizes.contains_key(key))
    }
}

fn unknown(path: &Path) -> StoreError {
    StoreError(format!(
        "{} is not one of this node's disks",
        path.display()
    ))
}

impl Store for Disks {
    fn put(&mut self, key: SlotKey, fragment: Fragment) -> Result<(), StoreError> {
        let len = fragment.to_bytes().len() as u64;
        let target = self.holder(&key).or_else(|| {
            self.disks
                .iter()
                .enumerate()
                .map(|(i, (d, c))| (i, c.saturating_sub(d.used)))
                .filter(|(_, free)| *free >= len)
                .max_by_key(|(_, free)| *free)
                .map(|(i, _)| i)
        });
        let i = target.ok_or_else(|| StoreError("every disk is full".into()))?;
        self.disks[i].0.put(key, fragment)
    }

    fn get(&self, key: &SlotKey) -> Result<Option<Fragment>, StoreError> {
        match self.holder(key) {
            Some(i) => self.disks[i].0.get(key),
            None => Ok(None),
        }
    }

    fn remove(&mut self, key: &SlotKey) -> Result<(), StoreError> {
        match self.holder(key) {
            Some(i) => self.disks[i].0.remove(key),
            None => Ok(()),
        }
    }

    fn keys(&self) -> Result<Vec<SlotKey>, StoreError> {
        Ok(self
            .disks
            .iter()
            .flat_map(|(d, _)| d.sizes.keys().copied())
            .collect())
    }

    fn used_bytes(&self) -> u64 {
        self.disks.iter().map(|(d, _)| d.used).sum()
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

    /// Ten fragments of one object, and the size of each.
    fn fragments() -> (Vec<(SlotKey, Fragment)>, u64) {
        let (manifest, fragments) = encode(
            RegistryId::from_bytes([1; 32]),
            &[7; 10_000],
            &ObjectKey::from_bytes([2; 32]),
            Scheme::ErasureCoding { data: 5, total: 10 },
        )
        .expect("encode");
        let len = fragments[0].to_bytes().len() as u64;
        let keyed = fragments
            .into_iter()
            .zip(0u16..)
            .map(|(f, index)| {
                (
                    SlotKey {
                        object: manifest.id(),
                        epoch: 1,
                        index,
                    },
                    f,
                )
            })
            .collect();
        (keyed, len)
    }

    #[test]
    fn fragments_spread_over_the_disks_and_survive_reopening() {
        let (a, b) = (
            tempfile::tempdir().expect("a"),
            tempfile::tempdir().expect("b"),
        );
        let (fragments, len) = fragments();
        let disks = [
            (a.path().to_owned(), 6 * len),
            (b.path().to_owned(), 6 * len),
        ];

        let mut store = Disks::open(&disks).expect("open");
        for (key, fragment) in &fragments {
            store.put(*key, fragment.clone()).expect("put");
        }
        assert_eq!(store.capacity_bytes(), 12 * len);
        let used: Vec<u64> = store.disks().iter().map(|d| d.used_bytes).collect();
        assert_eq!(used, vec![5 * len, 5 * len], "spread by free space");
        drop(store);

        let store = Disks::open(&disks).expect("reopen");
        assert_eq!(store.used_bytes(), 10 * len);
        for (key, fragment) in &fragments {
            assert_eq!(store.get(key).expect("get").as_ref(), Some(fragment));
        }
    }

    #[test]
    fn full_disks_refuse_more_fragments() {
        let dir = tempfile::tempdir().expect("dir");
        let (fragments, len) = fragments();
        let mut store = Disks::open(&[(dir.path().to_owned(), 2 * len)]).expect("open");

        store
            .put(fragments[0].0, fragments[0].1.clone())
            .expect("first");
        store
            .put(fragments[1].0, fragments[1].1.clone())
            .expect("second");

        assert!(store.put(fragments[2].0, fragments[2].1.clone()).is_err());
    }

    #[test]
    fn removing_a_disk_moves_its_fragments_to_the_others() {
        let (a, b) = (
            tempfile::tempdir().expect("a"),
            tempfile::tempdir().expect("b"),
        );
        let (fragments, len) = fragments();
        let mut store = Disks::open(&[(a.path().to_owned(), 10 * len)]).expect("open");
        for (key, fragment) in &fragments[..4] {
            store.put(*key, fragment.clone()).expect("put");
        }

        // Not enough room elsewhere: refused, nothing moves.
        store.add(b.path(), 2 * len).expect("add");
        assert!(store.remove_disk(a.path()).is_err());
        assert_eq!(store.disks().len(), 2);

        store.resize(b.path(), 10 * len).expect("resize");
        store.remove_disk(a.path()).expect("remove");
        assert_eq!(store.disks().len(), 1);
        for (key, fragment) in &fragments[..4] {
            assert_eq!(store.get(key).expect("get").as_ref(), Some(fragment));
        }
        assert_eq!(std::fs::read_dir(a.path()).expect("a").count(), 0);
    }
}
