//! Local cache of decrypted chunks (`docs/design.md` §7.5).
//!
//! Least-recently-used chunks are evicted once the cache exceeds its size.
//! Pinned chunks (files marked "always available offline") are never
//! evicted.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Copy)]
struct Meta {
    len: u64,
    last_use: u64,
}

/// On-disk LRU cache of chunk plaintexts, keyed by object identifier.
#[derive(Debug)]
pub struct Cache {
    dir: PathBuf,
    max_bytes: u64,
    entries: BTreeMap<[u8; 32], Meta>,
    pinned: BTreeSet<[u8; 32]>,
    used: u64,
    clock: u64,
}

impl Cache {
    /// Opens a cache directory limited to `max_bytes`.
    ///
    /// # Errors
    ///
    /// Fails if the directory cannot be created or read.
    pub fn open(dir: &Path, max_bytes: u64) -> std::io::Result<Self> {
        fs::create_dir_all(dir)?;
        let mut entries = BTreeMap::new();
        for file in fs::read_dir(dir)? {
            let file = file?;
            let name = file.file_name().to_string_lossy().into_owned();
            let Some(object) = parse(&name) else { continue };
            entries.insert(
                object,
                Meta {
                    len: file.metadata()?.len(),
                    last_use: 0,
                },
            );
        }
        let used = entries.values().map(|m| m.len).sum();
        let mut cache = Self {
            dir: dir.to_owned(),
            max_bytes,
            entries,
            pinned: BTreeSet::new(),
            used,
            clock: 0,
        };
        cache.evict();
        Ok(cache)
    }

    fn path(&self, object: &[u8; 32]) -> PathBuf {
        self.dir.join(hex(object))
    }

    /// A cached chunk.
    pub fn get(&mut self, object: &[u8; 32]) -> Option<Vec<u8>> {
        let meta = self.entries.get_mut(object)?;
        self.clock += 1;
        meta.last_use = self.clock;
        fs::read(self.dir.join(hex(object))).ok()
    }

    /// Adds a chunk, then evicts if over the limit.
    pub fn put(&mut self, object: [u8; 32], bytes: &[u8]) {
        if fs::write(self.path(&object), bytes).is_err() {
            return;
        }
        self.clock += 1;
        let meta = Meta {
            len: bytes.len() as u64,
            last_use: self.clock,
        };
        if let Some(old) = self.entries.insert(object, meta) {
            self.used -= old.len;
        }
        self.used += meta.len;
        self.evict();
    }

    /// Marks chunks as never evictable (or evictable again).
    pub fn pin(&mut self, objects: impl IntoIterator<Item = [u8; 32]>, pinned: bool) {
        for object in objects {
            if pinned {
                self.pinned.insert(object);
            } else {
                self.pinned.remove(&object);
            }
        }
        self.evict();
    }

    /// Whether a chunk is cached.
    #[must_use]
    pub fn contains(&self, object: &[u8; 32]) -> bool {
        self.entries.contains_key(object)
    }

    /// Bytes used.
    #[must_use]
    pub fn used_bytes(&self) -> u64 {
        self.used
    }

    /// Changes the size limit.
    pub fn set_max_bytes(&mut self, max_bytes: u64) {
        self.max_bytes = max_bytes;
        self.evict();
    }

    fn evict(&mut self) {
        while self.used > self.max_bytes {
            let victim = self
                .entries
                .iter()
                .filter(|(o, _)| !self.pinned.contains(*o))
                .min_by_key(|(_, m)| m.last_use)
                .map(|(o, _)| *o);
            let Some(victim) = victim else { return }; // only pinned chunks left
            if let Some(meta) = self.entries.remove(&victim) {
                self.used -= meta.len;
                let _ = fs::remove_file(self.path(&victim));
            }
        }
    }
}

fn hex(bytes: &[u8; 32]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn parse(name: &str) -> Option<[u8; 32]> {
    if name.len() != 64 {
        return None;
    }
    let mut out = [0; 32];
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(name.get(2 * i..2 * i + 2)?, 16).ok()?;
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn least_recently_used_chunk_is_evicted_first() {
        let dir = tempfile::tempdir().expect("tmp");
        let mut cache = Cache::open(dir.path(), 25).expect("open");
        cache.put([1; 32], &[0; 10]);
        cache.put([2; 32], &[0; 10]);
        cache.get(&[1; 32]); // 1 is now more recent than 2

        cache.put([3; 32], &[0; 10]);

        assert!(cache.contains(&[1; 32]));
        assert!(!cache.contains(&[2; 32]));
        assert!(cache.contains(&[3; 32]));
        assert_eq!(cache.used_bytes(), 20);
    }

    #[test]
    fn pinned_chunks_are_never_evicted() {
        let dir = tempfile::tempdir().expect("tmp");
        let mut cache = Cache::open(dir.path(), 15).expect("open");
        cache.put([1; 32], &[0; 10]);
        cache.pin([[1; 32]], true);

        cache.put([2; 32], &[0; 10]);

        assert!(cache.contains(&[1; 32]));
        assert!(!cache.contains(&[2; 32]));
    }

    #[test]
    fn cache_survives_reopening_and_respects_a_smaller_limit() {
        let dir = tempfile::tempdir().expect("tmp");
        let mut cache = Cache::open(dir.path(), 100).expect("open");
        cache.put([1; 32], &[1; 10]);
        cache.put([2; 32], &[2; 10]);
        drop(cache);

        let mut cache = Cache::open(dir.path(), 10).expect("reopen");

        assert_eq!(cache.used_bytes(), 10);
        let kept = [[1; 32], [2; 32]]
            .into_iter()
            .filter(|o| cache.contains(o))
            .count();
        assert_eq!(kept, 1);
        assert!(
            cache
                .get(&[1; 32])
                .or_else(|| cache.get(&[2; 32]))
                .is_some()
        );
    }
}
