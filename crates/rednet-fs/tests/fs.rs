//! File system scenarios over the in-memory backend.

use rednet_fs::dir::DirCap;
use rednet_fs::memory::MemoryBackend;
use rednet_fs::{Fs, FsError, Kind, Owner};

fn owner(device: u8) -> Owner {
    Owner {
        device_key: [device; 32],
        user: [1; 32],
        dedup: [2; 32],
        chunking: [3; 32],
    }
}

fn mount(backend: &MemoryBackend, device: u8, cache: &tempfile::TempDir) -> Fs<MemoryBackend> {
    let mut fs = Fs::new(
        backend.clone(),
        owner(device),
        DirCap::derive(&[9; 32]),
        cache.path(),
        64 << 20,
    )
    .expect("fs");
    fs.dir_ttl_ms = 0;
    fs
}

fn photo(len: usize, seed: u8) -> Vec<u8> {
    let mut state = u64::from(seed) | 1;
    (0..len)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state.to_le_bytes()[0]
        })
        .collect()
}

#[tokio::test]
async fn files_and_directories_round_trip() {
    let (backend, cache) = (MemoryBackend::new(), tempfile::tempdir().expect("tmp"));
    let fs = mount(&backend, 1, &cache);

    fs.mkdir("/Photos").await.expect("mkdir");
    fs.mkdir("/Photos/2026").await.expect("mkdir");
    fs.write("/Photos/2026/beach.jpg", &photo(3_000_000, 1))
        .await
        .expect("write");
    fs.write("/notes.txt", b"hello").await.expect("write");

    let root: Vec<(String, Kind)> = fs
        .read_dir("/")
        .await
        .expect("ls")
        .into_iter()
        .map(|s| (s.name, s.kind))
        .collect();
    assert_eq!(
        root,
        [
            ("Photos".to_owned(), Kind::Dir),
            ("notes.txt".to_owned(), Kind::File)
        ]
    );
    assert_eq!(
        fs.read("/Photos/2026/beach.jpg").await.expect("read"),
        photo(3_000_000, 1)
    );
    assert_eq!(
        fs.stat("/Photos/2026/beach.jpg").await.expect("stat").size,
        3_000_000
    );
}

#[tokio::test]
async fn another_device_of_the_same_user_sees_the_files() {
    let backend = MemoryBackend::new();
    let (cache_a, cache_b) = (
        tempfile::tempdir().expect("tmp"),
        tempfile::tempdir().expect("tmp"),
    );
    let laptop = mount(&backend, 1, &cache_a);
    let desktop = mount(&backend, 2, &cache_b);

    laptop.write("/cv.pdf", b"curriculum").await.expect("write");

    assert_eq!(desktop.read("/cv.pdf").await.expect("read"), b"curriculum");
}

#[tokio::test]
async fn range_reads_fetch_only_what_is_needed() {
    let (backend, cache) = (MemoryBackend::new(), tempfile::tempdir().expect("tmp"));
    let fs = mount(&backend, 1, &cache);
    let video = photo(10_000_000, 2);
    fs.write("/video.mp4", &video).await.expect("write");

    let part = fs
        .read_at("/video.mp4", 5_000_000, 1000)
        .await
        .expect("read");

    assert_eq!(part, &video[5_000_000..5_001_000]);
    assert_eq!(
        fs.read_at("/video.mp4", 9_999_990, 100)
            .await
            .expect("tail")
            .len(),
        10
    );
}

#[tokio::test]
async fn editing_a_large_file_reuses_unchanged_chunks() {
    let (backend, cache) = (MemoryBackend::new(), tempfile::tempdir().expect("tmp"));
    let fs = mount(&backend, 1, &cache);
    let mut video = photo(16_000_000, 3);
    fs.write("/video.mp4", &video).await.expect("write");
    let before = backend.chunk_count();

    video.splice(8_000_000..8_000_000, *b"a small edit");
    fs.write("/video.mp4", &video).await.expect("write");

    assert!(
        backend.chunk_count() - before <= 2,
        "{} new chunks",
        backend.chunk_count() - before
    );
    assert_eq!(fs.read("/video.mp4").await.expect("read"), video);
}

#[tokio::test]
async fn each_save_is_a_version_that_can_be_restored() {
    let (backend, cache) = (MemoryBackend::new(), tempfile::tempdir().expect("tmp"));
    let fs = mount(&backend, 1, &cache);
    fs.write("/budget.ods", b"v1").await.expect("write");
    fs.write("/budget.ods", b"v2").await.expect("write");
    fs.write("/budget.ods", b"encrypted by ransomware")
        .await
        .expect("write");

    let versions = fs.versions("/budget.ods").await.expect("versions");
    assert_eq!(versions.len(), 3);
    fs.restore("/budget.ods", versions[1].op)
        .await
        .expect("restore");

    assert_eq!(fs.read("/budget.ods").await.expect("read"), b"v2");
}

#[tokio::test]
async fn deleted_file_can_be_restored_from_its_history() {
    let (backend, cache) = (MemoryBackend::new(), tempfile::tempdir().expect("tmp"));
    let fs = mount(&backend, 1, &cache);
    fs.write("/thesis.tex", b"precious").await.expect("write");

    fs.remove("/thesis.tex").await.expect("rm");
    assert_eq!(fs.read("/thesis.tex").await, Err(FsError::NotFound));

    let versions = fs.versions("/thesis.tex").await.expect("versions");
    fs.restore("/thesis.tex", versions[0].op)
        .await
        .expect("restore");
    assert_eq!(fs.read("/thesis.tex").await.expect("read"), b"precious");
}

#[tokio::test]
async fn offline_edits_on_two_devices_keep_both_copies() {
    let backend = MemoryBackend::new();
    let (cache_a, cache_b) = (
        tempfile::tempdir().expect("tmp"),
        tempfile::tempdir().expect("tmp"),
    );
    let laptop = mount(&backend, 1, &cache_a);
    let desktop = mount(&backend, 2, &cache_b);
    laptop.write("/todo.md", b"base").await.expect("write");

    // Both devices edit from the same base: simulate by writing the two
    // directory versions concurrently from two separate backends, then merge.
    let laptop_side = MemoryBackend::new();
    for record in backend.raw_records(laptop.root().id()) {
        rednet_fs::Backend::put_record(&laptop_side, record)
            .await
            .expect("copy");
    }
    let offline_laptop = mount(&laptop_side, 1, &cache_a);
    offline_laptop
        .write("/todo.md", b"laptop edit")
        .await
        .expect("write");
    desktop
        .write("/todo.md", b"desktop edit")
        .await
        .expect("write");
    for record in laptop_side.raw_records(laptop.root().id()) {
        rednet_fs::Backend::put_record(&backend, record)
            .await
            .expect("merge");
    }

    let names: Vec<String> = desktop
        .read_dir("/")
        .await
        .expect("ls")
        .into_iter()
        .map(|s| s.name)
        .collect();
    assert_eq!(names.len(), 2, "{names:?}");
    assert!(names.contains(&"todo.md".to_owned()));
    assert!(names.iter().any(|n| n.contains("conflit")));
}

#[tokio::test]
async fn rename_moves_files_between_directories() {
    let (backend, cache) = (MemoryBackend::new(), tempfile::tempdir().expect("tmp"));
    let fs = mount(&backend, 1, &cache);
    fs.mkdir("/a").await.expect("mkdir");
    fs.mkdir("/b").await.expect("mkdir");
    fs.write("/a/f.txt", b"content").await.expect("write");

    fs.rename("/a/f.txt", "/b/g.txt").await.expect("mv");
    fs.rename("/b/g.txt", "/b/h.txt").await.expect("mv");

    assert_eq!(fs.read("/b/h.txt").await.expect("read"), b"content");
    assert!(fs.read_dir("/a").await.expect("ls").is_empty());
    assert_eq!(fs.read_dir("/b").await.expect("ls").len(), 1);
}

#[tokio::test]
async fn non_empty_directories_cannot_be_removed() {
    let (backend, cache) = (MemoryBackend::new(), tempfile::tempdir().expect("tmp"));
    let fs = mount(&backend, 1, &cache);
    fs.mkdir("/d").await.expect("mkdir");
    fs.write("/d/x", b"x").await.expect("write");

    assert_eq!(fs.remove("/d").await, Err(FsError::NotEmpty));
    fs.remove("/d/x").await.expect("rm");
    fs.remove("/d").await.expect("rmdir");
}

#[tokio::test]
async fn hosts_see_neither_names_nor_contents() {
    let (backend, cache) = (MemoryBackend::new(), tempfile::tempdir().expect("tmp"));
    let fs = mount(&backend, 1, &cache);
    fs.write("/secret-plans.txt", b"TOP-SECRET-CONTENT")
        .await
        .expect("write");

    let mut visible: Vec<Vec<u8>> = backend.raw_fragments();
    visible.extend(
        backend
            .raw_records(fs.root().id())
            .iter()
            .map(rednet_core::record::Record::to_bytes),
    );

    for bytes in visible {
        for needle in [&b"secret-plans"[..], b"TOP-SECRET"] {
            assert!(!bytes.windows(needle.len()).any(|w| w == needle));
        }
    }
}

#[tokio::test]
async fn garbage_collection_respects_retention_and_shared_chunks() {
    let (backend, cache) = (MemoryBackend::new(), tempfile::tempdir().expect("tmp"));
    let fs = mount(&backend, 1, &cache);
    fs.write("/a.bin", &photo(1_000, 4)).await.expect("write");
    fs.write("/copy.bin", &photo(1_000, 4))
        .await
        .expect("write"); // same content: same chunk
    fs.write("/a.bin", b"new version").await.expect("write");

    // Within retention nothing goes away.
    assert_eq!(fs.collect_garbage(3_600_000).await.expect("gc"), 0);
    assert_eq!(fs.versions("/a.bin").await.expect("versions").len(), 2);

    // With zero retention the old version is dropped, but its chunk is still
    // used by copy.bin, so it is not released.
    tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    assert_eq!(fs.collect_garbage(0).await.expect("gc"), 0);
    assert_eq!(fs.versions("/a.bin").await.expect("versions").len(), 1);
    assert_eq!(fs.read("/copy.bin").await.expect("read"), photo(1_000, 4));

    fs.remove("/copy.bin").await.expect("rm");
    tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    assert_eq!(fs.collect_garbage(0).await.expect("gc"), 1);
    assert_eq!(backend.released().len(), 1);
}

#[tokio::test]
async fn reads_are_served_from_the_cache() {
    let (backend, cache) = (MemoryBackend::new(), tempfile::tempdir().expect("tmp"));
    let fs = mount(&backend, 1, &cache);
    fs.write("/song.flac", &photo(500_000, 5))
        .await
        .expect("write");

    let other_cache = tempfile::tempdir().expect("tmp");
    let cold = mount(&backend, 2, &other_cache);

    // The network loses the chunks: only the device that wrote them still
    // has them, in its local cache.
    backend.lose_chunks();

    assert_eq!(
        fs.read("/song.flac").await.expect("read"),
        photo(500_000, 5)
    );
    assert_eq!(cold.read("/song.flac").await, Err(FsError::NotFound));
}

#[tokio::test]
async fn read_only_capability_refuses_writes() {
    let (backend, cache) = (MemoryBackend::new(), tempfile::tempdir().expect("tmp"));
    let writer = mount(&backend, 1, &cache);
    writer.write("/shared.txt", b"hi").await.expect("write");
    let reader = Fs::new(
        backend.clone(),
        owner(3),
        DirCap::derive(&[9; 32]).read_only(),
        cache.path(),
        1 << 20,
    )
    .expect("fs");

    assert_eq!(reader.read("/shared.txt").await.expect("read"), b"hi");
    assert_eq!(
        reader.write("/shared.txt", b"vandalism").await,
        Err(FsError::ReadOnly)
    );
}

#[tokio::test]
async fn invalid_paths_are_rejected() {
    let (backend, cache) = (MemoryBackend::new(), tempfile::tempdir().expect("tmp"));
    let fs = mount(&backend, 1, &cache);

    assert_eq!(
        fs.write("/../etc/passwd", b"x").await,
        Err(FsError::InvalidName)
    );
    assert_eq!(fs.read("/missing/file").await, Err(FsError::NotFound));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_saves_from_one_device_are_versions_not_conflicts() {
    let (backend, cache) = (MemoryBackend::new(), tempfile::tempdir().expect("tmp"));
    let fs = std::sync::Arc::new(mount(&backend, 1, &cache));

    let saves: Vec<_> = (0..5u8)
        .map(|i| {
            let fs = fs.clone();
            tokio::spawn(async move { fs.write("/notes.txt", &[i; 10]).await })
        })
        .collect();
    for save in saves {
        save.await.expect("join").expect("write");
    }

    let names: Vec<String> = fs
        .read_dir("/")
        .await
        .expect("ls")
        .into_iter()
        .map(|s| s.name)
        .collect();
    assert_eq!(names, ["notes.txt"]);
    assert_eq!(fs.versions("/notes.txt").await.expect("versions").len(), 5);
}
