//! Mounts a tree and uses it through ordinary system calls.

use std::sync::Arc;
use std::time::Duration;

use rednet_fs::dir::DirCap;
use rednet_fs::memory::MemoryBackend;
use rednet_fs::{Fs, Owner};

fn fuse_available() -> bool {
    std::path::Path::new("/dev/fuse").exists()
        && std::process::Command::new("fusermount3")
            .arg("--version")
            .output()
            .is_ok()
}

#[test]
fn tree_behaves_like_a_regular_disk() {
    if !fuse_available() {
        eprintln!("FUSE unavailable: skipped");
        return;
    }
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("rt");
    let (cache, spool, mnt) = (
        tempfile::tempdir().expect("t"),
        tempfile::tempdir().expect("t"),
        tempfile::tempdir().expect("t"),
    );
    let backend = MemoryBackend::new();
    let owner = Owner {
        device_key: [1; 32],
        user: [1; 32],
        dedup: [2; 32],
        chunking: [3; 32],
    };
    let mut fs = Fs::new(
        backend.clone(),
        owner.clone(),
        DirCap::derive(&[9; 32]),
        cache.path(),
        64 << 20,
    )
    .expect("fs");
    fs.dir_ttl_ms = 0;
    let space = Arc::new(rednet_fuse::Space::default());
    space.set(80 << 30, 2 << 30);
    let Ok(session) = rednet_fuse::mount(
        Arc::new(fs),
        runtime.handle().clone(),
        mnt.path(),
        spool.path(),
        space.clone(),
    ) else {
        eprintln!("FUSE mount not permitted here: skipped");
        return;
    };
    let root = mnt.path();

    // `df` shows the quota as the disk's size.
    let df = std::process::Command::new("stat")
        .args(["-f", "-c", "%S %b %a"])
        .arg(root)
        .output()
        .expect("stat");
    let df = String::from_utf8_lossy(&df.stdout);
    let fields: Vec<u64> = df
        .split_whitespace()
        .filter_map(|f| f.parse().ok())
        .collect();
    assert_eq!(
        fields,
        vec![4096, (80 << 30) / 4096, (78 << 30) / 4096],
        "{df}"
    );

    std::fs::create_dir(root.join("Photos")).expect("mkdir");
    std::fs::write(root.join("Photos/cat.jpg"), b"meow").expect("write");
    std::fs::write(root.join("notes.txt"), b"first").expect("write");
    std::fs::write(root.join("notes.txt"), b"second version").expect("overwrite");
    {
        use std::io::Write;
        let mut f = std::fs::OpenOptions::new()
            .append(true)
            .open(root.join("notes.txt"))
            .expect("open");
        f.write_all(b" + appended").expect("append");
    }
    std::fs::rename(root.join("Photos/cat.jpg"), root.join("Photos/chat.jpg")).expect("rename");

    // Visible immediately through the mount, even while uploads run.
    assert_eq!(
        std::fs::read(root.join("notes.txt")).expect("read"),
        b"second version + appended"
    );
    assert_eq!(
        std::fs::read(root.join("Photos/chat.jpg")).expect("read"),
        b"meow"
    );
    let mut names: Vec<String> = std::fs::read_dir(root)
        .expect("ls")
        .map(|e| e.expect("e").file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    assert_eq!(names, ["Photos", "notes.txt"]);

    // Uploads complete in the background; another device then sees the data.
    std::thread::sleep(Duration::from_millis(1500));
    let other_cache = tempfile::tempdir().expect("t");
    let mut other = Fs::new(
        backend,
        Owner {
            device_key: [2; 32],
            ..owner
        },
        DirCap::derive(&[9; 32]),
        other_cache.path(),
        1 << 20,
    )
    .expect("fs");
    other.dir_ttl_ms = 0;
    assert_eq!(
        runtime.block_on(other.read("/notes.txt")).expect("read"),
        b"second version + appended"
    );
    // Saves in quick succession may be coalesced; the latest is current.
    let versions = runtime
        .block_on(other.versions("/notes.txt"))
        .expect("versions");
    let current = versions
        .iter()
        .find(|v| v.current)
        .expect("current version");
    assert_eq!(current.file.size, b"second version + appended".len() as u64);
    assert!(
        std::fs::read_dir(spool.path())
            .expect("spool")
            .next()
            .is_none(),
        "spool not emptied"
    );

    std::fs::remove_file(root.join("Photos/chat.jpg")).expect("rm");
    std::fs::remove_dir(root.join("Photos")).expect("rmdir");
    drop(session);
}
