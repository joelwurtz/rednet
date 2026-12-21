//! Sharing, public space and audit log.

use std::collections::{BTreeMap, BTreeSet};

use rednet_fs::dir::{Change, DirCap, DirOp, DirState};
use rednet_fs::memory::MemoryBackend;
use rednet_fs::share::Grant;
use rednet_fs::{Backend, Fs, FsError, Members, OutgoingRecipient, Owner, PUBLIC_DIR, SHARED_DIR};
use rednet_registry::identity::{DeviceKey, MasterSecret};

struct Person {
    name: &'static str,
    master: MasterSecret,
    device: [u8; 32],
}

impl Person {
    fn new(name: &'static str, seed: u8) -> Self {
        Self {
            name,
            master: MasterSecret::from_bytes([seed; 32]),
            device: [seed.wrapping_add(50); 32],
        }
    }

    fn user(&self) -> [u8; 32] {
        self.master.user_id().0
    }

    fn recipient(&self) -> OutgoingRecipient {
        OutgoingRecipient {
            user: self.user(),
            name: self.name.into(),
            exchange: self.master.exchange_key().0,
        }
    }

    fn mount(
        &self,
        backend: &MemoryBackend,
        cache: &tempfile::TempDir,
        members: &Members,
    ) -> Fs<MemoryBackend> {
        let owner = Owner {
            device_key: self.device,
            user: self.user(),
            dedup: self.master.dedup_key(),
            chunking: self.master.chunking_secret(),
        };
        let mut fs = Fs::new(
            backend.clone(),
            owner,
            DirCap::derive(&self.master.tree_key()),
            cache.path(),
            64 << 20,
        )
        .expect("fs");
        fs.dir_ttl_ms = 0;
        fs.set_members(members.clone());
        fs
    }

    /// Opens a grant the way the daemon does: sealed, then opened with the
    /// recipient's exchange secret.
    fn receive(&self, grant: &Grant) -> Grant {
        let sealed = grant.seal(self.master.exchange_key()).expect("seal");
        Grant::open(&self.master.exchange_secret().to_bytes(), &sealed).expect("open")
    }
}

fn members(people: &[&Person], admins: &[&Person]) -> Members {
    Members {
        devices: people
            .iter()
            .map(|p| (DeviceKey::from_bytes(p.device).id().0, p.user()))
            .collect(),
        admins: admins.iter().map(|p| p.user()).collect(),
        names: people
            .iter()
            .map(|p| (p.user(), p.name.to_owned()))
            .collect(),
    }
}

struct World {
    backend: MemoryBackend,
    alice: Person,
    bob: Person,
    carol: Person,
    members: Members,
    caches: Vec<tempfile::TempDir>,
}

fn world() -> World {
    let (alice, bob, carol) = (
        Person::new("Alice", 1),
        Person::new("Bob", 2),
        Person::new("Carol", 3),
    );
    let members = members(&[&alice, &bob, &carol], &[&alice]);
    World {
        backend: MemoryBackend::new(),
        alice,
        bob,
        carol,
        members,
        caches: (0..3).map(|_| tempfile::tempdir().expect("tmp")).collect(),
    }
}

impl World {
    fn fs(&self, who: usize) -> Fs<MemoryBackend> {
        let person = [&self.alice, &self.bob, &self.carol][who];
        person.mount(&self.backend, &self.caches[who], &self.members)
    }
}

#[tokio::test]
async fn read_only_share_lets_the_recipient_read_but_not_write() {
    let w = world();
    let (alice, bob) = (w.fs(0), w.fs(1));
    alice.mkdir("/Photos").await.expect("mkdir");
    alice
        .write("/Photos/beach.jpg", b"sand")
        .await
        .expect("write");

    let grant = alice
        .share("/Photos", &w.bob.recipient(), false, None, "Alice")
        .await
        .expect("share");
    bob.set_grants(vec![w.bob.receive(&grant)]);

    let shared = format!("/{SHARED_DIR}/Alice - Photos/beach.jpg");
    assert_eq!(bob.read(&shared).await.expect("read"), b"sand");
    assert_eq!(
        bob.write(&shared, b"graffiti").await,
        Err(FsError::ReadOnly)
    );
    let root: Vec<String> = bob
        .read_dir("/")
        .await
        .expect("ls")
        .into_iter()
        .map(|s| s.name)
        .collect();
    assert_eq!(root, [SHARED_DIR]);
}

#[tokio::test]
async fn shared_folder_includes_later_additions() {
    let w = world();
    let (alice, bob) = (w.fs(0), w.fs(1));
    alice.mkdir("/Docs").await.expect("mkdir");
    let grant = alice
        .share("/Docs", &w.bob.recipient(), false, None, "Alice")
        .await
        .expect("share");
    bob.set_grants(vec![w.bob.receive(&grant)]);

    alice
        .write("/Docs/new.txt", b"added later")
        .await
        .expect("write");

    assert_eq!(
        bob.read(&format!("/{SHARED_DIR}/Alice - Docs/new.txt"))
            .await
            .expect("read"),
        b"added later"
    );
}

#[tokio::test]
async fn writes_by_a_beneficiary_count_against_the_owners_quota() {
    let w = world();
    let (alice, bob) = (w.fs(0), w.fs(1));
    alice.mkdir("/Famille").await.expect("mkdir");
    let grant = alice
        .share("/Famille", &w.bob.recipient(), true, None, "Alice")
        .await
        .expect("share");
    bob.set_grants(vec![w.bob.receive(&grant)]);

    bob.write(
        &format!("/{SHARED_DIR}/Alice - Famille/from-bob.txt"),
        b"hello Alice",
    )
    .await
    .expect("write");

    assert_eq!(
        alice.read("/Famille/from-bob.txt").await.expect("read"),
        b"hello Alice"
    );
    assert_eq!(w.backend.sponsored_bytes(w.alice.user()), 11);
}

#[tokio::test]
async fn a_single_file_can_be_shared_and_follows_its_updates() {
    let w = world();
    let (alice, bob) = (w.fs(0), w.fs(1));
    alice.write("/cv.pdf", b"v1").await.expect("write");

    let grant = alice
        .share("/cv.pdf", &w.bob.recipient(), false, None, "Alice")
        .await
        .expect("share");
    bob.set_grants(vec![w.bob.receive(&grant)]);
    alice.write("/cv.pdf", b"v2").await.expect("update");

    assert_eq!(alice.read("/cv.pdf").await.expect("read"), b"v2");
    assert_eq!(
        bob.read(&format!("/{SHARED_DIR}/Alice - cv.pdf"))
            .await
            .expect("read"),
        b"v2"
    );
    assert_eq!(alice.versions("/cv.pdf").await.expect("versions").len(), 2);
}

#[tokio::test]
async fn revoking_hides_new_content_from_the_revoked_member_only() {
    let w = world();
    let (alice, bob, carol) = (w.fs(0), w.fs(1), w.fs(2));
    alice.mkdir("/Projet").await.expect("mkdir");
    alice
        .write("/Projet/plan.txt", b"old plan")
        .await
        .expect("write");
    let for_bob = alice
        .share("/Projet", &w.bob.recipient(), false, None, "Alice")
        .await
        .expect("share");
    let for_carol = alice
        .share("/Projet", &w.carol.recipient(), false, None, "Alice")
        .await
        .expect("share");
    bob.set_grants(vec![w.bob.receive(&for_bob)]);

    let updates = alice.revoke(for_bob.id, "Alice").await.expect("revoke");
    alice
        .write("/Projet/secret.txt", b"after revocation")
        .await
        .expect("write");

    // Bob still holds the old keys: he sees nothing new.
    let shared = format!("/{SHARED_DIR}/Alice - Projet");
    let bob_view: Vec<String> = bob
        .read_dir(&shared)
        .await
        .expect("ls")
        .into_iter()
        .map(|s| s.name)
        .collect();
    assert!(!bob_view.contains(&"secret.txt".to_owned()));
    // Bob is told; Carol receives the new keys.
    let notice = updates
        .iter()
        .find(|(s, _)| s.to == w.bob.user())
        .expect("notice");
    assert!(notice.1.revoked);
    let new_carol = updates
        .iter()
        .find(|(s, _)| s.to == w.carol.user())
        .expect("carol")
        .1
        .clone();
    assert_ne!(new_carol.cap, for_carol.cap);
    carol.set_grants(vec![w.carol.receive(&new_carol)]);
    assert_eq!(
        carol
            .read(&format!("{shared}/secret.txt"))
            .await
            .expect("read"),
        b"after revocation"
    );
    assert_eq!(
        carol
            .read(&format!("{shared}/plan.txt"))
            .await
            .expect("read"),
        b"old plan"
    );
    // A revoked grant disappears from the recipient's tree.
    bob.set_grants(vec![w.bob.receive(&notice.1)]);
    assert!(bob.read_dir("/").await.expect("ls").is_empty());
}

#[tokio::test]
async fn shared_content_cannot_be_reshared() {
    let w = world();
    let (alice, bob) = (w.fs(0), w.fs(1));
    alice.mkdir("/Docs").await.expect("mkdir");
    let grant = alice
        .share("/Docs", &w.bob.recipient(), true, None, "Alice")
        .await
        .expect("share");
    bob.set_grants(vec![w.bob.receive(&grant)]);

    let reshare = bob
        .share(
            &format!("/{SHARED_DIR}/Alice - Docs"),
            &w.carol.recipient(),
            false,
            None,
            "Bob",
        )
        .await;

    assert_eq!(reshare.map(|_| ()), Err(FsError::Denied));
}

#[tokio::test]
async fn expired_shares_disappear_and_are_reported_for_revocation() {
    let w = world();
    let (alice, bob) = (w.fs(0), w.fs(1));
    alice.mkdir("/Tmp").await.expect("mkdir");
    let grant = alice
        .share("/Tmp", &w.bob.recipient(), false, Some(1), "Alice")
        .await
        .expect("share");

    bob.set_grants(vec![w.bob.receive(&grant)]);

    assert!(bob.read_dir("/").await.expect("ls").is_empty());
    assert_eq!(
        alice.expired_shares().await.expect("expired"),
        vec![grant.id]
    );
}

#[tokio::test]
async fn grants_cannot_be_opened_by_someone_else() {
    let w = world();
    let alice = w.fs(0);
    alice.mkdir("/X").await.expect("mkdir");
    let grant = alice
        .share("/X", &w.bob.recipient(), false, None, "Alice")
        .await
        .expect("share");

    let sealed = grant.seal(w.bob.master.exchange_key()).expect("seal");

    assert!(Grant::open(&w.carol.master.exchange_secret().to_bytes(), &sealed).is_none());
}

fn public(w: &World, fs: &Fs<MemoryBackend>, max: u64) {
    let _ = w;
    fs.set_public(Some((DirCap::derive(&[0x77; 32]), max)));
}

#[tokio::test]
async fn public_space_is_shared_by_every_member_but_only_authors_change_entries() {
    let w = world();
    let (alice, bob, carol) = (w.fs(0), w.fs(1), w.fs(2));
    for fs in [&alice, &bob, &carol] {
        public(&w, fs, 1 << 20);
    }
    let file = format!("/{PUBLIC_DIR}/recette.txt");
    bob.write(&file, b"tarte aux pommes").await.expect("write");

    assert_eq!(carol.read(&file).await.expect("read"), b"tarte aux pommes");
    assert_eq!(carol.remove(&file).await, Err(FsError::Denied));
    assert_eq!(
        carol.write(&file, b"vandalised").await,
        Err(FsError::Denied)
    );
    carol
        .write(&format!("/{PUBLIC_DIR}/autre.txt"), b"mine")
        .await
        .expect("own file");
    // Admins may clean up.
    alice.remove(&file).await.expect("admin removes");
    assert_eq!(bob.read(&file).await, Err(FsError::NotFound));
}

#[tokio::test]
async fn forged_operations_in_the_public_space_are_ignored() {
    let w = world();
    let (bob, carol) = (w.fs(1), w.fs(2));
    for fs in [&bob, &carol] {
        public(&w, fs, 1 << 20);
    }
    let file = format!("/{PUBLIC_DIR}/annonce.txt");
    bob.write(&file, b"fete samedi").await.expect("write");

    // Carol bypasses her client: she signs a removal of Bob's entry herself,
    // and another op pretending to be Bob.
    let cap = DirCap::derive(&[0x77; 32]);
    let (mut state, mut clock) = rednet_fs::dir::open(
        &cap,
        &w.backend.get_records(cap.id()).await.expect("records"),
    )
    .expect("open");
    let target = state.live("annonce.txt")[0].0;
    state.apply(DirOp::signed(
        &w.carol.device,
        w.carol.user(),
        u64::MAX / 2,
        Change::Remove {
            name: "annonce.txt".into(),
            removes: vec![target],
        },
    ));
    let mut forged = DirOp::signed(
        &w.carol.device,
        w.carol.user(),
        u64::MAX / 2,
        Change::Note { text: "x".into() },
    );
    forged.author = w.bob.user();
    state.apply(forged);
    *clock.entry([9; 32]).or_default() += 1;
    w.backend
        .put_record(rednet_fs::dir::seal(&cap, &state, clock).expect("seal"))
        .await
        .expect("put");

    assert_eq!(bob.read(&file).await.expect("still there"), b"fete samedi");
    let history = bob
        .history(&format!("/{PUBLIC_DIR}"))
        .await
        .expect("history");
    assert!(
        history.iter().all(|l| l.what != "x"),
        "forged authorship accepted"
    );
    let _ = DirState::default();
    let _: BTreeSet<u8> = BTreeSet::new();
    let _: BTreeMap<u8, u8> = BTreeMap::new();
}

#[tokio::test]
async fn public_space_size_limit_is_enforced() {
    let w = world();
    let bob = w.fs(1);
    public(&w, &bob, 10);

    bob.write(&format!("/{PUBLIC_DIR}/a"), b"12345")
        .await
        .expect("fits");

    assert_eq!(
        bob.write(&format!("/{PUBLIC_DIR}/b"), b"123456").await,
        Err(FsError::Full)
    );
}

#[tokio::test]
async fn folder_audit_log_shows_who_did_what() {
    let w = world();
    let (alice, bob) = (w.fs(0), w.fs(1));
    alice.mkdir("/Famille").await.expect("mkdir");
    alice
        .write("/Famille/liste.txt", b"pain")
        .await
        .expect("write");
    let grant = alice
        .share("/Famille", &w.bob.recipient(), true, None, "Alice")
        .await
        .expect("share");
    bob.set_grants(vec![w.bob.receive(&grant)]);
    bob.write(
        &format!("/{SHARED_DIR}/Alice - Famille/liste.txt"),
        b"pain, lait",
    )
    .await
    .expect("write");

    let log: Vec<(String, String)> = alice
        .history("/Famille")
        .await
        .expect("history")
        .into_iter()
        .map(|l| (l.author_name, l.what))
        .collect();

    assert_eq!(
        log,
        [
            ("Alice".to_owned(), "liste.txt créé".to_owned()),
            (
                "Alice".to_owned(),
                "partagé avec Bob (lecture et écriture)".to_owned()
            ),
            ("Bob".to_owned(), "liste.txt modifié".to_owned()),
        ]
    );
}
