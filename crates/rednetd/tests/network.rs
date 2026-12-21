//! Several real daemons on localhost: registry, invitations, storage, repair.

use std::time::Duration;

use rednet_net::Relays;
use rednetd::{Daemon, DaemonConfig, Request};
use serde_json::Value;

async fn daemon(dir: &std::path::Path) -> Daemon {
    Daemon::start(DaemonConfig {
        relays: Relays::Disabled,
        bind: Some("127.0.0.1:0".parse().expect("addr")),
        tick: Duration::from_millis(100),
        ..DaemonConfig::new(dir)
    })
    .await
    .expect("start")
}

async fn ok(d: &Daemon, request: Request) -> Value {
    d.request(request).await.expect("request")
}

/// Polls `check` until it holds or ~20 s elapse.
async fn eventually(what: &str, mut check: impl AsyncFnMut() -> bool) {
    for _ in 0..200 {
        if check().await {
            return;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("timed out waiting for: {what}");
}

async fn members(d: &Daemon) -> usize {
    ok(d, Request::Status).await["registry"]["members"]
        .as_array()
        .map_or(0, Vec::len)
}

async fn storage_nodes(d: &Daemon) -> usize {
    ok(d, Request::Status).await["registry"]["nodes"]
        .as_array()
        .map_or(0, Vec::len)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn family_registry_over_the_network() {
    let dirs: Vec<tempfile::TempDir> = (0..4).map(|_| tempfile::tempdir().expect("tmp")).collect();
    let mut daemons = Vec::new();
    for dir in &dirs {
        daemons.push(daemon(dir.path()).await);
    }
    let founder = &daemons[0];

    let created = ok(
        founder,
        Request::Create {
            registry: "famille".into(),
            user: "Alice".into(),
            device: "NAS".into(),
        },
    )
    .await;
    assert_eq!(
        created["mnemonic"]
            .as_str()
            .expect("words")
            .split(' ')
            .count(),
        24
    );
    ok(
        founder,
        Request::RegisterNode {
            domain: "maison-alice".into(),
            capacity_bytes: 1 << 30,
        },
    )
    .await;

    for (i, member) in daemons.iter().enumerate().skip(1) {
        let invite = ok(
            founder,
            Request::Invite {
                admin: false,
                confirm: false,
                valid_hours: 1,
            },
        )
        .await;
        let link = invite["link"].as_str().expect("link").to_owned();
        ok(
            member,
            Request::Join {
                link,
                user: format!("member{i}"),
                device: "PC".into(),
            },
        )
        .await;
        for _ in 0..100 {
            if members(member).await == i + 1 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        assert_eq!(
            members(member).await,
            i + 1,
            "member: {}\nfounder: {}",
            ok(member, Request::Status).await,
            ok(founder, Request::Status).await
        );
        ok(
            member,
            Request::RegisterNode {
                domain: format!("maison-{i}"),
                capacity_bytes: 1 << 30,
            },
        )
        .await;
    }
    for d in &daemons {
        eventually("every node knows every storage node", async || {
            storage_nodes(d).await == 4
        })
        .await;
    }
    // Each node tells how it reaches the others (here: directly, no relay).
    eventually(
        "member 1 reports a direct link to every other node",
        async || {
            let status = ok(&daemons[1], Request::Status).await;
            let routes: Vec<String> = status["registry"]["nodes"]
                .as_array()
                .map(|nodes| {
                    nodes
                        .iter()
                        .map(|n| n["link"]["route"].as_str().unwrap_or("none").to_owned())
                        .collect()
                })
                .unwrap_or_default();
            routes.iter().filter(|r| *r == "direct").count() == 3
                && routes.iter().filter(|r| *r == "self").count() == 1
        },
    )
    .await;
    let status = ok(&daemons[1], Request::Status).await;
    assert_eq!(
        status["registry"]["redundancy"]["scheme"],
        "ErasureCoding { data: 2, total: 4 }"
    );

    // Upload a photo from member 1 and read it back.
    let photo = dirs[1].path().join("photo.jpg");
    let content: Vec<u8> = (0..200_000u32).map(|i| i.to_le_bytes()[0] ^ 0x5a).collect();
    std::fs::write(&photo, &content).expect("write");
    let mut reference = None;
    eventually("upload succeeds", async || {
        match daemons[1]
            .request(Request::PutFile {
                path: photo.display().to_string(),
            })
            .await
        {
            Ok(v) => {
                reference = v["reference"].as_str().map(str::to_owned);
                true
            }
            Err(_) => false,
        }
    })
    .await;
    let reference = reference.expect("reference");
    let out = dirs[1].path().join("back.jpg");
    ok(
        &daemons[1],
        Request::GetFile {
            reference: reference.clone(),
            path: out.display().to_string(),
        },
    )
    .await;
    assert_eq!(std::fs::read(&out).expect("read"), content);

    // A storage node goes down: the photo is still readable (2 of 4 suffice).
    ok(&daemons[3], Request::Shutdown).await;
    let out2 = dirs[1].path().join("back2.jpg");
    ok(
        &daemons[1],
        Request::GetFile {
            reference,
            path: out2.display().to_string(),
        },
    )
    .await;
    assert_eq!(std::fs::read(&out2).expect("read"), content);

    // The audit log records everything that happened.
    let audit = ok(founder, Request::Audit).await;
    let lines: Vec<String> = audit
        .as_array()
        .expect("array")
        .iter()
        .map(|a| a["what"].as_str().unwrap_or("").to_owned())
        .collect();
    assert!(lines.iter().any(|l| l.contains("joined")));
    assert!(
        lines
            .iter()
            .filter(|l| l.contains("storage node registered"))
            .count()
            == 4
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn admins_name_the_registry_relays() {
    let dir = tempfile::tempdir().expect("tmp");
    let d = daemon(dir.path()).await;
    ok(
        &d,
        Request::Create {
            registry: "famille".into(),
            user: "Alice".into(),
            device: "NAS".into(),
        },
    )
    .await;
    assert_eq!(
        ok(&d, Request::Status).await["registry"]["relays"],
        serde_json::json!([])
    );

    let relay = "https://relay.example.org/?token=s3cret".to_owned();
    ok(
        &d,
        Request::SetRelays {
            relays: vec![relay.clone()],
        },
    )
    .await;
    assert_eq!(
        ok(&d, Request::Status).await["registry"]["relays"],
        serde_json::json!([relay])
    );

    // Invitations carry the relays, so that a newcomer can reach the
    // registry through them; such a link is accepted.
    let invite = ok(
        &d,
        Request::Invite {
            admin: false,
            confirm: false,
            valid_hours: 1,
        },
    )
    .await;
    let link = invite["link"].as_str().expect("link").to_owned();
    assert!(link.ends_with(&format!("#{relay}")), "{link}");
    let newcomer_dir = tempfile::tempdir().expect("tmp");
    let newcomer = daemon(newcomer_dir.path()).await;
    ok(
        &newcomer,
        Request::Join {
            link,
            user: "Bob".into(),
            device: "PC".into(),
        },
    )
    .await;
    eventually("the newcomer joins", async || members(&newcomer).await == 2).await;

    // A malformed URL is refused and changes nothing.
    assert!(
        d.request(Request::SetRelays {
            relays: vec!["not a url".into()],
        })
        .await
        .is_err()
    );
    assert_eq!(
        ok(&d, Request::Status).await["registry"]["relays"],
        serde_json::json!([relay])
    );

    // Back to the public relays.
    ok(&d, Request::SetRelays { relays: vec![] }).await;
    assert_eq!(
        ok(&d, Request::Status).await["registry"]["relays"],
        serde_json::json!([])
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn state_survives_a_restart() {
    let dir = tempfile::tempdir().expect("tmp");
    let d = daemon(dir.path()).await;
    ok(
        &d,
        Request::Create {
            registry: "solo".into(),
            user: "Me".into(),
            device: "NAS".into(),
        },
    )
    .await;
    ok(&d, Request::Shutdown).await;

    let d = daemon(dir.path()).await;

    let status = ok(&d, Request::Status).await;
    assert_eq!(status["registry"]["name"], "solo");
    assert_eq!(
        status["registry"]["members"].as_array().map(Vec::len),
        Some(1)
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn two_devices_of_one_user_share_their_tree() {
    let dirs: Vec<tempfile::TempDir> = (0..4).map(|_| tempfile::tempdir().expect("tmp")).collect();
    let mut daemons = Vec::new();
    for dir in &dirs {
        daemons.push(daemon(dir.path()).await);
    }
    let created = ok(
        &daemons[0],
        Request::Create {
            registry: "r".into(),
            user: "Alice".into(),
            device: "NAS".into(),
        },
    )
    .await;
    let mnemonic = created["mnemonic"].as_str().expect("words").to_owned();
    ok(
        &daemons[0],
        Request::RegisterNode {
            domain: "a".into(),
            capacity_bytes: 1 << 30,
        },
    )
    .await;
    for (i, d) in daemons.iter().enumerate().skip(1).take(2) {
        let invite = ok(
            &daemons[0],
            Request::Invite {
                admin: false,
                confirm: false,
                valid_hours: 1,
            },
        )
        .await;
        ok(
            d,
            Request::Join {
                link: invite["link"].as_str().expect("link").into(),
                user: format!("u{i}"),
                device: "PC".into(),
            },
        )
        .await;
        eventually("joined", async || members(d).await == i + 1).await;
        ok(
            d,
            Request::RegisterNode {
                domain: format!("d{i}"),
                capacity_bytes: 1 << 30,
            },
        )
        .await;
    }
    // Alice's laptop joins as a second device of her identity.
    let laptop = &daemons[3];
    ok(
        laptop,
        Request::JoinDevice {
            peer: daemons[0].address().to_owned(),
            mnemonic,
            device: "laptop".into(),
        },
    )
    .await;
    eventually("laptop certified", async || {
        let status = ok(laptop, Request::Status).await;
        status["registry"]["members"].as_array().is_some_and(|m| {
            m.iter()
                .any(|u| u["devices"].as_array().is_some_and(|d| d.len() == 2))
        })
    })
    .await;
    for d in &daemons {
        eventually("storage nodes known", async || storage_nodes(d).await == 3).await;
    }

    let source = dirs[0].path().join("report.pdf");
    std::fs::write(&source, b"quarterly report").expect("write");
    eventually("mkdir", async || {
        daemons[0]
            .request(Request::Mkdir {
                path: "/Docs".into(),
            })
            .await
            .is_ok()
    })
    .await;
    let write = Request::Write {
        path: "/Docs/report.pdf".into(),
        source: source.display().to_string(),
    };
    eventually("write", async || {
        match daemons[0].request(write.clone()).await {
            Ok(_) => true,
            Err(e) => {
                let _ = e;
                false
            }
        }
    })
    .await;

    let listing = ok(
        laptop,
        Request::Ls {
            path: "/Docs".into(),
        },
    )
    .await;
    assert_eq!(listing[0]["name"], "report.pdf");
    let dest = dirs[3].path().join("copy.pdf");
    ok(
        laptop,
        Request::Read {
            path: "/Docs/report.pdf".into(),
            dest: dest.display().to_string(),
        },
    )
    .await;
    assert_eq!(std::fs::read(&dest).expect("read"), b"quarterly report");

    // Another member has their own, separate tree.
    let theirs = ok(&daemons[1], Request::Ls { path: "/".into() }).await;
    let own: Vec<&Value> = theirs
        .as_array()
        .expect("entries")
        .iter()
        .filter(|e| e["name"] != "Espace public")
        .collect();
    assert!(own.is_empty(), "{own:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn members_share_folders_and_the_public_space() {
    let dirs: Vec<tempfile::TempDir> = (0..3).map(|_| tempfile::tempdir().expect("tmp")).collect();
    let mut daemons = Vec::new();
    for dir in &dirs {
        daemons.push(daemon(dir.path()).await);
    }
    let created = ok(
        &daemons[0],
        Request::Create {
            registry: "r".into(),
            user: "Alice".into(),
            device: "NAS".into(),
        },
    )
    .await;
    let alice_mnemonic = created["mnemonic"].as_str().expect("words").to_owned();
    ok(
        &daemons[0],
        Request::RegisterNode {
            domain: "a".into(),
            capacity_bytes: 1 << 30,
        },
    )
    .await;
    let mut users = Vec::new();
    for (i, d) in daemons.iter().enumerate().skip(1) {
        let invite = ok(
            &daemons[0],
            Request::Invite {
                admin: false,
                confirm: false,
                valid_hours: 1,
            },
        )
        .await;
        let joined = ok(
            d,
            Request::Join {
                link: invite["link"].as_str().expect("link").into(),
                user: format!("Member{i}"),
                device: "PC".into(),
            },
        )
        .await;
        users.push(joined["user"].as_str().expect("user").to_owned());
        eventually("joined", async || members(d).await == i + 1).await;
        ok(
            d,
            Request::RegisterNode {
                domain: format!("d{i}"),
                capacity_bytes: 1 << 30,
            },
        )
        .await;
    }
    for d in &daemons {
        eventually("storage nodes known", async || storage_nodes(d).await == 3).await;
    }

    // Alice shares a folder with Member1.
    let source = dirs[0].path().join("menu.txt");
    std::fs::write(&source, b"raclette").expect("write");
    eventually("mkdir", async || {
        daemons[0]
            .request(Request::Mkdir {
                path: "/Famille".into(),
            })
            .await
            .is_ok()
    })
    .await;
    let write = Request::Write {
        path: "/Famille/menu.txt".into(),
        source: source.display().to_string(),
    };
    eventually("write", async || {
        daemons[0].request(write.clone()).await.is_ok()
    })
    .await;
    ok(
        &daemons[0],
        Request::Share {
            path: "/Famille".into(),
            to: users[0].clone(),
            write: false,
            expires_hours: None,
        },
    )
    .await;

    let shared = "/Partagés avec moi/Alice - Famille/menu.txt".to_owned();
    let dest = dirs[1].path().join("menu.txt");
    let read = Request::Read {
        path: shared,
        dest: dest.display().to_string(),
    };
    eventually("share received", async || {
        daemons[1].request(read.clone()).await.is_ok()
    })
    .await;
    assert_eq!(std::fs::read(&dest).expect("read"), b"raclette");
    // Member2 did not receive it.
    assert!(daemons[2].request(read.clone()).await.is_err());

    // The admin hands the public space to everyone.
    let note = dirs[2].path().join("note.txt");
    std::fs::write(&note, b"bonjour a tous").expect("write");
    let public_write = Request::Write {
        path: "/Espace public/note.txt".into(),
        source: note.display().to_string(),
    };
    eventually("public space received", async || {
        daemons[2].request(public_write.clone()).await.is_ok()
    })
    .await;
    let back = dirs[1].path().join("note.txt");
    let public_read = Request::Read {
        path: "/Espace public/note.txt".into(),
        dest: back.display().to_string(),
    };
    eventually("public file visible", async || {
        daemons[1].request(public_read.clone()).await.is_ok()
    })
    .await;
    assert_eq!(std::fs::read(&back).expect("read"), b"bonjour a tous");

    // The share appears in Alice's audit log of the folder.
    let history = ok(
        &daemons[0],
        Request::History {
            path: "/Famille".into(),
        },
    )
    .await;
    assert!(
        history
            .as_array()
            .expect("lines")
            .iter()
            .any(|l| l["what"] == "partagé avec Member1 (lecture)")
    );

    // Social recovery: Alice gives shares to both members; two rebuild her phrase.
    let alice = ok(&daemons[0], Request::Status).await["registry"]["members"]
        .as_array()
        .expect("members")
        .iter()
        .find(|m| m["name"] == "Alice")
        .map(|m| m["user"].as_str().unwrap_or_default().to_owned())
        .expect("alice");
    let mnemonic = alice_mnemonic.clone();
    ok(
        &daemons[0],
        Request::SetRecovery {
            threshold: 2,
            holders: users.clone(),
            mnemonic,
        },
    )
    .await;
    let mut shares = Vec::new();
    for d in &daemons[1..] {
        let request = Request::RecoveryShare {
            user: alice.clone(),
        };
        eventually("recovery share", async || {
            d.request(request.clone()).await.is_ok()
        })
        .await;
        shares.push(
            ok(d, request).await["share"]
                .as_str()
                .expect("share")
                .to_owned(),
        );
    }
    let recovered = ok(
        &daemons[2],
        Request::Recover {
            threshold: 2,
            shares,
        },
    )
    .await;
    assert_eq!(
        recovered["mnemonic"].as_str(),
        Some(alice_mnemonic.as_str())
    );
}

/// The session agent (virtual disk, desktop app) drives the daemon through
/// its control channel with the same `Tree` operations as a local tree.
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_control_channel_exposes_the_tree() {
    use rednet_fs::Tree;

    let dir = tempfile::tempdir().expect("tmp");
    let d = daemon(dir.path()).await;
    ok(
        &d,
        Request::Create {
            registry: "solo".into(),
            user: "Me".into(),
            device: "NAS".into(),
        },
    )
    .await;
    ok(
        &d,
        Request::RegisterNode {
            domain: "home".into(),
            capacity_bytes: 1 << 30,
        },
    )
    .await;
    let socket = dir.path().join("rednetd.sock");
    tokio::spawn({
        let (d, socket) = (d.clone(), socket.clone());
        async move { rednetd::control::serve(d, &socket).await }
    });
    let client = rednet_client::Client::new(dir.path());
    eventually("control socket", async || {
        client
            .request(serde_json::json!({ "cmd": "status" }))
            .await
            .is_ok()
    })
    .await;

    client.mkdir("/Docs").await.expect("mkdir");
    client
        .write("/Docs/a.bin", vec![7; 300_000])
        .await
        .expect("write");

    assert_eq!(
        client.read_at("/Docs/a.bin", 1000, 10).await.expect("read"),
        vec![7; 10]
    );
    assert_eq!(
        client.stat("/Docs/a.bin").await.expect("stat").size,
        300_000
    );
    assert_eq!(client.read_dir("/Docs").await.expect("ls").len(), 1);
    client
        .rename("/Docs/a.bin", "/Docs/b.bin")
        .await
        .expect("mv");
    assert_eq!(
        client.stat("/Docs/a.bin").await,
        Err(rednet_fs::FsError::NotFound)
    );
}

/// `count` daemons in one registry, each a storage node in its own home.
async fn family(dirs: &[tempfile::TempDir]) -> Vec<Daemon> {
    let mut daemons = Vec::new();
    for dir in dirs {
        daemons.push(daemon(dir.path()).await);
    }
    ok(
        &daemons[0],
        Request::Create {
            registry: "famille".into(),
            user: "Alice".into(),
            device: "NAS".into(),
        },
    )
    .await;
    for (i, member) in daemons.iter().enumerate().skip(1) {
        let invite = ok(
            &daemons[0],
            Request::Invite {
                admin: false,
                confirm: false,
                valid_hours: 1,
            },
        )
        .await;
        ok(
            member,
            Request::Join {
                link: invite["link"].as_str().expect("link").to_owned(),
                user: format!("member{i}"),
                device: "PC".into(),
            },
        )
        .await;
        eventually("member joins", async || members(member).await == i + 1).await;
    }
    for (i, d) in daemons.iter().enumerate() {
        ok(
            d,
            Request::RegisterNode {
                domain: format!("maison-{i}"),
                capacity_bytes: 1 << 30,
            },
        )
        .await;
    }
    for d in &daemons {
        eventually("every node knows every storage node", async || {
            storage_nodes(d).await == dirs.len()
        })
        .await;
    }
    daemons
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn storage_nodes_announce_their_absences() {
    let dirs: Vec<tempfile::TempDir> = (0..4).map(|_| tempfile::tempdir().expect("tmp")).collect();
    let daemons = family(&dirs).await;
    let now = u64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_millis(),
    )
    .expect("time");
    let week = 7 * 24 * 3_600_000;

    // Four nodes tolerate two losses: one may be away at a time.
    ok(
        &daemons[1],
        Request::AnnounceAbsence {
            from: None,
            until: now + week,
        },
    )
    .await;
    eventually("everyone sees the absence", async || {
        ok(&daemons[2], Request::Status).await["registry"]["absences"]
            .as_array()
            .is_some_and(|a| a.len() == 1)
    })
    .await;
    let status = ok(&daemons[1], Request::Status).await;
    assert_eq!(status["registry"]["tolerated_absences"], 1);
    assert_eq!(status["registry"]["absences"][0]["mine"], true);
    assert_eq!(status["registry"]["absences"][0]["approved"], true);

    // A second simultaneous absence is refused, with the reason.
    let refused = daemons[2]
        .request(Request::AnnounceAbsence {
            from: None,
            until: now + week,
        })
        .await
        .expect_err("second absence");
    assert!(
        refused.to_string().contains("too many storage nodes away"),
        "{refused}"
    );
    let absences = ok(&daemons[2], Request::Status).await["registry"]["absences"].clone();
    assert_eq!(absences.as_array().map(Vec::len), Some(1), "{absences}");

    // Back early.
    ok(&daemons[1], Request::EndAbsence { absence: None }).await;
    let absences = ok(&daemons[1], Request::Status).await["registry"]["absences"].clone();
    assert_eq!(absences.as_array().map(Vec::len), Some(0), "{absences}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn adding_a_disk_grows_the_space_given() {
    let dir = tempfile::tempdir().expect("tmp");
    let extra = tempfile::tempdir().expect("extra disk");
    let d = daemon(dir.path()).await;
    ok(
        &d,
        Request::Create {
            registry: "famille".into(),
            user: "Alice".into(),
            device: "NAS".into(),
        },
    )
    .await;
    ok(
        &d,
        Request::RegisterNode {
            domain: "maison".into(),
            capacity_bytes: 1 << 30,
        },
    )
    .await;
    let capacity = async || {
        ok(&d, Request::Status).await["registry"]["nodes"][0]["capacity_bytes"]
            .as_u64()
            .expect("capacity")
    };

    ok(
        &d,
        Request::AddDisk {
            path: extra.path().display().to_string(),
            capacity_bytes: 2 << 30,
        },
    )
    .await;
    assert_eq!(capacity().await, 3 << 30);
    let status = ok(&d, Request::Status).await;
    assert_eq!(
        status["disks"].as_array().map(Vec::len),
        Some(2),
        "{status}"
    );
    assert_eq!(status["registry"]["nodes"][0]["domain"], "maison");

    // The disk list survives a restart.
    ok(&d, Request::Shutdown).await;
    let d = daemon(dir.path()).await;
    let status = ok(&d, Request::Status).await;
    assert_eq!(
        status["disks"].as_array().map(Vec::len),
        Some(2),
        "{status}"
    );

    ok(
        &d,
        Request::RemoveDisk {
            path: extra.path().display().to_string(),
        },
    )
    .await;
    let status = ok(&d, Request::Status).await;
    assert_eq!(status["disks"].as_array().map(Vec::len), Some(1));
    assert_eq!(status["registry"]["nodes"][0]["capacity_bytes"], 1u64 << 30);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_app_can_change_settings_and_be_asked_for_a_page() {
    let dir = tempfile::tempdir().expect("tmp");
    let d = daemon(dir.path()).await;
    ok(
        &d,
        Request::Create {
            registry: "famille".into(),
            user: "Alice".into(),
            device: "NAS".into(),
        },
    )
    .await;

    // Strengthening a setting applies at once; unknown names are refused.
    let mut changes = serde_json::Map::new();
    changes.insert("retention_min_days".into(), serde_json::json!(14));
    ok(&d, Request::UpdateParams { changes }).await;
    let status = ok(&d, Request::Status).await;
    assert_eq!(status["registry"]["params"]["retention_min_days"], 14);
    let mut bogus = serde_json::Map::new();
    bogus.insert("nope".into(), serde_json::json!(1));
    assert!(
        d.request(Request::UpdateParams { changes: bogus })
            .await
            .is_err()
    );

    // Explorer or Finder asks the app for a page; it is handed over once.
    ok(
        &d,
        Request::OpenUi {
            page: "share".into(),
            path: Some("/Photos".into()),
        },
    )
    .await;
    let pages = ok(&d, Request::TakeUiRequests).await;
    assert_eq!(
        pages,
        serde_json::json!([{ "page": "share", "path": "/Photos" }])
    );
    assert_eq!(ok(&d, Request::TakeUiRequests).await, serde_json::json!([]));

    // The status names this device and user.
    let me = status["user"].as_str().expect("user");
    let members = status["registry"]["members"].as_array().expect("members");
    assert!(
        members
            .iter()
            .any(|m| m["user"] == me && m["me"] == true && m["admin"] == true)
    );
}
