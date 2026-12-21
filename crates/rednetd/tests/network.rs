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
