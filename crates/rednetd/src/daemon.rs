//! The daemon: one actor owning the node, the registry log and the
//! transport, driven by network messages, a clock and local requests.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Context, anyhow, bail};
use rednet_core::object::{self, Digest, ObjectKey, RegistryId};
use rednet_core::placement::{FailureDomain, NodeId};
use rednet_core::redundancy::RedundancyPolicy;
use rednet_net::{Channel, Incoming, Relays, Transport, TransportConfig};
use rednet_node::codec::{Snapshot, decode_message, encode_message};
use rednet_node::{Event, Member, Node, NodeConfig, Output, QuotaId, Store};
use rednet_registry::actions::{InviteSecret, genesis, revoke_device, verification_code};
use rednet_registry::identity::{DeviceId, DeviceKey, MasterSecret, UserId, split_for_recovery};
use rednet_registry::log::{OpLog, SyncMessage};
use rednet_registry::op::{Body, OpHash, Params, Role, SignedOp};
use rednet_registry::state::{Destructive, State, Status};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::sync::{mpsc, oneshot};

use crate::backend::{DaemonBackend, Internal};
use crate::disk::Disks;
use rednet_fs::dir::{ChunkRef, DirCap};
use rednet_fs::share::Grant;
use rednet_fs::{Charge, Fs, FsError, Members, Owner};
use rednet_node::codec::{decode_located, encode_located};
use std::sync::Arc;

type FileSystem = Arc<Fs<DaemonBackend>>;
type Waiters<T> = BTreeMap<Digest, Vec<oneshot::Sender<Result<T, FsError>>>>;
/// A file system waiting for a chunk upload: answer, key, length.
type ChunkPut = (oneshot::Sender<Result<ChunkRef, FsError>>, [u8; 32], u32);
/// A file system waiting for a chunk download: answer, key.
type ChunkGet = (oneshot::Sender<Result<Vec<u8>, FsError>>, [u8; 32]);

const DAY: u64 = 86_400_000;

/// Milliseconds since the Unix epoch.
#[must_use]
pub fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

/// How to start a daemon.
#[derive(Debug, Clone)]
pub struct DaemonConfig {
    /// Data directory.
    pub dir: PathBuf,
    /// Relay policy.
    pub relays: Relays,
    /// Address to listen on.
    pub bind: Option<SocketAddr>,
    /// Interval between periodic work.
    pub tick: Duration,
}

impl DaemonConfig {
    /// Default settings for a data directory.
    #[must_use]
    pub fn new(dir: impl Into<PathBuf>) -> Self {
        Self {
            dir: dir.into(),
            relays: Relays::Public,
            bind: None,
            tick: Duration::from_secs(1),
        }
    }
}

/// Request from the local user (CLI, file system).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "cmd", rename_all = "snake_case")]
pub enum Request {
    /// Node, registry and quota overview.
    Status,
    /// Creates a registry with this device as founder.
    Create {
        /// Registry name.
        registry: String,
        /// Founder's display name.
        user: String,
        /// This device's name.
        device: String,
    },
    /// Creates an invitation link (admins).
    Invite {
        /// Invite as admin.
        admin: bool,
        /// Require confirmation with a verification code.
        confirm: bool,
        /// Validity in hours.
        valid_hours: u32,
    },
    /// Joins a registry from an invitation link, creating a new identity.
    Join {
        /// Invitation link.
        link: String,
        /// Display name.
        user: String,
        /// This device's name.
        device: String,
    },
    /// Adds this device to an existing identity.
    JoinDevice {
        /// Address of any member device.
        peer: String,
        /// The user's 24-word phrase.
        mnemonic: String,
        /// This device's name.
        device: String,
    },
    /// Confirms a pending member (admins).
    Confirm {
        /// Member (hex user id).
        user: String,
    },
    /// Grants or removes the admin role.
    SetRole {
        /// Member (hex).
        user: String,
        /// Whether they should be admin.
        admin: bool,
    },
    /// Excludes a member (delayed).
    Exclude {
        /// Member (hex).
        user: String,
    },
    /// Cancels a pending destructive action.
    Cancel {
        /// Operation (hex).
        op: String,
    },
    /// Announces this user's departure.
    Leave,
    /// Purges a departed member's data (delayed).
    Purge {
        /// Member (hex).
        user: String,
    },
    /// Changes registry settings.
    SetParams {
        /// New settings.
        params: Params,
    },
    /// Takes back a quota delegation.
    RevokeDelegation {
        /// The `Delegate` operation (hex).
        delegation: String,
    },
    /// Changes one or more registry settings (admins); unnamed ones are
    /// kept. Weakening changes wait for the opposition delay.
    UpdateParams {
        /// Settings to change, by name (as in `status`, registry.params).
        changes: serde_json::Map<String, Value>,
    },
    /// Asks the desktop app to show a page (from Explorer or Finder).
    OpenUi {
        /// Page, e.g. "share", "versions", "history".
        page: String,
        /// Tree path it is about.
        #[serde(default)]
        path: Option<String>,
    },
    /// Takes the pages asked with `OpenUi` since the last call.
    TakeUiRequests,
    /// Gives an extra disk (directory) to the registry: the space this
    /// node gives grows by `capacity_bytes`.
    AddDisk {
        /// Directory on that disk.
        path: String,
        /// Space given on it.
        capacity_bytes: u64,
    },
    /// Stops using an extra disk; its fragments move to the other disks.
    RemoveDisk {
        /// Directory given with `AddDisk`.
        path: String,
    },
    /// Announces that this node will be away (holidays) from `from`
    /// (default: now) until `until` (milliseconds since the epoch).
    AnnounceAbsence {
        /// Start.
        #[serde(default)]
        from: Option<u64>,
        /// Announced return.
        until: u64,
    },
    /// Accepts another member's long absence (admins).
    ApproveAbsence {
        /// The announcement (hex).
        absence: String,
    },
    /// Ends an absence: this node is back (or the plan is cancelled).
    EndAbsence {
        /// The announcement (hex); default: this node's current absence.
        #[serde(default)]
        absence: Option<String>,
    },
    /// Names the registry's own relays (admins); none means the public
    /// relays. `?token=…` restricts a relay to the registry's nodes.
    SetRelays {
        /// Relay URLs.
        relays: Vec<String>,
    },
    /// Declares this device as a storage node.
    RegisterNode {
        /// Failure domain.
        domain: String,
        /// Space reserved.
        capacity_bytes: u64,
    },
    /// Stops storing for the registry.
    RetireNode,
    /// Revokes one of this user's devices (needs the master phrase).
    RevokeDevice {
        /// Device (hex).
        device: String,
        /// The user's 24-word phrase.
        mnemonic: String,
    },
    /// Gives quota to another member.
    Delegate {
        /// Member (hex).
        to: String,
        /// Useful bytes, as shown in the quota (converted to raw bytes).
        bytes: u64,
    },
    /// Configures social recovery (needs the master phrase).
    SetRecovery {
        /// Shares needed.
        threshold: u8,
        /// Holders (hex user ids).
        holders: Vec<String>,
        /// The user's 24-word phrase.
        mnemonic: String,
    },
    /// Registry audit log.
    Audit,
    /// Stops the daemon.
    Shutdown,
    /// Metadata of a file or directory of your tree.
    Stat {
        /// Path.
        path: String,
    },
    /// Lists a directory of your tree.
    Ls {
        /// Path ("/" for the root).
        path: String,
    },
    /// Creates a directory.
    Mkdir {
        /// Path.
        path: String,
    },
    /// Copies a local file into your tree (a new version if it exists).
    Write {
        /// Path in the tree.
        path: String,
        /// Local file to read.
        source: String,
    },
    /// Copies a file of your tree to a local file.
    Read {
        /// Path in the tree.
        path: String,
        /// Local file to write.
        dest: String,
    },
    /// Reads part of a file (data in base64): used by virtual disks.
    ReadAt {
        /// Path in the tree.
        path: String,
        /// Offset.
        offset: u64,
        /// Length.
        len: u64,
    },
    /// Writes a new version of a file from base64 data.
    WriteBytes {
        /// Path in the tree.
        path: String,
        /// Content (base64).
        data: String,
    },
    /// Removes a file or an empty directory (restorable during retention).
    Rm {
        /// Path.
        path: String,
    },
    /// Moves or renames.
    Mv {
        /// Source path.
        from: String,
        /// Destination path.
        to: String,
    },
    /// Version history of a file.
    Versions {
        /// Path.
        path: String,
    },
    /// Makes an older version current again.
    Restore {
        /// Path.
        path: String,
        /// Version identifier (from `versions`).
        version: String,
    },
    /// Keeps a file or directory always available offline (or not).
    Offline {
        /// Path.
        path: String,
        /// Whether to keep it offline.
        enabled: bool,
    },
    /// Sets the size of the local cache.
    CacheSize {
        /// Bytes.
        bytes: u64,
    },
    /// Mounts your tree as a disk (Linux, FUSE).
    Mount {
        /// Empty directory to mount on.
        mountpoint: String,
    },
    /// Unmounts the tree.
    Unmount,
    /// Shares a file or folder of your tree with a member.
    Share {
        /// Path in your tree.
        path: String,
        /// Member (hex user id).
        to: String,
        /// Allow writing (charged to your quota).
        write: bool,
        /// Validity in hours (none: until revoked).
        expires_hours: Option<u32>,
    },
    /// Revokes a share (the folder gets new keys).
    Unshare {
        /// Share identifier (see `shares`).
        id: String,
    },
    /// Shares you granted and shares you received.
    Shares,
    /// Audit log of a folder or file of your tree.
    History {
        /// Path.
        path: String,
    },
    /// Limits the bandwidth used by this node (kB/s; none: unlimited),
    /// optionally lifted between two local hours (e.g. at night).
    Bandwidth {
        /// Upload limit.
        up_kbps: Option<u64>,
        /// Download limit.
        down_kbps: Option<u64>,
        /// Hour (0-23) from which limits are lifted.
        unlimited_from: Option<u8>,
        /// Hour (0-23) at which limits apply again.
        unlimited_to: Option<u8>,
    },
    /// Sets how long your old versions are kept (days, at least the
    /// registry's minimum).
    Retention {
        /// Days.
        days: u32,
    },
    /// Deletes your old versions now, before the retention (needs the
    /// 24-word phrase).
    PurgeVersions {
        /// The user's 24-word phrase.
        mnemonic: String,
    },
    /// Opens the recovery share you keep for a member, to hand it to them.
    RecoveryShare {
        /// Member (hex user id) who lost their phrase.
        user: String,
    },
    /// Rebuilds a lost 24-word phrase from shares handed by members.
    Recover {
        /// Shares needed.
        threshold: u8,
        /// Shares (hex), as given by `RecoveryShare`.
        shares: Vec<String>,
    },
    /// Stores a file of at most 64 MiB as one object; returns its reference.
    PutFile {
        /// File to read.
        path: String,
    },
    /// Reads back an object stored with `PutFile`.
    GetFile {
        /// Reference returned by `PutFile`.
        reference: String,
        /// File to write.
        path: String,
    },
}

/// Persistent identity of this device.
#[derive(Serialize, Deserialize)]
struct Identity {
    device: [u8; 32],
    user: Option<[u8; 32]>,
    /// Data keys derived from the master secret; the master signing key
    /// itself is never stored.
    tree: [u8; 32],
    chunking: [u8; 32],
    dedup: [u8; 32],
    exchange: [u8; 32],
    /// Capability of the registry's public space (admins hand it out).
    public: Option<Vec<u8>>,
    /// Members this device already sent the public space to.
    public_sent: Vec<[u8; 32]>,
}

impl Drop for Identity {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.device.zeroize();
        self.tree.zeroize();
        self.chunking.zeroize();
        self.dedup.zeroize();
        self.exchange.zeroize();
    }
}

/// Handle to a running daemon.
#[derive(Clone, Debug)]
pub struct Daemon {
    requests: mpsc::Sender<(Request, Reply)>,
    node: NodeId,
    address: String,
}

impl Daemon {
    /// Starts a daemon on `config.dir`.
    ///
    /// # Errors
    ///
    /// Fails if the data directory or the network cannot be set up.
    pub async fn start(config: DaemonConfig) -> anyhow::Result<Self> {
        fs::create_dir_all(&config.dir).context("cannot create data directory")?;
        let identity = load_identity(&config.dir)?;
        // The registry may name its own relays (`docs/design.md` §11).
        let registry_relays = load_log(&config.dir)?
            .state(now_ms())
            .ok()
            .map(|s| s.params.relays)
            .unwrap_or_default();
        let relays = match &config.relays {
            Relays::Public if !registry_relays.is_empty() => {
                Relays::Custom(registry_relays.clone())
            }
            other => other.clone(),
        };
        let (transport, incoming) = Transport::bind(TransportConfig {
            secret: identity.device,
            relays,
            bind: config.bind,
        })
        .await?;
        transport.online().await;
        let node_id = transport.id();
        let address = transport.address();
        let settings = load_settings(&config.dir);
        let mut disks = vec![(
            config.dir.join("fragments"),
            settings.main_disk_bytes.unwrap_or(u64::MAX),
        )];
        disks.extend(
            settings
                .extra_disks
                .iter()
                .map(|d| (PathBuf::from(&d.path), d.capacity_bytes)),
        );
        let store = Disks::open(&disks)?;
        let log = load_log(&config.dir)?;
        let registry = log
            .registry()
            .map(RegistryId::from_bytes)
            .unwrap_or(RegistryId::from_bytes([0; 32]));
        let mut node = Node::new(
            node_id,
            NodeConfig::new(registry),
            store,
            identity.device,
            now_ms(),
        );
        if let Ok(bytes) = fs::read(config.dir.join("node.snapshot"))
            && let Ok(snapshot) = Snapshot::from_bytes(&bytes)
        {
            node.restore(snapshot);
        }
        let persisted: BTreeSet<OpHash> = log.iter().map(SignedOp::hash).collect();
        let (tx, rx) = mpsc::channel(64);
        let (internal_tx, internal_rx) = mpsc::channel(256);
        let mut actor = Actor {
            dir: config.dir.clone(),
            identity,
            transport,
            node,
            log,
            persisted,
            peers: BTreeMap::new(),
            puts: BTreeMap::new(),
            gets: BTreeMap::new(),
            last_snapshot: Vec::new(),
            last_sync: 0,
            pending_join: None,
            pending_device: None,
            sync_every: u64::try_from(config.tick.as_millis() * 5).unwrap_or(5_000),
            internal: internal_tx,
            fs: None,
            mounted: None,
            #[cfg(target_os = "linux")]
            space: Arc::default(),
            chunk_puts: BTreeMap::new(),
            chunk_gets: BTreeMap::new(),
            record_puts: BTreeMap::new(),
            record_gets: BTreeMap::new(),
            last_gc: now_ms(),
            grants: BTreeMap::new(),
            mails_seen: 0,
            settings,
            purge_master: None,
            limits: rednet_net::Limits::default(),
            relays: registry_relays,
            last_refresh: now_ms(),
            ui_requests: Vec::new(),
        };
        actor.peers.insert(node_id, address.clone());
        actor.refresh();
        tokio::spawn(actor.run(rx, incoming, internal_rx, config.tick));
        Ok(Self {
            requests: tx,
            node: node_id,
            address,
        })
    }

    /// This node's identifier.
    #[must_use]
    pub fn node_id(&self) -> NodeId {
        self.node
    }

    /// Address to give to peers.
    #[must_use]
    pub fn address(&self) -> &str {
        &self.address
    }

    /// Runs a request.
    ///
    /// # Errors
    ///
    /// Returns the request's error message.
    pub async fn request(&self, request: Request) -> Result<Value, String> {
        let (tx, rx) = oneshot::channel();
        self.requests
            .send((request, tx))
            .await
            .map_err(|_| "daemon stopped".to_owned())?;
        rx.await.map_err(|_| "daemon stopped".to_owned())?
    }
}

fn load_identity(dir: &Path) -> anyhow::Result<Identity> {
    let path = dir.join("identity");
    if let Ok(bytes) = fs::read(&path) {
        return postcard::from_bytes(&bytes).context("corrupted identity file");
    }
    let identity = Identity {
        device: DeviceKey::generate().to_bytes(),
        user: None,
        tree: [0; 32],
        chunking: [0; 32],
        dedup: [0; 32],
        exchange: [0; 32],
        public: None,
        public_sent: Vec::new(),
    };
    save_identity(dir, &identity)?;
    Ok(identity)
}

fn save_identity(dir: &Path, identity: &Identity) -> anyhow::Result<()> {
    let path = dir.join("identity");
    let tmp = path.with_extension("tmp");
    fs::write(&tmp, postcard::to_stdvec(identity)?)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600))?;
    }
    fs::rename(tmp, path)?;
    Ok(())
}

/// Registry operations are appended to `registry.log` as
/// `[u32 length][u64 first seen][operation bytes]` records.
fn load_log(dir: &Path) -> anyhow::Result<OpLog> {
    let mut log = OpLog::new();
    let Ok(bytes) = fs::read(dir.join("registry.log")) else {
        return Ok(log);
    };
    let mut rest = bytes.as_slice();
    while rest.len() >= 12 {
        let len = usize::try_from(u32::from_be_bytes(rest[..4].try_into()?))?;
        let seen = u64::from_be_bytes(rest[4..12].try_into()?);
        let Some(op) = rest.get(12..12 + len) else {
            break;
        };
        if let Ok(op) = SignedOp::from_bytes(op) {
            log.insert(op, seen);
        }
        rest = &rest[12 + len..];
    }
    Ok(log)
}

fn hex32(s: &str) -> anyhow::Result<[u8; 32]> {
    hex::decode(s.trim())?
        .try_into()
        .map_err(|_| anyhow!("expected 32 bytes of hex"))
}

/// An extra disk given to the registry, besides the data directory.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct ExtraDisk {
    path: String,
    capacity_bytes: u64,
}

/// Settings of this device (not shared with the user's other devices).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
struct LocalSettings {
    /// Space given in the data directory (the rest is on `extra_disks`).
    main_disk_bytes: Option<u64>,
    extra_disks: Vec<ExtraDisk>,
    cache_bytes: Option<u64>,
    offline: Vec<String>,
    up_bytes_per_sec: Option<u64>,
    down_bytes_per_sec: Option<u64>,
    unlimited_from: Option<u8>,
    unlimited_to: Option<u8>,
}

fn load_settings(dir: &Path) -> LocalSettings {
    fs::read(dir.join("settings.json"))
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default()
}

fn save_settings(dir: &Path, settings: &LocalSettings) {
    if let Ok(bytes) = serde_json::to_vec_pretty(settings) {
        let _ = fs::write(dir.join("settings.json"), bytes);
    }
}

impl LocalSettings {
    /// Limits in force at local hour `hour`.
    fn limits_at(&self, hour: u8) -> rednet_net::Limits {
        let free = match (self.unlimited_from, self.unlimited_to) {
            (Some(from), Some(to)) if from <= to => hour >= from && hour < to,
            (Some(from), Some(to)) => hour >= from || hour < to, // across midnight
            _ => false,
        };
        if free {
            rednet_net::Limits::default()
        } else {
            rednet_net::Limits {
                up: self.up_bytes_per_sec,
                down: self.down_bytes_per_sec,
            }
        }
    }
}

/// Name of the grant carrying the registry's public space.
const PUBLIC_GRANT: &str = "\u{0}public";

/// Revokes a share and sends the new keys (and the revocation notice).
async fn revoke_and_notify(
    fs: &Fs<DaemonBackend>,
    internal: &mpsc::Sender<Internal>,
    id: [u8; 16],
    me: &str,
) -> anyhow::Result<()> {
    for (share, grant) in fs.revoke(id, me).await? {
        let sealed = grant.seal(rednet_registry::identity::ExchangeKey(share.to_exchange))?;
        internal
            .send(Internal::SendMail { sealed })
            .await
            .map_err(|_| anyhow!("daemon stopped"))?;
    }
    Ok(())
}

/// Where to send the answer to a request.
type Reply = oneshot::Sender<Result<Value, String>>;

/// Messages on the registry channel.
#[derive(Serialize, Deserialize)]
enum RegistryWire {
    Sync(Vec<u8>),
    Peers(Vec<String>),
}

struct Actor {
    dir: PathBuf,
    identity: Identity,
    transport: Transport,
    /// Registry relays the transport currently uses (empty: public relays).
    relays: Vec<String>,
    /// Last time the registry state was pushed into the node.
    last_refresh: u64,
    /// Pages asked for the desktop app (`OpenUi`).
    ui_requests: Vec<Value>,
    node: Node<Disks>,
    log: OpLog,
    persisted: BTreeSet<OpHash>,
    /// Known addresses of member devices.
    peers: BTreeMap<NodeId, String>,
    puts: BTreeMap<Digest, (Reply, [u8; 32])>,
    gets: BTreeMap<Digest, (Reply, [u8; 32], String)>,
    last_snapshot: Vec<u8>,
    last_sync: u64,
    /// Join operation to append once the registry log has arrived.
    pending_join: Option<(RegistryId, Body)>,
    /// Device certificate to append once the registry log has arrived.
    pending_device: Option<Body>,
    sync_every: u64,
    internal: mpsc::Sender<Internal>,
    fs: Option<FileSystem>,
    /// Mounted FUSE session (unmounts when dropped).
    mounted: Option<Box<dyn std::any::Any + Send>>,
    /// Size of the mounted disk: the user's quota and usage.
    #[cfg(target_os = "linux")]
    space: Arc<rednet_fuse::Space>,
    chunk_puts: BTreeMap<Digest, Vec<ChunkPut>>,
    chunk_gets: BTreeMap<Digest, Vec<ChunkGet>>,
    record_puts: Waiters<()>,
    record_gets: Waiters<Vec<rednet_core::record::Record>>,
    last_gc: u64,
    /// Shares received, by identifier (the latest message wins).
    grants: BTreeMap<[u8; 16], Grant>,
    /// Registry messages already examined.
    mails_seen: usize,
    settings: LocalSettings,
    /// Master secret held during an early purge only.
    purge_master: Option<MasterSecret>,
    limits: rednet_net::Limits,
}

impl Actor {
    async fn run(
        mut self,
        mut requests: mpsc::Receiver<(Request, Reply)>,
        mut incoming: mpsc::Receiver<Incoming>,
        mut internal: mpsc::Receiver<Internal>,
        tick: Duration,
    ) {
        let mut ticker = tokio::time::interval(tick);
        loop {
            tokio::select! {
                Some((request, reply)) = requests.recv() => {
                    if matches!(request, Request::Shutdown) {
                        self.persist();
                        self.transport.close().await;
                        let _ = reply.send(Ok(Value::Null));
                        break;
                    }
                    self.on_request(request, reply);
                }
                Some(message) = incoming.recv() => self.on_incoming(message),
                Some(request) = internal.recv() => self.on_internal(request),
                _ = ticker.tick() => self.on_tick(),
                else => break,
            }
            self.dispatch();
            self.persist();
        }
    }

    fn my_name(&self) -> String {
        self.state()
            .zip(self.user())
            .and_then(|(s, u)| s.members.get(&u).map(|m| m.profile.name.clone()))
            .unwrap_or_default()
    }

    fn device(&self) -> DeviceKey {
        DeviceKey::from_bytes(self.identity.device)
    }

    fn user(&self) -> Option<UserId> {
        self.identity.user.map(UserId)
    }

    fn state(&self) -> Option<State> {
        self.log.state(now_ms()).ok()
    }

    /// Pushes the registry state into the node.
    fn refresh(&mut self) {
        let Some(state) = self.state() else { return };
        let me = DeviceId(*self.node.id().as_bytes());
        let mut members = Vec::new();
        for member in state.members.values().filter(|m| m.status.keeps_data()) {
            for device in member.devices.keys() {
                let storage = state.nodes.get(device);
                members.push(Member {
                    node: NodeId::from_bytes(device.0),
                    domain: FailureDomain::new(storage.map_or_else(
                        || format!("device-{}", hex::encode(device.0)),
                        |n| n.domain.clone(),
                    )),
                    // A leaving member's nodes stop storing: their fragments migrate.
                    reliable: storage.is_some() && member.status == Status::Active,
                    away_until: state.last_return(*device, now_ms()).unwrap_or(0),
                });
            }
        }
        self.node.set_members(members);
        // The registry's relays apply at once, without restarting.
        if state.params.relays != self.relays {
            self.relays.clone_from(&state.params.relays);
            let (transport, relays) = (self.transport.clone(), self.relays.clone());
            tokio::spawn(async move {
                if let Err(e) = transport.set_relays(&relays).await {
                    tracing::warn!(error = %e, "registry relays not applied");
                }
            });
        }
        let params = &state.params;
        let config = self.node.config_mut();
        config.registry = state.id;
        config.policy =
            RedundancyPolicy::new(params.tolerated_loss_percent, params.min_tolerated_losses)
                .unwrap_or_default();
        let capacity = state.nodes.get(&me).map_or(0, |n| n.capacity_bytes);
        let capacity_changed = config.capacity_bytes != capacity;
        config.capacity_bytes = capacity;
        config.dead_after = u64::from(params.dead_after_days) * DAY;
        config.reliable_uptime_percent = params.reliable_uptime_percent;
        config.audit_every = DAY / u64::from(params.audits_per_day.max(1));
        config.retention_min = u64::from(params.retention_min_days) * DAY;
        if let Some(user) = self.identity.user {
            config.quota = QuotaId(user);
        }
        let threshold = params.reliable_uptime_percent;
        // Raw quotas, compared by hosts with raw usage (`docs/design.md` §6.6).
        let quotas: BTreeMap<QuotaId, u64> = state
            .members
            .iter()
            .filter(|(_, m)| m.status.keeps_data())
            .map(|(user, _)| {
                let quota = state.quota(*user, |d| {
                    self.node
                        .uptime_percent(NodeId::from_bytes(d.0))
                        .is_none_or(|u| u >= threshold)
                });
                (QuotaId(user.0), quota)
            })
            .collect();
        self.node.set_quotas(Some(quotas));
        let devices: BTreeMap<NodeId, QuotaId> = state
            .members
            .iter()
            .flat_map(|(user, m)| {
                m.devices
                    .keys()
                    .map(move |d| (NodeId::from_bytes(d.0), QuotaId(user.0)))
            })
            .collect();
        self.node.set_device_quotas(devices);
        if capacity_changed {
            self.node.announce();
        }
        for (user, member) in &state.members {
            // Data of purged members, and of members whose announced
            // departure is over, is deleted (`docs/design.md` §4.5).
            if matches!(member.status, Status::Purged | Status::Left { .. }) {
                self.node.purge_quota(QuotaId(user.0));
            }
        }
        self.refresh_files(&state);
    }

    /// Opens new registry messages addressed to us, hands out the public
    /// space (admins), and updates the file system's view of the registry.
    fn refresh_files(&mut self, state: &State) {
        let Some(user) = self.identity.user else {
            return;
        };
        let mut changed = false;
        for mail in state.mails.iter().skip(self.mails_seen) {
            let Some(grant) = Grant::open(&self.identity.exchange, &mail.sealed) else {
                continue;
            };
            if grant.name == PUBLIC_GRANT {
                if self.identity.public.is_none() {
                    self.identity.public = postcard::to_stdvec(&grant.cap).ok();
                    let _ = save_identity(&self.dir, &self.identity);
                }
                continue;
            }
            self.grants.insert(grant.id, grant);
            changed = true;
        }
        self.mails_seen = state.mails.len();
        // Admins give the public space to members who lack it.
        if state.is_admin(UserId(user))
            && let Some(public) = self.identity.public.clone()
            && let Ok(cap) = postcard::from_bytes::<DirCap>(&public)
        {
            let missing: Vec<(UserId, rednet_registry::identity::ExchangeKey)> = state
                .members
                .iter()
                .filter(|(u, m)| {
                    u.0 != user && m.status.can_act() && !self.identity.public_sent.contains(&u.0)
                })
                .map(|(u, m)| (*u, m.profile.exchange))
                .collect();
            for (member, exchange) in missing {
                let grant = Grant {
                    id: rednet_registry::identity::random_bytes(),
                    from: user,
                    from_name: String::new(),
                    name: PUBLIC_GRANT.to_owned(),
                    cap: cap.clone(),
                    kind: rednet_fs::share::SharedKind::Folder,
                    expires: None,
                    sponsor: None,
                    revoked: false,
                };
                if let Ok(sealed) = grant.seal(exchange) {
                    let _ = self.internal.try_send(Internal::SendMail { sealed });
                    self.identity.public_sent.push(member.0);
                }
            }
            let _ = save_identity(&self.dir, &self.identity);
        }
        let Ok(fs) = self.filesystem() else { return };
        fs.set_members(Members {
            devices: state
                .members
                .iter()
                .flat_map(|(u, m)| m.devices.keys().map(move |d| (d.0, u.0)))
                .collect(),
            admins: state.admins().into_iter().map(|u| u.0).collect(),
            names: state
                .members
                .iter()
                .map(|(u, m)| (u.0, m.profile.name.clone()))
                .collect(),
        });
        if changed || self.mails_seen == state.mails.len() {
            fs.set_grants(self.grants.values().cloned().collect());
        }
        let public = self
            .identity
            .public
            .as_deref()
            .and_then(|b| postcard::from_bytes::<DirCap>(b).ok())
            .map(|cap| (cap, state.params.public_space_max_bytes));
        fs.set_public(public);
    }

    fn member_devices(&self) -> Vec<NodeId> {
        let Some(state) = self.state() else {
            return self.peers.keys().copied().collect();
        };
        state
            .members
            .values()
            .flat_map(|m| m.devices.keys())
            .map(|d| NodeId::from_bytes(d.0))
            .filter(|n| *n != self.node.id())
            .collect()
    }

    fn send_registry(&self, to: NodeId, wire: &RegistryWire) {
        let Ok(bytes) = postcard::to_stdvec(wire) else {
            return;
        };
        let transport = self.transport.clone();
        tokio::spawn(async move {
            if let Err(e) = transport.send(to, Channel::Registry, &bytes).await {
                tracing::debug!(error = %e, from = %hex::encode(&transport.id().as_bytes()[..3]), to = %hex::encode(&to.as_bytes()[..3]), "registry message not delivered");
            }
        });
    }

    fn send_sync(&self, to: NodeId, message: &SyncMessage) {
        if let Ok(bytes) = postcard::to_stdvec(message) {
            self.send_registry(to, &RegistryWire::Sync(bytes));
        }
    }

    fn on_tick(&mut self) {
        let now = now_ms();
        // Absences start and end with time, not only with new operations.
        if now.saturating_sub(self.last_refresh) >= 60_000 {
            self.last_refresh = now;
            self.refresh();
            self.update_space();
        }
        self.node.tick(now);
        use chrono::Timelike;
        let hour = u8::try_from(chrono::Local::now().hour()).unwrap_or(0);
        let limits = self.settings.limits_at(hour);
        if limits != self.limits {
            self.limits = limits;
            self.transport.set_limits(limits);
        }
        // Hourly: drop versions past the retention and release their chunks.
        if now.saturating_sub(self.last_gc) >= 3_600_000
            && let (Some(fs), Some(state)) = (self.fs.clone(), self.state())
        {
            self.last_gc = now;
            let (internal, me) = (self.internal.clone(), self.my_name());
            let (min_days, default_days) = (
                state.params.retention_min_days,
                state.params.retention_default_days,
            );
            // When the quota is nearly used up, keep only the minimum (§7.2).
            let tight = self.user().is_some_and(|u| {
                let quota = state.quota(u, |_| true);
                quota > 0 && self.node.usage(QuotaId(u.0)) >= quota / 100 * 95
            });
            tokio::spawn(async move {
                let chosen = fs
                    .settings()
                    .await
                    .ok()
                    .and_then(|s| s.retention_days)
                    .unwrap_or(default_days);
                let days = if tight {
                    min_days
                } else {
                    chosen.max(min_days)
                };
                let retention = u64::from(days) * DAY;
                if let Err(e) = fs.collect_garbage(retention).await {
                    tracing::warn!(error = %e, "garbage collection failed");
                }
                // Expired shares are revoked: the folder gets new keys.
                for id in fs.expired_shares().await.unwrap_or_default() {
                    if let Err(e) = revoke_and_notify(&fs, &internal, id, &me).await {
                        tracing::warn!(error = %e, "expired share not revoked");
                    }
                }
            });
        }
        if now.saturating_sub(self.last_sync) >= self.sync_every {
            self.last_sync = now;
            self.refresh();
            let heads = self.log.advertise();
            // Our own address changes with the home relay.
            let me = self.node.id();
            self.peers.insert(me, self.transport.address());
            let peers: Vec<String> = self.peers.values().cloned().collect();
            for device in self.member_devices() {
                self.send_sync(device, &heads);
                self.send_registry(device, &RegistryWire::Peers(peers.clone()));
            }
        }
    }

    fn on_incoming(&mut self, message: Incoming) {
        match message.channel {
            Channel::Node => {
                // Only registry members take part in the storage protocol.
                if !self.member_devices().contains(&message.from) {
                    return;
                }
                if let Ok(decoded) = decode_message(&message.payload) {
                    self.node.handle(now_ms(), message.from, decoded);
                }
            }
            Channel::Registry => {
                let Ok(wire) = postcard::from_bytes::<RegistryWire>(&message.payload) else {
                    return;
                };
                match wire {
                    RegistryWire::Peers(addresses) => {
                        for address in addresses {
                            if let Ok(id) = self.transport.add_address(&address)
                                && id != self.node.id()
                                && self.peers.insert(id, address).is_none()
                            {
                                // A newly reachable peer: learn its free space now.
                                self.node.probe(id);
                            }
                        }
                    }
                    RegistryWire::Sync(bytes) => {
                        let Ok(sync) = postcard::from_bytes::<SyncMessage>(&bytes) else {
                            return;
                        };
                        self.on_sync(message.from, sync);
                    }
                }
            }
        }
    }

    fn on_sync(&mut self, from: NodeId, sync: SyncMessage) {
        let before = self.log.len();
        let replies = match &sync {
            // A newcomer knows nothing: send the whole log at once.
            SyncMessage::Heads(heads) if heads.is_empty() && !self.log.is_empty() => {
                vec![SyncMessage::Ops(self.log.iter().cloned().collect())]
            }
            SyncMessage::Heads(heads) => {
                let mut replies = self.log.sync(sync.clone(), now_ms());
                // Tell a peer that lags behind what we have.
                if heads.iter().all(|h| self.log.get(h).is_some()) && *heads != self.log.heads() {
                    replies.push(self.log.advertise());
                }
                replies
            }
            _ => self.log.sync(sync, now_ms()),
        };
        for reply in &replies {
            self.send_sync(from, reply);
        }
        if self.log.len() != before {
            self.finish_joining();
            self.refresh();
        }
    }

    /// Appends a pending join or device certificate once the log is here.
    fn finish_joining(&mut self) {
        if let Some((registry, body)) = self.pending_join.take() {
            let ready = self.log.registry() == Some(*registry.as_bytes())
                && matches!(&body, Body::Join { invite, .. }
                    if self.state().is_some_and(|s| s.invites.contains_key(invite)));
            if ready {
                if let Err(e) = self.append(body) {
                    tracing::warn!(error = %e, "joining failed");
                }
            } else {
                self.pending_join = Some((registry, body));
            }
        }
        if let Some(body) = self.pending_device.take() {
            let ready = matches!(&body, Body::CertifyDevice(cert)
                if self.state().is_some_and(|s| s.members.contains_key(&cert.user)));
            if ready {
                if let Err(e) = self.append(body) {
                    tracing::warn!(error = %e, "adding the device failed");
                }
            } else {
                self.pending_device = Some(body);
            }
        }
    }

    /// Sends node outputs and resolves waiting requests.
    fn dispatch(&mut self) {
        for output in self.node.drain() {
            match output {
                Output::Send { to, message } => {
                    let bytes = encode_message(&message);
                    let transport = self.transport.clone();
                    tokio::spawn(async move {
                        if let Err(e) = transport.send(to, Channel::Node, &bytes).await {
                            tracing::debug!(error = %e, from = %hex::encode(&transport.id().as_bytes()[..3]), to = %hex::encode(&to.as_bytes()[..3]), "node message not delivered");
                        }
                    });
                }
                Output::Event(event) => self.on_event(event),
            }
        }
    }

    fn on_event(&mut self, event: Event) {
        match event {
            Event::Durable { object } => {
                let located = self.node.catalog().get(&object).map(encode_located);
                for (reply, key, len) in self.chunk_waiters_put(object) {
                    let _ = reply.send(Ok(ChunkRef {
                        object: *object.as_bytes(),
                        key,
                        len,
                        located: located.clone().unwrap_or_default(),
                    }));
                }
                if let Some((reply, key)) = self.puts.remove(&object) {
                    let reference =
                        format!("{}:{}", hex::encode(object.as_bytes()), hex::encode(key));
                    let _ = reply.send(Ok(json!({ "reference": reference })));
                }
            }
            Event::QuotaExceeded { object } => {
                for (reply, _, _) in self.chunk_waiters_put(object) {
                    let _ = reply.send(Err(FsError::Backend("quota exceeded".into())));
                }
                if let Some((reply, _)) = self.puts.remove(&object) {
                    let _ = reply.send(Err("quota exceeded".to_owned()));
                }
            }
            Event::PutFailed { object } => {
                for (reply, _, _) in self.chunk_waiters_put(object) {
                    let _ = reply.send(Err(FsError::Backend(
                        "not enough reachable storage nodes".into(),
                    )));
                }
                if let Some((reply, _)) = self.puts.remove(&object) {
                    let _ = reply.send(Err(
                        "upload failed: not enough reachable storage nodes".to_owned()
                    ));
                }
            }
            Event::Fetched {
                manifest,
                fragments,
            } => {
                for (reply, key) in self.chunk_gets.remove(&manifest.id()).unwrap_or_default() {
                    let result = object::decode(&manifest, &fragments, &ObjectKey::from_bytes(key))
                        .map_err(|_| FsError::Corrupted);
                    let _ = reply.send(result);
                }
                if let Some((reply, key, path)) = self.gets.remove(&manifest.id()) {
                    let result = object::decode(&manifest, &fragments, &ObjectKey::from_bytes(key))
                        .map_err(|e| e.to_string())
                        .and_then(|bytes| {
                            fs::write(&path, &bytes).map_err(|e| e.to_string())?;
                            Ok(json!({ "bytes": bytes.len() }))
                        });
                    let _ = reply.send(result);
                }
            }
            Event::FetchFailed { object } => {
                for (reply, _) in self.chunk_gets.remove(&object).unwrap_or_default() {
                    let _ = reply.send(Err(FsError::NotFound));
                }
                if let Some((reply, _, _)) = self.gets.remove(&object) {
                    let _ = reply.send(Err("object unreachable".to_owned()));
                }
            }
            Event::Repaired { object, epoch } => {
                tracing::info!(object = %hex::encode(object.as_bytes()), epoch, "repaired");
            }
            Event::Reencoded { object, scheme } => {
                tracing::info!(object = %hex::encode(object.as_bytes()), ?scheme, "re-encoded");
            }
            Event::RecordStored { id } => {
                for reply in self.record_puts.remove(&id).unwrap_or_default() {
                    let _ = reply.send(Ok(()));
                }
            }
            Event::RecordFailed { id } => {
                for reply in self.record_puts.remove(&id).unwrap_or_default() {
                    let _ = reply.send(Err(FsError::Backend("directory not stored".into())));
                }
            }
            Event::Records { id, records } => {
                for reply in self.record_gets.remove(&id).unwrap_or_default() {
                    let _ = reply.send(Ok(records.clone()));
                }
            }
            Event::AuditFailed { peer, .. } => {
                tracing::warn!(peer = %hex::encode(peer.as_bytes()), "proof of storage failed");
            }
        }
    }

    fn persist(&mut self) {
        let new: Vec<&SignedOp> = self
            .log
            .iter()
            .filter(|op| !self.persisted.contains(&op.hash()))
            .collect();
        if !new.is_empty() {
            let mut bytes = Vec::new();
            let mut hashes = Vec::new();
            for op in new {
                let encoded = op.to_bytes();
                let seen = self.log.first_seen(&op.hash()).unwrap_or(0);
                bytes.extend_from_slice(
                    &u32::try_from(encoded.len())
                        .unwrap_or(u32::MAX)
                        .to_be_bytes(),
                );
                bytes.extend_from_slice(&seen.to_be_bytes());
                bytes.extend_from_slice(&encoded);
                hashes.push(op.hash());
            }
            use std::io::Write;
            let written = fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(self.dir.join("registry.log"))
                .and_then(|mut f| f.write_all(&bytes).and_then(|()| f.sync_data()));
            if written.is_ok() {
                self.persisted.extend(hashes);
            }
        }
        let snapshot = self.node.snapshot().to_bytes();
        if snapshot != self.last_snapshot {
            let path = self.dir.join("node.snapshot");
            let tmp = path.with_extension("tmp");
            if fs::write(&tmp, &snapshot)
                .and_then(|()| fs::rename(&tmp, &path))
                .is_ok()
            {
                self.last_snapshot = snapshot;
            }
        }
    }

    fn chunk_waiters_put(&mut self, object: Digest) -> Vec<ChunkPut> {
        self.chunk_puts.remove(&object).unwrap_or_default()
    }

    /// The user's tree, once this device has an identity.
    fn filesystem(&mut self) -> anyhow::Result<FileSystem> {
        if let Some(fs) = &self.fs {
            return Ok(fs.clone());
        }
        let user = self
            .identity
            .user
            .ok_or_else(|| anyhow!("this device is not in a registry"))?;
        let owner = Owner {
            device_key: self.identity.device,
            user,
            dedup: self.identity.dedup,
            chunking: self.identity.chunking,
        };
        let fs = Fs::new(
            DaemonBackend::new(self.internal.clone()),
            owner,
            DirCap::derive(&self.identity.tree),
            &self.dir.join("cache"),
            10 << 30,
        )?;
        if let Some(bytes) = self.settings.cache_bytes {
            fs.set_cache_size(bytes);
        }
        let fs = Arc::new(fs);
        self.fs = Some(fs.clone());
        // Files kept offline on this device stay pinned across restarts.
        let (offline, pinned) = (self.settings.offline.clone(), fs.clone());
        tokio::spawn(async move {
            for path in offline {
                let _ = pinned.set_offline(&path, true).await;
            }
        });
        Ok(fs)
    }

    fn on_internal(&mut self, request: Internal) {
        match request {
            Internal::PutChunk {
                plaintext,
                key,
                charge,
                reply,
            } => {
                let result = (|| {
                    let len = u32::try_from(plaintext.len())?;
                    let scheme = self.node.plan()?.scheme();
                    let registry = self.state().ok_or_else(|| anyhow!("not in a registry"))?.id;
                    let (manifest, fragments) = object::encode(registry, &plaintext, &key, scheme)?;
                    let id = manifest.id();
                    if let Some(located) = self.node.catalog().get(&id) {
                        return Ok(Err(ChunkRef {
                            object: *id.as_bytes(),
                            key: key.to_bytes(),
                            len,
                            located: encode_located(located),
                        }));
                    }
                    let uploading = self.chunk_puts.contains_key(&id);
                    if !uploading {
                        match charge {
                            Charge::Own => self.node.put(manifest, fragments)?,
                            Charge::Sponsored { owner, token } => {
                                self.node.put_for(
                                    manifest,
                                    fragments,
                                    QuotaId(owner),
                                    Some(token),
                                )?;
                            }
                        }
                    }
                    Ok::<_, anyhow::Error>(Ok((id, len)))
                })();
                match result {
                    Ok(Ok((id, len))) => {
                        self.chunk_puts
                            .entry(id)
                            .or_default()
                            .push((reply, key.to_bytes(), len))
                    }
                    Ok(Err(done)) => {
                        let _ = reply.send(Ok(done));
                    }
                    Err(e) => {
                        let _ = reply.send(Err(FsError::Backend(format!("{e:#}"))));
                    }
                }
            }
            Internal::GetChunk { chunk, reply } => {
                let object = Digest::from_bytes(chunk.object);
                if !self.node.catalog().contains_key(&object) {
                    match decode_located(&chunk.located) {
                        Ok(located) => self.node.remember(located),
                        Err(_) => {
                            let _ = reply.send(Err(FsError::Corrupted));
                            return;
                        }
                    }
                }
                let waiting = self.chunk_gets.contains_key(&object);
                self.chunk_gets
                    .entry(object)
                    .or_default()
                    .push((reply, chunk.key));
                if !waiting && self.node.get(object).is_err() {
                    for (reply, _) in self.chunk_gets.remove(&object).unwrap_or_default() {
                        let _ = reply.send(Err(FsError::NotFound));
                    }
                }
            }
            Internal::PutRecord { record, reply } => {
                let id = record.id();
                self.record_puts.entry(id).or_default().push(reply);
                self.node.put_record(record);
            }
            Internal::GetRecords { id, reply } => {
                let waiting = self.record_gets.contains_key(&id);
                self.record_gets.entry(id).or_default().push(reply);
                if !waiting {
                    self.node.get_records(id);
                }
            }
            Internal::Release { chunk } => {
                let object = Digest::from_bytes(chunk.object);
                let early = self
                    .purge_master
                    .as_ref()
                    .zip(self.state())
                    .map(|(master, state)| {
                        master
                            .sign(
                                rednet_core::purge::context(),
                                &rednet_core::purge::payload(state.id, object),
                            )
                            .0
                    });
                self.node.release_with(object, early);
            }
            Internal::EndPurge => self.purge_master = None,
            Internal::SendMail { sealed } => {
                if let Err(e) = self.append(Body::Mail { sealed }) {
                    tracing::warn!(error = %e, "share message not published");
                }
            }
        }
    }

    fn on_fs_request(&mut self, request: Request, reply: Reply) {
        let fs = match self.filesystem() {
            Ok(fs) => fs,
            Err(e) => {
                let _ = reply.send(Err(format!("{e:#}")));
                return;
            }
        };
        match request {
            Request::Mount { mountpoint } => {
                let _ = reply.send(self.mount(fs, &mountpoint).map_err(|e| format!("{e:#}")));
            }
            Request::CacheSize { bytes } => {
                self.settings.cache_bytes = Some(bytes);
                save_settings(&self.dir, &self.settings);
                fs.set_cache_size(bytes);
                let _ = reply.send(Ok(Value::Null));
            }
            Request::Offline { path, enabled } => {
                self.settings.offline.retain(|p| p != &path);
                if enabled {
                    self.settings.offline.push(path.clone());
                }
                save_settings(&self.dir, &self.settings);
                tokio::spawn(async move {
                    let result = fs.set_offline(&path, enabled).await.map(|()| Value::Null);
                    let _ = reply.send(result.map_err(|e| e.to_string()));
                });
            }
            Request::Retention { days } => {
                let minimum = self.state().map_or(0, |s| s.params.retention_min_days);
                if days < minimum {
                    let _ = reply.send(Err(format!(
                        "the registry keeps versions at least {minimum} days"
                    )));
                    return;
                }
                tokio::spawn(async move {
                    let result = async {
                        let mut settings = fs.settings().await?;
                        settings.retention_days = Some(days);
                        fs.set_settings(&settings).await
                    }
                    .await
                    .map(|()| Value::Null);
                    let _ = reply.send(result.map_err(|e| e.to_string()));
                });
            }
            Request::PurgeVersions { mnemonic } => {
                let master = match MasterSecret::from_mnemonic(&mnemonic) {
                    Ok(m) if Some(m.user_id()) == self.user() => m,
                    Ok(_) => {
                        let _ = reply.send(Err("this phrase belongs to another user".to_owned()));
                        return;
                    }
                    Err(e) => {
                        let _ = reply.send(Err(e.to_string()));
                        return;
                    }
                };
                self.purge_master = Some(master);
                let internal = self.internal.clone();
                tokio::spawn(async move {
                    let result = fs
                        .collect_garbage(0)
                        .await
                        .map(|released| json!({ "released_chunks": released }));
                    let _ = internal.send(Internal::EndPurge).await;
                    let _ = reply.send(result.map_err(|e| e.to_string()));
                });
            }
            Request::Unmount => {
                self.mounted = None;
                let _ = reply.send(Ok(Value::Null));
            }
            Request::Share {
                path,
                to,
                write,
                expires_hours,
            } => {
                let prepared = (|| {
                    let state = self.state().ok_or_else(|| anyhow!("not in a registry"))?;
                    let to = UserId(hex32(&to)?);
                    let member = state
                        .members
                        .get(&to)
                        .ok_or_else(|| anyhow!("unknown member"))?;
                    let me = self
                        .user()
                        .and_then(|u| state.members.get(&u))
                        .map(|m| m.profile.name.clone())
                        .unwrap_or_default();
                    let recipient = rednet_fs::OutgoingRecipient {
                        user: to.0,
                        name: member.profile.name.clone(),
                        exchange: member.profile.exchange.0,
                    };
                    Ok::<_, anyhow::Error>((recipient, me))
                })();
                let (recipient, me) = match prepared {
                    Ok(p) => p,
                    Err(e) => {
                        let _ = reply.send(Err(format!("{e:#}")));
                        return;
                    }
                };
                let expires = expires_hours.map(|h| now_ms() + u64::from(h) * 3_600_000);
                let internal = self.internal.clone();
                tokio::spawn(async move {
                    let result = async {
                        let grant = fs.share(&path, &recipient, write, expires, &me).await?;
                        let sealed = grant
                            .seal(rednet_registry::identity::ExchangeKey(recipient.exchange))?;
                        internal
                            .send(Internal::SendMail { sealed })
                            .await
                            .map_err(|_| anyhow!("daemon stopped"))?;
                        Ok::<_, anyhow::Error>(json!({ "share": hex::encode(grant.id) }))
                    }
                    .await;
                    let _ = reply.send(result.map_err(|e| format!("{e:#}")));
                });
            }
            Request::Unshare { id } => {
                let me = self.my_name();
                let internal = self.internal.clone();
                tokio::spawn(async move {
                    let result = async {
                        let id: [u8; 16] = hex::decode(id.trim())?
                            .try_into()
                            .map_err(|_| anyhow!("invalid share id"))?;
                        revoke_and_notify(&fs, &internal, id, &me).await?;
                        Ok::<_, anyhow::Error>(Value::Null)
                    }
                    .await;
                    let _ = reply.send(result.map_err(|e| format!("{e:#}")));
                });
            }
            Request::Shares => {
                let received: Vec<Value> = self
                    .grants
                    .values()
                    .filter(|g| g.is_active(now_ms()))
                    .map(|g| {
                        json!({
                            "share": hex::encode(g.id),
                            "from": g.from_name,
                            "name": g.name,
                            "write": g.cap.can_write(),
                            "expires": g.expires,
                        })
                    })
                    .collect();
                tokio::spawn(async move {
                    let result = fs.outgoing().await.map(|out| {
                        let granted: Vec<Value> = out
                            .iter()
                            .map(|s| {
                                json!({
                                    "share": hex::encode(s.id),
                                    "path": s.path,
                                    "to": s.to_name,
                                    "write": s.write,
                                    "expires": s.expires,
                                })
                            })
                            .collect();
                        json!({ "granted": granted, "received": received })
                    });
                    let _ = reply.send(result.map_err(|e| e.to_string()));
                });
            }
            Request::History { path } => {
                tokio::spawn(async move {
                    let result = fs.history(&path).await.map(|lines| {
                        Value::Array(
                            lines
                                .into_iter()
                                .map(|l| json!({ "time": l.time, "by": l.author_name, "what": l.what }))
                                .collect(),
                        )
                    });
                    let _ = reply.send(result.map_err(|e| e.to_string()));
                });
            }
            other => {
                tokio::spawn(async move {
                    let result = crate::files::handle(&fs, other)
                        .await
                        .map_err(|e| format!("{e:#}"));
                    let _ = reply.send(result);
                });
            }
        }
    }

    #[cfg(target_os = "linux")]
    fn mount(&mut self, fs: FileSystem, mountpoint: &str) -> anyhow::Result<Value> {
        self.mounted = None;
        let session = rednet_fuse::mount(
            fs,
            tokio::runtime::Handle::current(),
            Path::new(mountpoint),
            &self.dir.join("spool"),
            self.space.clone(),
        )?;
        self.update_space();
        self.mounted = Some(Box::new(session));
        Ok(json!({ "mounted": mountpoint }))
    }

    #[cfg(windows)]
    fn mount(&mut self, fs: FileSystem, mountpoint: &str) -> anyhow::Result<Value> {
        self.mounted = None;
        let session =
            rednet_cloudfiles::mount(fs, tokio::runtime::Handle::current(), Path::new(mountpoint))?;
        self.mounted = Some(Box::new(session));
        Ok(json!({ "mounted": mountpoint }))
    }

    #[cfg(not(any(target_os = "linux", windows)))]
    fn mount(&mut self, _fs: FileSystem, _mountpoint: &str) -> anyhow::Result<Value> {
        bail!("on macOS, the tree appears in Finder through the rednet app (File Provider)")
    }

    fn on_request(&mut self, request: Request, reply: Reply) {
        match request {
            request @ (Request::Ls { .. }
            | Request::Stat { .. }
            | Request::ReadAt { .. }
            | Request::WriteBytes { .. }
            | Request::Mkdir { .. }
            | Request::Write { .. }
            | Request::Read { .. }
            | Request::Rm { .. }
            | Request::Mv { .. }
            | Request::Versions { .. }
            | Request::Restore { .. }
            | Request::Offline { .. }
            | Request::CacheSize { .. }
            | Request::Mount { .. }
            | Request::Unmount
            | Request::Share { .. }
            | Request::Unshare { .. }
            | Request::Shares
            | Request::History { .. }
            | Request::Retention { .. }
            | Request::PurgeVersions { .. }) => self.on_fs_request(request, reply),
            Request::PutFile { path } => {
                if let Err(e) = self.put_file(&path, reply) {
                    tracing::debug!(error = %e, "put failed");
                }
            }
            Request::GetFile { reference, path } => {
                if let Err(e) = self.get_file(&reference, path, reply) {
                    tracing::debug!(error = %e, "get failed");
                }
            }
            other => {
                let result = self.handle(other).map_err(|e| format!("{e:#}"));
                let _ = reply.send(result);
            }
        }
    }

    fn put_file(&mut self, path: &str, reply: Reply) -> anyhow::Result<()> {
        match self.start_put(path) {
            Ok((id, key, true)) => {
                self.puts.insert(id, (reply, key));
            }
            Ok((id, key, false)) => {
                let reference = format!("{}:{}", hex::encode(id.as_bytes()), hex::encode(key));
                let _ = reply.send(Ok(json!({ "reference": reference })));
            }
            Err(e) => {
                let _ = reply.send(Err(format!("{e:#}")));
            }
        }
        Ok(())
    }

    /// Encodes and starts uploading a file. Returns the object, its key, and
    /// whether an upload is in progress (false if already stored).
    fn start_put(&mut self, path: &str) -> anyhow::Result<(Digest, [u8; 32], bool)> {
        let data = fs::read(path).with_context(|| format!("cannot read {path}"))?;
        let key = *blake3::keyed_hash(&self.identity.dedup, &data).as_bytes();
        let scheme = self.node.plan()?.scheme();
        let registry = self.state().ok_or_else(|| anyhow!("not in a registry"))?.id;
        let (manifest, fragments) =
            object::encode(registry, &data, &ObjectKey::from_bytes(key), scheme)?;
        let id = manifest.id();
        if self.node.catalog().contains_key(&id) {
            return Ok((id, key, false));
        }
        self.node.put(manifest, fragments)?;
        Ok((id, key, true))
    }

    fn get_file(&mut self, reference: &str, path: String, reply: Reply) -> anyhow::Result<()> {
        let parsed = reference
            .split_once(':')
            .ok_or_else(|| anyhow!("malformed reference"))
            .and_then(|(o, k)| Ok((Digest::from_bytes(hex32(o)?), hex32(k)?)));
        match parsed.and_then(|(object, key)| {
            self.node.get(object)?;
            Ok((object, key))
        }) {
            Ok((object, key)) => {
                self.gets.insert(object, (reply, key, path));
            }
            Err(e) => {
                let _ = reply.send(Err(format!("{e:#}")));
            }
        }
        Ok(())
    }

    fn append(&mut self, body: Body) -> anyhow::Result<SignedOp> {
        if self.log.registry().is_none() {
            bail!("this device is not in a registry");
        }
        let op = self.log.append(&self.device(), now_ms(), body);
        let state = self
            .state()
            .ok_or_else(|| anyhow!("registry state unavailable"))?;
        if let Some((_, reason)) = state.rejected.iter().find(|(h, _)| *h == op.hash()) {
            bail!("refused by the registry: {reason}");
        }
        self.refresh();
        for device in self.member_devices() {
            self.send_sync(device, &self.log.advertise());
        }
        Ok(op)
    }

    fn adopt(&mut self, master: &MasterSecret) -> anyhow::Result<()> {
        self.identity.user = Some(master.user_id().0);
        self.identity.tree = master.tree_key();
        self.identity.chunking = master.chunking_secret();
        self.identity.dedup = master.dedup_key();
        self.identity.exchange = master.exchange_secret().to_bytes();
        save_identity(&self.dir, &self.identity)
    }

    #[allow(clippy::too_many_lines)]
    fn handle(&mut self, request: Request) -> anyhow::Result<Value> {
        match request {
            Request::Status => Ok(self.status()),
            Request::Create {
                registry,
                user,
                device,
            } => {
                if self.log.registry().is_some() {
                    bail!("this device already belongs to a registry");
                }
                let master = MasterSecret::generate();
                self.identity.public = postcard::to_stdvec(&DirCap::generate()).ok();
                let op = genesis(
                    &registry,
                    &master,
                    &user,
                    &self.device(),
                    &device,
                    Params::default(),
                    now_ms(),
                );
                self.log.insert(op, now_ms());
                self.adopt(&master)?;
                self.refresh();
                let id = self.log.registry().map(hex::encode).unwrap_or_default();
                Ok(json!({ "registry": id, "mnemonic": master.mnemonic() }))
            }
            Request::Invite {
                admin,
                confirm,
                valid_hours,
            } => {
                let secret = InviteSecret::generate();
                let role = if admin { Role::Admin } else { Role::User };
                let expires = now_ms() + u64::from(valid_hours) * 3_600_000;
                self.append(secret.invite(role, expires, confirm))?;
                let registry = self.log.registry().map(hex::encode).unwrap_or_default();
                let mut link = format!(
                    "rednet:{registry}:{}:{}",
                    hex::encode(secret.as_bytes()),
                    self.transport.address()
                );
                // The registry's relays, for a newcomer behind a strict NAT.
                if !self.relays.is_empty() {
                    link = format!("{link}#{}", self.relays.join(","));
                }
                Ok(json!({ "link": link, "public": hex::encode(secret.public()) }))
            }
            Request::Join { link, user, device } => {
                if self.log.registry().is_some() {
                    bail!("this device already belongs to a registry");
                }
                let (link, relays) = link.split_once('#').unwrap_or((&link, ""));
                let relays: Vec<String> = relays
                    .split(',')
                    .filter(|r| !r.is_empty())
                    .map(str::to_owned)
                    .collect();
                for relay in &relays {
                    rednet_net::relay_config(relay)?;
                }
                if !relays.is_empty() {
                    // Reach the registry through its relays from the start.
                    self.relays.clone_from(&relays);
                    let transport = self.transport.clone();
                    tokio::spawn(async move {
                        if let Err(e) = transport.set_relays(&relays).await {
                            tracing::warn!(error = %e, "invitation relays not applied");
                        }
                    });
                }
                let mut parts = link.splitn(4, ':');
                let (Some("rednet"), Some(registry), Some(secret), Some(peer)) =
                    (parts.next(), parts.next(), parts.next(), parts.next())
                else {
                    bail!("malformed invitation link");
                };
                let registry = RegistryId::from_bytes(hex32(registry)?);
                let secret = InviteSecret::from_bytes(hex32(secret)?);
                let peer_id = self.transport.add_address(peer)?;
                self.peers.insert(peer_id, peer.to_owned());
                let master = MasterSecret::generate();
                self.adopt(&master)?;
                let body = secret.join(registry, &master, &user, &self.device(), &device);
                // The join is appended once the log has arrived from the peer.
                self.pending_join = Some((registry, body));
                self.send_sync(peer_id, &SyncMessage::Heads(Vec::new()));
                let code = verification_code(secret.public(), master.user_id());
                Ok(json!({
                    "mnemonic": master.mnemonic(),
                    "user": hex::encode(master.user_id().0),
                    "verification_code": format!("{code:06}"),
                }))
            }
            Request::JoinDevice {
                peer,
                mnemonic,
                device,
            } => {
                if self.log.registry().is_some() {
                    bail!("this device already belongs to a registry");
                }
                let master = MasterSecret::from_mnemonic(&mnemonic)?;
                let peer_id = self.transport.add_address(&peer)?;
                self.peers.insert(peer_id, peer.clone());
                self.adopt(&master)?;
                let cert = master.certify(self.device().id(), &device);
                self.pending_device = Some(Body::CertifyDevice(cert));
                self.send_sync(peer_id, &SyncMessage::Heads(Vec::new()));
                Ok(json!({ "user": hex::encode(master.user_id().0) }))
            }
            Request::Confirm { user } => self.simple(Body::Confirm {
                user: UserId(hex32(&user)?),
            }),
            Request::SetRole { user, admin } => self.simple(Body::SetRole {
                user: UserId(hex32(&user)?),
                role: if admin { Role::Admin } else { Role::User },
            }),
            Request::Exclude { user } => self.simple(Body::Exclude {
                user: UserId(hex32(&user)?),
            }),
            Request::Cancel { op } => self.simple(Body::Cancel {
                op: OpHash(hex32(&op)?),
            }),
            Request::Leave => self.simple(Body::Leave),
            Request::Purge { user } => self.simple(Body::Purge {
                user: UserId(hex32(&user)?),
            }),
            Request::SetParams { params } => self.simple(Body::SetParams(params)),
            Request::RevokeDelegation { delegation } => self.simple(Body::RevokeDelegation {
                delegation: OpHash(hex32(&delegation)?),
            }),
            Request::UpdateParams { changes } => {
                let state = self.state().ok_or_else(|| anyhow!("not in a registry"))?;
                let mut params = serde_json::to_value(&state.params)?;
                for (name, value) in changes {
                    let Some(slot) = params.get_mut(&name).filter(|_| name != "relays") else {
                        bail!("unknown registry setting {name}");
                    };
                    *slot = value;
                }
                let params: Params = serde_json::from_value(params)
                    .map_err(|e| anyhow!("invalid registry settings: {e}"))?;
                self.simple(Body::SetParams(params))
            }
            Request::OpenUi { page, path } => {
                self.ui_requests.push(json!({ "page": page, "path": path }));
                Ok(Value::Null)
            }
            Request::TakeUiRequests => Ok(Value::Array(std::mem::take(&mut self.ui_requests))),
            Request::AnnounceAbsence { from, until } => {
                let device = self.device().id();
                self.simple(Body::AnnounceAbsence {
                    device,
                    from: from.unwrap_or_else(now_ms),
                    until,
                })
            }
            Request::ApproveAbsence { absence } => self.simple(Body::ApproveAbsence {
                absence: OpHash(hex32(&absence)?),
            }),
            Request::EndAbsence { absence } => {
                let absence = match absence {
                    Some(hex) => OpHash(hex32(&hex)?),
                    None => {
                        let state = self.state().ok_or_else(|| anyhow!("not in a registry"))?;
                        let me = self.device().id();
                        let now = now_ms();
                        *state
                            .absences
                            .iter()
                            .filter(|(_, a)| a.device == me && now < a.until)
                            .min_by_key(|(_, a)| a.from)
                            .ok_or_else(|| anyhow!("this node has no absence planned"))?
                            .0
                    }
                };
                self.simple(Body::EndAbsence { absence })
            }
            Request::SetRelays { relays } => {
                for relay in &relays {
                    // ',' and '#' separate relays in invitation links.
                    if relay.contains([',', '#']) {
                        bail!("a relay URL cannot contain ',' or '#': {relay}");
                    }
                    rednet_net::relay_config(relay)?;
                }
                let state = self.state().ok_or_else(|| anyhow!("not in a registry"))?;
                let mut params = state.params;
                params.relays = relays;
                self.simple(Body::SetParams(params))
            }
            Request::RegisterNode {
                domain,
                capacity_bytes,
            } => {
                // `capacity_bytes` is the space in the data directory; the
                // registry gets the total with the extra disks.
                let total = capacity_bytes.saturating_add(self.extra_disk_bytes());
                self.check_capacity_reduction(total)?;
                let main = self.dir.join("fragments");
                self.node.store_mut().resize(&main, capacity_bytes)?;
                self.settings.main_disk_bytes = Some(capacity_bytes);
                save_settings(&self.dir, &self.settings);
                self.simple(Body::RegisterNode {
                    device: self.device().id(),
                    domain,
                    capacity_bytes: total,
                })
            }
            Request::AddDisk {
                path,
                capacity_bytes,
            } => {
                let domain = self.my_domain()?;
                self.node
                    .store_mut()
                    .add(Path::new(&path), capacity_bytes)?;
                self.settings.extra_disks.push(ExtraDisk {
                    path,
                    capacity_bytes,
                });
                save_settings(&self.dir, &self.settings);
                self.reregister(domain)
            }
            Request::RemoveDisk { path } => {
                let domain = self.my_domain()?;
                let removed = self
                    .settings
                    .extra_disks
                    .iter()
                    .find(|d| d.path == path)
                    .ok_or_else(|| anyhow!("{path} is not an extra disk of this node"))?
                    .capacity_bytes;
                let total = self.registered_bytes().saturating_sub(removed);
                self.check_capacity_reduction(total)?;
                self.node.store_mut().remove_disk(Path::new(&path))?;
                self.settings.extra_disks.retain(|d| d.path != path);
                save_settings(&self.dir, &self.settings);
                self.reregister(domain)
            }
            Request::RetireNode => self.simple(Body::RetireNode {
                device: self.device().id(),
            }),
            Request::RevokeDevice { device, mnemonic } => {
                let master = MasterSecret::from_mnemonic(&mnemonic)?;
                let registry = self.state().ok_or_else(|| anyhow!("not in a registry"))?.id;
                self.simple(revoke_device(registry, &master, DeviceId(hex32(&device)?)))
            }
            Request::Delegate { to, bytes } => {
                // The user gives useful space; the registry records raw bytes.
                let plan = self
                    .node
                    .plan()
                    .map_err(|_| anyhow!("the network has no storage node yet"))?;
                self.simple(Body::Delegate {
                    to: UserId(hex32(&to)?),
                    bytes: plan.raw_bytes(bytes),
                })
            }
            Request::SetRecovery {
                threshold,
                holders,
                mnemonic,
            } => {
                let master = MasterSecret::from_mnemonic(&mnemonic)?;
                let state = self.state().ok_or_else(|| anyhow!("not in a registry"))?;
                let profiles = holders
                    .iter()
                    .map(|h| {
                        let user = UserId(hex32(h)?);
                        state
                            .members
                            .get(&user)
                            .map(|m| m.profile.clone())
                            .ok_or_else(|| anyhow!("unknown member {h}"))
                    })
                    .collect::<anyhow::Result<Vec<_>>>()?;
                let shares = split_for_recovery(&master, threshold, &profiles)?;
                self.simple(Body::SetRecovery { threshold, shares })
            }
            Request::Bandwidth {
                up_kbps,
                down_kbps,
                unlimited_from,
                unlimited_to,
            } => {
                self.settings.up_bytes_per_sec = up_kbps.map(|k| k * 1000);
                self.settings.down_bytes_per_sec = down_kbps.map(|k| k * 1000);
                self.settings.unlimited_from = unlimited_from;
                self.settings.unlimited_to = unlimited_to;
                save_settings(&self.dir, &self.settings);
                self.limits = rednet_net::Limits {
                    up: Some(1),
                    down: Some(1),
                }; // force re-apply
                Ok(Value::Null)
            }
            Request::RecoveryShare { user } => {
                let state = self.state().ok_or_else(|| anyhow!("not in a registry"))?;
                let me = self.user().ok_or_else(|| anyhow!("no identity"))?;
                let escrow = state
                    .recovery
                    .get(&UserId(hex32(&user)?))
                    .ok_or_else(|| anyhow!("this member has not set up social recovery"))?;
                let share = escrow
                    .shares
                    .iter()
                    .find(|s| s.holder == me)
                    .ok_or_else(|| anyhow!("you do not keep a share for this member"))?;
                let opened = crypto_box::SecretKey::from_bytes(self.identity.exchange)
                    .unseal(&share.sealed)
                    .map_err(|_| anyhow!("cannot open the share"))?;
                Ok(json!({ "share": hex::encode(opened), "threshold": escrow.threshold }))
            }
            Request::Recover { threshold, shares } => {
                let opened = shares
                    .iter()
                    .map(|s| hex::decode(s.trim()))
                    .collect::<Result<Vec<_>, _>>()?;
                let master = rednet_registry::identity::recover(threshold, &opened)?;
                Ok(
                    json!({ "mnemonic": master.mnemonic(), "user": hex::encode(master.user_id().0) }),
                )
            }
            Request::Audit => {
                let state = self.state().ok_or_else(|| anyhow!("not in a registry"))?;
                let names: BTreeMap<UserId, String> = state
                    .members
                    .iter()
                    .map(|(u, m)| (*u, m.profile.name.clone()))
                    .collect();
                Ok(Value::Array(
                    state
                        .audit
                        .iter()
                        .map(|a| {
                            json!({
                                "op": hex::encode(a.op.0),
                                "time": a.time,
                                "by": names.get(&a.by).cloned().unwrap_or_default(),
                                "what": a.what,
                            })
                        })
                        .collect(),
                ))
            }
            Request::Ls { .. }
            | Request::Stat { .. }
            | Request::ReadAt { .. }
            | Request::WriteBytes { .. }
            | Request::Mkdir { .. }
            | Request::Write { .. }
            | Request::Read { .. }
            | Request::Rm { .. }
            | Request::Mv { .. }
            | Request::Versions { .. }
            | Request::Restore { .. }
            | Request::Offline { .. }
            | Request::CacheSize { .. }
            | Request::Mount { .. }
            | Request::Unmount
            | Request::Share { .. }
            | Request::Unshare { .. }
            | Request::Shares
            | Request::History { .. }
            | Request::Retention { .. }
            | Request::PurgeVersions { .. }
            | Request::PutFile { .. }
            | Request::GetFile { .. }
            | Request::Shutdown => {
                bail!("handled by the event loop")
            }
        }
    }

    /// Refuses to shrink this node below what its owner already stores.
    fn extra_disk_bytes(&self) -> u64 {
        self.settings
            .extra_disks
            .iter()
            .map(|d| d.capacity_bytes)
            .sum()
    }

    /// Space this node gives according to the registry.
    fn registered_bytes(&self) -> u64 {
        let me = self.device().id();
        self.state()
            .and_then(|s| s.nodes.get(&me).map(|n| n.capacity_bytes))
            .unwrap_or(0)
    }

    fn my_domain(&self) -> anyhow::Result<String> {
        let me = self.device().id();
        self.state()
            .and_then(|s| s.nodes.get(&me).map(|n| n.domain.clone()))
            .ok_or_else(|| anyhow!("give space on this device first (its home and size)"))
    }

    /// Announces the total of this node's disks to the registry.
    fn reregister(&mut self, domain: String) -> anyhow::Result<Value> {
        let main = self.settings.main_disk_bytes.unwrap_or(0);
        self.simple(Body::RegisterNode {
            device: self.device().id(),
            domain,
            capacity_bytes: main.saturating_add(self.extra_disk_bytes()),
        })
    }

    fn check_capacity_reduction(&self, capacity_bytes: u64) -> anyhow::Result<()> {
        let (Some(state), Some(user)) = (self.state(), self.user()) else {
            return Ok(());
        };
        let me = DeviceId(*self.node.id().as_bytes());
        let Some(current) = state.nodes.get(&me) else {
            return Ok(());
        };
        if capacity_bytes >= current.capacity_bytes {
            return Ok(());
        }
        let mut reduced = state.clone();
        if let Some(node) = reduced.nodes.get_mut(&me) {
            node.capacity_bytes = capacity_bytes;
        }
        let quota = reduced.quota(user, |_| true);
        let used = self.node.usage(QuotaId(user.0));
        if used > quota {
            let (used, quota) = (self.usable(used), self.usable(quota));
            bail!(
                "you store {used} bytes; with this capacity your quota would only be {quota} bytes"
            );
        }
        Ok(())
    }

    fn simple(&mut self, body: Body) -> anyhow::Result<Value> {
        let op = self.append(body)?;
        Ok(json!({ "op": hex::encode(op.hash().0) }))
    }

    /// Useful bytes that `raw` bytes of fragments hold with the current
    /// redundancy plan (what users see: quotas are kept raw).
    fn usable(&self, raw: u64) -> u64 {
        self.node.plan().map_or(0, |p| p.usable_bytes(raw))
    }

    /// The user's quota on the network and the bytes they use, raw: every
    /// fragment counts, as hosts count them.
    fn raw_quota(&self, state: &State) -> Option<(u64, u64)> {
        let user = self.user()?;
        Some((
            state.quota(user, |_| true),
            self.node.usage(QuotaId(user.0)),
        ))
    }

    /// The user's space in useful bytes, for display: `(size, used)`. The
    /// size is the useful quota, bounded by what the network can still
    /// take (the smallest nodes fill first).
    fn quota(&self, state: &State) -> Option<(u64, u64)> {
        let user = self.user()?;
        Some(
            self.node
                .useful_space(QuotaId(user.0), state.quota(user, |_| true)),
        )
    }

    /// Gives the mounted disk its size (`df`, file managers).
    fn update_space(&self) {
        #[cfg(target_os = "linux")]
        if let Some((quota, used)) = self.state().and_then(|state| self.quota(&state)) {
            self.space.set(quota, used);
        }
    }

    fn status(&self) -> Value {
        let mut status = json!({
            "node": hex::encode(self.node.id().as_bytes()),
            "address": self.transport.address(),
            "hosted_objects": self.node.hosted().len(),
            "own_objects": self.node.catalog().len(),
            "stored_bytes": self.node.store().used_bytes(),
            "offline": self.settings.offline,
            "device": hex::encode(self.device().id().0),
            "user": self.user().map(|u| hex::encode(u.0)),
            "settings": {
                "cache_bytes": self.settings.cache_bytes,
                "up_bytes_per_sec": self.settings.up_bytes_per_sec,
                "down_bytes_per_sec": self.settings.down_bytes_per_sec,
                "unlimited_from": self.settings.unlimited_from,
                "unlimited_to": self.settings.unlimited_to,
                "main_disk_bytes": self.settings.main_disk_bytes,
            },
            "disks": self.node.store().disks().iter().enumerate().map(|(i, d)| json!({
                "path": d.path.display().to_string(),
                "capacity_bytes": (i > 0 || self.settings.main_disk_bytes.is_some()).then_some(d.capacity_bytes),
                "used_bytes": d.used_bytes,
                "main": i == 0,
            })).collect::<Vec<_>>(),
        });
        let Some(state) = self.state() else {
            return status;
        };
        let plan = self.node.plan().ok();
        let members: Vec<Value> = state
            .members
            .iter()
            .map(|(user, m)| {
                json!({
                    "user": hex::encode(user.0),
                    "name": m.profile.name,
                    "role": format!("{:?}", m.role),
                    "status": format!("{:?}", m.status),
                    "devices": m.devices.values().map(|c| c.name.clone()).collect::<Vec<_>>(),
                    "device_list": m.devices.values().map(|c| json!({
                        "id": hex::encode(c.device.0),
                        "name": c.name,
                        "this": c.device == self.device().id(),
                    })).collect::<Vec<_>>(),
                    "me": Some(*user) == self.user(),
                    "admin": state.is_admin(*user),
                    // Admins compare this code with the one on the newcomer's screen.
                    "verification_code": (m.status == Status::Pending)
                        .then(|| m.invite.map(|i| format!("{:06}", verification_code(i, *user))))
                        .flatten(),
                })
            })
            .collect();
        let links: BTreeMap<NodeId, rednet_net::Link> =
            self.transport.links().into_iter().collect();
        let me = self.transport.id();
        let nodes: Vec<Value> = state
            .nodes
            .iter()
            .map(|(device, n)| {
                let id = NodeId::from_bytes(device.0);
                // How this node is reached: "direct" means no relay in between.
                let link = if id == me {
                    json!({ "route": "self" })
                } else {
                    links.get(&id).map_or(Value::Null, |l| json!({
                        "route": match l.route {
                            rednet_net::Route::Direct => "direct",
                            rednet_net::Route::Relay => "relay",
                        },
                        "rtt_ms": l.rtt.as_millis(),
                    }))
                };
                json!({
                    "device": hex::encode(device.0),
                    "owner": hex::encode(n.owner.0),
                    "owner_name": state.members.get(&n.owner).map(|m| m.profile.name.clone()),
                    "device_name": state.members.get(&n.owner).and_then(|m| m.devices.get(device)).map(|c| c.name.clone()),
                    "mine": id == me,
                    "away_until": state.away_until(*device, now_ms()),
                    "domain": n.domain,
                    "link": link,
                    "capacity_bytes": n.capacity_bytes,
                    "uptime_percent": self.node.uptime_percent(NodeId::from_bytes(device.0)),
                    "peer": self.node.peer_info(NodeId::from_bytes(device.0)).map(|(free, unseen, answered)| json!({
                        "free_bytes": free,
                        "unseen_ms": unseen,
                        "answered": answered,
                    })),
                })
            })
            .collect();
        let pending: Vec<Value> = state
            .pending
            .iter()
            .map(|(op, p)| {
                let name = |u: &UserId| state.members.get(u).map(|m| m.profile.name.clone());
                let (kind, target) = match &p.action {
                    Destructive::Exclude(u) => ("exclude", name(u)),
                    Destructive::Demote(u) => ("demote", name(u)),
                    Destructive::Purge(u) => ("purge", name(u)),
                    Destructive::Params(_) => ("params", None),
                };
                json!({
                    "op": hex::encode(op.0),
                    "action": format!("{:?}", p.action),
                    "kind": kind,
                    "target_name": target,
                    "by": hex::encode(p.by.0),
                    "by_name": name(&p.by),
                    "mine": Some(p.by) == self.user(),
                    "effective_at": p.effective_at,
                })
            })
            .collect();
        let raw = self.raw_quota(&state);
        let quota = self
            .quota(&state)
            .zip(raw)
            .map(|((size, used), (raw_quota, raw_used))| {
                json!({
                    // What the user can reach, and what the registry allows.
                    "quota_bytes": size,
                    "allowed_bytes": self.usable(raw_quota),
                    "used_bytes": used,
                    "raw_quota_bytes": raw_quota,
                    "raw_used_bytes": raw_used,
                })
            });
        status["registry"] = json!({
            "id": hex::encode(state.id.as_bytes()),
            "name": state.name,
            "members": members,
            "nodes": nodes,
            "pending": pending,
            "single_admin_warning": state.has_single_admin(),
            "relays": state.params.relays,
            "params": {
                "tolerated_loss_percent": state.params.tolerated_loss_percent,
                "min_tolerated_losses": state.params.min_tolerated_losses,
                "retention_min_days": state.params.retention_min_days,
                "retention_default_days": state.params.retention_default_days,
                "reliable_uptime_percent": state.params.reliable_uptime_percent,
                "public_space_max_bytes": state.params.public_space_max_bytes,
                "audits_per_day": state.params.audits_per_day,
                "opposition_delay_hours": state.params.opposition_delay_hours,
                "notice_days": state.params.notice_days,
                "dead_after_days": state.params.dead_after_days,
                "keep_departed_days": state.params.keep_departed_days,
            },
            "delegations": state.delegations.iter().map(|(op, d)| json!({
                "op": hex::encode(op.0),
                "from": hex::encode(d.from.0),
                "from_name": state.members.get(&d.from).map(|m| m.profile.name.clone()),
                "to": hex::encode(d.to.0),
                "to_name": state.members.get(&d.to).map(|m| m.profile.name.clone()),
                "bytes": self.usable(d.bytes),
            })).collect::<Vec<_>>(),
            "tolerated_absences": state.tolerated_absences(),
            "absences": state.absences.iter().filter(|(_, a)| now_ms() < a.until).map(|(op, a)| json!({
                "op": hex::encode(op.0),
                "device": hex::encode(a.device.0),
                "domain": state.nodes.get(&a.device).map(|n| n.domain.clone()),
                "owner": hex::encode(a.owner.0),
                "owner_name": state.members.get(&a.owner).map(|m| m.profile.name.clone()),
                "mine": a.device == self.device().id(),
                "from": a.from,
                "until": a.until,
                "approved": a.approved,
            })).collect::<Vec<_>>(),
            "redundancy": plan.map(|p| json!({
                "scheme": format!("{:?}", p.scheme()),
                "tolerated_losses": p.tolerated_losses(),
                "usable_percent": p.usable_percent(),
                "degraded": p.is_degraded(),
            })),
        });
        status["quota"] = quota.unwrap_or(Value::Null);
        status
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bandwidth_limits_are_lifted_during_the_chosen_hours() {
        let settings = LocalSettings {
            up_bytes_per_sec: Some(100_000),
            down_bytes_per_sec: None,
            unlimited_from: Some(23),
            unlimited_to: Some(7),
            ..LocalSettings::default()
        };
        let limited = rednet_net::Limits {
            up: Some(100_000),
            down: None,
        };

        assert_eq!(settings.limits_at(12), limited);
        assert_eq!(settings.limits_at(23), rednet_net::Limits::default());
        assert_eq!(settings.limits_at(3), rednet_net::Limits::default());
        assert_eq!(settings.limits_at(7), limited);
    }
}
