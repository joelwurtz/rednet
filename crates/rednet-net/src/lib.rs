//! Network transport between rednet nodes (`docs/design.md` §11).
//!
//! Built on iroh: QUIC connections dialed by public key, NAT traversal, and
//! relays when nodes cannot reach each other directly. A node's iroh key is
//! its device key, so the [`NodeId`] seen by the protocol is the
//! authenticated identity of the peer: a message cannot claim to come from
//! another node.
//!
//! Each message travels on its own unidirectional QUIC stream, prefixed by a
//! one-byte channel tag.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use iroh::address_lookup::memory::MemoryLookup;
use iroh::endpoint::{Connection, presets};
use iroh::{Endpoint, EndpointAddr, PublicKey, RelayConfig, RelayMode, RelayUrl, SecretKey};
use rednet_core::placement::NodeId;
use tokio::sync::mpsc;

/// Protocol identifier negotiated with peers.
pub const ALPN: &[u8] = b"rednet/1";

/// Largest message accepted (a fragment of the largest object, plus framing).
pub const MAX_MESSAGE_LEN: usize = 80 * 1024 * 1024;

/// Kind of payload carried by a message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Channel {
    /// Storage protocol (`rednet-node` messages).
    Node,
    /// Registry log synchronisation.
    Registry,
}

impl Channel {
    fn tag(self) -> u8 {
        match self {
            Self::Node => 0,
            Self::Registry => 1,
        }
    }

    fn from_tag(tag: u8) -> Option<Self> {
        match tag {
            0 => Some(Self::Node),
            1 => Some(Self::Registry),
            _ => None,
        }
    }
}

/// How the node reaches peers it cannot connect to directly.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Relays {
    /// Public iroh relays (default).
    Public,
    /// No relay: direct connections only (tests, local networks).
    Disabled,
    /// The registry's own relays (URLs), e.g. on an admin's server.
    Custom(Vec<String>),
}

/// Parses a relay entry of the registry: an `https://` URL, with
/// `?token=…` for a relay that only accepts the registry's nodes.
///
/// # Errors
///
/// Fails on malformed URLs.
pub fn relay_config(entry: &str) -> Result<RelayConfig, NetError> {
    let parsed: RelayUrl = entry
        .parse()
        .map_err(|e| NetError::Bind(format!("relay {entry}: {e}")))?;
    let token = parsed
        .query_pairs()
        .find(|(key, _)| key == "token")
        .map(|(_, value)| value.into_owned());
    // The token travels in a header, not in the URL.
    let mut url = (*parsed).clone();
    url.set_query(None);
    let config = RelayConfig::from(RelayUrl::from(url));
    Ok(match token {
        Some(token) => config.with_auth_token(token),
        None => config,
    })
}

/// Text form of a node's address, shared in invitations and between
/// nodes: `<key>@<ip:port>,…,<home relay URL>`. Relay URLs never carry the
/// registry's relay token. Knowing a peer's relay, nodes find each other
/// without a public directory.
#[must_use]
pub fn format_address(addr: &EndpointAddr) -> String {
    let parts: Vec<String> = addr
        .ip_addrs()
        .map(ToString::to_string)
        .chain(addr.relay_urls().map(ToString::to_string))
        .collect();
    format!("{}@{}", addr.id, parts.join(","))
}

/// Reads an address written by [`format_address`].
///
/// # Errors
///
/// Fails on a malformed key, socket address or relay URL.
pub fn parse_address(address: &str) -> Result<EndpointAddr, NetError> {
    let bad = || NetError::Address(address.to_owned());
    let (id, parts) = address.split_once('@').unwrap_or((address, ""));
    let key: PublicKey = id.parse().map_err(|_| bad())?;
    let mut addr = EndpointAddr::new(key);
    for part in parts.split(',').filter(|s| !s.is_empty()) {
        if part.starts_with("http://") || part.starts_with("https://") {
            let relay: RelayUrl = part.parse().map_err(|_| bad())?;
            addr = addr.with_relay_url(relay);
        } else {
            addr = addr.with_ip_addr(part.parse::<SocketAddr>().map_err(|_| bad())?);
        }
    }
    Ok(addr)
}

/// The relays a node uses for `entries` (the registry's list): the public
/// relays when the registry names none.
fn relay_configs(entries: &[String]) -> Result<Vec<Arc<RelayConfig>>, NetError> {
    if entries.is_empty() {
        return Ok(iroh::defaults::prod::default_relay_map().relays());
    }
    entries
        .iter()
        .map(|entry| relay_config(entry).map(Arc::new))
        .collect()
}

/// How a peer is currently reached.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Route {
    /// Straight to the peer's address (possibly after hole punching).
    Direct,
    /// Through a relay server: works everywhere, but slower and shared.
    Relay,
}

/// An open connection to a peer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Link {
    /// Path currently used for data.
    pub route: Route,
    /// Round-trip time estimate.
    pub rtt: std::time::Duration,
}

/// Transport settings.
#[derive(Debug, Clone)]
pub struct TransportConfig {
    /// Node secret key (the device key).
    pub secret: [u8; 32],
    /// Relay policy.
    pub relays: Relays,
    /// Local address to listen on (any port if `None`).
    pub bind: Option<SocketAddr>,
}

/// A message received from a peer.
#[derive(Debug)]
pub struct Incoming {
    /// Authenticated sender.
    pub from: NodeId,
    /// Channel.
    pub channel: Channel,
    /// Payload.
    pub payload: Vec<u8>,
}

/// Transport failure.
#[derive(Debug, thiserror::Error)]
pub enum NetError {
    /// The endpoint could not start.
    #[error("cannot start the network endpoint: {0}")]
    Bind(String),
    /// A peer could not be reached.
    #[error("cannot reach peer: {0}")]
    Connect(String),
    /// Sending failed.
    #[error("cannot send: {0}")]
    Send(String),
    /// Invalid address.
    #[error("invalid peer address: {0}")]
    Address(String),
}

/// Token bucket limiting a direction to `rate` bytes per second.
#[derive(Debug)]
struct Bucket {
    rate: Option<u64>,
    tokens: f64,
    last: tokio::time::Instant,
}

impl Bucket {
    fn new() -> Self {
        Self {
            rate: None,
            tokens: 0.0,
            last: tokio::time::Instant::now(),
        }
    }

    /// Takes `n` bytes; returns how long to wait first (going into debt for
    /// messages larger than one second of traffic).
    #[allow(clippy::cast_precision_loss)]
    fn take(&mut self, n: usize) -> std::time::Duration {
        let Some(rate) = self.rate.filter(|r| *r > 0) else {
            return std::time::Duration::ZERO;
        };
        let now = tokio::time::Instant::now();
        let rate = rate as f64;
        self.tokens = (self.tokens + now.duration_since(self.last).as_secs_f64() * rate).min(rate);
        self.last = now;
        self.tokens -= n as f64;
        if self.tokens >= 0.0 {
            std::time::Duration::ZERO
        } else {
            std::time::Duration::from_secs_f64(-self.tokens / rate)
        }
    }
}

/// Bandwidth limits, in bytes per second (`None`: unlimited).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Limits {
    /// Sending.
    pub up: Option<u64>,
    /// Receiving.
    pub down: Option<u64>,
}

/// Network transport of one node.
#[derive(Clone)]
pub struct Transport {
    up: Arc<Mutex<Bucket>>,
    down: Arc<Mutex<Bucket>>,
    endpoint: Endpoint,
    relays: Relays,
    incoming: mpsc::Sender<Incoming>,
    lookup: MemoryLookup,
    connections: Arc<Mutex<HashMap<NodeId, Connection>>>,
    /// Relays currently in use.
    relay_urls: Arc<Mutex<Vec<RelayUrl>>>,
}

impl core::fmt::Debug for Transport {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Transport")
            .field("id", &self.id())
            .finish_non_exhaustive()
    }
}

fn node_of(key: PublicKey) -> NodeId {
    NodeId::from_bytes(*key.as_bytes())
}

impl Transport {
    /// Starts listening. Received messages are delivered on the returned
    /// channel.
    ///
    /// # Errors
    ///
    /// Fails if the endpoint cannot bind.
    pub async fn bind(
        config: TransportConfig,
    ) -> Result<(Self, mpsc::Receiver<Incoming>), NetError> {
        let lookup = MemoryLookup::new();
        let builder = match &config.relays {
            Relays::Public => Endpoint::builder(presets::N0),
            // Direct connections only: no relay, no public address lookup.
            Relays::Disabled => Endpoint::builder(presets::Minimal).relay_mode(RelayMode::Disabled),
            Relays::Custom(entries) => {
                let map: iroh::RelayMap = relay_configs(entries)?.into_iter().collect();
                Endpoint::builder(presets::N0).relay_mode(RelayMode::Custom(map))
            }
        };
        let relay_urls = match &config.relays {
            Relays::Disabled => Vec::new(),
            Relays::Public => relay_configs(&[])?.iter().map(|c| c.url.clone()).collect(),
            Relays::Custom(entries) => relay_configs(entries)?
                .iter()
                .map(|c| c.url.clone())
                .collect(),
        };
        let mut builder = builder
            .secret_key(SecretKey::from_bytes(&config.secret))
            .alpns(vec![ALPN.to_vec()])
            .address_lookup(lookup.clone());
        if let Some(addr) = config.bind {
            builder = builder
                .bind_addr(addr)
                .map_err(|e| NetError::Bind(e.to_string()))?;
        }
        let endpoint = builder
            .bind()
            .await
            .map_err(|e| NetError::Bind(e.to_string()))?;
        let (tx, rx) = mpsc::channel(1024);
        let transport = Self {
            up: Arc::new(Mutex::new(Bucket::new())),
            down: Arc::new(Mutex::new(Bucket::new())),
            endpoint,
            relays: config.relays.clone(),
            incoming: tx.clone(),
            lookup,
            connections: Arc::new(Mutex::new(HashMap::new())),
            relay_urls: Arc::new(Mutex::new(relay_urls)),
        };
        let acceptor = transport.clone();
        tokio::spawn(async move { acceptor.accept_loop(tx).await });
        Ok((transport, rx))
    }

    /// This node's identifier.
    #[must_use]
    pub fn id(&self) -> NodeId {
        node_of(self.endpoint.id())
    }

    /// This node's current addresses, encoded to share out of band
    /// (invitation links).
    #[must_use]
    pub fn address(&self) -> String {
        format_address(&self.endpoint.addr())
    }

    /// Waits until the endpoint is reachable through a relay (at most ten
    /// seconds). Without relays, direct addresses are available at once.
    pub async fn online(&self) {
        if self.relays != Relays::Disabled {
            let _ =
                tokio::time::timeout(std::time::Duration::from_secs(10), self.endpoint.online())
                    .await;
        }
    }

    /// Remembers how to reach a peer, from an address produced by
    /// [`Self::address`].
    ///
    /// # Errors
    ///
    /// Fails on malformed addresses.
    pub fn add_address(&self, address: &str) -> Result<NodeId, NetError> {
        let addr = parse_address(address)?;
        let node = node_of(addr.id);
        self.lookup.add_endpoint_info(addr);
        Ok(node)
    }

    async fn connection(&self, to: NodeId) -> Result<Connection, NetError> {
        let cached = self
            .connections
            .lock()
            .ok()
            .and_then(|c| c.get(&to).cloned());
        if let Some(connection) = cached
            && connection.close_reason().is_none()
        {
            return Ok(connection);
        }
        let key =
            PublicKey::from_bytes(to.as_bytes()).map_err(|e| NetError::Connect(e.to_string()))?;
        let connection = self
            .endpoint
            .connect(key, ALPN)
            .await
            .map_err(|e| NetError::Connect(e.to_string()))?;
        if let Ok(mut cache) = self.connections.lock() {
            cache.insert(to, connection.clone());
        }
        // Peers answer on the connection we opened: read it too.
        tokio::spawn(read_streams(
            connection.clone(),
            to,
            self.incoming.clone(),
            self.down.clone(),
        ));
        Ok(connection)
    }

    /// Switches to the registry's relays (`entries`; the public relays when
    /// empty) without restarting. Does nothing when relays are disabled.
    ///
    /// # Errors
    ///
    /// Fails on a malformed entry; the relays in use are then kept.
    pub async fn set_relays(&self, entries: &[String]) -> Result<(), NetError> {
        if self.relays == Relays::Disabled {
            return Ok(());
        }
        let configs = relay_configs(entries)?;
        let previous = self
            .relay_urls
            .lock()
            .map(|urls| urls.clone())
            .unwrap_or_default();
        for config in &configs {
            self.endpoint
                .insert_relay(config.url.clone(), config.clone())
                .await;
        }
        for url in previous
            .iter()
            .filter(|url| !configs.iter().any(|c| &c.url == *url))
        {
            self.endpoint.remove_relay(url).await;
        }
        if let Ok(mut urls) = self.relay_urls.lock() {
            *urls = configs.iter().map(|c| c.url.clone()).collect();
        }
        // Open connections keep the paths they found through the old
        // relays: reconnect through the new ones.
        let open: Vec<Connection> = self
            .connections
            .lock()
            .map(|mut c| std::mem::take(&mut *c).into_values().collect())
            .unwrap_or_default();
        for connection in open {
            connection.close(0u32.into(), b"relays changed");
        }
        Ok(())
    }

    /// Peers with an open connection, and how each is reached.
    #[must_use]
    pub fn links(&self) -> Vec<(NodeId, Link)> {
        let Ok(connections) = self.connections.lock() else {
            return Vec::new();
        };
        connections
            .iter()
            .filter(|(_, connection)| connection.close_reason().is_none())
            .filter_map(|(peer, connection)| {
                let paths = connection.paths();
                let path = paths.iter().find(|p| p.is_selected())?;
                let route = if path.is_relay() {
                    Route::Relay
                } else {
                    Route::Direct
                };
                Some((
                    *peer,
                    Link {
                        route,
                        rtt: path.rtt(),
                    },
                ))
            })
            .collect()
    }

    /// Changes the bandwidth limits (`docs/design.md` §5.3).
    pub fn set_limits(&self, limits: Limits) {
        if let Ok(mut up) = self.up.lock() {
            up.rate = limits.up;
        }
        if let Ok(mut down) = self.down.lock() {
            down.rate = limits.down;
        }
    }

    /// Sends one message to `to`.
    ///
    /// # Errors
    ///
    /// Fails if the peer cannot be reached.
    pub async fn send(&self, to: NodeId, channel: Channel, payload: &[u8]) -> Result<(), NetError> {
        let wait = self
            .up
            .lock()
            .map_or(std::time::Duration::ZERO, |mut b| b.take(payload.len() + 1));
        if !wait.is_zero() {
            tokio::time::sleep(wait).await;
        }
        let connection = self.connection(to).await?;
        let result = async {
            let mut stream = connection
                .open_uni()
                .await
                .map_err(|e| NetError::Send(e.to_string()))?;
            stream
                .write_all(&[channel.tag()])
                .await
                .map_err(|e| NetError::Send(e.to_string()))?;
            stream
                .write_all(payload)
                .await
                .map_err(|e| NetError::Send(e.to_string()))?;
            stream.finish().map_err(|e| NetError::Send(e.to_string()))?;
            Ok(())
        }
        .await;
        if result.is_err()
            && let Ok(mut cache) = self.connections.lock()
        {
            cache.remove(&to);
        }
        result
    }

    async fn accept_loop(self, tx: mpsc::Sender<Incoming>) {
        while let Some(incoming) = self.endpoint.accept().await {
            let tx = tx.clone();
            let connections = self.connections.clone();
            let down = self.down.clone();
            tokio::spawn(async move {
                let Ok(connection) = incoming.await else {
                    return;
                };
                let from = node_of(connection.remote_id());
                if let Ok(mut cache) = connections.lock() {
                    cache.entry(from).or_insert_with(|| connection.clone());
                }
                read_streams(connection, from, tx, down).await;
            });
        }
    }

    /// Closes the endpoint.
    pub async fn close(&self) {
        self.endpoint.close().await;
    }
}

/// Delivers every message received on `connection`.
async fn read_streams(
    connection: Connection,
    from: NodeId,
    tx: mpsc::Sender<Incoming>,
    down: Arc<Mutex<Bucket>>,
) {
    while let Ok(mut stream) = connection.accept_uni().await {
        let tx = tx.clone();
        let down = down.clone();
        tokio::spawn(async move {
            let Ok(bytes) = stream.read_to_end(MAX_MESSAGE_LEN).await else {
                return;
            };
            let wait = down
                .lock()
                .map_or(std::time::Duration::ZERO, |mut b| b.take(bytes.len()));
            if !wait.is_zero() {
                tokio::time::sleep(wait).await;
            }
            let Some((tag, payload)) = bytes.split_first() else {
                return;
            };
            let Some(channel) = Channel::from_tag(*tag) else {
                return;
            };
            let _ = tx
                .send(Incoming {
                    from,
                    channel,
                    payload: payload.to_vec(),
                })
                .await;
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn local(seed: u8) -> (Transport, mpsc::Receiver<Incoming>) {
        Transport::bind(TransportConfig {
            secret: [seed; 32],
            relays: Relays::Disabled,
            bind: Some("127.0.0.1:0".parse().expect("addr")),
        })
        .await
        .expect("bind")
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn messages_reach_the_peer_with_an_authenticated_sender() {
        let (alice, mut alice_rx) = local(1).await;
        let (bob, mut bob_rx) = local(2).await;
        alice.online().await;
        bob.online().await;
        let bob_id = alice.add_address(&bob.address()).expect("address");

        alice
            .send(bob_id, Channel::Node, b"hello")
            .await
            .expect("send");
        alice
            .send(bob_id, Channel::Registry, b"heads")
            .await
            .expect("send");

        let mut got = [
            bob_rx.recv().await.expect("msg"),
            bob_rx.recv().await.expect("msg"),
        ];
        got.sort_by_key(|m| m.channel.tag());
        assert_eq!(got[0].from, alice.id());
        assert_eq!(
            (got[0].channel, got[0].payload.as_slice()),
            (Channel::Node, &b"hello"[..])
        );
        assert_eq!(
            (got[1].channel, got[1].payload.as_slice()),
            (Channel::Registry, &b"heads"[..])
        );
        // Bob answers on the connection Alice opened (he has no address for her).
        bob.send(alice.id(), Channel::Node, b"reply")
            .await
            .expect("reply");
        let reply = alice_rx.recv().await.expect("reply");
        assert_eq!(
            (reply.from, reply.payload.as_slice()),
            (bob.id(), &b"reply"[..])
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn links_tell_a_peer_reached_directly() {
        let (alice, _alice_rx) = local(3).await;
        let (bob, mut bob_rx) = local(4).await;
        let bob_id = alice.add_address(&bob.address()).expect("address");
        assert!(alice.links().is_empty(), "no link before any exchange");

        alice
            .send(bob_id, Channel::Node, b"hello")
            .await
            .expect("send");
        bob_rx.recv().await.expect("msg");

        let links = alice.links();
        assert_eq!(links.len(), 1);
        assert_eq!(links[0].0, bob_id);
        assert_eq!(links[0].1.route, Route::Direct);
    }

    #[test]
    fn relay_entries_may_carry_an_access_token() {
        let open = relay_config("https://relay.example.org/").expect("open relay");
        assert_eq!(open.url.as_str(), "https://relay.example.org/");
        assert_eq!(open.auth_token, None);

        let restricted =
            relay_config("https://relay.example.org/?token=s3cret").expect("restricted relay");
        assert_eq!(restricted.url.as_str(), "https://relay.example.org/");
        assert_eq!(restricted.auth_token.as_deref(), Some("s3cret"));

        assert!(relay_config("not a url").is_err());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn node_id_is_the_device_public_key() {
        let (t, _rx) = local(7).await;
        let expected = SecretKey::from_bytes(&[7; 32]).public();

        assert_eq!(t.id().as_bytes(), expected.as_bytes());
    }

    #[tokio::test(start_paused = true)]
    async fn bucket_spreads_traffic_over_time() {
        let mut bucket = Bucket::new();
        bucket.rate = Some(1000);

        let first = bucket.take(500);
        let second = bucket.take(1500);
        tokio::time::advance(std::time::Duration::from_secs(2)).await;
        let later = bucket.take(1000);

        assert!(first.as_millis() <= 500, "{first:?}");
        assert!(second.as_millis() >= 1000, "{second:?}");
        assert!(later.as_millis() <= 1000, "{later:?}");
        bucket.rate = None;
        assert!(bucket.take(1_000_000).is_zero());
    }

    #[test]
    fn addresses_carry_the_home_relay_without_its_token() {
        let key = SecretKey::from_bytes(&[9; 32]).public();
        let relay: RelayUrl = "https://relay.example.org/".parse().expect("relay");
        let addr = EndpointAddr::new(key)
            .with_ip_addr("1.2.3.4:4433".parse().expect("ip"))
            .with_relay_url(relay.clone());

        let text = format_address(&addr);
        assert!(text.contains("https://relay.example.org/"), "{text}");
        let back = parse_address(&text).expect("parse");
        assert_eq!(back.relay_urls().collect::<Vec<_>>(), vec![&relay]);
        assert_eq!(back.ip_addrs().count(), 1);
        assert!(parse_address(&format!("{key}@https://bad url")).is_err());
    }

    #[test]
    fn malformed_addresses_are_rejected() {
        let rt = tokio::runtime::Runtime::new().expect("runtime");
        rt.block_on(async {
            let (t, _rx) = local(3).await;
            assert!(t.add_address("not-a-key@1.2.3.4:5").is_err());
        });
    }
}
