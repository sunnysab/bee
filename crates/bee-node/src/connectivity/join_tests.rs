//! Two cross-component fixtures plus one owned DHT-off acceptance case: one protected discovery
//! key, one private DHT and the existing NeighborAuth chain, driven only through the lab APIs that
//! already exist.
//!
//! Every DHT query and every file access runs on the test thread between polls; nothing blocks
//! inside `Node::poll`. The DHT only ever supplies an address: `Trust` keeps every identity
//! decision, and no address observation writes `configured`, creates a member or grants a Hop key,
//! Session, Path or business permission. All fixture values are public dummies.
use super::{DiscoverySecret, dht::DhtBackend};
#[cfg(all(test, feature = "connectivity-mapping"))]
#[path = "automatic_join_tests.rs"]
mod automatic_join_tests;
#[cfg(all(feature = "isolated-kernel-fixture", feature = "connectivity-mapping"))]
#[cfg(all(
    target_os = "linux",
    feature = "isolated-kernel-fixture",
    feature = "connectivity-dht"
))]
#[path = "native_isolated_dht_tests.rs"]
mod native_isolated_dht_tests;
#[cfg(feature = "isolated-kernel-fixture")]
#[path = "native_lookup_tests.rs"]
mod native_lookup_tests;
#[cfg(all(
    target_os = "linux",
    feature = "connectivity-mapping",
    feature = "isolated-kernel-fixture"
))]
#[path = "native_mapping_tests.rs"]
mod native_mapping_tests;
#[cfg(feature = "isolated-kernel-fixture")]
#[path = "native_peer_tests.rs"]
mod native_peer_tests;
#[cfg(all(
    test,
    feature = "connectivity-mapping",
    feature = "isolated-kernel-fixture"
))]
#[path = "perf_tests.rs"]
mod perf;
#[path = "profile_tests.rs"]
mod profile_tests;
#[path = "seed_tests.rs"]
mod protected_seeds;
use crate::{
    Node,
    experiment::{WALL, ipv4, path, pump, session},
};
use bee_core::{
    Error, NetworkId, Result,
    identity::{Identity, Trust, network_id},
};
use mainline::Testnet;
use std::{
    net::{Ipv4Addr, SocketAddr, SocketAddrV4},
    os::unix::fs::PermissionsExt,
    path::PathBuf,
    time::Duration,
};

/// Key nobody announces in either fixture.
const OTHER_KEY: [u8; 20] = [0x5a; 20];

/// One caller-owned private directory, removed when the fixture ends. The fixture never reads a
/// user configuration or credential.
struct Scratch(PathBuf);
impl Scratch {
    fn new() -> Result<Self> {
        let dir = std::env::temp_dir().join(format!(
            "bee-connectivity-join-{}-{:032x}",
            std::process::id(),
            u128::from_be_bytes(bee_core::random::<16>()?)
        ));
        std::fs::create_dir(&dir)?;
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))?;
        Ok(Self(dir))
    }
    fn record(&self) -> PathBuf {
        self.0.join("discovery")
    }
}
impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// One record, written once and then loaded: a missing record is an error that creates nothing and
/// an existing one is never replaced, so the 20-byte key is exactly the one the file holds. There
/// is no public alias path, the key has to come from the protected record.
fn protected_key(scratch: &Scratch, network: NetworkId) -> Result<[u8; 20]> {
    let path = scratch.record();
    assert!(DiscoverySecret::load(&path, network).is_err());
    assert!(!path.exists());
    let created = {
        let secret = DiscoverySecret::create(&path, network)?;
        *secret.current()?.as_bytes()
    };
    assert!(DiscoverySecret::create(&path, network).is_err());
    let loaded = *DiscoverySecret::load(&path, network)?.current()?.as_bytes();
    assert_eq!(loaded, created);
    Ok(loaded)
}

/// One private three-node testnet. Its bootstrap entries are literal DHT routers on loopback: they
/// are never a mesh seed, and no name is ever resolved.
fn testnet() -> (Testnet, Vec<SocketAddrV4>) {
    let testnet = Testnet::builder(3).build().expect("private testnet");
    let bootstrap = testnet
        .bootstrap
        .iter()
        .map(|address| address.parse::<SocketAddrV4>().expect("literal bootstrap"))
        .collect();
    (testnet, bootstrap)
}

fn backend(bootstrap: &[SocketAddrV4]) -> Result<DhtBackend> {
    DhtBackend::open(Ipv4Addr::LOCALHOST, bootstrap)
}

/// The library's client request budget and the fixture's own routing warm-up are the only waits in
/// this file; no Node state is ever synchronized by sleeping.
fn settle() {
    std::thread::sleep(Duration::from_millis(1000));
}

/// Two real HopAuth Nodes in one NetworkId, each trusting only the two known public keys.
fn pair(a: Identity, b: Identity) -> Result<Vec<Node>> {
    let mut trust = Trust::new(network_id(&a.public()));
    trust.add(a.public(), true, true);
    trust.add(b.public(), true, true);
    [a, b]
        .into_iter()
        .map(|identity| {
            Node::bind(
                identity,
                trust.clone(),
                &[SocketAddr::from(([127, 0, 0, 1], 0))],
            )
        })
        .collect()
}

/// The real bound UDP socket of a Node; an announce publishes exactly this tuple.
fn mesh_addr(node: &Node) -> Result<SocketAddrV4> {
    match node.addresses()?.as_slice() {
        [SocketAddr::V4(address)] => Ok(*address),
        _ => Err(Error::Invalid("JOIN_FIXTURE_NOT_IPV4")),
    }
}

#[test]
fn a_protected_key_and_a_private_dht_seed_exactly_one_authenticated_data_path() -> Result<()> {
    let scratch = Scratch::new()?;
    let (_testnet, bootstrap) = testnet();

    let (a, b) = (Identity::generate()?, Identity::generate()?);
    let network = network_id(&a.public());
    let (a_id, b_id) = (a.id(), b.id());
    let key = protected_key(&scratch, network)?;
    let mut nodes = pair(a, b)?;
    let mesh = mesh_addr(&nodes[1])?;
    // A configured no Peer, so it holds neither B's tuple nor a route to B.
    assert!(nodes[0].transports.neighbors.is_empty());
    assert!(!nodes[0].path_runtime.routes.contains_key(&b_id));

    let announcer = backend(&bootstrap)?;
    let searcher = backend(&bootstrap)?;
    assert_ne!(announcer.local_addr().port(), mesh.port());
    assert!(!bootstrap.contains(&mesh));

    // The announce carries only a WAN the DHT itself already observed, so the lookup comes first.
    settle();
    let _wan = announcer.lookup(key)?;
    announcer.announce(key, mesh)?;

    settle();
    let discovered = searcher.lookup(key)?;
    assert!(
        discovered.contains(&mesh),
        "announced mesh tuple missing: {discovered:?}"
    );
    assert!(
        discovered
            .iter()
            .all(|peer| peer.port() != announcer.local_addr().port())
    );
    // Both actors are gone before the address is used, so no DHT state outlives this step.
    announcer.close()?;
    searcher.close()?;
    assert!(searcher.lookup(key).is_err());

    // The same tuple is still not a configured Peer: only the discovered entry may admit it.
    assert!(matches!(
        nodes[0].begin_neighbor_at(b_id, SocketAddr::from(mesh), WALL, 0),
        Err(Error::Invalid("UNCONFIGURED_ENDPOINT"))
    ));
    // An address is not an identity: a key the DHT holds nothing for is still unauthorized.
    let stranger = Identity::generate()?;
    assert!(matches!(
        nodes[0].begin_discovered_neighbor(stranger.id(), SocketAddr::from(mesh), WALL, 0),
        Err(Error::Invalid("NOT_AUTHORIZED"))
    ));
    assert_eq!(
        nodes[0].trust.members.len(),
        2,
        "a lookup never creates a member"
    );

    // The identity is the pre-trusted seed from the protected credential; the address is the
    // lookup result. The attempt itself grants no send target, link or path.
    let attempt = nodes[0].begin_discovered_neighbor(b_id, SocketAddr::from(mesh), WALL, 0)?;
    assert!(nodes[0].transports.neighbors[&b_id].configured.is_empty());
    assert!(nodes[0].transports.neighbors[&b_id].validated.is_empty());
    assert!(!nodes[0].path_runtime.routes.contains_key(&b_id));
    assert!(!nodes[0].is_active(attempt, 0));
    assert_eq!(nodes[0].path_runtime.paths.path_count(), 0);

    pump(&mut nodes, 0)?;
    let epoch = nodes[0]
        .neighbor_epoch(b_id)
        .ok_or(Error::Invalid("JOIN_NOT_READY"))?;
    assert_eq!(nodes[1].neighbor_epoch(a_id), Some(epoch));
    assert!(
        nodes[0].transports.neighbors[&b_id].configured.is_empty(),
        "authentication must not configure the discovered tuple"
    );
    assert_eq!(nodes[0].endpoint(b_id, 0, None)?, SocketAddr::from(mesh));

    session(&mut nodes, 0, 1, 0)?;
    let route = path(&mut nodes, &[0, 1], 0)?;
    let packet = ipv4(b"one protected key, one authenticated neighbor");
    nodes[0].send_ip(route, &packet, 8, None, 0)?;
    pump(&mut nodes, 0)?;
    assert_eq!(
        nodes[1].receive_ip().map(|received| received.packet),
        Some(packet)
    );
    assert!(nodes[0].transports.neighbors[&b_id].configured.is_empty());
    Ok(())
}

#[test]
fn a_poisoned_address_and_a_foreign_key_grant_no_hop_session_or_route() -> Result<()> {
    let scratch = Scratch::new()?;
    let (_testnet, bootstrap) = testnet();

    let (a, b, c) = (
        Identity::generate()?,
        Identity::generate()?,
        Identity::generate()?,
    );
    let network = network_id(&a.public());
    let (a_id, b_id, c_id) = (a.id(), b.id(), c.id());
    let key = protected_key(&scratch, network)?;

    // A trusts the seed identity B only. C is a real, bound Node of the same NetworkId on the
    // announced socket, but it is not that seed: the hello is addressed to B, so no peer can turn
    // the announcement into a Hop key, a Session, a route or data permission.
    let mut seed = Trust::new(network);
    seed.add(a.public(), true, true);
    seed.add(b.public(), true, true);
    let mut listener = Trust::new(network);
    listener.add(c.public(), true, true);
    let mut world = vec![
        Node::bind(a, seed, &[SocketAddr::from(([127, 0, 0, 1], 0))])?,
        Node::bind(c, listener, &[SocketAddr::from(([127, 0, 0, 1], 0))])?,
    ];
    let poisoned = mesh_addr(&world[1])?;
    assert!(!world[0].trust.members.contains_key(&c_id));

    // Whoever holds the key can announce any real socket under it.
    let announcer = backend(&bootstrap)?;
    let searcher = backend(&bootstrap)?;
    settle();
    let _wan = announcer.lookup(key)?;
    announcer.announce(key, poisoned)?;

    settle();
    let discovered = searcher.lookup(key)?;
    assert!(
        discovered.contains(&poisoned),
        "poisoned tuple missing: {discovered:?}"
    );
    settle();
    let unrelated = searcher.lookup(OTHER_KEY)?;
    assert!(
        !unrelated.contains(&poisoned),
        "an announcement leaked across keys"
    );
    announcer.close()?;
    searcher.close()?;

    // A verifies the seed identity it already trusts, not the identity the tuple suggests.
    let attempt = world[0].begin_discovered_neighbor(b_id, SocketAddr::from(poisoned), WALL, 0)?;
    assert!(world[0].transports.neighbors[&b_id].configured.is_empty());
    assert!(!world[0].path_runtime.routes.contains_key(&b_id));
    assert!(!world[0].is_active(attempt, 0));

    pump(&mut world, 0)?;
    assert!(world[0].neighbor_epoch(b_id).is_none());
    assert!(world[1].neighbor_epoch(a_id).is_none());
    assert!(
        world[0].session_engine.hop_keys.is_empty() && world[1].session_engine.hop_keys.is_empty()
    );
    assert_eq!(world[1].session_count(), 0);
    assert!(
        world[0].session_engine.sessions.is_empty() && world[1].session_engine.sessions.is_empty()
    );
    assert!(world[0].transports.neighbors[&b_id].validated.is_empty());
    assert!(world[0].transports.neighbors[&b_id].configured.is_empty());
    assert!(!world[0].path_runtime.routes.contains_key(&b_id));

    // No grant at all: attempt, tuple and placeholder disappear with the half-open deadline.
    pump(&mut world, 11_000)?;
    assert!(!world[0].transports.neighbors.contains_key(&b_id));
    assert!(!world[0].session_engine.handshakes.contains_key(&attempt));
    assert_eq!(world[0].path_runtime.paths.path_count(), 0);
    assert_eq!(world[0].session_count() + world[1].session_count(), 0);
    assert!(world[0].begin_session(b_id, WALL, 11_000).is_err());
    assert_eq!(
        world[0].trust.members.len(),
        2,
        "an announcement never creates a member"
    );
    Ok(())
}

/// DHT-07, bootstrap half: discovery is never enabled and the DHT router this network would use is
/// unbound, yet the operator-configured Neighbor tuple alone still yields Neighbor -> Session ->
/// Path and a real DATA delivery over UDP. Every address either Node holds comes from `add_peer`;
/// both mesh sockets are loopback (`LoopbackLab`, which the `IsolatedLab` policy also permits) and
/// no name is ever resolved.
#[ignore = "owned DHT-off acceptance case; run explicitly with --ignored"]
#[test]
fn owned_known_peer_connects_with_discovery_off_and_unreachable_bootstrap() -> Result<()> {
    let scratch = Scratch::new()?;
    let (a, b) = (Identity::generate()?, Identity::generate()?);
    let (a_id, b_id) = (a.id(), b.id());
    // Two real HopAuth Nodes in one NetworkId; neither trusts anything beyond the two keys below.
    let mut nodes = pair(a, b)?;
    let (a_mesh, b_mesh) = (mesh_addr(&nodes[0])?, mesh_addr(&nodes[1])?);
    assert!(a_mesh.ip().is_loopback() && b_mesh.ip().is_loopback());

    // The existing configuration path is the only source of an address here: `add_peer` refuses a
    // stranger and is the only writer of a Neighbor's `configured` set, so nothing about ACL,
    // signature or membership is bypassed.
    nodes[0].add_peer(b_id, vec![SocketAddr::from(b_mesh)])?;
    nodes[1].add_peer(a_id, vec![SocketAddr::from(a_mesh)])?;
    assert!(
        nodes[0].transports.neighbors[&b_id]
            .configured
            .contains(&SocketAddr::from(b_mesh))
    );
    assert!(nodes[0].transports.neighbors[&b_id].validated.is_empty());
    assert!(!nodes[0].transports.neighbors[&b_id].dynamic);
    assert_eq!(nodes[0].path_runtime.routes.get(&b_id), Some(&b_id));

    // One loopback router tuple nothing listens on: binding it proves the port was free, and the
    // second bind runs after the socket is released, so the tuple is genuinely unbound. Both Node
    // sockets are already held, so this port can never alias either of them.
    let unreachable = {
        let socket = std::net::UdpSocket::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))?;
        let SocketAddr::V4(address) = socket.local_addr()? else {
            return Err(Error::Invalid("JOIN_FIXTURE_NOT_IPV4"));
        };
        drop(socket);
        std::net::UdpSocket::bind(SocketAddr::V4(address))?;
        address
    };
    // The discovery options this network would need: no seed at all and a router that cannot answer.
    // They are never handed to `enable_discovery`, because this case has to pass without a worker.
    let options = protected_seeds::config(&scratch, vec![unreachable]);
    assert_eq!(options.bootstrap, vec![unreachable]);
    assert!(options.seeds.is_empty() && !options.announce);
    for node in &nodes {
        assert!(!node.discovery_enabled());
        assert!(node.discovery.is_none() && node.discovery_cleanup.is_none());
        assert!(node.discovery_local_addr().is_none());
    }

    // Neighbor: the configured tuple is explicitly validated. A discovered placeholder owns no
    // `configured` entry, so it could never satisfy the assertions below.
    nodes[0].begin_neighbor_at(b_id, SocketAddr::from(b_mesh), WALL, 0)?;
    pump(&mut nodes, 0)?;
    let hop = nodes[0]
        .neighbor_epoch(b_id)
        .ok_or(Error::Invalid("DHT_OFF_NO_NEIGHBOR"))?;
    assert_eq!(nodes[1].neighbor_epoch(a_id), Some(hop));
    assert_eq!(nodes[0].transports.neighbors[&b_id].configured.len(), 1);
    assert!(
        nodes[0].transports.neighbors[&b_id]
            .validated
            .contains_key(&(0, SocketAddr::from(b_mesh)))
    );
    assert_eq!(nodes[0].endpoint(b_id, 0, None)?, SocketAddr::from(b_mesh));

    // Session and Path over the same tuple.
    session(&mut nodes, 0, 1, 0)?;
    let epoch = nodes[0]
        .session_epoch(b_id)
        .ok_or(Error::Invalid("DHT_OFF_NO_SESSION"))?;
    assert_eq!(nodes[1].session_epoch(a_id), Some(epoch));
    let route = path(&mut nodes, &[0, 1], 0)?;
    let transport = nodes[0].path_transport(route, false, 0)?;
    assert_eq!(transport.remote_addr, SocketAddr::from(b_mesh));
    assert_eq!(transport.socket, 0);
    assert_eq!(transport.hop_epoch, hop);
    assert_eq!(transport.epoch, epoch);

    // One real DATA packet over the real UDP transport.
    let packet = ipv4(b"configured peer with discovery off and an unreachable bootstrap");
    nodes[0].send_ip(route, &packet, 8, None, 0)?;
    pump(&mut nodes, 0)?;
    let received = nodes[1]
        .receive_ip()
        .ok_or(Error::Invalid("DHT_OFF_NO_DATA"))?;
    assert_eq!(received.packet, packet);
    assert_eq!(
        (
            received.socket,
            received.peer,
            received.ingress,
            received.epoch
        ),
        (0, a_id, a_id, epoch)
    );
    assert!(nodes[1].receive_ip().is_none());

    // Nothing above could have been a hint: no worker exists, no lookup was attempted, and the
    // tuple that carried the DATA is exactly the one `add_peer` wrote.
    for node in &nodes {
        assert!(!node.discovery_enabled());
        assert!(node.discovery_local_addr().is_none());
        assert!(
            !node
                .stats
                .drop_reasons
                .keys()
                .any(|reason| reason.starts_with("DISCOVERY_"))
        );
    }
    assert_eq!(nodes[0].transports.neighbors[&b_id].configured.len(), 1);
    assert_eq!(nodes[1].transports.neighbors[&a_id].configured.len(), 1);
    assert!(nodes.iter().all(|node| node.trust.members.len() == 2));
    Ok(())
}
