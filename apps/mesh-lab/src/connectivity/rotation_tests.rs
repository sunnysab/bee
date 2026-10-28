//! One cross-component fixture: a rotated protected key over a real private testnet.
//!
//! This covers the `DiscoverySecret` API (atomic rotation, the in-memory previous-key window and the
//! restart that forgets it) plus the key isolation of the real DHT key space. It does **not** cover
//! the Node's background 60 s rotation scheduling: no worker runs here. A record announced under the
//! rotated-out key may keep existing on other nodes; BEP5 expiration is not asserted, and holding a
//! key is never treated as authorization. Every secret in this file is a generated dummy that is
//! never printed, and no user configuration is read.
use super::{DISCOVERY_OVERLAP_MS_MAX, DiscoverySecret, dht::DhtBackend};
use crate::{Node, experiment::WALL};
use mainline::Testnet;
use mesh_core::{
    Error, Result,
    identity::{Identity, Trust, network_id},
    transport::NetScope,
};
use std::{
    net::{Ipv4Addr, SocketAddr, SocketAddrV4},
    os::unix::fs::PermissionsExt,
    path::PathBuf,
    time::Duration,
};

/// One caller-owned private directory, removed when the fixture ends.
struct Scratch(PathBuf);
impl Scratch {
    fn new() -> Result<Self> {
        let dir = std::env::temp_dir().join(format!(
            "bee-connectivity-rotation-{}-{:032x}",
            std::process::id(),
            u128::from_be_bytes(mesh_core::random::<16>()?)
        ));
        std::fs::create_dir(&dir)?;
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))?;
        Ok(Self(dir))
    }
    fn record(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
}
impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// One private three-node testnet; its bootstrap entries are literal loopback DHT routers.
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
    DhtBackend::open(Ipv4Addr::LOCALHOST, bootstrap, NetScope::LoopbackLab)
}

/// The library's client request budget is the only wait; the Secret window is logical time.
fn settle() {
    std::thread::sleep(Duration::from_millis(1000));
}

/// The real bound UDP socket of the mesh Node; an announce publishes exactly this tuple.
fn mesh_addr(node: &Node) -> Result<SocketAddrV4> {
    match node.addresses()?.as_slice() {
        [SocketAddr::V4(address)] => Ok(*address),
        _ => Err(Error::Invalid("ROTATION_FIXTURE_NOT_IPV4")),
    }
}
#[test]
fn a_rotated_key_only_survives_its_window_and_a_foreign_key_never_matches() -> Result<()> {
    let scratch = Scratch::new()?;
    let (_testnet, bootstrap) = testnet();

    let identity = Identity::generate()?;
    let network = network_id(&identity.public());
    let mut trust = Trust::new(network);
    trust.add(identity.public(), true, true);
    let mut node = Node::bind(identity, trust, &[SocketAddr::from(([127, 0, 0, 1], 0))])?;
    let mesh = mesh_addr(&node)?;

    let path = scratch.record("discovery");
    let mut secret = DiscoverySecret::create(&path, network)?;
    let old = *secret.current()?.as_bytes();
    assert!(secret.previous(0)?.is_none());

    // One atomic rotation at logical time zero; the old key is reachable only through `previous`.
    secret.rotate(0, DISCOVERY_OVERLAP_MS_MAX)?;
    let current = *secret.current()?.as_bytes();
    assert!(
        current != old,
        "rotation must publish a different current key"
    );
    let previous_key = secret
        .previous(0)?
        .ok_or(Error::Invalid("ROTATION_NO_PREVIOUS"))?;
    let previous = *previous_key.as_bytes();
    assert!(
        previous == old,
        "the in-window previous key must be the rotated-out one"
    );

    // A second, public-style network id: its key is neither of this network's keys, and this
    // record is refused under it.
    let foreign = network_id(&[0x5a; 32]);
    assert!(foreign != network);
    let foreign_secret = DiscoverySecret::create(&scratch.record("foreign"), foreign)?;
    let foreign_key = *foreign_secret.current()?.as_bytes();
    assert!(foreign_key != current && foreign_key != old);
    drop(foreign_secret);

    let announcer = backend(&bootstrap)?;
    let searcher = backend(&bootstrap)?;
    assert_ne!(announcer.local_addr().port(), mesh.port());

    // Each announce carries only a WAN the DHT itself already observed, so a lookup comes first.
    settle();
    announcer.lookup(current)?;
    announcer.announce(current, mesh)?;
    settle();
    announcer.lookup(previous)?;
    announcer.announce(previous, mesh)?;

    settle();
    let seen = searcher.lookup(current)?;
    assert!(seen.contains(&mesh), "current key tuple missing: {seen:?}");
    assert!(
        seen.iter()
            .all(|peer| peer.port() != announcer.local_addr().port())
    );
    settle();
    let seen = searcher.lookup(previous)?;
    assert!(seen.contains(&mesh), "previous key tuple missing: {seen:?}");
    settle();
    let seen = searcher.lookup(foreign_key)?;
    assert!(
        !seen.contains(&mesh),
        "a foreign network key reached this tuple"
    );

    // A key is not an identity: the announced tuple still needs a trusted member.
    let stranger = Identity::generate()?;
    assert!(matches!(
        node.begin_discovered_neighbor(stranger.id(), SocketAddr::V4(mesh), WALL, 0),
        Err(Error::Invalid("NOT_AUTHORIZED"))
    ));
    assert_eq!(node.trust.members.len(), 1, "a lookup creates no member");

    // Old DHT records may outlive the window; only the Secret stops handing the key out.
    assert!(
        secret
            .previous(DISCOVERY_OVERLAP_MS_MAX - 1)?
            .is_some_and(|key| *key.as_bytes() == old)
    );
    assert!(secret.previous(DISCOVERY_OVERLAP_MS_MAX)?.is_none());
    announcer.close()?;
    searcher.close()?;

    // A restart restores the current key and never the rotated-out one.
    drop(secret);
    // No live manager holds the lock, so this tests the network binding, not lock refusal.
    assert!(DiscoverySecret::load(&path, foreign).is_err());
    let restarted = DiscoverySecret::load(&path, network)?;
    assert!(restarted.current()?.as_bytes() == &current);
    assert!(restarted.previous(0)?.is_none());
    assert!(restarted.previous(DISCOVERY_OVERLAP_MS_MAX)?.is_none());
    drop(restarted);
    Ok(())
}
