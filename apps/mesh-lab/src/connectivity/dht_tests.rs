//! Fixture tests for the optional DHT backend: real loopback actors only, no public network.
use super::dht::{DhtBackend, MAX_RESULTS, public_target, verify_announce};
use mainline::Testnet;
use mesh_core::transport::NetScope;
use std::net::{Ipv4Addr, SocketAddrV4};
use std::time::Duration;

/// Fixed mesh port of the fixture; the DHT socket port is always different.
const MESH_PORT: u16 = 45_555;
/// A loopback UDP port nothing listens on, so a backend can start without a real network.
const DEAD_BOOTSTRAP: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 9);

fn backend(bootstrap: &[SocketAddrV4]) -> DhtBackend {
    DhtBackend::open(Ipv4Addr::LOCALHOST, bootstrap, NetScope::LoopbackLab)
        .expect("loopback backend")
}

/// Let mainline's fixed client request budget refill between two queries.
fn settle() {
    std::thread::sleep(Duration::from_millis(1000));
}

#[test]
fn announce_is_key_scoped_and_never_borrows_the_dht_port() {
    let testnet = Testnet::builder(3).build().expect("private testnet");
    let bootstrap = testnet
        .bootstrap
        .iter()
        .map(|address| address.parse::<SocketAddrV4>().expect("literal bootstrap"))
        .collect::<Vec<_>>();
    let announcer = backend(&bootstrap);
    let searcher = backend(&bootstrap);
    let mesh = SocketAddrV4::new(Ipv4Addr::LOCALHOST, MESH_PORT);
    assert_ne!(announcer.local_addr().port(), MESH_PORT);

    let key = [0x11; 20];
    let unrelated = [0x22; 20];

    settle();
    announcer
        .lookup(key)
        .expect("a completed lookup observes this fixture's egress");
    announcer.announce(key, mesh).expect("announce");

    settle();
    let peers = searcher.lookup(key).expect("lookup");
    assert!(
        peers.contains(&mesh),
        "announced endpoint missing: {peers:?}"
    );
    assert!(peers.len() <= MAX_RESULTS);
    assert!(peers.iter().all(|peer| peer.port() != 0));
    assert!(
        peers
            .iter()
            .all(|peer| peer.port() != announcer.local_addr().port())
    );

    settle();
    let peers = searcher.lookup(unrelated).expect("lookup");
    assert!(!peers.contains(&mesh), "announcement leaked across keys");
}

#[test]
fn announce_refuses_a_foreign_wan_a_zero_port_or_the_dht_port() {
    let backend = backend(&[DEAD_BOOTSTRAP]);
    let key = [0x33; 20];

    // A different WAN host than the public address this actor confirmed.
    assert!(
        backend
            .announce(
                key,
                SocketAddrV4::new(Ipv4Addr::new(127, 0, 0, 2), MESH_PORT)
            )
            .is_err()
    );
    // Port 0 and the DHT socket's own port are never a mesh port.
    assert!(
        backend
            .announce(key, SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0))
            .is_err()
    );
    assert!(backend.announce(key, backend.local_addr()).is_err());
    // A public endpoint is not permitted in a loopback fixture.
    assert!(
        backend
            .announce(
                key,
                SocketAddrV4::new(Ipv4Addr::new(203, 0, 113, 7), MESH_PORT)
            )
            .is_err()
    );
}

#[test]
fn an_unknown_wan_is_never_assumed_and_public_scope_stays_closed() {
    let mesh = SocketAddrV4::new(Ipv4Addr::LOCALHOST, MESH_PORT);
    let confirmed = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 6881);

    assert!(
        verify_announce(None, mesh, 6881, NetScope::LoopbackLab).is_err(),
        "an unknown WAN must be refused, not assumed"
    );
    assert!(verify_announce(Some(confirmed), mesh, 6881, NetScope::LoopbackLab).is_ok());
    assert!(matches!(
        verify_announce(
            Some(confirmed),
            SocketAddrV4::new(Ipv4Addr::new(127, 0, 0, 2), MESH_PORT),
            6881,
            NetScope::LoopbackLab,
        ),
        Err(mesh_core::Error::Invalid("DHT_WAN_MISMATCH"))
    ));
    assert!(
        verify_announce(
            Some(confirmed),
            confirmed,
            confirmed.port(),
            NetScope::LoopbackLab
        )
        .is_err(),
        "the DHT socket port never doubles as the mesh port"
    );
    assert!(
        verify_announce(Some(mesh), mesh, 6881, NetScope::ControlledPublic).is_err(),
        "controlled-public scope needs a host permit that does not exist yet"
    );
}

#[test]
fn cancel_and_repeated_close_converge_and_release_the_actor() {
    let backend = backend(&[DEAD_BOOTSTRAP]);
    let key = [0x44; 20];
    let local = backend.local_addr();

    assert!(
        backend.cancel(key).is_ok(),
        "cancelling an idle backend is a no-op"
    );

    backend.close().expect("close");
    backend.close().expect("repeated close converges");
    assert!(
        backend.lookup(key).is_err(),
        "a closed backend must not answer with an empty peer set"
    );
    assert!(backend.cancel(key).is_err());

    // The actor thread and its socket are gone, so the port can be bound again.
    std::net::UdpSocket::bind(local).expect("released DHT socket");
}

#[test]
fn public_target_conservatively_rejects_special_use_ranges() {
    let denied = [
        ("0.0.0.0", "0.255.255.255"),
        ("10.0.0.0", "10.255.255.255"),
        ("100.64.0.0", "100.127.255.255"),
        ("127.0.0.0", "127.255.255.255"),
        ("169.254.0.0", "169.254.255.255"),
        ("172.16.0.0", "172.31.255.255"),
        ("192.0.0.0", "192.0.0.255"),
        ("192.0.2.0", "192.0.2.255"),
        ("192.31.196.0", "192.31.196.255"),
        ("192.52.193.0", "192.52.193.255"),
        ("192.88.99.0", "192.88.99.255"),
        ("192.168.0.0", "192.168.255.255"),
        ("192.175.48.0", "192.175.48.255"),
        ("198.18.0.0", "198.19.255.255"),
        ("198.51.100.0", "198.51.100.255"),
        ("203.0.113.0", "203.0.113.255"),
        ("224.0.0.0", "239.255.255.255"),
        ("240.0.0.0", "255.255.255.255"),
    ];
    for (first, last) in denied {
        for ip in [first, last] {
            let address = SocketAddrV4::new(ip.parse().unwrap(), 65535);
            assert!(!public_target(address), "special-use boundary {ip}");
        }
    }
    // IANA records global exceptions in these blocks; this target policy rejects them anyway.
    for ip in [
        "192.0.0.9",
        "192.0.0.10",
        "192.31.196.1",
        "192.52.193.1",
        "192.175.48.1",
    ] {
        assert!(!public_target(SocketAddrV4::new(ip.parse().unwrap(), 6881)));
    }
    // Adjacent addresses exercise each boundary where the adjacent block is not also excluded.
    for ip in [
        "1.0.0.0",
        "9.255.255.255",
        "11.0.0.0",
        "100.63.255.255",
        "100.128.0.0",
        "126.255.255.255",
        "128.0.0.0",
        "169.253.255.255",
        "169.255.0.0",
        "172.15.255.255",
        "172.32.0.0",
        "191.255.255.255",
        "192.0.1.0",
        "192.0.1.255",
        "192.0.3.0",
        "192.31.195.255",
        "192.31.197.0",
        "192.52.192.255",
        "192.52.194.0",
        "192.88.98.255",
        "192.88.100.0",
        "192.167.255.255",
        "192.169.0.0",
        "192.175.47.255",
        "192.175.49.0",
        "198.17.255.255",
        "198.20.0.0",
        "198.51.99.255",
        "198.51.101.0",
        "203.0.112.255",
        "203.0.114.0",
        "223.255.255.255",
        "1.1.1.1",
        "8.8.8.8",
    ] {
        assert!(
            public_target(SocketAddrV4::new(ip.parse().unwrap(), 65535)),
            "ordinary boundary {ip}"
        );
    }
    assert!(!public_target(SocketAddrV4::new(
        Ipv4Addr::new(8, 8, 8, 8),
        0
    )));
    assert!(public_target(SocketAddrV4::new(
        Ipv4Addr::new(8, 8, 8, 8),
        1
    )));
}

#[test]
fn public_target_classification_does_not_open_public_backend() {
    let public = SocketAddrV4::new(Ipv4Addr::new(8, 8, 8, 8), 6881);
    assert!(public_target(public));
    assert!(matches!(
        DhtBackend::open(Ipv4Addr::LOCALHOST, &[public], NetScope::ControlledPublic),
        Err(mesh_core::Error::Invalid("PUBLIC_TEST_GATE_CLOSED"))
    ));
}
