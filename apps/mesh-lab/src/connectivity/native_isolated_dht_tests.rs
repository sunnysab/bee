//! Isolated DHT fixture (Gate B): a Native node performs a real lookup through its own
//! permission-checked datagram socket against fixture DHT nodes, and never reaches an address that
//! is outside the declared isolated target set.
//!
//! This case proves lookup only. Announcement requires a real Port Mapping observation
//! (`discovery::announce_candidate` takes a non-empty `answer`), so publishing is verified in the
//! mapping chain case, not here.
#![cfg(all(
    target_os = "linux",
    feature = "isolated-kernel-fixture",
    feature = "connectivity-dht"
))]

use super::{Scratch, protected_key};
use crate::{
    Node,
    connectivity::dht::DhtBackend,
    permit::{HostPermit, fixture_build_authority},
};
use mainline::Dht;
use mesh_core::{
    Error, Result,
    identity::{Identity, network_id},
    management::{Action, AddMember, Claims, DhtMode, Op, PERMANENT, SetConnectivityPolicy},
    membership::{Ticket, TicketClaims},
    native::{
        Endpoint, Group, Host, HostBinding, Interface, Limits, Listener, Protocol, Source, Spec,
    },
};
use std::{
    net::{Ipv4Addr, SocketAddr, SocketAddrV4, UdpSocket},
    thread,
    time::{Duration, Instant},
};

/// The node's Mesh socket; it is also the only address this node may announce later.
const MESH: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::new(11, 0, 0, 1), 47817);
/// Declared DHT source of this node.
const SOURCE: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::new(11, 0, 0, 1), 6883);
/// Authorized bootstrap/iteration targets.
const AUTHORIZED: [SocketAddrV4; 2] = [
    SocketAddrV4::new(Ipv4Addr::new(11, 0, 0, 2), 6881),
    SocketAddrV4::new(Ipv4Addr::new(11, 0, 0, 3), 6882),
];
/// Address class the isolated topology permits, but this permit does not declare as a target.
const OBSERVED: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::new(11, 0, 0, 3), 6883);

fn anchor(name: &str) -> Result<u64> {
    std::env::var(name)
        .ok()
        .and_then(|value| value.parse().ok())
        .ok_or(Error::Invalid("NATIVE_DHT_FIXTURE_ANCHOR"))
}

fn permit(ids: &[Identity; 3]) -> Result<HostPermit> {
    let build = fixture_build_authority()?;
    let network = network_id(&ids[0].public());
    let host = |host, key: &[u8; 32]| HostBinding {
        host,
        public_key: *key,
        group: Group::Local,
    };
    let endpoint = |host, address: SocketAddrV4| Endpoint {
        host,
        protocol: Protocol::Udp,
        address: address.into(),
    };
    let spec = Spec {
        network_id: network,
        local_node_id: ids[0].id(),
        pins: build.pins.clone(),
        created_at: build.created_at,
        expires_at: build.expires_at,
        hosts: vec![
            host(Host::Local, &ids[0].public()),
            host(Host::Work, &ids[1].public()),
            host(Host::Archlinux30, &ids[2].public()),
        ],
        interfaces: vec![Interface {
            name: "lo".into(),
            index: 1,
            addresses: vec![
                "11.0.0.1".parse().unwrap(),
                "11.0.0.2".parse().unwrap(),
                "11.0.0.3".parse().unwrap(),
            ],
        }],
        allowed_endpoints: vec![
            endpoint(Host::Work, AUTHORIZED[0]),
            endpoint(Host::Archlinux30, AUTHORIZED[1]),
            endpoint(Host::Local, SOURCE),
            endpoint(Host::Work, MESH),
        ],
        listeners: vec![Listener {
            protocol: Protocol::Udp,
            address: SOURCE.into(),
            sources: vec![Source {
                network: "11.0.0.1".parse().unwrap(),
                prefix: 32,
            }],
        }],
        limits: Limits {
            max_connections: 8,
            max_bytes_per_second: 1_048_576,
            control_objects_per_second: 32,
        },
        cleanup_id: build.cleanup_id,
        public_dht: false,
        discovery_peers: false,
        gateway_mapping: None,
    };
    HostPermit::isolated_fixture(
        spec.clone(),
        &spec,
        anchor("BEE_NATIVE_HOST_USERNS")?,
        anchor("BEE_NATIVE_HOST_NETNS")?,
    )
}

/// One responder that answers `get_peers` with two closer nodes: one authorized, one not.
///
/// The refused address is legal for the isolated topology but absent from this permit's declared
/// targets, so the only thing that can stop the datagram is the per-target check.
fn closer_responder(socket: UdpSocket, stop: &std::sync::atomic::AtomicBool) -> Result<()> {
    let mut buffer = [0u8; 2048];
    loop {
        if stop.load(std::sync::atomic::Ordering::Relaxed) {
            return Ok(());
        }
        let (length, peer) = match socket.recv_from(&mut buffer) {
            Ok(value) => value,
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(5));
                continue;
            }
            Err(_) => return Err(Error::Invalid("NATIVE_DHT_FIXTURE_RESPONDER")),
        };
        let request = &buffer[..length];
        let Some(tid) = transaction(request) else {
            continue;
        };
        let mut nodes = Vec::new();
        for address in [AUTHORIZED[0], OBSERVED] {
            nodes.extend_from_slice(&[0x5a; 20]);
            nodes.extend_from_slice(&address.ip().octets());
            nodes.extend_from_slice(&address.port().to_be_bytes());
        }
        let mut response = Vec::new();
        response.extend_from_slice(b"d1:rd2:id20:");
        response.extend_from_slice(&[0x5a; 20]);
        response.extend_from_slice(format!("5:nodes{}:", nodes.len()).as_bytes());
        response.extend_from_slice(&nodes);
        response.extend_from_slice(b"e1:t");
        response.extend_from_slice(format!("{}:", tid.len()).as_bytes());
        response.extend_from_slice(&tid);
        response.extend_from_slice(b"1:y1:re");
        socket
            .send_to(&response, peer)
            .map_err(|_| Error::Invalid("NATIVE_DHT_FIXTURE_RESPONDER"))?;
    }
}

/// Read the transaction id from a bencoded KRPC request without decoding the whole message.
fn transaction(request: &[u8]) -> Option<Vec<u8>> {
    let start = request.windows(3).position(|w| w == b"1:t")? + 3;
    let mut index = start;
    while request.get(index).is_some_and(u8::is_ascii_digit) {
        index += 1;
    }
    let length = std::str::from_utf8(&request[start..index])
        .ok()?
        .parse::<usize>()
        .ok()?;
    let valid = request.get(index) == Some(&b':') && (1..=64).contains(&length);
    valid
        .then(|| {
            request
                .get(index + 1..index + 1 + length)
                .map(<[u8]>::to_vec)
        })
        .flatten()
}

fn actor(address: SocketAddrV4, bootstrap: &[SocketAddrV4], server: bool) -> Result<Dht> {
    let mut builder = Dht::builder();
    if server {
        builder.server_mode();
    } else {
        builder.client_only();
    }
    builder
        .bind_address(*address.ip())
        .port(address.port())
        .bootstrap(bootstrap);
    builder
        .build()
        .map_err(|_| Error::Invalid("NATIVE_DHT_FIXTURE_ACTOR"))
}

#[test]
#[ignore = "requires fixed build authorization, an isolated namespace and installed egress rules"]
fn owned_native_isolated_dht_lookup() -> Result<()> {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    let started = Instant::now();
    let deadline = started + Duration::from_secs(20);
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let scratch = Scratch::new()?;
    let ids = [
        Identity::generate()?,
        Identity::generate()?,
        Identity::generate()?,
    ];
    let network = network_id(&ids[0].public());
    let permit = permit(&ids)?;
    let local = ids[0].id();
    let subject = ids[0].public();
    let [identity, _second, _third] = ids;
    let authority = Identity::generate()?;
    let wall = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|_| Error::Invalid("NATIVE_DHT_FIXTURE_CLOCK"))?
        .as_secs();
    let ticket = Ticket::sign(
        TicketClaims {
            network,
            subject,
            revision: 1,
            not_before: wall - 1,
            expires: wall + 60,
            relay: true,
            data: true,
            revoked: false,
        },
        &authority,
    )?;
    let stop = Arc::new(AtomicBool::new(false));

    // The authorized target holds a real record; the other answers with closer nodes.
    let server = actor(AUTHORIZED[0], &[], true)?;
    let responder_socket = UdpSocket::bind(SocketAddr::V4(AUTHORIZED[1]))?;
    responder_socket.set_nonblocking(true)?;
    let observer = UdpSocket::bind(SocketAddr::V4(OBSERVED))?;
    observer.set_nonblocking(true)?;
    let responder = {
        let stop = Arc::clone(&stop);
        thread::spawn(move || closer_responder(responder_socket, &stop))
    };
    let key = protected_key(&scratch, network)?;
    let announced = SocketAddrV4::new(Ipv4Addr::new(11, 0, 0, 2), 47819);
    let publisher = DhtBackend::open(
        *AUTHORIZED[0].ip(),
        &[AUTHORIZED[0]],
        mesh_core::transport::NetScope::IsolatedLab,
    )?;
    publisher.lookup(key)?;
    publisher.announce(key, announced)?;
    thread::sleep(Duration::from_millis(500));

    let root = crate::identity::create(&scratch.0.join("governance-key"))?;
    let mut node = Node::bind_native_member(
        identity,
        crate::enrollment::Config {
            ticket,
            authorities: vec![authority.public()],
            sequence_file: scratch.0.join("sequence"),
        },
        &[SocketAddr::V4(MESH)],
        crate::Limits {
            memory_bytes: crate::Limits::default().memory_bytes + crate::management::MEMORY_BOUND,
            ..Default::default()
        },
        permit.clone(),
        wall,
        0,
    )?;
    let actions = [
        Action::AddMember(AddMember {
            node: local,
            expires: wall + 60,
            relay: true,
            data: true,
        }),
        Action::SetConnectivityPolicy(SetConnectivityPolicy {
            node: local,
            mapping_allow: false,
            dht_allow: DhtMode::Lookup,
        }),
    ];
    let ops = actions
        .into_iter()
        .enumerate()
        .map(|(index, action)| {
            Op::signed(
                &root,
                Claims {
                    network,
                    epoch: 1,
                    author_seq: index as u64 + 1,
                    issued: wall,
                    expires: PERMANENT,
                    capability_proof: [0; 32],
                    parents: vec![],
                },
                action,
            )
        })
        .collect::<Result<Vec<_>>>()?;
    let scenario = (|| -> Result<()> {
        node.enable_management(
            crate::management::Config {
                state_file: scratch.0.join("management"),
                governance_public: root.public(),
                epoch: 1,
                realm: [1; 16],
                initialize: true,
            },
            Some(root),
            wall,
            0,
        )?;
        for op in ops {
            node.submit_config(op, wall, 0)?;
            node.poll(wall, started.elapsed().as_millis() as u64)?;
        }
        let secret = scratch.0.join("discovery-secret");
        node.enable_discovery(
            crate::connectivity::discovery::Config {
                secret,
                seeds: vec![],
                bootstrap: AUTHORIZED.to_vec(),
                bootstrap_names: vec![],
                announce: false,
                allow_unverified_announce: false,
            },
            runtime.handle(),
        )?;
        let mut found = false;
        while Instant::now() < deadline {
            node.poll(wall, started.elapsed().as_millis() as u64)?;
            if let Some((_, snapshot)) = node
                .discovery
                .as_ref()
                .and_then(|worker| worker.test_snapshot())
                && snapshot.error.is_none()
                && snapshot.hints.contains(&announced)
            {
                found = true;
                break;
            }
            thread::sleep(Duration::from_millis(5));
        }
        if !found {
            return Err(Error::Invalid("NATIVE_DHT_FIXTURE_NO_RECORD"));
        }
        // The refused closer node is legal for the topology but not declared by this permit.
        let mut buffer = [0u8; 512];
        if observer.recv_from(&mut buffer).is_ok() {
            return Err(Error::Invalid("NATIVE_DHT_FIXTURE_UNDECLARED_TARGET"));
        }
        if permit.core().check_dht_endpoint(OBSERVED).is_ok() {
            return Err(Error::Invalid("NATIVE_DHT_FIXTURE_PROBE"));
        }
        println!(
            "native_isolated_dht record=true iterated=true undeclared_silent=true source={SOURCE} \
             bootstrap={AUTHORIZED:?}"
        );
        Ok(())
    })();
    drop(node);
    stop.store(true, Ordering::Relaxed);
    let _ = responder.join();
    drop(server);
    scenario
}
