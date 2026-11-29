//! Real Native Peer discovery, run only in the parent's owned isolated namespace.
use super::{Scratch, protected_key, protected_seeds};
use crate::{
    Node,
    connectivity::DiscoverySeeds,
    permit::{HostPermit, fixture_build_authority},
};
use mainline::{Dht, Id};
use mesh_core::{
    EpochId, Error, NetworkId, NodeId, PathId, Result,
    control::{ControlSender, HEADER, Payload, UDP_MAX},
    identity::{Identity, Trust, network_id},
    management::{
        Action, AddMember, ClaimKind, Claims, DhtMode, Effect, Op, PERMANENT, PoolKind, PutAclRule,
        ReserveAddress, SetConnectivityPolicy, SetIpPool, node_resource,
    },
    membership::{Ticket, TicketClaims},
    native::{
        Endpoint, Group, Host, HostBinding, Interface, Limits, Listener, Protocol, Source, Spec,
    },
};
use serde_json::json;
use std::{
    collections::{BTreeMap, VecDeque},
    net::{IpAddr, SocketAddr, SocketAddrV4, UdpSocket},
    time::{Duration, Instant},
};

const WALL: u64 = crate::experiment::WALL;

/// Fixed `SessionReady` field offsets in one signed MCTL frame: the 25-byte header, 122 bytes of
/// unsigned body ahead of the payload, then id 16 + epoch 16 + hash 32.
const DATA_VERSION: usize = HEADER + 122 + 64;
const CONTROL_VERSION: usize = DATA_VERSION + 1;

fn anchor(name: &str) -> Result<u64> {
    let value = std::env::var(name)
        .map_err(|_| Error::Invalid("NATIVE_TEST_ANCHOR"))?
        .parse::<u64>()
        .map_err(|_| Error::Invalid("NATIVE_TEST_ANCHOR"))?;
    if value == 0 {
        return Err(Error::Invalid("NATIVE_TEST_ANCHOR"));
    }
    Ok(value)
}

fn permits(ids: &[Identity; 3]) -> Result<[HostPermit; 2]> {
    let build = fixture_build_authority()?;
    if !build.public_dht || !build.discovery_peers {
        return Err(Error::Invalid("NATIVE_TEST_PEER_ROLE"));
    }
    // SAFETY: the static interface name is NUL terminated.
    let index = unsafe { libc::if_nametoindex(c"lo".as_ptr()) };
    if index == 0 {
        return Err(Error::Invalid("NATIVE_TEST_LOOPBACK"));
    }
    let hosts: Vec<_> = ids
        .iter()
        .zip([
            Host::new("local").unwrap(),
            Host::new("work").unwrap(),
            Host::new("archlinux30").unwrap(),
        ])
        .map(|(id, host)| HostBinding {
            host,
            public_key: id.public(),
            group: Group::new("local").unwrap(),
        })
        .collect();
    let sources: Vec<_> = ["11.0.0.1", "11.0.0.2", "11.0.0.3"]
        .into_iter()
        .map(|ip| Source {
            network: ip.parse().unwrap(),
            prefix: 32,
        })
        .collect();
    let user = anchor("BEE_NATIVE_HOST_USERNS")?;
    let net = anchor("BEE_NATIVE_HOST_NETNS")?;
    let make = |which: usize| -> Result<HostPermit> {
        let ip: IpAddr = (if which == 0 { "11.0.0.1" } else { "11.0.0.2" })
            .parse()
            .unwrap();
        let addresses: Vec<SocketAddr> = if which == 0 {
            vec![
                "11.0.0.1:47817".parse().unwrap(),
                "11.0.0.1:47821".parse().unwrap(),
            ]
        } else {
            vec!["11.0.0.2:47819".parse().unwrap()]
        };
        let host = if which == 0 {
            Host::new("local").unwrap()
        } else {
            Host::new("work").unwrap()
        };
        let spec = Spec {
            network_id: network_id(&ids[0].public()),
            local_node_id: ids[which].id(),
            pins: build.pins.clone(),
            created_at: build.created_at,
            expires_at: build.expires_at,
            hosts: hosts.clone(),
            interfaces: vec![Interface {
                name: "lo".into(),
                index,
                addresses: vec![ip],
            }],
            allowed_endpoints: addresses
                .iter()
                .map(|address| Endpoint {
                    host: host.clone(),
                    protocol: Protocol::Udp,
                    address: *address,
                })
                .collect(),
            listeners: addresses
                .iter()
                .map(|address| Listener {
                    protocol: Protocol::Udp,
                    address: *address,
                    sources: sources.clone(),
                })
                .collect(),
            limits: Limits {
                max_connections: 8,
                max_bytes_per_second: 1_048_576,
                control_objects_per_second: 32,
            },
            cleanup_id: build.cleanup_id,
            public_dht: which == 0,
            discovery_peers: true,
            gateway_mapping: None,
        };
        HostPermit::isolated_fixture(spec.clone(), &spec, user, net)
    };
    Ok([make(0)?, make(1)?])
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
        .map_err(|_| Error::Invalid("NATIVE_TEST_DHT_ACTOR"))
}

fn tick(nodes: &mut [Node], started: Instant) -> Result<(u64, u64)> {
    let now = started.elapsed().as_millis() as u64;
    let wall = WALL + now / 1000;
    for node in nodes {
        node.poll(wall, now)?;
    }
    Ok((wall, now))
}

#[test]
#[ignore = "requires fixed build authorization and a parent-owned isolated namespace"]
fn owned_native_peers_discover_authenticate_and_exchange_data() -> Result<()> {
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
    let [permit_a, permit_b] = permits(&ids)?;
    let [a, b, _reserved] = ids;
    let (a_id, b_id) = (a.id(), b.id());
    let authority = Identity::generate()?;
    let ticket = |subject| {
        Ticket::sign(
            TicketClaims {
                network,
                subject,
                revision: 1,
                not_before: WALL,
                expires: WALL + 3600,
                relay: true,
                data: true,
                revoked: false,
            },
            &authority,
        )
    };
    let (ticket_a, ticket_b) = (ticket(a.public())?, ticket(b.public())?);
    let root_path = scratch.0.join("governance-key");
    let root_a = crate::identity::create(&root_path)?;
    let root_b = crate::identity::load(&root_path)?;
    let root_public = root_a.public();
    assert_eq!(root_public, root_b.public());
    let limits = crate::Limits {
        memory_bytes: crate::Limits::default().memory_bytes + crate::management::MEMORY_BOUND,
        ..Default::default()
    };
    let started = Instant::now();
    let bind = |identity, ticket, address, permit, sequence| {
        Node::bind_native_member(
            identity,
            crate::enrollment::Config {
                ticket,
                authorities: vec![authority.public()],
                sequence_file: scratch.0.join(sequence),
                legacy_mode: None,
            },
            &[address],
            limits.clone(),
            permit,
            WALL,
            0,
        )
    };
    let mut nodes = vec![
        bind(
            a,
            ticket_a.clone(),
            "11.0.0.1:47817".parse().unwrap(),
            permit_a,
            "a-sequence",
        )?,
        bind(
            b,
            ticket_b.clone(),
            "11.0.0.2:47819".parse().unwrap(),
            permit_b,
            "b-sequence",
        )?,
    ];
    nodes[1].admit_member_ticket(ticket_a, WALL, 0)?;
    let actions = vec![
        Action::AddMember(AddMember {
            node: a_id,
            expires: PERMANENT,
            relay: true,
            data: true,
        }),
        Action::AddMember(AddMember {
            node: b_id,
            expires: PERMANENT,
            relay: true,
            data: true,
        }),
        Action::SetConnectivityPolicy(SetConnectivityPolicy {
            node: a_id,
            mapping_allow: false,
            dht_allow: DhtMode::Lookup,
        }),
        Action::SetConnectivityPolicy(SetConnectivityPolicy {
            node: b_id,
            mapping_allow: false,
            dht_allow: DhtMode::Lookup,
        }),
        Action::PutAclRule(PutAclRule {
            rule: [21; 16],
            subject: a_id,
            resource: node_resource(&b_id),
            effect: Effect::Allow,
            valid_until: PERMANENT,
        }),
        Action::PutAclRule(PutAclRule {
            rule: [22; 16],
            subject: b_id,
            resource: node_resource(&a_id),
            effect: Effect::Allow,
            valid_until: PERMANENT,
        }),
        Action::SetIpPool(SetIpPool {
            pool: [41; 16],
            realm: [1; 16],
            address: "10.0.0.0".parse().unwrap(),
            prefix_len: 24,
            kind: PoolKind::Member,
            lease_secs: 3600,
        }),
        Action::ReserveAddress(ReserveAddress {
            claim: [1; 32],
            realm: [1; 16],
            pool: [41; 16],
            node: a_id,
            address: "10.0.0.1".parse().unwrap(),
            kind: ClaimKind::Static,
            generation: 1,
            valid_until: PERMANENT,
        }),
        Action::ReserveAddress(ReserveAddress {
            claim: [2; 32],
            realm: [1; 16],
            pool: [41; 16],
            node: b_id,
            address: "10.0.0.2".parse().unwrap(),
            kind: ClaimKind::Static,
            generation: 1,
            valid_until: PERMANENT,
        }),
    ];
    let operations: Vec<_> = actions
        .into_iter()
        .enumerate()
        .map(|(i, action)| {
            Op::signed(
                &root_a,
                Claims {
                    network,
                    epoch: 1,
                    author_seq: i as u64 + 1,
                    issued: WALL,
                    expires: PERMANENT,
                    capability_proof: [0; 32],
                    parents: vec![],
                },
                action,
            )
        })
        .collect::<Result<_>>()?;
    for (i, signer) in [root_a, root_b].into_iter().enumerate() {
        nodes[i].enable_management(
            crate::management::Config {
                state_file: scratch.0.join(format!("management-{i}")),
                governance_public: root_public,
                epoch: 1,
                realm: [1; 16],
                initialize: true,
            },
            Some(signer),
            WALL,
            0,
        )?;
    }
    let deadline = Instant::now() + Duration::from_secs(25);
    for (index, op) in operations.iter().enumerate() {
        for node in &mut nodes {
            node.submit_config(op.clone(), WALL, 0)?;
        }
        loop {
            // Commit dependencies at one setup clock before advancing either replica's time.
            for node in &mut nodes {
                node.poll(WALL, 0)?;
            }
            if nodes.iter().all(|node| {
                node.management_ready()
                    && node
                        .management_state()
                        .is_some_and(|state| state.head().0 == index as u64 + 1)
            }) {
                break;
            }
            assert!(Instant::now() < deadline, "management commit deadline");
            std::thread::sleep(Duration::from_millis(2));
        }
    }
    loop {
        tick(&mut nodes, started)?;
        if nodes.iter().all(|node| {
            node.management_view
                .as_ref()
                .is_some_and(|view| view.addresses.active().len() == 2)
        }) {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "management address publication deadline"
        );
        std::thread::sleep(Duration::from_millis(2));
    }
    assert_eq!(
        nodes[0].management_state().unwrap().head(),
        nodes[1].management_state().unwrap().head()
    );
    assert_eq!(
        nodes[0].management_state().unwrap().digest()?,
        nodes[1].management_state().unwrap().digest()?
    );
    println!("management ready=true committed={}", operations.len());
    let key = protected_key(&scratch, network)?;
    let seed_file = protected_seeds::seed_file(&scratch, &nodes[0], &[ticket_b])?;
    let router: SocketAddrV4 = "11.0.0.3:6883".parse().unwrap();
    let server = actor(router, &[], true)?;
    let announcer = actor("11.0.0.2:47900".parse().unwrap(), &[router], false)?;
    #[allow(deprecated)]
    {
        assert!(announcer.bootstrapped());
    }
    announcer
        .try_announce_peer(Id::from(key), Some(47819))
        .map_err(|_| Error::Invalid("NATIVE_TEST_ANNOUNCE"))?;
    let mesh_b: SocketAddrV4 = "11.0.0.2:47819".parse().unwrap();
    let loaded = DiscoverySeeds::load(&seed_file, network, a_id)?;
    let (wall, now) = tick(&mut nodes, started)?;
    nodes[0].enable_discovery_with_seeds(
        loaded,
        protected_seeds::config(&scratch, vec![router]),
        runtime.handle(),
        wall,
        now,
    )?;
    let deadline = Instant::now() + Duration::from_secs(25);
    let mut batch = None;
    loop {
        tick(&mut nodes, started)?;
        if batch.is_none()
            && let Some((generation, snapshot)) = nodes[0]
                .discovery
                .as_ref()
                .and_then(|worker| worker.test_snapshot())
        {
            assert_eq!(generation, 1);
            assert_eq!((snapshot.generation, snapshot.sequence), (generation, 1));
            assert_eq!(snapshot.error, None);
            assert_eq!(snapshot.announce_error, None);
            assert!(snapshot.hints.contains(&mesh_b));
            batch = Some(snapshot);
        }
        if batch.is_some()
            && nodes[0].neighbor_epoch(b_id).is_some()
            && nodes[0].neighbor_epoch(b_id) == nodes[1].neighbor_epoch(a_id)
        {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "worker or neighbor readiness deadline"
        );
        std::thread::sleep(Duration::from_millis(2));
    }
    assert!(nodes[0].neighbors[&b_id].configured.is_empty());
    assert!(nodes[1].neighbors[&a_id].configured.is_empty());
    println!("worker batches=1 peer_hint=true neighbor_ready=true");
    let (_, now) = tick(&mut nodes, started)?;
    crate::experiment::session(&mut nodes, 0, 1, now)?;
    let route = crate::experiment::path(&mut nodes, &[0, 1], now)?;
    let epoch = nodes[0].session_epoch(b_id);
    let packet = crate::experiment::ipv4(b"native discovered peer data");
    let first = nodes[0].send_packet(route, &packet, 8, None, now)?;
    assert_eq!(first.len(), 1);
    crate::experiment::pump(&mut nodes, now)?;
    assert!(nodes[1].receive_ip().is_some_and(|r| r.packet == packet));
    assert!(matches!(
        nodes[0].begin_discovered_neighbor(b_id, SocketAddr::V4(mesh_b), WALL + now / 1000, now),
        Err(Error::Invalid("DISCOVERED_NEIGHBOR_ALREADY_ACTIVE"))
    ));
    assert_eq!(nodes[0].session_epoch(b_id), epoch);
    let second = nodes[0].send_packet(route, &packet, 8, None, now)?;
    assert_eq!(second.len(), 1);
    assert_eq!(
        mesh_wire::DataHeader::decode(&second[0])?.counter,
        mesh_wire::DataHeader::decode(&first[0])?.counter + 1
    );
    crate::experiment::pump(&mut nodes, now)?;
    assert!(nodes[1].receive_ip().is_some_and(|r| r.packet == packet));
    println!("data=true repeated_hint_preserved=true");
    let cleanup = nodes[0].stop_discovery();
    runtime.block_on(cleanup.wait())?;
    let deadline = Instant::now() + Duration::from_secs(5);
    while nodes[0].discovery_cleanup.is_some() {
        tick(&mut nodes, started)?;
        assert!(Instant::now() < deadline, "worker cleanup deadline");
        std::thread::sleep(Duration::from_millis(2));
    }
    assert!(cleanup.is_finished());
    let _rebound = UdpSocket::bind("11.0.0.1:47821")?;
    assert_eq!(
        nodes[0].addresses()?,
        vec!["11.0.0.1:47817".parse::<SocketAddr>().unwrap()]
    );
    println!("worker joined=true source_rebound=true mesh_held=true");
    drop(nodes);
    for actor in [&announcer, &server] {
        actor
            .shutdown_timeout(Duration::from_secs(2))
            .map_err(|_| Error::Invalid("NATIVE_TEST_SHUTDOWN"))?;
    }
    drop(runtime);
    Ok(())
}

/// One genuinely signed frame whose byte at `offset` is two, re-signed by the same identity.
fn resign(identity: &Identity, mut frame: Vec<u8>, offset: usize) -> Result<Vec<u8>> {
    frame[offset] = 2;
    let input = mesh_wire::envelope::SignedFrame::decode(&frame, UDP_MAX)?.signature_input();
    let signature = identity.sign(&input);
    let end = frame.len() - 64;
    frame[end..].copy_from_slice(&signature);
    Ok(frame)
}

/// Three separately encoded legal `SessionReady` frames from one real sender. Each `encode` call
/// reserves its own message id, so the three wire ids differ without any manual nonce or a second
/// sender. The ordinary codec check and the Native case build their frames through this path.
fn session_ready_frames(
    sender: &mut ControlSender,
    identity: &Identity,
    network: [u8; 32],
    recipient: [u8; 32],
    message: ([u8; 16], [u8; 16], [u8; 32]),
    now: u64,
) -> Result<[Vec<u8>; 3]> {
    let (id, epoch, hash) = message;
    let payload = Payload::SessionReady {
        id,
        epoch,
        hash,
        data_version: 1,
        control_version: 1,
        fragmentation: false,
    };
    let mut frames = [Vec::new(), Vec::new(), Vec::new()];
    for frame in &mut frames {
        *frame = sender.encode(identity, network, recipient, &payload, now)?;
    }
    Ok(frames)
}

/// `resign` on one frame keeps its own message id, header, network and recipient, and the new
/// trailing signature verifies for this identity: only the one version byte moves.
fn resign_and_check(
    identity: &Identity,
    network: [u8; 32],
    recipient: [u8; 32],
    base: &[u8],
    offset: usize,
) -> Result<Vec<u8>> {
    let frame = resign(identity, base.to_vec(), offset)?;
    assert_eq!(&frame[..9], &base[..9], "header preserved");
    assert_eq!(&frame[9..25], &base[9..25], "message id preserved");
    assert_eq!(&frame[25..57], &base[25..57], "network preserved");
    assert_eq!(
        &frame[HEADER + 64..HEADER + 96],
        &base[HEADER + 64..HEADER + 96],
        "recipient preserved"
    );
    assert_eq!(frame[offset], 2, "exactly one version byte changes");
    let signed = mesh_wire::envelope::SignedFrame::decode(&frame, UDP_MAX)?;
    let mut trust = Trust::new(network);
    trust.add(identity.public(), true, true);
    assert_eq!(
        trust.verify(
            *signed.origin_public,
            &signed.signature_input(),
            signed.signature
        )?,
        identity.id()
    );
    assert_eq!(signed.recipient, &recipient, "target preserved");
    Ok(frame)
}

/// The structural facts a genuine `SessionReady` frame carries before either version byte means
/// anything: exact CONTROL type, both declared lengths and the three fixed payload fields.
fn assert_session_ready_frame(frame: &[u8], id: [u8; 16], epoch: [u8; 16], hash: [u8; 32]) {
    assert_eq!(&frame[..4], &b"MCTL"[..]);
    assert_eq!(frame[5], 2, "session ready message type");
    let body = usize::from(u16::from_be_bytes([frame[7], frame[8]]));
    assert_eq!(frame.len(), HEADER + body, "declared body length");
    let payload = usize::from(u16::from_be_bytes([
        frame[HEADER + 120],
        frame[HEADER + 121],
    ]));
    assert_eq!(
        frame.len(),
        HEADER + 186 + payload,
        "declared payload length"
    );
    let start = HEADER + 122;
    assert_eq!(&frame[start..start + 16], &id[..]);
    assert_eq!(&frame[start + 16..start + 32], &epoch[..]);
    assert_eq!(&frame[start + 32..start + 64], &hash[..]);
    assert_eq!(
        (frame[DATA_VERSION], frame[CONTROL_VERSION]),
        (1, 1),
        "a genuine frame declares both versions one"
    );
}

/// The narrowest fixture role that may bind the isolated `11.0.0.x` interfaces at all: the
/// dynamic-peer role alone, with no public DHT, no gateway mapping and no isolated DHT targets.
fn peer_permits(ids: &[Identity; 3]) -> Result<[HostPermit; 2]> {
    let build = fixture_build_authority()?;
    if build.public_dht
        || !build.discovery_peers
        || build.gateway_mapping.is_some()
        || !build.isolated_dht.is_empty()
    {
        return Err(Error::Invalid("NATIVE_TEST_PEER_ROLE"));
    }
    // SAFETY: the static interface name is NUL terminated.
    let index = unsafe { libc::if_nametoindex(c"lo".as_ptr()) };
    if index == 0 {
        return Err(Error::Invalid("NATIVE_TEST_LOOPBACK"));
    }
    let hosts: Vec<_> = ids
        .iter()
        .zip([
            Host::new("local").unwrap(),
            Host::new("work").unwrap(),
            Host::new("archlinux30").unwrap(),
        ])
        .map(|(id, host)| HostBinding {
            host,
            public_key: id.public(),
            group: Group::new("local").unwrap(),
        })
        .collect();
    let user = anchor("BEE_NATIVE_HOST_USERNS")?;
    let net = anchor("BEE_NATIVE_HOST_NETNS")?;
    let make = |which: usize| -> Result<HostPermit> {
        let (local, peer, local_port, peer_port, peer_host) = if which == 0 {
            (
                "11.0.0.1",
                "11.0.0.2",
                47817,
                47819,
                Host::new("work").unwrap(),
            )
        } else {
            (
                "11.0.0.2",
                "11.0.0.1",
                47819,
                47817,
                Host::new("local").unwrap(),
            )
        };
        let spec = Spec {
            network_id: network_id(&ids[0].public()),
            local_node_id: ids[which].id(),
            pins: build.pins.clone(),
            created_at: build.created_at,
            expires_at: build.expires_at,
            hosts: hosts.clone(),
            interfaces: vec![Interface {
                name: "lo".into(),
                index,
                addresses: vec![local.parse().unwrap()],
            }],
            allowed_endpoints: vec![Endpoint {
                host: peer_host,
                protocol: Protocol::Udp,
                address: format!("{peer}:{peer_port}").parse().unwrap(),
            }],
            listeners: vec![Listener {
                protocol: Protocol::Udp,
                address: format!("{local}:{local_port}").parse().unwrap(),
                sources: vec![Source {
                    network: peer.parse().unwrap(),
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
            discovery_peers: true,
            gateway_mapping: None,
        };
        HostPermit::isolated_fixture(spec.clone(), &spec, user, net)
    };
    Ok([make(0)?, make(1)?])
}

/// One signed Ticket for one peer of the fixture network; both peers share this authority and
/// window, so a difference between them can only come from their own subject key.
fn peer_ticket(network: NetworkId, subject: [u8; 32], authority: &Identity) -> Result<Ticket> {
    Ticket::sign(
        TicketClaims {
            network,
            subject,
            revision: 1,
            not_before: WALL,
            expires: WALL + 3600,
            relay: true,
            data: true,
            revoked: false,
        },
        authority,
    )
}

/// The fixed member memory bound both permitted peers bind with.
fn member_limits() -> crate::Limits {
    crate::Limits {
        memory_bytes: crate::Limits::default().memory_bytes + crate::management::MEMORY_BOUND,
        ..Default::default()
    }
}

/// The real Native member constructor of the fixture: one declared tuple, the fixed logical start
/// and the shared memory bound.
fn bind_peer(
    scratch: &Scratch,
    authority: &Identity,
    sequence: &str,
    identity: Identity,
    ticket: Ticket,
    address: SocketAddr,
    permit: HostPermit,
) -> Result<Node> {
    Node::bind_native_member(
        identity,
        crate::enrollment::Config {
            ticket,
            authorities: vec![authority.public()],
            sequence_file: scratch.0.join(sequence),
            legacy_mode: None,
        },
        &[address],
        member_limits(),
        permit,
        WALL,
        0,
    )
}

/// The smallest committed state that makes real DATA pass both directions: both members, one
/// member pool, both static addresses and the two ACL rules. No connectivity policy is committed,
/// because neither permitted-peer case starts the DHT or a mapping role.
fn data_operations(root: &Identity, network: NetworkId, a: NodeId, b: NodeId) -> Result<Vec<Op>> {
    let actions = vec![
        Action::AddMember(AddMember {
            node: a,
            expires: WALL + 3600,
            relay: true,
            data: true,
        }),
        Action::AddMember(AddMember {
            node: b,
            expires: WALL + 3600,
            relay: true,
            data: true,
        }),
        Action::PutAclRule(PutAclRule {
            rule: [21; 16],
            subject: a,
            resource: node_resource(&b),
            effect: Effect::Allow,
            valid_until: WALL + 3600,
        }),
        Action::PutAclRule(PutAclRule {
            rule: [22; 16],
            subject: b,
            resource: node_resource(&a),
            effect: Effect::Allow,
            valid_until: WALL + 3600,
        }),
        Action::SetIpPool(SetIpPool {
            pool: [41; 16],
            realm: [1; 16],
            address: "10.0.0.0".parse().unwrap(),
            prefix_len: 24,
            kind: PoolKind::Member,
            lease_secs: 3600,
        }),
        Action::ReserveAddress(ReserveAddress {
            claim: [1; 32],
            realm: [1; 16],
            pool: [41; 16],
            node: a,
            address: "10.0.0.1".parse().unwrap(),
            kind: ClaimKind::Static,
            generation: 1,
            valid_until: WALL + 3600,
        }),
        Action::ReserveAddress(ReserveAddress {
            claim: [2; 32],
            realm: [1; 16],
            pool: [41; 16],
            node: b,
            address: "10.0.0.2".parse().unwrap(),
            kind: ClaimKind::Static,
            generation: 1,
            valid_until: WALL + 3600,
        }),
    ];
    actions
        .into_iter()
        .enumerate()
        .map(|(i, action)| {
            Op::signed(
                root,
                Claims {
                    network,
                    epoch: 1,
                    author_seq: i as u64 + 1,
                    issued: WALL,
                    expires: WALL + 3600,
                    capability_proof: [0; 32],
                    parents: vec![],
                },
                action,
            )
        })
        .collect()
}

/// One bounded poll round per stage whose logical clock never rewinds: `add` paces the clock
/// forward when a stage needs budget the real elapsed time has not produced yet.
struct Rounds {
    started: Instant,
    clock: u64,
}
impl Rounds {
    fn new() -> Self {
        Self {
            started: Instant::now(),
            clock: 0,
        }
    }
    fn poll(&mut self, nodes: &mut [Node], add: u64) -> Result<(u64, u64)> {
        self.clock = self
            .clock
            .max(self.started.elapsed().as_millis() as u64)
            .saturating_add(add);
        let wall = WALL.saturating_add(self.clock / 1000);
        for _ in 0..16 {
            for node in nodes.iter_mut() {
                node.poll(wall, self.clock)?;
            }
        }
        Ok((wall, self.clock))
    }
    /// The current logical instant without polling: used once a Node refuses to poll at all, so the
    /// clock still moves forward instead of being guessed.
    fn instant(&self) -> (u64, u64) {
        let now = self.clock.max(self.started.elapsed().as_millis() as u64);
        (WALL.saturating_add(now / 1000), now)
    }
}

/// Waits for one mutual Neighbor epoch on the two direct peers named by index.
fn await_neighbor(
    nodes: &mut [Node],
    rounds: &mut Rounds,
    a: usize,
    b: usize,
    deadline: &'static str,
) -> Result<()> {
    let limit = Instant::now() + Duration::from_secs(10);
    loop {
        rounds.poll(nodes, 0)?;
        let epoch = nodes[a].neighbor_epoch(nodes[b].id());
        if epoch.is_some() && epoch == nodes[b].neighbor_epoch(nodes[a].id()) {
            return Ok(());
        }
        assert!(Instant::now() < limit, "{deadline}");
        std::thread::sleep(Duration::from_millis(2));
    }
}

/// Commits the signed operations on one replica at one setup clock and waits for each committed
/// head, so a commit dependency is satisfied before the next operation is submitted.
fn commit_operations(
    nodes: &mut [Node],
    target: usize,
    operations: &[Op],
    wall: u64,
    now: u64,
) -> Result<()> {
    let deadline = Instant::now() + Duration::from_secs(25);
    for (index, operation) in operations.iter().enumerate() {
        nodes[target].submit_config(operation.clone(), wall, now)?;
        loop {
            for node in nodes.iter_mut() {
                node.poll(wall, now)?;
            }
            if nodes[target].management_ready()
                && nodes[target]
                    .management_state()
                    .is_some_and(|state| state.head().0 == index as u64 + 1)
            {
                break;
            }
            assert!(Instant::now() < deadline, "management commit deadline");
            std::thread::sleep(Duration::from_millis(2));
        }
    }
    Ok(())
}

/// A static claim is materialized through Proposed -> Tentative -> Active, so this waits for the
/// real published view instead of assuming the commit alone did it.
fn await_address_view(
    nodes: &mut [Node],
    target: usize,
    rounds: &mut Rounds,
    deadline: &'static str,
) -> Result<()> {
    let limit = Instant::now() + Duration::from_secs(25);
    loop {
        rounds.poll(nodes, 0)?;
        if nodes[target].management_ready()
            && nodes[target]
                .address_view()
                .is_some_and(|view| view.entries.len() == 2)
        {
            return Ok(());
        }
        assert!(Instant::now() < limit, "{deadline}");
        std::thread::sleep(Duration::from_millis(2));
    }
}

/// One fixed-size marked payload: 23 payload bytes, the 43-byte inner IPv4 packet the existing
/// cases already send, and the 87-byte Native wire frame that carries them.
const PERF_MARKER: [u8; 4] = *b"NPF1";
const PERF_FILLER: u8 = 0x5a;
const PERF_PAYLOAD_LEN: usize = 23;
const PERF_IP_LEN: usize = 20 + PERF_PAYLOAD_LEN;
/// The 12-byte DATA header, the inner packet, one 16-byte AEAD tag and one 16-byte HopAuth tag.
const PERF_WIRE_LEN: usize = PERF_IP_LEN + 44;
const PERF_WARMUP: u8 = 0;
const PERF_MEASURE: u8 = 1;
const PERF_DRAIN: u8 = 2;
const PERF_WARMUP_MS: u64 = 500;
const PERF_MEASURE_MS: u64 = 1000;
const PERF_DRAIN_MS: u64 = 250;
const PERF_SEGMENTS: usize = 6;
/// The six segments, in run order, with the only variable between arms: offered packets per second.
const PERF_ARMS: [&str; PERF_SEGMENTS] = ["A", "B", "B", "A", "A", "B"];
const PERF_RATES: [u64; PERF_SEGMENTS] = [512, 4096, 4096, 512, 512, 4096];
const PERF_SAMPLE_CAP: usize = 256;
const PERF_SAMPLE_PENDING: usize = 64;

/// The fixed frame every segment of the ladder runs on: one Session, one Path and one logical
/// clock, so the offered rate is the only variable across the six segments.
struct Ladder {
    route: PathId,
    /// Logical milliseconds the ladder starts at, on the Node's own clock.
    base_now: u64,
    started: Instant,
}
impl Ladder {
    /// The only clock the Nodes see. Every segment derives its instant from the same origin, so the
    /// clock cannot move backwards between segments and the Node's own byte buckets keep refilling;
    /// a per-segment base is the bug this method exists to make impossible.
    fn now(&self, at: Instant) -> u64 {
        self.base_now
            .saturating_add(millis(at.duration_since(self.started)))
    }
}

fn millis(duration: Duration) -> u64 {
    u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
}

fn since_ms(start: Instant) -> u64 {
    millis(start.elapsed())
}

fn since_us(start: Instant) -> u64 {
    u64::try_from(start.elapsed().as_micros()).unwrap_or(u64::MAX)
}

fn per_second(bytes: u64, seconds: f64) -> f64 {
    if seconds > 0.0 {
        bytes as f64 / seconds
    } else {
        0.0
    }
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        write!(out, "{byte:02x}").expect("writing into String");
    }
    out
}

/// A drop-reason delta of one Node over one window: only positive differences, so a counter that
/// went backwards is visible as a missing entry instead of being invented. Keys borrow the Node's
/// own static reason, so a segment report allocates nothing for the drop table alone.
fn drops_since(before: &BTreeMap<&'static str, u64>, node: &Node) -> BTreeMap<&'static str, u64> {
    node.stats
        .drop_reasons
        .iter()
        .filter_map(|(&reason, &count)| {
            let prior = before.get(reason).copied().unwrap_or(0);
            (count > prior).then(|| (reason, count - prior))
        })
        .collect()
}

/// Sends at most one packet per due slot. Every slot whose whole period already elapsed is counted
/// as missed instead of being replayed, so a slow loop can never turn into a burst.
struct Pacer {
    rate: u64,
    next: u64,
    missed: u64,
}
impl Pacer {
    fn new(rate: u64) -> Self {
        assert!(rate > 0, "non-zero offered rate");
        Self {
            rate,
            next: 0,
            missed: 0,
        }
    }
    fn due(&self, elapsed_us: u64) -> u64 {
        elapsed_us.saturating_mul(self.rate) / 1_000_000
    }
    /// True exactly when one slot is due at `elapsed_us`; the slot index advances past every slot
    /// that already passed, and those are added to `missed` and never sent.
    fn tick(&mut self, elapsed_us: u64) -> bool {
        let due = self.due(elapsed_us);
        if due < self.next {
            return false;
        }
        self.missed = self.missed.saturating_add(due - self.next);
        self.next = due.saturating_add(1);
        true
    }
}

/// Real per-segment counts of one window. The measurement window and the bounded drain are
/// separate counters, so a throughput numerator and its denominator always describe one window.
/// Byte totals are derived from these counts and the already-checked frame length, never kept as a
/// second copy that could drift.
#[derive(Default)]
struct Traffic {
    attempted: u64,
    sent_ok: u64,
    received: u64,
    sequence_gaps: u64,
    /// Warmup packets that arrived after their own window: disclosed, never counted as a sample.
    warmup_late: u64,
}

/// Which window one delivered packet belongs to, as a pure decision.
#[derive(Debug, PartialEq, Eq)]
enum Ownership {
    Owned,
    WarmupLate,
    Foreign,
}

fn ownership(tag: u8, phase: u8) -> Ownership {
    if tag == PERF_WARMUP && phase != PERF_WARMUP {
        Ownership::WarmupLate
    } else if tag == phase || (phase == PERF_DRAIN && tag == PERF_MEASURE) {
        Ownership::Owned
    } else {
        Ownership::Foreign
    }
}

/// Bounded same-process latency samples: the sender's send call to the receiver's dequeue. This is
/// not an Underlay round trip, so it is never called one.
struct Samples {
    pending: VecDeque<(u16, Instant)>,
    values: Vec<u64>,
}
impl Samples {
    fn new() -> Self {
        Self {
            pending: VecDeque::new(),
            values: Vec::new(),
        }
    }
    fn sent(&mut self, sequence: u16, at: Instant) {
        if self.pending.len() >= PERF_SAMPLE_PENDING {
            self.pending.pop_front();
        }
        self.pending.push_back((sequence, at));
    }
    fn received(&mut self, sequence: u16, at: Instant) {
        let Some(index) = self
            .pending
            .iter()
            .position(|(pending, _)| *pending == sequence)
        else {
            return;
        };
        let (_, sent) = self.pending.remove(index).expect("position found");
        let micros =
            u64::try_from(at.saturating_duration_since(sent).as_micros()).unwrap_or(u64::MAX);
        if self.values.len() < PERF_SAMPLE_CAP {
            self.values.push(micros);
        }
    }
    /// Nearest-rank percentiles of the real samples; both are `None` while nothing was sampled.
    fn percentiles(&self) -> (Option<u64>, Option<u64>) {
        if self.values.is_empty() {
            return (None, None);
        }
        let mut sorted = self.values.clone();
        sorted.sort_unstable();
        (
            Some(nearest_rank(&sorted, 50)),
            Some(nearest_rank(&sorted, 95)),
        )
    }
}

fn nearest_rank(sorted: &[u64], percent: usize) -> u64 {
    let rank = (percent * sorted.len()).div_ceil(100).max(1);
    sorted[rank - 1]
}

fn perf_packet(segment: u8, phase: u8, sequence: u16, stamp_us: u32) -> Result<Vec<u8>> {
    let mut payload = vec![PERF_FILLER; PERF_PAYLOAD_LEN];
    payload[..PERF_MARKER.len()].copy_from_slice(&PERF_MARKER);
    payload[4] = segment;
    payload[5] = phase;
    payload[6..8].copy_from_slice(&sequence.to_be_bytes());
    payload[8..12].copy_from_slice(&stamp_us.to_be_bytes());
    Ok(crate::experiment::ipv4(&payload))
}

/// The fixed tags of one packet, with the exact inner header and filler the sender wrote.
fn perf_fields(packet: &[u8]) -> Result<(u8, u8, u16, u32)> {
    if packet.len() != PERF_IP_LEN {
        return Err(Error::Invalid("BAD_INNER_IP_LENGTH"));
    }
    if packet[0] != 0x45
        || u16::from_be_bytes([packet[2], packet[3]]) as usize != PERF_IP_LEN
        || packet[8] != 64
        || packet[9] != 253
        || packet[12] != 10
        || packet[13] != 0
        || packet[14] != 0
        || packet[15] != 1
        || packet[16] != 10
        || packet[17] != 0
        || packet[18] != 0
        || packet[19] != 2
    {
        return Err(Error::Invalid("BAD_INNER_IP_HEADER"));
    }
    let payload = &packet[20..];
    if payload[..PERF_MARKER.len()] != PERF_MARKER[..]
        || payload[12..].iter().any(|byte| *byte != PERF_FILLER)
    {
        return Err(Error::Invalid("BAD_PAYLOAD_MARKER"));
    }
    Ok((
        payload[4],
        payload[5],
        u16::from_be_bytes([payload[6], payload[7]]),
        u32::from_be_bytes([payload[8], payload[9], payload[10], payload[11]]),
    ))
}

/// One segment's pacing state, shared by its three windows so the DATA counter and the receive
/// order are checked across the whole segment instead of only inside one window.
struct SegmentState {
    route: PathId,
    id: NodeId,
    epoch: EpochId,
    segment: u8,
    /// Instant this segment started at. Packet stamps and the Node clock are relative to it.
    started: Instant,
    /// Logical milliseconds at this segment's start, taken from `Ladder::now`; the Node clock only
    /// ever grows from here.
    base_now: u64,
    sequence: u16,
    /// Next expected measurement-window sequence; `None` until the first one is owned, so the
    /// warmup packets ahead of it can never be reported as a measurement gap.
    expected: Option<u16>,
    last_counter: Option<u64>,
    last_stamp_us: u32,
}
impl SegmentState {
    /// One paced window: at most one real `send_ip` per due slot, a bounded poll and receive on
    /// every turn, and no catch-up burst. `rate = None` is the drain, which only receives.
    ///
    /// Two time bases stay separate on purpose. `window_start` is this window's own zero and the
    /// only input to `Pacer`, so the warmup that preceded a window is never counted as a missed
    /// slot. The packet stamp and the Node clock are segment start plus `base_now`, driven by
    /// `Ladder::now`, so the Native clock is one monotonic timeline across all six segments.
    fn window(
        &mut self,
        nodes: &mut [Node],
        phase: u8,
        rate: Option<u64>,
        duration_ms: u64,
        traffic: &mut Traffic,
        samples: &mut Samples,
    ) -> Result<u64> {
        let window_start = Instant::now();
        let mut pacer = rate.map(Pacer::new);
        loop {
            for _ in 0..2 {
                let now = self.base_now.saturating_add(since_ms(self.started));
                let wall = WALL.saturating_add(now / 1000);
                nodes[0].poll(wall, now)?;
                nodes[1].poll(wall, now)?;
            }
            while let Some(received) = nodes[1].receive_ip() {
                self.attribute(&received, phase, traffic, samples)?;
            }
            if since_ms(window_start) >= duration_ms {
                return Ok(pacer.as_ref().map_or(0, |pacer| pacer.missed));
            }
            let Some(pacer) = pacer.as_mut() else {
                continue;
            };
            if !pacer.tick(since_us(window_start)) {
                continue;
            }
            let elapsed_us = since_us(self.started);
            let stamp =
                u32::try_from(elapsed_us).map_err(|_| Error::Invalid("NATIVE_PEER_PERF_STAMP"))?;
            let now = self.base_now.saturating_add(elapsed_us / 1_000);
            let packet = perf_packet(self.segment, phase, self.sequence, stamp)?;
            // The sample is taken before the real send, so the number covers the system call and
            // the whole dequeue path instead of hiding the send cost from itself.
            let sent_at = Instant::now();
            let frame = nodes[0].send_ip(self.route, &packet, 8, None, now)?;
            if frame.len() != PERF_WIRE_LEN {
                return Err(Error::Invalid("UNEXPECTED_DATA_FRAME_LENGTH"));
            }
            let counter = mesh_wire::DataHeader::decode(&frame)?.counter;
            if self.last_counter.is_some_and(|last| counter <= last) {
                return Err(Error::Invalid("COUNTER_REUSED_OR_REWOUND"));
            }
            self.last_counter = Some(counter);
            if stamp < self.last_stamp_us {
                return Err(Error::Invalid("NATIVE_PEER_PERF_STAMP_REWOUND"));
            }
            self.last_stamp_us = stamp;
            traffic.attempted = traffic.attempted.saturating_add(1);
            traffic.sent_ok = traffic.sent_ok.saturating_add(1);
            if phase == PERF_MEASURE {
                samples.sent(self.sequence, sent_at);
            }
            self.sequence = self
                .sequence
                .checked_add(1)
                .ok_or(Error::Invalid("NATIVE_PEER_PERF_SEQUENCE"))?;
        }
    }

    /// Attributes one delivered packet: identity, segment, phase and order are checked, and a
    /// packet another window owns is never counted as this window's measurement.
    fn attribute(
        &mut self,
        received: &crate::Received,
        phase: u8,
        traffic: &mut Traffic,
        samples: &mut Samples,
    ) -> Result<()> {
        if received.socket != 0
            || received.peer != self.id
            || received.ingress != self.id
            || received.epoch != self.epoch
        {
            return Err(Error::Invalid("NATIVE_PEER_PERF_RECEIVED_PEER"));
        }
        let (segment, tag, sequence, stamp) = perf_fields(&received.packet)?;
        if segment != self.segment {
            return Err(Error::Invalid("NATIVE_PEER_PERF_FOREIGN_SEGMENT"));
        }
        match ownership(tag, phase) {
            Ownership::WarmupLate => {
                traffic.warmup_late = traffic.warmup_late.saturating_add(1);
                return Ok(());
            }
            Ownership::Foreign => {
                return Err(Error::Invalid("NATIVE_PEER_PERF_FOREIGN_PHASE"));
            }
            Ownership::Owned => {}
        }
        // The stamp is written before the send, so a packet may never claim to be newer than the
        // time it is dequeued at.
        if u64::from(stamp) > since_us(self.started) {
            return Err(Error::Invalid("NATIVE_PEER_PERF_STAMP_AHEAD"));
        }
        let received_at = Instant::now();
        traffic.received = traffic.received.saturating_add(1);
        if phase != PERF_WARMUP {
            match self.expected {
                Some(expected) if sequence < expected => {
                    return Err(Error::Invalid("DUPLICATE_OR_OUT_OF_ORDER_PACKET"));
                }
                Some(expected) => {
                    traffic.sequence_gaps = traffic
                        .sequence_gaps
                        .saturating_add(u64::from(sequence.saturating_sub(expected)));
                }
                // The first measurement packet only sets the baseline: the warmup sequence ahead of
                // it is a phase boundary, not a gap in this window.
                None => {}
            }
            self.expected = Some(
                sequence
                    .checked_add(1)
                    .ok_or(Error::Invalid("NATIVE_PEER_PERF_SEQUENCE"))?,
            );
        }
        if phase == PERF_MEASURE && tag == PERF_MEASURE {
            samples.received(sequence, received_at);
        }
        Ok(())
    }
}

/// The ladder's aggregate, printed once as the anchored summary line the harness matches.
#[derive(Default)]
struct Totals {
    attempted: u64,
    sent_ok: u64,
    received: u64,
    drain_received: u64,
    missed_slots: u64,
    warmup_late: u64,
    measured_ms: u64,
}

/// One segment: 500 ms warmup, 1 s measurement and a 250 ms bounded drain on the same Session,
/// Path and packet. Every printed number is a measured counter; the only structural zeros are the
/// send errors, because any send error ends the whole case instead of becoming a sample.
fn perf_segment(
    nodes: &mut [Node],
    ladder: &Ladder,
    segment: u8,
    arm: &'static str,
    rate: u64,
    totals: &mut Totals,
) -> Result<()> {
    let id = nodes[0].id();
    let peer = nodes[1].id();
    let epoch = nodes[0]
        .session_epoch(peer)
        .filter(|epoch| nodes[1].session_epoch(id) == Some(*epoch))
        .ok_or(Error::Invalid("NATIVE_PEER_PERF_SESSION"))?;
    let started = Instant::now();
    let sent_before = nodes[0].stats.sent_data;
    let delivered_before = nodes[1].stats.delivered;
    let drops_before = nodes[1].stats.drop_reasons.clone();
    let mut state = SegmentState {
        route: ladder.route,
        id,
        epoch,
        segment,
        started,
        // One monotonic ladder timeline: this segment's base is where the clock already is, never a
        // fixed pre-ladder value that would restart the Node's own byte buckets every segment.
        base_now: ladder.now(started),
        sequence: 0,
        expected: None,
        last_counter: None,
        last_stamp_us: 0,
    };
    let mut warm = Traffic::default();
    let mut measured = Traffic::default();
    let mut drain = Traffic::default();
    let mut samples = Samples::new();
    let warm_missed = state.window(
        nodes,
        PERF_WARMUP,
        Some(rate),
        PERF_WARMUP_MS,
        &mut warm,
        &mut samples,
    )?;
    let measure_started = Instant::now();
    let missed = state.window(
        nodes,
        PERF_MEASURE,
        Some(rate),
        PERF_MEASURE_MS,
        &mut measured,
        &mut samples,
    )?;
    let measure_ended = Instant::now();
    state.window(
        nodes,
        PERF_DRAIN,
        None,
        PERF_DRAIN_MS,
        &mut drain,
        &mut samples,
    )?;
    let ended = Instant::now();
    let started_at = millis(started.duration_since(ladder.started));
    let end_at = millis(ended.duration_since(ladder.started));
    let warmup_ms = millis(measure_started.duration_since(started));
    let measured_wall = measure_ended.duration_since(measure_started);
    let measured_ms = millis(measured_wall);
    let measured_secs = measured_wall.as_secs_f64();
    let drain_ms = millis(ended.duration_since(measure_ended));

    // Three real counters, one per owner: the sender's originated DATA, the receiver's delivered
    // DATA, and the packets this segment itself tagged. Any disagreement is an error, not a note.
    let sent = nodes[0]
        .stats
        .sent_data
        .checked_sub(sent_before)
        .ok_or(Error::Invalid("NATIVE_PEER_PERF_SENT_DATA"))?;
    let delivered = nodes[1]
        .stats
        .delivered
        .checked_sub(delivered_before)
        .ok_or(Error::Invalid("NATIVE_PEER_PERF_DELIVERED_DATA"))?;
    if sent != warm.sent_ok.saturating_add(measured.sent_ok) {
        return Err(Error::Invalid("NATIVE_PEER_PERF_SENT_DATA"));
    }
    let warmup_late = warm
        .warmup_late
        .saturating_add(measured.warmup_late)
        .saturating_add(drain.warmup_late);
    if delivered
        != warm
            .received
            .saturating_add(measured.received)
            .saturating_add(drain.received)
            .saturating_add(warmup_late)
    {
        return Err(Error::Invalid("NATIVE_PEER_PERF_DELIVERED_DATA"));
    }
    let received = measured.received.saturating_add(drain.received);
    let in_flight = measured
        .sent_ok
        .checked_sub(received)
        .ok_or(Error::Invalid("NATIVE_PEER_PERF_RECEIVED_EXCEEDS_SENT"))?;
    if measured.received == 0 {
        // Not a rate target: this only refuses a window that produced no real delivery at all.
        return Err(Error::Invalid("NATIVE_PEER_PERF_NO_DELIVERY"));
    }
    let (p50, p95) = samples.percentiles();
    // Byte totals come from the counts and the frame length every send already checked, so there is
    // exactly one copy of each measurement.
    let sent_payload_bytes = measured.sent_ok.saturating_mul(PERF_PAYLOAD_LEN as u64);
    let sent_inner_ip_bytes = measured.sent_ok.saturating_mul(PERF_IP_LEN as u64);
    let sent_wire_bytes = measured.sent_ok.saturating_mul(PERF_WIRE_LEN as u64);
    let delivered_payload_bytes = measured.received.saturating_mul(PERF_PAYLOAD_LEN as u64);
    let delivered_inner_ip_bytes = measured.received.saturating_mul(PERF_IP_LEN as u64);
    let delivered_wire_bytes = measured.received.saturating_mul(PERF_WIRE_LEN as u64);

    // One small object per concern, assembled below: each `json!` here stays far below the crate's
    // macro recursion limit, so no crate-wide recursion attribute is needed for a report.
    let timing = json!({
        "start_ms": started_at,
        "end_ms": end_at,
        "elapsed_ms": end_at.saturating_sub(started_at),
        "warmup_ms": warmup_ms,
        "measure_ms": measured_ms,
        "drain_ms": drain_ms,
        "warmup_target_ms": PERF_WARMUP_MS,
        "measure_target_ms": PERF_MEASURE_MS,
        "drain_target_ms": PERF_DRAIN_MS,
    });
    let traffic = json!({
        "attempted": measured.attempted,
        "sent_ok": measured.sent_ok,
        "send_errors": 0,
        "output_limited": 0,
        "received_in_measure": measured.received,
        "drain_received": drain.received,
        "warmup_attempted": warm.attempted,
        "warmup_received": warm.received,
        "warmup_late_packets": warmup_late,
        "missed_slots": missed,
        "warmup_missed_slots": warm_missed,
        "in_flight_or_loss": in_flight,
        "sequence_gaps": measured.sequence_gaps,
    });
    let bytes = json!({
        "packet": {
            "payload_bytes": PERF_PAYLOAD_LEN,
            "inner_ip_bytes": PERF_IP_LEN,
            "wire_bytes": PERF_WIRE_LEN,
            "header_bytes": 12,
            "aead_bytes": 16,
            "hop_auth_bytes": 16,
        },
        "sent_payload_bytes": sent_payload_bytes,
        "sent_inner_ip_bytes": sent_inner_ip_bytes,
        "sent_wire_bytes": sent_wire_bytes,
        "delivered_payload_bytes": delivered_payload_bytes,
        "delivered_inner_ip_bytes": delivered_inner_ip_bytes,
        "delivered_wire_bytes": delivered_wire_bytes,
        "delivered_packets_per_second": per_second(measured.received, measured_secs),
        "delivered_payload_bytes_per_second": per_second(delivered_payload_bytes, measured_secs),
        "delivered_inner_ip_bytes_per_second": per_second(delivered_inner_ip_bytes, measured_secs),
        "delivered_wire_bytes_per_second": per_second(delivered_wire_bytes, measured_secs),
    });
    let latency = json!({
        "scope": "same-process sender send_ip call to receiver receive_ip dequeue; includes the send system call and is not an Underlay RTT",
        "samples": samples.values.len(),
        "sample_cap": PERF_SAMPLE_CAP,
        "pending_cap": PERF_SAMPLE_PENDING,
        "samples_us": &samples.values,
        "p50_us": p50,
        "p95_us": p95,
    });
    let identity = json!({
        "segment": format!("{segment}/{PERF_SEGMENTS}"),
        "session_epoch": hex(&epoch),
        "path_id": hex(&ladder.route),
    });
    let value = json!({
        "arm": arm,
        "rate": rate,
        "timing": timing,
        "traffic": traffic,
        "bytes": bytes,
        "latency": latency,
        "identity": identity,
        "receiver_drop_reasons": drops_since(&drops_before, &nodes[1]),
        "rss_bytes": null,
        "rss": "not_measured",
        "native": true,
        "public_dht": false,
        "peer_role": true,
        "thresholds": "none",
        "scope": "current Source Native load comparison; not a historical Source regression, not Native-vs-SDK and not public-network performance",
    });
    totals.attempted = totals.attempted.saturating_add(measured.attempted);
    totals.sent_ok = totals.sent_ok.saturating_add(measured.sent_ok);
    totals.received = totals.received.saturating_add(measured.received);
    totals.drain_received = totals.drain_received.saturating_add(drain.received);
    totals.missed_slots = totals.missed_slots.saturating_add(missed);
    totals.warmup_late = totals.warmup_late.saturating_add(warmup_late);
    totals.measured_ms = totals.measured_ms.saturating_add(measured_ms);
    println!(
        "native_peer_perf {}",
        serde_json::to_string(&value).map_err(|_| Error::Invalid("NATIVE_PEER_PERF_JSON"))?
    );
    Ok(())
}

/// One drop reason's real count on this Node; zero means that reason never fired.
fn drops(node: &Node, reason: &'static str) -> u64 {
    node.stats.drop_reasons.get(reason).copied().unwrap_or(0)
}

/// Offline check of the same wire fact: no socket, permit, namespace or anchor is involved.
#[test]
fn session_ready_wire_versions_are_exact_and_resignable() -> Result<()> {
    let identity = Identity::generate()?;
    let recipient = Identity::generate()?.id();
    let network = network_id(&identity.public());
    let (id, epoch, hash) = (
        mesh_core::random::<16>()?,
        mesh_core::random::<16>()?,
        mesh_core::random::<32>()?,
    );
    let ready = |data_version: u8, control_version: u8| Payload::SessionReady {
        id,
        epoch,
        hash,
        data_version,
        control_version,
        fragmentation: false,
    };
    // The production encoder refuses either version before it signs anything.
    for payload in [ready(2, 1), ready(1, 2)] {
        assert!(matches!(
            payload.encode(),
            Err(mesh_wire::control::ControlError::Invalid("session version"))
        ));
    }
    // The same construction path the Native case uses: three real encodes on one sender reserve
    // three message ids, so no frame reuses another's id.
    let mut sender = ControlSender::default();
    let [legal, base_data, base_control] = session_ready_frames(
        &mut sender,
        &identity,
        network,
        recipient,
        (id, epoch, hash),
        WALL,
    )?;
    for frame in [&legal, &base_data, &base_control] {
        assert_session_ready_frame(frame, id, epoch, hash);
    }
    assert_ne!(
        &legal[9..25],
        &base_data[9..25],
        "each frame carries its own id"
    );
    assert_ne!(
        &base_data[9..25],
        &base_control[9..25],
        "each frame carries its own id"
    );
    assert_ne!(
        &legal[9..25],
        &base_control[9..25],
        "each frame carries its own id"
    );
    // Each version frame is re-signed from its own base, so it keeps that base's id, header,
    // network and recipient; the refusal below is the decoder's version gate, not a bad tag.
    let data = resign_and_check(&identity, network, recipient, &base_data, DATA_VERSION)?;
    let control = resign_and_check(
        &identity,
        network,
        recipient,
        &base_control,
        CONTROL_VERSION,
    )?;
    assert_eq!(&data[9..25], &base_data[9..25], "resign keeps the frame id");
    assert_eq!(
        &control[9..25],
        &base_control[9..25],
        "resign keeps the frame id"
    );
    let mut trust = Trust::new(network);
    trust.add(identity.public(), true, true);
    for (offset, frame) in [(DATA_VERSION, &data), (CONTROL_VERSION, &control)] {
        let other = if offset == DATA_VERSION {
            CONTROL_VERSION
        } else {
            DATA_VERSION
        };
        assert_eq!(frame[other], 1, "only one version byte may change");
        let signed = mesh_wire::envelope::SignedFrame::decode(frame, UDP_MAX)?;
        assert!(matches!(
            Payload::decode(signed.header.message_type, signed.payload),
            Err(mesh_wire::control::ControlError::Invalid("session version"))
        ));
        assert!(matches!(
            mesh_core::control::Envelope::decode(frame, &trust, WALL),
            Err(Error::Control(mesh_wire::control::ControlError::Invalid(
                "session version"
            )))
        ));
    }
    Ok(())
}

/// N7: the exact `SessionReady` version gate, driven over real UDP between two permitted peers.
///
/// Three frames, each encoded by the same real sender: one legal v1 and two whose own version byte
/// was set to two and re-signed by the same fixture identity. Every frame keeps its own message id
/// and is a genuine signed CONTROL encoding (`MCTL` plaintext, authenticated, not a Noise AEAD
/// record), so a refusal cannot be a bad tag, a forged identity or a replayed nonce. The frames
/// leave through `Node::transmit_bytes` -> `send_udp` -> `socket.send_to` and arrive through
/// `Node::poll` -> `recv_udp` -> `socket.recv_from`; no injected datagram stands in for the wire.
#[test]
#[ignore = "requires fixed build authorization and a parent-owned isolated namespace"]
fn owned_native_peer_control_version_is_exact() -> Result<()> {
    let scratch = Scratch::new()?;
    let ids = [
        Identity::generate()?,
        Identity::generate()?,
        Identity::generate()?,
    ];
    let network = network_id(&ids[0].public());
    let [permit_a, permit_b] = peer_permits(&ids)?;
    let [a, b, _reserved] = ids;
    let (a_id, b_id) = (a.id(), b.id());
    let authority = Identity::generate()?;
    let ticket = |subject| {
        Ticket::sign(
            TicketClaims {
                network,
                subject,
                revision: 1,
                not_before: WALL,
                expires: WALL + 3600,
                relay: true,
                data: true,
                revoked: false,
            },
            &authority,
        )
    };
    let (ticket_a, ticket_b) = (ticket(a.public())?, ticket(b.public())?);
    let limits = crate::Limits {
        memory_bytes: crate::Limits::default().memory_bytes + crate::management::MEMORY_BOUND,
        ..Default::default()
    };
    let a_mesh: SocketAddr = "11.0.0.1:47817".parse().unwrap();
    let b_mesh: SocketAddr = "11.0.0.2:47819".parse().unwrap();
    let bind = |identity, ticket, address, permit, sequence| {
        Node::bind_native_member(
            identity,
            crate::enrollment::Config {
                ticket,
                authorities: vec![authority.public()],
                sequence_file: scratch.0.join(sequence),
                legacy_mode: None,
            },
            &[address],
            limits.clone(),
            permit,
            WALL,
            0,
        )
    };
    let mut nodes = vec![
        bind(a, ticket_a.clone(), a_mesh, permit_a, "a-sequence")?,
        bind(b, ticket_b.clone(), b_mesh, permit_b, "b-sequence")?,
    ];
    // Both sides hold the other's Ticket, so the locally configured tuple alone reaches
    // NeighborAuth; no discovery, mapping or DHT role takes part anywhere in this case.
    nodes[0].admit_member_ticket(ticket_b, WALL, 0)?;
    nodes[1].admit_member_ticket(ticket_a, WALL, 0)?;
    nodes[0].add_peer(b_id, vec![b_mesh])?;
    nodes[1].add_peer(a_id, vec![a_mesh])?;
    nodes[0].begin_neighbor_at(b_id, b_mesh, WALL, 0)?;
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        crate::experiment::pump(&mut nodes, 0)?;
        let epoch = nodes[0].neighbor_epoch(b_id);
        if epoch.is_some() && epoch == nodes[1].neighbor_epoch(a_id) {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "neighbor authentication deadline"
        );
        std::thread::sleep(Duration::from_millis(2));
    }
    let root = crate::identity::create(&scratch.0.join("governance-key"))?;
    nodes[1].enable_management(
        crate::management::Config {
            state_file: scratch.0.join("management-b"),
            governance_public: root.public(),
            epoch: 1,
            realm: [1; 16],
            initialize: true,
        },
        Some(root),
        WALL,
        0,
    )?;
    // One real poll drains whatever the NeighborAuth pump left unread, so every baseline below
    // describes only the three frames this case sends; no count is widened or retried.
    nodes[1].poll(WALL, 0)?;
    // One committed-state head exists before the frames, so "not advanced" is observable.
    let head_before = nodes[1]
        .management_state()
        .ok_or(Error::Invalid("NATIVE_TEST_MANAGEMENT"))?
        .head();
    let sent_before = nodes[0].stats.udp_sent_frames;
    let checks_before = nodes[1].stats.signature_checks;
    let unsolicited_before = drops(&nodes[1], "UNSOLICITED_SESSION_READY");
    let bad_before = drops(&nodes[1], "BAD_CONTROL_PAYLOAD");
    let delivered_before = nodes[1].stats.delivered;
    let hops_before = nodes[1].hop_keys.len();
    let sessions_before = nodes[1].sessions.len();
    let paths_before = nodes[1].paths.path_count();
    let (id, epoch, hash) = (
        mesh_core::random::<16>()?,
        mesh_core::random::<16>()?,
        mesh_core::random::<32>()?,
    );
    assert!(
        !nodes[1].handshakes.contains_key(&id),
        "the fixture id must be unsolicited"
    );
    let sender = &mut nodes[0];
    // Three real encodes on the same durable sender: each frame reserves its own message id, so
    // every version frame keeps its own base id instead of sharing one clone.
    let [legal, base_data, base_control] = session_ready_frames(
        &mut sender.signer,
        &sender.identity,
        network,
        b_id,
        (id, epoch, hash),
        WALL,
    )?;
    for frame in [&legal, &base_data, &base_control] {
        assert_session_ready_frame(frame, id, epoch, hash);
    }
    let bad_data = resign_and_check(&sender.identity, network, b_id, &base_data, DATA_VERSION)?;
    let bad_control = resign_and_check(
        &sender.identity,
        network,
        b_id,
        &base_control,
        CONTROL_VERSION,
    )?;
    // Three real reservations of the same durable sender: no nonce or message id is reused, so a
    // replay refusal can never be mistaken for the version gate.
    assert_ne!(
        &legal[9..25],
        &bad_data[9..25],
        "each frame carries its own id"
    );
    assert_ne!(
        &bad_data[9..25],
        &bad_control[9..25],
        "each frame carries its own id"
    );
    assert_ne!(
        &legal[9..25],
        &bad_control[9..25],
        "each frame carries its own id"
    );
    // One frame per poll with a whole second of logical time between them: the per-neighbour
    // signature bucket and the node budgets refill, so a rate limit cannot stand in for the gate.
    for (index, frame) in [&legal, &bad_data, &bad_control].into_iter().enumerate() {
        let now = 1000 * (index as u64 + 1);
        nodes[0].transmit_bytes(b_id, b_mesh, frame, now)?;
        nodes[1].poll(WALL, now)?;
    }
    let sent = nodes[0].stats.udp_sent_frames - sent_before;
    let checks = nodes[1].stats.signature_checks - checks_before;
    let unsolicited = drops(&nodes[1], "UNSOLICITED_SESSION_READY") - unsolicited_before;
    let bad = drops(&nodes[1], "BAD_CONTROL_PAYLOAD") - bad_before;
    let delivered = nodes[1].stats.delivered - delivered_before;
    let sessions = nodes[1].sessions.len();
    let paths = nodes[1].paths.path_count();
    let head_after = nodes[1]
        .management_state()
        .ok_or(Error::Invalid("NATIVE_TEST_MANAGEMENT"))?
        .head();
    assert_eq!(sent, 3, "one real UDP send per frame");
    assert_eq!(checks, 3, "one real signature check per frame");
    assert_eq!(unsolicited, 1, "the genuine frame is only unsolicited");
    assert_eq!(bad, 2, "both version-two frames are bad CONTROL payloads");
    assert_eq!(delivered, 0, "no DATA was delivered");
    assert_eq!(
        nodes[1].hop_keys.len(),
        hops_before,
        "no Hop epoch was minted"
    );
    assert_eq!(sessions, sessions_before, "no Session was created");
    assert_eq!(paths, paths_before, "no Path was created");
    assert_eq!(head_after, head_before, "no configuration commit happened");
    drop(nodes);
    for address in [a_mesh, b_mesh] {
        UdpSocket::bind(address)?;
    }
    println!(
        "native_peer_version legal=v1 drop=UNSOLICITED_SESSION_READY unsolicited={unsolicited} \
         data=v2 code=BAD_CONTROL_PAYLOAD control=v2 code=BAD_CONTROL_PAYLOAD bad_control={bad} \
         sent_frames={sent} signature_checks={checks} delivered={delivered} sessions={sessions} \
         paths={paths} head_before={} head_after={} rebound=true",
        head_before.0, head_after.0
    );
    Ok(())
}

/// N6: one permitted peer restarts from its own durable files, and the DATA frame it had already
/// delivered is refused by the fresh label table before being delivered again over a new Path.
///
/// The first peer is never stopped: it is not dropped, rebound, faulted, reset, and it is not
/// stripped of its old Path, so the only variable is the second peer's lost volatile state. That
/// peer restarts from exactly what it wrote: its 132-byte identity file, its `.auth` membership, its
/// management binding and store, and its sequence journal. The refusal is the label lookup, which runs
/// before the old HopAuth tag is verified, so the expected drop reason is exactly `INVALID_LABEL`.
///
/// The one route configured by hand is the direct control route from the first peer to the
/// restarted one, made with the same public `set_route` call `experiment::setup` makes for a direct
/// edge, once and before the restarted peer holds any Session; this case therefore does not prove
/// unattended route recovery.
#[test]
#[ignore = "requires fixed build authorization and a parent-owned isolated namespace"]
fn owned_native_peer_asymmetric_restart_exact() -> Result<()> {
    // 20 bytes of IPv4 header plus these 23 bytes: the 43-byte packet this case sends twice.
    const PAYLOAD: &[u8] = b"native restart 43B DATA";
    assert_eq!(PAYLOAD.len(), 23);
    let scratch = Scratch::new()?;
    // The second peer's identity is created on disk exactly once; the restart may only load it.
    let b_path = scratch.0.join("b-identity");
    let b_created = crate::identity::create(&b_path)?;
    let ids = [Identity::generate()?, b_created, Identity::generate()?];
    let network = network_id(&ids[0].public());
    let b_id = ids[1].id();
    let [permit_a, permit_b] = peer_permits(&ids)?;
    let [a, b, _reserved] = ids;
    let a_id = a.id();
    let authority = Identity::generate()?;
    let (ticket_a, ticket_b) = (
        peer_ticket(network, a.public(), &authority)?,
        peer_ticket(network, b.public(), &authority)?,
    );
    let limits = member_limits();
    let a_mesh: SocketAddr = "11.0.0.1:47817".parse().unwrap();
    let b_mesh: SocketAddr = "11.0.0.2:47819".parse().unwrap();
    let sequence_b = scratch.0.join("b-sequence");
    let mut nodes = vec![
        bind_peer(
            &scratch,
            &authority,
            "a-sequence",
            a,
            ticket_a.clone(),
            a_mesh,
            permit_a,
        )?,
        bind_peer(
            &scratch,
            &authority,
            "b-sequence",
            b,
            ticket_b.clone(),
            b_mesh,
            permit_b.clone(),
        )?,
    ];
    let mut rounds = Rounds::new();
    // Both sides hold the other's Ticket, so the locally configured tuple alone reaches
    // NeighborAuth; no discovery, mapping or DHT role takes part anywhere in this case.
    nodes[0].admit_member_ticket(ticket_b.clone(), WALL, 0)?;
    nodes[1].admit_member_ticket(ticket_a.clone(), WALL, 0)?;
    nodes[0].add_peer(b_id, vec![b_mesh])?;
    nodes[1].add_peer(a_id, vec![a_mesh])?;
    nodes[0].begin_neighbor_at(b_id, b_mesh, WALL, 0)?;
    await_neighbor(
        &mut nodes,
        &mut rounds,
        0,
        1,
        "neighbor authentication deadline",
    )?;
    // The smallest committed state that makes real DATA pass both directions: members, one member
    // pool, both static addresses and the two ACL rules. No connectivity policy is committed here,
    // because this case starts neither the DHT nor a mapping role.
    let key_path = scratch.0.join("governance-key");
    let root = crate::identity::create(&key_path)?;
    let root_public = root.public();
    let operations = data_operations(&root, network, a_id, b_id)?;
    let (wall, now) = rounds.poll(&mut nodes, 0)?;
    nodes[1].enable_management(
        crate::management::Config {
            state_file: scratch.0.join("management-b"),
            governance_public: root_public,
            epoch: 1,
            realm: [1; 16],
            initialize: true,
        },
        Some(root),
        wall,
        now,
    )?;
    commit_operations(&mut nodes, 1, &operations, wall, now)?;
    await_address_view(
        &mut nodes,
        1,
        &mut rounds,
        "management address publication deadline",
    )?;
    let (_, now) = rounds.poll(&mut nodes, 0)?;
    crate::experiment::session(&mut nodes, 0, 1, now)?;
    let route = crate::experiment::path(&mut nodes, &[0, 1], now)?;
    let packet = crate::experiment::ipv4(PAYLOAD);
    assert_eq!(packet.len(), 43, "IPv4 packet length");
    let frames = nodes[0].send_packet(route, &packet, 8, None, now)?;
    assert_eq!(frames.len(), 1, "one unfragmented DATA frame");
    let old = frames
        .into_iter()
        .next()
        .ok_or(Error::Invalid("NATIVE_TEST_RESTART_FRAME"))?;
    // The returned bytes are the frame that was really transmitted: the 12-byte DATA header, the
    // 43 bytes of plaintext, a 16-byte AEAD tag and a 16-byte HopAuth tag.
    assert_eq!(old.len(), packet.len() + 44, "DATA wire length");
    let old_label = mesh_wire::DataHeader::decode(&old)?.label;
    rounds.poll(&mut nodes, 0)?;
    assert!(nodes[1].receive_ip().is_some_and(|r| r.packet == packet));
    eprintln!(
        "native_peer_restart stage=initial_delivered now={now} ipv4={} wire={}",
        packet.len(),
        old.len()
    );
    assert!(
        nodes[1].paths.labels.get(old_label).is_ok(),
        "the label must be live before the restart"
    );
    assert_eq!(nodes[1].sessions.len(), 1);
    assert!(
        nodes[1].management_ready(),
        "no commit may be in flight before the snapshot"
    );
    let state_file = scratch.0.join("management-b");
    let head_before = nodes[1]
        .management_state()
        .ok_or(Error::Invalid("NATIVE_TEST_MANAGEMENT"))?
        .head();
    let first_op = operations[0].clone();
    let first_op_id = first_op.id()?;
    assert!(
        nodes[1]
            .management_state()
            .is_some_and(|state| state.has_op(&first_op_id))
    );
    let identity_before = std::fs::read(&b_path)?;
    assert_eq!(identity_before.len(), 132, "identity file length");
    let state_before = std::fs::read(&state_file)?;
    // Drop is the whole shutdown: the Node owns the management plane, so its worker thread, the store, the
    // address store, the journal and the authorization file are all closed before the rebind.
    let b_node = nodes
        .pop()
        .ok_or(Error::Invalid("NATIVE_TEST_RESTART_DROP"))?;
    assert!(b_node.discovery.is_none() && b_node.discovery_cleanup.is_none());
    drop(b_node);
    // The first peer must still own its mesh tuple, and a second bind to the restarted peer's tuple
    // can only succeed once every owner is gone.
    let a_still_bound = UdpSocket::bind(a_mesh).is_err();
    assert!(a_still_bound, "the first peer must keep its mesh socket");
    let released = UdpSocket::bind(b_mesh).is_ok();
    assert!(released, "the second peer's mesh socket must be released");
    let auth_file = scratch.0.join("b-sequence.auth");
    for path in [&state_file, &auth_file] {
        std::fs::File::open(path)?
            .try_lock()
            .map_err(|_| Error::Invalid("NATIVE_TEST_STORE_LOCKED"))?;
    }
    // The same journal continues instead of restarting: its next reservation can never be 1 again.
    let journal_next = {
        let mut journal = crate::journal::Journal::open(&sequence_b, network, b_id)?;
        let reserved = journal.reserve(1)?;
        assert!(
            reserved.start > 1,
            "the journal must continue, never restart"
        );
        reserved.start
    };
    let identity_after = std::fs::read(&b_path)?;
    let identity_same = identity_after == identity_before;
    assert!(identity_same, "the restart must load the same 132 bytes");
    let b_loaded = crate::identity::load(&b_path)?;
    assert_eq!(b_loaded.id(), b_id, "the same Node identity");
    let (wall, now) = rounds.poll(&mut nodes, 1000)?;
    nodes.push(Node::bind_native_member(
        b_loaded,
        crate::enrollment::Config {
            ticket: ticket_b.clone(),
            authorities: vec![authority.public()],
            sequence_file: sequence_b.clone(),
            legacy_mode: None,
        },
        &[b_mesh],
        limits.clone(),
        permit_b.clone(),
        wall,
        now,
    )?);
    assert_eq!(nodes[1].id(), b_id);
    assert!(
        nodes[1].management_state().is_some(),
        "the persisted management binding must load"
    );
    let sessions_after_restart = nodes[1].sessions.len();
    let paths_after_restart = nodes[1].paths.path_count();
    let labels_cleared =
        nodes[1].paths.labels.occupied() == 0 && nodes[1].paths.labels.get(old_label).is_err();
    // A fresh label table is random, so only absence is asserted: the new label need not differ.
    assert_eq!(sessions_after_restart, 0, "no Session survives a restart");
    assert_eq!(paths_after_restart, 0, "no Path survives a restart");
    assert!(labels_cleared, "the old label must not exist");
    let head_after = nodes[1]
        .management_state()
        .ok_or(Error::Invalid("NATIVE_TEST_MANAGEMENT"))?
        .head();
    assert_eq!(
        head_after, head_before,
        "the committed head must be restored"
    );
    assert!(
        nodes[1]
            .management_state()
            .is_some_and(|state| state.has_op(&first_op_id))
    );
    await_address_view(
        &mut nodes,
        1,
        &mut rounds,
        "restored management view deadline",
    )?;
    // Re-prove reachability of both tuples and the Hop epoch, so the replay below reaches the label
    // lookup on a genuinely validated tuple instead of failing as an unknown endpoint.
    nodes[1].add_peer(a_id, vec![a_mesh])?;
    nodes[0].begin_neighbor_at(b_id, b_mesh, wall, now)?;
    await_neighbor(
        &mut nodes,
        &mut rounds,
        0,
        1,
        "second neighbor authentication deadline",
    )?;
    assert_eq!(nodes[1].sessions.len(), 0, "no Session before the replay");
    assert_eq!(nodes[1].paths.path_count(), 0, "no Path before the replay");
    let (wall, now) = rounds.poll(&mut nodes, 1000)?;
    assert!(now < 60_000, "the case must stay inside the 60s lease");
    eprintln!(
        "native_peer_restart stage=restored_reauth now={now} sessions={} paths={}",
        nodes[1].sessions.len(),
        nodes[1].paths.path_count()
    );
    let invalid_before = drops(&nodes[1], "INVALID_LABEL");
    let delivered_before = nodes[1].stats.delivered;
    nodes[0].transmit_bytes(b_id, b_mesh, &old, now)?;
    nodes[1].poll(wall, now)?;
    let invalid_label = drops(&nodes[1], "INVALID_LABEL") - invalid_before;
    let replay_delivered = nodes[1].stats.delivered - delivered_before;
    assert_eq!(
        invalid_label, 1,
        "the old frame is refused once, by the label"
    );
    assert_eq!(replay_delivered, 0, "the replay delivers nothing");
    assert!(
        nodes[1].receive_ip().is_none(),
        "the replay surfaces no packet"
    );
    eprintln!(
        "native_peer_restart stage=old_replay_refused now={now} invalid_label={invalid_label} \
         replay_delivered={replay_delivered}"
    );
    // The fixture's controlled direct route, equal to what `experiment::setup` configures for a
    // direct edge: one public call, once, with no poll before its first use. Every later transport
    // check (endpoint, ACL, HopAuth, PathManager) still applies to the real peer.
    nodes[0].set_route(b_id, b_id)?;
    eprintln!("native_peer_restart stage=session2_pre now={now} route=direct");
    // After an asymmetric restart the peer must re-handshake. One pump is an assumption this
    // fixture cannot make, so wait inside a bounded window for both sides to publish the same
    // epoch; every assertion stays, only the driver stops being single-shot.
    let mut now = now;
    nodes[0].begin_session(b_id, WALL + now / 1000, now)?;
    let session_deadline = now + 2_000;
    while now < session_deadline
        && (nodes[0].session_epoch(b_id).is_none()
            || nodes[0].session_epoch(b_id) != nodes[1].session_epoch(nodes[0].id()))
    {
        let (_, next) = rounds.poll(&mut nodes, 2)?;
        now = next;
    }
    if nodes[0].session_epoch(b_id).is_none()
        || nodes[0].session_epoch(b_id) != nodes[1].session_epoch(nodes[0].id())
    {
        eprintln!(
            "native_peer_restart stage=session2_miss sessions={}/{} neighbours={}/{} \
             handshakes={}/{} drops0={:?} drops1={:?}",
            nodes[0].sessions.len(),
            nodes[1].sessions.len(),
            nodes[0].neighbors.len(),
            nodes[1].neighbors.len(),
            nodes[0].handshakes.len(),
            nodes[1].handshakes.len(),
            nodes[0].stats.drop_reasons,
            nodes[1].stats.drop_reasons,
        );
        return Err(Error::Invalid("SESSION_EXPERIMENT_FAILED"));
    }
    eprintln!(
        "native_peer_restart stage=session2_post now={now} epoch={}",
        nodes[0].session_epoch(b_id).is_some()
    );
    let hops = vec![nodes[0].id(), nodes[1].id()];
    let route = nodes[0].install(hops, 60, WALL + now / 1000, now)?;
    if nodes[0].is_active(route, now) {
        return Err(Error::Invalid("PATH_ACTIVE_BEFORE_READY"));
    }
    let path_deadline = now + 2_000;
    while now < path_deadline && !nodes[0].is_active(route, now) {
        let (_, next) = rounds.poll(&mut nodes, 2)?;
        now = next;
    }
    if !nodes[0].is_active(route, now) {
        eprintln!(
            "native_peer_restart stage=path2_miss active={} source_paths={} ingress_labels={}",
            nodes[0].is_active(route, now),
            nodes[0].paths.path_count(),
            nodes[1].paths.labels.occupied(),
        );
        return Err(Error::Invalid("PATH_INSTALL_FAILED"));
    }
    eprintln!(
        "native_peer_restart stage=path2 now={now} source_paths={} ingress_labels={}",
        nodes[0].paths.path_count(),
        nodes[1].paths.labels.occupied()
    );
    let second = nodes[0].send_packet(route, &packet, 8, None, now)?;
    assert_eq!(second.len(), 1, "one unfragmented DATA frame");
    rounds.poll(&mut nodes, 0)?;
    let redelivered = nodes[1]
        .receive_ip()
        .is_some_and(|received| received.packet == packet);
    assert!(
        redelivered,
        "the same 43-byte packet must be delivered again"
    );
    eprintln!(
        "native_peer_restart stage=data2 now={now} redelivered={redelivered} sessions={}",
        nodes[1].sessions.len()
    );
    // One already committed SignedOp, resubmitted on the live plane: the refusal is the ops-table
    // check inside validation, so no worker write and no head move may follow it.
    assert!(
        nodes[1].management_ready(),
        "no commit may be in flight before the resubmission"
    );
    let head_before_submit = nodes[1]
        .management_state()
        .ok_or(Error::Invalid("NATIVE_TEST_MANAGEMENT"))?
        .head();
    let state_before_submit = std::fs::read(&state_file)?;
    let store_intact = state_before_submit == state_before;
    assert!(store_intact, "a restart must not rewrite the store");
    let code = match nodes[1].submit_config(first_op, wall, now) {
        Err(Error::Invalid(reason)) => reason,
        _ => return Err(Error::Invalid("NATIVE_TEST_RESUBMISSION_NOT_REFUSED")),
    };
    assert_eq!(code, "MANAGEMENT_OP_RESUBMITTED");
    let state_bytes_unchanged = std::fs::read(&state_file)? == state_before_submit;
    assert!(
        state_bytes_unchanged,
        "a refused resubmission writes nothing"
    );
    assert_eq!(
        nodes[1]
            .management_state()
            .ok_or(Error::Invalid("NATIVE_TEST_MANAGEMENT"))?
            .head(),
        head_before_submit,
        "a refused resubmission moves no head"
    );
    // same_fd says only that the code reuses the same permit object (a clone held across the stop);
    // it is not an SO_COOKIE or SO_NETNS_COOKIE proof, and the UDP socket itself is a new one.
    println!(
        "native_peer_restart identity=loaded loaded_bytes={} same_file={} head_before={} \
         head_after={} journal_next={} op=resubmitted code={} state_bytes_unchanged={} \
         payload={} ipv4={} wire={} old_label={} labels_cleared={} invalid_label={} \
         replay_delivered={} redelivered={} sessions_after_restart={} paths_after_restart={} \
         same_fd=code_object_only a_still_bound={} released={} store_intact={} reset=false",
        identity_after.len(),
        identity_same,
        head_before.0,
        head_after.0,
        journal_next,
        code,
        state_bytes_unchanged,
        PAYLOAD.len(),
        packet.len(),
        old.len(),
        old_label,
        labels_cleared,
        invalid_label,
        replay_delivered,
        redelivered,
        sessions_after_restart,
        paths_after_restart,
        a_still_bound,
        released,
        store_intact
    );
    Ok(())
}

/// The one Native load comparison this Source carries: two permitted peers, one Session and one
/// Path, one fixed 43-byte packet, and exactly one variable, the offered packets per second.
///
/// Six segments run A/B/B/A/A/B at 512 and 4096 offered packets per second. Each segment warms for
/// 500 ms, measures for 1000 ms and drains for at most 250 ms, all on the same Session, the same
/// Path and the same packet layout, so this is a load comparison and nothing else: no throughput or
/// latency threshold is asserted, and neither a historical Source nor the SDK is an arm. Every
/// packet leaves through `send_ip` -> `transmit_on` -> `send_udp` -> the permitted socket, arrives
/// through `poll` -> `recv_udp`, and is matched by its own segment, phase, sequence and send stamp
/// before it may enter a counter. A late packet is counted where it belongs; a send error, an
/// unmatched peer, session, path or sequence field, or any safety refusal ends the case instead of
/// becoming a sample.
#[test]
#[ignore = "requires fixed build authorization and a parent-owned isolated namespace"]
fn owned_native_peer_rate_ladder_exact() -> Result<()> {
    let scratch = Scratch::new()?;
    let ids = [
        Identity::generate()?,
        Identity::generate()?,
        Identity::generate()?,
    ];
    let network = network_id(&ids[0].public());
    let [permit_a, permit_b] = peer_permits(&ids)?;
    let [a, b, _reserved] = ids;
    let (a_id, b_id) = (a.id(), b.id());
    let authority = Identity::generate()?;
    let (ticket_a, ticket_b) = (
        peer_ticket(network, a.public(), &authority)?,
        peer_ticket(network, b.public(), &authority)?,
    );
    let a_mesh: SocketAddr = "11.0.0.1:47817".parse().unwrap();
    let b_mesh: SocketAddr = "11.0.0.2:47819".parse().unwrap();
    let mut nodes = vec![
        bind_peer(
            &scratch,
            &authority,
            "a-sequence",
            a,
            ticket_a.clone(),
            a_mesh,
            permit_a,
        )?,
        bind_peer(
            &scratch,
            &authority,
            "b-sequence",
            b,
            ticket_b.clone(),
            b_mesh,
            permit_b,
        )?,
    ];
    // Both sides hold the other's Ticket, so the locally configured tuple alone reaches
    // NeighborAuth; no discovery, mapping or DHT role takes part anywhere in this case.
    nodes[0].admit_member_ticket(ticket_b, WALL, 0)?;
    nodes[1].admit_member_ticket(ticket_a, WALL, 0)?;
    nodes[0].add_peer(b_id, vec![b_mesh])?;
    nodes[1].add_peer(a_id, vec![a_mesh])?;
    nodes[0].begin_neighbor_at(b_id, b_mesh, WALL, 0)?;
    let mut rounds = Rounds::new();
    await_neighbor(
        &mut nodes,
        &mut rounds,
        0,
        1,
        "neighbor authentication deadline",
    )?;
    // The two declared mesh tuples are really owned by these Nodes for the whole ladder, so no
    // packet of this case can have left or arrived through another socket.
    assert!(
        UdpSocket::bind(a_mesh).is_err(),
        "the source tuple must stay bound"
    );
    assert!(
        UdpSocket::bind(b_mesh).is_err(),
        "the peer tuple must stay bound"
    );
    let root = crate::identity::create(&scratch.0.join("governance-key"))?;
    let root_public = root.public();
    let operations = data_operations(&root, network, a_id, b_id)?;
    let (wall, now) = rounds.poll(&mut nodes, 0)?;
    nodes[1].enable_management(
        crate::management::Config {
            state_file: scratch.0.join("management-b"),
            governance_public: root_public,
            epoch: 1,
            realm: [1; 16],
            initialize: true,
        },
        Some(root),
        wall,
        now,
    )?;
    commit_operations(&mut nodes, 1, &operations, wall, now)?;
    await_address_view(
        &mut nodes,
        1,
        &mut rounds,
        "management address publication deadline",
    )?;
    let (_, base_now) = rounds.poll(&mut nodes, 0)?;
    // One explicit local direct edge, the same single public call `experiment::setup` makes for a
    // direct edge; every transport, ACL and HopAuth check still runs on the real peer.
    nodes[0].set_route(b_id, b_id)?;
    crate::experiment::session(&mut nodes, 0, 1, base_now)?;
    let route = crate::experiment::path(&mut nodes, &[0, 1], base_now)?;
    let epoch = nodes[0]
        .session_epoch(b_id)
        .ok_or(Error::Invalid("NATIVE_PEER_PERF_SESSION"))?;
    assert_eq!(nodes[1].session_epoch(a_id), Some(epoch));
    let transport = nodes[0].path_transport(route, false, base_now)?;
    assert_eq!(transport.remote_addr, b_mesh);
    assert_eq!(transport.epoch, epoch);
    assert_eq!(transport.socket, 0);
    assert!(nodes[0].neighbor_epoch(b_id).is_some());
    assert_eq!(nodes[0].neighbor_epoch(b_id), nodes[1].neighbor_epoch(a_id));
    // No discovery worker exists, so no worker traffic can be mixed into any counter below.
    assert!(nodes[0].discovery.is_none() && nodes[1].discovery.is_none());
    assert_eq!(nodes[0].session_count(), 1);
    assert_eq!(nodes[1].session_count(), 1);
    let ladder = Ladder {
        route,
        base_now,
        started: Instant::now(),
    };
    let mut totals = Totals::default();
    for (index, (arm, rate)) in PERF_ARMS.into_iter().zip(PERF_RATES).enumerate() {
        perf_segment(&mut nodes, &ladder, index as u8 + 1, arm, rate, &mut totals)?;
    }
    // The same Session and Path carried all six segments; nothing was renegotiated between arms.
    assert_eq!(nodes[0].session_epoch(b_id), Some(epoch));
    assert_eq!(nodes[1].session_epoch(a_id), Some(epoch));
    assert_eq!(nodes[0].session_count(), 1);
    assert_eq!(nodes[1].session_count(), 1);
    assert!(nodes[0].is_active(
        route,
        base_now.saturating_add(millis(ladder.started.elapsed()))
    ));
    assert!(
        UdpSocket::bind(b_mesh).is_err(),
        "the peer tuple must still be bound"
    );
    let received = totals.received.saturating_add(totals.drain_received);
    let in_flight = totals
        .sent_ok
        .checked_sub(received)
        .ok_or(Error::Invalid("NATIVE_PEER_PERF_RECEIVED_EXCEEDS_SENT"))?;
    // The arms and rates are the very arrays the loop above ran, so a changed ladder can never print
    // the old plan; the harness anchors the exact plan it approved.
    let arms = PERF_ARMS.join(",");
    let rates = PERF_RATES
        .iter()
        .map(u64::to_string)
        .collect::<Vec<_>>()
        .join(",");
    let delivered_wire_bytes = received.saturating_mul(PERF_WIRE_LEN as u64);
    // The send-error and output-limited fields are structural: any such failure ends the case
    // above, so this line exists only for a run that saw none of them.
    println!(
        "native_peer_perf_summary segments={PERF_SEGMENTS} arms={arms} rates={rates} \
         send_errors=0 output_limited=0 attempted={} sent_ok={} received={} \
         in_flight_or_loss={} missed_slots={} payload_bytes={} inner_ip_bytes={} wire_bytes={} \
         delivered_wire_bytes={delivered_wire_bytes} measured_ms={} rss_bytes=null \
         rss=not_measured warmup_late={}",
        totals.attempted,
        totals.sent_ok,
        received,
        in_flight,
        totals.missed_slots,
        PERF_PAYLOAD_LEN,
        PERF_IP_LEN,
        PERF_WIRE_LEN,
        totals.measured_ms,
        totals.warmup_late,
    );
    drop(nodes);
    for address in [a_mesh, b_mesh] {
        UdpSocket::bind(address)?;
    }
    Ok(())
}

/// Offline: the pacer hands out at most one slot per turn, counts what a slow loop skipped and
/// never replays it as a burst. No socket, permit, namespace or clock source is involved.
#[test]
fn pacer_counts_missed_slots_and_never_replays_them() -> Result<()> {
    let mut pacer = Pacer::new(1_000);
    let mut sent = 0u64;
    for elapsed_us in [0u64, 0, 500, 999, 1_000, 1_000, 1_500, 5_500, 6_499, 6_500] {
        if pacer.tick(elapsed_us) {
            sent += 1;
        }
    }
    assert_eq!(sent, 4, "one send per due slot, never a catch-up burst");
    assert_eq!(
        pacer.missed, 3,
        "the three skipped slots are missed, not resent"
    );
    let mut slow = Pacer::new(512);
    assert!(slow.tick(0));
    assert!(!slow.tick(1_953), "still inside the first 512 pps slot");
    assert!(slow.tick(1_954), "the next due slot sends once");
    assert_eq!(slow.missed, 0);
    assert!(
        slow.tick(10_000),
        "a stalled loop sends one packet, not five"
    );
    assert_eq!(
        slow.missed, 3,
        "the slots that elapsed are recorded once each"
    );
    // A window-local pacer starts at its own zero, so the 500 ms warmup that came before it is not
    // a missed slot; feeding it the segment clock instead books 2048 phantom misses at 4096 pps.
    let mut window = Pacer::new(4096);
    assert!(window.tick(0));
    assert_eq!(
        window.missed, 0,
        "a window's first due slot is never a miss"
    );
    let mut offset = Pacer::new(4096);
    assert!(offset.tick(500_000));
    assert_eq!(
        offset.missed, 2_048,
        "the segment clock, not the window clock, would book the warmup"
    );
    // One measured second of due slots, caught by a loop slower than the offered rate.
    let mut second = Pacer::new(512);
    let mut due = 0u64;
    let mut now_us = 0u64;
    while now_us < 1_000_000 {
        if second.tick(now_us) {
            due += 1;
        }
        now_us += 500;
    }
    assert_eq!(due, 512);
    assert_eq!(second.missed, 0, "no phantom misses inside one window");
    Ok(())
}

/// Offline: the same arithmetic the ladder uses yields one monotonic Node clock across six segments,
/// so the per-segment reset that starved the Node's own byte buckets fails here first. No socket,
/// permit, namespace or fake Node is involved.
#[test]
fn ladder_clock_never_moves_backwards_across_six_segments() -> Result<()> {
    let started = Instant::now();
    let ladder = Ladder {
        route: [0; 16],
        base_now: 0,
        started,
    };
    let segment_ms = PERF_WARMUP_MS + PERF_MEASURE_MS + PERF_DRAIN_MS;
    let mut bases = Vec::new();
    let mut previous_end = ladder.now(started);
    for segment in 0..PERF_SEGMENTS {
        let at = started + Duration::from_millis(segment as u64 * segment_ms);
        let base = ladder.now(at);
        let end = ladder.now(at + Duration::from_millis(segment_ms));
        assert_eq!(
            base,
            segment as u64 * segment_ms,
            "segment {segment} starts where the ladder clock already is"
        );
        assert!(base >= previous_end, "segment {segment} rewound the clock");
        assert!(end > base, "segment {segment} never advanced");
        bases.push(base);
        previous_end = end;
    }
    assert_eq!(bases, vec![0, 1_750, 3_500, 5_250, 7_000, 8_750]);
    assert!(bases.windows(2).all(|pair| pair[1] > pair[0]));
    Ok(())
}

/// Offline: the packet keeps its exact 43 inner bytes and 87 wire bytes, every tag round-trips, a
/// packet is attributed to the window that sent it, and the percentiles only ever describe real
/// samples. No socket, permit or namespace is involved.
#[test]
fn perf_packets_are_fixed_and_attributed_to_their_own_window() -> Result<()> {
    let packet = perf_packet(3, PERF_MEASURE, 7, 1_234)?;
    assert_eq!(packet.len(), PERF_IP_LEN);
    assert_eq!(packet.len() + 44, PERF_WIRE_LEN);
    assert_eq!(packet.len(), 43);
    assert_eq!(perf_fields(&packet)?, (3, PERF_MEASURE, 7, 1_234));
    for offset in [0usize, 20, 40] {
        let mut corrupt = packet.clone();
        corrupt[offset] ^= 0x80;
        assert!(
            perf_fields(&corrupt).is_err(),
            "byte {offset} accepted a change"
        );
    }
    let mut short = packet.clone();
    short.pop();
    assert!(perf_fields(&short).is_err());
    let mut wide = packet;
    wide.push(0);
    assert!(perf_fields(&wide).is_err());
    // Only the window that sent a packet may count it; a warmup packet delivered later is
    // disclosed instead, and anything else is contamination.
    assert_eq!(ownership(PERF_WARMUP, PERF_WARMUP), Ownership::Owned);
    assert_eq!(ownership(PERF_MEASURE, PERF_MEASURE), Ownership::Owned);
    assert_eq!(ownership(PERF_MEASURE, PERF_DRAIN), Ownership::Owned);
    assert_eq!(ownership(PERF_WARMUP, PERF_MEASURE), Ownership::WarmupLate);
    assert_eq!(ownership(PERF_WARMUP, PERF_DRAIN), Ownership::WarmupLate);
    assert_eq!(ownership(PERF_MEASURE, PERF_WARMUP), Ownership::Foreign);
    assert_eq!(ownership(PERF_DRAIN, PERF_MEASURE), Ownership::Foreign);
    let mut samples = Samples::new();
    assert_eq!(samples.percentiles(), (None, None));
    samples.values = (1..=100u64).collect();
    assert_eq!(samples.percentiles(), (Some(50), Some(95)));
    samples.values = vec![7];
    assert_eq!(samples.percentiles(), (Some(7), Some(7)));
    samples.received(9, Instant::now());
    assert_eq!(samples.values, vec![7], "a foreign sequence adds no sample");
    let mut samples = Samples::new();
    for sequence in 0..300u16 {
        let at = Instant::now();
        samples.sent(sequence, at);
        samples.received(sequence, at);
    }
    assert_eq!(samples.values.len(), PERF_SAMPLE_CAP);
    assert!(samples.pending.is_empty());
    Ok(())
}

/// One controller step of the interface flip: the payload asks, the namespace init acts and
/// read-backs, and only then this returns. Exactly one decimal step number and a newline is sent;
/// the acknowledgement must name the same step with a zero exit status.
fn flip_step(step: u8) -> Result<()> {
    let request = flip_fd("BEE_NATIVE_FLIP_REQ_FD")?;
    let ack = flip_fd("BEE_NATIVE_FLIP_ACK_FD")?;
    let line = format!("{step}\n");
    // SAFETY: the descriptor is an inherited pipe write end and the buffer is valid for its length.
    let written = unsafe { libc::write(request, line.as_ptr().cast(), line.len()) };
    if written != line.len() as isize {
        return Err(Error::Invalid("NATIVE_FLIP_REQUEST_IO"));
    }
    let mut buffer = [0u8; 64];
    let mut filled = 0usize;
    while filled < buffer.len() && !buffer[..filled].contains(&b'\n') {
        // SAFETY: the descriptor is an inherited pipe read end and the buffer is writable.
        let read = unsafe {
            libc::read(
                ack,
                buffer[filled..].as_mut_ptr().cast(),
                buffer.len() - filled,
            )
        };
        if read <= 0 {
            return Err(Error::Invalid("NATIVE_FLIP_ACK_IO"));
        }
        filled += read as usize;
    }
    if &buffer[..filled] != format!("{step} 0\n").as_bytes() {
        return Err(Error::Invalid("NATIVE_FLIP_ACK"));
    }
    Ok(())
}

fn flip_fd(name: &str) -> Result<i32> {
    std::env::var(name)
        .ok()
        .and_then(|value| value.parse::<i32>().ok())
        .filter(|fd| *fd >= 0)
        .ok_or(Error::Invalid("NATIVE_FLIP_REQUEST_FD"))
}

/// Announce that the payload holds a live Native path, so the supervisor may act on the namespace.
/// Nothing is flipped before this line reaches it.
fn flip_armed() -> Result<()> {
    let fd = flip_fd("BEE_NATIVE_LIFECYCLE_ARMED_FD")?;
    let line = b"armed\n";
    // SAFETY: the descriptor is an inherited pipe write end and the buffer is valid for its length.
    let written = unsafe { libc::write(fd, line.as_ptr().cast(), line.len()) };
    if written != line.len() as isize {
        return Err(Error::Invalid("NATIVE_FLIP_ARMED_IO"));
    }
    Ok(())
}

/// The payload's own actor facts: no capability in any of the five sets and `NoNewPrivs=1`, read
/// from this running process instead of printed as a constant.
fn assert_payload_actor() -> Result<()> {
    let status = std::fs::read_to_string("/proc/thread-self/status")
        .map_err(|_| Error::Invalid("NATIVE_FLIP_PAYLOAD_ACTOR"))?;
    for key in ["CapInh:", "CapPrm:", "CapEff:", "CapBnd:", "CapAmb:"] {
        let line = status
            .lines()
            .find(|line| line.starts_with(key))
            .ok_or(Error::Invalid("NATIVE_FLIP_PAYLOAD_ACTOR"))?;
        if line[key.len()..].trim() != "0000000000000000" {
            return Err(Error::Invalid("NATIVE_FLIP_PAYLOAD_ACTOR"));
        }
    }
    if status
        .lines()
        .find(|line| line.starts_with("NoNewPrivs:"))
        .map(|line| line["NoNewPrivs:".len()..].trim())
        != Some("1")
    {
        return Err(Error::Invalid("NATIVE_FLIP_PAYLOAD_ACTOR"));
    }
    Ok(())
}

/// The declared interface really changes under a live Native pair: one down/up of `lo` and one
/// removal/restoration of the peer's declared alias, both driven from the namespace init.
///
/// F1 proves the permit and the socket survive a missing route: the send fails with exactly
/// `Error::Io(ENETUNREACH)` (the errno a real `lo` down produces for a local/connected route), no
/// permit or socket state changes, and the same Session, Path and packet deliver again once the
/// link is up. F2 proves a declared-address loss closes the peer for good: the topology refusal is
/// `NATIVE_FIXTURE_INTERFACE`, every later call is `NATIVE_CLOSED`, and restoring the alias does not
/// revive it. This case never rebuilds the peer; asymmetric reconnection stays the subject of
/// `owned_native_peer_asymmetric_restart_exact`.
#[test]
#[ignore = "requires fixed build authorization and a parent-owned isolated namespace"]
fn owned_native_peer_interface_flip() -> Result<()> {
    // 20 bytes of IPv4 header plus these 23 bytes: the 43-byte packet this case sends.
    const PAYLOAD: &[u8; 23] = b"native interface packet";
    // The payload's own actor facts, before it asks the supervisor for anything.
    assert_payload_actor()?;
    let scratch = Scratch::new()?;
    let ids = [
        Identity::generate()?,
        Identity::generate()?,
        Identity::generate()?,
    ];
    let network = network_id(&ids[0].public());
    let [permit_a, permit_b] = peer_permits(&ids)?;
    let [a, b, _reserved] = ids;
    let (a_id, b_id) = (a.id(), b.id());
    let authority = Identity::generate()?;
    let (ticket_a, ticket_b) = (
        peer_ticket(network, a.public(), &authority)?,
        peer_ticket(network, b.public(), &authority)?,
    );
    let a_mesh: SocketAddr = "11.0.0.1:47817".parse().unwrap();
    let b_mesh: SocketAddr = "11.0.0.2:47819".parse().unwrap();
    let mut nodes = vec![
        bind_peer(
            &scratch,
            &authority,
            "a-sequence",
            a,
            ticket_a.clone(),
            a_mesh,
            permit_a,
        )?,
        bind_peer(
            &scratch,
            &authority,
            "b-sequence",
            b,
            ticket_b.clone(),
            b_mesh,
            permit_b,
        )?,
    ];
    // Both sides hold the other's Ticket, so the locally configured tuple alone reaches
    // NeighborAuth; no discovery, mapping or DHT role takes part anywhere in this case.
    nodes[0].admit_member_ticket(ticket_b, WALL, 0)?;
    nodes[1].admit_member_ticket(ticket_a, WALL, 0)?;
    nodes[0].add_peer(b_id, vec![b_mesh])?;
    nodes[1].add_peer(a_id, vec![a_mesh])?;
    nodes[0].begin_neighbor_at(b_id, b_mesh, WALL, 0)?;
    let mut rounds = Rounds::new();
    await_neighbor(
        &mut nodes,
        &mut rounds,
        0,
        1,
        "neighbor authentication deadline",
    )?;
    let root = crate::identity::create(&scratch.0.join("governance-key"))?;
    let root_public = root.public();
    let operations = data_operations(&root, network, a_id, b_id)?;
    let (wall, now) = rounds.poll(&mut nodes, 0)?;
    nodes[1].enable_management(
        crate::management::Config {
            state_file: scratch.0.join("management-b"),
            governance_public: root_public,
            epoch: 1,
            realm: [1; 16],
            initialize: true,
        },
        Some(root),
        wall,
        now,
    )?;
    commit_operations(&mut nodes, 1, &operations, wall, now)?;
    await_address_view(
        &mut nodes,
        1,
        &mut rounds,
        "management address publication deadline",
    )?;
    // One explicit local direct edge, the same single public call `experiment::setup` makes for a
    // direct edge; every transport, ACL and HopAuth check still runs on the real peer.
    nodes[0].set_route(b_id, b_id)?;
    let (_, now) = rounds.poll(&mut nodes, 0)?;
    crate::experiment::session(&mut nodes, 0, 1, now)?;
    let route = crate::experiment::path(&mut nodes, &[0, 1], now)?;
    let epoch = nodes[0]
        .session_epoch(b_id)
        .ok_or(Error::Invalid("NATIVE_FLIP_SESSION"))?;
    assert_eq!(nodes[1].session_epoch(a_id), Some(epoch));
    let packet = crate::experiment::ipv4(PAYLOAD);
    assert_eq!(packet.len(), PERF_IP_LEN);

    // Baseline: one real DATA frame delivered over the real managed path.
    let (_, now) = rounds.poll(&mut nodes, 0)?;
    let first = nodes[0].send_ip(route, &packet, 8, None, now)?;
    assert_eq!(first.len(), PERF_WIRE_LEN);
    let counter_before = mesh_wire::DataHeader::decode(&first)?.counter;
    rounds.poll(&mut nodes, 0)?;
    assert!(
        nodes[1]
            .receive_ip()
            .is_some_and(|received| received.packet == packet)
    );
    let head_before = nodes[1]
        .management_state()
        .ok_or(Error::Invalid("NATIVE_FLIP_MANAGEMENT"))?
        .head();
    let noise_before = nodes[0].stats.noise_started;
    let sockets_before = nodes[0].sockets.len();
    let addresses_before = nodes[0].addresses()?;

    // The payload arms only now, with a live Session, Path and one delivered frame, so the
    // supervisor never changes the namespace before the pair is actually using it.
    flip_armed()?;

    // F1, down: the declared tuple and the permit are still valid, only the kernel route is gone.
    flip_step(1)?;
    if !nodes[0]
        .native
        .as_ref()
        .is_some_and(|permit| permit.check().is_ok())
    {
        return Err(Error::Invalid("NATIVE_FLIP_PERMIT_WHILE_DOWN"));
    }
    assert_eq!(nodes[0].sockets.len(), sockets_before);
    assert_eq!(nodes[0].addresses()?, addresses_before);
    let (_, now) = rounds.poll(&mut nodes, 0)?;
    let errno = match nodes[0].send_ip(route, &packet, 8, None, now) {
        Ok(_) => return Err(Error::Invalid("NATIVE_FLIP_DOWN_SEND_SUCCEEDED")),
        Err(Error::Io(error)) => error.raw_os_error().unwrap_or(0),
        Err(_) => return Err(Error::Invalid("NATIVE_FLIP_DOWN_SEND_KIND")),
    };
    if errno != libc::ENETUNREACH {
        return Err(Error::Invalid("NATIVE_FLIP_DOWN_ERRNO"));
    }
    // The refused send closes nothing: the same permit and the same socket are still there.
    let permit_after_send = if nodes[0]
        .native
        .as_ref()
        .is_some_and(|permit| permit.check().is_ok())
    {
        "valid"
    } else {
        "closed"
    };
    if permit_after_send != "valid" {
        return Err(Error::Invalid("NATIVE_FLIP_PERMIT_AFTER_FAILURE"));
    }
    assert_eq!(nodes[0].sockets.len(), sockets_before);

    // F1, up: the same Session, Path and packet deliver again and the counter keeps increasing.
    flip_step(2)?;
    let (_, now) = rounds.poll(&mut nodes, 0)?;
    let recovered = nodes[0].send_ip(route, &packet, 8, None, now)?;
    let wire = recovered.len();
    if wire != PERF_WIRE_LEN {
        return Err(Error::Invalid("UNEXPECTED_DATA_FRAME_LENGTH"));
    }
    let counter_advanced = mesh_wire::DataHeader::decode(&recovered)?.counter > counter_before;
    if !counter_advanced {
        return Err(Error::Invalid("NATIVE_FLIP_COUNTER_REWOUND"));
    }
    rounds.poll(&mut nodes, 0)?;
    let delivered = nodes[1]
        .receive_ip()
        .ok_or(Error::Invalid("NATIVE_FLIP_UP_NO_DELIVERY"))?;
    assert_eq!(delivered.packet, packet);
    assert_eq!(
        (delivered.socket, delivered.peer, delivered.ingress),
        (0, a_id, a_id)
    );
    assert_eq!(delivered.epoch, epoch);
    assert_eq!(nodes[0].session_epoch(b_id), Some(epoch));
    assert_eq!(nodes[0].session_count(), 1);
    assert_eq!(nodes[1].session_count(), 1);
    // No migration, no rebinding: the recovered path is the original one.
    assert_eq!(nodes[0].resources().rebind_candidates, 0);
    assert_eq!(nodes[1].resources().rebind_candidates, 0);
    assert_eq!(nodes[0].resources().rebind_selected, 0);
    let head_after = nodes[1]
        .management_state()
        .ok_or(Error::Invalid("NATIVE_FLIP_MANAGEMENT"))?
        .head();
    if head_after != head_before {
        return Err(Error::Invalid("NATIVE_FLIP_HEAD_MOVED"));
    }
    let noise_unchanged = nodes[0].stats.noise_started == noise_before;
    if !noise_unchanged {
        return Err(Error::Invalid("NATIVE_FLIP_NOISE_CHANGED"));
    }

    // F2: the peer's declared alias disappears. That is a topology refusal, not a route failure, so
    // the permit closes and every later call is refused for good.
    flip_step(3)?;
    let topology = nodes[1]
        .native
        .as_ref()
        .ok_or(Error::Invalid("NATIVE_FLIP_PERMIT"))?
        .check();
    if !matches!(topology, Err(Error::Invalid("NATIVE_FIXTURE_INTERFACE"))) {
        return Err(Error::Invalid("NATIVE_FLIP_ALIAS_REFUSAL"));
    }
    let (wall, now) = rounds.instant();
    match nodes[1].poll(wall, now) {
        Err(Error::Invalid("NATIVE_CLOSED")) => {}
        _ => return Err(Error::Invalid("NATIVE_FLIP_CLOSED_EXPECTED")),
    }
    assert!(nodes[1].sockets.is_empty());
    assert!(nodes[1].native.is_some());
    assert!(
        nodes[1]
            .native
            .as_ref()
            .is_some_and(|permit| permit.core().check().is_err())
    );
    assert!(nodes[1].session_epoch(a_id).is_none());

    // Restoring the alias is maintenance, not reconciliation: the closed peer stays closed.
    flip_step(4)?;
    match nodes[1].poll(wall, now) {
        Err(Error::Invalid("NATIVE_CLOSED")) => {}
        _ => return Err(Error::Invalid("NATIVE_FLIP_REVIVED")),
    }
    assert!(nodes[1].sockets.is_empty());
    // Only now is the address back, so binding the exact tuple proves the closed peer released it:
    // while the alias was deleted the same bind would fail with EADDRNOTAVAIL for another reason.
    assert!(
        UdpSocket::bind(b_mesh).is_ok(),
        "the closed peer's tuple must be free"
    );
    // The healthy source was never touched by the peer's closure.
    assert!(
        nodes[0]
            .native
            .as_ref()
            .is_some_and(|permit| permit.check().is_ok())
    );
    assert_eq!(nodes[0].session_epoch(b_id), Some(epoch));
    assert_eq!(nodes[0].sockets.len(), sockets_before);

    println!(
        "native_peer_flip baseline=1 down=ENETUNREACH errno={errno} \
         permit_after_send={permit_after_send} up=recovered wire={wire} \
         counter_advanced={counter_advanced} alias=NATIVE_FIXTURE_INTERFACE \
         closed=NATIVE_CLOSED revived=false head_before={} head_after={} \
         rebind_candidates=0 noise_unchanged={noise_unchanged} payload_caps=zero nnp=1",
        head_before.0, head_after.0,
    );
    // Both tuples are released with their owners, and the reserved port is untouched.
    drop(nodes);
    for address in [a_mesh, b_mesh] {
        UdpSocket::bind(address)?;
    }
    Ok(())
}
