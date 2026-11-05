//! Real Native Peer discovery, run only in the parent's owned isolated namespace.
use super::{Scratch, protected_key, protected_seeds};
use crate::{
    Node,
    connectivity::DiscoverySeeds,
    permit::{HostPermit, fixture_build_authority},
};
use mainline::{Dht, Id};
use mesh_core::{
    Error, Result,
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
use std::{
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
        .zip([Host::Local, Host::Work, Host::Archlinux30])
        .map(|(id, host)| HostBinding {
            host,
            public_key: id.public(),
            group: Group::Local,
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
        let host = if which == 0 { Host::Local } else { Host::Work };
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
                    host,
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
        .zip([Host::Local, Host::Work, Host::Archlinux30])
        .map(|(id, host)| HostBinding {
            host,
            public_key: id.public(),
            group: Group::Local,
        })
        .collect();
    let user = anchor("BEE_NATIVE_HOST_USERNS")?;
    let net = anchor("BEE_NATIVE_HOST_NETNS")?;
    let make = |which: usize| -> Result<HostPermit> {
        let (local, peer, local_port, peer_port, peer_host) = if which == 0 {
            ("11.0.0.1", "11.0.0.2", 47817, 47819, Host::Work)
        } else {
            ("11.0.0.2", "11.0.0.1", 47819, 47817, Host::Local)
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
/// `M8` binding and store, and its sequence journal. The refusal is the label lookup, which runs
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
    let sequence_b = scratch.0.join("b-sequence");
    let bind = |identity, ticket, address, permit, sequence: &str| {
        Node::bind_native_member(
            identity,
            crate::enrollment::Config {
                ticket,
                authorities: vec![authority.public()],
                sequence_file: scratch.0.join(sequence),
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
        bind(b, ticket_b.clone(), b_mesh, permit_b.clone(), "b-sequence")?,
    ];
    let started = Instant::now();
    // One bounded poll round whose logical clock never rewinds: `add` paces it forward when a stage
    // needs budget the real elapsed time has not produced yet.
    let mut clock = 0u64;
    let mut poll_all = |nodes: &mut Vec<Node>, add: u64| -> Result<(u64, u64)> {
        clock = clock
            .max(started.elapsed().as_millis() as u64)
            .saturating_add(add);
        let wall = WALL.saturating_add(clock / 1000);
        for _ in 0..16 {
            for node in nodes.iter_mut() {
                node.poll(wall, clock)?;
            }
        }
        Ok((wall, clock))
    };
    // Both sides hold the other's Ticket, so the locally configured tuple alone reaches
    // NeighborAuth; no discovery, mapping or DHT role takes part anywhere in this case.
    nodes[0].admit_member_ticket(ticket_b.clone(), WALL, 0)?;
    nodes[1].admit_member_ticket(ticket_a.clone(), WALL, 0)?;
    nodes[0].add_peer(b_id, vec![b_mesh])?;
    nodes[1].add_peer(a_id, vec![a_mesh])?;
    nodes[0].begin_neighbor_at(b_id, b_mesh, WALL, 0)?;
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        poll_all(&mut nodes, 0)?;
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
    // The smallest committed state that makes real DATA pass both directions: members, one member
    // pool, both static addresses and the two ACL rules. No connectivity policy is committed here,
    // because this case starts neither the DHT nor a mapping role.
    let key_path = scratch.0.join("governance-key");
    let root = crate::identity::create(&key_path)?;
    let root_public = root.public();
    let actions = vec![
        Action::AddMember(AddMember {
            node: a_id,
            expires: WALL + 3600,
            relay: true,
            data: true,
        }),
        Action::AddMember(AddMember {
            node: b_id,
            expires: WALL + 3600,
            relay: true,
            data: true,
        }),
        Action::PutAclRule(PutAclRule {
            rule: [21; 16],
            subject: a_id,
            resource: node_resource(&b_id),
            effect: Effect::Allow,
            valid_until: WALL + 3600,
        }),
        Action::PutAclRule(PutAclRule {
            rule: [22; 16],
            subject: b_id,
            resource: node_resource(&a_id),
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
            node: a_id,
            address: "10.0.0.1".parse().unwrap(),
            kind: ClaimKind::Static,
            generation: 1,
            valid_until: WALL + 3600,
        }),
        Action::ReserveAddress(ReserveAddress {
            claim: [2; 32],
            realm: [1; 16],
            pool: [41; 16],
            node: b_id,
            address: "10.0.0.2".parse().unwrap(),
            kind: ClaimKind::Static,
            generation: 1,
            valid_until: WALL + 3600,
        }),
    ];
    let operations: Vec<_> = actions
        .into_iter()
        .enumerate()
        .map(|(i, action)| {
            Op::signed(
                &root,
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
        .collect::<Result<_>>()?;
    let (wall, now) = poll_all(&mut nodes, 0)?;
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
    let deadline = Instant::now() + Duration::from_secs(25);
    for (index, operation) in operations.iter().enumerate() {
        nodes[1].submit_config(operation.clone(), wall, now)?;
        loop {
            for node in &mut nodes {
                node.poll(wall, now)?;
            }
            if nodes[1].management_ready()
                && nodes[1]
                    .management_state()
                    .is_some_and(|state| state.head().0 == index as u64 + 1)
            {
                break;
            }
            assert!(Instant::now() < deadline, "management commit deadline");
            std::thread::sleep(Duration::from_millis(2));
        }
    }
    // A static claim is materialized through Proposed -> Tentative -> Active, so wait for the real
    // view instead of assuming the commit alone published an address.
    let deadline = Instant::now() + Duration::from_secs(25);
    loop {
        poll_all(&mut nodes, 0)?;
        if nodes[1].management_ready()
            && nodes[1]
                .address_view()
                .is_some_and(|view| view.entries.len() == 2)
        {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "management address publication deadline"
        );
        std::thread::sleep(Duration::from_millis(2));
    }
    let (_, now) = poll_all(&mut nodes, 0)?;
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
    poll_all(&mut nodes, 0)?;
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
    // Drop is the whole shutdown: the Node owns the M8 plane, so its worker thread, the store, the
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
    let (wall, now) = poll_all(&mut nodes, 1000)?;
    nodes.push(Node::bind_native_member(
        b_loaded,
        crate::enrollment::Config {
            ticket: ticket_b.clone(),
            authorities: vec![authority.public()],
            sequence_file: sequence_b.clone(),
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
        "the persisted M8 binding must load"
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
    let deadline = Instant::now() + Duration::from_secs(25);
    loop {
        poll_all(&mut nodes, 0)?;
        if nodes[1].management_ready()
            && nodes[1]
                .address_view()
                .is_some_and(|view| view.entries.len() == 2)
        {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "restored management view deadline"
        );
        std::thread::sleep(Duration::from_millis(2));
    }
    // Re-prove reachability of both tuples and the Hop epoch, so the replay below reaches the label
    // lookup on a genuinely validated tuple instead of failing as an unknown endpoint.
    nodes[1].add_peer(a_id, vec![a_mesh])?;
    nodes[0].begin_neighbor_at(b_id, b_mesh, wall, now)?;
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        poll_all(&mut nodes, 0)?;
        let epoch = nodes[0].neighbor_epoch(b_id);
        if epoch.is_some() && epoch == nodes[1].neighbor_epoch(a_id) {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "second neighbor authentication deadline"
        );
        std::thread::sleep(Duration::from_millis(2));
    }
    assert_eq!(nodes[1].sessions.len(), 0, "no Session before the replay");
    assert_eq!(nodes[1].paths.path_count(), 0, "no Path before the replay");
    let (wall, now) = poll_all(&mut nodes, 1000)?;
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
    crate::experiment::session(&mut nodes, 0, 1, now)?;
    eprintln!(
        "native_peer_restart stage=session2_post now={now} epoch={}",
        nodes[0].session_epoch(b_id).is_some()
    );
    let route = crate::experiment::path(&mut nodes, &[0, 1], now)?;
    eprintln!(
        "native_peer_restart stage=path2 now={now} source_paths={} ingress_labels={}",
        nodes[0].paths.path_count(),
        nodes[1].paths.labels.occupied()
    );
    let second = nodes[0].send_packet(route, &packet, 8, None, now)?;
    assert_eq!(second.len(), 1, "one unfragmented DATA frame");
    poll_all(&mut nodes, 0)?;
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
    assert_eq!(code, "M8_OP_RESUBMITTED");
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
