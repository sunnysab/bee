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
    identity::{Identity, network_id},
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
