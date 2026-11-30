//! Real DHT-only checks, run only inside the parent's owned isolated namespace.
use crate::native::dht::{IoStatus, NativeDhtIo};
use crate::permit::{HostPermit, fixture_build_authority};
use bee_core::{
    Error, Result,
    identity::{Identity, network_id},
    native::{
        Endpoint, Group, Host, HostBinding, Interface, Limits, Listener, Protocol, Source, Spec,
    },
};
use mainline::{DatagramIo, Dht, Id};
use std::net::{IpAddr, SocketAddr, SocketAddrV4, UdpSocket};
use std::sync::Arc;
use std::time::{Duration, Instant};

fn anchor(name: &str) -> Result<u64> {
    let value = std::env::var(name).map_err(|_| Error::Invalid("NATIVE_TEST_ANCHOR"))?;
    let value = value
        .parse::<u64>()
        .map_err(|_| Error::Invalid("NATIVE_TEST_ANCHOR"))?;
    if value == 0 {
        return Err(Error::Invalid("NATIVE_TEST_ANCHOR"));
    }
    Ok(value)
}

fn fixture(control_objects_per_second: u16) -> Result<(Spec, HostPermit, [Identity; 3])> {
    let build = fixture_build_authority()?;
    if !build.public_dht {
        return Err(Error::Invalid("NATIVE_TEST_DHT_ROLE"));
    }
    let identities = [
        Identity::generate()?,
        Identity::generate()?,
        Identity::generate()?,
    ];
    let hosts = [
        Host::new("local").unwrap(),
        Host::new("work").unwrap(),
        Host::new("archlinux30").unwrap(),
    ];
    // SAFETY: the static interface name is NUL-terminated and lives through the call.
    let index = unsafe { libc::if_nametoindex(c"lo".as_ptr()) };
    if index == 0 {
        return Err(Error::Invalid("NATIVE_TEST_LOOPBACK"));
    }
    let local: IpAddr = "11.0.0.1".parse().unwrap();
    let mesh: SocketAddr = "11.0.0.1:47817".parse().unwrap();
    let dht: SocketAddr = "11.0.0.1:47821".parse().unwrap();
    let sources: Vec<Source> = ["11.0.0.1", "11.0.0.2", "11.0.0.3"]
        .into_iter()
        .map(|ip| Source {
            network: ip.parse().unwrap(),
            prefix: 32,
        })
        .collect();
    let spec = Spec {
        network_id: network_id(&identities[0].public()),
        local_node_id: identities[0].id(),
        pins: Some(build.pins),
        created_at: Some(build.created_at),
        expires_at: Some(build.expires_at),
        hosts: identities
            .iter()
            .zip(hosts)
            .map(|(identity, host)| HostBinding {
                host,
                public_key: identity.public(),
                group: Group::new("local").unwrap(),
            })
            .collect(),
        interfaces: vec![Interface {
            name: "lo".into(),
            index,
            addresses: vec![local],
        }],
        allowed_endpoints: [mesh, dht]
            .into_iter()
            .map(|address| Endpoint {
                host: Host::new("local").unwrap(),
                protocol: Protocol::Udp,
                address,
            })
            .collect(),
        listeners: [mesh, dht]
            .into_iter()
            .map(|address| Listener {
                protocol: Protocol::Udp,
                address,
                sources: sources.clone(),
            })
            .collect(),
        limits: Limits {
            max_connections: 8,
            max_bytes_per_second: 1_048_576,
            control_objects_per_second,
        },
        cleanup_id: Some(build.cleanup_id),
        public_dht: true,
        discovery_peers: false,
        gateway_mapping: None,
    };
    let host_userns = anchor("BEE_NATIVE_HOST_USERNS")?;
    let host_netns = anchor("BEE_NATIVE_HOST_NETNS")?;
    for mutation in 0..3 {
        let mut bad = spec.clone();
        match mutation {
            0 => bad.pins.as_mut().unwrap().source[0] ^= 1,
            1 => bad.cleanup_id.as_mut().unwrap()[0] ^= 1,
            _ => bad.expires_at = spec.expires_at.map(|at| at.saturating_add(1)),
        }
        assert!(HostPermit::isolated_fixture(bad, &spec, host_userns, host_netns).is_err());
    }
    let mut peers = spec.clone();
    peers.discovery_peers = true;
    assert!(HostPermit::isolated_fixture(peers, &spec, host_userns, host_netns).is_err());
    let permit = HostPermit::isolated_fixture(spec.clone(), &spec, host_userns, host_netns)?;
    Ok((spec, permit, identities))
}

#[test]
#[ignore = "requires fixed build authorization and a parent-owned isolated namespace"]
fn owned_native_dht_socket_rejects_targets_then_sends_locally() -> Result<()> {
    let (_spec, permit, _) = fixture(32)?;
    let router: SocketAddrV4 = "11.0.0.2:6882".parse().unwrap();
    let receiver = UdpSocket::bind(router)?;
    receiver.set_read_timeout(Some(Duration::from_secs(2)))?;
    let source: SocketAddrV4 = "11.0.0.1:47821".parse().unwrap();
    let status = Arc::new(IoStatus::default());
    let mut io = NativeDhtIo::new(permit.clone(), source, status.clone())?;
    assert!(io.check_target("11.0.0.2:47820".parse().unwrap()).is_err());
    assert!(io.check_target("8.8.8.8:6882".parse().unwrap()).is_err());
    assert!(io.check_target(router).is_ok());
    let payload = b"owned fixture transport";
    assert_eq!(io.send_to(payload, router)?, payload.len());
    let mut buffer = [0; 64];
    let (received, actual) = receiver.recv_from(&mut buffer)?;
    assert_eq!(actual, SocketAddr::V4(source));
    assert_eq!(&buffer[..received], payload);
    assert!(!status.fatal());
    drop(io);
    let _rebound = UdpSocket::bind(source)?;
    Ok(())
}

#[test]
#[ignore = "requires fixed build authorization and a parent-owned isolated namespace"]
fn owned_native_dht_budget_recovers_after_refill() -> Result<()> {
    let (spec, permit, _) = fixture(1)?;
    let router: SocketAddrV4 = "11.0.0.2:6882".parse().unwrap();
    let receiver = UdpSocket::bind(router)?;
    receiver.set_read_timeout(Some(Duration::from_secs(2)))?;
    let source: SocketAddrV4 = "11.0.0.1:47821".parse().unwrap();
    let status = Arc::new(IoStatus::default());
    let mut io = NativeDhtIo::new(permit.clone(), source, status.clone())?;
    let clone = permit.clone();
    clone.core().charge_control(1)?;
    let depleted_at = Instant::now();
    let before = status.sample()?;
    let payload = b"owned refill transport";
    let error = io
        .send_to(payload, router)
        .expect_err("control budget must be exhausted");
    assert_eq!(error.kind(), std::io::ErrorKind::PermissionDenied);
    assert!(depleted_at.elapsed() < Duration::from_secs(1));
    assert!(matches!(
        status.finish(before),
        Err(Error::Invalid("DHT_NATIVE_IO_RETRY"))
    ));
    assert!(!status.fatal());
    clone
        .core()
        .charge_bytes(spec.limits.max_bytes_per_second as usize)?;
    let bytes_depleted_at = Instant::now();
    let recovered_epoch = status.sample()?;
    std::thread::sleep(Duration::from_secs(1).saturating_sub(bytes_depleted_at.elapsed()));
    assert_eq!(io.send_to(payload, router)?, payload.len());
    status.finish(recovered_epoch)?;
    let mut buffer = [0; 64];
    let (received, actual) = receiver.recv_from(&mut buffer)?;
    assert_eq!(actual, SocketAddr::V4(source));
    assert_eq!(&buffer[..received], payload);
    drop(io);
    let _rebound = UdpSocket::bind(source)?;
    Ok(())
}

fn server(local: SocketAddrV4, bootstrap: &[SocketAddrV4]) -> Result<Dht> {
    let mut builder = Dht::builder();
    builder
        .server_mode()
        .bind_address(*local.ip())
        .port(local.port())
        .bootstrap(bootstrap);
    builder
        .build()
        .map_err(|_| Error::Invalid("NATIVE_TEST_SERVER"))
}
fn client(local: SocketAddrV4, bootstrap: &[SocketAddrV4]) -> Result<Dht> {
    let mut builder = Dht::builder();
    builder
        .client_only()
        .bind_address(*local.ip())
        .port(local.port())
        .bootstrap(bootstrap);
    builder
        .build()
        .map_err(|_| Error::Invalid("NATIVE_TEST_ANNOUNCER"))
}
fn shutdown(dht: &Dht) -> Result<()> {
    dht.shutdown_timeout(Duration::from_secs(2))
        .map_err(|_| Error::Invalid("NATIVE_TEST_SHUTDOWN"))
}

#[test]
#[ignore = "requires fixed build authorization and a parent-owned isolated namespace"]
fn owned_native_dht_lookup_filters_poison_and_releases_socket() -> Result<()> {
    let (_spec, permit, _) = fixture(32)?;
    let router: SocketAddrV4 = "11.0.0.2:6882".parse().unwrap();
    let router2: SocketAddrV4 = "11.0.0.3:6883".parse().unwrap();
    let bootstrap = [router, router2];
    let first = server(router, &[])?;
    let second = server(router2, &[router])?;
    let good = client("11.0.0.3:47900".parse().unwrap(), &bootstrap)?;
    let poison = client("10.231.0.2:47901".parse().unwrap(), &bootstrap)?;
    #[allow(deprecated)]
    {
        assert!(good.bootstrapped());
        assert!(poison.bootstrapped());
    }
    let key = [0x51; 20];
    good.try_announce_peer(Id::from(key), Some(47900))
        .map_err(|_| Error::Invalid("NATIVE_TEST_GOOD_ANNOUNCE"))?;
    poison
        .try_announce_peer(Id::from(key), Some(47819))
        .map_err(|_| Error::Invalid("NATIVE_TEST_POISON_ANNOUNCE"))?;
    let source: SocketAddrV4 = "11.0.0.1:47821".parse().unwrap();
    let backend = super::DhtBackend::open_native_guarded(
        permit.clone(),
        source,
        &bootstrap,
        Arc::new(|| true),
    )?;
    let found = backend.lookup(key)?;
    let (raw, zero, private, accepted) = backend
        .test_lookup_observation()
        .ok_or(Error::Invalid("NATIVE_TEST_NO_OBSERVATION"))?;
    println!("native lookup raw={raw} zero={zero} private={private} accepted={accepted}");
    assert!(raw > 0 && private > 0 && accepted > 0);
    assert!(found.contains(&"11.0.0.3:47900".parse().unwrap()));
    assert!(!found.iter().any(|address| address.ip().is_private()));
    permit.close();
    assert!(backend.lookup(key).is_err());
    backend.close()?;
    let _rebound = UdpSocket::bind(source)?;
    shutdown(&poison)?;
    shutdown(&good)?;
    shutdown(&second)?;
    shutdown(&first)?;
    Ok(())
}

#[test]
#[ignore = "requires fixed build authorization and a parent-owned isolated namespace"]
fn owned_native_node_worker_uses_healthy_management_and_cleans_up() -> Result<()> {
    use super::{Scratch, protected_key, protected_seeds};
    use crate::Node;
    use crate::connectivity::DiscoverySeeds;
    use bee_core::management::{
        Action, AddMember, Claims, DhtMode, Op, PERMANENT, SetConnectivityPolicy,
    };
    use bee_core::membership::{Ticket, TicketClaims};

    const WALL: u64 = 1000;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let scratch = Scratch::new()?;
    let (spec, permit, [own, seed, _]) = fixture(32)?;
    let (own_id, seed_id) = (own.id(), seed.id());
    let authority = Identity::generate()?;
    let ticket = |subject| {
        Ticket::sign(
            TicketClaims {
                network: spec.network_id,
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
    let own_ticket = ticket(own.public())?;
    let seed_ticket = ticket(seed.public())?;
    let governance = Identity::generate()?;
    let actions = [
        Action::AddMember(AddMember {
            node: own_id,
            expires: PERMANENT,
            relay: true,
            data: true,
        }),
        Action::AddMember(AddMember {
            node: seed_id,
            expires: PERMANENT,
            relay: true,
            data: true,
        }),
        Action::SetConnectivityPolicy(SetConnectivityPolicy {
            node: own_id,
            mapping_allow: false,
            dht_allow: DhtMode::Lookup,
        }),
    ];
    let operations = actions
        .into_iter()
        .enumerate()
        .map(|(index, action)| {
            Op::signed(
                &governance,
                Claims {
                    network: spec.network_id,
                    epoch: 1,
                    author_seq: index as u64 + 1,
                    issued: WALL,
                    expires: PERMANENT,
                    capability_proof: [0; 32],
                    parents: vec![],
                },
                action,
            )
        })
        .collect::<Result<Vec<_>>>()?;
    let mesh: SocketAddrV4 = "11.0.0.1:47817".parse().unwrap();
    let source: SocketAddrV4 = "11.0.0.1:47821".parse().unwrap();
    let limits = crate::Limits {
        memory_bytes: crate::Limits::default().memory_bytes + crate::management::MEMORY_BOUND,
        ..Default::default()
    };
    let started = Instant::now();
    let mut node = Node::bind_native_member(
        own,
        crate::enrollment::Config {
            ticket: own_ticket,
            authorities: vec![authority.public()],
            sequence_file: scratch.0.join("sequence"),
            legacy_mode: None,
        },
        &[SocketAddr::V4(mesh)],
        limits,
        permit.clone(),
        WALL,
        0,
    )?;
    assert!(permit.shares_state(node.native.as_ref().unwrap()));
    assert!(node.addresses()? == vec![SocketAddr::V4(mesh)]);
    node.enable_management(
        crate::management::Config {
            state_file: scratch.0.join("management"),
            governance_public: governance.public(),
            epoch: 1,
            realm: [1; 16],
            initialize: true,
        },
        Some(governance),
        WALL,
        0,
    )?;
    for operation in operations {
        node.submit_config(operation, WALL, 0)?;
    }
    let deadline = Instant::now() + Duration::from_secs(25);
    loop {
        let now = started.elapsed().as_millis() as u64;
        node.poll(WALL + now / 1000, now)?;
        if node.management_ready()
            && node
                .management_state()
                .is_some_and(|state| state.head().0 == 3)
        {
            break;
        }
        assert!(Instant::now() < deadline, "management readiness deadline");
        std::thread::sleep(Duration::from_millis(2));
    }
    let now = started.elapsed().as_millis() as u64;
    let wall = WALL + now / 1000;
    let state = node.authorized_config()?;
    assert!(state.member(&own_id, wall).is_some() && state.member(&seed_id, wall).is_some());
    let policy = state
        .connectivity_policy(&own_id, wall)
        .expect("committed policy");
    assert!(!policy.mapping_allow && policy.dht_allow == DhtMode::Lookup);
    println!("management ready=true committed=3");

    let key = protected_key(&scratch, spec.network_id)?;
    let file = protected_seeds::seed_file(&scratch, &node, &[seed_ticket])?;
    let router: SocketAddrV4 = "11.0.0.2:6882".parse().unwrap();
    let router2: SocketAddrV4 = "11.0.0.3:6883".parse().unwrap();
    let bootstrap = [router, router2];
    let first = server(router, &[])?;
    let second = server(router2, &[router])?;
    let announcer = client("11.0.0.1:47900".parse().unwrap(), &bootstrap)?;
    #[allow(deprecated)]
    {
        assert!(announcer.bootstrapped());
    }
    announcer
        .try_announce_peer(Id::from(key), Some(mesh.port()))
        .map_err(|_| Error::Invalid("NATIVE_TEST_ANNOUNCE"))?;
    let loaded = DiscoverySeeds::load(&file, spec.network_id, own_id)?;
    let options = protected_seeds::config(&scratch, bootstrap.to_vec());
    let now = started.elapsed().as_millis() as u64;
    node.enable_discovery_with_seeds(loaded, options, runtime.handle(), WALL + now / 1000, now)?;
    assert_eq!(node.discovery_read_only(), Some(true));
    assert_eq!(node.member_count(), Some(2));
    let deadline = Instant::now() + Duration::from_secs(25);
    let snapshot = loop {
        let now = started.elapsed().as_millis() as u64;
        node.poll(WALL + now / 1000, now)?;
        if let Some((generation, snapshot)) = node
            .discovery
            .as_ref()
            .and_then(|worker| worker.test_snapshot())
        {
            assert_eq!(snapshot.sequence, 1);
            assert_eq!(snapshot.generation, generation);
            break snapshot;
        }
        assert!(Instant::now() < deadline, "worker lookup deadline");
        std::thread::sleep(Duration::from_millis(2));
    };
    assert_eq!(snapshot.error, None);
    assert_eq!(snapshot.announce_error, None);
    assert!(snapshot.hints.contains(&mesh));
    let now = started.elapsed().as_millis() as u64;
    node.poll(WALL + now / 1000, now)?;
    let (generation, observed) = node
        .discovery
        .as_ref()
        .and_then(|worker| worker.test_snapshot())
        .ok_or(Error::Invalid("NATIVE_TEST_NO_OBSERVATION"))?;
    assert!(observed.generation == generation && observed.sequence == snapshot.sequence);
    assert!(observed.observed.is_some());
    assert!(node.discovery_local_addr() == Some(source));
    assert!(node.neighbors.is_empty() && node.routes.is_empty() && node.handshakes.is_empty());
    assert!(node.sessions.is_empty() && node.hop_keys.is_empty());
    assert_eq!(node.paths.path_count(), 0);
    assert_eq!(node.member_count(), Some(2));
    println!("worker batches=1 own_hint=true no_channel=true");

    let cleanup = node.stop_discovery();
    runtime.block_on(cleanup.wait())?;
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let now = started.elapsed().as_millis() as u64;
        node.poll(WALL + now / 1000, now)?;
        if node.discovery_cleanup.is_none() {
            break;
        }
        assert!(Instant::now() < deadline, "worker cleanup deadline");
        std::thread::sleep(Duration::from_millis(2));
    }
    assert!(cleanup.is_finished());
    let _rebound = UdpSocket::bind(source)?;
    assert!(node.addresses()? == vec![SocketAddr::V4(mesh)]);
    println!("worker joined=true source_rebound=true mesh_held=true");
    drop(node);
    shutdown(&announcer)?;
    shutdown(&second)?;
    shutdown(&first)?;
    drop(runtime);
    Ok(())
}
