use super::*;
use crate::{
    Node,
    experiment::{WALL, ipv4, path, pump, session},
};
use bee_core::identity::{Identity, Trust, network_id};

static RESOLVER_TEST: Mutex<()> = Mutex::new(());

#[cfg(feature = "connectivity-mapping")]
#[test]
fn stun_public_endpoint_is_corroborated_and_socket_fenced() -> Result<()> {
    use std::net::UdpSocket;
    let identity = Identity::generate()?;
    let mut trust = Trust::new([0x11; 6]);
    trust.add(identity.public(), true, true);
    let mut node = Node::bind(identity, trust, &["127.0.0.1:0".parse().unwrap()])?;
    let server = UdpSocket::bind("127.0.0.1:0")?;
    server.set_read_timeout(Some(Duration::from_secs(2)))?;
    let (mut discovery, _) = diagnostic_fixture();
    discovery.announce = true;
    discovery.public_endpoint = Some("8.8.8.8:4000".parse().unwrap());
    assert!(
        node.discovery_observed_announcement(&discovery, 0)
            .is_none()
    );
    node.begin_stun(0, server.local_addr()?, 0)?;
    let mut request = [0u8; 64];
    let (_, peer) = server.recv_from(&mut request)?;
    let transaction = request[8..20].try_into().unwrap();
    let external = "8.8.8.8:4999".parse().unwrap();
    server.send_to(
        &bee_wire::stun::binding_success(&transaction, external),
        peer,
    )?;
    for _ in 0..100 {
        node.poll(WALL, 0)?;
        if !node.stun_observations(0).is_empty() {
            break;
        }
        thread::sleep(Duration::from_millis(2));
    }
    let fact = node
        .discovery_observed_announcement(&discovery, 0)
        .expect("STUN corroborates declared public IP");
    assert_eq!(fact.external, discovery.public_endpoint.unwrap());
    assert!(fact.binding.as_ref().unwrap().current());
    assert!(
        node.discovery_observed_announcement(&discovery, fact.deadline)
            .is_none()
    );
    let replacement = UdpSocket::bind("127.0.0.1:0")?;
    node.transports.sockets[0] = replacement.into();
    assert!(!fact.binding.unwrap().current());
    Ok(())
}

#[cfg(feature = "connectivity-mapping")]
#[test]
fn policy_and_socket_fences_are_revoked_synchronously() {
    let mut fence = BindingFence::synthetic();
    let socket = Arc::new(());
    let ready = Arc::new(AtomicBool::new(true));
    let version = Arc::new(AtomicU64::new(4));
    fence.socket = Some(Arc::downgrade(&socket));
    fence.policy = Some(PolicyFence {
        ready: Arc::clone(&ready),
        version: Arc::clone(&version),
        expected: 4,
    });
    assert!(fence.current());
    ready.store(false, Ordering::Release);
    assert!(!fence.current());
    ready.store(true, Ordering::Release);
    version.store(5, Ordering::Release);
    assert!(!fence.current());
    version.store(4, Ordering::Release);
    drop(socket);
    assert!(!fence.current());
}

#[cfg(feature = "connectivity-mapping")]
#[test]
fn pending_key_is_not_announced_after_zero_overlap_rotation() -> Result<()> {
    let scratch = crate::connectivity::discovery_tests::Scratch::new()?;
    let mut secret = DiscoverySecret::create(&scratch.record(), [12; 6])?;
    let old = CycleKey {
        bytes: *secret.current()?.as_bytes(),
        rotated: false,
    };
    secret.rotate(0, 0)?;
    let (_discovery, mut worker) = diagnostic_fixture();
    *lock(&worker.backend) = Some(Arc::new(DhtBackend::test_fatal_backend()));
    worker.publish_at(1, Vec::new(), None);
    worker.approval = Some(Approval {
        generation: 1,
        epoch: worker.permit_epoch.load(Ordering::Acquire),
        external: "127.0.0.1:40401".parse().unwrap(),
        expires: worker.now().saturating_add(10_000),
        binding: Some(BindingFence::synthetic()),
    });
    assert!(worker.announce(&secret, 1, old));
    assert_eq!(lock(&worker.results).as_ref().unwrap().announce_error, None);
    Ok(())
}

#[cfg(feature = "connectivity-mapping")]
#[test]
fn busy_announce_retains_approval_for_retry() -> Result<()> {
    let (_network, bootstrap) = crate::connectivity::discovery_tests::testnet();
    let scratch = crate::connectivity::discovery_tests::Scratch::new()?;
    let secret = DiscoverySecret::create(&scratch.record(), [11; 6])?;
    let key = CycleKey {
        bytes: *secret.current()?.as_bytes(),
        rotated: false,
    };
    let backend = Arc::new(DhtBackend::open(Ipv4Addr::LOCALHOST, &bootstrap)?);
    backend.lookup(key.bytes)?;
    let (_discovery, mut worker) = diagnostic_fixture();
    *lock(&worker.backend) = Some(Arc::clone(&backend));
    worker.approval = Some(Approval {
        generation: 1,
        epoch: worker.permit_epoch.load(Ordering::Acquire),
        external: "127.0.0.1:40401".parse().unwrap(),
        expires: worker.now().saturating_add(15_000),
        binding: Some(BindingFence::synthetic()),
    });
    let active = backend.test_hold_active();
    assert!(!worker.announce(&secret, 1, key));
    assert!(worker.approval.is_some());
    drop(active);
    assert!(worker.announce(&secret, 1, key));
    assert!(worker.approval.is_some());
    worker.close();
    Ok(())
}

#[cfg(feature = "connectivity-mapping")]
#[test]
fn consistent_stun_requires_distinct_servers_and_local_port() -> Result<()> {
    use std::net::UdpSocket;
    let identity = Identity::generate()?;
    let mut trust = Trust::new([0x11; 6]);
    trust.add(identity.public(), true, true);
    let mut node = Node::bind(identity, trust, &["127.0.0.1:0".parse().unwrap()])?;
    let local = node.addresses()?[0];
    let external = SocketAddr::new("8.8.8.8".parse().unwrap(), local.port());
    let (mut discovery, _) = diagnostic_fixture();
    discovery.announce = true;
    for (index, bind) in ["127.0.0.1:0", "127.0.0.2:0", "127.0.0.3:0"]
        .into_iter()
        .enumerate()
    {
        let server = UdpSocket::bind(bind)?;
        server.set_read_timeout(Some(Duration::from_secs(2)))?;
        node.begin_stun(0, server.local_addr()?, 0)?;
        let mut request = [0u8; 64];
        let (_, peer) = server.recv_from(&mut request)?;
        let transaction = request[8..20].try_into().unwrap();
        let answer = if index == 2 {
            SocketAddr::new("8.8.4.4".parse().unwrap(), local.port())
        } else {
            external
        };
        server.send_to(&bee_wire::stun::binding_success(&transaction, answer), peer)?;
        for _ in 0..100 {
            node.poll(WALL, 0)?;
            if node.stun_observations(0).len() == index + 1 {
                break;
            }
            thread::sleep(Duration::from_millis(2));
        }
        let found = node.discovery_observed_announcement(&discovery, 0);
        assert_eq!(found.is_some(), index == 1, "sample {index}");
    }
    Ok(())
}

#[test]
fn unpinned_seeds_refresh_and_pinned_seeds_refuse_replacement() -> Result<()> {
    let (a, b) = (Identity::generate()?, Identity::generate()?);
    let peer = b.id();
    let mut nodes = crate::connectivity::discovery_tests::pair(a, b)?;
    let (discovery, mut worker) = diagnostic_fixture();
    nodes[0].discovery = Some(discovery);
    assert!(matches!(
        nodes[0].refresh_discovery_seeds(),
        Err(Error::Invalid("DISCOVERY_SEEDS_PINNED"))
    ));
    nodes[0].discovery.as_mut().unwrap().dynamic_seeds = true;
    assert_eq!(nodes[0].refresh_discovery_seeds()?, 1);
    assert!(matches!(worker.wait(1), Woke::Timeout));
    assert_eq!(worker.seeds, vec![peer]);
    nodes[0].trust.members.remove(&peer);
    assert_eq!(nodes[0].refresh_discovery_seeds()?, 0);
    assert!(matches!(worker.wait(1), Woke::Timeout));
    assert!(worker.seeds.is_empty());
    Ok(())
}

#[test]
fn resolved_addresses_stop_at_the_unique_limit() -> Result<()> {
    let mut addresses = Vec::new();
    for index in 1..=MAX_BOOTSTRAP {
        Config::append_resolved(
            &mut addresses,
            SocketAddrV4::new(Ipv4Addr::new(127, 0, 0, index as u8), 6881),
        )?;
    }
    let duplicate = addresses[0];
    Config::append_resolved(&mut addresses, duplicate)?;
    assert!(matches!(
        Config::append_resolved(
            &mut addresses,
            SocketAddrV4::new(Ipv4Addr::new(127, 0, 1, 1), 6881),
        ),
        Err(Error::Connectivity(
            bee_core::ConnectivityError::DhtBootstrapLimit
        ))
    ));
    assert_eq!(addresses.len(), MAX_BOOTSTRAP);
    Ok(())
}

#[test]
fn native_discovery_uses_the_named_mesh_socket_before_requiring_a_member_fence() {
    use crate::{native::socket_test, runtime::Io};
    use bee_core::native::{Endpoint, Listener, Protocol};
    use std::{net::UdpSocket, os::fd::AsRawFd};

    // This socket-selection test deliberately has no enrollment or management view.
    let identity = Identity::generate().unwrap();
    let mut trust = Trust::new(bee_core::identity::network_id(&identity.public()));
    trust.add(identity.public(), true, true);
    let mut node = Node::bind(identity, trust, &["127.0.0.1:0".parse().unwrap()]).unwrap();
    for address in ["127.0.0.2:0", "[::1]:0"] {
        let socket = UdpSocket::bind(address).unwrap();
        socket.set_nonblocking(true).unwrap();
        node.transports.sockets.push(Io::new(socket));
    }
    let mesh: [SocketAddrV4; 2] =
        ["192.0.2.10:49000", "192.0.2.11:49000"].map(|a| a.parse().unwrap());
    let dht = mesh.map(|a| SocketAddrV4::new(*a.ip(), 49001));
    let entries = std::array::from_fn::<_, 2, _>(|i| {
        (
            socket_test::identity(node.transports.sockets[i].as_raw_fd()),
            SocketAddr::V4(mesh[i]),
        )
    });
    crate::permit::tests::with_synthetic_native_spec(
        &mut node,
        &[],
        |spec| {
            spec.public_dht = true;
            spec.interfaces[0].addresses = mesh.map(|a| (*a.ip()).into()).to_vec();
            let listener = spec.listeners.pop().unwrap();
            for address in mesh.into_iter().chain(dht).map(SocketAddr::V4) {
                spec.listeners.push(Listener {
                    address,
                    ..listener.clone()
                });
                spec.allowed_endpoints.push(Endpoint {
                    address,
                    protocol: Protocol::Udp,
                    host: spec.hosts[0].host,
                });
            }
        },
        |node| {
            socket_test::with_entries(entries, |_| {
                let permit = node.native_io.native.as_ref().unwrap();
                for index in 0..2 {
                    let (local, source) =
                        node.discovery_native_source(permit, Some(index)).unwrap();
                    assert_eq!((local, source), (*mesh[index].ip(), dht[index]));
                }
                let config = |source_socket| Config {
                    secret: PathBuf::from("unused"),
                    seeds: Vec::new(),
                    bootstrap: vec!["8.8.8.8:6881".parse().unwrap()],
                    bootstrap_names: Vec::new(),
                    source_socket,
                    announce: false,
                    options: Default::default(),
                };
                for read_only in [None, Some(true)] {
                    let mut allowed = config(Some(1));
                    allowed.options.read_only = read_only;
                    assert!(matches!(
                        node.validate_discovery_start(allowed, &node.trust),
                        Err(Error::Governance(
                            bee_core::management::GovernanceError::ViewUnavailable
                        ))
                    ));
                }
                let mut refused = config(Some(1));
                refused.options.read_only = Some(false);
                assert!(matches!(
                    node.validate_discovery_start(refused, &node.trust),
                    Err(Error::Connectivity(
                        bee_core::ConnectivityError::DiscoveryUnsupported
                    ))
                ));
                for invalid in [Some(2), Some(3)] {
                    assert!(matches!(
                        node.validate_discovery_start(config(invalid), &node.trust),
                        Err(Error::Invalid("DISCOVERY_SOURCE_SOCKET"))
                    ));
                }
                assert!(matches!(
                    node.validate_discovery_start(config(None), &node.trust),
                    Err(Error::Invalid("DISCOVERY_LOCAL_IPV4"))
                ));
                assert!(permit.check().is_ok());
            });
        },
    );
}

#[test]
fn node_stop_during_guarded_open_closes_unpublished_actor_without_probe() -> Result<()> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()?;
    let scratch = crate::connectivity::discovery_tests::Scratch::new()?;
    let (a, b) = (Identity::generate()?, Identity::generate()?);
    let seed = b.id();
    crate::connectivity::discovery_tests::protected_key(&scratch, network_id(&a.public()))?;
    let mut nodes = crate::connectivity::discovery_tests::pair(a, b)?;
    let witness = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))?;
    witness.set_read_timeout(Some(Duration::from_millis(250)))?;
    let SocketAddr::V4(address) = witness.local_addr()? else {
        unreachable!()
    };
    let (entered, observed) = mpsc::channel();
    let (release, gate) = mpsc::channel();
    let (local, constructed) = mpsc::channel();
    OPEN_PAUSE.with(|pause| {
        *pause.borrow_mut() = Some(super::super::dht::OpenPause {
            entered,
            release: gate,
            local,
        })
    });
    nodes[0].enable_discovery(
        Config {
            secret: scratch.record(),
            seeds: vec![seed],
            bootstrap: vec![address],
            bootstrap_names: Vec::new(),
            options: Default::default(),
            source_socket: None,
            announce: false,
        },
        runtime.handle(),
    )?;
    observed
        .recv_timeout(Duration::from_secs(2))
        .expect("open reached before build");
    let discovery = nodes[0].discovery.as_ref().expect("worker");
    let backend = Arc::clone(&discovery.backend);
    let results = Arc::clone(&discovery.results);
    assert!(lock(&backend).is_none());
    assert!(nodes[0].transports.neighbors.is_empty() && nodes[0].path_runtime.routes.is_empty());
    let cleanup = nodes[0].stop_discovery();
    assert!(!nodes[0].discovery_enabled());
    release.send(()).expect("open still paused");
    let local = constructed
        .recv_timeout(Duration::from_secs(5))
        .expect("actor constructed");
    runtime.block_on(cleanup.wait())?;
    assert!(lock(&backend).is_none());
    assert!(lock(&results).is_none());
    assert!(std::net::UdpSocket::bind(local).is_ok());
    let counters = nodes[0].statistics_snapshot(WALL, 0);
    assert_eq!(
        counters.counters[crate::telemetry::Counter::DhtLookupAttempts as usize],
        0
    );
    assert_eq!(
        counters.counters[crate::telemetry::Counter::DhtAnnounceAttempts as usize],
        0
    );
    assert!(nodes[0].transports.neighbors.is_empty() && nodes[0].path_runtime.routes.is_empty());
    assert!(
        nodes[0].session_engine.sessions.is_empty() && nodes[0].session_engine.hop_keys.is_empty()
    );
    assert_eq!(nodes[0].path_runtime.paths.path_count(), 0);
    let mut packet = [0; 2048];
    let error = witness
        .recv_from(&mut packet)
        .expect_err("no bootstrap probe");
    assert!(matches!(
        error.kind(),
        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
    ));
    Ok(())
}

#[test]
fn mechanism_withdraw_allow_during_resolution_never_opens_an_actor() {
    let _serial = lock(&RESOLVER_TEST);
    let (mut discovery, mut worker) = diagnostic_fixture();
    worker.bootstrap_names = vec!["resolver-pause.invalid:6881".to_string()];
    let (entered, observed) = mpsc::channel();
    let (release, gate) = mpsc::channel();
    *lock(&RESOLVER_PAUSE) = Some((entered, gate));
    let task = thread::spawn(move || worker.run());
    observed
        .recv_timeout(Duration::from_secs(2))
        .expect("resolver on worker");
    discovery.withdraw();
    discovery.allow();
    release.send(()).expect("resolver still blocked");
    assert!(task.join().expect("worker did not panic"));
    assert!(lock(&discovery.backend).is_none());
    assert_eq!(
        lock(&discovery.results)
            .as_ref()
            .and_then(|snapshot| snapshot.error),
        Some("DISCOVERY_START_REVOKED")
    );
}

// Mechanism-only lifecycle fixtures; real management policy coverage remains unchanged.
fn failed_worker_node() -> Result<(tokio::runtime::Runtime, Vec<Node>, NodeId)> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()?;
    let (a, b) = (Identity::generate()?, Identity::generate()?);
    let seed = b.id();
    let mut nodes = crate::connectivity::discovery_tests::pair(a, b)?;
    nodes[0].enable_discovery(failure_config(seed), runtime.handle())?;
    let discovery = nodes[0].discovery.as_ref().expect("worker");
    let cleanup = DiscoveryCleanup {
        completion: Arc::clone(&discovery.completion),
        results: None,
        reported: None,
    };
    let deadline = Instant::now() + Duration::from_secs(2);
    while !cleanup.is_finished() && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(5));
    }
    assert!(cleanup.is_finished());
    Ok((runtime, nodes, seed))
}

fn failure_config(seed: NodeId) -> Config {
    Config {
        secret: PathBuf::from("unused"),
        seeds: vec![seed],
        bootstrap: Vec::new(),
        bootstrap_names: vec!["resolver-failure.invalid:6881".to_string()],
        options: Default::default(),
        source_socket: None,
        announce: false,
    }
}

#[test]
fn finished_panic_with_busy_waiter_keeps_cleanup_until_sealed() -> Result<()> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()?;
    let task = runtime.spawn(async { panic!("worker panic") });
    let completion = Completion::new(Arc::new(Outcome::default()), task);
    let results = Arc::new(Mutex::new(Some(Snapshot {
        generation: 1,
        sequence: 1,
        error: Some("DISCOVERY_LOOKUP_FAILED"),
        ..Snapshot::default()
    })));
    let cleanup = DiscoveryCleanup {
        completion: Arc::clone(&completion),
        results: Some(results),
        reported: None,
    };
    runtime.block_on(async {
        tokio::time::timeout(Duration::from_secs(2), async {
            while !cleanup.is_finished() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("worker finished");
    });
    assert_eq!(completion.outcome.get(), Outcome::UNKNOWN);
    let (a, b) = (Identity::generate()?, Identity::generate()?);
    let mut nodes = crate::connectivity::discovery_tests::pair(a, b)?;
    nodes[0].discovery_cleanup = Some(cleanup.clone());

    // A waiter takes the lock after the finished observation and before sealing.
    let guard = completion.worker.try_lock().expect("worker lock");
    assert!(!cleanup.seal());
    nodes[0].reap_discovery();
    assert!(Arc::ptr_eq(
        &nodes[0]
            .discovery_cleanup
            .as_ref()
            .expect("retained")
            .completion,
        &completion
    ));
    assert_eq!(completion.outcome.get(), Outcome::UNKNOWN);
    assert!(
        !nodes[0]
            .stats
            .drop_reasons
            .contains_key("DISCOVERY_CLEANUP_PENDING")
    );
    assert_eq!(
        nodes[0].stats.drop_reasons.get("DISCOVERY_LOOKUP_FAILED"),
        Some(&1)
    );
    drop(guard);

    nodes[0].reap_discovery();
    nodes[0].reap_discovery();
    assert!(nodes[0].discovery_cleanup.is_none());
    assert_eq!(completion.outcome.get(), Outcome::PANIC);
    assert_eq!(
        nodes[0]
            .stats
            .drop_reasons
            .get("DISCOVERY_WORKER_JOIN_FAILED"),
        Some(&1)
    );
    assert_eq!(
        nodes[0].stats.drop_reasons.get("DISCOVERY_LOOKUP_FAILED"),
        Some(&1)
    );
    Ok(())
}

#[test]
fn finished_failure_stop_reports_once_without_poll() -> Result<()> {
    let (runtime, mut nodes, _) = failed_worker_node()?;
    let cleanup = nodes[0].stop_discovery();
    assert_eq!(
        nodes[0].stats.drop_reasons.get("DHT_BOOTSTRAP_UNRESOLVED"),
        Some(&1)
    );
    runtime.block_on(cleanup.wait())?;
    nodes[0].reap_discovery();
    nodes[0].stop_discovery();
    assert_eq!(
        nodes[0].stats.drop_reasons.get("DHT_BOOTSTRAP_UNRESOLVED"),
        Some(&1)
    );
    Ok(())
}

#[test]
fn finished_failure_enable_reaps_and_restarts_without_poll() -> Result<()> {
    let (runtime, mut nodes, seed) = failed_worker_node()?;
    let previous = Arc::clone(&nodes[0].discovery.as_ref().expect("worker").completion);
    nodes[0].enable_discovery(failure_config(seed), runtime.handle())?;
    assert!(!Arc::ptr_eq(
        &previous,
        &nodes[0].discovery.as_ref().expect("new worker").completion
    ));
    assert_eq!(
        nodes[0].stats.drop_reasons.get("DHT_BOOTSTRAP_UNRESOLVED"),
        Some(&1)
    );
    let cleanup = nodes[0].stop_discovery();
    runtime.block_on(cleanup.wait())?;
    Ok(())
}

#[test]
fn finished_failure_busy_results_survive_stop_until_reap() -> Result<()> {
    let (runtime, mut nodes, _) = failed_worker_node()?;
    let results = Arc::clone(&nodes[0].discovery.as_ref().expect("worker").results);
    let guard = lock(&results);
    let cleanup = nodes[0].stop_discovery();
    assert!(
        !nodes[0]
            .stats
            .drop_reasons
            .contains_key("DHT_BOOTSTRAP_UNRESOLVED")
    );
    runtime.block_on(cleanup.wait())?;
    drop(guard);
    nodes[0].reap_discovery();
    nodes[0].reap_discovery();
    assert_eq!(
        nodes[0].stats.drop_reasons.get("DHT_BOOTSTRAP_UNRESOLVED"),
        Some(&1)
    );
    Ok(())
}

#[test]
fn node_reclaims_revoked_resolution_and_can_restart() -> Result<()> {
    let _serial = lock(&RESOLVER_TEST);
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()?;
    let (a, b) = (Identity::generate()?, Identity::generate()?);
    let seed = b.id();
    let mut nodes = crate::connectivity::discovery_tests::pair(a, b)?;
    let config = || Config {
        secret: PathBuf::from("unused"),
        seeds: vec![seed],
        bootstrap: Vec::new(),
        bootstrap_names: vec!["resolver-pause.invalid:6881".to_string()],
        options: Default::default(),
        source_socket: None,
        announce: false,
    };
    let (entered, observed) = mpsc::channel();
    let (release, gate) = mpsc::channel();
    *lock(&RESOLVER_PAUSE) = Some((entered, gate));
    nodes[0].enable_discovery(config(), runtime.handle())?;
    observed
        .recv_timeout(Duration::from_secs(2))
        .expect("resolver entered");
    let discovery = nodes[0].discovery.as_mut().expect("worker");
    discovery.withdraw();
    discovery.allow();
    release.send(()).expect("resolver blocked");
    let deadline = Instant::now() + Duration::from_secs(2);
    while nodes[0].discovery_enabled() && Instant::now() < deadline {
        nodes[0].discovery_tick(WALL, 0)?;
        thread::sleep(Duration::from_millis(5));
    }
    assert!(!nodes[0].discovery_enabled());
    assert!(
        nodes[0]
            .stats
            .drop_reasons
            .contains_key("DISCOVERY_START_REVOKED")
    );
    let (entered, observed) = mpsc::channel();
    let (release, gate) = mpsc::channel();
    *lock(&RESOLVER_PAUSE) = Some((entered, gate));
    nodes[0].enable_discovery(config(), runtime.handle())?;
    observed
        .recv_timeout(Duration::from_secs(2))
        .expect("second resolver entered");
    assert!(matches!(
        nodes[0].enable_discovery(config(), runtime.handle()),
        Err(Error::Invalid("DISCOVERY_ENABLED"))
    ));
    let cleanup = nodes[0].stop_discovery();
    release.send(()).expect("second resolver blocked");
    runtime.block_on(cleanup.wait())?;
    Ok(())
}

#[test]
fn blocked_resolution_does_not_block_node_or_allow_a_second_worker() -> Result<()> {
    let _serial = lock(&RESOLVER_TEST);
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()?;
    let (a, b) = (Identity::generate()?, Identity::generate()?);
    let (a_id, seed) = (a.id(), b.id());
    let mut nodes = crate::connectivity::discovery_tests::pair(a, b)?;
    let (a_mesh, b_mesh) = (
        crate::connectivity::discovery_tests::mesh_addr(&nodes[0])?,
        crate::connectivity::discovery_tests::mesh_addr(&nodes[1])?,
    );
    nodes[0].add_peer(seed, vec![SocketAddr::from(b_mesh)])?;
    nodes[1].add_peer(a_id, vec![SocketAddr::from(a_mesh)])?;
    nodes[0].begin_neighbor_at(seed, SocketAddr::from(b_mesh), WALL, 0)?;
    pump(&mut nodes, 0)?;
    assert!(nodes[0].neighbor_epoch(seed).is_some());
    assert!(nodes[1].neighbor_epoch(a_id).is_some());
    session(&mut nodes, 0, 1, 0)?;
    let route = path(&mut nodes, &[0, 1], 0)?;
    let config = || Config {
        secret: PathBuf::from("unused"),
        seeds: vec![seed],
        bootstrap: Vec::new(),
        bootstrap_names: vec!["resolver-pause.invalid:6881".to_string()],
        options: Default::default(),
        source_socket: None,
        announce: false,
    };
    let (entered, observed) = mpsc::channel();
    let (release, gate) = mpsc::channel();
    *lock(&RESOLVER_PAUSE) = Some((entered, gate));
    nodes[0].enable_discovery(config(), runtime.handle())?;
    observed
        .recv_timeout(Duration::from_secs(2))
        .expect("resolver on worker");
    assert!(nodes[0].discovery_local_addr().is_none());
    let backend = Arc::clone(&nodes[0].discovery.as_ref().expect("worker").backend);
    // This is a test-only resolver pause, not a real DNS timeout.
    let packet = ipv4(b"authorized data while resolution is paused");
    nodes[0].send_ip(route, &packet, 8, None, 0)?;
    pump(&mut nodes, 0)?;
    assert_eq!(
        nodes[1].receive_ip().map(|received| received.packet),
        Some(packet)
    );
    let cleanup = nodes[0].stop_discovery();
    let second_cleanup = nodes[0].stop_discovery();
    assert!(Arc::ptr_eq(&cleanup.completion, &second_cleanup.completion));
    assert!(matches!(
        runtime.block_on(second_cleanup.wait_for(Duration::from_millis(20))),
        Err(Error::Connectivity(
            bee_core::ConnectivityError::DiscoveryCloseTimeout
        ))
    ));
    assert!(matches!(
        runtime.block_on(cleanup.wait_for(Duration::from_millis(20))),
        Err(Error::Connectivity(
            bee_core::ConnectivityError::DiscoveryCloseTimeout
        ))
    ));
    assert!(nodes[0].discovery_cleanup_pending());
    assert!(matches!(
        nodes[0].enable_discovery(config(), runtime.handle()),
        Err(Error::Connectivity(
            bee_core::ConnectivityError::DiscoveryCleanupPending
        ))
    ));
    release.send(()).expect("resolver still blocked");
    let deadline = Instant::now() + Duration::from_secs(2);
    while !cleanup.is_finished() && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(5));
    }
    assert!(cleanup.is_finished());
    assert!(lock(&backend).is_none());
    assert!(nodes[0].discovery_local_addr().is_none());
    assert!(nodes[0].neighbor_epoch(seed).is_some());
    assert!(matches!(
        runtime.block_on(cleanup.wait()),
        Err(Error::Connectivity(
            bee_core::ConnectivityError::DiscoveryCloseTimeout
        ))
    ));
    assert!(matches!(
        runtime.block_on(second_cleanup.wait()),
        Err(Error::Connectivity(
            bee_core::ConnectivityError::DiscoveryCloseTimeout
        ))
    ));
    Ok(())
}

pub(super) fn diagnostic_fixture() -> (Discovery, Worker) {
    let (control, receiver) = mpsc::sync_channel(CONTROL_QUEUE);
    let results = Arc::new(Mutex::new(None));
    let backend = Arc::new(Mutex::new(None));
    let allowed = Arc::new(AtomicBool::new(true));
    let stopping = Arc::new(AtomicBool::new(false));
    let generation = Arc::new(AtomicU64::new(1));
    let clock = Arc::new(AtomicU64::new(CLOCK_UNKNOWN));
    let permit_epoch = Arc::new(AtomicU64::new(1));
    let started = Instant::now();
    let stop_requested = Arc::new(AtomicBool::new(false));
    let outcome = Arc::new(Outcome::default());
    #[cfg(feature = "connectivity-mapping")]
    let test_announce = Arc::new(Mutex::new(None));
    let local = Arc::new(AtomicU32::new(Ipv4Addr::LOCALHOST.to_bits()));
    let worker = Worker {
        secret: PathBuf::from("unused"),
        network: [0; 6],
        local: Arc::clone(&local),
        bootstrap: Vec::new(),
        bootstrap_names: Vec::new(),
        options: Default::default(),
        seeds: Vec::new(),
        native: None,
        control: receiver,
        results: Arc::clone(&results),
        backend: Arc::clone(&backend),
        allowed: Arc::clone(&allowed),
        stopping: Arc::clone(&stopping),
        stop_requested: Arc::clone(&stop_requested),
        generation: Arc::clone(&generation),
        clock: Arc::clone(&clock),
        outcome: Arc::clone(&outcome),
        started,
        clean: true,
        sequence: 0,
        cycles: 0,
        rotation_deadline: None,
        pending_announce: None,
        approval: None,
        permit_epoch: Arc::clone(&permit_epoch),
        telemetry: Arc::new(crate::telemetry::Registry::default()),
        #[cfg(feature = "connectivity-mapping")]
        forced: false,
        #[cfg(feature = "connectivity-mapping")]
        test_announce: Arc::clone(&test_announce),
        #[cfg(feature = "connectivity-mapping")]
        test_cycle_id: None,
        #[cfg(feature = "connectivity-mapping")]
        test_cycle_result: None,
        empty_result_barrier: None,
        open_pause: None,
    };
    let discovery = Discovery {
        control,
        results,
        backend,
        allowed,
        member: None,
        stopping,
        stop_requested,
        generation,
        read_only: false,
        #[cfg(feature = "connectivity-mapping")]
        public_endpoint: None,
        local,
        source_socket: None,
        dynamic_seeds: false,
        seeds: Vec::new(),
        admission: Admission::new(),
        #[cfg(feature = "connectivity-mapping")]
        announce: false,
        approved: None,
        queued: false,
        permit_epoch,
        clock,
        started,
        reported: None,
        completion: Arc::new(Completion {
            outcome,
            worker: tokio::sync::Mutex::new(None),
            wait_timeout: AtomicBool::new(false),
            manual: true,
        }),
        #[cfg(feature = "connectivity-mapping")]
        test_announce,
        #[cfg(feature = "connectivity-mapping")]
        test_next_id: 0,
        #[cfg(feature = "connectivity-mapping")]
        test_worker: Arc::new(()),
        #[cfg(feature = "connectivity-mapping")]
        test_pending: None,
        #[cfg(feature = "connectivity-mapping")]
        test_binding: Some(BindingFence::synthetic()),
    };
    (discovery, worker)
}

#[cfg(feature = "isolated-kernel-fixture")]
#[test]
fn lookup_trace_records_new_retained_discarded_and_error() {
    let before = lookup_trace_clock_ns();
    let other = thread::spawn(lookup_trace_clock_ns).join().unwrap();
    let after = lookup_trace_clock_ns();
    assert!(before <= other && other <= after);

    let (_discovery, mut worker) = diagnostic_fixture();
    let address = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 1234);
    let mut trace = LookupTrace {
        generation: 1,
        query_sequence: 1,
        started_ns: 100,
        returned_ns: 142,
        elapsed_ns: 42,
        hints: 1,
        error: None,
        discarded: false,
        published_sequence: None,
        retained: false,
    };
    assert!(!worker.lookup_result(1, Ok(vec![address])));
    trace.published_sequence = Some(worker.sequence);
    assert_eq!(
        trace.json(),
        "{\"generation\":1,\"query_sequence\":1,\"started_ns\":100,\"returned_ns\":142,\"elapsed_ns\":42,\"hints\":1,\"error\":null,\"discarded\":false,\"published_sequence\":1,\"retained\":false}"
    );

    lock(&worker.results).as_mut().unwrap().observed = Some((0, false));
    trace.query_sequence = 2;
    trace.hints = 0;
    trace.retained = worker.lookup_result(1, Ok(Vec::new()));
    trace.published_sequence = None;
    assert!(trace.retained);
    assert_eq!(worker.sequence, 2);
    assert_eq!(lock(&worker.results).as_ref().unwrap().sequence, 1);
    assert_eq!(
        trace.json(),
        "{\"generation\":1,\"query_sequence\":2,\"started_ns\":100,\"returned_ns\":142,\"elapsed_ns\":42,\"hints\":0,\"error\":null,\"discarded\":false,\"published_sequence\":null,\"retained\":true}"
    );

    trace.query_sequence = 3;
    trace.retained = false;
    trace.discarded = true;
    trace.hints = 2;
    assert_eq!(
        trace.json(),
        "{\"generation\":1,\"query_sequence\":3,\"started_ns\":100,\"returned_ns\":142,\"elapsed_ns\":42,\"hints\":2,\"error\":null,\"discarded\":true,\"published_sequence\":null,\"retained\":false}"
    );

    trace.query_sequence = 4;
    trace.discarded = false;
    trace.hints = 0;
    trace.error = Some("DISCOVERY_BUSY");
    assert!(!worker.lookup_result(1, Err("DISCOVERY_BUSY")));
    trace.published_sequence = Some(worker.sequence);
    assert_eq!(
        trace.json(),
        "{\"generation\":1,\"query_sequence\":4,\"started_ns\":100,\"returned_ns\":142,\"elapsed_ns\":42,\"hints\":0,\"error\":\"DISCOVERY_BUSY\",\"discarded\":false,\"published_sequence\":3,\"retained\":false}"
    );
}

#[test]
fn fatal_status_is_not_empty_lookup_and_worker_closes_its_backend() {
    let (_discovery, mut worker) = diagnostic_fixture();
    let backend = Arc::new(DhtBackend::test_fatal_backend());
    assert!(matches!(
        backend.lookup([0; 20]),
        Err(Error::Connectivity(
            bee_core::ConnectivityError::DhtNativeIoFailed
        ))
    ));
    *lock(&worker.backend) = Some(backend);
    assert!(worker.backend_fatal());
    assert!(worker.close());
    assert!(lock(&worker.backend).is_none());
    assert!(!worker.backend_fatal());
}

#[test]
fn exhausted_discovery_prefix_preserves_global_credit_for_another_prefix() {
    let mut admission = Admission::new();
    let mut batch = Snapshot {
        sequence: 1,
        generation: 1,
        ..Snapshot::default()
    };
    for i in 1..=u8::try_from(PREFIX_LIMIT).unwrap() {
        let seed = [i; 32];
        let address = SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, i), 4000);
        batch.hints = vec![address];
        assert_eq!(admission.poll(&batch, &[seed], 1, 0), vec![(seed, address)]);
    }
    let seed = [99; 32];
    batch.hints = vec!["192.0.2.99:4000".parse().unwrap()];
    for _ in 0..ATTEMPTS_BURST {
        assert!(admission.poll(&batch, &[seed], 1, 1).is_empty());
    }
    assert_eq!(admission.attempts.len(), PREFIX_LIMIT as usize);
    assert_eq!(admission.prefixes[&[192, 0, 2]].last, 0);

    let other = "192.0.3.1:4000".parse().unwrap();
    batch.hints.push(other);
    assert_eq!(admission.poll(&batch, &[seed], 1, 1), vec![(seed, other)]);
}

#[test]
fn exhausted_global_discovery_budget_does_not_charge_or_create_prefixes() {
    let mut admission = Admission::new();
    assert!(admission.budget.take(ATTEMPTS_BURST as usize, 0));
    let existing: SocketAddrV4 = "192.0.2.1:4000".parse().unwrap();
    let other = "192.0.3.1:4000".parse().unwrap();
    let prefix = prefix_of(existing);
    admission.prefixes.insert(prefix, Prefix::new(0));
    let batch = Snapshot {
        sequence: 1,
        generation: 1,
        hints: vec![existing, other],
        ..Snapshot::default()
    };
    assert!(admission.poll(&batch, &[[7; 32]], 1, 1).is_empty());
    assert!(admission.attempts.is_empty());
    assert_eq!(admission.prefixes.len(), 1);
    let entry = &admission.prefixes[&prefix];
    assert_eq!(entry.last, 0);
    assert_eq!(entry.bucket.last, 0);
    assert!(entry.bucket.has_credit(PREFIX_LIMIT as usize, 1));
}

#[test]
fn discovery_pair_backoff_is_bounded_and_generation_fenced() {
    let peer = [7u8; 32];
    let address: SocketAddrV4 = "127.0.0.9:4000".parse().unwrap();
    let other: SocketAddrV4 = "127.0.1.9:4001".parse().unwrap();
    let batch = Snapshot {
        sequence: 1,
        generation: 1,
        hints: vec![address],
        ..Snapshot::default()
    };
    let mut admission = Admission::new();
    assert_eq!(admission.poll(&batch, &[peer], 1, 0), vec![(peer, address)]);
    let old = [1u8; 16];
    let id = [2u8; 16];
    admission.started(peer, address, id, 1);
    admission.finished(peer, address, old, 1, true, 10_000);
    admission.finished(peer, address, id, 2, true, 10_000);
    admission.finished(peer, other, id, 1, true, 10_000);
    assert!(admission.attempts[&(peer, address)].failure.is_none());
    admission.finished(peer, address, id, 1, true, 10_000);
    assert!(admission.poll(&batch, &[peer], 1, 10_001).is_empty());
    assert_eq!(admission.attempts[&(peer, address)].count, 1);
    // The same trusted peer may still use another tuple during this pair's backoff.
    let alternate = Snapshot {
        hints: vec![other],
        ..batch.clone()
    };
    assert_eq!(
        admission.poll(&alternate, &[peer], 1, 11_000),
        vec![(peer, other)]
    );
    assert_eq!(
        admission.poll(&batch, &[peer], 1, 15_000),
        vec![(peer, address)]
    );
    admission.started(peer, address, old, 1);
    admission.started(peer, address, id, 1);
    admission.finished(peer, address, old, 1, true, 15_001);
    assert_eq!(admission.attempts[&(peer, address)].inflight, Some((id, 1)));
    assert!(admission.attempts[&(peer, address)].failure.is_none());
    admission.finished(peer, address, id, 1, false, 15_001);
    assert!(admission.attempts[&(peer, address)].inflight.is_none());
    assert!(admission.attempts[&(peer, address)].failure.is_none());
    assert_eq!(
        admission.poll(&batch, &[peer], 1, 17_000),
        vec![(peer, address)]
    );
    admission.started(peer, address, id, 1);
    assert!(!admission.exhausted(&batch, &[peer]));
    let stale_generation = Snapshot {
        generation: 2,
        ..batch.clone()
    };
    assert!(admission.exhausted(&stale_generation, &[peer]));
    assert!(admission.poll(&batch, &[peer], 1, 19_000).is_empty());
    admission.finished(peer, address, id, 1, true, 19_000);
    assert!(admission.exhausted(&batch, &[peer]));
    assert_eq!(admission.attempts[&(peer, address)].count, 3);
    assert!(admission.poll(&batch, &[peer], 1, HINT_TTL_MS).is_empty());

    // No insertion on a feedback callback, even after the table reaches capacity.
    for index in 0..MAX_CONTAINER - admission.attempts.len() {
        let endpoint = SocketAddrV4::new(Ipv4Addr::new(10, 0, 0, index as u8 + 1), 1);
        admission
            .attempts
            .insert((peer, endpoint), Attempt::default());
    }
    let length = admission.attempts.len();
    admission.finished(peer, "127.0.2.1:2".parse().unwrap(), id, 1, true, 20_000);
    assert_eq!(length, MAX_CONTAINER);
    assert_eq!(admission.attempts.len(), length);
    // A policy generation change invalidates both old feedback and old cooldown.
    let mut next = Admission::new();
    assert_eq!(next.poll(&batch, &[peer], 1, 0), vec![(peer, address)]);
    next.started(peer, address, old, 1);
    next.finished(peer, address, old, 2, true, 10_000);
    assert!(next.attempts[&(peer, address)].failure.is_none());
    next.finished(peer, address, old, 1, true, 10_000);
    let fresh = Snapshot {
        sequence: 2,
        generation: 2,
        ..batch.clone()
    };
    assert_eq!(next.poll(&fresh, &[peer], 2, 10_001), vec![(peer, address)]);
    assert_eq!(next.attempts[&(peer, address)].count, 2);
}

#[test]
fn discovery_started_silent_neighbor_timeout_updates_only_its_pair() -> Result<()> {
    let (a, b) = (Identity::generate()?, Identity::generate()?);
    let seed = b.id();
    let mut nodes = crate::connectivity::discovery_tests::pair(a, b)?;
    let silent = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))?;
    let SocketAddr::V4(address) = silent.local_addr()? else {
        unreachable!()
    };
    let (mut discovery, _worker) = diagnostic_fixture();
    discovery.seeds = vec![seed];
    let batch = Snapshot {
        sequence: 1,
        generation: 1,
        hints: vec![address],
        ..Snapshot::default()
    };
    *lock(&discovery.results) = Some(batch.clone());
    nodes[0].discovery = Some(discovery);
    nodes[0].discovery_tick(WALL, 0)?;
    let (&id, handshake) = nodes[0]
        .session_engine
        .handshakes
        .iter()
        .next()
        .expect("started NeighborAuth");
    assert_eq!(handshake.address, Some(SocketAddr::V4(address)));
    let expiry = handshake.expires;
    assert_eq!(
        nodes[0].discovery.as_ref().unwrap().admission.attempts[&(seed, address)].inflight,
        Some((id, 1))
    );
    // Local refusal to start a second dial is not a timeout or failure feedback.
    assert!(matches!(
        nodes[0].begin_discovered_neighbor(seed, address.into(), WALL, 0),
        Err(Error::Invalid("HOP_HANDSHAKE_BUSY"))
    ));
    assert!(
        nodes[0].discovery.as_ref().unwrap().admission.attempts[&(seed, address)]
            .failure
            .is_none()
    );
    nodes[0].maintain(WALL + expiry / 1000, expiry)?;
    let entry = &nodes[0].discovery.as_ref().unwrap().admission.attempts[&(seed, address)];
    assert_eq!(
        entry.failure,
        Some((1, expiry.saturating_add(FAILURE_BACKOFF_MS)))
    );
    assert!(entry.inflight.is_none());
    assert!(nodes[0].neighbor_epoch(seed).is_none());
    assert!(
        nodes[0].session_engine.sessions.is_empty() && nodes[0].session_engine.hop_keys.is_empty()
    );
    assert!(!nodes[0].path_runtime.routes.contains_key(&seed));
    let admission = &mut nodes[0].discovery.as_mut().unwrap().admission;
    assert!(admission.poll(&batch, &[seed], 1, expiry + 1).is_empty());
    assert_eq!(admission.attempts[&(seed, address)].count, 1);
    // Stopping discovery discards its bounded table; late callbacks do not recreate it.
    drop(nodes[0].discovery.take());
    nodes[0].discovery_neighbor_finished(seed, address.into(), id, true, expiry + 1);
    assert!(nodes[0].discovery.is_none());
    Ok(())
}

#[test]
fn silent_discovery_dial_does_not_spend_busy_attempts_and_cancellation_unblocks() -> Result<()> {
    let (a, b) = (Identity::generate()?, Identity::generate()?);
    let peer = b.id();
    let mut nodes = crate::connectivity::discovery_tests::pair(a, b)?;
    let silent = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))?;
    let other = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))?;
    let SocketAddr::V4(address) = silent.local_addr()? else {
        unreachable!()
    };
    let SocketAddr::V4(alternate) = other.local_addr()? else {
        unreachable!()
    };
    let (mut discovery, _worker) = diagnostic_fixture();
    assert!(discovery.take(0).is_none());
    discovery.seeds = vec![peer];
    *lock(&discovery.results) = Some(Snapshot {
        sequence: 1,
        generation: 1,
        hints: vec![address, alternate],
        ..Snapshot::default()
    });
    nodes[0].discovery = Some(discovery);
    nodes[0].poll(WALL, 0)?;
    let (&first_id, handshake) = nodes[0]
        .session_engine
        .handshakes
        .iter()
        .next()
        .expect("first started dial");
    assert_eq!(handshake.address, Some(address.into()));
    assert_eq!(handshake.expires, 10_000);
    for now in [2_000, 4_000] {
        nodes[0].poll(WALL + now / 1000, now)?;
        assert_eq!(nodes[0].session_engine.handshakes.len(), 1);
        assert!(nodes[0].session_engine.handshakes.contains_key(&first_id));
        let admission = &nodes[0].discovery.as_ref().unwrap().admission;
        assert_eq!(admission.attempts[&(peer, address)].count, 1);
        assert!(!admission.attempts.contains_key(&(peer, alternate)));
    }
    // Keep the original snapshot sequence and TTL while isolating the backed-off pair.
    let discovery = nodes[0].discovery.as_ref().unwrap();
    lock(&discovery.results).as_mut().unwrap().hints = vec![address];
    nodes[0].poll(WALL + 10, 10_000)?;
    assert!(nodes[0].session_engine.handshakes.is_empty());
    let entry = &nodes[0].discovery.as_ref().unwrap().admission.attempts[&(peer, address)];
    assert_eq!(entry.count, 1);
    assert_eq!(entry.failure, Some((1, 10_000 + FAILURE_BACKOFF_MS)));
    nodes[0].poll(WALL + 14, 14_999)?;
    assert!(nodes[0].session_engine.handshakes.is_empty());
    assert_eq!(
        nodes[0].discovery.as_ref().unwrap().admission.attempts[&(peer, address)].count,
        1
    );
    let retry_at = 10_000 + FAILURE_BACKOFF_MS;
    nodes[0].poll(WALL + retry_at / 1000, retry_at)?;
    let (&second_id, _) = nodes[0]
        .session_engine
        .handshakes
        .iter()
        .next()
        .expect("second started dial");
    assert_ne!(first_id, second_id);
    assert_eq!(
        nodes[0].discovery.as_ref().unwrap().admission.attempts[&(peer, address)].count,
        2
    );
    // A locally cancelled half-open is reconciled without a failure and a third dial can start.
    nodes[0].session_engine.handshakes.remove(&second_id);
    let after_cancel = retry_at + 2_000;
    nodes[0].poll(WALL + after_cancel / 1000, after_cancel)?;
    let (&third_id, _) = nodes[0]
        .session_engine
        .handshakes
        .iter()
        .next()
        .expect("dial after cancellation");
    assert_ne!(second_id, third_id);
    let entry = &nodes[0].discovery.as_ref().unwrap().admission.attempts[&(peer, address)];
    assert_eq!(entry.count, 3);
    assert_eq!(entry.inflight, Some((third_id, 1)));
    assert!(entry.failure.is_none());
    Ok(())
}

#[test]
fn unrelated_neighbor_handshake_blocks_peer_selection_without_spending_credit() -> Result<()> {
    let (a, b) = (Identity::generate()?, Identity::generate()?);
    let peer = b.id();
    let mut nodes = crate::connectivity::discovery_tests::pair(a, b)?;
    let silent = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))?;
    let SocketAddr::V4(address) = silent.local_addr()? else {
        unreachable!()
    };
    let id = nodes[0].begin_discovered_neighbor(peer, address.into(), WALL, 0)?;
    let (mut discovery, _worker) = diagnostic_fixture();
    discovery.seeds = vec![peer];
    *lock(&discovery.results) = Some(Snapshot {
        sequence: 1,
        generation: 1,
        hints: vec![address],
        ..Snapshot::default()
    });
    nodes[0].discovery = Some(discovery);
    nodes[0].poll(WALL + 2, 2_000)?;
    assert!(
        nodes[0]
            .discovery
            .as_ref()
            .unwrap()
            .admission
            .attempts
            .is_empty()
    );
    nodes[0].session_engine.handshakes.remove(&id);
    nodes[0].poll(WALL + 4, 4_000)?;
    let admission = &nodes[0].discovery.as_ref().unwrap().admission;
    assert_eq!(admission.attempts[&(peer, address)].count, 1);
    assert!(admission.attempts[&(peer, address)].inflight.is_some());
    assert!(admission.attempts[&(peer, address)].failure.is_none());
    Ok(())
}

#[test]
fn discovered_neighbor_ready_clears_its_exact_inflight_association() -> Result<()> {
    let (a, b) = (Identity::generate()?, Identity::generate()?);
    let (a_id, b_id) = (a.id(), b.id());
    let mut nodes = crate::connectivity::discovery_tests::pair(a, b)?;
    let a_addr = nodes[0].addresses()?[0];
    let SocketAddr::V4(b_addr) = nodes[1].addresses()?[0] else {
        unreachable!()
    };
    nodes[1].add_peer(a_id, vec![a_addr])?;
    let (mut discovery, _worker) = diagnostic_fixture();
    discovery.seeds = vec![b_id];
    *lock(&discovery.results) = Some(Snapshot {
        sequence: 1,
        generation: 1,
        hints: vec![b_addr],
        ..Snapshot::default()
    });
    nodes[0].discovery = Some(discovery);
    nodes[0].discovery_tick(WALL, 0)?;
    assert!(
        nodes[0].discovery.as_ref().unwrap().admission.attempts[&(b_id, b_addr)]
            .inflight
            .is_some()
    );
    for _ in 0..30 {
        pump(&mut nodes, 0)?;
        if nodes[0].neighbor_epoch(b_id).is_some() {
            break;
        }
        thread::sleep(Duration::from_millis(1));
    }
    assert!(nodes[0].neighbor_epoch(b_id).is_some());
    let entry = &nodes[0].discovery.as_ref().unwrap().admission.attempts[&(b_id, b_addr)];
    assert!(entry.inflight.is_none() && entry.failure.is_none());
    let stats = nodes[0].statistics_snapshot(WALL, 0);
    assert_eq!(
        stats.counters[crate::telemetry::Counter::DiscoveryCandidatesAuthenticated as usize],
        1
    );
    assert_eq!(
        stats.counters[crate::telemetry::Counter::CandidateToPathSuccess as usize],
        0
    );
    session(&mut nodes, 0, 1, 0)?;
    let route = path(&mut nodes, &[0, 1], 0)?;
    assert_eq!(
        nodes[0].statistics_snapshot(WALL, 0).counters
            [crate::telemetry::Counter::CandidateToPathSuccess as usize],
        1
    );
    let transport = nodes[0].path_transport(route, false, 0)?;
    let peer = transport.next_hop;
    let endpoint = (transport.socket, transport.remote_addr);
    let epoch = transport.hop_epoch;
    assert!(nodes[0].discovery_path_proven(peer, endpoint, epoch, true, 0));
    assert!(!nodes[0].discovery_path_proven(
        peer,
        (
            endpoint.0,
            SocketAddr::from(([127, 0, 0, 2], b_addr.port()))
        ),
        epoch,
        true,
        0
    ));
    assert!(!nodes[0].discovery_path_proven(peer, (endpoint.0 + 1, endpoint.1), epoch, true, 0));
    assert!(!nodes[0].discovery_path_proven(peer, endpoint, [0; 16], true, 0));
    assert!(!nodes[0].discovery_path_proven(peer, endpoint, epoch, false, 0));
    assert!(!nodes[0].discovery_path_proven(peer, endpoint, epoch, true, 60_000));
    nodes[0]
        .discovery
        .as_ref()
        .unwrap()
        .generation
        .fetch_add(1, Ordering::AcqRel);
    assert!(!nodes[0].discovery_path_proven(peer, endpoint, epoch, true, 0));
    nodes[0].mark_down(b_id, WALL, 1);
    assert!(
        nodes[0].discovery.as_ref().unwrap().admission.attempts[&(b_id, b_addr)]
            .authenticated
            .is_none()
    );
    Ok(())
}

#[test]
fn path_ready_requires_the_actual_discovery_udp_arrival() -> Result<()> {
    use crate::telemetry::Counter;
    use bee_core::control::Payload;

    // The real signed READY is produced by the peer; the ingress tuple/carrier is varied at
    // the private dispatch seam to model independently validated alternate transports.
    for case in 0..4 {
        let (a, b) = (Identity::generate()?, Identity::generate()?);
        let (a_id, b_id) = (a.id(), b.id());
        let mut trust = Trust::new(network_id(&a.public()));
        trust.add(a.public(), true, true);
        trust.add(b.public(), true, true);
        let mut nodes = vec![
            Node::bind(
                a,
                trust.clone(),
                &[
                    SocketAddr::from(([127, 0, 0, 1], 0)),
                    SocketAddr::from(([0u16, 0, 0, 0, 0, 0, 0, 1], 0)),
                ],
            )?,
            Node::bind(b, trust, &[SocketAddr::from(([127, 0, 0, 1], 0))])?,
        ];
        let a_addr = nodes[0].addresses()?[0];
        let SocketAddr::V4(b_addr) = nodes[1].addresses()?[0] else {
            unreachable!()
        };
        nodes[1].add_peer(a_id, vec![a_addr])?;
        let (mut discovery, _worker) = diagnostic_fixture();
        discovery.seeds = vec![b_id];
        *lock(&discovery.results) = Some(Snapshot {
            sequence: 1,
            generation: 1,
            hints: vec![b_addr],
            ..Snapshot::default()
        });
        nodes[0].discovery = Some(discovery);
        nodes[0].discovery_tick(WALL, 0)?;
        pump(&mut nodes, 0)?;
        assert!(nodes[0].neighbor_epoch(b_id).is_some());
        session(&mut nodes, 0, 1, 0)?;

        let alternate4 = SocketAddr::from(([127, 0, 0, 2], b_addr.port()));
        let alternate6 = SocketAddr::from(([0u16, 0, 0, 0, 0, 0, 0, 1], b_addr.port()));
        let neighbor = nodes[0].transports.neighbors.get_mut(&b_id).unwrap();
        neighbor.endpoints.insert(alternate4);
        neighbor.validated.insert((0, alternate4), 60_000);
        neighbor.endpoints.insert(alternate6);
        neighbor.validated.insert((1, alternate6), 60_000);

        let path = nodes[0].install(vec![a_id, b_id], 60, WALL, 0)?;
        let mut buffer = [0u8; 65536];
        let mut ready = None;
        // Drive the real Request/Grant/Commit exchange without letting source poll consume READY.
        for _ in 0..16 {
            nodes[1].poll(WALL, 0)?;
            for _ in 0..128 {
                match nodes[0].transports.sockets[0].recv_from(&mut buffer) {
                    Ok((size, address)) => {
                        let bytes = &buffer[..size];
                        if let Ok(frame) =
                            bee_wire::envelope::SignedFrame::decode(bytes, crate::UDP_MAX)
                            && matches!(Payload::decode(frame.header.message_type, frame.payload),
                                Ok(Payload::Ready { path: id, .. }) if id == path)
                        {
                            assert_eq!(address, SocketAddr::V4(b_addr));
                            ready = Some(bytes.to_vec());
                            break;
                        }
                        let require_hop_auth = !nodes[0].transports.trusted_sockets.contains(&0);
                        if let Err(error) = nodes[0].datagram_at_from(
                            0,
                            address,
                            &mut buffer[..size],
                            WALL,
                            0,
                            (require_hop_auth, Some(crate::TransportKind::Udp4)),
                        ) {
                            nodes[0].record_drop(error);
                        }
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => break,
                    Err(error) => return Err(error.into()),
                }
            }
            if ready.is_some() {
                break;
            }
        }
        let mut ready = ready.expect("peer must send Path READY");
        let (socket, address, transport) = match case {
            0 => (0, SocketAddr::V4(b_addr), crate::TransportKind::Udp4),
            1 => (0, alternate4, crate::TransportKind::Udp4),
            2 => (1, alternate6, crate::TransportKind::Udp6),
            _ => (0, SocketAddr::V4(b_addr), crate::TransportKind::Tcp4),
        };
        if case == 3 {
            // Model an already authenticated alternate TCP seat. Merely labeling the
            // dispatch as TCP must not borrow the proof of the same logical UDP tuple.
            assert!(
                nodes[0]
                    .datagram_at_from(
                        socket,
                        address,
                        &mut ready,
                        WALL,
                        0,
                        (true, Some(transport))
                    )
                    .is_err()
            );
            let (left, _right) = crate::stream::lab_pair(0)?;
            let mut edge = crate::tcp::Edge::new(b_id, crate::tcp::Carrier::Lab(left));
            edge.until = 60_000;
            edge.ready = true;
            nodes[0].transports.tcp.insert((socket, address), edge);
        }
        let duplicate = ready.clone();
        nodes[0].datagram_at_from(
            socket,
            address,
            &mut ready,
            WALL,
            0,
            (true, Some(transport)),
        )?;
        assert!(nodes[0].is_active(path, 0));
        if case != 3 {
            assert_eq!(
                nodes[0].path_transport(path, false, 0)?.remote_addr,
                SocketAddr::V4(b_addr)
            );
        }
        assert_eq!(
            nodes[0].statistics_snapshot(WALL, 0).counters
                [Counter::CandidateToPathSuccess as usize],
            u64::from(case == 0)
        );
        let mut duplicate = duplicate;
        let _ = nodes[0].datagram_at_from(
            socket,
            address,
            &mut duplicate,
            WALL,
            0,
            (true, Some(transport)),
        );
        assert_eq!(
            nodes[0].statistics_snapshot(WALL, 0).counters
                [Counter::CandidateToPathSuccess as usize],
            u64::from(case == 0)
        );
    }
    Ok(())
}

#[test]
fn ready_attribution_requires_the_exact_live_pair_generation_and_arrival() -> Result<()> {
    use crate::telemetry::Counter;
    let (a, b) = (Identity::generate()?, Identity::generate()?);
    let peer = b.id();
    let mut nodes = crate::connectivity::discovery_tests::pair(a, b)?;
    let address: SocketAddrV4 = "127.0.0.9:4000".parse().unwrap();
    let endpoint = (0, SocketAddr::V4(address));
    let id = [7; 16];
    let epoch = [8; 16];
    for case in 0..8 {
        let (mut discovery, _worker) = diagnostic_fixture();
        let batch = Snapshot {
            sequence: 1,
            generation: 1,
            hints: vec![address],
            ..Snapshot::default()
        };
        assert_eq!(
            discovery.admission.poll(&batch, &[peer], 1, 0),
            vec![(peer, address)]
        );
        discovery.admission.started(peer, address, id, 1);
        discovery
            .admission
            .attempts
            .get_mut(&(peer, address))
            .unwrap()
            .inflight_socket = Some(0);
        if case == 5 {
            discovery.generation.fetch_add(1, Ordering::AcqRel);
        }
        if case == 6 {
            discovery.withdraw();
        }
        nodes[0].discovery = Some(discovery);
        let actual_peer = if case == 1 { [99; 32] } else { peer };
        let target = if case == 2 {
            (endpoint.0, SocketAddr::from(([127, 0, 0, 8], 4000)))
        } else if case == 3 {
            (1, endpoint.1)
        } else {
            endpoint
        };
        let arrival = if case == 4 { None } else { Some(endpoint) };
        nodes[0].discovery_neighbor_ready(
            actual_peer,
            target,
            if case == 0 { [6; 16] } else { id },
            epoch,
            (arrival, case != 7),
            0,
        );
        assert_eq!(
            nodes[0].statistics_snapshot(WALL, 0).counters
                [Counter::DiscoveryCandidatesAuthenticated as usize],
            0
        );
        drop(nodes[0].discovery.take());
    }
    let (mut discovery, _worker) = diagnostic_fixture();
    let batch = Snapshot {
        sequence: 1,
        generation: 1,
        hints: vec![address],
        ..Snapshot::default()
    };
    discovery.admission.poll(&batch, &[peer], 1, 0);
    discovery.admission.started(peer, address, id, 1);
    discovery
        .admission
        .attempts
        .get_mut(&(peer, address))
        .unwrap()
        .inflight_socket = Some(0);
    nodes[0].discovery = Some(discovery);
    nodes[0].discovery_neighbor_ready(peer, endpoint, id, epoch, (Some(endpoint), true), 0);
    nodes[0].discovery_neighbor_ready(peer, endpoint, id, epoch, (Some(endpoint), true), 0);
    assert_eq!(
        nodes[0].statistics_snapshot(WALL, 0).counters
            [Counter::DiscoveryCandidatesAuthenticated as usize],
        1
    );
    Ok(())
}

#[test]
fn non_discovery_and_cancelled_dials_do_not_report_remote_failure() -> Result<()> {
    let (a, b) = (Identity::generate()?, Identity::generate()?);
    let peer = b.id();
    let mut nodes = crate::connectivity::discovery_tests::pair(a, b)?;
    let silent = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))?;
    let SocketAddr::V4(address) = silent.local_addr()? else {
        unreachable!()
    };
    let (mut discovery, _worker) = diagnostic_fixture();
    let batch = Snapshot {
        sequence: 1,
        generation: 1,
        hints: vec![address],
        ..Snapshot::default()
    };
    assert_eq!(
        discovery.admission.poll(&batch, &[peer], 1, 0),
        vec![(peer, address)]
    );
    nodes[0].discovery = Some(discovery);
    // Same tuple, but this dial did not come from the discovery worker's dispatch.
    let id = nodes[0].begin_discovered_neighbor(peer, address.into(), WALL, 0)?;
    let expiry = nodes[0].session_engine.handshakes[&id].expires;
    nodes[0].maintain(WALL + expiry / 1000, expiry)?;
    assert!(
        nodes[0].discovery.as_ref().unwrap().admission.attempts[&(peer, address)]
            .failure
            .is_none()
    );
    // An associated attempt explicitly removed before its deadline cannot manufacture feedback.
    let id = nodes[0].begin_discovered_neighbor(peer, address.into(), WALL, expiry + 1)?;
    nodes[0]
        .discovery
        .as_mut()
        .unwrap()
        .admission
        .started(peer, address, id, 1);
    let expires = nodes[0].session_engine.handshakes[&id].expires;
    nodes[0].session_engine.handshakes.remove(&id);
    nodes[0].maintain(WALL + expires / 1000, expires)?;
    assert!(
        nodes[0].discovery.as_ref().unwrap().admission.attempts[&(peer, address)]
            .failure
            .is_none()
    );
    Ok(())
}

#[test]
fn discovery_feedback_does_not_revoke_healthy_data_path() -> Result<()> {
    let mut nodes = crate::experiment::setup_hop(2, &[(0, 1)], false)?;
    let peer = nodes[1].id();
    session(&mut nodes, 0, 1, 0)?;
    let route = path(&mut nodes, &[0, 1], 0)?;
    let hop = nodes[0].neighbor_epoch(peer);
    let epoch = nodes[0].session_epoch(peer);
    let address: SocketAddrV4 = "127.0.0.9:4000".parse().unwrap();
    let batch = Snapshot {
        sequence: 1,
        generation: 1,
        hints: vec![address],
        ..Snapshot::default()
    };
    let (mut discovery, _worker) = diagnostic_fixture();
    assert_eq!(
        discovery.admission.poll(&batch, &[peer], 1, 0),
        vec![(peer, address)]
    );
    let id = [3u8; 16];
    discovery.admission.started(peer, address, id, 1);
    nodes[0].discovery = Some(discovery);
    nodes[0].discovery_neighbor_finished(peer, address.into(), id, true, 1);
    assert_eq!(nodes[0].neighbor_epoch(peer), hop);
    assert_eq!(nodes[0].session_epoch(peer), epoch);
    assert!(nodes[0].is_active(route, 1));
    let packet = ipv4(b"healthy path survives endpoint feedback");
    nodes[0].send_ip(route, &packet, 8, None, 1)?;
    pump(&mut nodes, 1)?;
    assert!(
        nodes[1]
            .receive_ip()
            .is_some_and(|received| received.packet == packet)
    );
    Ok(())
}

#[test]
fn timeout_metric_distinguishes_responder_and_initiator_half_open() -> Result<()> {
    let (a, b) = (Identity::generate()?, Identity::generate()?);
    let peer = b.id();
    let mut nodes = crate::connectivity::discovery_tests::pair(a, b)?;
    let silent = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))?;
    let address = silent.local_addr()?;
    let id = nodes[0].begin_discovered_neighbor(peer, address, WALL, 0)?;
    // This is a role-classification unit, not a simulated remote handshake result.
    let handshake = nodes[0].session_engine.handshakes.get_mut(&id).unwrap();
    handshake.initiator = false;
    let expires = handshake.expires;
    nodes[0].maintain(WALL + expires / 1000, expires)?;
    assert_eq!(
        nodes[0].statistics_snapshot(WALL, expires).counters
            [crate::telemetry::Counter::DialTimeouts as usize],
        0
    );
    let now = expires + 1;
    let id = nodes[0].begin_discovered_neighbor(peer, address, WALL, now)?;
    let expires = nodes[0].session_engine.handshakes[&id].expires;
    nodes[0].maintain(WALL + expires / 1000, expires)?;
    assert_eq!(
        nodes[0].statistics_snapshot(WALL, expires).counters
            [crate::telemetry::Counter::DialTimeouts as usize],
        1
    );
    Ok(())
}

#[test]
fn manual_fixture_does_not_claim_a_join() {
    let (discovery, worker) = diagnostic_fixture();
    let cleanup = DiscoveryCleanup {
        completion: Arc::clone(&discovery.completion),
        results: None,
        reported: None,
    };
    assert!(!cleanup.is_finished());
    assert!(!cleanup.seal());
    assert!(matches!(
        cleanup.result(),
        Err(Error::Connectivity(
            bee_core::ConnectivityError::DiscoveryCleanupPending
        ))
    ));
    worker.outcome.set(Outcome::CLEAN);
    assert_eq!(cleanup.completion.outcome.get(), Outcome::CLEAN);
    assert!(matches!(
        cleanup.result(),
        Err(Error::Connectivity(
            bee_core::ConnectivityError::DiscoveryCleanupPending
        ))
    ));
    assert!(!cleanup.is_finished());
    assert!(
        DiscoveryCleanup {
            completion: Completion::done(),
            results: None,
            reported: None,
        }
        .is_finished()
    );
}

#[cfg(feature = "connectivity-mapping")]
#[test]
fn tracked_unattempted_and_stale_cycles_release_only_finished_slots() {
    let (mut discovery, mut worker) = diagnostic_fixture();
    let external = "127.0.0.1:4000".parse().expect("address");
    let approval = TestApproval {
        generation: 1,
        epoch: 1,
        external,
    };
    for _ in 0..CONTROL_QUEUE {
        assert!(discovery.control.try_send(Command::Cycle).is_ok());
    }
    let next_id = discovery.test_next_id;
    assert!(matches!(
        discovery.test_tracked_cycle(),
        Err(Error::Connectivity(
            bee_core::ConnectivityError::DiscoveryQueueFull
        ))
    ));
    assert_eq!(discovery.test_next_id, next_id);
    assert_eq!(discovery.test_pending, None);
    for _ in 0..CONTROL_QUEUE {
        assert!(matches!(worker.control.try_recv(), Ok(Command::Cycle)));
    }
    let handle = discovery.test_tracked_cycle().expect("queued");
    assert_eq!(discovery.test_next_id, next_id + 1);
    assert_eq!(discovery.test_pending, Some(handle.id));
    assert!(!discovery.test_cancel_cycle(handle.clone()));
    assert!(matches!(worker.wait(1), Woke::Timeout));
    worker.finish_test_cycle();
    assert_eq!(
        discovery.test_announce_result(handle, approval),
        Some(TestAnnounceOutcome::NotAttempted)
    );

    discovery.approved = Some((1, external, u64::MAX));
    discovery.queued = true;
    let approval = discovery.test_approval().expect("approval");
    let handle = discovery.test_tracked_cycle().expect("queued");
    assert!(matches!(worker.wait(1), Woke::Timeout));
    worker.test_cycle_result = Some((approval, TestAnnounceOutcome::Succeeded));
    worker.finish_test_cycle();
    discovery.permit_epoch.fetch_add(1, Ordering::AcqRel);
    assert_eq!(
        discovery.test_announce_result(handle, approval),
        Some(TestAnnounceOutcome::Stale)
    );
    let next = discovery.test_tracked_cycle().expect("new request");
    assert!(!discovery.test_cancel_cycle(next.clone()));
    assert!(matches!(worker.wait(1), Woke::Timeout));
    worker.finish_test_cycle();
    assert!(discovery.test_cancel_cycle(next));
}

#[cfg(feature = "connectivity-mapping")]
#[test]
fn stopped_worker_releases_only_its_unconsumed_cycle() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime");
    for outcome in [Outcome::CLEAN, Outcome::DIRTY, Outcome::UNKNOWN] {
        let (mut discovery, worker) = diagnostic_fixture();
        let (mut other, _other_worker) = diagnostic_fixture();
        let (release, blocked) = tokio::sync::oneshot::channel::<()>();
        let task = runtime.spawn(async move {
            let _ = blocked.await;
            true
        });
        discovery.completion = Completion::new(Arc::new(Outcome::default()), task);
        let approval = TestApproval {
            generation: 1,
            epoch: 1,
            external: "127.0.0.1:4000".parse().expect("address"),
        };
        let handle = discovery.test_tracked_cycle().expect("queued");
        let other_handle = other.test_tracked_cycle().expect("queued");
        assert!(
            matches!(worker.control.try_recv(), Ok(Command::TrackedCycle(id)) if id == handle.id)
        );
        assert_eq!(
            discovery.test_announce_result(handle.clone(), approval),
            None
        );
        assert_eq!(discovery.test_pending, Some(handle.id));
        discovery.completion.outcome.set(outcome);
        assert_eq!(
            discovery.test_announce_result(handle.clone(), approval),
            None
        );
        assert_eq!(discovery.test_pending, Some(handle.id));
        assert_eq!(discovery.test_announce_result(other_handle, approval), None);
        assert_eq!(discovery.test_pending, Some(handle.id));
        let slot = Arc::clone(&discovery.test_announce);
        let guard = lock(&slot);
        assert_eq!(
            discovery.test_announce_result(handle.clone(), approval),
            None
        );
        assert_eq!(discovery.test_pending, Some(handle.id));
        drop(guard);
        let completion = Arc::clone(&discovery.completion);
        let guard = completion.worker.try_lock().expect("worker lock");
        assert_eq!(
            discovery.test_announce_result(handle.clone(), approval),
            None
        );
        drop(guard);
        release.send(()).expect("release worker");
        runtime.block_on(async {
            tokio::time::timeout(Duration::from_secs(2), async {
                loop {
                    if completion
                        .worker
                        .try_lock()
                        .ok()
                        .and_then(|slot| slot.as_ref().map(|task| task.is_finished()))
                        .unwrap_or(false)
                    {
                        break;
                    }
                    tokio::task::yield_now().await;
                }
            })
            .await
            .expect("worker finished");
        });
        assert_eq!(
            discovery.test_announce_result(handle, approval),
            Some(TestAnnounceOutcome::WorkerStopped)
        );
        assert_eq!(discovery.test_pending, None);
        assert!(discovery.test_tracked_cycle().is_ok());
    }
}

#[cfg(feature = "connectivity-mapping")]
#[test]
fn unattempted_cycle_is_stale_after_authorization_changes() {
    for change in 0..6 {
        let (mut discovery, worker) = diagnostic_fixture();
        let approval = TestApproval {
            generation: 1,
            epoch: 1,
            external: "127.0.0.1:4000".parse().expect("address"),
        };
        let handle = discovery.test_tracked_cycle().expect("queued");
        let mut result = TestAnnounceResult {
            id: handle.id,
            approval: None,
            outcome: TestAnnounceOutcome::NotAttempted,
        };
        assert_eq!(
            discovery.test_announce_stale_reason(&handle, &result, approval),
            None
        );
        match change {
            0 => {
                discovery.generation.fetch_add(1, Ordering::AcqRel);
            }
            1 => {
                discovery.permit_epoch.fetch_add(1, Ordering::AcqRel);
            }
            2 => {
                discovery.approved = Some((1, approval.external, u64::MAX));
                discovery.queued = true;
            }
            3 => discovery.queued = true,
            4 => result.approval = Some(approval),
            _ => {
                discovery.generation.fetch_add(1, Ordering::AcqRel);
                discovery.permit_epoch.fetch_add(1, Ordering::AcqRel);
            }
        }
        *lock(&worker.test_announce) = Some(result.clone());
        let expected = [
            "generation_changed",
            "epoch_changed",
            "approval_mirror_changed",
            "queue_state_changed",
            "result_has_approval",
            "generation_changed",
        ][change];
        assert_eq!(
            discovery.test_announce_stale_reason(&handle, &result, approval),
            Some(expected)
        );
        assert_eq!(
            discovery.test_announce_result(handle, approval),
            Some(TestAnnounceOutcome::Stale)
        );
        assert_eq!(discovery.test_pending, None);
    }
}

#[cfg(feature = "connectivity-mapping")]
#[test]
fn synthetic_approval_reports_full_and_disconnected_queue() {
    let (mut discovery, worker) = diagnostic_fixture();
    let external = "127.0.0.1:4000".parse().expect("address");
    for _ in 0..CONTROL_QUEUE {
        assert!(discovery.control.try_send(Command::Cycle).is_ok());
    }
    assert!(matches!(
        discovery.test_approve(external, None, 100),
        Err(Error::Connectivity(
            bee_core::ConnectivityError::DiscoveryQueueFull
        ))
    ));
    assert!(!discovery.queued);
    assert!(discovery.test_approval().is_none());
    drop(worker);
    assert!(matches!(
        discovery.test_approve(external, None, 100),
        Err(Error::Connectivity(
            bee_core::ConnectivityError::DiscoveryWorkerGone
        ))
    ));
    assert!(!discovery.queued);
    assert!(discovery.test_approval().is_none());
}

#[cfg(feature = "connectivity-mapping")]
#[test]
fn mapping_replaces_earlier_stun_approval_without_reviving_it() {
    let (mut discovery, _worker) = diagnostic_fixture();
    discovery.clock.store(0, Ordering::Release);
    let local = "192.168.2.5:47818".parse().unwrap();
    let make_candidate = |observed: bool, observed_ms, revision, port| {
        let (source, reader) = tokio::sync::watch::channel(portmapper::BindingState {
            revision: 1,
            valid: true,
        });
        Candidate {
            mapping_generation: 1,
            observed_ms,
            revision,
            socket: 0,
            local,
            external: SocketAddrV4::new(Ipv4Addr::new(8, 8, 8, 8), port),
            deadline: 30_000,
            binding: Some(BindingFence {
                reader,
                expected_revision: 1,
                #[cfg(target_os = "linux")]
                native: None,
                _source: observed.then_some(source),
                socket: None,
                policy: None,
            }),
        }
    };
    let stun = make_candidate(true, 120, 120, 47818);
    let mapped = make_candidate(false, 625, 1, 50575);
    let mut window = None;
    discovery.approve(120, Some(stun.clone()), &mut window);
    let first = discovery.test_approval().unwrap();
    discovery.approve(625, Some(mapped.clone()), &mut window);
    let next = discovery.test_approval().unwrap();
    assert_eq!(next.external, mapped.external);
    assert_ne!(next.epoch, first.epoch);
    discovery.approve(626, Some(stun), &mut window);
    assert!(discovery.test_approval().is_none());
    assert_eq!(window.unwrap().fact.external, mapped.external);
}

#[cfg(feature = "connectivity-mapping")]
#[test]
fn tracked_result_checks_binding_without_host_revocation() {
    for close in [false, true] {
        let (mut discovery, worker) = diagnostic_fixture();
        discovery.clock.store(0, Ordering::Release);
        let external = "127.0.0.1:4000".parse().expect("address");
        let (source, reader) = tokio::sync::watch::channel(portmapper::BindingState {
            revision: 7,
            valid: true,
        });
        let candidate = Candidate {
            mapping_generation: 1,
            observed_ms: 0,
            revision: 7,
            socket: 0,
            local: external,
            external,
            deadline: 60_000,
            binding: Some(BindingFence {
                reader,
                expected_revision: 7,
                #[cfg(target_os = "linux")]
                native: None,
                _source: None,
                socket: None,
                policy: None,
            }),
        };
        discovery.approve(0, Some(candidate), &mut None);
        let approval = discovery.test_approval().expect("approval");
        let handle = discovery.test_tracked_cycle().expect("queued");
        *lock(&worker.test_announce) = Some(TestAnnounceResult {
            id: handle.id,
            approval: Some(approval),
            outcome: TestAnnounceOutcome::Succeeded,
        });
        if close {
            drop(source);
        } else {
            source
                .send(portmapper::BindingState {
                    revision: 8,
                    valid: true,
                })
                .expect("receiver");
        }
        assert_eq!(discovery.test_approval(), Some(approval));
        assert_eq!(
            discovery.test_announce_result(handle, approval),
            Some(TestAnnounceOutcome::Stale)
        );
        assert!(discovery.test_tracked_cycle().is_ok());
    }
}

#[cfg(feature = "connectivity-mapping")]
#[test]
fn tracked_announcement_rejects_old_epoch() {
    let (mut discovery, worker) = diagnostic_fixture();
    let external = "127.0.0.1:4000".parse().expect("address");
    discovery.approved = Some((1, external, 100));
    discovery.queued = true;
    let approval = discovery.test_approval().expect("approval");
    let id = discovery.test_tracked_cycle().expect("queued");
    *lock(&worker.test_announce) = Some(TestAnnounceResult {
        id: id.id,
        approval: Some(TestApproval {
            epoch: approval.epoch + 1,
            ..approval
        }),
        outcome: TestAnnounceOutcome::Failed("refused".to_string()),
    });
    assert_eq!(
        discovery.test_announce_result(id.clone(), approval),
        Some(TestAnnounceOutcome::Stale)
    );
    discovery.permit_epoch.fetch_add(1, Ordering::AcqRel);
    assert_eq!(discovery.test_announce_result(id, approval), None);
}

#[cfg(feature = "connectivity-mapping")]
#[test]
fn tracked_success_is_not_a_refusal_or_a_different_cycle() {
    let (mut discovery, worker) = diagnostic_fixture();
    discovery.completion.outcome.set(Outcome::UNKNOWN);
    let external = "127.0.0.1:4000".parse().expect("address");
    discovery.approved = Some((1, external, 100));
    discovery.queued = true;
    let approval = discovery.test_approval().expect("approval");
    let id = discovery.test_tracked_cycle().expect("queued");
    *lock(&worker.test_announce) = Some(TestAnnounceResult {
        id: id.id + 1,
        approval: Some(approval),
        outcome: TestAnnounceOutcome::Succeeded,
    });
    assert_eq!(discovery.test_announce_result(id.clone(), approval), None);
    lock(&worker.test_announce).as_mut().expect("result").id = id.id;
    assert_eq!(
        discovery.test_announce_result(id, approval),
        Some(TestAnnounceOutcome::Succeeded)
    );
}

#[cfg(feature = "connectivity-mapping")]
#[test]
fn tracked_cycle_handles_belong_to_one_worker() {
    let (mut first, first_worker) = diagnostic_fixture();
    let (mut second, second_worker) = diagnostic_fixture();
    let external = "127.0.0.1:4000".parse().expect("address");
    for discovery in [&mut first, &mut second] {
        discovery.approved = Some((1, external, 100));
        discovery.queued = true;
    }
    let approval = first.test_approval().expect("approval");
    assert_eq!(second.test_approval(), Some(approval));
    let first_handle = first.test_tracked_cycle().expect("queued");
    let second_handle = second.test_tracked_cycle().expect("queued");
    assert_eq!(first_handle.id, second_handle.id);
    for worker in [&first_worker, &second_worker] {
        *lock(&worker.test_announce) = Some(TestAnnounceResult {
            id: first_handle.id,
            approval: Some(approval),
            outcome: TestAnnounceOutcome::Succeeded,
        });
    }
    assert_eq!(
        first.test_announce_result(second_handle.clone(), approval),
        None
    );
    assert_eq!(
        second.test_announce_result(first_handle.clone(), approval),
        None
    );
    assert_eq!(
        first.test_announce_result(first_handle.clone(), approval),
        Some(TestAnnounceOutcome::Succeeded)
    );
    drop(first);
    drop(first_worker);
    assert_eq!(second.test_announce_result(first_handle, approval), None);
    assert_eq!(
        second.test_announce_result(second_handle, approval),
        Some(TestAnnounceOutcome::Succeeded)
    );
}

#[test]
fn lookup_results_preserve_fresh_hints_and_report_errors_without_stale_revival() {
    let (mut discovery, mut worker) = diagnostic_fixture();
    let hint = "127.0.0.9:4000".parse().expect("literal hint");
    worker.lookup_result(1, Ok(vec![hint]));
    assert!(discovery.take(0).is_none());
    worker.lookup_result(1, Ok(Vec::new()));
    let retained = lock(&worker.results).as_ref().expect("published").clone();
    assert_eq!(retained.sequence, 1);
    assert_eq!(retained.hints, vec![hint]);
    assert_eq!(retained.error, None);
    assert_eq!(retained.observed, Some((0, false)));
    // A retained sequence still receives the independent announcement outcome, not a new TTL.
    worker.publish_announce(1, Some("DISCOVERY_ANNOUNCE_FAILED"));
    let announced = lock(&worker.results).as_ref().expect("retained").clone();
    assert_eq!(announced.sequence, retained.sequence);
    assert_eq!(announced.hints, retained.hints);
    assert_eq!(announced.observed, retained.observed);
    assert_eq!(announced.error, None);
    assert_eq!(announced.announce_error, Some("DISCOVERY_ANNOUNCE_FAILED"));
    assert_eq!(
        discovery.take(1),
        Some((Some("DISCOVERY_ANNOUNCE_FAILED"), Vec::new()))
    );
    assert!(discovery.take(2).is_none());
    worker.publish_announce(1, None);
    assert!(discovery.take(HINT_TTL_MS).is_none());
    worker.lookup_result(1, Ok(Vec::new()));
    assert_eq!(
        discovery.take(HINT_TTL_MS),
        Some((Some("DISCOVERY_LOOKUP_EMPTY"), Vec::new()))
    );
    assert!(discovery.take(HINT_TTL_MS).is_none());
    // A valid new result clears the slot error, but an empty result cannot revive it later.
    worker.lookup_result(1, Ok(vec![hint]));
    assert!(discovery.take(HINT_TTL_MS + 1).is_none());
    assert_eq!(
        lock(&worker.results).as_ref().expect("published").error,
        None
    );
    worker.lookup_result(1, Err("DISCOVERY_LOOKUP_CANCELLED"));
    worker.publish_announce(1, Some("DISCOVERY_ANNOUNCE_FAILED"));
    assert_eq!(
        discovery.take(HINT_TTL_MS + 2),
        Some((Some("DISCOVERY_LOOKUP_CANCELLED"), Vec::new()))
    );
    worker.lookup_result(1, Ok(Vec::new()));
    assert_eq!(
        discovery.take(HINT_TTL_MS + 3),
        Some((Some("DISCOVERY_LOOKUP_EMPTY"), Vec::new()))
    );
    worker.publish_at(0, Vec::new(), Some("DISCOVERY_LOOKUP_EMPTY"));
    worker.publish_announce(1, Some("DISCOVERY_ANNOUNCE_FAILED"));
    assert!(discovery.take(HINT_TTL_MS + 4).is_none());
    assert_eq!(
        lock(&worker.results)
            .as_ref()
            .expect("stale")
            .announce_error,
        None
    );
    assert_eq!(
        lock(&worker.results).as_ref().expect("stale").observed,
        None
    );
}

#[test]
fn a_delayed_first_observation_keeps_hints_until_the_node_deadline_without_renewal() {
    let (mut discovery, mut worker) = diagnostic_fixture();
    let hint = "127.0.0.9:4000".parse().expect("literal hint");
    let seed = [3; 32];
    discovery.seeds.push(seed);
    worker.lookup_result(1, Ok(vec![hint]));
    assert_eq!(
        lock(&worker.results).as_ref().expect("unobserved").observed,
        None
    );
    assert_eq!(discovery.take(50_000), Some((None, vec![(seed, hint)])));
    assert!(discovery.take(50_001).is_none());
    // The next lookup completed empty; no worker time is compared with the Node's 50s.
    worker.lookup_result(1, Ok(Vec::new()));
    let retained = lock(&worker.results).as_ref().expect("retained").clone();
    assert_eq!(retained.sequence, 1);
    assert_eq!(retained.hints, vec![hint]);
    assert_eq!(retained.error, None);
    assert_eq!(retained.observed, Some((50_000, false)));
    assert_eq!(worker.sequence, 2, "the next key must still get its turn");
    worker.publish_announce(1, Some("DISCOVERY_ANNOUNCE_FAILED"));
    assert_eq!(
        discovery.take(60_000),
        Some((Some("DISCOVERY_ANNOUNCE_FAILED"), vec![(seed, hint)]))
    );
    assert!(discovery.take(60_001).is_none());
    assert_eq!(discovery.admission.received_at, 50_000);
    assert!(discovery.take(50_000 + HINT_TTL_MS).is_none());
    assert!(discovery.take(50_001 + HINT_TTL_MS).is_none());
    assert_eq!(
        lock(&worker.results).as_ref().expect("expired").observed,
        Some((50_000, true))
    );
    // Even a repeated read with a regressed sample cannot revive an expired batch.
    assert!(discovery.take(49_999 + HINT_TTL_MS).is_none());
    assert_eq!(discovery.admission.received_at, 50_000);
    worker.lookup_result(1, Ok(Vec::new()));
    assert_eq!(
        discovery.take(50_002 + HINT_TTL_MS),
        Some((Some("DISCOVERY_LOOKUP_EMPTY"), Vec::new()))
    );
    assert!(discovery.take(50_003 + HINT_TTL_MS).is_none());
    // A newer batch that has never been observed keeps the original latest-value behavior.
    worker.lookup_result(1, Ok(vec![hint]));
    worker.lookup_result(1, Ok(Vec::new()));
    assert_eq!(
        discovery.take(50_004 + HINT_TTL_MS),
        Some((Some("DISCOVERY_LOOKUP_EMPTY"), Vec::new()))
    );
    assert!(
        lock(&worker.results)
            .as_ref()
            .expect("latest")
            .hints
            .is_empty()
    );
}

#[test]
fn empty_publication_and_first_observation_share_one_linearization_boundary() {
    for node_first in [true, false] {
        let (mut discovery, mut worker) = diagnostic_fixture();
        let hint = "127.0.0.9:4000".parse().expect("literal hint");
        let seed = [3; 32];
        discovery.seeds.push(seed);
        worker.lookup_result(1, Ok(vec![hint]));
        if node_first {
            assert_eq!(discovery.take(50_000), Some((None, vec![(seed, hint)])));
            assert_eq!(
                lock(&discovery.results)
                    .as_ref()
                    .expect("observed")
                    .observed,
                Some((50_000, false))
            );
        }
        let before = (discovery.admission.seen, discovery.admission.received_at);
        let barrier = Arc::new(std::sync::Barrier::new(2));
        worker.empty_result_barrier = Some(Arc::clone(&barrier));
        let publish = thread::spawn(move || {
            worker.lookup_result(1, Ok(Vec::new()));
            worker
        });
        // The worker has checked retention and still owns the publication guard.
        barrier.wait();
        let busy = discovery.take(60_000);
        let during = (discovery.admission.seen, discovery.admission.received_at);
        // Release before asserting, so a regression cannot strand the worker at the barrier.
        barrier.wait();
        let worker = publish.join().expect("empty result worker");
        assert!(busy.is_none());
        assert_eq!(during, before, "a busy slot is not a first observation");
        assert_eq!(worker.sequence, 2);
        let snapshot = lock(&discovery.results).as_ref().expect("latest").clone();
        if node_first {
            assert_eq!(snapshot.sequence, 1);
            assert_eq!(snapshot.hints, vec![hint]);
            assert_eq!(snapshot.error, None);
            assert_eq!(snapshot.observed, Some((50_000, false)));
            assert_eq!(discovery.take(60_000), Some((None, vec![(seed, hint)])));
            assert!(discovery.take(50_000 + HINT_TTL_MS).is_none());
            assert!(discovery.take(50_001 + HINT_TTL_MS).is_none());
        } else {
            assert_eq!(snapshot.sequence, 2);
            assert!(snapshot.hints.is_empty());
            assert_eq!(snapshot.error, Some("DISCOVERY_LOOKUP_EMPTY"));
            assert_eq!(snapshot.observed, None);
            assert_eq!(
                discovery.take(60_000),
                Some((Some("DISCOVERY_LOOKUP_EMPTY"), Vec::new()))
            );
            assert!(discovery.take(60_001).is_none());
        }
    }
}

#[test]
fn a_refused_candidate_reports_the_existing_reason_once_per_batch() -> Result<()> {
    let (a, b, c) = (
        Identity::generate()?,
        Identity::generate()?,
        Identity::generate()?,
    );
    let mut trust = Trust::new(network_id(&a.public()));
    for identity in [&a, &b, &c] {
        trust.add(identity.public(), true, true);
    }
    let address = SocketAddr::from(([127, 0, 0, 1], 0));
    let mut node = Node::bind(a, trust, &[address])?;
    let claimed = std::net::UdpSocket::bind(address)?;
    let SocketAddr::V4(hint) = claimed.local_addr()? else {
        unreachable!()
    };
    node.add_peer(c.id(), vec![SocketAddr::V4(hint)])?;
    let (mut discovery, mut worker) = diagnostic_fixture();
    discovery.seeds.push(b.id());
    worker.lookup_result(1, Ok(vec![hint]));
    node.discovery = Some(discovery);
    for now in [0, 1, 2_000, 2_001, 4_000, 4_001] {
        node.discovery_tick(WALL, now)?;
    }
    assert_eq!(
        node.stats
            .drop_reasons
            .get("DISCOVERED_NEIGHBOR_CROSS_PEER"),
        Some(&1)
    );
    // The counter follows every real refusal, not the once-per-batch diagnosis above.
    assert!(
        node.statistics_snapshot(WALL, 0).counters
            [crate::telemetry::Counter::DiscoveryCandidatesRejected as usize]
            >= 1
    );
    assert!(node.session_engine.handshakes.is_empty());
    assert!(node.neighbor_epoch(b.id()).is_none());
    Ok(())
}

#[test]
fn admission_exhaustion_is_once_not_a_failed_pending_handshake_and_new_hints_recover() -> Result<()>
{
    let (a, b) = (Identity::generate()?, Identity::generate()?);
    let (a_id, b_id) = (a.id(), b.id());
    let mut trust = Trust::new(network_id(&a.public()));
    trust.add(a.public(), true, true);
    trust.add(b.public(), true, true);
    let address = SocketAddr::from(([127, 0, 0, 1], 0));
    let mut node = Node::bind(a, trust.clone(), &[address])?;
    let mut peer = Node::bind(b, trust, &[address])?;
    let silent = std::net::UdpSocket::bind(address)?;
    let SocketAddr::V4(silent_address) = silent.local_addr()? else {
        unreachable!()
    };
    let (mut discovery, mut worker) = diagnostic_fixture();
    discovery.seeds.push(b_id);
    node.discovery = Some(discovery);
    let mut started_ids = BTreeSet::new();
    for attempt in 0..3u64 {
        let started_at = attempt * 15_000;
        // A real later publication renews this snapshot's TTL, never the pair's attempt count.
        worker.lookup_result(1, Ok(vec![silent_address]));
        node.poll(WALL + started_at / 1000, started_at)?;
        let (&id, handshake) = node
            .session_engine
            .handshakes
            .iter()
            .next()
            .expect("actual silent dial");
        assert_eq!(handshake.peer, b_id);
        assert_eq!(handshake.address, Some(silent_address.into()));
        assert_eq!(handshake.expires, started_at + 10_000);
        assert!(
            started_ids.insert(id),
            "each attempt starts a new handshake"
        );
        assert_eq!(
            node.discovery.as_ref().unwrap().admission.attempts[&(b_id, silent_address)].count,
            (attempt + 1) as u8
        );
        for offset in [1, 2_000, 4_000, 9_999] {
            let now = started_at + offset;
            node.poll(WALL + now / 1000, now)?;
            assert!(
                node.session_engine.handshakes.contains_key(&id),
                "pending dial must not be replaced"
            );
            let admission = &node.discovery.as_ref().unwrap().admission;
            assert_eq!(
                admission.attempts[&(b_id, silent_address)].count,
                (attempt + 1) as u8
            );
            assert!(!admission.exhausted(
                &Snapshot {
                    sequence: 1,
                    generation: 1,
                    hints: vec![silent_address],
                    ..Snapshot::default()
                },
                &[b_id]
            ));
            assert!(
                !node
                    .stats
                    .drop_reasons
                    .contains_key("DISCOVERY_ADMISSION_EXHAUSTED")
            );
            assert!(!node.stats.drop_reasons.contains_key("HOP_HANDSHAKE_BUSY"));
        }
        let expires = started_at + 10_000;
        node.poll(WALL + expires / 1000, expires)?;
        assert!(!node.session_engine.handshakes.contains_key(&id));
        let entry = &node.discovery.as_ref().unwrap().admission.attempts[&(b_id, silent_address)];
        assert_eq!(entry.count, (attempt + 1) as u8);
        assert_eq!(entry.failure, Some((1, expires + FAILURE_BACKOFF_MS)));
        if attempt < 2 {
            for offset in [1, FAILURE_BACKOFF_MS - 1] {
                let now = expires + offset;
                node.poll(WALL + now / 1000, now)?;
                assert!(
                    node.session_engine.handshakes.is_empty(),
                    "backoff must prevent a new dial"
                );
                assert!(
                    !node
                        .stats
                        .drop_reasons
                        .contains_key("DISCOVERY_ADMISSION_EXHAUSTED")
                );
            }
        }
    }
    assert_eq!(started_ids.len(), 3);
    for now in [40_001, 40_002] {
        node.poll(WALL + now / 1000, now)?;
    }
    assert_eq!(
        node.stats.drop_reasons.get("DISCOVERY_ADMISSION_EXHAUSTED"),
        Some(&1)
    );
    assert!(!node.stats.drop_reasons.contains_key("HOP_HANDSHAKE_BUSY"));
    assert!(
        !node
            .stats
            .drop_reasons
            .contains_key("DISCOVERY_LOOKUP_EMPTY")
    );
    assert!(node.session_engine.handshakes.is_empty());
    assert!(node.neighbor_epoch(b_id).is_none());
    let SocketAddr::V4(fresh) = peer.addresses()?[0] else {
        unreachable!()
    };
    worker.lookup_result(1, Ok(vec![fresh]));
    for _ in 0..64 {
        node.poll(WALL + 40, 40_003)?;
        peer.poll(WALL + 40, 40_003)?;
    }
    assert!(node.neighbor_epoch(b_id).is_some());
    assert_eq!(node.neighbor_epoch(b_id), peer.neighbor_epoch(a_id));
    let epoch = node.neighbor_epoch(b_id);
    // A healthy seed suppresses empty lookup diagnostics without rekeying or disconnecting.
    worker.publish_at(1, Vec::new(), Some("DISCOVERY_LOOKUP_EMPTY"));
    node.discovery_tick(WALL + 40, 40_004)?;
    assert!(
        !node
            .stats
            .drop_reasons
            .contains_key("DISCOVERY_LOOKUP_EMPTY")
    );
    assert_eq!(node.neighbor_epoch(b_id), epoch);
    assert_eq!(
        node.stats.drop_reasons.get("DISCOVERY_ADMISSION_EXHAUSTED"),
        Some(&1)
    );
    Ok(())
}

#[test]
fn an_expired_wait_budget_keeps_the_owner_and_never_reports_success() -> Result<()> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()?;
    // A blocking task that cannot finish until the test releases it.
    let (release, gate) = mpsc::channel::<()>();
    let outcome = Arc::new(Outcome::default());
    let worker = runtime.handle().spawn_blocking(move || {
        let _ = gate.recv();
        true
    });
    let completion = Completion::new(outcome, worker);
    let cleanup = DiscoveryCleanup {
        completion: Arc::clone(&completion),
        results: None,
        reported: None,
    };

    // A ten-millisecond budget, so the test never waits the public one.
    let expired = runtime.block_on(async { cleanup.wait_for(Duration::from_millis(10)).await });
    assert!(matches!(
        expired,
        Err(Error::Connectivity(
            bee_core::ConnectivityError::DiscoveryCloseTimeout
        ))
    ));
    // The owner is kept: the handle is still in its slot and the task really is unfinished.
    assert!(
        completion
            .worker
            .try_lock()
            .is_ok_and(|slot| slot.is_some())
    );
    assert!(!cleanup.is_finished());

    // A business Node keeps polling with that ticket parked in its slot.
    let identity = Identity::generate()?;
    let mut trust = Trust::new(network_id(&identity.public()));
    trust.add(identity.public(), true, true);
    let mut node = Node::bind(identity, trust, &[SocketAddr::from(([127, 0, 0, 1], 0))])?;
    node.discovery_cleanup = Some(cleanup.clone());
    node.poll(WALL, 0)?;
    assert!(node.discovery_cleanup_pending());
    // An expired wait is not a finished task, so a second worker stays refused.
    let handle = runtime.handle().clone();
    assert!(matches!(
        node.enable_discovery(
            Config {
                secret: PathBuf::from("unused"),
                seeds: Vec::new(),
                bootstrap: Vec::new(),
                bootstrap_names: Vec::new(),
                options: Default::default(),
                source_socket: None,
                announce: false,
            },
            &handle,
        ),
        Err(Error::Connectivity(
            bee_core::ConnectivityError::DiscoveryCleanupPending
        ))
    ));

    // Releasing the worker lets the same owner join for real.
    release.send(()).expect("blocking worker still parked");
    assert!(matches!(
        runtime.block_on(async { cleanup.wait_for(Duration::from_secs(1)).await }),
        Err(Error::Connectivity(
            bee_core::ConnectivityError::DiscoveryCloseTimeout
        ))
    ));
    assert!(cleanup.is_finished());

    // The sticky timeout is recorded once and the finished cleanup is reaped.
    node.poll(WALL, 0)?;
    assert!(!node.discovery_cleanup_pending());
    assert!(
        node.stats
            .drop_reasons
            .contains_key("DISCOVERY_CLOSE_TIMEOUT")
    );
    // Nothing is left behind: the real join consumed the handle and no thread survives it.
    assert!(
        completion
            .worker
            .try_lock()
            .is_ok_and(|slot| slot.is_none())
    );
    Ok(())
}

#[test]
fn a_cancellation_the_node_cannot_deliver_is_kept_for_the_worker() {
    let (discovery, mut worker) = diagnostic_fixture();
    // The slot is briefly borrowed by another reader: the request must be recorded, not lost.
    let busy = lock(&discovery.backend);
    discovery.request_stop();
    assert!(
        discovery
            .stop_requested
            .load(std::sync::atomic::Ordering::Acquire)
    );
    drop(busy);
    // The worker's own turn is the delivery point. This fixture has no actor to cancel, so the
    // request is settled instead of being retried forever.
    worker.deliver_stop();
    assert!(
        !discovery
            .stop_requested
            .load(std::sync::atomic::Ordering::Acquire)
    );
}

#[test]
fn the_wait_budget_outlasts_the_bounded_close_chain() {
    // The SDK's own drop join is private to `mainline`, so `DHT_DROP_JOIN_WAIT` restates it and
    // this sum is the whole chain this crate can bound.
    let chain = crate::connectivity::dht::CLOSE_TIMEOUT
        .saturating_mul(2)
        .saturating_add(Duration::from_millis(CLOSE_RETRY_MS))
        .saturating_add(DHT_DROP_JOIN_WAIT);
    // `>=` is the requirement; it is asserted as `>` because a budget exactly equal to the chain
    // would still race its last millisecond.
    assert!(
        DiscoveryCleanup::WAIT_BUDGET > chain,
        "the wait budget must outlast the product's own bounded close chain"
    );
}
