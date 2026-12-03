//! One real private DHT batch, followed through ordinary discovery and silent NeighborAuth.
use super::{
    Config, FAILURE_BACKOFF_MS, MAX_CONTAINER, MAX_POLL_HINTS, MAX_POLL_SEEDS, MAX_PREFIXES,
    Snapshot,
};
use crate::{
    Node, REBIND_MAX_ENDPOINTS,
    connectivity::{
        dht::DhtBackend,
        discovery_tests::{Scratch, mesh_addr, pair, protected_key, testnet},
    },
    experiment::WALL,
};
use bee_core::{
    Error, Result,
    identity::{Identity, network_id},
};
use std::{
    collections::BTreeSet,
    net::{Ipv4Addr, SocketAddr, UdpSocket},
    sync::atomic::Ordering,
    time::{Duration, Instant},
};

fn assert_batch(node: &Node, expected: &Snapshot) {
    let discovery = node.discovery.as_ref().expect("worker");
    let slot = super::lock(&discovery.results);
    let current = slot.as_ref().expect("published batch");
    assert_eq!(
        (current.generation, current.sequence),
        (expected.generation, expected.sequence)
    );
    assert_eq!(
        discovery.generation.load(Ordering::Acquire),
        expected.generation
    );
}

fn await_batch(node: &Node) -> Snapshot {
    let deadline = Instant::now() + Duration::from_secs(25);
    loop {
        let discovery = node.discovery.as_ref().expect("worker");
        if let Some(snapshot) = super::lock(&discovery.results).clone() {
            return snapshot;
        }
        assert!(Instant::now() < deadline, "worker did not publish a batch");
        std::thread::sleep(Duration::from_millis(100));
    }
}

#[test]
fn private_dht_batch_stays_bounded_and_unauthorized() -> Result<()> {
    let scratch = Scratch::new()?;
    let (_testnet, bootstrap) = testnet();
    let (a, b) = (Identity::generate()?, Identity::generate()?);
    let network = network_id(&a.public());
    let key = protected_key(&scratch, network)?;
    let seed = b.id();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()?;
    let mut nodes = pair(a, b)?;
    let own = mesh_addr(&nodes[0])?;
    let sockets: Vec<_> = (0..16)
        .map(|_| UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)))
        .collect::<std::io::Result<_>>()?;
    let candidates: BTreeSet<_> = sockets
        .iter()
        .map(|socket| match socket.local_addr().expect("bound socket") {
            SocketAddr::V4(address) => address,
            SocketAddr::V6(_) => unreachable!("IPv4 bind"),
        })
        .collect();
    assert_eq!(candidates.len(), 16);

    let announcer = DhtBackend::open(Ipv4Addr::LOCALHOST, &bootstrap)?;
    std::thread::sleep(Duration::from_secs(1));
    announcer.lookup(key)?;
    let mut announced = 0;
    // Fixed pacing follows the existing DHT fixture's request-budget refill; no retries.
    for address in &candidates {
        std::thread::sleep(Duration::from_secs(1));
        if announcer.announce(key, *address).is_ok() {
            announced += 1;
        }
    }
    announcer.close()?;
    eprintln!("BATCH_PHASE announcements_closed accepted={announced}");

    nodes[0].enable_discovery(
        Config {
            secret: scratch.record(),
            seeds: vec![seed],
            bootstrap: bootstrap.clone(),
            bootstrap_names: Vec::new(),
            options: Default::default(),
            source_socket: None,
            announce: false,
        },
        runtime.handle(),
    )?;

    eprintln!("BATCH_PHASE worker_enabled");
    // Observe the actual worker slot before polling, never synthesize or replace a batch.
    let deadline = Instant::now() + Duration::from_secs(25);
    let snapshot = loop {
        let discovery = nodes[0].discovery.as_ref().expect("worker");
        let snapshot = super::lock(&discovery.results).clone();
        if let Some(snapshot) = snapshot {
            break snapshot;
        }
        assert!(Instant::now() < deadline, "worker did not publish a batch");
        std::thread::sleep(Duration::from_millis(100));
    };
    let unique: BTreeSet<_> = snapshot.hints.iter().copied().collect();
    eprintln!("BATCH_PHASE snapshot_observed received={}", unique.len());
    assert_eq!(unique.len(), snapshot.hints.len());
    assert!(
        (10..=64).contains(&unique.len()),
        "actual worker batch has {} hints; {announced} announces succeeded",
        unique.len()
    );
    assert!(unique.iter().all(|address| candidates.contains(address)));
    assert_eq!(snapshot.error, None);
    assert!(snapshot.sequence > 0);
    assert_eq!(
        snapshot.generation,
        nodes[0]
            .discovery
            .as_ref()
            .unwrap()
            .generation
            .load(Ordering::Acquire)
    );

    // One seed can own only one in-flight NeighborAuth regardless of batch size.
    let start = 0;
    nodes[0].poll(WALL, start)?;
    eprintln!("BATCH_PHASE first_poll");
    assert_batch(&nodes[0], &snapshot);
    let (address, id, initial_records) = {
        let discovery = nodes[0].discovery.as_ref().unwrap();
        assert_eq!(discovery.admission.seen, snapshot.sequence);
        let started: Vec<_> = discovery
            .admission
            .attempts
            .iter()
            .filter_map(|((peer, address), attempt)| {
                attempt
                    .inflight
                    .map(|(id, generation)| (*peer, *address, id, generation))
            })
            .collect();
        assert_eq!(started.len(), 1, "expected one real silent dial");
        assert_eq!(started[0].0, seed);
        assert_eq!(started[0].3, snapshot.generation);
        assert!(candidates.contains(&started[0].1));
        (
            started[0].1,
            started[0].2,
            discovery.admission.attempts.len(),
        )
    };
    assert!(nodes[0].session_engine.handshakes.contains_key(&id));
    for now in [start + 2_000, start + 4_000] {
        nodes[0].poll(WALL, now)?;
        assert_batch(&nodes[0], &snapshot);
        let discovery = nodes[0].discovery.as_ref().unwrap();
        let attempt = &discovery.admission.attempts[&(seed, address)];
        assert_eq!(attempt.count, 1);
        assert_eq!(attempt.inflight, Some((id, snapshot.generation)));
        assert_eq!(discovery.admission.attempts.len(), initial_records);
        assert_eq!(nodes[0].session_engine.handshakes.len(), 1);
    }
    nodes[0].poll(WALL, start + 10_000)?;
    assert_batch(&nodes[0], &snapshot);
    let attempt = &nodes[0].discovery.as_ref().unwrap().admission.attempts[&(seed, address)];
    assert!(!nodes[0].session_engine.handshakes.contains_key(&id));
    assert_eq!(attempt.inflight, None);
    assert_eq!(
        attempt.failure,
        Some((snapshot.generation, start + 10_000 + FAILURE_BACKOFF_MS))
    );
    assert_eq!(attempt.count, 1);
    nodes[0].poll(WALL, start + 14_000)?;
    assert_batch(&nodes[0], &snapshot);
    let attempt = &nodes[0].discovery.as_ref().unwrap().admission.attempts[&(seed, address)];
    assert_eq!(attempt.count, 1);
    assert_eq!(attempt.failure, Some((snapshot.generation, start + 15_000)));

    // Continue ordinary polling of the original batch without assuming its order.
    for now in [start + 20_000, start + 22_000, start + 24_000, 29_000] {
        nodes[0].poll(WALL, now)?;
        assert_batch(&nodes[0], &snapshot);
    }
    let discovery = nodes[0].discovery.as_ref().unwrap();
    assert!(discovery.admission.attempts.len() <= MAX_CONTAINER);
    assert!(discovery.admission.prefixes.len() <= MAX_PREFIXES);
    assert!(
        discovery
            .admission
            .attempts
            .values()
            .all(|attempt| attempt.count <= 3)
    );
    assert!(nodes[0].session_engine.handshakes.len() <= nodes[0].limits.handshakes);
    assert!(nodes[0].session_engine.handshakes.len() <= MAX_POLL_HINTS.min(MAX_POLL_SEEDS));
    assert!(
        nodes[0]
            .session_engine
            .handshakes
            .values()
            .all(|handshake| handshake.address != Some(SocketAddr::V4(own)))
    );
    if let Some(neighbor) = nodes[0].transports.neighbors.get(&seed) {
        assert!(neighbor.configured.is_empty() && neighbor.validated.is_empty());
        assert!(neighbor.endpoints.len() <= REBIND_MAX_ENDPOINTS);
        assert!(!neighbor.endpoints.contains_key(&SocketAddr::V4(own)));
    }
    assert!(nodes[0].neighbor_epoch(seed).is_none());
    assert!(nodes[0].session_epoch(seed).is_none());
    assert!(
        nodes[0].session_engine.sessions.is_empty() && nodes[0].session_engine.hop_keys.is_empty()
    );
    assert!(nodes[0].path_runtime.routes.is_empty());
    assert_eq!(nodes[0].path_runtime.paths.path_count(), 0);
    assert_eq!(nodes[0].trust.members.len(), 2);
    assert!(nodes[0].management_plane.is_none() && nodes[0].access_gate.management_view.is_none());
    assert!(nodes[0].enrollment.is_none());

    eprintln!("BATCH_PHASE state_assertions_complete");
    let local = nodes[0]
        .discovery_local_addr()
        .ok_or(Error::Invalid("DISCOVERY_NO_SOCKET"))?;
    let cleanup = nodes[0].stop_discovery();
    eprintln!("BATCH_PHASE cleanup_requested");
    runtime.block_on(cleanup.wait())?;
    eprintln!("BATCH_PHASE cleanup_joined");
    assert!(!nodes[0].discovery_cleanup_pending());
    assert!(UdpSocket::bind(local).is_ok());
    // Reap the joined owner and let any remaining silent half-open expire normally.
    nodes[0].poll(WALL, 40_000)?;
    assert!(nodes[0].session_engine.handshakes.is_empty());
    assert!(
        nodes[0]
            .transports
            .neighbors
            .values()
            .all(|neighbor| neighbor.configured.is_empty() && neighbor.validated.is_empty())
    );
    assert!(nodes[0].neighbor_epoch(seed).is_none());
    assert!(nodes[0].session_epoch(seed).is_none());
    assert!(
        nodes[0].session_engine.sessions.is_empty() && nodes[0].session_engine.hop_keys.is_empty()
    );
    assert!(nodes[0].path_runtime.routes.is_empty());
    assert_eq!(nodes[0].path_runtime.paths.path_count(), 0);
    assert_eq!(nodes[0].trust.members.len(), 2);
    eprintln!("BATCH_PHASE phase1_reaped");

    // A fresh key makes the own tuple the sole legitimate result, without changing the batch.
    let own_scratch = Scratch::new()?;
    let own_key = protected_key(&own_scratch, network)?;
    assert!(own_key != key, "independent discovery keys");
    let own_announcer = DhtBackend::open(Ipv4Addr::LOCALHOST, &bootstrap)?;
    std::thread::sleep(Duration::from_secs(1));
    own_announcer.lookup(own_key)?;
    std::thread::sleep(Duration::from_secs(1));
    own_announcer.announce(own_key, own)?;
    own_announcer.close()?;
    eprintln!("BATCH_PHASE own_announcement_closed");
    nodes[0].enable_discovery(
        Config {
            secret: own_scratch.record(),
            seeds: vec![seed],
            bootstrap,
            bootstrap_names: Vec::new(),
            options: Default::default(),
            source_socket: None,
            announce: false,
        },
        runtime.handle(),
    )?;
    eprintln!("BATCH_PHASE own_worker_enabled");
    let deadline = Instant::now() + Duration::from_secs(25);
    let own_snapshot = loop {
        let discovery = nodes[0].discovery.as_ref().expect("worker");
        let snapshot = super::lock(&discovery.results).clone();
        if let Some(snapshot) = snapshot {
            break snapshot;
        }
        assert!(
            Instant::now() < deadline,
            "own worker did not publish a batch"
        );
        std::thread::sleep(Duration::from_millis(100));
    };
    eprintln!(
        "BATCH_PHASE own_snapshot_observed received={}",
        own_snapshot.hints.len()
    );
    assert_eq!(own_snapshot.error, None);
    assert_eq!(own_snapshot.hints, vec![own]);
    assert!(own_snapshot.sequence > 0);
    assert_eq!(
        own_snapshot.generation,
        nodes[0]
            .discovery
            .as_ref()
            .unwrap()
            .generation
            .load(Ordering::Acquire)
    );
    nodes[0].poll(WALL, 40_000)?;
    let discovery = nodes[0].discovery.as_ref().unwrap();
    assert_eq!(discovery.admission.seen, own_snapshot.sequence);
    let own_attempt = discovery
        .admission
        .attempts
        .get(&(seed, own))
        .ok_or(Error::Invalid("DISCOVERY_TEST_OWN_NOT_SELECTED"))?;
    assert_eq!(own_attempt.count, 1);
    assert!(own_attempt.inflight.is_none());
    assert!(nodes[0].session_engine.handshakes.is_empty());
    assert_batch(&nodes[0], &own_snapshot);
    for (now, count) in [(41_999, 1), (42_000, 2)] {
        nodes[0].poll(WALL, now)?;
        assert_batch(&nodes[0], &own_snapshot);
        let discovery = nodes[0].discovery.as_ref().unwrap();
        let attempt = &discovery.admission.attempts[&(seed, own)];
        assert_eq!(attempt.count, count);
        assert!(attempt.inflight.is_none());
        assert!(nodes[0].session_engine.handshakes.is_empty());
    }
    assert!(!nodes[0].transports.neighbors.contains_key(&seed));
    assert!(nodes[0].neighbor_epoch(seed).is_none());
    assert!(nodes[0].session_epoch(seed).is_none());
    assert!(
        nodes[0].session_engine.sessions.is_empty() && nodes[0].session_engine.hop_keys.is_empty()
    );
    assert!(nodes[0].path_runtime.routes.is_empty());
    assert_eq!(nodes[0].path_runtime.paths.path_count(), 0);
    assert_eq!(nodes[0].trust.members.len(), 2);
    assert!(nodes[0].management_plane.is_none() && nodes[0].access_gate.management_view.is_none());
    assert!(nodes[0].enrollment.is_none());
    eprintln!("BATCH_PHASE own_state_assertions_complete");
    let own_local = nodes[0]
        .discovery_local_addr()
        .ok_or(Error::Invalid("DISCOVERY_NO_SOCKET"))?;
    let own_cleanup = nodes[0].stop_discovery();
    eprintln!("BATCH_PHASE own_cleanup_requested");
    runtime.block_on(own_cleanup.wait())?;
    eprintln!("BATCH_PHASE own_cleanup_joined");
    nodes[0].poll(WALL, 42_000)?;
    assert!(!nodes[0].discovery_cleanup_pending());
    assert!(UdpSocket::bind(own_local).is_ok());
    eprintln!(
        "{{\"phase1\":{{\"announcement\":{announced},\"actualCandidateCount\":{},\"started\":true,\"timeoutBackoff\":true,\"unauthorizedState\":false}},\"phase2\":{{\"announcement\":1,\"actualCount\":{},\"ownSkipped\":true}},\"cleanup\":true}}",
        unique.len(),
        own_snapshot.hints.len()
    );
    Ok(())
}

#[test]
fn single_silent_hint_enforces_backoff_and_batch_ttl() -> Result<()> {
    let scratch = Scratch::new()?;
    let (_testnet, bootstrap) = testnet();
    let (a, b) = (Identity::generate()?, Identity::generate()?);
    let key = protected_key(&scratch, network_id(&a.public()))?;
    let seed = b.id();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()?;
    let mut nodes = pair(a, b)?;
    let silent = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))?;
    let SocketAddr::V4(address) = silent.local_addr()? else {
        return Err(Error::Invalid("DISCOVERY_TEST_NOT_IPV4"));
    };
    let announcer = DhtBackend::open(Ipv4Addr::LOCALHOST, &bootstrap)?;
    std::thread::sleep(Duration::from_secs(1));
    announcer.lookup(key)?;
    std::thread::sleep(Duration::from_secs(1));
    announcer.announce(key, address)?;
    announcer.close()?;
    nodes[0].enable_discovery(
        Config {
            secret: scratch.record(),
            seeds: vec![seed],
            bootstrap,
            bootstrap_names: Vec::new(),
            options: Default::default(),
            source_socket: None,
            announce: false,
        },
        runtime.handle(),
    )?;
    let batch = await_batch(&nodes[0]);
    assert_eq!(batch.error, None);
    assert_eq!(batch.hints, vec![address]);
    assert!(batch.sequence > 0);
    // Only Node's logical clock is accelerated; the worker performed the real lookup above.
    nodes[0].poll(WALL, 0)?;
    assert_batch(&nodes[0], &batch);
    let first = nodes[0].discovery.as_ref().unwrap().admission.attempts[&(seed, address)]
        .inflight
        .expect("first real dial")
        .0;
    assert!(nodes[0].session_engine.handshakes.contains_key(&first));
    for now in [2_000, 4_000] {
        nodes[0].poll(WALL, now)?;
        assert_batch(&nodes[0], &batch);
        let attempt = &nodes[0].discovery.as_ref().unwrap().admission.attempts[&(seed, address)];
        assert_eq!(attempt.count, 1);
        assert_eq!(attempt.inflight, Some((first, batch.generation)));
        assert_eq!(nodes[0].session_engine.handshakes.len(), 1);
    }
    nodes[0].poll(WALL, 10_000)?;
    for now in [10_000, 10_001, 14_999] {
        if now != 10_000 {
            nodes[0].poll(WALL, now)?;
        }
        assert_batch(&nodes[0], &batch);
        let admission = &nodes[0].discovery.as_ref().unwrap().admission;
        let attempt = &admission.attempts[&(seed, address)];
        assert_eq!(admission.attempts.len(), 1);
        assert_eq!(attempt.count, 1);
        assert_eq!(attempt.inflight, None);
        assert_eq!(attempt.failure, Some((batch.generation, 15_000)));
        assert!(nodes[0].session_engine.handshakes.is_empty());
    }
    nodes[0].poll(WALL, 15_000)?;
    assert_batch(&nodes[0], &batch);
    let attempt = &nodes[0].discovery.as_ref().unwrap().admission.attempts[&(seed, address)];
    let second = attempt.inflight.expect("second real dial").0;
    assert_ne!(first, second);
    assert_eq!(attempt.count, 2);
    assert!(nodes[0].session_engine.handshakes.contains_key(&second));
    nodes[0].poll(WALL, 25_000)?;
    assert_batch(&nodes[0], &batch);
    let attempt = &nodes[0].discovery.as_ref().unwrap().admission.attempts[&(seed, address)];
    assert_eq!(attempt.count, 2);
    assert_eq!(attempt.inflight, None);
    assert_eq!(attempt.failure, Some((batch.generation, 30_000)));
    assert!(nodes[0].session_engine.handshakes.is_empty());
    nodes[0].poll(WALL, 30_000)?;
    assert_batch(&nodes[0], &batch);
    let attempt = &nodes[0].discovery.as_ref().unwrap().admission.attempts[&(seed, address)];
    assert_eq!(attempt.count, 3);
    assert!(attempt.inflight.is_some());
    nodes[0].poll(WALL, 40_000)?;
    nodes[0].poll(WALL, super::HINT_TTL_MS)?;
    assert!(nodes[0].session_engine.handshakes.is_empty());
    assert!(
        nodes[0]
            .transports
            .neighbors
            .values()
            .all(|neighbor| neighbor.validated.is_empty() && neighbor.configured.is_empty())
    );
    assert!(nodes[0].neighbor_epoch(seed).is_none() && nodes[0].session_epoch(seed).is_none());
    assert!(
        nodes[0].session_engine.sessions.is_empty()
            && nodes[0].session_engine.hop_keys.is_empty()
            && nodes[0].path_runtime.routes.is_empty()
    );
    assert_eq!(nodes[0].path_runtime.paths.path_count(), 0);
    assert_eq!(nodes[0].trust.members.len(), 2);
    let local = nodes[0]
        .discovery_local_addr()
        .ok_or(Error::Invalid("DISCOVERY_NO_SOCKET"))?;
    let cleanup = nodes[0].stop_discovery();
    runtime.block_on(cleanup.wait())?;
    nodes[0].poll(WALL, super::HINT_TTL_MS)?;
    assert!(!nodes[0].discovery_cleanup_pending());
    assert!(UdpSocket::bind(local).is_ok());
    eprintln!(
        "{{\"singleBackoff\":{{\"actualCount\":1,\"started\":3,\"backoffSuppressed\":true,\"ttlSuppressed\":true,\"logicalClock\":true}},\"cleanup\":true}}"
    );
    Ok(())
}

#[test]
#[allow(deprecated)]
fn zero_port_is_filtered_from_actual_backend_lookup() -> Result<()> {
    let (testnet, bootstrap) = testnet();
    let key = bee_core::random::<20>()?;
    let target = mainline::Id::from(key);
    testnet.nodes[0]
        .try_announce_peer(target, Some(0))
        .map_err(|_| Error::Invalid("ZERO_PORT_ANNOUNCE_FAILED"))?;
    let raw = mainline::Dht::builder()
        .client_only()
        .bind_address(Ipv4Addr::LOCALHOST)
        .bootstrap(&bootstrap)
        .build()?;
    std::thread::sleep(Duration::from_secs(1));
    let (peers, status) = raw
        .try_get_peers(target)
        .map_err(|_| Error::Invalid("ZERO_PORT_RAW_QUERY_FAILED"))?;
    let raw_zero = peers
        .flatten()
        .filter(|peer| peer.ip().is_loopback() && peer.port() == 0)
        .count();
    status
        .recv()
        .map_err(|_| Error::Invalid("ZERO_PORT_RAW_STATUS_FAILED"))?;
    assert!(
        raw_zero > 0,
        "raw SDK lookup did not receive loopback port zero"
    );
    raw.shutdown_timeout(Duration::from_secs(2))
        .map_err(|_| Error::Invalid("ZERO_PORT_RAW_CLOSE_FAILED"))?;
    // This fixture alone owns this loopback address. Other concurrent DHT fixtures prefer
    // 127.0.0.1:6881 and can take a released port before the immediate close assertion.
    let backend_ip = Ipv4Addr::new(127, 77, 0, 1);
    let backend = DhtBackend::open(backend_ip, &bootstrap)?;
    std::thread::sleep(Duration::from_secs(1));
    assert!(backend.lookup(key)?.is_empty());
    let (raw_count, zero_count, _private_count, accepted) = backend
        .test_lookup_observation()
        .ok_or(Error::Invalid("ZERO_PORT_OBSERVATION_MISSING"))?;
    assert!(raw_count >= zero_count && zero_count > 0);
    assert_eq!(accepted, 0);
    let local = backend.local_addr();
    backend.close()?;
    assert_eq!(*local.ip(), backend_ip);
    let rebound = UdpSocket::bind(local)
        .unwrap_or_else(|error| panic!("closed fixture DHT {local} cannot be rebound: {error}"));
    drop(rebound);
    eprintln!(
        "{{\"zeroPort\":{{\"sdkZero\":{raw_zero},\"backendRaw\":{raw_count},\"backendZero\":{zero_count},\"accepted\":{accepted}}},\"cleanup\":true}}"
    );
    Ok(())
}

/// Requires an owned network namespace with 10.231.0.2/32 assigned to loopback.
#[test]
#[ignore = "requires an owned network namespace with 10.231.0.2/32 on loopback"]
#[allow(deprecated)]
fn isolated_private_hint_is_filtered_by_loopback_backend() -> Result<()> {
    let private_ip = Ipv4Addr::new(10, 231, 0, 2);
    // The test never configures the host: binding fails if the owned alias is absent.
    let socket = UdpSocket::bind((private_ip, 0))?;
    let SocketAddr::V4(address) = socket.local_addr()? else {
        return Err(Error::Invalid("DISCOVERY_TEST_NOT_IPV4"));
    };
    let (_testnet, bootstrap) = testnet();
    let key = bee_core::random::<20>()?;
    let announcer = DhtBackend::open(private_ip, &bootstrap)?;
    std::thread::sleep(Duration::from_secs(1));
    announcer.lookup(key)?;
    std::thread::sleep(Duration::from_secs(1));
    announcer.announce(key, address)?;
    let announcer_local = announcer.local_addr();
    announcer.close()?;
    assert!(UdpSocket::bind(announcer_local).is_ok());

    // The SDK query is a separate positive control; the backend counter below is decisive.
    let raw = mainline::Dht::builder()
        .client_only()
        .bind_address(Ipv4Addr::LOCALHOST)
        .bootstrap(&bootstrap)
        .build()?;
    std::thread::sleep(Duration::from_secs(1));
    let (peers, status) = raw
        .try_get_peers(mainline::Id::from(key))
        .map_err(|_| Error::Invalid("PRIVATE_HINT_RAW_QUERY_FAILED"))?;
    let raw_matches = peers.flatten().filter(|peer| *peer == address).count();
    status
        .recv()
        .map_err(|_| Error::Invalid("PRIVATE_HINT_RAW_STATUS_FAILED"))?;
    assert!(
        raw_matches > 0,
        "raw SDK lookup did not receive the private tuple"
    );
    raw.shutdown_timeout(Duration::from_secs(2))
        .map_err(|_| Error::Invalid("PRIVATE_HINT_RAW_CLOSE_FAILED"))?;

    let backend = DhtBackend::open(Ipv4Addr::LOCALHOST, &bootstrap)?;
    std::thread::sleep(Duration::from_secs(1));
    assert!(backend.lookup(key)?.is_empty());
    let (raw_count, _zero_count, private_count, accepted) = backend
        .test_lookup_observation()
        .ok_or(Error::Invalid("PRIVATE_HINT_OBSERVATION_MISSING"))?;
    assert!(raw_count >= private_count && private_count > 0);
    assert_eq!(accepted, 0);
    let local = backend.local_addr();
    backend.close()?;
    assert!(UdpSocket::bind(local).is_ok());
    eprintln!(
        "{{\"privateHint\":{{\"sdkMatches\":{raw_matches},\"backendRaw\":{raw_count},\"backendPrivate\":{private_count},\"accepted\":{accepted}}},\"cleanup\":true}}"
    );
    Ok(())
}
