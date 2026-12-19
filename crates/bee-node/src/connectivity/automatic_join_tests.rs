//! Managed loopback lab: the production publisher feeds protected-seed discovery and real DATA.
//! Only the mapping watch and the existing cycle scheduler hook are controlled. No physical NAT
//! or public DHT is claimed; a mapping remains Reachability::Unknown.
use super::{
    Scratch, backend, mesh_addr, protected_key,
    protected_seeds::{config, members, seed_file},
    testnet,
};
use crate::{
    Node,
    connectivity::{
        DiscoverySecret, DiscoverySeeds,
        mapping::{Reachability, injected_discovery_watch},
        test_fixtures,
    },
    experiment::{WALL, ipv4, path, pump, session},
    telemetry::DropReason,
};
use bee_core::{Error, Result, identity::Identity};
use std::{
    net::SocketAddr,
    os::unix::fs::PermissionsExt,
    time::{Duration, Instant},
};

/// Wait for one real worker lookup, polling the host so approval comes only from production code.
fn wait_for_batch(nodes: &mut [Node], index: usize, previous: u64, now: u64) -> Result<()> {
    let deadline = Instant::now() + Duration::from_secs(15);
    while Instant::now() < deadline {
        pump(nodes, now)?;
        if nodes[index]
            .discovery
            .as_ref()
            .and_then(|discovery| discovery.test_batches())
            .is_some_and(|sequence| sequence > previous)
        {
            return Ok(());
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    Err(Error::Invalid("AUTOMATIC_JOIN_LOOKUP_TIMEOUT"))
}

#[test]
fn automatic_publisher_to_protected_seed_lookup_authenticates_udp_and_data() -> Result<()> {
    let test_body_started = Instant::now();
    // Keep the runtime alive until Node owners have signalled their workers, even on unwinding.
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let a_files = Scratch::new()?;
    let b_files = Scratch::new()?;
    let root = Identity::generate()?;
    let (mut nodes, tickets): (Vec<_>, Vec<_>) =
        members(&root, &[(&a_files, "a", 1), (&b_files, "b", 2)], &[], true)?
            .into_iter()
            .unzip();
    // Finish address observation before mapping starts: publishing new IPAM state bumps the
    // management view version and withdraws a mapping bound to the previous version.
    let now = test_fixtures::activate_addresses(&mut nodes)?;
    let (a_id, b_id) = (nodes[0].id(), nodes[1].id());
    let network = nodes[0].trust.network;
    assert_eq!(network, nodes[1].trust.network);
    let b_ticket = tickets[1].clone();
    let seeds_path = seed_file(&a_files, &nodes[0], &[b_ticket])?;
    let key = protected_key(&a_files, network)?;
    // Independent private copies hold the same SECR credential without sharing its exclusive lock.
    assert_eq!(
        std::fs::copy(a_files.record(), b_files.record())?,
        bee_local_config::discovery::RECORD_BYTES as u64
    );
    std::fs::set_permissions(b_files.record(), std::fs::Permissions::from_mode(0o600))?;
    drop(DiscoverySecret::load(&b_files.record(), network)?);
    let (_testnet, bootstrap) = testnet();
    let mesh = mesh_addr(&nodes[1])?;
    assert!(!bootstrap.contains(&mesh));
    for node in &nodes {
        assert_eq!(node.member_count(), Some(1));
        assert!(node.authorized_config()?.member(&a_id, WALL).is_some());
        assert!(node.authorized_config()?.member(&b_id, WALL).is_some());
        assert!(
            node.transports.neighbors.is_empty()
                && node.path_runtime.routes.is_empty()
                && node.session_engine.sessions.is_empty()
        );
        assert!(node.session_engine.hop_keys.is_empty());
        assert_eq!(node.path_runtime.paths.path_count(), 0);
    }
    assert!(nodes[0].trust.member(&b_id).is_err());
    assert!(nodes[1].trust.member(&a_id).is_err());

    // This retains a real Client created by enable_port_mapping; only its watch is replaced.
    let answer = injected_discovery_watch(&mut nodes[1], &runtime)?;
    crate::connectivity::mapping::tests::announced(
        &answer,
        mesh,
        mesh,
        Some(Duration::from_secs(120)),
    );
    nodes[1].poll(WALL, now)?;
    let observation = nodes[1]
        .port_mapping_observation()
        .ok_or(Error::Invalid("AUTOMATIC_JOIN_NO_MAPPING"))?;
    assert_eq!(observation.local, mesh);
    assert_eq!(observation.external, mesh);
    assert_eq!(observation.reachable, Reachability::Unknown);
    // The signed governance policy permits this member to publish its observed mapping.
    let mut publisher = config(&b_files, bootstrap.clone());
    publisher.announce = true;
    nodes[1].enable_discovery(publisher, runtime.handle())?;
    wait_for_batch(&mut nodes, 1, 0, now)?;
    // Nobody has published this key yet; the first completed empty lookup is reported only once
    // and must not veto the publisher's later guarded PUT or the protected-seed DATA chain.
    for _ in 0..3 {
        nodes[1].poll(WALL, now)?;
        assert_eq!(
            nodes[1].stats.drop_reasons.get(&DropReason::Other),
            Some(&1)
        );
    }

    let searcher = backend(&bootstrap)?;
    let mut published = false;
    // Accelerate only the scheduler as existing announcement tests do. Every cycle still shares
    // the production one-operation budget, WAN check and guarded SDK PUT path.
    for _ in 0..3 {
        let discovery = nodes[1].discovery.as_ref().expect("publisher");
        let previous = discovery.test_batches().unwrap_or(0);
        discovery.test_cycle();
        wait_for_batch(&mut nodes, 1, previous, now)?;
        if searcher.lookup(key)?.contains(&mesh) {
            published = true;
            break;
        }
    }
    assert!(
        published,
        "production worker never published its actual mesh socket: batches={:?}, mapping={}, member={}, socket={}, drops={:?}, status(approved,queued,clock,lookup,announce,wan,observed_batch)={:?}",
        nodes[1]
            .discovery
            .as_ref()
            .and_then(|discovery| discovery.test_batches()),
        nodes[1].port_mapping_observation().is_some(),
        nodes[1].check_member_lease(b_id, now, false).is_ok(),
        nodes[1]
            .addresses()
            .is_ok_and(|addresses| addresses.contains(&SocketAddr::V4(mesh))),
        nodes[1].stats.drop_reasons,
        nodes[1]
            .discovery
            .as_ref()
            .map(|discovery| discovery.test_status())
    );
    let b_dht = nodes[1]
        .discovery_local_addr()
        .ok_or(Error::Invalid("AUTOMATIC_JOIN_NO_DHT_SOCKET"))?;
    assert_ne!(b_dht.port(), mesh.port());
    let seen = searcher.lookup(key)?;
    assert!(seen.contains(&mesh));
    assert!(!seen.contains(&b_dht));

    // No test code gives A the tuple just observed: its only input is a protected identity file
    // and literal private DHT routers. Enabling is not JOIN, READY or a Session.
    assert!(nodes[0].transports.neighbors.is_empty() && nodes[0].path_runtime.routes.is_empty());
    let seeds = DiscoverySeeds::load(&seeds_path, network, a_id)?;
    let lookup = config(&a_files, bootstrap);
    assert!(!lookup.announce);
    let neighbor_before = nodes[0].neighbor_epoch(b_id);
    let session_before = nodes[0].session_epoch(b_id);
    let a_enable_started = Instant::now();
    nodes[0].enable_discovery_with_seeds(seeds, lookup, runtime.handle(), WALL, now)?;
    assert_eq!(nodes[0].member_count(), Some(2));
    assert!(nodes[0].transports.neighbors.is_empty() && nodes[0].path_runtime.routes.is_empty());
    assert!(
        nodes[0].session_engine.sessions.is_empty() && nodes[0].session_engine.hop_keys.is_empty()
    );
    assert_eq!(nodes[0].path_runtime.paths.path_count(), 0);
    assert!(nodes[0].neighbor_epoch(b_id).is_none());
    let mut first_hint_sample = None;
    let deadline = Instant::now() + Duration::from_secs(25);
    while Instant::now() < deadline
        && (nodes[0].neighbor_epoch(b_id).is_none() || nodes[1].neighbor_epoch(a_id).is_none())
    {
        pump(&mut nodes, now)?;
        if first_hint_sample.is_none()
            && let Some(batch) = nodes[0]
                .discovery
                .as_ref()
                .and_then(|discovery| discovery.test_status().6)
            && batch.2 > 0
        {
            // Sample only after production take marked this actual batch observed. The elapsed
            // bound includes polling and the read-only status/WAN getter, not just SDK query time.
            first_hint_sample = Some((Instant::now(), batch));
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    let hop = nodes[0]
        .neighbor_epoch(b_id)
        .ok_or(Error::Invalid("AUTOMATIC_JOIN_NOT_READY"))?;
    assert_eq!(nodes[1].neighbor_epoch(a_id), Some(hop));
    let neighbor_ready_observed = Instant::now();
    let new_authenticated_neighbors =
        usize::from(neighbor_before.is_none() && nodes[0].neighbor_epoch(b_id).is_some());
    assert!(nodes[1].stats.cookie_retries_sent > 0 && nodes[1].stats.cookies_validated > 0);
    assert!(nodes[0].stats.signature_checks > 0 && nodes[1].stats.signature_checks > 0);
    assert!(nodes[1].stats.noise_started > 0);
    assert!(nodes[0].transports.neighbors[&b_id].configured.is_empty());
    assert!(!nodes[0].transports.neighbors[&b_id].validated.is_empty());
    assert!(nodes[0].port_mapping_observation().is_none());
    assert!(nodes[0].session_epoch(b_id).is_none());
    assert_eq!(nodes[0].path_runtime.paths.path_count(), 0);
    let counters = nodes[0].statistics_snapshot(WALL, now);
    assert_eq!(
        counters.counters[crate::telemetry::Counter::DiscoveryCandidatesAuthenticated as usize],
        1
    );
    assert_eq!(
        counters.counters[crate::telemetry::Counter::CandidateToPathSuccess as usize],
        0
    );

    session(&mut nodes, 0, 1, now)?;
    let epoch = nodes[0]
        .session_epoch(b_id)
        .ok_or(Error::Invalid("AUTOMATIC_JOIN_SESSION_NOT_READY"))?;
    assert_eq!(nodes[1].session_epoch(a_id), Some(epoch));
    let session_ready_observed = Instant::now();
    let new_e2e_ready_sessions =
        usize::from(session_before.is_none() && nodes[0].session_epoch(b_id).is_some());
    let route = path(&mut nodes, &[0, 1], now)?;
    assert_eq!(
        nodes[0].statistics_snapshot(WALL, now).counters
            [crate::telemetry::Counter::CandidateToPathSuccess as usize],
        1
    );
    pump(&mut nodes, now)?;
    assert_eq!(
        nodes[0].statistics_snapshot(WALL, now).counters
            [crate::telemetry::Counter::CandidateToPathSuccess as usize],
        1
    );
    let transport = nodes[0].path_transport(route, false, now)?;
    assert_eq!(transport.remote_addr, SocketAddr::V4(mesh));
    assert_eq!(transport.hop_epoch, hop);
    assert_eq!(transport.epoch, epoch);
    let packet = ipv4(b"automatic mapping publisher to protected seeds to real Noise DATA");
    nodes[0].send_ip(route, &packet, 8, None, now)?;
    pump(&mut nodes, now)?;
    let received = nodes[1]
        .receive_ip()
        .ok_or(Error::Invalid("AUTOMATIC_JOIN_NO_DATA"))?;
    assert_eq!(received.packet, packet);
    assert_eq!(
        (received.peer, received.ingress, received.epoch),
        (a_id, a_id, epoch)
    );
    let first_data_observed = Instant::now();
    let new_e2e_sessions_with_first_data = usize::from(
        session_before.is_none() && nodes[0].session_epoch(b_id) == Some(received.epoch),
    );
    assert!(nodes[1].receive_ip().is_none());
    assert_eq!(
        nodes[1]
            .port_mapping_observation()
            .expect("mapping")
            .reachable,
        Reachability::Unknown
    );
    assert_eq!(nodes[1].member_count(), Some(2));
    let a_mesh = mesh_addr(&nodes[0])?;
    let seen = searcher.lookup(key)?;
    assert!(seen.contains(&mesh));
    assert!(
        !seen.contains(&a_mesh),
        "lookup-only A announced its socket"
    );
    searcher.close()?;

    // Stop both real workers, join their actors, and release the real mapping owner on its runtime.
    for node in &mut nodes {
        let cleanup = node.stop_discovery();
        runtime.block_on(cleanup.wait())?;
        assert!(cleanup.is_finished());
    }
    runtime.block_on(nodes[1].disable_port_mapping())?;
    pump(&mut nodes, now)?;
    assert!(nodes[1].port_mapping.is_none());
    for node in &nodes {
        assert!(!node.discovery_enabled() && !node.discovery_cleanup_pending());
    }
    assert_eq!(nodes[0].neighbor_epoch(b_id), Some(hop));
    assert_eq!(nodes[0].session_epoch(b_id), Some(epoch));
    assert!(nodes[0].is_active(route, now));
    let packet = ipv4(b"discovery and mapping cleanup preserves the healthy session and counter");
    nodes[0].send_ip(route, &packet, 8, None, now)?;
    pump(&mut nodes, now)?;
    let received = nodes[1]
        .receive_ip()
        .ok_or(Error::Invalid("AUTOMATIC_JOIN_CLEANUP_LOST_DATA"))?;
    assert_eq!(received.packet, packet);
    assert_eq!(
        (received.peer, received.ingress, received.epoch),
        (a_id, a_id, epoch)
    );
    assert!(nodes[0].transports.neighbors[&b_id].configured.is_empty());
    nodes[0].release(route, WALL, now)?;
    pump(&mut nodes, now)?;
    drop(nodes);
    runtime.shutdown_timeout(Duration::from_secs(5));

    let (hint_observed, (generation, sequence, unique_hints, attempted_unique_hints)) =
        first_hint_sample.ok_or(Error::Invalid(
            "AUTOMATIC_JOIN_METRIC_NO_OBSERVED_HINT_BATCH",
        ))?;
    let elapsed_ms = |at: Instant| at.duration_since(test_body_started).as_secs_f64() * 1000.0;
    let conversion = |numerator: usize, denominator: usize| {
        (denominator > 0).then(|| numerator as f64 / denominator as f64)
    };
    assert!(conversion(new_authenticated_neighbors, 0).is_none());
    assert!(attempted_unique_hints <= unique_hints);
    assert!(new_authenticated_neighbors <= attempted_unique_hints);
    assert!(new_e2e_ready_sessions <= new_authenticated_neighbors);
    assert!(new_e2e_sessions_with_first_data <= new_e2e_ready_sessions);
    let neighbor_ratio = conversion(new_authenticated_neighbors, unique_hints)
        .map_or_else(|| "null".to_string(), |ratio| ratio.to_string());
    let session_ratio = conversion(new_e2e_ready_sessions, unique_hints)
        .map_or_else(|| "null".to_string(), |ratio| ratio.to_string());
    let conversion_status = if unique_hints == 0 {
        "NOT_APPLICABLE"
    } else {
        "MEASURED"
    };
    // Emit exactly once, after every original assertion and explicit cleanup. A failed test emits
    // no completed record; this cold phase is not the separate OFF/ON steady-state comparison.
    println!(
        concat!(
            "\n{{\"schema_version\":1,\"phase\":\"cold_protected_seed_auto_join\",",
            "\"status\":\"completed\",\"time_unit\":\"ms\",\"clock\":\"std_instant\",",
            "\"timing_scope\":\"test_body_including_runtime_and_fixture_setup_excluding_process_and_libtest_startup\",",
            "\"lookup_scope\":\"a_enable_to_observed_nonempty_batch_including_poll_and_status_wan_read_overhead\",",
            "\"candidate_count_scope\":\"single_observed_batch_unique_addresses_not_retries_or_repeated_polls\",",
            "\"elapsed_ms_from_test_body_start\":{{\"a_enable\":{},\"first_hint_snapshot_observed\":{},",
            "\"authenticated_neighbor_ready\":{},\"e2e_noise_ready\":{},\"first_data\":{}}},",
            "\"lookup_completion_observed_upper_bound_ms\":{},",
            "\"batch\":{{\"generation\":{},\"sequence\":{},\"received_unique_hints\":{},",
            "\"attempted_unique_hints_in_observed_batch\":{}}},",
            "\"transitions\":{{\"new_authenticated_neighbors\":{},\"new_e2e_ready_sessions\":{},",
            "\"new_e2e_sessions_with_first_data\":{}}},",
            "\"candidate_to_authenticated_neighbor\":{{\"numerator\":{},\"denominator\":{},\"ratio\":{},\"status\":\"{}\"}},",
            "\"candidate_to_e2e_session\":{{\"numerator\":{},\"denominator\":{},\"ratio\":{},\"status\":\"{}\"}}}}"
        ),
        elapsed_ms(a_enable_started),
        elapsed_ms(hint_observed),
        elapsed_ms(neighbor_ready_observed),
        elapsed_ms(session_ready_observed),
        elapsed_ms(first_data_observed),
        hint_observed.duration_since(a_enable_started).as_secs_f64() * 1000.0,
        generation,
        sequence,
        unique_hints,
        attempted_unique_hints,
        new_authenticated_neighbors,
        new_e2e_ready_sessions,
        new_e2e_sessions_with_first_data,
        new_authenticated_neighbors,
        unique_hints,
        neighbor_ratio,
        conversion_status,
        new_e2e_ready_sessions,
        unique_hints,
        session_ratio,
        conversion_status,
    );
    Ok(())
}
