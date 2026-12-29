use super::*;
use crate::autonomy::tests::Lab;
use crate::telemetry::Counter;
use bee_core::RpcFailure;
const WALL: u64 = 1000;
fn packet() -> Vec<u8> {
    Lab::ipv4(0, 1, &[0; 4])
}
fn flow() -> FlowKey {
    FlowKey {
        source: "10.0.0.1".parse().unwrap(),
        destination: "10.0.0.2".parse().unwrap(),
        source_port: 42,
        destination_port: 80,
        protocol: 17,
    }
}

fn policy(peer: NodeId, route: RoutePolicy, family: PathFamily) -> CompiledPathPolicy {
    bee_core::path_policy::PathPolicy {
        rules: vec![bee_core::path_policy::PathRule {
            peers: vec![peer],
            route,
            family,
        }],
    }
    .compile()
    .unwrap()
}

#[test]
fn path_policy_relay_only_refuses_authenticated_neighbor_and_keeps_listener() {
    let mut lab = Lab::new(2);
    let peer = lab.nodes[1].id();
    let sockets = lab.nodes[0].addresses().unwrap();
    lab.nodes[0]
        .set_initial_path_policy(
            policy(peer, RoutePolicy::RelayOnly, PathFamily::Any),
            PolicyAuthority::Off,
        )
        .unwrap();
    lab.pump(0, 1_000);
    assert!(lab.nodes[0].neighbor_epoch(peer).is_none());
    assert_eq!(lab.nodes[0].addresses().unwrap(), sockets);
    assert!(matches!(
        lab.nodes[0].send_mesh(peer, flow(), &packet(), 8, 1_001),
        Err(Error::Path(bee_core::PathError::PolicyNoRelayPath))
    ));
}

#[test]
fn path_policy_failed_reload_preserves_generation_neighbor_and_ready_path() {
    let mut lab = Lab::new(2);
    let peer = lab.nodes[1].id();
    lab.nodes[0].connect_mesh(peer).unwrap();
    lab.pump(0, 5_000);
    let node = &mut lab.nodes[0];
    let old = node.mesh_paths(peer, 5_000);
    assert!(!old.is_empty());
    let epoch = node.neighbor_epoch(peer);
    let generation = node.policy_status().0;
    let result = node.set_path_policy(
        policy(peer, RoutePolicy::RelayOnly, PathFamily::Any),
        PolicyAuthority::Guarded,
        WALL + 5,
        5_001,
    );
    assert!(matches!(result, Err(Error::Invalid("POLICY_WOULD_ISOLATE"))));
    assert_eq!(node.policy_status().0, generation);
    assert_eq!(node.policy_status().1, "blocked");
    assert!(node.policy_status().2.contains(&peer));
    assert_eq!(node.neighbor_epoch(peer), epoch);
    assert_eq!(node.mesh_paths(peer, 5_001), old);
    assert!(node.path_runtime.effective_path_rule(peer).is_none());
    assert!(matches!(
        node.set_path_policy(
            policy(peer, RoutePolicy::DirectOnly, PathFamily::Any),
            PolicyAuthority::Guarded,
            WALL + 5,
            5_002
        ),
        Err(Error::Invalid("POLICY_WOULD_ISOLATE"))
    ));
    assert_eq!(node.policy_status().0, generation);
    assert_eq!(node.neighbor_epoch(peer), epoch);
}

#[test]
fn path_policy_direct_only_rejects_source_relay_install() {
    let mut lab = Lab::new(3);
    let source = lab.nodes[0].id();
    let peer = lab.nodes[1].id();
    let relay = lab.nodes[2].id();
    lab.nodes[0].connect_mesh(peer).unwrap();
    lab.pump(0, 5_000);
    let node = &mut lab.nodes[0];
    node.set_path_policy(
        policy(peer, RoutePolicy::DirectOnly, PathFamily::Any),
        PolicyAuthority::Off,
        WALL + 5,
        5_001,
    )
    .unwrap();
    assert!(matches!(
        node.install(vec![source, relay, peer], LEASE, WALL + 5, 5_002),
        Err(Error::Path(bee_core::PathError::PolicyDirectOnly))
    ));
    assert!(
        node.mesh_path_views(5_002)
            .iter()
            .any(|path| path.peer == peer && path.next_hop == peer)
    );
}

#[test]
fn path_policy_family_constraint_applies_to_failover_and_explicit_transport() {
    let mut lab = Lab::dual(2);
    let peer = lab.nodes[1].id();
    lab.nodes[0].connect_mesh(peer).unwrap();
    lab.pump(0, 5_000);
    let node = &mut lab.nodes[0];
    node.set_path_policy(
        policy(peer, RoutePolicy::PreferDirect, PathFamily::Ipv6Only),
        PolicyAuthority::Off,
        WALL + 5,
        5_001,
    )
    .unwrap();
    let paths = node.mesh_path_views(5_001);
    let path = paths.iter().find(|path| path.peer == peer).unwrap();
    assert!(path.remote_addr.is_ipv6());
    assert!(matches!(
        node.path_transport(path.path, false, 5_001),
        Err(Error::Path(bee_core::PathError::PolicyFamilyDenied))
    ));
    assert!(node.path_transport(path.path, true, 5_001).is_ok());
}

#[test]
fn path_policy_relay_preference_reports_direct_fallback_without_hard_denial() {
    let mut lab = Lab::new(2);
    let peer = lab.nodes[1].id();
    lab.nodes[0]
        .set_path_policy(
            policy(peer, RoutePolicy::PreferRelay, PathFamily::Any),
            PolicyAuthority::Off,
            WALL,
            0,
        )
        .unwrap();
    lab.nodes[0].connect_mesh(peer).unwrap();
    lab.pump(0, 5_000);
    let node = &mut lab.nodes[0];
    let paths = node.mesh_path_views(5_000);
    let path = paths.iter().find(|path| path.peer == peer).unwrap();
    assert_eq!(path.next_hop, peer);
    assert_eq!(
        node.path_policy_status(path, 5_000).3,
        Some("RELAY_PREFERENCE_FALLBACK")
    );
    let mut payload = packet();
    let std::net::IpAddr::V4(source) = node.business_ip(node.id(), false, WALL + 5).unwrap() else {
        panic!("fixture IPv4")
    };
    let std::net::IpAddr::V4(destination) = node.business_ip(peer, false, WALL + 5).unwrap() else {
        panic!("fixture IPv4")
    };
    payload[12..16].copy_from_slice(&source.octets());
    payload[16..20].copy_from_slice(&destination.octets());
    node.send_mesh(peer, flow(), &payload, 8, 5_001).unwrap();
    assert_eq!(node.policy_status().3, 1);
    lab.pump(5_025, 5_100);
    assert_eq!(lab.nodes[1].receive_ip().unwrap().packet, payload);
}

#[test]
fn path_policy_relay_reload_retires_both_direct_labels_only_after_relay_ready() {
    let mut lab = Lab::new(3);
    let source = lab.nodes[0].id();
    let peer = lab.nodes[1].id();
    let relay = lab.nodes[2].id();
    lab.nodes[0].connect_mesh(peer).unwrap();
    lab.nodes[1].connect_mesh(source).unwrap();
    lab.pump(0, 5_000);
    let relayed: Vec<_> = lab.nodes[0]
        .mesh_path_views(5_000)
        .into_iter()
        .filter(|path| path.peer == peer && path.next_hop != peer)
        .map(|path| path.path)
        .collect();
    for path in relayed {
        lab.nodes[0].release(path, WALL + 5, 5_001).unwrap();
    }
    lab.nodes[0]
        .enrollment
        .as_mut()
        .unwrap()
        .controller
        .targets
        .get_mut(&peer)
        .unwrap()
        .next_path_attempt = u64::MAX;
    assert!(matches!(
        lab.nodes[0].set_path_policy(
            policy(peer, RoutePolicy::RelayOnly, PathFamily::Any),
            PolicyAuthority::Off,
            WALL + 5,
            5_002
        ),
        Err(Error::Invalid("POLICY_WOULD_ISOLATE"))
    ));
    assert!(lab.nodes[0].neighbor_epoch(peer).is_some());
    assert!(lab.nodes[0].path_runtime.effective_path_rule(peer).is_none());
    lab.pump(5_025, 5_500);
    let relay_path = lab.nodes[0].enrollment.as_ref().unwrap().controller.prepared[&peer]
        .iter()
        .find(|path| lab.nodes[0].is_active(path.id, 5_500))
        .unwrap()
        .id;
    assert!(lab.nodes[0].is_active(relay_path, 5_500));
    let direct: Vec<_> = lab.nodes[0]
        .path_runtime
        .paths
        .path_ids()
        .filter(|path| {
            lab.nodes[0]
                .path_runtime
                .paths
                .hops(*path)
                .is_some_and(|hops| hops.len() == 2 && hops.contains(&peer))
                && lab.nodes[0].path_runtime.paths.phase(*path) == Some(Phase::Active)
        })
        .collect();
    assert!(
        direct
            .iter()
            .any(|path| lab.nodes[0].path_runtime.paths.hops(*path).unwrap()[0] == peer)
    );
    lab.nodes[0]
        .set_path_policy(
            policy(peer, RoutePolicy::RelayOnly, PathFamily::Any),
            PolicyAuthority::Off,
            WALL + 5,
            5_501,
        )
        .unwrap();
    assert!(lab.nodes[0].neighbor_epoch(peer).is_none());
    assert!(lab.nodes[0].neighbor_epoch(relay).is_some());
    assert!(lab.nodes[0].is_active(relay_path, 5_501));
    for path in direct {
        assert_eq!(lab.nodes[0].path_runtime.paths.phase(path), Some(Phase::Dead));
        assert!(lab.nodes[0].send_packet(path, &packet(), 8, None, 5_502).is_err());
    }
    assert!(matches!(
        lab.nodes[0].install(vec![source, peer], LEASE, WALL + 5, 5_502),
        Err(Error::Path(bee_core::PathError::PolicyNoRelayPath))
    ));
}
// Synthetic TCP segments test the SDK selector; the owned-kernel driver tests real TCP.
fn tcp_business(port: u16) -> (FlowKey, Vec<u8>) {
    let checksum = |bytes: &[u8]| {
        let mut sum: u32 = bytes
            .as_chunks::<2>()
            .0
            .iter()
            .map(|word| u16::from_be_bytes([word[0], word[1]]) as u32)
            .sum();
        while sum > 0xffff {
            sum = (sum & 0xffff) + (sum >> 16);
        }
        !(sum as u16)
    };
    let mut tcp = vec![0x42; 64];
    tcp[..20].fill(0);
    tcp[..2].copy_from_slice(&port.to_be_bytes());
    tcp[2..4].copy_from_slice(&8080u16.to_be_bytes());
    tcp[12] = 0x50;
    tcp[13] = 0x18;
    tcp[14..16].copy_from_slice(&4096u16.to_be_bytes());
    let mut pseudo = vec![10, 0, 0, 1, 10, 0, 0, 2, 0, 6];
    pseudo.extend((tcp.len() as u16).to_be_bytes());
    pseudo.extend(&tcp);
    tcp[16..18].copy_from_slice(&checksum(&pseudo).to_be_bytes());
    let mut packet = crate::experiment::ipv4(&tcp);
    packet[9] = 6;
    packet[10..12].fill(0);
    let sum = checksum(&packet[..20]);
    packet[10..12].copy_from_slice(&sum.to_be_bytes());
    (
        FlowKey {
            source: "10.0.0.1".parse().unwrap(),
            destination: "10.0.0.2".parse().unwrap(),
            source_port: port,
            destination_port: 8080,
            protocol: 6,
        },
        packet,
    )
}

#[test]
fn completed_session_does_not_wait_out_its_retry_before_installing_the_first_path() {
    let mut lab = Lab::new(2);
    lab.pump(0, 4975);
    let peer = lab.nodes[1].id();
    let node = &mut lab.nodes[0];
    assert!(node.session_epoch(peer).is_none());
    node.controller_tick(WALL + 5, 5000).unwrap();
    node.connect_mesh(peer).unwrap();
    node.controller_tick(WALL + 5, 5025).unwrap();
    let target = &node.enrollment.as_ref().unwrap().controller.targets[&peer];
    assert_eq!(target.next_session_attempt, 7025);
    assert_eq!(target.next_path_attempt, 0);
    node.connect_mesh(peer).unwrap();
    assert_eq!(node.enrollment.as_ref().unwrap().controller.next_tick, 5225);
    lab.pump(5050, 5750);
    let node = &lab.nodes[0];
    assert!(node.session_epoch(peer).is_some(), "session must already be complete");
    assert!(
        node.mesh_path_views(5750)
            .iter()
            .any(|p| p.peer == peer && p.next_hop == peer),
        "first path must not wait for the successful session's two-second retry"
    );
    let target = &node.enrollment.as_ref().unwrap().controller.targets[&peer];
    assert_eq!(target.next_session_attempt, 7025);
    assert!((7050..7225).contains(&target.next_path_attempt));

    // 对端切换后端时，新的会话不能继承旧会话的建路退避。
    let local = node.id();
    let previous = node.session_epoch(peer).unwrap();
    lab.nodes[1].begin_session(local, WALL + 5, 5775).unwrap();
    lab.pump(5800, 6550);
    let node = &lab.nodes[0];
    let renewed = node.session_epoch(peer).unwrap();
    assert_ne!(renewed, previous);
    assert!(
        node.mesh_path_views(6550)
            .iter()
            .any(|p| p.peer == peer && p.epoch == renewed)
    );
}

#[test]
fn pmtu_emsgsize_replaces_a_managed_path_only_after_ready() {
    use crate::mtu_tests::{large_packet, limit_ipv6};

    let mut lab = Lab::with_bindings(2, true, crate::Limits::default(), |_| vec!["[::1]:0".parse().unwrap()]);
    lab.pump(0, 24_975);
    let peer = lab.nodes[1].id();
    let source = lab.nodes[0].id();
    for (index, neighbor) in [(0, peer), (1, source)] {
        let node = &mut lab.nodes[index];
        let transports: Vec<_> = node
            .ready_transports(neighbor, 24_975)
            .map(|(endpoint, _)| endpoint)
            .collect();
        assert_eq!(transports.len(), 1);
        assert!(transports[0].address.is_ipv6());
        let profiles = &mut node.transports.neighbors.get_mut(&neighbor).unwrap().mtus;
        for endpoint in transports {
            profiles.insert(endpoint, 1500);
        }
    }
    let remote = lab.nodes[1].addresses().unwrap()[0];
    lab.nodes[0].begin_neighbor_at(peer, remote, WALL + 24, 24_975).unwrap();
    lab.pump(24_976, 25_000);
    lab.nodes[0].begin_session(peer, WALL + 25, 25_000).unwrap();
    lab.pump(25_025, 26_500);
    for (index, neighbor) in [(0, peer), (1, source)] {
        let node = &lab.nodes[index];
        let endpoint = node.ready_data_endpoint(neighbor, 26_500, Some(true)).unwrap();
        let key = node.udp_pmtu_key(neighbor, endpoint, 26_500).unwrap();
        assert!(node.pmtu_capability(key).is_some());
        assert_eq!(node.outbound_budget(neighbor, endpoint, 26_500).unwrap(), 1452);
        assert_eq!(node.transports.pmtud[&(neighbor, endpoint)].last_event, "ack");
    }
    let hops = vec![source, peer];
    let old = lab.nodes[0]
        .install_with_budget(hops.clone(), LEASE, 1452, WALL + 26, 26_500)
        .unwrap();
    lab.pump(26_525, 26_750);

    let node = &mut lab.nodes[0];
    let epoch = node.session_epoch(peer).unwrap();
    node.connect_mesh(peer).unwrap();
    let target = node
        .enrollment
        .as_mut()
        .unwrap()
        .controller
        .targets
        .get_mut(&peer)
        .unwrap();
    target.paths.push(Managed {
        pressure: None,
        last_raise_attempt_ms: None,
        id: old,
        hops,
        epoch,
        cost: 1,
        family: Some(true),
    });
    // Drive reconciliation in isolation from unrelated automatic path discovery.
    target.next_path_attempt = u64::MAX;
    let quiet = node.signer.remaining();
    node.controller_tick(WALL + 27, 27_000).unwrap();
    assert_eq!(
        node.signer.remaining(),
        quiet,
        "unchanged MTU creates no control traffic"
    );
    assert_eq!(node.mesh_paths(peer, 27_000), [old]);

    let socket = node.path_transport(old, true, 27_001).unwrap().socket;
    limit_ipv6(&node.transports.sockets[socket], 1280);
    let mut packet = large_packet();
    packet[8..24].copy_from_slice(&"fd00::1".parse::<std::net::Ipv6Addr>().unwrap().octets());
    packet[24..40].copy_from_slice(&"fd00::2".parse::<std::net::Ipv6Addr>().unwrap().octets());
    assert!(
        matches!(node.send_mesh(peer, flow(), &packet, 8, 27_001), Err(Error::Io(error)) if error.raw_os_error() == Some(libc::EMSGSIZE))
    );
    assert_eq!(node.send_mesh(peer, flow(), &packet, 8, 27_002).unwrap().path, old);

    node.controller_tick(WALL + 27, 27_200).unwrap();
    let target = &node.enrollment.as_ref().unwrap().controller.targets[&peer];
    let replacement = target.mtu_replacement.as_ref().unwrap().candidate.id;
    assert_ne!(replacement, old);
    assert_eq!(node.path_runtime.paths.phase(replacement), Some(Phase::Pending));
    assert_eq!(node.send_mesh(peer, flow(), &packet, 8, 27_201).unwrap().path, old);
    // 注入记录验证降签完成后清除旧需求；真实业务记录由分片测试验证。
    node.note_budget_pressure(peer, old, 27_201, 1400);
    lab.pump(27_225, 27_400);

    let node = &mut lab.nodes[0];
    assert_eq!(node.mesh_paths(peer, 27_400), [replacement]);
    assert_eq!(
        node.enrollment.as_ref().unwrap().controller.targets[&peer]
            .paths
            .iter()
            .find(|path| path.id == replacement)
            .unwrap()
            .pressure,
        None
    );
    assert_eq!(node.path_runtime.paths.phase(old), Some(Phase::Draining));
    let route = node.path_runtime.paths.route(replacement, 27).unwrap();
    assert_eq!(usize::from(route.frame_budget), bee_wire::DATA_FRAME_MIN);
    assert_eq!(route.epoch, epoch);
    assert_eq!(
        node.send_mesh(peer, flow(), &packet, 8, 27_401).unwrap().path,
        replacement
    );
    let quiet = node.signer.remaining();
    node.controller_tick(WALL + 27, 27_600).unwrap();
    assert_eq!(
        node.signer.remaining(),
        quiet,
        "settled MTU creates no new path proposal"
    );
    lab.pump(27_625, 27_625);
    for _ in 0..3 {
        assert_eq!(lab.nodes[1].receive_ip().unwrap().packet, packet);
    }
}

#[test]
fn raise_attempt_interval_has_a_closed_600_second_boundary() {
    assert!(raise_interval_elapsed(None, 0));
    assert!(!raise_interval_elapsed(Some(1_000), 999));
    assert!(!raise_interval_elapsed(Some(1_000), 600_999));
    assert!(raise_interval_elapsed(Some(1_000), 601_000));
}

#[cfg(target_os = "linux")]
#[derive(Clone, Copy, PartialEq, Eq)]
enum RaiseCase {
    Success,
    InstallFailure,
    CapacityDrops,
}

#[cfg(target_os = "linux")]
#[test]
fn stable_capacity_and_real_fragmentation_raise_managed_path_after_ready() {
    managed_raise_with_real_reports(RaiseCase::Success);
}

#[cfg(target_os = "linux")]
#[test]
fn failed_raise_preserves_old_path_and_records_attempt_time() {
    managed_raise_with_real_reports(RaiseCase::InstallFailure);
}

#[cfg(target_os = "linux")]
#[test]
fn pending_raise_is_abandoned_when_local_capacity_drops() {
    managed_raise_with_real_reports(RaiseCase::CapacityDrops);
}

#[cfg(target_os = "linux")]
fn managed_raise_with_real_reports(case: RaiseCase) {
    let mut lab = Lab::with_bindings(2, true, crate::Limits::default(), |_| {
        vec!["127.0.0.1:0".parse().unwrap()]
    });
    let peer = lab.nodes[1].id();
    let source = lab.nodes[0].id();
    lab.pump(0, 24_975);
    for (index, neighbor) in [(0, peer), (1, source)] {
        let node = &mut lab.nodes[index];
        let endpoints: Vec<_> = node
            .ready_transports(neighbor, 24_975)
            .map(|(endpoint, _)| endpoint)
            .collect();
        assert_eq!(endpoints.len(), 1);
        node.transports
            .neighbors
            .get_mut(&neighbor)
            .unwrap()
            .mtus
            .insert(endpoints[0], 1500);
    }
    let address = lab.nodes[1].addresses().unwrap()[0];
    lab.nodes[0]
        .begin_neighbor_at(peer, address, WALL + 24, 24_975)
        .unwrap();
    lab.pump(24_976, 25_000);
    lab.nodes[0].connect_mesh(peer).unwrap();
    lab.pump(25_025, 26_500);
    let node = &mut lab.nodes[0];
    let paths = node.mesh_paths(peer, 26_500);
    assert_eq!(paths.len(), 1);
    let old = paths[0];
    let route = node.path_runtime.paths.route(old, 26).unwrap();
    assert_eq!(route.frame_budget, 1200);
    let epoch = route.epoch;
    let endpoint = node.ready_data_endpoint(route.next, 26_500, Some(false)).unwrap();
    let local = node.outbound_budget(route.next, endpoint, 26_500).unwrap();
    assert!(local >= 1324, "首跳容量 {local}");
    node.enrollment
        .as_mut()
        .unwrap()
        .controller
        .targets
        .get_mut(&peer)
        .unwrap()
        .next_path_attempt = u64::MAX;
    let refresh = bee_core::control::Payload::Refresh {
        path: old,
        generation: route.generation,
        lease: LEASE,
    };
    let r1 = node
        .sign_packet(route.next, peer, &refresh, WALL + 26, 26_500, None)
        .unwrap();
    node.transmit(&r1, 26_500).unwrap();
    lab.pump(26_500, 26_500);
    let node = &mut lab.nodes[0];
    assert!(
        matches!(node.path_runtime.paths.confirmed_capacity(old, route.generation, 26_500), Some(bee_path::Capacity::Bytes(n)) if n >= 1324)
    );
    assert!(
        node.enrollment.as_ref().unwrap().controller.targets[&peer]
            .mtu_replacement
            .is_none()
    );
    let packet = Lab::ipv4(0, 1, &[0; 1260]);
    assert!(node.send_packet(old, &packet, 8, Some(false), 26_501).unwrap().len() > 1);
    assert!(
        node.enrollment.as_ref().unwrap().controller.targets[&peer].paths[0]
            .pressure
            .is_some()
    );
    lab.pump(26_501, 26_501);
    assert_eq!(lab.nodes[1].receive_ip().unwrap().packet, packet);
    let node = &mut lab.nodes[0];
    node.controller_tick(WALL + 26, 26_600).unwrap();
    assert!(
        node.enrollment.as_ref().unwrap().controller.targets[&peer]
            .mtu_replacement
            .is_none()
    );
    assert!(
        node.wanted_signed_budget(
            &node.enrollment.as_ref().unwrap().controller.targets[&peer].paths[0],
            26_600
        )
        .is_none()
    );
    let r2 = node
        .sign_packet(route.next, peer, &refresh, WALL + 26, 26_601, None)
        .unwrap();
    node.transmit(&r2, 26_601).unwrap();
    lab.nodes[1].poll(WALL + 26, 26_601).unwrap();
    lab.nodes[0].poll(WALL + 26, 26_601).unwrap();
    if case == RaiseCase::InstallFailure {
        let node = &mut lab.nodes[0];
        let mut target = node
            .enrollment
            .as_mut()
            .unwrap()
            .controller
            .targets
            .remove(&peer)
            .unwrap();
        let pressure = target.paths[0].pressure.take().unwrap();
        assert!(
            matches!(node.path_runtime.paths.stable_capacity(old, route.generation, 26_601), Some(bee_path::Capacity::Bytes(n)) if n >= 1324)
        );
        node.reconcile_mtu_replacement(peer, &mut target, epoch, WALL + 26, 26_601)
            .unwrap();
        assert!(target.mtu_replacement.is_none());
        assert_eq!(target.paths[0].last_raise_attempt_ms, None);
        target.paths[0].pressure = Some(pressure);
        let limit = node.limits.paths;
        node.limits.paths = node.path_runtime.paths.path_count();
        assert!(matches!(
            node.reconcile_mtu_replacement(peer, &mut target, epoch, WALL + 26, 26_601),
            Err(Error::Transport(bee_core::TransportError::PathLimited))
        ));
        assert_eq!(target.paths[0].last_raise_attempt_ms, Some(26_601));
        assert_eq!(target.paths[0].pressure, Some(pressure));
        assert!(target.mtu_replacement.is_none());
        node.limits.paths = limit;
        node.reconcile_mtu_replacement(peer, &mut target, epoch, WALL + 26, 26_602)
            .unwrap();
        assert!(target.mtu_replacement.is_none());
        assert_eq!(target.paths[0].last_raise_attempt_ms, Some(26_601));
        node.enrollment
            .as_mut()
            .unwrap()
            .controller
            .targets
            .insert(peer, target);
        assert!(node.send_packet(old, &packet, 8, Some(false), 26_602).unwrap().len() > 1);
        lab.pump(26_602, 26_602);
        assert_eq!(lab.nodes[1].receive_ip().unwrap().packet, packet);
        return;
    }
    lab.nodes[0].poll(WALL + 26, 26_801).unwrap();
    let node = &mut lab.nodes[0];
    let replacement = node.enrollment.as_ref().unwrap().controller.targets[&peer]
        .mtu_replacement
        .as_ref()
        .unwrap();
    assert_eq!(replacement.old, old);
    let candidate = replacement.candidate.id;
    let requested = replacement.requested;
    assert!(requested >= 1324);
    assert_eq!(node.path_runtime.paths.phase(candidate), Some(Phase::Pending));
    if case == RaiseCase::CapacityDrops {
        node.transports
            .neighbors
            .get_mut(&peer)
            .unwrap()
            .mtus
            .insert(endpoint, 1280);
        let mut target = node
            .enrollment
            .as_mut()
            .unwrap()
            .controller
            .targets
            .remove(&peer)
            .unwrap();
        node.reconcile_mtu_replacement(peer, &mut target, epoch, WALL + 26, 26_802)
            .unwrap();
        assert!(target.mtu_replacement.is_none());
        assert_eq!(target.paths[0].id, old);
        assert!(target.paths[0].pressure.is_some());
        assert_eq!(node.path_runtime.paths.phase(candidate), Some(Phase::Draining));
        assert!(node.is_active(old, 26_802));
        node.enrollment
            .as_mut()
            .unwrap()
            .controller
            .targets
            .insert(peer, target);
        assert!(node.send_packet(old, &packet, 8, Some(false), 26_802).unwrap().len() > 1);
        lab.pump(26_802, 26_802);
        assert_eq!(lab.nodes[1].receive_ip().unwrap().packet, packet);
        return;
    }
    assert!(node.send_packet(old, &packet, 8, Some(false), 26_801).unwrap().len() > 1);
    lab.pump(26_825, 27_200);
    let node = &mut lab.nodes[0];
    assert_eq!(node.mesh_paths(peer, 27_200), [candidate]);
    let managed = &node.enrollment.as_ref().unwrap().controller.targets[&peer].paths[0];
    assert_eq!(managed.pressure, None);
    assert_eq!(managed.last_raise_attempt_ms, Some(26_801));
    assert_eq!(node.path_runtime.paths.phase(old), Some(Phase::Draining));
    let raised = node.path_runtime.paths.route(candidate, 27).unwrap();
    assert_eq!(raised.frame_budget, requested);
    assert_eq!(raised.epoch, epoch);
    let frames = node.send_packet(candidate, &packet, 8, Some(false), 27_201).unwrap();
    assert_eq!(frames.len(), 1);
    assert!(frames[0].len() > 1200);
    lab.pump(27_225, 27_225);
    assert_eq!(lab.nodes[1].receive_ip().unwrap().packet, packet);
    assert_eq!(lab.nodes[1].receive_ip().unwrap().packet, packet);
}

#[test]
fn flow_balance_builds_two_real_families_and_keeps_tcp_bindings_sticky() {
    let mut lab = Lab::dual(2);
    for node in &mut lab.nodes {
        node.set_path_mode(ScheduleMode::FlowBalance).unwrap();
    }
    let peer = lab.nodes[1].id();
    let source = lab.nodes[0].id();
    lab.nodes[0].connect_mesh(peer).unwrap();
    lab.nodes[1].connect_mesh(source).unwrap();
    lab.pump(0, 5000);
    let views = lab.nodes[0].mesh_path_views(5000);
    assert_eq!(views.len(), 2, "views={views:?}");
    assert_ne!(views[0].kind, views[1].kind);
    assert_eq!(views[0].epoch, views[1].epoch);
    let mut selected = BTreeMap::new();
    let mut counts = BTreeMap::new();
    for index in 0..16 {
        let now = 5000 + index * 25;
        let (flow, packet) = tcp_business(40_000 + index as u16);
        let choice = lab.nodes[0].send_mesh(peer, flow, &packet, 8, now).unwrap();
        selected.insert(flow, choice.path);
        *counts.entry(choice.path).or_insert(0) += 1;
        lab.pump(now, now);
        let received = lab.nodes[1].receive_ip().unwrap();
        assert_eq!(received.packet, packet);
        assert_eq!(received.epoch, views[0].epoch);
        assert!(lab.nodes[1].receive_ip().is_none());
    }
    assert_eq!(counts.values().copied().collect::<Vec<_>>(), vec![8, 8]);
    lab.nodes[0]
        .record_path_probe(views[0].path, Some(900_000), 5400)
        .unwrap();
    lab.nodes[0].record_path_probe(views[1].path, Some(1), 5400).unwrap();
    lab.pump(5400, 5600);
    for index in 0..16 {
        let now = 5600 + index * 25;
        let (flow, packet) = tcp_business(40_000 + index as u16);
        let choice = lab.nodes[0].send_mesh(peer, flow, &packet, 8, now).unwrap();
        assert_eq!(choice.path, selected[&flow]);
        lab.pump(now, now);
        assert_eq!(lab.nodes[1].receive_ip().unwrap().packet, packet);
    }
    assert_eq!(lab.nodes[0].session_count(), 1);
    assert_eq!(lab.nodes[0].mesh_controller_resources().unwrap().flows, 16);
    let node = &mut lab.nodes[0];
    let bindings = node.mesh_flow_bindings();
    node.set_path_mode(ScheduleMode::Failover).unwrap();
    let (flow, _) = tcp_business(50_000);
    node.configure_aggregate(AggregateConfig {
        flow,
        capacity_bps: [1_000_000; 2],
        latency_us: [0; 2],
    })
    .unwrap();
    node.set_path_mode(ScheduleMode::Aggregate).unwrap();
    assert_eq!(node.mesh_flow_bindings(), bindings);
    assert_eq!(node.mesh_path_views(6_000).len(), 2);
}

#[test]
fn aggregate_preflight_rejects_unusable_remote_capacity_on_other_path() {
    let mut lab = Lab::dual(2);
    lab.nodes[0].set_path_mode(ScheduleMode::FlowBalance).unwrap();
    let peer = lab.nodes[1].id();
    lab.nodes[0].connect_mesh(peer).unwrap();
    lab.pump(0, 5000);
    let (flow, packet) = tcp_business(50_000);
    let node = &mut lab.nodes[0];
    let views = node.mesh_path_views(5000);
    assert_eq!(views.len(), 2);
    let selected = node.send_mesh(peer, flow, &packet, 8, 5000).unwrap();
    let other = views.iter().find(|view| view.path != selected.path).unwrap();
    assert!(
        node.path_runtime
            .paths
            .record_remote_capacity(
                bee_path::TerminalReport {
                    path: other.path,
                    generation: other.generation,
                    capacity: 0,
                    reference: [0; 16],
                },
                other.next_hop,
                6000,
                u64::MAX,
                5000,
            )
            .unwrap()
    );
    assert_eq!(
        node.path_runtime
            .paths
            .remote_capacity(other.path, other.generation, 5000),
        Some(bee_path::Capacity::Unusable)
    );
    node.send_packet(
        selected.path,
        &packet,
        8,
        Some(selected.kind == bee_core::transport::TransportKind::Udp6),
        5000,
    )
    .unwrap();
    node.configure_aggregate(AggregateConfig {
        flow,
        capacity_bps: [1_000_000; 2],
        latency_us: [0; 2],
    })
    .unwrap();
    node.set_path_mode(ScheduleMode::Aggregate).unwrap();
    let sent = node.stats.sent_data;
    let queue = node.aggregate_queue(5000);
    assert!(matches!(
        node.send_mesh(peer, flow, &packet, 8, 5000),
        Err(Error::Transport(bee_core::TransportError::MtuTooSmall))
    ));
    assert_eq!(node.stats.sent_data, sent);
    assert_eq!(node.aggregate_queue(5000), queue);
}

#[cfg(target_os = "linux")]
#[test]
fn managed_fragmentation_records_confirmed_capacity_for_only_its_path() {
    let mut lab = Lab::dual(2);
    let peer = lab.nodes[1].id();
    let source = lab.nodes[0].id();
    lab.pump(0, 24_975);
    for (index, neighbor) in [(0, peer), (1, source)] {
        let node = &mut lab.nodes[index];
        let endpoints: Vec<_> = node
            .ready_transports(neighbor, 24_975)
            .map(|(endpoint, _)| endpoint)
            .collect();
        for endpoint in endpoints {
            node.transports
                .neighbors
                .get_mut(&neighbor)
                .unwrap()
                .mtus
                .insert(endpoint, 1500);
        }
    }
    let address = lab.nodes[1]
        .addresses()
        .unwrap()
        .into_iter()
        .find(|addr| addr.is_ipv4())
        .unwrap();
    lab.nodes[0]
        .begin_neighbor_at(peer, address, WALL + 24, 24_975)
        .unwrap();
    lab.pump(24_976, 25_000);
    lab.nodes[0].set_path_mode(ScheduleMode::FlowBalance).unwrap();
    lab.nodes[0].connect_mesh(peer).unwrap();
    lab.pump(25_025, 26_500);
    let views = lab.nodes[0].mesh_path_views(26_500);
    assert_eq!(views.len(), 2);
    let selected = views
        .iter()
        .find(|view| view.kind == bee_core::transport::TransportKind::Udp4)
        .unwrap();
    let path = selected.path;
    let family = false;
    let node = &mut lab.nodes[0];
    assert_eq!(node.path_runtime.paths.route(path, 26).unwrap().frame_budget, 1200);
    assert!(
        node.enrollment.as_ref().unwrap().controller.targets[&peer]
            .paths
            .iter()
            .all(|p| p.pressure.is_none())
    );
    let refresh = bee_core::control::Payload::Refresh {
        path,
        generation: selected.generation,
        lease: 60,
    };
    let control = node
        .sign_packet(selected.next_hop, peer, &refresh, WALL + 26, 26_500, None)
        .unwrap();
    node.transmit(&control, 26_500).unwrap();
    lab.pump(26_500, 26_500);
    let node = &mut lab.nodes[0];
    let route = node.path_runtime.paths.route(path, 26).unwrap();
    let endpoint = node.ready_data_endpoint(route.next, 26_500, Some(family)).unwrap();
    let local = node.outbound_budget(route.next, endpoint, 26_500).unwrap();
    let Some(bee_path::Capacity::Bytes(remote)) =
        node.path_runtime
            .paths
            .confirmed_capacity(path, route.generation, 26_500)
    else {
        panic!("缺少本轮容量报告: local={local} family={family} now=26500");
    };
    let wanted = local.min(usize::from(remote)) as u16;
    assert!(
        wanted >= 1324,
        "local={local} remote={remote} family={family} now=26500"
    );
    let old_mtu = node
        .transports
        .neighbors
        .get_mut(&selected.next_hop)
        .unwrap()
        .mtus
        .insert(endpoint, 1280);
    let large = Lab::ipv4(0, 1, &[0; 1260]);
    assert!(node.outbound_budget(selected.next_hop, endpoint, 26_500).unwrap() < 1324);
    assert!(node.send_packet(path, &large, 8, Some(family), 26_500).unwrap().len() > 1);
    assert!(
        node.enrollment.as_ref().unwrap().controller.targets[&peer]
            .paths
            .iter()
            .all(|p| p.pressure.is_none())
    );
    let mtus = &mut node.transports.neighbors.get_mut(&selected.next_hop).unwrap().mtus;
    if let Some(mtu) = old_mtu {
        mtus.insert(endpoint, mtu);
    } else {
        mtus.remove(&endpoint);
    }
    lab.pump(26_500, 26_500);
    assert_eq!(lab.nodes[1].receive_ip().unwrap().packet, large);
    let node = &mut lab.nodes[0];
    let small = Lab::ipv4(0, 1, &[0; 4]);
    node.send_packet(path, &small, 8, Some(family), 26_500).unwrap();
    assert!(
        node.enrollment.as_ref().unwrap().controller.targets[&peer]
            .paths
            .iter()
            .all(|p| p.pressure.is_none())
    );
    assert!(node.send_packet(path, &large, 8, Some(family), 26_501).unwrap().len() > 1);
    let target = &node.enrollment.as_ref().unwrap().controller.targets[&peer];
    assert_eq!(
        target.paths.iter().find(|p| p.id == path).unwrap().pressure,
        Some(BudgetPressure { at_ms: 26_501, wanted })
    );
    assert!(target.paths.iter().find(|p| p.id != path).unwrap().pressure.is_none());
    lab.pump(26_501, 26_501);
    assert_eq!(lab.nodes[1].receive_ip().unwrap().packet, small);
    assert_eq!(lab.nodes[1].receive_ip().unwrap().packet, large);
}

#[test]
fn flow_balance_reserves_the_other_family_slot_in_a_single_family_graph() {
    let mut lab = Lab::new(3);
    lab.nodes[0].set_path_mode(ScheduleMode::FlowBalance).unwrap();
    let peer = lab.nodes[2].id();
    lab.nodes[0].connect_mesh(peer).unwrap();
    lab.pump(0, 5000);
    let views = lab.nodes[0].mesh_path_views(5000);
    assert_eq!(views.len(), 1);
    assert_eq!(views[0].kind, bee_core::transport::TransportKind::Udp4);
}

#[test]
fn control_backpressure_and_one_failed_tuple_do_not_retire_the_other_family() {
    let mut lab = Lab::dual(2);
    lab.nodes[0].set_path_mode(ScheduleMode::FlowBalance).unwrap();
    let peer = lab.nodes[1].id();
    lab.nodes[0].connect_mesh(peer).unwrap();
    lab.pump(0, 5000);
    let (flow, packet) = tcp_business(50_000);
    let selected = lab.nodes[0].send_mesh(peer, flow, &packet, 8, 5000).unwrap();
    lab.pump(5000, 5000);
    assert_eq!(lab.nodes[1].receive_ip().unwrap().packet, packet);
    let bindings = lab.nodes[0].mesh_flow_bindings();
    let output = std::mem::replace(&mut lab.nodes[0].output, crate::Bucket::new(0, 0));
    lab.nodes[0].send_mesh(peer, flow, &packet, 8, 5000).unwrap();
    lab.pump(5000, 5000);
    assert_eq!(lab.nodes[1].receive_ip().unwrap().packet, packet);
    assert_eq!(lab.nodes[0].mesh_flow_bindings(), bindings);
    assert_eq!(lab.nodes[0].mesh_controller_resources().unwrap().ready_paths, 2);
    lab.nodes[0].output = output;
    assert!(lab.nodes[0].send_mesh(peer, flow, &[], 8, 5000).is_err());
    assert_eq!(lab.nodes[0].mesh_flow_bindings(), bindings);
    let ipv6 = selected.kind == bee_core::transport::TransportKind::Udp6;
    let address = lab.nodes[0].endpoint(peer, 5000, Some(ipv6)).unwrap();
    let endpoint = lab.nodes[0].udp_endpoint(peer, address).unwrap();
    lab.nodes[0].withdraw_endpoint(peer, endpoint);
    let (new_flow, new_packet) = tcp_business(50_001);
    let moved = lab.nodes[0].send_mesh(peer, new_flow, &new_packet, 8, 5000).unwrap();
    assert_ne!(moved.kind, selected.kind);
    assert_eq!(moved.epoch, selected.epoch);
    lab.nodes[1].poll(WALL + 5, 5000).unwrap();
    assert_eq!(lab.nodes[1].receive_ip().unwrap().packet, new_packet);
    assert!(lab.nodes[1].receive_ip().is_none());
    assert_eq!(lab.nodes[0].session_count(), 1);
}

#[test]
fn native_disconnect_releases_two_managed_paths_without_losing_outer_context() {
    let mut lab = Lab::new(2);
    let peer = lab.nodes[1].id();
    let public = lab.nodes[1].identity.public();
    lab.nodes[0].connect_mesh(peer).unwrap();
    lab.pump(0, 5000);
    let node = &mut lab.nodes[0];
    let first = node.enrollment.as_ref().unwrap().controller.targets[&peer].paths[0].id;
    let second = node.install(vec![node.id(), peer], LEASE, WALL + 5, 5000).unwrap();
    assert_ne!(first, second);
    assert!(node.path_runtime.source_paths.contains(&first) && node.path_runtime.source_paths.contains(&second));
    let target = node
        .enrollment
        .as_mut()
        .unwrap()
        .controller
        .targets
        .get_mut(&peer)
        .unwrap();
    let original = &target.paths[0];
    target.paths.push(Managed {
        pressure: None,
        last_raise_attempt_ms: None,
        id: second,
        hops: original.hops.clone(),
        epoch: original.epoch,
        cost: original.cost,
        family: original.family,
    });
    assert_eq!(target.paths.len(), 2);
    let bound = node.addresses().unwrap()[0];
    let sent = (node.stats.udp_sent_frames, node.stats.tcp_sent_frames);
    crate::permit::tests::with_synthetic_native(node, &[public], |node| {
        // The public entry owns both paths; the first release rejects the local FD.
        assert!(node.disconnect_mesh(peer, WALL + 5, 5000).is_err());
    });
    crate::permit::tests::assert_closed(node, bound, sent);
}

#[test]
fn native_reconcile_failure_does_not_reinsert_the_removed_target() {
    let mut lab = Lab::new(3);
    lab.pump(0, 1500);
    let peers = [lab.nodes[1].id(), lab.nodes[2].id()];
    let publics = [lab.nodes[1].identity.public(), lab.nodes[2].identity.public()];
    let node = &mut lab.nodes[0];
    for peer in peers {
        node.connect_mesh(peer).unwrap();
    }
    assert_eq!(node.mesh_controller_resources().unwrap().targets, 2);
    let bound = node.addresses().unwrap()[0];
    let sent = (node.stats.udp_sent_frames, node.stats.tcp_sent_frames);
    crate::permit::tests::with_synthetic_native(node, &publics, |node| {
        let remaining = node.signer.remaining();
        let pending: std::collections::BTreeSet<_> = node.pending.keys().copied().collect();
        let result = node.native_operation(|node| {
            let result = node.controller_tick(WALL + 2, 2000);
            assert!(result.is_err());
            let state = &node.enrollment.as_ref().expect("deferred metadata").controller;
            assert_eq!(state.targets.len(), 1, "failed local intent must not be reinserted");
            assert_eq!(node.signer.remaining(), remaining - 1);
            assert_eq!(
                node.pending.keys().copied().collect::<std::collections::BTreeSet<_>>(),
                pending
            );
            result
        });
        assert!(result.is_err());
    });
    crate::permit::tests::assert_closed(node, bound, sent);
}

#[test]
fn native_send_mesh_failure_unwinds_after_selection_without_resurrecting_targets() {
    let mut lab = Lab::new(2);
    let peer = lab.nodes[1].id();
    let public = lab.nodes[1].identity.public();
    lab.nodes[0].connect_mesh(peer).unwrap();
    lab.pump(0, 5000);
    let node = &mut lab.nodes[0];
    let selected = node.send_mesh(peer, flow(), &packet(), 8, 5000).unwrap();
    let route = node.path_runtime.paths.route(selected.path, 5).unwrap();
    let epoch = route.epoch;
    let label = route.label;
    assert!(node.mesh_controller_resources().unwrap().ready_paths > 0);
    let bound = node.addresses().unwrap()[0];
    let sent = (node.stats.udp_sent_frames, node.stats.tcp_sent_frames);
    let data = node.stats.sent_data;
    crate::permit::tests::with_synthetic_native(node, &[public], |node| {
        let result = node.native_operation(|node| {
            let result = node.send_mesh(peer, flow(), &packet(), 8, 5000);
            assert!(result.is_err());
            assert!(node.enrollment.is_some(), "nested send must defer cleanup");
            assert!(node.transports.sockets.is_empty());
            assert_eq!(node.stats.sent_data, data);
            // One positive send and one rejected send consumed counters; no hidden retry.
            let probe = node.session_engine.sessions[&(peer, epoch)]
                .encrypt(&packet(), label, 8, 5)
                .unwrap();
            assert_eq!(bee_wire::DataHeader::decode(&probe).unwrap().counter, 2);
            result
        });
        assert!(result.is_err());
    });
    crate::permit::tests::assert_closed(node, bound, sent);
}

#[test]
fn application_demand_drives_real_noise_and_primary_standby_install_without_route_injection() {
    let mut lab = Lab::with_relay_data(3, false);
    let a = lab.nodes[1].id();
    let b = lab.nodes[2].id();
    let r = lab.nodes[0].id();
    lab.nodes[1].connect_mesh(b).unwrap();
    lab.nodes[2].connect_mesh(a).unwrap();
    lab.pump(0, 9_000);
    // 备用路径已就绪，首跳在上次建路退避结束前换代。
    let source = &mut lab.nodes[1];
    let hop = source.neighbor_epoch(r).unwrap();
    let standby = source
        .mesh_path_views(9_000)
        .into_iter()
        .find(|p| p.peer == b && p.next_hop == r)
        .expect("备用中继已就绪");
    source
        .enrollment
        .as_mut()
        .unwrap()
        .controller
        .targets
        .get_mut(&b)
        .unwrap()
        .next_path_attempt = 11_000;
    source.begin_neighbor(r, WALL + 9, 9_000).unwrap();
    let mut replaced = false;
    for now in (9_025..=10_000).step_by(25) {
        lab.pump(now, now);
        let source = &lab.nodes[1];
        if source.neighbor_epoch(r).is_some_and(|current| current != hop) {
            let target = &source.enrollment.as_ref().unwrap().controller.targets[&b];
            assert!(
                target.paths.iter().any(|p| p.hops[1] == r && p.id != standby.path),
                "首跳换代后应立即发起备用路径重建，now={now}"
            );
        }
        if let Some(ready) = source
            .mesh_path_views(now)
            .into_iter()
            .find(|p| p.peer == b && p.next_hop == r && p.path != standby.path)
        {
            replaced = true;
            let manager = &source.enrollment.as_ref().unwrap().controller.manager;
            assert!(
                manager.path_usable(ready.path, b, ready.epoch, now),
                "新中继路径已收到 READY，调度器仍不可用，now={now}"
            );
        }
    }
    assert!(replaced, "换代后的中继路径必须就绪");
    assert_ne!(lab.nodes[1].neighbor_epoch(r).unwrap(), hop);
    for (index, peer) in [(1, b), (2, a)] {
        let n = &lab.nodes[index];
        let paths = n.mesh_paths(peer, 10_000);
        assert_eq!(
            paths.len(),
            2,
            "controller={:?} stats={:?}",
            n.mesh_controller_resources(),
            n.stats
        );
        let views: Vec<_> = paths
            .iter()
            .map(|id| n.path_transport(*id, false, 10_000).unwrap())
            .collect();
        assert!(views.iter().any(|v| v.next_hop == peer));
        assert!(views.iter().any(|v| v.next_hop == r));
        assert_eq!(views[0].epoch, views[1].epoch);
    }
    assert_eq!(lab.nodes[0].session_count(), 0, "relay has no E2E business keys");
    let packet = Lab::ipv4(1, 2, &[0; 4]);
    let selected = lab.nodes[1].send_mesh(b, flow(), &packet, 8, 10_000).unwrap();
    assert_eq!(selected.next_hop, b, "policy priority prefers the direct route");
    lab.pump(10_025, 10_200);
    let got = lab.nodes[2].receive_ip().unwrap();
    assert_eq!(got.packet, packet);
    let epoch = got.epoch;
    let source_epoch = lab.nodes[1].session_epoch(b).unwrap();
    assert_eq!(epoch, source_epoch);
    // A local direct-link loss must not revoke the target identity or the relayed standby.
    lab.nodes[1].mark_down(b, WALL + 10, 10_200);
    let standby = lab.nodes[1].send_mesh(b, flow(), &packet, 8, 10_200).unwrap();
    assert_eq!(standby.next_hop, r);
    lab.pump(10_225, 10_400);
    assert_eq!(lab.nodes[2].receive_ip().unwrap().epoch, epoch);
    assert_eq!(lab.nodes[1].session_epoch(b), Some(source_epoch));
    assert!(lab.nodes[0].stats.forwarded > 0);
}
fn counter(node: &Node, which: Counter, now: u64) -> u64 {
    node.statistics_registry().snapshot(WALL + now / 1000, now).counters[which as usize]
}
#[test]
fn a_completed_single_hop_path_counts_one_direct_success() {
    let mut lab = Lab::new(2);
    let peer = lab.nodes[1].id();
    lab.nodes[0].connect_mesh(peer).unwrap();
    lab.pump(0, 5000);
    assert_eq!(lab.nodes[0].mesh_paths(peer, 5000).len(), 1);
    assert_eq!(counter(&lab.nodes[0], Counter::DirectSuccess, 5000), 1);
    // Holding the far end of a direct path is not this node's own establishment.
    assert_eq!(counter(&lab.nodes[1], Counter::DirectSuccess, 5000), 0);
}
#[test]
fn a_dead_direct_path_counts_one_relay_fallback_and_one_switch() {
    let mut lab = Lab::with_relay_data(3, false);
    let a = lab.nodes[1].id();
    let b = lab.nodes[2].id();
    let r = lab.nodes[0].id();
    lab.nodes[1].connect_mesh(b).unwrap();
    lab.nodes[2].connect_mesh(a).unwrap();
    lab.pump(0, 10_000);
    // The relayed standby completed too, but only the single-hop path is a direct success.
    assert_eq!(counter(&lab.nodes[1], Counter::DirectSuccess, 10_000), 1);
    let packet = Lab::ipv4(1, 2, &[0; 4]);
    let selected = lab.nodes[1].send_mesh(b, flow(), &packet, 8, 10_000).unwrap();
    assert_eq!(selected.next_hop, b);
    assert_eq!(counter(&lab.nodes[1], Counter::PathSwitches, 10_000), 0);
    assert_eq!(counter(&lab.nodes[1], Counter::RelayFallback, 10_000), 0);
    lab.pump(10_025, 10_200);
    lab.nodes[1].mark_down(b, WALL + 10, 10_200);
    let standby = lab.nodes[1].send_mesh(b, flow(), &packet, 8, 10_200).unwrap();
    assert_eq!(standby.next_hop, r);
    assert_eq!(counter(&lab.nodes[1], Counter::PathSwitches, 10_200), 1);
    assert_eq!(counter(&lab.nodes[1], Counter::RelayFallback, 10_200), 1);
    lab.pump(10_225, 10_400);
    let again = lab.nodes[1].send_mesh(b, flow(), &packet, 8, 10_400).unwrap();
    assert_eq!(again.next_hop, r);
    // Staying on the relayed path is not a second switch and not a second fallback.
    assert_eq!(counter(&lab.nodes[1], Counter::PathSwitches, 10_400), 1);
    assert_eq!(counter(&lab.nodes[1], Counter::RelayFallback, 10_400), 1);
}
#[test]
fn a_failed_direct_upgrade_keeps_both_ready_relay_paths() {
    let mut lab = Lab::new(4);
    lab.pump(0, 5000);
    let a = lab.nodes[1].id();
    let b = lab.nodes[2].id();
    lab.nodes[1].begin_session(b, WALL + 5, 5000).unwrap();
    lab.pump(5025, 5500);
    let mut fallback = Vec::new();
    for relay in [0, 3] {
        let hops = vec![a, lab.nodes[relay].id(), b];
        let id = lab.nodes[1].install(hops.clone(), 60, WALL + 5, 5500).unwrap();
        fallback.push((id, hops));
    }
    let now = 6000;
    let wall = WALL + now / 1000;
    lab.pump(5525, now);
    let node = &mut lab.nodes[1];
    for (id, _) in &fallback {
        node.path_transport(*id, false, now).unwrap();
    }
    let graph = node.mesh_topology(wall, now).unwrap();
    let edges = graph.links.iter().map(|l| (l.a, l.b)).collect();
    let epoch = node.session_epoch(b).unwrap();
    let mut target = Target {
        paths: fallback
            .iter()
            .map(|(id, hops)| Managed {
                pressure: None,
                last_raise_attempt_ms: None,
                id: *id,
                hops: hops.clone(),
                epoch,
                cost: 2,
                family: None,
            })
            .collect(),
        ..Target::default()
    };
    let result = crate::install_fault::with(
        crate::install_fault::Stage::PathRandom,
        |_, _| Err(Error::Invalid("TEST_DIRECT_INSTALL_FAILED")),
        || node.reconcile(b, &mut target, &graph, &edges, wall, now),
    );
    assert!(matches!(result, Err(Error::Invalid("TEST_DIRECT_INSTALL_FAILED"))));
    assert_eq!(target.paths.len(), 2);
    for (id, _) in &fallback {
        node.path_transport(*id, false, now).unwrap();
    }
}

fn install_lab(reverse: bool) -> (Lab, NodeId) {
    let mut lab = Lab::new(2);
    let peer = lab.nodes[1].id();
    let source = lab.nodes[0].id();
    lab.nodes[0].connect_mesh(peer).unwrap();
    if reverse {
        lab.nodes[1].connect_mesh(source).unwrap();
    }
    lab.pump(0, 5000);
    (lab, peer)
}

fn tcp_install_lab() -> (Lab, NodeId, std::net::SocketAddr) {
    let mut lab = Lab::new(2);
    lab.pump(0, 1000);
    let own = lab.nodes[0].id();
    let peer = lab.nodes[1].id();
    let own_address = lab.nodes[0].addresses().unwrap()[0];
    let peer_address = lab.nodes[1].addresses().unwrap()[0];
    let (left, right) = crate::stream::lab_pair(1000).unwrap();
    lab.nodes[0]
        .attach_tcp(peer, 0, peer_address, left, WALL + 1, 1000)
        .unwrap();
    lab.nodes[1]
        .attach_tcp(own, 0, own_address, right, WALL + 1, 1000)
        .unwrap();
    lab.nodes[0].begin_neighbor(peer, WALL + 1, 1000).unwrap();
    lab.pump(1000, 2000);
    assert_eq!(lab.nodes[0].neighbor_epoch(peer), lab.nodes[1].neighbor_epoch(own));
    assert!(lab.nodes[0].neighbor_epoch(peer).is_some());
    lab.nodes[0].connect_mesh(peer).unwrap();
    lab.pump(2025, 5000);
    assert!(lab.nodes[0].stats.tcp_sent_frames > 0);
    (lab, peer, peer_address)
}

fn fill_pending(node: &mut Node, peer: NodeId) {
    use bee_core::control::Payload;
    // Queue real signed controls without wire I/O or changing the limit.
    for index in node.pending.len()..node.limits.pending {
        let mut id = [0; 16];
        id[..8].copy_from_slice(&(index as u64 + 1).to_be_bytes());
        node.sign_packet(
            peer,
            peer,
            &Payload::Probe {
                id,
                path: [0; 16],
                challenge: [0x31; 16],
                candidate: 0,
            },
            WALL + 5,
            5000,
            None,
        )
        .unwrap();
    }
    assert_eq!(node.pending.len(), node.limits.pending);
}

fn fill_tcp_carrier(node: &mut Node, peer: NodeId, address: std::net::SocketAddr) {
    use bee_core::control::Payload;
    let packet = node
        .sign_packet(
            peer,
            peer,
            &Payload::Ack { id: [1; 16], stage: 1 },
            WALL + 5,
            5000,
            None,
        )
        .unwrap();
    assert_eq!((packet.socket, packet.address), (0, address));
    let carrier = &mut node.transports.tcp.get_mut(&(0, address)).unwrap().carrier;
    // Preserve existing entries; one real no-ACK control fills the original bounded carrier.
    for _ in carrier.queued_frames()..crate::stream::MAX_QUEUE {
        carrier.enqueue(&packet.bytes).unwrap();
    }
    assert_eq!(carrier.queued_frames(), crate::stream::MAX_QUEUE);
}

fn exhaust_install_output(node: &mut Node) {
    assert!(node.output.take(0, 5000));
    let tokens = node.output.tokens;
    assert!(node.output.take(tokens as usize, 5000));
    assert_eq!(node.output.tokens, 0);
}

#[derive(Clone, Copy, Debug)]
enum InstallAdmission {
    Pending,
    Output,
    TcpCarrier,
}

#[test]
fn install_admission_failures_do_not_allocate_sign_or_send() {
    use InstallAdmission::*;
    for stage in [Pending, Output, TcpCarrier] {
        let (mut lab, peer, tcp_address) = if matches!(stage, TcpCarrier) {
            let (lab, peer, address) = tcp_install_lab();
            (lab, peer, Some(address))
        } else {
            let (lab, peer) = install_lab(false);
            (lab, peer, None)
        };
        let node = &mut lab.nodes[0];
        let source = node.id();
        let epoch = node.session_epoch(peer).expect("real end-to-end session");
        assert!(!node.mesh_paths(peer, 5000).is_empty(), "{stage:?}");
        let prior_pending: BTreeSet<_> = node.pending.keys().copied().collect();
        match stage {
            Pending => fill_pending(node, peer),
            Output => exhaust_install_output(node),
            TcpCarrier => fill_tcp_carrier(node, peer, tcp_address.unwrap()),
        }
        let before = node.resources();
        assert_eq!(before.paths, 1, "{stage:?}");
        assert!(before.paths < node.limits.paths, "{stage:?}");
        let source_paths = node.path_runtime.source_paths.clone();
        let pending: BTreeSet<_> = node.pending.keys().copied().collect();
        let remaining = node.signer.remaining();
        let sent = (node.stats.udp_sent_frames, node.stats.tcp_sent_frames);
        if matches!(stage, Pending) {
            node.trust.members.get_mut(&source).unwrap().data = false;
            let denied = node.install(vec![source, peer], 60, WALL + 5, 5000);
            assert!(
                matches!(denied, Err(Error::Rpc(RpcFailure::DataDenied))),
                "{stage:?} authorization before admission: {denied:?}"
            );
            node.trust.members.get_mut(&source).unwrap().data = true;
        }
        let result = node.install(vec![source, peer], 60, WALL + 5, 5000);
        let expected = match stage {
            Pending => matches!(result, Err(Error::Transport(bee_core::TransportError::PendingLimited))),
            Output => matches!(result, Err(Error::Transport(bee_core::TransportError::OutputLimited))),
            TcpCarrier => {
                matches!(&result, Err(Error::Io(error)) if error.kind() == std::io::ErrorKind::WouldBlock && error.to_string() == "STREAM_BACKPRESSURE")
            }
        };
        assert!(expected, "{stage:?} admission: {result:?}");
        let after = node.resources();
        assert_eq!(after.paths, before.paths, "{stage:?}: leaked an Installer entry");
        assert_eq!(after.labels, before.labels, "{stage:?}");
        assert_eq!(node.path_runtime.source_paths, source_paths, "{stage:?}");
        assert_eq!(
            node.pending.keys().copied().collect::<BTreeSet<_>>(),
            pending,
            "{stage:?}"
        );
        assert_eq!(node.signer.remaining(), remaining, "{stage:?}");
        assert_eq!(
            (node.stats.udp_sent_frames, node.stats.tcp_sent_frames),
            sent,
            "{stage:?}"
        );
        assert_eq!(after.tcp_queued_frames, before.tcp_queued_frames, "{stage:?}");
        assert_eq!(node.session_epoch(peer), Some(epoch), "{stage:?}");

        let (now, pump_start, pump_end) = match stage {
            Pending => {
                assert_eq!(node.pending.len(), node.limits.pending);
                node.pending.retain(|id, _| prior_pending.contains(id));
                (5000, 5025, 6000)
            }
            Output => {
                // Refill through the original clock without changing capacity or rate.
                assert!(node.output.take(0, 6000));
                assert!(node.output.tokens > 0);
                (6000, 6000, 7000)
            }
            TcpCarrier => {
                lab.pump(5025, 6000);
                assert_eq!(lab.nodes[0].resources().tcp_queued_frames, 0);
                (6000, 6025, 7000)
            }
        };
        let fresh = lab.nodes[0]
            .install(vec![source, peer], 60, WALL + now / 1000, now)
            .unwrap_or_else(|error| panic!("{stage:?} fresh install: {error}"));
        lab.pump(pump_start, pump_end);
        assert!(
            lab.nodes[0].is_active(fresh, pump_end),
            "{stage:?} fresh install not active"
        );
        assert_eq!(lab.nodes[0].session_epoch(peer), Some(epoch), "{stage:?}");
    }
}

fn pending_controls(node: &Node) -> BTreeMap<PathId, Vec<u8>> {
    node.pending
        .iter()
        .map(|(id, p)| (*id, p.packet.bytes.clone()))
        .collect()
}

fn new_install_controls<'a>(
    node: &'a Node,
    before: &'a BTreeMap<PathId, Vec<u8>>,
    stage: &'a str,
) -> impl Iterator<Item = bee_core::control::Payload> + 'a {
    node.pending
        .iter()
        .filter(|(id, _)| !before.contains_key(*id))
        .map(move |(id, pending)| {
            let envelope = bee_core::control::Envelope::decode(&pending.packet.bytes, &node.trust, WALL + 5)
                .unwrap_or_else(|error| panic!("{stage}: invalid signed pending control: {error}"));
            assert_eq!(envelope.id, *id, "{stage}: pending control ID");
            envelope.payload
        })
}

struct InstallBaseline {
    peer: NodeId,
    epoch: EpochId,
    managed: Vec<PathId>,
    sources: BTreeSet<PathId>,
}

impl InstallBaseline {
    fn capture(node: &Node, peer: NodeId, stage: &str) -> Self {
        let managed = node.mesh_paths(peer, 5000);
        assert_eq!(managed.len(), 1, "{stage}: existing managed path");
        Self {
            peer,
            epoch: node
                .session_epoch(peer)
                .unwrap_or_else(|| panic!("{stage}: real end-to-end Noise session")),
            managed,
            sources: node.path_runtime.source_paths.clone(),
        }
    }

    fn assert_after_retries(&self, lab: &mut Lab, reverse_paths: usize, stage: &str) {
        // Run normal retries before making a fresh install; none may resurrect the failure.
        lab.pump(5025, 9000);
        let node = &lab.nodes[0];
        assert_eq!(
            node.path_runtime.paths.active_count(),
            self.managed.len() + reverse_paths,
            "{stage}: active paths after retries"
        );
        assert_eq!(node.mesh_paths(self.peer, 9000), self.managed, "{stage}");
        assert_eq!(node.path_runtime.source_paths, self.sources, "{stage}");
        assert_eq!(node.session_epoch(self.peer), Some(self.epoch), "{stage}");
    }

    fn assert_fresh_install(&self, lab: &mut Lab, stage: &str) {
        let node = &mut lab.nodes[0];
        let fresh = node
            .install(vec![node.id(), self.peer], 60, WALL + 9, 9000)
            .unwrap_or_else(|error| panic!("{stage}: fresh install: {error}"));
        lab.pump(9025, 10000);
        assert!(lab.nodes[0].is_active(fresh, 10000), "{stage}: fresh path not ACTIVE");
    }
}

#[test]
fn an_output_rejected_install_cannot_retransmit_into_an_unregistered_active_path() {
    use bee_core::control::Payload;
    let (mut lab, peer) = install_lab(false);
    let node = &mut lab.nodes[0];
    let epoch = node.session_epoch(peer).expect("real end-to-end session");
    assert!(!node.mesh_paths(peer, 5000).is_empty());
    let paths = node.resources().paths;
    assert_eq!(paths, 1);
    assert!(paths < node.limits.paths);
    let source_paths = node.path_runtime.source_paths.clone();
    let pending = pending_controls(node);
    exhaust_install_output(node);
    // This known byte-budget refusal is not a path-count limit or generic I/O rollback.
    let result = node.install(vec![node.id(), peer], 60, WALL + 5, 5000);
    assert!(matches!(
        result,
        Err(Error::Transport(bee_core::TransportError::OutputLimited))
    ));
    let requests: BTreeSet<_> = new_install_controls(node, &pending, "output admission")
        .filter_map(|payload| match payload {
            Payload::Request(request) => Some(request.path),
            _ => None,
        })
        .collect();
    assert!(requests.len() <= 1);
    // Deliberately do not stop at the immediate allocation assertion: let normal retries run.
    // A pre-sign admission fix leaves no new Request; no synthetic packet is sent here.
    lab.pump(5025, 7000);
    let node = &lab.nodes[0];
    let managed = node.mesh_paths(peer, 7000);
    let unregistered_active = requests
        .iter()
        .filter(|path| {
            node.is_active(**path, 7000) && !node.path_runtime.source_paths.contains(*path) && !managed.contains(*path)
        })
        .count();
    assert_eq!(
        unregistered_active, 0,
        "a rejected install became an unregistered Active path"
    );
    assert_eq!(node.resources().paths, paths);
    assert!(node.path_runtime.source_paths == source_paths);
    assert_eq!(node.session_epoch(peer), Some(epoch));
    // This fresh fixture does not identify the cause of either historical NAT failure.
}

#[test]
fn a_signed_install_failure_cannot_retry_into_an_unregistered_active_path() {
    use bee_core::control::Payload;
    let (mut lab, peer) = install_lab(false);
    let node = &mut lab.nodes[0];
    let stage = "UDP send after signing";
    let baseline = InstallBaseline::capture(node, peer, stage);
    let pending = pending_controls(node);
    let remaining = node.signer.remaining();
    // Shut down only this fixture's owned UDP write side: real kernel send fails after
    // signing, while local_addr, adjacency and budget preflight remain valid.
    use std::os::fd::AsRawFd;
    let address = node.transports.sockets[0].local_addr().unwrap();
    node.transports.sockets[0]
        .connect(
            node.transports.neighbors[&peer]
                .configured
                .iter()
                .next()
                .copied()
                .unwrap(),
        )
        .unwrap();
    // SAFETY: the socket remains owned and open for this call.
    assert_eq!(
        unsafe { libc::shutdown(node.transports.sockets[0].as_raw_fd(), libc::SHUT_WR) },
        0
    );
    let result = node.install(vec![node.id(), peer], 60, WALL + 5, 5000);
    assert!(
        matches!(&result, Err(Error::Io(error)) if error.raw_os_error() == Some(libc::EPIPE)),
        "{result:?}"
    );
    assert!(node.signer.remaining() < remaining, "REQUEST was signed");
    assert!(
        new_install_controls(node, &pending, stage).all(|payload| !matches!(payload, Payload::Request(_))),
        "{stage}: failed install still has a retryable REQUEST"
    );
    assert_eq!(node.path_runtime.source_paths, baseline.sources);
    assert!(pending.keys().all(|id| node.pending.contains_key(id)));
    // Replace only the failed fixture socket at the same loopback tuple, then run real retries.
    drop(node.transports.sockets.remove(0));
    let socket = std::net::UdpSocket::bind(address).unwrap();
    socket.set_nonblocking(true).unwrap();
    node.transports.sockets.insert(0, crate::runtime::Io::new(socket));
    baseline.assert_after_retries(&mut lab, 0, stage);
    baseline.assert_fresh_install(&mut lab, stage);
}

#[test]
fn random_boundary_failures_cancel_only_the_new_install() {
    use crate::install_fault::{self, Stage};
    use bee_core::control::Payload;
    use std::{cell::RefCell, rc::Rc};

    for stage in [Stage::PathRandom, Stage::RequestRandom] {
        let (mut lab, peer) = install_lab(true);
        let node = &mut lab.nodes[0];
        let source = node.id();
        let name = format!("{stage:?}");
        let baseline = InstallBaseline::capture(node, peer, &name);
        let hop_epoch = node
            .neighbor_epoch(peer)
            .unwrap_or_else(|| panic!("{stage:?}: real NeighborAuth session"));
        let route = node.path_runtime.paths.route(baseline.managed[0], 5).unwrap();
        let paths = node.path_runtime.paths.path_count();
        let labels: Vec<_> = node
            .path_runtime
            .paths
            .labels
            .bindings()
            .map(|(label, b)| (label, b.path, b.generation, b.state, b.lease_until))
            .collect();
        assert!(!labels.is_empty(), "real reverse READY path owns an inbound Label");
        let pending = pending_controls(node);
        let controller = node.mesh_controller_resources().unwrap();
        let remaining = node.signer.remaining();
        let captured = Rc::new(RefCell::new(None));
        let observed = captured.clone();
        // Inject the boundary result, not a failure of the actual OS entropy source.
        let result = install_fault::with(
            stage,
            move |node, path| {
                assert!(observed.borrow().is_none(), "{stage:?}: one-shot checkpoint");
                assert_eq!(node.signer.remaining(), remaining);
                match stage {
                    Stage::PathRandom => {
                        assert!(path.is_none());
                        assert_eq!(node.path_runtime.paths.path_count(), paths);
                    }
                    Stage::RequestRandom => {
                        let path = path.expect("Installer already allocated the real path");
                        assert_eq!(node.path_runtime.paths.phase(path), Some(Phase::Pending), "{stage:?}");
                        assert_eq!(node.path_runtime.paths.path_count(), paths + 1);
                    }
                    Stage::RequestSigned => unreachable!(),
                }
                *observed.borrow_mut() = Some(path);
                Err(Error::Invalid("OS_RANDOM_FAILED"))
            },
            || node.install(vec![source, peer], 60, WALL + 5, 5000),
        );
        assert!(
            matches!(result, Err(Error::Invalid("OS_RANDOM_FAILED"))),
            "{stage:?}: {result:?}"
        );
        let failed = captured
            .borrow()
            .unwrap_or_else(|| panic!("{stage:?}: requested checkpoint not reached"));
        assert_eq!(failed.is_some(), stage == Stage::RequestRandom, "{stage:?}");
        if let Some(path) = failed {
            assert_eq!(node.path_runtime.paths.phase(path), Some(Phase::Draining), "{stage:?}");
            assert!(!node.is_active(path, 5000), "{stage:?}");
        }
        assert_eq!(
            node.path_runtime.paths.path_count(),
            paths + usize::from(failed.is_some()),
            "{stage:?}"
        );
        assert_eq!(node.path_runtime.source_paths, baseline.sources, "{stage:?}");
        assert_eq!(
            node.path_runtime.paths.route(baseline.managed[0], 5).unwrap(),
            route,
            "{stage:?}"
        );
        assert_eq!(
            node.path_runtime
                .paths
                .labels
                .bindings()
                .map(|(label, b)| (label, b.path, b.generation, b.state, b.lease_until))
                .collect::<Vec<_>>(),
            labels,
            "{stage:?}"
        );
        for (id, bytes) in &pending {
            assert_eq!(
                &node.pending[id].packet.bytes, bytes,
                "{stage:?}: prior pending control {id:?}"
            );
        }
        // Best-effort RELEASE may legitimately consume a sequence; it is never refunded.
        let after = node.signer.remaining();
        assert!(after <= remaining);
        if failed.is_some() {
            assert!(
                after < remaining,
                "{stage:?}: the signed cancellation RELEASE must not be refunded"
            );
        }
        for payload in new_install_controls(node, &pending, &name) {
            assert!(
                matches!(payload, Payload::Release { path, .. } if Some(path) == failed),
                "{stage:?}: only the failed path's RELEASE may remain retryable: {payload:?}"
            );
        }
        let current = node.mesh_controller_resources().unwrap();
        assert_eq!(
            (
                current.targets,
                current.managed_paths,
                current.ready_paths,
                current.flows
            ),
            (
                controller.targets,
                controller.managed_paths,
                controller.ready_paths,
                controller.flows
            )
        );
        assert_eq!(node.session_epoch(peer), Some(baseline.epoch), "{stage:?}");
        assert_eq!(node.neighbor_epoch(peer), Some(hop_epoch), "{stage:?}");
        baseline.assert_after_retries(&mut lab, 1, &name);
        let node = &lab.nodes[0];
        if let Some(path) = failed {
            assert!(!node.is_active(path, 9000), "{stage:?}");
            assert_eq!(node.path_runtime.paths.phase(path), Some(Phase::Draining), "{stage:?}");
        }
        assert!(node.signer.remaining() <= after);
        assert_eq!(node.session_epoch(peer), Some(baseline.epoch), "{stage:?}");
        assert_eq!(node.neighbor_epoch(peer), Some(hop_epoch), "{stage:?}");
        baseline.assert_fresh_install(&mut lab, &name);
        let node = &mut lab.nodes[0];
        assert!(node.is_active(baseline.managed[0], 10000), "{stage:?}");
        assert_eq!(node.session_epoch(peer), Some(baseline.epoch), "{stage:?}");
        if let Some(path) = failed {
            // Remote signed REQUEST replay floors are tested in the Installer.
            // A local unsigned proposal has no issuance time to compare to a floor.
            let reaped = node
                .path_runtime
                .paths
                .reap_retired(WALL + 1445, 1445, &BTreeSet::new());
            assert!(reaped.contains(&path), "{stage:?}");
            assert_eq!(node.path_runtime.paths.phase(path), None, "{stage:?}");
        }
    }
}

#[test]
fn pending_path_keeps_the_newer_signed_mtu_report_through_ready() {
    use bee_core::control::{Envelope, Payload};
    let (mut lab, peer) = install_lab(false);
    let source = lab.nodes[0].id();
    let (wall, now) = (WALL + 5, 5000);
    let path = lab.nodes[0].install(vec![source, peer], 60, wall, now).unwrap();
    lab.nodes[1].poll(wall, now).unwrap();
    lab.nodes[0].poll(wall, now).unwrap();
    lab.nodes[1].poll(wall, now).unwrap();

    // READY 已发送且尚未处理；先交付同一下游签发的异步下调，再让源节点读队列。
    let terminal = &mut lab.nodes[1];
    let older = terminal
        .responses
        .values()
        .flat_map(|r| &r.output)
        .find_map(|p| {
            let e = Envelope::decode(&p.bytes, &terminal.trust, wall).ok()?;
            matches!(e.payload, Payload::PathMtuReport { path: id, capacity: 1472, .. } if id == path)
                .then_some((e, p.bytes.clone()))
        })
        .expect("COMMIT 应触发终点签发容量报告");
    let report = Payload::PathMtuReport {
        path,
        generation: 1,
        capacity: 1200,
        reference: [0; 16],
    };
    let bytes = terminal
        .signer
        .encode(&terminal.identity, terminal.trust.network, source, &report, wall)
        .unwrap();
    let node = &mut lab.nodes[0];
    let envelope = Envelope::decode(&bytes, &node.trust, wall).unwrap();
    let address = *node.transports.neighbors[&peer].configured.iter().next().unwrap();
    assert!(older.0.sequence < envelope.sequence);
    node.control(&envelope, peer, address, &bytes, wall, now).unwrap();
    assert!(
        node.control(&older.0, peer, address, &older.1, wall, now)
            .unwrap()
            .is_empty()
    );
    let expected = Some(bee_path::Capacity::Bytes(1200));
    assert_eq!(node.path_runtime.paths.phase(path), Some(Phase::Pending));
    assert_eq!(node.path_runtime.paths.remote_capacity(path, 1, now), expected);
    assert!(node.path_runtime.paths.route(path, now / 1000).is_err());
    node.poll(wall, now).unwrap();
    assert!(node.is_active(path, now));
    assert_eq!(node.path_runtime.paths.remote_capacity(path, 1, now), expected);
}

#[test]
fn cancelling_an_install_rejects_real_late_offer_and_ready_without_retiring_other_paths() {
    use bee_core::control::{Envelope, Payload};
    for (stage, ready) in [("late OFFER", false), ("late READY", true)] {
        let (mut lab, peer) = install_lab(false);
        let previous = lab.nodes[0].mesh_paths(peer, 5000);
        let source = lab.nodes[0].id();
        let path = lab.nodes[0].install(vec![source, peer], 60, WALL + 5, 5000).unwrap();
        lab.nodes[1].poll(WALL + 5, 5000).unwrap();
        if ready {
            lab.nodes[0].poll(WALL + 5, 5000).unwrap();
            lab.nodes[1].poll(WALL + 5, 5000).unwrap();
        }
        let bytes = lab.nodes[1]
            .responses
            .values()
            .flat_map(|r| &r.output)
            .find_map(|p| {
                let e = Envelope::decode(&p.bytes, &lab.nodes[0].trust, WALL + 5).unwrap();
                let wanted = if ready {
                    matches!(e.payload, Payload::Ready { path: id, .. } if id == path)
                } else {
                    matches!(e.payload, Payload::Offer { path: id, .. } if id == path)
                };
                wanted.then(|| p.bytes.clone())
            })
            .unwrap_or_else(|| panic!("{stage}: real signed response, held before source receipt"));
        let node = &mut lab.nodes[0];
        assert_eq!(node.path_runtime.paths.phase(path), Some(Phase::Pending), "{stage}");
        // Exercise the same cancellation primitive on a real in-flight transaction.
        // This is a late-frame component test, not a second OS-error experiment.
        node.abort_failed_install(path, WALL + 5, 5000);
        assert_eq!(node.path_runtime.paths.phase(path), Some(Phase::Draining), "{stage}");
        let envelope = Envelope::decode(&bytes, &node.trust, WALL + 5).unwrap();
        let address = node.transports.neighbors[&peer]
            .configured
            .iter()
            .next()
            .copied()
            .unwrap();
        assert!(
            matches!(
                node.control(&envelope, peer, address, &bytes, WALL + 5, 5000),
                Err(Error::Path(bee_core::PathError::PathDead))
            ),
            "{stage}"
        );
        for old in &previous {
            assert!(node.is_active(*old, 5000), "{stage}");
        }
        assert!(!node.is_active(path, 5000), "{stage}");
        let paths = node.path_runtime.paths.path_count();
        node.abort_failed_install(path, WALL + 5, 5000);
        assert_eq!(node.path_runtime.paths.path_count(), paths, "{stage}");
        assert_eq!(node.path_runtime.paths.phase(path), Some(Phase::Draining), "{stage}");
    }
}

#[test]
fn unknown_intents_are_bounded_and_do_not_grant_membership_or_allocate_paths() {
    let mut lab = Lab::new(1);
    let n = &mut lab.nodes[0];
    for byte in 1..=32 {
        n.connect_mesh([byte; 32]).unwrap();
    }
    assert!(matches!(
        n.connect_mesh([33; 32]),
        Err(Error::Invalid("TARGET_RESOURCE_LIMITED"))
    ));
    for now in [0, 200, 400] {
        n.poll(WALL, now).unwrap();
    }
    assert_eq!(n.member_count(), Some(1));
    assert_eq!(n.resources().paths, 0);
    assert_eq!(n.session_count(), 0);
}
#[test]
fn a_fresh_local_context_rejoins_on_a_new_socket_and_replaces_old_business_epochs() {
    let mut lab = Lab::with_relay_data(3, false);
    let a = lab.nodes[1].id();
    let b = lab.nodes[2].id();
    lab.nodes[1].connect_mesh(b).unwrap();
    lab.pump(0, 5000);
    let epoch = lab.nodes[1].session_epoch(b).unwrap();
    assert!(!lab.nodes[1].mesh_paths(b, 5000).is_empty());
    let old = lab.nodes.pop().unwrap();
    let ticket = old.enrollment.as_ref().unwrap().own.clone();
    let old_boot = old.mesh_topology(WALL + 5, 5000).unwrap().nodes[&b].boot;
    let old_record = old
        .enrollment
        .as_ref()
        .unwrap()
        .autonomy
        .topology
        .records(WALL + 5, 5000)
        .into_iter()
        .find(|r| r.id() == b && matches!(r.body, bee_core::topology::Body::Node { .. }))
        .unwrap();
    let Node {
        identity,
        enrollment,
        management_plane,
        transports,
        ..
    } = old;
    let management = enrollment.as_ref().unwrap().management_config.clone();
    drop((enrollment, management_plane));
    let mut fresh = Node::bind_member(
        identity,
        crate::enrollment::Config {
            ticket,
            authorities: vec![lab.root.public()],
            sequence_file: lab.dir.join("2"),
            management,
        },
        &["127.0.0.1:0".parse().unwrap()],
        crate::Limits::default(),
        WALL + 5,
        5000,
    )
    .unwrap();
    assert_ne!(
        fresh.addresses().unwrap()[0],
        transports.sockets[0].local_addr().unwrap()
    );
    drop(transports);
    assert_eq!(fresh.id(), b);
    assert_eq!(fresh.session_count(), 0);
    let rt = lab.nodes[0].enrollment.as_ref().unwrap().own.clone();
    let addr = lab.nodes[0].addresses().unwrap();
    fresh.add_bootstrap(rt, addr, WALL + 5, 5000).unwrap();
    lab.nodes.push(fresh);
    lab.pump(5025, 14_000);
    let graph = lab.nodes[1].mesh_topology(WALL + 14, 14_000).unwrap();
    assert_ne!(graph.nodes[&b].boot, old_boot, "stats={:?}", lab.nodes[0].stats);
    assert_ne!(lab.nodes[1].session_epoch(b), Some(epoch));
    assert!(
        !lab.nodes[1].mesh_paths(b, 14_000).is_empty(),
        "source={:?} relay={:?} target={:?}",
        lab.nodes[1].stats,
        lab.nodes[0].stats,
        lab.nodes[2].stats
    );
    let source = lab.nodes[1].business_ip(a, false, WALL + 14).unwrap();
    let destination = lab.nodes[1].business_ip(b, false, WALL + 14).unwrap();
    let (std::net::IpAddr::V4(src), std::net::IpAddr::V4(dst)) = (source, destination) else {
        panic!("IPv4 business addresses required");
    };
    let mut packet = crate::fixture_packet::ipv4(&[1, 2, 3, 4]);
    packet[12..16].copy_from_slice(&src.octets());
    packet[16..20].copy_from_slice(&dst.octets());
    packet[10..12].fill(0);
    let mut sum: u32 = packet[..20]
        .as_chunks::<2>()
        .0
        .iter()
        .map(|word| u16::from_be_bytes(*word) as u32)
        .sum();
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    packet[10..12].copy_from_slice(&(!(sum as u16)).to_be_bytes());
    lab.nodes[1]
        .send_mesh(
            b,
            FlowKey {
                source,
                destination,
                source_port: 0,
                destination_port: 0,
                protocol: 253,
            },
            &packet,
            8,
            14_000,
        )
        .unwrap();
    lab.pump(14_025, 14_200);
    let got = lab.nodes[2].receive_ip().unwrap();
    assert_eq!(got.peer, a);
    assert_ne!(got.epoch, epoch);
    let ingress = lab.nodes[0].id();
    assert!(
        lab.nodes[1]
            .receive_autonomy(ingress, &old_record.encode().unwrap(), WALL + 14, 14_200)
            .is_err()
    );
    // A local-context test, not evidence of process restart or physical host recovery.
}
#[test]
fn new_boot_retires_business_keys_even_after_the_old_live_node_record_expired() {
    let mut lab = Lab::new(3);
    let b = lab.nodes[2].id();
    let ingress = lab.nodes[0].id();
    lab.nodes[1].connect_mesh(b).unwrap();
    lab.pump(0, 5000);
    let epoch = lab.nodes[1].session_epoch(b).unwrap();
    let e = lab.nodes[1].enrollment.as_mut().unwrap();
    let mut record = e
        .autonomy
        .topology
        .records(WALL + 5, 5000)
        .into_iter()
        .find(|r| r.id() == b && matches!(r.body, bee_core::topology::Body::Node { .. }))
        .unwrap();
    e.autonomy.topology.expire(WALL + 40, 40_000);
    assert!(e.autonomy.topology.known_boot(&b).is_some());
    if let bee_core::topology::Body::Node { boot, .. } = &mut record.body {
        *boot = [29; 16];
    }
    let new = bee_core::topology::Record::sign(
        record.body,
        &lab.nodes[2].identity,
        [7; 6],
        100_000,
        WALL + 40,
        WALL + 60,
    )
    .unwrap();
    lab.nodes[1]
        .receive_autonomy(ingress, &new.encode().unwrap(), WALL + 40, 40_000)
        .unwrap();
    assert!(!lab.nodes[1].session_engine.sessions.contains_key(&(b, epoch)));
    assert!(lab.nodes[1].session_epoch(b).is_none());
}
#[test]
fn missing_return_route_never_consumes_the_received_initial_noise_state() {
    let mut lab = Lab::new(3);
    lab.pump(0, 1500);
    let a = lab.nodes[1].id();
    let b = lab.nodes[2].id();
    let relay = lab.nodes[0].id();
    lab.nodes[1].set_route(b, relay).unwrap();
    let hid = lab.nodes[1].begin_session(b, WALL + 1, 1500).unwrap();
    let raw=lab.nodes[1].pending.values().find(|p| {
        let f=bee_wire::envelope::SignedFrame::decode(&p.packet.bytes,1200).unwrap();
        matches!(bee_core::control::Payload::decode(f.header.message_type,f.payload),Ok(bee_core::control::Payload::Signal{id,mode:Mode::EndToEnd,step:1,..}) if id==hid)
    }).unwrap().packet.bytes.clone();
    let envelope = bee_core::control::Envelope::decode(&raw, &lab.nodes[2].trust, WALL + 1).unwrap();
    let address = lab.nodes[0].addresses().unwrap()[0];
    lab.nodes[2].path_runtime.routes.remove(&a);
    lab.nodes[2].transports.neighbors.remove(&a);
    let started = lab.nodes[2].stats.noise_started;
    assert!(matches!(
        lab.nodes[2].control(&envelope, relay, address, &raw, WALL + 1, 1500),
        Err(Error::Path(bee_core::PathError::NoPath))
    ));
    assert!(!lab.nodes[2].session_engine.handshakes.contains_key(&hid));
    assert_eq!(lab.nodes[2].stats.noise_started, started);
    lab.nodes[2].set_route(a, relay).unwrap();
    assert!(
        lab.nodes[2]
            .control(&envelope, relay, address, &raw, WALL + 1, 1500)
            .is_ok()
    );
}
#[test]
fn unanswered_initial_e2e_request_retries_with_a_new_transcript_after_hop_ack() {
    let mut lab = Lab::new(2);
    lab.pump(0, 1500);
    let peer = lab.nodes[1].id();
    lab.nodes[0].connect_mesh(peer).unwrap();
    lab.nodes[0].controller_tick(WALL + 2, 2000).unwrap();
    let old = *lab.nodes[0]
        .session_engine
        .handshakes
        .iter()
        .find(|(_, h)| h.mode == Mode::EndToEnd && h.initiator)
        .unwrap()
        .0;
    // No responder poll: a transport ACK or vanished return route cannot complete Noise.
    lab.nodes[0].controller_tick(WALL + 4, 4200).unwrap();
    assert!(!lab.nodes[0].session_engine.handshakes.contains_key(&old));
    assert_eq!(
        lab.nodes[0]
            .session_engine
            .handshakes
            .values()
            .filter(|h| h.mode == Mode::EndToEnd && h.initiator)
            .count(),
        1
    );
    assert_eq!(lab.nodes[0].session_count(), 0);
}
#[test]
fn an_initial_neighbor_request_lost_before_cookie_is_retransmitted() {
    use bee_core::control::{Payload, UDP_MAX};
    let mut lab = Lab::with_relay_data(2, false);
    lab.pump(0, 1000);
    let relay = lab.nodes[0].id();
    let endpoint = lab.nodes[1].id();
    lab.nodes[0].mark_down(endpoint, WALL + 1, 1000);
    lab.nodes[1].mark_down(relay, WALL + 1, 1000);
    let mut bytes = [0; 4096];
    for node in &mut lab.nodes {
        node.pending.clear();
        node.session_engine.handshakes.clear();
        while node.transports.sockets[0].recv_from(&mut bytes).is_ok() {}
    }
    let handshake = lab.nodes[1].begin_neighbor(relay, WALL + 1, 1000).unwrap();
    let (size, _) = lab.nodes[0].transports.sockets[0].recv_from(&mut bytes).unwrap();
    let frame = bee_wire::envelope::SignedFrame::decode(&bytes[..size], UDP_MAX).unwrap();
    assert!(
        matches!(Payload::decode(frame.header.message_type, frame.payload).unwrap(),
        Payload::Signal { id, step: 1, cookie, .. } if id == handshake && cookie == [0; 16])
    );
    // Drop only that initial request; the original bounded retry must recover without re-dialing.
    lab.pump(1200, 2500);
    assert!(
        lab.nodes[1].neighbor_epoch(relay).is_some(),
        "the first packet loss stalled NeighborAuth"
    );
    assert_eq!(
        lab.nodes[1].neighbor_epoch(relay),
        lab.nodes[0].neighbor_epoch(endpoint)
    );
}

#[test]
fn neighbor_auth_recovers_when_any_one_handshake_datagram_is_lost() {
    #[cfg(target_os = "linux")]
    {
        use crate::peer_session::{FeedOutcome, PeerSender, PeerSession};
        use bee_core::{
            authorization::{self, IssueRequest, PortRange, Trust},
            identity::{Identity, SubjectKind},
        };
        use std::sync::Arc;
        let issuer = Identity::generate().unwrap();
        let network = [9; 6];
        let trust = Arc::new(Trust::new(network, vec![issuer.public()], vec![]).unwrap());
        let addr = "127.0.0.1:4242".parse().unwrap();
        let make = |kind, ip: &str, label| {
            let mut peer = PeerSession::new(
                Arc::new(Identity::generate().unwrap()),
                kind,
                ip.parse().unwrap(),
                1,
                1,
                trust.clone(),
                PeerSender::Relay {
                    endpoint: addr,
                    queue: Default::default(),
                },
            )
            .unwrap();
            peer.set_local_label(label).unwrap();
            peer.set_peer(addr).unwrap();
            peer
        };
        let mut client = make(SubjectKind::Member, "10.8.0.1", 1);
        let mut guest = make(SubjectKind::Guest, "10.8.0.2", 2);
        let mut request = IssueRequest {
            network,
            initiator: client.local_endpoint(),
            target: guest.local_endpoint(),
            protocol: 17,
            source_ports: PortRange { start: 1234, end: 1234 },
            destination_ports: PortRange { start: 4321, end: 4321 },
            authorization: [5; 32],
            generation: 1,
            policy_version: 1,
            not_before: 100,
            expires: 120,
        };
        let proof = authorization::issue(&issuer, &request).unwrap();
        client.install_proof(&proof, 100).unwrap();
        guest.install_proof(&proof, 100).unwrap();
        let packet = [
            69, 0, 0, 28, 0, 0, 64, 0, 64, 17, 0, 0, 10, 8, 0, 1, 10, 8, 0, 2, 4, 210, 16, 225, 0, 8, 0, 0,
        ];
        let mut reply = packet;
        reply.swap(15, 19);
        reply.swap(20, 22);
        reply.swap(21, 23);
        client.send_ip(&packet, 100, 0).unwrap();
        let first = client.take_relay_frame().unwrap();
        guest.feed(&first, addr, 100, 0).unwrap();
        let second = guest.take_relay_frame().unwrap();
        client.feed(&second, addr, 100, 1).unwrap();
        let lost = client.take_relay_frame().unwrap();
        assert!(!client.session_ready(), "末帧入队不是对端确认");
        let early = client.take_relay_frame().unwrap();
        assert_eq!(guest.feed(&early, addr, 100, 2).unwrap(), FeedOutcome::AuthFailed);
        let lost_check = client.take_relay_frame().unwrap();
        assert_eq!(guest.feed(&lost_check, addr, 100, 3).unwrap(), FeedOutcome::AuthFailed);
        guest.tick(100, 401).unwrap();
        let retry = guest.take_relay_frame().unwrap();
        assert_eq!(retry, second);
        assert_eq!(client.feed(&retry, addr, 100, 402).unwrap(), FeedOutcome::Consumed);
        let last = client.take_relay_frame().unwrap();
        assert_eq!(last, lost);
        guest.feed(&last, addr, 100, 403).unwrap();
        assert!(guest.session_ready());
        assert!(guest.send_ip(&reply, 100, 404).is_err());
        let data = client.take_relay_frame().unwrap();
        assert_eq!(data, early);
        guest.feed(&data, addr, 100, 405).unwrap();
        assert_eq!(guest.receive_ip(100, 406).unwrap(), packet);
        assert_eq!(guest.feed(&data, addr, 100, 407).unwrap(), FeedOutcome::AuthFailed);
        guest.send_ip(&reply, 100, 408).unwrap();
        let response = guest.take_relay_frame().unwrap();
        client.feed(&response, addr, 100, 409).unwrap();
        assert_eq!(client.receive_ip(100, 410).unwrap(), reply);
        assert!(client.session_ready());
        request.expires = 140;
        request.not_before = 115;
        let renewal = authorization::issue(&issuer, &request).unwrap();
        client.install_proof(&renewal, 115).unwrap();
        guest.install_proof(&renewal, 115).unwrap();
        let old_check = client.take_relay_frame().unwrap();
        assert!(client.relay_front().is_none());
        client.send_ip(&packet, 121, 21000).unwrap();
        let old_data = client.relay_front().unwrap().to_vec();
        let fresh = trust.verify(&renewal, 121).unwrap();
        client.replace_relay(3, fresh, 121, 21001).unwrap();
        assert!(!client.session_ready());
        assert_eq!(client.local_label(), 3);
        let replacement = client.take_relay_frame().unwrap();
        assert_ne!(replacement, old_data);
        assert!(client.relay_front().is_none());
        assert_eq!(
            guest.feed(&replacement, addr, 121, 21002).unwrap(),
            FeedOutcome::Consumed
        );
        let second = guest.take_relay_frame().unwrap();
        client.feed(&second, addr, 121, 21003).unwrap();
        guest
            .feed(&client.take_relay_frame().unwrap(), addr, 121, 21004)
            .unwrap();
        assert_eq!(
            guest.feed(&old_data, addr, 121, 21005).unwrap(),
            FeedOutcome::AuthFailed
        );
        assert_eq!(
            guest.feed(&old_check, addr, 121, 21005).unwrap(),
            FeedOutcome::AuthFailed
        );
        assert!(guest.send_ip(&reply, 121, 21006).is_err());
        let check = client.take_relay_frame().unwrap();
        client.send_ip(&packet, 121, 21007).unwrap();
        guest
            .feed(&client.take_relay_frame().unwrap(), addr, 121, 21008)
            .unwrap();
        assert_eq!(guest.receive_ip(121, 21009).unwrap(), packet);
        assert!(!client.session_ready(), "单向 UDP 没有对端应用回包");
        assert_eq!(guest.feed(&check, addr, 121, 21010).unwrap(), FeedOutcome::Consumed);
        let ready = guest.take_relay_frame().unwrap();
        assert_eq!(
            client.feed(&ready, client.peer_addr().unwrap(), 121, 21011).unwrap(),
            FeedOutcome::Consumed
        );
        assert!(client.receive_ip(121, 21012).is_none());
        client.tick(127, 27000).unwrap();
        assert!(client.session_ready());
        client.send_ip(&packet, 127, 27001).unwrap();
        guest
            .feed(&client.take_relay_frame().unwrap(), addr, 127, 27002)
            .unwrap();
        assert_eq!(guest.receive_ip(127, 27003).unwrap(), packet);
        // 客户端单侧重建，网关仍持有同一标签。连续丢弃整轮末帧。
        client.replace_relay(3, fresh, 127, 27010).unwrap();
        let initial = client.take_relay_frame().unwrap();
        let accepted = guest.feed(&initial, addr, 127, 27011).unwrap();
        assert_eq!(accepted, FeedOutcome::Consumed, "同标签重建");
        for i in 0..5 {
            let now = 27012 + 410 * i;
            guest.tick(127, now).unwrap();
            let second = guest.take_relay_frame().unwrap();
            assert_eq!(
                client.feed(&second, client.peer_addr().unwrap(), 127, now).unwrap(),
                FeedOutcome::Consumed
            );
            assert!(client.take_relay_frame().is_some());
            while client.take_relay_frame().is_some() {}
        }
        guest.tick(133, 33000).unwrap();
        client.tick(133, 33000).unwrap();
        assert!(!client.session_ready(), "末帧耗尽不能续期");
        client.replace_relay(3, fresh, 133, 33001).unwrap();
        let remote = client.peer_addr().unwrap();
        guest
            .feed(&client.take_relay_frame().unwrap(), addr, 133, 33002)
            .unwrap();
        client
            .feed(&guest.take_relay_frame().unwrap(), remote, 133, 33003)
            .unwrap();
        for now in [33004, 33005] {
            assert_eq!(
                guest.feed(&client.take_relay_frame().unwrap(), addr, 133, now).unwrap(),
                FeedOutcome::Consumed
            );
        }
        assert!(guest.send_ip(&reply, 133, 33006).is_err());
        client
            .feed(&guest.take_relay_frame().unwrap(), remote, 133, 33007)
            .unwrap();
        assert!(client.session_ready());
        client.send_ip(&packet, 133, 33008).unwrap();
        guest
            .feed(&client.take_relay_frame().unwrap(), addr, 133, 33009)
            .unwrap();
        assert_eq!(guest.receive_ip(133, 33010).unwrap(), packet);
        client.tick(140, 40000).unwrap();
        assert!(!client.session_ready());
        assert!(client.take_relay_frame().is_none());
    }

    use bee_core::control::{Payload, UDP_MAX};
    for lost in [
        "initial",
        "cookie",
        "cookie_request",
        "signal2",
        "signal3",
        "ready_response",
        "ready_confirmation",
    ] {
        let mut lab = Lab::with_relay_data(2, false);
        lab.pump(0, 1000);
        let relay = lab.nodes[0].id();
        let endpoint = lab.nodes[1].id();
        lab.nodes[0].mark_down(endpoint, WALL + 1, 1000);
        lab.nodes[1].mark_down(relay, WALL + 1, 1000);
        let mut bytes = [0; 4096];
        for node in &mut lab.nodes {
            node.pending.clear();
            node.session_engine.handshakes.clear();
            while node.transports.sockets[0].recv_from(&mut bytes).is_ok() {}
        }
        lab.nodes[1].begin_neighbor(relay, WALL + 1, 1000).unwrap();
        let mut dropped = false;
        for _ in 0..32 {
            let mut progress = false;
            for (index, node) in lab.nodes[..2].iter_mut().enumerate() {
                let Ok((size, source)) = node.transports.sockets[0].recv_from(&mut bytes) else {
                    continue;
                };
                progress = true;
                let stage = if bee_wire::classify(&bytes[..size]) == bee_wire::FrameKind::Cookie {
                    "cookie"
                } else {
                    let frame = bee_wire::envelope::SignedFrame::decode(&bytes[..size], UDP_MAX).unwrap();
                    match Payload::decode(frame.header.message_type, frame.payload).unwrap() {
                        Payload::Signal { step: 1, cookie, .. } if cookie == [0; 16] => "initial",
                        Payload::Signal { step: 1, .. } => "cookie_request",
                        Payload::Signal { step: 2, .. } => "signal2",
                        Payload::Signal { step: 3, .. } => "signal3",
                        Payload::SessionReady { .. } if index == 1 => "ready_response",
                        Payload::SessionReady { .. } => "ready_confirmation",
                        _ => "other",
                    }
                };
                if stage == lost && !dropped {
                    dropped = true;
                    continue;
                }
                if let Err(error) = node.datagram_at_from(
                    0,
                    source,
                    &mut bytes[..size],
                    WALL + 1,
                    1000,
                    (true, Some(bee_core::transport::TransportKind::Udp4)),
                ) {
                    node.record_drop(error);
                }
            }
            if !progress {
                break;
            }
        }
        assert!(dropped, "the requested loss stage was not reached: {lost}");
        lab.pump(1200, 3500);
        assert!(
            lab.nodes[1].neighbor_epoch(relay).is_some(),
            "lost {lost}: {:?}",
            lab.nodes[1].stats
        );
        assert_eq!(
            lab.nodes[1].neighbor_epoch(relay),
            lab.nodes[0].neighbor_epoch(endpoint),
            "lost {lost}"
        );
    }
}

#[test]
fn initial_neighbor_retries_require_the_exact_live_unsplit_context() {
    for condition in ["expired", "split", "wrong_socket", "wrong_address"] {
        let mut lab = Lab::with_relay_data(2, false);
        lab.pump(0, 1000);
        let relay = lab.nodes[0].id();
        let endpoint = lab.nodes[1].id();
        lab.nodes[0].mark_down(endpoint, WALL + 1, 1000);
        lab.nodes[1].mark_down(relay, WALL + 1, 1000);
        let mut bytes = [0; 4096];
        for node in &mut lab.nodes {
            node.pending.clear();
            node.session_engine.handshakes.clear();
            while node.transports.sockets[0].recv_from(&mut bytes).is_ok() {}
        }
        let handshake = lab.nodes[1].begin_neighbor(relay, WALL + 1, 1000).unwrap();
        lab.nodes[0].transports.sockets[0].recv_from(&mut bytes).unwrap();
        let node = &mut lab.nodes[1];
        let context = node.session_engine.handshakes.get_mut(&handshake).unwrap();
        match condition {
            "expired" => context.expires = 1200,
            "split" => context.expected_epoch = Some([0x71; 16]),
            "wrong_socket" => context.socket = 1,
            "wrong_address" => context.address = Some("127.0.0.1:9".parse().unwrap()),
            _ => unreachable!(),
        }
        let sent = node.stats.udp_sent_frames;
        let retries = node.stats.retries;
        node.maintain(WALL + 1, 1200).unwrap();
        assert_eq!(node.stats.udp_sent_frames, sent, "{condition}");
        assert_eq!(node.stats.retries, retries, "{condition}");
        assert_eq!(
            lab.nodes[0].transports.sockets[0]
                .recv_from(&mut bytes)
                .unwrap_err()
                .kind(),
            std::io::ErrorKind::WouldBlock,
            "{condition}"
        );
    }
}

#[test]
fn authenticated_incoming_neighbor_is_not_blocked_by_an_unproven_outbound_hint() {
    let mut lab = Lab::new(2);
    lab.pump(0, 1000);
    let a = lab.nodes[0].id();
    let b = lab.nodes[1].id();
    let dead = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let bad = dead.local_addr().unwrap();
    lab.nodes[0].mark_down(b, WALL + 1, 1000);
    lab.nodes[1].mark_down(a, WALL + 1, 1000);
    let n = lab.nodes[0].transports.neighbors.get_mut(&b).unwrap();
    n.configured = BTreeSet::from([bad]);
    n.endpoints = BTreeSet::from([bad]);
    let outbound = lab.nodes[0].begin_neighbor_at(b, bad, WALL + 1, 1000).unwrap();
    lab.nodes[1].begin_neighbor(a, WALL + 1, 1000).unwrap();
    lab.pump(1025, 2500);
    assert!(
        lab.nodes[0].neighbor_epoch(b).is_some(),
        "a={:?} b={:?}",
        lab.nodes[0].stats,
        lab.nodes[1].stats
    );
    assert!(!lab.nodes[0].session_engine.handshakes.contains_key(&outbound));
}
#[test]
fn crossed_initial_e2e_handshakes_agree_on_one_epoch_without_rewinding_split_state() {
    let mut lab = Lab::new(2);
    lab.pump(0, 1000);
    let a = lab.nodes[0].id();
    let b = lab.nodes[1].id();
    lab.nodes[0].begin_session(b, WALL + 1, 1000).unwrap();
    lab.nodes[1].begin_session(a, WALL + 1, 1000).unwrap();
    lab.pump(1025, 4000);
    assert!(lab.nodes[0].session_epoch(b).is_some());
    assert_eq!(
        lab.nodes[0].session_epoch(b),
        lab.nodes[1].session_epoch(a),
        "crossed Noise must not leave asymmetric preferred epochs"
    );
    assert_eq!(lab.nodes[0].session_count(), 1);
    assert_eq!(lab.nodes[1].session_count(), 1);
}

#[test]
fn crossed_e2e_initials_never_cancel_a_split_or_responder_context() {
    for split in [false, true] {
        let mut lab = Lab::new(2);
        lab.pump(0, 1000);
        let peer = lab.nodes[1].id();
        let own = lab.nodes[0].id();
        let pending = lab.nodes[0].begin_session(peer, WALL + 1, 1000).unwrap();
        let state = lab.nodes[0].session_engine.handshakes.get_mut(&pending).unwrap();
        if split {
            state.expected_epoch = Some([7; 16]);
        } else {
            state.initiator = false;
        }
        let handshake = [0x71; 16];
        let mut incoming = bee_core::session::Handshake::new(
            &lab.nodes[1].identity,
            &lab.nodes[1].trust,
            own,
            true,
            handshake,
            WALL + 1,
        )
        .unwrap();
        let envelope = bee_core::control::Envelope {
            id: handshake,
            origin: peer,
            recipient: own,
            sequence: 1,
            issued: WALL + 1,
            expires: WALL + 31,
            hop_limit: 8,
            payload: bee_core::control::Payload::Signal {
                mode: Mode::EndToEnd,
                id: handshake,
                step: 1,
                cookie: [0; 16],
                noise: incoming.write().unwrap(),
                ticket: None,
            },
        };
        assert!(matches!(
            lab.nodes[0].signal(&envelope, WALL + 1, 1000),
            Err(Error::Invalid("E2E_HANDSHAKE_BUSY"))
        ));
        let state = &lab.nodes[0].session_engine.handshakes[&pending];
        assert_eq!(state.expected_epoch, split.then_some([7; 16]));
        assert_eq!(state.initiator, split);
        assert_eq!(lab.nodes[0].session_engine.handshakes.len(), 1);
    }
}

#[test]
fn simultaneous_ready_neighbor_rekeys_choose_one_transcript_without_dropping_both() {
    let mut lab = Lab::new(2);
    lab.pump(0, 1000);
    let a = lab.nodes[0].id();
    let b = lab.nodes[1].id();
    let old = lab.nodes[0].neighbor_epoch(b).unwrap();
    lab.nodes[0].begin_neighbor(b, WALL + 1, 1000).unwrap();
    lab.nodes[1].begin_neighbor(a, WALL + 1, 1000).unwrap();
    lab.pump(1025, 2500);
    assert_eq!(lab.nodes[0].neighbor_epoch(b), lab.nodes[1].neighbor_epoch(a));
    assert_ne!(lab.nodes[0].neighbor_epoch(b), Some(old));
}
#[test]
fn parallel_member_batch_keeps_fragments_and_later_packets_in_order() {
    let mut lab = Lab::dual(2);
    let peer = lab.nodes[1].id();
    lab.nodes[0].connect_mesh(peer).unwrap();
    lab.pump(0, 10_000);
    let node = &mut lab.nodes[0];
    node.crypto = std::sync::Arc::new(crate::crypto::Workers::new().unwrap());
    let expected: Vec<_> = (0..16u8)
        .map(|n| Lab::ipv4(0, 1, &vec![n; if n < 8 { 1388 } else { 512 }]))
        .collect();
    let mut batch: Vec<_> = expected.iter().map(|packet| (peer, flow(), packet.clone())).collect();
    batch.insert(3, (peer, flow(), Vec::new()));
    let before = node.stats.wire_sent_data;
    let results = node.send_mesh_batch(&mut batch, 10_000).unwrap();
    assert!(batch.is_empty());
    assert_eq!(results.len(), 17);
    for (i, result) in results.into_iter().enumerate() {
        assert_eq!(result.is_ok(), i != 3);
    }
    assert_eq!(node.stats.wire_sent_data - before, 24);
    node.crypto = Default::default();
    let last = Lab::ipv4(0, 1, &[77; 120]);
    node.send_mesh(peer, flow(), &last, 8, 10_000).unwrap();
    lab.pump(10_001, 10_100);
    for packet in expected.into_iter().chain([last]) {
        assert_eq!(lab.nodes[1].receive_ip().unwrap().packet, packet);
    }
    assert!(lab.nodes[1].receive_ip().is_none());

    let node = &mut lab.nodes[0];
    let path = node.mesh_paths(peer, 10_100)[0];
    let endpoint = node.ready_data_endpoint(peer, 10_100, None).unwrap();
    let pending = node
        .prepare_member_packet(
            path,
            &packet(),
            endpoint.address.is_ipv6(),
            Some((peer, endpoint)),
            10_100,
        )
        .unwrap();
    node.withdraw_endpoint(peer, endpoint);
    let (destination, frames) = pending.seal().unwrap();
    let sent = node.stats.wire_sent_data;
    assert!(matches!(
        node.transmit_packet(destination, &frames, 10_100),
        Err(Error::Path(bee_core::PathError::NoValidatedPath))
    ));
    assert_eq!(node.stats.wire_sent_data, sent);
    assert!(node.mesh_path_ready(peer, 10_100));
    assert!(!node.mesh_paths(peer, 10_100).is_empty());
    let remaining = node.ready_data_endpoint(peer, 10_100, None).unwrap();
    node.withdraw_endpoint(peer, remaining);
    assert!(!node.mesh_path_ready(peer, 10_100));
    assert!(node.mesh_paths(peer, 10_100).is_empty());
    assert!(node.mesh_path_views(10_100).iter().all(|view| view.peer != peer));
}

#[test]
fn direct_dual_stack_uses_only_the_confirmed_tuple_for_full_size_frames() {
    let mut lab = Lab::dual(2);
    let peer = lab.nodes[1].id();
    lab.nodes[0].connect_mesh(peer).unwrap();
    lab.pump(0, 25_000);
    let packet = Lab::ipv4(0, 1, &[7; 1388]);
    let node = &mut lab.nodes[0];
    let first = node.mesh_paths(peer, 25_000)[0];
    assert_eq!(node.path_runtime.paths.route(first, 25).unwrap().frame_budget, 1200);
    let before = node.stats.wire_sent_data;
    node.send_mesh(peer, flow(), &packet, 8, 25_000).unwrap();
    assert_eq!(node.stats.wire_sent_data - before, 2);
    lab.pump(25_001, 45_000);
    assert_eq!(lab.nodes[1].receive_ip().unwrap().packet, packet);

    let node = &mut lab.nodes[0];
    let path = node.mesh_paths(peer, 45_000)[0];
    assert_ne!(path, first);
    assert!(node.path_runtime.paths.route(path, 45).unwrap().frame_budget >= 1452);
    let before = node.stats.wire_sent_data;
    let selected = node.send_mesh(peer, flow(), &packet, 8, 45_000).unwrap();
    assert_eq!(node.stats.wire_sent_data - before, 1);
    // 另一地址族没有该元组的 PMTU 证据，在同一条签名路径上仍须分片。
    let other = selected.kind != bee_core::transport::TransportKind::Udp6;
    let frames = node.send_packet(path, &packet, 8, Some(other), 45_000).unwrap();
    assert_eq!(frames.len(), 2);
    lab.pump(45_001, 45_100);
    for _ in 0..2 {
        assert_eq!(lab.nodes[1].receive_ip().unwrap().packet, packet);
    }
}

#[test]
fn automatic_dual_stack_authenticates_both_families_and_uses_one_business_counter() {
    let mut lab = Lab::dual(2);
    let a = lab.nodes[0].id();
    let b = lab.nodes[1].id();
    lab.nodes[0].connect_mesh(b).unwrap();
    lab.pump(0, 10_000);
    let graph = lab.nodes[0].mesh_topology(WALL + 10, 10_000).unwrap();
    assert!(
        graph
            .links
            .iter()
            .any(|l| l.transport == bee_core::transport::TransportKind::Udp4)
    );
    assert!(
        graph
            .links
            .iter()
            .any(|l| l.transport == bee_core::transport::TransportKind::Udp6)
    );
    let node = &mut lab.nodes[0];
    let preferred = node.ready_data_endpoint(b, 10_000, None).unwrap();
    let mut remaining = graph.clone();
    remaining.links.retain(|link| link.transport != preferred.kind());
    node.control_routes(&remaining, 10_000);
    assert_ne!(
        node.ready_data_endpoint(b, 10_000, None).unwrap().kind(),
        preferred.kind()
    );
    assert_eq!(node.ready_transports(b, 10_000).count(), 2);
    node.control_routes(&graph, 10_000);
    assert_eq!(node.ready_data_endpoint(b, 10_000, None).unwrap(), preferred);
    let path = lab.nodes[0].mesh_paths(b, 10_000)[0];
    let v4 = lab.nodes[0].path_transport(path, false, 10_000).unwrap();
    let v6 = lab.nodes[0].path_transport(path, true, 10_000).unwrap();
    assert_eq!(v4.epoch, v6.epoch);
    assert_eq!(v4.hop_epoch, v6.hop_epoch);
    let f4 = lab.nodes[0]
        .send_packet(path, &packet(), 8, Some(false), 10_000)
        .unwrap();
    let f6 = lab.nodes[0]
        .send_packet(path, &packet(), 8, Some(true), 10_000)
        .unwrap();
    assert_eq!(bee_wire::DataHeader::decode(&f4[0]).unwrap().counter, 0);
    assert_eq!(bee_wire::DataHeader::decode(&f6[0]).unwrap().counter, 1);
    lab.pump(10_025, 10_200);
    let x = lab.nodes[1].receive_ip().unwrap();
    let y = lab.nodes[1].receive_ip().unwrap();
    assert_eq!(x.peer, a);
    assert_eq!(y.peer, a);
    assert_ne!(x.socket, y.socket);
    assert_eq!(x.epoch, y.epoch);
    assert_eq!(lab.nodes[0].session_count(), 1);
}
