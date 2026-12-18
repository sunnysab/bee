//! Local mapping publication uses real signed records and sockets, not reachability shortcuts.
use super::{tests::Lab, *};
use crate::connectivity::mapping::{
    Reachability,
    tests::{announced, authorize, binding, injected_lab_watch, injected_watch, test_runtime},
};
use bee_wire::{DataHeader, envelope::SignedFrame};
use std::{net::UdpSocket, time::Duration};

const WALL: u64 = 1000;

fn local(node: &Node) -> SocketAddrV4 {
    node.addresses()
        .unwrap()
        .into_iter()
        .find_map(|a| match a {
            SocketAddr::V4(a) => Some(a),
            _ => None,
        })
        .unwrap()
}

fn own_record(node: &Node, now: u64) -> Record {
    node.enrollment
        .as_ref()
        .unwrap()
        .autonomy
        .topology
        .records(WALL + now / 1000, now)
        .into_iter()
        .find(|r| record_key(r) == Key::Node(node.id()))
        .unwrap()
}

fn endpoints(record: &Record) -> &[EndpointHint] {
    let Body::Node { endpoints, .. } = &record.body else {
        panic!("a Node record");
    };
    endpoints
}

fn has_mapping(node: &Node, address: SocketAddrV4, now: u64) -> bool {
    endpoints(&own_record(node, now))
        .iter()
        .any(|h| h.address == SocketAddr::V4(address))
}

fn tick(node: &mut Node, now: u64) {
    node.port_mapping_tick(now);
    node.autonomy_tick(WALL + now / 1000, now).unwrap();
}

fn observe_stun(node: &mut Node, external: SocketAddr, now: u64) {
    let server = UdpSocket::bind("127.0.0.1:0").unwrap();
    let source = server.local_addr().unwrap();
    let transaction = node.begin_stun(0, source, now).unwrap();
    let bytes = bee_wire::stun::binding_success(&transaction, external);
    node.stun_at(0, source, &bytes, now).unwrap().unwrap();
}

#[test]
fn mapping_on_second_ipv4_socket_is_published_with_three_bound_hints() {
    let runtime = test_runtime();
    let mut lab = Lab::with_bindings(1, true, crate::Limits::default(), |_| {
        ["127.0.0.1:0", "127.0.0.2:0", "[::1]:0"]
            .map(|address| address.parse().unwrap())
            .to_vec()
    });
    let node = &mut lab.nodes[0];
    let bound = node.addresses().unwrap();
    let SocketAddr::V4(selected) = bound[1] else {
        unreachable!()
    };
    node.enable_port_mapping_with_source(binding(*selected.ip()), Some(1), runtime.handle())
        .unwrap();
    let answer = injected_lab_watch(node);
    let external = "198.51.100.10:47817".parse().unwrap();
    announced(&answer, selected, external, None);
    tick(node, 0);
    let record = own_record(node, 0);
    let addresses: Vec<_> = endpoints(&record).iter().map(|hint| hint.address).collect();
    assert_eq!(
        addresses,
        [bound[0], bound[1], bound[2], SocketAddr::V4(external)]
    );
    assert_eq!(node.port_mapping_observation().unwrap().socket, 1);
    runtime.block_on(node.disable_port_mapping()).unwrap();
}

#[test]
fn mapping_is_a_deduplicated_fourth_hint_not_a_local_target_or_path() {
    let runtime = test_runtime();
    let mut lab = Lab::dual(1);
    let node = &mut lab.nodes[0];
    let local = local(node);
    let external: SocketAddrV4 = SocketAddrV4::new(
        "127.0.0.8".parse().unwrap(),
        if local.port() == 40000 { 40001 } else { 40000 },
    );
    assert_ne!(local.port(), external.port());
    observe_stun(node, "127.0.0.9:41000".parse().unwrap(), 0);
    node.enable_port_mapping(binding(*local.ip()), runtime.handle())
        .unwrap();
    let answer = injected_watch(node, &runtime);
    announced(&answer, local, external, None);
    tick(node, 0);
    let record = own_record(node, 0);
    record.verify_origin(node.trust.network, WALL).unwrap();
    let hints = endpoints(&record);
    assert_eq!(hints.len(), 4);
    assert_eq!(
        hints
            .iter()
            .map(|h| h.address)
            .collect::<BTreeSet<_>>()
            .len(),
        4
    );
    assert_eq!(hints[0].priority, 1);
    assert_eq!(hints[1].priority, 1);
    assert_eq!(hints[2].priority, 0);
    assert_eq!(
        (hints[3].address, hints[3].transport, hints[3].priority),
        (SocketAddr::V4(external), TransportKind::Udp4, 0)
    );
    assert_eq!(
        node.port_mapping_observation().unwrap().reachable,
        Reachability::Unknown
    );
    assert_eq!(
        node.enrollment
            .as_ref()
            .unwrap()
            .autonomy
            .directory
            .resources(),
        (0, 0)
    );
    assert!(node.transports.neighbors.is_empty() && node.path_runtime.routes.is_empty());
    assert_eq!(
        (
            node.resources().paths,
            node.resources().labels,
            node.session_count()
        ),
        (0, 0, 0)
    );

    // Both other sources win over a duplicate mapping, preserving their original priorities.
    for external in [local, "127.0.0.9:41000".parse().unwrap()] {
        announced(&answer, local, external, None);
        tick(node, 1);
        let record = own_record(node, 1);
        assert_eq!(endpoints(&record).len(), 3);
        assert_eq!(
            endpoints(&record)
                .iter()
                .filter(|h| h.address == SocketAddr::V4(external))
                .count(),
            1
        );
    }
    runtime.block_on(node.disable_port_mapping()).unwrap();
}

#[test]
fn expiry_pending_recovery_and_same_port_notifications_refresh_signed_provenance() {
    let runtime = test_runtime();
    let mut lab = Lab::new(1);
    let node = &mut lab.nodes[0];
    let local = local(node);
    let external: SocketAddrV4 = "127.0.0.8:40000".parse().unwrap();
    authorize(node, true, bee_core::management::PERMANENT, true, WALL);
    node.enable_port_mapping(binding(*local.ip()), runtime.handle())
        .unwrap();
    let answer = injected_watch(node, &runtime);
    announced(&answer, local, external, Some(Duration::from_millis(2000)));
    tick(node, 0);
    let first = own_record(node, 0);
    let serial = node.port_mapping_serial;
    tick(node, 500);
    assert_eq!(own_record(node, 500).sequence, first.sequence);
    announced(&answer, local, external, Some(Duration::from_millis(2000)));
    tick(node, 600);
    assert!(own_record(node, 600).sequence > first.sequence);
    assert_eq!(
        node.port_mapping_serial, serial,
        "serial alone misses same-port renewal"
    );
    let renewed = own_record(node, 600);
    assert!(
        !node.current_local_record(&Key::Node(node.id()), &renewed.encode().unwrap(), 2500),
        "send gate rejects the deadline even before the mapping tick"
    );
    tick(node, 2500);
    assert!(!has_mapping(node, external, 2500));
    let withdrawn = own_record(node, 2500).sequence;
    tick(node, 2600);
    assert_eq!(own_record(node, 2600).sequence, withdrawn);

    announced(&answer, local, external, None);
    tick(node, 2700);
    assert!(has_mapping(node, external, 2700));
    {
        let view = node.access_gate.management_view.as_mut().unwrap();
        view.routes_required = true;
        view.routes_version = 0;
    }
    node.port_mapping_tick(2800);
    assert!(node.enrollment.as_ref().unwrap().autonomy.mapping.is_none());
    assert!(!node.current_local_record(
        &Key::Node(node.id()),
        &own_record(node, 2800).encode().unwrap(),
        2800
    ));
    node.autonomy_tick(WALL + 2, 2800).unwrap();
    assert!(!has_mapping(node, external, 2800));
    announced(&answer, local, external, None);
    tick(node, 2900); // A pending tick consumes and discards this answer.
    node.access_gate
        .management_view
        .as_mut()
        .unwrap()
        .routes_version = 1;
    tick(node, 3000);
    assert!(!has_mapping(node, external, 3000));
    announced(&answer, local, external, None);
    tick(node, 3100);
    assert!(has_mapping(node, external, 3100));
    runtime.block_on(node.disable_port_mapping()).unwrap();
}

#[test]
fn disabled_generations_and_changed_bindings_cannot_return_from_an_old_watch() {
    let runtime = test_runtime();
    let mut lab = Lab::new(1);
    let node = &mut lab.nodes[0];
    let local = local(node);
    let external: SocketAddrV4 = "127.0.0.8:40000".parse().unwrap();
    node.enable_port_mapping(binding(*local.ip()), runtime.handle())
        .unwrap();
    let old_answer = injected_watch(node, &runtime);
    announced(&old_answer, local, external, None);
    tick(node, 0);
    let old = own_record(node, 0);
    let old_generation = node.port_mapping_observation().unwrap().generation;
    let closing = node.disable_port_mapping();
    assert!(
        node.enrollment.as_ref().unwrap().autonomy.mapping.is_none(),
        "withdrawal is synchronous"
    );
    assert!(!node.current_local_record(&Key::Node(node.id()), &old.encode().unwrap(), 0));
    runtime.block_on(closing).unwrap();
    node.autonomy_tick(WALL, 1).unwrap();
    assert!(!has_mapping(node, external, 1));
    let mut next_binding = binding(*local.ip());
    next_binding.gateway_addr = "127.0.0.2".parse().unwrap();
    node.enable_port_mapping(next_binding.clone(), runtime.handle())
        .unwrap();
    let mut old_withdrawal = old_answer.borrow().clone();
    old_withdrawal.info = None;
    old_withdrawal.failure = None;
    assert!(
        old_answer.send(old_withdrawal).is_err(),
        "the old watch no longer owns a receiver"
    );
    let answer = injected_watch(node, &runtime);
    tick(node, 2);
    assert!(!has_mapping(node, external, 2));
    announced(&answer, local, external, None);
    tick(node, 3);
    let next = node.port_mapping_observation().unwrap();
    assert!(next.generation > old_generation);
    assert_eq!(next.binding.gateway_addr, next_binding.gateway_addr);
    assert!(has_mapping(node, external, 3));
    assert!(!node.current_local_record(&Key::Node(node.id()), &old.encode().unwrap(), 3));
    let replacement = UdpSocket::bind("127.0.0.1:0").unwrap();
    replacement.set_nonblocking(true).unwrap();
    node.transports.sockets[0] = replacement.into();
    assert!(
        node.local_mapping_fingerprint(4).is_none(),
        "the current socket must still own the exact tuple"
    );
    node.port_mapping_tick(4);
    assert!(
        node.enrollment.as_ref().unwrap().autonomy.mapping.is_none(),
        "stop synchronously invalidates local publication"
    );
    assert!(node.port_mapping_observation().is_none());
    runtime.block_on(node.disable_port_mapping()).unwrap();
}

#[test]
fn failed_replacement_blocks_residual_queue_and_topology_anti_entropy_with_bounded_retry() {
    let runtime = test_runtime();
    let mut lab = Lab::new(2);
    lab.pump(0, 1000);
    let peer = lab.nodes[1].id();
    let node = &mut lab.nodes[0];
    let own = node.id();
    let local = local(node);
    let external: SocketAddrV4 = "127.0.0.8:40000".parse().unwrap();
    node.enable_port_mapping(binding(*local.ip()), runtime.handle())
        .unwrap();
    let answer = injected_watch(node, &runtime);
    announced(&answer, local, external, None);
    node.enrollment.as_mut().unwrap().autonomy.output = Bucket::new(0, 0);
    tick(node, 1000);
    let foreign = node
        .enrollment
        .as_ref()
        .unwrap()
        .autonomy
        .topology
        .records(WALL + 1, 1000)
        .into_iter()
        .find(|r| record_key(r) == Key::Node(peer))
        .unwrap();
    let old = own_record(node, 1000);
    let bytes = old.encode().unwrap();
    assert!(
        node.enrollment
            .as_ref()
            .unwrap()
            .autonomy
            .queue
            .iter()
            .any(|f| f.key == Key::Node(own))
    );
    let closing = node.disable_port_mapping();
    assert!(
        !node
            .enrollment
            .as_ref()
            .unwrap()
            .autonomy
            .queue
            .iter()
            .any(|f| f.key == Key::Node(own))
    );

    // A real signing validation failure: the local publication ticket cannot cover this window.
    let expires = node.enrollment.as_ref().unwrap().own.claims.expires;
    node.enrollment.as_mut().unwrap().own.claims.expires = WALL + 1;
    let errors = node.stats.control_errors;
    node.autonomy_tick(WALL + 1, 1001).unwrap();
    assert!(node.stats.control_errors > errors);
    assert_eq!(
        own_record(node, 1001).sequence,
        old.sequence,
        "old topology is deliberately retained"
    );
    let after_failure = node.stats.control_errors;
    for now in 1002..1010 {
        node.autonomy_tick(WALL + 1, now).unwrap();
    }
    assert_eq!(
        node.stats.control_errors, after_failure,
        "no per-poll signing retry"
    );
    // Exercise the real cached-record selector with its bounded cursor, not just a copy of bytes.
    let mut cursor = 0;
    let mut selected = None;
    for _ in 0..16 {
        let state = &node.enrollment.as_ref().unwrap().autonomy;
        if let Some(record) = state.topology.next_record(&mut cursor, WALL + 1, 1010)
            && record_key(&record) == Key::Node(own)
        {
            selected = Some(record);
            break;
        }
    }
    let cached = selected.expect("the old local Node remains available to anti-entropy");
    node.flood(
        record_key(&cached),
        cached.encode().unwrap(),
        cached.expires,
        FloodSource::Repair,
        WALL + 1,
        1010,
    );
    assert!(
        !node
            .enrollment
            .as_ref()
            .unwrap()
            .autonomy
            .queue
            .iter()
            .any(|f| f.key == Key::Node(own)),
        "cached anti-entropy must not requeue the old mapping"
    );

    // Deliberately leave stale work after invalidation: the final send gate is independent.
    let state = &mut node.enrollment.as_mut().unwrap().autonomy;
    state.queue.clear();
    state.next_entropy = u64::MAX;
    state.output = Bucket::new(32, 32);
    state.queue.push_back(Flood {
        key: Key::Node(own),
        bytes: bytes.clone(),
        targets: VecDeque::from([peer]),
        expires: old.expires,
        deadline: 30_000,
        repair: true,
    });
    let sent = state.sent;
    node.autonomy_tick(WALL + 1, 1020).unwrap();
    assert_eq!(
        node.enrollment.as_ref().unwrap().autonomy.sent,
        sent,
        "only the stale own Node was queued; it must not be sent"
    );
    assert!(!node.current_local_record(&Key::Node(own), &bytes, 1020));
    assert!(
        node.current_local_record(&Key::Node(peer), &foreign.encode().unwrap(), 1020),
        "foreign provenance is not suppressed"
    );
    node.enrollment.as_mut().unwrap().own.claims.expires = expires;
    tick(node, 11_001);
    assert!(!has_mapping(node, external, 11_001));
    let replacement = own_record(node, 11_001);
    assert!(replacement.sequence > old.sequence);
    runtime.block_on(closing).unwrap();
    lab.nodes[1]
        .receive_autonomy(own, &bytes, WALL + 1, 1001)
        .unwrap();
    let remote = lab.nodes[1]
        .enrollment
        .as_ref()
        .unwrap()
        .autonomy
        .topology
        .records(WALL + 1, 1001);
    assert!(remote.iter().any(|r| r == &old));
    lab.nodes[1]
        .receive_autonomy(own, &replacement.encode().unwrap(), WALL + 11, 11_001)
        .unwrap();
    let remote = lab.nodes[1]
        .enrollment
        .as_ref()
        .unwrap()
        .autonomy
        .topology
        .records(WALL + 11, 11_001);
    let remote = remote
        .iter()
        .find(|r| record_key(r) == Key::Node(own))
        .unwrap();
    assert_eq!(remote.sequence, replacement.sequence);
    assert!(
        !endpoints(remote)
            .iter()
            .any(|h| h.address == SocketAddr::V4(external))
    );

    // Inspect actual outgoing Autonomy datagrams; no old local mapping may escape the send gate.
    let mut buffer = [0; 1200];
    while let Ok((length, _)) = lab.nodes[1].transports.sockets[0].recv_from(&mut buffer) {
        if let Ok(frame) = SignedFrame::decode(&buffer[..length], 1200)
            && let Ok(Payload::Autonomy { record }) =
                Payload::decode(frame.header.message_type, frame.payload)
            && let Ok(record) = Record::decode(&record)
        {
            assert!(!(record_key(&record) == Key::Node(own) && record.sequence == old.sequence));
        }
    }
}

#[test]
fn withdrawal_preserves_healthy_ipv6_multihop_session_labels_and_counter() {
    let runtime = test_runtime();
    // Only the source needs IPv4 for the mapping under test. Keep both relay hops IPv6.
    let mut lab = Lab::with_bindings(3, true, crate::Limits::default(), |index| {
        let ipv6 = "[::1]:0".parse().unwrap();
        if index == 0 {
            vec!["127.0.0.1:0".parse().unwrap(), ipv6]
        } else {
            vec![ipv6]
        }
    });
    let ids = [lab.nodes[0].id(), lab.nodes[1].id(), lab.nodes[2].id()];
    for (source, destination) in [(0, 1), (1, 2), (2, 1)] {
        let ticket = lab.nodes[destination]
            .enrollment
            .as_ref()
            .unwrap()
            .own
            .clone();
        let address = lab.nodes[destination].addresses().unwrap()[0];
        lab.nodes[source]
            .add_bootstrap(ticket, vec![address], WALL, 0)
            .unwrap();
    }
    // Allow IPAM's 2000ms observation window before sending managed packets.
    lab.pump(0, 3500);
    for (source, destination) in [(0, 1), (1, 2)] {
        let epoch = lab.nodes[source].neighbor_epoch(ids[destination]);
        assert!(
            epoch.is_some(),
            "missing NeighborAuth on {source}->{destination}"
        );
        assert_eq!(epoch, lab.nodes[destination].neighbor_epoch(ids[source]));
    }
    let target = ids[2];
    lab.nodes[0].begin_session(target, WALL + 3, 3550).unwrap();
    lab.pump(3550, 3700);
    let path = lab.nodes[0]
        .install(ids.to_vec(), 60, WALL + 3, 3700)
        .unwrap();
    lab.pump(3700, 3900);
    assert!(
        lab.nodes[0].is_active(path, 3900),
        "route at 3900ms: {:?}",
        lab.nodes[0].path_runtime.paths.route(path, 3900 / 1000),
    );
    assert_eq!(
        lab.nodes[0].path_transport(path, true, 3900).unwrap().kind,
        TransportKind::Udp6
    );
    let epoch = lab.nodes[0].session_epoch(target);
    let mut packet = crate::experiment::ipv6(b"IPv6 relay survives mapping withdrawal");
    // management_state reserves fd00::1 for node 0 and fd00::3 for node 2.
    packet[39] = 3;
    let first = lab.nodes[0]
        .send_ip(path, &packet, 8, Some(true), 3900)
        .unwrap();
    lab.pump(3900, 3950);
    let received = lab.nodes[2].receive_ip().unwrap();
    assert_eq!((received.ingress, received.socket), (ids[1], 0));
    assert_eq!(received.packet, packet);
    let local = local(&lab.nodes[0]);
    lab.nodes[0]
        .enable_port_mapping(binding(*local.ip()), runtime.handle())
        .unwrap();
    let answer = injected_watch(&mut lab.nodes[0], &runtime);
    let external = "127.0.0.8:40000".parse().unwrap();
    announced(&answer, local, external, Some(Duration::from_millis(500)));
    tick(&mut lab.nodes[0], 3950);
    assert!(has_mapping(&lab.nodes[0], external, 3950));
    tick(&mut lab.nodes[0], 4450);
    assert!(!has_mapping(&lab.nodes[0], external, 4450));
    runtime
        .block_on(lab.nodes[0].disable_port_mapping())
        .unwrap();
    assert_eq!(lab.nodes[0].session_epoch(target), epoch);
    assert_eq!(
        lab.nodes[0].path_transport(path, true, 4450).unwrap().kind,
        TransportKind::Udp6
    );
    let second = lab.nodes[0]
        .send_ip(path, &packet, 8, Some(true), 4450)
        .unwrap();
    let first = DataHeader::decode(&first).unwrap();
    let second = DataHeader::decode(&second).unwrap();
    assert_eq!(second.counter, first.counter + 1);
    assert_eq!(second.label, first.label);
    lab.pump(4450, 4500);
    let received = lab.nodes[2].receive_ip().unwrap();
    assert_eq!((received.ingress, received.socket), (ids[1], 0));
    assert_eq!(received.packet, packet);
    assert!(lab.nodes[1].stats.forwarded >= 2);
}

#[test]
fn tcp_only_withdrawal_keeps_noise_authenticated_tcp_and_session_counter() {
    use crate::experiment::{self, path, pump, session, setup_hop};
    let runtime = test_runtime();
    let mut nodes = setup_hop(2, &[(0, 1)], false).unwrap();
    let ids: Vec<_> = nodes.iter().map(Node::id).collect();
    let addresses: Vec<_> = nodes.iter().map(|n| n.addresses().unwrap()[0]).collect();
    let (left, right) = crate::stream::lab_pair(0).unwrap();
    nodes[0]
        .attach_tcp(ids[1], 0, addresses[1], left, experiment::WALL, 0)
        .unwrap();
    nodes[1]
        .attach_tcp(ids[0], 0, addresses[0], right, experiment::WALL, 0)
        .unwrap();
    nodes[0]
        .begin_neighbor(ids[1], experiment::WALL, 0)
        .unwrap();
    pump(&mut nodes, 0).unwrap();
    assert_eq!(
        nodes[0].neighbor_epoch(ids[1]),
        nodes[1].neighbor_epoch(ids[0])
    );
    assert!(nodes[0].neighbor_epoch(ids[1]).is_some());
    session(&mut nodes, 0, 1, 0).unwrap();
    let path = path(&mut nodes, &[0, 1], 0).unwrap();
    let epoch = nodes[0].session_epoch(ids[1]);
    let local = local(&nodes[0]);
    nodes[0]
        .enable_port_mapping(binding(*local.ip()), runtime.handle())
        .unwrap();
    let answer = injected_watch(&mut nodes[0], &runtime);
    announced(&answer, local, "127.0.0.8:40000".parse().unwrap(), None);
    nodes[0].port_mapping_tick(0);
    assert!(nodes[0].port_mapping_observation().is_some());
    let packet = experiment::ipv4(b"TCP and Noise are independent of UDP mapping");
    let first = nodes[0].send_ip(path, &packet, 8, None, 0).unwrap();
    pump(&mut nodes, 0).unwrap();
    assert_eq!(nodes[1].receive_ip().unwrap().packet, packet);
    nodes[0].require_tcp();
    nodes[0].port_mapping_tick(1);
    assert!(nodes[0].port_mapping_observation().is_none());
    runtime.block_on(nodes[0].disable_port_mapping()).unwrap();
    assert_eq!(nodes[0].session_epoch(ids[1]), epoch);
    assert_eq!(nodes[0].transports.tcp.len(), 1);
    let second = nodes[0].send_ip(path, &packet, 8, None, 1).unwrap();
    assert_eq!(
        DataHeader::decode(&second).unwrap().counter,
        DataHeader::decode(&first).unwrap().counter + 1
    );
    pump(&mut nodes, 1).unwrap();
    assert_eq!(nodes[1].receive_ip().unwrap().packet, packet);
    assert!(nodes[0].stats.tcp_sent_frames > 0);
}

fn drain_tcp_records(
    lab: &mut Lab,
    at: usize,
    from: usize,
    now: u64,
    expected: &Record,
) -> Vec<Record> {
    let address = lab.nodes[from].addresses().unwrap()[0];
    let mut records = Vec::new();
    for _ in 0..100 {
        let publication = lab.nodes[at].current_local_publication(now);
        let frames = lab.nodes[at]
            .transports
            .tcp
            .get_mut(&(0, address))
            .unwrap()
            .carrier
            .poll_member_frames(now, publication, |_, _, _| {}, |_, _| unreachable!())
            .unwrap();
        for mut bytes in frames {
            let frame = SignedFrame::decode(&bytes, 1200).unwrap();
            if let Ok(Payload::Autonomy { record }) =
                Payload::decode(frame.header.message_type, frame.payload)
                && let Ok(record) = Record::decode(&record)
            {
                records.push(record);
            }
            lab.nodes[at]
                .datagram_at_from(
                    0,
                    address,
                    &mut bytes,
                    WALL + now / 1000,
                    now,
                    (true, Some(TransportKind::Tcp6)),
                )
                .unwrap();
        }
        if records.iter().any(|record| record == expected) {
            break;
        }
        std::thread::sleep(Duration::from_millis(1));
    }
    records
}

#[test]
fn enrolled_tcp_discards_unstarted_mapping_after_withdrawal_and_failed_replacement() {
    let runtime = test_runtime();
    let mut lab = Lab::new(2);
    // Allow IPAM's 2000ms observation window before sending managed packets.
    lab.pump(0, 3000);
    let ids: Vec<_> = lab.nodes.iter().map(Node::id).collect();
    let addresses: Vec<_> = lab
        .nodes
        .iter()
        .map(|n| n.addresses().unwrap()[0])
        .collect();
    let (left, right) = crate::stream::lab_pair(3000).unwrap();
    lab.nodes[0]
        .attach_tcp(ids[1], 0, addresses[1], left, WALL + 3, 3000)
        .unwrap();
    lab.nodes[1]
        .attach_tcp(ids[0], 0, addresses[0], right, WALL + 3, 3000)
        .unwrap();
    lab.nodes[0].begin_neighbor(ids[1], WALL + 3, 3000).unwrap();
    lab.pump(3000, 3200);
    assert!(lab.nodes[0].neighbor_epoch(ids[1]).is_some());
    assert_eq!(
        lab.nodes[0].neighbor_epoch(ids[1]),
        lab.nodes[1].neighbor_epoch(ids[0])
    );
    lab.nodes[0].begin_session(ids[1], WALL + 3, 3200).unwrap();
    lab.pump(3200, 3300);
    let path = lab.nodes[0]
        .install(ids.clone(), 60, WALL + 3, 3300)
        .unwrap();
    lab.pump(3300, 3400);
    assert!(lab.nodes[0].is_active(path, 3400));
    assert!(matches!(
        lab.nodes[0].path_transport(path, false, 3400).unwrap().kind,
        TransportKind::Tcp4 | TransportKind::Tcp6
    ));
    let epoch = lab.nodes[0].session_epoch(ids[1]);
    assert!(epoch.is_some());
    let hop = lab.nodes[0].neighbor_epoch(ids[1]);
    let packet = Lab::ipv4(0, 1, b"enrolled TCP survives local hint withdrawal");
    let first = lab.nodes[0].send_ip(path, &packet, 8, None, 3400).unwrap();
    lab.pump(3400, 3500);
    assert_eq!(lab.nodes[1].receive_ip().unwrap().packet, packet);
    let local = local(&lab.nodes[0]);
    let external: SocketAddrV4 = "127.0.0.8:40000".parse().unwrap();
    lab.nodes[0]
        .enable_port_mapping(binding(*local.ip()), runtime.handle())
        .unwrap();
    let answer = injected_watch(&mut lab.nodes[0], &runtime);
    announced(&answer, local, external, None);
    // Autonomy enqueues into a real TCP carrier, but no carrier poll may write it yet.
    tick(&mut lab.nodes[0], 3500);
    let old = own_record(&lab.nodes[0], 3500);
    old.verify_origin(lab.nodes[0].trust.network, WALL + 3)
        .unwrap();
    assert!(has_mapping(&lab.nodes[0], external, 3500));
    let foreign = lab.nodes[0]
        .enrollment
        .as_ref()
        .unwrap()
        .autonomy
        .topology
        .records(WALL + 3, 3500)
        .into_iter()
        .find(|r| record_key(r) == Key::Node(ids[1]))
        .unwrap();
    lab.nodes[0]
        .send_new(
            ids[1],
            ids[1],
            &Payload::Autonomy {
                record: foreign.encode().unwrap(),
            },
            WALL + 3,
            3500,
        )
        .unwrap();
    let queued = lab.nodes[0].transports.tcp[&(0, addresses[1])]
        .carrier
        .queued_frames();
    assert!(
        queued >= 2,
        "own signed mapping and unrelated signed control both queued"
    );
    let closing = lab.nodes[0].disable_port_mapping();
    let retained = lab.nodes[0].transports.tcp[&(0, addresses[1])]
        .carrier
        .queued_frames();
    assert!(
        retained > 0 && retained < queued,
        "withdraw only unstarted own publications"
    );
    let expires = lab.nodes[0].enrollment.as_ref().unwrap().own.claims.expires;
    lab.nodes[0].enrollment.as_mut().unwrap().own.claims.expires = WALL + 3;
    let errors = lab.nodes[0].stats.control_errors;
    lab.nodes[0].autonomy_tick(WALL + 3, 3510).unwrap();
    assert!(
        lab.nodes[0].stats.control_errors > errors,
        "replacement signing actually failed"
    );
    assert_eq!(own_record(&lab.nodes[0], 3510).sequence, old.sequence);
    lab.nodes[0].poll(WALL + 3, 3510).unwrap();
    let delivered = drain_tcp_records(&mut lab, 1, 0, 3510, &foreign);
    assert!(
        delivered.iter().any(|r| r == &foreign),
        "the carrier really flushed unrelated control"
    );
    assert!(
        !delivered
            .iter()
            .any(|r| record_key(r) == Key::Node(ids[0]) && r.sequence == old.sequence)
    );
    let remote = lab.nodes[1]
        .enrollment
        .as_ref()
        .unwrap()
        .autonomy
        .topology
        .records(WALL + 3, 3510);
    assert!(
        !remote
            .iter()
            .any(|r| record_key(r) == Key::Node(ids[0]) && r.sequence == old.sequence)
    );

    lab.nodes[0].enrollment.as_mut().unwrap().own.claims.expires = expires;
    // Retry at the original bounded refresh deadline, not via a per-poll signing bypass.
    tick(&mut lab.nodes[0], 13_510);
    let replacement = own_record(&lab.nodes[0], 13_510);
    assert!(replacement.sequence > old.sequence);
    assert!(
        !endpoints(&replacement)
            .iter()
            .any(|h| h.address == SocketAddr::V4(external))
    );
    lab.nodes[0].poll(WALL + 13, 13_510).unwrap();
    let delivered = drain_tcp_records(&mut lab, 1, 0, 13_510, &replacement);
    assert!(
        delivered.iter().any(|r| r == &replacement),
        "a fresh signed version still traverses TCP"
    );
    assert_eq!(lab.nodes[0].session_epoch(ids[1]), epoch);
    assert_eq!(lab.nodes[0].neighbor_epoch(ids[1]), hop);
    assert!(lab.nodes[0].is_active(path, 13_510));
    assert_eq!(lab.nodes[0].transports.tcp.len(), 1);
    let second = lab.nodes[0]
        .send_ip(path, &packet, 8, None, 13_510)
        .unwrap();
    let first = DataHeader::decode(&first).unwrap();
    let second = DataHeader::decode(&second).unwrap();
    assert_eq!(second.counter, first.counter + 1);
    assert_eq!(second.label, first.label);
    lab.pump(13_510, 13_600);
    assert_eq!(lab.nodes[1].receive_ip().unwrap().packet, packet);
    runtime.block_on(closing).unwrap();
}
