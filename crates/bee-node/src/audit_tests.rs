use super::*;
use crate::experiment::{WALL, pump, session, setup_hop};
use crate::telemetry::DropReason;
use bee_core::RpcFailure;

#[test]
fn unconfirmed_session_epoch_cannot_prepare_a_receive_label() {
    let mut nodes = setup_hop(2, &[(0, 1)], false).unwrap();
    let a = nodes[0].id();
    let b = nodes[1].id();
    nodes[0].begin_session(b, WALL, 0).unwrap();
    nodes[1].poll(WALL, 0).unwrap();
    nodes[0].poll(WALL, 0).unwrap();
    nodes[1].poll(WALL, 0).unwrap();
    let epoch = nodes[1]
        .session_engine
        .sessions
        .keys()
        .find(|(peer, _)| *peer == a)
        .unwrap()
        .1;
    assert!(!nodes[1].session_engine.preferred.contains_key(&a));
    assert!(
        nodes[1]
            .session_engine
            .handshakes
            .values()
            .any(|h| h.expected_epoch == Some(epoch))
    );
    let request = Payload::Request(Request {
        path: [0xa1; 16],
        generation: 1,
        epoch,
        source: a,
        target: b,
        hops: vec![a, b],
        lease: 60,
        policy_hint: 0,
        frame_budget: 1200,
        family: 0,
    });
    let mut frame = ControlSender::default()
        .encode(
            &nodes[0].identity,
            nodes[0].trust.network,
            b,
            &request,
            WALL,
        )
        .unwrap();
    let source = nodes[0].addresses().unwrap()[0];
    assert!(matches!(
        nodes[1].datagram(source, &mut frame, WALL, 0, true),
        Err(Error::Path(bee_core::PathError::NoSessionEpoch))
    ));
    assert_eq!(
        (
            nodes[1].path_runtime.paths.path_count(),
            nodes[1].path_runtime.paths.labels.occupied()
        ),
        (0, 0)
    );
    pump(&mut nodes, 0).unwrap();
    assert_eq!(nodes[1].session_epoch(a), Some(epoch));
}

#[test]
fn confirmed_retired_epochs_remain_authorized_while_paths_reference_them() {
    let mut nodes = setup_hop(2, &[(0, 1)], false).unwrap();
    session(&mut nodes, 0, 1, 0).unwrap();
    let peer = nodes[1].id();
    let old = nodes[0].session_epoch(peer).unwrap();
    // A new unfinished handshake must not revoke the already confirmed old epoch.
    nodes[0].begin_session(peer, WALL, 0).unwrap();
    assert!(nodes[0].epochs().contains(&(peer, old)));
}

#[test]
fn a_wildcard_listener_is_refused_before_any_socket_exists() {
    // A wildcard or group address is never a bind target, whatever else is declared. Port 0 is
    // not such a refusal: it asks the OS to pick a free port on the named local address.
    for address in ["0.0.0.0:0", "[::]:0", "224.0.0.1:9000", "0.0.0.0:47817"] {
        let identity = Identity::generate().unwrap();
        let mut trust = Trust::new([1; 6]);
        trust.add(identity.public(), true, true);
        assert!(
            matches!(
                Node::bind_with_limits(
                    identity,
                    trust,
                    &[address.parse().unwrap()],
                    Limits::default()
                ),
                Err(Error::Invalid("POLICY_BIND_DENIED"))
            ),
            "{address}"
        );
    }
    // A concrete unicast tuple is an ordinary bind target under the direct policy, including a
    // globally routable address: the shape rule, not a fixed scope, is what bounds it.
    let policy = crate::DirectPolicy::default();
    for address in ["192.0.2.1:47817", "8.8.8.8:47817", "[2001:db8::1]:47817"] {
        assert!(
            policy
                .check_bind(bee_core::native::Protocol::Udp, address.parse().unwrap())
                .is_ok(),
            "{address}"
        );
    }
    // A real bind of a loopback tuple does succeed, which is the case a Node can actually use.
    // Port 0 asks the OS to choose, so it is admitted as an address shape rather than a target.
    let identity = Identity::generate().unwrap();
    let mut trust = Trust::new([1; 6]);
    trust.add(identity.public(), true, true);
    assert!(
        Node::bind_with_limits(
            identity,
            trust,
            &["127.0.0.1:0".parse().unwrap()],
            Limits::default()
        )
        .is_ok()
    );
}

#[test]
fn a_peer_endpoint_must_be_a_unicast_tuple_and_never_a_duplicate() {
    let mut nodes = setup_hop(2, &[(0, 1)], false).unwrap();
    let peer = nodes[1].id();
    // Every shape a transport cannot dial is refused, whatever policy the Node runs.
    for address in [
        "0.0.0.0:9000",
        "224.0.0.1:9000",
        "255.255.255.255:9000",
        "192.0.2.1:0",
    ] {
        assert!(
            nodes[0]
                .add_peer(peer, vec![address.parse().unwrap()])
                .is_err(),
            "{address}"
        );
    }
    // An ordinary unicast tuple is admitted: the shape rule, not a fixed address list, bounds it.
    let accepted = "192.0.2.1:9000".parse().unwrap();
    nodes[0].add_peer(peer, vec![accepted]).unwrap();
    // A second Peer may not claim the same tuple.
    let mut nodes = setup_hop(3, &[(0, 1), (0, 2)], false).unwrap();
    let (first, second) = (nodes[1].id(), nodes[2].id());
    nodes[0].add_peer(first, vec![accepted]).unwrap();
    assert!(
        nodes[0].add_peer(second, vec![accepted]).is_err(),
        "a tuple already owned by another Peer must be refused"
    );
}

#[test]
fn only_a_refused_datagram_is_non_fatal_for_either_carrier() {
    // A permit answers with `NATIVE_*` and the direct policy with `POLICY_*`; both mean one
    // refused datagram, so neither may end the poll loop.
    for error in [
        Error::Transport(bee_core::TransportError::NativeRateLimited),
        Error::Invalid("NATIVE_ACCEPT_DENIED"),
        Error::Invalid("NATIVE_ENDPOINT_DENIED"),
        Error::Transport(bee_core::TransportError::PolicyRateLimited),
        Error::Invalid("POLICY_ACCEPT_DENIED"),
        Error::Invalid("POLICY_ENDPOINT_DENIED"),
    ] {
        assert!(datagram_refused(&error), "{error:?}");
    }
    // A closed, misdeclared or unreadable carrier is not one refused datagram and stays fatal.
    for error in [
        Error::Invalid("NATIVE_CLOSED"),
        Error::Invalid("POLICY_CLOSED"),
        Error::Invalid("NATIVE_LIMITS"),
        Error::Io(std::io::Error::from(std::io::ErrorKind::UnexpectedEof)),
    ] {
        assert!(!datagram_refused(&error), "{error:?}");
    }
}

#[test]
fn a_direct_datagram_over_the_byte_rate_is_dropped_instead_of_ending_the_poll() {
    // A direct Node charges its own `DirectPolicy`, so an exhausted bucket answers
    // `POLICY_RATE_LIMIT` on the receive path. That refusal is one drop: the daemon loop keeps
    // running, exactly as a permit-backed Node does for `NATIVE_RATE_LIMIT`.
    let identity = Identity::generate().unwrap();
    let mut trust = Trust::new([2; 6]);
    trust.add(identity.public(), true, true);
    let policy = DirectPolicy::new(bee_core::policy::Limits {
        max_bytes_per_second: 1,
        ..bee_core::policy::Limits::default()
    })
    .unwrap();
    let mut node = Node::bind_with_policy(
        identity,
        trust,
        &["127.0.0.1:0".parse().unwrap()],
        Limits::default(),
        Arc::new(policy),
    )
    .unwrap();
    let target = node.addresses().unwrap()[0];
    let sender = UdpSocket::bind("127.0.0.1:0").unwrap();
    sender.send_to(&[0x42; 64], target).unwrap();
    // Loopback delivery is asynchronous, so poll until the listener's own counter proves the
    // datagram was seen; the socket is nonblocking, so that same poll then sees `WouldBlock`.
    for _ in 0..200 {
        node.poll(WALL, 0)
            .expect("a refused datagram must not end the poll loop");
        if node.stats.drop_reasons.contains_key(&DropReason::Capacity) {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
    assert_eq!(
        node.stats.drop_reasons.get(&DropReason::Capacity),
        Some(&1),
        "the refused datagram must be counted once: {:?}",
        node.stats.drop_reasons
    );
    assert_eq!(node.stats.last_drop, Some(DropReason::Capacity));
    assert_eq!(
        node.stats.dropped, 1,
        "only the refused datagram was counted"
    );
    assert!(
        node.addresses().is_ok(),
        "the listener is still bound after refusing one datagram"
    );
}

#[cfg(target_os = "linux")]
#[test]
fn udp_batches_preserve_arrival_order_across_replay_and_bad_tag() {
    let mut nodes = setup_hop(2, &[(0, 1)], false).unwrap();
    session(&mut nodes, 0, 1, 0).unwrap();
    let path = crate::experiment::path(&mut nodes, &[0, 1], 0).unwrap();
    let remote = nodes[1].addresses().unwrap()[0];
    let mut expected = Vec::new();
    for index in 0..22 {
        let packet = crate::experiment::ipv4(&[index; 1300]);
        let mut frames = nodes[0].send_packet(path, &packet, 8, None, 0).unwrap();
        if index == 3 {
            let socket = &nodes[0].transports.sockets[0];
            socket.send_to(&frames[0], remote).unwrap();
            // 不参与并行预检的帧不能错移后续成员帧的校验结果。
            socket.send_to(&[0; 8], remote).unwrap();
            *frames[0].last_mut().unwrap() ^= 1;
            socket.send_to(&frames[0], remote).unwrap();
        }
        expected.push(packet);
    }
    let mut buffers = vec![[0; 65536]; crate::native::UDP_BATCH];
    nodes[1].crypto = std::sync::Arc::new(crate::crypto::Workers::new().unwrap());
    nodes[1].poll_with_buffer(WALL, 0, &mut buffers).unwrap();
    for packet in expected {
        assert_eq!(nodes[1].receive_ip().unwrap().packet, packet);
    }
    assert!(nodes[1].receive_ip().is_none());
}

#[test]
fn authenticated_udp_data_survives_an_empty_bucket_but_handshakes_and_probes_do_not() {
    let mut nodes = setup_hop(2, &[(0, 1)], false).unwrap();
    session(&mut nodes, 0, 1, 0).unwrap();
    let path = crate::experiment::path(&mut nodes, &[0, 1], 0).unwrap();
    let peer = nodes[1].id();
    let remote = nodes[1].addresses().unwrap()[0];
    for node in &mut nodes {
        let policy = Arc::new(
            DirectPolicy::new(bee_core::policy::Limits {
                max_bytes_per_second: 1,
                ..Default::default()
            })
            .unwrap(),
        );
        policy.charge_bytes(1).unwrap();
        node.replace_direct_policy(policy).unwrap();
    }
    let packet = crate::experiment::ipv4(&[42; 1700]);
    let frames = nodes[0].send_packet(path, &packet, 8, None, 0).unwrap();
    assert!(frames.len() > 1);
    nodes[1].poll(WALL, 0).unwrap();
    assert_eq!(nodes[1].receive_ip().unwrap().packet, packet);
    assert!(matches!(
        nodes[0].begin_neighbor(peer, WALL, 0),
        Err(Error::Transport(
            bee_core::TransportError::PolicyRateLimited
        ))
    ));
    assert!(matches!(
        nodes[0].probe_all(WALL, 0),
        Err(Error::Transport(
            bee_core::TransportError::PolicyRateLimited
        ))
    ));
    assert!(matches!(
        nodes[0].send_udp_checked(0, Some(peer), remote, &frames[0]),
        Err(Error::Transport(
            bee_core::TransportError::PolicyRateLimited
        ))
    ));

    // 同一已验证地址上的重放和篡改仍要计费；其他地址也不能借原帧创建重绑定候选。
    let mut invalid = frames[0].clone();
    *invalid.last_mut().unwrap() ^= 1;
    let sender = &nodes[0].transports.sockets[0];
    sender.send_to(&frames[0], remote).unwrap();
    sender.send_to(&invalid, remote).unwrap();
    let unknown = UdpSocket::bind("127.0.0.1:0").unwrap();
    unknown.send_to(&frames[0], remote).unwrap();
    let id = [91; 16];
    let mut handshake =
        Handshake::new_neighbor(&nodes[0].identity, &nodes[0].trust, peer, true, id, WALL).unwrap();
    let initial = ControlSender::default()
        .encode(
            &nodes[0].identity,
            nodes[0].trust.network,
            peer,
            &Payload::Signal {
                ticket: None,
                mode: Mode::NeighborAuth,
                id,
                step: 1,
                cookie: [0; 16],
                noise: handshake.write().unwrap(),
            },
            WALL,
        )
        .unwrap();
    unknown.send_to(&initial, remote).unwrap();
    let retries = nodes[1].stats.cookie_retries_sent;
    let before = nodes[1]
        .stats
        .drop_reasons
        .get(&DropReason::Capacity)
        .copied()
        .unwrap_or(0);
    nodes[1].poll(WALL, 0).unwrap();
    assert_eq!(
        nodes[1].stats.drop_reasons[&DropReason::Capacity],
        before + 4
    );
    assert_eq!(nodes[1].stats.cookie_retries_sent, retries);
    assert_eq!(nodes[1].transports.rebindings.candidate_count(), 0);
    assert!(nodes[1].receive_ip().is_none());
}

#[test]
fn authenticated_udp_exceeds_one_default_bucket_without_spending_it() {
    let mut nodes = setup_hop(2, &[(0, 1)], false).unwrap();
    session(&mut nodes, 0, 1, 0).unwrap();
    let path = crate::experiment::path(&mut nodes, &[0, 1], 0).unwrap();
    let packet = crate::experiment::ipv4(&[7; 1000]);
    let frame = nodes[0].send_ip(path, &packet, 8, None, 0).unwrap();
    let policy = DirectPolicy::default();
    let capacity = policy.limits().max_bytes_per_second as usize;
    // 只模拟同一秒内的发送计费；真实加密、重放与交付另由回环测试覆盖。
    let payload = crate::native_io::UdpPayload::AuthenticatedData(&frame);
    for _ in 0..(128 * 1024 * 1024 / frame.len()) {
        payload.charge(&policy).unwrap();
    }
    policy.charge_bytes(capacity).unwrap();
}

#[test]
fn initial_ack_output_exhaustion_keeps_a_retriable_signed_response() {
    let server = Identity::generate().unwrap();
    let client = Identity::generate().unwrap();
    let mut trust = Trust::new([1; 6]);
    trust.add(server.public(), true, true);
    trust.add(client.public(), false, true);
    let mut node = Node::bind(server, trust, &["127.0.0.1:0".parse().unwrap()]).unwrap();
    let source = UdpSocket::bind("127.0.0.1:0").unwrap();
    source.set_nonblocking(true).unwrap();
    let address = source.local_addr().unwrap();
    node.add_peer(client.id(), vec![address]).unwrap();
    // Noise2 fits, but the subsequent 230B ACK cannot fit in the remaining output credit.
    node.transports
        .neighbors
        .get_mut(&client.id())
        .unwrap()
        .output
        .tokens = 600;
    let hid = [91; 16];
    let mut h = Handshake::new_neighbor(&client, &node.trust, node.id(), true, hid, WALL).unwrap();
    let cookie = node
        .session_engine
        .cookies()
        .retry(
            bee_core::SessionScope::Member(node.trust.network).bytes(),
            address,
            hid,
            WALL,
        )
        .unwrap()
        .cookie;
    let payload = Payload::Signal {
        ticket: None,
        mode: Mode::NeighborAuth,
        id: hid,
        step: 1,
        cookie,
        noise: h.write().unwrap(),
    };
    let mut request = ControlSender::default()
        .encode(&client, node.trust.network, node.id(), &payload, WALL)
        .unwrap();
    let id = request[9..25].try_into().unwrap();
    assert!(matches!(
        node.datagram(address, &mut request, WALL, 0, true),
        Err(Error::Transport(bee_core::TransportError::OutputLimited))
    ));
    let cached = node
        .responses
        .get(&(client.id(), id))
        .expect("accepted Noise2 must not become a replay blackhole");
    assert!(cached.output.iter().any(|p| p.bytes[5] == 1));
    let first = source.recv_from(&mut [0; 1200]).unwrap().0;
    assert!(first > 230);
    node.transports
        .neighbors
        .get_mut(&client.id())
        .unwrap()
        .output
        .tokens = 1 << 20;
    node.datagram(address, &mut request, WALL, 0, true).unwrap();
    assert!(source.recv_from(&mut [0; 1200]).unwrap().0 > 0);
    assert_eq!(node.session_engine.handshakes.len(), 1);
}

#[test]
fn member_revocation_purges_undelivered_business_inbox() {
    let mut nodes = setup_hop(2, &[(0, 1)], false).unwrap();
    session(&mut nodes, 0, 1, 0).unwrap();
    let route = crate::experiment::path(&mut nodes, &[0, 1], 0).unwrap();
    nodes[0]
        .send_ip(
            route,
            &crate::experiment::ipv4(b"queued before revocation"),
            8,
            None,
            0,
        )
        .unwrap();
    pump(&mut nodes, 0).unwrap();
    assert_eq!(nodes[1].resources().inbox, 1);
    let source = nodes[0].id();
    nodes[1].revoke_member(source, WALL, 0);
    assert_eq!(nodes[1].resources().inbox, 0);
    assert!(nodes[1].receive_ip().is_none());
}

#[test]
fn member_revocation_purges_signed_transit_control_and_cached_replies() {
    let mut nodes = setup_hop(3, &[(0, 1), (1, 2)], false).unwrap();
    session(&mut nodes, 0, 2, 0).unwrap();
    let route = crate::experiment::path(&mut nodes, &[0, 1, 2], 0).unwrap();
    nodes[0].release(route, WALL, 0).unwrap();
    nodes[1].poll(WALL, 0).unwrap(); // B has not acknowledged R's queued transit RELEASE.
    let source = nodes[0].id();
    let public = nodes[0].identity.public();
    assert!(nodes[1].pending.values().any(|p| {
        bee_wire::envelope::SignedFrame::decode(&p.packet.bytes, UDP_MAX)
            .is_ok_and(|e| *e.origin_public == public)
    }));
    nodes[1].revoke_member(source, WALL, 0);
    assert!(nodes[1].pending.values().all(|p| {
        p.packet.next != source
            && bee_wire::envelope::SignedFrame::decode(&p.packet.bytes, UDP_MAX)
                .is_ok_and(|e| *e.origin_public != public)
    }));
    assert!(
        nodes[1]
            .responses
            .keys()
            .all(|(origin, _)| *origin != source)
    );
}

fn multi_socket_pair(server_multi: bool) -> (Node, Node) {
    let a = Identity::generate().unwrap();
    let b = Identity::generate().unwrap();
    let mut trust = Trust::new([3; 6]);
    trust.add(a.public(), true, true);
    trust.add(b.public(), true, true);
    let one = ["127.0.0.1:0".parse().unwrap()];
    let two = [
        "127.0.0.1:0".parse().unwrap(),
        "127.0.0.2:0".parse().unwrap(),
    ];
    let mut server = Node::bind(a, trust.clone(), if server_multi { &two } else { &one }).unwrap();
    let mut client = Node::bind(b, trust, if server_multi { &one } else { &two }).unwrap();
    server
        .add_peer(client.id(), client.addresses().unwrap())
        .unwrap();
    client
        .add_peer(server.id(), server.addresses().unwrap())
        .unwrap();
    (server, client)
}

#[test]
fn retry_noise_and_ready_reply_from_the_second_same_family_listener() {
    let (mut server, mut client) = multi_socket_pair(true);
    let address = server.addresses().unwrap()[1];
    client
        .begin_neighbor_at(server.id(), address, WALL, 0)
        .unwrap();
    server.poll(WALL, 0).unwrap();
    let (len, source) = client.transports.sockets[0]
        .peek_from(&mut [0; 1200])
        .unwrap();
    assert_eq!((len, source), (42, address));
    for _ in 0..32 {
        client.poll(WALL, 0).unwrap();
        server.poll(WALL, 0).unwrap();
    }
    assert!(server.neighbor_epoch(client.id()).is_some());
    assert_eq!(
        server.neighbor_epoch(client.id()),
        client.neighbor_epoch(server.id())
    );
    let client_address = client.addresses().unwrap()[0];
    assert!(
        server.transports.neighbors[&client.id()]
            .validated
            .contains_key(&(1, client_address))
    );
    assert!(
        !server.transports.neighbors[&client.id()]
            .validated
            .contains_key(&(0, client_address))
    );
}

#[test]
fn initiating_on_a_second_local_socket_preserves_the_transaction_binding() {
    let (mut server, mut client) = multi_socket_pair(false);
    let address = server.addresses().unwrap()[0];
    client
        .begin_neighbor_on(server.id(), 1, address, WALL, 0)
        .unwrap();
    for _ in 0..32 {
        server.poll(WALL, 0).unwrap();
        client.poll(WALL, 0).unwrap();
    }
    assert!(client.neighbor_epoch(server.id()).is_some());
    assert_eq!(
        server.neighbor_epoch(client.id()),
        client.neighbor_epoch(server.id())
    );
    assert!(
        client.transports.neighbors[&server.id()]
            .validated
            .contains_key(&(1, address))
    );
    assert!(
        !client.transports.neighbors[&server.id()]
            .validated
            .contains_key(&(0, address))
    );
}

#[test]
fn a_retry_on_the_wrong_local_socket_cannot_resign_or_validate_a_transaction() {
    let (server, mut client) = multi_socket_pair(false);
    let address = server.addresses().unwrap()[0];
    let hid = client
        .begin_neighbor_on(server.id(), 1, address, WALL, 0)
        .unwrap();
    let mut retry = bee_wire::cookie::Retry {
        handshake: hid,
        bucket: (WALL / 10) as u32,
        cookie: [1; 16],
    }
    .encode()
    .unwrap();
    assert!(
        client
            .datagram_at(0, address, &mut retry, WALL, 0, true)
            .is_err()
    );
    assert_eq!(client.session_engine.handshakes[&hid].cookie_retries, 0);
    assert!(
        client.transports.neighbors[&server.id()]
            .validated
            .is_empty()
    );
}

#[test]
fn service_codec_registration_does_not_enable_service_admission_or_transit() {
    use bee_core::service::{Kind, Record, RecordClaims};
    let mut nodes = setup_hop(3, &[(0, 1), (1, 2)], false).unwrap();
    let source = nodes[0].addresses().unwrap()[0];
    let record = Record::signed(
        &nodes[0].identity,
        RecordClaims {
            kind: Kind::Policy,
            network: nodes[0].trust.network,
            issuer_revision: 1,
            sequence: 1,
            issued: WALL,
            not_before: WALL,
            expires: WALL + 30,
        },
        vec![1],
    )
    .unwrap()
    .encode()
    .unwrap();
    let payload = Payload::ServiceObject {
        record,
        historical_ticket: None,
    };
    let snapshot = |node: &Node| {
        (
            node.trust.members.len(),
            node.session_engine.handshakes.len(),
            node.session_engine.sessions.len(),
            node.path_runtime.paths.path_count(),
            node.path_runtime.paths.labels.occupied(),
            node.pending.len(),
            node.responses.len(),
        )
    };
    let before = snapshot(&nodes[1]);
    let routes = nodes[1].path_runtime.routes.clone();
    for recipient in [nodes[1].id(), nodes[2].id()] {
        let mut frame = ControlSender::default()
            .encode(
                &nodes[0].identity,
                nodes[0].trust.network,
                recipient,
                &payload,
                WALL,
            )
            .unwrap();
        assert!(matches!(
            nodes[1].datagram(source, &mut frame, WALL, 0, true),
            Err(Error::Rpc(RpcFailure::ServiceNotEnabled))
        ));
        assert_eq!(snapshot(&nodes[1]), before);
        assert_eq!(nodes[1].path_runtime.routes, routes);
    }
}
