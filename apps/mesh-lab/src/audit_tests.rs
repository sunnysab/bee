use super::*;
use crate::experiment::{WALL, pump, session, setup_hop};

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
        .sessions
        .keys()
        .find(|(peer, _)| *peer == a)
        .unwrap()
        .1;
    assert!(!nodes[1].preferred.contains_key(&a));
    assert!(
        nodes[1]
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
        Err(Error::Invalid("NO_SESSION_EPOCH"))
    ));
    assert_eq!(
        (
            nodes[1].paths.path_count(),
            nodes[1].paths.labels.occupied()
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
fn listener_scope_gate_precedes_any_wildcard_or_public_bind() {
    for scope in [
        NetScope::LoopbackLab,
        NetScope::IsolatedLab,
        NetScope::ControlledPublic,
    ] {
        for address in ["0.0.0.0:0", "[::]:0", "192.0.2.1:0", "[2001:db8::1]:0"] {
            let identity = Identity::generate().unwrap();
            let mut trust = Trust::new([1; 32]);
            trust.add(identity.public(), true, true);
            assert!(matches!(
                Node::bind_in_scope(
                    identity,
                    trust,
                    &[address.parse().unwrap()],
                    scope,
                    Limits::default()
                ),
                Err(Error::Invalid("PUBLIC_TEST_GATE_CLOSED"))
            ));
        }
    }
    // Private fixtures must be explicit; these are address-policy checks, not a NAT assertion.
    assert!(NetScope::IsolatedLab.permits_address("10.0.0.1".parse().unwrap()));
    assert!(NetScope::IsolatedLab.permits_address("fd00::1".parse().unwrap()));
    assert!(!NetScope::LoopbackLab.permits_address("10.0.0.1".parse().unwrap()));
}

#[test]
fn default_hop_listener_cannot_add_a_non_lab_destination() {
    let mut nodes = setup_hop(2, &[(0, 1)], false).unwrap();
    let peer = nodes[1].id();
    for address in ["192.0.2.1:9000", "10.0.0.1:9000", "[2001:db8::1]:9000"] {
        assert!(
            nodes[0]
                .add_peer(peer, vec![address.parse().unwrap()])
                .is_err()
        );
    }
}

#[test]
fn initial_ack_output_exhaustion_keeps_a_retriable_signed_response() {
    let server = Identity::generate().unwrap();
    let client = Identity::generate().unwrap();
    let mut trust = Trust::new([1; 32]);
    trust.add(server.public(), true, true);
    trust.add(client.public(), false, true);
    let mut node = Node::bind(server, trust, &["127.0.0.1:0".parse().unwrap()]).unwrap();
    let source = UdpSocket::bind("127.0.0.1:0").unwrap();
    source.set_nonblocking(true).unwrap();
    let address = source.local_addr().unwrap();
    node.add_peer(client.id(), vec![address]).unwrap();
    // Noise2 fits, but the subsequent 230B ACK cannot fit in the remaining output credit.
    node.neighbors.get_mut(&client.id()).unwrap().output.tokens = 600;
    let hid = [91; 16];
    let mut h = Handshake::new_neighbor(&client, &node.trust, node.id(), true, hid, WALL).unwrap();
    let cookie = node
        .cookies
        .retry(node.trust.network, address, hid, WALL)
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
        Err(Error::Invalid("OUTPUT_RESOURCE_LIMITED"))
    ));
    let cached = node
        .responses
        .get(&(client.id(), id))
        .expect("accepted Noise2 must not become a replay blackhole");
    assert!(cached.output.iter().any(|p| p.bytes[5] == 1));
    let first = source.recv_from(&mut [0; 1200]).unwrap().0;
    assert!(first > 230);
    node.neighbors.get_mut(&client.id()).unwrap().output.tokens = 1 << 20;
    node.datagram(address, &mut request, WALL, 0, true).unwrap();
    assert!(source.recv_from(&mut [0; 1200]).unwrap().0 > 0);
    assert_eq!(node.handshakes.len(), 1);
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
        mesh_wire::envelope::SignedFrame::decode(&p.packet.bytes, UDP_MAX)
            .is_ok_and(|e| *e.origin_public == public)
    }));
    nodes[1].revoke_member(source, WALL, 0);
    assert!(nodes[1].pending.values().all(|p| {
        p.packet.next != source
            && mesh_wire::envelope::SignedFrame::decode(&p.packet.bytes, UDP_MAX)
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
    let mut trust = Trust::new([3; 32]);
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
    let (len, source) = client.sockets[0].peek_from(&mut [0; 1200]).unwrap();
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
        server.neighbors[&client.id()]
            .validated
            .contains_key(&(1, client_address))
    );
    assert!(
        !server.neighbors[&client.id()]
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
        client.neighbors[&server.id()]
            .validated
            .contains_key(&(1, address))
    );
    assert!(
        !client.neighbors[&server.id()]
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
    let mut retry = mesh_wire::cookie::Retry {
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
    assert_eq!(client.handshakes[&hid].cookie_retries, 0);
    assert!(client.neighbors[&server.id()].validated.is_empty());
}

#[test]
fn service_codec_registration_does_not_enable_service_admission_or_transit() {
    use mesh_core::service::{Claims, Kind, Record};
    let mut nodes = setup_hop(3, &[(0, 1), (1, 2)], false).unwrap();
    let source = nodes[0].addresses().unwrap()[0];
    let record = Record::signed(
        &nodes[0].identity,
        Claims {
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
            node.handshakes.len(),
            node.sessions.len(),
            node.paths.path_count(),
            node.paths.labels.occupied(),
            node.pending.len(),
            node.responses.len(),
        )
    };
    let before = snapshot(&nodes[1]);
    let routes = nodes[1].routes.clone();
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
            Err(Error::Invalid("SERVICE_NOT_ENABLED"))
        ));
        assert_eq!(snapshot(&nodes[1]), before);
        assert_eq!(nodes[1].routes, routes);
    }
}
