use crate::{
    Node,
    experiment::{WALL, ipv4, path, pump, session, setup_hop},
    stream,
};
use bee_core::transport::TransportKind;

fn attach(nodes: &mut [Node], a: usize, b: usize, now: u64) {
    let ids: Vec<_> = nodes.iter().map(Node::id).collect();
    let addresses: Vec<_> = nodes.iter().map(|n| n.addresses().unwrap()[0]).collect();
    let (client, server) = stream::lab_pair(now).unwrap();
    nodes[a]
        .attach_tcp(ids[b], 0, addresses[b], client, WALL, now)
        .unwrap();
    nodes[b]
        .attach_tcp(ids[a], 0, addresses[a], server, WALL, now)
        .unwrap();
}
fn settle(nodes: &mut [Node], now: u64) {
    for _ in 0..30 {
        pump(nodes, now).unwrap();
        std::thread::sleep(std::time::Duration::from_millis(1));
    }
}
#[test]
fn tcp_only_requires_new_neighbor_auth_then_preserves_e2e_hop_gates() {
    let mut nodes = setup_hop(3, &[(0, 1), (1, 2)], false).unwrap();
    for node in &mut nodes {
        node.require_tcp();
    }
    let udp_before: Vec<_> = nodes.iter().map(|n| n.stats.udp_sent_frames).collect();
    attach(&mut nodes, 0, 1, 0);
    attach(&mut nodes, 1, 2, 0);
    assert!(nodes[0].links(0).is_empty());
    let r = nodes[1].id();
    let b = nodes[2].id();
    nodes[0].begin_neighbor(r, WALL, 0).unwrap();
    nodes[1].begin_neighbor(b, WALL, 0).unwrap();
    settle(&mut nodes, 0);
    session(&mut nodes, 0, 2, 0).unwrap();
    settle(&mut nodes, 0);
    let p = path(&mut nodes, &[0, 1, 2], 0).unwrap();
    settle(&mut nodes, 0);
    let packet = ipv4(b"TCP cannot replace E2E/Hop authentication");
    nodes[0].send_packet(p, &packet, 8, None, 0).unwrap();
    settle(&mut nodes, 0);
    assert_eq!(nodes[2].receive_ip().unwrap().packet, packet);
    assert_eq!(nodes[1].session_count(), 0);
    assert_eq!(
        nodes[0].path_transport(p, false, 0).unwrap().kind,
        TransportKind::Tcp6
    );
    assert_eq!(
        nodes
            .iter()
            .map(|n| n.stats.udp_sent_frames)
            .collect::<Vec<_>>(),
        udp_before
    );
    assert!(nodes.iter().all(|n| n.stats.tcp_received_frames > 0));
    // Dropping R's A connection invalidates its peer on the next real EOF.
    let a = nodes[0].id();
    nodes[1].mark_down(a, WALL, 100);
    settle(&mut nodes, 100);
    assert!(!nodes[0].is_active(p, 100));
    assert_eq!(nodes[0].resources().tcp_connections, 0);
    assert!(nodes[0].stats.tcp_disconnects > 0);
    attach(&mut nodes, 0, 1, 200);
    nodes[0].begin_neighbor(r, WALL, 200).unwrap();
    settle(&mut nodes, 200);
    let restored = path(&mut nodes, &[0, 1, 2], 200).unwrap();
    settle(&mut nodes, 200);
    nodes[0]
        .send_packet(restored, &packet, 8, None, 200)
        .unwrap();
    settle(&mut nodes, 200);
    assert_eq!(nodes[2].receive_ip().unwrap().packet, packet);
}

#[test]
fn tcp_transport_does_not_authorize_revoked_data_or_skip_resource_limits() {
    let mut nodes = setup_hop(2, &[(0, 1)], false).unwrap();
    let a = nodes[0].id();
    let b = nodes[1].id();
    attach(&mut nodes, 0, 1, 0);
    nodes[0].begin_neighbor(b, WALL, 0).unwrap();
    settle(&mut nodes, 0);
    session(&mut nodes, 0, 1, 0).unwrap();
    settle(&mut nodes, 0);
    let p = path(&mut nodes, &[0, 1], 0).unwrap();
    settle(&mut nodes, 0);
    nodes[1].revoke_member(a, WALL, 1);
    assert_eq!(nodes[1].resources().tcp_connections, 0);
    assert!(nodes[1].session_engine.sessions.is_empty());
    assert!(
        nodes[1]
            .send_packet(p, &ipv4(b"forbidden"), 8, None, 1)
            .is_err()
    );
}

#[test]
fn raw_tcp_carries_noise_ciphertext_and_relay_cannot_decrypt_business_data() {
    let mut nodes = setup_hop(3, &[], false).unwrap();
    for node in &mut nodes {
        node.require_tcp();
    }
    let ids: Vec<_> = nodes.iter().map(Node::id).collect();
    let addresses: Vec<_> = nodes
        .iter()
        .map(|node| node.addresses().unwrap()[0])
        .collect();
    for (a, b) in [(0, 1), (1, 2)] {
        nodes[a].add_peer(ids[b], vec![addresses[b]]).unwrap();
        nodes[b].add_peer(ids[a], vec![addresses[a]]).unwrap();
    }
    for (source, node) in nodes.iter_mut().enumerate() {
        for (target, id) in ids.iter().copied().enumerate() {
            if source != target {
                let next = if source == 1 { target } else { 1 };
                node.set_route(id, ids[next]).unwrap();
            }
        }
    }
    attach(&mut nodes, 0, 1, 0);
    attach(&mut nodes, 1, 2, 0);
    let relay = nodes[1].id();
    let target = nodes[2].id();
    nodes[0].begin_neighbor(relay, WALL, 0).unwrap();
    nodes[1].begin_neighbor(target, WALL, 0).unwrap();
    settle(&mut nodes, 0);
    session(&mut nodes, 0, 2, 0).unwrap();
    settle(&mut nodes, 0);
    let path = path(&mut nodes, &[0, 1, 2], 0).unwrap();
    settle(&mut nodes, 0);

    let marker = b"raw TCP must retain the existing Noise end-to-end ciphertext";
    let packet = ipv4(marker);
    nodes[0].send_packet(path, &packet, 8, None, 0).unwrap();
    let sender_address = nodes[0].addresses().unwrap()[0];
    let mut captured = Vec::new();
    for _ in 0..100 {
        nodes[0].poll(WALL, 0).unwrap();
        captured.extend(
            nodes[1]
                .transports
                .tcp
                .get_mut(&(0, sender_address))
                .unwrap()
                .carrier
                .poll(0)
                .unwrap(),
        );
        if captured
            .iter()
            .any(|frame| bee_wire::classify(frame) == bee_wire::FrameKind::Data)
        {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(1));
    }
    let data: Vec<_> = captured
        .iter()
        .filter(|frame| bee_wire::classify(frame) == bee_wire::FrameKind::Data)
        .collect();
    assert!(
        !data.is_empty(),
        "capture actual DATA before the relay's Mesh decoder"
    );
    assert!(
        data.iter()
            .all(|frame| !frame.windows(marker.len()).any(|part| part == marker))
    );
    assert_eq!(nodes[1].session_count(), 0);
    for mut frame in captured {
        nodes[1]
            .datagram_at_from(
                0,
                sender_address,
                &mut frame,
                WALL,
                0,
                (true, Some(bee_core::transport::TransportKind::Tcp6)),
            )
            .unwrap();
    }
    settle(&mut nodes, 0);
    assert_eq!(nodes[2].receive_ip().unwrap().packet, packet);
    assert_eq!(nodes[1].session_count(), 0);
    assert!(nodes.iter().all(|node| node.stats.udp_sent_frames == 0));
}
