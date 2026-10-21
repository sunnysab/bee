use crate::{
    Node,
    experiment::{WALL, ipv4, path, pump, session, setup_hop},
    stream,
};
use mesh_core::transport::TransportKind;

fn attach(nodes: &mut [Node], a: usize, b: usize, now: u64) {
    let ids: Vec<_> = nodes.iter().map(Node::id).collect();
    let addresses: Vec<_> = nodes.iter().map(|n| n.addresses().unwrap()[0]).collect();
    let (client, server) = stream::lab_pair(now).unwrap();
    nodes[a]
        .attach_tls(ids[b], 0, addresses[b], client, WALL, now)
        .unwrap();
    nodes[b]
        .attach_tls(ids[a], 0, addresses[a], server, WALL, now)
        .unwrap();
}
fn settle(nodes: &mut [Node], now: u64) {
    for _ in 0..30 {
        pump(nodes, now).unwrap();
        std::thread::sleep(std::time::Duration::from_millis(1));
    }
}
#[test]
fn udp_blocked_tls_requires_new_neighbor_auth_then_preserves_e2e_hop_gates() {
    let mut nodes = setup_hop(3, &[(0, 1), (1, 2)], false).unwrap();
    for node in &mut nodes {
        node.require_tls();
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
    let packet = ipv4(b"TLS cannot replace E2E/Hop authentication");
    nodes[0].send_packet(p, &packet, 8, None, 0).unwrap();
    settle(&mut nodes, 0);
    assert_eq!(nodes[2].receive_ip().unwrap().packet, packet);
    assert_eq!(nodes[1].session_count(), 0);
    assert_eq!(
        nodes[0].path_transport(p, false, 0).unwrap().kind,
        TransportKind::TcpTls6
    );
    assert_eq!(
        nodes
            .iter()
            .map(|n| n.stats.udp_sent_frames)
            .collect::<Vec<_>>(),
        udp_before
    );
    assert!(nodes.iter().all(|n| n.stats.tls_received_frames > 0));
    // Dropping R's A connection invalidates its peer on the next real EOF.
    let a = nodes[0].id();
    nodes[1].mark_down(a, WALL, 100);
    settle(&mut nodes, 100);
    assert!(!nodes[0].is_active(p, 100));
    assert_eq!(nodes[0].resources().tls_connections, 0);
    assert!(nodes[0].stats.tls_disconnects > 0);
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
fn tls_transport_does_not_authorize_revoked_data_or_skip_resource_limits() {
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
    assert_eq!(nodes[1].resources().tls_connections, 0);
    assert!(nodes[1].sessions.is_empty());
    assert!(
        nodes[1]
            .send_packet(p, &ipv4(b"forbidden"), 8, None, 1)
            .is_err()
    );
}
