//! Real UDP and installed Hop labels; only the monotonic lease clock is simulated.
use crate::{
    Node,
    experiment::{WALL, path, pump, session, setup_hop},
    telemetry::DropReason,
};
use bee_wire::DataHeader;

fn ip(len: usize, v6: bool) -> Vec<u8> {
    let mut packet = vec![0xa5; len];
    if v6 {
        packet[0] = 0x60;
        packet[4..6].copy_from_slice(&((len - 40) as u16).to_be_bytes());
    } else {
        packet[0] = 0x45;
        packet[2..4].copy_from_slice(&(len as u16).to_be_bytes());
    }
    packet
}

#[test]
fn real_three_node_dual_stack_fragment_forwarding_never_creates_relay_session() {
    let mut nodes = setup_hop(3, &[(0, 1), (1, 2)], true).unwrap();
    session(&mut nodes, 0, 2, 0).unwrap();
    let p = path(&mut nodes, &[0, 1, 2], 0).unwrap();
    for outer6 in [false, true] {
        for inner6 in [false, true] {
            let packet = ip(1280, inner6);
            let frames = nodes[0]
                .send_packet(p, &packet, 8, Some(outer6), 0)
                .unwrap();
            assert_eq!(frames.iter().map(Vec::len).collect::<Vec<_>>(), [1200, 192]);
            pump(&mut nodes, 0).unwrap();
            assert_eq!(nodes[2].receive_ip().unwrap().packet, packet);
            assert_eq!(nodes[1].session_count(), 0);
            assert_eq!(nodes[1].resources().reassembly_groups, 0);
            assert!(nodes[1].receive_ip().is_none());
        }
    }
    assert_eq!(nodes[1].stats.forwarded, 8);
    assert_eq!(nodes[2].stats.delivered, 4);
    assert_eq!(nodes[2].resources().reassembly_reserved_bytes, 0);
}

#[test]
fn path_budget_is_immutable_and_each_hop_rejects_an_oversized_proposal() {
    let mut nodes = setup_hop(3, &[(0, 1), (1, 2)], false).unwrap();
    let ids: Vec<_> = nodes.iter().map(Node::id).collect();
    // A-R 经真实探测确认高预算；R-B 的本地上限保持 1200。
    let remote = nodes[1].addresses().unwrap()[0];
    nodes[0].set_transport_mtu(ids[1], 0, remote, 1500).unwrap();
    let remote = nodes[0].addresses().unwrap()[0];
    nodes[1].set_transport_mtu(ids[0], 0, remote, 1500).unwrap();
    let remote = nodes[2].addresses().unwrap()[0];
    nodes[1].set_transport_mtu(ids[2], 0, remote, 1228).unwrap();
    session(&mut nodes, 0, 2, 0).unwrap();
    pump(&mut nodes, 1_000).unwrap();
    let rejected = nodes[0]
        .install_with_budget(ids.clone(), 60, 1452, WALL + 1, 1_000)
        .unwrap();
    pump(&mut nodes, 1_000).unwrap();
    assert!(!nodes[0].is_active(rejected, 1_000));
    assert_eq!(
        nodes[1].stats.drop_reasons.get(&DropReason::Transport),
        Some(&1)
    );
    assert_eq!(nodes[1].resources().paths, 0);
    let safe = nodes[0].install(ids.clone(), 60, WALL + 1, 1_000).unwrap();
    pump(&mut nodes, 1_000).unwrap();
    assert!(nodes[0].is_active(safe, 1_000));
    let remote = nodes[1].addresses().unwrap()[0];
    assert!(nodes[0].set_transport_mtu(ids[1], 0, remote, 1280).is_err());
    assert_eq!(
        nodes[0]
            .send_packet(safe, &ip(1280, true), 8, None, 1_000)
            .unwrap()
            .len(),
        2
    );
}

#[test]
fn proven_1500_budget_sends_1280_without_fragmentation() {
    let mut nodes = setup_hop(3, &[(0, 1), (1, 2)], false).unwrap();
    let ids: Vec<_> = nodes.iter().map(Node::id).collect();
    for (a, b) in [(0, 1), (1, 0), (1, 2), (2, 1)] {
        let remote = nodes[b].addresses().unwrap()[0];
        nodes[a].set_transport_mtu(ids[b], 0, remote, 1500).unwrap();
    }
    session(&mut nodes, 0, 2, 0).unwrap();
    pump(&mut nodes, 1_000).unwrap();
    let p = nodes[0]
        .install_with_budget(ids, 60, 1452, WALL + 1, 1_000)
        .unwrap();
    pump(&mut nodes, 1_000).unwrap();
    assert!(nodes[0].is_active(p, 1_000));
    let packet = ip(1280, true);
    let frames = nodes[0].send_packet(p, &packet, 8, None, 1_000).unwrap();
    assert_eq!(frames.len(), 1);
    assert_eq!(frames[0].len(), 1324);
    assert_eq!(frames[0][0], 0x11);
    pump(&mut nodes, 1_000).unwrap();
    assert_eq!(nodes[2].receive_ip().unwrap().packet, packet);
}

#[test]
fn missing_either_endpoint_capability_refuses_fragmentation_in_both_directions() {
    for disabled in [0, 1] {
        let mut nodes = setup_hop(2, &[(0, 1)], false).unwrap();
        nodes[disabled].session_engine.disable_fragmentation();
        session(&mut nodes, 0, 1, 0).unwrap();
        let ab = path(&mut nodes, &[0, 1], 0).unwrap();
        let ba = path(&mut nodes, &[1, 0], 0).unwrap();
        for (index, path) in [(0, ab), (1, ba)] {
            assert!(matches!(
                nodes[index].send_packet(path, &ip(1280, true), 8, None, 0),
                Err(bee_core::Error::Session(
                    bee_core::SessionError::FragmentationNotNegotiated
                ))
            ));
        }
        let small = ip(40, true);
        let frame = nodes[0].send_ip(ab, &small, 8, None, 0).unwrap();
        assert_eq!(DataHeader::decode(&frame).unwrap().counter, 0);
        pump(&mut nodes, 0).unwrap();
        assert_eq!(nodes[1].receive_ip().unwrap().packet, small);
    }
}

#[test]
fn only_authenticated_fragments_allocate_and_loss_timeout_and_revocation_release_quota() {
    let mut nodes = setup_hop(3, &[(0, 1), (1, 2)], false).unwrap();
    session(&mut nodes, 0, 2, 0).unwrap();
    let p = path(&mut nodes, &[0, 1, 2], 0).unwrap();
    let route = nodes[0].path_runtime.paths.route(p, 0).unwrap();
    let packet = ip(1280, true);
    let mut frames = nodes[0].session_engine.sessions[&(route.peer, route.epoch)]
        .encrypt_packet(&packet, route.label, 8, 1200, true, 0)
        .unwrap();
    let crate::IngressMode::HopAuth { epoch } = route.mode else {
        panic!("HopAuth required")
    };
    let key = &nodes[0].session_engine.hop_keys[&(route.next, epoch)].send;
    let mut forged = frames[0].clone();
    forged[4..12].copy_from_slice(&100u64.to_be_bytes());
    forged.extend(key.tag(p, route.generation, &forged).unwrap());
    for frame in &mut frames {
        frame.extend(key.tag(p, route.generation, frame).unwrap());
    }
    let address = nodes[0].endpoint(route.next, 0, None).unwrap();
    nodes[0]
        .transmit_bytes(route.next, address, &forged, 0)
        .unwrap();
    pump(&mut nodes, 0).unwrap();
    assert_eq!(nodes[2].resources().reassembly_groups, 0);
    assert_eq!(nodes[1].resources().reassembly_groups, 0);
    nodes[0]
        .transmit_bytes(route.next, address, &frames[0], 0)
        .unwrap();
    pump(&mut nodes, 0).unwrap();
    assert_eq!(nodes[2].resources().reassembly_reserved_bytes, 1280);
    nodes[0]
        .transmit_bytes(route.next, address, &frames[0], 1)
        .unwrap();
    pump(&mut nodes, 1).unwrap();
    assert_eq!(nodes[2].resources().reassembly_reserved_bytes, 1280);
    assert!(nodes[2].receive_ip().is_none());
    pump(&mut nodes, 5000).unwrap();
    assert_eq!(nodes[2].resources().reassembly_reserved_bytes, 0);
    nodes[0]
        .transmit_bytes(route.next, address, &frames[1], 5001)
        .unwrap();
    pump(&mut nodes, 5001).unwrap();
    assert_eq!(nodes[2].resources().reassembly_reserved_bytes, 1280);
    let source = nodes[0].id();
    nodes[2].revoke_member(source, WALL, 5002);
    assert_eq!(nodes[2].resources().reassembly_reserved_bytes, 0);
}

#[test]
fn an_inflight_fragment_group_survives_authenticated_tuple_migration_and_epoch_rotation() {
    use std::net::UdpSocket;
    fn frames(node: &Node, path: bee_core::PathId, packet: &[u8], now: u64) -> Vec<Vec<u8>> {
        let r = node.path_runtime.paths.route(path, now / 1000).unwrap();
        let mut frames = node.session_engine.sessions[&(r.peer, r.epoch)]
            .encrypt_packet(packet, r.label, 8, 1200, true, now / 1000)
            .unwrap();
        let crate::IngressMode::HopAuth { epoch } = r.mode else {
            panic!("HopAuth required")
        };
        for frame in &mut frames {
            frame.extend(
                node.session_engine.hop_keys[&(r.next, epoch)]
                    .send
                    .tag(path, r.generation, frame)
                    .unwrap(),
            );
        }
        frames
    }
    fn emit(nodes: &mut [Node], path: bee_core::PathId, frame: &[u8], now: u64) {
        let r = nodes[0].path_runtime.paths.route(path, now / 1000).unwrap();
        let address = nodes[0].endpoint(r.next, now, None).unwrap();
        nodes[0]
            .transmit_bytes(r.next, address, frame, now)
            .unwrap();
        pump(nodes, now).unwrap();
    }
    let mut nodes = setup_hop(3, &[(0, 1), (1, 2)], false).unwrap();
    session(&mut nodes, 0, 2, 0).unwrap();
    let p = path(&mut nodes, &[0, 1, 2], 0).unwrap();
    let source = nodes[0].id();
    let target = nodes[2].id();
    let epoch = nodes[0].session_epoch(target).unwrap();
    let packet = ip(1280, true);
    let pending = frames(&nodes[0], p, &packet, 0);
    emit(&mut nodes, p, &pending[0], 0);
    assert_eq!(nodes[2].resources().reassembly_reserved_bytes, 1280);
    let socket = UdpSocket::bind(("127.0.0.1", 0)).unwrap();
    socket.set_nonblocking(true).unwrap();
    let new_address = socket.local_addr().unwrap();
    nodes[0].replace_direct_socket(0, socket.into()).unwrap();
    // This is a controlled real source-tuple change, not a new claim of a real NAT topology.
    let trigger = nodes[0].send_packet(p, &packet, 8, None, 1000).unwrap();
    assert_eq!(DataHeader::decode(&trigger[0]).unwrap().counter, 2);
    pump(&mut nodes, 1000).unwrap();
    assert_eq!(nodes[1].stats.rebind_commits, 1);
    assert_eq!(nodes[1].endpoint(source, 1000, None).unwrap(), new_address);
    assert_eq!(nodes[0].session_epoch(target), Some(epoch));
    emit(&mut nodes, p, &pending[1], 1001);
    assert_eq!(nodes[2].receive_ip().unwrap().packet, packet);
    assert_eq!(nodes[2].resources().reassembly_reserved_bytes, 0);
    let mut old = packet.clone();
    old[42] = 1;
    let old_frames = frames(&nodes[0], p, &old, 1002);
    emit(&mut nodes, p, &old_frames[0], 1002);
    session(&mut nodes, 0, 2, 1003).unwrap();
    assert_ne!(nodes[0].session_epoch(target), Some(epoch));
    let new_path = path(&mut nodes, &[0, 1, 2], 1003).unwrap();
    let mut new = packet.clone();
    new[42] = 2;
    let fresh = nodes[0].send_packet(new_path, &new, 8, None, 1004).unwrap();
    assert_eq!(DataHeader::decode(&fresh[0]).unwrap().counter, 0);
    pump(&mut nodes, 1004).unwrap();
    assert_eq!(nodes[2].receive_ip().unwrap().packet, new);
    assert_eq!(nodes[2].resources().reassembly_reserved_bytes, 1280);
    emit(&mut nodes, p, &old_frames[1], 1005);
    assert_eq!(nodes[2].receive_ip().unwrap().packet, old);
    assert_eq!(nodes[2].resources().reassembly_reserved_bytes, 0);
    assert_eq!(nodes[1].session_count(), 0);
}
