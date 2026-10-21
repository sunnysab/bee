//! Real UDP and installed Hop labels; only the monotonic lease clock is simulated.
use crate::{
    Node,
    experiment::{WALL, path, pump, session, setup_hop},
};
use mesh_wire::DataHeader;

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
    // Only A-R has 1500; R-B stays at the unproven conservative budget.
    nodes[0].set_link_mtu(ids[1], 1500, false).unwrap();
    nodes[1].set_link_mtu(ids[0], 1500, false).unwrap();
    session(&mut nodes, 0, 2, 0).unwrap();
    let rejected = nodes[0]
        .install_with_budget(ids.clone(), 60, 1452, WALL, 0)
        .unwrap();
    pump(&mut nodes, 0).unwrap();
    assert!(!nodes[0].is_active(rejected, 0));
    assert_eq!(
        nodes[1].stats.drop_reasons.get("PATH_MTU_EXCEEDED"),
        Some(&1)
    );
    assert_eq!(nodes[1].resources().paths, 0);
    let safe = nodes[0].install(ids.clone(), 60, WALL, 0).unwrap();
    pump(&mut nodes, 0).unwrap();
    assert!(nodes[0].is_active(safe, 0));
    assert!(nodes[0].set_link_mtu(ids[1], 1280, true).is_err());
    assert_eq!(
        nodes[0]
            .send_packet(safe, &ip(1280, true), 8, None, 0)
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
        nodes[a].set_link_mtu(ids[b], 1500, true).unwrap();
    }
    session(&mut nodes, 0, 2, 0).unwrap();
    let p = nodes[0]
        .install_with_budget(ids, 60, 1452, WALL, 0)
        .unwrap();
    pump(&mut nodes, 0).unwrap();
    assert!(nodes[0].is_active(p, 0));
    let packet = ip(1280, true);
    let frames = nodes[0].send_packet(p, &packet, 8, None, 0).unwrap();
    assert_eq!(frames.len(), 1);
    assert_eq!(frames[0].len(), 1324);
    assert_eq!(frames[0][0], 0x11);
    pump(&mut nodes, 0).unwrap();
    assert_eq!(nodes[2].receive_ip().unwrap().packet, packet);
}

#[test]
fn missing_capability_cannot_fragment_and_epoch_and_revocation_release_state() {
    let mut nodes = setup_hop(2, &[(0, 1)], false).unwrap();
    nodes[0].fragmentation_enabled = false;
    session(&mut nodes, 0, 1, 0).unwrap();
    let p = path(&mut nodes, &[0, 1], 0).unwrap();
    assert!(
        nodes[0]
            .send_packet(p, &ip(1280, true), 8, None, 0)
            .is_err()
    );
    assert!(
        nodes[1]
            .send_packet(p, &ip(1280, true), 8, None, 0)
            .is_err()
    );
    let small = ip(40, true);
    let frame = nodes[0].send_ip(p, &small, 8, None, 0).unwrap();
    assert_eq!(DataHeader::decode(&frame).unwrap().counter, 0);
    pump(&mut nodes, 0).unwrap();
    assert_eq!(nodes[1].receive_ip().unwrap().packet, small);
}

#[test]
fn only_authenticated_fragments_allocate_and_loss_timeout_and_revocation_release_quota() {
    let mut nodes = setup_hop(3, &[(0, 1), (1, 2)], false).unwrap();
    session(&mut nodes, 0, 2, 0).unwrap();
    let p = path(&mut nodes, &[0, 1, 2], 0).unwrap();
    let route = nodes[0].paths.route(p, 0).unwrap();
    let packet = ip(1280, true);
    let mut frames = nodes[0].sessions[&(route.peer, route.epoch)]
        .encrypt_packet(&packet, route.label, 8, 1200, true, 0)
        .unwrap();
    let crate::IngressMode::HopAuth { epoch } = route.mode else {
        panic!("HopAuth required")
    };
    let key = &nodes[0].hop_keys[&(route.next, epoch)].send;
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
