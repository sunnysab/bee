//! Real UDP egress budgets: the seat that actually sends, never a Neighbor-wide maximum.
//!
//! Every Path and Session here is the frozen HopAuth one; only static MTU declarations and the
//! local tuple table are narrowed, so no Session, Counter, Label or Hop key is forged.
use crate::{
    Node,
    experiment::{WALL, path, pump, session, setup_hop},
};
use bee_core::{Error, PathId, Result};
use std::net::UdpSocket;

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

/// Index of the owning local socket, whose real family the declaration must match.
fn socket_of(node: &Node, v6: bool) -> usize {
    node.addresses()
        .unwrap()
        .iter()
        .position(|address| address.is_ipv6() == v6)
        .expect("bound family")
}

/// Declares a static link MTU on an already configured `(local socket, remote)` seat.
fn declare(nodes: &mut [Node], a: usize, b: usize, v6: bool, mtu: usize) -> Result<()> {
    let peer = nodes[b].id();
    let remote = nodes[b]
        .addresses()?
        .into_iter()
        .find(|address| address.is_ipv6() == v6)
        .ok_or(Error::Invalid("NO_TUPLE"))?;
    let socket = socket_of(&nodes[a], v6);
    nodes[a].set_transport_mtu(peer, socket, remote, mtu)
}

/// Drops the other family from one Neighbor's live seats so the egress socket is deterministic.
/// Only the tuple table changes and it happens before any Path exists.
fn prefer_family(nodes: &mut [Node], a: usize, b: usize, v6: bool) {
    let peer = nodes[b].id();
    let neighbor = nodes[a]
        .transports
        .neighbors
        .get_mut(&peer)
        .expect("configured");
    for (address, until) in neighbor.endpoints.iter_mut() {
        if address.is_ipv6() != v6 {
            *until = 0;
        }
    }
    neighbor
        .validated
        .retain(|(_, address), _| address.is_ipv6() == v6);
}

/// Installs under an explicit proposal and reports the Path only if it really became ACTIVE.
fn propose(nodes: &mut [Node], chain: &[usize], budget: u16, now: u64) -> Option<PathId> {
    let hops: Vec<_> = chain.iter().map(|index| nodes[*index].id()).collect();
    let source = chain[0];
    let path = nodes[source]
        .install_with_budget(hops, 60, budget, WALL + now / 1000, now)
        .ok()?;
    pump(nodes, now).ok()?;
    nodes[source].is_active(path, now).then_some(path)
}

/// One real encrypted DATA frame with its HopTag, from the frozen Session, Label and Hop keys.
fn wire(node: &Node, path: PathId, packet: &[u8], budget: usize, now: u64) -> Vec<Vec<u8>> {
    let route = node.path_runtime.paths.route(path, now / 1000).unwrap();
    let mut frames = node.session_engine.sessions[&(route.peer, route.epoch)]
        .encrypt_packet(packet, route.label, 8, budget, true, now / 1000)
        .unwrap();
    let crate::IngressMode::HopAuth { epoch } = route.mode else {
        panic!("hop auth required")
    };
    for frame in &mut frames {
        let tag = node.session_engine.hop_keys[&(route.next, epoch)]
            .send
            .tag(path, route.generation, frame)
            .unwrap();
        frame.extend(tag);
    }
    frames
}

/// Sends through the same Endpoint the Path selected, so the choice cannot change mid-send.
fn emit(nodes: &mut [Node], index: usize, path: PathId, frame: &[u8], now: u64) -> Result<()> {
    let route = nodes[index].path_runtime.paths.route(path, now / 1000)?;
    let address = nodes[index].endpoint(route.next, now, None)?;
    nodes[index].transmit_bytes(route.next, address, frame, now)
}

#[test]
fn only_a_declared_ipv4_seat_cannot_authorize_1472() {
    let mut nodes = setup_hop(3, &[(0, 1), (1, 2)], true).unwrap();
    for (a, b) in [(0, 1), (1, 0), (1, 2), (2, 1)] {
        declare(&mut nodes, a, b, false, 1500).unwrap();
    }
    session(&mut nodes, 0, 2, 0).unwrap();
    // Every IPv6 seat of the same Neighbors is still undeclared, so the minimum stays at 1200.
    assert!(propose(&mut nodes, &[0, 1, 2], 1472, 0).is_none());
    let p = propose(&mut nodes, &[0, 1, 2], 1200, 10).unwrap();
    let packet = ip(1280, true);
    let frames = nodes[0]
        .send_packet(p, &packet, 8, Some(false), 10)
        .unwrap();
    assert_eq!(frames.iter().map(Vec::len).collect::<Vec<_>>(), [1200, 192]);
    pump(&mut nodes, 10).unwrap();
    assert_eq!(nodes[2].receive_ip().unwrap().packet, packet);
}

#[test]
fn both_declared_families_cap_the_whole_chain_at_1452() {
    let mut nodes = setup_hop(3, &[(0, 1), (1, 2)], true).unwrap();
    for (a, b) in [(0, 1), (1, 0), (1, 2), (2, 1)] {
        for v6 in [false, true] {
            declare(&mut nodes, a, b, v6, 1500).unwrap();
        }
    }
    session(&mut nodes, 0, 2, 0).unwrap();
    pump(&mut nodes, 16_000).unwrap();
    pump(&mut nodes, 17_000).unwrap();
    // 未在当前 epoch 协商的 IPv4 元组保持 1200，不能借用 IPv6 的确认。
    assert!(propose(&mut nodes, &[0, 1, 2], 1452, 17_000).is_none());
    for (a, b) in [(0, 1), (1, 0), (1, 2), (2, 1)] {
        prefer_family(&mut nodes, a, b, true);
    }
    // IPv6 真实 ACK 确认 1452，整个路径受该出口限制。
    assert!(propose(&mut nodes, &[0, 1, 2], 1472, 17_000).is_none());
    let p = propose(&mut nodes, &[0, 1, 2], 1452, 17_010).unwrap();
    let packet = ip(1408, true);
    let frames = nodes[0]
        .send_packet(p, &packet, 8, Some(true), 17_010)
        .unwrap();
    assert_eq!(frames.iter().map(Vec::len).collect::<Vec<_>>(), [1452]);
    pump(&mut nodes, 17_010).unwrap();
    assert_eq!(nodes[2].receive_ip().unwrap().packet, packet);
}

#[test]
fn an_undeclared_seat_never_inherits_a_sibling_authorization() {
    let mut nodes = setup_hop(3, &[(0, 1), (1, 2)], true).unwrap();
    for (a, b) in [(0, 1), (1, 0), (1, 2), (2, 1)] {
        declare(&mut nodes, a, b, false, 1500).unwrap();
    }
    // A tuple that was never configured cannot borrow the IPv4 authorization, even in family.
    let stranger = UdpSocket::bind(("127.0.0.1", 0)).unwrap();
    let socket = socket_of(&nodes[0], false);
    let peer = nodes[1].id();
    assert!(
        nodes[0]
            .set_transport_mtu(peer, socket, stranger.local_addr().unwrap(), 1500)
            .is_err()
    );
    session(&mut nodes, 0, 2, 0).unwrap();
    assert!(propose(&mut nodes, &[0, 1, 2], 1452, 0).is_none());
    let p = propose(&mut nodes, &[0, 1, 2], 1200, 10).unwrap();
    let packet = ip(1280, true);
    let frames = nodes[0]
        .send_packet(p, &packet, 8, Some(false), 10)
        .unwrap();
    assert_eq!(frames.iter().map(Vec::len).collect::<Vec<_>>(), [1200, 192]);
    pump(&mut nodes, 10).unwrap();
    assert_eq!(nodes[2].receive_ip().unwrap().packet, packet);
}

#[test]
fn a_family_mismatch_is_refused_and_declarations_freeze_with_the_first_path() {
    let mut nodes = setup_hop(2, &[(0, 1)], true).unwrap();
    let peer = nodes[1].id();
    let v4_socket = socket_of(&nodes[0], false);
    let v6_socket = socket_of(&nodes[0], true);
    let addresses = nodes[1].addresses().unwrap();
    let v4_remote = *addresses.iter().find(|address| address.is_ipv4()).unwrap();
    let v6_remote = *addresses.iter().find(|address| address.is_ipv6()).unwrap();
    // The socket decides the family; a peer address of the other family is never authorized.
    assert!(
        nodes[0]
            .set_transport_mtu(peer, v4_socket, v6_remote, 1500)
            .is_err()
    );
    assert!(
        nodes[0]
            .set_transport_mtu(peer, v6_socket, v4_remote, 1500)
            .is_err()
    );
    assert!(
        nodes[0]
            .set_transport_mtu(peer, v4_socket, v4_remote, 1500)
            .is_ok()
    );
    assert!(
        nodes[0]
            .set_transport_mtu(peer, v6_socket, v6_remote, 1500)
            .is_ok()
    );
    session(&mut nodes, 0, 1, 0).unwrap();
    assert!(path(&mut nodes, &[0, 1], 0).is_ok());
    // An installed Path freezes every declared seat.
    assert!(
        nodes[0]
            .set_transport_mtu(peer, v4_socket, v4_remote, 1280)
            .is_err()
    );
}

#[test]
fn the_send_guard_admits_an_exact_budget_frame_and_refuses_one_more_byte() {
    let mut nodes = setup_hop(2, &[(0, 1)], false).unwrap();
    for (a, b) in [(0, 1), (1, 0)] {
        declare(&mut nodes, a, b, false, 1500).unwrap();
    }
    session(&mut nodes, 0, 1, 0).unwrap();
    pump(&mut nodes, 1_000).unwrap();
    let p = propose(&mut nodes, &[0, 1], 1472, 1_000).unwrap();
    let frames = wire(&nodes[0], p, &ip(1428, false), 1472, 1_010);
    assert_eq!(frames.len(), 1);
    assert_eq!(frames[0].len(), 1472);
    let before = (
        nodes[0].stats.udp_sent_frames,
        nodes[0].stats.wire_sent_data,
    );
    emit(&mut nodes, 0, p, &frames[0], 1_010).unwrap();
    assert_eq!(
        (
            nodes[0].stats.udp_sent_frames,
            nodes[0].stats.wire_sent_data
        ),
        (before.0 + 1, before.1 + 1)
    );
    pump(&mut nodes, 1_010).unwrap();
    assert_eq!(nodes[1].receive_ip().unwrap().packet, ip(1428, false));
    // One byte more is over the selected seat and must not be counted as a send.
    let mut over = frames[0].clone();
    over.push(0);
    assert!(matches!(
        emit(&mut nodes, 0, p, &over, 1_020),
        Err(Error::Invalid("PATH_MTU_EXCEEDED"))
    ));
    assert_eq!(
        (
            nodes[0].stats.udp_sent_frames,
            nodes[0].stats.wire_sent_data
        ),
        (before.0 + 1, before.1 + 1)
    );
    pump(&mut nodes, 1_020).unwrap();
    assert!(nodes[1].receive_ip().is_none());
}

#[test]
fn a_relay_budgets_the_ipv6_seat_it_actually_forwards_on() {
    let mut nodes = setup_hop(3, &[(0, 1), (1, 2)], true).unwrap();
    for (a, b) in [(0, 1), (1, 0), (1, 2), (2, 1)] {
        for v6 in [false, true] {
            declare(&mut nodes, a, b, v6, 1500).unwrap();
        }
    }
    // The relay forwards to node 2 over IPv6, whose 48B overhead proves 1452 and not 1472; the
    // ingress seats stay IPv4 so the over-limit frame is admitted and only egress fails.
    prefer_family(&mut nodes, 0, 1, false);
    prefer_family(&mut nodes, 1, 0, false);
    prefer_family(&mut nodes, 1, 2, true);
    prefer_family(&mut nodes, 2, 1, true);
    let first_peer = nodes[1].id();
    let first_remote = nodes[1].addresses().unwrap()[socket_of(&nodes[1], false)];
    nodes[0]
        .begin_neighbor_at(first_peer, first_remote, WALL, 0)
        .unwrap();
    pump(&mut nodes, 0).unwrap();
    session(&mut nodes, 0, 2, 0).unwrap();
    pump(&mut nodes, 16_000).unwrap();
    pump(&mut nodes, 17_000).unwrap();
    let ingress = nodes[0]
        .ready_data_endpoint(nodes[1].id(), 17_000, Some(false))
        .unwrap();
    let egress = nodes[1]
        .ready_data_endpoint(nodes[2].id(), 17_000, Some(true))
        .unwrap();
    assert_eq!(
        nodes[0]
            .outbound_budget(nodes[1].id(), ingress, 17_000)
            .unwrap(),
        1472
    );
    assert_eq!(
        nodes[1]
            .outbound_budget(nodes[2].id(), egress, 17_000)
            .unwrap(),
        1452
    );
    let p = propose(&mut nodes, &[0, 1, 2], 1452, 17_000).unwrap();
    let packet = ip(1408, false);
    let frames = nodes[0]
        .send_packet(p, &packet, 8, Some(false), 17_010)
        .unwrap();
    assert_eq!(frames.len(), 1);
    assert_eq!(frames[0].len(), 1452);
    pump(&mut nodes, 17_010).unwrap();
    assert_eq!(nodes[2].receive_ip().unwrap().packet, packet);
    assert_eq!(nodes[1].stats.forwarded, 1);
    assert_eq!(nodes[1].session_count(), 0);
    // The ingress seat proves 1472, the egress seat only 1452: the relay must use the egress one.
    let over = wire(&nodes[0], p, &ip(1409, false), 1453, 17_010);
    assert_eq!(over.len(), 1);
    assert_eq!(over[0].len(), 1453);
    emit(&mut nodes, 0, p, &over[0], 17_020).unwrap();
    pump(&mut nodes, 17_020).unwrap();
    assert_eq!(
        nodes[1].stats.drop_reasons.get("PATH_MTU_EXCEEDED"),
        Some(&1)
    );
    assert_eq!(nodes[1].stats.forwarded, 1);
    assert_eq!(nodes[1].stats.wire_sent_data, 1);
    assert!(nodes[2].receive_ip().is_none());
    // The rejected frame never reaches the end-to-end Session, Counter or Label.
    let next = ip(1000, false);
    nodes[0]
        .send_packet(p, &next, 8, Some(false), 17_030)
        .unwrap();
    pump(&mut nodes, 17_030).unwrap();
    assert_eq!(nodes[2].receive_ip().unwrap().packet, next);
}

#[test]
fn signed_budget_limits_destination_and_relay_without_consuming_replay() {
    for chain in [vec![0, 1], vec![0, 1, 2]] {
        let links: Vec<_> = chain.windows(2).map(|pair| (pair[0], pair[1])).collect();
        let mut nodes = setup_hop(chain.len(), &links, false).unwrap();
        for pair in chain.windows(2) {
            declare(&mut nodes, pair[0], pair[1], false, 1500).unwrap();
        }
        let target = *chain.last().unwrap();
        session(&mut nodes, 0, target, 0).unwrap();
        pump(&mut nodes, 1_000).unwrap();
        let path = propose(&mut nodes, &chain, 1200, 1_000).unwrap();
        let packet = ip(1280, false);
        let frames = wire(&nodes[0], path, &packet, 1200, 1_001);
        assert_eq!(frames.iter().map(Vec::len).collect::<Vec<_>>(), [1200, 192]);

        let route = nodes[0].path_runtime.paths.route(path, 1).unwrap();
        let crate::IngressMode::HopAuth { epoch } = route.mode else {
            panic!("hop auth required")
        };
        let mut oversized = frames[0][..frames[0].len() - bee_wire::HOP_TAG_LEN].to_vec();
        oversized.push(0);
        let tag = nodes[0].session_engine.hop_keys[&(route.next, epoch)]
            .send
            .tag(path, route.generation, &oversized)
            .unwrap();
        oversized.extend(tag);
        emit(&mut nodes, 0, path, &oversized, 1_001).unwrap();
        pump(&mut nodes, 1_001).unwrap();
        assert_eq!(
            nodes[1].stats.drop_reasons.get("PATH_MTU_EXCEEDED"),
            Some(&1)
        );
        assert_eq!(nodes[1].stats.forwarded, 0);
        assert!(nodes[target].receive_ip().is_none());

        // 超长帧未消耗 Hop replay，同一分片随后仍可正常重组。
        for frame in &frames {
            emit(&mut nodes, 0, path, frame, 1_002).unwrap();
        }
        pump(&mut nodes, 1_002).unwrap();
        assert_eq!(nodes[target].receive_ip().unwrap().packet, packet);
        if chain.len() == 3 {
            assert_eq!(nodes[1].stats.forwarded, 2);
        }
    }
}

#[test]
fn an_inner_ipv6_1280_fragments_over_an_ipv6_1280_underlay() {
    let mut nodes = setup_hop(2, &[(0, 1)], true).unwrap();
    for (a, b) in [(0, 1), (1, 0)] {
        // 两族都声明 MTU，仅在已完成协商的 IPv6 元组上建立高预算路径。
        declare(&mut nodes, a, b, false, 1500).unwrap();
        declare(&mut nodes, a, b, true, 1280).unwrap();
    }
    for (a, b) in [(0, 1), (1, 0)] {
        prefer_family(&mut nodes, a, b, true);
    }
    session(&mut nodes, 0, 1, 0).unwrap();
    pump(&mut nodes, 16_000).unwrap();
    pump(&mut nodes, 17_000).unwrap();
    let p = propose(&mut nodes, &[0, 1], 1232, 17_000).unwrap();
    let packet = ip(1280, true);
    let frames = nodes[0]
        .send_packet(p, &packet, 8, Some(true), 17_010)
        .unwrap();
    // 1232 - 44 = 1188 payload ceiling: 1176 + 104 chunk bytes, whole frames 1232B and 160B.
    assert_eq!(frames.iter().map(Vec::len).collect::<Vec<_>>(), [1232, 160]);
    pump(&mut nodes, 17_010).unwrap();
    assert_eq!(nodes[1].receive_ip().unwrap().packet, packet);
}

#[test]
fn authenticated_rebinding_does_not_inherit_the_old_tuples_large_mtu() {
    let mut nodes = setup_hop(2, &[(0, 1)], false).unwrap();
    for (a, b) in [(0, 1), (1, 0)] {
        declare(&mut nodes, a, b, false, 1500).unwrap();
    }
    session(&mut nodes, 0, 1, 0).unwrap();
    pump(&mut nodes, 1_000).unwrap();
    let ab = propose(&mut nodes, &[0, 1], 1452, 1_000).unwrap();
    let ba = propose(&mut nodes, &[1, 0], 1452, 1_000).unwrap();
    let packet = ip(1280, true);
    assert_eq!(
        nodes[0]
            .send_packet(ab, &packet, 8, None, 1_000)
            .unwrap()
            .len(),
        1
    );
    pump(&mut nodes, 1_000).unwrap();
    assert_eq!(nodes[1].receive_ip().unwrap().packet, packet);
    let source = nodes[0].id();
    let epoch = nodes[1].session_epoch(source).unwrap();
    let old = nodes[0].transports.sockets[0].try_clone().unwrap();
    let replacement = UdpSocket::bind(("127.0.0.1", 0)).unwrap();
    replacement.set_nonblocking(true).unwrap();
    let address = replacement.local_addr().unwrap();
    assert_ne!(address, old.local_addr().unwrap());
    nodes[0]
        .replace_direct_socket(0, replacement.into())
        .unwrap();
    // A conservative authenticated trigger can pay for the reachability challenge.
    nodes[0]
        .send_ip(ab, &ip(900, false), 8, None, 2_000)
        .unwrap();
    pump(&mut nodes, 2_000).unwrap();
    assert_eq!(nodes[1].stats.rebind_commits, 1);
    assert_eq!(nodes[1].endpoint(source, 2_000, None).unwrap(), address);
    assert_eq!(nodes[1].session_epoch(source), Some(epoch));
    let frames = nodes[1].send_packet(ba, &packet, 8, None, 2_001).unwrap();
    assert_eq!(frames.iter().map(Vec::len).collect::<Vec<_>>(), [1200, 192]);
    pump(&mut nodes, 2_001).unwrap();
    assert_eq!(nodes[0].receive_ip().unwrap().packet, packet);
    let hops = vec![nodes[1].id(), source];
    assert!(matches!(
        nodes[1].install_with_budget(hops, 60, 1452, WALL + 2, 2_001),
        Err(Error::Invalid("PATH_MTU_EXCEEDED"))
    ));
}
