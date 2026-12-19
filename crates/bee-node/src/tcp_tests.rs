//! TCP attach seams: explicit protocol/monotonic clocks, edge-only cleanup and late ABORT bounds.
use crate::{
    Node,
    experiment::{WALL, ipv4, path, pump, session, setup_hop},
    stream,
};
use bee_core::RpcFailure;
use bee_core::{
    Error, NodeId, PathId, Result,
    control::{Envelope, Payload, UDP_MAX},
    identity::Trust,
    transport::TransportKind,
};
use bee_wire::{DataHeader, envelope::SignedFrame};
use std::net::SocketAddr;

#[cfg(target_os = "linux")]
#[test]
fn native_node_rejects_lab_attach_without_replacing_edge() {
    let mut nodes = setup_hop(2, &[(0, 1)], false).unwrap();
    let peer = nodes[1].id();
    let public = nodes[1].identity.public();
    let address = nodes[1].addresses().unwrap()[0];
    let (frames, _other) = stream::lab_pair(0).unwrap();
    // Synthetic capability/OS metadata only; the TCP pair remains ordinary loopback lab I/O.
    crate::permit::tests::with_synthetic_native(&mut nodes[0], &[public], |node| {
        let neighbors = node.transports.neighbors.len();
        let mut carrier = crate::tcp::Carrier::Lab(frames);
        assert!(matches!(
            carrier.check_native(node.native_io.native.as_ref().unwrap()),
            Err(Error::Invalid("TCP_NATIVE_CONTEXT_REQUIRED"))
        ));
        let crate::tcp::Carrier::Lab(frames) = carrier else {
            unreachable!("lab carrier must not change kind");
        };
        // A permit-backed Node opens its streams through the permit itself; a hand-built carrier
        // would bypass that declaration.
        assert!(matches!(
            node.attach_tcp(peer, 0, address, frames, WALL, 0),
            Err(Error::Invalid("TCP_UNGOVERNED_CARRIER_DENIED"))
        ));
        assert!(node.transports.tcp.is_empty());
        assert_eq!(node.transports.neighbors.len(), neighbors);
        assert!(node.native_io.native.as_ref().unwrap().check().is_ok());
    });
}

#[test]
fn one_failed_tcp_tuple_keeps_the_other_verified_udp_family_alive() {
    let mut nodes = setup_hop(2, &[(0, 1)], true).unwrap();
    session(&mut nodes, 0, 1, 0).unwrap();
    let survivor = path(&mut nodes, &[0, 1], 0).unwrap();
    let peer = nodes[1].id();
    let epoch = nodes[0].session_epoch(peer).unwrap();
    let hop_epoch = nodes[0].neighbor_epoch(peer).unwrap();
    let address = nodes[1].addresses().unwrap()[0];
    let (failed, other) = stream::lab_pair(0).unwrap();
    // Inject only a closed carrier into the poll failure branch; no TCP auth claim is made.
    nodes[0].transports.tcp.insert(
        (0, address),
        crate::tcp::Edge::new(peer, crate::tcp::Carrier::Lab(failed)),
    );
    drop(other);
    for _ in 0..20 {
        nodes[0].poll(WALL, 0).unwrap();
        if nodes[0].transports.tcp.is_empty() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(1));
    }
    assert!(nodes[0].transports.tcp.is_empty());
    assert_eq!(nodes[0].stats.tcp_disconnects, 1);
    assert_eq!(nodes[0].neighbor_epoch(peer), Some(hop_epoch));
    assert_eq!(nodes[0].session_epoch(peer), Some(epoch));
    assert!(nodes[0].path_transport(survivor, true, 0).is_ok());
    assert_eq!(
        nodes[0].path_transport(survivor, false, 0).unwrap().kind,
        TransportKind::Udp4
    );
    let packet = ipv4(b"a failed TCP tuple does not erase the other UDP family");
    let frame = nodes[0]
        .send_ip(survivor, &packet, 8, Some(true), 0)
        .unwrap();
    assert_eq!(DataHeader::decode(&frame).unwrap().counter, 0);
    nodes[1].poll(WALL, 0).unwrap();
    assert_eq!(nodes[1].receive_ip().unwrap().packet, packet);
    assert!(nodes[1].receive_ip().is_none());
}

fn ids(nodes: &[Node]) -> Vec<NodeId> {
    nodes.iter().map(Node::id).collect()
}

#[test]
fn the_direct_carrier_count_is_bounded_by_the_transport_policy_ceiling() {
    // A direct Node advertises `DirectPolicy::max_connections`; the carrier table has to honour
    // it, not only the neighbor-table cap. The policy is built with a one-connection ceiling.
    let identity = bee_core::identity::Identity::generate().unwrap();
    let peer = bee_core::identity::Identity::generate().unwrap();
    let network = bee_core::identity::network_id(&identity.public());
    let mut trust = Trust::new(network);
    trust.add(identity.public(), true, true);
    trust.add(peer.public(), true, true);
    let limits = bee_core::policy::Limits {
        max_connections: 1,
        ..bee_core::policy::Limits::default()
    };
    let mut node = Node::bind_with_policy(
        identity,
        trust,
        &[
            SocketAddr::from(([127, 0, 0, 1], 0)),
            SocketAddr::from(([127, 0, 0, 2], 0)),
        ],
        crate::Limits::default(),
        std::sync::Arc::new(bee_core::policy::DirectPolicy::new(limits).unwrap()),
    )
    .expect("direct policy bind");
    let peer_id = peer.id();
    // Two configured tuples, one per local socket, so each carrier has its own table key and the
    // only remaining bound is the policy's connection ceiling.
    let first = SocketAddr::from(([127, 0, 0, 3], 47817u16));
    let second = SocketAddr::from(([127, 0, 0, 4], 47818u16));
    node.add_peer(peer_id, vec![first, second]).unwrap();
    let (left, _right) = stream::lab_pair(0).unwrap();
    node.attach_tcp(peer_id, 0, first, left, WALL, 0)
        .expect("the first carrier is inside the ceiling");
    assert_eq!(node.transports.tcp.len(), 1);
    let (second_frames, _keep) = stream::lab_pair(0).unwrap();
    assert!(matches!(
        node.attach_tcp(peer_id, 1, second, second_frames, WALL, 0),
        Err(Error::Transport(bee_core::TransportError::TcpLimited))
    ));
}

/// Every datagram currently queued on the first local socket; the caller owns delivery.
fn drain(node: &Node) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    let mut buffer = [0u8; 1200];
    while let Ok((n, _)) = node.transports.sockets[0].recv_from(&mut buffer) {
        out.push(buffer[..n].to_vec());
    }
    out
}

fn aborts(frames: Vec<Vec<u8>>) -> Vec<Vec<u8>> {
    frames
        .into_iter()
        .filter(|frame| {
            SignedFrame::decode(frame.as_slice(), UDP_MAX)
                .is_ok_and(|f| f.header.message_type == 10)
        })
        .collect()
}

fn abort_for(frames: Vec<Vec<u8>>, trust: &Trust, path: PathId) -> Vec<u8> {
    frames
        .into_iter()
        .find(|frame| {
            Envelope::decode(frame.as_slice(), trust, WALL + 1).is_ok_and(|envelope| {
                matches!(
                    envelope.payload,
                    Payload::Abort { path: named, generation: 1, .. } if named == path
                )
            })
        })
        .expect("a signed ABORT for the retired path")
}

/// Hands one exact frame to a node through its real datagram entry, without a socket.
fn deliver(
    nodes: &mut [Node],
    at: usize,
    from: usize,
    bytes: &[u8],
    wall: u64,
    now: u64,
) -> Result<()> {
    let address = nodes[from].addresses()?[0];
    let mut buffer = bytes.to_vec();
    nodes[at].datagram(address, &mut buffer, wall, now, true)
}

fn settle(nodes: &mut [Node], now: u64) {
    for _ in 0..30 {
        pump(nodes, now).unwrap();
        std::thread::sleep(std::time::Duration::from_millis(1));
    }
}

/// Replaces the A-R byte stream at both ends, exactly as a controlled lab swap does.
fn replace(nodes: &mut [Node], a: usize, b: usize, now: u64) {
    let ids = ids(nodes);
    let a_addr = nodes[a].addresses().unwrap()[0];
    let b_addr = nodes[b].addresses().unwrap()[0];
    let (left, right) = stream::lab_pair(now).unwrap();
    nodes[a]
        .attach_tcp(ids[b], 0, b_addr, left, WALL, now)
        .unwrap();
    nodes[b]
        .attach_tcp(ids[a], 0, a_addr, right, WALL, now)
        .unwrap();
}

/// A-R-B with one end-to-end session and both directed paths ACTIVE.
fn connected() -> (Vec<Node>, PathId, PathId) {
    let mut nodes = setup_hop(3, &[(0, 1), (1, 2)], false).unwrap();
    // Only A-R uses TCP. The other relay leg remains real UDP, including ABORT traffic.
    replace(&mut nodes, 0, 1, 0);
    let (a, r) = (nodes[0].id(), nodes[1].id());
    let (a_addr, r_addr) = (
        nodes[0].addresses().unwrap()[0],
        nodes[1].addresses().unwrap()[0],
    );
    nodes[0].begin_neighbor(r, WALL, 0).unwrap();
    settle(&mut nodes, 0);
    nodes[0].withdraw_endpoint(
        r,
        crate::Endpoint {
            socket: 0,
            address: r_addr,
            tcp: false,
        },
    );
    nodes[1].withdraw_endpoint(
        a,
        crate::Endpoint {
            socket: 0,
            address: a_addr,
            tcp: false,
        },
    );
    session(&mut nodes, 0, 2, 0).unwrap();
    let forward = path(&mut nodes, &[0, 1, 2], 0).unwrap();
    let backward = path(&mut nodes, &[2, 1, 0], 0).unwrap();
    pump(&mut nodes, 0).unwrap();
    (nodes, forward, backward)
}

#[test]
fn replacing_the_r_a_leg_aborts_the_surviving_leg_and_keeps_end_to_end_state() {
    let (mut nodes, forward, backward) = connected();
    let ids = ids(&nodes);
    let (a, r, b) = (ids[0], ids[1], ids[2]);
    let packet = ipv4(b"TCP replacement keeps the end-to-end session");
    let frame = nodes[0].send_ip(forward, &packet, 8, None, 0).unwrap();
    pump(&mut nodes, 0).unwrap();
    assert_eq!(nodes[2].receive_ip().unwrap().packet, packet);
    let counter = DataHeader::decode(&frame).unwrap().counter;
    let epoch = nodes[0].session_epoch(b).unwrap();
    assert_eq!(nodes[2].session_epoch(a), Some(epoch));

    // Replace R's leg to A while the 60s lease is still valid at the protocol clock.
    replace(&mut nodes, 1, 0, 100);

    // The surviving R-B leg carries a real, still valid, signed ABORT of the reverse path.
    let abort = abort_for(aborts(drain(&nodes[2])), &nodes[2].trust, backward);
    deliver(&mut nodes, 2, 1, &abort, WALL, 100).unwrap();
    assert!(!nodes[2].is_active(backward, 100));
    assert!(!nodes[0].is_active(forward, 100));
    assert!(!nodes[0].is_active(forward, 0));

    // A pure transport swap keeps the end-to-end Session and its counter domain.
    assert_eq!(nodes[0].session_epoch(b), Some(epoch));
    assert_eq!(nodes[2].session_epoch(a), Some(epoch));
    assert_eq!(nodes[0].session_count(), 1);
    assert_eq!(nodes[2].session_count(), 1);
    // Nor does the new mapping inherit the old verified tuple or Hop epoch of that edge.
    assert!(nodes[0].neighbor_epoch(r).is_none());
    assert!(nodes[0].transports.neighbors[&r].validated.is_empty());
    assert!(!nodes[0].links(100).contains_key(&r));

    // A fresh NeighborAuth over the new stream, then a new Path on the same Session.
    nodes[0].begin_neighbor(r, WALL, 200).unwrap();
    settle(&mut nodes, 200);
    assert!(nodes[0].neighbor_epoch(r).is_some());
    assert_eq!(nodes[0].neighbor_epoch(r), nodes[1].neighbor_epoch(a));
    let restored = path(&mut nodes, &[0, 1, 2], 200).unwrap();
    assert_ne!(restored, forward);
    assert_eq!(
        nodes[0].path_transport(restored, false, 200).unwrap().kind,
        TransportKind::Tcp6
    );
    let next = nodes[0].send_ip(restored, &packet, 8, None, 200).unwrap();
    assert_eq!(DataHeader::decode(&next).unwrap().counter, counter + 1);
    pump(&mut nodes, 200).unwrap();
    assert_eq!(nodes[2].receive_ip().unwrap().packet, packet);
    assert!(nodes[1].stats.tcp_received_frames > 0);
}

#[test]
fn abort_signed_at_protocol_time_zero_is_only_valid_at_time_zero() {
    let (mut nodes, _, _) = connected();
    let ids = ids(&nodes);
    let a_addr = nodes[0].addresses().unwrap()[0];
    let (r_side, _client) = stream::lab_pair(100).unwrap();
    nodes[1]
        .attach_tcp(ids[0], 0, a_addr, r_side, 0, 100)
        .unwrap();
    let found = aborts(drain(&nodes[2]));
    assert!(!found.is_empty(), "the surviving leg must be notified");
    for frame in &found {
        // Both sides explicitly running at protocol time 0 keep the frame valid.
        assert!(Envelope::decode(frame.as_slice(), &nodes[2].trust, 0).is_ok());
        // The same bytes are already expired for every fixture that shares WALL.
        assert!(matches!(
            Envelope::decode(frame.as_slice(), &nodes[2].trust, WALL),
            Err(Error::ControlState(
                bee_core::ControlStateError::ExpiredOrBadSequence
            ))
        ));
    }
}

#[test]
fn abort_at_the_shared_wall_verifies_and_keeps_expiry_and_signature_rules() {
    let (mut nodes, forward, _backward) = connected();
    let ids = ids(&nodes);
    let a_addr = nodes[0].addresses().unwrap()[0];
    let (r_side, _client) = stream::lab_pair(100).unwrap();
    nodes[1]
        .attach_tcp(ids[0], 0, a_addr, r_side, WALL, 100)
        .unwrap();
    let abort = abort_for(aborts(drain(&nodes[2])), &nodes[2].trust, forward);
    assert!(Envelope::decode(abort.as_slice(), &nodes[2].trust, WALL + 1).is_ok());
    // The signed 60s lifetime is still enforced, exactly as before.
    assert!(matches!(
        Envelope::decode(abort.as_slice(), &nodes[2].trust, WALL + 301),
        Err(Error::ControlState(
            bee_core::ControlStateError::ExpiredOrBadSequence
        ))
    ));
    let mut tampered = abort;
    let last = tampered.len() - 1;
    tampered[last] ^= 1;
    assert!(Envelope::decode(&tampered, &nodes[2].trust, WALL + 1).is_err());
}

#[test]
fn replacement_deadlines_follow_the_monotonic_clock_not_a_wall_jump() {
    let (mut nodes, forward, _backward) = connected();
    let ids = ids(&nodes);
    let (a, r) = (ids[0], ids[1]);
    let a_addr = nodes[0].addresses().unwrap()[0];
    let r_addr = nodes[1].addresses().unwrap()[0];
    let (r_side, a_side) = stream::lab_pair(100).unwrap();
    // The protocol clock may jump far ahead; every deadline below is a monotonic decision.
    nodes[1]
        .attach_tcp(a, 0, a_addr, r_side, WALL + 5_000_000, 100)
        .unwrap();
    nodes[0]
        .attach_tcp(r, 0, r_addr, a_side, WALL + 5_000_000, 100)
        .unwrap();
    let _ = drain(&nodes[2]);
    assert!(!nodes[0].links(100).contains_key(&r));
    assert!(!nodes[0].is_active(forward, 100));
    assert!(!nodes[0].is_active(forward, 0));

    nodes[0].begin_neighbor(r, WALL, 200).unwrap();
    settle(&mut nodes, 200);
    let restored = path(&mut nodes, &[0, 1, 2], 200).unwrap();
    assert!(nodes[0].is_active(restored, 200));
    // The 60s lease starts at monotonic 0.2s and ends at monotonic second 60.
    assert!(!nodes[0].is_active(restored, 61_000));
}

#[test]
fn same_tuple_udp_remains_usable_until_and_after_tcp_authentication() {
    let mut nodes = setup_hop(2, &[(0, 1)], false).unwrap();
    session(&mut nodes, 0, 1, 0).unwrap();
    let path = path(&mut nodes, &[0, 1], 0).unwrap();
    let (a, b) = (nodes[0].id(), nodes[1].id());
    let old_epoch = nodes[0].neighbor_epoch(b).unwrap();
    let wire = ipv4(b"one peer and logical tuple, two independent carriers");

    // A UDP datagram already queued before attach is processed on its own validated seat.
    nodes[0].send_ip(path, &wire, 8, None, 0).unwrap();
    replace(&mut nodes, 0, 1, 40);
    pump(&mut nodes, 40).unwrap();
    assert_eq!(nodes[1].receive_ip().unwrap().packet, wire);
    assert_eq!(
        nodes[0].path_transport(path, false, 40).unwrap().kind,
        TransportKind::Udp4
    );

    nodes[0].begin_neighbor(b, WALL, 50).unwrap();
    settle(&mut nodes, 50);
    assert_eq!(nodes[0].neighbor_epoch(b), Some(old_epoch));
    assert_eq!(nodes[1].neighbor_epoch(a), Some(old_epoch));
    assert_eq!(
        nodes[0].path_transport(path, false, 50).unwrap().kind,
        TransportKind::Tcp6
    );
    nodes[0].send_ip(path, &wire, 8, None, 50).unwrap();
    settle(&mut nodes, 50);
    assert_eq!(nodes[1].receive_ip().unwrap().packet, wire);

    // A subsequent stream replacement withdraws just TCP; DATA falls back to the earlier UDP
    // seat without throwing away the path, rotating its label, or retransmitting on new TCP.
    replace(&mut nodes, 0, 1, 60);
    assert_eq!(
        nodes[0].path_transport(path, false, 60).unwrap().kind,
        TransportKind::Udp4
    );
    nodes[0].send_ip(path, &wire, 8, None, 60).unwrap();
    pump(&mut nodes, 60).unwrap();
    assert_eq!(nodes[1].receive_ip().unwrap().packet, wire);
    assert_eq!(nodes[0].neighbor_epoch(b), Some(old_epoch));
}

#[test]
fn duplicate_or_late_abort_of_an_old_path_cannot_kill_a_ready_path() {
    let (mut nodes, _forward, backward) = connected();
    let ids = ids(&nodes);
    let (r, b) = (ids[1], ids[2]);
    replace(&mut nodes, 1, 0, 100);
    let abort = abort_for(aborts(drain(&nodes[2])), &nodes[2].trust, backward);
    assert!(nodes[2].is_active(backward, 100));
    deliver(&mut nodes, 2, 1, &abort, WALL, 100).unwrap();
    assert!(!nodes[2].is_active(backward, 100));

    // A new path over the replacement-ready TCP leg is READY before the old ABORT re-appears.
    nodes[0].begin_neighbor(r, WALL, 200).unwrap();
    settle(&mut nodes, 200);
    let restored = path(&mut nodes, &[0, 1, 2], 200).unwrap();
    assert!(nodes[0].is_active(restored, 200));

    // A retransmitted cached ABORT stays idempotent: the cached answer may repeat, the old ABORT
    // is never applied a second time.
    let errors = nodes[2].stats.control_errors;
    deliver(&mut nodes, 2, 1, &abort, WALL, 200).unwrap();
    assert!(!nodes[2].is_active(backward, 200));
    assert_eq!(nodes[2].stats.control_errors, errors);

    // A late ABORT naming the retired path with another generation is refused.
    let late = {
        let node = &mut nodes[1];
        let network = node.trust.network;
        node.signer
            .encode(
                &node.identity,
                network,
                b,
                &Payload::Abort {
                    path: backward,
                    generation: 2,
                    reason: 1,
                },
                WALL,
            )
            .unwrap()
    };
    assert!(matches!(
        deliver(&mut nodes, 2, 1, &late, WALL, 200),
        Err(Error::Path(bee_core::PathError::StaleGeneration))
    ));

    // The READY path is untouched by either late control frame and still carries DATA.
    assert!(nodes[0].is_active(restored, 200));
    let packet = ipv4(b"new path survives the retired abort");
    nodes[0].send_ip(restored, &packet, 8, None, 200).unwrap();
    pump(&mut nodes, 200).unwrap();
    assert_eq!(nodes[2].receive_ip().unwrap().packet, packet);
}

#[test]
fn repeated_replacement_cleans_only_the_replaced_edge_and_stays_bounded() {
    let (mut nodes, replaced, _) = connected();
    let ids = ids(&nodes);
    let (_a, r, b) = (ids[0], ids[1], ids[2]);
    let epoch = nodes[0].session_epoch(b).unwrap();
    let unrelated = nodes[1].neighbor_epoch(b);
    assert!(unrelated.is_some());

    // One in-flight NeighborAuth of the old edge: its half-open state and its already signed
    // Signal must die with the replaced mapping instead of continuing on the new stream.
    nodes[0].begin_neighbor(r, WALL, 50).unwrap();
    let stale: Vec<PathId> = nodes[0]
        .pending
        .iter()
        .filter(|(_, pending)| pending.packet.next == r)
        .map(|(id, _)| *id)
        .collect();
    assert!(!stale.is_empty());
    replace(&mut nodes, 1, 0, 100);
    assert!(stale.iter().all(|id| !nodes[0].pending.contains_key(id)));
    assert!(
        nodes[0]
            .session_engine
            .handshakes
            .values()
            .all(|h| h.peer != r)
    );
    assert!(nodes[0].challenges.values().all(|c| c.peer != r));
    assert!(nodes[0].neighbor_epoch(r).is_none());
    assert!(!nodes[0].is_active(replaced, 100));

    for step in 2..=4u64 {
        let now = step * 100;
        replace(&mut nodes, 1, 0, now);
        let resources = nodes[0].resources();
        assert_eq!(resources.tcp_connections, 1);
        assert!(
            nodes[0]
                .session_engine
                .handshakes
                .values()
                .all(|h| h.peer != r)
        );
        assert!(nodes[0].challenges.values().all(|c| c.peer != r));
        assert!(nodes[0].pending.values().all(|p| p.packet.next != r));
        assert_eq!(nodes[0].session_count(), 1);
        assert_eq!(nodes[0].session_epoch(b), Some(epoch));
        assert!(
            nodes[0]
                .session_engine
                .sessions
                .keys()
                .all(|(peer, _)| *peer == b)
        );
        assert!(!nodes[0].is_active(replaced, now));
    }
    // No cached answer of the replaced edge is republished on the new connection either.
    assert!(nodes[0].responses.values().all(|cached| {
        cached
            .output
            .iter()
            .all(|packet| packet.next != r || !packet.tcp)
    }));
    // The unrelated R-B adjacency keeps its epoch and validated tuple.
    assert_eq!(nodes[1].neighbor_epoch(b), unrelated);
    assert!(nodes[1].links(300).contains_key(&b));

    // Unknown peers and unconfigured tuples are still refused before any state changes.
    let r_addr = nodes[1].addresses().unwrap()[0];
    let (client, _client) = stream::lab_pair(500).unwrap();
    assert!(matches!(
        nodes[0].attach_tcp([9; 32], 0, r_addr, client, WALL, 500),
        Err(Error::Rpc(RpcFailure::NotAuthorized))
    ));
    let (client, _client) = stream::lab_pair(500).unwrap();
    let stranger = SocketAddr::from(([127, 0, 0, 1], 1));
    assert!(matches!(
        nodes[0].attach_tcp(r, 0, stranger, client, WALL, 500),
        Err(Error::Invalid("TCP_BOOTSTRAP_MISMATCH"))
    ));
    assert_eq!(nodes[0].resources().tcp_connections, 1);
}

#[test]
fn idle_disconnect_and_reconnect_leave_no_queued_frame_on_the_next_stream() {
    let (mut nodes, _forward, _backward) = connected();
    let ids = ids(&nodes);
    let (r, b) = (ids[1], ids[2]);
    let epoch = nodes[0].session_epoch(b).unwrap();
    replace(&mut nodes, 1, 0, 100);
    nodes[0].begin_neighbor(r, WALL, 100).unwrap();
    settle(&mut nodes, 100);
    assert!(nodes[0].neighbor_epoch(r).is_some());

    // The stream idle deadline is a monotonic decision: it tears the mapping down.
    let expired = crate::stream::IDLE_MS + 100;
    nodes[0].poll(WALL, expired).unwrap();
    assert_eq!(nodes[0].resources().tcp_connections, 0);
    assert!(nodes[0].stats.tcp_disconnects > 0);
    assert!(nodes[0].neighbor_epoch(r).is_none());
    // The end-to-end Session survives a transport disconnect, exactly like a lost Neighbor.
    assert_eq!(nodes[0].session_epoch(b), Some(epoch));
    assert_eq!(nodes[0].session_count(), 1);

    // Reconnect with fresh streams that are not already past their own idle deadline.
    replace(&mut nodes, 1, 0, expired + 900);
    assert_eq!(nodes[0].resources().tcp_connections, 1);
    assert!(
        nodes[0]
            .session_engine
            .handshakes
            .values()
            .all(|h| h.peer != r)
    );
    assert!(nodes[0].pending.values().all(|p| p.packet.next != r));
    assert!(nodes[0].responses.values().all(|cached| {
        cached
            .output
            .iter()
            .all(|packet| packet.next != r || !packet.tcp)
    }));

    nodes[0].begin_neighbor(r, WALL, expired + 1_000).unwrap();
    settle(&mut nodes, expired + 1_000);
    assert!(nodes[0].neighbor_epoch(r).is_some());
    let restored = path(&mut nodes, &[0, 1, 2], expired + 1_000).unwrap();
    assert_eq!(
        nodes[0]
            .path_transport(restored, false, expired + 1_000)
            .unwrap()
            .kind,
        TransportKind::Tcp6
    );
    assert_eq!(nodes[0].session_epoch(b), Some(epoch));
    let resources = nodes[0].resources();
    assert_eq!(resources.tcp_connections, 1);
}
