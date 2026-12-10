//! Isolated real Mesh sockets and attributed PMTU evidence; no public network experiments.
use crate::{
    Node,
    experiment::{WALL, pump, session, setup_hop},
    native,
};
use bee_core::Error;
use std::{net::UdpSocket, os::fd::AsRawFd};

pub(super) fn limit_ipv6(socket: &UdpSocket, mtu: libc::c_int) {
    // SAFETY: socket owns a live IPv6 descriptor and mtu describes one c_int.
    assert_eq!(
        unsafe {
            libc::setsockopt(
                socket.as_raw_fd(),
                libc::IPPROTO_IPV6,
                libc::IPV6_MTU,
                std::ptr::from_ref(&mtu).cast(),
                std::mem::size_of_val(&mtu) as libc::socklen_t,
            )
        },
        0,
        "{}",
        std::io::Error::last_os_error()
    );
}

pub(super) fn large_packet() -> [u8; 1280] {
    let mut packet = [0; 1280];
    packet[0] = 0x60;
    packet[4..6].copy_from_slice(&1240u16.to_be_bytes());
    packet
}

#[test]
fn kernel_emsgsize_on_mesh_socket_immediately_repacketizes() {
    emsgsize_case(|socket| limit_ipv6(socket, 1280));
}

fn assert_owned_netns() {
    assert!(std::env::var_os("BEE_LAB_OWNED_NETNS_OPT_IN").is_some());
    let map = std::fs::read_to_string("/proc/self/uid_map").unwrap();
    assert_ne!(
        map.split_whitespace().collect::<Vec<_>>(),
        ["0", "0", "4294967295"]
    );
}

#[test]
#[ignore = "requires owned user/net namespace with IPv4 loopback MTU 1216"]
fn kernel_ipv4_local_mtu_error_can_omit_udp_port() {
    assert_owned_netns();
    let mut nodes = setup_hop(2, &[(0, 1)], false).unwrap();
    session(&mut nodes, 0, 1, 0).unwrap();
    let path = crate::experiment::path(&mut nodes, &[0, 1], 0).unwrap();
    assert!(
        matches!(nodes[0].send_packet(path, &large_packet(), 8, None, 0), Err(Error::Io(error)) if error.raw_os_error() == Some(libc::EMSGSIZE))
    );
    assert!(matches!(
        nodes[0].send_packet(path, &large_packet(), 8, None, 1),
        Err(Error::Invalid("MTU_TOO_SMALL"))
    ));
}

#[test]
#[ignore = "requires owned user/net namespace with loopback MTU 1280"]
fn kernel_emsgsize_is_propagated_without_success_accounting() {
    assert_owned_netns();
    emsgsize_case(|_| {});
}

fn emsgsize_case(restrict: impl FnOnce(&UdpSocket)) {
    let mut nodes = setup_hop(2, &[(0, 1)], true).unwrap();
    let ids: Vec<_> = nodes.iter().map(Node::id).collect();
    let addresses: Vec<_> = nodes.iter().map(|node| node.addresses().unwrap()).collect();
    // The effective route shrank after the operator's last 1500-byte declaration.
    // An OS error must remain an error even if the static PMTU profile is now stale.
    for (a, b) in [(0, 1), (1, 0)] {
        for (socket, &remote) in addresses[b].iter().enumerate() {
            nodes[a]
                .set_transport_mtu(ids[b], socket, remote, 1500)
                .unwrap();
        }
    }
    session(&mut nodes, 0, 1, 0).unwrap();
    let path = nodes[0]
        .install_with_budget(ids, 60, 1452, WALL, 0)
        .unwrap();
    pump(&mut nodes, 0).unwrap();
    assert!(nodes[0].is_active(path, 0));
    restrict(&nodes[0].transports.sockets[1]);
    let packet = large_packet();
    let before = (
        nodes[0].stats.sent_data,
        nodes[0].stats.wire_sent_data,
        nodes[0].stats.udp_sent_frames,
    );
    let result = nodes[0].send_packet(path, &packet, 8, Some(true), 0);
    assert!(
        matches!(&result,Err(Error::Io(error)) if error.raw_os_error()==Some(libc::EMSGSIZE)),
        "{result:?}"
    );
    assert_eq!(
        (
            nodes[0].stats.sent_data,
            nodes[0].stats.wire_sent_data,
            nodes[0].stats.udp_sent_frames
        ),
        before
    );
    pump(&mut nodes, 0).unwrap();
    assert!(nodes[1].receive_ip().is_none());
    // The old READY path still works, but no new frame may exceed the attributed 1232B limit.
    // The failed send burned its Counter; packetizing again must never reuse nonce zero.
    let frames = nodes[0]
        .send_packet(path, &packet, 8, Some(true), 1)
        .unwrap();
    assert_eq!(frames.iter().map(Vec::len).collect::<Vec<_>>(), [1232, 160]);
    assert_eq!(bee_wire::DataHeader::decode(&frames[0]).unwrap().counter, 1);
    assert_eq!(bee_wire::DataHeader::decode(&frames[1]).unwrap().counter, 2);
    pump(&mut nodes, 1).unwrap();
    assert_eq!(nodes[1].receive_ip().unwrap().packet, packet);
}

#[test]
fn confirmed_egress_budget_changes_sent_frames_and_expires_on_rebinding() {
    let mut nodes = setup_hop(2, &[(0, 1)], false).unwrap();
    let ids: Vec<_> = nodes.iter().map(Node::id).collect();
    // 入站容量不依赖目标节点反方向的出站 MTU 声明。
    session(&mut nodes, 0, 1, 0).unwrap();
    let endpoint = nodes[0].ready_data_endpoint(ids[1], 0, None).unwrap();
    let key = nodes[0].udp_pmtu_key(ids[1], endpoint, 0).unwrap();
    assert_eq!(nodes[0].outbound_budget(ids[1], endpoint, 0).unwrap(), 1200);
    nodes[0]
        .set_test_confirmed_udp_pmtu(key, 1452, 10_000, 0)
        .unwrap();
    let path = nodes[0]
        .install_with_budget(ids.clone(), 60, 1452, WALL, 0)
        .unwrap();
    pump(&mut nodes, 0).unwrap();
    let packet = large_packet();

    let before = nodes[0].stats.udp_sent_frames;
    let frames = nodes[0].send_packet(path, &packet, 8, None, 1).unwrap();
    assert_eq!(frames.iter().map(Vec::len).collect::<Vec<_>>(), [1324]);
    assert_eq!(nodes[0].stats.udp_sent_frames - before, 1);
    pump(&mut nodes, 1).unwrap();
    assert_eq!(nodes[1].receive_ip().unwrap().packet, packet);

    nodes[0]
        .set_test_confirmed_udp_pmtu(key, 1200, 10_000, 2)
        .unwrap();
    let before = nodes[0].stats.udp_sent_frames;
    let frames = nodes[0].send_packet(path, &packet, 8, None, 2).unwrap();
    assert_eq!(frames.iter().map(Vec::len).collect::<Vec<_>>(), [1200, 192]);
    assert_eq!(nodes[0].stats.udp_sent_frames - before, 2);
    pump(&mut nodes, 2).unwrap();
    assert_eq!(nodes[1].receive_ip().unwrap().packet, packet);

    nodes[0]
        .set_test_confirmed_udp_pmtu(key, 1452, 10_000, 3)
        .unwrap();
    let reverse = crate::experiment::path(&mut nodes, &[1, 0], 3).unwrap();
    let replacement = UdpSocket::bind("127.0.0.1:0").unwrap();
    replacement.set_nonblocking(true).unwrap();
    let remote = replacement.local_addr().unwrap();
    nodes[1].transports.sockets[0] = replacement.into();
    nodes[1].send_packet(reverse, &packet, 8, None, 4).unwrap();
    pump(&mut nodes, 4).unwrap();
    let rebound = nodes[0].ready_data_endpoint(ids[1], 4, None).unwrap();
    assert_eq!(rebound.address, remote);
    assert_eq!(nodes[0].outbound_budget(ids[1], rebound, 4).unwrap(), 1200);
    assert!(nodes[0].transports.pmtu_confirmed.is_empty());
    assert!(nodes[0].set_test_confirmed_udp_pmtu(key, 1452, 10_000, 4).is_err());
}

#[test]
fn egress_limit_expires_and_repeated_errors_refresh_it() {
    let mut nodes = setup_hop(2, &[(0, 1)], false).unwrap();
    session(&mut nodes, 0, 1, 0).unwrap();
    let peer = nodes[1].id();
    let node = &mut nodes[0];
    let endpoint = node.ready_data_endpoint(peer, 0, None).unwrap();
    node.transports
        .validate_transport(peer, endpoint, 1_000_000)
        .unwrap();
    let key = node.udp_pmtu_key(peer, endpoint, 0).unwrap();
    node.set_test_confirmed_udp_pmtu(key, 1400, 600_000, 0)
        .unwrap();
    node.lower_udp_pmtu(key, 1200, 0);
    assert_eq!(node.outbound_budget(peer, endpoint, 59_999).unwrap(), 1200);
    node.lower_udp_pmtu(key, 1300, 59_999);
    assert_eq!(node.outbound_budget(peer, endpoint, 60_000).unwrap(), 1200);
    assert_eq!(node.outbound_budget(peer, endpoint, 119_998).unwrap(), 1200);
    assert_eq!(node.outbound_budget(peer, endpoint, 119_999).unwrap(), 1400);
    node.lower_udp_pmtu(key, 1250, 120_000);
    assert_eq!(node.outbound_budget(peer, endpoint, 120_000).unwrap(), 1250);
    node.transports
        .expire_udp_pmtu(180_000, &node.session_engine.hop_preferred);
    assert!(node.transports.pmtu_egress.is_empty());
    assert_eq!(node.outbound_budget(peer, endpoint, 180_000).unwrap(), 1400);
}

#[test]
fn expiring_egress_limit_changes_real_udp_frames_on_preapproved_path() {
    let mut nodes = setup_hop(2, &[(0, 1)], false).unwrap();
    let ids: Vec<_> = nodes.iter().map(Node::id).collect();
    let source_address = nodes[0].addresses().unwrap()[0];
    nodes[1]
        .set_transport_mtu(ids[0], 0, source_address, 1500)
        .unwrap();
    session(&mut nodes, 0, 1, 0).unwrap();
    let endpoint = nodes[0].ready_data_endpoint(ids[1], 0, None).unwrap();
    let key = nodes[0].udp_pmtu_key(ids[1], endpoint, 0).unwrap();
    nodes[0]
        .set_test_confirmed_udp_pmtu(key, 1400, 600_000, 0)
        .unwrap();
    let path = nodes[0]
        .install_with_budget(ids.clone(), 600, 1400, WALL, 0)
        .unwrap();
    pump(&mut nodes, 0).unwrap();
    for (index, peer) in [(0, ids[1]), (1, ids[0])] {
        let endpoint = nodes[index].ready_data_endpoint(peer, 0, None).unwrap();
        nodes[index]
            .transports
            .validate_transport(peer, endpoint, 600_000)
            .unwrap();
    }
    println!(
        "capture source={} destination={}",
        source_address, endpoint.address
    );
    nodes[0].lower_udp_pmtu(key, 1200, 0);
    let packet = large_packet();
    assert_eq!(
        nodes[0]
            .send_packet(path, &packet, 8, None, 1)
            .unwrap()
            .iter()
            .map(Vec::len)
            .collect::<Vec<_>>(),
        [1200, 192]
    );
    pump(&mut nodes, 1).unwrap();
    assert_eq!(nodes[1].receive_ip().unwrap().packet, packet);
    assert_eq!(
        nodes[0]
            .send_packet(path, &packet, 8, None, 60_000)
            .unwrap()
            .iter()
            .map(Vec::len)
            .collect::<Vec<_>>(),
        [1324]
    );
    pump(&mut nodes, 60_000).unwrap();
    assert_eq!(nodes[1].receive_ip().unwrap().packet, packet);
}

#[test]
fn pending_udp_error_cannot_abort_control_or_change_its_peers_budget() {
    let mut nodes = setup_hop(2, &[(0, 1)], false).unwrap();
    session(&mut nodes, 0, 1, 0).unwrap();
    let peer = nodes[1].id();
    let node = &mut nodes[0];
    let endpoint = node.ready_data_endpoint(peer, 0, None).unwrap();

    // Keep the destination port reserved, but accept datagrams there only from the other
    // node. Linux sends Port Unreachable to this Mesh socket without a closed-port race.
    let decoy = UdpSocket::bind("127.0.0.1:0").unwrap();
    decoy.connect(endpoint.address).unwrap();
    let socket = &node.transports.sockets[endpoint.socket];
    socket
        .send_to(b"unrelated", decoy.local_addr().unwrap())
        .unwrap();
    let mut pending = libc::pollfd {
        fd: socket.as_raw_fd(),
        events: libc::POLLERR,
        revents: 0,
    };
    // SAFETY: pending is one live pollfd and the socket remains open for the bounded wait.
    assert_eq!(unsafe { libc::poll(&mut pending, 1, 100) }, 1);
    assert_ne!(pending.revents & libc::POLLERR, 0);

    let path = node.install(vec![node.id(), peer], 60, WALL, 0).unwrap();
    assert!(
        native::mesh_udp_error(&node.transports.sockets[endpoint.socket])
            .unwrap()
            .is_none()
    );
    assert_eq!(node.observed_udp_limit(peer, endpoint, 0), None);
    pump(&mut nodes, 0).unwrap();
    assert!(
        nodes[0].is_active(path, 0),
        "PATH_REQUEST must really reach the peer"
    );
}

#[test]
fn ptb_only_accepts_recent_sent_ciphertext_on_the_exact_udp_tuple() {
    let mut nodes = setup_hop(2, &[(0, 1)], false).unwrap();
    session(&mut nodes, 0, 1, 0).unwrap();
    let path = crate::experiment::path(&mut nodes, &[0, 1], 0).unwrap();
    let peer = nodes[1].id();
    let outgoing = nodes[0].ready_data_endpoint(peer, 0, None).unwrap();
    let source = &mut nodes[0];
    let send = |source: &mut Node, now| {
        let frames = source
            .send_packet(path, &large_packet(), 8, None, now)
            .unwrap();
        assert_eq!(frames[0].len(), bee_wire::DATA_FRAME_MIN);
        *frames[0]
            .first_chunk::<{ native::PMTU_QUOTE_LEN }>()
            .unwrap()
    };
    let expired = send(source, 0);
    let quote = send(source, 3000);
    let mut forged = quote;
    forged[bee_wire::HEADER_LEN] ^= 1;
    let wrong_remote = UdpSocket::bind("127.0.0.1:0").unwrap();
    for (socket, remote, quote) in [
        (outgoing.socket, outgoing.address, expired),
        (outgoing.socket, outgoing.address, forged),
        (outgoing.socket + 1, outgoing.address, quote),
        (outgoing.socket, wrong_remote.local_addr().unwrap(), quote),
    ] {
        source.apply_udp_error(
            socket,
            native::MeshUdpError::PacketTooBig {
                remote,
                mtu: 1200,
                quote,
            },
            None,
            3000,
        );
        assert!(source.path_transport(path, false, 3000).is_ok());
    }

    // Maintenance can remove the seat before the same tuple is authenticated again. A
    // quotation from the former seat still within the short quote TTL must not return.
    source
        .transports
        .neighbors
        .get_mut(&peer)
        .unwrap()
        .validated
        .remove(&(outgoing.socket, outgoing.address));
    source
        .refresh_validated_transport(peer, outgoing, 3000)
        .unwrap();
    source.apply_udp_error(
        outgoing.socket,
        native::MeshUdpError::PacketTooBig {
            remote: outgoing.address,
            mtu: 1200,
            quote,
        },
        None,
        3000,
    );
    assert!(source.path_transport(path, false, 3000).is_ok());
    let quote = send(source, 3000);
    source.apply_udp_error(
        outgoing.socket,
        native::MeshUdpError::PacketTooBig {
            remote: outgoing.address,
            mtu: 1200,
            quote,
        },
        None,
        3000,
    );
    assert!(matches!(
        source.send_packet(path, &large_packet(), 8, None, 3000),
        Err(Error::Invalid("MTU_TOO_SMALL"))
    ));
    // Replaying the consumed quotation must not progressively lower the same transport.
    source.apply_udp_error(
        outgoing.socket,
        native::MeshUdpError::PacketTooBig {
            remote: outgoing.address,
            mtu: 1100,
            quote,
        },
        None,
        3000,
    );
    assert_eq!(source.observed_udp_limit(peer, outgoing, 3000), Some(1172));
}

#[test]
fn mtu_evidence_does_not_cross_socket_generation_hop_epoch_or_rebind() {
    let mut nodes = setup_hop(2, &[(0, 1)], false).unwrap();
    session(&mut nodes, 1, 0, 0).unwrap();
    let peer = nodes[1].id();
    let original = nodes[0].ready_data_endpoint(peer, 0, None).unwrap();
    let key = nodes[0].udp_pmtu_key(peer, original, 0).unwrap();
    nodes[0].lower_udp_pmtu(key, 1100, 0);
    assert!(matches!(
        nodes[0].ready_data_endpoint(peer, 0, None),
        Err(Error::Invalid("MTU_TOO_SMALL"))
    ));

    let replacement = nodes[0].transports.sockets[0].try_clone().unwrap();
    nodes[0].transports.sockets[0] = replacement.into();
    assert_eq!(
        nodes[0].ready_data_endpoint(peer, 1, None).unwrap(),
        original
    );
    let key = nodes[0].udp_pmtu_key(peer, original, 1).unwrap();
    nodes[0].lower_udp_pmtu(key, 1100, 1);
    nodes[0]
        .begin_neighbor_at(peer, original.address, WALL, 2)
        .unwrap();
    pump(&mut nodes, 2).unwrap();
    assert_ne!(nodes[0].neighbor_epoch(peer), Some(key.hop_epoch));
    assert_eq!(
        nodes[0].ready_data_endpoint(peer, 2, None).unwrap(),
        original
    );

    let key = nodes[0].udp_pmtu_key(peer, original, 2).unwrap();
    nodes[0].lower_udp_pmtu(key, 1100, 2);
    let path = crate::experiment::path(&mut nodes, &[1, 0], 2).unwrap();
    let new_socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    new_socket.set_nonblocking(true).unwrap();
    let remote = new_socket.local_addr().unwrap();
    nodes[1].transports.sockets[0] = new_socket.into();
    nodes[1]
        .send_packet(path, &large_packet(), 8, None, 3)
        .unwrap();
    pump(&mut nodes, 3).unwrap();
    assert_eq!(
        nodes[0].ready_data_endpoint(peer, 3, None).unwrap().address,
        remote
    );
    assert_eq!(nodes[0].observed_udp_limit(peer, original, 3), None);
    assert_eq!(nodes[0].transports.pmtu_egress.len(), 0);
}

#[test]
fn relayed_pmtu_changes_are_local_and_directional() {
    let mut nodes = setup_hop(3, &[(0, 1), (1, 2)], false).unwrap();
    let ids: Vec<_> = nodes.iter().map(Node::id).collect();
    let addresses: Vec<_> = nodes
        .iter()
        .map(|node| node.addresses().unwrap()[0])
        .collect();
    for (a, b) in [(0, 1), (1, 0), (1, 2), (2, 1)] {
        nodes[a]
            .set_transport_mtu(ids[b], 0, addresses[b], 1500)
            .unwrap();
    }
    session(&mut nodes, 0, 2, 0).unwrap();
    let forward = nodes[0]
        .install_with_budget(ids.clone(), 60, 1452, WALL, 0)
        .unwrap();
    let reverse = nodes[2]
        .install_with_budget(ids.iter().copied().rev().collect(), 60, 1452, WALL, 0)
        .unwrap();
    pump(&mut nodes, 0).unwrap();
    let packet = large_packet();
    nodes[0].send_packet(forward, &packet, 8, None, 1).unwrap();
    pump(&mut nodes, 1).unwrap();
    assert_eq!(nodes[2].receive_ip().unwrap().packet, packet);

    // The Relay's actual forwarded frame is the only evidence for its outgoing leg.
    let sent = nodes[1].transports.pmtu_sent.back().unwrap();
    let remote = sent.key.endpoint.address;
    let quote = sent.quote;
    nodes[1].apply_udp_error(
        0,
        native::MeshUdpError::PacketTooBig {
            remote,
            mtu: 1278,
            quote,
        },
        None,
        2,
    );
    assert_eq!(nodes[1].next_hop_budget(ids[2], 2).unwrap(), 1250);
    assert_eq!(nodes[0].next_hop_budget(ids[1], 2).unwrap(), 1472);
    assert_eq!(
        nodes[0]
            .send_packet(forward, &packet, 8, None, 2)
            .unwrap()
            .len(),
        1
    );
    assert_eq!(
        nodes[2]
            .send_packet(reverse, &packet, 8, None, 2)
            .unwrap()
            .len(),
        1
    );
    pump(&mut nodes, 2).unwrap();
    assert!(nodes[2].receive_ip().is_none());
    assert_eq!(nodes[0].receive_ip().unwrap().packet, packet);
    assert_eq!(
        nodes[1].stats.drop_reasons.get("PATH_MTU_EXCEEDED"),
        Some(&1)
    );

    let conservative = nodes[0].install(ids, 60, WALL, 3).unwrap();
    pump(&mut nodes, 3).unwrap();
    assert_eq!(
        nodes[0]
            .send_packet(conservative, &packet, 8, None, 3)
            .unwrap()
            .len(),
        2
    );
    pump(&mut nodes, 3).unwrap();
    assert_eq!(nodes[2].receive_ip().unwrap().packet, packet);
}

#[test]
fn udp_mtu_below_floor_transfers_or_fails_without_changing_the_contract() {
    let mut nodes = setup_hop(2, &[(0, 1)], true).unwrap();
    session(&mut nodes, 0, 1, 0).unwrap();
    let path = crate::experiment::path(&mut nodes, &[0, 1], 0).unwrap();
    let peer = nodes[1].id();
    let packet = large_packet();
    let v4 = nodes[0].ready_data_endpoint(peer, 0, Some(false)).unwrap();
    let key = nodes[0].udp_pmtu_key(peer, v4, 0).unwrap();
    nodes[0].lower_udp_pmtu(key, bee_wire::DATA_FRAME_MIN - 1, 0);
    let v6 = nodes[0].ready_data_endpoint(peer, 0, None).unwrap();
    assert!(v6.address.is_ipv6());
    let frames = nodes[0].send_packet(path, &packet, 8, None, 0).unwrap();
    assert_eq!(frames[0].len(), bee_wire::DATA_FRAME_MIN);
    pump(&mut nodes, 0).unwrap();
    let delivered = nodes[1].receive_ip().unwrap();
    assert_eq!(delivered.packet, packet);
    assert_eq!(delivered.socket, 1);

    let key = nodes[0].udp_pmtu_key(peer, v6, 1).unwrap();
    nodes[0].lower_udp_pmtu(key, bee_wire::DATA_FRAME_MIN - 1, 1);
    assert!(matches!(
        nodes[0].send_packet(path, &packet, 8, None, 1),
        Err(Error::Invalid("MTU_TOO_SMALL"))
    ));
    let hops = nodes.iter().map(Node::id).collect();
    assert!(matches!(
        nodes[0].install(hops, 60, WALL, 1),
        Err(Error::Invalid("MTU_TOO_SMALL"))
    ));
}
