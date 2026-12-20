//! Isolated real Mesh sockets and attributed PMTU evidence; no public network experiments.
use crate::{
    Endpoint, Node,
    experiment::{WALL, pump, session, setup_hop},
    native,
    neighbor_transports::{Dplpmtud, PmtuPhase, PmtuPurpose},
    telemetry::DropReason,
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

fn confirmed_pmtu(node: &mut Node, peer: bee_core::NodeId, endpoint: Endpoint, mtu: u16, now: u64) {
    let key = node
        .udp_pmtu_key(peer, endpoint, now)
        .expect("validated transport for PMTU");
    let mut state = Dplpmtud::new(key, 1472, now);
    state.confirmed = Some((mtu, u64::MAX));
    state.high = mtu;
    state.hard_high = 1472;
    state.phase = PmtuPhase::SearchComplete;
    node.transports.pmtu_egress.remove(&(peer, endpoint));
    node.transports.pmtud.insert((peer, endpoint), state);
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
    let remote = nodes[1].addresses().unwrap()[0];
    let peer = nodes[1].id();
    confirmed_pmtu(
        &mut nodes[0],
        peer,
        Endpoint {
            address: remote,
            socket: 0,
            tcp: false,
        },
        1200,
        0,
    );
    let path = crate::experiment::path(&mut nodes, &[0, 1], 0).unwrap();
    assert!(
        matches!(nodes[0].send_packet(path, &large_packet(), 8, None, 0), Err(Error::Io(error)) if error.raw_os_error() == Some(libc::EMSGSIZE))
    );
    assert!(matches!(
        nodes[0].send_packet(path, &large_packet(), 8, None, 1),
        Err(Error::Transport(bee_core::TransportError::MtuTooSmall))
    ));
}

#[test]
#[ignore = "requires owned user/net namespace with loopback MTU 1280"]
fn kernel_emsgsize_is_propagated_without_success_accounting() {
    assert_owned_netns();
    emsgsize_case(|_| {});
}

fn emsgsize_case(restrict: impl FnOnce(&UdpSocket)) {
    let first = bee_core::identity::Identity::generate().unwrap();
    let second = bee_core::identity::Identity::generate().unwrap();
    let mut trust = bee_core::identity::Trust::new(bee_core::identity::network_id(&first.public()));
    trust.add(first.public(), true, true);
    trust.add(second.public(), true, true);
    let binds = ["[::1]:0".parse().unwrap()];
    let mut nodes = vec![
        Node::bind(first, trust.clone(), &binds).unwrap(),
        Node::bind(second, trust, &binds).unwrap(),
    ];
    let ids: Vec<_> = nodes.iter().map(Node::id).collect();
    let addresses: Vec<_> = nodes.iter().map(|node| node.addresses().unwrap()).collect();
    for (a, b) in [(0, 1), (1, 0)] {
        nodes[a].add_peer(ids[b], addresses[b].clone()).unwrap();
        nodes[a].set_route(ids[b], ids[b]).unwrap();
        nodes[a].probe_all(WALL, 0).unwrap();
    }
    pump(&mut nodes, 0).unwrap();
    nodes[0].begin_neighbor(ids[1], WALL, 0).unwrap();
    pump(&mut nodes, 0).unwrap();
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
    pump(&mut nodes, 16_000).unwrap();
    pump(&mut nodes, 17_000).unwrap();
    for (a, b) in [(0, 1), (1, 0)] {
        for (socket, &remote) in addresses[b].iter().enumerate() {
            confirmed_pmtu(
                &mut nodes[a],
                ids[b],
                Endpoint {
                    address: remote,
                    socket,
                    tcp: false,
                },
                1452,
                17_000,
            );
        }
    }
    let path = nodes[0]
        .install_with_budget(ids, 60, 1452, WALL + 17, 17_000)
        .unwrap();
    pump(&mut nodes, 17_000).unwrap();
    assert!(nodes[0].is_active(path, 17_000));
    restrict(&nodes[0].transports.sockets[0]);
    let packet = large_packet();
    let before = (
        nodes[0].stats.sent_data,
        nodes[0].stats.wire_sent_data,
        nodes[0].stats.udp_sent_frames,
    );
    let result = nodes[0].send_packet(path, &packet, 8, Some(true), 17_000);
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
    pump(&mut nodes, 17_000).unwrap();
    assert!(nodes[1].receive_ip().is_none());
    assert_eq!(
        nodes[0]
            .outbound_budget(
                nodes[1].id(),
                nodes[0]
                    .ready_data_endpoint(nodes[1].id(), 17_000, Some(true))
                    .unwrap(),
                17_000
            )
            .unwrap(),
        1200
    );
    pump(&mut nodes, 18_000).unwrap();
    // The old READY path still works, but no new frame may exceed the attributed 1232B limit.
    // The failed send burned its Counter; packetizing again must never reuse nonce zero.
    let frames = nodes[0]
        .send_packet(path, &packet, 8, Some(true), 18_000)
        .unwrap();
    assert_eq!(frames.iter().map(Vec::len).collect::<Vec<_>>(), [1232, 160]);
    assert_eq!(bee_wire::DataHeader::decode(&frames[0]).unwrap().counter, 1);
    assert_eq!(bee_wire::DataHeader::decode(&frames[1]).unwrap().counter, 2);
    pump(&mut nodes, 18_000).unwrap();
    assert_eq!(nodes[1].receive_ip().unwrap().packet, packet);
}

fn three_node_path(frame_budget: u16) -> (Vec<Node>, [bee_core::NodeId; 3], bee_core::PathId) {
    let mut nodes = setup_hop(3, &[(0, 1), (1, 2)], false).unwrap();
    let ids = [nodes[0].id(), nodes[1].id(), nodes[2].id()];
    for (a, b) in [(0, 1), (1, 0), (1, 2), (2, 1)] {
        let remote = nodes[b].addresses().unwrap()[0];
        nodes[a].set_transport_mtu(ids[b], 0, remote, 1500).unwrap();
    }
    session(&mut nodes, 0, 2, 0).unwrap();
    pump(&mut nodes, 1_000).unwrap();
    let path = nodes[0]
        .install_with_budget(ids.to_vec(), 60, frame_budget, WALL + 1, 1_000)
        .unwrap();
    pump(&mut nodes, 1_000).unwrap();
    assert!(nodes[0].is_active(path, 1_000));
    let endpoint = nodes[0].ready_data_endpoint(ids[1], 1_000, None).unwrap();
    assert_eq!(
        nodes[0].outbound_budget(ids[1], endpoint, 1_000).unwrap(),
        1472
    );
    assert_eq!(
        nodes[0]
            .path_runtime
            .paths
            .route(path, 1)
            .unwrap()
            .frame_budget,
        frame_budget
    );
    (nodes, ids, path)
}

fn wide_three_node_path() -> (Vec<Node>, [bee_core::NodeId; 3], bee_core::PathId) {
    three_node_path(1452)
}

fn sign_refresh(
    nodes: &mut [Node],
    ids: [bee_core::NodeId; 3],
    path: bee_core::PathId,
    now: u64,
    transmit: bool,
) -> [u8; 16] {
    let payload = bee_core::control::Payload::Refresh {
        path,
        generation: 1,
        lease: 60,
    };
    let packet = nodes[0]
        .sign_packet(ids[1], ids[2], &payload, WALL + now / 1000, now, None)
        .unwrap();
    let envelope =
        bee_core::control::Envelope::decode(&packet.bytes, &nodes[0].trust, WALL + now / 1000)
            .unwrap();
    assert_eq!(envelope.origin, ids[0]);
    assert!(
        matches!(envelope.payload, bee_core::control::Payload::Refresh { path: p, generation: 1, .. } if p == path)
    );
    assert_ne!(envelope.id, [0; 16]);
    let id = envelope.id;
    if transmit {
        nodes[0].transmit(&packet, now).unwrap();
    }
    id
}

fn send_capacity_report(
    nodes: &mut [Node],
    sender: usize,
    recipient: bee_core::NodeId,
    path: bee_core::PathId,
    capacity: u16,
    reference: [u8; 16],
    now: u64,
) {
    let payload = bee_core::control::Payload::PathMtuReport {
        path,
        generation: 1,
        capacity,
        reference,
    };
    let packet = nodes[sender]
        .sign_packet(recipient, recipient, &payload, WALL + now / 1000, now, None)
        .unwrap();
    nodes[sender].transmit(&packet, now).unwrap();
}

#[test]
fn downstream_capacity_controls_real_packetization_until_expiry() {
    use bee_path::Capacity;

    let (mut nodes, ids, path) = wide_three_node_path();
    let reference = sign_refresh(&mut nodes, ids, path, 1_000, false);
    send_capacity_report(&mut nodes, 1, ids[0], path, 1472, reference, 1_000);
    pump(&mut nodes, 1_000).unwrap();
    let route = nodes[0].path_runtime.paths.route(path, 1).unwrap();
    let endpoint = nodes[0].ready_data_endpoint(ids[1], 1_000, None).unwrap();
    assert_eq!(
        nodes[0].path_runtime.paths.remote_capacity(path, 1, 1_000),
        Some(Capacity::Bytes(1472))
    );
    assert_eq!(
        nodes[0]
            .effective_frame_budget(path, route, endpoint, 1_000)
            .unwrap(),
        1452
    );
    let packet = large_packet();
    let initial = nodes[0].send_packet(path, &packet, 8, None, 1_000).unwrap();
    assert_eq!(initial.len(), 1);
    pump(&mut nodes, 1_000).unwrap();
    assert_eq!(nodes[2].receive_ip().unwrap().packet, packet);

    // 为新的已签发轮次设置短有效期，零引用下调不能延长该期限。
    let reference = sign_refresh(&mut nodes, ids, path, 1_001, false);
    let payload = bee_core::control::Payload::PathMtuReport {
        path,
        generation: 1,
        capacity: 1472,
        reference,
    };
    let report = nodes[1]
        .sign_packet(ids[0], ids[0], &payload, WALL + 1, 1_001, None)
        .unwrap();
    let sequence = bee_core::control::Envelope::decode(&report.bytes, &nodes[0].trust, WALL + 1)
        .unwrap()
        .sequence;
    assert!(
        nodes[0]
            .path_runtime
            .paths
            .record_remote_capacity(
                bee_path::TerminalReport {
                    path,
                    generation: 1,
                    capacity: 1472,
                    reference,
                },
                ids[1],
                1_100,
                sequence,
                1_001,
            )
            .unwrap()
    );
    // 中继签名的异步报告实际经过 UDP 和控制消息验证。
    send_capacity_report(&mut nodes, 1, ids[0], path, 1200, [0; 16], 1_001);
    pump(&mut nodes, 1_001).unwrap();
    assert_eq!(
        nodes[0].path_runtime.paths.remote_capacity(path, 1, 1_001),
        Some(Capacity::Bytes(1200))
    );
    assert!(matches!(
        nodes[0].send_ip(path, &packet, 8, None, 1_099),
        Err(Error::Transport(bee_core::TransportError::MtuTooSmall))
    ));
    let frames = nodes[0].send_packet(path, &packet, 8, None, 1_099).unwrap();
    assert!(frames.len() > 1);
    assert!(frames.iter().all(|frame| frame.len() <= 1200));
    pump(&mut nodes, 1_099).unwrap();
    assert_eq!(nodes[2].receive_ip().unwrap().packet, packet);
    assert!(nodes[2].receive_ip().is_none());

    assert_eq!(
        nodes[0].path_runtime.paths.remote_capacity(path, 1, 1_100),
        None
    );
    let restored = nodes[0].send_ip(path, &packet, 8, None, 1_100).unwrap();
    assert_eq!(restored.len(), initial[0].len());
    pump(&mut nodes, 1_100).unwrap();
    assert_eq!(nodes[2].receive_ip().unwrap().packet, packet);

    assert!(
        nodes[0]
            .path_runtime
            .paths
            .record_remote_capacity(
                bee_path::TerminalReport {
                    path,
                    generation: 1,
                    capacity: 0,
                    reference: [0; 16],
                },
                ids[1],
                2_000,
                u64::MAX,
                1_101,
            )
            .unwrap()
    );
    let before = (nodes[0].stats.sent_data, nodes[0].stats.udp_sent_frames);
    let small = crate::experiment::ipv4(b"mtu");
    assert!(matches!(
        nodes[0].send_ip(path, &small, 8, None, 1_101),
        Err(Error::Transport(bee_core::TransportError::MtuTooSmall))
    ));
    assert!(matches!(
        nodes[0].send_packet(path, &small, 8, None, 1_101),
        Err(Error::Transport(bee_core::TransportError::MtuTooSmall))
    ));
    assert_eq!(
        (nodes[0].stats.sent_data, nodes[0].stats.udp_sent_frames),
        before
    );
    pump(&mut nodes, 1_101).unwrap();
    assert!(nodes[2].receive_ip().is_none());
}

#[cfg(target_os = "linux")]
#[test]
fn effective_frame_budget_uses_the_selected_first_hop_limit() {
    use bee_path::Capacity;

    let (mut nodes, ids, path) = wide_three_node_path();
    let reference = sign_refresh(&mut nodes, ids, path, 1_000, false);
    send_capacity_report(&mut nodes, 1, ids[0], path, 1472, reference, 1_000);
    pump(&mut nodes, 1_000).unwrap();
    let route = nodes[0].path_runtime.paths.route(path, 1).unwrap();
    let endpoint = nodes[0].ready_data_endpoint(ids[1], 1_000, None).unwrap();
    assert_eq!(
        nodes[0].path_runtime.paths.remote_capacity(path, 1, 1_000),
        Some(Capacity::Bytes(1472))
    );
    let key = nodes[0].udp_pmtu_key(ids[1], endpoint, 1_001).unwrap();
    nodes[0].lower_udp_pmtu(key, 1200, 1_001);
    assert_eq!(
        nodes[0].outbound_budget(ids[1], endpoint, 1_001).unwrap(),
        1200
    );
    assert_eq!(
        nodes[0]
            .effective_frame_budget(path, route, endpoint, 1_001)
            .unwrap(),
        1200
    );
}

#[cfg(target_os = "linux")]
#[test]
fn relay_advertises_narrow_local_egress_to_wide_upstream() {
    use bee_path::Capacity;

    let (mut nodes, ids, path) = wide_three_node_path();
    let endpoint = nodes[1].ready_data_endpoint(ids[2], 1_001, None).unwrap();
    let key = nodes[1].udp_pmtu_key(ids[2], endpoint, 1_001).unwrap();
    nodes[1].lower_udp_pmtu(key, 1200, 1_001);
    assert_eq!(
        nodes[1].outbound_budget(ids[2], endpoint, 1_001).unwrap(),
        1200
    );
    // 源端真实发送 REFRESH，终点与中继分别签发本轮容量报告。
    let reference = sign_refresh(&mut nodes, ids, path, 1_001, true);
    pump(&mut nodes, 1_001).unwrap();
    let terminal = &nodes[2];
    assert!(
        terminal
            .responses
            .values()
            .flat_map(|r| &r.output)
            .any(|packet| {
                bee_core::control::Envelope::decode(&packet.bytes, &terminal.trust, WALL + 1)
                    .is_ok_and(|envelope| {
                        envelope.origin == ids[2]
                            && envelope.recipient == ids[1]
                            && matches!(
                                envelope.payload,
                                bee_core::control::Payload::PathMtuReport {
                                    path: report_path,
                                    generation: 1,
                                    capacity: 1472,
                                    reference: report_reference,
                                } if report_path == path && report_reference == reference
                            )
                    })
            })
    );
    assert_eq!(
        nodes[1].path_runtime.paths.remote_capacity(path, 1, 1_001),
        Some(Capacity::Bytes(1472))
    );
    assert_eq!(
        nodes[0].path_runtime.paths.remote_capacity(path, 1, 1_001),
        Some(Capacity::Bytes(1200))
    );
    let packet = large_packet();
    let frames = nodes[0].send_packet(path, &packet, 8, None, 1_001).unwrap();
    assert!(frames.len() > 1);
    assert!(frames.iter().all(|frame| frame.len() <= 1200));
    pump(&mut nodes, 1_001).unwrap();
    assert_eq!(nodes[2].receive_ip().unwrap().packet, packet);
}

fn cached_capacity_report(
    node: &Node,
    path: bee_core::PathId,
    capacity: u16,
    reference: [u8; 16],
) -> bool {
    node.responses
        .values()
        .flat_map(|r| &r.output)
        .any(|packet| {
            bee_core::control::Envelope::decode(&packet.bytes, &node.trust, WALL + 1).is_ok_and(
                |envelope| {
                    envelope.origin == node.id()
                        && matches!(
                            envelope.payload,
                            bee_core::control::Payload::PathMtuReport {
                                path: report_path,
                                generation: 1,
                                capacity: report_capacity,
                                reference: report_reference,
                            } if report_path == path
                                && report_capacity == capacity
                                && report_reference == reference
                        )
                },
            )
        })
}

#[test]
fn relay_waits_for_each_refresh_and_enforces_downstream_reduction() {
    use bee_path::Capacity;

    let (mut nodes, ids, path) = wide_three_node_path();
    let first = sign_refresh(&mut nodes, ids, path, 1_001, true);
    pump(&mut nodes, 1_001).unwrap();
    assert!(cached_capacity_report(&nodes[2], path, 1472, first));
    assert_eq!(
        nodes[1].path_runtime.paths.remote_capacity(path, 1, 1_001),
        Some(Capacity::Bytes(1472))
    );
    assert_eq!(
        nodes[0].path_runtime.paths.remote_capacity(path, 1, 1_001),
        Some(Capacity::Bytes(1472))
    );

    // 只让中继处理第二轮，终点尚未处理该 REFRESH。
    let second = sign_refresh(&mut nodes, ids, path, 1_002, true);
    assert_ne!(first, second);
    nodes[1].poll(WALL + 1, 1_002).unwrap();
    assert!(!cached_capacity_report(&nodes[1], path, 1472, second));
    nodes[0].poll(WALL + 1, 1_002).unwrap();
    assert_eq!(
        nodes[0].path_runtime.paths.remote_capacity(path, 1, 1_002),
        Some(Capacity::Bytes(1472))
    );
    assert!(!cached_capacity_report(&nodes[2], path, 1472, second));
    nodes[2].poll(WALL + 1, 1_002).unwrap();
    assert!(cached_capacity_report(&nodes[2], path, 1472, second));
    nodes[1].poll(WALL + 1, 1_002).unwrap();
    assert!(cached_capacity_report(&nodes[1], path, 1472, second));
    nodes[0].poll(WALL + 1, 1_002).unwrap();
    assert_eq!(
        nodes[0].path_runtime.paths.remote_capacity(path, 1, 1_002),
        Some(Capacity::Bytes(1472))
    );

    // 终点异步下调；源端暂不读取通知，数据仍按旧预算到达中继。
    send_capacity_report(&mut nodes, 2, ids[1], path, 1200, [0; 16], 1_003);
    nodes[1].poll(WALL + 1, 1_003).unwrap();
    assert_eq!(
        nodes[1].path_runtime.paths.remote_capacity(path, 1, 1_003),
        Some(Capacity::Bytes(1200))
    );
    assert!(cached_capacity_report(&nodes[1], path, 1200, [0; 16]));
    assert!(!cached_capacity_report(&nodes[1], path, 1200, second));
    assert_eq!(
        nodes[0].path_runtime.paths.remote_capacity(path, 1, 1_003),
        Some(Capacity::Bytes(1472))
    );
    let large = large_packet();
    let small = crate::experiment::ipv4(b"relay mtu");
    assert_eq!(
        nodes[0]
            .send_packet(path, &large, 8, None, 1_003)
            .unwrap()
            .len(),
        1
    );
    nodes[0].send_ip(path, &small, 8, None, 1_003).unwrap();
    let before = nodes[1].stats.forwarded;
    let rejected = nodes[1]
        .stats
        .drop_reasons
        .get(&DropReason::Transport)
        .copied()
        .unwrap_or(0);
    nodes[1].poll(WALL + 1, 1_003).unwrap();
    assert_eq!(nodes[1].stats.forwarded, before + 1);
    assert_eq!(
        nodes[1]
            .stats
            .drop_reasons
            .get(&DropReason::Transport)
            .copied()
            .unwrap_or(0),
        rejected + 1
    );
    nodes[2].poll(WALL + 1, 1_003).unwrap();
    assert_eq!(nodes[2].receive_ip().unwrap().packet, small);
    assert!(nodes[2].receive_ip().is_none());
    nodes[0].poll(WALL + 1, 1_003).unwrap();
    assert_eq!(
        nodes[0].path_runtime.paths.remote_capacity(path, 1, 1_003),
        Some(Capacity::Bytes(1200))
    );
}

#[test]
fn relay_sends_async_reduction_with_matching_refresh_report() {
    use bee_path::Capacity;

    let (mut nodes, ids, path) = wide_three_node_path();
    let first = sign_refresh(&mut nodes, ids, path, 1_001, true);
    pump(&mut nodes, 1_001).unwrap();
    assert!(cached_capacity_report(&nodes[2], path, 1472, first));
    assert_eq!(
        nodes[0].path_runtime.paths.remote_capacity(path, 1, 1_001),
        Some(Capacity::Bytes(1472))
    );
    let second = sign_refresh(&mut nodes, ids, path, 1_002, true);
    nodes[1].poll(WALL + 1, 1_002).unwrap();
    assert!(!cached_capacity_report(&nodes[1], path, 1472, second));
    // 终点签名的本轮下调模拟接收端容量变化。
    send_capacity_report(&mut nodes, 2, ids[1], path, 1200, second, 1_002);
    nodes[1].poll(WALL + 1, 1_002).unwrap();
    assert_eq!(
        nodes[1].path_runtime.paths.remote_capacity(path, 1, 1_002),
        Some(Capacity::Bytes(1200))
    );
    assert!(cached_capacity_report(&nodes[1], path, 1200, second));
    assert!(cached_capacity_report(&nodes[1], path, 1200, [0; 16]));
    nodes[0].poll(WALL + 1, 1_002).unwrap();
    assert_eq!(
        nodes[0].path_runtime.paths.remote_capacity(path, 1, 1_002),
        Some(Capacity::Bytes(1200))
    );
}

#[cfg(target_os = "linux")]
#[test]
fn relay_async_reduction_compares_with_last_advertised_capacity() {
    use bee_core::control::{Envelope, Payload};
    use bee_path::Capacity;

    let (mut nodes, ids, path) = wide_three_node_path();
    let first = sign_refresh(&mut nodes, ids, path, 1_001, true);
    pump(&mut nodes, 1_001).unwrap();
    assert!(cached_capacity_report(&nodes[1], path, 1472, first));
    assert_eq!(
        nodes[0].path_runtime.paths.remote_capacity(path, 1, 1_001),
        Some(Capacity::Bytes(1472))
    );
    let endpoint = nodes[1].ready_data_endpoint(ids[2], 1_002, None).unwrap();
    let key = nodes[1].udp_pmtu_key(ids[2], endpoint, 1_002).unwrap();
    nodes[1].lower_udp_pmtu(key, 1200, 1_002);
    assert_eq!(
        nodes[1].outbound_budget(ids[2], endpoint, 1_002).unwrap(),
        1200
    );

    // 按签名消息 ID 去重，缓存里的重复回复不会被当成新的通告。
    let advertised = |node: &Node| -> std::collections::BTreeSet<bee_core::PathId> {
        node.responses
            .values()
            .flat_map(|response| &response.output)
            .filter_map(|packet| {
                let envelope = Envelope::decode(&packet.bytes, &node.trust, WALL + 1).ok()?;
                (envelope.origin == ids[1]
                    && envelope.recipient == ids[0]
                    && matches!(
                        envelope.payload,
                        Payload::PathMtuReport {
                            path: report_path,
                            generation: 1,
                            capacity: 1200,
                            reference,
                        } if report_path == path && reference == [0; 16]
                    ))
                .then_some(envelope.id)
            })
            .collect()
    };
    let before = advertised(&nodes[1]);
    send_capacity_report(&mut nodes, 2, ids[1], path, 1400, [0; 16], 1_002);
    nodes[1].poll(WALL + 1, 1_002).unwrap();
    assert_eq!(
        nodes[1].path_runtime.paths.remote_capacity(path, 1, 1_002),
        Some(Capacity::Bytes(1400))
    );
    let after = advertised(&nodes[1]);
    assert_eq!(after.difference(&before).count(), 1);
    nodes[0].poll(WALL + 1, 1_002).unwrap();
    assert_eq!(
        nodes[0].path_runtime.paths.remote_capacity(path, 1, 1_002),
        Some(Capacity::Bytes(1200))
    );
    send_capacity_report(&mut nodes, 2, ids[1], path, 1300, [0; 16], 1_003);
    nodes[1].poll(WALL + 1, 1_003).unwrap();
    assert_eq!(
        nodes[1].path_runtime.paths.remote_capacity(path, 1, 1_003),
        Some(Capacity::Bytes(1300))
    );
    assert_eq!(advertised(&nodes[1]), after);
}

#[cfg(target_os = "linux")]
#[test]
fn relay_rechecks_pending_commit_after_egress_budget_shrinks() {
    use bee_core::control::Payload;
    use bee_path::Phase;

    let (mut nodes, ids, old) = three_node_path(1200);
    assert!(nodes[0].is_active(old, 1_000));
    assert_eq!(
        nodes[0]
            .path_runtime
            .paths
            .route(old, 1)
            .unwrap()
            .frame_budget,
        1200
    );

    let candidate = nodes[0]
        .install_with_budget(ids.to_vec(), 60, 1452, WALL + 1, 1_001)
        .unwrap();
    nodes[1].poll(WALL + 1, 1_001).unwrap();
    assert_eq!(
        nodes[1].path_runtime.paths.phase(candidate),
        Some(Phase::Pending)
    );
    nodes[2].poll(WALL + 1, 1_001).unwrap();
    nodes[1].poll(WALL + 1, 1_001).unwrap();
    assert!(
        nodes[1]
            .path_runtime
            .paths
            .labels
            .bindings()
            .any(|(_, binding)| binding.path == candidate)
    );
    nodes[0].poll(WALL + 1, 1_001).unwrap();
    assert_eq!(
        nodes[1].path_runtime.paths.phase(candidate),
        Some(Phase::Pending)
    );
    assert!(nodes[0].pending.values().any(|pending| {
        bee_wire::envelope::SignedFrame::decode(
            &pending.packet.bytes,
            bee_wire::envelope::STREAM_MAX,
        )
        .ok()
        .and_then(|frame| Payload::decode(frame.header.message_type, frame.payload).ok())
        .is_some_and(|payload| {
            matches!(payload, Payload::Commit { path, generation: 1 } if path == candidate)
        })
    }));

    // REQUEST 已被接纳，COMMIT 尚在中继的接收队列。
    let endpoint = nodes[1].ready_data_endpoint(ids[2], 1_002, None).unwrap();
    let key = nodes[1].udp_pmtu_key(ids[2], endpoint, 1_002).unwrap();
    nodes[1].lower_udp_pmtu(key, 1200, 1_002);
    assert_eq!(
        nodes[1].outbound_budget(ids[2], endpoint, 1_002).unwrap(),
        1200
    );
    let rejected = nodes[1]
        .stats
        .drop_reasons
        .get(&DropReason::Transport)
        .copied()
        .unwrap_or(0);
    nodes[1].poll(WALL + 1, 1_002).unwrap();
    assert_eq!(
        nodes[1]
            .stats
            .drop_reasons
            .get(&DropReason::Transport)
            .copied(),
        Some(rejected + 1)
    );
    assert_ne!(
        nodes[1].path_runtime.paths.phase(candidate),
        Some(Phase::Active)
    );
    assert!(!nodes[0].is_active(candidate, 1_002));
    assert_ne!(
        nodes[2].path_runtime.paths.phase(candidate),
        Some(Phase::Active)
    );

    let packet = crate::experiment::ipv4(b"existing path");
    nodes[0].send_ip(old, &packet, 8, None, 1_002).unwrap();
    pump(&mut nodes, 1_002).unwrap();
    assert_eq!(nodes[2].receive_ip().unwrap().packet, packet);
    assert!(!nodes[0].is_active(candidate, 1_002));
    assert_ne!(
        nodes[1].path_runtime.paths.phase(candidate),
        Some(Phase::Active)
    );
    assert!(nodes[0].is_active(old, 1_002));
}

#[test]
fn pmtu_search_stops_after_three_consecutive_failures() {
    let nodes = setup_hop(2, &[(0, 1)], false).unwrap();
    let peer = nodes[1].id();
    let endpoint = nodes[0].ready_data_endpoint(peer, 0, None).unwrap();
    let key = nodes[0].udp_pmtu_key(peer, endpoint, 0).unwrap();
    let mut state = Dplpmtud::new(key, 1472, 0);
    state.sent([1; 16], 1200, PmtuPurpose::Base, 0);
    assert!(state.ack([1; 16], 1200, 1));
    state.sent([2; 16], 1472, PmtuPurpose::Search, 1_001);
    assert_eq!(
        state.intent(17_001, 1472),
        Some((1472, PmtuPurpose::Search))
    );
    state.sent([3; 16], 1472, PmtuPurpose::Search, 17_001);
    assert_eq!(
        state.intent(33_001, 1472),
        Some((1200, PmtuPurpose::Confirm))
    );
    assert_eq!(state.high, 1471);
    state.sent([4; 16], 1200, PmtuPurpose::Confirm, 33_001);
    assert_eq!(
        state.intent(49_001, 1472),
        Some((1200, PmtuPurpose::Confirm))
    );
    state.sent([5; 16], 1200, PmtuPurpose::Confirm, 49_001);
    assert!(state.ack([5; 16], 1200, 49_002));
    assert_eq!(
        state.intent(50_002, 1472),
        Some((1336, PmtuPurpose::Search))
    );
    state.sent([6; 16], 1336, PmtuPurpose::Search, 50_002);
    assert_eq!(state.intent(66_002, 1472), None);
    assert_eq!(state.high, 1335);
    assert_eq!(state.phase, PmtuPhase::SearchComplete);
    assert_eq!(state.confirmed.map(|value| value.0), Some(1200));
    assert_eq!(state.raise_at, 666_002);
    for now in (90_000..=650_000).step_by(40_000) {
        assert_eq!(state.intent(now, 1472), Some((1200, PmtuPurpose::Confirm)));
        state.sent([7; 16], 1200, PmtuPurpose::Confirm, now);
        assert!(state.ack([7; 16], 1200, now + 1));
    }
    assert_eq!(state.intent(666_001, 1472), None);
    assert_eq!(
        state.intent(666_002, 1472),
        Some((1472, PmtuPurpose::Search))
    );
}

#[test]
fn pmtu_midpoint_success_clears_failures_and_continues_search() {
    let nodes = setup_hop(2, &[(0, 1)], false).unwrap();
    let peer = nodes[1].id();
    let endpoint = nodes[0].ready_data_endpoint(peer, 0, None).unwrap();
    let key = nodes[0].udp_pmtu_key(peer, endpoint, 0).unwrap();
    let mut state = Dplpmtud::new(key, 1472, 0);
    state.sent([1; 16], 1200, PmtuPurpose::Base, 0);
    assert!(state.ack([1; 16], 1200, 1));
    state.sent([2; 16], 1472, PmtuPurpose::Search, 1_001);
    assert_eq!(
        state.intent(17_001, 1472),
        Some((1472, PmtuPurpose::Search))
    );
    state.sent([3; 16], 1472, PmtuPurpose::Search, 17_001);
    assert_eq!(
        state.intent(33_001, 1472),
        Some((1200, PmtuPurpose::Confirm))
    );
    assert_eq!(state.high, 1471);
    state.sent([4; 16], 1200, PmtuPurpose::Confirm, 33_001);
    assert!(state.ack([4; 16], 1200, 33_002));
    assert_eq!(
        state.intent(34_002, 1472),
        Some((1336, PmtuPurpose::Search))
    );
    assert_eq!(state.failures, 2);
    assert_eq!(
        state.intent(34_002, 1472),
        Some((1336, PmtuPurpose::Search))
    );
    assert_eq!(state.failures, 2);
    state.sent([5; 16], 1336, PmtuPurpose::Search, 34_002);
    assert!(state.ack([5; 16], 1336, 34_003));
    assert_eq!(state.failures, 0);
    assert_eq!(state.confirmed.map(|value| value.0), Some(1336));
    assert_eq!(
        state.intent(35_003, 1472),
        Some((1404, PmtuPurpose::Search))
    );

    let mut narrow = Dplpmtud::new(key, 1201, 0);
    narrow.sent([1; 16], 1200, PmtuPurpose::Base, 0);
    assert!(narrow.ack([1; 16], 1200, 1));
    narrow.sent([2; 16], 1201, PmtuPurpose::Search, 1_001);
    assert_eq!(
        narrow.intent(17_001, 1201),
        Some((1201, PmtuPurpose::Search))
    );
    narrow.sent([3; 16], 1201, PmtuPurpose::Search, 17_001);
    assert_eq!(
        narrow.intent(33_001, 1201),
        Some((1200, PmtuPurpose::Confirm))
    );
    narrow.sent([4; 16], 1200, PmtuPurpose::Confirm, 33_001);
    assert!(narrow.ack([4; 16], 1200, 33_002));
    assert_eq!(
        narrow.intent(34_002, 1201),
        Some((1201, PmtuPurpose::Search))
    );
    narrow.sent([5; 16], 1201, PmtuPurpose::Search, 34_002);
    assert_eq!(narrow.intent(50_002, 1201), None);
    assert_eq!(narrow.high, 1200);
    assert_eq!(narrow.phase, PmtuPhase::SearchComplete);
    assert_eq!(narrow.confirmed.map(|value| value.0), Some(1200));
}

#[test]
fn pmtu_failed_confirmation_discards_suspended_search() {
    let nodes = setup_hop(2, &[(0, 1)], false).unwrap();
    let peer = nodes[1].id();
    let endpoint = nodes[0].ready_data_endpoint(peer, 0, None).unwrap();
    let key = nodes[0].udp_pmtu_key(peer, endpoint, 0).unwrap();
    let mut state = Dplpmtud::new(key, 1472, 0);
    state.sent([1; 16], 1200, PmtuPurpose::Base, 0);
    assert!(state.ack([1; 16], 1200, 1));
    state.sent([2; 16], 1472, PmtuPurpose::Search, 1_001);
    assert_eq!(
        state.intent(17_001, 1472),
        Some((1472, PmtuPurpose::Search))
    );
    state.sent([3; 16], 1472, PmtuPurpose::Search, 17_001);
    assert_eq!(
        state.intent(33_001, 1472),
        Some((1200, PmtuPurpose::Confirm))
    );
    state.sent([4; 16], 1200, PmtuPurpose::Confirm, 33_001);
    assert_eq!(
        state.intent(49_001, 1472),
        Some((1200, PmtuPurpose::Confirm))
    );
    state.sent([5; 16], 1200, PmtuPurpose::Confirm, 49_001);
    assert_eq!(
        state.intent(65_001, 1472),
        Some((1200, PmtuPurpose::Confirm))
    );
    state.sent([6; 16], 1200, PmtuPurpose::Confirm, 65_001);
    assert_eq!(state.intent(81_001, 1472), Some((1200, PmtuPurpose::Base)));
    assert_eq!(state.confirmed, None);
    assert_eq!(state.failures, 0);
    assert!(!state.ack([3; 16], 1472, 81_002));
}

#[test]
fn pmtu_limits_cancel_only_incompatible_work_and_never_restore_old_acks() {
    let nodes = setup_hop(2, &[(0, 1)], false).unwrap();
    let peer = nodes[1].id();
    let endpoint = nodes[0].ready_data_endpoint(peer, 0, None).unwrap();
    let key = nodes[0].udp_pmtu_key(peer, endpoint, 0).unwrap();
    for cap in [1199, 1250, 1300, 1400] {
        let mut state = Dplpmtud::new(key, 1472, 0);
        state.sent([1; 16], 1300, PmtuPurpose::Search, 0);
        assert!(state.ack([1; 16], 1300, 1));
        state.sent([2; 16], 1472, PmtuPurpose::Search, 1_001);
        state.sync_bounds(1472, cap, 2_000);
        assert!(!state.ack([2; 16], 1472, 2_001));
        match cap {
            1199 => {
                assert_eq!(state.phase, PmtuPhase::Error);
                assert_eq!(state.intent(61_999, cap), None);
                assert_eq!(
                    state.intent(62_000, 1472),
                    Some((1200, PmtuPurpose::Recover))
                );
                assert_eq!(state.confirmed, None);
            }
            1250 => {
                assert_eq!(state.phase, PmtuPhase::Base);
                assert_eq!(state.confirmed, None);
                assert_eq!(state.intent(2_001, cap), Some((1200, PmtuPurpose::Base)));
            }
            1300 => {
                assert_eq!(state.phase, PmtuPhase::SearchComplete);
                let raise = state.raise_at;
                state.sync_bounds(1472, cap, 3_000);
                assert_eq!(state.raise_at, raise);
                assert_eq!(state.confirmed.map(|(size, _)| size), Some(1300));
            }
            1400 => assert_eq!(state.intent(2_001, cap), Some((1400, PmtuPurpose::Search))),
            _ => unreachable!(),
        }
    }
}

#[test]
fn lowering_declared_limit_rejects_old_ack_and_caps_real_request() {
    let mut nodes = setup_hop(2, &[(0, 1)], false).unwrap();
    let ids = [nodes[0].id(), nodes[1].id()];
    let endpoint = nodes[0].ready_data_endpoint(ids[1], 0, None).unwrap();
    let key = nodes[0].udp_pmtu_key(ids[1], endpoint, 0).unwrap();
    nodes[0].poll(WALL + 1, 1_000).unwrap();
    let old = nodes[0].transports.pmtud[&(ids[1], endpoint)]
        .pending
        .unwrap();
    assert_eq!(old.size, 1472);
    let mut buffer = [0; 2048];
    let (length, source) = nodes[1].transports.sockets[0]
        .recv_from(&mut buffer)
        .unwrap();
    let original = bee_wire::pmtu::Packet::decode(&buffer[..length]).unwrap();
    assert_eq!(original.nonce(), &old.nonce);
    assert_eq!(length, 1472);
    let oversized = buffer[..length].to_vec();
    nodes[0]
        .set_transport_mtu(ids[1], endpoint.socket, endpoint.address, 1428)
        .unwrap();
    let mut ack = bee_wire::pmtu::Packet::ack(old.nonce, old.size, key.hop_epoch, [0; 16]).unwrap();
    let end = ack.len() - 16;
    let tag = nodes[1].session_engine.hop_keys[&(ids[0], key.hop_epoch)]
        .send
        .pmtu_tag(&ack[..end]);
    ack[end..].copy_from_slice(&tag);
    nodes[1].transports.sockets[0]
        .send_to(&ack, source)
        .unwrap();
    nodes[0].poll(WALL + 1, 1_001).unwrap();
    assert_eq!(
        nodes[0].outbound_budget(ids[1], endpoint, 1_001).unwrap(),
        1200
    );
    let (length, _) = nodes[1].transports.sockets[0]
        .recv_from(&mut buffer)
        .unwrap();
    let next = bee_wire::pmtu::Packet::decode(&buffer[..length]).unwrap();
    assert_eq!(length, 1400);
    assert_ne!(next.nonce(), &old.nonce);
    assert!(matches!(
        nodes[0].transmit_on(ids[1], endpoint, &oversized, 1_001, None),
        Err(Error::Transport(bee_core::TransportError::PathMtuExceeded))
    ));
}

#[test]
fn attributed_ptb_cancels_real_flight_and_old_ack() {
    for cap in [1199usize, 1250, 1300, 1400] {
        let mut nodes = setup_hop(2, &[(0, 1)], false).unwrap();
        let ids = [nodes[0].id(), nodes[1].id()];
        let endpoint = nodes[0].ready_data_endpoint(ids[1], 0, None).unwrap();
        let key = nodes[0].udp_pmtu_key(ids[1], endpoint, 0).unwrap();
        nodes[0].poll(WALL + 1, 1_000).unwrap();
        let flight = nodes[0].transports.pmtud[&(ids[1], endpoint)]
            .pending
            .unwrap();
        let sent = nodes[0]
            .transports
            .pmtu_sent
            .iter()
            .rev()
            .find(|sent| sent.key == key && sent.len == usize::from(flight.size))
            .unwrap();
        let quote = sent.quote;
        let mut buffer = [0; 2048];
        let (_, source) = nodes[1].transports.sockets[0]
            .recv_from(&mut buffer)
            .unwrap();
        nodes[0].apply_udp_error(
            endpoint.socket,
            native::MeshUdpError::PacketTooBig {
                remote: endpoint.address,
                mtu: cap + 28,
                quote,
            },
            None,
            1_001,
        );
        let state = &nodes[0].transports.pmtud[&(ids[1], endpoint)];
        assert!(state.pending.is_none());
        let mut ack =
            bee_wire::pmtu::Packet::ack(flight.nonce, flight.size, key.hop_epoch, [0; 16]).unwrap();
        let end = ack.len() - 16;
        let tag = nodes[1].session_engine.hop_keys[&(ids[0], key.hop_epoch)]
            .send
            .pmtu_tag(&ack[..end]);
        ack[end..].copy_from_slice(&tag);
        nodes[1].transports.sockets[0]
            .send_to(&ack, source)
            .unwrap();
        nodes[0].poll(WALL + 1, 1_002).unwrap();
        if cap < 1200 {
            assert!(matches!(
                nodes[0].outbound_budget(ids[1], endpoint, 1_002),
                Err(Error::Transport(bee_core::TransportError::MtuTooSmall))
            ));
            assert!(
                nodes[0].transports.pmtud[&(ids[1], endpoint)]
                    .pending
                    .is_none()
            );
        } else {
            assert_eq!(
                nodes[0].outbound_budget(ids[1], endpoint, 1_002).unwrap(),
                1200
            );
            let (length, _) = nodes[1].transports.sockets[0]
                .recv_from(&mut buffer)
                .unwrap();
            let request = bee_wire::pmtu::Packet::decode(&buffer[..length]).unwrap();
            assert_eq!(length, cap);
            assert_ne!(request.nonce(), &flight.nonce);
        }
    }
}

#[test]
fn mapped_ipv4_endpoint_can_complete_neighbor_pmtu_handshake() {
    use bee_core::identity::{Identity, Trust, network_id};
    let first = Identity::generate().unwrap();
    let second = Identity::generate().unwrap();
    let mut trust = Trust::new(network_id(&first.public()));
    trust.add(first.public(), true, true);
    trust.add(second.public(), true, true);
    let bind = "[::ffff:127.0.0.1]:0".parse().unwrap();
    let mut nodes = vec![
        Node::bind(first, trust.clone(), &[bind]).unwrap(),
        Node::bind(second, trust, &[bind]).unwrap(),
    ];
    let ids = [nodes[0].id(), nodes[1].id()];
    let addresses = [
        nodes[0].addresses().unwrap()[0],
        nodes[1].addresses().unwrap()[0],
    ];
    nodes[0].add_peer(ids[1], vec![addresses[1]]).unwrap();
    nodes[1].add_peer(ids[0], vec![addresses[0]]).unwrap();
    for node in &mut nodes {
        node.probe_all(WALL, 0).unwrap();
    }
    pump(&mut nodes, 0).unwrap();
    nodes[0].begin_neighbor(ids[1], WALL, 0).unwrap();
    pump(&mut nodes, 0).unwrap();
    assert!(nodes[0].neighbor_epoch(ids[1]).is_some());
    assert_eq!(
        nodes[0].neighbor_epoch(ids[1]),
        nodes[1].neighbor_epoch(ids[0])
    );
    pump(&mut nodes, 1_000).unwrap();
    let endpoint = nodes[0].ready_data_endpoint(ids[1], 1_000, None).unwrap();
    assert!(endpoint.address.ip().to_canonical().is_ipv4());
    assert_eq!(
        nodes[0].transports.pmtud[&(ids[1], endpoint)]
            .confirmed
            .map(|value| value.0),
        Some(1472)
    );
    #[cfg(target_os = "linux")]
    {
        let key = nodes[0].udp_pmtu_key(ids[1], endpoint, 1_000).unwrap();
        let sent = nodes[0]
            .transports
            .pmtu_sent
            .iter()
            .rev()
            .find(|sent| sent.key == key && sent.len == 1472)
            .unwrap();
        let quote = sent.quote;
        nodes[0].apply_udp_error(
            endpoint.socket,
            native::MeshUdpError::PacketTooBig {
                remote: endpoint.address,
                mtu: 1240,
                quote,
            },
            None,
            1_001,
        );
        assert_eq!(
            nodes[0].observed_udp_limit(ids[1], endpoint, 1_001),
            Some(1212)
        );
        let other = nodes[1].ready_data_endpoint(ids[0], 1_001, None).unwrap();
        let other_key = nodes[1].udp_pmtu_key(ids[0], other, 1_001).unwrap();
        nodes[1].apply_udp_error(
            other.socket,
            native::MeshUdpError::LocalMtu {
                remote: other.address,
                mtu: 1240,
            },
            Some((other_key, 1472)),
            1_001,
        );
        assert_eq!(
            nodes[1].observed_udp_limit(ids[0], other, 1_001),
            Some(1212)
        );
    }
}

#[test]
fn pmtu_respects_neighbor_address_family_policy() {
    use bee_core::path_policy::{PathFamily, PathPolicy, PathRule, RoutePolicy};
    let mut nodes = setup_hop(2, &[(0, 1)], true).unwrap();
    pump(&mut nodes, 16_000).unwrap();
    pump(&mut nodes, 17_000).unwrap();
    let ids = [nodes[0].id(), nodes[1].id()];
    let v6 = nodes[0]
        .ready_data_endpoint(ids[1], 17_000, Some(true))
        .unwrap();
    let key = nodes[0].udp_pmtu_key(ids[1], v6, 17_000).unwrap();
    let policy = PathPolicy {
        rules: vec![PathRule {
            peers: vec![ids[1]],
            route: RoutePolicy::PreferDirect,
            family: PathFamily::Ipv4Only,
        }],
    }
    .compile()
    .unwrap();
    nodes[0].poll(WALL + 47, 47_000).unwrap();
    assert!(nodes[0].transports.pmtud[&(ids[1], v6)].pending.is_some());
    nodes[0].path_runtime.local = policy;
    let mut request =
        bee_wire::pmtu::Packet::request([9; 16], 1200, key.hop_epoch, [0; 16]).unwrap();
    let end = request.len() - 16;
    let tag = nodes[0].session_engine.hop_keys[&(ids[1], key.hop_epoch)]
        .send
        .pmtu_tag(&request[..end]);
    request[end..].copy_from_slice(&tag);
    assert!(matches!(
        nodes[0].transmit_on(ids[1], v6, &request, 47_001, None),
        Err(Error::Path(bee_core::PathError::PolicyFamilyDenied))
    ));
    let tag = nodes[1].session_engine.hop_keys[&(ids[0], key.hop_epoch)]
        .send
        .pmtu_tag(&request[..end]);
    request[end..].copy_from_slice(&tag);
    let destination = nodes[0].addresses().unwrap()[1];
    nodes[1].transports.sockets[1]
        .send_to(&request, destination)
        .unwrap();
    let before = nodes[0]
        .stats
        .drop_reasons
        .get(&DropReason::Unauthorized)
        .copied()
        .unwrap_or(0);
    nodes[0].poll(WALL + 47, 47_001).unwrap();
    assert_eq!(
        nodes[0]
            .stats
            .drop_reasons
            .get(&DropReason::Unauthorized)
            .copied()
            .unwrap_or(0),
        before + 1
    );
    let state = &nodes[0].transports.pmtud[&(ids[1], v6)];
    assert!(state.pending.is_none());
    assert_eq!(state.failures, 0);
}

#[test]
fn pmtu_ptb_expiry_never_exceeds_current_hard_limit() {
    let nodes = setup_hop(2, &[(0, 1)], false).unwrap();
    let peer = nodes[1].id();
    let endpoint = nodes[0].ready_data_endpoint(peer, 0, None).unwrap();
    let key = nodes[0].udp_pmtu_key(peer, endpoint, 0).unwrap();
    let mut state = Dplpmtud::new(key, 1350, 0);
    state.sent([1; 16], 1200, PmtuPurpose::Base, 0);
    assert!(state.ack([1; 16], 1200, 1));
    state.sent([2; 16], 1350, PmtuPurpose::Search, 1_001);
    state.sync_bounds(1350, 1250, 2_000);
    assert!(!state.ack([2; 16], 1350, 2_001));
    assert_eq!(state.intent(2_001, 1250), Some((1250, PmtuPurpose::Search)));
    state.sent([3; 16], 1250, PmtuPurpose::Search, 2_001);
    assert!(state.ack([3; 16], 1250, 2_002));
    state.sync_bounds(1350, 1350, 62_000);
    assert_eq!(
        state.intent(62_000, 1350),
        Some((1250, PmtuPurpose::Confirm))
    );
    state.sent([4; 16], 1250, PmtuPurpose::Confirm, 62_000);
    assert!(state.ack([4; 16], 1250, 62_001));
    let (size, purpose) = state.intent(63_001, 1350).unwrap();
    assert_eq!(purpose, PmtuPurpose::Search);
    assert!(size <= 1350 && size > 1250);
}

#[test]
fn real_ptb_expiry_keeps_confirmation_and_caps_the_next_request() {
    let mut nodes = setup_hop(2, &[(0, 1)], false).unwrap();
    let ids = [nodes[0].id(), nodes[1].id()];
    let endpoint = nodes[0].ready_data_endpoint(ids[1], 0, None).unwrap();
    let key = nodes[0].udp_pmtu_key(ids[1], endpoint, 0).unwrap();
    nodes[0]
        .set_transport_mtu(ids[1], endpoint.socket, endpoint.address, 1378)
        .unwrap();
    pump(&mut nodes, 1_000).unwrap();
    assert_eq!(
        nodes[0].outbound_budget(ids[1], endpoint, 1_000).unwrap(),
        1350
    );
    let quote = nodes[0]
        .transports
        .pmtu_sent
        .iter()
        .rev()
        .find(|sent| sent.key == key && sent.len == 1350)
        .unwrap()
        .quote;
    nodes[0].apply_udp_error(
        endpoint.socket,
        native::MeshUdpError::PacketTooBig {
            remote: endpoint.address,
            mtu: 1278,
            quote,
        },
        None,
        1_001,
    );
    assert_eq!(
        nodes[0].outbound_budget(ids[1], endpoint, 1_001).unwrap(),
        1200
    );
    pump(&mut nodes, 1_001).unwrap();
    pump(&mut nodes, 2_001).unwrap();
    assert_eq!(
        nodes[0].outbound_budget(ids[1], endpoint, 2_001).unwrap(),
        1250
    );
    for now in (22_001..=42_001).step_by(20_000) {
        pump(&mut nodes, now).unwrap();
    }
    assert_eq!(
        nodes[0].outbound_budget(ids[1], endpoint, 61_001).unwrap(),
        1250
    );
    for now in (62_001..602_001).step_by(20_000) {
        pump(&mut nodes, now).unwrap();
    }
    nodes[0].poll(WALL + 602, 602_001).unwrap();
    let confirmation = nodes[0].transports.pmtud[&(ids[1], endpoint)]
        .pending
        .unwrap();
    assert_eq!(
        (confirmation.size, confirmation.purpose),
        (1250, PmtuPurpose::Confirm)
    );
    let mut buffer = [0; 2048];
    let len = loop {
        let (len, _) = nodes[1].transports.sockets[0]
            .peek_from(&mut buffer)
            .unwrap();
        if bee_wire::pmtu::Packet::decode(&buffer[..len]).is_ok() {
            break len;
        }
        nodes[1].transports.sockets[0]
            .recv_from(&mut buffer)
            .unwrap();
    };
    let packet = bee_wire::pmtu::Packet::decode(&buffer[..len]).unwrap();
    assert_eq!(packet.kind(), bee_wire::pmtu::Kind::Request);
    assert_eq!(len, 1250);
    assert_eq!(packet.nonce(), &confirmation.nonce);
    pump(&mut nodes, 602_001).unwrap();
    assert_eq!(
        nodes[0].outbound_budget(ids[1], endpoint, 602_001).unwrap(),
        1250
    );
    assert!(
        nodes[0].transports.pmtud[&(ids[1], endpoint)]
            .pending
            .is_none()
    );

    nodes[0].poll(WALL + 603, 603_001).unwrap();
    let search = nodes[0].transports.pmtud[&(ids[1], endpoint)]
        .pending
        .unwrap();
    assert_eq!((search.size, search.purpose), (1350, PmtuPurpose::Search));
    let len = loop {
        let (len, _) = nodes[1].transports.sockets[0]
            .peek_from(&mut buffer)
            .unwrap();
        if bee_wire::pmtu::Packet::decode(&buffer[..len]).is_ok() {
            break len;
        }
        nodes[1].transports.sockets[0]
            .recv_from(&mut buffer)
            .unwrap();
    };
    let packet = bee_wire::pmtu::Packet::decode(&buffer[..len]).unwrap();
    assert_eq!(packet.kind(), bee_wire::pmtu::Kind::Request);
    assert_eq!(len, 1350);
    assert_eq!(packet.nonce(), &search.nonce);
    assert_ne!(search.nonce, confirmation.nonce);
    assert_eq!(
        nodes[0].outbound_budget(ids[1], endpoint, 603_001).unwrap(),
        1250
    );
    pump(&mut nodes, 603_001).unwrap();
    assert_eq!(
        nodes[0].outbound_budget(ids[1], endpoint, 603_001).unwrap(),
        1350
    );
}

#[test]
fn pmtu_expired_confirmation_cannot_be_renewed_by_an_old_flight() {
    let nodes = setup_hop(2, &[(0, 1)], false).unwrap();
    let peer = nodes[1].id();
    let endpoint = nodes[0].ready_data_endpoint(peer, 0, None).unwrap();
    let key = nodes[0].udp_pmtu_key(peer, endpoint, 0).unwrap();
    let mut state = Dplpmtud::new(key, 1472, 0);
    state.sent([1; 16], 1200, PmtuPurpose::Base, 0);
    assert!(state.ack([1; 16], 1200, 1));
    state.sent([2; 16], 1200, PmtuPurpose::Confirm, 119_000);
    assert!(!state.ack([2; 16], 1200, 120_001));
    assert_eq!(state.phase, PmtuPhase::Base);
    assert_eq!(state.confirmed, None);
}

#[test]
fn pmtu_probe_uses_authenticated_real_udp_ack() {
    let mut nodes = setup_hop(2, &[(0, 1)], false).unwrap();
    let peer = nodes[1].id();
    let endpoint = nodes[0].ready_data_endpoint(peer, 0, None).unwrap();
    let key = nodes[0].udp_pmtu_key(peer, endpoint, 0).unwrap();
    let initial = nodes[0].transports.pmtud.get(&(peer, endpoint)).unwrap();
    assert_eq!(initial.confirmed.map(|value| value.0), Some(1200));
    pump(&mut nodes, 1_000).unwrap();
    let state = nodes[0].transports.pmtud.get(&(peer, endpoint)).unwrap();
    assert!(state.key == key);
    assert_eq!(state.confirmed.map(|value| value.0), Some(1472));
    assert_eq!(
        nodes[0].outbound_budget(peer, endpoint, 1_000).unwrap(),
        1472
    );
    let state = nodes[0]
        .transports
        .pmtud
        .get_mut(&(peer, endpoint))
        .unwrap();
    assert_eq!(
        state.intent(31_000, 1472),
        Some((1472, PmtuPurpose::Confirm))
    );
    state.sent([3; 16], 1472, PmtuPurpose::Confirm, 31_000);
    assert_eq!(state.usable_confirmation(46_999).unwrap().0, 1472);
    assert_eq!(state.usable_confirmation(47_000), None);
    assert_eq!(
        state.intent(47_000, 1472),
        Some((1472, PmtuPurpose::Confirm))
    );
    assert_eq!(state.usable_confirmation(47_000), None);
    state.sent([4; 16], 1472, PmtuPurpose::Confirm, 47_000);
    assert!(!state.ack([3; 16], 1472, 47_001));
    assert_eq!(state.usable_confirmation(47_001), None);
    assert!(state.ack([4; 16], 1472, 47_002));
    assert_eq!(state.usable_confirmation(47_002).unwrap().0, 1472);
    let (size, purpose) = state.intent(77_002, 1472).unwrap();
    state.sent([5; 16], size, purpose, 77_002);
    state.defer(93_002);
    assert_eq!(state.usable_confirmation(93_002), None);
    assert_eq!(state.intent(93_002, 1472), Some((1200, PmtuPurpose::Base)));
}

#[test]
fn pmtu_old_nonce_and_wrong_epoch_cannot_confirm_a_new_flight() {
    let mut nodes = setup_hop(2, &[(0, 1)], false).unwrap();
    let ids = [nodes[0].id(), nodes[1].id()];
    let endpoint = nodes[0].ready_data_endpoint(ids[1], 0, None).unwrap();
    let key = nodes[0].udp_pmtu_key(ids[1], endpoint, 0).unwrap();
    let receiver = nodes[0].addresses().unwrap()[0];
    let send_key = nodes[1].session_engine.hop_keys[&(ids[0], key.hop_epoch)]
        .send
        .clone();
    nodes[0].poll(WALL + 1, 1_000).unwrap();
    let original = nodes[0].transports.pmtud[&(ids[1], endpoint)]
        .pending
        .unwrap();
    assert_eq!(original.size, 1472);
    let send_ack = |nonce, epoch| {
        let mut bytes = bee_wire::pmtu::Packet::ack(nonce, original.size, epoch, [0; 16]).unwrap();
        let offset = bytes.len() - 16;
        let tag = send_key.pmtu_tag(&bytes[..offset]);
        bytes[offset..].copy_from_slice(&tag);
        bytes
    };
    let mut incorrect_nonce = original.nonce;
    incorrect_nonce[0] ^= 1;
    let wrong_nonce = send_ack(incorrect_nonce, key.hop_epoch);
    nodes[1].transports.sockets[0]
        .send_to(&wrong_nonce, receiver)
        .unwrap();
    let mut wrong_epoch = key.hop_epoch;
    wrong_epoch[0] ^= 1;
    let wrong_epoch_ack = send_ack(original.nonce, wrong_epoch);
    nodes[1].transports.sockets[0]
        .send_to(&wrong_epoch_ack, receiver)
        .unwrap();
    nodes[0].poll(WALL + 1, 1_001).unwrap();
    assert_eq!(
        nodes[0].outbound_budget(ids[1], endpoint, 1_001).unwrap(),
        1200
    );
    nodes[0].poll(WALL + 17, 17_000).unwrap();
    let retry = nodes[0].transports.pmtud[&(ids[1], endpoint)]
        .pending
        .unwrap();
    assert_ne!(retry.nonce, original.nonce);
    let late = send_ack(original.nonce, key.hop_epoch);
    nodes[1].transports.sockets[0]
        .send_to(&late, receiver)
        .unwrap();
    nodes[0].poll(WALL + 17, 17_001).unwrap();
    assert_eq!(
        nodes[0].outbound_budget(ids[1], endpoint, 17_001).unwrap(),
        1200
    );
    pump(&mut nodes, 17_001).unwrap();
    assert_eq!(
        nodes[0].outbound_budget(ids[1], endpoint, 17_001).unwrap(),
        1472
    );
}

#[test]
fn pmtu_ack_from_retired_epoch_does_not_confirm_current_epoch() {
    let mut nodes = setup_hop(2, &[(0, 1)], false).unwrap();
    let ids = [nodes[0].id(), nodes[1].id()];
    let endpoint = nodes[0].ready_data_endpoint(ids[1], 0, None).unwrap();
    let old_key = nodes[0].udp_pmtu_key(ids[1], endpoint, 0).unwrap();
    let signer = nodes[1].session_engine.hop_keys[&(ids[0], old_key.hop_epoch)]
        .send
        .clone();
    nodes[0].poll(WALL + 1, 1_000).unwrap();
    let old_flight = nodes[0].transports.pmtud[&(ids[1], endpoint)]
        .pending
        .unwrap();
    nodes[0]
        .begin_neighbor_at(ids[1], endpoint.address, WALL + 1, 1_001)
        .unwrap();
    pump(&mut nodes, 1_001).unwrap();
    let current = nodes[0].udp_pmtu_key(ids[1], endpoint, 1_001).unwrap();
    assert!(old_key.hop_epoch != current.hop_epoch);
    assert!(
        nodes[0]
            .transports
            .pmtud
            .values()
            .all(|state| state.key != old_key)
    );
    let before = nodes[0].outbound_budget(ids[1], endpoint, 1_001).unwrap();
    let mut ack = bee_wire::pmtu::Packet::ack(
        old_flight.nonce,
        old_flight.size,
        old_key.hop_epoch,
        [0; 16],
    )
    .unwrap();
    let offset = ack.len() - 16;
    let tag = signer.pmtu_tag(&ack[..offset]);
    ack[offset..].copy_from_slice(&tag);
    let dest = nodes[0].addresses().unwrap()[0];
    nodes[1].transports.sockets[0].send_to(&ack, dest).unwrap();
    nodes[0].poll(WALL + 1, 1_002).unwrap();
    assert_eq!(
        nodes[0].outbound_budget(ids[1], endpoint, 1_002).unwrap(),
        before
    );
    assert!(
        nodes[0]
            .transports
            .pmtud
            .values()
            .all(|state| state.key != old_key)
    );
}

#[cfg(target_os = "linux")]
fn replace_udp_slot_with_same_tuple(node: &mut Node) -> (u64, u64) {
    let address = node.addresses().unwrap()[0];
    let old_generation = node.transports.sockets[0].generation();
    let temporary = UdpSocket::bind("127.0.0.1:0").unwrap();
    temporary.set_nonblocking(true).unwrap();
    let old = std::mem::replace(&mut node.transports.sockets[0], temporary.into());
    drop(old);
    let replacement = UdpSocket::bind(address).unwrap();
    replacement.set_nonblocking(true).unwrap();
    bee_platform::udp::configure_pmtu(&replacement).unwrap();
    assert!(native::bind_direct_pmtu_device(&replacement));
    node.transports.sockets[0] = replacement.into();
    let generation = node.transports.sockets[0].generation();
    assert_ne!(old_generation, generation);
    node.transports.pmtu_socket_ready[0] = Some(generation);
    (old_generation, generation)
}

#[cfg(target_os = "linux")]
#[test]
fn repeated_signal3_does_not_cross_udp_socket_generation() {
    use bee_core::control::Payload;

    let mut nodes = setup_hop(2, &[(0, 1)], false).unwrap();
    let ids = [nodes[0].id(), nodes[1].id()];
    let address = nodes[1].addresses().unwrap()[0];
    let original_epoch = nodes[1].neighbor_epoch(ids[0]).unwrap();
    let handshake = nodes[0]
        .begin_neighbor_at(ids[1], address, WALL, 1)
        .unwrap();
    let mut signal = None;
    for _ in 0..64 {
        nodes[1].poll(WALL, 1).unwrap();
        nodes[0].poll(WALL, 1).unwrap();
        if let Some(pending) = nodes[0].pending.values().find(|pending| {
            bee_wire::envelope::SignedFrame::decode(
                &pending.packet.bytes,
                bee_wire::envelope::STREAM_MAX,
            )
            .ok()
            .and_then(|frame| Payload::decode(frame.header.message_type, frame.payload).ok())
            .is_some_and(
                |payload| matches!(payload, Payload::Signal { id, step: 3, .. } if id == handshake),
            )
        }) {
            signal = Some(pending.packet.clone());
            break;
        }
    }
    let signal = signal.expect("发起方已发送 SIGNAL3");
    assert!(nodes[1].session_engine.handshakes.contains_key(&handshake));
    let mut bytes = [0; 2048];
    let mut captured = None;
    while let Ok((len, source)) = nodes[1].transports.sockets[0].recv_from(&mut bytes) {
        if bytes[..len] == signal.bytes {
            captured = Some(source);
        } else {
            let _ = nodes[1].datagram(source, &mut bytes[..len], WALL, 1, true);
        }
    }
    let source = captured.expect("旧 socket 已收到 SIGNAL3");
    nodes[1]
        .datagram(source, &mut signal.bytes.clone(), WALL, 1, true)
        .unwrap();
    let mut cached_ready = None;
    while let Ok((len, source)) = nodes[0].transports.sockets[0].recv_from(&mut bytes) {
        let is_ready = bee_wire::envelope::SignedFrame::decode(
            &bytes[..len],
            bee_wire::envelope::STREAM_MAX,
        )
        .ok()
        .and_then(|frame| Payload::decode(frame.header.message_type, frame.payload).ok())
        .is_some_and(
            |payload| matches!(payload, Payload::SessionReady { id, .. } if id == handshake),
        );
        if is_ready {
            cached_ready = Some(bytes[..len].to_vec());
        } else {
            let _ = nodes[0].datagram(source, &mut bytes[..len], WALL, 1, true);
        }
    }
    let cached_ready = cached_ready.expect("旧 socket 已签发 READY");
    let (_, generation) = replace_udp_slot_with_same_tuple(&mut nodes[1]);
    assert_eq!(nodes[1].addresses().unwrap()[0], address);
    nodes[0].transmit(&signal, 2).unwrap();
    nodes[1].poll(WALL, 2).unwrap();
    let mut repeated = false;
    while let Ok((len, source)) = nodes[0].transports.sockets[0].recv_from(&mut bytes) {
        if bytes[..len] == cached_ready {
            repeated = true;
        } else {
            let _ = nodes[0].datagram(source, &mut bytes[..len], WALL, 2, true);
        }
    }
    assert!(!repeated, "新 socket 不得重发旧 SIGNAL3 的缓存 READY");
    assert_eq!(nodes[1].neighbor_epoch(ids[0]), Some(original_epoch));
    pump(&mut nodes, 10_002).unwrap();
    nodes[0]
        .begin_neighbor_at(ids[1], address, WALL + 10, 10_003)
        .unwrap();
    pump(&mut nodes, 10_003).unwrap();
    let epoch = nodes[1].neighbor_epoch(ids[0]).unwrap();
    assert_ne!(epoch, original_epoch);
    assert_eq!(nodes[0].neighbor_epoch(ids[1]), Some(epoch));
    let endpoint = nodes[1].ready_data_endpoint(ids[0], 10_003, None).unwrap();
    let key = nodes[1].udp_pmtu_key(ids[0], endpoint, 10_003).unwrap();
    assert_eq!(key.socket_generation, generation);
    assert!(nodes[1].pmtu_capability(key).is_some());
}

#[cfg(target_os = "linux")]
#[test]
fn pending_ready_is_not_retransmitted_from_a_replaced_udp_slot() {
    use bee_core::control::Payload;

    let mut nodes = setup_hop(2, &[(0, 1)], false).unwrap();
    let ids = [nodes[0].id(), nodes[1].id()];
    let address = nodes[0].addresses().unwrap()[0];
    let remote = nodes[1].addresses().unwrap()[0];
    let handshake = nodes[0].begin_neighbor_at(ids[1], remote, WALL, 1).unwrap();
    let mut selected = None;
    for _ in 0..64 {
        nodes[1].poll(WALL, 1).unwrap();
        nodes[0].poll(WALL, 1).unwrap();
        if let Some((message, pending)) = nodes[0].pending.iter().find(|(_, pending)| {
            bee_wire::envelope::SignedFrame::decode(
                &pending.packet.bytes,
                bee_wire::envelope::STREAM_MAX,
            )
            .ok()
            .and_then(|frame| Payload::decode(frame.header.message_type, frame.payload).ok())
            .is_some_and(
                |payload| matches!(payload, Payload::SessionReady { id, .. } if id == handshake),
            )
        }) {
            selected = Some((*message, pending.packet.clone(), pending.next_at));
            break;
        }
    }
    let (message, ready, retry_at) = selected.expect("发起方已发送 READY");
    let parsed =
        bee_wire::envelope::SignedFrame::decode(&ready.bytes, bee_wire::envelope::STREAM_MAX)
            .unwrap();
    assert!(
        bee_wire::control::session_ready_pmtu(parsed.payload)
            .unwrap()
            .is_some()
    );
    let mut bytes = [0; 2048];
    let mut discarded = false;
    while let Ok((len, source)) = nodes[1].transports.sockets[0].recv_from(&mut bytes) {
        if bytes[..len] == ready.bytes {
            discarded = true;
        } else {
            let _ = nodes[1].datagram(source, &mut bytes[..len], WALL, 1, true);
        }
    }
    assert!(discarded);
    let (_, generation) = replace_udp_slot_with_same_tuple(&mut nodes[0]);
    assert_eq!(nodes[0].addresses().unwrap()[0], address);
    nodes[0].poll(WALL, retry_at).unwrap();
    assert!(!nodes[0].pending.contains_key(&message));
    let mut found = false;
    while let Ok((len, _source)) = nodes[1].transports.sockets[0].recv_from(&mut bytes) {
        if bytes[..len] == ready.bytes {
            found = true;
        }
    }
    assert!(!found, "新 socket 不得重传旧 READY");
    let endpoint = nodes[0]
        .ready_data_endpoint(ids[1], retry_at, None)
        .unwrap();
    let key = nodes[0].udp_pmtu_key(ids[1], endpoint, retry_at).unwrap();
    assert_eq!(key.socket_generation, generation);
    assert!(nodes[0].pmtu_capability(key).is_none());
    pump(&mut nodes, 10_002).unwrap();
    nodes[0]
        .begin_neighbor_at(ids[1], remote, WALL + 10, 10_003)
        .unwrap();
    pump(&mut nodes, 10_003).unwrap();
    let epoch = nodes[1].neighbor_epoch(ids[0]).unwrap();
    assert_eq!(nodes[0].neighbor_epoch(ids[1]), Some(epoch));
    let endpoint = nodes[0].ready_data_endpoint(ids[1], 10_003, None).unwrap();
    let key = nodes[0].udp_pmtu_key(ids[1], endpoint, 10_003).unwrap();
    assert!(nodes[0].pmtu_capability(key).is_some());
}

#[cfg(target_os = "linux")]
#[test]
fn ready_from_old_handshake_is_rejected_after_socket_replacement() {
    use bee_core::control::Payload;

    let mut nodes = setup_hop(2, &[(0, 1)], false).unwrap();
    let ids = [nodes[0].id(), nodes[1].id()];
    let prior_epoch = nodes[0].neighbor_epoch(ids[1]).unwrap();
    let remote = nodes[1].addresses().unwrap()[0];
    let handshake = nodes[0].begin_neighbor_at(ids[1], remote, WALL, 1).unwrap();
    let mut ready = None;
    for _ in 0..64 {
        nodes[0].poll(WALL, 1).unwrap();
        nodes[1].poll(WALL, 1).unwrap();
        if let Some(pending) = nodes[1].pending.values().find(|pending| {
            bee_wire::envelope::SignedFrame::decode(
                &pending.packet.bytes,
                bee_wire::envelope::STREAM_MAX,
            )
            .ok()
            .and_then(|frame| Payload::decode(frame.header.message_type, frame.payload).ok())
            .is_some_and(
                |payload| matches!(payload, Payload::SessionReady { id, .. } if id == handshake),
            )
        }) {
            ready = Some(pending.packet.clone());
            break;
        }
    }
    let ready = ready.expect("对端已发送 READY");
    let mut bytes = [0; 2048];
    let mut discarded = false;
    while let Ok((len, source)) = nodes[0].transports.sockets[0].recv_from(&mut bytes) {
        if bytes[..len] == ready.bytes {
            discarded = true;
        } else {
            let _ = nodes[0].datagram(source, &mut bytes[..len], WALL, 1, true);
        }
    }
    assert!(discarded);
    replace_udp_slot_with_same_tuple(&mut nodes[0]);
    nodes[1].transmit(&ready, 2).unwrap();
    let (len, source) = nodes[0].transports.sockets[0]
        .recv_from(&mut bytes)
        .unwrap();
    assert_eq!(&bytes[..len], ready.bytes);
    assert!(matches!(
        nodes[0].datagram(source, &mut bytes[..len], WALL, 2, true),
        Err(Error::Invalid("HANDSHAKE_SOCKET_CHANGED"))
    ));
    assert_eq!(nodes[0].neighbor_epoch(ids[1]), Some(prior_epoch));

    // 原握手不能再完成，也不能占用新监听的握手名额。
    nodes[0].reauthenticate_local_socket(0, WALL, 2);
    let current = nodes[0].transports.sockets[0].generation();
    assert!(!nodes[0].session_engine.handshakes.contains_key(&handshake));
    assert!(
        nodes[0]
            .session_engine
            .handshakes
            .values()
            .any(|attempt| { attempt.peer == ids[1] && attempt.udp_generation == Some(current) })
    );
    assert!(nodes[0].pending.values().all(|p| {
        p.udp_generation
            .is_none_or(|generation| generation == current)
    }));
    assert_eq!(nodes[0].neighbor_epoch(ids[1]), Some(prior_epoch));
}

#[test]
fn pmtu_request_succeeds_when_sender_omits_ready_capability() {
    use bee_core::control::Payload;

    let mut nodes = setup_hop(2, &[(0, 1)], false).unwrap();
    let ids = [nodes[0].id(), nodes[1].id()];
    let peer_address = nodes[1].addresses().unwrap()[0];
    assert!(nodes[0].transports.pmtu_platform_ready(0));
    assert!(nodes[1].transports.pmtu_platform_ready(0));
    let handshake = nodes[0]
        .begin_neighbor_at(ids[1], peer_address, WALL, 1)
        .unwrap();
    let mut selected = None;
    for _ in 0..64 {
        nodes[0].poll(WALL, 1).unwrap();
        if let Some((message, pending)) = nodes[0].pending.iter().find(|(_, pending)| {
            bee_wire::envelope::SignedFrame::decode(
                &pending.packet.bytes,
                bee_wire::envelope::STREAM_MAX,
            )
            .ok()
            .and_then(|frame| Payload::decode(frame.header.message_type, frame.payload).ok())
            .is_some_and(
                |payload| matches!(payload, Payload::SessionReady { id, .. } if id == handshake),
            )
        }) {
            selected = Some((*message, pending.packet.clone()));
            break;
        }
        nodes[1].poll(WALL, 1).unwrap();
    }
    let (old_message, old_ready) = selected.expect("发起方已签发 READY");
    let parsed =
        bee_wire::envelope::SignedFrame::decode(&old_ready.bytes, bee_wire::envelope::STREAM_MAX)
            .unwrap();
    assert!(
        bee_wire::control::session_ready_pmtu(parsed.payload)
            .unwrap()
            .is_some()
    );
    let payload = Payload::decode(parsed.header.message_type, parsed.payload).unwrap();
    let mut buffer = [0; 2048];
    let mut discarded = false;
    while let Ok((len, source)) = nodes[1].transports.sockets[0].recv_from(&mut buffer) {
        if buffer[9..25] == old_message {
            discarded = true;
        } else {
            let _ = nodes[1].datagram(source, &mut buffer[..len], WALL, 1, true);
        }
    }
    assert!(discarded);
    nodes[0].pending.remove(&old_message);
    let endpoint = nodes[0].ready_data_endpoint(ids[1], 1, None).unwrap();
    let ready = nodes[0]
        .sign_packet(ids[1], ids[1], &payload, WALL, 1, Some(endpoint))
        .unwrap();
    let parsed =
        bee_wire::envelope::SignedFrame::decode(&ready.bytes, bee_wire::envelope::STREAM_MAX)
            .unwrap();
    assert!(
        bee_wire::control::session_ready_pmtu(parsed.payload)
            .unwrap()
            .is_none()
    );
    nodes[0].transmit(&ready, 1).unwrap();
    pump(&mut nodes, 1).unwrap();
    let a_endpoint = nodes[0].ready_data_endpoint(ids[1], 1, None).unwrap();
    let b_endpoint = nodes[1].ready_data_endpoint(ids[0], 1, None).unwrap();
    let a_key = nodes[0].udp_pmtu_key(ids[1], a_endpoint, 1).unwrap();
    let b_key = nodes[1].udp_pmtu_key(ids[0], b_endpoint, 1).unwrap();
    assert_eq!(a_key.hop_epoch, b_key.hop_epoch);
    assert!(nodes[0].pmtu_capability(a_key).is_some());
    assert!(nodes[1].pmtu_capability(b_key).is_none());
    assert!(nodes[1].local_pmtu_capability(b_key).is_some());
    assert!(
        nodes[0].transports.pmtud[&(ids[1], a_endpoint)]
            .pending
            .is_some()
    );
    pump(&mut nodes, 16_001).unwrap();
    assert!(nodes[1].local_pmtu_capability(b_key).is_some());
    assert_eq!(
        nodes[0].transports.pmtud[&(ids[1], a_endpoint)]
            .confirmed
            .map(|value| value.0),
        Some(1200),
        "A {:?}; B {:?}",
        nodes[0].stats.drop_reasons,
        nodes[1].stats.drop_reasons
    );
    pump(&mut nodes, 17_001).unwrap();
    assert_eq!(
        nodes[0]
            .outbound_budget(ids[1], a_endpoint, 17_001)
            .unwrap(),
        1472
    );
    assert!(
        !nodes[1]
            .transports
            .pmtud
            .contains_key(&(ids[0], b_endpoint))
    );
}

#[test]
fn pmtu_request_requires_local_ready_advertisement() {
    let mut nodes = setup_hop(2, &[(0, 1)], false).unwrap();
    let ids = [nodes[0].id(), nodes[1].id()];
    let destination = nodes[1].addresses().unwrap()[0];
    let generation = nodes[1].transports.pmtu_socket_ready[0].take().unwrap();
    nodes[0]
        .begin_neighbor_at(ids[1], destination, WALL, 1)
        .unwrap();
    pump(&mut nodes, 1).unwrap();
    nodes[1].transports.pmtu_socket_ready[0] = Some(generation);
    let a = nodes[0].ready_data_endpoint(ids[1], 1, None).unwrap();
    let b = nodes[1].ready_data_endpoint(ids[0], 1, None).unwrap();
    let key_a = nodes[0].udp_pmtu_key(ids[1], a, 1).unwrap();
    let key_b = nodes[1].udp_pmtu_key(ids[0], b, 1).unwrap();
    assert!(nodes[0].pmtu_capability(key_a).is_none());
    assert!(nodes[1].local_pmtu_capability(key_b).is_none());
    let mut request =
        bee_wire::pmtu::Packet::request([0x42; 16], 1200, key_a.hop_epoch, [0; 16]).unwrap();
    let offset = request.len() - 16;
    let tag = nodes[0].session_engine.hop_keys[&(ids[1], key_a.hop_epoch)]
        .send
        .pmtu_tag(&request[..offset]);
    request[offset..].copy_from_slice(&tag);
    let before = nodes[1]
        .stats
        .drop_reasons
        .get(&DropReason::Transport)
        .copied()
        .unwrap_or(0);
    nodes[0].transports.sockets[0]
        .send_to(&request, destination)
        .unwrap();
    nodes[1].poll(WALL, 2).unwrap();
    assert_eq!(
        nodes[1].stats.drop_reasons.get(&DropReason::Transport),
        Some(&(before + 1))
    );
}

#[test]
fn separate_tuple_bindings_keep_their_own_capabilities() {
    let mut nodes = setup_hop(2, &[(0, 1)], true).unwrap();
    let peer = nodes[1].id();
    let ipv4 = nodes[0].ready_data_endpoint(peer, 1, Some(false)).unwrap();
    let ipv6 = nodes[0].ready_data_endpoint(peer, 1, Some(true)).unwrap();
    let key4 = nodes[0].udp_pmtu_key(peer, ipv4, 1).unwrap();
    let key6 = nodes[0].udp_pmtu_key(peer, ipv6, 1).unwrap();
    assert_eq!(key4.hop_epoch, key6.hop_epoch);

    // 仅检验存储；目前握手不能为同一 epoch 的两条路径分别提交 READY。
    nodes[0]
        .session_engine
        .bind_pmtu(key4, Some(1300), Some(1400));
    nodes[0]
        .session_engine
        .bind_pmtu(key6, Some(1450), Some(1500));
    assert_eq!(nodes[0].pmtu_capability(key4), Some(1300));
    assert_eq!(nodes[0].pmtu_capability(key6), Some(1450));
    assert_eq!(nodes[0].local_pmtu_capability(key4), Some(1400));
    assert_eq!(nodes[0].local_pmtu_capability(key6), Some(1500));

    nodes[0].withdraw_endpoint(peer, ipv4);
    assert_eq!(nodes[0].pmtu_capability(key4), None);
    assert_eq!(nodes[0].local_pmtu_capability(key4), None);
    assert_eq!(nodes[0].pmtu_capability(key6), Some(1450));
    assert_eq!(nodes[0].local_pmtu_capability(key6), Some(1500));
}

#[test]
fn pmtu_bindings_are_bounded_per_peer() {
    let mut nodes = setup_hop(2, &[(0, 1)], true).unwrap();
    let peer = nodes[1].id();
    let endpoint = nodes[0].ready_data_endpoint(peer, 1, Some(false)).unwrap();
    let mut key = nodes[0].udp_pmtu_key(peer, endpoint, 1).unwrap();
    let limit = crate::MAX_BIND_ADDRESSES * crate::REBIND_MAX_ENDPOINTS;
    nodes[0].session_engine.pmtu_bindings.clear();
    nodes[0].session_engine.local_pmtu_bindings.clear();
    for generation in 0..=limit {
        key.socket_generation = generation as u64;
        nodes[0]
            .session_engine
            .bind_pmtu(key, Some(1300), Some(1400));
    }
    assert_eq!(nodes[0].session_engine.pmtu_bindings.len(), limit);
    assert_eq!(nodes[0].session_engine.local_pmtu_bindings.len(), limit);
    assert!(!nodes[0].session_engine.pmtu_bindings.contains_key(&key));
}

#[test]
fn pmtu_capability_is_limited_to_the_ready_tuple() {
    use bee_core::identity::{Identity, Trust, network_id};

    let first = Identity::generate().unwrap();
    let second = Identity::generate().unwrap();
    let mut trust = Trust::new(network_id(&first.public()));
    trust.add(first.public(), true, true);
    trust.add(second.public(), true, true);
    let binds = ["127.0.0.1:0".parse().unwrap(), "[::1]:0".parse().unwrap()];
    let mut nodes = vec![
        Node::bind(first, trust.clone(), &binds).unwrap(),
        Node::bind(second, trust, &binds).unwrap(),
    ];
    let ids = [nodes[0].id(), nodes[1].id()];
    let addresses = [nodes[0].addresses().unwrap(), nodes[1].addresses().unwrap()];
    assert!(nodes[1].transports.pmtu_platform_ready(0));
    assert!(nodes[1].transports.pmtu_platform_ready(1));
    nodes[1].transports.pmtu_socket_ready[1] = None;
    for (a, b) in [(0, 1), (1, 0)] {
        nodes[a].add_peer(ids[b], addresses[b].clone()).unwrap();
        nodes[a].set_route(ids[b], ids[b]).unwrap();
        nodes[a].probe_all(WALL, 0).unwrap();
    }
    pump(&mut nodes, 0).unwrap();
    nodes[0]
        .begin_neighbor_at(ids[1], addresses[1][1], WALL, 0)
        .unwrap();
    pump(&mut nodes, 0).unwrap();
    nodes[0]
        .begin_neighbor_at(ids[1], addresses[1][0], WALL, 1)
        .unwrap();
    pump(&mut nodes, 1).unwrap();
    let ipv6 = nodes[0].ready_data_endpoint(ids[1], 1, Some(true)).unwrap();
    let ipv4 = nodes[0]
        .ready_data_endpoint(ids[1], 1, Some(false))
        .unwrap();
    assert_eq!(
        (ipv4.address, ipv6.address),
        (addresses[1][0], addresses[1][1])
    );
    let key = nodes[0].udp_pmtu_key(ids[1], ipv6, 1).unwrap();
    assert!(
        nodes[0].session_engine.hop_keys[&(ids[1], key.hop_epoch)]
            .pmtu_max
            .is_some()
    );
    assert!(nodes[0].pmtu_capability(key).is_none());
    let key4 = nodes[0].udp_pmtu_key(ids[1], ipv4, 1).unwrap();
    assert!(nodes[0].pmtu_capability(key4).is_some());
    assert_eq!(nodes[0].outbound_budget(ids[1], ipv6, 1).unwrap(), 1200);
    session(&mut nodes, 0, 1, 1).unwrap();
    let path = crate::experiment::path(&mut nodes, &[0, 1], 1).unwrap();
    let packet = crate::experiment::ipv4(b"PMTU tuple");
    nodes[0]
        .send_packet(path, &packet, 8, Some(true), 1)
        .unwrap();
    pump(&mut nodes, 1).unwrap();
    assert_eq!(nodes[1].receive_ip().unwrap().packet, packet);
    pump(&mut nodes, 1_001).unwrap();
    assert_eq!(nodes[0].outbound_budget(ids[1], ipv4, 1_001).unwrap(), 1472);
    for now in [16_001, 32_001, 48_001] {
        pump(&mut nodes, now).unwrap();
    }
    assert!(!nodes[0].transports.pmtud.contains_key(&(ids[1], ipv6)));
    assert_eq!(
        nodes[0].outbound_budget(ids[1], ipv6, 48_001).unwrap(),
        1200
    );
    nodes[0]
        .send_packet(path, &packet, 8, Some(true), 48_001)
        .unwrap();
    pump(&mut nodes, 48_001).unwrap();
    assert_eq!(nodes[1].receive_ip().unwrap().packet, packet);
}

#[test]
fn pmtu_ack_on_another_authenticated_socket_cannot_confirm_flight() {
    let mut nodes = setup_hop(2, &[(0, 1)], true).unwrap();
    let ids = [nodes[0].id(), nodes[1].id()];
    pump(&mut nodes, 16_000).unwrap();
    pump(&mut nodes, 17_000).unwrap();
    let v4 = nodes[0]
        .ready_data_endpoint(ids[1], 17_000, Some(false))
        .unwrap();
    let v6 = nodes[0]
        .ready_data_endpoint(ids[1], 17_000, Some(true))
        .unwrap();
    let key4 = nodes[0].udp_pmtu_key(ids[1], v4, 17_000).unwrap();
    let key6 = nodes[0].udp_pmtu_key(ids[1], v6, 17_000).unwrap();
    assert_ne!(key4.socket_generation, key6.socket_generation);
    assert_eq!(key4.hop_epoch, key6.hop_epoch);
    nodes[0].poll(WALL + 47, 47_000).unwrap();
    let original = nodes[0].transports.pmtud[&(ids[1], v6)].pending.unwrap();
    assert!(nodes[0].pmtu_capability(key4).is_none());
    let signer = nodes[1].session_engine.hop_keys[&(ids[0], key6.hop_epoch)]
        .send
        .clone();
    let mut ack =
        bee_wire::pmtu::Packet::ack(original.nonce, original.size, key6.hop_epoch, [0; 16])
            .unwrap();
    let offset = ack.len() - 16;
    let tag = signer.pmtu_tag(&ack[..offset]);
    ack[offset..].copy_from_slice(&tag);
    let destination = nodes[0].addresses().unwrap()[0];
    nodes[1].transports.sockets[0]
        .send_to(&ack, destination)
        .unwrap();
    nodes[0].poll(WALL + 47, 47_001).unwrap();
    assert_eq!(
        nodes[0].transports.pmtud[&(ids[1], v6)]
            .pending
            .unwrap()
            .nonce,
        original.nonce
    );
    assert!(!nodes[0].transports.pmtud.contains_key(&(ids[1], v4)));
    assert_eq!(
        nodes[0].stats.drop_reasons.get(&DropReason::Transport),
        Some(&1)
    );
    pump(&mut nodes, 47_001).unwrap();
    assert!(nodes[0].transports.pmtud[&(ids[1], v6)].pending.is_none());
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
    pump(&mut nodes, 1_000).unwrap();
    assert_eq!(
        nodes[0].outbound_budget(ids[1], endpoint, 1_000).unwrap(),
        1472
    );
    let path = nodes[0]
        .install_with_budget(ids.clone(), 60, 1452, WALL + 1, 1_000)
        .unwrap();
    pump(&mut nodes, 1_000).unwrap();
    let packet = large_packet();

    let before = nodes[0].stats.udp_sent_frames;
    let frames = nodes[0].send_packet(path, &packet, 8, None, 1_001).unwrap();
    assert_eq!(frames.iter().map(Vec::len).collect::<Vec<_>>(), [1324]);
    assert_eq!(nodes[0].stats.udp_sent_frames - before, 1);
    pump(&mut nodes, 1_001).unwrap();
    assert_eq!(nodes[1].receive_ip().unwrap().packet, packet);

    nodes[0].lower_udp_pmtu(key, 1200, 1_002);
    pump(&mut nodes, 1_002).unwrap();
    let before = nodes[0].stats.udp_sent_frames;
    let frames = nodes[0].send_packet(path, &packet, 8, None, 1_003).unwrap();
    assert_eq!(frames.iter().map(Vec::len).collect::<Vec<_>>(), [1200, 192]);
    assert_eq!(nodes[0].stats.udp_sent_frames - before, 2);
    pump(&mut nodes, 1_003).unwrap();
    assert_eq!(nodes[1].receive_ip().unwrap().packet, packet);

    let reverse = crate::experiment::path(&mut nodes, &[1, 0], 1_003).unwrap();
    let replacement = UdpSocket::bind("127.0.0.1:0").unwrap();
    replacement.set_nonblocking(true).unwrap();
    let remote = replacement.local_addr().unwrap();
    nodes[1].transports.sockets[0] = replacement.into();
    nodes[1]
        .send_packet(reverse, &packet, 8, None, 1_004)
        .unwrap();
    pump(&mut nodes, 1_004).unwrap();
    let rebound = nodes[0].ready_data_endpoint(ids[1], 1_004, None).unwrap();
    assert_eq!(rebound.address, remote);
    assert_eq!(
        nodes[0].outbound_budget(ids[1], rebound, 1_004).unwrap(),
        1200
    );
    assert!(
        nodes[0]
            .transports
            .pmtud
            .values()
            .all(|state| state.key != key)
    );
    assert!(nodes[0].udp_pmtu_key(ids[1], endpoint, 1_004) != Some(key));
}

#[test]
fn egress_limit_expires_and_repeated_errors_refresh_it() {
    let mut nodes = setup_hop(2, &[(0, 1)], false).unwrap();
    session(&mut nodes, 0, 1, 0).unwrap();
    let ids = [nodes[0].id(), nodes[1].id()];
    for (index, peer) in [(0, ids[1]), (1, ids[0])] {
        let endpoint = nodes[index].ready_data_endpoint(peer, 0, None).unwrap();
        nodes[index]
            .transports
            .validate_transport(peer, endpoint, 1_000_000)
            .unwrap();
    }
    let endpoint = nodes[0].ready_data_endpoint(ids[1], 0, None).unwrap();
    nodes[0]
        .set_transport_mtu(ids[1], endpoint.socket, endpoint.address, 1428)
        .unwrap();
    let key = nodes[0].udp_pmtu_key(ids[1], endpoint, 0).unwrap();
    pump(&mut nodes, 1_000).unwrap();
    assert_eq!(
        nodes[0].outbound_budget(ids[1], endpoint, 1_000).unwrap(),
        1400
    );
    nodes[0].lower_udp_pmtu(key, 1200, 1_000);
    assert_eq!(
        nodes[0].outbound_budget(ids[1], endpoint, 60_999).unwrap(),
        1200
    );
    nodes[0].lower_udp_pmtu(key, 1300, 60_999);
    assert_eq!(
        nodes[0].outbound_budget(ids[1], endpoint, 61_000).unwrap(),
        1200
    );
    assert_eq!(
        nodes[0].outbound_budget(ids[1], endpoint, 120_998).unwrap(),
        1200
    );
    assert_eq!(
        nodes[0].outbound_budget(ids[1], endpoint, 120_999).unwrap(),
        1200
    );
    nodes[0]
        .set_transport_mtu(ids[1], endpoint.socket, endpoint.address, 1278)
        .unwrap();
    pump(&mut nodes, 121_000).unwrap();
    pump(&mut nodes, 122_000).unwrap();
    assert_eq!(
        nodes[0].outbound_budget(ids[1], endpoint, 122_000).unwrap(),
        1250
    );
    assert!(nodes[0].transports.pmtu_egress.is_empty());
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
        .set_transport_mtu(ids[1], endpoint.socket, endpoint.address, 1428)
        .unwrap();
    pump(&mut nodes, 1_000).unwrap();
    assert_eq!(
        nodes[0].outbound_budget(ids[1], endpoint, 1_000).unwrap(),
        1400
    );
    let path = nodes[0]
        .install_with_budget(ids.clone(), 600, 1400, WALL + 1, 1_000)
        .unwrap();
    pump(&mut nodes, 1_000).unwrap();
    for (index, peer) in [(0, ids[1]), (1, ids[0])] {
        let endpoint = nodes[index].ready_data_endpoint(peer, 0, None).unwrap();
        nodes[index]
            .transports
            .validate_transport(peer, endpoint, 1_000_000)
            .unwrap();
    }
    println!(
        "capture source={} destination={}",
        source_address, endpoint.address
    );
    nodes[0].lower_udp_pmtu(key, 1200, 1_000);
    let packet = large_packet();
    assert_eq!(
        nodes[0]
            .send_packet(path, &packet, 8, None, 1_001)
            .unwrap()
            .iter()
            .map(Vec::len)
            .collect::<Vec<_>>(),
        [1200, 192]
    );
    pump(&mut nodes, 1_001).unwrap();
    assert_eq!(nodes[1].receive_ip().unwrap().packet, packet);
    assert_eq!(
        nodes[0]
            .send_packet(path, &packet, 8, None, 61_000)
            .unwrap()
            .iter()
            .map(Vec::len)
            .collect::<Vec<_>>(),
        [1200, 192]
    );
    pump(&mut nodes, 61_000).unwrap();
    assert_eq!(nodes[1].receive_ip().unwrap().packet, packet);
    let state = nodes[0].transports.pmtud.get(&(ids[1], endpoint)).unwrap();
    assert_eq!(state.confirmed.map(|(size, _)| size), Some(1200));
    pump(&mut nodes, 62_000).unwrap();
    assert_eq!(
        nodes[0].outbound_budget(ids[1], endpoint, 62_000).unwrap(),
        1200
    );
    for now in (82_000..=602_000).step_by(20_000) {
        pump(&mut nodes, now).unwrap();
    }
    pump(&mut nodes, 603_000).unwrap();
    assert_eq!(
        nodes[0].outbound_budget(ids[1], endpoint, 603_000).unwrap(),
        1400
    );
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
    let mut pending = [rustix::event::PollFd::new(
        &**socket,
        rustix::event::PollFlags::ERR,
    )];
    let timeout = std::time::Duration::from_millis(100).try_into().unwrap();
    assert_eq!(
        rustix::event::poll(&mut pending, Some(&timeout)).unwrap(),
        1
    );
    assert!(pending[0].revents().contains(rustix::event::PollFlags::ERR));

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
        Err(Error::Transport(bee_core::TransportError::MtuTooSmall))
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
    assert!(nodes[0].pmtu_capability(key).is_some());
    nodes[0].lower_udp_pmtu(key, 1100, 0);
    assert!(matches!(
        nodes[0].ready_data_endpoint(peer, 0, None),
        Err(Error::Transport(bee_core::TransportError::MtuTooSmall))
    ));

    let replacement = nodes[0].transports.sockets[0].try_clone().unwrap();
    nodes[0].transports.sockets[0] = replacement.into();
    assert_eq!(
        nodes[0].ready_data_endpoint(peer, 1, None).unwrap(),
        original
    );
    let key = nodes[0].udp_pmtu_key(peer, original, 1).unwrap();
    assert!(nodes[0].pmtu_capability(key).is_none());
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
    pump(&mut nodes, 1_000).unwrap();
    let forward = nodes[0]
        .install_with_budget(ids.clone(), 60, 1452, WALL + 1, 1_000)
        .unwrap();
    let reverse = nodes[2]
        .install_with_budget(
            ids.iter().copied().rev().collect(),
            60,
            1452,
            WALL + 1,
            1_000,
        )
        .unwrap();
    pump(&mut nodes, 1_000).unwrap();
    let packet = large_packet();
    nodes[0]
        .send_packet(forward, &packet, 8, None, 1_001)
        .unwrap();
    pump(&mut nodes, 1_001).unwrap();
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
        1_002,
    );
    assert_eq!(nodes[1].next_hop_budget(ids[2], 1_002).unwrap(), 1200);
    assert_eq!(nodes[0].next_hop_budget(ids[1], 1_002).unwrap(), 1472);
    assert_eq!(
        nodes[0]
            .send_packet(forward, &packet, 8, None, 1_002)
            .unwrap()
            .len(),
        1
    );
    assert_eq!(
        nodes[2]
            .send_packet(reverse, &packet, 8, None, 1_002)
            .unwrap()
            .len(),
        1
    );
    pump(&mut nodes, 1_002).unwrap();
    assert!(nodes[2].receive_ip().is_none());
    assert_eq!(nodes[0].receive_ip().unwrap().packet, packet);
    assert_eq!(
        nodes[1].stats.drop_reasons.get(&DropReason::Transport),
        Some(&1)
    );

    let conservative = nodes[0].install(ids, 60, WALL + 1, 1_003).unwrap();
    pump(&mut nodes, 1_003).unwrap();
    assert_eq!(
        nodes[0]
            .send_packet(conservative, &packet, 8, None, 1_003)
            .unwrap()
            .len(),
        2
    );
    pump(&mut nodes, 1_003).unwrap();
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
        Err(Error::Transport(bee_core::TransportError::MtuTooSmall))
    ));
    let hops = nodes.iter().map(Node::id).collect();
    assert!(matches!(
        nodes[0].install(hops, 60, WALL, 1),
        Err(Error::Transport(bee_core::TransportError::MtuTooSmall))
    ));
}
