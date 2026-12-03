//! Path-local accounting over the unchanged authenticated data plane.
use crate::Node;
use crate::experiment::{WALL, ipv4, path, pump, session, setup_hop};
use crate::metrics::PathMetrics;
use bee_core::PathId;
use bee_wire::DataHeader;
use std::time::Duration;

fn metrics(node: &Node, path: PathId) -> PathMetrics {
    node.path_metrics()
        .into_iter()
        .find(|(id, _)| *id == path)
        .expect("missing path metrics")
        .1
}

#[test]
fn dual_paths_count_actual_family_bytes_without_counting_replays() {
    let mut nodes = setup_hop(2, &[(0, 1)], true).unwrap();
    session(&mut nodes, 0, 1, 0).unwrap();
    let paths = [
        path(&mut nodes, &[0, 1], 0).unwrap(),
        path(&mut nodes, &[0, 1], 0).unwrap(),
    ];
    let packet = ipv4(b"path metrics share one Session but not counters");
    for (family, id) in paths.into_iter().enumerate() {
        let frame = nodes[0]
            .send_ip(id, &packet, 8, Some(family == 1), 0)
            .unwrap();
        assert_eq!(DataHeader::decode(&frame).unwrap().counter, family as u64);
        pump(&mut nodes, 0).unwrap();
        assert_eq!(nodes[1].receive_ip().unwrap().packet, packet);
        let statistics = nodes[0].statistics_snapshot(WALL, 0);
        assert_eq!(
            statistics.counters[crate::telemetry::Counter::PacketsSent as usize],
            family as u64 + 1
        );
        assert_eq!(statistics.transports[family].tx_bytes, frame.len() as u64);
        assert_eq!(
            nodes[1].statistics_snapshot(WALL, 0).counters
                [crate::telemetry::Counter::DeliveredPackets as usize],
            family as u64 + 1
        );
        let sent = metrics(&nodes[0], id);
        let received = metrics(&nodes[1], id);
        assert_eq!(sent.udp_sent_frames, 1);
        assert_eq!(sent.udp_sent_bytes, frame.len() as u64);
        assert_eq!(sent.transports[family].tx_bytes, frame.len() as u64);
        assert_eq!(received.transports[family].rx_bytes, frame.len() as u64);
        assert_eq!(received.rx_verified_frames, 1);
        assert_eq!((sent.queued_frames, sent.queued_bytes), (0, 0));
        assert_eq!((sent.rtt_us, sent.loss_ppm), (None, None));
        let source = nodes[0].addresses().unwrap()[family];
        assert!(
            nodes[1]
                .datagram(source, &mut frame.clone(), WALL, 0, true)
                .is_err()
        );
        assert_eq!(metrics(&nodes[1], id).rx_verified_frames, 1);
        assert!(nodes[1].receive_ip().is_none());
        let destination = nodes[1].addresses().unwrap()[family];
        nodes[0].transports.sockets[family]
            .send_to(&frame, destination)
            .unwrap();
        pump(&mut nodes, 0).unwrap();
        assert_eq!(
            nodes[1].statistics_snapshot(WALL, 0).counters
                [crate::telemetry::Counter::ReplayRejects as usize],
            family as u64 + 1
        );
    }
    assert_eq!((nodes[0].session_count(), nodes[1].session_count()), (1, 1));
    assert_eq!(nodes[0].resources().path_metrics, 2);
    assert!(nodes[0].record_path_probe([0xff; 16], Some(10), 0).is_err());
    assert_eq!(nodes[0].resources().path_metrics, 2);
    nodes[0].record_path_probe(paths[0], Some(80), 0).unwrap();
    nodes[0].record_path_probe(paths[0], None, 0).unwrap();
    assert_eq!(metrics(&nodes[0], paths[0]).rtt_us, Some(80));
    assert_eq!(metrics(&nodes[0], paths[0]).loss_ppm, Some(500_000));
}

#[test]
fn relay_bytes_are_per_hop_not_duplicate_business_delivery() {
    let mut nodes = setup_hop(3, &[(0, 1), (1, 2)], false).unwrap();
    session(&mut nodes, 0, 2, 0).unwrap();
    let id = path(&mut nodes, &[0, 1, 2], 0).unwrap();
    let packet = ipv4(b"relay path accounting");
    let frame = nodes[0].send_ip(id, &packet, 8, Some(false), 0).unwrap();
    pump(&mut nodes, 0).unwrap();
    assert_eq!(nodes[2].receive_ip().unwrap().packet, packet);
    for node in &nodes {
        assert!(metrics(node, id).via_relay);
    }
    let middle = metrics(&nodes[1], id);
    assert_eq!((middle.rx_verified_frames, middle.udp_sent_frames), (1, 1));
    assert_eq!(middle.rx_verified_bytes, frame.len() as u64);
    assert_eq!(middle.udp_sent_bytes, frame.len() as u64);
    assert_eq!(nodes[1].stats.forwarded, 1);
    assert_eq!(
        nodes[1].statistics_snapshot(WALL, 0).counters
            [crate::telemetry::Counter::ForwardedPackets as usize],
        1
    );
    assert_eq!(
        nodes[1].statistics_snapshot(WALL, 0).counters
            [crate::telemetry::Counter::DeliveredPackets as usize],
        0
    );
    assert!(nodes[2].receive_ip().is_none());
}

#[test]
fn tcp_enqueue_and_actual_write_are_not_conflated() {
    let mut nodes = setup_hop(2, &[(0, 1)], false).unwrap();
    for node in &mut nodes {
        node.path_runtime.paths.enable_churn_policy(64).unwrap();
    }
    session(&mut nodes, 0, 1, 0).unwrap();
    let peers = [nodes[0].id(), nodes[1].id()];
    let addresses = [
        nodes[0].addresses().unwrap()[0],
        nodes[1].addresses().unwrap()[0],
    ];
    let (left, right) = crate::stream::lab_pair(100).unwrap();
    nodes[0]
        .attach_tcp(peers[1], 0, addresses[1], left, WALL, 100)
        .unwrap();
    nodes[1]
        .attach_tcp(peers[0], 0, addresses[0], right, WALL, 100)
        .unwrap();
    nodes[0].begin_neighbor(peers[1], WALL, 100).unwrap();
    for _ in 0..30 {
        pump(&mut nodes, 100).unwrap();
        std::thread::sleep(Duration::from_millis(1));
    }
    let id = path(&mut nodes, &[0, 1], 100).unwrap();
    let packet = ipv4(b"only real TCP writes are online bytes");
    let frame = nodes[0].send_ip(id, &packet, 8, Some(false), 100).unwrap();
    let queued = metrics(&nodes[0], id);
    assert_eq!((queued.tcp_enqueued_frames, queued.tcp_sent_frames), (1, 0));
    assert_eq!(queued.tcp_written_bytes, 0);
    let statistics = nodes[0].statistics_snapshot(WALL, 100);
    assert_eq!(
        statistics.counters[crate::telemetry::Counter::PacketsSent as usize],
        0
    );
    assert_eq!(
        statistics.counters[crate::telemetry::Counter::TcpEnqueued as usize],
        1
    );
    assert_eq!(
        (queued.queued_frames, queued.queued_bytes),
        (1, frame.len() + 2)
    );
    nodes[0].release(id, WALL, 100).unwrap();
    assert_eq!(metrics(&nodes[0], id).queued_frames, 1);
    assert!(nodes[0].send_ip(id, &packet, 8, Some(false), 100).is_err());
    for _ in 0..30 {
        pump(&mut nodes, 100).unwrap();
        std::thread::sleep(Duration::from_millis(1));
    }
    assert_eq!(nodes[1].receive_ip().unwrap().packet, packet);
    let sent = metrics(&nodes[0], id);
    assert_eq!((sent.tcp_enqueued_frames, sent.tcp_sent_frames), (1, 1));
    assert_eq!(sent.tcp_written_bytes, frame.len() as u64 + 2);
    let statistics = nodes[0].statistics_snapshot(WALL, 100);
    assert_eq!(
        statistics.counters[crate::telemetry::Counter::PacketsSent as usize],
        1
    );
    assert_eq!(statistics.transports[3].tx_bytes, frame.len() as u64 + 2);
    assert_eq!(
        nodes[1].statistics_snapshot(WALL, 100).transports[3].rx_bytes,
        frame.len() as u64 + 2
    );
    assert_eq!(sent.transports[3].tx_bytes, frame.len() as u64 + 2);
    assert_eq!((sent.queued_frames, sent.queued_bytes), (0, 0));
    assert_eq!(
        metrics(&nodes[1], id).transports[3].rx_bytes,
        frame.len() as u64
    );
    // TCP flush/deadline handling precedes the 1440-second Installer GC.
    pump(&mut nodes, 1_500_000).unwrap();
    assert_eq!(nodes[0].resources().tcp_connections, 0);
    assert!(!nodes[0].path_runtime.paths.contains_path(id));
    assert!(nodes[0].path_metrics().iter().all(|(path, _)| *path != id));
}

#[cfg(target_os = "linux")]
#[test]
fn native_close_retires_metrics_with_the_existing_capability() {
    let mut nodes = setup_hop(2, &[(0, 1)], false).unwrap();
    session(&mut nodes, 0, 1, 0).unwrap();
    let id = path(&mut nodes, &[0, 1], 0).unwrap();
    nodes[0]
        .send_ip(id, &ipv4(b"metrics retired"), 8, None, 0)
        .unwrap();
    let peer = nodes[1].identity.public();
    crate::permit::tests::with_synthetic_native(&mut nodes[0], &[peer], |node| {
        node.native_io.native.as_ref().unwrap().close();
        assert_eq!(node.path_metrics().len(), node.resources().path_metrics);
        assert!(node.record_path_probe(id, Some(10), 0).is_err());
        assert!(node.path_metrics().is_empty());
        assert_eq!(node.resources().path_metrics, 0);
    });
}
