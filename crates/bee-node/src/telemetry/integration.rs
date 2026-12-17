use super::Counter;
use crate::experiment::{WALL, ipv4, path, pump, session, setup_hop};

#[test]
fn disabled_statistics_preserve_delivery_session_and_counter() {
    let mut nodes = setup_hop(2, &[(0, 1)], false).unwrap();
    session(&mut nodes, 0, 1, 0).unwrap();
    let id = path(&mut nodes, &[0, 1], 0).unwrap();
    let epoch = nodes[0].session_epoch(nodes[1].id()).unwrap();
    nodes[0].telemetry_pending_since = Some(10);
    nodes[0].telemetry_at = 600_000;
    for node in &mut nodes {
        node.set_statistics_enabled(false);
    }
    let packet = ipv4(b"statistics cannot disable security accounting");
    for counter in 0..2 {
        let frame = nodes[0].send_ip(id, &packet, 8, Some(false), 0).unwrap();
        assert_eq!(
            bee_wire::DataHeader::decode(&frame).unwrap().counter,
            counter
        );
        pump(&mut nodes, 0).unwrap();
        assert_eq!(nodes[1].receive_ip().unwrap().packet, packet);
    }
    assert_eq!(
        nodes[0].statistics_snapshot(WALL, 0).counters[Counter::PacketsSent as usize],
        0
    );
    assert_eq!(nodes[0].stats.sent_data, 2);
    assert_eq!(nodes[1].stats.delivered, 2);
    nodes[0].set_statistics_enabled(true);
    assert_eq!(nodes[0].telemetry_pending_since, None);
    assert_eq!(nodes[0].telemetry_at, 0);
    let frame = nodes[0].send_ip(id, &packet, 8, Some(false), 0).unwrap();
    assert_eq!(bee_wire::DataHeader::decode(&frame).unwrap().counter, 2);
    assert_eq!(nodes[0].session_epoch(nodes[1].id()), Some(epoch));
    assert_eq!(
        nodes[0].statistics_snapshot(WALL, 0).counters[Counter::PacketsSent as usize],
        1
    );
}

#[cfg(target_os = "linux")]
#[test]
fn config_submit_rejection_is_counted_without_management() {
    use bee_core::{
        identity::Identity,
        management::{Action, AddMember, Op, OperationClaims, PERMANENT},
    };
    let mut nodes = setup_hop(1, &[], false).unwrap();
    let root = Identity::generate().unwrap();
    let operation = Op::signed(
        &root,
        OperationClaims {
            network: nodes[0].trust.network,
            epoch: 1,
            author_seq: 1,
            issued: WALL,
            expires: PERMANENT,
            capability_proof: bee_core::management::OpId::NONE,
            parents: vec![],
        },
        Action::AddMember(AddMember {
            group: None,
            node: nodes[0].id(),
            expires: PERMANENT,
            relay: true,
            data: true,
        }),
    )
    .unwrap();
    assert!(matches!(
        nodes[0].submit_config(operation, WALL, 0),
        Err(bee_core::Error::Governance(
            bee_core::management::GovernanceError::NotEnabled
        ))
    ));
    assert_eq!(
        nodes[0].statistics_snapshot(WALL, 0).counters[Counter::ConfigSubmitRejected as usize],
        1
    );
}

#[cfg(feature = "otel")]
#[test]
fn stalled_collector_does_not_stop_real_udp_delivery() {
    use std::{
        net::TcpListener,
        sync::mpsc,
        thread,
        time::{Duration, Instant},
    };
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let endpoint = format!("http://{}", listener.local_addr().unwrap());
    let (accepted, waiting) = mpsc::sync_channel(1);
    let collector = thread::spawn(move || {
        let deadline = Instant::now() + Duration::from_secs(3);
        while Instant::now() < deadline {
            match listener.accept() {
                Ok((connection, _)) => {
                    accepted.send(()).unwrap();
                    thread::sleep(Duration::from_millis(400));
                    drop(connection);
                    return;
                }
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(1))
                }
                Err(error) => panic!("{error}"),
            }
        }
        panic!("collector request not received");
    });
    let mut nodes = setup_hop(2, &[(0, 1)], false).unwrap();
    session(&mut nodes, 0, 1, 0).unwrap();
    let id = path(&mut nodes, &[0, 1], 0).unwrap();
    let mut exporter =
        super::otel::Exporter::start(nodes[0].statistics_registry(), &endpoint).unwrap();
    let export = thread::spawn(move || {
        assert!(exporter.flush().is_err());
        let _ = exporter.shutdown();
    });
    waiting.recv_timeout(Duration::from_secs(3)).unwrap();
    let packet = ipv4(b"collector stalls, DATA remains usable");
    for counter in 0..64 {
        let frame = nodes[0].send_ip(id, &packet, 8, Some(false), 0).unwrap();
        assert_eq!(
            bee_wire::DataHeader::decode(&frame).unwrap().counter,
            counter
        );
        pump(&mut nodes, 0).unwrap();
        assert_eq!(nodes[1].receive_ip().unwrap().packet, packet);
    }
    assert_eq!(
        nodes[0].statistics_snapshot(WALL, 0).counters[Counter::PacketsSent as usize],
        64
    );
    assert_eq!(
        nodes[1].statistics_snapshot(WALL, 0).counters[Counter::DeliveredPackets as usize],
        64
    );
    assert_eq!(nodes[0].resources().tcp_queued_frames, 0);
    assert_eq!(nodes[0].session_count(), 1);
    export.join().unwrap();
    collector.join().unwrap();
}

/// A refused Collector must not reach the mapping slot either: the exporter only ever reads a
/// snapshot, while the mapping tick writes into the same registry with one relaxed atomic add.
#[cfg(all(
    target_os = "linux",
    feature = "otel",
    feature = "connectivity-mapping"
))]
#[test]
fn a_failed_collector_does_not_stop_port_mapping() {
    use crate::connectivity::mapping::tests::{
        announced, binding, bump_mapping_metrics, injected_watch, lab, test_runtime,
    };
    use crate::telemetry::Gauge;
    use std::{
        net::{Ipv4Addr, SocketAddr, SocketAddrV4},
        time::Duration,
    };
    let runtime = test_runtime();
    let mut node = lab(&[SocketAddr::from((Ipv4Addr::LOCALHOST, 0))]);
    let SocketAddr::V4(local) = node.addresses().unwrap()[0] else {
        panic!("an IPv4 socket was bound")
    };
    let external = SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 1), 40_000);
    let lease = Some(Duration::from_millis(2_000));
    node.enable_port_mapping(binding(*local.ip()), runtime.handle())
        .expect("enabled");
    let answer = injected_watch(&mut node, &runtime);
    bump_mapping_metrics(&node, 1, 1, 0);
    announced(&answer, local, external, lease);
    node.poll(WALL, 0).expect("poll");
    assert_eq!(
        node.port_mapping_observation().expect("published").external,
        external
    );

    // Bind and immediately drop, so the Collector port refuses instead of answering.
    let closed = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let endpoint = format!("http://{}", closed.local_addr().unwrap());
    drop(closed);
    let mut exporter = super::otel::Exporter::start(node.statistics_registry(), &endpoint).unwrap();
    assert!(
        exporter.flush().is_err(),
        "a refused Collector stays an error, not a panic"
    );

    // Simulate the SDK's renewal counter separately from the injected watch notification.
    bump_mapping_metrics(&node, 1, 0, 1);
    announced(&answer, local, external, lease);
    node.poll(WALL, 1_600).expect("poll");
    assert_eq!(
        node.port_mapping_observation()
            .expect("renewed")
            .observed_ms,
        1_600
    );
    let snapshot = node.statistics_snapshot(WALL, 1_600);
    assert_eq!(snapshot.counters[Counter::PortMappingAttempts as usize], 2);
    assert_eq!(snapshot.counters[Counter::PortMappingSuccess as usize], 1);
    assert_eq!(
        snapshot.counters[Counter::PortMappingRenewSuccess as usize],
        1
    );
    assert_eq!(snapshot.gauges[Gauge::PortMappingActive as usize], 1);
    assert_eq!(snapshot.gauges[Gauge::PortMappingVerified as usize], 0);
    runtime
        .block_on(node.disable_port_mapping())
        .expect("stopped");
    let _ = exporter.shutdown();
}
