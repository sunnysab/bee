//! Explicit loopback comparison; never included in normal regression runs.
use super::{Counter, Gauge};
use crate::experiment::{WALL, ipv4, path, pump, session, setup_hop};
use std::time::{Duration, Instant};

#[cfg(target_os = "linux")]
fn usage() -> libc::rusage {
    let mut usage = std::mem::MaybeUninit::uninit();
    // SAFETY: getrusage initializes the provided rusage on successful return.
    assert_eq!(
        unsafe { libc::getrusage(libc::RUSAGE_SELF, usage.as_mut_ptr()) },
        0
    );
    unsafe { usage.assume_init() }
}
fn cpu_seconds(usage: &libc::rusage) -> f64 {
    usage.ru_utime.tv_sec as f64
        + usage.ru_utime.tv_usec as f64 / 1e6
        + usage.ru_stime.tv_sec as f64
        + usage.ru_stime.tv_usec as f64 / 1e6
}

#[test]
#[ignore = "explicit three-mode performance evidence only"]
fn three_mode_measurement() {
    let mode = std::env::var("MESH_TEST_STATISTICS_MODE").expect("explicit mode");
    assert!(["off", "builtin", "otel"].contains(&mode.as_str()));
    let mut nodes = setup_hop(2, &[(0, 1)], false).unwrap();
    for node in &mut nodes {
        node.set_statistics_enabled(mode != "off");
    }
    session(&mut nodes, 0, 1, 0).unwrap();
    let id = path(&mut nodes, &[0, 1], 0).unwrap();
    #[cfg(feature = "otel")]
    let mut exporters = Vec::new();
    if mode == "otel" {
        #[cfg(feature = "otel")]
        for node in &nodes {
            exporters.push(
                super::otel::Exporter::start(
                    node.statistics_registry(),
                    &std::env::var("MESH_TEST_OTEL_ENDPOINT").expect("explicit collector"),
                )
                .unwrap(),
            );
        }
        #[cfg(not(feature = "otel"))]
        panic!("otel feature required");
    }
    let mut packet = ipv4(&[7; 256]);
    assert_eq!(packet[9], 253); // This fixture carries raw protocol-253 payload, not a UDP header.
    let before = usage();
    let start = Instant::now();
    let mut delivered = 0u64;
    let mut attempted = 0u64;
    let mut sent_ok = 0u64;
    let mut rejected = 0u64;
    let mut samples = Vec::with_capacity(8192);
    let mut max_retained = 0usize;
    while start.elapsed() < Duration::from_secs(3) {
        let now = start.elapsed().as_millis() as u64;
        packet[20..28].copy_from_slice(&attempted.to_be_bytes());
        packet[28..36].copy_from_slice(&(start.elapsed().as_micros() as u64).to_be_bytes());
        attempted += 1;
        match nodes[0].send_ip(id, &packet, 8, Some(false), now) {
            Ok(_) => sent_ok += 1,
            Err(mesh_core::Error::Invalid("OUTPUT_RESOURCE_LIMITED")) => rejected += 1,
            Err(error) => panic!("send failed: {error}"),
        }
        pump(&mut nodes, now).unwrap();
        while let Some(received) = nodes[1].receive_ip() {
            assert_eq!(received.packet.len(), packet.len());
            let sent_us = u64::from_be_bytes(received.packet[28..36].try_into().unwrap());
            if delivered.is_multiple_of(16) {
                let micros = (start.elapsed().as_micros() as u64).saturating_sub(sent_us);
                if samples.len() < 8192 {
                    samples.push(micros);
                } else {
                    samples[(delivered as usize / 16) % 8192] = micros;
                }
                max_retained = max_retained.max(
                    nodes
                        .iter()
                        .map(|node| node.resources().retained_packet_bytes)
                        .sum(),
                );
            }
            delivered += 1;
        }
    }
    let elapsed = start.elapsed().as_secs_f64();
    let after = usage();
    let statistics = nodes[0].statistics_snapshot(WALL, 3000);
    assert_eq!(nodes[0].stats.sent_data, sent_ok);
    assert_eq!(nodes[1].stats.delivered, delivered);
    assert_eq!(
        statistics.counters[Counter::PacketsSent as usize],
        if mode == "off" { 0 } else { sent_ok }
    );
    assert_eq!(statistics.gauges[Gauge::TcpQueued as usize], 0);
    samples.sort_unstable();
    let percentile = |percent: usize| samples[(samples.len() - 1) * percent / 100];
    let cpu = cpu_seconds(&after) - cpu_seconds(&before);
    println!(
        "MANAGEMENT_STATISTICS_RESULT {}",
        serde_json::json!({"mode":mode,"scope":"loopback_udp_to_receive_ip","feature_otel":cfg!(feature="otel"),"seconds":elapsed,"packets":delivered,"attempted_packets":attempted,"sent_packets":sent_ok,"send_rejected":rejected,"receiver_dropped":nodes[1].stats.dropped,"receiver_drop_reasons":nodes[1].stats.drop_reasons,"node_io_budget_bytes":crate::NODE_IO_BUDGET_BYTES,"peer_io_budget_bytes":crate::PEER_IO_BUDGET_BYTES,"payload_bytes":packet.len(),"pps":delivered as f64/elapsed,"cpu_seconds":cpu,"cpu_percent_one_core":cpu/elapsed*100.0,"peak_rss_kib":after.ru_maxrss,"peak_retained_packet_bytes":max_retained,"latency_sample_count":samples.len(),"latency_sampling":"one_in_16_bounded_ring_8192","one_way_delivery_us":{"p50":percentile(50),"p95":percentile(95),"p99":percentile(99)},"public_deployment_allowed":false})
    );
    #[cfg(feature = "otel")]
    for exporter in &mut exporters {
        let _ = exporter.shutdown();
    }
}
