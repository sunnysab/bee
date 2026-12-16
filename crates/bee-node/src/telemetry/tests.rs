use super::*;
use std::collections::BTreeSet;
use std::sync::Arc;

#[test]
fn enum_indices_and_names_are_fixed() {
    let mut names = BTreeSet::new();
    for (index, counter) in Counter::ALL.into_iter().enumerate() {
        assert_eq!(counter as usize, index);
        assert!(
            counter
                .name()
                .chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
        );
        assert!(
            names.insert(counter.name()),
            "reused name {}",
            counter.name()
        );
    }
    assert_eq!(names.len(), Counter::ALL.len());
    assert_eq!(Counter::COUNT, Counter::ALL.len());

    names.clear();
    for (index, gauge) in Gauge::ALL.into_iter().enumerate() {
        assert_eq!(gauge as usize, index);
        assert!(
            gauge
                .name()
                .chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
        );
        assert!(names.insert(gauge.name()), "reused name {}", gauge.name());
    }
    assert_eq!(names.len(), Gauge::ALL.len());
    assert_eq!(Gauge::COUNT, Gauge::ALL.len());

    names.clear();
    for (index, reason) in DropReason::ALL.into_iter().enumerate() {
        assert_eq!(reason as usize, index);
        assert!(names.insert(reason.name()), "reused name {}", reason.name());
    }
    assert_eq!(names.len(), DropReason::ALL.len());
    assert_eq!(DropReason::COUNT, DropReason::ALL.len());

    names.clear();
    for (index, kind) in HistogramKind::ALL.into_iter().enumerate() {
        assert_eq!(kind as usize, index);
        assert!(names.insert(kind.name()), "reused name {}", kind.name());
    }
    assert_eq!(HistogramKind::COUNT, HistogramKind::ALL.len());

    // Fixed arrays only: one transport slot per kind, in the frozen Udp4/Udp6/Tcp4/Tcp6 order.
    assert_eq!(
        [
            TransportKind::Udp4.index(),
            TransportKind::Udp6.index(),
            TransportKind::Tcp4.index(),
            TransportKind::Tcp6.index(),
        ],
        [0, 1, 2, 3]
    );
    assert_eq!(TRANSPORTS, 4);
    assert_eq!(BUCKETS, BOUNDS_US.len() + 1);
    assert!(BOUNDS_US.windows(2).all(|pair| pair[0] < pair[1]));
    assert_eq!(CLAIM_STATES.len(), 8);
    assert_eq!(CLAIM_STATES.iter().collect::<BTreeSet<_>>().len(), 8);
    assert_eq!(MappingFailure::COUNT, MappingFailure::ALL.len());
    assert_eq!(LookupSize::COUNT, LookupSize::ALL.len());
    for (index, reason) in MappingFailure::ALL.into_iter().enumerate() {
        assert_eq!(reason as usize, index);
        assert!(
            names.insert(reason.name()),
            "reused label {}",
            reason.name()
        );
    }
    for (index, size) in LookupSize::ALL.into_iter().enumerate() {
        assert_eq!(size as usize, index);
        assert!(names.insert(size.name()), "reused label {}", size.name());
    }
    assert!(std::mem::size_of::<Registry>() <= MEMORY_BOUND);
    assert!(std::mem::size_of::<Snapshot>() <= MEMORY_BOUND);
}

#[test]
fn disabling_stops_writes_without_resetting_history() {
    let registry = Registry::default();
    assert!(registry.enabled());
    registry.add(Counter::PacketsSent, 3);
    registry.tcp_enqueue(10);
    registry.observe(HistogramKind::PathRttMicros, 120);
    registry.record_drop("MALFORMED_FRAME");
    registry.set(Gauge::Neighbors, 2);
    registry.set_claims([1, 0, 0, 0, 0, 0, 0, 0]);

    registry.set_enabled(false);
    assert!(!registry.enabled());
    registry.add(Counter::PacketsSent, 5);
    registry.set_counter(Counter::PacketsSent, 1_000);
    registry.tcp_enqueue(99);
    registry.observe(HistogramKind::PathRttMicros, 999);
    registry.record_drop("REPLAY_WINDOW");
    registry.set(Gauge::Neighbors, 7);
    registry.set_claims([0; 8]);
    registry.tx(TransportKind::Udp4, 12, true);
    registry.rx(TransportKind::Udp4, 12);
    registry.delivered(4);

    let quiet = registry.snapshot(1_700_000_000, 42);
    assert!(!quiet.enabled);
    assert_eq!(quiet.event_time, 1_700_000_000);
    assert_eq!(quiet.monotonic_ms, 42);
    assert_eq!(quiet.counters[Counter::PacketsSent as usize], 3);
    assert_eq!(quiet.counters[Counter::TcpEnqueued as usize], 1);
    assert_eq!(quiet.counters[Counter::TcpEnqueuedBytes as usize], 10);
    assert_eq!(quiet.counters[Counter::BytesSent as usize], 0);
    assert_eq!(quiet.counters[Counter::PacketsReceived as usize], 0);
    assert_eq!(quiet.counters[Counter::BytesReceived as usize], 0);
    assert_eq!(quiet.counters[Counter::DeliveredPackets as usize], 0);
    assert_eq!(quiet.counters[Counter::DeliveredBytes as usize], 0);
    assert_eq!(quiet.counters[Counter::HopAuthFailures as usize], 0);
    assert_eq!(quiet.counters[Counter::ReplayRejects as usize], 0);
    assert_eq!(quiet.gauges[Gauge::Neighbors as usize], 2);
    assert_eq!(quiet.drops[DropReason::Malformed as usize], 1);
    assert_eq!(quiet.drops[DropReason::Replay as usize], 0);
    assert_eq!(quiet.claims, [1, 0, 0, 0, 0, 0, 0, 0]);
    let histogram = quiet.histograms[HistogramKind::PathRttMicros as usize];
    assert_eq!((histogram.count, histogram.sum_us), (1, 120));
    assert_eq!(quiet.transports[0], TransportSnapshot::default());

    registry.set_enabled(true);
    registry.add(Counter::PacketsSent, 2);
    let resumed = registry.snapshot(1_700_000_001, 43);
    assert!(resumed.enabled);
    assert_eq!(resumed.counters[Counter::PacketsSent as usize], 5);
    assert_eq!(
        resumed.histograms[HistogramKind::PathRttMicros as usize].count,
        1
    );
}

#[test]
fn udp_tcp_enqueue_and_partial_writes_stay_separate() {
    let registry = Registry::new(true);
    registry.tx(TransportKind::Udp4, 100, true);
    registry.tcp_enqueue(40);
    // A partial TCP write: bytes are out, but the frame is not.
    registry.tx(TransportKind::Tcp4, 10, false);
    registry.tx(TransportKind::Tcp4, 30, true);
    registry.rx(TransportKind::Tcp6, 7);
    registry.delivered(5);

    let snapshot = registry.snapshot(0, 0);
    assert_eq!(snapshot.counters[Counter::BytesSent as usize], 140);
    // One UDP frame plus one fully written TCP frame; the partial write is no packet.
    assert_eq!(snapshot.counters[Counter::PacketsSent as usize], 2);
    assert_eq!(snapshot.counters[Counter::TcpEnqueued as usize], 1);
    assert_eq!(snapshot.counters[Counter::TcpEnqueuedBytes as usize], 40);
    assert_eq!(snapshot.counters[Counter::PacketsReceived as usize], 1);
    assert_eq!(snapshot.counters[Counter::BytesReceived as usize], 7);
    assert_eq!(snapshot.counters[Counter::DeliveredPackets as usize], 1);
    assert_eq!(snapshot.counters[Counter::DeliveredBytes as usize], 5);

    assert_eq!(snapshot.transports[0].tx_packets, 1);
    assert_eq!(snapshot.transports[0].tx_bytes, 100);
    assert_eq!(snapshot.transports[1], TransportSnapshot::default());
    // Enqueue is not a send: the TCP slot only shows the actual writes.
    assert_eq!(snapshot.transports[2].tx_packets, 1);
    assert_eq!(snapshot.transports[2].tx_bytes, 40);
    assert_eq!(snapshot.transports[3].rx_packets, 1);
    assert_eq!(snapshot.transports[3].rx_bytes, 7);
}

#[test]
fn drop_classes_are_fixed_and_unknown_reasons_are_other() {
    let registry = Registry::new(true);
    for code in [
        "MALFORMED_FRAME",
        "COOKIE_REQUIRED",
        "REPLAY_WINDOW",
        "HOP_AUTH_FAILED",
        "CAPACITY_LIMIT",
        "EXPIRED",
        "NO_VALIDATED_TRANSPORT",
        "PACKET_ACL_DENIED",
    ] {
        registry.record_drop(code);
    }
    // An arbitrary string, an empty one and a non-ASCII one are one class, never a label.
    for code in ["peer-7f3a refused", "", "invalid"] {
        registry.record_drop(code);
    }

    let snapshot = registry.snapshot(0, 0);
    assert_eq!(snapshot.drops[DropReason::Malformed as usize], 1);
    assert_eq!(snapshot.drops[DropReason::Unauthorized as usize], 1);
    assert_eq!(snapshot.drops[DropReason::Replay as usize], 1);
    assert_eq!(snapshot.drops[DropReason::HopAuth as usize], 1);
    assert_eq!(snapshot.drops[DropReason::Capacity as usize], 1);
    assert_eq!(snapshot.drops[DropReason::Expired as usize], 1);
    assert_eq!(snapshot.drops[DropReason::Transport as usize], 1);
    assert_eq!(snapshot.drops[DropReason::Other as usize], 3);
    assert_eq!(snapshot.drops[DropReason::PacketAclDenied as usize], 1);
    assert_eq!(snapshot.drops.iter().sum::<u64>(), 11);
    assert_eq!(snapshot.counters[Counter::HopAuthFailures as usize], 1);
    assert_eq!(snapshot.counters[Counter::ReplayRejects as usize], 1);

    assert_eq!(DropReason::classify("HOP"), DropReason::Other);
    assert_eq!(
        DropReason::classify("REBIND_CHALLENGE_EXPIRED"),
        DropReason::Expired
    );
    for code in [
        "RETRY_RATE_LIMITED",
        "RESPONSE_RESOURCE_LIMITED",
        "OUTPUT_RESOURCE_LIMITED",
        "HOP_KEY_RESOURCE_LIMITED",
        "HOP_HANDSHAKE_BUSY",
        "REBIND_ENDPOINT_CAPACITY",
        "REBIND_PROBE_CREDIT",
    ] {
        assert_eq!(DropReason::classify(code), DropReason::Capacity);
    }
    for code in ["HOP_KEY_NOT_FOUND", "HOP_EPOCH_REUSE"] {
        assert_eq!(DropReason::classify(code), DropReason::Other);
    }
    assert_eq!(
        DropReason::classify("MANAGEMENT_QUEUED_ACCESS_REJECTED"),
        DropReason::Unauthorized
    );
}

#[test]
fn mapping_failures_and_lookup_sizes_are_closed_buckets() {
    let registry = Registry::new(true);
    for code in [
        "PORT_MAPPING_SCOPE_DENIED",
        "PORT_MAPPING_REQUIRES_HOP_AUTH",
        "PORT_MAPPING_POLICY_DENIED",
        "PORT_MAPPING_POLICY_UNKNOWN",
        "PORT_MAPPING_BINDING_MISMATCH",
        "PORT_MAPPING_SOCKET_AMBIGUOUS",
        "PORT_MAPPING_CLIENT_FAILED",
        "PORT_MAPPING_ALREADY_ACTIVE",
    ] {
        registry.record_mapping_failure(code);
    }
    // An unknown or empty code is one fixed class, never a label of its own.
    registry.record_mapping_failure("NOT_A_MEMBER");
    registry.record_mapping_failure("");
    for count in [0, 1, 8, 9, 32, 33, 64, 65] {
        registry.record_lookup_result(count);
    }

    let snapshot = registry.snapshot(0, 0);
    assert_eq!(snapshot.mapping_failures[MappingFailure::Scope as usize], 2);
    assert_eq!(
        snapshot.mapping_failures[MappingFailure::Policy as usize],
        2
    );
    assert_eq!(
        snapshot.mapping_failures[MappingFailure::Binding as usize],
        2
    );
    assert_eq!(
        snapshot.mapping_failures[MappingFailure::Backend as usize],
        2
    );
    assert_eq!(snapshot.mapping_failures[MappingFailure::Other as usize], 2);
    assert_eq!(snapshot.mapping_failures.iter().sum::<u64>(), 10);

    assert_eq!(snapshot.lookup_results[LookupSize::Empty as usize], 1);
    assert_eq!(snapshot.lookup_results[LookupSize::UpTo8 as usize], 2);
    assert_eq!(snapshot.lookup_results[LookupSize::UpTo32 as usize], 2);
    // 33, 64 and the capped 65 share the last bucket.
    assert_eq!(snapshot.lookup_results[LookupSize::UpTo64 as usize], 3);
    assert_eq!(snapshot.lookup_results.iter().sum::<u64>(), 8);
}

#[test]
fn batched_mapping_failures_and_drops_saturate() {
    let registry = Registry::new(true);
    for (code, class) in [
        ("PORT_MAPPING_TIMEOUT", MappingFailure::Timeout),
        ("PORT_MAPPING_REFUSED", MappingFailure::Refused),
        ("PORT_MAPPING_UNSUPPORTED", MappingFailure::Unsupported),
        ("PORT_MAPPING_FAILED", MappingFailure::Failed),
    ] {
        registry.record_mapping_failure_count(code, u64::MAX - 1);
        registry.record_mapping_failure_count(code, 2);
        assert_eq!(
            registry.snapshot(0, 0).mapping_failures[class as usize],
            u64::MAX
        );
    }
    registry.record_drop_count("HOP_AUTH_FAILED", u64::MAX);
    registry.record_drop("HOP_AUTH_FAILED");
    let snapshot = registry.snapshot(0, 0);
    assert_eq!(snapshot.drops[DropReason::HopAuth as usize], u64::MAX);
    assert_eq!(
        snapshot.counters[Counter::HopAuthFailures as usize],
        u64::MAX
    );
    registry.set_enabled(false);
    registry.record_mapping_failure_count("PORT_MAPPING_TIMEOUT", 1);
    registry.record_drop_count("REPLAY_WINDOW", 4);
    assert_eq!(
        registry.snapshot(0, 0).drops[DropReason::Replay as usize],
        0
    );
}

#[test]
fn histogram_buckets_are_bounded_and_non_cumulative() {
    let registry = Registry::new(true);
    for sample in [0, 100, 101, 1_000_000, 1_000_001] {
        registry.observe(HistogramKind::PathRttMicros, sample);
    }

    let histogram = registry.snapshot(0, 0).histograms[HistogramKind::PathRttMicros as usize];
    assert_eq!(histogram.buckets, [2, 1, 0, 0, 0, 0, 0, 1, 1]);
    assert_eq!(histogram.count, 5);
    assert_eq!(histogram.sum_us, 2_000_202);
    assert_eq!(histogram.buckets.iter().sum::<u64>(), histogram.count);
    let other = registry.snapshot(0, 0).histograms[HistogramKind::ManagementPersistMicros as usize];
    assert_eq!(other, HistogramSnapshot::default());

    // Anything above the last bound can only land in the single overflow bucket.
    registry.observe(HistogramKind::PathRttMicros, u64::MAX);
    let overflow = registry.snapshot(0, 0).histograms[HistogramKind::PathRttMicros as usize];
    assert_eq!(overflow.buckets[8], 2);
    assert_eq!(overflow.count, 6);
    assert_eq!(overflow.sum_us, u64::MAX);
}

#[test]
fn counters_and_histograms_saturate_instead_of_wrapping() {
    let registry = Registry::new(true);
    registry.add(Counter::BytesSent, u64::MAX - 1);
    registry.add(Counter::BytesSent, 5);
    registry.add(Counter::BytesSent, 1);
    assert_eq!(
        registry.snapshot(0, 0).counters[Counter::BytesSent as usize],
        u64::MAX
    );
    registry.set_counter(Counter::BytesSent, 7);
    assert_eq!(
        registry.snapshot(0, 0).counters[Counter::BytesSent as usize],
        u64::MAX
    );

    registry.observe(HistogramKind::ManagementPersistMicros, u64::MAX);
    registry.observe(HistogramKind::ManagementPersistMicros, 10);
    let histogram =
        registry.snapshot(0, 0).histograms[HistogramKind::ManagementPersistMicros as usize];
    assert_eq!(histogram.count, 2);
    assert_eq!(histogram.sum_us, u64::MAX);
    assert_eq!(histogram.buckets[8], 1);
    assert_eq!(histogram.buckets[0], 1);
    assert_eq!(DropReason::classify("BAD_HOP_MAC"), DropReason::HopAuth);
    assert_eq!(DropReason::classify("IO_ERROR"), DropReason::Transport);
}

#[test]
fn set_counter_never_rewinds_and_gauges_overwrite() {
    let registry = Registry::default();
    registry.set_counter(Counter::ConfigCommitted, 9);
    registry.set_counter(Counter::ConfigCommitted, 5);
    assert_eq!(
        registry.snapshot(0, 0).counters[Counter::ConfigCommitted as usize],
        9
    );
    registry.add(Counter::ConfigCommitted, 1);
    assert_eq!(
        registry.snapshot(0, 0).counters[Counter::ConfigCommitted as usize],
        10
    );

    registry.set(Gauge::TcpQueued, 4);
    registry.set(Gauge::TcpQueued, 1);
    let gauges = registry.snapshot(0, 0).gauges;
    assert_eq!(gauges[Gauge::TcpQueued as usize], 1);
    assert_eq!(gauges[Gauge::Inbox as usize], 0);

    registry.set_claims([3, 1, 2, 8, 1, 2, 4, 5]);
    assert_eq!(registry.snapshot(0, 0).claims, [3, 1, 2, 8, 1, 2, 4, 5]);
}

#[test]
fn concurrent_adds_do_not_lose_counts() {
    const THREADS: usize = 4;
    const ADDS: usize = 10_000;
    let registry = Arc::new(Registry::new(true));
    let handles: Vec<_> = (0..THREADS)
        .map(|_| {
            let registry = Arc::clone(&registry);
            std::thread::spawn(move || {
                for _ in 0..ADDS {
                    registry.add(Counter::ForwardedPackets, 1);
                    registry.observe(HistogramKind::PathRttMicros, 250_000);
                }
            })
        })
        .collect();
    for handle in handles {
        handle.join().unwrap();
    }

    let total = (THREADS * ADDS) as u64;
    let snapshot = registry.snapshot(0, 0);
    assert_eq!(snapshot.counters[Counter::ForwardedPackets as usize], total);
    let histogram = snapshot.histograms[HistogramKind::PathRttMicros as usize];
    assert_eq!(histogram.count, total);
    assert_eq!(histogram.sum_us, total * 250_000);
    assert_eq!(histogram.buckets[6], total);
}
