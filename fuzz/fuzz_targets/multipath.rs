#![no_main]
//! Controlled aggregate Manager state fuzz: READY DTOs only, no real I/O.
use libfuzzer_sys::fuzz_target;
use mesh_core::{
    EpochId, Error, NetworkId, NodeId, PathId,
    transport::{NetScope, PUBLIC_DEPLOYMENT_ALLOWED, TransportKind},
};
use mesh_path::manager::{
    AGGREGATE_LEAD_US, AggregateConfig, FlowKey, Manager, ReadyPath, ScheduleMode,
};
use std::io::ErrorKind;
use std::net::{IpAddr, Ipv4Addr};

const _: () = assert!(!PUBLIC_DEPLOYMENT_ALLOWED);
const NET: NetworkId = [1; 32];
const PEER: NodeId = [2; 32];
const EPOCH: EpochId = [3; 16];
const P4: PathId = [4; 16];
const P6: PathId = [6; 16];

fn word(data: &[u8], offset: usize) -> u64 {
    let mut bytes = [0u8; 8];
    for (index, byte) in bytes.iter_mut().enumerate() {
        *byte = data.get(offset + index).copied().unwrap_or(0);
    }
    u64::from_le_bytes(bytes)
}

fn flow(port: u16) -> FlowKey {
    FlowKey {
        source: IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)),
        destination: IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2)),
        source_port: port,
        destination_port: 443,
        protocol: 6,
    }
}

fn service_us(ip_bytes: usize, outer_bytes: u128, capacity_bps: u64) -> u128 {
    let bits = (u128::from(ip_bytes as u64) + 44 + outer_bytes) * 8;
    bits.saturating_mul(1_000_000)
        .div_ceil(u128::from(capacity_bps))
}

fn ready(path: PathId, kind: TransportKind, now: u64) -> ReadyPath {
    ReadyPath {
        path,
        peer: PEER,
        epoch: EPOCH,
        network: NET,
        transport: path[0] as u64,
        kind,
        next_hop: PEER,
        validated_at: now,
        expires_at: now + 10_000,
        rtt_us: None,
        loss_ppm: None,
    }
}

fuzz_target!(|data: &[u8]| {
    let ip_bytes = 1 + usize::from(word(data, 0) as u16);
    let mut capacity = [word(data, 16), word(data, 24)];
    let mut latency = [word(data, 32) as u32, word(data, 40) as u32];
    // Exercise both branches even before libFuzzer grows the initial corpus.
    let known_valid = data.first().copied().unwrap_or_default() & 1 == 0;
    if known_valid {
        capacity = capacity.map(|bps| 1 + bps % 8_000_000);
        latency = latency.map(|us| us % 1_000);
    }
    let now = word(data, 8).min(u64::MAX - 10_001);
    let other = flow(40_001);
    let flow = flow(40_000);

    let mut manager = Manager::new(NET, NetScope::LoopbackLab).unwrap();
    assert_eq!(manager.mode(), ScheduleMode::Failover);
    let config = AggregateConfig {
        flow,
        capacity_bps: capacity,
        latency_us: latency,
    };
    match manager.configure_aggregate(config) {
        Ok(()) => assert_eq!(manager.aggregate_config(), Some(config)),
        Err(Error::Invalid("BAD_AGGREGATE_CONFIG")) => {
            assert!(!known_valid, "bounded low-skew fixture must be accepted");
            assert_eq!(manager.aggregate_config(), None);
            assert_eq!(manager.mode(), ScheduleMode::Failover);
            assert!(manager.aggregate_queue(now).is_empty());
            assert!(manager.flow_bindings().is_empty());
            return;
        }
        Err(error) => panic!("unexpected model validation error: {error:?}"),
    }
    manager.set_mode(ScheduleMode::Aggregate).unwrap();
    manager
        .ready(ready(P4, TransportKind::Udp4, now), now)
        .unwrap();
    manager
        .ready(ready(P6, TransportKind::Udp6, now), now)
        .unwrap();
    assert!(matches!(
        manager.select(PEER, flow, EPOCH, now),
        Err(Error::Invalid("AGGREGATE_PACKET_SIZE_REQUIRED"))
    ));

    let mut sent = [0u64; 2];
    for _ in 0..256 {
        let queue_before = manager.aggregate_queue(now);
        let bindings_before = manager.flow_bindings();
        match manager.select_packet(PEER, flow, EPOCH, ip_bytes, now) {
            Ok(selected) if selected.path == P4 => sent[0] += 1,
            Ok(selected) if selected.path == P6 => sent[1] += 1,
            Ok(selected) => panic!("unexpected aggregate path: {:?}", selected.path),
            Err(Error::Io(error)) => {
                assert_eq!(error.kind(), ErrorKind::WouldBlock);
                assert_eq!(error.to_string(), "AGGREGATE_PACING");
                assert_eq!(manager.aggregate_queue(now), queue_before);
                assert_eq!(manager.flow_bindings(), bindings_before);
            }
            Err(other) => panic!("unexpected select_packet error: {other:?}"),
        }
    }

    let service = [
        service_us(ip_bytes, 28, capacity[0]),
        service_us(ip_bytes, 48, capacity[1]),
    ];
    for family in 0..2 {
        let limit = u128::from(AGGREGATE_LEAD_US) / service[family] + 1;
        assert!(u128::from(sent[family]) <= limit);
    }
    let queue = manager.aggregate_queue(now);
    assert!(queue.len() <= 2 && manager.path_count() <= 2);
    for (path, queued) in queue {
        let family = if path == P4 {
            0
        } else if path == P6 {
            1
        } else {
            panic!("unexpected queued path: {:?}", path)
        };
        assert!(u128::from(queued) <= u128::from(AGGREGATE_LEAD_US) + service[family]);
    }
    assert!(sent[0] + sent[1] > 0);

    assert!(matches!(
        manager.select(PEER, other, EPOCH, now),
        Err(Error::Invalid("AGGREGATE_SESSION_EXCLUSIVE"))
    ));
    let _ = manager.invalidate(P4, now);
    let _ = manager.withdraw(P6);
    let _ = manager.withdraw(P4);
    let _ = manager.invalidate(P6, now);
    assert_eq!(manager.path_count(), 0);
    assert_eq!(manager.flow_count(), 0);
    manager.tick(now + 10_001);
    assert_eq!(manager.mode(), ScheduleMode::Aggregate);
    assert_eq!(manager.path_count(), 0);
    assert!(matches!(
        manager.select(PEER, other, EPOCH, now + 10_001),
        Err(Error::Invalid("NO_VALIDATED_PATH"))
    ));
});
