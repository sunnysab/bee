//! Real loopback HOP_AUTH integration for the bounded local path selector.
//!
//! Two READY paths between the same A-B pair (UDP4 and UDP6) are installed with the
//! existing `experiment` helpers, then every DATA packet is sent to the path the
//! selector returned. The selector is a hint only: each round re-checks
//! `Node::is_active`, and the wire frames prove one shared Session/Counter space.
//!
//! Clock and quality are simulated: `rtt_us`/`loss_ppm` are supplied samples on a
//! fake monotonic millisecond clock. These runs measure protocol continuity, not
//! P50/P95 latency, throughput, NAT behaviour or public reachability.

use crate::Node;
use crate::experiment::{ipv4, ipv6, path, pump, session, setup_hop};
use mesh_core::transport::{NetScope, TransportKind};
use mesh_core::{EpochId, Error, NetworkId, NodeId, PathId};
use mesh_path::manager::{
    COOLDOWN_MS, FlowKey, Manager, REASON_QUALITY, REASON_STICKY, ReadyPath, Selected,
};
use mesh_wire::DataHeader;
use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

const TTL: u8 = 8;
const LEASE_MS: u64 = 60_000;

struct Lab {
    nodes: Vec<Node>,
    peer: NodeId,
    epoch: EpochId,
    network: NetworkId,
    v4: PathId,
    v6: PathId,
}

/// One dual-stack HOP_AUTH A-B pair, one business Session, two READY paths.
fn lab() -> Lab {
    let mut nodes = setup_hop(2, &[(0, 1)], true).unwrap();
    session(&mut nodes, 0, 1, 0).unwrap();
    let v4 = path(&mut nodes, &[0, 1], 0).unwrap();
    let v6 = path(&mut nodes, &[0, 1], 0).unwrap();
    let peer = nodes[1].id();
    let epoch = nodes[0].session_epoch(peer).unwrap();
    let network = nodes[0].trust.network;
    Lab {
        nodes,
        peer,
        epoch,
        network,
        v4,
        v6,
    }
}

fn readiness(
    lab: &Lab,
    path: PathId,
    transport: u64,
    kind: TransportKind,
    rtt_us: u32,
    now: u64,
) -> ReadyPath {
    ReadyPath {
        path,
        peer: lab.peer,
        epoch: lab.epoch,
        network: lab.network,
        transport,
        kind,
        next_hop: lab.peer,
        validated_at: 0,
        expires_at: now + LEASE_MS,
        rtt_us: Some(rtt_us),
        loss_ppm: Some(0),
    }
}

fn business_v4() -> FlowKey {
    FlowKey {
        source: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
        destination: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
        source_port: 40_000,
        destination_port: 40_001,
        protocol: 17,
    }
}

fn business_v6() -> FlowKey {
    FlowKey {
        source: IpAddr::V6(Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 1)),
        destination: IpAddr::V6(Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 2)),
        source_port: 40_002,
        destination_port: 40_003,
        protocol: 253,
    }
}

/// Send through the selected path and return the wire frame for header inspection.
fn send(lab: &mut Lab, selected: &Selected, packet: &[u8], now: u64) -> Vec<u8> {
    assert_eq!(
        selected.epoch, lab.epoch,
        "selection left the business epoch"
    );
    // The selector is a hint: the Installer stays authoritative for label/peer/epoch.
    assert!(
        lab.nodes[0].is_active(selected.path, now),
        "selector returned a path the Installer does not confirm"
    );
    lab.nodes[0]
        .send_ip(
            selected.path,
            packet,
            TTL,
            Some(selected.kind == TransportKind::Udp6),
            now,
        )
        .unwrap()
}

/// Pump until B decrypts exactly one packet with the unchanged A-B Session epoch.
fn deliver(lab: &mut Lab, packet: &[u8], now: u64, selected_kind: TransportKind) {
    pump(&mut lab.nodes, now).unwrap();
    let received = lab.nodes[1].receive_ip().expect("packet was not delivered");
    assert_eq!(
        lab.nodes[1].addresses().unwrap()[received.socket].is_ipv6(),
        selected_kind == TransportKind::Udp6,
        "outer receive socket must match the selected transport, not the inner IP version"
    );
    assert_eq!(received.packet.as_slice(), packet);
    assert_eq!(received.peer, lab.nodes[0].id());
    assert_eq!(received.epoch, lab.epoch);
    assert!(lab.nodes[1].receive_ip().is_none(), "duplicate delivery");
}

#[test]
fn dual_stack_ready_paths_share_one_session_across_one_hundred_selections() {
    let mut lab = lab();
    let mut manager = Manager::new(lab.network, NetScope::LoopbackLab).unwrap();
    let (flow4, flow6) = (business_v4(), business_v6());
    let packet4 = ipv4(b"pathmanager dual stack flow four");
    let packet6 = ipv6(b"pathmanager dual stack flow six!");
    let mut counters = BTreeSet::new();
    let mut labels: BTreeMap<PathId, u16> = BTreeMap::new();
    let mut sent: BTreeMap<PathId, u64> = BTreeMap::new();
    let (mut sticky, mut quality, mut failovers) = (0u64, 0u64, 0u64);
    for round in 0..100u64 {
        // 150ms steps keep the simulated run (14.85s) inside the 60s path lease.
        let now = round * 150;
        manager
            .ready(
                readiness(&lab, lab.v4, 1, TransportKind::Udp4, 8_000, now),
                now,
            )
            .unwrap();
        // Every fifth round the IPv6 path is clearly cheaper, so the sticky flow must rebalance.
        let v6_rtt = if round % 5 == 0 { 2_000 } else { 12_000 };
        manager
            .ready(
                readiness(&lab, lab.v6, 2, TransportKind::Udp6, v6_rtt, now),
                now,
            )
            .unwrap();
        if round % 3 == 2 {
            let failed = manager
                .select(lab.peer, flow4, lab.epoch, now)
                .unwrap()
                .path;
            assert!(manager.invalidate(failed, now), "unknown path invalidated");
            let moved = manager.select(lab.peer, flow4, lab.epoch, now).unwrap();
            assert_ne!(moved.path, failed, "a cooling path was re-selected");
            assert_eq!(moved.reason, REASON_QUALITY);
            failovers += 1;
        }
        for (flow, packet) in [(flow4, packet4.as_slice()), (flow6, packet6.as_slice())] {
            let selected = manager.select(lab.peer, flow, lab.epoch, now).unwrap();
            if selected.reason == REASON_STICKY {
                sticky += 1;
            } else {
                quality += 1;
            }
            let frame = send(&mut lab, &selected, packet, now);
            let header = DataHeader::decode(&frame).unwrap();
            assert!(
                counters.insert(header.counter),
                "counter {} reused, so a nonce repeated",
                header.counter
            );
            let label = *labels.entry(selected.path).or_insert(header.label);
            assert_eq!(label, header.label, "label changed for one path");
            *sent.entry(selected.path).or_insert(0) += 1;
            deliver(&mut lab, packet, now, selected.kind);
        }
    }
    // One Session, one Counter space, one label per path, no epoch churn.
    assert_eq!(
        (lab.nodes[0].session_count(), lab.nodes[1].session_count()),
        (1, 1)
    );
    assert_eq!(lab.nodes[0].session_epoch(lab.peer), Some(lab.epoch));
    assert_eq!(counters.len(), 200);
    assert_eq!(counters.last(), Some(&199));
    assert_eq!(labels.len(), 2);
    assert_ne!(labels[&lab.v4], labels[&lab.v6], "local label collision");
    assert_eq!(sent.values().sum::<u64>(), 200);
    let v4_data = sent.get(&lab.v4).copied().unwrap_or(0);
    let v6_data = sent.get(&lab.v6).copied().unwrap_or(0);
    assert!(
        v4_data > 0 && v6_data > 0,
        "both families must carry business DATA, got {v4_data}/{v6_data}"
    );
    assert!(
        sticky > 0 && quality > 0,
        "stickiness or rebalancing never ran"
    );
    assert_eq!(failovers, 33);
    let last_counter = counters.last().copied();
    println!(
        "pathmanager dual_stack: rounds=100 data=200 counters={} last_counter={last_counter:?} labels={labels:?} per_path={sent:?} sticky={sticky} quality={quality} failovers={failovers} sessions_a={} sessions_b={} simulated_clock=true real_nat_evidence=false",
        counters.len(),
        lab.nodes[0].session_count(),
        lab.nodes[1].session_count(),
    );
}

#[test]
fn unreachable_is_explicit_and_never_resets_epoch_or_counter() {
    let mut lab = lab();
    let mut manager = Manager::new(lab.network, NetScope::LoopbackLab).unwrap();
    let flow = business_v4();
    let packet = ipv4(b"pathmanager bounded outage");
    let now = 0;
    manager
        .ready(
            readiness(&lab, lab.v4, 1, TransportKind::Udp4, 8_000, now),
            now,
        )
        .unwrap();
    manager
        .ready(
            readiness(&lab, lab.v6, 2, TransportKind::Udp6, 9_000, now),
            now,
        )
        .unwrap();
    assert_eq!(manager.path_count(), 2);
    let first = manager.select(lab.peer, flow, lab.epoch, now).unwrap();
    assert_eq!(first.path, lab.v4);
    let frame = send(&mut lab, &first, &packet, now);
    assert_eq!(DataHeader::decode(&frame).unwrap().counter, 0);
    deliver(&mut lab, &packet, now, first.kind);
    // Every transport proof is gone: the selector says so instead of guessing.
    assert!(manager.invalidate(lab.v4, now));
    assert!(manager.invalidate(lab.v6, now));
    assert!(matches!(
        manager.select(lab.peer, flow, lab.epoch, now),
        Err(Error::Invalid("NO_VALIDATED_PATH"))
    ));
    pump(&mut lab.nodes, now).unwrap();
    assert!(lab.nodes[1].receive_ip().is_none(), "sent without a path");
    // The selector never edits protocol state to "repair" reachability.
    assert!(lab.nodes[0].is_active(lab.v4, now) && lab.nodes[0].is_active(lab.v6, now));
    assert_eq!(lab.nodes[0].session_epoch(lab.peer), Some(lab.epoch));
    // After the cooldown the same Session continues where it stopped: counter 1, not 0.
    let resumed_at = now + COOLDOWN_MS;
    manager
        .ready(
            readiness(&lab, lab.v4, 1, TransportKind::Udp4, 8_000, resumed_at),
            resumed_at,
        )
        .unwrap();
    manager
        .ready(
            readiness(&lab, lab.v6, 2, TransportKind::Udp6, 9_000, resumed_at),
            resumed_at,
        )
        .unwrap();
    let resumed = manager
        .select(lab.peer, flow, lab.epoch, resumed_at)
        .unwrap();
    let frame = send(&mut lab, &resumed, &packet, resumed_at);
    assert_eq!(DataHeader::decode(&frame).unwrap().counter, 1);
    deliver(&mut lab, &packet, resumed_at, resumed.kind);
    assert_eq!(lab.nodes[0].session_count(), 1);
}
