//! M7-00 local single-path baseline over real loopback sockets.
//!
//! This is a protocol model measurement of the real Noise/HopAuth/Session/Path data path. It is
//! not an underlay measurement, not a TCP single-flow result, and not aggregation evidence.

use crate::Node;
use mesh_core::{EpochId, Error, NodeId, PathId, Result};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, VecDeque},
    time::{Duration, Instant},
};

const WARMUP_MS: u64 = 1_000;
const MEASURE_MS: u64 = 2_000;
const DRAIN_MS: u64 = 250;
const LATENCY_SAMPLES: usize = 256;
const LATENCY_PENDING: usize = 64;
const PAYLOAD_LEN: usize = 1_136;
const IP_LEN: usize = 20 + PAYLOAD_LEN;
const HOP_AUTH_OVERHEAD: usize = 44;
const DATA_FRAME_MAX: usize = IP_LEN + HOP_AUTH_OVERHEAD;
const TTL: u8 = 8;
use crate::{NODE_IO_BUDGET_BYTES as NODE_GLOBAL_BYTES, PEER_IO_BUDGET_BYTES as PEER_BYTES};
const MARKER: [u8; 8] = *b"M7BASE01";
const FILLER: u8 = 0x5a;

/// Run the fixed 1 s warmup / 2 s measurement / bounded drain baseline.
pub fn run(ipv6: bool) -> Result<Value> {
    let mut nodes = super::setup_hop(2, &[(0, 1)], true)?;
    super::session(&mut nodes, 0, 1, 0)?;
    let path = super::path(&mut nodes, &[0, 1], 0)?;

    let source = nodes[0].id();
    let target = nodes[1].id();
    let session_epoch = nodes[1]
        .session_epoch(source)
        .ok_or(Error::Invalid("SESSION_NOT_READY"))?;
    let transport = nodes[0].path_transport(path, ipv6, 0)?;
    if transport.peer != target || transport.epoch != session_epoch {
        return Err(Error::Invalid("UNEXPECTED_SESSION_IDENTITY"));
    }

    let bench_start = Instant::now();
    let mut sequence = 0u64;
    let mut warmup = Phase::new(sequence, false);
    let warmup_deadline = bench_start + Duration::from_millis(WARMUP_MS);
    run_send_loop(
        &mut nodes,
        path,
        ipv6,
        bench_start,
        warmup_deadline,
        &mut sequence,
        &mut warmup,
    )?;
    let warmup_drain = drain_phase(&mut nodes, &mut warmup, source, session_epoch, bench_start)?;

    let drops_before = snapshot_drops(&nodes);
    let cpu_start = process_cpu_seconds()?;
    let measure_start = Instant::now();
    let measure_deadline = measure_start + Duration::from_millis(MEASURE_MS);
    let sent_before = nodes[0].stats.sent_data;
    let delivered_before = nodes[1].stats.delivered;
    let mut measured = Phase::new(sequence, true);
    measured.last_counter = warmup.last_counter;
    run_send_loop(
        &mut nodes,
        path,
        ipv6,
        bench_start,
        measure_deadline,
        &mut sequence,
        &mut measured,
    )?;
    let measure_end = Instant::now();
    let cpu_end = process_cpu_seconds()?;
    let measured_wall = measure_end.duration_since(measure_start);
    let measured_secs = measured_wall.as_secs_f64();

    let before_drain = measured.received;
    let drain = drain_phase(
        &mut nodes,
        &mut measured,
        source,
        session_epoch,
        bench_start,
    )?;
    let drops_after = snapshot_drops(&nodes);
    let resources_before_drop = vec![
        json!({"node": "A", "resources": resource_json(&nodes[0].resources())}),
        json!({"node": "B", "resources": resource_json(&nodes[1].resources())}),
    ];

    let loss = measured
        .sent_ok
        .checked_sub(measured.received)
        .ok_or(Error::Invalid("RECEIVED_EXCEEDS_SENT"))?;
    if measured.received != before_drain + drain.packets
        || nodes[0].stats.sent_data.checked_sub(sent_before) != Some(measured.sent_ok)
        || nodes[1].stats.delivered.checked_sub(delivered_before) != Some(measured.received)
        || nodes[0].session_epoch(target) != Some(session_epoch)
        || nodes[0].session_count() != 1
        || nodes[1].session_count() != 1
    {
        return Err(Error::Invalid("MEASUREMENT_COUNTER_MISMATCH"));
    }
    let drop_delta_a = drop_delta(&drops_before[0], &drops_after[0])?;
    let drop_delta_b = drop_delta(&drops_before[1], &drops_after[1])?;

    let sent_payload = measured.sent_ok.saturating_mul(PAYLOAD_LEN as u64);
    let sent_ip = measured.sent_ok.saturating_mul(IP_LEN as u64);
    let received_payload = measured.received.saturating_mul(PAYLOAD_LEN as u64);
    let received_ip = measured.received_ip_bytes;
    let per_second = |bytes: u64| {
        if measured_secs > 0.0 {
            bytes as f64 / measured_secs
        } else {
            0.0
        }
    };
    let delivery_ratio =
        (measured.sent_ok > 0).then(|| measured.received as f64 / measured.sent_ok as f64);
    if cpu_end < cpu_start {
        return Err(Error::Invalid("CPU_CLOCK_WENT_BACKWARDS"));
    }
    let cpu_seconds = cpu_end - cpu_start;
    let cpu_percent = (measured_secs > 0.0).then(|| cpu_seconds / measured_secs * 100.0);
    let limits = crate::Limits::default();

    let sender_metrics = nodes[0]
        .path_metrics()
        .into_iter()
        .find(|(id, _)| *id == path)
        .ok_or(Error::Invalid("MISSING_SOURCE_PATH_METRICS"))?
        .1;
    let receiver_metrics = nodes[1]
        .path_metrics()
        .into_iter()
        .find(|(id, _)| *id == path)
        .ok_or(Error::Invalid("MISSING_RECEIVER_PATH_METRICS"))?
        .1;
    if sender_metrics.udp_sent_frames != warmup.sent_ok + measured.sent_ok
        || sender_metrics.udp_sent_bytes != warmup.send_frame_bytes + measured.send_frame_bytes
        || receiver_metrics.rx_verified_frames != warmup.received + measured.received
        || sender_metrics.queued_frames != 0
        || sender_metrics.queued_bytes != 0
    {
        return Err(Error::Invalid("PATH_METRICS_DISAGREE_WITH_ACTUAL_IO"));
    }
    drop(nodes);

    Ok(json!({
        "scenario_id": "m7-baseline-single-path",
        "status": "passed",
        "public_deployment_allowed": false,
        "scope": "loopback_protocol_model",
        "underlay_claimed": false,
        "tcp_single_flow_claimed": false,
        "loopback_only": true,
        "real_nat_evidence": false,
        "simulated_clock": false,
        "wall_clock_source": "fixed_fixture_epoch_plus_monotonic_elapsed",
        "scope_note": "single-path loopback protocol model; not physical underlay, not TCP single-flow, not aggregation evidence",
        "outer_transport": if ipv6 { "udp6" } else { "udp4" },
        "inner_transport": "ipv4_protocol_253",
        "packet": {
            "inner_ip_bytes": IP_LEN,
            "inner_protocol": 253,
            "payload_bytes": PAYLOAD_LEN,
            "hop_auth_overhead_bytes": HOP_AUTH_OVERHEAD,
            "data_frame_bytes_expected": DATA_FRAME_MAX,
        },
        "path": {
            "source_node": hex(&source),
            "destination_node": hex(&target),
            "path_id": hex(&transport.path),
            "generation": transport.generation,
            "label": transport.label,
            "socket": transport.socket,
            "kind": format!("{:?}", transport.kind),
            "local": transport.local_addr.to_string(),
            "remote": transport.remote_addr.to_string(),
            "peer": hex(&transport.peer),
            "session_epoch": hex(&transport.epoch),
            "hop_epoch": hex(&transport.hop_epoch),
            "expires_at_ms": transport.expires_at,
        },
        "wall": {
            "warmup_target_ms": WARMUP_MS,
            "measure_target_ms": MEASURE_MS,
            "measured_ms": duration_ms(measured_wall),
            "measured_seconds": measured_secs,
            "warmup_drain_ms": warmup_drain.ms,
            "drain_ms": drain.ms,
            "drain_deadline_ms": DRAIN_MS,
            "throughput_excludes_drain": true,
        },
        "cpu": {
            "source": "CLOCK_PROCESS_CPUTIME_ID",
            "scope": "combined process CPU of both Nodes in this process; not remote CPU",
            "seconds": cpu_seconds,
            "percent_of_measured_wall": cpu_percent,
        },
        "rss_bytes": null,
        "rss_note": "not measured",
        "warmup": phase_json(&warmup),
        "warmup_excluded_from_measurement": true,
        "measured": {
            "send_attempts": measured.sent_ok.saturating_add(measured.output_limited),
            "successful_sends": measured.sent_ok,
            "output_resource_limited": measured.output_limited,
            "other_send_errors": 0,
            "data_frame_bytes": measured.send_frame_bytes,
            "sent_payload_bytes": sent_payload,
            "sent_inner_ip_bytes": sent_ip,
            "received_packets": measured.received,
            "received_before_drain": before_drain,
            "received_payload_bytes": received_payload,
            "received_inner_ip_bytes": received_ip,
            "sequence_gaps": measured.sequence_gaps,
            "duplicate_or_out_of_order": measured.duplicates,
            "loss_packets": loss,
            "loss_definition": "successful send_ip minus receive_ip delivery after drain; includes local admission/label/input and output scheduling effects, not Underlay loss",
            "delivery_ratio": delivery_ratio,
            "final_in_flight_packets": loss,
            "final_in_flight_definition": "successful sends still not delivered at the fixed drain deadline; may include local drops",
            "drain_packets": drain.packets,
        },
        "send_failures": {
            "output_resource_limited": measured.output_limited,
            "output_resource_limited_definition": "local shared output budget rejection; not an Underlay packet loss or path failure",
            "other_send_errors": 0,
        },
        "throughput": {
            "scope": "delivered or successful-send bytes divided by measured wall; drain excluded",
            "delivered_payload_bytes_per_second": per_second(before_drain * PAYLOAD_LEN as u64),
            "delivered_inner_ip_bytes_per_second": per_second(before_drain * IP_LEN as u64),
            "successful_send_payload_bytes_per_second": per_second(sent_payload),
            "successful_send_inner_ip_bytes_per_second": per_second(sent_ip),
        },
        "latency": {
            "scope": "local elapsed from successful send_ip return to receive_ip; not Underlay RTT",
            "sample_policy": "first_256_delivered_measured_packets",
            "sample_cap": LATENCY_SAMPLES,
            "samples_us": &measured.latency_us,
        },
        "drop_reason_delta_scope": "measured window plus drain; warmup excluded",
        "drop_reason_delta": [
            {"node": "A", "delta": drop_delta_a},
            {"node": "B", "delta": drop_delta_b},
        ],
        "default_budgets": {
            "source": "mesh-lab default Limits and Node fixed buckets; unchanged",
            "node_global_io_bytes": {"burst": NODE_GLOBAL_BYTES, "per_second": NODE_GLOBAL_BYTES},
            "peer_io_bytes_shared_across_families": {"burst": PEER_BYTES, "per_second": PEER_BYTES},
            "label_packets": {"burst": limits.label.burst, "per_second": limits.label.per_second},
            "admission_global_packets": {"burst": limits.global.burst, "per_second": limits.global.per_second},
            "admission_source_packets": {"burst": limits.source.burst, "per_second": limits.source.per_second},
            "admission_prefix_packets": {"burst": limits.prefix.burst, "per_second": limits.prefix.per_second},
            "inbox_packets": limits.inbox,
            "path_frame_budget_bytes": DATA_FRAME_MAX,
            "note": "shared local admission/label/output budgets may bind before any underlay limit; no bucket was widened",
        },
        "path_counters_include_warmup": true,
        "path_counters": {"source": sender_metrics, "receiver": receiver_metrics},
        "resources_before_drop": resources_before_drop,
        "cleanup": {
            "nodes_dropped": true,
            "self_certified_os_cleanup": false,
            "parent_verification_required": true,
            "note": "the benchmark only drops both Node values; no extra thread or OS handle cleanup is self-certified",
        },
        "unmeasured": ["rss_bytes", "remote_process_cpu", "underlay_rtt", "os_thread_handle_cleanup"],
    }))
}

struct Phase {
    first_seq: u64,
    expected_seq: u64,
    last_sent_seq: Option<u64>,
    sent_ok: u64,
    send_frame_bytes: u64,
    output_limited: u64,
    received: u64,
    received_ip_bytes: u64,
    sequence_gaps: u64,
    duplicates: u64,
    last_counter: Option<u64>,
    pending: VecDeque<(u64, Instant)>,
    latency_us: Vec<u64>,
    sample_latency: bool,
}

impl Phase {
    fn new(first_seq: u64, sample_latency: bool) -> Self {
        Self {
            first_seq,
            expected_seq: first_seq,
            last_sent_seq: None,
            sent_ok: 0,
            send_frame_bytes: 0,
            output_limited: 0,
            received: 0,
            received_ip_bytes: 0,
            sequence_gaps: 0,
            duplicates: 0,
            last_counter: None,
            pending: VecDeque::new(),
            latency_us: Vec::new(),
            sample_latency,
        }
    }

    fn sent(&mut self, sequence: u64, frame_len: usize, sent_at: Instant) {
        self.sent_ok = self.sent_ok.saturating_add(1);
        self.send_frame_bytes = self.send_frame_bytes.saturating_add(frame_len as u64);
        self.last_sent_seq = Some(sequence);
        if self.sample_latency {
            if self.pending.len() >= LATENCY_PENDING {
                self.pending.pop_front();
            }
            self.pending.push_back((sequence, sent_at));
        }
    }

    fn receive(&mut self, sequence: u64, received_at: Instant) -> Result<()> {
        if self
            .last_sent_seq
            .is_none_or(|last| sequence < self.first_seq || sequence > last)
        {
            return Err(Error::Invalid("UNEXPECTED_PACKET_SEQUENCE"));
        }
        if sequence < self.expected_seq {
            self.duplicates = self.duplicates.saturating_add(1);
            return Err(Error::Invalid("DUPLICATE_OR_OUT_OF_ORDER_PACKET"));
        }
        if sequence > self.expected_seq {
            self.sequence_gaps = self
                .sequence_gaps
                .saturating_add(sequence - self.expected_seq);
            while self
                .pending
                .front()
                .is_some_and(|(pending, _)| *pending < sequence)
            {
                self.pending.pop_front();
            }
        }
        self.expected_seq = sequence
            .checked_add(1)
            .ok_or(Error::Invalid("SEQUENCE_EXHAUSTED"))?;
        self.received = self.received.saturating_add(1);
        self.received_ip_bytes = self.received_ip_bytes.saturating_add(IP_LEN as u64);
        if self.sample_latency
            && let Some(index) = self
                .pending
                .iter()
                .position(|(pending, _)| *pending == sequence)
        {
            let (_, sent_at) = self.pending.remove(index).expect("position found");
            let micros = u64::try_from(received_at.saturating_duration_since(sent_at).as_micros())
                .unwrap_or(u64::MAX);
            if self.latency_us.len() < LATENCY_SAMPLES {
                self.latency_us.push(micros);
            }
        }
        Ok(())
    }
}

fn run_send_loop(
    nodes: &mut [Node],
    path: PathId,
    ipv6: bool,
    bench_start: Instant,
    deadline: Instant,
    next_sequence: &mut u64,
    phase: &mut Phase,
) -> Result<()> {
    let source = nodes[0].id();
    let session_epoch = nodes[0]
        .session_epoch(nodes[1].id())
        .ok_or(Error::Invalid("SESSION_NOT_READY"))?;
    while Instant::now() < deadline {
        let now = elapsed_ms(bench_start);
        let sequence = *next_sequence;
        let packet = packet_with_sequence(sequence)?;
        match nodes[0].send_ip(path, &packet, TTL, Some(ipv6), now) {
            Ok(frame) => {
                if frame.len() != DATA_FRAME_MAX {
                    return Err(Error::Invalid("UNEXPECTED_DATA_FRAME_LENGTH"));
                }
                let counter = mesh_wire::DataHeader::decode(&frame)?.counter;
                if phase.last_counter.is_some_and(|last| counter <= last) {
                    return Err(Error::Invalid("COUNTER_REUSED_OR_REWOUND"));
                }
                phase.last_counter = Some(counter);
                let sent_at = Instant::now();
                phase.sent(sequence, frame.len(), sent_at);
                *next_sequence = sequence
                    .checked_add(1)
                    .ok_or(Error::Invalid("SEQUENCE_EXHAUSTED"))?;
                let wall = super::WALL + now / 1000;
                nodes[0].poll(wall, now)?;
                nodes[1].poll(wall, now)?;
                drain_inbox(nodes, phase, source, session_epoch)?;
            }
            Err(Error::Invalid("OUTPUT_RESOURCE_LIMITED")) => {
                phase.output_limited = phase.output_limited.saturating_add(1);
                std::thread::sleep(Duration::from_millis(1));
            }
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

fn drain_inbox(
    nodes: &mut [Node],
    phase: &mut Phase,
    source: NodeId,
    session_epoch: EpochId,
) -> Result<u64> {
    let mut count = 0u64;
    while let Some(received) = nodes[1].receive_ip() {
        let received_at = Instant::now();
        if received.peer != source {
            return Err(Error::Invalid("UNEXPECTED_SOURCE_PEER"));
        }
        if received.ingress != source {
            return Err(Error::Invalid("UNEXPECTED_INGRESS_PEER"));
        }
        if received.epoch != session_epoch {
            return Err(Error::Invalid("UNEXPECTED_SESSION_EPOCH"));
        }
        let sequence = decode_sequence(&received.packet)?;
        phase.receive(sequence, received_at)?;
        count = count.saturating_add(1);
    }
    Ok(count)
}

struct DrainOutcome {
    packets: u64,
    ms: u64,
}

fn drain_phase(
    nodes: &mut [Node],
    phase: &mut Phase,
    source: NodeId,
    session_epoch: EpochId,
    bench_start: Instant,
) -> Result<DrainOutcome> {
    let start = Instant::now();
    let deadline = start + Duration::from_millis(DRAIN_MS);
    let before = phase.received;
    let mut quiet = 0u8;
    while Instant::now() < deadline {
        let now = elapsed_ms(bench_start);
        let wall = super::WALL + now / 1000;
        nodes[0].poll(wall, now)?;
        nodes[1].poll(wall, now)?;
        let count = drain_inbox(nodes, phase, source, session_epoch)?;
        if count == 0 {
            quiet = quiet.saturating_add(1);
            if quiet >= 5 {
                break;
            }
            std::thread::sleep(Duration::from_millis(1));
        } else {
            quiet = 0;
        }
    }
    Ok(DrainOutcome {
        packets: phase.received - before,
        ms: duration_ms(start.elapsed()),
    })
}

fn packet_with_sequence(sequence: u64) -> Result<Vec<u8>> {
    let mut payload = vec![FILLER; PAYLOAD_LEN];
    payload[..MARKER.len()].copy_from_slice(&MARKER);
    payload[MARKER.len()..MARKER.len() + 8].copy_from_slice(&sequence.to_be_bytes());
    Ok(super::ipv4(&payload))
}

fn decode_sequence(packet: &[u8]) -> Result<u64> {
    if packet.len() != IP_LEN {
        return Err(Error::Invalid("BAD_INNER_IP_LENGTH"));
    }
    if packet[0] != 0x45
        || u16::from_be_bytes([packet[2], packet[3]]) as usize != IP_LEN
        || packet[8] != 64
        || packet[9] != 253
        || packet[12] != 10
        || packet[13] != 0
        || packet[14] != 0
        || packet[15] != 1
        || packet[16] != 10
        || packet[17] != 0
        || packet[18] != 0
        || packet[19] != 2
    {
        return Err(Error::Invalid("BAD_INNER_IP_HEADER"));
    }
    let payload = &packet[20..];
    if payload[..MARKER.len()] != MARKER[..]
        || payload[MARKER.len() + 8..]
            .iter()
            .any(|byte| *byte != FILLER)
    {
        return Err(Error::Invalid("BAD_PAYLOAD_MARKER"));
    }
    let sequence: [u8; 8] = payload[MARKER.len()..MARKER.len() + 8]
        .try_into()
        .map_err(|_| Error::Invalid("BAD_SEQUENCE_BYTES"))?;
    Ok(u64::from_be_bytes(sequence))
}

fn phase_json(phase: &Phase) -> Value {
    json!({
        "successful_sends": phase.sent_ok,
        "output_resource_limited": phase.output_limited,
        "data_frame_bytes": phase.send_frame_bytes,
        "sent_payload_bytes": phase.sent_ok.saturating_mul(PAYLOAD_LEN as u64),
        "sent_inner_ip_bytes": phase.sent_ok.saturating_mul(IP_LEN as u64),
        "received_packets": phase.received,
        "received_payload_bytes": phase.received.saturating_mul(PAYLOAD_LEN as u64),
        "received_inner_ip_bytes": phase.received_ip_bytes,
        "sequence_gaps": phase.sequence_gaps,
        "duplicate_or_out_of_order": phase.duplicates,
        "loss_packets": phase.sent_ok.saturating_sub(phase.received),
    })
}

fn snapshot_drops(nodes: &[Node]) -> Vec<BTreeMap<&'static str, u64>> {
    nodes
        .iter()
        .map(|node| node.stats.drop_reasons.clone())
        .collect()
}

fn drop_delta(
    before: &BTreeMap<&'static str, u64>,
    after: &BTreeMap<&'static str, u64>,
) -> Result<BTreeMap<String, u64>> {
    if before
        .iter()
        .any(|(reason, count)| after.get(reason).is_none_or(|next| next < count))
    {
        return Err(Error::Invalid("DROP_COUNTER_WENT_BACKWARDS"));
    }
    let mut delta = BTreeMap::new();
    for (&reason, &count) in after {
        let prior = before.get(reason).copied().unwrap_or(0);
        if count > prior {
            delta.insert(reason.to_string(), count - prior);
        }
    }
    Ok(delta)
}

fn resource_json(resources: &crate::Resources) -> Value {
    json!({
        "neighbors": resources.neighbors,
        "handshakes": resources.handshakes,
        "sessions": resources.sessions,
        "hop_epochs": resources.hop_epochs,
        "paths": resources.paths,
        "path_metrics": resources.path_metrics,
        "labels": resources.labels,
        "pending": resources.pending,
        "responses": resources.responses,
        "inbox": resources.inbox,
        "routes": resources.routes,
        "label_limiters": resources.label_limiters,
        "retained_packet_bytes": resources.retained_packet_bytes,
        "memory_bound": resources.memory_bound,
        "tcp_connections": resources.tcp_connections,
        "tcp_queued_frames": resources.tcp_queued_frames,
        "reassembly_groups": resources.reassembly_groups,
        "reassembly_reserved_bytes": resources.reassembly_reserved_bytes,
        "rebind_candidates": resources.rebind_candidates,
        "rebind_probes": resources.rebind_probes,
        "stun_pending": resources.stun_pending,
        "stun_observations": resources.stun_observations,
    })
}

fn process_cpu_seconds() -> Result<f64> {
    let mut timestamp = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: `timestamp` is a valid writable timespec for the duration of the call, and
    // `CLOCK_PROCESS_CPUTIME_ID` is the process CPU clock on Linux.
    let status = unsafe { libc::clock_gettime(libc::CLOCK_PROCESS_CPUTIME_ID, &mut timestamp) };
    if status != 0 {
        return Err(Error::Io(std::io::Error::last_os_error()));
    }
    Ok(timestamp.tv_sec as f64 + timestamp.tv_nsec as f64 / 1_000_000_000.0)
}

fn elapsed_ms(start: Instant) -> u64 {
    duration_ms(start.elapsed())
}

fn duration_ms(duration: Duration) -> u64 {
    u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        write!(out, "{byte:02x}").expect("writing into String");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn packet_layout_and_marker_are_fixed() {
        let packet = packet_with_sequence(42).unwrap();
        assert_eq!(packet.len(), IP_LEN);
        assert_eq!(packet[9], 253);
        assert_eq!(decode_sequence(&packet).unwrap(), 42);
        let mut corrupt = packet.clone();
        corrupt[20] ^= 0x80;
        assert!(decode_sequence(&corrupt).is_err());
        let mut short = packet;
        short.pop();
        assert!(decode_sequence(&short).is_err());
    }

    #[test]
    fn sequence_tracking_rejects_replay_and_foreign_packets() {
        let mut phase = Phase::new(10, false);
        phase.sent(10, DATA_FRAME_MAX, Instant::now());
        phase.sent(11, DATA_FRAME_MAX, Instant::now());
        phase.sent(12, DATA_FRAME_MAX, Instant::now());
        phase.receive(10, Instant::now()).unwrap();
        phase.receive(12, Instant::now()).unwrap();
        assert_eq!(phase.sequence_gaps, 1);
        assert_eq!(phase.received, 2);
        assert!(phase.receive(12, Instant::now()).is_err());
        assert_eq!(phase.duplicates, 1);

        let mut foreign = Phase::new(10, false);
        foreign.sent(10, DATA_FRAME_MAX, Instant::now());
        assert!(foreign.receive(9, Instant::now()).is_err());
        assert!(foreign.receive(11, Instant::now()).is_err());
    }

    #[test]
    fn latency_samples_are_bounded() {
        let mut phase = Phase::new(0, true);
        for sequence in 0..300 {
            phase.sent(sequence, DATA_FRAME_MAX, Instant::now());
            phase.receive(sequence, Instant::now()).unwrap();
        }
        assert_eq!(phase.received, 300);
        assert_eq!(phase.latency_us.len(), LATENCY_SAMPLES);
    }

    #[test]
    fn drop_delta_keeps_only_positive_differences() {
        let before = BTreeMap::from([("A", 1), ("B", 3)]);
        let after = BTreeMap::from([("A", 4), ("B", 3), ("C", 2)]);
        let delta = drop_delta(&before, &after).unwrap();
        assert!(drop_delta(&after, &before).is_err());
        assert!(drop_delta(&before, &BTreeMap::new()).is_err());
        assert_eq!(delta.get("A"), Some(&3));
        assert_eq!(delta.get("B"), None);
        assert_eq!(delta.get("C"), Some(&2));
    }
}
