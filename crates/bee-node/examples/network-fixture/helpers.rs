//! Shared codecs and report projections for the network fixture scenarios.
use bee_node::{Node, Resources, Stats};
use serde_json::{Value, json};
use std::io::{self, BufRead, Read};
use std::sync::mpsc;
use std::time::{Duration, Instant};

pub(super) fn now_ms(started: Instant) -> u64 {
    u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX)
}

/// 先驱动节点，再检查完成条件和期限。
pub(super) fn wait_until(
    node: &mut Node,
    deadline_ms: u64,
    step_ms: u64,
    mut pump: impl FnMut(&mut Node) -> Result<u64, String>,
    mut done: impl FnMut(&mut Node, u64) -> bool,
) -> Result<bool, String> {
    loop {
        let now = pump(node)?;
        if done(node, now) {
            return Ok(true);
        }
        if now >= deadline_ms {
            return Ok(false);
        }
        std::thread::sleep(Duration::from_millis(step_ms));
    }
}

pub(super) const MAX_INPUT: usize = 4096;
pub(super) const IPV4_HEADER: usize = 20;
const INNER_PROTOCOL: u8 = 253;
const MARKER: &[u8] = b"mesh-pair-v1";

/// Construct the fixed IPv4 packet shared by the pair and relay fixtures.
pub(super) fn inner_packet(role: u8, seq: u8) -> Vec<u8> {
    let (source, destination) = if role == 0 {
        ([10, 250, 0, 1], [10, 250, 0, 2])
    } else {
        ([10, 250, 0, 2], [10, 250, 0, 1])
    };
    let mut header = [0u8; IPV4_HEADER];
    header[0] = 0x45;
    let length = (IPV4_HEADER + MARKER.len() + 2) as u16;
    header[2..4].copy_from_slice(&length.to_be_bytes());
    header[8] = 64;
    header[9] = INNER_PROTOCOL;
    header[12..16].copy_from_slice(&source);
    header[16..20].copy_from_slice(&destination);
    checksum(&mut header);
    let mut packet = Vec::with_capacity(usize::from(length));
    packet.extend(header);
    packet.extend(MARKER);
    packet.push(role);
    packet.push(seq);
    packet
}

pub(super) struct Probe {
    pub(super) verdict: Verdict,
    pub(super) report: Value,
}

impl Probe {
    /// 实验工具只解析一行紧凑的 JSON。
    pub(super) fn line(&self) -> String {
        self.report.to_string()
    }

    pub(super) fn exit_code(&self) -> u8 {
        self.verdict.code()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Verdict {
    Pass,
    Fail,
    Blocked,
}

impl Verdict {
    pub(super) fn name(self) -> &'static str {
        match self {
            Self::Pass => "PASS",
            Self::Fail => "FAIL",
            Self::Blocked => "BLOCKED",
        }
    }

    fn code(self) -> u8 {
        match self {
            Self::Pass => 0,
            Self::Fail => 1,
            Self::Blocked => 2,
        }
    }
}

/// Read one document, including its newline if present. One extra byte lets callers distinguish
/// oversized input from EOF at the limit, without buffering the rest of an oversized line.
pub(super) fn line(reader: &mut impl BufRead) -> io::Result<Vec<u8>> {
    let mut buffer = Vec::new();
    reader
        .take((MAX_INPUT + 1) as u64)
        .read_until(b'\n', &mut buffer)?;
    Ok(buffer)
}

/// 独立线程限量读取标准输入。主线程不等待它结束，因此标准输入保持打开时进程也能退出。
pub(super) struct Lines {
    receiver: mpsc::Receiver<io::Result<Vec<u8>>>,
}

impl Lines {
    pub(super) fn spawn(max_documents: usize) -> Self {
        let (sender, receiver) = mpsc::channel();
        std::thread::spawn(move || {
            let mut stdin = io::stdin().lock();
            for _ in 0..max_documents {
                match line(&mut stdin) {
                    Ok(buffer) => {
                        let last = buffer.is_empty();
                        let _ = sender.send(Ok(buffer));
                        if last {
                            break;
                        }
                    }
                    Err(error) => {
                        let _ = sender.send(Err(error));
                        break;
                    }
                }
            }
        });
        Self { receiver }
    }

    fn text(read: io::Result<Vec<u8>>) -> Result<String, &'static str> {
        let buffer = read.map_err(|_| "DOCUMENT_READ")?;
        if buffer.is_empty() {
            return Err("DOCUMENT_EMPTY");
        }
        if buffer.len() > MAX_INPUT {
            return Err("DOCUMENT_TOO_LARGE");
        }
        String::from_utf8(buffer)
            .map(|line| line.trim_end().to_string())
            .map_err(|_| "DOCUMENT_UTF8")
    }

    pub(super) fn next(&self, wait_ms: u64) -> Result<String, &'static str> {
        match self.receiver.recv_timeout(Duration::from_millis(wait_ms)) {
            Ok(read) => Self::text(read),
            Err(mpsc::RecvTimeoutError::Timeout) => Err("DOCUMENT_TIMEOUT"),
            Err(mpsc::RecvTimeoutError::Disconnected) => Err("DOCUMENT_READ"),
        }
    }

    pub(super) fn pending(&self) -> Option<Result<String, &'static str>> {
        match self.receiver.try_recv() {
            Ok(read) => Some(Self::text(read)),
            Err(mpsc::TryRecvError::Empty) => None,
            Err(mpsc::TryRecvError::Disconnected) => Some(Err("DOCUMENT_READ")),
        }
    }
}

pub(super) use bee_core::encoding::{decode as unhex, hex};

/// Set the RFC 791 checksum on the fixtures' fixed-width IPv4 headers.
pub(super) fn checksum(header: &mut [u8; IPV4_HEADER]) {
    header[10..12].fill(0);
    let mut checksum = internet_checksum::Checksum::new();
    checksum.add_bytes(header);
    header[10..12].copy_from_slice(&checksum.checksum());
}

/// The scenario reports intentionally expose different subsets of the node's counters.
#[derive(Clone, Copy)]
pub(super) enum StatsFields {
    RebindSummary,
    RebindDetail,
    StunRejections,
}

pub(super) fn stats_json(stats: &Stats, fields: StatsFields) -> Value {
    let mut report = json!({
        "sent_data": stats.sent_data,
        "wire_sent_data": stats.wire_sent_data,
        "forwarded": stats.forwarded,
        "delivered": stats.delivered,
        "dropped": stats.dropped,
        "retries": stats.retries,
        "control_errors": stats.control_errors,
        "unverified_input_bytes": stats.unverified_input_bytes,
        "unverified_response_bytes": stats.unverified_response_bytes,
        "cookie_retries_sent": stats.cookie_retries_sent,
        "cookies_validated": stats.cookies_validated,
        "signature_checks": stats.signature_checks,
        "noise_started": stats.noise_started,
    });
    if matches!(fields, StatsFields::RebindDetail) {
        report["cookie_key_rotations"] = json!(stats.cookie_key_rotations);
    }
    if matches!(
        fields,
        StatsFields::RebindSummary | StatsFields::RebindDetail
    ) {
        report["rebind_candidates"] = json!(stats.rebind_candidates);
        report["rebind_probes"] = json!(stats.rebind_probes);
        if matches!(fields, StatsFields::RebindDetail) {
            report["rebind_probe_bytes"] = json!(stats.rebind_probe_bytes);
            report["rebind_credited_bytes"] = json!(stats.rebind_credited_bytes);
            report["rebind_rejected"] = json!(stats.rebind_rejected);
        }
        report["rebind_commits"] = json!(stats.rebind_commits);
    }
    report["stun_requests"] = json!(stats.stun_requests);
    report["stun_replies"] = json!(stats.stun_replies);
    if matches!(
        fields,
        StatsFields::RebindDetail | StatsFields::StunRejections
    ) {
        report["stun_rejected"] = json!(stats.stun_rejected);
    }
    report["last_drop"] = json!(stats.last_drop);
    report["drop_reasons"] = json!(stats.drop_reasons);
    report
}

#[derive(Clone, Copy)]
pub(super) enum ResourceFields {
    Base,
    Rebind,
}

pub(super) fn resources_json(resources: &Resources, fields: ResourceFields) -> Value {
    let mut report = json!({
        "neighbors": resources.neighbors,
        "handshakes": resources.handshakes,
        "sessions": resources.sessions,
        "hop_epochs": resources.hop_epochs,
        "paths": resources.paths,
        "labels": resources.labels,
        "routes": resources.routes,
        "inbox": resources.inbox,
        "pending": resources.pending,
        "responses": resources.responses,
        "candidates": resources.candidates,
        "challenges": resources.challenges,
    });
    if matches!(fields, ResourceFields::Rebind) {
        report["rebind_candidates"] = json!(resources.rebind_candidates);
        report["rebind_probes"] = json!(resources.rebind_probes);
        report["rebind_seats"] = json!(resources.rebind_seats);
        report["rebind_selected"] = json!(resources.rebind_selected);
        report["rebind_tuples"] = json!(resources.rebind_tuples);
        report["rebind_endpoints"] = json!(resources.rebind_endpoints);
    }
    report["stun_pending"] = json!(resources.stun_pending);
    report["stun_observations"] = json!(resources.stun_observations);
    report["label_limiters"] = json!(resources.label_limiters);
    report["admission_source_ips"] = json!(resources.source_ips);
    report["admission_prefixes"] = json!(resources.prefixes);
    report["retained_packet_bytes"] = json!(resources.retained_packet_bytes);
    report
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn synthetic_packets_are_valid_and_role_specific() {
        for role in [0, 1] {
            for seq in 0..8 {
                let packet = inner_packet(role, seq);
                assert_eq!(packet.len(), IPV4_HEADER + MARKER.len() + 2);
                assert_eq!(packet[0], 0x45);
                assert_eq!(
                    u16::from_be_bytes([packet[2], packet[3]]) as usize,
                    packet.len()
                );
                assert_eq!(packet[9], INNER_PROTOCOL);
                let sum: u32 = packet[..IPV4_HEADER]
                    .as_chunks::<2>()
                    .0
                    .iter()
                    .map(|word| u16::from_be_bytes([word[0], word[1]]) as u32)
                    .sum();
                assert_eq!(sum, 0xffff);
                assert_eq!(&packet[IPV4_HEADER..IPV4_HEADER + MARKER.len()], MARKER);
                assert_eq!(packet[packet.len() - 2], role);
                assert_eq!(packet[packet.len() - 1], seq);
            }
        }
        let a = inner_packet(0, 0);
        let b = inner_packet(1, 0);
        assert_eq!(a[12..16], b[16..20]);
        assert_ne!(a, b);
        assert_ne!(inner_packet(0, 1), a);
    }

    #[test]
    fn line_keeps_the_next_document_and_accepts_eof_without_a_newline() {
        let mut input = &b"first\r\nsecond"[..];
        assert_eq!(line(&mut input).unwrap(), b"first\r\n");
        assert_eq!(line(&mut input).unwrap(), b"second");
        assert!(line(&mut input).unwrap().is_empty());
    }

    #[test]
    fn line_bounds_input_and_counts_newline_toward_the_limit() {
        let mut at_limit = vec![b'x'; MAX_INPUT];
        at_limit[MAX_INPUT - 1] = b'\n';
        assert_eq!(line(&mut &at_limit[..]).unwrap(), at_limit);

        let oversized = vec![b'x'; MAX_INPUT + 2];
        let mut input = &oversized[..];
        assert_eq!(line(&mut input).unwrap().len(), MAX_INPUT + 1);
        assert_eq!(input, b"x");
    }
}
