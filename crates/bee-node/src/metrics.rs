//! Per-path accounting types. These are passive snapshots: callers decide
//! when a path is authorized and fill queue/time fields from their own state.
use bee_core::transport::TransportKind;

pub(crate) const HOP_OVERHEAD_MS: u32 = 5;
// 占位 RTT 低于单跳固定开销，使一条新链路的代价小于两跳最低代价。
pub(crate) const PENDING_RTT_MS: u32 = 4;
pub(crate) const UNKNOWN_RTT_MS: u32 = 100;

/// 链路代价以毫秒计；尚未探测的链路使用临时值，避免按探测全丢包处理。
pub(crate) fn link_cost(rtt_us: Option<u32>, probed: bool) -> u32 {
    let rtt_ms = match (rtt_us, probed) {
        (Some(rtt), _) => rtt.div_ceil(1_000),
        (None, false) => PENDING_RTT_MS,
        (None, true) => UNKNOWN_RTT_MS,
    };
    (rtt_ms + HOP_OVERHEAD_MS).clamp(1, 1_000_000)
}

/// Per-transport totals. TCP `tx_bytes` counts bytes returned by `write`, while
/// `tx_frames` only advances for a fully written frame. UDP counts a frame only
/// after a successful `send_to`; enqueue is never treated as online send.
#[derive(Clone, Debug, Default, serde::Serialize)]
pub struct TransportMetrics {
    pub tx_frames: u64,
    pub tx_bytes: u64,
    pub rx_frames: u64,
    pub rx_bytes: u64,
}

/// 邻居端点的应用探测统计；丢包率表示整个探测周期未收到确认的比例。
#[derive(Clone, Debug, Default, serde::Serialize)]
pub struct ProbeMetrics {
    pub probe_sent: u64,
    pub probe_received: u64,
    pub rtt_us: Option<u32>,
    pub loss_ppm: Option<u32>,
}

impl ProbeMetrics {
    pub fn observe(&mut self, received: bool, rtt_us: Option<u32>) {
        self.probe_sent += 1;
        if received {
            self.probe_received += 1;
            if let Some(sample) = rtt_us {
                self.rtt_us = Some(match self.rtt_us {
                    None => sample,
                    Some(previous) => ((previous as u64 * 7 + sample as u64) / 8) as u32,
                });
            }
        }
        self.loss_ppm = Some(
            ((self.probe_sent - self.probe_received) as u128 * 1_000_000 / self.probe_sent as u128)
                as u32,
        );
    }
}

/// Metrics for one authenticated path and installer generation.
#[derive(Clone, Debug, Default, serde::Serialize)]
pub struct PathMetrics {
    pub generation: u32,
    pub udp_sent_frames: u64,
    pub udp_sent_bytes: u64,
    pub tcp_enqueued_frames: u64,
    pub tcp_enqueued_bytes: u64,
    /// Bytes actually accepted by TCP `write`, including the 2-byte framing.
    pub tcp_written_bytes: u64,
    /// Frames whose full framed buffer was written.
    pub tcp_sent_frames: u64,
    pub rx_verified_frames: u64,
    pub rx_verified_bytes: u64,
    pub probe_sent: u64,
    pub probe_received: u64,
    /// Snapshot only; the caller scans the real send queue to fill these.
    pub queued_frames: usize,
    pub queued_bytes: usize,
    /// Ordered Udp4, Udp6, Tcp4, Tcp6.
    pub transports: [TransportMetrics; 4],
    /// Application-probe RTT, not an underlay RTT.
    pub rtt_us: Option<u32>,
    /// `(probe_sent - probe_received) / probe_sent`, not DATA network loss.
    pub loss_ppm: Option<u32>,
    /// Set by the runtime from installer next/peer or Forward/Deliver evidence.
    pub via_relay: bool,
    pub first_tx_ms: Option<u64>,
    pub last_tx_ms: Option<u64>,
    pub last_rx_ms: Option<u64>,
}

fn index(kind: TransportKind) -> usize {
    match kind {
        TransportKind::Udp4 => 0,
        TransportKind::Udp6 => 1,
        TransportKind::Tcp4 => 2,
        TransportKind::Tcp6 => 3,
    }
}

impl PathMetrics {
    /// Record a successful UDP `send_to` of one complete DATA frame.
    pub fn record_udp_send(&mut self, kind: TransportKind, bytes: usize) {
        let t = &mut self.transports[index(kind)];
        t.tx_frames += 1;
        t.tx_bytes += bytes as u64;
        self.udp_sent_frames += 1;
        self.udp_sent_bytes += bytes as u64;
    }

    /// Record a queued TCP frame. `bytes` already includes the 2-byte prefix.
    pub fn record_tcp_enqueue(&mut self, bytes: usize) {
        self.tcp_enqueued_frames += 1;
        self.tcp_enqueued_bytes += bytes as u64;
    }

    /// Record one TCP `write` result. `complete` means the whole frame is done.
    pub fn record_tcp_write(&mut self, kind: TransportKind, bytes: usize, complete: bool) {
        let t = &mut self.transports[index(kind)];
        t.tx_bytes += bytes as u64;
        self.tcp_written_bytes += bytes as u64;
        if complete {
            t.tx_frames += 1;
            self.tcp_sent_frames += 1;
        }
    }

    /// Record a Hop/Label-verified DATA frame, not E2E delivery; excludes TCP framing.
    pub fn record_receive(&mut self, kind: TransportKind, bytes: usize) {
        let t = &mut self.transports[index(kind)];
        t.rx_frames += 1;
        t.rx_bytes += bytes as u64;
        self.rx_verified_frames += 1;
        self.rx_verified_bytes += bytes as u64;
    }

    /// `Some(rtt)` is a confirmed application probe; `None` is a timeout and
    /// never fabricates an RTT sample.
    pub fn observe_probe(&mut self, rtt_us: Option<u32>) {
        let mut probe = ProbeMetrics {
            probe_sent: self.probe_sent,
            probe_received: self.probe_received,
            rtt_us: self.rtt_us,
            loss_ppm: self.loss_ppm,
        };
        probe.observe(rtt_us.is_some(), rtt_us);
        self.probe_sent = probe.probe_sent;
        self.probe_received = probe.probe_received;
        self.rtt_us = probe.rtt_us;
        self.loss_ppm = probe.loss_ppm;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn initial_quality_is_unknown() {
        let m = PathMetrics::default();
        assert_eq!(m.rtt_us, None);
        assert_eq!(m.loss_ppm, None);
        assert_eq!(m.transports.len(), 4);
    }

    #[test]
    fn udp_and_tcp_accounting_stay_separate() {
        let mut m = PathMetrics::default();
        m.record_udp_send(TransportKind::Udp4, 100);
        m.record_tcp_enqueue(40);
        m.record_tcp_write(TransportKind::Tcp4, 10, false);
        m.record_tcp_write(TransportKind::Tcp4, 30, true);
        assert_eq!((m.udp_sent_frames, m.udp_sent_bytes), (1, 100));
        assert_eq!((m.tcp_enqueued_frames, m.tcp_enqueued_bytes), (1, 40));
        assert_eq!((m.tcp_written_bytes, m.tcp_sent_frames), (40, 1));
        assert_eq!(m.transports[0].tx_frames, 1);
        assert_eq!(m.transports[2].tx_frames, 1);
        assert_eq!(m.transports[2].tx_bytes, 40);
        assert_eq!(m.transports[1].tx_frames, 0);
    }

    #[test]
    fn ipv4_and_ipv6_are_independent() {
        let mut m = PathMetrics::default();
        m.record_udp_send(TransportKind::Udp4, 7);
        m.record_udp_send(TransportKind::Udp6, 9);
        m.record_receive(TransportKind::Tcp4, 5);
        m.record_receive(TransportKind::Tcp6, 11);
        assert_eq!(m.transports[0].tx_bytes, 7);
        assert_eq!(m.transports[1].tx_bytes, 9);
        assert_eq!(m.transports[2].rx_bytes, 5);
        assert_eq!(m.transports[3].rx_bytes, 11);
        assert_eq!(m.rx_verified_bytes, 16);
    }

    #[test]
    fn retransmitted_confirmation_counts_as_received_without_rtt() {
        let mut m = ProbeMetrics::default();
        m.observe(true, Some(10_000));
        m.observe(true, None);
        m.observe(false, None);
        assert_eq!((m.probe_sent, m.probe_received), (3, 2));
        assert_eq!(m.rtt_us, Some(10_000));
        assert_eq!(m.loss_ppm, Some(333_333));
    }

    #[test]
    fn probe_loss_does_not_invent_rtt() {
        let mut m = PathMetrics::default();
        m.observe_probe(Some(80_000));
        assert_eq!(m.rtt_us, Some(80_000));
        m.observe_probe(Some(88_000));
        assert_eq!(m.rtt_us, Some(81_000));
        let before = m.rtt_us;
        m.observe_probe(None);
        assert_eq!(m.rtt_us, before);
        assert_eq!((m.probe_sent, m.probe_received), (3, 2));
        assert_eq!(m.loss_ppm, Some(333_333));
        let mut many_losses = PathMetrics {
            probe_sent: 5_000,
            ..PathMetrics::default()
        };
        many_losses.observe_probe(None);
        assert_eq!(many_losses.loss_ppm, Some(1_000_000));
    }
}
