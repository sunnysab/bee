//! 节点出口预算、长期预留与字节时间核算。
//!
//! 这里只有纯状态和整数运算，不触碰 socket、路径、密钥或队列内容。运行时由
//! `Node` 持有本结构，并在实际发送成功后提交成本；入队本身不扣减已发送额度。
use bee_core::{Error, NodeId, Result};
use std::collections::BTreeMap;

/// 一条发送完成后的边界突发：至少容纳一个最大合法外层数据报，且不超过 64 KiB。
const WIRE_OVERHEAD_MAX: u64 = 48;
const MAX_WIRE_FRAME_BYTES: u64 = bee_wire::DATA_FRAME_MAX as u64 + WIRE_OVERHEAD_MAX;
const BURST_MS: u64 = 10;
const MAX_BURST_BYTES: u64 = 64 * 1024;
const MAX_CONTROL_BPS: u64 = 1_000_000;
const MAX_RESERVATIONS: usize = 64;
const MAX_METER_BYTES: u128 = 1 << 60;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EgressConfig {
    pub limit_bps: u64,
    pub relay_limit_bps: u64,
}

impl EgressConfig {
    pub fn new(limit_bps: u64, relay_limit_bps: u64) -> Result<Self> {
        if limit_bps == 0 {
            return Err(Error::Transport(bee_core::TransportError::BadEgressLimit));
        }
        if relay_limit_bps > limit_bps {
            return Err(Error::Transport(
                bee_core::TransportError::BadEgressRelayLimit,
            ));
        }
        Ok(Self {
            limit_bps,
            relay_limit_bps,
        })
    }

    /// 控制面有独立上限，优先发送但不得挤占全部出口；缺省约 10%，封顶 1 Mbps。
    pub fn control_bps(self) -> u64 {
        (self.limit_bps / 10)
            .clamp(1, MAX_CONTROL_BPS)
            .min(self.limit_bps)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum EgressClass {
    Control,
    Local,
    Relay,
}
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct TransmitOutcome {
    pub sent: usize,
    pub queued: usize,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Reservation {
    publisher: NodeId,
    bps: u64,
    expires_at_ms: u64,
}

#[derive(Clone, Copy, Debug, Default)]
struct Meter {
    window_start_ms: u64,
    window_bytes: u128,
    last_ms: u64,
}

impl Meter {
    fn record(&mut self, now_ms: u64, bytes: usize) {
        if now_ms.saturating_sub(self.window_start_ms) >= 1_000 || self.last_ms == 0 {
            self.window_start_ms = now_ms;
            self.window_bytes = 0;
        }
        self.window_bytes = self
            .window_bytes
            .saturating_add(bytes as u128)
            .min(MAX_METER_BYTES);
        self.last_ms = now_ms;
    }

    fn rate_bps(&self, now_ms: u64) -> u64 {
        if self.last_ms == 0 || now_ms.saturating_sub(self.last_ms) >= 1_000 {
            return 0;
        }
        let elapsed = now_ms.saturating_sub(self.window_start_ms).max(1_000);
        let bits = self.window_bytes.saturating_mul(8).saturating_mul(1_000);
        u64::try_from(bits.div_ceil(u128::from(elapsed))).unwrap_or(u64::MAX)
    }
}

#[derive(Clone, Copy, Debug, Default)]
struct RateGate {
    rate_bps: u64,
    burst_units: u128,
    tat_units: u128,
}

fn burst_bytes(rate_bps: u64) -> u64 {
    let ten_ms = rate_bps.saturating_mul(BURST_MS) / 8_000;
    ten_ms.clamp(MAX_WIRE_FRAME_BYTES, MAX_BURST_BYTES)
}

fn bytes_to_units(bytes: u64) -> u128 {
    u128::from(bytes).saturating_mul(8_000_000)
}

fn now_to_units(now_ms: u64, rate_bps: u64) -> u128 {
    u128::from(now_ms)
        .saturating_mul(1_000)
        .saturating_mul(u128::from(rate_bps))
}

impl RateGate {
    fn new(rate_bps: u64) -> Self {
        Self {
            rate_bps,
            burst_units: if rate_bps == 0 {
                0
            } else {
                bytes_to_units(burst_bytes(rate_bps))
            },
            tat_units: 0,
        }
    }

    fn next_tat(&self, now_ms: u64, bytes: u64) -> Option<u128> {
        if self.rate_bps == 0 || bytes == 0 {
            return None;
        }
        let now = now_to_units(now_ms, self.rate_bps);
        let start = self.tat_units.max(now);
        Some(start.saturating_add(bytes_to_units(bytes)))
    }

    fn can_admit(&self, now_ms: u64, bytes: u64) -> bool {
        let Some(next) = self.next_tat(now_ms, bytes) else {
            return false;
        };
        now_to_units(now_ms, self.rate_bps).saturating_add(self.burst_units) >= next
    }

    fn commit(&mut self, now_ms: u64, bytes: u64) {
        if let Some(next) = self.next_tat(now_ms, bytes) {
            self.tat_units = next;
        }
    }

    fn wake_ms(&self, now_ms: u64, bytes: u64) -> Option<u64> {
        let next = self.next_tat(now_ms, bytes)?;
        let now = now_to_units(now_ms, self.rate_bps);
        if now.saturating_add(self.burst_units) >= next {
            return Some(now_ms);
        }
        let needed = next.saturating_sub(self.burst_units);
        let per_ms = u128::from(self.rate_bps).saturating_mul(1_000);
        let ms = needed.div_ceil(per_ms);
        Some(
            u64::try_from(ms)
                .unwrap_or(u64::MAX)
                .max(now_ms.saturating_add(1)),
        )
    }
}

#[derive(Clone, Debug, Default, serde::Serialize)]
pub struct EgressStats {
    pub enabled: bool,
    pub configured_limit_bps: u64,
    pub relay_limit_bps: u64,
    pub safe_rate_bps: u64,
    pub available_for_new_plan_bps: u64,
    pub reservations: usize,
    pub reserved_relay_bps: u64,
    pub local_rate_bps: u64,
    pub relay_rate_bps: u64,
    pub queued_frames: usize,
    pub queued_bytes: usize,
    pub queue_peak_bytes: usize,
    pub queue_full: u64,
    pub queue_expired: u64,
    pub queue_invalidated: u64,
    pub would_block: u64,
    pub queued: u64,
    pub sent_frames: u64,
    pub sent_bytes: u64,
    pub sent_control_frames: u64,
    pub sent_local_frames: u64,
    pub sent_relay_frames: u64,
    pub dropped: u64,
}

#[derive(Default)]
pub(crate) struct EgressBudget {
    config: Option<EgressConfig>,
    total: RateGate,
    control: RateGate,
    relay: RateGate,
    safe_bps: Option<u64>,
    reservations: BTreeMap<[u8; 16], Reservation>,
    local: Meter,
    relay_actual: Meter,
    pub(crate) stats: EgressStats,
    queued_bytes: usize,
    queued_frames: usize,
}

impl EgressBudget {
    pub(crate) fn enabled(&self) -> bool {
        self.config.is_some()
    }

    pub(crate) fn config(&self) -> Option<EgressConfig> {
        self.config
    }

    pub(crate) fn configure(&mut self, config: Option<EgressConfig>) {
        self.config = config;
        self.reservations.clear();
        self.safe_bps = None;
        self.local = Meter::default();
        self.relay_actual = Meter::default();
        self.tat_units_reset();
        self.queued_bytes = 0;
        self.queued_frames = 0;
        self.stats = EgressStats::default();
        if let Some(config) = config {
            self.total = RateGate::new(config.limit_bps);
            self.control = RateGate::new(config.control_bps());
            self.relay = RateGate::new(config.relay_limit_bps);
            self.stats.enabled = true;
            self.stats.configured_limit_bps = config.limit_bps;
            self.stats.relay_limit_bps = config.relay_limit_bps;
            self.stats.safe_rate_bps = config.limit_bps;
        }
    }

    fn tat_units_reset(&mut self) {
        self.total = RateGate::default();
        self.control = RateGate::default();
        self.relay = RateGate::default();
    }

    pub(crate) fn relay_limit(&self) -> Option<u64> {
        self.config().map(|config| config.relay_limit_bps)
    }

    pub(crate) fn safe_rate_bps(&self) -> u64 {
        self.config
            .map(|config| self.safe_bps.unwrap_or(config.limit_bps))
            .unwrap_or(0)
    }

    #[allow(dead_code)]
    pub(crate) fn set_safe_rate(&mut self, bps: Option<u64>) {
        if let Some(config) = self.config {
            self.safe_bps = bps.map(|value| value.min(config.limit_bps));
            self.stats.safe_rate_bps = self.safe_rate_bps();
        }
    }

    pub(crate) fn check(&self, class: EgressClass, wire_bytes: usize, now_ms: u64) -> bool {
        let Some(_) = self.config else {
            return true;
        };
        let bytes = wire_bytes as u64;
        if !self.total.can_admit(now_ms, bytes) {
            return false;
        }
        match class {
            EgressClass::Control => self.control.can_admit(now_ms, bytes),
            EgressClass::Local => true,
            EgressClass::Relay => self.relay.can_admit(now_ms, bytes),
        }
    }

    /// 只在真实发送成功后调用；失败、WouldBlock 和排队都不计入已发送字节。
    pub(crate) fn commit(&mut self, class: EgressClass, wire_bytes: usize, now_ms: u64) {
        let Some(config) = self.config else {
            return;
        };
        let bytes = wire_bytes as u64;
        if bytes == 0 {
            return;
        }
        self.total.commit(now_ms, bytes);
        match class {
            EgressClass::Control => {
                self.control.commit(now_ms, bytes);
                self.stats.sent_control_frames = self.stats.sent_control_frames.saturating_add(1);
            }
            EgressClass::Local => {
                self.local.record(now_ms, wire_bytes);
                self.stats.sent_local_frames = self.stats.sent_local_frames.saturating_add(1);
            }
            EgressClass::Relay => {
                self.relay.commit(now_ms, bytes);
                self.relay_actual.record(now_ms, wire_bytes);
                self.stats.sent_relay_frames = self.stats.sent_relay_frames.saturating_add(1);
            }
        }
        self.stats.enabled = true;
        self.stats.configured_limit_bps = config.limit_bps;
        self.stats.relay_limit_bps = config.relay_limit_bps;
        self.stats.sent_frames = self.stats.sent_frames.saturating_add(1);
        self.stats.sent_bytes = self.stats.sent_bytes.saturating_add(wire_bytes as u64);
    }

    pub(crate) fn wake_for(
        &self,
        class: EgressClass,
        wire_bytes: usize,
        now_ms: u64,
    ) -> Option<u64> {
        self.config?;
        let bytes = wire_bytes as u64;
        let wake = self.total.wake_ms(now_ms, bytes)?;
        if wake > now_ms {
            return Some(wake);
        }
        let class_wake = match class {
            EgressClass::Control => self.control.wake_ms(now_ms, bytes),
            EgressClass::Relay => self.relay.wake_ms(now_ms, bytes),
            EgressClass::Local => Some(now_ms),
        };
        match class_wake {
            Some(wake) if wake > now_ms => Some(wake),
            _ => None,
        }
    }

    pub(crate) fn note_queued(&mut self, bytes: usize, frames: usize) {
        self.queued_bytes = self.queued_bytes.saturating_add(bytes);
        self.queued_frames = self.queued_frames.saturating_add(frames);
        self.stats.queued_frames = self.queued_frames;
        self.stats.queued_bytes = self.queued_bytes;
        self.stats.queue_peak_bytes = self.stats.queue_peak_bytes.max(self.queued_bytes);
        self.stats.queued = self.stats.queued.saturating_add(frames as u64);
    }

    pub(crate) fn note_dequeued(&mut self, bytes: usize, frames: usize) {
        self.queued_bytes = self.queued_bytes.saturating_sub(bytes);
        self.queued_frames = self.queued_frames.saturating_sub(frames);
        self.stats.queued_frames = self.queued_frames;
        self.stats.queued_bytes = self.queued_bytes;
    }

    pub(crate) fn queued_frames(&self) -> usize {
        self.queued_frames
    }

    pub(crate) fn queued_bytes(&self) -> usize {
        self.queued_bytes
    }

    pub(crate) fn note_requeued(&mut self, bytes: usize) {
        self.queued_bytes = self.queued_bytes.saturating_add(bytes);
        self.queued_frames = self.queued_frames.saturating_add(1);
        self.stats.queued_frames = self.queued_frames;
        self.stats.queued_bytes = self.queued_bytes;
        self.stats.queue_peak_bytes = self.stats.queue_peak_bytes.max(self.queued_bytes);
    }

    pub(crate) fn note_queue_full(&mut self) {
        self.stats.queue_full = self.stats.queue_full.saturating_add(1);
    }

    pub(crate) fn note_expired(&mut self, count: u64) {
        self.stats.queue_expired = self.stats.queue_expired.saturating_add(count);
    }

    pub(crate) fn note_invalidated(&mut self, count: u64) {
        self.stats.queue_invalidated = self.stats.queue_invalidated.saturating_add(count);
    }

    pub(crate) fn note_would_block(&mut self) {
        self.stats.would_block = self.stats.would_block.saturating_add(1);
    }

    pub(crate) fn note_dropped(&mut self) {
        self.stats.dropped = self.stats.dropped.saturating_add(1);
    }

    pub(crate) fn note_dropped_count(&mut self, count: u64) {
        self.stats.dropped = self.stats.dropped.saturating_add(count);
    }

    fn expire_reservations(&mut self, now_ms: u64) {
        self.reservations
            .retain(|_, reservation| reservation.expires_at_ms > now_ms);
    }

    fn committed_relay_bps(&self, now_ms: u64) -> u64 {
        self.reservations
            .values()
            .filter(|reservation| reservation.expires_at_ms > now_ms)
            .fold(0u64, |sum, reservation| sum.saturating_add(reservation.bps))
    }

    /// 新计划可承诺额度：先扣除控制余量、其他实际负载和已有中继承诺，且不超过中继上限。
    pub(crate) fn available_for_new_plan(&self, now_ms: u64) -> u64 {
        let Some(config) = self.config else {
            return 0;
        };
        let safe = self.safe_bps.unwrap_or(config.limit_bps);
        let committed = self.committed_relay_bps(now_ms);
        let relay_charge = committed.max(self.relay_actual.rate_bps(now_ms));
        let control = config.control_bps();
        let local = self.local.rate_bps(now_ms);
        let total_room = safe
            .saturating_sub(control)
            .saturating_sub(local)
            .saturating_sub(relay_charge);
        let relay_room = config.relay_limit_bps.saturating_sub(relay_charge);
        total_room.min(relay_room)
    }

    #[allow(dead_code)]
    pub(crate) fn reserve(
        &mut self,
        id: [u8; 16],
        publisher: NodeId,
        bps: u64,
        expires_at_ms: u64,
        now_ms: u64,
    ) -> Result<()> {
        let Some(config) = self.config else {
            return Err(Error::Transport(bee_core::TransportError::EgressDisabled));
        };
        if id == [0; 16] || publisher == [0; 32] || bps == 0 || expires_at_ms <= now_ms {
            return Err(Error::Transport(
                bee_core::TransportError::BadEgressReservation,
            ));
        }
        if config.relay_limit_bps == 0 {
            return Err(Error::Transport(
                bee_core::TransportError::EgressRelayDisabled,
            ));
        }
        self.expire_reservations(now_ms);
        if let Some(existing) = self.reservations.get_mut(&id) {
            if existing.publisher != publisher || existing.bps != bps {
                return Err(Error::Transport(
                    bee_core::TransportError::EgressReservationConflict,
                ));
            }
            existing.expires_at_ms = existing.expires_at_ms.max(expires_at_ms);
            return Ok(());
        }
        if self.reservations.len() >= MAX_RESERVATIONS {
            return Err(Error::Transport(
                bee_core::TransportError::EgressReservationLimited,
            ));
        }
        if bps > self.available_for_new_plan(now_ms) {
            return Err(Error::Transport(
                bee_core::TransportError::EgressBudgetExceeded,
            ));
        }
        self.reservations.insert(
            id,
            Reservation {
                publisher,
                bps,
                expires_at_ms,
            },
        );
        Ok(())
    }

    #[allow(dead_code)]
    pub(crate) fn release_reservation(&mut self, id: [u8; 16]) -> bool {
        self.reservations.remove(&id).is_some()
    }

    pub(crate) fn stats_snapshot(&self, now_ms: u64) -> EgressStats {
        let mut stats = self.stats.clone();
        let committed = self.committed_relay_bps(now_ms);
        stats.reservations = self
            .reservations
            .values()
            .filter(|reservation| reservation.expires_at_ms > now_ms)
            .count();
        stats.reserved_relay_bps = committed;
        stats.local_rate_bps = self.local.rate_bps(now_ms);
        stats.relay_rate_bps = self.relay_actual.rate_bps(now_ms);
        stats.available_for_new_plan_bps = self.available_for_new_plan(now_ms);
        stats.safe_rate_bps = self.safe_rate_bps();
        stats.enabled = self.config.is_some();
        if let Some(config) = self.config {
            stats.configured_limit_bps = config.limit_bps;
            stats.relay_limit_bps = config.relay_limit_bps;
        }
        stats.queued_frames = self.queued_frames;
        stats.queued_bytes = self.queued_bytes;
        stats
    }
}
