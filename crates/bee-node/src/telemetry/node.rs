//! Node sampling never performs network or process inspection on the packet path.
use super::{Counter, Gauge, Registry, Snapshot};
use crate::Node;
use std::sync::Arc;

impl Node {
    /// Turns off only telemetry collection, never existing quotas, replay or wire accounting.
    pub fn set_statistics_enabled(&mut self, enabled: bool) {
        let before = self.telemetry.collection_state();
        self.telemetry.set_enabled(enabled);
        if self.telemetry.collection_state() != before {
            #[cfg(all(any(target_os = "linux", windows), feature = "connectivity-mapping"))]
            self.port_mapping_metrics_rebaseline();
            self.telemetry_at = 0;
            self.telemetry_pending_since = None;
        }
    }
    pub fn statistics_registry(&self) -> Arc<Registry> {
        self.telemetry.clone()
    }
    pub fn statistics_snapshot(&mut self, wall: u64, now: u64) -> Snapshot {
        self.sample_statistics(wall, now);
        self.telemetry.snapshot(wall, now)
    }
    pub(crate) fn statistics_tick(&mut self, wall: u64, now: u64) {
        if !self.telemetry.enabled() || now < self.telemetry_at {
            return;
        }
        self.telemetry_at = now.saturating_add(1000);
        self.sample_statistics(wall, now);
    }
    fn sample_statistics(&mut self, wall: u64, now: u64) {
        if !self.telemetry.enabled() {
            return;
        }
        let resources = self.resources();
        for (gauge, value) in [
            (Gauge::Neighbors, resources.neighbors),
            (Gauge::Routes, resources.routes),
            (Gauge::Pending, resources.pending),
            (Gauge::Inbox, resources.inbox),
            (Gauge::TcpQueued, resources.tcp_queued_frames),
            (Gauge::RetainedBytes, resources.retained_packet_bytes),
            (Gauge::ReassemblyBytes, resources.reassembly_reserved_bytes),
        ] {
            self.telemetry.set(gauge, value as u64);
        }
        // These count the existing controlled tuple-rebind probe procedure, not STUN health.
        self.telemetry
            .set_counter(Counter::RebindProbeStarted, self.stats.rebind_probes);
        self.telemetry
            .set_counter(Counter::RebindProbeSucceeded, self.stats.rebind_commits);
        // A mapping is active only while a publishable answer of this slot exists, and verified only
        // by an inbound authenticated path of that generation; an answer alone proves neither.
        #[cfg(all(any(target_os = "linux", windows), feature = "connectivity-mapping"))]
        {
            let observation = self.port_mapping_observation();
            self.telemetry
                .set(Gauge::PortMappingActive, u64::from(observation.is_some()));
            self.telemetry.set(
                Gauge::PortMappingVerified,
                u64::from(
                    observation
                        .is_some_and(|answer| answer.reachable == crate::connectivity::mapping::Reachability::Verified),
                ),
            );
        }
        #[cfg(any(target_os = "linux", windows))]
        {
            let (pending, leases, claims, committed) = self.management_statistics(wall);
            self.telemetry.set(Gauge::SyncPending, pending as u64);
            self.telemetry.set(Gauge::GuestLeases, leases as u64);
            self.telemetry.set_claims(claims);
            self.telemetry.set_counter(Counter::ConfigCommitted, committed);
            if pending == 0 {
                self.telemetry_pending_since = None;
            } else {
                self.telemetry_pending_since.get_or_insert(now);
            }
            let lag = self
                .telemetry_pending_since
                .map_or(0, |since| now.saturating_sub(since) / 1000);
            self.telemetry.set(Gauge::SyncLagSeconds, lag);
        }
        #[cfg(not(any(target_os = "linux", windows)))]
        let _ = (wall, now);
    }
}
