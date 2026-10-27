//! Bounded pre-authentication work. Cookie replies have a stricter per-datagram
//! amplification bound, so spoofed addresses need no persistent byte-credit ledger.
use super::Bucket;
use mesh_core::{Error, Result};
use std::{collections::BTreeMap, net::IpAddr};

const MAX_MEMBERS: usize = 4096;
pub(crate) const MAX_OUTPUTS: usize = 8;
/// Fixed conservative reserve for the bounded STUN pending/observation tables.
const STUN_BOUND: usize = 16 << 10;

#[derive(Clone, Copy, Debug)]
pub struct Rate {
    pub burst: u64,
    pub per_second: u64,
}
impl Rate {
    fn bucket(self) -> Bucket {
        Bucket::new(self.burst, self.per_second)
    }
}

/// Local policy, never negotiated with an unauthenticated sender. Rates are packets/second.
#[derive(Clone, Debug)]
pub struct Limits {
    pub neighbors: usize,
    pub handshakes: usize,
    pub handshakes_per_peer: usize,
    pub sessions: usize,
    pub pending: usize,
    pub responses: usize,
    pub inbox: usize,
    pub paths: usize,
    pub labels: usize,
    pub rebind_candidates: usize,
    pub rebind_per_peer: usize,
    pub ip_entries: usize,
    pub prefix_entries: usize,
    /// Conservative bound on retained protocol state plus bounded temporary work;
    /// not a process RSS limit or a bound on the caller's other allocations.
    pub memory_bytes: usize,
    pub global: Rate,
    pub source: Rate,
    pub prefix: Rate,
    pub signatures: Rate,
    pub retries: Rate,
    pub source_retries: Rate,
    pub prefix_retries: Rate,
    pub noise: Rate,
    pub neighbor: Rate,
    pub label: Rate,
}
impl Default for Limits {
    fn default() -> Self {
        Self {
            neighbors: 64,
            handshakes: 32,
            handshakes_per_peer: 4,
            sessions: 128,
            pending: 256,
            responses: 512,
            inbox: 256,
            paths: 1024,
            labels: 1024,
            rebind_candidates: 128,
            rebind_per_peer: 4,
            ip_entries: 1024,
            prefix_entries: 256,
            memory_bytes: 128 << 20,
            global: Rate {
                burst: 4096,
                per_second: 4096,
            },
            source: Rate {
                burst: 256,
                per_second: 256,
            },
            prefix: Rate {
                burst: 1024,
                per_second: 1024,
            },
            signatures: Rate {
                burst: 256,
                per_second: 256,
            },
            retries: Rate {
                burst: 64,
                per_second: 64,
            },
            source_retries: Rate {
                burst: 4,
                per_second: 4,
            },
            prefix_retries: Rate {
                burst: 16,
                per_second: 16,
            },
            noise: Rate {
                burst: 32,
                per_second: 16,
            },
            neighbor: Rate {
                burst: 128,
                per_second: 128,
            },
            label: Rate {
                burst: 1024,
                per_second: 1024,
            },
        }
    }
}
impl Limits {
    pub(crate) fn validate(&self, label_storage: usize, members: usize) -> Result<usize> {
        for (value, maximum) in [
            (self.neighbors, 64),
            (self.handshakes, 32),
            (self.handshakes_per_peer, 32),
            (self.sessions, 128),
            (self.pending, 256),
            (self.responses, 4096),
            (self.inbox, 256),
            (self.paths, mesh_path::MAX_PATHS),
            (self.labels, u16::MAX as usize),
            (self.rebind_candidates, 4096),
            (self.rebind_per_peer, self.rebind_candidates),
            (self.ip_entries, 65536),
            (self.prefix_entries, 65536),
        ] {
            if value == 0 || value > maximum {
                return Err(Error::Invalid("BAD_RESOURCE_LIMITS"));
            }
        }
        for rate in [
            self.global,
            self.source,
            self.prefix,
            self.signatures,
            self.retries,
            self.source_retries,
            self.prefix_retries,
            self.noise,
            self.neighbor,
            self.label,
        ] {
            if rate.burst == 0
                || rate.per_second == 0
                || rate.burst > 1_000_000
                || rate.per_second > 1_000_000
            {
                return Err(Error::Invalid("BAD_RATE_LIMITS"));
            }
        }
        if members > MAX_MEMBERS {
            return Err(Error::Invalid("MEMBER_RESOURCE_LIMITED"));
        }
        // Includes tree-node/Vec spare capacity, replay maps, candidate/probe tables,
        // bounded crypto scratch, transient effects, and the fixed 65536-label array.
        let bound = 2 * label_storage
            + (8 << 20)
            + MAX_MEMBERS * 512
            + mesh_core::control::MAX_CACHE * 512
            + self.paths * (8192 + 2 * std::mem::size_of::<crate::metrics::PathMetrics>() + 256)
            + self.labels * 4096
            + self.rebind_candidates * 4096
            + self.neighbors * 2 * 512
            + self.handshakes * 65536
            + self.sessions * 8192
            + self.pending * 4096
            + self.responses * (2048 + MAX_OUTPUTS * 4096)
            + self.inbox * 65536
            + (512 << 10)
            + self.neighbors * 2 * (192 << 10)
            + self.neighbors * 4 * 128
            + (self.ip_entries + self.prefix_entries) * 1024
            + STUN_BOUND;
        if bound > self.memory_bytes {
            return Err(Error::Invalid("MEMORY_RESOURCE_LIMITED"));
        }
        Ok(bound)
    }
}

struct Source {
    packets: Bucket,
    retries: Bucket,
    expires: u64,
    retention_ms: u64,
}
impl Source {
    fn new(rate: Rate, retry: Rate, now: u64) -> Self {
        let retention_ms = 60_000
            .max((rate.burst * 1000).div_ceil(rate.per_second))
            .max((retry.burst * 1000).div_ceil(retry.per_second));
        Self {
            packets: rate.bucket(),
            retries: retry.bucket(),
            expires: now.saturating_add(retention_ms),
            retention_ms,
        }
    }
}

pub(crate) struct Admission {
    packets: Bucket,
    signatures: Bucket,
    retries: Bucket,
    noise: Bucket,
    sources: BTreeMap<IpAddr, Source>,
    prefixes: BTreeMap<IpAddr, Source>,
}
impl Admission {
    pub(crate) fn new(limits: &Limits) -> Self {
        Self {
            packets: limits.global.bucket(),
            signatures: limits.signatures.bucket(),
            retries: limits.retries.bucket(),
            noise: limits.noise.bucket(),
            sources: BTreeMap::new(),
            prefixes: BTreeMap::new(),
        }
    }
    pub(crate) fn prune(&mut self, now: u64) {
        self.sources.retain(|_, source| source.expires > now);
        self.prefixes.retain(|_, source| source.expires > now);
    }
    pub(crate) fn packet(&mut self, ip: IpAddr, now: u64, limits: &Limits) -> Result<()> {
        if !self.packets.take(1, now) {
            return Err(Error::Invalid("GLOBAL_RATE_LIMITED"));
        }
        let ip = ip.to_canonical();
        let prefix = prefix(ip);
        if (!self.sources.contains_key(&ip) && self.sources.len() >= limits.ip_entries)
            || (!self.prefixes.contains_key(&prefix)
                && self.prefixes.len() >= limits.prefix_entries)
        {
            return Err(Error::Invalid("SOURCE_TABLE_RESOURCE_LIMITED"));
        }
        let source = self
            .sources
            .entry(ip)
            .or_insert_with(|| Source::new(limits.source, limits.source_retries, now));
        let network = self
            .prefixes
            .entry(prefix)
            .or_insert_with(|| Source::new(limits.prefix, limits.prefix_retries, now));
        // No live eviction or fixed-window reset: idle expiry cannot restore credits
        // earlier than both buckets could have fully refilled.
        source.expires = now.saturating_add(source.retention_ms);
        network.expires = now.saturating_add(network.retention_ms);
        if !source.packets.take(1, now) || !network.packets.take(1, now) {
            return Err(Error::Invalid("SOURCE_OR_PREFIX_RATE_LIMITED"));
        }
        Ok(())
    }
    pub(crate) fn signature(&mut self, now: u64) -> Result<()> {
        if self.signatures.take(1, now) {
            Ok(())
        } else {
            Err(Error::Invalid("GLOBAL_SIGNATURE_RATE_LIMITED"))
        }
    }
    pub(crate) fn retry(&mut self, ip: IpAddr, now: u64) -> Result<()> {
        let ip = ip.to_canonical();
        if !self.retries.take(1, now)
            || !self
                .sources
                .get_mut(&ip)
                .is_some_and(|s| s.retries.take(1, now))
            || !self
                .prefixes
                .get_mut(&prefix(ip))
                .is_some_and(|s| s.retries.take(1, now))
        {
            return Err(Error::Invalid("RETRY_RATE_LIMITED"));
        }
        Ok(())
    }
    pub(crate) fn handshake(&mut self, now: u64) -> Result<()> {
        if self.noise.take(1, now) {
            Ok(())
        } else {
            Err(Error::Invalid("NOISE_RATE_LIMITED"))
        }
    }
    pub(crate) fn entries(&self) -> (usize, usize) {
        (self.sources.len(), self.prefixes.len())
    }
}

fn prefix(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(ip) => {
            let [a, b, c, _] = ip.octets();
            [a, b, c, 0].into()
        }
        IpAddr::V6(ip) => {
            let mut bytes = ip.octets();
            bytes[8..].fill(0);
            bytes.into()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn rate(n: u64) -> Rate {
        Rate {
            burst: n,
            per_second: n,
        }
    }
    #[test]
    fn ip_port_churn_and_ipv6_prefixes_do_not_bypass_rates() {
        let limits = Limits {
            source: rate(1),
            prefix: rate(2),
            global: rate(100),
            ..Limits::default()
        };
        let mut gate = Admission::new(&limits);
        let ip = "192.0.2.1".parse().unwrap();
        gate.packet(ip, 0, &limits).unwrap();
        assert!(gate.packet(ip, 0, &limits).is_err()); // no port in this key
        assert!(
            gate.packet("::ffff:192.0.2.1".parse().unwrap(), 0, &limits)
                .is_err()
        );
        gate.packet("192.0.2.2".parse().unwrap(), 0, &limits)
            .unwrap();
        assert!(
            gate.packet("192.0.2.3".parse().unwrap(), 0, &limits)
                .is_err()
        );
        gate.packet("192.0.3.3".parse().unwrap(), 0, &limits)
            .unwrap();
        gate.packet("2001:db8:1:2::1".parse().unwrap(), 0, &limits)
            .unwrap();
        gate.packet("2001:db8:1:2::2".parse().unwrap(), 0, &limits)
            .unwrap();
        assert!(
            gate.packet("2001:db8:1:2::3".parse().unwrap(), 0, &limits)
                .is_err()
        );
        gate.packet("2001:db8:1:3::3".parse().unwrap(), 0, &limits)
            .unwrap();
        gate.packet(ip, 1000, &limits).unwrap();
    }
    #[test]
    fn retry_signature_noise_and_global_work_have_independent_caps() {
        let limits = Limits {
            source_retries: rate(1),
            prefix_retries: rate(2),
            retries: rate(3),
            signatures: rate(1),
            noise: rate(1),
            global: rate(4),
            ..Limits::default()
        };
        let mut gate = Admission::new(&limits);
        for ip in ["192.0.2.1", "192.0.2.2", "192.0.2.3", "192.0.3.1"] {
            gate.packet(ip.parse().unwrap(), 0, &limits).unwrap();
        }
        assert!(
            gate.packet("192.0.4.1".parse().unwrap(), 0, &limits)
                .is_err()
        );
        gate.retry("192.0.2.1".parse().unwrap(), 0).unwrap();
        gate.retry("192.0.2.2".parse().unwrap(), 0).unwrap();
        // Each failed hierarchical attempt may consume parent credit, never create more.
        assert!(gate.retry("192.0.2.3".parse().unwrap(), 0).is_err());
        assert!(gate.retry("192.0.3.1".parse().unwrap(), 0).is_err());
        gate.signature(0).unwrap();
        assert!(gate.signature(0).is_err());
        gate.handshake(0).unwrap();
        assert!(gate.handshake(0).is_err());
        gate.signature(1000).unwrap();
        gate.handshake(1000).unwrap();
        let mut gate = Admission::new(&limits);
        gate.packet("192.0.2.1".parse().unwrap(), 0, &limits)
            .unwrap();
        gate.retry("192.0.2.1".parse().unwrap(), 0).unwrap();
        assert!(gate.retry("192.0.2.1".parse().unwrap(), 0).is_err());
    }
    #[test]
    fn full_source_tables_fail_closed_and_expire_without_live_eviction() {
        let limits = Limits {
            ip_entries: 1,
            prefix_entries: 1,
            ..Limits::default()
        };
        let mut gate = Admission::new(&limits);
        gate.packet("192.0.2.1".parse().unwrap(), 0, &limits)
            .unwrap();
        assert!(
            gate.packet("192.0.2.2".parse().unwrap(), 0, &limits)
                .is_err()
        );
        assert_eq!(gate.entries(), (1, 1));
        gate.packet("192.0.2.1".parse().unwrap(), 59_999, &limits)
            .unwrap();
        gate.prune(60_000);
        assert_eq!(gate.entries(), (1, 1));
        gate.prune(119_999);
        assert_eq!(gate.entries(), (0, 0));
        gate.packet("2001:db8::1".parse().unwrap(), 119_999, &limits)
            .unwrap();
    }
}

#[cfg(test)]
mod idle_tests {
    use super::*;
    #[test]
    fn slow_bucket_does_not_gain_a_new_burst_at_idle_gc() {
        let limits = Limits {
            source: Rate {
                burst: 1000,
                per_second: 1,
            },
            ..Limits::default()
        };
        let mut gate = Admission::new(&limits);
        let ip = "192.0.2.1".parse().unwrap();
        gate.packet(ip, 0, &limits).unwrap();
        gate.prune(60_000);
        assert_eq!(gate.entries().0, 1);
        gate.prune(1_000_000);
        assert_eq!(gate.entries().0, 0);
    }
}
