//! Bounded pre-authentication work. Cookie replies have a stricter per-datagram
//! amplification bound, so spoofed addresses need no persistent byte-credit ledger.
use super::Bucket;
use bee_core::{Error, Result};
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
    /// Connections one Node may hold open across every carrier. Never inferred from `neighbors`:
    /// the neighbor table and the connection budget bound different things, and the direct policy
    /// is built from this value.
    pub max_connections: u16,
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
            max_connections: crate::PolicyLimits::default().max_connections,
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
            (
                usize::from(self.max_connections),
                usize::from(bee_core::policy::MAX_CONNECTIONS),
            ),
            (self.handshakes, 32),
            (self.handshakes_per_peer, 32),
            (self.sessions, 128),
            (self.pending, 256),
            (self.responses, 4096),
            (self.inbox, 256),
            (self.paths, bee_path::MAX_PATHS),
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
            + bee_core::control::MAX_CACHE * 512
            + self.paths * (8192 + 2 * std::mem::size_of::<crate::metrics::PathMetrics>() + 256)
            + self.labels * 4096
            + self.rebind_candidates * 4096
            + self.neighbors * crate::MAX_BIND_ADDRESSES * 512 // rebind seats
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

struct RetrySource {
    bucket: Bucket,
    expires: u64,
    retention_ms: u64,
}
impl RetrySource {
    fn new(rate: Rate, now: u64) -> Self {
        let retention_ms = (rate.burst * 1000).div_ceil(rate.per_second).max(1_000);
        Self {
            bucket: rate.bucket(),
            expires: now.saturating_add(retention_ms),
            retention_ms,
        }
    }
}

pub(crate) struct Admission {
    signatures: Bucket,
    retries: Bucket,
    noise: Bucket,
    sources: BTreeMap<IpAddr, RetrySource>,
    prefixes: BTreeMap<IpAddr, RetrySource>,
}
impl Admission {
    pub(crate) fn new(limits: &Limits) -> Self {
        Self {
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
    /// Budget only an actual unverified response, never ordinary ingress. A global
    /// credit is required even to add a source or prefix to the retry tables.
    pub(crate) fn retry(&mut self, ip: IpAddr, now: u64, limits: &Limits) -> Result<()> {
        let ip = ip.to_canonical();
        let prefix = prefix(ip);
        if (!self.sources.contains_key(&ip) && self.sources.len() >= limits.ip_entries)
            || (!self.prefixes.contains_key(&prefix)
                && self.prefixes.len() >= limits.prefix_entries)
        {
            return Err(Error::Invalid("RETRY_RATE_LIMITED"));
        }
        // Count locally before spending anything or allocating either table entry.
        let source_has_credit = self
            .sources
            .get(&ip)
            .map_or(limits.source_retries.burst > 0, |source| {
                source.bucket.has_credit(1, now)
            });
        let prefix_has_credit = self
            .prefixes
            .get(&prefix)
            .map_or(limits.prefix_retries.burst > 0, |network| {
                network.bucket.has_credit(1, now)
            });
        if !source_has_credit || !prefix_has_credit || !self.retries.has_credit(1, now) {
            return Err(Error::Invalid("RETRY_RATE_LIMITED"));
        }
        self.retries.take(1, now);
        let source = self
            .sources
            .entry(ip)
            .or_insert_with(|| RetrySource::new(limits.source_retries, now));
        let network = self
            .prefixes
            .entry(prefix)
            .or_insert_with(|| RetrySource::new(limits.prefix_retries, now));
        for budget in [source, network] {
            budget.bucket.take(1, now);
            budget.expires = budget.expires.max(now.saturating_add(budget.retention_ms));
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
    fn only_retry_responses_allocate_bounded_per_source_state() {
        let limits = Limits {
            ip_entries: 2,
            prefix_entries: 1,
            source_retries: rate(1),
            prefix_retries: rate(2),
            retries: rate(8),
            signatures: rate(1),
            noise: rate(1),
            ..Limits::default()
        };
        let mut gate = Admission::new(&limits);
        gate.signature(0).unwrap();
        assert!(gate.signature(0).is_err());
        gate.handshake(0).unwrap();
        assert!(gate.handshake(0).is_err());
        assert_eq!(gate.entries(), (0, 0));
        let mut retry = |ip: &str| gate.retry(ip.parse().unwrap(), 0, &limits);
        retry("192.0.2.1").unwrap();
        assert!(retry("::ffff:192.0.2.1").is_err());
        retry("192.0.2.2").unwrap();
        assert!(retry("192.0.3.1").is_err());
        assert_eq!(gate.entries(), (2, 1));
        gate.prune(999);
        assert_eq!(gate.entries(), (2, 1));
        gate.prune(1_000);
        assert_eq!(gate.entries(), (0, 0));
        gate.retry("2001:db8::1".parse().unwrap(), 1_000, &limits)
            .unwrap();
    }

    #[test]
    fn retry_local_limits_do_not_spend_other_budgets_or_allocate_entries() {
        let limits = Limits {
            retries: rate(3),
            source_retries: rate(1),
            prefix_retries: rate(2),
            ..Limits::default()
        };
        let mut gate = Admission::new(&limits);
        let mut retry = |ip: &str| gate.retry(ip.parse().unwrap(), 0, &limits);
        retry("192.0.2.1").unwrap();
        assert!(retry("::ffff:192.0.2.1").is_err());
        retry("192.0.2.2").unwrap();
        assert!(retry("192.0.2.3").is_err());
        retry("192.0.3.1").unwrap();
        assert!(retry("192.0.4.1").is_err());
        // Neither prefix exhaustion nor global exhaustion allocated the refused source.
        assert_eq!(gate.entries(), (3, 2));
    }

    #[test]
    fn retry_prefix_denial_does_not_charge_or_refresh_an_existing_source() {
        let limits = Limits {
            retries: rate(2),
            source_retries: rate(2),
            prefix_retries: rate(1),
            ..Limits::default()
        };
        let mut gate = Admission::new(&limits);
        let ip = "192.0.2.1".parse().unwrap();
        gate.retry(ip, 0, &limits).unwrap();
        assert!(gate.retry(ip, 1, &limits).is_err());
        let source = &gate.sources[&ip];
        assert!(source.bucket.has_credit(1, 1));
        assert_eq!(source.bucket.last, 0);
        assert_eq!(gate.retries.last, 0);
        gate.prune(1_000);
        assert_eq!(gate.entries(), (0, 0));
    }

    #[test]
    fn retry_full_tables_preserve_global_credit_for_admissible_requests() {
        for (ip_entries, prefix_entries, allowed) in [(1, 2, "192.0.2.1"), (2, 1, "192.0.2.2")] {
            let limits = Limits {
                ip_entries,
                prefix_entries,
                retries: rate(2),
                source_retries: rate(2),
                prefix_retries: rate(2),
                ..Limits::default()
            };
            let mut gate = Admission::new(&limits);
            let mut retry = |ip: &str| gate.retry(ip.parse().unwrap(), 0, &limits);
            retry("192.0.2.1").unwrap();
            assert!(retry("192.0.3.1").is_err());
            retry(allowed).unwrap();
            assert_eq!(gate.entries(), (ip_entries, 1));
        }
    }

    #[test]
    fn slow_retry_bucket_does_not_gain_a_new_burst_at_idle_gc() {
        let limits = Limits {
            source_retries: Rate {
                burst: 1000,
                per_second: 1,
            },
            ..Limits::default()
        };
        let mut gate = Admission::new(&limits);
        gate.retry("192.0.2.1".parse().unwrap(), 0, &limits)
            .unwrap();
        gate.prune(60_000);
        assert_eq!(gate.entries().0, 1);
        gate.prune(1_000_000);
        assert_eq!(gate.entries().0, 0);
    }
}
