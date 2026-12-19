//! 有界远端订阅租约的纯状态表。
//!
//! 这里不定义线格式、密钥或认证规则；调用者必须先按 §14 定案的授权与认证链验证
//! 发布者、订阅者和作用域，再调用本表登记、刷新、撤回或过期租约。
use super::membership::{FilterState, is_business_multicast_group};
use crate::{NetworkId, NodeId};
use std::collections::BTreeMap;
use std::fmt;
use std::net::IpAddr;

pub const DEFAULT_MAX_LEASES: usize = 1024;
pub const DEFAULT_MAX_SOURCES_PER_LEASE: usize = 64;
pub const DEFAULT_MAX_TOTAL_SOURCES: usize = 4096;
pub const DEFAULT_MAX_LEASE_MS: u64 = 30_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SubscriptionLeaseLimits {
    pub max_leases: usize,
    pub max_sources_per_lease: usize,
    pub max_total_sources: usize,
    pub max_lease_ms: u64,
}

impl Default for SubscriptionLeaseLimits {
    fn default() -> Self {
        Self {
            max_leases: DEFAULT_MAX_LEASES,
            max_sources_per_lease: DEFAULT_MAX_SOURCES_PER_LEASE,
            max_total_sources: DEFAULT_MAX_TOTAL_SOURCES,
            max_lease_ms: DEFAULT_MAX_LEASE_MS,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct SubscriptionKey {
    pub network: NetworkId,
    pub domain: u32,
    pub publisher: NodeId,
    pub subscriber: NodeId,
    pub interface: u32,
    pub group: IpAddr,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SubscriptionLease {
    pub filter: FilterState,
    pub expires_at_ms: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LeaseError {
    BadNetwork,
    BadPublisher,
    BadSubscriber,
    BadGroup,
    ScopeNotAllowed,
    SourceFamilyMismatch,
    SourceNotUnicast,
    EmptyFilter,
    LeaseExpired,
    LeaseTooLong { requested_ms: u64, limit_ms: u64 },
    LeaseConflict,
    LeaseNotFound,
    LeaseLimitReached { limit: usize },
    SourceLimitReached { limit: usize },
    TotalSourceLimitReached { limit: usize },
}

impl LeaseError {
    pub fn code(&self) -> &'static str {
        match self {
            Self::BadNetwork => "SUBSCRIPTION_BAD_NETWORK",
            Self::BadPublisher => "SUBSCRIPTION_BAD_PUBLISHER",
            Self::BadSubscriber => "SUBSCRIPTION_BAD_SUBSCRIBER",
            Self::BadGroup => "SUBSCRIPTION_BAD_GROUP",
            Self::ScopeNotAllowed => "SUBSCRIPTION_SCOPE_NOT_ALLOWED",
            Self::SourceFamilyMismatch => "SUBSCRIPTION_SOURCE_FAMILY_MISMATCH",
            Self::SourceNotUnicast => "SUBSCRIPTION_SOURCE_NOT_UNICAST",
            Self::EmptyFilter => "SUBSCRIPTION_EMPTY_FILTER",
            Self::LeaseExpired => "SUBSCRIPTION_LEASE_EXPIRED",
            Self::LeaseTooLong { .. } => "SUBSCRIPTION_LEASE_TOO_LONG",
            Self::LeaseConflict => "SUBSCRIPTION_LEASE_CONFLICT",
            Self::LeaseNotFound => "SUBSCRIPTION_LEASE_NOT_FOUND",
            Self::LeaseLimitReached { .. } => "SUBSCRIPTION_LEASE_LIMIT_REACHED",
            Self::SourceLimitReached { .. } => "SUBSCRIPTION_SOURCE_LIMIT_REACHED",
            Self::TotalSourceLimitReached { .. } => "SUBSCRIPTION_TOTAL_SOURCE_LIMIT_REACHED",
        }
    }
}

impl fmt::Display for LeaseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.code())
    }
}

impl std::error::Error for LeaseError {}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LeaseChange {
    Added,
    Refreshed,
    Withdrawn(SubscriptionLease),
    Expired(Vec<SubscriptionKey>),
    Unchanged,
}

#[derive(Clone, Debug, Default)]
pub struct SubscriptionLeaseTable {
    limits: SubscriptionLeaseLimits,
    entries: BTreeMap<SubscriptionKey, SubscriptionLease>,
    total_sources: usize,
}

impl SubscriptionLeaseTable {
    pub fn new(limits: SubscriptionLeaseLimits) -> Self {
        Self {
            limits,
            entries: BTreeMap::new(),
            total_sources: 0,
        }
    }

    pub fn limits(&self) -> SubscriptionLeaseLimits {
        self.limits
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn total_sources(&self) -> usize {
        self.total_sources
    }

    fn validate_key(key: &SubscriptionKey) -> Result<(), LeaseError> {
        if key.network == [0; 6] {
            return Err(LeaseError::BadNetwork);
        }
        if key.publisher == [0; 32] {
            return Err(LeaseError::BadPublisher);
        }
        if key.subscriber == [0; 32] {
            return Err(LeaseError::BadSubscriber);
        }
        if !key.group.is_multicast() {
            return Err(LeaseError::BadGroup);
        }
        if !is_business_multicast_group(key.group) {
            return Err(LeaseError::ScopeNotAllowed);
        }
        Ok(())
    }

    fn validate_filter(group: IpAddr, filter: &FilterState) -> Result<usize, LeaseError> {
        let sources = match filter {
            FilterState::None => return Err(LeaseError::EmptyFilter),
            FilterState::Include(sources) if sources.is_empty() => {
                return Err(LeaseError::EmptyFilter);
            }
            FilterState::Include(sources) | FilterState::Exclude(sources) => sources,
        };
        for &source in sources {
            if source.is_ipv4() != group.is_ipv4() {
                return Err(LeaseError::SourceFamilyMismatch);
            }
            let bad = match source {
                IpAddr::V4(source) => {
                    source.is_unspecified() || source.is_multicast() || source.is_broadcast()
                }
                IpAddr::V6(source) => source.is_unspecified() || source.is_multicast(),
            };
            if bad {
                return Err(LeaseError::SourceNotUnicast);
            }
        }
        Ok(sources.len())
    }

    fn check_expiry(&self, now_ms: u64, expires_at_ms: u64) -> Result<(), LeaseError> {
        if expires_at_ms <= now_ms {
            return Err(LeaseError::LeaseExpired);
        }
        if expires_at_ms.saturating_sub(now_ms) > self.limits.max_lease_ms {
            return Err(LeaseError::LeaseTooLong {
                requested_ms: expires_at_ms.saturating_sub(now_ms),
                limit_ms: self.limits.max_lease_ms,
            });
        }
        Ok(())
    }

    fn prune_expired(&mut self, now_ms: u64) -> Vec<SubscriptionKey> {
        let expired: Vec<SubscriptionKey> = self
            .entries
            .iter()
            .filter(|(_, lease)| lease.expires_at_ms <= now_ms)
            .map(|(key, _)| key.clone())
            .collect();
        for key in &expired {
            if let Some(lease) = self.entries.remove(key) {
                self.total_sources = self
                    .total_sources
                    .saturating_sub(lease.filter.source_count());
            }
        }
        expired
    }

    /// 登记或刷新一条租约。相同过滤器重复到达只延长截止时间，不重复保留条目。
    pub fn declare(
        &mut self,
        key: SubscriptionKey,
        filter: FilterState,
        expires_at_ms: u64,
        now_ms: u64,
    ) -> Result<LeaseChange, LeaseError> {
        Self::validate_key(&key)?;
        let incoming_sources = Self::validate_filter(key.group, &filter)?;
        if incoming_sources > self.limits.max_sources_per_lease {
            return Err(LeaseError::SourceLimitReached {
                limit: self.limits.max_sources_per_lease,
            });
        }
        self.check_expiry(now_ms, expires_at_ms)?;
        self.prune_expired(now_ms);
        if let Some(existing) = self.entries.get_mut(&key) {
            if existing.filter != filter {
                return Err(LeaseError::LeaseConflict);
            }
            if expires_at_ms > existing.expires_at_ms {
                existing.expires_at_ms = expires_at_ms;
                return Ok(LeaseChange::Refreshed);
            }
            return Ok(LeaseChange::Unchanged);
        }
        if self.entries.len() >= self.limits.max_leases {
            return Err(LeaseError::LeaseLimitReached {
                limit: self.limits.max_leases,
            });
        }
        let total = self.total_sources.saturating_add(incoming_sources);
        if total > self.limits.max_total_sources {
            return Err(LeaseError::TotalSourceLimitReached {
                limit: self.limits.max_total_sources,
            });
        }
        self.total_sources = total;
        self.entries.insert(
            key,
            SubscriptionLease {
                filter,
                expires_at_ms,
            },
        );
        Ok(LeaseChange::Added)
    }

    pub fn refresh(
        &mut self,
        key: &SubscriptionKey,
        expires_at_ms: u64,
        now_ms: u64,
    ) -> Result<LeaseChange, LeaseError> {
        self.check_expiry(now_ms, expires_at_ms)?;
        let expired = self.prune_expired(now_ms);
        if expired.contains(key) {
            return Err(LeaseError::LeaseNotFound);
        }
        let Some(existing) = self.entries.get_mut(key) else {
            return Err(LeaseError::LeaseNotFound);
        };
        if expires_at_ms > existing.expires_at_ms {
            existing.expires_at_ms = expires_at_ms;
            Ok(LeaseChange::Refreshed)
        } else {
            Ok(LeaseChange::Unchanged)
        }
    }

    pub fn withdraw(
        &mut self,
        key: &SubscriptionKey,
        now_ms: u64,
    ) -> Result<LeaseChange, LeaseError> {
        self.prune_expired(now_ms);
        let Some(lease) = self.entries.remove(key) else {
            return Ok(LeaseChange::Unchanged);
        };
        self.total_sources = self
            .total_sources
            .saturating_sub(lease.filter.source_count());
        Ok(LeaseChange::Withdrawn(lease))
    }

    pub fn expire(&mut self, now_ms: u64) -> LeaseChange {
        let expired = self.prune_expired(now_ms);
        if expired.is_empty() {
            LeaseChange::Unchanged
        } else {
            LeaseChange::Expired(expired)
        }
    }

    pub fn get(&self, key: &SubscriptionKey, now_ms: u64) -> Option<&SubscriptionLease> {
        self.entries
            .get(key)
            .filter(|lease| lease.expires_at_ms > now_ms)
    }

    pub fn accepts(&self, key: &SubscriptionKey, source: IpAddr, now_ms: u64) -> bool {
        self.get(key, now_ms)
            .is_some_and(|lease| lease.filter.accepts(source))
    }

    pub fn iter_active(
        &self,
        now_ms: u64,
    ) -> impl Iterator<Item = (&SubscriptionKey, &SubscriptionLease)> {
        self.entries
            .iter()
            .filter(move |(_, lease)| lease.expires_at_ms > now_ms)
    }

    pub fn clear(&mut self) {
        self.entries.clear();
        self.total_sources = 0;
    }
}
