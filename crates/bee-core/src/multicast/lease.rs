//! 有界远端订阅租约的纯状态表。
//!
//! 这里不定义线格式、密钥或认证规则；调用者必须先按 §14 定案的授权与认证链验证
//! 发布者、订阅者和作用域，再调用本表登记、刷新、撤回或过期租约。
//!
//! 版本与幂等规则：
//! - 每个租约键 `(network, domain, publisher, subscriber, interface, group)` 带单调 `version`；
//!   `version` 为 0 非法。
//! - `declare` 以更高版本替换过滤器并更新到期时间，允许合法的来源过滤变化；相同版本且过滤器
//!   相同只做幂等刷新（仅延长到期时间），相同版本但过滤器不同返回 `VersionConflict`；
//!   低于当前版本或已撤回/过期墓碑返回 `StaleVersion`，不修改状态。
//! - `refresh` 不改变过滤器；允许相同或更高版本延长截止时间。
//! - `withdraw` 在版本不低于当前版本时撤销并留下墓碑；旧版本撤回被忽略/拒绝；乱序先到的
//!   撤回也会留下版本下限，阻止更旧声明复活已撤销资格。
//! - `declare`/`refresh`/`withdraw` 只要修改了状态，就通过 [`LeaseOutcome::expired`] 返回
//!   本次一并清理的过期键；若返回错误则不修改状态，过期项仍由显式 `expire` 处理，不静默丢失。
use super::membership::{FilterState, is_business_multicast_group};
use crate::{NetworkId, NodeId};
use std::collections::BTreeMap;
use std::fmt;
use std::net::IpAddr;

pub const DEFAULT_MAX_LEASES: usize = 1024;
pub const DEFAULT_MAX_SOURCES_PER_LEASE: usize = 64;
pub const DEFAULT_MAX_TOTAL_SOURCES: usize = 4096;
pub const DEFAULT_MAX_LEASE_MS: u64 = 30_000;
pub const DEFAULT_MAX_TOMBSTONES: usize = 4096;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SubscriptionLeaseLimits {
    pub max_leases: usize,
    pub max_sources_per_lease: usize,
    pub max_total_sources: usize,
    pub max_lease_ms: u64,
    pub max_tombstones: usize,
}

impl Default for SubscriptionLeaseLimits {
    fn default() -> Self {
        Self {
            max_leases: DEFAULT_MAX_LEASES,
            max_sources_per_lease: DEFAULT_MAX_SOURCES_PER_LEASE,
            max_total_sources: DEFAULT_MAX_TOTAL_SOURCES,
            max_lease_ms: DEFAULT_MAX_LEASE_MS,
            max_tombstones: DEFAULT_MAX_TOMBSTONES,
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
    pub version: u64,
    pub expires_at_ms: u64,
}

/// 一次声明/刷新/撤回/过期处理的结果。`expired` 列出本次一并清理的旧租约；
/// 若同一键在同一调用中先过期再以新版本登记，调用者应先处理 `expired` 再应用 `change`。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LeaseOutcome {
    pub change: LeaseChange,
    pub expired: Vec<SubscriptionKey>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LeaseChange {
    Added,
    Refreshed,
    Updated(SubscriptionLease),
    Withdrawn(SubscriptionLease),
    Unchanged,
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
    BadVersion,
    StaleVersion { version: u64, current: u64 },
    VersionConflict { version: u64 },
    LeaseExpired,
    LeaseTooLong { requested_ms: u64, limit_ms: u64 },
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
            Self::BadVersion => "SUBSCRIPTION_BAD_VERSION",
            Self::StaleVersion { .. } => "SUBSCRIPTION_STALE_VERSION",
            Self::VersionConflict { .. } => "SUBSCRIPTION_VERSION_CONFLICT",
            Self::LeaseExpired => "SUBSCRIPTION_LEASE_EXPIRED",
            Self::LeaseTooLong { .. } => "SUBSCRIPTION_LEASE_TOO_LONG",
            Self::LeaseNotFound => "SUBSCRIPTION_LEASE_NOT_FOUND",
            Self::LeaseLimitReached { .. } => "SUBSCRIPTION_LEASE_LIMIT_REACHED",
            Self::SourceLimitReached { .. } => "SUBSCRIPTION_SOURCE_LIMIT_REACHED",
            Self::TotalSourceLimitReached { .. } => "SUBSCRIPTION_TOTAL_SOURCE_LIMIT_REACHED",
        }
    }
}

impl fmt::Display for LeaseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.code())?;
        match self {
            Self::StaleVersion { version, current } => write!(f, ": {version} < {current}"),
            Self::VersionConflict { version } => write!(f, ": version {version}"),
            Self::LeaseTooLong {
                requested_ms,
                limit_ms,
            } => write!(f, ": {requested_ms} > {limit_ms}"),
            _ => Ok(()),
        }
    }
}

impl std::error::Error for LeaseError {}

#[derive(Clone, Copy, Debug)]
struct Tombstone {
    version: u64,
    retired_at_ms: u64,
}

#[derive(Clone, Debug, Default)]
pub struct SubscriptionLeaseTable {
    limits: SubscriptionLeaseLimits,
    entries: BTreeMap<SubscriptionKey, SubscriptionLease>,
    tombstones: BTreeMap<SubscriptionKey, Tombstone>,
    total_sources: usize,
}

impl SubscriptionLeaseTable {
    pub fn new(limits: SubscriptionLeaseLimits) -> Self {
        Self {
            limits,
            entries: BTreeMap::new(),
            tombstones: BTreeMap::new(),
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

    pub fn tombstones(&self) -> usize {
        self.tombstones.len()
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

    fn expired_keys(&self, now_ms: u64) -> Vec<SubscriptionKey> {
        self.entries
            .iter()
            .filter(|(_, lease)| lease.expires_at_ms <= now_ms)
            .map(|(key, _)| key.clone())
            .collect()
    }

    fn remember_tombstone(&mut self, key: SubscriptionKey, version: u64, now_ms: u64) {
        if self.limits.max_tombstones == 0 {
            return;
        }
        let entry = self.tombstones.get_mut(&key);
        if let Some(entry) = entry {
            if version >= entry.version {
                entry.version = version;
                entry.retired_at_ms = now_ms;
            }
            return;
        }
        if self.tombstones.len() >= self.limits.max_tombstones {
            let oldest = self
                .tombstones
                .iter()
                .min_by_key(|(key, tombstone)| (tombstone.retired_at_ms, (*key).clone()))
                .map(|(key, _)| key.clone());
            if let Some(oldest) = oldest {
                self.tombstones.remove(&oldest);
            }
        }
        self.tombstones.insert(
            key,
            Tombstone {
                version,
                retired_at_ms: now_ms,
            },
        );
    }

    fn remove_expired(&mut self, expired: &[SubscriptionKey], now_ms: u64) {
        for key in expired {
            if let Some(lease) = self.entries.remove(key) {
                self.total_sources = self
                    .total_sources
                    .saturating_sub(lease.filter.source_count());
                self.remember_tombstone(key.clone(), lease.version, now_ms);
            }
        }
    }

    fn floor_for(
        &self,
        key: &SubscriptionKey,
        expired_lease: Option<&SubscriptionLease>,
    ) -> Option<u64> {
        let tombstone = self.tombstones.get(key).map(|entry| entry.version);
        let expired = expired_lease.map(|lease| lease.version);
        match (tombstone, expired) {
            (Some(a), Some(b)) => Some(a.max(b)),
            (Some(a), None) => Some(a),
            (None, Some(b)) => Some(b),
            (None, None) => None,
        }
    }

    /// 登记或更新一条租约；更高的 `version` 可合法替换来源过滤器。
    pub fn declare(
        &mut self,
        key: SubscriptionKey,
        filter: FilterState,
        version: u64,
        expires_at_ms: u64,
        now_ms: u64,
    ) -> Result<LeaseOutcome, LeaseError> {
        Self::validate_key(&key)?;
        if version == 0 {
            return Err(LeaseError::BadVersion);
        }
        let incoming_sources = Self::validate_filter(key.group, &filter)?;
        if incoming_sources > self.limits.max_sources_per_lease {
            return Err(LeaseError::SourceLimitReached {
                limit: self.limits.max_sources_per_lease,
            });
        }
        self.check_expiry(now_ms, expires_at_ms)?;
        let expired = self.expired_keys(now_ms);
        let existing = self.entries.get(&key).cloned();
        let active = existing
            .as_ref()
            .filter(|lease| lease.expires_at_ms > now_ms)
            .cloned();
        let expired_same = existing
            .as_ref()
            .filter(|lease| lease.expires_at_ms <= now_ms);
        if let Some(current) = active {
            if version < current.version {
                return Err(LeaseError::StaleVersion {
                    version,
                    current: current.version,
                });
            }
            if version == current.version {
                if filter != current.filter {
                    return Err(LeaseError::VersionConflict { version });
                }
                let mut working = self.clone();
                working.remove_expired(&expired, now_ms);
                if expires_at_ms > current.expires_at_ms {
                    if let Some(lease) = working.entries.get_mut(&key) {
                        lease.expires_at_ms = expires_at_ms;
                    }
                    *self = working;
                    return Ok(LeaseOutcome {
                        change: LeaseChange::Refreshed,
                        expired,
                    });
                }
                *self = working;
                return Ok(LeaseOutcome {
                    change: LeaseChange::Unchanged,
                    expired,
                });
            }
            let total_after_cleanup = self
                .total_sources
                .saturating_sub(
                    expired
                        .iter()
                        .filter_map(|key| self.entries.get(key))
                        .map(|lease| lease.filter.source_count())
                        .sum::<usize>(),
                )
                .saturating_sub(current.filter.source_count());
            if total_after_cleanup.saturating_add(incoming_sources) > self.limits.max_total_sources
            {
                return Err(LeaseError::TotalSourceLimitReached {
                    limit: self.limits.max_total_sources,
                });
            }
            let mut working = self.clone();
            working.remove_expired(&expired, now_ms);
            working.entries.insert(
                key,
                SubscriptionLease {
                    filter,
                    version,
                    expires_at_ms,
                },
            );
            working.total_sources = working
                .total_sources
                .saturating_sub(current.filter.source_count())
                .saturating_add(incoming_sources);
            *self = working;
            return Ok(LeaseOutcome {
                change: LeaseChange::Updated(current),
                expired,
            });
        }
        let floor = self.floor_for(&key, expired_same);
        if let Some(current) = floor
            && version <= current
        {
            return Err(LeaseError::StaleVersion { version, current });
        }
        let active_after_expiry = self.entries.len().saturating_sub(expired.len());
        if active_after_expiry >= self.limits.max_leases {
            return Err(LeaseError::LeaseLimitReached {
                limit: self.limits.max_leases,
            });
        }
        let remaining_sources = self.total_sources.saturating_sub(
            expired
                .iter()
                .filter_map(|key| self.entries.get(key))
                .map(|lease| lease.filter.source_count())
                .sum::<usize>(),
        );
        if remaining_sources.saturating_add(incoming_sources) > self.limits.max_total_sources {
            return Err(LeaseError::TotalSourceLimitReached {
                limit: self.limits.max_total_sources,
            });
        }
        let mut working = self.clone();
        working.remove_expired(&expired, now_ms);
        working.total_sources = working.total_sources.saturating_add(incoming_sources);
        working.entries.insert(
            key,
            SubscriptionLease {
                filter,
                version,
                expires_at_ms,
            },
        );
        *self = working;
        Ok(LeaseOutcome {
            change: LeaseChange::Added,
            expired,
        })
    }

    /// 刷新已有租约；不允许借此改变来源过滤器。
    pub fn refresh(
        &mut self,
        key: &SubscriptionKey,
        version: u64,
        expires_at_ms: u64,
        now_ms: u64,
    ) -> Result<LeaseOutcome, LeaseError> {
        Self::validate_key(key)?;
        if version == 0 {
            return Err(LeaseError::BadVersion);
        }
        self.check_expiry(now_ms, expires_at_ms)?;
        let expired = self.expired_keys(now_ms);
        let active = self
            .entries
            .get(key)
            .filter(|lease| lease.expires_at_ms > now_ms)
            .cloned();
        let Some(current) = active else {
            if let Some(current) = self.floor_for(key, None)
                && version < current
            {
                return Err(LeaseError::StaleVersion { version, current });
            }
            return Err(LeaseError::LeaseNotFound);
        };
        if version < current.version {
            return Err(LeaseError::StaleVersion {
                version,
                current: current.version,
            });
        }
        let mut working = self.clone();
        working.remove_expired(&expired, now_ms);
        let next_expires = current.expires_at_ms.max(expires_at_ms);
        let changed = version > current.version || next_expires > current.expires_at_ms;
        if let Some(lease) = working.entries.get_mut(key) {
            lease.version = lease.version.max(version);
            lease.expires_at_ms = next_expires;
        }
        *self = working;
        Ok(LeaseOutcome {
            change: if changed {
                LeaseChange::Refreshed
            } else {
                LeaseChange::Unchanged
            },
            expired,
        })
    }

    /// 撤回租约并记录版本下限；重复/乱序撤回不会复活已撤销资格。
    pub fn withdraw(
        &mut self,
        key: &SubscriptionKey,
        version: u64,
        now_ms: u64,
    ) -> Result<LeaseOutcome, LeaseError> {
        Self::validate_key(key)?;
        if version == 0 {
            return Err(LeaseError::BadVersion);
        }
        let expired = self.expired_keys(now_ms);
        let active = self
            .entries
            .get(key)
            .filter(|lease| lease.expires_at_ms > now_ms)
            .cloned();
        let expired_same = self
            .entries
            .get(key)
            .filter(|lease| lease.expires_at_ms <= now_ms);
        let floor = self.floor_for(key, expired_same);
        if let Some(current) = active {
            if version < current.version {
                return Err(LeaseError::StaleVersion {
                    version,
                    current: current.version,
                });
            }
            let mut working = self.clone();
            working.remove_expired(&expired, now_ms);
            if let Some(lease) = working.entries.remove(key) {
                working.total_sources = working
                    .total_sources
                    .saturating_sub(lease.filter.source_count());
                working.remember_tombstone(key.clone(), version.max(lease.version), now_ms);
                *self = working;
                return Ok(LeaseOutcome {
                    change: LeaseChange::Withdrawn(current),
                    expired,
                });
            }
            return Err(LeaseError::LeaseNotFound);
        }
        if let Some(current) = floor
            && version < current
        {
            return Err(LeaseError::StaleVersion { version, current });
        }
        let mut working = self.clone();
        working.remove_expired(&expired, now_ms);
        working.remember_tombstone(key.clone(), version.max(floor.unwrap_or(0)), now_ms);
        *self = working;
        Ok(LeaseOutcome {
            change: LeaseChange::Unchanged,
            expired,
        })
    }

    /// 显式清理到期租约并返回需要运行时处理的过期键。
    pub fn expire(&mut self, now_ms: u64) -> Vec<SubscriptionKey> {
        let expired = self.expired_keys(now_ms);
        self.remove_expired(&expired, now_ms);
        expired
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
        self.tombstones.clear();
        self.total_sources = 0;
    }
}
