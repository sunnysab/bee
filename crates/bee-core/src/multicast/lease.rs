//! 有界远端订阅租约的纯状态表。
//!
//! 这里不定义线格式、密钥或认证规则；调用者必须先按 §14 定案的授权与认证链验证
//! 发布者、订阅者、启动实例和作用域，再调用本表登记、刷新、撤回或过期租约。
//!
//! 三个容易混淆的时间/版本概念在本模块中分开：
//! - `content_version` 是订阅内容（来源过滤）版本，只能由携带完整 [`FilterState`] 的
//!   [`SubscriptionLeaseTable::declare`] 推进；无过滤器的 [`SubscriptionLeaseTable::refresh`]
//!   只能延续同一内容版本，更高版本会返回 [`LeaseError::DeclarationRequired`]。
//! - 控制消息序号由调用者/控制层单独去重与排序，不参与本表的版本比较，也不能推进
//!   `content_version` 或延长租约；只有经过认证且通过调用方序号检查的消息才能调用本表。
//! - `expires_at_ms` 是本机单调毫秒截止值；远端时间必须先经 [`local_deadline_at_receipt`]
//!   转换，不允许拿远端绝对时钟直接和本机时钟比较。
//!
//! 版本空间绑定经过验证的发布者和订阅者启动实例。每次写操作都必须提供已认证的
//! 订阅者 boot 标识；仅由调用者确认新的、从未复用的启动实例后才能显式切换。切换
//! 订阅者实例只清理该订阅者的版本空间，旧实例消息随后被拒绝。发布者实例切换同理。
//! 调用者负责验证实例新旧，不能把收到的任意消息当作切换实例的依据。
//!
//! 每个活动租约预留一个墓碑位置；墓碑与活动租约合计受 `max_tombstones` 限制。
//! 空间不足时拒绝新的版本记录，不淘汰有效防回放记录，也不阻止已接受租约撤回或过期。
//! 错误路径不修改表，成功的声明/刷新/撤回会通过 [`LeaseOutcome::expired`] 返回过期键。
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
    /// 活动租约与墓碑合计的上限，同时限制已绑定的订阅者启动实例数。
    /// 活动租约占用的位置为日后撤回或过期预留；不会淘汰未失效的版本记录。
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

/// 经过验证的发布者启动实例；`boot_id` 必须非零且不得在重启间复用。
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct PublisherInstance {
    pub publisher: NodeId,
    pub boot_id: [u8; 16],
}

impl PublisherInstance {
    pub fn new(publisher: NodeId, boot_id: [u8; 16]) -> Result<Self, LeaseError> {
        if publisher == [0; 32] || boot_id == [0; 16] {
            return Err(LeaseError::BadInstance);
        }
        Ok(Self { publisher, boot_id })
    }
}

/// 远端发送者在同一启动实例单调时钟上给出的发送时刻和截止时刻。
///
/// 接收者只计算二者之差作为“发送时剩余租期”，再在本地接收时刻换算成本机单调截止值；
/// 不比较两台设备的绝对时间。网络传输耗时不会延长远端发送时确立的租期上界之外的
/// 本地最大租期，本表仍会按 [`SubscriptionLeaseLimits::max_lease_ms`] 拒绝超长值。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RemoteLeaseTime {
    pub sent_mono_ms: u64,
    pub expires_mono_ms: u64,
}

impl RemoteLeaseTime {
    pub const fn new(sent_mono_ms: u64, expires_mono_ms: u64) -> Self {
        Self {
            sent_mono_ms,
            expires_mono_ms,
        }
    }

    pub fn remaining_ms(self) -> Result<u64, LeaseError> {
        let remaining = self
            .expires_mono_ms
            .checked_sub(self.sent_mono_ms)
            .ok_or(LeaseError::LeaseExpired)?;
        if remaining == 0 {
            return Err(LeaseError::LeaseExpired);
        }
        Ok(remaining)
    }
}

/// 将认证后的远端租期换算成本机单调截止值：`local_now + min(剩余租期, max_lease_ms)`。
pub fn local_deadline_at_receipt(
    local_now_ms: u64,
    remote: RemoteLeaseTime,
    max_lease_ms: u64,
) -> Result<u64, LeaseError> {
    local_deadline_from_remaining(local_now_ms, remote.remaining_ms()?, max_lease_ms)
}

/// 将由控制消息携带或从远端单调时钟差得到的剩余租期换算成本机截止值。
pub fn local_deadline_from_remaining(
    local_now_ms: u64,
    remaining_ms: u64,
    max_lease_ms: u64,
) -> Result<u64, LeaseError> {
    if remaining_ms == 0 {
        return Err(LeaseError::LeaseExpired);
    }
    if remaining_ms > max_lease_ms {
        return Err(LeaseError::LeaseTooLong {
            requested_ms: remaining_ms,
            limit_ms: max_lease_ms,
        });
    }
    local_now_ms
        .checked_add(remaining_ms)
        .ok_or(LeaseError::LeaseTimeOverflow)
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
    /// 订阅内容版本；与调用方的控制消息序号、租约截止时间相互独立。
    pub content_version: u64,
    pub expires_at_ms: u64,
}

/// 一次声明/刷新/撤回的结果。`expired` 列出本次一并清理的旧租约；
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
    BadInstance,
    InstanceMismatch,
    InstanceReuse,
    PublisherMismatch,
    LeaseNotFound,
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
    DeclarationRequired { version: u64 },
    LeaseExpired,
    LeaseTooLong { requested_ms: u64, limit_ms: u64 },
    LeaseTimeOverflow,
    LeaseLimitReached { limit: usize },
    SourceLimitReached { limit: usize },
    TotalSourceLimitReached { limit: usize },
    TombstoneLimitReached { limit: usize },
}

impl LeaseError {
    pub fn code(&self) -> &'static str {
        match self {
            Self::BadInstance => "SUBSCRIPTION_BAD_INSTANCE",
            Self::InstanceMismatch => "SUBSCRIPTION_INSTANCE_MISMATCH",
            Self::InstanceReuse => "SUBSCRIPTION_INSTANCE_REUSE",
            Self::PublisherMismatch => "SUBSCRIPTION_PUBLISHER_MISMATCH",
            Self::LeaseNotFound => "SUBSCRIPTION_LEASE_NOT_FOUND",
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
            Self::DeclarationRequired { .. } => "SUBSCRIPTION_DECLARATION_REQUIRED",
            Self::LeaseExpired => "SUBSCRIPTION_LEASE_EXPIRED",
            Self::LeaseTooLong { .. } => "SUBSCRIPTION_LEASE_TOO_LONG",
            Self::LeaseTimeOverflow => "SUBSCRIPTION_LEASE_TIME_OVERFLOW",
            Self::LeaseLimitReached { .. } => "SUBSCRIPTION_LEASE_LIMIT_REACHED",
            Self::SourceLimitReached { .. } => "SUBSCRIPTION_SOURCE_LIMIT_REACHED",
            Self::TotalSourceLimitReached { .. } => "SUBSCRIPTION_TOTAL_SOURCE_LIMIT_REACHED",
            Self::TombstoneLimitReached { .. } => "SUBSCRIPTION_TOMBSTONE_LIMIT_REACHED",
        }
    }
}

impl fmt::Display for LeaseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.code())?;
        match self {
            Self::StaleVersion { version, current } => write!(f, ": {version} < {current}"),
            Self::VersionConflict { version } | Self::DeclarationRequired { version } => {
                write!(f, ": version {version}")
            }
            Self::LeaseTooLong {
                requested_ms,
                limit_ms,
            } => write!(f, ": {requested_ms} > {limit_ms}"),
            Self::LeaseLimitReached { limit }
            | Self::SourceLimitReached { limit }
            | Self::TotalSourceLimitReached { limit }
            | Self::TombstoneLimitReached { limit } => write!(f, ": limit {limit}"),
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

#[derive(Clone, Debug)]
pub struct SubscriptionLeaseTable {
    limits: SubscriptionLeaseLimits,
    instance: PublisherInstance,
    subscriber_instances: BTreeMap<NodeId, [u8; 16]>,
    entries: BTreeMap<SubscriptionKey, SubscriptionLease>,
    tombstones: BTreeMap<SubscriptionKey, Tombstone>,
    total_sources: usize,
}

impl SubscriptionLeaseTable {
    pub fn new(
        limits: SubscriptionLeaseLimits,
        instance: PublisherInstance,
    ) -> Result<Self, LeaseError> {
        Self::validate_instance(&instance)?;
        Ok(Self {
            limits,
            instance,
            subscriber_instances: BTreeMap::new(),
            entries: BTreeMap::new(),
            tombstones: BTreeMap::new(),
            total_sources: 0,
        })
    }

    pub fn limits(&self) -> SubscriptionLeaseLimits {
        self.limits
    }

    pub fn instance(&self) -> PublisherInstance {
        self.instance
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

    fn validate_instance(instance: &PublisherInstance) -> Result<(), LeaseError> {
        if instance.publisher == [0; 32] || instance.boot_id == [0; 16] {
            return Err(LeaseError::BadInstance);
        }
        Ok(())
    }

    fn check_instance(&self, instance: &PublisherInstance) -> Result<(), LeaseError> {
        Self::validate_instance(instance)?;
        if *instance != self.instance {
            return Err(LeaseError::InstanceMismatch);
        }
        Ok(())
    }

    fn check_subscriber(&self, subscriber: NodeId, boot_id: [u8; 16]) -> Result<(), LeaseError> {
        if subscriber == [0; 32] || boot_id == [0; 16] {
            return Err(LeaseError::BadInstance);
        }
        match self.subscriber_instances.get(&subscriber) {
            Some(current) if *current != boot_id => Err(LeaseError::InstanceMismatch),
            None if self.subscriber_instances.len() >= self.limits.max_tombstones => {
                Err(LeaseError::TombstoneLimitReached {
                    limit: self.limits.max_tombstones,
                })
            }
            _ => Ok(()),
        }
    }

    fn validate_key(&self, key: &SubscriptionKey) -> Result<(), LeaseError> {
        if key.network == [0; 6] {
            return Err(LeaseError::BadNetwork);
        }
        if key.publisher == [0; 32] {
            return Err(LeaseError::BadPublisher);
        }
        if key.publisher != self.instance.publisher {
            return Err(LeaseError::PublisherMismatch);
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

    fn remember_tombstone(
        &mut self,
        key: SubscriptionKey,
        version: u64,
        now_ms: u64,
    ) -> Result<(), LeaseError> {
        if let Some(entry) = self.tombstones.get_mut(&key) {
            if version >= entry.version {
                entry.version = version;
                entry.retired_at_ms = now_ms;
            }
            return Ok(());
        }
        if self.entries.len().saturating_add(self.tombstones.len()) >= self.limits.max_tombstones {
            return Err(LeaseError::TombstoneLimitReached {
                limit: self.limits.max_tombstones,
            });
        }
        self.tombstones.insert(
            key,
            Tombstone {
                version,
                retired_at_ms: now_ms,
            },
        );
        Ok(())
    }

    /// 清理已过期租约并为除 `redeclared` 之外的键记录墓碑；调用方已在工作副本上操作。
    fn remove_expired(
        &mut self,
        expired: &[SubscriptionKey],
        redeclared: Option<&SubscriptionKey>,
        now_ms: u64,
    ) -> Result<(), LeaseError> {
        for key in expired {
            let Some(lease) = self.entries.remove(key) else {
                continue;
            };
            self.total_sources = self
                .total_sources
                .saturating_sub(lease.filter.source_count());
            if redeclared == Some(key) {
                // 新声明版本高于旧版本，插入后由活动租约自身承担版本下限。
                self.tombstones.remove(key);
            } else {
                self.remember_tombstone(key.clone(), lease.content_version, now_ms)?;
                // 工作副本上的失败会使整个操作回滚；保留此行以保持局部一致性。
            }
        }
        Ok(())
    }

    fn insert_active(&mut self, key: SubscriptionKey, lease: SubscriptionLease) {
        if let Some(previous) = self.entries.insert(key.clone(), lease) {
            self.total_sources = self
                .total_sources
                .saturating_sub(previous.filter.source_count());
        }
        let lease_sources = self
            .entries
            .get(&key)
            .map(|lease| lease.filter.source_count())
            .unwrap_or(0);
        self.total_sources = self.total_sources.saturating_add(lease_sources);
        // 活动租约自身就是内容版本下限，移除同键旧墓碑以释放容量。
        self.tombstones.remove(&key);
    }

    fn floor_for(
        &self,
        key: &SubscriptionKey,
        expired_lease: Option<&SubscriptionLease>,
    ) -> Option<u64> {
        let tombstone = self.tombstones.get(key).map(|entry| entry.version);
        let expired = expired_lease.map(|lease| lease.content_version);
        match (tombstone, expired) {
            (Some(a), Some(b)) => Some(a.max(b)),
            (Some(a), None) => Some(a),
            (None, Some(b)) => Some(b),
            (None, None) => None,
        }
    }

    /// 登记或更新一条租约；更高的 `content_version` 必须携带完整来源过滤器。
    /// `subscriber_boot` 必须是已认证的 `key.subscriber` 当前启动实例。
    pub fn declare(
        &mut self,
        instance: &PublisherInstance,
        subscriber_boot: [u8; 16],
        key: SubscriptionKey,
        declaration: SubscriptionLease,
        now_ms: u64,
    ) -> Result<LeaseOutcome, LeaseError> {
        let SubscriptionLease {
            filter,
            content_version,
            expires_at_ms,
        } = declaration;
        self.check_instance(instance)?;
        self.validate_key(&key)?;
        self.check_subscriber(key.subscriber, subscriber_boot)?;
        if content_version == 0 {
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
            if content_version < current.content_version {
                return Err(LeaseError::StaleVersion {
                    version: content_version,
                    current: current.content_version,
                });
            }
            if content_version == current.content_version {
                if filter != current.filter {
                    return Err(LeaseError::VersionConflict {
                        version: content_version,
                    });
                }
                let mut working = self.clone();
                working.remove_expired(&expired, Some(&key), now_ms)?;
                let changed = expires_at_ms > current.expires_at_ms;
                if changed && let Some(lease) = working.entries.get_mut(&key) {
                    lease.expires_at_ms = expires_at_ms;
                }
                *self = working;
                return Ok(LeaseOutcome {
                    change: if changed {
                        LeaseChange::Refreshed
                    } else {
                        LeaseChange::Unchanged
                    },
                    expired,
                });
            }
            let mut working = self.clone();
            working.remove_expired(&expired, Some(&key), now_ms)?;
            let remaining_sources = working
                .total_sources
                .saturating_sub(current.filter.source_count());
            if remaining_sources.saturating_add(incoming_sources) > self.limits.max_total_sources {
                return Err(LeaseError::TotalSourceLimitReached {
                    limit: self.limits.max_total_sources,
                });
            }
            working.insert_active(
                key,
                SubscriptionLease {
                    filter,
                    content_version,
                    expires_at_ms,
                },
            );
            *self = working;
            return Ok(LeaseOutcome {
                change: LeaseChange::Updated(current),
                expired,
            });
        }
        let floor = self.floor_for(&key, expired_same);
        if let Some(current) = floor
            && content_version <= current
        {
            return Err(LeaseError::StaleVersion {
                version: content_version,
                current,
            });
        }
        let mut working = self.clone();
        working.remove_expired(&expired, Some(&key), now_ms)?;
        let active_after_expiry = working.entries.len();
        if active_after_expiry >= self.limits.max_leases {
            return Err(LeaseError::LeaseLimitReached {
                limit: self.limits.max_leases,
            });
        }
        if !working.tombstones.contains_key(&key)
            && working
                .entries
                .len()
                .saturating_add(working.tombstones.len())
                >= self.limits.max_tombstones
        {
            return Err(LeaseError::TombstoneLimitReached {
                limit: self.limits.max_tombstones,
            });
        }
        let remaining_sources = working.total_sources;
        if remaining_sources.saturating_add(incoming_sources) > self.limits.max_total_sources {
            return Err(LeaseError::TotalSourceLimitReached {
                limit: self.limits.max_total_sources,
            });
        }
        working
            .subscriber_instances
            .insert(key.subscriber, subscriber_boot);
        working.insert_active(
            key,
            SubscriptionLease {
                filter,
                content_version,
                expires_at_ms,
            },
        );
        *self = working;
        Ok(LeaseOutcome {
            change: LeaseChange::Added,
            expired,
        })
    }

    /// 刷新现有租约；只能延续同一 `content_version`，不携带过滤器也不能推进版本。
    /// `subscriber_boot` 必须是已认证的 `key.subscriber` 当前启动实例。
    pub fn refresh(
        &mut self,
        instance: &PublisherInstance,
        subscriber_boot: [u8; 16],
        key: &SubscriptionKey,
        content_version: u64,
        expires_at_ms: u64,
        now_ms: u64,
    ) -> Result<LeaseOutcome, LeaseError> {
        self.check_instance(instance)?;
        self.validate_key(key)?;
        self.check_subscriber(key.subscriber, subscriber_boot)?;
        if content_version == 0 {
            return Err(LeaseError::BadVersion);
        }
        self.check_expiry(now_ms, expires_at_ms)?;
        let expired = self.expired_keys(now_ms);
        let existing = self.entries.get(key).cloned();
        let active = existing
            .as_ref()
            .filter(|lease| lease.expires_at_ms > now_ms)
            .cloned();
        let expired_same = existing
            .as_ref()
            .filter(|lease| lease.expires_at_ms <= now_ms);
        let Some(current) = active else {
            let floor = self.floor_for(key, expired_same);
            if let Some(current) = floor
                && content_version <= current
            {
                return Err(LeaseError::StaleVersion {
                    version: content_version,
                    current,
                });
            }
            return Err(LeaseError::DeclarationRequired {
                version: content_version,
            });
        };
        if content_version < current.content_version {
            return Err(LeaseError::StaleVersion {
                version: content_version,
                current: current.content_version,
            });
        }
        if content_version > current.content_version {
            return Err(LeaseError::DeclarationRequired {
                version: content_version,
            });
        }
        let mut working = self.clone();
        working.remove_expired(&expired, Some(key), now_ms)?;
        let next_expires = current.expires_at_ms.max(expires_at_ms);
        let changed = next_expires > current.expires_at_ms;
        if changed && let Some(lease) = working.entries.get_mut(key) {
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

    /// 撤回租约并记录版本下限；版本低于当前租约或墓碑时返回 `StaleVersion`。
    /// `subscriber_boot` 必须是已认证的 `key.subscriber` 当前启动实例。
    pub fn withdraw(
        &mut self,
        instance: &PublisherInstance,
        subscriber_boot: [u8; 16],
        key: &SubscriptionKey,
        content_version: u64,
        now_ms: u64,
    ) -> Result<LeaseOutcome, LeaseError> {
        self.check_instance(instance)?;
        self.validate_key(key)?;
        self.check_subscriber(key.subscriber, subscriber_boot)?;
        if content_version == 0 {
            return Err(LeaseError::BadVersion);
        }
        let expired = self.expired_keys(now_ms);
        let existing = self.entries.get(key).cloned();
        let active = existing
            .as_ref()
            .filter(|lease| lease.expires_at_ms > now_ms)
            .cloned();
        let expired_same = existing
            .as_ref()
            .filter(|lease| lease.expires_at_ms <= now_ms);
        let floor = self.floor_for(key, expired_same);
        if let Some(current) = active {
            if content_version < current.content_version {
                return Err(LeaseError::StaleVersion {
                    version: content_version,
                    current: current.content_version,
                });
            }
            let mut working = self.clone();
            working.remove_expired(&expired, Some(key), now_ms)?;
            let removed = working
                .entries
                .remove(key)
                .ok_or(LeaseError::LeaseNotFound)?;
            working.total_sources = working
                .total_sources
                .saturating_sub(removed.filter.source_count());
            working.remember_tombstone(
                key.clone(),
                content_version.max(removed.content_version),
                now_ms,
            )?;
            *self = working;
            return Ok(LeaseOutcome {
                change: LeaseChange::Withdrawn(current),
                expired,
            });
        }
        if let Some(current) = floor
            && content_version < current
        {
            return Err(LeaseError::StaleVersion {
                version: content_version,
                current,
            });
        }
        let mut working = self.clone();
        working.remove_expired(&expired, Some(key), now_ms)?;
        working.remember_tombstone(key.clone(), content_version.max(floor.unwrap_or(0)), now_ms)?;
        working
            .subscriber_instances
            .insert(key.subscriber, subscriber_boot);
        *self = working;
        Ok(LeaseOutcome {
            change: LeaseChange::Unchanged,
            expired,
        })
    }

    /// 显式清理到期租约并返回需要运行时处理的过期键；每个租约已预留墓碑位置。
    pub fn expire(&mut self, now_ms: u64) -> Result<Vec<SubscriptionKey>, LeaseError> {
        let expired = self.expired_keys(now_ms);
        if expired.is_empty() {
            return Ok(expired);
        }
        let mut working = self.clone();
        working.remove_expired(&expired, None, now_ms)?;
        *self = working;
        Ok(expired)
    }

    /// 切换一个订阅者经过认证且确认新鲜的启动实例，返回该订阅者需要清理的租约键。
    /// 调用者必须保证新 boot 标识从未复用，且切换不能由旧消息触发。
    pub fn reset_subscriber_instance(
        &mut self,
        subscriber: NodeId,
        current_boot: [u8; 16],
        next_boot: [u8; 16],
    ) -> Result<Vec<SubscriptionKey>, LeaseError> {
        if subscriber == [0; 32] || current_boot == [0; 16] || next_boot == [0; 16] {
            return Err(LeaseError::BadInstance);
        }
        if self.subscriber_instances.get(&subscriber) != Some(&current_boot) {
            return Err(LeaseError::InstanceMismatch);
        }
        if current_boot == next_boot {
            return Err(LeaseError::InstanceReuse);
        }
        let old: Vec<_> = self
            .entries
            .keys()
            .filter(|key| key.subscriber == subscriber)
            .cloned()
            .collect();
        for key in &old {
            if let Some(lease) = self.entries.remove(key) {
                self.total_sources -= lease.filter.source_count();
            }
        }
        self.tombstones
            .retain(|key, _| key.subscriber != subscriber);
        self.subscriber_instances.insert(subscriber, next_boot);
        Ok(old)
    }

    /// 绑定到一个新的经过验证且确认从未复用的发布者启动实例，返回旧租约键供清理。
    /// 调用者必须保证切换不能由旧消息触发；旧实例和旧墓碑因此永久失效。
    pub fn reset_instance(
        &mut self,
        next: &PublisherInstance,
    ) -> Result<Vec<SubscriptionKey>, LeaseError> {
        Self::validate_instance(next)?;
        if next.publisher != self.instance.publisher {
            return Err(LeaseError::PublisherMismatch);
        }
        if next.boot_id == self.instance.boot_id {
            return Err(LeaseError::InstanceReuse);
        }
        let old: Vec<SubscriptionKey> = self.entries.keys().cloned().collect();
        self.instance = *next;
        self.subscriber_instances.clear();
        self.entries.clear();
        self.tombstones.clear();
        self.total_sources = 0;
        Ok(old)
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

    /// 仅在调用者永久丢弃当前实例的全部控制消息时清空版本空间。
    pub fn clear(&mut self) {
        self.subscriber_instances.clear();
        self.entries.clear();
        self.tombstones.clear();
        self.total_sources = 0;
    }
}
