//! 组播治理授权、本机选择、成员事实和应用订阅意愿的交集模型。
//!
//! §14.1 决定了授权方向：治理授权的 `(节点, 角色, 域, 组, 可选来源)` 资源真值来自现有
//! 已签名的治理 ACL，本机配置只能收窄，应用通过 IGMPv3/MLDv2 表达订阅意愿。三种角色
//! 完全独立；现有成员 `relay` 资格只是中继的必要条件，不推导订阅或发布权限。
use super::membership::{FilterState, is_business_multicast_group};
use crate::management::{Access, ResourceId, State};
use crate::{NetworkId, NodeId};
use std::collections::BTreeSet;
use std::fmt;
use std::net::IpAddr;

/// 首个交付范围使用的虚拟域编号；后续配置接入时由调用者显式传入治理资源参数。
pub const DEFAULT_VIRTUAL_DOMAIN: u32 = 1;
/// 本机每个角色允许收窄声明的组数量上限。
pub const MAX_LOCAL_GROUPS_PER_ROLE: usize = 256;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum MulticastRole {
    Publish,
    Subscribe,
    Relay,
}

impl MulticastRole {
    pub const fn tag(self) -> u8 {
        match self {
            Self::Publish => 1,
            Self::Subscribe => 2,
            Self::Relay => 3,
        }
    }

    pub const fn name(self) -> &'static str {
        match self {
            Self::Publish => "publish",
            Self::Subscribe => "subscribe",
            Self::Relay => "relay",
        }
    }
}

/// 治理 ACL 的最小读取接口；生产实现直接读取当前有效治理状态快照。
pub trait GrantSource {
    fn available(&self) -> bool;
    fn access(&self, subject: &NodeId, resource: &ResourceId, wall: u64) -> Access;
}

impl GrantSource for State {
    fn available(&self) -> bool {
        !self.is_unavailable()
    }

    fn access(&self, subject: &NodeId, resource: &ResourceId, wall: u64) -> Access {
        self.acl(subject, resource, wall)
    }
}

/// 由治理 `PutAclRule` 引用的稳定组播资源标识。
///
/// `source = None` 表示组级角色授权；`Some(source)` 表示单个来源的细粒度授权/拒绝。
/// 资源按角色、虚拟域、地址族、组和可选来源区分，避免把某个角色或组的许可当作其他角色或组。
pub fn grant_resource(
    role: MulticastRole,
    domain: u32,
    group: IpAddr,
    source: Option<IpAddr>,
) -> ResourceId {
    let mut hash = blake3::Hasher::new();
    hash.update(b"bee-multicast-grant-v1\0");
    hash.update(&[role.tag()]);
    hash.update(&domain.to_be_bytes());
    match group {
        IpAddr::V4(group) => {
            hash.update(&[4]);
            hash.update(&group.octets());
        }
        IpAddr::V6(group) => {
            hash.update(&[6]);
            hash.update(&group.octets());
        }
    }
    match source {
        None => {
            hash.update(&[0]);
        }
        Some(IpAddr::V4(source)) => {
            hash.update(&[4]);
            hash.update(&source.octets());
        }
        Some(IpAddr::V6(source)) => {
            hash.update(&[6]);
            hash.update(&source.octets());
        }
    }
    let digest = hash.finalize();
    let mut bytes = [0u8; 16];
    bytes.copy_from_slice(&digest.as_bytes()[..16]);
    if bytes == [0; 16] {
        bytes[0] = 1;
    }
    ResourceId::new(bytes).expect("nonzero multicast resource")
}

/// 本机对组播角色的收窄选择；缺省全部为空，即默认拒绝。
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LocalMulticastSelection {
    pub publish: BTreeSet<IpAddr>,
    pub subscribe: BTreeSet<IpAddr>,
    pub relay: BTreeSet<IpAddr>,
}

impl LocalMulticastSelection {
    pub fn allows(&self, role: MulticastRole, group: IpAddr) -> bool {
        match role {
            MulticastRole::Publish => self.publish.contains(&group),
            MulticastRole::Subscribe => self.subscribe.contains(&group),
            MulticastRole::Relay => self.relay.contains(&group),
        }
    }

    pub fn is_empty(&self) -> bool {
        self.publish.is_empty() && self.subscribe.is_empty() && self.relay.is_empty()
    }
}

/// 调用者从当前运行态与治理视图提取的成员事实。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MemberFacts {
    pub node: NodeId,
    pub network: NetworkId,
    /// 当前仍有效的普通数据成员资格。
    pub member_data: bool,
    /// 现有成员中继资格；只是中继的必要条件。
    pub member_relay: bool,
    /// 本机身份/票据仍有效。
    pub identity_valid: bool,
    /// 发布源地址确实属于本机。
    pub source_owned: bool,
}

/// 业务来源边界；默认只允许本机属于同网业务 TUN，跨 peering、Guest、LAN 默认拒绝。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MulticastPathScope {
    MemberTun,
    Peering,
    Guest,
    Lan,
}

impl MulticastPathScope {
    pub const fn allowed_by_default(self) -> bool {
        matches!(self, Self::MemberTun)
    }
}

/// 一次授权判断共享的只读上下文。
pub struct AuthorizationContext<'a, G: GrantSource> {
    pub grants: &'a G,
    pub wall: u64,
    pub facts: &'a MemberFacts,
    pub local: &'a LocalMulticastSelection,
    pub domain: u32,
    pub scope: MulticastPathScope,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MulticastAuthError {
    GovernanceUnavailable,
    BadNetwork,
    GroupNotAllowed,
    PathScopeDenied,
    InvalidSource,
    MemberUnavailable,
    DataDenied,
    RelayEligibilityRequired,
    IdentityInvalid,
    SourceNotOwned,
    GovernanceDenied { role: MulticastRole },
    LocalDenied { role: MulticastRole },
    SsmRequiresSource,
}

impl MulticastAuthError {
    pub fn code(&self) -> &'static str {
        match self {
            Self::GovernanceUnavailable => "MULTICAST_GOVERNANCE_UNAVAILABLE",
            Self::BadNetwork => "MULTICAST_BAD_NETWORK",
            Self::GroupNotAllowed => "MULTICAST_GROUP_NOT_ALLOWED",
            Self::PathScopeDenied => "MULTICAST_PATH_SCOPE_DENIED",
            Self::InvalidSource => "MULTICAST_INVALID_SOURCE",
            Self::MemberUnavailable => "MULTICAST_MEMBER_UNAVAILABLE",
            Self::DataDenied => "MULTICAST_DATA_DENIED",
            Self::RelayEligibilityRequired => "MULTICAST_RELAY_ELIGIBILITY_REQUIRED",
            Self::IdentityInvalid => "MULTICAST_IDENTITY_INVALID",
            Self::SourceNotOwned => "MULTICAST_SOURCE_NOT_OWNED",
            Self::GovernanceDenied { .. } => "MULTICAST_GOVERNANCE_DENIED",
            Self::LocalDenied { .. } => "MULTICAST_LOCAL_DENIED",
            Self::SsmRequiresSource => "MULTICAST_SSM_REQUIRES_SOURCE",
        }
    }
}

impl fmt::Display for MulticastAuthError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.code())?;
        match self {
            Self::GovernanceDenied { role } | Self::LocalDenied { role } => {
                write!(f, ": {}", role.name())
            }
            _ => Ok(()),
        }
    }
}

impl std::error::Error for MulticastAuthError {}

/// IPv4 SSM `232.0.0.0/8` 与 IPv6 SSM `ff3x::/32`；这些组不接受通配 EXCLUDE 订阅。
///
/// IPv6 `ff3x::/32` 的第一段高 12 位为 `ff3`、低 4 位为 scope，第二个 16 位段必须为 0。
pub fn is_ssm_group(group: IpAddr) -> bool {
    match group {
        IpAddr::V4(group) => group.octets()[0] == 232,
        IpAddr::V6(group) => {
            let segments = group.segments();
            (segments[0] & 0xfff0) == 0xff30 && segments[1] == 0
        }
    }
}

fn source_valid_for_group(group: IpAddr, source: IpAddr) -> bool {
    if group.is_ipv4() != source.is_ipv4() {
        return false;
    }
    match source {
        IpAddr::V4(source) => {
            !source.is_unspecified() && !source.is_multicast() && !source.is_broadcast()
        }
        IpAddr::V6(source) => !source.is_unspecified() && !source.is_multicast(),
    }
}

fn common_checks(
    facts: &MemberFacts,
    group: IpAddr,
    scope: MulticastPathScope,
) -> Result<(), MulticastAuthError> {
    if !scope.allowed_by_default() {
        return Err(MulticastAuthError::PathScopeDenied);
    }
    if facts.network == [0; 6] || facts.node == [0; 32] {
        return Err(MulticastAuthError::BadNetwork);
    }
    if !is_business_multicast_group(group) {
        return Err(MulticastAuthError::GroupNotAllowed);
    }
    Ok(())
}

fn grant_access<G: GrantSource>(
    grants: &G,
    wall: u64,
    facts: &MemberFacts,
    role: MulticastRole,
    domain: u32,
    group: IpAddr,
    source: Option<IpAddr>,
) -> Result<bool, MulticastAuthError> {
    if !grants.available() {
        return Err(MulticastAuthError::GovernanceUnavailable);
    }
    let mut allow = false;
    let mut resources = vec![grant_resource(role, domain, group, None)];
    if let Some(source) = source {
        resources.push(grant_resource(role, domain, group, Some(source)));
    }
    for resource in resources {
        match grants.access(&facts.node, &resource, wall) {
            Access::Deny => return Ok(false),
            Access::Allow => allow = true,
            Access::Absent => {}
        }
    }
    Ok(allow)
}

fn grant_group_allowed<G: GrantSource>(
    grants: &G,
    wall: u64,
    facts: &MemberFacts,
    role: MulticastRole,
    domain: u32,
    group: IpAddr,
) -> Result<bool, MulticastAuthError> {
    if !grants.available() {
        return Err(MulticastAuthError::GovernanceUnavailable);
    }
    Ok(grants.access(
        &facts.node,
        &grant_resource(role, domain, group, None),
        wall,
    ) == Access::Allow)
}

/// 统一的逐来源 Subscribe 判定，供有效订阅计算与逐包来源复查共用。
///
/// INCLUDE：组级或来源级 Allow 成立且两边都无 Deny；EXCLUDE：必须存在组级 Allow，
/// 来源级 Deny 生效，来源级 Absent 表示未被拒绝。
fn source_grant_allowed<G: GrantSource>(
    grants: &G,
    wall: u64,
    facts: &MemberFacts,
    domain: u32,
    group: IpAddr,
    exclude_mode: bool,
    source: IpAddr,
) -> Result<bool, MulticastAuthError> {
    if !grants.available() {
        return Err(MulticastAuthError::GovernanceUnavailable);
    }
    let group_access = grants.access(
        &facts.node,
        &grant_resource(MulticastRole::Subscribe, domain, group, None),
        wall,
    );
    let source_access = grants.access(
        &facts.node,
        &grant_resource(MulticastRole::Subscribe, domain, group, Some(source)),
        wall,
    );
    if exclude_mode {
        return Ok(group_access == Access::Allow && source_access != Access::Deny);
    }
    if group_access == Access::Deny || source_access == Access::Deny {
        return Ok(false);
    }
    Ok(group_access == Access::Allow || source_access == Access::Allow)
}

/// 发布许可：有效成员 + 身份 + 本机拥有源地址 + 治理 Publish 许可 + 本机 Publish 选择。
pub fn publish_authorized<G: GrantSource>(
    context: &AuthorizationContext<'_, G>,
    group: IpAddr,
    source: IpAddr,
) -> Result<(), MulticastAuthError> {
    common_checks(context.facts, group, context.scope)?;
    if !source_valid_for_group(group, source) {
        return Err(MulticastAuthError::InvalidSource);
    }
    if !context.facts.identity_valid {
        return Err(MulticastAuthError::IdentityInvalid);
    }
    if !context.facts.member_data {
        return Err(MulticastAuthError::DataDenied);
    }
    if !context.facts.source_owned {
        return Err(MulticastAuthError::SourceNotOwned);
    }
    if !context.local.allows(MulticastRole::Publish, group) {
        return Err(MulticastAuthError::LocalDenied {
            role: MulticastRole::Publish,
        });
    }
    if !grant_access(
        context.grants,
        context.wall,
        context.facts,
        MulticastRole::Publish,
        context.domain,
        group,
        Some(source),
    )? {
        return Err(MulticastAuthError::GovernanceDenied {
            role: MulticastRole::Publish,
        });
    }
    Ok(())
}

/// 仅中继许可：现有成员中继资格是必要条件，再与治理 Relay 授权和本机 Relay 选择取交集。
pub fn relay_authorized<G: GrantSource>(
    context: &AuthorizationContext<'_, G>,
    group: IpAddr,
    source: IpAddr,
) -> Result<(), MulticastAuthError> {
    common_checks(context.facts, group, context.scope)?;
    if !source_valid_for_group(group, source) {
        return Err(MulticastAuthError::InvalidSource);
    }
    if !context.facts.identity_valid {
        return Err(MulticastAuthError::IdentityInvalid);
    }
    if !context.facts.member_relay {
        return Err(MulticastAuthError::RelayEligibilityRequired);
    }
    if !context.local.allows(MulticastRole::Relay, group) {
        return Err(MulticastAuthError::LocalDenied {
            role: MulticastRole::Relay,
        });
    }
    if !grant_access(
        context.grants,
        context.wall,
        context.facts,
        MulticastRole::Relay,
        context.domain,
        group,
        Some(source),
    )? {
        return Err(MulticastAuthError::GovernanceDenied {
            role: MulticastRole::Relay,
        });
    }
    Ok(())
}

/// 逐来源判断订阅是否有效：应用过滤、SSM/ASM 语义、本地选择、治理 Subscribe 许可取交集。
pub fn subscribe_source_allowed<G: GrantSource>(
    context: &AuthorizationContext<'_, G>,
    group: IpAddr,
    application: &FilterState,
    source: IpAddr,
) -> Result<bool, MulticastAuthError> {
    common_checks(context.facts, group, context.scope)?;
    if !context.facts.identity_valid {
        return Err(MulticastAuthError::IdentityInvalid);
    }
    if !context.facts.member_data {
        return Err(MulticastAuthError::DataDenied);
    }
    if !source_valid_for_group(group, source) {
        return Err(MulticastAuthError::InvalidSource);
    }
    if is_ssm_group(group)
        && !matches!(application, FilterState::Include(sources) if !sources.is_empty())
    {
        return Err(MulticastAuthError::SsmRequiresSource);
    }
    if !context.local.allows(MulticastRole::Subscribe, group) {
        return Err(MulticastAuthError::LocalDenied {
            role: MulticastRole::Subscribe,
        });
    }
    if !application.accepts(source) {
        return Ok(false);
    }
    source_grant_allowed(
        context.grants,
        context.wall,
        context.facts,
        context.domain,
        group,
        matches!(application, FilterState::Exclude(_)),
        source,
    )
}

/// 计算本机有效订阅状态：本机应用意愿 ∩ 治理许可 ∩ 本机选择 ∩ 成员事实。
///
/// INCLUDE 逐来源过滤；EXCLUDE 只有在治理存在组级 Subscribe Allow 时才成立，具体来源的
/// Deny 仍在逐包检查时生效。SSM 组拒绝通配 EXCLUDE。
pub fn effective_subscription<G: GrantSource>(
    context: &AuthorizationContext<'_, G>,
    group: IpAddr,
    application: &FilterState,
) -> Result<FilterState, MulticastAuthError> {
    common_checks(context.facts, group, context.scope)?;
    match application {
        FilterState::None => return Ok(FilterState::None),
        FilterState::Include(sources) if sources.is_empty() => return Ok(FilterState::None),
        _ => {}
    }
    if !context.facts.identity_valid {
        return Err(MulticastAuthError::IdentityInvalid);
    }
    if !context.facts.member_data {
        return Err(MulticastAuthError::DataDenied);
    }
    if !context.local.allows(MulticastRole::Subscribe, group) {
        return Err(MulticastAuthError::LocalDenied {
            role: MulticastRole::Subscribe,
        });
    }
    match application {
        FilterState::Include(sources) => {
            if !context.grants.available() {
                return Err(MulticastAuthError::GovernanceUnavailable);
            }
            let mut allowed = BTreeSet::new();
            for &source in sources {
                if !source_valid_for_group(group, source) {
                    return Err(MulticastAuthError::InvalidSource);
                }
                if source_grant_allowed(
                    context.grants,
                    context.wall,
                    context.facts,
                    context.domain,
                    group,
                    false,
                    source,
                )? {
                    allowed.insert(source);
                }
            }
            if allowed.is_empty() {
                return Err(MulticastAuthError::GovernanceDenied {
                    role: MulticastRole::Subscribe,
                });
            }
            Ok(FilterState::Include(allowed))
        }
        FilterState::Exclude(excluded) => {
            if is_ssm_group(group) {
                return Err(MulticastAuthError::SsmRequiresSource);
            }
            for &source in excluded {
                if !source_valid_for_group(group, source) {
                    return Err(MulticastAuthError::InvalidSource);
                }
            }
            if !grant_group_allowed(
                context.grants,
                context.wall,
                context.facts,
                MulticastRole::Subscribe,
                context.domain,
                group,
            )? {
                return Err(MulticastAuthError::GovernanceDenied {
                    role: MulticastRole::Subscribe,
                });
            }
            Ok(FilterState::Exclude(excluded.clone()))
        }
        FilterState::None => Ok(FilterState::None),
    }
}
