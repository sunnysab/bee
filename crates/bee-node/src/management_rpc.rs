//! 签名对象的结构化 JSON 适配；wire 编解码仍以 Core 为准。
use bee_core::{
    Error, Result,
    firewall::{Direction, FirewallRule},
    management::*,
    path_policy::{Enforcement, PathFamily, RoutePolicy},
    routing::CidrPrefix,
    service::{
        exposure::{Lease, Source},
        grant::{Capability, Grant, Revocation},
        policy,
        policy::Effect as PolicyEffect,
        registry,
    },
};
use serde::{Deserialize, Serialize, de};
use std::{
    fmt,
    net::{IpAddr, SocketAddr},
};

use crate::network_config::{PacketProtocol, PacketSelector, serialize_selector};

const BAD: Error = Error::Invalid("INVALID_ARGUMENT");

pub fn hex(bytes: &[u8]) -> String {
    use fmt::Write;
    let mut result = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(result, "{byte:02x}");
    }
    result
}

pub fn decode<const N: usize>(value: &str) -> Result<[u8; N]> {
    if value.len() != N * 2
        || !value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(BAD);
    }
    let mut result = [0; N];
    for (byte, pair) in result.iter_mut().zip(value.as_bytes().as_chunks::<2>().0) {
        *byte =
            u8::from_str_radix(std::str::from_utf8(pair).map_err(|_| BAD)?, 16).map_err(|_| BAD)?;
    }
    Ok(result)
}

#[derive(Clone, Copy)]
pub struct Hex<const N: usize>(pub [u8; N]);

impl<const N: usize> From<[u8; N]> for Hex<N> {
    fn from(value: [u8; N]) -> Self {
        Self(value)
    }
}
impl<const N: usize> From<Hex<N>> for [u8; N] {
    fn from(value: Hex<N>) -> Self {
        value.0
    }
}
impl<const N: usize> Serialize for Hex<N> {
    fn serialize<S: serde::Serializer>(
        &self,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        serializer.serialize_str(&hex(&self.0))
    }
}
impl<'de, const N: usize> Deserialize<'de> for Hex<N> {
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Self, D::Error> {
        decode(&String::deserialize(deserializer)?)
            .map(Self)
            .map_err(de::Error::custom)
    }
}
impl From<PrincipalId> for Hex<32> {
    fn from(value: PrincipalId) -> Self {
        Self(value.0)
    }
}
impl From<Hex<32>> for PrincipalId {
    fn from(value: Hex<32>) -> Self {
        Self(value.0)
    }
}

#[derive(Clone, Copy)]
pub struct Decimal(pub u64);
impl From<u64> for Decimal {
    fn from(value: u64) -> Self {
        Self(value)
    }
}
impl From<Decimal> for u64 {
    fn from(value: Decimal) -> Self {
        value.0
    }
}
impl Serialize for Decimal {
    fn serialize<S: serde::Serializer>(
        &self,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        serializer.collect_str(&self.0)
    }
}
impl<'de> Deserialize<'de> for Decimal {
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        text.parse::<u64>()
            .ok()
            .filter(|value| value.to_string() == text)
            .map(Self)
            .ok_or_else(|| de::Error::custom("invalid decimal"))
    }
}

macro_rules! names {
    ($dto:ident, $core:ident { $($name:ident),+ }) => {
        #[derive(Clone, Copy, Deserialize, Serialize)]
        #[serde(rename_all = "snake_case")]
        pub enum $dto { $($name),+ }
        impl From<$core> for $dto {
            fn from(value: $core) -> Self { match value { $($core::$name => Self::$name),+ } }
        }
        impl From<$dto> for $core {
            fn from(value: $dto) -> Self { match value { $($dto::$name => Self::$name),+ } }
        }
    };
}
names!(EffectName, Effect { Allow, Deny });
names!(
    DirectionName,
    Direction {
        LocalToRemote,
        RemoteToLocal
    }
);

/// A canonical prefix carried as its `address/length` text form.
#[derive(Clone, Copy, Serialize)]
#[serde(transparent)]
pub struct PrefixName(#[serde(serialize_with = "serialize_prefix")] CidrPrefix);
impl From<CidrPrefix> for PrefixName {
    fn from(value: CidrPrefix) -> Self {
        Self(value)
    }
}
impl From<PrefixName> for CidrPrefix {
    fn from(value: PrefixName) -> Self {
        value.0
    }
}
fn serialize_prefix<S: serde::Serializer>(
    prefix: &CidrPrefix,
    s: S,
) -> std::result::Result<S::Ok, S::Error> {
    s.collect_str(prefix)
}
impl<'de> Deserialize<'de> for PrefixName {
    fn deserialize<D: de::Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        let text = String::deserialize(d)?;
        let (address, len) = text
            .split_once('/')
            .ok_or_else(|| de::Error::custom("invalid prefix"))?;
        let address: IpAddr = address
            .parse()
            .map_err(|_| de::Error::custom("invalid prefix"))?;
        let len: u8 = len
            .parse()
            .map_err(|_| de::Error::custom("invalid prefix"))?;
        CidrPrefix::new(address, len)
            .map(Self)
            .map_err(de::Error::custom)
    }
}

/// One scoped flow rule as the management API renders it.
#[derive(Clone, Copy, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct FirewallRuleDto {
    pub context: Hex<32>,
    pub rule: Hex<16>,
    pub priority: u16,
    pub init_direction: DirectionName,
    pub src: PrefixName,
    pub dst: PrefixName,
    pub protocol: u8,
    pub src_port_start: u16,
    pub src_port_end: u16,
    pub dst_port_start: u16,
    pub dst_port_end: u16,
    pub icmp_type: u8,
    pub icmp_code: u8,
    pub effect: EffectName,
    pub valid_until: Decimal,
}
impl From<FirewallRule> for FirewallRuleDto {
    fn from(rule: FirewallRule) -> Self {
        Self {
            context: Hex(rule.context),
            rule: Hex(rule.rule),
            priority: rule.priority,
            init_direction: rule.init_direction.into(),
            src: rule.src.into(),
            dst: rule.dst.into(),
            protocol: rule.protocol,
            src_port_start: rule.src_ports.0,
            src_port_end: rule.src_ports.1,
            dst_port_start: rule.dst_ports.0,
            dst_port_end: rule.dst_ports.1,
            icmp_type: rule.icmp_type,
            icmp_code: rule.icmp_code,
            effect: rule.effect.into(),
            valid_until: Decimal(rule.valid_until),
        }
    }
}
impl From<FirewallRuleDto> for FirewallRule {
    fn from(rule: FirewallRuleDto) -> Self {
        Self {
            context: rule.context.0,
            rule: rule.rule.0,
            priority: rule.priority,
            init_direction: rule.init_direction.into(),
            src: rule.src.into(),
            dst: rule.dst.into(),
            protocol: rule.protocol,
            src_ports: (rule.src_port_start, rule.src_port_end),
            dst_ports: (rule.dst_port_start, rule.dst_port_end),
            icmp_type: rule.icmp_type,
            icmp_code: rule.icmp_code,
            effect: rule.effect.into(),
            valid_until: rule.valid_until.0,
        }
    }
}
names!(
    PolicyEffectName,
    PolicyEffect {
        Allow,
        Deny,
        Revoke
    }
);
names!(PoolKindName, PoolKind { Member, Guest });
names!(
    ClaimKindName,
    ClaimKind {
        Static,
        Dynamic,
        Guest,
        Vip
    }
);
names!(
    DhtModeName,
    DhtMode {
        Off,
        Lookup,
        Announce
    }
);
names!(EnforcementName, Enforcement { Advisory, Guarded });
names!(
    RoutePolicyName,
    RoutePolicy {
        PreferDirect,
        PreferRelay,
        DirectOnly,
        RelayOnly
    }
);
names!(
    PathFamilyName,
    PathFamily {
        Any,
        Ipv4Only,
        Ipv6Only
    }
);

#[derive(Clone, Copy, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum ScopeDto {
    Network,
    Resource { resource_id: Hex<16> },
}
impl From<Scope> for ScopeDto {
    fn from(value: Scope) -> Self {
        match value {
            Scope::Network => Self::Network,
            Scope::Resource(id) => Self::Resource {
                resource_id: Hex(id),
            },
        }
    }
}
impl From<ScopeDto> for Scope {
    fn from(value: ScopeDto) -> Self {
        match value {
            ScopeDto::Network => Self::Network,
            ScopeDto::Resource {
                resource_id: Hex(id),
            } => Self::Resource(id),
        }
    }
}

#[derive(Clone, Copy, Deserialize, Serialize)]
#[serde(transparent)]
pub struct Selector(#[serde(serialize_with = "serialize_selector")] PacketSelector);
impl From<PacketAddrMatch> for Selector {
    fn from(value: PacketAddrMatch) -> Self {
        Self(value.into())
    }
}
impl From<Selector> for PacketAddrMatch {
    fn from(value: Selector) -> Self {
        value.0.into()
    }
}

macro_rules! actions {
    ($($kind:ident => $core:ident { $($field:ident: $ty:ty),+ $(,)? }),+ $(,)?) => {
        #[derive(Clone, Serialize, Deserialize)]
        #[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
        pub enum ActionDto { $($kind { $($field: $ty),+ }),+ }
        #[allow(clippy::useless_conversion)] // Primitive fields and adapter fields share the same mapping.
        impl From<Action> for ActionDto {
            fn from(value: Action) -> Self {
                match value { $(Action::$kind($core { $($field),+ }) => Self::$kind { $($field: $field.into()),+ }),+ }
            }
        }
        #[allow(clippy::useless_conversion)]
        impl From<ActionDto> for Action {
            fn from(value: ActionDto) -> Self {
                match value { $(ActionDto::$kind { $($field),+ } => Self::$kind($core { $($field: $field.into()),+ })),+ }
            }
        }
    };
}

actions! {
    GrantCapability => GrantCapability { subject: Hex<32>, mask: u16, scope: ScopeDto, not_before: Decimal, expires: Decimal },
    RevokeCapability => RevokeCapability { grant: Hex<32> },
    AddMember => AddMember { node: Hex<32>, expires: Decimal, relay: bool, data: bool },
    RemoveMember => RemoveMember { node: Hex<32> },
    PutAclRule => PutAclRule { rule: Hex<16>, subject: Hex<32>, resource: Hex<16>, effect: EffectName, valid_until: Decimal },
    RemoveAclRule => RemoveAclRule { rule: Hex<16>, expected: Hex<32> },
    SetIpPool => SetIpPool { pool: Hex<16>, realm: Hex<16>, address: IpAddr, prefix_len: u8, kind: PoolKindName, lease_secs: u32 },
    ReserveAddress => ReserveAddress { claim: Hex<32>, realm: Hex<16>, pool: Hex<16>, node: Hex<32>, address: IpAddr, kind: ClaimKindName, generation: Decimal, valid_until: Decimal },
    ReleaseAddress => ReleaseAddress { claim: Hex<32> },
    SetGuestPolicy => SetGuestPolicy { resource: Hex<16>, enabled: bool, max_lease_secs: u32 },
    SetConnectivityPolicy => SetConnectivityPolicy { node: Hex<32>, mapping_allow: bool, dht_allow: DhtModeName },
    PutPacketAclRule => PacketFilterRule { rule: Hex<16>, priority: u16, src: Selector, dst: Selector, proto: PacketProtocol,
        src_port_start: u16, src_port_end: u16, dst_port_start: u16, dst_port_end: u16, effect: EffectName, valid_until: Decimal },
    RemovePacketAclRule => RemovePacketAclRule { rule: Hex<16>, expected: Hex<32> },
    PutPathPolicy => PutPathPolicy { node: Hex<32>, peer: Hex<32>, expected_op: Hex<32>, enforcement: EnforcementName, route: RoutePolicyName, family: PathFamilyName },
    RemovePathPolicy => RemovePathPolicy { node: Hex<32>, peer: Hex<32>, expected_op: Hex<32> },
    PutFirewallRule => PutFirewallRule { rule: FirewallRuleDto, expected_op: Hex<32> },
    RemoveFirewallRule => RemoveFirewallRule { context: Hex<32>, rule: Hex<16>, expected_op: Hex<32> },
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClaimsDto {
    pub network: Hex<32>,
    pub epoch: Decimal,
    pub author_seq: Decimal,
    pub issued: Decimal,
    pub expires: Decimal,
    pub capability_proof: Hex<32>,
    pub parents: Vec<Hex<32>>,
}
impl From<Claims> for ClaimsDto {
    fn from(claims: Claims) -> Self {
        Self {
            network: Hex(claims.network),
            epoch: Decimal(claims.epoch),
            author_seq: Decimal(claims.author_seq),
            issued: Decimal(claims.issued),
            expires: Decimal(claims.expires),
            capability_proof: Hex(claims.capability_proof),
            parents: claims.parents.into_iter().map(Hex).collect(),
        }
    }
}
impl From<ClaimsDto> for Claims {
    fn from(claims: ClaimsDto) -> Self {
        Self {
            network: claims.network.0,
            epoch: claims.epoch.0,
            author_seq: claims.author_seq.0,
            issued: claims.issued.0,
            expires: claims.expires.0,
            capability_proof: claims.capability_proof.0,
            parents: claims.parents.into_iter().map(|id| id.0).collect(),
        }
    }
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PrepareOp {
    pub claims: ClaimsDto,
    pub author_public: Hex<32>,
    pub action: ActionDto,
}
impl PrepareOp {
    pub fn into_unsigned(self) -> Op {
        Op {
            claims: self.claims.into(),
            author_public: self.author_public.0,
            action: self.action.into(),
            signature: [0; 64],
        }
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OpDto {
    pub claims: ClaimsDto,
    pub author_public: Hex<32>,
    pub action: ActionDto,
    pub signature: Hex<64>,
}
impl From<Op> for OpDto {
    fn from(op: Op) -> Self {
        Self {
            claims: op.claims.into(),
            author_public: Hex(op.author_public),
            action: op.action.into(),
            signature: Hex(op.signature),
        }
    }
}
impl From<OpDto> for Op {
    fn from(op: OpDto) -> Self {
        Self {
            claims: op.claims.into(),
            author_public: op.author_public.0,
            action: op.action.into(),
            signature: op.signature.0,
        }
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CommitDto {
    pub op: OpDto,
    pub seq: Decimal,
    pub previous: Hex<32>,
    pub committed_at: Decimal,
    pub signature: Hex<64>,
    pub commit_id: Hex<32>,
}
impl TryFrom<Commit> for CommitDto {
    type Error = Error;
    fn try_from(commit: Commit) -> Result<Self> {
        Ok(Self {
            commit_id: Hex(commit.id()?),
            op: commit.op.into(),
            seq: Decimal(commit.seq),
            previous: Hex(commit.previous),
            committed_at: Decimal(commit.committed_at),
            signature: Hex(commit.signature),
        })
    }
}
impl TryFrom<CommitDto> for Commit {
    type Error = Error;
    fn try_from(dto: CommitDto) -> Result<Self> {
        let commit = Self {
            op: dto.op.into(),
            seq: dto.seq.0,
            previous: dto.previous.0,
            committed_at: dto.committed_at.0,
            signature: dto.signature.0,
        };
        if commit.id()? != dto.commit_id.0 {
            return Err(BAD);
        }
        Ok(commit)
    }
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServicePolicyDto {
    pub resource_kind: u8,
    pub resource_id: Hex<16>,
    pub subject_kind: u8,
    pub subject_id: Hex<32>,
    pub action: u8,
    pub direction: u8,
    pub effect: PolicyEffectName,
    pub parents: Vec<Hex<32>>,
    pub expires: Decimal,
}
impl ServicePolicyDto {
    pub fn into_parts(self) -> (policy::Event, u64) {
        (
            policy::Event {
                key: policy::Key {
                    resource_kind: self.resource_kind,
                    resource: self.resource_id.0,
                    subject_kind: self.subject_kind,
                    subject: self.subject_id.0,
                    action: self.action,
                    direction: self.direction,
                },
                effect: self.effect.into(),
                parents: self.parents.into_iter().map(|id| id.0).collect(),
            },
            self.expires.0,
        )
    }
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServicePolicyPut {
    pub policy: ServicePolicyDto,
}

/// Explicit Guest policy selectors; the ordinary `policy` variant remains Service-only.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum PolicyPut {
    #[serde(rename = "policy")]
    Service(ServicePolicyDto),
    #[serde(rename = "guest_epoch")]
    GuestEpoch(ServicePolicyDto),
    #[serde(rename = "guest_local_service")]
    GuestLocalService(ServicePolicyDto),
}

impl PolicyPut {
    /// 作用域拆分只在 Linux 管理 API 的写路径上使用。
    #[cfg(target_os = "linux")]
    pub(crate) fn into_scoped_parts(self) -> Result<(policy::Event, u64, Scope)> {
        let (expected, dto) = match self {
            Self::Service(dto) => (1, dto),
            Self::GuestEpoch(dto) => (4, dto),
            Self::GuestLocalService(dto) => (2, dto),
        };
        let (event, expires) = dto.into_parts();
        event.encode_body().map_err(|_| BAD)?;
        if event.key.resource_kind != expected {
            return Err(BAD);
        }
        let scope = if expected == 4 {
            Scope::Network
        } else {
            Scope::Resource(event.key.resource)
        };
        Ok((event, expires, scope))
    }
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServiceDelegateDto {
    pub node: Hex<32>,
    pub port: u16,
}
impl From<ServiceDelegateDto> for registry::Delegate {
    fn from(value: ServiceDelegateDto) -> Self {
        Self {
            node: value.node.0,
            port: value.port,
        }
    }
}
impl From<registry::Delegate> for ServiceDelegateDto {
    fn from(value: registry::Delegate) -> Self {
        Self {
            node: Hex(value.node),
            port: value.port,
        }
    }
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServiceDefinitionDto {
    pub service: Option<Hex<16>>,
    pub namespace: Hex<16>,
    pub virtual_port: u16,
    pub delegates: Vec<ServiceDelegateDto>,
    pub expires: Decimal,
}
impl ServiceDefinitionDto {
    pub fn into_parts(self, service: [u8; 16]) -> (registry::Definition, u64) {
        (
            registry::Definition {
                service,
                namespace: self.namespace.0,
                virtual_port: self.virtual_port,
                delegates: self.delegates.into_iter().map(Into::into).collect(),
            },
            self.expires.0,
        )
    }
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServiceDefinitionPut {
    pub definition: ServiceDefinitionDto,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServiceInstanceDto {
    pub service: Hex<16>,
    pub id: Hex<16>,
    pub definition: Hex<32>,
    pub target: Hex<32>,
    pub target_port: u16,
    pub weight: u16,
}
impl From<ServiceInstanceDto> for registry::Instance {
    fn from(value: ServiceInstanceDto) -> Self {
        Self {
            service: value.service.0,
            id: value.id.0,
            definition: value.definition.0,
            target: value.target.0,
            target_port: value.target_port,
            weight: value.weight,
        }
    }
}
impl From<registry::Instance> for ServiceInstanceDto {
    fn from(value: registry::Instance) -> Self {
        Self {
            service: Hex(value.service),
            id: Hex(value.id),
            definition: Hex(value.definition),
            target: Hex(value.target),
            target_port: value.target_port,
            weight: value.weight,
        }
    }
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServiceInstancePut {
    pub instance: ServiceInstanceDto,
}

#[derive(Clone, Copy, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ServiceWithdrawKind {
    Definition,
    Instance,
}
impl<'de> Deserialize<'de> for ServiceWithdrawKind {
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Self, D::Error> {
        let value = String::deserialize(deserializer)?;
        match value.as_str() {
            "definition" => Ok(Self::Definition),
            "instance" => Ok(Self::Instance),
            _ => Err(de::Error::unknown_variant(
                &value,
                &["definition", "instance"],
            )),
        }
    }
}
impl From<ServiceWithdrawKind> for u8 {
    fn from(value: ServiceWithdrawKind) -> Self {
        match value {
            ServiceWithdrawKind::Definition => 6,
            ServiceWithdrawKind::Instance => 5,
        }
    }
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServiceWithdraw {
    pub kind: ServiceWithdrawKind,
    pub target: Hex<32>,
}
impl From<ServiceWithdraw> for Revocation {
    fn from(value: ServiceWithdraw) -> Self {
        Self {
            target_kind: value.kind.into(),
            target: value.target.0,
        }
    }
}

/// 访客授权声明中的一个能力项，字段与 Core 的 85 字节布局一一对应。
#[derive(Clone, Copy, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GuestCapabilityDto {
    pub resource_kind: u8,
    pub resource_id: Hex<16>,
    pub member_id: Hex<32>,
    pub target_port: u16,
    pub action: u8,
    pub direction: u8,
    pub policy_head: Hex<32>,
}
impl From<GuestCapabilityDto> for Capability {
    fn from(value: GuestCapabilityDto) -> Self {
        Self {
            resource_kind: value.resource_kind,
            resource: value.resource_id.0,
            member: value.member_id.0,
            port: value.target_port,
            action: value.action,
            direction: value.direction,
            policy_head: value.policy_head.0,
        }
    }
}

/// `guest.grant` 的声明体；GuestID、能力数量与顺序由 Core 编码时重新校验。
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GuestGrantDto {
    pub guest_public: Hex<32>,
    pub guest_id: Hex<32>,
    pub nonce: Hex<16>,
    pub guest_epoch: Hex<32>,
    pub connection_limit: u16,
    pub rate_bytes_per_second: u32,
    pub byte_budget: Decimal,
    pub flags: u8,
    pub capabilities: Vec<GuestCapabilityDto>,
    pub expires: Decimal,
}
impl GuestGrantDto {
    /// 组装 Core 的 Grant 与记录期限。v1 没有 flags 位定义，只接受 0。
    pub fn into_parts(self) -> Result<(Grant, u64)> {
        if self.flags != 0 {
            return Err(BAD);
        }
        Ok((
            Grant {
                guest_public: self.guest_public.0,
                guest_id: self.guest_id.0,
                nonce: self.nonce.0,
                guest_epoch: self.guest_epoch.0,
                connection_limit: self.connection_limit,
                rate: self.rate_bytes_per_second,
                byte_budget: self.byte_budget.0,
                capabilities: self.capabilities.into_iter().map(Into::into).collect(),
            },
            self.expires.0,
        ))
    }
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GuestGrantPut {
    pub grant: GuestGrantDto,
}

/// `guest.revoke` 的撤销目标类别：只表达 GrantID 与 GuestID。
/// ExposureID 和服务对象由各自已有的撤销入口处理，这里不提供对应枚举值。
#[derive(Clone, Copy, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GuestRevocationKind {
    Grant,
    Guest,
}
impl From<GuestRevocationKind> for u8 {
    fn from(value: GuestRevocationKind) -> Self {
        match value {
            GuestRevocationKind::Grant => 1,
            GuestRevocationKind::Guest => 2,
        }
    }
}

/// `guest.revoke` 的声明体；kind 与 target 的合法性仍由 Core 的 33 字节 Revocation 编码校验。
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GuestRevoke {
    pub kind: GuestRevocationKind,
    pub target: Hex<32>,
}
impl From<GuestRevoke> for Revocation {
    fn from(value: GuestRevoke) -> Self {
        Self {
            target_kind: value.kind.into(),
            target: value.target.0,
        }
    }
}

/// `exposure.lease` 的声明体。字段与 Core 的 91..=163 字节 body 一一对应，结构、严格 CIDR、
/// 前缀范围、顺序、重复和预算仍由 `Lease::encode_body` 校验。
///
/// `sources` 是 `addr/prefix` 文本，按声明顺序解析：这里不排序、不归一 host bits，也不放行
/// Core 会拒绝的形状。`public_bind` 是 JSON bool，对应 body 的 flags 位；它只是元数据，不构成
/// 本机绑定许可，也不表示本进程会打开监听。
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExposureLeaseDto {
    pub exposure_id: Hex<16>,
    pub service_id: Hex<16>,
    pub listen: SocketAddr,
    pub sources: Vec<String>,
    pub connection_limit: u16,
    pub rate_bytes_per_second: u32,
    pub policy_head: Hex<32>,
    pub public_bind: bool,
    pub expires: Decimal,
}
impl ExposureLeaseDto {
    /// 组装 Core 的 `Lease` 与记录期限；CIDR 文本只在无法解析时拒绝。
    pub fn into_parts(self) -> Result<(Lease, u64)> {
        let mut sources = Vec::with_capacity(self.sources.len());
        for text in self.sources {
            sources.push(source(&text)?);
        }
        Ok((
            Lease {
                id: self.exposure_id.0,
                service: self.service_id.0,
                listen: self.listen,
                sources,
                connection_limit: self.connection_limit,
                rate: self.rate_bytes_per_second,
                policy_head: self.policy_head.0,
                public_bind: self.public_bind,
            },
            self.expires.0,
        ))
    }
}

/// `addr/prefix` 文本。前缀不做数值预检，越界前缀由 Core 的 CIDR 校验拒绝。
fn source(text: &str) -> Result<Source> {
    let (address, prefix) = text.rsplit_once('/').ok_or(BAD)?;
    Ok(Source {
        ip: address.parse().map_err(|_| BAD)?,
        prefix: prefix.parse().map_err(|_| BAD)?,
    })
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExposureLeasePut {
    pub lease: ExposureLeaseDto,
}

/// RFC 4648 standard alphabet and padding for the signing input.
pub fn signing_input_base64(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut output = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for group in bytes.chunks(3) {
        let a = group[0];
        let b = group.get(1).copied().unwrap_or(0);
        let c = group.get(2).copied().unwrap_or(0);
        let push =
            |output: &mut String, index: u8| output.push(char::from(ALPHABET[usize::from(index)]));
        push(&mut output, a >> 2);
        push(&mut output, ((a & 3) << 4) | (b >> 4));
        if group.len() > 1 {
            push(&mut output, ((b & 15) << 2) | (c >> 6));
        } else {
            output.push('=');
        }
        if group.len() > 2 {
            push(&mut output, c & 63);
        } else {
            output.push('=');
        }
    }
    output
}

/// Bounded RFC 4648 standard decoding with canonical padding and tail bits.
///
/// 解码结果只用于 Linux 的管理面输入（票据、rejoin 包与运行时 API 测试）。
#[cfg(any(test, target_os = "linux"))]
pub(crate) fn decode_base64(text: &str, max: usize) -> Result<Vec<u8>> {
    let bytes = text.as_bytes();
    if bytes.len() > max.div_ceil(3) * 4 || !bytes.len().is_multiple_of(4) {
        return Err(BAD);
    }
    let digit = |byte| match byte {
        b'A'..=b'Z' => Ok(byte - b'A'),
        b'a'..=b'z' => Ok(byte - b'a' + 26),
        b'0'..=b'9' => Ok(byte - b'0' + 52),
        b'+' => Ok(62),
        b'/' => Ok(63),
        _ => Err(BAD),
    };
    let mut output = Vec::with_capacity(bytes.len() / 4 * 3);
    let (groups, _) = bytes.as_chunks::<4>();
    for (index, &[a, b, c, d]) in groups.iter().enumerate() {
        let (a, b) = (digit(a)?, digit(b)?);
        output.push((a << 2) | (b >> 4));
        match (c, d) {
            (b'=', b'=') if index + 1 == groups.len() && b & 15 == 0 => {}
            (c, b'=') if index + 1 == groups.len() => {
                let c = digit(c)?;
                if c & 3 != 0 {
                    return Err(BAD);
                }
                output.push((b << 4) | (c >> 2));
            }
            (c, d) => {
                let (c, d) = (digit(c)?, digit(d)?);
                output.extend_from_slice(&[(b << 4) | (c >> 2), (c << 6) | d]);
            }
        }
    }
    if output.len() > max {
        return Err(BAD);
    }
    Ok(output)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn prepare_op_rejects_unknown_firewall_rule_fields() {
        let mut params = json!({
            "claims": {
                "network": "01".repeat(32), "epoch": "1", "author_seq": "1", "issued": "100",
                "expires": "1000", "capability_proof": "00".repeat(32), "parents": [],
            },
            "author_public": "02".repeat(32),
            "action": {
                "type": "put_firewall_rule", "expected_op": "00".repeat(32),
                "rule": {
                    "context": "03".repeat(32), "rule": "04".repeat(16), "priority": 10,
                    "init_direction": "local_to_remote", "src": "10.1.0.0/24", "dst": "10.2.0.0/24",
                    "protocol": 6, "src_port_start": 0, "src_port_end": 0, "dst_port_start": 443,
                    "dst_port_end": 443, "icmp_type": 0, "icmp_code": 0, "effect": "allow",
                    "valid_until": "200",
                },
            },
        });
        assert!(serde_json::from_value::<PrepareOp>(params.clone()).is_ok());
        params["action"]["rule"]["unexpected"] = json!(true);
        let Err(error) = serde_json::from_value::<PrepareOp>(params) else {
            panic!("防火墙规则接受了未知字段");
        };
        assert!(error.to_string().contains("unknown field `unexpected`"));
    }
}
