//! Declarative network settings. Parsing, export and planning are read-only; only signed,
//! root-confirmed governance commits synchronize changes. Host settings belong in `node.toml`.

use crate::{Error, NetworkId, Result, management::*, prefix::Prefix};
use serde::{Deserialize, Serialize, de};
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
    net::IpAddr,
    str::FromStr,
};

mod policies;
mod preview;
pub use policies::{PolicyScope, PolicySet};

/// A network-wide declaration, normalized and indexed by governance identifier.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NetworkConfig {
    pub policies: PolicySet,
    /// 普通完整集合的显式空表。分范围策略由 policies.complete 管理。
    pub clear: BTreeSet<&'static str>,
    pub network: NetworkId,
    pub epoch: u64,
    pub realm: Option<RealmId>,
    /// Document metadata only; the name is neither diffed nor stored on the governance chain.
    pub name: Option<String>,
    pub description: Option<String>,
    /// 节点间默认策略；None 表示历史策略尚未迁移。
    pub node_default: Option<Effect>,
    pub dns_domain: Option<String>,
    pub node_names: BTreeMap<crate::NodeId, String>,
    pub service_names: BTreeMap<[u8; 16], String>,
    pub dns_aliases: BTreeMap<String, String>,
    pub members: BTreeMap<crate::NodeId, AddMember>,
    pub acl: BTreeMap<RuleId, PutAclRule>,
    pub packet_acl: Vec<PacketAclSpec>,
    pub ip_pools: BTreeMap<PoolId, SetIpPool>,
    pub ip_reservations: BTreeMap<AddressClaimId, ReserveAddress>,
    pub guest_addresses: BTreeMap<AddressClaimId, SetGuestAddress>,
    pub guest_policies: BTreeMap<ResourceId, SetGuestPolicy>,
    pub connectivity_policies: BTreeMap<crate::NodeId, SetConnectivityPolicy>,
}

impl NetworkConfig {
    /// TOML 的标识符使用十六进制，还有字段名和注释，给 4 MiB 快照材料预留展开空间。
    pub const MAX_BYTES: usize = 8 * 1024 * 1024;

    pub fn validate(&self) -> Result<()> {
        if self.name.as_ref().is_some_and(|name| {
            name.is_empty()
                || name.len() > 64
                || name.starts_with('-')
                || !name
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
        }) {
            return Err(Error::Decode(crate::DecodeError::InvalidValue {
                field: "network configuration name",
                reason: "invalid length or characters",
            }));
        }
        if self.network == [0; 6] {
            return Err(crate::DecodeError::ZeroField { field: "network" }.into());
        }
        if self.epoch == 0 {
            return Err(crate::DecodeError::ZeroField { field: "epoch" }.into());
        }
        if self.members.values().any(|member| member.group.is_some()) {
            return Err(GovernanceError::LegacyGroupsRequireMigration.into());
        }
        if let Some(domain) = &self.dns_domain {
            Action::SetDnsDomain(domain.clone()).encode()?;
        }
        let mut labels = BTreeSet::new();
        for (&node, name) in &self.node_names {
            let guest = self.guest_addresses.values().any(|guest| {
                crate::identity::node_id(&guest.guest_public) == node
                    || crate::identity::guest_id(self.network, &guest.guest_public) == node
            });
            if !self.members.contains_key(&node)
                && !guest
                && (self.clear.contains("members") || !self.members.is_empty())
                && (self.clear.contains("guest_addresses") || !self.guest_addresses.is_empty())
            {
                return Err(GovernanceError::UnknownMember.into());
            }
            Action::SetNodeName {
                node,
                name: Some(name.clone()),
            }
            .encode()?;
            labels.insert(name);
        }
        for (&service, name) in &self.service_names {
            Action::SetServiceName {
                service,
                name: Some(name.clone()),
            }
            .encode()?;
            labels.insert(name);
        }
        if labels.len() != self.node_names.len() + self.service_names.len() {
            return Err(GovernanceError::DnsNameConflict.into());
        }
        if self.dns_aliases.len() > crate::management::MAX_DNS_ALIASES {
            return Err(GovernanceError::DnsAliasLimit.into());
        }
        for (name, target) in &self.dns_aliases {
            Action::SetDnsAlias {
                name: name.clone(),
                target: Some(target.clone()),
            }
            .encode()?;
            if !labels.insert(name) {
                return Err(GovernanceError::DnsNameConflict.into());
            }
            let mut seen = BTreeSet::new();
            let mut next = name;
            while let Some(target) = self.dns_aliases.get(next) {
                if !seen.insert(next) {
                    return Err(GovernanceError::DnsAliasCycle.into());
                }
                next = target;
            }
        }
        self.policies.validate_scopes()?;
        validate_packets(&self.packet_acl)?;
        if self.members.len() > MAX_MEMBERS
            || self.guest_addresses.len() > MAX_GUEST_ADDRESSES
            || !reservations_fit(self.ip_reservations.values())
        {
            return Err(Error::Capacity(crate::CapacityError::NetworkConfig));
        }
        check_entries(&self.members, |m| m.node, Action::AddMember)?;
        check_entries(&self.acl, |r| r.rule, Action::PutAclRule)?;
        check_entries(&self.ip_pools, |p| p.pool, Action::SetIpPool)?;
        check_entries(&self.ip_reservations, |c| c.claim, Action::ReserveAddress)?;
        check_entries(&self.guest_addresses, |g| g.claim, Action::SetGuestAddress)?;
        check_entries(&self.guest_policies, |p| p.resource, Action::SetGuestPolicy)?;
        check_entries(&self.connectivity_policies, |p| p.node, Action::SetConnectivityPolicy)
    }
}

fn check_entries<K: Eq, T: Clone>(
    rows: &BTreeMap<K, T>,
    key: impl Fn(&T) -> K,
    action: impl Fn(T) -> Action,
) -> Result<()> {
    for (id, row) in rows {
        if *id != key(row) {
            return Err(crate::DecodeError::InvalidValue {
                field: "network configuration entry",
                reason: "entry key does not match its value",
            }
            .into());
        }
        // Reuse the core structural constraints without changing its encoding or signing.
        action(row.clone()).encode()?;
    }
    Ok(())
}

use crate::encoding::hex;

struct Hex<const N: usize>([u8; N]);

impl<'de, const N: usize> Deserialize<'de> for Hex<N> {
    fn deserialize<D: de::Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        let bad = || de::Error::custom("invalid identifier");
        let id = crate::encoding::decode_mixed(&text).ok_or_else(bad)?;
        if id == [0; N] {
            return Err(bad());
        }
        Ok(Self(id))
    }
}

#[derive(Deserialize)]
#[serde(untagged)]
enum NumberText {
    Number(u64),
    Text(String),
}

fn decimal<T: FromStr>(text: &str) -> Option<T> {
    (!text.is_empty() && text.bytes().all(|b| b.is_ascii_digit()))
        .then(|| text.parse().ok())
        .flatten()
}

impl NumberText {
    fn number(&self) -> Option<u64> {
        match self {
            Self::Number(n) => Some(*n),
            Self::Text(s) => decimal(s),
        }
    }
}

struct Term(u64);

impl<'de> Deserialize<'de> for Term {
    fn deserialize<D: de::Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        let raw = NumberText::deserialize(d)?;
        if matches!(&raw, NumberText::Text(text) if text == "permanent") {
            return Ok(Self(PERMANENT));
        }
        raw.number()
            .filter(|n| *n != 0)
            .map(Self)
            .ok_or_else(|| de::Error::custom("invalid validity time"))
    }
}

#[derive(Deserialize, Serialize)]
#[serde(remote = "Effect", rename_all = "snake_case")]
enum EffectName {
    Allow,
    Deny,
}

/// An IPv4 or IPv6 prefix with no host bits set.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Cidr {
    address: IpAddr,
    prefix_len: u8,
}

impl Cidr {
    pub fn new(address: IpAddr, prefix_len: u8) -> Result<Self> {
        Prefix::new(address, prefix_len).ok_or(Error::Decode(crate::DecodeError::InvalidValue {
            field: "network configuration CIDR",
            reason: "invalid or noncanonical prefix",
        }))?;
        Ok(Self { address, prefix_len })
    }

    pub fn address(self) -> IpAddr {
        self.address
    }
    pub fn prefix_len(self) -> u8 {
        self.prefix_len
    }

    fn contains(self, address: IpAddr) -> bool {
        match (self.address, address) {
            (IpAddr::V4(a), IpAddr::V4(b)) => {
                (u32::from(a) ^ u32::from(b)).leading_zeros() >= u32::from(self.prefix_len)
            }
            (IpAddr::V6(a), IpAddr::V6(b)) => {
                (u128::from(a) ^ u128::from(b)).leading_zeros() >= u32::from(self.prefix_len)
            }
            _ => false,
        }
    }
}

impl FromStr for Cidr {
    type Err = Error;
    fn from_str(text: &str) -> Result<Self> {
        let bad = || {
            Error::Decode(crate::DecodeError::InvalidValue {
                field: "network configuration CIDR",
                reason: "invalid or noncanonical prefix",
            })
        };
        let (address, len) = text.split_once('/').ok_or_else(bad)?;
        Self::new(address.parse().map_err(|_| bad())?, decimal(len).ok_or_else(bad)?)
    }
}

impl fmt::Display for Cidr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.address, self.prefix_len)
    }
}

impl<'de> Deserialize<'de> for Cidr {
    fn deserialize<D: de::Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        String::deserialize(d)?.parse().map_err(de::Error::custom)
    }
}

/// L3 match against either address family, an authenticated node, or a canonical prefix.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PacketSelector {
    Any,
    Node(crate::NodeId),
    Prefix(Cidr),
}

impl From<PacketAddrMatch> for PacketSelector {
    fn from(value: PacketAddrMatch) -> Self {
        match value {
            PacketAddrMatch::Any => Self::Any,
            PacketAddrMatch::Node(node) => Self::Node(node),
            PacketAddrMatch::Cidr(address, prefix_len) => Self::Prefix(Cidr { address, prefix_len }),
        }
    }
}

impl From<PacketSelector> for PacketAddrMatch {
    fn from(value: PacketSelector) -> Self {
        match value {
            PacketSelector::Any => Self::Any,
            PacketSelector::Node(node) => Self::Node(node),
            PacketSelector::Prefix(cidr) => Self::Cidr(cidr.address(), cidr.prefix_len()),
        }
    }
}

impl fmt::Display for PacketSelector {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Any => f.write_str("any"),
            Self::Node(node) => write!(f, "node:{}", hex(node)),
            Self::Prefix(prefix) => write!(f, "{prefix}"),
        }
    }
}

impl<'de> Deserialize<'de> for PacketSelector {
    fn deserialize<D: de::Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        let text = String::deserialize(d)?;
        if text == "any" {
            return Ok(Self::Any);
        }
        if let Some(node) = text.strip_prefix("node:") {
            return Hex::deserialize(de::value::StrDeserializer::<D::Error>::new(node)).map(|Hex(id)| Self::Node(id));
        }
        text.parse().map(Self::Prefix).map_err(de::Error::custom)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(untagged)]
pub enum PacketProtocol {
    Named(PacketProtocolName),
    Other(u8),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PacketProtocolName {
    Any,
    Tcp,
    Udp,
    Icmp,
    Icmpv6,
}

impl From<PacketProto> for PacketProtocol {
    fn from(value: PacketProto) -> Self {
        use PacketProtocolName::*;
        Self::Named(match value {
            PacketProto::Any => Any,
            PacketProto::Tcp => Tcp,
            PacketProto::Udp => Udp,
            PacketProto::Icmp => Icmp,
            PacketProto::Icmpv6 => Icmpv6,
            PacketProto::Other(n) => return Self::Other(n),
        })
    }
}

impl From<PacketProtocol> for PacketProto {
    fn from(value: PacketProtocol) -> Self {
        use PacketProtocolName::*;
        match value {
            PacketProtocol::Named(Any) => Self::Any,
            PacketProtocol::Named(Tcp) => Self::Tcp,
            PacketProtocol::Named(Udp) => Self::Udp,
            PacketProtocol::Named(Icmp) => Self::Icmp,
            PacketProtocol::Named(Icmpv6) => Self::Icmpv6,
            PacketProtocol::Other(n) => Self::Other(n),
        }
    }
}

/// Inclusive TCP or UDP port interval.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PacketPorts {
    first: u16,
    last: u16,
}

impl PacketPorts {
    pub fn new(first: u16, last: u16) -> Result<Self> {
        if first == 0 || last < first {
            return Err(Error::Decode(crate::DecodeError::InvalidValue {
                field: "packet ACL ports",
                reason: "invalid port interval",
            }));
        }
        Ok(Self { first, last })
    }

    pub fn first(self) -> u16 {
        self.first
    }
    pub fn last(self) -> u16 {
        self.last
    }
}

impl FromStr for PacketPorts {
    type Err = Error;
    fn from_str(text: &str) -> Result<Self> {
        let (first, last) = text.split_once('-').unwrap_or((text, text));
        let invalid = || {
            Error::Decode(crate::DecodeError::InvalidValue {
                field: "packet ACL ports",
                reason: "expected decimal port or inclusive range",
            })
        };
        Self::new(decimal(first).ok_or_else(invalid)?, decimal(last).ok_or_else(invalid)?)
    }
}

impl PacketProtocolName {
    pub fn parse_name(text: &str) -> Option<Self> {
        Some(match text {
            "tcp" => Self::Tcp,
            "udp" => Self::Udp,
            "icmp" => Self::Icmp,
            "icmpv6" => Self::Icmpv6,
            "any" => Self::Any,
            _ => return None,
        })
    }
    pub fn number(self) -> u8 {
        match self {
            Self::Tcp => 6,
            Self::Udp => 17,
            Self::Icmp => 1,
            Self::Icmpv6 => 58,
            Self::Any => 0,
        }
    }
    pub fn from_number(n: u8) -> Option<Self> {
        [Self::Tcp, Self::Udp, Self::Icmp, Self::Icmpv6, Self::Any]
            .into_iter()
            .find(|name| name.number() == n)
    }
}

impl<'de> Deserialize<'de> for PacketPorts {
    fn deserialize<D: de::Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        let bad = || de::Error::custom("invalid port interval");
        let (first, last) = match NumberText::deserialize(d)? {
            NumberText::Number(n) => {
                let port = u16::try_from(n).map_err(|_| bad())?;
                (port, port)
            }
            NumberText::Text(text) if text.contains('-') => return text.parse().map_err(de::Error::custom),
            NumberText::Text(_) => return Err(bad()),
        };
        Self::new(first, last).map_err(de::Error::custom)
    }
}

/// L3/L4 declaration. It is deliberately separate from the existing node/resource ACL actions.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(try_from = "RawPacketAcl")]
pub struct PacketAclSpec {
    #[serde(serialize_with = "serialize_hex")]
    pub rule: RuleId,
    pub priority: u16,
    #[serde(serialize_with = "serialize_selector")]
    pub src: PacketSelector,
    #[serde(serialize_with = "serialize_selector")]
    pub dst: PacketSelector,
    pub proto: PacketProtocol,
    #[serde(serialize_with = "serialize_ports", skip_serializing_if = "Option::is_none")]
    pub src_ports: Option<PacketPorts>,
    #[serde(serialize_with = "serialize_ports", skip_serializing_if = "Option::is_none")]
    pub dst_ports: Option<PacketPorts>,
    #[serde(with = "EffectName")]
    pub effect: Effect,
    #[serde(serialize_with = "serialize_term")]
    pub valid_until: u64,
}

fn serialize_hex<S: serde::Serializer>(id: &RuleId, s: S) -> std::result::Result<S::Ok, S::Error> {
    s.collect_str(id)
}
/// 将包选择器序列化为规范文本。
pub fn serialize_selector<S: serde::Serializer>(
    selector: &PacketSelector,
    s: S,
) -> std::result::Result<S::Ok, S::Error> {
    s.collect_str(selector)
}
fn serialize_ports<S: serde::Serializer>(ports: &Option<PacketPorts>, s: S) -> std::result::Result<S::Ok, S::Error> {
    match ports {
        None => s.serialize_none(),
        Some(p) if p.first == p.last => s.serialize_u16(p.first),
        Some(p) => s.collect_str(&format_args!("{}-{}", p.first, p.last)),
    }
}

fn serialize_term<S: serde::Serializer>(n: &u64, s: S) -> std::result::Result<S::Ok, S::Error> {
    match *n {
        PERMANENT => s.serialize_str("permanent"),
        n => match i64::try_from(n) {
            Ok(n) => s.serialize_i64(n),
            Err(_) => s.collect_str(&n),
        },
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawPacketAcl {
    rule: crate::management::Identifier<RuleId>,
    priority: u16,
    src: PacketSelector,
    dst: PacketSelector,
    proto: PacketProtocol,
    src_ports: Option<PacketPorts>,
    dst_ports: Option<PacketPorts>,
    #[serde(with = "EffectName")]
    effect: Effect,
    valid_until: Option<Term>,
}

impl TryFrom<RawPacketAcl> for PacketAclSpec {
    type Error = Error;
    fn try_from(raw: RawPacketAcl) -> Result<Self> {
        let packet = Self {
            rule: raw.rule.0,
            priority: raw.priority,
            src: raw.src,
            dst: raw.dst,
            proto: raw.proto,
            src_ports: raw.src_ports,
            dst_ports: raw.dst_ports,
            effect: raw.effect,
            valid_until: raw.valid_until.map_or(PERMANENT, |term| term.0),
        };
        packet.validate()?;
        Ok(packet)
    }
}

impl PacketAclSpec {
    /// 核对地址族、协议、端口范围和治理规则的共同约束。
    pub fn validate(&self) -> Result<()> {
        let family = |selector| match selector {
            PacketSelector::Prefix(cidr) => Some(cidr.address().is_ipv4()),
            _ => None,
        };
        let families = [family(self.src), family(self.dst)];
        if !PacketFilterRule::from(self).is_valid()
            || matches!(families, [Some(a), Some(b)] if a != b)
            || (PacketProto::from(self.proto) == PacketProto::Icmp && families.contains(&Some(false)))
            || (PacketProto::from(self.proto) == PacketProto::Icmpv6 && families.contains(&Some(true)))
        {
            return Err(Error::Decode(crate::DecodeError::InvalidValue {
                field: "packet ACL",
                reason: "invalid rule, address family or protocol combination",
            }));
        }
        Ok(())
    }
}

impl From<&PacketAclSpec> for PacketFilterRule {
    fn from(spec: &PacketAclSpec) -> Self {
        let (src_port_start, src_port_end) = spec.src_ports.map_or((0, 0), |p| (p.first, p.last));
        let (dst_port_start, dst_port_end) = spec.dst_ports.map_or((0, 0), |p| (p.first, p.last));
        Self {
            rule: spec.rule,
            priority: spec.priority,
            src: spec.src.into(),
            dst: spec.dst.into(),
            proto: spec.proto.into(),
            src_port_start,
            src_port_end,
            dst_port_start,
            dst_port_end,
            effect: spec.effect,
            valid_until: spec.valid_until,
        }
    }
}

impl From<&PacketFilterRule> for PacketAclSpec {
    fn from(rule: &PacketFilterRule) -> Self {
        let ports = |first, last| (first != 0).then_some(PacketPorts { first, last });
        Self {
            rule: rule.rule,
            priority: rule.priority,
            src: rule.src.into(),
            dst: rule.dst.into(),
            proto: rule.proto.into(),
            src_ports: ports(rule.src_port_start, rule.src_port_end),
            dst_ports: ports(rule.dst_port_start, rule.dst_port_end),
            effect: rule.effect,
            valid_until: rule.valid_until,
        }
    }
}

fn validate_packets(specs: &[PacketAclSpec]) -> Result<()> {
    let mut ids = std::collections::BTreeSet::new();
    for spec in specs {
        spec.validate()?;
        if !ids.insert(spec.rule) {
            return Err(Error::Decode(crate::DecodeError::InvalidValue {
                field: "packet ACL rules",
                reason: "duplicate rule identifier",
            }));
        }
    }
    Ok(())
}

/// 按优先级和规则 ID 排序报文 ACL。
pub fn sort_packets(specs: &mut [PacketAclSpec]) {
    specs.sort_unstable_by_key(|spec| (spec.priority, spec.rule));
}

pub fn read_declarations(view: &Declarations<'_>, network: NetworkId, epoch: u64) -> Result<NetworkConfig> {
    if network != view.network() || epoch != view.epoch() {
        return Err(Error::Invalid("NETWORK_CONFIG_CONTEXT_MISMATCH"));
    }
    if view.node_default().is_none() && view.members().any(|member| member.group.is_some()) {
        return Err(GovernanceError::LegacyGroupsRequireMigration.into());
    }
    let mut packet_acl: Vec<_> = view.packet_rules().map(|(r, _)| PacketAclSpec::from(r)).collect();
    sort_packets(&mut packet_acl);
    Ok(NetworkConfig {
        policies: PolicySet::read(view)?,
        clear: BTreeSet::new(),
        network,
        epoch,
        realm: None,
        name: None,
        description: None,
        node_default: view.node_default(),
        dns_domain: view.dns_domain().map(str::to_owned),
        node_names: view.node_names().clone(),
        service_names: view.service_names().clone(),
        dns_aliases: view.dns_aliases().clone(),
        members: view
            .members()
            .map(|m| {
                let mut member = m.clone();
                // 已迁移的组号不再参与授权，也不属于声明格式。
                member.group = None;
                (member.node, member)
            })
            .collect(),
        acl: view.rules().map(|(r, _)| (r.rule, r.clone())).collect(),
        packet_acl,
        ip_pools: view.pools().map(|p| (p.pool, p.clone())).collect(),
        ip_reservations: view
            .claims()
            .filter(|c| c.kind == AddressClaimKind::Static)
            .map(|c| (c.claim, c.clone()))
            .collect(),
        guest_addresses: view.guest_addresses().map(|g| (g.claim, g.clone())).collect(),
        guest_policies: view.guest_policies().map(|p| (p.resource, p.clone())).collect(),
        connectivity_policies: view.connectivity_policies().map(|p| (p.node, p.clone())).collect(),
    })
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NetworkPlan {
    /// Unsigned items in dependency order. A `RemoveAclRule` also needs its `expected` OpId
    /// in the signed proposal's parent list. Authority, time and state are rechecked at commit.
    pub actions: Vec<Action>,
    pub summary: NetworkPlanSummary,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct NetworkPlanSummary {
    pub to_add: Vec<PlanEntry>,
    pub to_update: Vec<PlanEntry>,
    pub to_remove: Vec<PlanEntry>,
    pub unchanged: Vec<PlanEntry>,
    /// 与 actions 按索引一一对应，移除项保留原方向和影响。
    pub preview: Vec<String>,
    pub packet_acl_specs: Vec<PacketAclSpec>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct PlanEntry {
    pub section: &'static str,
    pub id: String,
}

#[derive(Default)]
struct Delta {
    removals: Vec<Action>,
    upserts: Vec<Action>,
}

// 节点与服务共享名称空间。先释放将被其他对象占用的旧名，再写新名，允许交换名称。
fn diff_names<const N: usize>(
    section: &'static str,
    desired: &BTreeMap<[u8; N], String>,
    current: &BTreeMap<[u8; N], String>,
    summary: &mut NetworkPlanSummary,
    labels: &BTreeSet<&String>,
    set: impl Fn([u8; N], Option<String>) -> Action,
) -> Delta {
    let mut delta = Delta::default();
    let entry = |id: &[u8; N]| PlanEntry { section, id: hex(id) };
    for (id, old) in current {
        match desired.get(id) {
            Some(name) if name == old => {
                summary.unchanged.push(entry(id));
                continue;
            }
            Some(_) => {
                summary.to_update.push(entry(id));
                if !labels.contains(old) {
                    continue;
                }
            }
            None => summary.to_remove.push(entry(id)),
        }
        delta.removals.push(set(*id, None));
    }
    for (id, name) in desired {
        if current.get(id) == Some(name) {
            continue;
        }
        if !current.contains_key(id) {
            summary.to_add.push(entry(id));
        }
        delta.upserts.push(set(*id, Some(name.clone())));
    }
    delta
}

fn diff<K: Ord + AsRef<[u8]>, T: PartialEq + Clone>(
    section: &'static str,
    desired: &BTreeMap<K, T>,
    current: &BTreeMap<K, T>,
    summary: &mut NetworkPlanSummary,
    upsert: impl Fn(T) -> Action,
    remove: impl Fn(&K, &T) -> Option<Action>,
) -> Delta {
    let mut delta = Delta::default();
    let entry = |id: &K| PlanEntry {
        section,
        id: hex(id.as_ref()),
    };
    for (id, row) in desired {
        let bucket = match current.get(id) {
            Some(old) if row == old => {
                summary.unchanged.push(entry(id));
                continue;
            }
            Some(_) => &mut summary.to_update,
            None => &mut summary.to_add,
        };
        bucket.push(entry(id));
        delta.upserts.push(upsert(row.clone()));
    }
    for (id, row) in current {
        if !desired.contains_key(id) {
            if let Some(action) = remove(id, row) {
                summary.to_remove.push(entry(id));
                delta.removals.push(action);
            } else {
                summary.unchanged.push(entry(id));
            }
        }
    }
    delta
}

/// 只比较提交后的治理声明，省略的集合和运行时地址不参与变更。
pub fn plan_network_changes(desired: &NetworkConfig, current: &State) -> Result<NetworkPlan> {
    let view = current.declarations()?;
    let current = read_declarations(&view, desired.network, desired.epoch)?;
    let rule_versions = view.rules().map(|(r, op)| (r.rule, op)).collect();
    let packet_versions = view.packet_rules().map(|(r, op)| (r.rule, op)).collect();
    plan_network_declarations(desired, &current, &rule_versions, &packet_versions)
}

/// Compare an exported committed view with the desired declarations. The caller must obtain
/// both rule version maps from the same committed head as `current`.
pub fn plan_network_declarations(
    desired: &NetworkConfig,
    current: &NetworkConfig,
    rule_versions: &BTreeMap<RuleId, OpId>,
    packet_versions: &BTreeMap<RuleId, OpId>,
) -> Result<NetworkPlan> {
    desired.validate()?;
    if current.node_default.is_none() && current.members.values().any(|member| member.group.is_some()) {
        return Err(GovernanceError::LegacyGroupsRequireMigration.into());
    }
    // 已迁移网络的历史组号不参与授权，比较时不产生清组操作。
    let mut current = current.clone();
    if current.node_default.is_some() {
        for member in current.members.values_mut() {
            member.group = None;
        }
    }
    if desired.network != current.network
        || desired.epoch != current.epoch
        || desired.policies.root.is_some_and(|r| current.policies.root != Some(r))
        || matches!((desired.realm, current.realm), (Some(a), Some(b)) if a != b)
    {
        return Err(Error::Invalid("NETWORK_CONFIG_CONTEXT_MISMATCH"));
    }
    if current.policies.root.is_none()
        && (!desired.policies.complete.is_empty()
            || desired.policies.actions().next().is_some()
            || desired
                .clear
                .iter()
                .any(|s| s.starts_with("peering_") || matches!(*s, "firewall" | "path_policies")))
    {
        return Err(Error::Invalid("NETWORK_CONFIG_INCOMPLETE_EXPORT"));
    }
    let mut effective = desired.clone();
    let mut managed = BTreeSet::new();
    macro_rules! inherit {
        ($($field:ident),*) => {$(
            if desired.$field.is_empty() && !desired.clear.contains(stringify!($field)) {
                effective.$field.clone_from(&current.$field);
            } else {
                managed.insert(stringify!($field));
            }
        )*};
    }
    inherit!(
        node_names,
        service_names,
        dns_aliases,
        members,
        acl,
        packet_acl,
        ip_pools,
        ip_reservations,
        guest_addresses,
        guest_policies,
        connectivity_policies
    );
    let manages_declarations = desired.node_default.is_some()
        || desired.dns_domain.is_some()
        || managed.iter().any(|s| !matches!(*s, "acl" | "packet_acl"));
    if manages_declarations && desired.policies.has_baseline() {
        if !desired.policies.declaration_versions {
            return Err(Error::Invalid("NETWORK_CONFIG_INCOMPLETE_EXPORT"));
        }
        let baseline = &desired.policies.versions;
        let live = &current.policies.versions;
        let changed = |key: &str| baseline.get(key) != live.get(key);
        // 完整集合同时检查导出后新增和消失的键。地址池不支持删除，只约束列出的池。
        let managed_key = |key: &str| match key.split_once(':') {
            Some(("acl" | "packet_acl" | "ip_pools", _)) => false,
            Some((section, _)) => managed.contains(section),
            None => false,
        };
        if desired.node_default.is_some() && changed("node_default")
            || desired.dns_domain.is_some() && changed("dns_domain")
            || desired.ip_pools.keys().any(|id| changed(&format!("ip_pools:{id}")))
            || baseline
                .keys()
                .chain(live.keys())
                .any(|key| managed_key(key) && changed(key))
        {
            return Err(Error::Invalid("NETWORK_CONFIG_STALE_POLICY"));
        }
    }
    if effective.node_names.keys().any(|node| {
        !effective.members.contains_key(node)
            && !effective.guest_addresses.values().any(|guest| {
                crate::identity::node_id(&guest.guest_public) == *node
                    || crate::identity::guest_id(effective.network, &guest.guest_public) == *node
            })
    }) {
        return Err(GovernanceError::UnknownMember.into());
    }
    effective.validate()?;
    let desired = &effective;
    if managed.contains("acl") && current.acl.keys().any(|rule| !rule_versions.contains_key(rule))
        || managed.contains("packet_acl")
            && current
                .packet_acl
                .iter()
                .any(|rule| !packet_versions.contains_key(&rule.rule))
    {
        return Err(Error::Invalid("NETWORK_CONFIG_RULE_VERSION_MISSING"));
    }
    for (section, versions) in [("acl", rule_versions), ("packet_acl", packet_versions)] {
        if managed.contains(section) {
            desired.policies.check_rule_versions(section, versions)?;
        }
    }
    let mut summary = NetworkPlanSummary {
        packet_acl_specs: if managed.contains("packet_acl") {
            desired.packet_acl.clone()
        } else {
            Vec::new()
        },
        ..Default::default()
    };
    sort_packets(&mut summary.packet_acl_specs);
    let mut default_restrict = Vec::new();
    let mut default_grant = Vec::new();
    if let Some(effect) = desired.node_default {
        let entry = PlanEntry {
            section: "node_default",
            id: "node_default".into(),
        };
        if current.node_default == Some(effect) {
            summary.unchanged.push(entry);
        } else {
            if current.node_default.is_some() {
                summary.to_update.push(entry);
            } else {
                summary.to_add.push(entry);
            }
            let actions = match effect {
                Effect::Deny => &mut default_restrict,
                Effect::Allow => &mut default_grant,
            };
            actions.push(Action::SetNodeDefault(effect));
        }
    }
    let mut domain = Vec::new();
    if let Some(name) = &desired.dns_domain {
        let entry = PlanEntry {
            section: "dns_domain",
            id: "dns_domain".into(),
        };
        if current.dns_domain.as_ref() == Some(name) {
            summary.unchanged.push(entry);
        } else {
            if current.dns_domain.is_some() {
                summary.to_update.push(entry);
            } else {
                summary.to_add.push(entry);
            }
            domain.push(Action::SetDnsDomain(name.clone()));
        }
    }
    let labels: BTreeSet<_> = desired
        .node_names
        .values()
        .chain(desired.service_names.values())
        .chain(desired.dns_aliases.keys())
        .collect();
    let nodes = diff_names(
        "node_names",
        &desired.node_names,
        &current.node_names,
        &mut summary,
        &labels,
        |node, name| Action::SetNodeName { node, name },
    );
    let services = diff_names(
        "service_names",
        &desired.service_names,
        &current.service_names,
        &mut summary,
        &labels,
        |service, name| Action::SetServiceName { service, name },
    );
    let mut aliases = Delta::default();
    for (name, target) in &current.dns_aliases {
        let entry = PlanEntry {
            section: "dns_aliases",
            id: name.clone(),
        };
        match desired.dns_aliases.get(name) {
            Some(next) if next == target => summary.unchanged.push(entry),
            Some(_) => {
                summary.to_update.push(entry);
                aliases.removals.push(Action::SetDnsAlias {
                    name: name.clone(),
                    target: None,
                });
            }
            None => {
                summary.to_remove.push(entry);
                aliases.removals.push(Action::SetDnsAlias {
                    name: name.clone(),
                    target: None,
                });
            }
        }
    }
    for (name, target) in &desired.dns_aliases {
        if current.dns_aliases.get(name) != Some(target) {
            if !current.dns_aliases.contains_key(name) {
                summary.to_add.push(PlanEntry {
                    section: "dns_aliases",
                    id: name.clone(),
                });
            }
            aliases.upserts.push(Action::SetDnsAlias {
                name: name.clone(),
                target: Some(target.clone()),
            });
        }
    }
    let members = diff(
        "members",
        &desired.members,
        &current.members,
        &mut summary,
        Action::AddMember,
        |node, _| Some(Action::RemoveMember(RemoveMember { node: *node })),
    );
    let acl = diff(
        "acl",
        &desired.acl,
        &current.acl,
        &mut summary,
        Action::PutAclRule,
        |rule, _| {
            Some(Action::RemoveAclRule(RemoveAclRule {
                rule: *rule,
                expected: rule_versions[rule],
            }))
        },
    );
    let by_rule = |rules: &[PacketAclSpec]| -> BTreeMap<_, _> {
        rules
            .iter()
            .map(|spec| (spec.rule, PacketFilterRule::from(spec)))
            .collect()
    };
    let packets = diff(
        "packet_acl",
        &by_rule(&desired.packet_acl),
        &by_rule(&current.packet_acl),
        &mut summary,
        Action::PutPacketAclRule,
        |rule, _| {
            Some(Action::RemovePacketAclRule(RemovePacketAclRule {
                rule: *rule,
                expected: packet_versions[rule],
            }))
        },
    );
    let pools = diff(
        "ip_pools",
        &desired.ip_pools,
        &current.ip_pools,
        &mut summary,
        Action::SetIpPool,
        |_, _| None,
    );
    let static_reservations = |rows: &BTreeMap<AddressClaimId, ReserveAddress>| {
        rows.iter()
            .filter(|(_, claim)| claim.kind == AddressClaimKind::Static)
            .map(|(id, claim)| (*id, claim.clone()))
            .collect::<BTreeMap<_, _>>()
    };
    let desired_reservations = static_reservations(&desired.ip_reservations);
    let current_reservations = static_reservations(&current.ip_reservations);
    let reservations = diff(
        "ip_reservations",
        &desired_reservations,
        &current_reservations,
        &mut summary,
        Action::ReserveAddress,
        |claim, _| Some(Action::ReleaseAddress(ReleaseAddress { claim: *claim })),
    );
    let guest_addresses = diff(
        "guest_addresses",
        &desired.guest_addresses,
        &current.guest_addresses,
        &mut summary,
        Action::SetGuestAddress,
        |claim, _| Some(Action::ReleaseAddress(ReleaseAddress { claim: *claim })),
    );
    let guests = diff(
        "guest_policies",
        &desired.guest_policies,
        &current.guest_policies,
        &mut summary,
        Action::SetGuestPolicy,
        |resource, policy| {
            policy.enabled.then_some(Action::SetGuestPolicy(SetGuestPolicy {
                resource: *resource,
                enabled: false,
                max_lease_secs: 0,
            }))
        },
    );
    let connectivity = diff(
        "connectivity_policies",
        &desired.connectivity_policies,
        &current.connectivity_policies,
        &mut summary,
        Action::SetConnectivityPolicy,
        |node, policy| {
            (policy.mapping_allow || policy.dht_allow != DhtMode::Off).then_some(Action::SetConnectivityPolicy(
                SetConnectivityPolicy {
                    node: *node,
                    mapping_allow: false,
                    dht_allow: DhtMode::Off,
                },
            ))
        },
    );
    for action in &reservations.upserts {
        let Action::ReserveAddress(claim) = action else {
            unreachable!("reservation delta")
        };
        let pool = desired
            .ip_pools
            .get(&claim.pool)
            .or_else(|| current.ip_pools.get(&claim.pool))
            .ok_or(Error::ManagementState(crate::ManagementStateError::UnknownPool))?;
        if !desired.members.contains_key(&claim.node) {
            return Err(Error::Governance(GovernanceError::UnknownMember));
        }
        if claim.realm != pool.realm || !Cidr::new(pool.address, pool.prefix_len)?.contains(claim.address) {
            return Err(Error::Decode(crate::DecodeError::InvalidValue {
                field: "address reservation",
                reason: "realm or address does not match pool",
            }));
        }
    }
    for action in &guest_addresses.upserts {
        let Action::SetGuestAddress(guest) = action else {
            unreachable!("guest address delta")
        };
        let pool = desired
            .ip_pools
            .get(&guest.pool)
            .or_else(|| current.ip_pools.get(&guest.pool))
            .ok_or(Error::ManagementState(crate::ManagementStateError::UnknownPool))?;
        if pool.kind != PoolKind::Guest {
            return Err(Error::Governance(GovernanceError::ScopeForbidden));
        }
        if guest.realm != pool.realm {
            return Err(Error::ManagementState(crate::ManagementStateError::RealmMismatch));
        }
        if let Some(address) = guest.guest_address
            && {
                let cidr = crate::ipam::validate_pool(pool.address, pool.prefix_len)?;
                !cidr.contains(address) || !cidr.usable(address)
            }
        {
            return Err(Error::Decode(crate::DecodeError::InvalidValue {
                field: "guest address",
                reason: "realm or address does not match usable pool",
            }));
        }
        let node = crate::identity::node_id(&guest.guest_public);
        if desired.members.contains_key(&node) || current.members.contains_key(&node) {
            return Err(Error::Governance(GovernanceError::GuestIdentityConflict));
        }
    }
    // 拒绝策略先于放宽策略提交，避免规则替换时暂时扩大权限。
    let (acl_denies, acl_allows): (Vec<_>, Vec<_>) = acl
        .upserts
        .into_iter()
        .partition(|action| matches!(action, Action::PutAclRule(rule) if rule.effect == Effect::Deny));
    let (acl_restrict_removals, acl_grant_removals): (Vec<_>, Vec<_>) = acl.removals.into_iter().partition(
        |action| matches!(action, Action::RemoveAclRule(remove) if current.acl[&remove.rule].effect == Effect::Allow),
    );
    summary
        .unchanged
        .retain(|e| managed.contains(e.section) || matches!(e.section, "node_default" | "dns_domain"));
    let policies = policies::plan(desired, &current, &mut summary)?;
    let (packet_denies, packet_allows): (Vec<_>, Vec<_>) = packets
        .upserts
        .into_iter()
        .partition(|a| matches!(a,Action::PutPacketAclRule(r) if r.effect==Effect::Deny));
    let (revoke,relax):(Vec<_>,Vec<_>)=packets.removals.into_iter().partition(|a|matches!(a,Action::RemovePacketAclRule(r) if current.packet_acl.iter().any(|p| p.rule==r.rule && p.effect==Effect::Allow)));
    let actions: Vec<_> = [
        policies.restrict,
        default_restrict,
        aliases.removals,
        nodes.removals,
        services.removals,
        reservations.removals,
        guest_addresses.removals,
        guests.removals,
        connectivity.removals,
        members.removals,
        acl_denies,
        acl_restrict_removals,
        revoke,
        packet_denies,
        relax,
        members.upserts,
        acl_grant_removals,
        acl_allows,
        packet_allows,
        policies.relations,
        policies.grant,
        policies.activate,
        default_grant,
        pools.upserts,
        reservations.upserts,
        guest_addresses.upserts,
        guests.upserts,
        connectivity.upserts,
        domain,
        nodes.upserts,
        services.upserts,
        aliases.upserts,
    ]
    .into_iter()
    .flatten()
    .collect();
    summary.preview = preview::describe(&actions, desired, &current);
    Ok(NetworkPlan { actions, summary })
}
