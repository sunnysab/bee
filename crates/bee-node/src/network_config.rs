//! Declarative network settings. Parsing, export and planning are read-only; only signed,
//! root-confirmed governance commits synchronize changes. Host settings belong in `node.toml`.

use bee_core::{Error, NetworkId, Result, management::*, prefix::Prefix};
use serde::{Deserialize, Serialize, de};
use sha2::{Digest, Sha256};
use std::{collections::BTreeMap, fmt, net::IpAddr, str::FromStr};
use toml_edit::{ArrayOfTables, DocumentMut, Item, Table, value};

const BAD: Error = Error::Invalid("BAD_NETWORK_CONFIG");

/// A network-wide declaration, normalized and indexed by governance identifier.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NetworkConfig {
    pub network: NetworkId,
    pub epoch: u64,
    pub realm: Option<RealmId>,
    /// Document metadata only; the name is neither diffed nor stored on the governance chain.
    pub name: Option<String>,
    pub description: Option<String>,
    /// 仅供离线签发时选择组号，运行时只读取签名成员声明。
    pub default_group: Option<std::num::NonZeroU32>,
    pub members: BTreeMap<bee_core::NodeId, AddMember>,
    pub acl: BTreeMap<RuleId, PutAclRule>,
    pub packet_acl: Vec<PacketAclSpec>,
    pub ip_pools: BTreeMap<PoolId, SetIpPool>,
    pub ip_reservations: BTreeMap<AddressClaimId, ReserveAddress>,
    pub guest_policies: BTreeMap<ResourceId, SetGuestPolicy>,
    pub connectivity_policies: BTreeMap<bee_core::NodeId, SetConnectivityPolicy>,
}

impl NetworkConfig {
    /// TOML 的标识符使用十六进制，还有字段名和注释，给 4 MiB 快照材料预留展开空间。
    pub const MAX_BYTES: usize = 8 * 1024 * 1024;

    /// Parse strict UTF-8 TOML. Diagnostics do not echo the document or its values.
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > Self::MAX_BYTES {
            return Err(Error::Invalid("NETWORK_CONFIG_TOO_LARGE"));
        }
        let text =
            std::str::from_utf8(bytes).map_err(|_| Error::Invalid("BAD_NETWORK_CONFIG_TOML"))?;
        // Keep the immutable document for deserialization so TOML is only parsed once.
        let doc = text.parse::<toml_edit::Document<_>>().map_err(|error| {
            let message = error.message();
            if message.contains("duplicate key")
                || message.starts_with("cannot extend value of type ")
            {
                Error::Invalid("DUPLICATE_NETWORK_CONFIG_KEY")
            } else {
                Error::Invalid("BAD_NETWORK_CONFIG_TOML")
            }
        })?;
        let raw: RawNetwork = toml_edit::de::from_document(doc).map_err(|error| {
            if unknown_field(error.message()) {
                Error::Invalid("UNKNOWN_NETWORK_CONFIG_FIELD")
            } else {
                BAD
            }
        })?;
        let mut config = Self {
            network: raw.network.0,
            epoch: raw.epoch.0,
            realm: raw.realm.map(|id| id.0),
            name: raw.name,
            description: raw.description,
            default_group: raw.default_group,
            members: index(
                raw.members.into_iter().map(|m| AddMember {
                    group: m.group,
                    node: m.node.0,
                    expires: m.expires.0,
                    relay: m.relay,
                    data: m.data,
                }),
                |m| m.node,
            )?,
            acl: index(
                raw.acl
                    .into_iter()
                    .map(RawAcl::resolve)
                    .collect::<Result<Vec<_>>>()?,
                |r| r.rule,
            )?,
            packet_acl: raw.packet_acl,
            ip_pools: index(
                raw.ip_pools.into_iter().map(|p| SetIpPool {
                    pool: p.pool.0,
                    realm: p.realm.0,
                    address: p.cidr.address(),
                    prefix_len: p.cidr.prefix_len(),
                    kind: p.kind,
                    lease_secs: p.lease_secs,
                }),
                |p| p.pool,
            )?,
            ip_reservations: index(
                raw.ip_reservations.into_iter().map(|c| ReserveAddress {
                    claim: c.claim.0,
                    realm: c.realm.0,
                    pool: c.pool.0,
                    node: c.node.0,
                    address: c.address,
                    kind: c.kind,
                    generation: c.generation.0,
                    valid_until: c.valid_until.0,
                }),
                |c| c.claim,
            )?,
            guest_policies: index(
                raw.guest_policies.into_iter().map(|p| SetGuestPolicy {
                    resource: p.resource.0,
                    enabled: p.enabled,
                    max_lease_secs: p.max_lease_secs,
                }),
                |p| p.resource,
            )?,
            connectivity_policies: index(
                raw.connectivity_policies
                    .into_iter()
                    .map(|p| SetConnectivityPolicy {
                        node: p.node.0,
                        mapping_allow: p.mapping_allow,
                        dht_allow: p.dht_allow,
                    }),
                |p| p.node,
            )?,
        };
        config.validate()?;
        sort_packets(&mut config.packet_acl);
        Ok(config)
    }

    fn validate(&self) -> Result<()> {
        if self.name.as_ref().is_some_and(|name| {
            name.is_empty()
                || name.len() > 64
                || name.starts_with('-')
                || !name
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
        }) {
            return Err(Error::Invalid("BAD_NETWORK_CONFIG_NAME"));
        }
        if self.network == [0; 6] || self.epoch == 0 {
            return Err(BAD);
        }
        validate_packets(&self.packet_acl)?;
        if self.members.len() > MAX_MEMBERS || !reservations_fit(self.ip_reservations.values()) {
            return Err(Error::Capacity(bee_core::CapacityError::NetworkConfig));
        }
        check_entries(&self.members, |m| m.node, Action::AddMember)?;
        check_entries(&self.acl, |r| r.rule, Action::PutAclRule)?;
        check_entries(&self.ip_pools, |p| p.pool, Action::SetIpPool)?;
        check_entries(&self.ip_reservations, |c| c.claim, Action::ReserveAddress)?;
        check_entries(&self.guest_policies, |p| p.resource, Action::SetGuestPolicy)?;
        check_entries(
            &self.connectivity_policies,
            |p| p.node,
            Action::SetConnectivityPolicy,
        )
    }
}

fn index<K: Ord, T>(
    rows: impl IntoIterator<Item = T>,
    key: impl Fn(&T) -> K,
) -> Result<BTreeMap<K, T>> {
    let mut map = BTreeMap::new();
    for row in rows {
        if map.insert(key(&row), row).is_some() {
            return Err(Error::Invalid("DUPLICATE_NETWORK_CONFIG_ENTRY"));
        }
    }
    Ok(map)
}

fn check_entries<K: Eq, T: Clone>(
    rows: &BTreeMap<K, T>,
    key: impl Fn(&T) -> K,
    action: impl Fn(T) -> Action,
) -> Result<()> {
    for (id, row) in rows {
        if *id != key(row) {
            return Err(BAD);
        }
        // Reuse the core structural constraints without changing its encoding or signing.
        action(row.clone()).encode()?;
    }
    Ok(())
}

pub(crate) fn unknown_field(message: &str) -> bool {
    message.starts_with("unknown field ")
}

fn hex(bytes: &[u8]) -> String {
    use fmt::Write as _;
    let mut text = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(text, "{byte:02x}");
    }
    text
}

struct Hex<const N: usize>([u8; N]);

impl<'de, const N: usize> Deserialize<'de> for Hex<N> {
    fn deserialize<D: de::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        let bad = || de::Error::custom("invalid identifier");
        if text.len() != 2 * N || !text.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(bad());
        }
        let mut id = [0; N];
        for (i, byte) in id.iter_mut().enumerate() {
            *byte = u8::from_str_radix(&text[2 * i..2 * i + 2], 16).map_err(|_| bad())?;
        }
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

struct Unsigned(u64);
struct Term(u64);

impl<'de> Deserialize<'de> for Unsigned {
    fn deserialize<D: de::Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        NumberText::deserialize(d)?
            .number()
            .map(Self)
            .ok_or_else(|| de::Error::custom("invalid unsigned integer"))
    }
}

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

#[derive(Deserialize)]
#[serde(remote = "PoolKind", rename_all = "snake_case")]
enum PoolKindName {
    Member,
    Guest,
}

#[derive(Deserialize)]
#[serde(remote = "AddressClaimKind", rename_all = "snake_case")]
enum AddressClaimKindName {
    Static,
    Dynamic,
    Guest,
    Vip,
}

#[derive(Deserialize)]
#[serde(remote = "DhtMode", rename_all = "snake_case")]
enum DhtModeName {
    Off,
    Lookup,
    Announce,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawNetwork {
    network: Hex<6>,
    epoch: Unsigned,
    realm: Option<crate::management_rpc::Identifier<RealmId>>,
    name: Option<String>,
    description: Option<String>,
    default_group: Option<std::num::NonZeroU32>,
    #[serde(default)]
    members: Vec<RawMember>,
    #[serde(default)]
    acl: Vec<RawAcl>,
    #[serde(default)]
    packet_acl: Vec<PacketAclSpec>,
    #[serde(default)]
    ip_pools: Vec<RawPool>,
    #[serde(default)]
    ip_reservations: Vec<RawReservation>,
    #[serde(default)]
    guest_policies: Vec<RawGuest>,
    #[serde(default)]
    connectivity_policies: Vec<RawConnectivity>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawMember {
    group: Option<std::num::NonZeroU32>,
    node: Hex<32>,
    expires: Term,
    relay: bool,
    data: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawAcl {
    rule: Option<crate::management_rpc::Identifier<RuleId>>,
    id: Option<String>,
    subject: Hex<32>,
    target_node: Option<Hex<32>>,
    resource: Option<crate::management_rpc::Identifier<ResourceId>>,
    #[serde(with = "EffectName")]
    effect: Effect,
    valid_until: Term,
}

impl RawAcl {
    fn resolve(self) -> Result<PutAclRule> {
        let rule = match (self.rule, self.id) {
            (Some(rule), None) => rule.0,
            (None, Some(id))
                if (1..=128).contains(&id.len())
                    && id
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.')) =>
            {
                let mut hash = Sha256::new();
                hash.update(b"bee-network-config-rule-v1\0");
                hash.update(id.as_bytes());
                let mut bytes = [0; 16];
                bytes.copy_from_slice(&hash.finalize()[..16]);
                RuleId::try_from(bytes)?
            }
            _ => return Err(Error::Invalid("BAD_NETWORK_CONFIG_RULE_ID")),
        };
        let resource = match (self.target_node, self.resource) {
            (Some(node), None) => node_resource(&node.0),
            (None, Some(resource)) => resource.0,
            _ => return Err(Error::Invalid("BAD_NETWORK_CONFIG_ACL_TARGET")),
        };
        Ok(PutAclRule {
            rule,
            subject: self.subject.0,
            resource,
            effect: self.effect,
            valid_until: self.valid_until.0,
        })
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawPool {
    pool: crate::management_rpc::Identifier<PoolId>,
    realm: crate::management_rpc::Identifier<RealmId>,
    cidr: Cidr,
    #[serde(with = "PoolKindName")]
    kind: PoolKind,
    lease_secs: u32,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawReservation {
    claim: crate::management_rpc::Identifier<AddressClaimId>,
    realm: crate::management_rpc::Identifier<RealmId>,
    pool: crate::management_rpc::Identifier<PoolId>,
    node: Hex<32>,
    address: IpAddr,
    #[serde(with = "AddressClaimKindName")]
    kind: AddressClaimKind,
    generation: Unsigned,
    valid_until: Term,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawGuest {
    resource: crate::management_rpc::Identifier<ResourceId>,
    enabled: bool,
    max_lease_secs: u32,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawConnectivity {
    node: Hex<32>,
    mapping_allow: bool,
    #[serde(with = "DhtModeName")]
    dht_allow: DhtMode,
}

/// An IPv4 or IPv6 prefix with no host bits set.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Cidr {
    address: IpAddr,
    prefix_len: u8,
}

impl Cidr {
    pub fn new(address: IpAddr, prefix_len: u8) -> Result<Self> {
        Prefix::new(address, prefix_len).ok_or(Error::Invalid("BAD_NETWORK_CONFIG_CIDR"))?;
        Ok(Self {
            address,
            prefix_len,
        })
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
        let bad = || Error::Invalid("BAD_NETWORK_CONFIG_CIDR");
        let (address, len) = text.split_once('/').ok_or_else(bad)?;
        Self::new(
            address.parse().map_err(|_| bad())?,
            decimal(len).ok_or_else(bad)?,
        )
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
    Node(bee_core::NodeId),
    Prefix(Cidr),
}

impl From<PacketAddrMatch> for PacketSelector {
    fn from(value: PacketAddrMatch) -> Self {
        match value {
            PacketAddrMatch::Any => Self::Any,
            PacketAddrMatch::Node(node) => Self::Node(node),
            PacketAddrMatch::Cidr(address, prefix_len) => Self::Prefix(Cidr {
                address,
                prefix_len,
            }),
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
            return Hex::deserialize(de::value::StrDeserializer::<D::Error>::new(node))
                .map(|Hex(id)| Self::Node(id));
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
            return Err(Error::Invalid("BAD_PACKET_ACL_PORTS"));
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

impl<'de> Deserialize<'de> for PacketPorts {
    fn deserialize<D: de::Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        let bad = || de::Error::custom("invalid port interval");
        let (first, last) = match NumberText::deserialize(d)? {
            NumberText::Number(n) => {
                let port = u16::try_from(n).map_err(|_| bad())?;
                (port, port)
            }
            NumberText::Text(text) => {
                let (first, last) = text.split_once('-').ok_or_else(bad)?;
                (
                    decimal(first).ok_or_else(bad)?,
                    decimal(last).ok_or_else(bad)?,
                )
            }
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
    #[serde(
        serialize_with = "serialize_ports",
        skip_serializing_if = "Option::is_none"
    )]
    pub src_ports: Option<PacketPorts>,
    #[serde(
        serialize_with = "serialize_ports",
        skip_serializing_if = "Option::is_none"
    )]
    pub dst_ports: Option<PacketPorts>,
    #[serde(with = "EffectName")]
    pub effect: Effect,
    #[serde(serialize_with = "serialize_term")]
    pub valid_until: u64,
}

fn serialize_hex<S: serde::Serializer>(id: &RuleId, s: S) -> std::result::Result<S::Ok, S::Error> {
    s.collect_str(id)
}
pub(crate) fn serialize_selector<S: serde::Serializer>(
    selector: &PacketSelector,
    s: S,
) -> std::result::Result<S::Ok, S::Error> {
    s.collect_str(selector)
}
fn serialize_ports<S: serde::Serializer>(
    ports: &Option<PacketPorts>,
    s: S,
) -> std::result::Result<S::Ok, S::Error> {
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
    rule: crate::management_rpc::Identifier<RuleId>,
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
            || (PacketProto::from(self.proto) == PacketProto::Icmp
                && families.contains(&Some(false)))
            || (PacketProto::from(self.proto) == PacketProto::Icmpv6
                && families.contains(&Some(true)))
        {
            return Err(Error::Invalid("BAD_PACKET_ACL_SPEC"));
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

impl From<PacketFilterRule> for PacketAclSpec {
    fn from(rule: PacketFilterRule) -> Self {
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
    if specs.len() > MAX_PACKET_RULES {
        return Err(Error::Capacity(bee_core::CapacityError::NetworkConfig));
    }
    let mut ids = std::collections::BTreeSet::new();
    for spec in specs {
        spec.validate()?;
        if !ids.insert(spec.rule) {
            return Err(Error::Invalid("DUPLICATE_NETWORK_CONFIG_ENTRY"));
        }
    }
    Ok(())
}

pub(crate) fn sort_packets(specs: &mut [PacketAclSpec]) {
    specs.sort_unstable_by_key(|spec| (spec.priority, spec.rule));
}

struct Committed {
    config: NetworkConfig,
    rule_versions: BTreeMap<RuleId, OpId>,
    packet_versions: BTreeMap<RuleId, OpId>,
}

impl Committed {
    fn read(state: &State, network: NetworkId, epoch: u64) -> Result<Self> {
        if state.is_unavailable() {
            return Err(Error::Governance(
                bee_core::management::GovernanceError::Unavailable,
            ));
        }
        if network != state.network() || epoch != state.epoch() {
            return Err(Error::Invalid("NETWORK_CONFIG_CONTEXT_MISMATCH"));
        }
        let rules = state.rules();
        let packets = state.configured_packet_acls();
        Ok(Self {
            rule_versions: rules.iter().map(|r| (r.rule, r.op)).collect(),
            packet_versions: packets.iter().map(|(r, op)| (r.rule, *op)).collect(),
            config: NetworkConfig {
                network,
                epoch,
                realm: None,
                name: None,
                description: None,
                default_group: None,
                packet_acl: packets.into_iter().map(|(r, _)| r.into()).collect(),
                members: state
                    .configured_members()
                    .into_iter()
                    .map(|m| {
                        (
                            m.node,
                            AddMember {
                                group: m.group,
                                node: m.node,
                                expires: m.expires,
                                relay: m.relay,
                                data: m.data,
                            },
                        )
                    })
                    .collect(),
                acl: rules
                    .into_iter()
                    .map(|r| {
                        (
                            r.rule,
                            PutAclRule {
                                rule: r.rule,
                                subject: r.subject,
                                resource: r.resource,
                                effect: r.effect,
                                valid_until: r.valid_until,
                            },
                        )
                    })
                    .collect(),
                ip_pools: state
                    .pools()
                    .into_iter()
                    .map(|p| {
                        (
                            p.pool,
                            SetIpPool {
                                pool: p.pool,
                                realm: p.realm,
                                address: p.address,
                                prefix_len: p.prefix_len,
                                kind: p.kind,
                                lease_secs: p.lease_secs,
                            },
                        )
                    })
                    .collect(),
                ip_reservations: state
                    .claims()
                    .into_iter()
                    .map(|c| {
                        (
                            c.claim,
                            ReserveAddress {
                                claim: c.claim,
                                realm: c.realm,
                                pool: c.pool,
                                node: c.node,
                                address: c.address,
                                kind: c.kind,
                                generation: c.generation,
                                valid_until: c.valid_until,
                            },
                        )
                    })
                    .collect(),
                guest_policies: state
                    .guest_policies()
                    .into_iter()
                    .map(|p| {
                        (
                            p.resource,
                            SetGuestPolicy {
                                resource: p.resource,
                                enabled: p.enabled,
                                max_lease_secs: p.max_lease_secs,
                            },
                        )
                    })
                    .collect(),
                connectivity_policies: state
                    .configured_connectivity_policies()
                    .into_iter()
                    .map(|p| {
                        (
                            p.node,
                            SetConnectivityPolicy {
                                node: p.node,
                                mapping_allow: p.mapping_allow,
                                dht_allow: p.dht_allow,
                            },
                        )
                    })
                    .collect(),
            },
        })
    }
}

fn unsigned(n: u64) -> Item {
    i64::try_from(n).map_or_else(|_| value(n.to_string()), value)
}

fn term(n: u64) -> Item {
    if n == PERMANENT {
        value("permanent")
    } else {
        unsigned(n)
    }
}

fn effect_name(effect: Effect) -> &'static str {
    match effect {
        Effect::Allow => "allow",
        Effect::Deny => "deny",
    }
}

fn row<const N: usize>(fields: [(&str, Item); N]) -> Table {
    fields
        .into_iter()
        .map(|(key, val)| (key.to_owned(), val))
        .collect()
}

fn section(
    doc: &mut DocumentMut,
    key: &str,
    comment: &str,
    rows: impl IntoIterator<Item = Table>,
) -> Result<()> {
    let mut tables: ArrayOfTables = rows.into_iter().collect();
    if let Some(first) = tables.get_mut(0) {
        crate::toml_config::comment_section(first, &format!("\n{comment}"));
        doc[key] = Item::ArrayOfTables(tables);
    } else {
        doc[key] = value(toml_edit::Array::new());
        crate::toml_config::comment_field(doc.as_table_mut(), key, comment).map_err(|_| BAD)?;
    }
    Ok(())
}

/// Export committed declarations, including expired terms and inactive connectivity policies.
/// Document metadata such as the name is not stored in governance and cannot be exported.
pub fn export_network_toml(
    state: &State,
    network: NetworkId,
    epoch: u64,
    realm: Option<RealmId>,
) -> Result<String> {
    let mut c = Committed::read(state, network, epoch)?.config;
    sort_packets(&mut c.packet_acl);
    render_document(&c, network, epoch, realm)
}

/// Render declarations salvaged from a latched state into the same document as an export.
///
/// A latched chain refuses every live accessor, so [`export_network_toml`] cannot read it.
/// The bytes are identical for identical declarations; only the source view differs.
pub fn export_salvaged_toml(
    salvaged: Salvage<'_>,
    network: NetworkId,
    epoch: u64,
    realm: Option<RealmId>,
) -> Result<String> {
    let c = NetworkConfig {
        network,
        epoch,
        realm: None,
        name: None,
        description: None,
        default_group: None,
        members: salvaged
            .members()
            .into_iter()
            .map(|m| {
                (
                    m.node,
                    AddMember {
                        group: m.group,
                        node: m.node,
                        expires: m.expires,
                        relay: m.relay,
                        data: m.data,
                    },
                )
            })
            .collect(),
        acl: salvaged
            .rules()
            .into_iter()
            .map(|r| {
                (
                    r.rule,
                    PutAclRule {
                        rule: r.rule,
                        subject: r.subject,
                        resource: r.resource,
                        effect: r.effect,
                        valid_until: r.valid_until,
                    },
                )
            })
            .collect(),
        packet_acl: {
            let mut specs: Vec<PacketAclSpec> = salvaged
                .packet_rules()
                .into_iter()
                .map(|rule| rule.clone().into())
                .collect();
            sort_packets(&mut specs);
            specs
        },
        ip_pools: salvaged
            .pools()
            .into_iter()
            .map(|p| {
                (
                    p.pool,
                    SetIpPool {
                        pool: p.pool,
                        realm: p.realm,
                        address: p.address,
                        prefix_len: p.prefix_len,
                        kind: p.kind,
                        lease_secs: p.lease_secs,
                    },
                )
            })
            .collect(),
        ip_reservations: salvaged
            .claims()
            .into_iter()
            .map(|c| {
                (
                    c.claim,
                    ReserveAddress {
                        claim: c.claim,
                        realm: c.realm,
                        pool: c.pool,
                        node: c.node,
                        address: c.address,
                        kind: c.kind,
                        generation: c.generation,
                        valid_until: c.valid_until,
                    },
                )
            })
            .collect(),
        guest_policies: salvaged
            .guest_policies()
            .into_iter()
            .map(|g| {
                (
                    g.resource,
                    SetGuestPolicy {
                        resource: g.resource,
                        enabled: g.enabled,
                        max_lease_secs: g.max_lease_secs,
                    },
                )
            })
            .collect(),
        connectivity_policies: salvaged
            .connectivity_policies()
            .into_iter()
            .map(|p| {
                (
                    p.node,
                    SetConnectivityPolicy {
                        node: p.node,
                        mapping_allow: p.mapping_allow,
                        dht_allow: p.dht_allow,
                    },
                )
            })
            .collect(),
    };
    render_document(&c, network, epoch, realm)
}

fn render_document(
    c: &NetworkConfig,
    network: NetworkId,
    epoch: u64,
    realm: Option<RealmId>,
) -> Result<String> {
    let mut doc = DocumentMut::new();
    doc["network"] = value(hex(&network));
    doc["epoch"] = unsigned(epoch);
    if let Some(realm) = realm {
        doc["realm"] = value(realm.to_string());
    }
    crate::toml_config::comment_field(doc.as_table_mut(), "network",
        "Bee 网络治理声明。只有根确认的签名治理提交才会同步；此文件不会自动分发。\n监听地址、身份和票据路径、引导节点、STUN 服务器及控制套接字只写在本机 node.toml。",
    ).map_err(|_| BAD)?;
    section(
        &mut doc,
        "members",
        "成员资格、过期时间和转发／数据权限。",
        c.members.values().map(|m| {
            let mut member = row([
                ("node", value(hex(&m.node))),
                ("expires", term(m.expires)),
                ("relay", value(m.relay)),
                ("data", value(m.data)),
            ]);
            if let Some(group) = m.group {
                member["group"] = value(i64::from(group.get()));
            }
            member
        }),
    )?;
    section(
        &mut doc,
        "acl",
        "节点与资源的治理 ACL。节点目标导出为对应的资源 ID。",
        c.acl.values().map(|r| {
            row([
                ("rule", value(r.rule.to_string())),
                ("subject", value(hex(&r.subject))),
                ("resource", value(r.resource.to_string())),
                ("effect", value(effect_name(r.effect))),
                ("valid_until", term(r.valid_until)),
            ])
        }),
    )?;
    let packet_rows = c
        .packet_acl
        .iter()
        .map(|p| {
            toml_edit::ser::to_document(p)
                .map(DocumentMut::into_table)
                .map_err(|_| BAD)
        })
        .collect::<Result<Vec<_>>>()?;
    section(
        &mut doc,
        "packet_acl",
        "随治理提交同步的网络包过滤规则；本机规则只能进一步限制。",
        packet_rows,
    )?;
    section(
        &mut doc,
        "ip_pools",
        "地址池使用无主机位的网络前缀；省略既有地址池不会删除它。",
        c.ip_pools.values().map(|p| {
            row([
                ("pool", value(p.pool.to_string())),
                ("realm", value(p.realm.to_string())),
                ("cidr", value(format!("{}/{}", p.address, p.prefix_len))),
                (
                    "kind",
                    value(match p.kind {
                        PoolKind::Member => "member",
                        PoolKind::Guest => "guest",
                    }),
                ),
                ("lease_secs", value(i64::from(p.lease_secs))),
            ])
        }),
    )?;
    section(
        &mut doc,
        "ip_reservations",
        "网络地址保留记录；省略既有记录会计划释放。",
        c.ip_reservations.values().map(|c| {
            row([
                ("claim", value(c.claim.to_string())),
                ("realm", value(c.realm.to_string())),
                ("pool", value(c.pool.to_string())),
                ("node", value(hex(&c.node))),
                ("address", value(c.address.to_string())),
                (
                    "kind",
                    value(match c.kind {
                        AddressClaimKind::Static => "static",
                        AddressClaimKind::Dynamic => "dynamic",
                        AddressClaimKind::Guest => "guest",
                        AddressClaimKind::Vip => "vip",
                    }),
                ),
                ("generation", unsigned(c.generation)),
                ("valid_until", term(c.valid_until)),
            ])
        }),
    )?;
    section(
        &mut doc,
        "guest_policies",
        "按资源配置访客租约；省略既有策略会恢复为禁用。",
        c.guest_policies.values().map(|p| {
            row([
                ("resource", value(p.resource.to_string())),
                ("enabled", value(p.enabled)),
                ("max_lease_secs", value(i64::from(p.max_lease_secs))),
            ])
        }),
    )?;
    section(
        &mut doc,
        "connectivity_policies",
        "治理允许的映射和 DHT 模式；本机仍需明确启用。",
        c.connectivity_policies.values().map(|p| {
            row([
                ("node", value(hex(&p.node))),
                ("mapping_allow", value(p.mapping_allow)),
                (
                    "dht_allow",
                    value(match p.dht_allow {
                        DhtMode::Off => "off",
                        DhtMode::Lookup => "lookup",
                        DhtMode::Announce => "announce",
                    }),
                ),
            ])
        }),
    )?;
    let text = doc.to_string();
    if text.len() > NetworkConfig::MAX_BYTES {
        return Err(Error::Invalid("NETWORK_CONFIG_TOO_LARGE"));
    }
    Ok(text)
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
    pub packet_acl_specs: Vec<PacketAclSpec>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct PlanEntry {
    pub section: &'static str,
    pub id: String,
}

impl fmt::Display for NetworkPlanSummary {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(
            f,
            "{} to add, {} to update, {} to remove, {} unchanged; {} desired packet ACL rules",
            self.to_add.len(),
            self.to_update.len(),
            self.to_remove.len(),
            self.unchanged.len(),
            self.packet_acl_specs.len()
        )?;
        for (label, entries) in [
            ("add", &self.to_add),
            ("update", &self.to_update),
            ("remove", &self.to_remove),
        ] {
            for entry in entries {
                writeln!(f, "{label} {} {}", entry.section, entry.id)?;
            }
        }
        Ok(())
    }
}

#[derive(Default)]
struct Delta {
    removals: Vec<Action>,
    upserts: Vec<Action>,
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

/// Compare committed declarations, not time-filtered authorization views. Omission removes
/// members, node ACLs and reservations; it resets guest/connectivity policies to deny defaults.
/// Omitted pools are retained because there is no governance action to delete a pool.
pub fn plan_network_changes(desired: &NetworkConfig, current: &State) -> Result<NetworkPlan> {
    let Committed {
        config: current,
        rule_versions,
        packet_versions,
    } = Committed::read(current, desired.network, desired.epoch)?;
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
    if desired.network != current.network
        || desired.epoch != current.epoch
        || matches!((desired.realm, current.realm), (Some(a), Some(b)) if a != b)
    {
        return Err(Error::Invalid("NETWORK_CONFIG_CONTEXT_MISMATCH"));
    }
    if current
        .acl
        .keys()
        .any(|rule| !rule_versions.contains_key(rule))
        || current
            .packet_acl
            .iter()
            .any(|rule| !packet_versions.contains_key(&rule.rule))
    {
        return Err(Error::Invalid("NETWORK_CONFIG_RULE_VERSION_MISSING"));
    }
    let mut summary = NetworkPlanSummary {
        packet_acl_specs: desired.packet_acl.clone(),
        ..Default::default()
    };
    sort_packets(&mut summary.packet_acl_specs);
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
    let reservations = diff(
        "ip_reservations",
        &desired.ip_reservations,
        &current.ip_reservations,
        &mut summary,
        Action::ReserveAddress,
        |claim, _| Some(Action::ReleaseAddress(ReleaseAddress { claim: *claim })),
    );
    let guests = diff(
        "guest_policies",
        &desired.guest_policies,
        &current.guest_policies,
        &mut summary,
        Action::SetGuestPolicy,
        |resource, policy| {
            policy
                .enabled
                .then_some(Action::SetGuestPolicy(SetGuestPolicy {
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
            (policy.mapping_allow || policy.dht_allow != DhtMode::Off).then_some(
                Action::SetConnectivityPolicy(SetConnectivityPolicy {
                    node: *node,
                    mapping_allow: false,
                    dht_allow: DhtMode::Off,
                }),
            )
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
            .ok_or(Error::Invalid("NETWORK_CONFIG_UNKNOWN_POOL"))?;
        if !desired.members.contains_key(&claim.node) {
            return Err(Error::Invalid("NETWORK_CONFIG_UNKNOWN_MEMBER"));
        }
        if claim.realm != pool.realm
            || !Cidr::new(pool.address, pool.prefix_len)?.contains(claim.address)
        {
            return Err(Error::Invalid("NETWORK_CONFIG_RESERVATION_OUT_OF_POOL"));
        }
    }
    // 逐项提交时，先解除旧组关系，再变更规则，最后授予新组权限。
    // 两人交换组号也不能在中间状态短暂同组。
    let mut departures = Vec::new();
    let mut ungrouped = Vec::new();
    let mut grouped = Vec::new();
    for action in members.upserts {
        let Action::AddMember(member) = &action else {
            unreachable!("member delta")
        };
        let previous = current.members.get(&member.node).and_then(|m| m.group);
        if previous.is_some() && previous != member.group {
            departures.push(Action::AddMember(AddMember {
                group: None,
                ..member.clone()
            }));
            if member.group.is_none() {
                continue;
            }
        }
        if member.group.is_some() {
            grouped.push(action);
        } else {
            ungrouped.push(action);
        }
    }
    let actions = [
        reservations.removals,
        guests.removals,
        connectivity.removals,
        members.removals,
        departures,
        acl.removals,
        packets.removals,
        ungrouped,
        acl.upserts,
        packets.upserts,
        grouped,
        pools.upserts,
        reservations.upserts,
        guests.upserts,
        connectivity.upserts,
    ]
    .into_iter()
    .flatten()
    .collect();
    Ok(NetworkPlan { actions, summary })
}

#[cfg(test)]
mod tests;
