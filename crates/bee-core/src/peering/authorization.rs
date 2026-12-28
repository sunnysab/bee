//! 统一跨网 Peering 的关系、策略、凭据和双端访问判定。
//!
//! 本模块不依赖节点运行态。治理层保存关系和策略，调用方在签发或验证前
//! 核对当前治理状态、签发资格、期限和撤销水位。

use crate::identity::{self, Identity};
use crate::identity::{SubjectKind, guest_id};
use crate::management::{Effect, OpId, PERMANENT, RuleId};
use crate::routing::CidrPrefix;
use crate::{DecodeError, Error, NetworkId, NodeId, Result, RpcFailure, random};
use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::Path;

const MEMBER_SCOPE_BYTES: usize = 43;
pub const ISSUER_DELEGATION_BYTES: usize = 5 + 6 + 32 + 32 + 1 + 8 + 8 + MEMBER_SCOPE_BYTES + 64;
pub const PEERING_ACCESS_CREDENTIAL_MAX_BYTES: usize = 640;
pub const PEERING_ACCESS_MAX_TTL_SECS: u64 = 300;
pub const PEERING_REVOCATION_MAX_ENTRIES: usize = 1024;
pub const PEERING_REVOCATION_FLOOR_MAX_BYTES: usize = 6 + PEERING_REVOCATION_MAX_ENTRIES * 80 + 32;
pub const PEERING_FLOW_CAPACITY: usize = 1024;

const RELATION_DOMAIN: &[u8] = b"bee-peering-relation-id-v1\0";
const ACCESS_DOMAIN: &[u8] = b"bee-peering-access-credential-v1\0";
const DELEGATION_DOMAIN: &[u8] = b"bee-peering-issuer-delegation-v1\0";
const MEMBER_SCOPE_DOMAIN: &[u8] = b"bee-peering-member-scope-v2\0";
const REVOCATION_DOMAIN: &[u8] = b"bee-peering-revocation-v1\0";
const CREDENTIAL_MAGIC: &[u8; 4] = b"PAC1";
const ACCESS_QUERY_MAGIC: &[u8; 4] = b"PAQ1";
pub const PEERING_ACCESS_QUERY_MAX_BYTES: usize = 1024;
const DELEGATION_MAGIC: &[u8; 4] = b"PID1";
const REVOCATION_MAGIC: &[u8; 4] = b"PRV1";
const FLOOR_MAGIC: &[u8; 4] = b"PEF1";

pub const PROTOCOL_ANY: u8 = 0;
pub const PROTOCOL_ICMP: u8 = 1;
pub const PROTOCOL_TCP: u8 = 6;
pub const PROTOCOL_UDP: u8 = 17;
pub const PROTOCOL_ICMPV6: u8 = 58;

/// 稳定的网络关系标识。由双方完整网络身份与治理根派生，与网关、入口、
/// 地址和会话无关；两侧以相同顺序编码得到相同值。
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PeeringRelationId([u8; 32]);

impl PeeringRelationId {
    pub fn derive(
        first_network: NetworkId,
        first_root: &[u8; 32],
        second_network: NetworkId,
        second_root: &[u8; 32],
    ) -> Result<Self> {
        if first_network == second_network
            || first_network == [0; 6]
            || second_network == [0; 6]
            || *first_root == [0; 32]
            || *second_root == [0; 32]
            || first_root == second_root
        {
            return Err(DecodeError::InvalidValue {
                field: "peering relation",
                reason: "networks and governance roots must be nonzero and distinct",
            }
            .into());
        }
        let first = (first_network, *first_root);
        let second = (second_network, *second_root);
        let (low, high) = if first < second {
            (first, second)
        } else {
            (second, first)
        };
        let mut h = blake3::Hasher::new();
        h.update(RELATION_DOMAIN);
        h.update(&low.0);
        h.update(&low.1);
        h.update(&high.0);
        h.update(&high.1);
        let bytes = *h.finalize().as_bytes();
        if bytes == [0; 32] {
            return Err(Error::Invalid("PEERING_RELATION_ID_ZERO"));
        }
        Ok(Self(bytes))
    }

    pub fn from_bytes(bytes: [u8; 32]) -> Result<Self> {
        if bytes.iter().all(|b| *b == 0) {
            return Err(Error::Invalid("PEERING_RELATION_ID_ZERO"));
        }
        Ok(Self(bytes))
    }

    pub const fn bytes(self) -> [u8; 32] {
        self.0
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum PeeringPurpose {
    Discovery = 1,
    Access = 2,
    Relay = 3,
    Resources = 4,
}

impl PeeringPurpose {
    pub fn decode(value: u8) -> Result<Self> {
        match value {
            1 => Ok(Self::Discovery),
            2 => Ok(Self::Access),
            3 => Ok(Self::Relay),
            4 => Ok(Self::Resources),
            _ => Err(DecodeError::InvalidValue {
                field: "peering purpose",
                reason: "unknown purpose",
            }
            .into()),
        }
    }

    pub const fn name(self) -> &'static str {
        match self {
            Self::Discovery => "discovery",
            Self::Access => "access",
            Self::Relay => "relay",
            Self::Resources => "resources",
        }
    }
}

/// Peering 主体身份。Member 仍以 NodeID 表示；Guest 显式保留类别、网络、
/// 公钥和网络绑定的 GuestID，不能通过把 GuestID 填进成员字段来冒充成员。
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PeeringSubject {
    Member(NodeId),
    Guest {
        network: NetworkId,
        public: [u8; 32],
        id: NodeId,
    },
}

impl PeeringSubject {
    pub fn member(node: NodeId) -> Result<Self> {
        if node == [0; 32] {
            return Err(DecodeError::ZeroField {
                field: "peering member subject",
            }
            .into());
        }
        Ok(Self::Member(node))
    }

    pub fn guest(network: NetworkId, public: [u8; 32]) -> Result<Self> {
        if network == [0; 6] {
            return Err(DecodeError::ZeroField {
                field: "peering guest network",
            }
            .into());
        }
        if public == [0; 32] {
            return Err(DecodeError::ZeroField {
                field: "peering guest public key",
            }
            .into());
        }
        let id = guest_id(network, &public);
        if id == [0; 32] {
            return Err(DecodeError::ZeroField {
                field: "peering guest identity",
            }
            .into());
        }
        Ok(Self::Guest { network, public, id })
    }

    pub fn validate(&self) -> Result<()> {
        match self {
            Self::Member(node) if *node == [0; 32] => Err(DecodeError::ZeroField {
                field: "peering member subject",
            }
            .into()),
            Self::Member(_) => Ok(()),
            Self::Guest { network, public, id } => {
                if *network == [0; 6] {
                    return Err(DecodeError::ZeroField {
                        field: "peering guest network",
                    }
                    .into());
                }
                if *public == [0; 32] {
                    return Err(DecodeError::ZeroField {
                        field: "peering guest public key",
                    }
                    .into());
                }
                if *id != guest_id(*network, public) || *id == [0; 32] {
                    return Err(DecodeError::InvalidValue {
                        field: "peering guest identity",
                        reason: "id does not match network and public key",
                    }
                    .into());
                }
                Ok(())
            }
        }
    }

    pub const fn kind(&self) -> SubjectKind {
        match self {
            Self::Member(_) => SubjectKind::Member,
            Self::Guest { .. } => SubjectKind::Guest,
        }
    }

    pub const fn id(&self) -> NodeId {
        match self {
            Self::Member(node) => *node,
            Self::Guest { id, .. } => *id,
        }
    }

    pub const fn public(&self) -> Option<[u8; 32]> {
        match self {
            Self::Member(_) => None,
            Self::Guest { public, .. } => Some(*public),
        }
    }

    pub const fn network(&self) -> Option<NetworkId> {
        match self {
            Self::Member(_) => None,
            Self::Guest { network, .. } => Some(*network),
        }
    }

    pub const fn is_guest(&self) -> bool {
        matches!(self, Self::Guest { .. })
    }

    pub const fn is_member(&self) -> bool {
        matches!(self, Self::Member(_))
    }
}

/// 成员选择器区分固定身份和动态集合，并显式记录动态集合是否包含未来入籍成员。
/// Guest 只能被专门的 `GuestId` 选择器明确选中，不能继承成员动态规则。
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum PeeringMemberSelector {
    Fixed(NodeId),
    Dynamic {
        group: Option<u32>,
        include_future: bool,
    },
    Guest(NodeId),
    /// 明确按 Guest 类别授权本关系对端网络中的任意 Guest；不会匹配 Member。
    GuestAny,
}

impl PeeringMemberSelector {
    pub fn validate(&self) -> Result<()> {
        match self {
            Self::Fixed(node) | Self::Guest(node) if *node == [0; 32] => Err(DecodeError::InvalidValue {
                field: "peering member selector",
                reason: "fixed identity must be nonzero",
            }
            .into()),
            Self::Dynamic { group: Some(0), .. } => Err(DecodeError::InvalidValue {
                field: "peering member selector",
                reason: "group must be nonzero",
            }
            .into()),
            _ => Ok(()),
        }
    }

    /// 成员选择器只匹配 Member；Guest 选择器只匹配 Guest。
    pub fn matches(&self, member: &PeeringMemberInfo) -> bool {
        self.matches_subject(&PeeringSubject::Member(member.node), member.group, member.active)
    }

    pub fn matches_subject(&self, subject: &PeeringSubject, group: Option<u32>, active: bool) -> bool {
        if !active || subject.validate().is_err() {
            return false;
        }
        match (self, subject) {
            (Self::Fixed(node), PeeringSubject::Member(member)) => node == member,
            (Self::Dynamic { group: None, .. }, PeeringSubject::Member(_)) => true,
            (
                Self::Dynamic {
                    group: Some(wanted), ..
                },
                PeeringSubject::Member(_),
            ) => group == Some(*wanted),
            (Self::Guest(guest), PeeringSubject::Guest { id, .. }) => guest == id,
            (Self::GuestAny, PeeringSubject::Guest { .. }) => true,
            _ => false,
        }
    }

    pub fn includes_future(&self) -> bool {
        matches!(
            self,
            Self::Dynamic {
                include_future: true,
                ..
            }
        )
    }

    pub(crate) fn encode(&self, out: &mut Vec<u8>) {
        match self {
            Self::Fixed(node) => {
                out.push(1);
                out.extend(0u32.to_be_bytes());
                out.push(0);
                out.extend(node);
            }
            Self::Dynamic { group, include_future } => {
                out.push(if group.is_some() { 2 } else { 3 });
                out.extend(group.unwrap_or(0).to_be_bytes());
                out.push(u8::from(*include_future));
                out.extend([0u8; 32]);
            }
            Self::Guest(guest) => {
                out.push(4);
                out.extend(0u32.to_be_bytes());
                out.push(0);
                out.extend(guest);
            }
            Self::GuestAny => {
                out.push(5);
                out.extend(0u32.to_be_bytes());
                out.push(0);
                out.extend([0u8; 32]);
            }
        }
    }

    pub(crate) fn decode(bytes: &[u8; 38]) -> Result<Self> {
        let kind = bytes[0];
        let group = u32::from_be_bytes(bytes[1..5].try_into().expect("fixed selector width"));
        let include = bytes[5];
        let node: NodeId = bytes[6..38].try_into().expect("fixed selector width");
        let result = match (kind, group, include, node) {
            (1, 0, 0, node) => Self::Fixed(node),
            (2, group, 0 | 1, node) if group != 0 && node == [0; 32] => Self::Dynamic {
                group: Some(group),
                include_future: include == 1,
            },
            (3, 0, 0 | 1, node) if node == [0; 32] => Self::Dynamic {
                group: None,
                include_future: include == 1,
            },
            (4, 0, 0, node) => Self::Guest(node),
            (5, 0, 0, node) if node == [0; 32] => Self::GuestAny,
            _ => {
                return Err(DecodeError::InvalidValue {
                    field: "peering member selector",
                    reason: "non-canonical selector encoding",
                }
                .into());
            }
        };
        result.validate()?;
        Ok(result)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PeeringMemberInfo {
    pub node: NodeId,
    pub group: Option<u32>,
    pub active: bool,
}

/// 规则评估所需的真实主体事实。Member 仍可使用成员组；Guest 不携带成员组，
/// 只能由显式 Guest 选择器匹配。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PeeringSubjectInfo {
    pub subject: PeeringSubject,
    pub group: Option<u32>,
    pub active: bool,
}

impl PeeringSubjectInfo {
    pub fn member(node: NodeId, group: Option<u32>, active: bool) -> Self {
        Self {
            subject: PeeringSubject::Member(node),
            group,
            active,
        }
    }

    pub fn guest(subject: PeeringSubject) -> Result<Self> {
        if !subject.is_guest() {
            return Err(Error::Invalid("PEERING_SUBJECT_NOT_GUEST"));
        }
        subject.validate()?;
        Ok(Self {
            subject,
            group: None,
            active: true,
        })
    }

    pub fn from_member(member: &PeeringMemberInfo) -> Self {
        Self::member(member.node, member.group, member.active)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct PortRange {
    pub start: u16,
    pub end: u16,
}

impl PortRange {
    pub const ANY: Self = Self {
        start: u16::MIN,
        end: u16::MAX,
    };

    pub fn new(start: u16, end: u16) -> Result<Self> {
        if start > end {
            return Err(DecodeError::InvalidValue {
                field: "port range",
                reason: "start must not exceed end",
            }
            .into());
        }
        Ok(Self { start, end })
    }

    pub fn contains(self, port: u16) -> bool {
        (self.start..=self.end).contains(&port)
    }

    pub(crate) fn encode(self, out: &mut Vec<u8>) {
        out.extend(self.start.to_be_bytes());
        out.extend(self.end.to_be_bytes());
    }

    pub(crate) fn decode(bytes: [u8; 4]) -> Result<Self> {
        Self::new(
            u16::from_be_bytes([bytes[0], bytes[1]]),
            u16::from_be_bytes([bytes[2], bytes[3]]),
        )
    }
}

/// 源端口范围与目的端口范围的笛卡尔积；用于描述规则允许或拒绝的端口空间。
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct PortRect {
    pub source: PortRange,
    pub destination: PortRange,
}

impl PortRect {
    pub const ANY: Self = Self {
        source: PortRange::ANY,
        destination: PortRange::ANY,
    };

    pub fn contains(self, source_port: u16, destination_port: u16) -> bool {
        self.source.contains(source_port) && self.destination.contains(destination_port)
    }
}

fn rect_subtract(base: PortRect, cut: PortRect) -> Vec<PortRect> {
    let (bs, be) = (u32::from(base.source.start), u32::from(base.source.end));
    let (bds, bde) = (u32::from(base.destination.start), u32::from(base.destination.end));
    let (cs, ce) = (u32::from(cut.source.start), u32::from(cut.source.end));
    let (cds, cde) = (u32::from(cut.destination.start), u32::from(cut.destination.end));
    if ce < bs || cs > be || cde < bds || cds > bde {
        return vec![base];
    }
    let range = |start: u32, end: u32| PortRange {
        start: start as u16,
        end: end as u16,
    };
    let mut out = Vec::with_capacity(4);
    if bs < cs {
        out.push(PortRect {
            source: range(bs, be.min(cs - 1)),
            destination: base.destination,
        });
    }
    if ce < be {
        out.push(PortRect {
            source: range(bs.max(ce + 1), be),
            destination: base.destination,
        });
    }
    let middle_source = range(bs.max(cs), be.min(ce));
    if bds < cds {
        out.push(PortRect {
            source: middle_source,
            destination: range(bds, bde.min(cds - 1)),
        });
    }
    if cde < bde {
        out.push(PortRect {
            source: middle_source,
            destination: range(bds.max(cde + 1), bde),
        });
    }
    out
}

/// 按一侧规则语义解出某个结构匹配请求的实际有效端口集合。
///
/// 先合并所有有效 Allow 的端口矩形，再扣除所有有效 Deny 的端口矩形；Deny 优先于
/// Allow，过期规则不参与。TCP/UDP 返回可能不连续的若干矩形；其他协议只要结构匹配
/// 且没有拒绝规则就返回 `PortRect::ANY`，否则返回空集合。调用方不得把命中的单条
/// Allow 规则原样当作有效范围。
pub fn effective_access_ports<'a>(
    rules: impl IntoIterator<Item = &'a PeeringAccessRule>,
    request: &AccessRequest,
    initiator: &PeeringMemberInfo,
    target: &PeeringMemberInfo,
    now: u64,
) -> Vec<PortRect> {
    let initiator = PeeringSubjectInfo::from_member(initiator);
    let target = PeeringSubjectInfo::from_member(target);
    effective_access_ports_subject(rules, request, &initiator, &target, now)
}

pub fn effective_access_ports_subject<'a>(
    rules: impl IntoIterator<Item = &'a PeeringAccessRule>,
    request: &AccessRequest,
    initiator: &PeeringSubjectInfo,
    target: &PeeringSubjectInfo,
    now: u64,
) -> Vec<PortRect> {
    let port_protocol = matches!(request.protocol, PROTOCOL_TCP | PROTOCOL_UDP);
    let mut allows: Vec<PortRect> = Vec::new();
    let mut denies: Vec<PortRect> = Vec::new();
    for rule in rules {
        if !rule.matches_structure_without_ports_subject(request, initiator, target) {
            continue;
        }
        if rule.valid_until != PERMANENT && now >= rule.valid_until {
            continue;
        }
        let rect = if port_protocol {
            PortRect {
                source: rule.source_ports,
                destination: rule.destination_ports,
            }
        } else {
            PortRect::ANY
        };
        match rule.effect {
            Effect::Allow => allows.push(rect),
            Effect::Deny => denies.push(rect),
        }
    }
    if !port_protocol {
        return if denies.is_empty() && !allows.is_empty() {
            vec![PortRect::ANY]
        } else {
            Vec::new()
        };
    }
    let mut effective = Vec::new();
    for allow in allows {
        let mut pieces = vec![allow];
        for deny in &denies {
            pieces = pieces
                .into_iter()
                .flat_map(|piece| rect_subtract(piece, *deny))
                .collect();
            if pieces.is_empty() {
                break;
            }
        }
        effective.extend(pieces);
    }
    effective
}

/// 在有效集合中选择包含请求端口的可签发范围；优先选择面积最大的矩形。
/// 没有安全子范围时返回 `None`，不得截断例外或扩大到集合之外。
pub fn select_effective_ports(effective: &[PortRect], source_port: u16, destination_port: u16) -> Option<PortRect> {
    effective
        .iter()
        .copied()
        .filter(|rect| rect.contains(source_port, destination_port))
        .max_by_key(|rect| {
            let source = u64::from(rect.source.end) - u64::from(rect.source.start) + 1;
            let destination = u64::from(rect.destination.end) - u64::from(rect.destination.start) + 1;
            source.saturating_mul(destination)
        })
}

/// 两个端口矩形的交集；任一边为空时返回 `None`。
pub fn intersect_port_rects(first: PortRect, second: PortRect) -> Option<PortRect> {
    let source_start = first.source.start.max(second.source.start);
    let source_end = first.source.end.min(second.source.end);
    let destination_start = first.destination.start.max(second.destination.start);
    let destination_end = first.destination.end.min(second.destination.end);
    (source_start <= source_end && destination_start <= destination_end).then_some(PortRect {
        source: PortRange {
            start: source_start,
            end: source_end,
        },
        destination: PortRange {
            start: destination_start,
            end: destination_end,
        },
    })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum AccessDirection {
    /// 本地主体向远端目标发起新连接。
    LocalToRemote = 1,
    /// 远端主体向本地目标发起新连接。
    RemoteToLocal = 2,
}

impl AccessDirection {
    pub fn decode(value: u8) -> Result<Self> {
        match value {
            1 => Ok(Self::LocalToRemote),
            2 => Ok(Self::RemoteToLocal),
            _ => Err(DecodeError::InvalidValue {
                field: "peering access direction",
                reason: "unknown direction",
            }
            .into()),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct AccessRequest {
    pub relation: PeeringRelationId,
    pub direction: AccessDirection,
    pub initiator: NodeId,
    pub target: NodeId,
    pub initiator_address: IpAddr,
    pub target_address: IpAddr,
    pub protocol: u8,
    pub source_port: u16,
    pub destination_port: u16,
}

impl AccessRequest {
    pub fn validate(&self) -> Result<()> {
        if self.initiator == [0; 32]
            || self.target == [0; 32]
            || self.initiator == self.target
            || self.initiator_address.is_ipv4() != self.target_address.is_ipv4()
            || !valid_ip(self.initiator_address)
            || !valid_ip(self.target_address)
            || !matches!(
                self.protocol,
                PROTOCOL_ANY | PROTOCOL_ICMP | PROTOCOL_TCP | PROTOCOL_UDP | PROTOCOL_ICMPV6
            )
        {
            return Err(DecodeError::InvalidValue {
                field: "peering access request",
                reason: "invalid member, address family or protocol",
            }
            .into());
        }
        Ok(())
    }
}

/// 具体的访问请求，携带发起网络已经签发的 PAC1 访问凭据。
/// 查询本身无需再签名：对端以凭据签名、请求字段匹配和本侧规则独立判定。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PeeringAccessQuery {
    pub relation: PeeringRelationId,
    pub request: AccessRequest,
    pub credential: Vec<u8>,
}

impl PeeringAccessQuery {
    pub fn new(relation: PeeringRelationId, request: AccessRequest, credential: Vec<u8>) -> Result<Self> {
        if request.relation != relation || request.direction != AccessDirection::LocalToRemote {
            return Err(Error::Rpc(RpcFailure::PeeringGrantOutOfScope));
        }
        request.validate()?;
        if relation.bytes() == [0; 32]
            || credential.is_empty()
            || credential.len() > PEERING_ACCESS_CREDENTIAL_MAX_BYTES
        {
            return Err(Error::Rpc(RpcFailure::RequestTooLarge));
        }
        Ok(Self {
            relation,
            request,
            credential,
        })
    }

    fn body(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(256);
        out.extend(self.relation.bytes());
        out.push(self.request.direction as u8);
        out.extend(self.request.initiator);
        out.extend(self.request.target);
        put_ip(&mut out, self.request.initiator_address);
        put_ip(&mut out, self.request.target_address);
        out.push(self.request.protocol);
        out.extend(self.request.source_port.to_be_bytes());
        out.extend(self.request.destination_port.to_be_bytes());
        out.extend((self.credential.len() as u16).to_be_bytes());
        out.extend(&self.credential);
        out
    }

    pub fn encode(&self) -> Result<Vec<u8>> {
        if self.request.relation != self.relation || self.request.direction != AccessDirection::LocalToRemote {
            return Err(Error::Rpc(RpcFailure::PeeringGrantOutOfScope));
        }
        self.request.validate()?;
        if self.credential.is_empty() || self.credential.len() > PEERING_ACCESS_CREDENTIAL_MAX_BYTES {
            return Err(Error::Rpc(RpcFailure::RequestTooLarge));
        }
        let mut out = ACCESS_QUERY_MAGIC.to_vec();
        out.push(2);
        out.extend(self.body());
        if out.len() > PEERING_ACCESS_QUERY_MAX_BYTES {
            return Err(Error::Rpc(RpcFailure::RequestTooLarge));
        }
        Ok(out)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < 5 + 32 + 1 + 32 + 32 + 17 + 17 + 1 + 2 + 2 + 2
            || bytes.len() > PEERING_ACCESS_QUERY_MAX_BYTES
            || &bytes[..4] != ACCESS_QUERY_MAGIC
        {
            return Err(DecodeError::InvalidLength {
                field: "peering access query",
                expected: PEERING_ACCESS_QUERY_MAX_BYTES,
                actual: bytes.len(),
            }
            .into());
        }
        if bytes[4] != 2 {
            return Err(DecodeError::UnsupportedVersion(bytes[4]).into());
        }
        let mut r = Reader::new(&bytes[5..], 0)?;
        let relation = PeeringRelationId::from_bytes(r.array()?)?;
        let direction = AccessDirection::decode(r.byte()?)?;
        let initiator = r.array()?;
        let target = r.array()?;
        let initiator_address = r.ip()?;
        let target_address = r.ip()?;
        let protocol = r.byte()?;
        let source_port = u16::from_be_bytes(r.array()?);
        let destination_port = u16::from_be_bytes(r.array()?);
        let credential_len = u16::from_be_bytes(r.array()?) as usize;
        if credential_len == 0 || credential_len > PEERING_ACCESS_CREDENTIAL_MAX_BYTES {
            return Err(DecodeError::InvalidLength {
                field: "peering access query credential",
                expected: PEERING_ACCESS_CREDENTIAL_MAX_BYTES,
                actual: credential_len,
            }
            .into());
        }
        let credential = r.take(credential_len)?.to_vec();
        r.done()?;
        Self::new(
            relation,
            AccessRequest {
                relation,
                direction,
                initiator,
                target,
                initiator_address,
                target_address,
                protocol,
                source_port,
                destination_port,
            },
            credential,
        )
    }

    /// 验证嵌入的访问凭据并确认它确实约束本次请求；返回已验证凭据供对端读取主体组。
    pub fn verify_for_responder(
        &self,
        root: [u8; 32],
        expected_requester_network: NetworkId,
        expected_relation: PeeringRelationId,
        now: u64,
    ) -> Result<PeeringAccessCredential> {
        self.verify_for_responder_inner(root, expected_requester_network, expected_relation, None, now)
    }

    pub fn verify_for_responder_context(
        &self,
        root: [u8; 32],
        expected_requester_network: NetworkId,
        expected_relation: PeeringRelationId,
        local_network: NetworkId,
        now: u64,
    ) -> Result<PeeringAccessCredential> {
        self.verify_for_responder_inner(
            root,
            expected_requester_network,
            expected_relation,
            Some(local_network),
            now,
        )
    }

    fn verify_for_responder_inner(
        &self,
        root: [u8; 32],
        expected_requester_network: NetworkId,
        expected_relation: PeeringRelationId,
        local_network: Option<NetworkId>,
        now: u64,
    ) -> Result<PeeringAccessCredential> {
        if self.request.relation != self.relation
            || self.relation != expected_relation
            || self.request.direction != AccessDirection::LocalToRemote
        {
            return Err(Error::Rpc(RpcFailure::PeeringDenied));
        }
        self.request.validate()?;
        let credential = PeeringAccessCredential::decode(&self.credential)?;
        if credential.issuing_network != expected_requester_network || credential.relation != expected_relation {
            return Err(Error::Rpc(RpcFailure::PeeringDenied));
        }
        if let Some(local_network) = local_network {
            credential.verify_for_network_context(
                expected_requester_network,
                expected_relation,
                root,
                local_network,
                now,
            )?;
        } else {
            credential.verify_for_network(expected_requester_network, expected_relation, root, now)?;
        }
        // 自用证明只能以持有者自己的身份发起，目标的响应不能重放成请求。
        credential.check_member_signer(self.request.initiator)?;
        if !credential.matches_request(&self.request, now) {
            return Err(Error::Rpc(RpcFailure::PeeringDenied));
        }
        Ok(credential)
    }
}

/// 一条访问规则；同时用于本地出站和入站检查。匹配的 Deny 始终优先于 Allow。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PeeringAccessRule {
    pub rule: RuleId,
    pub relation: PeeringRelationId,
    pub direction: AccessDirection,
    pub effect: Effect,
    pub subject: PeeringMemberSelector,
    pub target: PeeringMemberSelector,
    pub source: Option<CidrPrefix>,
    pub destination: Option<CidrPrefix>,
    pub protocol: u8,
    pub source_ports: PortRange,
    pub destination_ports: PortRange,
    pub version: u64,
    pub valid_until: u64,
    pub expected_op: OpId,
}

impl PeeringAccessRule {
    pub fn validate(&self) -> Result<()> {
        self.subject.validate()?;
        self.target.validate()?;
        if self.relation.bytes() == [0; 32]
            || self.version == 0
            || self.valid_until == 0
            || !matches!(
                self.protocol,
                PROTOCOL_ANY | PROTOCOL_ICMP | PROTOCOL_TCP | PROTOCOL_UDP | PROTOCOL_ICMPV6
            )
        {
            return Err(DecodeError::InvalidValue {
                field: "peering access rule",
                reason: "invalid relation, version, expiration or protocol",
            }
            .into());
        }
        if self.subject == self.target && matches!(self.subject, PeeringMemberSelector::Fixed(node) if node == [0; 32])
        {
            return Err(DecodeError::InvalidValue {
                field: "peering access rule",
                reason: "fixed member identity must be nonzero",
            }
            .into());
        }
        if let Some(prefix) = self.source
            && (!prefix.routable() || prefix.is_default())
        {
            return Err(DecodeError::InvalidValue {
                field: "peering access source",
                reason: "prefix must be routable and not default",
            }
            .into());
        }
        if let Some(prefix) = self.destination
            && (!prefix.routable() || prefix.is_default())
        {
            return Err(DecodeError::InvalidValue {
                field: "peering access destination",
                reason: "prefix must be routable and not default",
            }
            .into());
        }
        if !matches!(self.protocol, PROTOCOL_TCP | PROTOCOL_UDP)
            && (self.source_ports != PortRange::ANY || self.destination_ports != PortRange::ANY)
        {
            return Err(DecodeError::InvalidValue {
                field: "peering access rule",
                reason: "ports are only meaningful for TCP and UDP",
            }
            .into());
        }
        if let (Some(source), Some(destination)) = (self.source, self.destination)
            && source.addr().is_ipv4() != destination.addr().is_ipv4()
        {
            return Err(DecodeError::InvalidValue {
                field: "peering access rule",
                reason: "source and destination prefixes must use the same family",
            }
            .into());
        }
        Ok(())
    }

    pub fn matches(
        &self,
        request: &AccessRequest,
        initiator: &PeeringMemberInfo,
        target: &PeeringMemberInfo,
        now: u64,
    ) -> bool {
        let initiator = PeeringSubjectInfo::from_member(initiator);
        let target = PeeringSubjectInfo::from_member(target);
        self.matches_subject(request, &initiator, &target, now)
    }

    pub fn matches_subject(
        &self,
        request: &AccessRequest,
        initiator: &PeeringSubjectInfo,
        target: &PeeringSubjectInfo,
        now: u64,
    ) -> bool {
        self.matches_structure_subject(request, initiator, target)
            && (self.valid_until == PERMANENT || now < self.valid_until)
    }

    fn matches_structure_without_ports_subject(
        &self,
        request: &AccessRequest,
        initiator: &PeeringSubjectInfo,
        target: &PeeringSubjectInfo,
    ) -> bool {
        if self.relation != request.relation || self.direction != request.direction {
            return false;
        }
        if !self
            .subject
            .matches_subject(&initiator.subject, initiator.group, initiator.active)
            || !self
                .target
                .matches_subject(&target.subject, target.group, target.active)
        {
            return false;
        }
        if self.protocol != PROTOCOL_ANY && self.protocol != request.protocol {
            return false;
        }
        if let Some(prefix) = self.source
            && !prefix.contains(request.initiator_address)
        {
            return false;
        }
        if let Some(prefix) = self.destination
            && !prefix.contains(request.target_address)
        {
            return false;
        }
        true
    }

    fn matches_structure_subject(
        &self,
        request: &AccessRequest,
        initiator: &PeeringSubjectInfo,
        target: &PeeringSubjectInfo,
    ) -> bool {
        if !self.matches_structure_without_ports_subject(request, initiator, target) {
            return false;
        }
        match request.protocol {
            PROTOCOL_TCP | PROTOCOL_UDP => {
                self.source_ports.contains(request.source_port)
                    && self.destination_ports.contains(request.destination_port)
            }
            _ => self.source_ports == PortRange::ANY && self.destination_ports == PortRange::ANY,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AccessDenyReason {
    RelationMismatch,
    NoMatchingRule,
    ExplicitDeny,
    ExpiredRule,
    InvalidRequest,
}

impl AccessDenyReason {
    pub const fn name(self) -> &'static str {
        match self {
            Self::RelationMismatch => "relation_mismatch",
            Self::NoMatchingRule => "no_matching_rule",
            Self::ExplicitDeny => "explicit_deny",
            Self::ExpiredRule => "expired_rule",
            Self::InvalidRequest => "invalid_request",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AccessDecision {
    Allowed {
        rule: RuleId,
        version: u64,
        expires: u64,
    },
    Denied {
        reason: AccessDenyReason,
        rule: Option<RuleId>,
        version: Option<u64>,
    },
}

impl AccessDecision {
    pub fn allowed(&self) -> bool {
        matches!(self, Self::Allowed { .. })
    }
}

/// 按规则语义解出有效范围：任何匹配的显式 Deny 优先；否则至少一条匹配 Allow 才允许。
/// 调用方提供当前仍有效的成员事实；过期规则不会授权，但会在没有允许项时给出明确原因。
pub fn evaluate_access<'a>(
    rules: impl IntoIterator<Item = &'a PeeringAccessRule>,
    request: &AccessRequest,
    initiator: &PeeringMemberInfo,
    target: &PeeringMemberInfo,
    now: u64,
) -> AccessDecision {
    let initiator = PeeringSubjectInfo::from_member(initiator);
    let target = PeeringSubjectInfo::from_member(target);
    evaluate_access_subject(rules, request, &initiator, &target, now)
}

pub fn evaluate_access_subject<'a>(
    rules: impl IntoIterator<Item = &'a PeeringAccessRule>,
    request: &AccessRequest,
    initiator: &PeeringSubjectInfo,
    target: &PeeringSubjectInfo,
    now: u64,
) -> AccessDecision {
    if request.validate().is_err()
        || request.initiator != initiator.subject.id()
        || request.target != target.subject.id()
    {
        return AccessDecision::Denied {
            reason: AccessDenyReason::InvalidRequest,
            rule: None,
            version: None,
        };
    }
    let mut best_allow: Option<&PeeringAccessRule> = None;
    let mut expired: Option<&PeeringAccessRule> = None;
    for rule in rules {
        if !rule.matches_structure_subject(request, initiator, target) {
            continue;
        }
        if rule.valid_until != PERMANENT && now >= rule.valid_until {
            expired.get_or_insert(rule);
            continue;
        }
        if rule.effect == Effect::Deny {
            return AccessDecision::Denied {
                reason: AccessDenyReason::ExplicitDeny,
                rule: Some(rule.rule),
                version: Some(rule.version),
            };
        }
        if best_allow.is_none_or(|current| rule.version > current.version) {
            best_allow = Some(rule);
        }
    }
    match best_allow {
        Some(rule) => AccessDecision::Allowed {
            rule: rule.rule,
            version: rule.version,
            expires: rule.valid_until,
        },
        None => match expired {
            Some(rule) => AccessDecision::Denied {
                reason: AccessDenyReason::ExpiredRule,
                rule: Some(rule.rule),
                version: Some(rule.version),
            },
            None => AccessDecision::Denied {
                reason: AccessDenyReason::NoMatchingRule,
                rule: None,
                version: None,
            },
        },
    }
}

/// 根在配置时证明成员本人可使用的地址和角色，不授权代签其他主体。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MemberScope {
    pub generation: u64,
    pub version: u64,
    pub group: Option<u32>,
    pub relay: bool,
    pub ipv4: Option<Ipv4Addr>,
    pub ipv6: Option<Ipv6Addr>,
}

impl MemberScope {
    pub fn owns(&self, address: IpAddr) -> bool {
        match address {
            IpAddr::V4(ip) => self.ipv4 == Some(ip),
            IpAddr::V6(ip) => self.ipv6 == Some(ip),
        }
    }

    fn validate(&self) -> Result<()> {
        if self.generation == 0
            || self.version == 0
            || self.group == Some(0)
            || self.ipv4.is_none() && self.ipv6.is_none()
            || self.ipv4.is_some_and(|ip| {
                ip.is_unspecified() || ip.is_loopback() || ip.is_multicast() || ip.is_broadcast() || ip.is_link_local()
            })
            || self.ipv6.is_some_and(|ip| {
                ip.is_unspecified()
                    || ip.is_loopback()
                    || ip.is_multicast()
                    || ip.is_unicast_link_local()
                    || ip.to_ipv4_mapped().is_some()
            })
        {
            return Err(Error::Rpc(RpcFailure::PeeringGrantOutOfScope));
        }
        Ok(())
    }

    fn encode(&self, out: &mut Vec<u8>) {
        out.extend(self.generation.to_be_bytes());
        out.extend(self.version.to_be_bytes());
        out.extend(self.group.unwrap_or_default().to_be_bytes());
        out.push(u8::from(self.relay));
        out.push(u8::from(self.ipv4.is_some()));
        out.extend(self.ipv4.unwrap_or(Ipv4Addr::UNSPECIFIED).octets());
        out.push(u8::from(self.ipv6.is_some()));
        out.extend(self.ipv6.unwrap_or(Ipv6Addr::UNSPECIFIED).octets());
    }

    fn decode(r: &mut Reader<'_>) -> Result<Self> {
        let generation = r.u64()?;
        let version = r.u64()?;
        let group = u32::from_be_bytes(r.array()?);
        let relay = r.byte()?;
        let has_v4 = r.byte()?;
        let ipv4 = Ipv4Addr::from(r.array::<4>()?);
        let has_v6 = r.byte()?;
        let ipv6 = Ipv6Addr::from(r.array::<16>()?);
        if relay > 1
            || has_v4 > 1
            || has_v6 > 1
            || (has_v4 == 0) != ipv4.is_unspecified()
            || (has_v6 == 0) != ipv6.is_unspecified()
        {
            return Err(Error::Rpc(RpcFailure::PeeringGrantOutOfScope));
        }
        let scope = Self {
            generation,
            version,
            group: (group != 0).then_some(group),
            relay: relay == 1,
            ipv4: (has_v4 == 1).then_some(ipv4),
            ipv6: (has_v6 == 1).then_some(ipv6),
        };
        scope.validate()?;
        Ok(scope)
    }
}

/// 统一委派证明。作用域全零表示服务委派，否则只能代表成员本人。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PeeringIssuerDelegation {
    pub network: NetworkId,
    pub relation: PeeringRelationId,
    pub issuer: [u8; 32],
    pub purposes: u8,
    pub not_before: u64,
    pub expires: u64,
    pub scope: Option<MemberScope>,
    pub signature: [u8; 64],
}

pub const DELEGATION_PURPOSE_ACCESS: u8 = 1;
pub const DELEGATION_PURPOSE_RELAY: u8 = 2;
pub const DELEGATION_PURPOSE_DISCOVERY: u8 = 4;
pub const DELEGATION_PURPOSE_MEMBER: u8 = 8;
const ALL_DELEGATION_PURPOSES: u8 =
    DELEGATION_PURPOSE_ACCESS | DELEGATION_PURPOSE_RELAY | DELEGATION_PURPOSE_DISCOVERY | DELEGATION_PURPOSE_MEMBER;

impl PeeringIssuerDelegation {
    const MEMBER_PURPOSES: u8 = DELEGATION_PURPOSE_ACCESS | DELEGATION_PURPOSE_MEMBER | DELEGATION_PURPOSE_DISCOVERY;

    pub fn sign_member(
        root: &Identity,
        network: NetworkId,
        relation: PeeringRelationId,
        issuer: [u8; 32],
        scope: MemberScope,
        not_before: u64,
        expires: u64,
    ) -> Result<Self> {
        scope.validate()?;
        if issuer == root.public() || network == [0; 6] || issuer == [0; 32] || expires <= not_before {
            return Err(Error::Rpc(RpcFailure::PeeringGrantOutOfScope));
        }
        key(&issuer)?;
        let mut value = Self::unsigned(
            network,
            relation,
            issuer,
            Self::MEMBER_PURPOSES,
            not_before,
            expires,
            [0; 64],
        );
        value.scope = Some(scope);
        value.signature = root.sign(&signing_input(MEMBER_SCOPE_DOMAIN, &value.body()));
        Ok(value)
    }
    pub fn sign(
        root: &Identity,
        network: NetworkId,
        relation: PeeringRelationId,
        issuer: [u8; 32],
        purposes: u8,
        not_before: u64,
        expires: u64,
    ) -> Result<Self> {
        if network == [0; 6] || issuer == [0; 32] || purposes == 0 || purposes & !ALL_DELEGATION_PURPOSES != 0 {
            return Err(DecodeError::InvalidValue {
                field: "peering issuer delegation",
                reason: "invalid network, issuer or purpose mask",
            }
            .into());
        }
        if expires <= not_before || (expires != PERMANENT && expires.saturating_sub(not_before) > 86_400) {
            return Err(DecodeError::InvalidValue {
                field: "peering issuer delegation",
                reason: "delegation validity must be ordered and bounded",
            }
            .into());
        }
        if issuer == root.public() {
            return Ok(Self::unsigned(
                network, relation, issuer, purposes, not_before, expires, [0; 64],
            ));
        }
        key(&issuer)?;
        let mut value = Self::unsigned(network, relation, issuer, purposes, not_before, expires, [0; 64]);
        value.signature = root.sign(&signing_input(DELEGATION_DOMAIN, &value.body()));
        Ok(value)
    }

    fn unsigned(
        network: NetworkId,
        relation: PeeringRelationId,
        issuer: [u8; 32],
        purposes: u8,
        not_before: u64,
        expires: u64,
        signature: [u8; 64],
    ) -> Self {
        Self {
            network,
            relation,
            issuer,
            purposes,
            not_before,
            expires,
            scope: None,
            signature,
        }
    }

    fn body(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(5 + 6 + 32 + 32 + 1 + 8 + 8);
        out.extend(self.network);
        out.extend(self.relation.bytes());
        out.extend(self.issuer);
        out.push(self.purposes);
        out.extend(self.not_before.to_be_bytes());
        out.extend(self.expires.to_be_bytes());
        if let Some(scope) = self.scope {
            scope.encode(&mut out);
        }
        out
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = DELEGATION_MAGIC.to_vec();
        out.push(2);
        out.extend(self.body());
        // 服务委派使用独立签名域，固定宽度的空作用域只用于传输。
        if self.scope.is_none() {
            out.extend([0; MEMBER_SCOPE_BYTES]);
        }
        out.extend(self.signature);
        out
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let expected = ISSUER_DELEGATION_BYTES;
        if bytes.len() != expected || &bytes[..4] != DELEGATION_MAGIC {
            return Err(DecodeError::InvalidLength {
                field: "peering issuer delegation",
                expected,
                actual: bytes.len(),
            }
            .into());
        }
        if bytes[4] != 2 {
            return Err(DecodeError::UnsupportedVersion(bytes[4]).into());
        }
        let mut r = Reader::new(bytes, 5)?;
        let network = r.array::<6>()?;
        let relation = PeeringRelationId::from_bytes(r.array::<32>()?)?;
        let issuer = r.array::<32>()?;
        let purposes = r.byte()?;
        let not_before = r.u64()?;
        let expires = r.u64()?;
        let raw = r.take(MEMBER_SCOPE_BYTES)?;
        let scope = if raw == [0; MEMBER_SCOPE_BYTES] {
            None
        } else {
            Some(MemberScope::decode(&mut Reader::new(raw, 0)?)?)
        };
        let signature = r.array::<64>()?;
        r.done()?;
        if network == [0; 6]
            || issuer == [0; 32]
            || purposes == 0
            || purposes & !ALL_DELEGATION_PURPOSES != 0
            || expires <= not_before
            || scope.is_some() && purposes != Self::MEMBER_PURPOSES
        {
            return Err(DecodeError::InvalidValue {
                field: "peering issuer delegation",
                reason: "invalid network, issuer, purpose or validity",
            }
            .into());
        }
        key(&issuer)?;
        Ok(Self {
            network,
            relation,
            issuer,
            purposes,
            not_before,
            expires,
            scope,
            signature,
        })
    }

    pub fn verify(
        &self,
        root: [u8; 32],
        expected_network: NetworkId,
        expected_relation: PeeringRelationId,
        purpose: u8,
        now: u64,
    ) -> Result<()> {
        if self.scope.is_some() {
            return Err(Error::Rpc(RpcFailure::PeeringGrantOutOfScope));
        }
        self.verify_scoped(root, expected_network, expected_relation, purpose, now)
    }

    /// 只验证根签名和委派本身；调用方必须另外核对具体对象与 scope 的绑定。
    pub fn verify_scoped(
        &self,
        root: [u8; 32],
        expected_network: NetworkId,
        expected_relation: PeeringRelationId,
        purpose: u8,
        now: u64,
    ) -> Result<()> {
        if let Some(scope) = self.scope {
            scope.validate()?;
            if self.issuer == root || self.purposes != Self::MEMBER_PURPOSES {
                return Err(Error::Rpc(RpcFailure::PeeringGrantOutOfScope));
            }
        }
        if self.network != expected_network
            || self.relation != expected_relation
            || self.purposes & purpose != purpose
            || !(self.not_before..=self.expires).contains(&now)
            || (self.expires != PERMANENT && now >= self.expires)
        {
            return Err(Error::Rpc(RpcFailure::PeeringDelegationExpired));
        }
        if self.issuer == root {
            return Ok(());
        }
        let domain = if self.scope.is_some() {
            MEMBER_SCOPE_DOMAIN
        } else {
            DELEGATION_DOMAIN
        };
        identity::verify_signature(&root, &signing_input(domain, &self.body()), &self.signature)
    }
}

/// 本地签发、对端再验证的访问凭据。固定绑定原主体、目标、地址、协议、关系及授权版本。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PeeringAccessCredential {
    pub relation: PeeringRelationId,
    pub issuing_network: NetworkId,
    pub subject: NodeId,
    pub target: NodeId,
    /// 真实主体类别与 Guest 公钥绑定。`subject`/`target` 保留为身份 ID 以兼容旧调用方。
    pub subject_identity: PeeringSubject,
    pub target_identity: PeeringSubject,
    pub source: IpAddr,
    pub destination: IpAddr,
    pub protocol: u8,
    pub source_ports: PortRange,
    pub destination_ports: PortRange,
    pub subject_group: Option<u32>,
    pub generation: u64,
    pub policy_version: u64,
    pub not_before: u64,
    pub expires: u64,
    pub issuer: [u8; 32],
    pub delegation: Option<PeeringIssuerDelegation>,
    pub signature: [u8; 64],
}

impl PeeringAccessCredential {
    pub fn new(
        relation: PeeringRelationId,
        issuing_network: NetworkId,
        request: &AccessRequest,
        generation: u64,
        policy_version: u64,
        not_before: u64,
        expires: u64,
    ) -> Result<Self> {
        request.validate()?;
        if issuing_network == [0; 6] || generation == 0 || policy_version == 0 || expires <= not_before {
            return Err(DecodeError::InvalidValue {
                field: "peering access credential",
                reason: "invalid network, generation, version or validity",
            }
            .into());
        }
        if expires.saturating_sub(not_before) > PEERING_ACCESS_MAX_TTL_SECS {
            return Err(DecodeError::OutOfRange {
                field: "peering access credential lifetime",
                actual: expires.saturating_sub(not_before),
            }
            .into());
        }
        if request.direction != AccessDirection::LocalToRemote {
            return Err(Error::Rpc(RpcFailure::PeeringGrantOutOfScope));
        }
        Ok(Self {
            relation,
            issuing_network,
            subject: request.initiator,
            target: request.target,
            subject_identity: PeeringSubject::Member(request.initiator),
            target_identity: PeeringSubject::Member(request.target),
            source: request.initiator_address,
            destination: request.target_address,
            protocol: request.protocol,
            source_ports: if matches!(request.protocol, PROTOCOL_TCP | PROTOCOL_UDP) {
                PortRange::new(request.source_port, request.source_port)?
            } else {
                PortRange::ANY
            },
            destination_ports: if matches!(request.protocol, PROTOCOL_TCP | PROTOCOL_UDP) {
                PortRange::new(request.destination_port, request.destination_port)?
            } else {
                PortRange::ANY
            },
            subject_group: None,
            generation,
            policy_version,
            not_before,
            expires,
            issuer: [0; 32],
            delegation: None,
            signature: [0; 64],
        })
    }

    /// 绑定真实 Member/Guest 主体身份；Guest 必须携带完整类别、网络与公钥。
    pub fn with_subjects(mut self, subject: PeeringSubject, target: PeeringSubject) -> Result<Self> {
        subject.validate()?;
        target.validate()?;
        if subject.id() != self.subject || target.id() != self.target {
            return Err(DecodeError::InvalidValue {
                field: "peering access credential",
                reason: "subject identity does not match request ids",
            }
            .into());
        }
        self.subject_identity = subject;
        self.target_identity = target;
        Ok(self)
    }

    pub fn with_ports(mut self, source: PortRange, destination: PortRange) -> Result<Self> {
        if matches!(self.protocol, PROTOCOL_TCP | PROTOCOL_UDP) {
            if source.start > source.end || destination.start > destination.end {
                return Err(DecodeError::InvalidValue {
                    field: "peering access credential ports",
                    reason: "port range is reversed",
                }
                .into());
            }
            self.source_ports = source;
            self.destination_ports = destination;
        } else if source != PortRange::ANY || destination != PortRange::ANY {
            return Err(DecodeError::InvalidValue {
                field: "peering access credential ports",
                reason: "non-TCP/UDP credentials cannot carry ports",
            }
            .into());
        }
        Ok(self)
    }

    pub fn with_subject_group(mut self, group: Option<u32>) -> Result<Self> {
        if group == Some(0) {
            return Err(DecodeError::InvalidValue {
                field: "peering access subject group",
                reason: "group must be nonzero",
            }
            .into());
        }
        self.subject_group = group;
        Ok(self)
    }

    pub fn with_delegation(mut self, delegation: PeeringIssuerDelegation) -> Result<Self> {
        if delegation.relation != self.relation
            || delegation.network != self.issuing_network
            || (self.issuer != [0; 32] && delegation.issuer != self.issuer)
        {
            return Err(Error::Rpc(RpcFailure::PeeringIssuerNotDelegated));
        }
        self.issuer = delegation.issuer;
        self.delegation = Some(delegation);
        Ok(self)
    }

    pub fn sign(mut self, issuer: &Identity) -> Result<Self> {
        let public = issuer.public();
        if self.issuer != [0; 32] && self.issuer != public {
            return Err(Error::Rpc(RpcFailure::PeeringIssuerNotDelegated));
        }
        self.issuer = public;
        self.validate()?;
        if let Some(delegation) = &self.delegation
            && delegation.issuer != public
        {
            return Err(Error::Rpc(RpcFailure::PeeringIssuerNotDelegated));
        }
        let body = self.body();
        self.signature = issuer.sign(&signing_input(ACCESS_DOMAIN, &body));
        Ok(self)
    }

    fn validate(&self) -> Result<()> {
        self.subject_identity.validate()?;
        self.target_identity.validate()?;
        if self.subject != self.subject_identity.id()
            || self.target != self.target_identity.id()
            || self.subject_identity == self.target_identity
            || self.subject_identity.is_guest() && self.subject_group.is_some()
        {
            return Err(DecodeError::InvalidValue {
                field: "peering access credential",
                reason: "identity category does not match credential fields",
            }
            .into());
        }
        if self.relation.bytes() == [0; 32]
            || self.issuing_network == [0; 6]
            || self.subject == [0; 32]
            || self.target == [0; 32]
            || self.subject == self.target
            || self.generation == 0
            || self.policy_version == 0
            || self.expires <= self.not_before
            || self.expires.saturating_sub(self.not_before) > PEERING_ACCESS_MAX_TTL_SECS
            || self.issuer == [0; 32]
            || !valid_ip(self.source)
            || !valid_ip(self.destination)
            || self.source.is_ipv4() != self.destination.is_ipv4()
            || !matches!(
                self.protocol,
                PROTOCOL_ANY | PROTOCOL_ICMP | PROTOCOL_TCP | PROTOCOL_UDP | PROTOCOL_ICMPV6
            )
            || self.source_ports.start > self.source_ports.end
            || self.destination_ports.start > self.destination_ports.end
            || !matches!(self.protocol, PROTOCOL_TCP | PROTOCOL_UDP)
                && (self.source_ports != PortRange::ANY || self.destination_ports != PortRange::ANY)
            || self.subject_group == Some(0)
        {
            return Err(DecodeError::InvalidValue {
                field: "peering access credential",
                reason: "invalid identity, address, protocol, port or validity fields",
            }
            .into());
        }
        if let Some(delegation) = &self.delegation
            && (delegation.relation != self.relation
                || delegation.network != self.issuing_network
                || delegation.issuer != self.issuer)
        {
            return Err(Error::Rpc(RpcFailure::PeeringIssuerNotDelegated));
        }
        if let Some(scope) = self.delegation.as_ref().and_then(|d| d.scope) {
            let holder = PeeringSubject::Member(identity::node_id(&self.issuer));
            let own_source =
                self.subject_identity == holder && scope.owns(self.source) && self.subject_group == scope.group;
            let own_destination = self.target_identity == holder && scope.owns(self.destination);
            if self.generation != scope.generation
                || self.policy_version != scope.version
                || !(own_source || own_destination)
            {
                return Err(Error::Rpc(RpcFailure::PeeringGrantOutOfScope));
            }
        }
        key(&self.issuer)?;
        Ok(())
    }

    fn wire_version(&self) -> u8 {
        if self.subject_identity.is_guest() || self.target_identity.is_guest() {
            2
        } else {
            1
        }
    }

    fn body(&self) -> Vec<u8> {
        if self.wire_version() == 2 {
            return self.body_v2();
        }
        let mut out = Vec::with_capacity(220);
        out.extend(self.relation.bytes());
        out.extend(self.issuing_network);
        out.extend(self.subject);
        out.extend(self.target);
        put_ip(&mut out, self.source);
        put_ip(&mut out, self.destination);
        out.push(self.protocol);
        self.source_ports.encode(&mut out);
        self.destination_ports.encode(&mut out);
        out.push(u8::from(self.subject_group.is_some()));
        if let Some(group) = self.subject_group {
            out.extend(group.to_be_bytes());
        }
        out.extend(self.generation.to_be_bytes());
        out.extend(self.policy_version.to_be_bytes());
        out.extend(self.not_before.to_be_bytes());
        out.extend(self.expires.to_be_bytes());
        out.extend(self.issuer);
        out.push(u8::from(self.delegation.is_some()));
        if let Some(delegation) = &self.delegation {
            out.extend(delegation.encode());
        }
        out
    }

    fn body_v2(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(260);
        out.extend(self.relation.bytes());
        out.extend(self.issuing_network);
        put_subject(&mut out, &self.subject_identity);
        put_subject(&mut out, &self.target_identity);
        put_ip(&mut out, self.source);
        put_ip(&mut out, self.destination);
        out.push(self.protocol);
        self.source_ports.encode(&mut out);
        self.destination_ports.encode(&mut out);
        out.push(u8::from(self.subject_group.is_some()));
        if let Some(group) = self.subject_group {
            out.extend(group.to_be_bytes());
        }
        out.extend(self.generation.to_be_bytes());
        out.extend(self.policy_version.to_be_bytes());
        out.extend(self.not_before.to_be_bytes());
        out.extend(self.expires.to_be_bytes());
        out.extend(self.issuer);
        out.push(u8::from(self.delegation.is_some()));
        if let Some(delegation) = &self.delegation {
            out.extend(delegation.encode());
        }
        out
    }

    pub fn encode(&self) -> Result<Vec<u8>> {
        self.validate()?;
        let body = self.body();
        if body.len() + 5 + 64 > PEERING_ACCESS_CREDENTIAL_MAX_BYTES {
            return Err(DecodeError::OutOfRange {
                field: "peering access credential length",
                actual: (body.len() + 69) as u64,
            }
            .into());
        }
        let mut out = CREDENTIAL_MAGIC.to_vec();
        out.push(self.wire_version());
        out.extend(body);
        out.extend(self.signature);
        Ok(out)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < 5 + 64 + 189
            || bytes.len() > PEERING_ACCESS_CREDENTIAL_MAX_BYTES
            || &bytes[..4] != CREDENTIAL_MAGIC
        {
            return Err(DecodeError::InvalidLength {
                field: "peering access credential",
                expected: PEERING_ACCESS_CREDENTIAL_MAX_BYTES,
                actual: bytes.len(),
            }
            .into());
        }
        let version = bytes[4];
        if !matches!(version, 1 | 2) {
            return Err(DecodeError::UnsupportedVersion(version).into());
        }
        let signature_at = bytes.len() - 64;
        let signature = bytes[signature_at..].try_into().expect("checked signature width");
        let mut r = Reader::new(&bytes[5..signature_at], 0)?;
        let relation = PeeringRelationId::from_bytes(r.array::<32>()?)?;
        let issuing_network = r.array::<6>()?;
        let (subject_identity, target_identity, subject, target) = if version == 1 {
            let subject: NodeId = r.array()?;
            let target: NodeId = r.array()?;
            (
                PeeringSubject::Member(subject),
                PeeringSubject::Member(target),
                subject,
                target,
            )
        } else {
            let subject = read_subject(&mut r)?;
            let target = read_subject(&mut r)?;
            if !subject.is_guest() && !target.is_guest() {
                return Err(DecodeError::InvalidValue {
                    field: "peering access credential",
                    reason: "version 2 requires a guest subject or target",
                }
                .into());
            }
            (subject, target, subject.id(), target.id())
        };
        let source = r.ip()?;
        let destination = r.ip()?;
        let protocol = r.byte()?;
        let source_ports = PortRange::decode(r.array::<4>()?)?;
        let destination_ports = PortRange::decode(r.array::<4>()?)?;
        let subject_group = match r.byte()? {
            0 => None,
            1 => Some(u32::from_be_bytes(r.array::<4>()?)),
            _ => {
                return Err(DecodeError::InvalidValue {
                    field: "peering access subject group",
                    reason: "group flag must be zero or one",
                }
                .into());
            }
        };
        let generation = r.u64()?;
        let policy_version = r.u64()?;
        let not_before = r.u64()?;
        let expires = r.u64()?;
        let issuer = r.array::<32>()?;
        let present = r.byte()?;
        let delegation = match present {
            0 => None,
            1 => Some(PeeringIssuerDelegation::decode(r.take(r.bytes.len() - r.pos)?)?),
            _ => {
                return Err(DecodeError::InvalidValue {
                    field: "peering access credential",
                    reason: "delegation flag must be zero or one",
                }
                .into());
            }
        };
        r.done()?;
        let result = Self {
            relation,
            issuing_network,
            subject,
            target,
            subject_identity,
            target_identity,
            source,
            destination,
            protocol,
            source_ports,
            destination_ports,
            subject_group,
            generation,
            policy_version,
            not_before,
            expires,
            issuer,
            delegation,
            signature,
        };
        result.validate()?;
        Ok(result)
    }

    /// 受限成员只能代表自己；凭据用于请求或响应时须按对应方向核对。
    pub fn check_member_signer(&self, expected: NodeId) -> Result<()> {
        if self.delegation.as_ref().is_some_and(|d| d.scope.is_some()) && identity::node_id(&self.issuer) != expected {
            return Err(Error::Rpc(RpcFailure::PeeringGrantOutOfScope));
        }
        Ok(())
    }
    /// 验证网络、关系、签发资格、期限和签名；撤销水位由调用方另行检查。
    pub fn verify_for_network(
        &self,
        expected_network: NetworkId,
        expected_relation: PeeringRelationId,
        root: [u8; 32],
        now: u64,
    ) -> Result<()> {
        self.validate()?;
        if self.issuing_network != expected_network
            || self.relation != expected_relation
            || !(self.not_before..self.expires).contains(&now)
        {
            return Err(Error::Rpc(RpcFailure::PeeringDenied));
        }
        key(&root)?;
        if self.issuer == root {
            // 根直接签发；不要求携带委派。
        } else {
            let delegation = self
                .delegation
                .as_ref()
                .ok_or(Error::Rpc(RpcFailure::PeeringIssuerNotDelegated))?;
            delegation.verify_scoped(
                root,
                expected_network,
                expected_relation,
                DELEGATION_PURPOSE_ACCESS,
                now,
            )?;
            if self.not_before < delegation.not_before || self.expires > delegation.expires {
                return Err(Error::Rpc(RpcFailure::PeeringDelegationExpired));
            }
        }
        let body = self.body();
        identity::verify_signature(&self.issuer, &signing_input(ACCESS_DOMAIN, &body), &self.signature)
    }

    /// 除签名验证外核对 Guest 身份只属于本关系双方网络，防止凭据把地址绑定到第三方网络。
    pub fn verify_for_network_context(
        &self,
        expected_network: NetworkId,
        expected_relation: PeeringRelationId,
        root: [u8; 32],
        local_network: NetworkId,
        now: u64,
    ) -> Result<()> {
        self.verify_for_network(expected_network, expected_relation, root, now)?;
        for subject in [&self.subject_identity, &self.target_identity] {
            if let PeeringSubject::Guest { network, .. } = subject
                && (*network != expected_network && *network != local_network)
            {
                return Err(Error::Rpc(RpcFailure::PeeringDenied));
            }
        }
        Ok(())
    }

    pub fn matches_request(&self, request: &AccessRequest, now: u64) -> bool {
        self.relation == request.relation
            && request.direction == AccessDirection::LocalToRemote
            && self.subject == request.initiator
            && self.target == request.target
            && self.source == request.initiator_address
            && self.destination == request.target_address
            && self.protocol == request.protocol
            && (self.not_before..self.expires).contains(&now)
            && match request.protocol {
                PROTOCOL_TCP | PROTOCOL_UDP => {
                    self.source_ports.contains(request.source_port)
                        && self.destination_ports.contains(request.destination_port)
                }
                _ => true,
            }
    }

    pub fn digest(&self) -> Result<[u8; 32]> {
        Ok(*blake3::hash(&self.encode()?).as_bytes())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum RevocationPurpose {
    Access = 1,
    Relay = 2,
    Relation = 3,
}

impl RevocationPurpose {
    pub fn decode(value: u8) -> Result<Self> {
        match value {
            1 => Ok(Self::Access),
            2 => Ok(Self::Relay),
            3 => Ok(Self::Relation),
            _ => Err(DecodeError::InvalidValue {
                field: "peering revocation purpose",
                reason: "unknown purpose",
            }
            .into()),
        }
    }
}

/// 根签名的持久撤销证明；推进水位后，低于该版本的凭据永久拒绝。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PeeringRevocation {
    pub relation: PeeringRelationId,
    pub network: NetworkId,
    pub purpose: RevocationPurpose,
    pub generation: u64,
    pub policy_version: u64,
    pub signature: [u8; 64],
}

impl PeeringRevocation {
    pub fn unsigned(
        relation: PeeringRelationId,
        network: NetworkId,
        purpose: RevocationPurpose,
        generation: u64,
        policy_version: u64,
    ) -> Result<Self> {
        if relation.bytes() == [0; 32] || network == [0; 6] || generation == 0 {
            return Err(DecodeError::InvalidValue {
                field: "peering revocation",
                reason: "relation, network and generation must be set",
            }
            .into());
        }
        Ok(Self {
            relation,
            network,
            purpose,
            generation,
            policy_version,
            signature: [0; 64],
        })
    }

    pub fn sign(mut self, root: &Identity) -> Result<Self> {
        let body = self.body();
        self.signature = root.sign(&signing_input(REVOCATION_DOMAIN, &body));
        Ok(self)
    }

    fn body(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(6 + 32 + 6 + 1 + 8 + 8);
        out.extend(self.network);
        out.extend(self.relation.bytes());
        out.push(self.purpose as u8);
        out.extend(self.generation.to_be_bytes());
        out.extend(self.policy_version.to_be_bytes());
        out
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = REVOCATION_MAGIC.to_vec();
        out.push(1);
        out.extend(self.body());
        out.extend(self.signature);
        out
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        const LEN: usize = 4 + 1 + 6 + 32 + 1 + 8 + 8 + 64;
        if bytes.len() != LEN || &bytes[..4] != REVOCATION_MAGIC {
            return Err(DecodeError::InvalidLength {
                field: "peering revocation",
                expected: LEN,
                actual: bytes.len(),
            }
            .into());
        }
        if bytes[4] != 1 {
            return Err(DecodeError::UnsupportedVersion(bytes[4]).into());
        }
        let mut r = Reader::new(bytes, 5)?;
        let network = r.array::<6>()?;
        let relation = PeeringRelationId::from_bytes(r.array::<32>()?)?;
        let purpose = RevocationPurpose::decode(r.byte()?)?;
        let generation = r.u64()?;
        let policy_version = r.u64()?;
        let signature = r.array::<64>()?;
        r.done()?;
        if network == [0; 6] || generation == 0 {
            return Err(DecodeError::InvalidValue {
                field: "peering revocation",
                reason: "network and generation must be nonzero",
            }
            .into());
        }
        Ok(Self {
            relation,
            network,
            purpose,
            generation,
            policy_version,
            signature,
        })
    }

    pub fn verify(
        &self,
        root: [u8; 32],
        expected_network: NetworkId,
        expected_relation: PeeringRelationId,
    ) -> Result<()> {
        if self.network != expected_network || self.relation != expected_relation || self.generation == 0 {
            return Err(Error::Rpc(RpcFailure::PeeringRevoked));
        }
        identity::verify_signature(&root, &signing_input(REVOCATION_DOMAIN, &self.body()), &self.signature)
    }

    pub fn key(&self) -> [u8; 32] {
        let mut h = blake3::Hasher::new();
        h.update(b"bee-peering-revocation-key-v1\0");
        h.update(&self.network);
        h.update(&self.relation.bytes());
        h.update(&[self.purpose as u8]);
        *h.finalize().as_bytes()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Floor {
    generation: u64,
    policy_version: u64,
    digest: [u8; 32],
}

/// 持久撤销水位。只前进，不接受回退或同版本异文，读取或持久化失败时调用方失败关闭。
#[derive(Clone, Debug, Default)]
pub struct PeeringAuthorizationFloor {
    entries: BTreeMap<[u8; 32], Floor>,
}

impl PeeringAuthorizationFloor {
    pub fn new() -> Self {
        Self::default()
    }

    /// 验证并推进水位；返回是否实际前进。
    pub fn admit(
        &mut self,
        revocation: &PeeringRevocation,
        root: [u8; 32],
        expected_network: NetworkId,
        expected_relation: PeeringRelationId,
    ) -> Result<bool> {
        revocation.verify(root, expected_network, expected_relation)?;
        let key = revocation.key();
        let digest = *blake3::hash(&revocation.encode()).as_bytes();
        let candidate = (revocation.generation, revocation.policy_version);
        let Some(old) = self.entries.get(&key) else {
            if self.entries.len() >= PEERING_REVOCATION_MAX_ENTRIES {
                return Err(Error::Rpc(RpcFailure::PeeringRevocationCapacity));
            }
            self.entries.insert(
                key,
                Floor {
                    generation: candidate.0,
                    policy_version: candidate.1,
                    digest,
                },
            );
            return Ok(true);
        };
        let current = (old.generation, old.policy_version);
        if candidate < current {
            return Err(Error::Rpc(RpcFailure::PeeringStaleWithdrawal));
        }
        if candidate == current {
            if old.digest != digest {
                return Err(Error::Rpc(RpcFailure::PeeringRevisionConflict));
            }
            return Ok(false);
        }
        let old_digest = old.digest;
        self.entries.insert(
            key,
            Floor {
                generation: candidate.0,
                policy_version: candidate.1,
                digest,
            },
        );
        // 同版本但摘要不同的证明内容仍按冲突处理，不能静默替换。
        if old_digest == [0; 32] {
            return Err(Error::Rpc(RpcFailure::PeeringRevisionConflict));
        }
        Ok(true)
    }

    /// 检查凭据版本是否不低于所有覆盖其用途的水位；无水位时允许。
    pub fn permits(
        &self,
        relation: PeeringRelationId,
        network: NetworkId,
        purpose: RevocationPurpose,
        generation: u64,
        policy_version: u64,
    ) -> bool {
        for scope in [purpose, RevocationPurpose::Relation] {
            let probe = PeeringRevocation {
                relation,
                network,
                purpose: scope,
                generation,
                policy_version,
                signature: [0; 64],
            };
            if let Some(floor) = self.entries.get(&probe.key())
                && (generation, policy_version) <= (floor.generation, floor.policy_version)
            {
                return false;
            }
        }
        true
    }

    pub fn floor(
        &self,
        relation: PeeringRelationId,
        network: NetworkId,
        purpose: RevocationPurpose,
    ) -> Option<(u64, u64)> {
        let probe = PeeringRevocation {
            relation,
            network,
            purpose,
            generation: 0,
            policy_version: 0,
            signature: [0; 64],
        };
        self.entries.get(&probe.key()).map(|f| (f.generation, f.policy_version))
    }

    /// 计算当前关系代次可签发凭据所需的最低策略版本：必须严格高于覆盖相关用途与
    /// 关系整体的持久水位。任一水位代次高于当前关系代次时返回 `None`。
    pub fn minimum_version(
        &self,
        relation: PeeringRelationId,
        network: NetworkId,
        generation: u64,
        purposes: &[RevocationPurpose],
    ) -> Option<u64> {
        let mut minimum = 1u64;
        let mut scopes = purposes.to_vec();
        scopes.push(RevocationPurpose::Relation);
        for purpose in scopes {
            if let Some((floor_generation, floor_version)) = self.floor(relation, network, purpose) {
                if floor_generation > generation {
                    return None;
                }
                if floor_generation == generation {
                    minimum = minimum.max(floor_version.checked_add(1)?);
                }
            }
        }
        Some(minimum)
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = FLOOR_MAGIC.to_vec();
        out.extend((self.entries.len() as u16).to_be_bytes());
        for (key, floor) in &self.entries {
            out.extend(key);
            out.extend(floor.generation.to_be_bytes());
            out.extend(floor.policy_version.to_be_bytes());
            out.extend(floor.digest);
        }
        let checksum = blake3::hash(&out);
        out.extend(checksum.as_bytes());
        out
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < 38 || bytes.len() > PEERING_REVOCATION_FLOOR_MAX_BYTES || &bytes[..4] != FLOOR_MAGIC {
            return Err(Error::Invalid("MANAGEMENT_BAD_PEERING_FLOOR"));
        }
        let count = u16::from_be_bytes([bytes[4], bytes[5]]) as usize;
        if count > PEERING_REVOCATION_MAX_ENTRIES || bytes.len() != 6 + count * 80 + 32 {
            return Err(Error::Invalid("MANAGEMENT_BAD_PEERING_FLOOR"));
        }
        let end = bytes.len() - 32;
        if blake3::hash(&bytes[..end]).as_bytes() != &bytes[end..] {
            return Err(Error::Invalid("MANAGEMENT_BAD_PEERING_FLOOR"));
        }
        let mut entries = BTreeMap::new();
        let mut last = None;
        for row in bytes[6..end].as_chunks::<80>().0 {
            let key: [u8; 32] = row[..32].try_into().expect("fixed floor row");
            let generation = u64::from_be_bytes(row[32..40].try_into().expect("fixed floor row"));
            let policy_version = u64::from_be_bytes(row[40..48].try_into().expect("fixed floor row"));
            let digest = row[48..80].try_into().expect("fixed floor row");
            if key == [0; 32] || generation == 0 || digest == [0; 32] || last.is_some_and(|previous| previous >= key) {
                return Err(Error::Invalid("MANAGEMENT_BAD_PEERING_FLOOR"));
            }
            entries.insert(
                key,
                Floor {
                    generation,
                    policy_version,
                    digest,
                },
            );
            last = Some(key);
        }
        Ok(Self { entries })
    }

    pub fn load(path: &Path) -> Result<Self> {
        let file = std::fs::File::open(path)?;
        let mut bytes = Vec::new();
        file.take((PEERING_REVOCATION_FLOOR_MAX_BYTES + 1) as u64)
            .read_to_end(&mut bytes)?;
        Self::decode(&bytes)
    }

    pub fn save(&self, path: &Path) -> Result<()> {
        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        let name = random::<16>()?;
        let temp = parent.join(format!(".peering-floor-{:032x}.tmp", u128::from_be_bytes(name)));
        let mut options = std::fs::OpenOptions::new();
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
        let mut file = options.write(true).create_new(true).open(&temp)?;
        let result = (|| -> Result<()> {
            file.write_all(&self.encode())?;
            file.sync_all()?;
            std::fs::rename(&temp, path)?;
            crate::sync_directory(parent)?;
            Ok(())
        })();
        if result.is_err() {
            let _ = std::fs::remove_file(&temp);
        }
        result
    }
}

/// UDP 回复窗口与 ICMP Echo 回复窗口；反向流量不会延长该窗口。
pub const PEERING_UDP_REPLY_WINDOW_SECS: u64 = 60;
pub const PEERING_ICMP_REPLY_WINDOW_SECS: u64 = 30;
/// TCP FIN/RST 后的短暂关联保留期，只用于收尾报文，不再接受新的回包例外。
pub const PEERING_TCP_CLOSING_GRACE_SECS: u64 = 10;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PeeringFlowKey {
    pub relation: PeeringRelationId,
    pub initiator: NodeId,
    pub target: NodeId,
    pub source: IpAddr,
    pub destination: IpAddr,
    pub protocol: u8,
    pub source_port: u16,
    pub destination_port: u16,
    /// ICMP/ICMPv6 Echo 的标识与序号；反向键保持同一值。
    pub echo: Option<(u16, u16)>,
}

impl PeeringFlowKey {
    pub fn from_request(request: &AccessRequest) -> Self {
        Self {
            relation: request.relation,
            initiator: request.initiator,
            target: request.target,
            source: request.initiator_address,
            destination: request.target_address,
            protocol: request.protocol,
            source_port: request.source_port,
            destination_port: request.destination_port,
            echo: None,
        }
    }

    pub fn with_echo(mut self, echo: Option<(u16, u16)>) -> Self {
        self.echo = echo;
        self
    }

    pub fn reverse(self) -> Self {
        let ports = matches!(self.protocol, PROTOCOL_TCP | PROTOCOL_UDP);
        Self {
            relation: self.relation,
            initiator: self.target,
            target: self.initiator,
            source: self.destination,
            destination: self.source,
            protocol: self.protocol,
            source_port: if ports { self.destination_port } else { 0 },
            destination_port: if ports { self.source_port } else { 0 },
            echo: self.echo,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FlowVerdict {
    Forward,
    Reply,
    Denied(FlowDenyReason),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FlowDenyReason {
    NoFlow,
    ReverseInitiation,
    Expired,
    Revoked,
    Capacity,
}

impl FlowDenyReason {
    pub const fn name(self) -> &'static str {
        match self {
            Self::NoFlow => "no_flow",
            Self::ReverseInitiation => "reverse_initiation",
            Self::Expired => "expired",
            Self::Revoked => "revoked",
            Self::Capacity => "capacity",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct FlowEntry {
    rule: RuleId,
    generation: u64,
    policy_version: u64,
    /// 授权依据（规则、凭据、关系）的截止时间。
    expires: u64,
    /// 业务关联本身的存活截止时间；UDP/ICMP 的回复窗口不会因反向流量延长。
    association_expires: u64,
    /// TCP 已观察到 FIN/RST 后进入短暂收尾期。
    closing: bool,
    created: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ActiveFlow {
    pub rule: RuleId,
    pub generation: u64,
    pub policy_version: u64,
    pub expires: u64,
    pub association_expires: u64,
    pub closing: bool,
}

/// 有界连接关联表。新发起需要两端当前许可；回包只能匹配已允许流。
/// 授权代次或版本前进后旧条目不再作为回包例外，必须重新建立许可。
#[derive(Clone, Debug, Default)]
pub struct PeeringFlowTable {
    entries: BTreeMap<PeeringFlowKey, FlowEntry>,
}

impl PeeringFlowTable {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn keys(&self) -> impl Iterator<Item = &PeeringFlowKey> {
        self.entries.keys()
    }

    #[allow(clippy::too_many_arguments)]
    pub fn authorize_new(
        &mut self,
        key: PeeringFlowKey,
        rule: RuleId,
        generation: u64,
        policy_version: u64,
        expires: u64,
        association_expires: u64,
        closing: bool,
        now: u64,
    ) -> Result<()> {
        if generation == 0 || policy_version == 0 || expires <= now || association_expires <= now {
            return Err(Error::Rpc(RpcFailure::PeeringDenied));
        }
        self.prune(now);
        if self.entries.len() >= PEERING_FLOW_CAPACITY {
            return Err(Error::Rpc(RpcFailure::PeeringFlowCapacity));
        }
        self.entries.insert(
            key,
            FlowEntry {
                rule,
                generation,
                policy_version,
                expires,
                association_expires,
                closing,
                created: now,
            },
        );
        Ok(())
    }

    /// 判断一个方向的数据包是现有允许流还是反向新建。
    /// `initiation` 为真时拒绝对反向条目的新建匹配；没有新建语义时仅按已允许流关联回包。
    pub fn check(&mut self, key: PeeringFlowKey, current_generation: u64, initiation: bool, now: u64) -> FlowVerdict {
        self.prune(now);
        if let Some(entry) = self.entries.get(&key) {
            if entry.generation != current_generation {
                return FlowVerdict::Denied(FlowDenyReason::Revoked);
            }
            return FlowVerdict::Forward;
        }
        if let Some(entry) = self.entries.get(&key.reverse()) {
            if entry.generation != current_generation {
                return FlowVerdict::Denied(FlowDenyReason::Revoked);
            }
            if initiation {
                return FlowVerdict::Denied(FlowDenyReason::ReverseInitiation);
            }
            return FlowVerdict::Reply;
        }
        FlowVerdict::Denied(FlowDenyReason::NoFlow)
    }

    /// 删除单条流关联；不清理同一关系下其它已认证流。
    pub fn remove(&mut self, key: PeeringFlowKey) -> bool {
        self.entries.remove(&key).is_some()
    }

    /// 只有授权期限和业务关联期限同时有效时，旧流才能继续承载或匹配回包。
    pub fn active_flow(&self, key: PeeringFlowKey, now: u64) -> Option<ActiveFlow> {
        let entry = self
            .entries
            .get(&key)
            .filter(|entry| entry.expires > now && entry.association_expires > now)?;
        Some(ActiveFlow {
            rule: entry.rule,
            generation: entry.generation,
            policy_version: entry.policy_version,
            expires: entry.expires,
            association_expires: entry.association_expires,
            closing: entry.closing,
        })
    }

    /// 判断一个方向的数据包是否可能是已有允许流的反向回复。
    /// 真实授权仍由发送前的流表检查与当前规则复核完成；这里只用于区分回复与新建。
    pub fn has_active_reply(&self, key: PeeringFlowKey, now: u64) -> bool {
        let reverse = key.reverse();
        if self
            .entries
            .get(&reverse)
            .is_some_and(|entry| entry.expires > now && entry.association_expires > now)
        {
            return true;
        }
        if !matches!(key.protocol, PROTOCOL_ICMP | PROTOCOL_ICMPV6) {
            return false;
        }
        self.entries.iter().any(|(stored, entry)| {
            if entry.expires <= now || entry.association_expires <= now {
                return false;
            }
            stored.relation == reverse.relation
                && stored.initiator == reverse.initiator
                && stored.target == reverse.target
                && stored.source == reverse.source
                && stored.destination == reverse.destination
                && stored.protocol == reverse.protocol
        })
    }

    /// 在连续有效授权存在时更新已有流的授权与关联期限。
    /// 已过期或失去关联的记录不能续期；关系代次变化必须重新建立许可。
    #[allow(clippy::too_many_arguments)]
    pub fn renew(
        &mut self,
        key: PeeringFlowKey,
        rule: RuleId,
        generation: u64,
        policy_version: u64,
        expires: u64,
        association_expires: u64,
        closing: bool,
        now: u64,
    ) -> Result<()> {
        if generation == 0 || policy_version == 0 || expires <= now || association_expires <= now {
            return Err(Error::Rpc(RpcFailure::PeeringDenied));
        }
        let Some(current) = self.entries.get(&key) else {
            return Err(Error::Rpc(RpcFailure::PeeringSessionExpired));
        };
        if current.expires <= now || current.association_expires <= now {
            return Err(Error::Rpc(RpcFailure::PeeringSessionExpired));
        }
        if current.generation != generation {
            return Err(Error::Rpc(RpcFailure::PeeringRevoked));
        }
        let entry = self.entries.get_mut(&key).expect("checked active entry");
        entry.rule = rule;
        entry.policy_version = policy_version;
        entry.expires = expires;
        entry.association_expires = association_expires;
        entry.closing = closing;
        Ok(())
    }

    pub fn advance_floor(&mut self, relation: PeeringRelationId, generation: u64, policy_version: u64) {
        self.entries.retain(|key, entry| {
            key.relation != relation || (entry.generation, entry.policy_version) > (generation, policy_version)
        });
    }

    pub fn remove_relation(&mut self, relation: PeeringRelationId) {
        self.entries.retain(|key, _| key.relation != relation);
    }

    pub fn prune(&mut self, now: u64) {
        self.visit_active(now, |_, _, _| {});
    }

    /// 同一遍维护中回收过期关联，并提供尚有效流的授权期限与关闭状态。
    pub fn visit_active(&mut self, now: u64, mut visit: impl FnMut(&PeeringFlowKey, u64, bool)) {
        self.entries.retain(|key, entry| {
            if entry.expires <= now || entry.association_expires <= now {
                return false;
            }
            visit(key, entry.expires, entry.closing);
            true
        });
    }
}

fn key(public: &[u8; 32]) -> Result<()> {
    let key = ed25519_dalek::VerifyingKey::from_bytes(public).map_err(|_| Error::Rpc(RpcFailure::BadPublicKey))?;
    if key.is_weak() {
        return Err(Error::Rpc(RpcFailure::BadPublicKey));
    }
    Ok(())
}

fn valid_ip(ip: IpAddr) -> bool {
    !matches!(ip, IpAddr::V6(value) if value.to_ipv4_mapped().is_some())
}

fn put_ip(out: &mut Vec<u8>, ip: IpAddr) {
    match ip {
        IpAddr::V4(value) => {
            out.push(4);
            out.extend(value.to_ipv6_mapped().octets());
        }
        IpAddr::V6(value) => {
            out.push(6);
            out.extend(value.octets());
        }
    }
}

fn put_subject(out: &mut Vec<u8>, subject: &PeeringSubject) {
    match subject {
        PeeringSubject::Member(node) => {
            out.push(1);
            out.extend(node);
        }
        PeeringSubject::Guest { network, public, id } => {
            out.push(4);
            out.extend(network);
            out.extend(public);
            out.extend(id);
        }
    }
}

fn read_subject(r: &mut Reader<'_>) -> Result<PeeringSubject> {
    let subject = match r.byte()? {
        1 => PeeringSubject::Member(r.array()?),
        4 => {
            let network: NetworkId = r.array()?;
            let public: [u8; 32] = r.array()?;
            let id: NodeId = r.array()?;
            let expected = if network != [0; 6] && public != [0; 32] {
                guest_id(network, &public)
            } else {
                [0; 32]
            };
            if id != expected || id == [0; 32] {
                return Err(DecodeError::InvalidValue {
                    field: "peering subject",
                    reason: "guest id does not match network and public key",
                }
                .into());
            }
            PeeringSubject::Guest { network, public, id }
        }
        _ => {
            return Err(DecodeError::InvalidValue {
                field: "peering subject",
                reason: "unsupported subject category",
            }
            .into());
        }
    };
    subject.validate()?;
    Ok(subject)
}

fn signing_input(domain: &[u8], body: &[u8]) -> Vec<u8> {
    let mut out = domain.to_vec();
    out.extend(body);
    out
}

struct Reader<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn new(bytes: &'a [u8], pos: usize) -> Result<Self> {
        Ok(Self { bytes, pos })
    }
    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        let end = self
            .pos
            .checked_add(n)
            .ok_or(DecodeError::UnexpectedEof { needed: n })?;
        let value = self.bytes.get(self.pos..end).ok_or(DecodeError::UnexpectedEof {
            needed: end.saturating_sub(self.bytes.len()),
        })?;
        self.pos = end;
        Ok(value)
    }
    fn array<const N: usize>(&mut self) -> Result<[u8; N]> {
        Ok(self.take(N)?.try_into().expect("checked field width"))
    }
    fn byte(&mut self) -> Result<u8> {
        Ok(self.take(1)?[0])
    }
    fn u64(&mut self) -> Result<u64> {
        Ok(u64::from_be_bytes(self.array()?))
    }
    fn ip(&mut self) -> Result<IpAddr> {
        let family = self.byte()?;
        let raw = Ipv6Addr::from(self.array::<16>()?);
        match family {
            4 => Ok(IpAddr::V4(raw.to_ipv4_mapped().ok_or(DecodeError::InvalidValue {
                field: "peering credential address",
                reason: "IPv4 address must use IPv4-mapped encoding",
            })?)),
            6 if raw.to_ipv4_mapped().is_none() => Ok(IpAddr::V6(raw)),
            _ => Err(DecodeError::InvalidValue {
                field: "peering credential address",
                reason: "unknown address family or non-canonical IPv6",
            }
            .into()),
        }
    }
    fn done(&self) -> Result<()> {
        if self.pos != self.bytes.len() {
            return Err(DecodeError::TrailingBytes(self.bytes.len() - self.pos).into());
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    const NET_A: NetworkId = [0xa1; 6];
    const NET_B: NetworkId = [0xb2; 6];
    const NODE_A1: NodeId = [0x11; 32];
    const NODE_A2: NodeId = [0x12; 32];
    const NODE_B1: NodeId = [0x21; 32];
    const NOW: u64 = 1_000;

    fn relation() -> PeeringRelationId {
        PeeringRelationId::derive(NET_A, &[0xaa; 32], NET_B, &[0xbb; 32]).unwrap()
    }

    fn member(node: NodeId, active: bool) -> PeeringMemberInfo {
        PeeringMemberInfo {
            node,
            group: Some(1),
            active,
        }
    }

    fn request(initiator: NodeId, target: NodeId, direction: AccessDirection, port: u16) -> AccessRequest {
        AccessRequest {
            relation: relation(),
            direction,
            initiator,
            target,
            initiator_address: if initiator[0] == 0x11 || initiator[0] == 0x12 {
                IpAddr::V4(Ipv4Addr::new(10, 97, 0, 1))
            } else {
                IpAddr::V4(Ipv4Addr::new(10, 99, 0, 1))
            },
            target_address: if target[0] == 0x11 || target[0] == 0x12 {
                IpAddr::V4(Ipv4Addr::new(10, 97, 0, 1))
            } else {
                IpAddr::V4(Ipv4Addr::new(10, 99, 0, 1))
            },
            protocol: PROTOCOL_TCP,
            source_port: 40000,
            destination_port: port,
        }
    }

    fn allow(
        rule: u8,
        subject: PeeringMemberSelector,
        target: PeeringMemberSelector,
        direction: AccessDirection,
    ) -> PeeringAccessRule {
        PeeringAccessRule {
            rule: RuleId::try_from([rule; 16]).unwrap(),
            relation: relation(),
            direction,
            effect: Effect::Allow,
            subject,
            target,
            source: None,
            destination: None,
            protocol: PROTOCOL_TCP,
            source_ports: PortRange::ANY,
            destination_ports: PortRange::new(22, 22).unwrap(),
            version: 1,
            valid_until: PERMANENT,
            expected_op: OpId::NONE,
        }
    }

    #[test]
    fn relation_identity_is_symmetric_and_stable_across_roots() {
        let left = relation();
        let right = PeeringRelationId::derive(NET_B, &[0xbb; 32], NET_A, &[0xaa; 32]).unwrap();
        assert_eq!(left, right);
        assert_ne!(
            left,
            PeeringRelationId::derive(NET_A, &[0xaa; 32], NET_B, &[0xcc; 32]).unwrap()
        );
        assert!(PeeringRelationId::derive(NET_A, &[0xaa; 32], NET_A, &[0xbb; 32]).is_err());
    }

    #[test]
    fn deny_exception_overrides_broad_allow_without_other_side_list() {
        let allow_all = allow(
            1,
            PeeringMemberSelector::Dynamic {
                group: None,
                include_future: true,
            },
            PeeringMemberSelector::Dynamic {
                group: None,
                include_future: true,
            },
            AccessDirection::LocalToRemote,
        );
        let mut deny_a1 = allow(
            2,
            PeeringMemberSelector::Fixed(NODE_A1),
            PeeringMemberSelector::Fixed(NODE_B1),
            AccessDirection::LocalToRemote,
        );
        deny_a1.effect = Effect::Deny;
        let rules = [allow_all, deny_a1];
        let a1 = request(NODE_A1, NODE_B1, AccessDirection::LocalToRemote, 22);
        let a2 = request(NODE_A2, NODE_B1, AccessDirection::LocalToRemote, 22);
        assert!(matches!(
            evaluate_access(&rules, &a1, &member(NODE_A1, true), &member(NODE_B1, true), NOW),
            AccessDecision::Denied {
                reason: AccessDenyReason::ExplicitDeny,
                ..
            }
        ));
        assert!(evaluate_access(&rules, &a2, &member(NODE_A2, true), &member(NODE_B1, true), NOW).allowed());
        // 先按一侧规则得到允许，再由另一侧具体拒绝；不存在概括允许覆盖具体拒绝。
        assert!(matches!(
            evaluate_access(&rules, &a1, &member(NODE_A1, true), &member(NODE_B1, true), NOW),
            AccessDecision::Denied {
                reason: AccessDenyReason::ExplicitDeny,
                ..
            }
        ));
    }

    #[test]
    fn selectors_distinguish_fixed_and_dynamic_and_inactive_members() {
        let fixed = PeeringMemberSelector::Fixed(NODE_A1);
        let dynamic = PeeringMemberSelector::Dynamic {
            group: Some(1),
            include_future: true,
        };
        assert!(fixed.matches(&member(NODE_A1, true)));
        assert!(!fixed.matches(&member(NODE_A2, true)));
        assert!(dynamic.matches(&member(NODE_A1, true)));
        assert!(dynamic.matches(&member(NODE_A2, true)));
        assert!(!dynamic.matches(&member(NODE_A2, false)));
        assert!(dynamic.includes_future());
        assert!(
            !PeeringMemberSelector::Dynamic {
                group: None,
                include_future: false
            }
            .includes_future()
        );
    }

    #[test]
    fn expired_and_direction_mismatched_rules_never_authorize() {
        let mut rule = allow(
            1,
            PeeringMemberSelector::Dynamic {
                group: None,
                include_future: true,
            },
            PeeringMemberSelector::Dynamic {
                group: None,
                include_future: true,
            },
            AccessDirection::LocalToRemote,
        );
        rule.valid_until = NOW;
        let req = request(NODE_A1, NODE_B1, AccessDirection::LocalToRemote, 22);
        assert!(matches!(
            evaluate_access([&rule], &req, &member(NODE_A1, true), &member(NODE_B1, true), NOW),
            AccessDecision::Denied {
                reason: AccessDenyReason::ExpiredRule,
                ..
            }
        ));
        rule.valid_until = NOW + 1;
        let reverse = request(NODE_A1, NODE_B1, AccessDirection::RemoteToLocal, 22);
        assert!(matches!(
            evaluate_access([&rule], &reverse, &member(NODE_A1, true), &member(NODE_B1, true), NOW),
            AccessDecision::Denied {
                reason: AccessDenyReason::NoMatchingRule,
                ..
            }
        ));
    }

    #[test]
    fn credential_roundtrip_and_delegation_reject_forgery() {
        let root_a = Identity::generate().unwrap();
        let issuer = Identity::generate().unwrap();
        let delegation = PeeringIssuerDelegation::sign(
            &root_a,
            NET_A,
            relation(),
            issuer.public(),
            DELEGATION_PURPOSE_ACCESS,
            NOW,
            NOW + 600,
        )
        .unwrap();
        let req = request(NODE_A1, NODE_B1, AccessDirection::LocalToRemote, 22);
        let credential = PeeringAccessCredential::new(relation(), NET_A, &req, 1, 1, NOW, NOW + 60)
            .unwrap()
            .with_delegation(delegation)
            .unwrap()
            .sign(&issuer)
            .unwrap();
        let bytes = credential.encode().unwrap();
        let decoded = PeeringAccessCredential::decode(&bytes).unwrap();
        assert_eq!(decoded, credential);
        decoded
            .verify_for_network(NET_A, relation(), root_a.public(), NOW + 1)
            .unwrap();
        assert!(decoded.matches_request(&req, NOW + 1));
        let mut forged = bytes.clone();
        let last = forged.len() - 1;
        forged[last] ^= 1;
        assert!(
            PeeringAccessCredential::decode(&forged).is_err() || {
                let decoded = PeeringAccessCredential::decode(&forged).unwrap();
                decoded
                    .verify_for_network(NET_A, relation(), root_a.public(), NOW + 1)
                    .is_err()
            }
        );
        let wrong = request(NODE_A2, NODE_B1, AccessDirection::LocalToRemote, 22);
        assert!(!decoded.matches_request(&wrong, NOW + 1));
        assert!(
            decoded
                .verify_for_network(NET_B, relation(), root_a.public(), NOW + 1)
                .is_err()
        );
        assert!(
            decoded
                .verify_for_network(NET_A, relation(), root_a.public(), NOW + 60)
                .is_err()
        );
    }

    #[test]
    fn revocation_floor_is_durable_and_rejects_stale_and_conflicting_proofs() {
        let root = Identity::generate().unwrap();
        let older = PeeringRevocation::unsigned(relation(), NET_A, RevocationPurpose::Access, 1, 1)
            .unwrap()
            .sign(&root)
            .unwrap();
        let newer = PeeringRevocation::unsigned(relation(), NET_A, RevocationPurpose::Access, 1, 2)
            .unwrap()
            .sign(&root)
            .unwrap();
        let mut floor = PeeringAuthorizationFloor::new();
        assert!(floor.admit(&older, root.public(), NET_A, relation()).unwrap());
        assert!(!floor.permits(relation(), NET_A, RevocationPurpose::Access, 1, 1));
        assert!(floor.permits(relation(), NET_A, RevocationPurpose::Access, 1, 2));
        assert!(floor.admit(&newer, root.public(), NET_A, relation()).unwrap());
        assert!(!floor.permits(relation(), NET_A, RevocationPurpose::Access, 1, 1));
        assert!(!floor.permits(relation(), NET_A, RevocationPurpose::Access, 1, 2));
        assert!(floor.permits(relation(), NET_A, RevocationPurpose::Access, 2, 0));
        let stale = PeeringRevocation::unsigned(relation(), NET_A, RevocationPurpose::Access, 1, 0)
            .unwrap()
            .sign(&root)
            .unwrap();
        assert!(floor.admit(&stale, root.public(), NET_A, relation()).is_err());
        let mut conflicting = newer.clone();
        conflicting.policy_version = 2;
        conflicting.signature = root.sign(b"wrong");
        assert!(floor.admit(&conflicting, root.public(), NET_A, relation()).is_err());
        let decoded = PeeringAuthorizationFloor::decode(&floor.encode()).unwrap();
        assert!(!decoded.permits(relation(), NET_A, RevocationPurpose::Access, 1, 1));
    }

    #[test]
    fn flow_table_renews_only_continuously_active_flows() {
        let request = request(NODE_A1, NODE_B1, AccessDirection::LocalToRemote, 22);
        let key = PeeringFlowKey::from_request(&request);
        let rule = RuleId::try_from([1; 16]).unwrap();
        let mut flows = PeeringFlowTable::new();
        flows
            .authorize_new(key, rule, 1, 1, NOW + 10, NOW + 10, false, NOW)
            .unwrap();
        flows
            .renew(key, rule, 1, 2, NOW + 30, NOW + 30, false, NOW + 9)
            .unwrap();
        assert_eq!(flows.active_flow(key, NOW + 12).unwrap().policy_version, 2);
        // 授权到期后旧记录不再作为活跃流，也不允许借新凭据复活。
        assert!(flows.active_flow(key, NOW + 31).is_none());
        assert!(
            flows
                .renew(key, rule, 1, 2, NOW + 60, NOW + 60, false, NOW + 31)
                .is_err()
        );
        assert!(flows.active_flow(key, NOW + 32).is_none());
        flows.prune(NOW + 31);
        flows
            .authorize_new(key, rule, 1, 1, NOW + 100, NOW + 100, false, NOW + 31)
            .unwrap();
        assert!(
            flows
                .renew(key, rule, 2, 1, NOW + 120, NOW + 120, false, NOW + 32)
                .is_err()
        );
    }

    #[test]
    fn flow_table_allows_replies_but_denies_reverse_new_connection_after_revoke() {
        let request = request(NODE_A1, NODE_B1, AccessDirection::LocalToRemote, 22);
        let key = PeeringFlowKey::from_request(&request);
        let mut flows = PeeringFlowTable::new();
        flows
            .authorize_new(
                key,
                RuleId::try_from([1; 16]).unwrap(),
                1,
                1,
                NOW + 60,
                NOW + 60,
                false,
                NOW,
            )
            .unwrap();
        assert_eq!(flows.check(key, 1, false, NOW + 1), FlowVerdict::Forward);
        assert_eq!(flows.check(key.reverse(), 1, false, NOW + 1), FlowVerdict::Reply);
        // SYN 等新建语义遇到反向流条目不能当作回包。
        assert_eq!(
            flows.check(key.reverse(), 1, true, NOW + 1),
            FlowVerdict::Denied(FlowDenyReason::ReverseInitiation)
        );
        flows.advance_floor(relation(), 2, 1);
        assert_eq!(
            flows.check(key, 2, false, NOW + 1),
            FlowVerdict::Denied(FlowDenyReason::NoFlow)
        );
    }

    #[test]
    fn effective_access_ports_subtracts_denies_and_never_widens_past_exceptions() {
        let mut broad = allow(
            1,
            PeeringMemberSelector::Dynamic {
                group: None,
                include_future: true,
            },
            PeeringMemberSelector::Dynamic {
                group: None,
                include_future: true,
            },
            AccessDirection::LocalToRemote,
        );
        broad.destination_ports = PortRange::ANY;
        let mut deny_ssh = allow(
            2,
            PeeringMemberSelector::Fixed(NODE_A1),
            PeeringMemberSelector::Fixed(NODE_B1),
            AccessDirection::LocalToRemote,
        );
        deny_ssh.effect = Effect::Deny;
        deny_ssh.destination_ports = PortRange::new(22, 22).unwrap();
        let rules = [broad, deny_ssh];
        let req = request(NODE_A1, NODE_B1, AccessDirection::LocalToRemote, 443);
        let effective = effective_access_ports(&rules, &req, &member(NODE_A1, true), &member(NODE_B1, true), NOW);
        assert!(!effective.is_empty());
        assert!(effective.iter().all(|rect| !rect.destination.contains(22)));
        let chosen = select_effective_ports(&effective, req.source_port, 443).unwrap();
        assert!(!chosen.destination.contains(22));
        assert!(select_effective_ports(&effective, req.source_port, 22).is_none());
        let narrow = PortRect {
            source: PortRange::ANY,
            destination: PortRange::new(400, 500).unwrap(),
        };
        let intersection = intersect_port_rects(chosen, narrow).unwrap();
        assert!(intersection.destination.start >= 400);
        assert!(intersection.destination.end <= 500);
        assert!(!intersection.destination.contains(22));
    }
}
