//! 按受众受限的跨网发现视图、缓存键和签名目录回复。
//!
//! 未知或未授权查询统一得到不可用结果；目录可见不授予业务访问权限。

use super::authorization::{
    DELEGATION_PURPOSE_DISCOVERY, PeeringIssuerDelegation, PeeringMemberInfo, PeeringPurpose, PeeringRelationId,
    PeeringSubject, PeeringSubjectInfo,
};
use crate::identity::guest_id;
use crate::identity::{self, Identity};
use crate::management::{
    DISCOVERY_FIELD_CANDIDATES, DISCOVERY_FIELD_FORWARDING, DISCOVERY_FIELD_MEMBERS, DISCOVERY_FIELD_SERVICES,
    DISCOVERY_FIELDS_ALL, DiscoveryVisibility, OpId, PeeringDiscoveryPolicy, PeeringRelation,
};
use crate::{DecodeError, Error, NetworkId, NodeId, Result, RpcFailure};
use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv6Addr, SocketAddr};

const DIRECTORY_MAGIC: &[u8; 4] = b"PDR1";
const DIRECTORY_QUERY_MAGIC: &[u8; 4] = b"PDQ1";
const DIRECTORY_DOMAIN: &[u8] = b"bee-peering-directory-v1\0";
const DIRECTORY_QUERY_DOMAIN: &[u8] = b"bee-peering-directory-query-v1\0";
pub const DIRECTORY_QUERY_MAX_BYTES: usize = 1024;
pub const DIRECTORY_RECORD_MAX_BYTES: usize = 32 * 1024;
pub const DIRECTORY_MAX_MEMBERS: usize = 256;
pub const DIRECTORY_MAX_ADDRESSES: usize = 4;
pub const DIRECTORY_MAX_SERVICES: usize = 32;
pub const DIRECTORY_MAX_CANDIDATES: usize = 64;
pub const DIRECTORY_CACHE_CAPACITY: usize = 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DiscoveryOutcome {
    /// 对未授权或关系不可用的查询统一返回该结果，不泄露目标是否存在。
    Unavailable,
    EnumerationForbidden,
    FieldForbidden,
    Allowed {
        visibility: DiscoveryVisibility,
        fields: u8,
    },
}

impl DiscoveryOutcome {
    pub fn allowed(self) -> bool {
        matches!(self, Self::Allowed { .. })
    }
}

/// 按本地治理关系和发现策略判断查询者资格。先核对关系是否有效，再核对策略期限与受众。
pub fn evaluate_discovery(
    relation: &PeeringRelation,
    policy: Option<&PeeringDiscoveryPolicy>,
    requester: &PeeringMemberInfo,
    wall: u64,
    list: bool,
    requested_fields: u8,
) -> DiscoveryOutcome {
    let requester = PeeringSubjectInfo::from_member(requester);
    evaluate_discovery_subject(relation, policy, &requester, wall, list, requested_fields)
}

pub fn evaluate_discovery_subject(
    relation: &PeeringRelation,
    policy: Option<&PeeringDiscoveryPolicy>,
    requester: &PeeringSubjectInfo,
    wall: u64,
    list: bool,
    requested_fields: u8,
) -> DiscoveryOutcome {
    if !relation.active_at(wall) {
        return DiscoveryOutcome::Unavailable;
    }
    let Some(policy) = policy.filter(|policy| {
        policy.enabled
            && (policy.valid_until == u64::MAX || wall < policy.valid_until)
            && policy.fields & !DISCOVERY_FIELDS_ALL == 0
    }) else {
        return DiscoveryOutcome::Unavailable;
    };
    if !policy
        .audience
        .matches_subject(&requester.subject, requester.group, requester.active)
    {
        return DiscoveryOutcome::Unavailable;
    }
    // Guest 永远没有批量枚举入口，即使策略的普通成员可见级别允许列表。
    if list && (requester.subject.is_guest() || policy.visibility == DiscoveryVisibility::OnDemand) {
        return DiscoveryOutcome::EnumerationForbidden;
    }
    if requested_fields == 0 || requested_fields & !DISCOVERY_FIELDS_ALL != 0 || requested_fields & policy.fields == 0 {
        return DiscoveryOutcome::FieldForbidden;
    }
    DiscoveryOutcome::Allowed {
        visibility: policy.visibility,
        fields: policy.fields & requested_fields,
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DirectoryService {
    pub service: [u8; 16],
    pub protocol: u8,
    pub port: u16,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DirectoryMember {
    pub node: NodeId,
    pub subject: PeeringSubject,
    pub group: Option<u32>,
    pub addresses: Vec<IpAddr>,
    pub services: Vec<DirectoryService>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DirectoryCandidate {
    pub node: NodeId,
    pub endpoint: SocketAddr,
}

/// 从本地事实生成的按受众裁剪视图；未获准字段和未获准枚举目标不会出现。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DirectoryView {
    pub relation: PeeringRelationId,
    pub requester: NodeId,
    pub requester_identity: PeeringSubject,
    pub version: u64,
    pub fields: u8,
    pub members: Vec<DirectoryMember>,
    pub services: Vec<DirectoryService>,
    pub candidates: Vec<DirectoryCandidate>,
}

pub fn build_directory_view(
    relation: PeeringRelationId,
    policy: &PeeringDiscoveryPolicy,
    outcome: DiscoveryOutcome,
    requested_target: Option<NodeId>,
    members: impl IntoIterator<Item = DirectoryMember>,
    candidates: impl IntoIterator<Item = DirectoryCandidate>,
) -> Result<Option<DirectoryView>> {
    build_directory_view_with_extra(
        relation,
        policy,
        outcome,
        requested_target,
        members,
        candidates,
        &BTreeSet::new(),
    )
}

/// Same as [`build_directory_view`], plus an explicitly opted-in set of exact Guest
/// targets. Extra Guests are admitted only for an exact targeted query; the original
/// policy target selector and all ordinary directory semantics remain unchanged.
pub fn build_directory_view_with_extra(
    relation: PeeringRelationId,
    policy: &PeeringDiscoveryPolicy,
    outcome: DiscoveryOutcome,
    requested_target: Option<NodeId>,
    members: impl IntoIterator<Item = DirectoryMember>,
    candidates: impl IntoIterator<Item = DirectoryCandidate>,
    extra_guests: &BTreeSet<NodeId>,
) -> Result<Option<DirectoryView>> {
    let DiscoveryOutcome::Allowed { fields, .. } = outcome else {
        return Ok(None);
    };
    let show_members = fields & DISCOVERY_FIELD_MEMBERS != 0;
    let show_services = fields & DISCOVERY_FIELD_SERVICES != 0;
    let show_candidates = fields & DISCOVERY_FIELD_CANDIDATES != 0;
    let show_forwarding = fields & DISCOVERY_FIELD_FORWARDING != 0;
    let mut visible_members = Vec::new();
    let mut visible_services = Vec::new();
    let mut visible_candidates = Vec::new();
    let mut allowed_nodes = BTreeSet::new();
    let mut seen_members = 0usize;
    for mut member in members {
        if member.subject.validate().is_err() || member.node != member.subject.id() {
            continue;
        }
        let policy_target = policy.targets.matches_subject(&member.subject, member.group, true);
        let extra_guest =
            requested_target == Some(member.node) && member.subject.is_guest() && extra_guests.contains(&member.node);
        if !policy_target && !extra_guest {
            continue;
        }
        allowed_nodes.insert(member.node);
        if requested_target.is_some_and(|target| target != member.node) {
            continue;
        }
        if !show_members && requested_target.is_none() {
            continue;
        }
        if !show_members && requested_target.is_some() && !show_services && !show_candidates && !show_forwarding {
            continue;
        }
        seen_members += 1;
        if seen_members > DIRECTORY_MAX_MEMBERS {
            return Err(Error::Rpc(RpcFailure::ResourceExhausted));
        }
        member.addresses.sort_unstable();
        member.addresses.dedup();
        member.addresses.truncate(DIRECTORY_MAX_ADDRESSES);
        member
            .services
            .sort_unstable_by_key(|service| (service.service, service.protocol, service.port));
        member.services.dedup();
        if show_services {
            visible_services.append(&mut member.services);
        } else {
            member.services.clear();
        }
        if !show_members {
            member.addresses.clear();
        }
        if requested_target.is_none() || show_members {
            visible_members.push(member);
        }
    }
    if requested_target.is_some_and(|target| !allowed_nodes.contains(&target)) {
        return Ok(None);
    }
    if show_candidates {
        for candidate in candidates {
            if candidate.endpoint.port() == 0 || candidate.node == [0; 32] || !allowed_nodes.contains(&candidate.node) {
                continue;
            }
            if requested_target.is_some_and(|target| target != candidate.node) {
                continue;
            }
            visible_candidates.push(candidate);
            if visible_candidates.len() > DIRECTORY_MAX_CANDIDATES {
                return Err(Error::Rpc(RpcFailure::ResourceExhausted));
            }
        }
    }
    visible_services.sort_unstable_by_key(|service| (service.service, service.protocol, service.port));
    visible_services.dedup();
    visible_services.truncate(DIRECTORY_MAX_SERVICES);
    Ok(Some(DirectoryView {
        relation,
        requester: [0; 32],
        requester_identity: PeeringSubject::Member([0; 32]),
        version: policy.version,
        fields,
        members: if requested_target.is_some() && !show_members {
            Vec::new()
        } else {
            visible_members
        },
        services: visible_services,
        candidates: visible_candidates,
    }))
}

/// 签名目录回复，绑定关系、发布网络、请求受众、字段、版本与有效期。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DirectoryRecord {
    pub relation: PeeringRelationId,
    pub publisher_network: NetworkId,
    pub requester: NodeId,
    pub requester_identity: PeeringSubject,
    pub version: u64,
    pub fields: u8,
    pub members: Vec<DirectoryMember>,
    pub services: Vec<DirectoryService>,
    pub candidates: Vec<DirectoryCandidate>,
    pub not_before: u64,
    pub expires: u64,
    pub issuer: [u8; 32],
    pub delegation: Option<PeeringIssuerDelegation>,
    pub signature: [u8; 64],
}

impl DirectoryRecord {
    pub fn from_view(
        view: &DirectoryView,
        publisher_network: NetworkId,
        not_before: u64,
        expires: u64,
    ) -> Result<Self> {
        let requester_identity =
            if view.requester_identity == PeeringSubject::Member([0; 32]) && view.requester != [0; 32] {
                PeeringSubject::Member(view.requester)
            } else {
                view.requester_identity
            };
        if publisher_network == [0; 6]
            || view.requester == [0; 32]
            || requester_identity.validate().is_err()
            || requester_identity.id() != view.requester
            || view.version == 0
            || view.fields & !DISCOVERY_FIELDS_ALL != 0
            || expires <= not_before
            || expires.saturating_sub(not_before) > 300
            || view.members.len() > DIRECTORY_MAX_MEMBERS
            || view.services.len() > DIRECTORY_MAX_SERVICES
            || view.candidates.len() > DIRECTORY_MAX_CANDIDATES
        {
            return Err(DecodeError::InvalidValue {
                field: "directory record",
                reason: "invalid publisher, audience, field mask, validity or capacity",
            }
            .into());
        }
        Ok(Self {
            relation: view.relation,
            publisher_network,
            requester: view.requester,
            requester_identity,
            version: view.version,
            fields: view.fields,
            members: view.members.clone(),
            services: view.services.clone(),
            candidates: view.candidates.clone(),
            not_before,
            expires,
            issuer: [0; 32],
            delegation: None,
            signature: [0; 64],
        })
    }

    pub fn with_delegation(mut self, delegation: PeeringIssuerDelegation) -> Result<Self> {
        if delegation.relation != self.relation
            || delegation.network != self.publisher_network
            || (self.issuer != [0; 32] && delegation.issuer != self.issuer)
        {
            return Err(Error::Rpc(RpcFailure::PeeringIssuerNotDelegated));
        }
        self.issuer = delegation.issuer;
        self.delegation = Some(delegation);
        Ok(self)
    }

    pub fn sign(mut self, issuer: &Identity) -> Result<Self> {
        self.issuer = issuer.public();
        self.validate()?;
        if let Some(delegation) = &self.delegation
            && delegation.issuer != self.issuer
        {
            return Err(Error::Rpc(RpcFailure::PeeringIssuerNotDelegated));
        }
        self.signature = issuer.sign(&signed(DIRECTORY_DOMAIN, &self.body()?));
        Ok(self)
    }

    fn validate(&self) -> Result<()> {
        if self.relation.bytes() == [0; 32]
            || self.publisher_network == [0; 6]
            || self.requester == [0; 32]
            || self.requester_identity.validate().is_err()
            || self.requester_identity.id() != self.requester
            || self.version == 0
            || self.fields == 0
            || self.fields & !DISCOVERY_FIELDS_ALL != 0
            || self.expires <= self.not_before
            || self.expires.saturating_sub(self.not_before) > 300
            || self.issuer == [0; 32]
            || self.members.len() > DIRECTORY_MAX_MEMBERS
            || self.services.len() > DIRECTORY_MAX_SERVICES
            || self.candidates.len() > DIRECTORY_MAX_CANDIDATES
        {
            return Err(DecodeError::InvalidValue {
                field: "directory record",
                reason: "invalid network, audience, version, field mask or validity",
            }
            .into());
        }
        for member in &self.members {
            if member.node == [0; 32]
                || member.subject.validate().is_err()
                || member.subject.id() != member.node
                || member.subject.is_guest() && (member.group.is_some() || member.node != member.subject.id())
                || member.addresses.len() > DIRECTORY_MAX_ADDRESSES
                || member.addresses.iter().any(|address| !valid_address(*address))
                || member.services.iter().any(|service| {
                    service.service == [0; 16] || service.port == 0 || !matches!(service.protocol, 0 | 6 | 17)
                })
            {
                return Err(DecodeError::InvalidValue {
                    field: "directory member",
                    reason: "invalid identity, address or service",
                }
                .into());
            }
        }
        if self
            .services
            .iter()
            .any(|service| service.service == [0; 16] || service.port == 0 || !matches!(service.protocol, 0 | 6 | 17))
        {
            return Err(DecodeError::InvalidValue {
                field: "directory service",
                reason: "invalid service identity, protocol or port",
            }
            .into());
        }
        if self.candidates.iter().any(|candidate| {
            candidate.node == [0; 32]
                || candidate.endpoint.port() == 0
                || candidate.endpoint.is_ipv4() != candidate.endpoint.ip().is_ipv4()
        }) {
            return Err(DecodeError::InvalidValue {
                field: "directory candidate",
                reason: "invalid member or endpoint",
            }
            .into());
        }
        if let Some(delegation) = &self.delegation {
            if delegation.issuer != self.issuer
                || delegation.network != self.publisher_network
                || delegation.relation != self.relation
            {
                return Err(Error::Rpc(RpcFailure::PeeringIssuerNotDelegated));
            }
            if let Some(scope) = delegation.scope {
                let holder = identity::node_id(&self.issuer);
                if self.members.len() > 1
                    || !self.members.is_empty() && self.fields & DISCOVERY_FIELD_MEMBERS == 0
                    || !self.candidates.is_empty() && self.fields & DISCOVERY_FIELD_CANDIDATES == 0
                    || !self.services.is_empty()
                    || self.members.iter().any(|m| {
                        m.subject != PeeringSubject::Member(holder)
                            || m.group != scope.group
                            || !m.services.is_empty()
                            || m.addresses.iter().any(|ip| !scope.owns(*ip))
                    })
                    || self.candidates.iter().any(|candidate| candidate.node != holder)
                {
                    return Err(Error::Rpc(RpcFailure::PeeringGrantOutOfScope));
                }
            }
        }
        Ok(())
    }

    fn wire_version(&self) -> u8 {
        if self.requester_identity.is_guest() || self.members.iter().any(|member| member.subject.is_guest()) {
            2
        } else {
            1
        }
    }

    fn body(&self) -> Result<Vec<u8>> {
        let mut out = Vec::new();
        out.extend(self.publisher_network);
        out.extend(self.relation.bytes());
        if self.wire_version() == 2 {
            put_subject(&mut out, &self.requester_identity);
        } else {
            out.extend(self.requester);
        }
        out.extend(self.version.to_be_bytes());
        out.push(self.fields);
        out.push(u8::try_from(self.members.len()).map_err(|_| Error::Rpc(RpcFailure::ResourceExhausted))?);
        for member in &self.members {
            if self.wire_version() == 2 {
                put_subject(&mut out, &member.subject);
            } else {
                out.extend(member.node);
            }
            match member.group {
                Some(group) if group != 0 => {
                    out.push(1);
                    out.extend(group.to_be_bytes());
                }
                _ => out.push(0),
            }
            out.push(member.addresses.len() as u8);
            for address in &member.addresses {
                put_ip(&mut out, *address);
            }
            out.push(member.services.len() as u8);
            for service in &member.services {
                put_service(&mut out, service);
            }
        }
        out.push(self.services.len() as u8);
        for service in &self.services {
            put_service(&mut out, service);
        }
        out.push(self.candidates.len() as u8);
        for candidate in &self.candidates {
            out.extend(candidate.node);
            let address = candidate.endpoint.ip();
            out.push(if address.is_ipv6() { 6 } else { 4 });
            if let IpAddr::V4(v4) = address {
                out.extend(v4.to_ipv6_mapped().octets());
            } else if let IpAddr::V6(v6) = address {
                out.extend(v6.octets());
            }
            out.extend(candidate.endpoint.port().to_be_bytes());
        }
        out.extend(self.not_before.to_be_bytes());
        out.extend(self.expires.to_be_bytes());
        out.extend(self.issuer);
        out.push(u8::from(self.delegation.is_some()));
        if let Some(delegation) = &self.delegation {
            out.extend(delegation.encode());
        }
        Ok(out)
    }

    pub fn encode(&self) -> Result<Vec<u8>> {
        self.validate()?;
        let body = self.body()?;
        if body.len() + 5 + 64 > DIRECTORY_RECORD_MAX_BYTES {
            return Err(Error::Rpc(RpcFailure::RequestTooLarge));
        }
        let mut out = DIRECTORY_MAGIC.to_vec();
        out.push(self.wire_version());
        out.extend(body);
        out.extend(self.signature);
        Ok(out)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < 5 + 64 + 8 || bytes.len() > DIRECTORY_RECORD_MAX_BYTES || &bytes[..4] != DIRECTORY_MAGIC {
            return Err(DecodeError::InvalidLength {
                field: "directory record",
                expected: DIRECTORY_RECORD_MAX_BYTES,
                actual: bytes.len(),
            }
            .into());
        }
        let version_byte = bytes[4];
        if !matches!(version_byte, 1 | 2) {
            return Err(DecodeError::UnsupportedVersion(version_byte).into());
        }
        let end = bytes.len() - 64;
        let signature = bytes[end..].try_into().expect("checked record signature");
        let mut r = Reader::new(&bytes[5..end]);
        let publisher_network = r.array()?;
        let relation = PeeringRelationId::from_bytes(r.array()?)?;
        let requester_identity = if version_byte == 1 {
            PeeringSubject::Member(r.array()?)
        } else {
            read_subject(&mut r)?
        };
        let requester = requester_identity.id();
        let version = r.u64()?;
        let fields = r.byte()?;
        let member_count = r.byte()? as usize;
        if member_count > DIRECTORY_MAX_MEMBERS {
            return Err(Error::Rpc(RpcFailure::ResourceExhausted));
        }
        let mut members = Vec::with_capacity(member_count);
        for _ in 0..member_count {
            let subject = if version_byte == 1 {
                PeeringSubject::Member(r.array()?)
            } else {
                read_subject(&mut r)?
            };
            let node = subject.id();
            let group = match r.byte()? {
                0 => None,
                1 => {
                    let group = r.u32()?;
                    if group == 0 {
                        return Err(DecodeError::ZeroField {
                            field: "directory member group",
                        }
                        .into());
                    }
                    Some(group)
                }
                _ => {
                    return Err(DecodeError::InvalidValue {
                        field: "directory member group",
                        reason: "invalid group flag",
                    }
                    .into());
                }
            };
            let address_count = r.byte()? as usize;
            if address_count > DIRECTORY_MAX_ADDRESSES {
                return Err(Error::Rpc(RpcFailure::ResourceExhausted));
            }
            let mut addresses = Vec::with_capacity(address_count);
            for _ in 0..address_count {
                addresses.push(r.ip()?);
            }
            let service_count = r.byte()? as usize;
            if service_count > DIRECTORY_MAX_SERVICES {
                return Err(Error::Rpc(RpcFailure::ResourceExhausted));
            }
            let mut services = Vec::with_capacity(service_count);
            for _ in 0..service_count {
                services.push(r.service()?);
            }
            members.push(DirectoryMember {
                node,
                subject,
                group,
                addresses,
                services,
            });
        }
        let service_count = r.byte()? as usize;
        if service_count > DIRECTORY_MAX_SERVICES {
            return Err(Error::Rpc(RpcFailure::ResourceExhausted));
        }
        let mut services = Vec::with_capacity(service_count);
        for _ in 0..service_count {
            services.push(r.service()?);
        }
        let candidate_count = r.byte()? as usize;
        if candidate_count > DIRECTORY_MAX_CANDIDATES {
            return Err(Error::Rpc(RpcFailure::ResourceExhausted));
        }
        let mut candidates = Vec::with_capacity(candidate_count);
        for _ in 0..candidate_count {
            let node = r.array()?;
            let family = r.byte()?;
            let raw = Ipv6Addr::from(r.array::<16>()?);
            let port = r.u16()?;
            let address = match family {
                4 => IpAddr::V4(raw.to_ipv4_mapped().ok_or(DecodeError::InvalidValue {
                    field: "directory candidate",
                    reason: "IPv4 address must use IPv4-mapped encoding",
                })?),
                6 if raw.to_ipv4_mapped().is_none() => IpAddr::V6(raw),
                _ => {
                    return Err(DecodeError::InvalidValue {
                        field: "directory candidate",
                        reason: "invalid address family",
                    }
                    .into());
                }
            };
            candidates.push(DirectoryCandidate {
                node,
                endpoint: SocketAddr::new(address, port),
            });
        }
        let not_before = r.u64()?;
        let expires = r.u64()?;
        let issuer = r.array()?;
        let present = r.byte()?;
        let delegation = match present {
            0 => None,
            1 => Some(PeeringIssuerDelegation::decode(r.take(r.bytes.len() - r.pos)?)?),
            _ => {
                return Err(DecodeError::InvalidValue {
                    field: "directory delegation",
                    reason: "delegation flag must be zero or one",
                }
                .into());
            }
        };
        r.done()?;
        let record = Self {
            relation,
            publisher_network,
            requester,
            requester_identity,
            version,
            fields,
            members,
            services,
            candidates,
            not_before,
            expires,
            issuer,
            delegation,
            signature,
        };
        record.validate()?;
        Ok(record)
    }

    pub fn verify_for_requester(
        &self,
        root: [u8; 32],
        expected_network: NetworkId,
        expected_relation: PeeringRelationId,
        expected_requester: NodeId,
        now: u64,
    ) -> Result<()> {
        self.verify_for_requester_subject(
            root,
            expected_network,
            expected_relation,
            &PeeringSubject::Member(expected_requester),
            now,
        )
    }

    pub fn verify_for_requester_subject(
        &self,
        root: [u8; 32],
        expected_network: NetworkId,
        expected_relation: PeeringRelationId,
        expected_requester: &PeeringSubject,
        now: u64,
    ) -> Result<()> {
        self.validate()?;
        if self.publisher_network != expected_network
            || self.relation != expected_relation
            || &self.requester_identity != expected_requester
            || !(self.not_before..self.expires).contains(&now)
        {
            return Err(Error::Rpc(RpcFailure::PeeringDenied));
        }
        if self.issuer == root {
            // 根可直接发布受限目录视图。
        } else {
            let delegation = self
                .delegation
                .as_ref()
                .ok_or(Error::Rpc(RpcFailure::PeeringIssuerNotDelegated))?;
            delegation.verify_scoped(
                root,
                expected_network,
                expected_relation,
                DELEGATION_PURPOSE_DISCOVERY,
                now,
            )?;
            if self.not_before < delegation.not_before || self.expires > delegation.expires {
                return Err(Error::Rpc(RpcFailure::PeeringDelegationExpired));
            }
        }
        identity::verify_signature(&self.issuer, &signed(DIRECTORY_DOMAIN, &self.body()?), &self.signature)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DirectoryTarget {
    Node(NodeId),
    Address(IpAddr),
    Name(String),
}

/// 由借用网络根或获准发现签发者签名的受限查询。回复方据此核验请求者主体和查询范围。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DirectoryQuery {
    pub relation: PeeringRelationId,
    pub requester_network: NetworkId,
    pub requester: NodeId,
    pub requester_identity: PeeringSubject,
    pub group: Option<u32>,
    pub fields: u8,
    pub list: bool,
    pub target: Option<NodeId>,
    pub target_address: Option<IpAddr>,
    pub target_name: Option<String>,
    pub not_before: u64,
    pub expires: u64,
    pub issuer: [u8; 32],
    pub delegation: Option<PeeringIssuerDelegation>,
    pub signature: [u8; 64],
}

impl DirectoryQuery {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        relation: PeeringRelationId,
        requester_network: NetworkId,
        requester: NodeId,
        group: Option<u32>,
        fields: u8,
        list: bool,
        target: Option<NodeId>,
        not_before: u64,
        expires: u64,
    ) -> Result<Self> {
        Self::new_subject(
            relation,
            requester_network,
            PeeringSubject::Member(requester),
            group,
            fields,
            list,
            target.map(DirectoryTarget::Node),
            not_before,
            expires,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn new_subject(
        relation: PeeringRelationId,
        requester_network: NetworkId,
        requester_identity: PeeringSubject,
        group: Option<u32>,
        fields: u8,
        list: bool,
        target: Option<DirectoryTarget>,
        not_before: u64,
        expires: u64,
    ) -> Result<Self> {
        let (target_node, target_address, target_name) = match target {
            None => (None, None, None),
            Some(DirectoryTarget::Node(node)) => (Some(node), None, None),
            Some(DirectoryTarget::Address(address)) => (None, Some(address), None),
            Some(DirectoryTarget::Name(name)) => (None, None, Some(name)),
        };
        let query = Self {
            relation,
            requester_network,
            requester: requester_identity.id(),
            requester_identity,
            group,
            fields,
            list,
            target: target_node,
            target_address,
            target_name,
            not_before,
            expires,
            issuer: [0; 32],
            delegation: None,
            signature: [0; 64],
        };
        query.validate()?;
        Ok(query)
    }

    pub fn target_selector(&self) -> Option<DirectoryTarget> {
        if let Some(node) = self.target {
            Some(DirectoryTarget::Node(node))
        } else if let Some(address) = self.target_address {
            Some(DirectoryTarget::Address(address))
        } else {
            self.target_name.clone().map(DirectoryTarget::Name)
        }
    }

    pub fn requester_subject_info(&self) -> PeeringSubjectInfo {
        PeeringSubjectInfo {
            subject: self.requester_identity,
            group: self.group,
            active: true,
        }
    }

    pub fn with_delegation(mut self, delegation: PeeringIssuerDelegation) -> Result<Self> {
        if delegation.relation != self.relation
            || delegation.network != self.requester_network
            || (self.issuer != [0; 32] && delegation.issuer != self.issuer)
        {
            return Err(Error::Rpc(RpcFailure::PeeringIssuerNotDelegated));
        }
        self.issuer = delegation.issuer;
        self.delegation = Some(delegation);
        self.validate()?;
        Ok(self)
    }

    pub fn sign(mut self, issuer: &Identity) -> Result<Self> {
        if self.issuer != [0; 32] && self.issuer != issuer.public() {
            return Err(Error::Rpc(RpcFailure::PeeringIssuerNotDelegated));
        }
        self.issuer = issuer.public();
        self.validate()?;
        if let Some(delegation) = &self.delegation
            && delegation.issuer != self.issuer
        {
            return Err(Error::Rpc(RpcFailure::PeeringIssuerNotDelegated));
        }
        self.signature = issuer.sign(&signed(DIRECTORY_QUERY_DOMAIN, &self.body()?));
        Ok(self)
    }

    fn validate(&self) -> Result<()> {
        let selector_count = usize::from(self.target.is_some())
            + usize::from(self.target_address.is_some())
            + usize::from(self.target_name.is_some());
        if self.requester_network == [0; 6]
            || self.requester == [0; 32]
            || self.requester_identity.validate().is_err()
            || self.requester_identity.id() != self.requester
            || self.requester_identity.is_guest() && self.group.is_some()
            || self.requester_identity.is_guest()
                && matches!(&self.requester_identity, PeeringSubject::Guest { network, .. } if *network != self.requester_network)
            || self.group == Some(0)
            || self.fields == 0
            || self.fields & !DISCOVERY_FIELDS_ALL != 0
            || self.target == Some([0; 32])
            || selector_count > 1
            || self.target_address.is_some_and(|address| address.is_unspecified())
            || self
                .target_name
                .as_ref()
                .is_some_and(|name| name.is_empty() || name.len() > 255 || name.contains('\0'))
            || self.expires <= self.not_before
            || self.expires.saturating_sub(self.not_before) > 300
            || self.relation.bytes() == [0; 32]
        {
            return Err(DecodeError::InvalidValue {
                field: "directory query",
                reason: "invalid network, subject, target selector, fields or validity",
            }
            .into());
        }
        if let Some(delegation) = &self.delegation
            && (delegation.relation != self.relation
                || delegation.network != self.requester_network
                || delegation.issuer != self.issuer)
        {
            return Err(Error::Rpc(RpcFailure::PeeringIssuerNotDelegated));
        }
        if let Some(scope) = self.delegation.as_ref().and_then(|d| d.scope)
            && (self.requester_identity != PeeringSubject::Member(identity::node_id(&self.issuer))
                || self.group != scope.group)
        {
            return Err(Error::Rpc(RpcFailure::PeeringGrantOutOfScope));
        }
        Ok(())
    }

    fn wire_version(&self) -> u8 {
        if self.requester_identity.is_guest() || self.target_address.is_some() || self.target_name.is_some() {
            2
        } else {
            1
        }
    }

    fn body(&self) -> Result<Vec<u8>> {
        let mut out = Vec::with_capacity(200);
        out.extend(self.relation.bytes());
        out.extend(self.requester_network);
        if self.wire_version() == 2 {
            put_subject(&mut out, &self.requester_identity);
        } else {
            out.extend(self.requester);
        }
        match self.group {
            Some(group) => {
                out.push(1);
                out.extend(group.to_be_bytes());
            }
            None => out.push(0),
        }
        out.push(self.fields);
        out.push(u8::from(self.list));
        if self.target_address.is_some() || self.target_name.is_some() {
            if let Some(address) = self.target_address {
                out.push(2);
                put_ip(&mut out, address);
            } else if let Some(name) = &self.target_name {
                out.push(3);
                out.extend((name.len() as u16).to_be_bytes());
                out.extend(name.as_bytes());
            }
        } else {
            match self.target {
                Some(target) => {
                    out.push(1);
                    out.extend(target);
                }
                None => out.push(0),
            }
        }
        out.extend(self.not_before.to_be_bytes());
        out.extend(self.expires.to_be_bytes());
        out.extend(self.issuer);
        out.push(u8::from(self.delegation.is_some()));
        if let Some(delegation) = &self.delegation {
            out.extend(delegation.encode());
        }
        Ok(out)
    }

    pub fn encode(&self) -> Result<Vec<u8>> {
        if self.issuer == [0; 32] {
            return Err(DecodeError::ZeroField {
                field: "directory query issuer",
            }
            .into());
        }
        self.validate()?;
        let body = self.body()?;
        if body.len() + 5 + 64 > DIRECTORY_QUERY_MAX_BYTES {
            return Err(Error::Rpc(RpcFailure::RequestTooLarge));
        }
        let mut out = DIRECTORY_QUERY_MAGIC.to_vec();
        out.push(self.wire_version());
        out.extend(body);
        out.extend(self.signature);
        Ok(out)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < 5 + 64 + 123 || bytes.len() > DIRECTORY_QUERY_MAX_BYTES || &bytes[..4] != DIRECTORY_QUERY_MAGIC
        {
            return Err(DecodeError::InvalidLength {
                field: "directory query",
                expected: DIRECTORY_QUERY_MAX_BYTES,
                actual: bytes.len(),
            }
            .into());
        }
        let version_byte = bytes[4];
        if !matches!(version_byte, 1 | 2) {
            return Err(DecodeError::UnsupportedVersion(version_byte).into());
        }
        let end = bytes.len() - 64;
        let signature = bytes[end..].try_into().expect("checked query signature");
        let mut r = Reader::new(&bytes[5..end]);
        let relation = PeeringRelationId::from_bytes(r.array()?)?;
        let requester_network = r.array()?;
        let requester_identity = if version_byte == 1 {
            PeeringSubject::Member(r.array()?)
        } else {
            read_subject(&mut r)?
        };
        let requester = requester_identity.id();
        let group = match r.byte()? {
            0 => None,
            1 => Some(r.u32()?),
            _ => {
                return Err(DecodeError::InvalidValue {
                    field: "directory query group",
                    reason: "group flag must be zero or one",
                }
                .into());
            }
        };
        let fields = r.byte()?;
        let list = match r.byte()? {
            0 => false,
            1 => true,
            _ => {
                return Err(DecodeError::InvalidValue {
                    field: "directory query list",
                    reason: "list flag must be zero or one",
                }
                .into());
            }
        };
        let mut target = None;
        let mut target_address = None;
        let mut target_name = None;
        match r.byte()? {
            0 => {}
            1 => target = Some(r.array()?),
            2 if version_byte == 2 => target_address = Some(r.ip()?),
            3 if version_byte == 2 => {
                let length = usize::from(r.u16()?);
                if length == 0 || length > 255 {
                    return Err(DecodeError::InvalidValue {
                        field: "directory query target name",
                        reason: "name length out of range",
                    }
                    .into());
                }
                let raw = r.take(length)?;
                let name = std::str::from_utf8(raw).map_err(|_| DecodeError::InvalidValue {
                    field: "directory query target name",
                    reason: "name must be UTF-8",
                })?;
                if name.contains('\0') {
                    return Err(DecodeError::InvalidValue {
                        field: "directory query target name",
                        reason: "name contains NUL",
                    }
                    .into());
                }
                target_name = Some(name.to_owned());
            }
            _ => {
                return Err(DecodeError::InvalidValue {
                    field: "directory query target",
                    reason: "unknown target selector",
                }
                .into());
            }
        }
        let not_before = r.u64()?;
        let expires = r.u64()?;
        let issuer = r.array()?;
        let delegation = match r.byte()? {
            0 => None,
            1 => Some(PeeringIssuerDelegation::decode(r.take(r.bytes.len() - r.pos)?)?),
            _ => {
                return Err(DecodeError::InvalidValue {
                    field: "directory query delegation",
                    reason: "delegation flag must be zero or one",
                }
                .into());
            }
        };
        r.done()?;
        let query = Self {
            relation,
            requester_network,
            requester,
            requester_identity,
            group,
            fields,
            list,
            target,
            target_address,
            target_name,
            not_before,
            expires,
            issuer,
            delegation,
            signature,
        };
        query.validate()?;
        if query.issuer == [0; 32] {
            return Err(DecodeError::ZeroField {
                field: "directory query issuer",
            }
            .into());
        }
        Ok(query)
    }

    pub fn verify_for_responder(
        &self,
        root: [u8; 32],
        expected_requester_network: NetworkId,
        expected_relation: PeeringRelationId,
        now: u64,
    ) -> Result<()> {
        self.validate()?;
        if self.requester_network != expected_requester_network
            || self.relation != expected_relation
            || !(self.not_before..self.expires).contains(&now)
        {
            return Err(Error::Rpc(RpcFailure::PeeringDenied));
        }
        if self.issuer != root {
            let delegation = self
                .delegation
                .as_ref()
                .ok_or(Error::Rpc(RpcFailure::PeeringIssuerNotDelegated))?;
            delegation.verify_scoped(
                root,
                expected_requester_network,
                expected_relation,
                DELEGATION_PURPOSE_DISCOVERY,
                now,
            )?;
            if self.not_before < delegation.not_before || self.expires > delegation.expires {
                return Err(Error::Rpc(RpcFailure::PeeringDelegationExpired));
            }
        }
        identity::verify_signature(
            &self.issuer,
            &signed(DIRECTORY_QUERY_DOMAIN, &self.body()?),
            &self.signature,
        )
    }

    pub fn requester_info(&self) -> PeeringMemberInfo {
        PeeringMemberInfo {
            node: self.requester,
            group: self.group,
            active: true,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DirectoryCacheKey {
    pub relation: PeeringRelationId,
    pub relation_generation: u64,
    pub relation_op: OpId,
    pub requester: NodeId,
    pub purpose: PeeringPurpose,
    pub policy_op: OpId,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CacheValue<T> {
    pub value: Option<T>,
    pub expires: u64,
}

/// 有界正负缓存。键包含关系、查询主体、用途和策略版本，撤销后旧键不再命中。
pub struct DirectoryCache<T> {
    entries: BTreeMap<DirectoryCacheKey, CacheValue<T>>,
    capacity: usize,
}

impl<T> Default for DirectoryCache<T> {
    fn default() -> Self {
        Self {
            entries: BTreeMap::new(),
            capacity: DIRECTORY_CACHE_CAPACITY,
        }
    }
}

impl<T> DirectoryCache<T> {
    pub fn new(capacity: usize) -> Result<Self> {
        if capacity == 0 || capacity > DIRECTORY_CACHE_CAPACITY {
            return Err(Error::Rpc(RpcFailure::InvalidArgument));
        }
        Ok(Self {
            entries: BTreeMap::new(),
            capacity,
        })
    }

    pub fn get(&mut self, key: &DirectoryCacheKey, now: u64) -> Option<Option<&T>> {
        if self.entries.get(key).is_some_and(|entry| entry.expires <= now) {
            self.entries.remove(key);
        }
        self.entries.get(key).map(|entry| entry.value.as_ref())
    }

    /// 只读查询；过期条目不改变缓存，由周期清理回收。
    pub fn peek(&self, key: &DirectoryCacheKey, now: u64) -> Option<Option<&T>> {
        self.entries
            .get(key)
            .filter(|entry| entry.expires == u64::MAX || entry.expires > now)
            .map(|entry| entry.value.as_ref())
    }

    pub fn insert(&mut self, key: DirectoryCacheKey, value: Option<T>, expires: u64, now: u64) -> Result<()> {
        if expires == 0 || (expires != u64::MAX && expires <= now) {
            return Err(Error::Rpc(RpcFailure::InvalidArgument));
        }
        self.prune(now);
        if !self.entries.contains_key(&key) && self.entries.len() >= self.capacity {
            return Err(Error::Rpc(RpcFailure::ResourceExhausted));
        }
        self.entries.insert(key, CacheValue { value, expires });
        Ok(())
    }

    pub fn clear_relation(&mut self, relation: PeeringRelationId) {
        self.entries.retain(|key, _| key.relation != relation);
    }

    pub fn prune(&mut self, now: u64) {
        self.entries
            .retain(|_, entry| entry.expires == u64::MAX || entry.expires > now);
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

fn valid_address(address: IpAddr) -> bool {
    !matches!(address, IpAddr::V6(value) if value.to_ipv4_mapped().is_some())
        && !address.is_unspecified()
        && !address.is_multicast()
}

fn signed(domain: &[u8], body: &[u8]) -> Vec<u8> {
    let mut out = domain.to_vec();
    out.extend(body);
    out
}

fn put_ip(out: &mut Vec<u8>, address: IpAddr) {
    match address {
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

fn put_service(out: &mut Vec<u8>, service: &DirectoryService) {
    out.extend(service.service);
    out.push(service.protocol);
    out.extend(service.port.to_be_bytes());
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
            if network == [0; 6] || public == [0; 32] || id != guest_id(network, &public) || id == [0; 32] {
                return Err(DecodeError::InvalidValue {
                    field: "directory subject",
                    reason: "guest id does not match network and public key",
                }
                .into());
            }
            PeeringSubject::Guest { network, public, id }
        }
        _ => {
            return Err(DecodeError::InvalidValue {
                field: "directory subject",
                reason: "unsupported subject category",
            }
            .into());
        }
    };
    subject.validate()?;
    Ok(subject)
}

struct Reader<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, pos: 0 }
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
        Ok(self.take(N)?.try_into().expect("checked width"))
    }
    fn byte(&mut self) -> Result<u8> {
        Ok(self.take(1)?[0])
    }
    fn u16(&mut self) -> Result<u16> {
        Ok(u16::from_be_bytes(self.array()?))
    }
    fn u32(&mut self) -> Result<u32> {
        Ok(u32::from_be_bytes(self.array()?))
    }
    fn u64(&mut self) -> Result<u64> {
        Ok(u64::from_be_bytes(self.array()?))
    }
    fn ip(&mut self) -> Result<IpAddr> {
        let family = self.byte()?;
        let raw = Ipv6Addr::from(self.array::<16>()?);
        match family {
            4 => Ok(IpAddr::V4(raw.to_ipv4_mapped().ok_or(DecodeError::InvalidValue {
                field: "directory address",
                reason: "IPv4 address must use IPv4-mapped encoding",
            })?)),
            6 if raw.to_ipv4_mapped().is_none() => Ok(IpAddr::V6(raw)),
            _ => Err(DecodeError::InvalidValue {
                field: "directory address",
                reason: "invalid address family",
            }
            .into()),
        }
    }
    fn service(&mut self) -> Result<DirectoryService> {
        Ok(DirectoryService {
            service: self.array()?,
            protocol: self.byte()?,
            port: self.u16()?,
        })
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
    use crate::management::{DISCOVERY_FIELD_MEMBERS, DhtMode, PERMANENT, PeeringDiscoveryPolicy};
    use crate::peering::authorization::{PeeringMemberInfo, PeeringMemberSelector};
    use std::net::Ipv4Addr;

    const NET_A: NetworkId = [0xa1; 6];
    const NET_B: NetworkId = [0xb2; 6];
    const NODE_A1: NodeId = [0x11; 32];
    const NODE_A2: NodeId = [0x12; 32];
    const NODE_B1: NodeId = [0x21; 32];
    const NOW: u64 = 10_000;

    fn relation() -> PeeringRelationId {
        PeeringRelationId::derive(NET_A, &[0xaa; 32], NET_B, &[0xbb; 32]).unwrap()
    }

    fn relation_view() -> PeeringRelation {
        PeeringRelation {
            remote_network: NET_A,
            remote_root: [0xaa; 32],
            generation: 1,
            not_before: NOW - 10,
            expires: NOW + 600,
            expected_op: OpId::NONE,
            enabled: true,
        }
    }

    fn policy(fields: u8) -> PeeringDiscoveryPolicy {
        PeeringDiscoveryPolicy {
            relation: relation(),
            version: 1,
            visibility: DiscoveryVisibility::OnDemand,
            audience: PeeringMemberSelector::Fixed(NODE_A1),
            targets: PeeringMemberSelector::Dynamic {
                group: None,
                include_future: true,
            },
            fields,
            valid_until: NOW + 300,
            expected_op: OpId::NONE,
            enabled: true,
            dht: DhtMode::Off,
        }
    }

    fn member_info(node: NodeId) -> PeeringMemberInfo {
        PeeringMemberInfo {
            node,
            group: Some(1),
            active: true,
        }
    }

    fn view_member(node: NodeId) -> DirectoryMember {
        DirectoryMember {
            node,
            subject: PeeringSubject::Member(node),
            group: Some(1),
            addresses: vec![IpAddr::V4(Ipv4Addr::new(10, 97, 0, 2))],
            services: vec![DirectoryService {
                service: [7; 16],
                protocol: 6,
                port: 443,
            }],
        }
    }

    #[test]
    fn unauthorized_query_is_indistinguishable_and_enumeration_is_prohibited() {
        let relation = relation_view();
        let policy = policy(DISCOVERY_FIELD_MEMBERS | DISCOVERY_FIELD_SERVICES);
        let allowed = evaluate_discovery(
            &relation,
            Some(&policy),
            &member_info(NODE_A1),
            NOW,
            false,
            DISCOVERY_FIELD_MEMBERS,
        );
        assert!(allowed.allowed());
        assert_eq!(
            evaluate_discovery(
                &relation,
                Some(&policy),
                &member_info(NODE_A2),
                NOW,
                false,
                DISCOVERY_FIELD_MEMBERS
            ),
            DiscoveryOutcome::Unavailable
        );
        assert_eq!(
            evaluate_discovery(
                &relation,
                Some(&policy),
                &member_info(NODE_A1),
                NOW,
                true,
                DISCOVERY_FIELD_MEMBERS
            ),
            DiscoveryOutcome::EnumerationForbidden
        );
        assert_eq!(
            evaluate_discovery(
                &relation,
                Some(&policy),
                &member_info(NODE_A1),
                NOW,
                false,
                DISCOVERY_FIELD_CANDIDATES
            ),
            DiscoveryOutcome::FieldForbidden
        );
        let disabled = PeeringDiscoveryPolicy {
            enabled: false,
            ..policy.clone()
        };
        assert_eq!(
            evaluate_discovery(
                &relation,
                Some(&disabled),
                &member_info(NODE_A1),
                NOW,
                false,
                DISCOVERY_FIELD_MEMBERS
            ),
            DiscoveryOutcome::Unavailable
        );
        let expired = PeeringDiscoveryPolicy {
            valid_until: NOW,
            ..policy
        };
        assert_eq!(
            evaluate_discovery(
                &relation,
                Some(&expired),
                &member_info(NODE_A1),
                NOW,
                false,
                DISCOVERY_FIELD_MEMBERS
            ),
            DiscoveryOutcome::Unavailable
        );
    }

    #[test]
    fn directory_view_filters_members_services_and_candidates() {
        let policy = policy(DISCOVERY_FIELD_MEMBERS | DISCOVERY_FIELD_SERVICES);
        let outcome = evaluate_discovery(
            &relation_view(),
            Some(&policy),
            &member_info(NODE_A1),
            NOW,
            false,
            DISCOVERY_FIELD_MEMBERS | DISCOVERY_FIELD_SERVICES,
        );
        let view = build_directory_view(
            relation(),
            &policy,
            outcome,
            Some(NODE_B1),
            [view_member(NODE_B1), view_member([0x22; 32])],
            [DirectoryCandidate {
                node: NODE_B1,
                endpoint: "192.0.2.10:40000".parse().unwrap(),
            }],
        )
        .unwrap()
        .unwrap();
        assert_eq!(view.members.len(), 1);
        assert_eq!(view.members[0].node, NODE_B1);
        assert_eq!(view.services.len(), 1);
        assert!(view.candidates.is_empty());
        assert_eq!(view.members[0].addresses.len(), 1);
    }

    #[test]
    fn signed_directory_record_binds_audience_fields_and_delegated_publisher() {
        let root = Identity::generate().unwrap();
        let issuer = Identity::generate().unwrap();
        let delegation = PeeringIssuerDelegation::sign(
            &root,
            NET_B,
            relation(),
            issuer.public(),
            DELEGATION_PURPOSE_DISCOVERY,
            NOW,
            NOW + 600,
        )
        .unwrap();
        let policy = policy(DISCOVERY_FIELD_MEMBERS);
        let outcome = evaluate_discovery(
            &relation_view(),
            Some(&policy),
            &member_info(NODE_A1),
            NOW,
            false,
            DISCOVERY_FIELD_MEMBERS,
        );
        let mut view = build_directory_view(relation(), &policy, outcome, Some(NODE_B1), [view_member(NODE_B1)], [])
            .unwrap()
            .unwrap();
        view.requester = NODE_A1;
        let record = DirectoryRecord::from_view(&view, NET_B, NOW, NOW + 60)
            .unwrap()
            .with_delegation(delegation)
            .unwrap()
            .sign(&issuer)
            .unwrap();
        let encoded = record.encode().unwrap();
        let decoded = DirectoryRecord::decode(&encoded).unwrap();
        assert_eq!(decoded, record);
        decoded
            .verify_for_requester(root.public(), NET_B, relation(), NODE_A1, NOW + 1)
            .unwrap();
        assert!(
            decoded
                .verify_for_requester(root.public(), NET_B, relation(), NODE_A2, NOW + 1)
                .is_err()
        );
        assert!(
            decoded
                .verify_for_requester(root.public(), NET_B, relation(), NODE_A1, NOW + 60)
                .is_err()
        );
        assert!(decoded.candidates.is_empty());
    }

    #[test]
    fn directory_query_binds_requester_network_subject_fields_and_expiry() {
        let issuer = Identity::generate().unwrap();
        let query = DirectoryQuery::new(
            relation(),
            NET_A,
            NODE_A1,
            Some(7),
            DISCOVERY_FIELD_MEMBERS,
            false,
            Some(NODE_B1),
            NOW,
            NOW + 60,
        )
        .unwrap()
        .sign(&issuer)
        .unwrap();
        let encoded = query.encode().unwrap();
        let decoded = DirectoryQuery::decode(&encoded).unwrap();
        assert_eq!(decoded, query);
        decoded
            .verify_for_responder(issuer.public(), NET_A, relation(), NOW + 1)
            .unwrap();
        assert!(
            decoded
                .verify_for_responder(issuer.public(), NET_B, relation(), NOW + 1)
                .is_err()
        );
        assert!(
            decoded
                .verify_for_responder(issuer.public(), NET_A, relation(), NOW + 60)
                .is_err()
        );
        let mut tampered = encoded;
        tampered[60] ^= 1;
        let tampered = DirectoryQuery::decode(&tampered).unwrap();
        assert!(
            tampered
                .verify_for_responder(issuer.public(), NET_A, relation(), NOW + 1)
                .is_err()
        );
        assert!(
            DirectoryQuery::new(
                relation(),
                NET_A,
                NODE_A1,
                Some(0),
                DISCOVERY_FIELD_MEMBERS,
                false,
                None,
                NOW,
                NOW + 60,
            )
            .is_err()
        );
    }

    #[test]
    fn cache_keys_separate_subjects_and_policy_revisions_and_bound_negative_entries() {
        let mut cache: DirectoryCache<u32> = DirectoryCache::new(4).unwrap();
        let op = OpId::from_bytes([1; 32]);
        let key = DirectoryCacheKey {
            relation: relation(),
            relation_generation: 1,
            relation_op: OpId::from_bytes([3; 32]),
            requester: NODE_A1,
            purpose: PeeringPurpose::Discovery,
            policy_op: op,
        };
        cache.insert(key, Some(7), NOW + 10, NOW).unwrap();
        assert_eq!(cache.get(&key, NOW + 1), Some(Some(&7)));
        let next_relation = DirectoryCacheKey {
            relation_generation: 2,
            ..key
        };
        assert_eq!(cache.get(&next_relation, NOW + 1), None);
        let next_relation_op = DirectoryCacheKey {
            relation_op: OpId::from_bytes([4; 32]),
            ..key
        };
        assert_eq!(cache.get(&next_relation_op, NOW + 1), None);
        let other_subject = DirectoryCacheKey {
            requester: NODE_A2,
            ..key
        };
        assert_eq!(cache.get(&other_subject, NOW + 1), None);
        let next_revision = DirectoryCacheKey {
            policy_op: OpId::from_bytes([2; 32]),
            ..key
        };
        assert_eq!(cache.get(&next_revision, NOW + 1), None);
        let denied = DirectoryCacheKey {
            requester: NODE_A2,
            ..key
        };
        cache.insert(denied, None, NOW + 5, NOW).unwrap();
        assert_eq!(cache.get(&denied, NOW + 2), Some(None));
        assert_eq!(cache.get(&denied, NOW + 5), None);
        cache.clear_relation(relation());
        assert!(cache.is_empty());
        let _ = PERMANENT;
    }
}
