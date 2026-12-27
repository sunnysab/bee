//! 普通跨网成员转发：同网成员经已认证成员路径转交控制与业务包，跨网跳到目标关系会话。
//!
//! 转发跳只负责转交密文外层的成员信封；最终接收端重新核对发起成员凭据、访问凭据、
//! 关系代次、本侧规则和资源策略，不把转发者身份当作最终业务主体。

use crate::{Node, peering::ForwardingSession};
use bee_core::{
    Error, NodeId, Result, RpcFailure,
    management::AddressClaimKind,
    packet::PacketView,
    peering::{
        authorization::{
            AccessDirection, AccessRequest, DELEGATION_PURPOSE_ACCESS, PeeringAccessQuery, PeeringRelationId,
        },
        relation_link::PeeringMemberCredential,
    },
};
use bee_path::manager::FlowKey;
use std::{
    collections::{BTreeMap, VecDeque},
    net::IpAddr,
};

pub(crate) const FORWARD_PORT: u16 = 47890;
const MEMBER_MAGIC: &[u8; 4] = b"RFL1";
const RELATION_MAGIC: &[u8; 4] = b"RFW1";
const ENVELOPE_MAX: usize = 2000;
const CREDENTIAL_MAX: usize = 512;
const PENDING_FORWARD_LIMIT: usize = 64;
const PENDING_FORWARD_TTL_SECS: u64 = 10;
const CACHED_CREDENTIAL_LIMIT: usize = 128;
const MAX_FORWARD_FRAGMENTS: u16 = 16;
const FORWARD_FRAGMENT_TTL_SECS: u64 = 10;
const FORWARD_ASSEMBLY_LIMIT: usize = 32;
const FORWARD_ASSEMBLY_MAX_BYTES: usize = 32 * 1024;
const FORWARD_ENVELOPE_FIXED_OVERHEAD: usize = 149;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ForwardKind {
    ControlRequest,
    ControlResponse,
    Data,
    DataReply,
    /// 携带端到端关系会话帧（RLH1/RLT1）的不透明目标网传输信封；不参与源侧转发解释。
    Relayed,
}

impl ForwardKind {
    fn tag(self) -> u8 {
        match self {
            Self::ControlRequest => 1,
            Self::ControlResponse => 2,
            Self::Data => 3,
            Self::DataReply => 4,
            Self::Relayed => 5,
        }
    }

    fn decode(value: u8) -> Result<Self> {
        match value {
            1 => Ok(Self::ControlRequest),
            2 => Ok(Self::ControlResponse),
            3 => Ok(Self::Data),
            4 => Ok(Self::DataReply),
            5 => Ok(Self::Relayed),
            _ => Err(Error::Decode(bee_core::DecodeError::InvalidValue {
                field: "forward kind",
                reason: "unknown forward envelope kind",
            })),
        }
    }

    pub(crate) fn is_request(self) -> bool {
        matches!(self, Self::ControlRequest | Self::Data)
    }
}

pub(crate) const PAYLOAD_CONTROL: u8 = 1;
pub(crate) const PAYLOAD_DATA: u8 = 2;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ForwardEnvelope {
    pub relation: PeeringRelationId,
    pub kind: ForwardKind,
    pub sender: NodeId,
    pub sender_address: IpAddr,
    pub target: NodeId,
    pub target_address: IpAddr,
    pub payload_kind: u8,
    pub fragment_id: u32,
    pub fragment_index: u16,
    pub fragment_count: u16,
    pub credential: Option<Vec<u8>>,
    pub payload: Vec<u8>,
}

impl ForwardEnvelope {
    pub(crate) fn encode_with_magic(&self, magic: &[u8; 4]) -> Result<Vec<u8>> {
        if self.sender == [0; 32]
            || self.target == [0; 32]
            || self.sender == self.target
            || !valid_address(self.sender_address)
            || !valid_address(self.target_address)
            || !matches!(self.payload_kind, PAYLOAD_CONTROL | PAYLOAD_DATA)
            || self.fragment_count == 0
            || self.fragment_count > MAX_FORWARD_FRAGMENTS
            || self.fragment_index >= self.fragment_count
            || self.fragment_count > 1 && self.fragment_id == 0
            || self.payload.is_empty()
            || self
                .credential
                .as_ref()
                .is_some_and(|credential| credential.len() > CREDENTIAL_MAX)
        {
            return Err(Error::Rpc(RpcFailure::InvalidArgument));
        }
        let credential_len = self.credential.as_ref().map_or(0, Vec::len);
        let payload_len = self.payload.len();
        if payload_len > u16::MAX as usize || credential_len > u16::MAX as usize {
            return Err(Error::Rpc(RpcFailure::RequestTooLarge));
        }
        let total = 4 + 1 + 32 + 32 + 17 + 32 + 17 + 1 + 8 + 1 + 2 + credential_len + 2 + payload_len;
        if total > ENVELOPE_MAX {
            return Err(Error::Rpc(RpcFailure::RequestTooLarge));
        }
        let mut out = Vec::with_capacity(total);
        out.extend(magic);
        out.push(self.kind.tag());
        out.extend(self.relation.bytes());
        out.extend(self.sender);
        put_ip(&mut out, self.sender_address);
        out.extend(self.target);
        put_ip(&mut out, self.target_address);
        out.push(self.payload_kind);
        out.extend(self.fragment_id.to_be_bytes());
        out.extend(self.fragment_index.to_be_bytes());
        out.extend(self.fragment_count.to_be_bytes());
        match &self.credential {
            Some(credential) => {
                out.push(1);
                out.extend((credential.len() as u16).to_be_bytes());
                out.extend(credential);
            }
            None => {
                out.push(0);
                out.extend(0u16.to_be_bytes());
            }
        }
        out.extend((payload_len as u16).to_be_bytes());
        out.extend(&self.payload);
        Ok(out)
    }

    pub(crate) fn encode_member(&self) -> Result<Vec<u8>> {
        self.encode_with_magic(MEMBER_MAGIC)
    }

    pub(crate) fn encode_relation(&self) -> Result<Vec<u8>> {
        self.encode_with_magic(RELATION_MAGIC)
    }

    fn decode_with_magic(bytes: &[u8], magic: &[u8; 4]) -> Result<Self> {
        if bytes.len() < 4 + 1 + 32 + 32 + 17 + 32 + 17 + 1 + 8 + 1 + 2 + 2
            || bytes.len() > ENVELOPE_MAX
            || &bytes[..4] != magic
        {
            return Err(Error::Decode(bee_core::DecodeError::InvalidLength {
                field: "forward envelope",
                expected: ENVELOPE_MAX,
                actual: bytes.len(),
            }));
        }
        let mut pos = 4;
        let kind = ForwardKind::decode(bytes[pos])?;
        pos += 1;
        let relation =
            PeeringRelationId::from_bytes(bytes[pos..pos + 32].try_into().expect("checked envelope length"))?;
        pos += 32;
        let sender: NodeId = bytes[pos..pos + 32].try_into().expect("checked envelope length");
        pos += 32;
        let sender_address = read_ip(bytes, &mut pos)?;
        let target: NodeId = bytes[pos..pos + 32].try_into().expect("checked envelope length");
        pos += 32;
        let target_address = read_ip(bytes, &mut pos)?;
        let payload_kind = bytes[pos];
        pos += 1;
        let fragment_id = u32::from_be_bytes(bytes[pos..pos + 4].try_into().expect("checked envelope length"));
        pos += 4;
        let fragment_index = u16::from_be_bytes(bytes[pos..pos + 2].try_into().expect("checked envelope length"));
        pos += 2;
        let fragment_count = u16::from_be_bytes(bytes[pos..pos + 2].try_into().expect("checked envelope length"));
        pos += 2;
        let credential_flag = bytes[pos];
        pos += 1;
        let credential_len = usize::from(u16::from_be_bytes(
            bytes[pos..pos + 2].try_into().expect("checked envelope length"),
        ));
        pos += 2;
        if credential_flag > 1
            || credential_len > CREDENTIAL_MAX
            || credential_flag == 0 && credential_len != 0
            || pos + credential_len + 2 > bytes.len()
        {
            return Err(Error::Decode(bee_core::DecodeError::InvalidValue {
                field: "forward envelope credential",
                reason: "invalid credential flag or length",
            }));
        }
        let credential = (credential_flag == 1).then(|| bytes[pos..pos + credential_len].to_vec());
        pos += credential_len;
        let payload_len = usize::from(u16::from_be_bytes(
            bytes[pos..pos + 2].try_into().expect("checked envelope length"),
        ));
        pos += 2;
        if payload_len == 0 || pos + payload_len != bytes.len() {
            return Err(Error::Decode(bee_core::DecodeError::InvalidLength {
                field: "forward envelope payload",
                expected: bytes.len().saturating_sub(pos),
                actual: payload_len,
            }));
        }
        let payload = bytes[pos..].to_vec();
        let envelope = Self {
            relation,
            kind,
            sender,
            sender_address,
            target,
            target_address,
            payload_kind,
            fragment_id,
            fragment_index,
            fragment_count,
            credential,
            payload,
        };
        if envelope.sender == [0; 32]
            || envelope.target == [0; 32]
            || envelope.sender == envelope.target
            || !valid_address(envelope.sender_address)
            || !valid_address(envelope.target_address)
            || !matches!(envelope.payload_kind, PAYLOAD_CONTROL | PAYLOAD_DATA)
            || envelope.fragment_count == 0
            || envelope.fragment_count > MAX_FORWARD_FRAGMENTS
            || envelope.fragment_index >= envelope.fragment_count
            || envelope.fragment_count > 1 && envelope.fragment_id == 0
        {
            return Err(Error::Decode(bee_core::DecodeError::InvalidValue {
                field: "forward envelope",
                reason: "invalid envelope identities or payload kind",
            }));
        }
        Ok(envelope)
    }

    pub(crate) fn decode_member(bytes: &[u8]) -> Result<Self> {
        Self::decode_with_magic(bytes, MEMBER_MAGIC)
    }

    pub(crate) fn decode_relation(bytes: &[u8]) -> Result<Self> {
        Self::decode_with_magic(bytes, RELATION_MAGIC)
    }
}

pub(crate) fn is_member_envelope(bytes: &[u8]) -> bool {
    bytes.starts_with(MEMBER_MAGIC)
}

pub(crate) fn is_relation_envelope(bytes: &[u8]) -> bool {
    bytes.starts_with(RELATION_MAGIC)
}

fn valid_address(address: IpAddr) -> bool {
    !address.is_unspecified()
        && !address.is_multicast()
        && !matches!(address, IpAddr::V6(value) if value.to_ipv4_mapped().is_some())
}

fn put_ip(out: &mut Vec<u8>, address: IpAddr) {
    match address {
        IpAddr::V4(value) => {
            out.push(4);
            out.extend(value.octets());
        }
        IpAddr::V6(value) => {
            out.push(6);
            out.extend(value.octets());
        }
    }
}

fn read_ip(bytes: &[u8], pos: &mut usize) -> Result<IpAddr> {
    if *pos >= bytes.len() {
        return Err(Error::Decode(bee_core::DecodeError::InvalidLength {
            field: "forward address",
            expected: 17,
            actual: 0,
        }));
    }
    let family = bytes[*pos];
    *pos += 1;
    match family {
        4 => {
            if *pos + 4 > bytes.len() {
                return Err(Error::Decode(bee_core::DecodeError::InvalidLength {
                    field: "forward ipv4",
                    expected: 4,
                    actual: bytes.len().saturating_sub(*pos),
                }));
            }
            let octets: [u8; 4] = bytes[*pos..*pos + 4].try_into().expect("checked slice");
            *pos += 4;
            Ok(IpAddr::from(octets))
        }
        6 => {
            if *pos + 16 > bytes.len() {
                return Err(Error::Decode(bee_core::DecodeError::InvalidLength {
                    field: "forward ipv6",
                    expected: 16,
                    actual: bytes.len().saturating_sub(*pos),
                }));
            }
            let octets: [u8; 16] = bytes[*pos..*pos + 16].try_into().expect("checked slice");
            *pos += 16;
            Ok(IpAddr::from(octets))
        }
        _ => Err(Error::Decode(bee_core::DecodeError::InvalidValue {
            field: "forward address family",
            reason: "must be IPv4 or IPv6",
        })),
    }
}

fn checksum(parts: &[&[u8]]) -> u16 {
    let mut sum = 0u32;
    for part in parts {
        let (chunks, remainder) = part.as_chunks::<2>();
        for chunk in chunks {
            sum += u32::from(u16::from_be_bytes(*chunk));
        }
        if let Some(byte) = remainder.first() {
            sum += u32::from(*byte) << 8;
        }
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// 构造携带成员转发信封的同网成员 IP/UDP 包，外层只使用成员虚拟地址。
pub(crate) fn build_member_packet(source: IpAddr, dest: IpAddr, envelope: &[u8]) -> Result<Vec<u8>> {
    if source.is_ipv4() != dest.is_ipv4()
        || !valid_address(source)
        || !valid_address(dest)
        || source == dest
        || envelope.is_empty()
        || envelope.len() + 28 > 65_535
    {
        return Err(Error::Rpc(RpcFailure::InvalidArgument));
    }
    let udp_len = u16::try_from(8 + envelope.len()).map_err(|_| Error::Rpc(RpcFailure::RequestTooLarge))?;
    let mut udp = Vec::with_capacity(usize::from(udp_len));
    udp.extend(FORWARD_PORT.to_be_bytes());
    udp.extend(FORWARD_PORT.to_be_bytes());
    udp.extend(udp_len.to_be_bytes());
    udp.extend([0u8, 0u8]);
    udp.extend(envelope);
    let udp_checksum = match (source, dest) {
        (IpAddr::V4(source), IpAddr::V4(dest)) => {
            let length = udp_len.to_be_bytes();
            checksum(&[&source.octets(), &dest.octets(), &[0, 17], &length, &udp])
        }
        (IpAddr::V6(source), IpAddr::V6(dest)) => {
            let length = u32::from(udp_len).to_be_bytes();
            let mut pseudo = Vec::with_capacity(40);
            pseudo.extend(source.octets());
            pseudo.extend(dest.octets());
            pseudo.extend(length);
            pseudo.extend([0, 0, 0, 17]);
            checksum(&[&pseudo, &udp])
        }
        _ => unreachable!("validated family"),
    };
    let udp_checksum = if udp_checksum == 0 { 0xffff } else { udp_checksum };
    udp[6..8].copy_from_slice(&udp_checksum.to_be_bytes());
    match (source, dest) {
        (IpAddr::V4(source), IpAddr::V4(dest)) => {
            let total = u16::try_from(20 + udp.len()).map_err(|_| Error::Rpc(RpcFailure::RequestTooLarge))?;
            let mut packet = vec![0u8; 20];
            packet[0] = 0x45;
            packet[2..4].copy_from_slice(&total.to_be_bytes());
            packet[8] = 64;
            packet[9] = 17;
            packet[12..16].copy_from_slice(&source.octets());
            packet[16..20].copy_from_slice(&dest.octets());
            let header = checksum(&[&packet[..20]]);
            packet[10..12].copy_from_slice(&header.to_be_bytes());
            packet.extend(udp);
            Ok(packet)
        }
        (IpAddr::V6(source), IpAddr::V6(dest)) => {
            let mut packet = vec![0u8; 40];
            packet[0] = 0x60;
            packet[4..6].copy_from_slice(&(udp.len() as u16).to_be_bytes());
            packet[6] = 17;
            packet[7] = 64;
            packet[8..24].copy_from_slice(&source.octets());
            packet[24..40].copy_from_slice(&dest.octets());
            packet.extend(udp);
            Ok(packet)
        }
        _ => unreachable!("validated family"),
    }
}

/// 仅接受无分片、无扩展头的普通 IPv4/IPv6 UDP 包并返回载荷。
pub(crate) fn member_udp_payload(packet: &[u8]) -> Option<&[u8]> {
    let view = PacketView::parse(packet).ok()?;
    if view.protocol() != 17 || view.is_fragment() || view.has_ipv4_options() || view.has_ipv6_extensions() {
        return None;
    }
    let offset = match view.source() {
        IpAddr::V4(_) => 20,
        IpAddr::V6(_) => 40,
    };
    if packet.len() < offset + 8 {
        return None;
    }
    let udp_len = usize::from(u16::from_be_bytes([packet[offset + 4], packet[offset + 5]]));
    if udp_len < 8 || offset + udp_len != packet.len() {
        return None;
    }
    if u16::from_be_bytes([packet[offset], packet[offset + 1]]) != FORWARD_PORT
        || u16::from_be_bytes([packet[offset + 2], packet[offset + 3]]) != FORWARD_PORT
    {
        return None;
    }
    Some(&packet[offset + 8..])
}

struct FragmentAssembly {
    count: u16,
    parts: Vec<Option<Vec<u8>>>,
    bytes: usize,
    expires: u64,
}

#[derive(Default)]
pub(crate) struct ForwardState {
    pub(crate) credentials: BTreeMap<(PeeringRelationId, NodeId), PeeringMemberCredential>,
    pub(crate) pending: VecDeque<PendingForward>,
    pub(crate) relay_windows: BTreeMap<PeeringRelationId, (u64, u64)>,
    // 只保留已实际发出的访问控制请求，不保存外层地址。
    introductions: BTreeMap<AccessRequest, (NodeId, u64)>,
    next_fragment_id: u32,
    fragments: BTreeMap<(PeeringRelationId, NodeId, NodeId, u8, u8, u32), FragmentAssembly>,
}

pub(crate) struct PendingForward {
    pub(crate) relation: PeeringRelationId,
    pub(crate) target: NodeId,
    pub(crate) queued_wall: u64,
    pub(crate) envelope: Vec<u8>,
}

impl ForwardState {
    pub(crate) fn cache_credential(
        &mut self,
        relation: PeeringRelationId,
        peer: NodeId,
        credential: PeeringMemberCredential,
        wall: u64,
    ) {
        self.credentials.retain(|_, credential| credential.expires > wall);
        if !self.credentials.contains_key(&(relation, peer)) && self.credentials.len() >= CACHED_CREDENTIAL_LIMIT {
            let victim = self
                .credentials
                .iter()
                .min_by_key(|(key, credential)| (credential.expires, **key))
                .map(|(key, _)| *key);
            if let Some(victim) = victim {
                self.credentials.remove(&victim);
            }
        }
        self.credentials.insert((relation, peer), credential);
    }

    pub(crate) fn enqueue(&mut self, relation: PeeringRelationId, target: NodeId, envelope: Vec<u8>, wall: u64) {
        self.pending
            .retain(|pending| wall.saturating_sub(pending.queued_wall) < PENDING_FORWARD_TTL_SECS);
        if self.pending.len() >= PENDING_FORWARD_LIMIT {
            self.pending.pop_front();
        }
        self.pending.push_back(PendingForward {
            relation,
            target,
            queued_wall: wall,
            envelope,
        });
    }

    pub(crate) fn prune(&mut self, wall: u64) {
        self.credentials.retain(|_, credential| credential.expires > wall);
        self.pending
            .retain(|pending| wall.saturating_sub(pending.queued_wall) < PENDING_FORWARD_TTL_SECS);
        self.introductions
            .retain(|_, (_, sent)| wall.saturating_sub(*sent) < PENDING_FORWARD_TTL_SECS);
        self.fragments.retain(|_, assembly| assembly.expires > wall);
        self.relay_windows
            .retain(|_, (started, _)| wall.saturating_sub(*started) < 10);
    }

    /// 关系撤销或禁用时清理该关系的中转状态，不影响其他关系。
    pub(crate) fn revoke_relation(&mut self, relation: PeeringRelationId) {
        self.credentials.retain(|(entry, _), _| *entry != relation);
        self.pending.retain(|pending| pending.relation != relation);
        self.fragments.retain(|(entry, _, _, _, _, _), _| *entry != relation);
        self.introductions.retain(|request, _| request.relation != relation);
        self.relay_windows.remove(&relation);
    }

    fn fragment_id(&mut self) -> u32 {
        self.next_fragment_id = self.next_fragment_id.wrapping_add(1);
        if self.next_fragment_id == 0 {
            self.next_fragment_id = 1;
        }
        self.next_fragment_id
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn reassemble(
        &mut self,
        relation: PeeringRelationId,
        sender: NodeId,
        target: NodeId,
        kind: ForwardKind,
        payload_kind: u8,
        fragment_id: u32,
        fragment_index: u16,
        fragment_count: u16,
        payload: Vec<u8>,
        wall: u64,
    ) -> Result<Option<Vec<u8>>> {
        if fragment_count == 0
            || fragment_count > MAX_FORWARD_FRAGMENTS
            || fragment_index >= fragment_count
            || fragment_count > 1 && fragment_id == 0
        {
            return Err(Error::Rpc(RpcFailure::InvalidArgument));
        }
        if fragment_count == 1 {
            return Ok(Some(payload));
        }
        self.fragments.retain(|_, assembly| assembly.expires > wall);
        let key = (relation, sender, target, kind.tag(), payload_kind, fragment_id);
        if !self.fragments.contains_key(&key)
            && self.fragments.len() >= FORWARD_ASSEMBLY_LIMIT
            && let Some((victim, _)) = self.fragments.iter().min_by_key(|(_, assembly)| assembly.expires)
        {
            let victim = *victim;
            self.fragments.remove(&victim);
        }
        let assembly = self.fragments.entry(key).or_insert_with(|| FragmentAssembly {
            count: fragment_count,
            parts: vec![None; usize::from(fragment_count)],
            bytes: 0,
            expires: wall.saturating_add(FORWARD_FRAGMENT_TTL_SECS),
        });
        if assembly.count != fragment_count {
            return Err(Error::Rpc(RpcFailure::InvalidArgument));
        }
        let index = usize::from(fragment_index);
        if assembly.parts[index].is_none() {
            assembly.bytes = assembly.bytes.saturating_add(payload.len());
            if assembly.bytes > FORWARD_ASSEMBLY_MAX_BYTES {
                self.fragments.remove(&key);
                return Err(Error::Rpc(RpcFailure::RequestTooLarge));
            }
            assembly.parts[index] = Some(payload);
        }
        if assembly.parts.iter().any(Option::is_none) {
            return Ok(None);
        }
        let assembly = self
            .fragments
            .remove(&key)
            .ok_or(Error::Rpc(RpcFailure::InvalidArgument))?;
        let mut complete = Vec::with_capacity(assembly.bytes);
        for part in assembly.parts {
            complete.extend(part.ok_or(Error::Rpc(RpcFailure::InvalidArgument))?);
        }
        Ok(Some(complete))
    }
}

impl Node {
    pub(crate) fn peering_can_forward(&self, wall: u64) -> bool {
        let Some(state) = self.management_state() else {
            return false;
        };
        state.peering_relations().any(|entry| {
            if !entry.relation.active_at(wall) {
                return false;
            }
            let Ok(relation) = entry.relation.id(state.network(), state.root()) else {
                return false;
            };
            state
                .peering_resources(&relation.bytes())
                .map(|entry| &entry.policy)
                .is_some_and(|policy| {
                    policy.enabled
                        && policy.access_forward
                        && (policy.valid_until == u64::MAX || policy.valid_until > wall)
                })
        })
    }

    pub(crate) fn peering_forward_route(&self, relation: PeeringRelationId, peer: NodeId, wall: u64) -> Option<NodeId> {
        self.peering
            .enforcement
            .relation_wire
            .forward_route(relation, peer, wall)
    }

    /// 关系启用且资源策略仍有效；终点允许接收转发业务，不要求本机愿意替其他节点转发。
    pub(crate) fn peering_forward_endpoint_allowed(&self, relation: PeeringRelationId, wall: u64) -> bool {
        let Some(state) = self.management_state() else {
            return false;
        };
        state
            .peering_relation(&relation.bytes())
            .is_some_and(|entry| entry.relation.active_at(wall))
            && state
                .peering_resources(&relation.bytes())
                .map(|entry| &entry.policy)
                .is_some_and(|policy| policy.enabled && (policy.valid_until == u64::MAX || policy.valid_until > wall))
    }

    pub(crate) fn peering_forward_allowed(&self, relation: PeeringRelationId, wall: u64) -> bool {
        self.peering_forward_endpoint_allowed(relation, wall)
            && self
                .management_state()
                .and_then(|state| state.peering_resources(&relation.bytes()))
                .is_some_and(|entry| entry.policy.access_forward)
    }

    pub(crate) fn peering_forward_node_owns_address(&self, node: NodeId, address: IpAddr, wall: u64) -> bool {
        self.peering_member_address_deadline(node, address, wall).is_some()
    }

    /// 成员证明不能越过地址租期，也不能使用由该成员代管的 Guest 地址。
    pub(crate) fn peering_member_address_deadline(&self, node: NodeId, address: IpAddr, wall: u64) -> Option<u64> {
        self.management_state()
            .and_then(|state| {
                state.claims().into_iter().find_map(|claim| {
                    (claim.node == node
                        && claim.address == address
                        && claim.valid_until > wall
                        && claim.kind != AddressClaimKind::Guest)
                        .then_some(claim.valid_until)
                })
            })
            .or_else(|| {
                self.address_view()?.entries.into_iter().find_map(|entry| {
                    (entry.node == node
                        && entry.address == address
                        && entry.valid_until > wall
                        && entry.kind != AddressClaimKind::Guest
                        && matches!(entry.phase, bee_core::ipam::Phase::Active))
                    .then_some(entry.valid_until)
                })
            })
    }

    pub(crate) fn peering_forward_address(&self, node: NodeId, wall: u64, ipv6: bool) -> Option<IpAddr> {
        let state = self.management_state()?;
        if let Some(claim) = state.claims().into_iter().find(|claim| {
            claim.node == node
                && claim.valid_until > wall
                && claim.address.is_ipv6() == ipv6
                && claim.kind != AddressClaimKind::Guest
        }) {
            return Some(claim.address);
        }
        self.address_view().and_then(|view| {
            view.entries
                .into_iter()
                .find(|entry| {
                    entry.node == node
                        && entry.valid_until > wall
                        && entry.address.is_ipv6() == ipv6
                        && entry.kind != AddressClaimKind::Guest
                        && matches!(entry.phase, bee_core::ipam::Phase::Active)
                })
                .map(|entry| entry.address)
        })
    }

    fn peering_forward_verify_member_credential(
        &self,
        relation: PeeringRelationId,
        credential_bytes: &[u8],
        sender: (NodeId, IpAddr),
        expected_network: bee_core::NetworkId,
        expected_root: [u8; 32],
        wall: u64,
    ) -> Result<PeeringMemberCredential> {
        let credential = PeeringMemberCredential::decode(credential_bytes)?;
        credential.verify_for_network(expected_root, expected_network, relation, wall, true)?;
        if credential.member != sender.0
            || credential
                .delegation
                .as_ref()
                .and_then(|d| d.scope)
                .is_some_and(|scope| !scope.owns(sender.1))
        {
            return Err(Error::Rpc(RpcFailure::PeeringDenied));
        }
        if !self.peering_member_credential_permits_data(relation, credential.issuing_network, &credential) {
            return Err(Error::Rpc(RpcFailure::PeeringRevoked));
        }
        Ok(credential)
    }

    pub(crate) fn peering_forward_send_member_to(
        &mut self,
        outer_dest: NodeId,
        encoded: &[u8],
        wall: u64,
        now: u64,
    ) -> Result<()> {
        if outer_dest == self.id() || outer_dest == [0; 32] {
            return Err(Error::Rpc(RpcFailure::PeeringDenied));
        }
        if !self.mesh_path_ready(outer_dest, now) {
            return Err(Error::Rpc(RpcFailure::PeeringNotReady));
        }
        let mut addresses = None;
        for ipv6 in [false, true] {
            let Some(source) = self.peering_forward_address(self.id(), wall, ipv6) else {
                continue;
            };
            let Some(destination) = self.peering_forward_address(outer_dest, wall, ipv6) else {
                continue;
            };
            addresses = Some((source, destination));
            break;
        }
        let (source, destination) = addresses.ok_or(Error::Rpc(RpcFailure::PeeringNotReady))?;
        let packet = build_member_packet(source, destination, encoded)?;
        let flow = FlowKey {
            source,
            destination,
            source_port: FORWARD_PORT,
            destination_port: FORWARD_PORT,
            protocol: 17,
        };
        self.send_mesh_outcome(outer_dest, flow, &packet, 8, now)?;
        Ok(())
    }

    fn peering_forward_enqueue_relation(
        &mut self,
        relation: PeeringRelationId,
        target: NodeId,
        envelope: &ForwardEnvelope,
        wall: u64,
        now: u64,
    ) -> Result<()> {
        let encoded = envelope.encode_relation()?;
        let ready = self.peering_relation_session_ready(relation, target, wall);
        if ready {
            return self.peering_relation_send_plaintext(relation, target, &encoded, wall);
        }
        let _ = self.peering_ensure_member_credential(relation, wall, now);
        if let Some((socket, endpoint)) = self.peering_relation_peer_endpoint(relation, target, wall)
            && self
                .peering
                .enforcement
                .relation_wire
                .local_member_credential(relation, wall)
                .is_some()
        {
            match self.peering_relation_connect(relation, target, socket, endpoint, wall) {
                Ok(())
                | Err(Error::Rpc(
                    RpcFailure::Conflict
                    | RpcFailure::PeeringNotReady
                    | RpcFailure::RateLimited
                    | RpcFailure::ResourceExhausted
                    | RpcFailure::PeeringMemberInactive,
                )) => {}
                Err(Error::Rpc(RpcFailure::PeeringRevoked)) => return Err(Error::Rpc(RpcFailure::PeeringRevoked)),
                Err(error) => return Err(error),
            }
        }
        self.peering.forward.enqueue(relation, target, encoded, wall);
        Ok(())
    }

    pub(crate) fn peering_forward_tick(&mut self, wall: u64, now: u64) -> Result<()> {
        self.peering.forward.prune(wall);
        let pending = std::mem::take(&mut self.peering.forward.pending);
        for item in pending {
            if wall.saturating_sub(item.queued_wall) >= PENDING_FORWARD_TTL_SECS {
                continue;
            }
            if !self.peering_forward_allowed(item.relation, wall) {
                continue;
            }
            if self.peering_relation_session_ready(item.relation, item.target, wall) {
                if let Err(error) =
                    self.peering_relation_send_plaintext(item.relation, item.target, &item.envelope, wall)
                {
                    if matches!(&error, Error::Transport(_) | Error::Io(_)) {
                        self.record_drop(error);
                    } else {
                        self.peering.forward.pending.push_back(item);
                    }
                }
                continue;
            }
            let _ = self.peering_ensure_member_credential(item.relation, wall, now);
            if let Some((socket, endpoint)) = self.peering_relation_peer_endpoint(item.relation, item.target, wall)
                && self
                    .peering
                    .enforcement
                    .relation_wire
                    .local_member_credential(item.relation, wall)
                    .is_some()
            {
                let _ = self.peering_relation_connect(item.relation, item.target, socket, endpoint, wall);
            }
            self.peering.forward.pending.push_back(item);
        }
        Ok(())
    }

    /// 发送成员信封到本地转发者，并让转发者按目标所在关系继续转发。
    pub(crate) fn peering_forward_ensure_access_credential(
        &mut self,
        relation: PeeringRelationId,
        request: AccessRequest,
        forwarder: NodeId,
        wall: u64,
        now: u64,
    ) -> Result<()> {
        if request.relation != relation
            || request.direction != AccessDirection::LocalToRemote
            || request.initiator != self.id()
        {
            return Err(Error::Rpc(RpcFailure::PeeringGrantOutOfScope));
        }
        if self.peering_access_credential_current(&request, wall, 5) {
            return Ok(());
        }
        if self
            .peering
            .enforcement
            .access_requested
            .get(&request)
            .is_some_and(|at| wall.saturating_sub(*at) < 2)
        {
            return Ok(());
        }
        self.peering.enforcement.access_requested.insert(request, wall);
        self.peering_ensure_member_credential(relation, wall, now)?;
        if self.peering_can_issue_purpose(relation, DELEGATION_PURPOSE_ACCESS, wall) {
            let query = self.peering_signed_access_query_bytes(relation, request, wall)?;
            self.peering_forward_send_query_payload(relation, request, query, forwarder, wall, now)?;
        } else {
            self.peering_request_access_credential_from_service(
                relation,
                request,
                super::service::AccessQueryRoute::Forwarded(forwarder),
                wall,
                now,
            )?;
        }
        Ok(())
    }

    /// 由服务签发的本侧 PAC 构造访问查询并交给转发者。
    pub(crate) fn peering_forward_send_access_query(
        &mut self,
        relation: PeeringRelationId,
        request: AccessRequest,
        pac_bytes: Vec<u8>,
        forwarder: NodeId,
        wall: u64,
        now: u64,
    ) -> Result<()> {
        let query = PeeringAccessQuery::new(relation, request, pac_bytes)?;
        let encoded_query = query.encode()?;
        self.peering_forward_send_query_payload(relation, request, encoded_query, forwarder, wall, now)
    }

    fn peering_forward_send_query_payload(
        &mut self,
        relation: PeeringRelationId,
        request: AccessRequest,
        encoded_query: Vec<u8>,
        forwarder: NodeId,
        wall: u64,
        now: u64,
    ) -> Result<()> {
        if request.relation != relation
            || request.direction != AccessDirection::LocalToRemote
            || request.initiator != self.id()
            || !encoded_query.starts_with(b"PAQ1")
        {
            return Err(Error::Rpc(RpcFailure::PeeringGrantOutOfScope));
        }
        let Some(credential) = self
            .peering
            .enforcement
            .relation_wire
            .local_member_credential(relation, wall)
        else {
            return Err(Error::Rpc(RpcFailure::PeeringMemberInactive));
        };
        let envelope = ForwardEnvelope {
            relation,
            kind: ForwardKind::ControlRequest,
            sender: self.id(),
            sender_address: request.initiator_address,
            target: request.target,
            target_address: request.target_address,
            payload_kind: PAYLOAD_CONTROL,
            fragment_id: 0,
            fragment_index: 0,
            fragment_count: 1,
            credential: Some(credential.encode()?),
            payload: encoded_query,
        };
        let member_overhead = self.peering_forward_member_overhead(self.id(), forwarder, wall);
        for fragment in self.peering_forward_fragment_envelopes(envelope, member_overhead)? {
            let encoded = fragment.encode_member()?;
            self.peering_forward_send_member_to(forwarder, &encoded, wall, now)?;
        }
        let pending = &mut self.peering.forward.introductions;
        if pending.len() < PENDING_FORWARD_LIMIT || pending.contains_key(&request) {
            pending.insert(request, (forwarder, wall));
        }
        Ok(())
    }

    /// 按公共路径控制器选中的转发路径发送：已知反向路由时走回复，否则按业务请求触发凭据。
    pub(crate) fn peering_forward_selected(
        &mut self,
        meta: crate::peering::path::PathMeta,
        flow: FlowKey,
        packet: &[u8],
        wall: u64,
        now: u64,
    ) -> Result<()> {
        if self.peering_forward_route(meta.relation, meta.peer, wall) == Some(meta.via) {
            return self.peering_forward_member_reply(meta.relation, meta.peer, meta.via, packet, wall, now);
        }
        let request = AccessRequest {
            relation: meta.relation,
            direction: AccessDirection::LocalToRemote,
            initiator: self.id(),
            target: meta.peer,
            initiator_address: flow.source,
            target_address: flow.destination,
            protocol: flow.protocol,
            source_port: flow.source_port,
            destination_port: flow.destination_port,
        };
        if self.peering_access_credential_current(&request, wall, 5) {
            self.peering_forward_member_data(meta.relation, meta.peer, meta.via, packet, wall, now)
        } else {
            self.peering_forward_ensure_access_credential(meta.relation, request, meta.via, wall, now)?;
            Err(Error::Rpc(RpcFailure::PeeringNotReady))
        }
    }

    pub(crate) fn peering_forward_member_overhead(&self, left: NodeId, right: NodeId, wall: u64) -> usize {
        let ipv6 = [false, true]
            .into_iter()
            .find(|&ipv6| {
                self.peering_forward_address(left, wall, ipv6).is_some()
                    && self.peering_forward_address(right, wall, ipv6).is_some()
            })
            .unwrap_or(true);
        bee_core::packetizer::inner_udp_overhead(ipv6)
    }

    fn peering_forward_fragment_chunk(&self, credential_len: usize, member_overhead: usize) -> Result<usize> {
        let tun_mtu = self.transports.tun_mtu;
        let relation_limit = self.peering_relation_plaintext_limit();
        let member_limit = tun_mtu.saturating_sub(member_overhead);
        let envelope_limit = relation_limit.min(member_limit).min(ENVELOPE_MAX);
        let chunk = envelope_limit.saturating_sub(FORWARD_ENVELOPE_FIXED_OVERHEAD.saturating_add(credential_len));
        if chunk < 64 {
            return Err(Error::Rpc(RpcFailure::RequestTooLarge));
        }
        Ok(chunk)
    }

    pub(crate) fn peering_forward_fragment_envelopes(
        &mut self,
        mut envelope: ForwardEnvelope,
        member_overhead: usize,
    ) -> Result<Vec<ForwardEnvelope>> {
        let credential_len = envelope.credential.as_ref().map_or(0, Vec::len);
        let chunk = self.peering_forward_fragment_chunk(credential_len, member_overhead)?;
        let count = envelope.payload.len().div_ceil(chunk);
        if count == 0 || count > usize::from(MAX_FORWARD_FRAGMENTS) {
            return Err(Error::Rpc(RpcFailure::RequestTooLarge));
        }
        let id = self.peering.forward.fragment_id();
        envelope.fragment_id = id;
        envelope.fragment_count = u16::try_from(count).map_err(|_| Error::Rpc(RpcFailure::RequestTooLarge))?;
        if count == 1 {
            envelope.fragment_index = 0;
            return Ok(vec![envelope]);
        }
        let payload = std::mem::take(&mut envelope.payload);
        let mut fragments = Vec::with_capacity(count);
        for (index, part) in payload.chunks(chunk).enumerate() {
            let mut fragment = envelope.clone();
            fragment.fragment_index = u16::try_from(index).map_err(|_| Error::Rpc(RpcFailure::RequestTooLarge))?;
            fragment.payload = part.to_vec();
            fragments.push(fragment);
        }
        Ok(fragments)
    }

    /// 目标网传输：本网成员加密 Mesh 上的不透明携带（B→C 或 C→B）。
    pub(crate) fn peering_relay_send_member_envelope(
        &mut self,
        gateway: NodeId,
        envelope: ForwardEnvelope,
        wall: u64,
        now: u64,
    ) -> Result<()> {
        if !self.mesh_path_ready(gateway, now) {
            let _ = self.connect_mesh(gateway);
            return Err(Error::Rpc(RpcFailure::PeeringNotReady));
        }
        let member_overhead = self.peering_forward_member_overhead(self.id(), gateway, wall);
        let fragments = self.peering_forward_fragment_envelopes(envelope, member_overhead)?;
        for fragment in fragments {
            let encoded = fragment.encode_member()?;
            self.peering_forward_send_member_to(gateway, &encoded, wall, now)?;
        }
        Ok(())
    }

    /// 目标网传输：A-B 已认证关系直连会话上的不透明携带（A→B 或 B→A）。
    pub(crate) fn peering_relay_send_relation_envelope(
        &mut self,
        relation: PeeringRelationId,
        gateway: NodeId,
        envelope: ForwardEnvelope,
        wall: u64,
    ) -> Result<()> {
        if !self.peering_relation_session_ready(relation, gateway, wall) {
            return Err(Error::Rpc(RpcFailure::PeeringNotReady));
        }
        let member_overhead = self.peering_forward_member_overhead(self.id(), gateway, wall);
        let fragments = self.peering_forward_fragment_envelopes(envelope, member_overhead)?;
        for fragment in fragments {
            let encoded = fragment.encode_relation()?;
            self.peering_relation_send_plaintext(relation, gateway, &encoded, wall)?;
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn peering_relay_reassemble(
        &mut self,
        relation: PeeringRelationId,
        sender: NodeId,
        target: NodeId,
        kind: ForwardKind,
        payload_kind: u8,
        fragment_id: u32,
        fragment_index: u16,
        fragment_count: u16,
        payload: Vec<u8>,
        wall: u64,
    ) -> Result<Option<Vec<u8>>> {
        self.peering.forward.reassemble(
            relation,
            sender,
            target,
            kind,
            payload_kind,
            fragment_id,
            fragment_index,
            fragment_count,
            payload,
            wall,
        )
    }

    /// B 侧资源策略同时限制中转速率和单帧大小；资源位必须明确允许访问转发。
    pub(crate) fn peering_relay_charge(&mut self, relation: PeeringRelationId, bytes: usize, wall: u64) -> Result<()> {
        let Some(state) = self.management_state() else {
            return Err(Error::Rpc(RpcFailure::PeeringDenied));
        };
        let Some(entry) = state.peering_resources(&relation.bytes()) else {
            return Err(Error::Rpc(RpcFailure::PeeringDenied));
        };
        let policy = &entry.policy;
        if !policy.enabled || !policy.access_forward || (policy.valid_until != u64::MAX && policy.valid_until <= wall) {
            return Err(Error::Rpc(RpcFailure::PeeringDenied));
        }
        let max_bytes = u64::from(policy.max_bytes_per_sec);
        let max_queued = usize::try_from(policy.max_queued_bytes).unwrap_or(usize::MAX);
        if bytes == 0 || bytes > max_queued || max_bytes == 0 {
            return Err(Error::Rpc(RpcFailure::RateLimited));
        }
        let window = self.peering.forward.relay_windows.entry(relation).or_insert((wall, 0));
        if wall.saturating_sub(window.0) >= 1 {
            *window = (wall, 0);
        }
        if window.1.saturating_add(bytes as u64) > max_bytes {
            return Err(Error::Rpc(RpcFailure::RateLimited));
        }
        window.1 = window.1.saturating_add(bytes as u64);
        Ok(())
    }

    pub(crate) fn peering_forward_member_data(
        &mut self,
        relation: PeeringRelationId,
        target: NodeId,
        forwarder: NodeId,
        packet: &[u8],
        wall: u64,
        now: u64,
    ) -> Result<()> {
        let ip = PacketView::parse(packet)?;
        let _ = ip.tun_transport()?;
        if !self.peering_relation_owns_address(ip.source(), wall) {
            return Err(Error::Rpc(RpcFailure::PeeringMemberEgressDenied));
        }
        self.check_packet_acl(target, true, packet, Some(now))?;
        let forwarding = ForwardingSession { remote: target };
        let admission = self.peering_authorize_relation(relation, forwarding, self.id(), true, packet, wall)?;
        let Some(credential) = self
            .peering
            .enforcement
            .relation_wire
            .local_member_credential(relation, wall)
        else {
            return Err(Error::Rpc(RpcFailure::PeeringMemberInactive));
        };
        let envelope = ForwardEnvelope {
            relation,
            kind: ForwardKind::Data,
            sender: self.id(),
            sender_address: ip.source(),
            target,
            target_address: ip.destination(),
            payload_kind: PAYLOAD_DATA,
            fragment_id: 0,
            fragment_index: 0,
            fragment_count: 1,
            credential: Some(credential.encode()?),
            payload: packet.to_vec(),
        };
        let member_overhead = self.peering_forward_member_overhead(self.id(), forwarder, wall);
        let fragments = self.peering_forward_fragment_envelopes(envelope, member_overhead)?;
        for fragment in fragments {
            let encoded = fragment.encode_member()?;
            if let Err(error) = self.peering_forward_send_member_to(forwarder, &encoded, wall, now) {
                self.peering_cancel_admission(admission);
                return Err(error);
            }
            self.peering_forwarded(admission.0, fragment.payload.len());
        }
        Ok(())
    }

    pub(crate) fn peering_forward_member_reply(
        &mut self,
        relation: PeeringRelationId,
        target: NodeId,
        forwarder: NodeId,
        packet: &[u8],
        wall: u64,
        now: u64,
    ) -> Result<()> {
        let ip = PacketView::parse(packet)?;
        let _ = ip.tun_transport()?;
        if !self.peering_relation_owns_address(ip.source(), wall) {
            return Err(Error::Rpc(RpcFailure::PeeringMemberEgressDenied));
        }
        self.check_packet_acl(target, true, packet, Some(now))?;
        let forwarding = ForwardingSession { remote: target };
        let admission = self.peering_authorize_relation(relation, forwarding, self.id(), true, packet, wall)?;
        let Some(credential) = self
            .peering
            .enforcement
            .relation_wire
            .local_member_credential(relation, wall)
        else {
            return Err(Error::Rpc(RpcFailure::PeeringMemberInactive));
        };
        let envelope = ForwardEnvelope {
            relation,
            kind: ForwardKind::DataReply,
            sender: self.id(),
            sender_address: ip.source(),
            target,
            target_address: ip.destination(),
            payload_kind: PAYLOAD_DATA,
            fragment_id: 0,
            fragment_index: 0,
            fragment_count: 1,
            credential: Some(credential.encode()?),
            payload: packet.to_vec(),
        };
        let member_overhead = self.peering_forward_member_overhead(forwarder, target, wall);
        let fragments = self.peering_forward_fragment_envelopes(envelope, member_overhead)?;
        for fragment in fragments {
            let encoded = fragment.encode_relation()?;
            if let Err(error) = self.peering_relation_send_plaintext(relation, forwarder, &encoded, wall) {
                self.peering_cancel_admission(admission);
                return Err(error);
            }
            self.peering_forwarded(admission.0, fragment.payload.len());
        }
        Ok(())
    }

    pub(crate) fn peering_forward_member_packet(
        &mut self,
        outer_peer: NodeId,
        packet: &[u8],
        wall: u64,
        now: u64,
    ) -> Result<bool> {
        let Some(payload) = member_udp_payload(packet) else {
            return Ok(false);
        };
        if !is_member_envelope(payload) {
            return Ok(false);
        }
        let ip = PacketView::parse(packet)?;
        if !self.peering_forward_node_owns_address(outer_peer, ip.source(), wall) {
            return Err(Error::Rpc(RpcFailure::PeeringDenied));
        }
        let envelope = ForwardEnvelope::decode_member(payload)?;
        if envelope.kind == ForwardKind::Relayed {
            self.peering_relay_member_envelope(outer_peer, envelope, wall, now)?;
            return Ok(true);
        }
        if envelope.kind.is_request() {
            if envelope.sender != outer_peer {
                return Err(Error::Rpc(RpcFailure::PeeringDenied));
            }
            self.peering_forward_member_request(outer_peer, envelope, wall, now)?;
        } else {
            if envelope.target != self.id() {
                return Err(Error::Rpc(RpcFailure::PeeringDenied));
            }
            self.peek_forwarder_member(outer_peer, wall)?;
            self.peering_forward_member_response(outer_peer, envelope, wall, now)?;
        }
        Ok(true)
    }

    fn peek_forwarder_member(&self, forwarder: NodeId, wall: u64) -> Result<()> {
        self.management_state()
            .and_then(|state| state.member(&forwarder, wall))
            .filter(|member| member.data)
            .map(|_| ())
            .ok_or(Error::Rpc(RpcFailure::PeeringMemberInactive))
    }

    fn peering_forward_member_request(
        &mut self,
        from_local_peer: NodeId,
        envelope: ForwardEnvelope,
        wall: u64,
        now: u64,
    ) -> Result<()> {
        if !self.peering_forward_allowed(envelope.relation, wall) {
            return Err(Error::Rpc(RpcFailure::PeeringDenied));
        }
        let _ = self.relation_context(envelope.relation, wall)?;
        let state = self
            .management_state()
            .ok_or(Error::Rpc(RpcFailure::PolicyUnavailable))?;
        state
            .member(&envelope.sender, wall)
            .filter(|member| member.data)
            .ok_or(Error::Rpc(RpcFailure::PeeringMemberInactive))?;
        if envelope.sender != from_local_peer
            || !self.peering_forward_node_owns_address(envelope.sender, envelope.sender_address, wall)
        {
            return Err(Error::Rpc(RpcFailure::PeeringDenied));
        }
        let Some(credential_bytes) = envelope.credential.as_deref() else {
            return Err(Error::Rpc(RpcFailure::PeeringDenied));
        };
        let (network, root) = (state.network(), state.root());
        let credential = self.peering_forward_verify_member_credential(
            envelope.relation,
            credential_bytes,
            (envelope.sender, envelope.sender_address),
            network,
            root,
            wall,
        )?;
        self.peering
            .forward
            .cache_credential(envelope.relation, envelope.sender, credential, wall);
        match (envelope.kind, envelope.payload_kind) {
            (ForwardKind::ControlRequest, PAYLOAD_CONTROL) | (ForwardKind::Data, PAYLOAD_DATA) => {}
            _ => return Err(Error::Rpc(RpcFailure::PeeringDenied)),
        }
        if let Some(directory) = self.peering_directory_cached(envelope.relation, wall) {
            let target_matches = directory
                .members
                .iter()
                .find(|member| member.node == envelope.target)
                .is_some_and(|member| member.addresses.contains(&envelope.target_address));
            if !target_matches {
                return Err(Error::Rpc(RpcFailure::PeeringDenied));
            }
        }
        let relation_envelope = ForwardEnvelope {
            relation: envelope.relation,
            kind: envelope.kind,
            sender: envelope.sender,
            sender_address: envelope.sender_address,
            target: envelope.target,
            target_address: envelope.target_address,
            payload_kind: envelope.payload_kind,
            fragment_id: envelope.fragment_id,
            fragment_index: envelope.fragment_index,
            fragment_count: envelope.fragment_count,
            credential: Some(credential_bytes.to_vec()),
            payload: envelope.payload,
        };
        self.peering_forward_enqueue_relation(
            relation_envelope.relation,
            relation_envelope.target,
            &relation_envelope,
            wall,
            now,
        )
    }

    fn peering_forward_member_response(
        &mut self,
        forwarder: NodeId,
        envelope: ForwardEnvelope,
        wall: u64,
        now: u64,
    ) -> Result<()> {
        let relation = envelope.relation;
        let (remote_network, remote_root, _) = self.relation_context(relation, wall)?;
        let sender_matches = self.peering_directory_cached(relation, wall).is_some_and(|directory| {
            directory
                .members
                .iter()
                .find(|member| member.node == envelope.sender)
                .is_some_and(|member| member.addresses.contains(&envelope.sender_address))
        });
        if !sender_matches {
            return Err(Error::Rpc(RpcFailure::PeeringDenied));
        }
        let Some(credential_bytes) = envelope.credential.as_deref() else {
            return Err(Error::Rpc(RpcFailure::PeeringDenied));
        };
        let credential = self.peering_forward_verify_member_credential(
            relation,
            credential_bytes,
            (envelope.sender, envelope.sender_address),
            remote_network,
            remote_root,
            wall,
        )?;
        self.peering
            .forward
            .cache_credential(relation, envelope.sender, credential, wall);
        let payload = self.peering.forward.reassemble(
            relation,
            envelope.sender,
            envelope.target,
            envelope.kind,
            envelope.payload_kind,
            envelope.fragment_id,
            envelope.fragment_index,
            envelope.fragment_count,
            envelope.payload,
            wall,
        )?;
        let Some(payload) = payload else {
            return Ok(());
        };
        match (envelope.kind, envelope.payload_kind) {
            (ForwardKind::ControlResponse, PAYLOAD_CONTROL) => {
                if payload.starts_with(b"PAC1") {
                    let grant = bee_core::peering::authorization::PeeringAccessCredential::decode(&payload)?;
                    if grant.relation != relation
                        || grant.target != envelope.sender
                        || grant.subject != self.id()
                        || grant.destination != envelope.sender_address
                        || grant.source != envelope.target_address
                    {
                        return Err(Error::Rpc(RpcFailure::PeeringDenied));
                    }
                    self.access_credential_datagram(&payload, wall)?;
                    let matched = self
                        .peering
                        .forward
                        .introductions
                        .iter()
                        .find_map(|(request, &(via, sent))| {
                            (via == forwarder
                                && wall >= sent
                                && wall - sent < PENDING_FORWARD_TTL_SECS
                                && grant.matches_request(request, wall))
                            .then_some(*request)
                        });
                    if let Some(request) = matched {
                        self.peering.forward.introductions.remove(&request);
                        self.peering_coordinate_forwarded(request, wall);
                    }
                } else if payload.starts_with(b"PDR1") {
                    self.directory_record_datagram(&payload, wall)?;
                } else {
                    return Err(Error::Decode(bee_core::DecodeError::InvalidValue {
                        field: "forward control response",
                        reason: "unknown control response payload",
                    }));
                }
            }
            (ForwardKind::DataReply, PAYLOAD_DATA) => {
                let ip = PacketView::parse(&payload)?;
                let _ = ip.tun_transport()?;
                if ip.source() != envelope.sender_address
                    || ip.destination() != envelope.target_address
                    || !self.peering_relation_owns_address(ip.destination(), wall)
                {
                    return Err(Error::Rpc(RpcFailure::PeeringMemberIngressDenied));
                }
                let forwarding = ForwardingSession {
                    remote: envelope.sender,
                };
                let _ = self.peering_authorize_relation(relation, forwarding, self.id(), false, &payload, wall)?;
                self.check_packet_acl(envelope.sender, false, &payload, Some(now))?;
                if ip.protocol() == 6 {
                    let transport = ip.tun_transport()?;
                    let (_, destination_port) = transport
                        .ports()
                        .ok_or(Error::Rpc(RpcFailure::PeeringMemberIngressDenied))?;
                    if !self.service_external_tcp_allowed(destination_port, wall, now)? {
                        return Err(Error::Rpc(RpcFailure::ServiceAclDenied));
                    }
                }
                self.peering_relation_target_tun_fits(&payload)?;
                self.peering_relation_push_inbox(relation, envelope.sender, payload)?;
            }
            _ => return Err(Error::Rpc(RpcFailure::PeeringDenied)),
        }
        Ok(())
    }

    /// 仅在第三方转送的双端授权完成后尝试直连，不要求已有业务流或中继会话。
    fn peering_coordinate_forwarded(&mut self, request: AccessRequest, wall: u64) {
        let relation = request.relation;
        let peer = request.target;
        if !self.peering_forward_endpoint_allowed(relation, wall)
            || !self.peering_access_credential_current(&request, wall, 0)
            || self.peering_access_plan(relation, request, wall).is_err()
            || !self.peering_forward_node_owns_address(self.id(), request.initiator_address, wall)
        {
            return;
        }
        let Some(directory) = self.peering_directory_cached(relation, wall) else {
            return;
        };
        let Some(credential) = self.peering.forward.credentials.get(&(relation, peer)) else {
            return;
        };
        if !credential.is_guest()
            && directory.members.iter().any(|member| {
                member.node == peer && !member.subject.is_guest() && member.addresses.contains(&request.target_address)
            })
            && self.peering_session_endpoint_discovery_allowed(relation, peer, credential, wall)
        {
            self.peering_try_directory_direct(relation, peer, &directory, wall);
        }
    }

    fn peering_relay_inner_valid(inner: &[u8]) -> bool {
        inner.starts_with(b"RLH1") || inner.starts_with(b"RLT1")
    }

    /// 目标网中继信封：关系跳入口。终点侧交给 A-C 端到端关系状态机，网关侧只按外层目标转交。
    fn peering_relay_relation_envelope(
        &mut self,
        relation: PeeringRelationId,
        outer_peer: NodeId,
        envelope: ForwardEnvelope,
        wall: u64,
        now: u64,
    ) -> Result<()> {
        if envelope.credential.is_some() {
            return Err(Error::Rpc(RpcFailure::PeeringDenied));
        }
        if envelope.target == self.id() {
            if envelope.sender == self.id()
                || envelope.sender == outer_peer
                || !self.peering_relation_owns_address(envelope.target_address, wall)
                || !self.peering_relation_relay_gateway_pinned(relation, envelope.sender, outer_peer, wall)
            {
                return Err(Error::Rpc(RpcFailure::PeeringDenied));
            }
            let Some(inner) = self.peering_relay_reassemble(
                relation,
                envelope.sender,
                envelope.target,
                ForwardKind::Relayed,
                envelope.payload_kind,
                envelope.fragment_id,
                envelope.fragment_index,
                envelope.fragment_count,
                envelope.payload,
                wall,
            )?
            else {
                return Ok(());
            };
            if !Self::peering_relay_inner_valid(&inner) {
                return Err(Error::Rpc(RpcFailure::PeeringDenied));
            }
            return self.peering_relation_relay_inner(
                relation,
                envelope.sender,
                outer_peer,
                envelope.target_address,
                envelope.sender_address,
                &inner,
                wall,
                now,
            );
        }
        // B 网关：只接受外层 A 发来、目标为本网活动成员的不透明帧。
        if envelope.sender != outer_peer
            || envelope.target == self.id()
            || envelope.target == outer_peer
            || !self.peering_relation_relay_gateway_allowed(relation, self.id(), wall)
            || !self.peering_relation_relay_relation_active(relation, wall)
        {
            return Err(Error::Rpc(RpcFailure::PeeringDenied));
        }
        let Some(group) = self.peering_relation_relay_peer_group(relation, outer_peer, wall) else {
            return Err(Error::Rpc(RpcFailure::PeeringDenied));
        };
        if !self.peering_relation_relay_target_allowed(
            relation,
            outer_peer,
            group,
            envelope.target,
            envelope.target_address,
            wall,
        ) {
            return Err(Error::Rpc(RpcFailure::PeeringDenied));
        }
        let Some(inner) = self.peering_relay_reassemble(
            relation,
            envelope.sender,
            envelope.target,
            ForwardKind::Relayed,
            envelope.payload_kind,
            envelope.fragment_id,
            envelope.fragment_index,
            envelope.fragment_count,
            envelope.payload,
            wall,
        )?
        else {
            return Ok(());
        };
        if !Self::peering_relay_inner_valid(&inner) {
            return Err(Error::Rpc(RpcFailure::PeeringDenied));
        }
        self.peering_relay_charge(relation, inner.len(), wall)?;
        let forwarded = ForwardEnvelope {
            relation,
            kind: ForwardKind::Relayed,
            sender: envelope.sender,
            sender_address: envelope.sender_address,
            target: envelope.target,
            target_address: envelope.target_address,
            payload_kind: if inner.starts_with(b"RLH1") {
                PAYLOAD_CONTROL
            } else {
                PAYLOAD_DATA
            },
            fragment_id: 0,
            fragment_index: 0,
            fragment_count: 1,
            credential: None,
            payload: inner,
        };
        let forwarded_len = forwarded.payload.len();
        self.peering_relay_send_member_envelope(envelope.target, forwarded, wall, now)?;
        self.peering_forwarded(Some(relation), forwarded_len);
        Ok(())
    }

    /// 目标网中继信封：本网成员 Mesh 入口。C 作为终点，B 作为反向网关。
    fn peering_relay_member_envelope(
        &mut self,
        outer_peer: NodeId,
        envelope: ForwardEnvelope,
        wall: u64,
        now: u64,
    ) -> Result<()> {
        let relation = envelope.relation;
        if envelope.credential.is_some() || !self.peering_relation_relay_relation_active(relation, wall) {
            return Err(Error::Rpc(RpcFailure::PeeringDenied));
        }
        if envelope.target == self.id() {
            if envelope.sender == self.id()
                || envelope.sender == outer_peer
                || !self.peering_relation_owns_address(envelope.target_address, wall)
                || !self.peering_relation_relay_gateway_allowed(relation, outer_peer, wall)
            {
                return Err(Error::Rpc(RpcFailure::PeeringDenied));
            }
            let Some(inner) = self.peering_relay_reassemble(
                relation,
                envelope.sender,
                envelope.target,
                ForwardKind::Relayed,
                envelope.payload_kind,
                envelope.fragment_id,
                envelope.fragment_index,
                envelope.fragment_count,
                envelope.payload,
                wall,
            )?
            else {
                return Ok(());
            };
            if !Self::peering_relay_inner_valid(&inner) {
                return Err(Error::Rpc(RpcFailure::PeeringDenied));
            }
            return self.peering_relation_relay_inner(
                relation,
                envelope.sender,
                outer_peer,
                envelope.target_address,
                envelope.sender_address,
                &inner,
                wall,
                now,
            );
        }
        // B 网关：只接受本网 C 发往已认证关系对端 A 的回程/请求，不转发到另一跳。
        let sender_active = self
            .management_state()
            .and_then(|state| state.member(&outer_peer, wall))
            .is_some_and(|member| member.data);
        if envelope.sender != outer_peer
            || envelope.target == self.id()
            || envelope.target == outer_peer
            || !sender_active
            || !self.peering_relation_relay_gateway_allowed(relation, self.id(), wall)
            || !self.peering_relation_session_ready(relation, envelope.target, wall)
        {
            return Err(Error::Rpc(RpcFailure::PeeringDenied));
        }
        let Some(inner) = self.peering_relay_reassemble(
            relation,
            envelope.sender,
            envelope.target,
            ForwardKind::Relayed,
            envelope.payload_kind,
            envelope.fragment_id,
            envelope.fragment_index,
            envelope.fragment_count,
            envelope.payload,
            wall,
        )?
        else {
            return Ok(());
        };
        if !Self::peering_relay_inner_valid(&inner) {
            return Err(Error::Rpc(RpcFailure::PeeringDenied));
        }
        self.peering_relay_charge(relation, inner.len(), wall)?;
        let forwarded = ForwardEnvelope {
            relation,
            kind: ForwardKind::Relayed,
            sender: envelope.sender,
            sender_address: envelope.sender_address,
            target: envelope.target,
            target_address: envelope.target_address,
            payload_kind: if inner.starts_with(b"RLH1") {
                PAYLOAD_CONTROL
            } else {
                PAYLOAD_DATA
            },
            fragment_id: 0,
            fragment_index: 0,
            fragment_count: 1,
            credential: None,
            payload: inner,
        };
        let forwarded_len = forwarded.payload.len();
        self.peering_relay_send_relation_envelope(relation, envelope.target, forwarded, wall)?;
        self.peering_forwarded(Some(relation), forwarded_len);
        Ok(())
    }

    /// 由目标关系会话接收到的转发信封：请求交给目标成员处理，响应交回本地成员。
    pub(crate) fn peering_forward_relation_datagram(
        &mut self,
        relation: PeeringRelationId,
        outer_peer: NodeId,
        plaintext: &[u8],
        wall: u64,
        now: u64,
    ) -> Result<()> {
        let envelope = ForwardEnvelope::decode_relation(plaintext)?;
        if envelope.relation != relation {
            return Err(Error::Rpc(RpcFailure::PeeringDenied));
        }
        if envelope.kind == ForwardKind::Relayed {
            if !self.peering_relation_relay_relation_active(relation, wall) {
                return Err(Error::Rpc(RpcFailure::PeeringDenied));
            }
            return self.peering_relay_relation_envelope(relation, outer_peer, envelope, wall, now);
        }
        if envelope.kind.is_request() {
            self.peering_forward_relation_request(relation, outer_peer, envelope, wall, now)
        } else {
            if !self.peering_forward_allowed(relation, wall) {
                return Err(Error::Rpc(RpcFailure::PeeringDenied));
            }
            if envelope.sender != outer_peer {
                return Err(Error::Rpc(RpcFailure::PeeringDenied));
            }
            self.peering_forward_relation_response(envelope, wall, now)
        }
    }

    fn peering_forward_relation_request(
        &mut self,
        relation: PeeringRelationId,
        outer_peer: NodeId,
        envelope: ForwardEnvelope,
        wall: u64,
        now: u64,
    ) -> Result<()> {
        if envelope.target != self.id()
            || !self.peering_forward_node_owns_address(self.id(), envelope.target_address, wall)
            || !self.peering_forward_endpoint_allowed(relation, wall)
        {
            return Err(Error::Rpc(RpcFailure::PeeringDenied));
        }
        match (envelope.kind, envelope.payload_kind) {
            (ForwardKind::ControlRequest, PAYLOAD_CONTROL) | (ForwardKind::Data, PAYLOAD_DATA) => {}
            _ => return Err(Error::Rpc(RpcFailure::PeeringDenied)),
        }
        let (remote_network, remote_root, relation_expires) = self.relation_context(relation, wall)?;
        let sender_known = self.peering_directory_cached(relation, wall).is_some_and(|directory| {
            directory
                .members
                .iter()
                .find(|member| member.node == envelope.sender)
                .is_some_and(|member| member.addresses.contains(&envelope.sender_address))
        });
        if !sender_known {
            return Err(Error::Rpc(RpcFailure::PeeringDenied));
        }
        let Some(credential_bytes) = envelope.credential.as_deref() else {
            return Err(Error::Rpc(RpcFailure::PeeringDenied));
        };
        let credential = self.peering_forward_verify_member_credential(
            relation,
            credential_bytes,
            (envelope.sender, envelope.sender_address),
            remote_network,
            remote_root,
            wall,
        )?;
        let route_expires = credential.expires.min(relation_expires);
        self.peering
            .forward
            .cache_credential(relation, envelope.sender, credential, wall);
        self.peering.enforcement.relation_wire.register_forward_route(
            relation,
            envelope.sender,
            outer_peer,
            route_expires,
            wall,
        );
        let payload = self.peering.forward.reassemble(
            relation,
            envelope.sender,
            envelope.target,
            envelope.kind,
            envelope.payload_kind,
            envelope.fragment_id,
            envelope.fragment_index,
            envelope.fragment_count,
            envelope.payload,
            wall,
        )?;
        let Some(payload) = payload else {
            return Ok(());
        };
        if envelope.kind == ForwardKind::ControlRequest {
            let response = if payload.starts_with(b"PAQ1") {
                Some(self.peering_access_query_response(&payload, wall)?)
            } else if payload.starts_with(b"PDQ1") {
                self.peering_directory_query_response(&payload, wall, now)?
            } else {
                None
            };
            let Some(response) = response else {
                return Ok(());
            };
            let _ = self.peering_ensure_member_credential(relation, wall, now);
            let Some(local_credential) = self
                .peering
                .enforcement
                .relation_wire
                .local_member_credential(relation, wall)
            else {
                return Ok(());
            };
            let response_envelope = ForwardEnvelope {
                relation,
                kind: ForwardKind::ControlResponse,
                sender: self.id(),
                sender_address: envelope.target_address,
                target: envelope.sender,
                target_address: envelope.sender_address,
                payload_kind: PAYLOAD_CONTROL,
                fragment_id: 0,
                fragment_index: 0,
                fragment_count: 1,
                credential: Some(local_credential.encode()?),
                payload: response,
            };
            let member_overhead = self.peering_forward_member_overhead(outer_peer, response_envelope.target, wall);
            for fragment in self.peering_forward_fragment_envelopes(response_envelope, member_overhead)? {
                let encoded = fragment.encode_relation()?;
                self.peering_relation_send_plaintext(relation, outer_peer, &encoded, wall)?;
            }
            return Ok(());
        }
        let ip = PacketView::parse(&payload)?;
        let _ = ip.tun_transport()?;
        if ip.source() != envelope.sender_address
            || ip.destination() != envelope.target_address
            || !self.peering_relation_owns_address(ip.destination(), wall)
        {
            return Err(Error::Rpc(RpcFailure::PeeringMemberIngressDenied));
        }
        let forwarding = ForwardingSession {
            remote: envelope.sender,
        };
        let _ = self.peering_authorize_relation(relation, forwarding, self.id(), false, &payload, wall)?;
        self.check_packet_acl(envelope.sender, false, &payload, Some(now))?;
        if ip.protocol() == 6 {
            let transport = ip.tun_transport()?;
            let (_, destination_port) = transport
                .ports()
                .ok_or(Error::Rpc(RpcFailure::PeeringMemberIngressDenied))?;
            if !self.service_external_tcp_allowed(destination_port, wall, now)? {
                return Err(Error::Rpc(RpcFailure::ServiceAclDenied));
            }
        }
        self.peering_relation_target_tun_fits(&payload)?;
        self.peering_relation_push_inbox(relation, envelope.sender, payload)?;
        Ok(())
    }

    fn peering_forward_relation_response(&mut self, envelope: ForwardEnvelope, wall: u64, now: u64) -> Result<()> {
        let relation = envelope.relation;
        let Some(_) = self
            .management_state()
            .and_then(|state| state.member(&envelope.target, wall))
            .filter(|member| member.data)
        else {
            return Err(Error::Rpc(RpcFailure::PeeringMemberInactive));
        };
        if envelope.target == self.id()
            || !self.peering_forward_node_owns_address(envelope.target, envelope.target_address, wall)
        {
            return Err(Error::Rpc(RpcFailure::PeeringDenied));
        }
        match (envelope.kind, envelope.payload_kind) {
            (ForwardKind::ControlResponse, PAYLOAD_CONTROL) | (ForwardKind::DataReply, PAYLOAD_DATA) => {}
            _ => return Err(Error::Rpc(RpcFailure::PeeringDenied)),
        }
        let member_envelope = ForwardEnvelope {
            relation,
            kind: envelope.kind,
            sender: envelope.sender,
            sender_address: envelope.sender_address,
            target: envelope.target,
            target_address: envelope.target_address,
            payload_kind: envelope.payload_kind,
            fragment_id: envelope.fragment_id,
            fragment_index: envelope.fragment_index,
            fragment_count: envelope.fragment_count,
            credential: envelope.credential,
            payload: envelope.payload,
        };
        let encoded = member_envelope.encode_member()?;
        self.peering_forward_send_member_to(envelope.target, &encoded, wall, now)
    }
}
