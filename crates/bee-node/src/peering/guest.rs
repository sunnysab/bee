//! 跨网 Guest 自身的受限事件循环与关系终点。
//!
//! 本模块只持有 Guest 身份、自己的地址/路由、固定本地引导成员和必要的短期凭据；
//! 不构造或读取治理成员表。Guest 通过本地受信成员转交 UDP 帧，在 Guest 进程内
//! 完成目录回复/双边访问凭据校验、关系 Noise 握手、流授权与 TUN 投递。

use crate::Node;
use crate::udp::PermitUdp;
use bee_core::{
    Error, NetworkId, NodeId, Result, RpcFailure,
    identity::{self, Identity},
    l3::SubjectKind,
    management::{DISCOVERY_FIELD_CANDIDATES, DISCOVERY_FIELD_MEMBERS, PERMANENT},
    packet::PacketView,
    peering::{
        authorization::{
            AccessDirection, AccessRequest, DELEGATION_PURPOSE_ACCESS, DELEGATION_PURPOSE_DISCOVERY,
            DELEGATION_PURPOSE_MEMBER, PROTOCOL_ICMP, PROTOCOL_ICMPV6, PROTOCOL_TCP, PROTOCOL_UDP,
            PeeringAccessCredential, PeeringIssuerDelegation, PeeringRelationId, PeeringSubject, PeeringSubjectInfo,
            evaluate_access_subject,
        },
        discovery::DirectoryRecord,
        relation_link::{
            PeeringMemberCredential, RelationHandshake, RelationHandshakeFrame, RelationProbe, RelationTransport,
            RelationTransportFrame,
        },
    },
    routing::CidrPrefix,
};
use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    io::ErrorKind,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::Arc,
};

const GG_MAGIC: &[u8; 4] = b"GGP1";
const GG_CHUNK: usize = 600;
const GG_MAX_BODY: usize = 32 * 1024;
const GG_MAX_PARTS: usize = 64;
const GG_KIND_REGISTER: u8 = 1;
const GG_KIND_REGISTER_ACK: u8 = 2;
const GG_KIND_FLOW_REQUEST: u8 = 3;
const GG_KIND_FLOW_REPLY: u8 = 4;
const GG_KIND_OUTBOUND_RELATION: u8 = 5;
const GG_KIND_INBOUND_SETUP: u8 = 6;
const GG_KIND_INBOUND_RELATION: u8 = 7;
const GG_KIND_SESSION_END: u8 = 8;
const GG_KIND_DIRECT_HINT: u8 = 9;
const DIRECT_HANDSHAKE_TIMEOUT_MS: u64 = 4_000;
const DIRECT_HANDSHAKE_RETRY_MS: u64 = 500;
const DIRECT_PROBE_INTERVAL_MS: u64 = 250;
const DIRECT_PROBE_TIMEOUT_MS: u64 = 1_200;
const DIRECT_PROBE_PACKET_SIZE: u16 = 64;

const DESCRIPTOR_MAGIC: &[u8; 4] = b"PGD1";
const DESCRIPTOR_DOMAIN: &[u8] = b"bee-peering-guest-relation-v1\0";
const DESCRIPTOR_MAX_BYTES: usize = 512;
const REGISTER_DOMAIN: &[u8] = b"bee-peering-guest-register-v1\0";
const FLOW_REQUEST_DOMAIN: &[u8] = b"bee-peering-guest-flow-request-v1\0";
const FLOW_REQUEST_DEADLINE_MS: u64 = 5_000;
const FLOW_REQUEST_RETRY_MS: u64 = 300;
const FLOW_REQUEST_ATTEMPTS: u8 = 5;
const PENDING_FLOW_LIMIT: usize = 64;
const SESSION_LIMIT: usize = 64;
const PENDING_PACKETS: usize = 32;
const MAX_DELIVERY: usize = 32;
const MAX_DATAGRAMS: usize = 32;
const REGISTER_REFRESH_SECS: u64 = 30;
const INBOX_LIMIT: usize = 64;

/// 关系元数据凭据：由本地网络根/受委托发现签发者签发，向 Guest 证明远端网络根与关系代次。
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct GuestRelationDescriptor {
    pub relation: PeeringRelationId,
    pub network: NetworkId,
    pub root: [u8; 32],
    pub remote_network: NetworkId,
    pub remote_root: [u8; 32],
    pub generation: u64,
    pub not_before: u64,
    pub expires: u64,
    pub issuer: [u8; 32],
    pub delegation: Option<PeeringIssuerDelegation>,
    pub signature: [u8; 64],
}

impl GuestRelationDescriptor {
    fn body(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(180);
        out.extend(self.relation.bytes());
        out.extend(self.network);
        out.extend(self.root);
        out.extend(self.remote_network);
        out.extend(self.remote_root);
        out.extend(self.generation.to_be_bytes());
        out.extend(self.not_before.to_be_bytes());
        out.extend(self.expires.to_be_bytes());
        out.extend(self.issuer);
        out.push(u8::from(self.delegation.is_some()));
        if let Some(delegation) = &self.delegation {
            out.extend(delegation.encode());
        }
        out
    }

    fn validate(&self) -> Result<()> {
        if self.relation.bytes() == [0; 32]
            || self.network == [0; 6]
            || self.remote_network == [0; 6]
            || self.root == [0; 32]
            || self.remote_root == [0; 32]
            || self.network == self.remote_network
            || self.generation == 0
            || self.expires <= self.not_before
            || self.issuer == [0; 32]
            || self.expires.saturating_sub(self.not_before) > 86_400
        {
            return Err(Error::Decode(bee_core::DecodeError::InvalidValue {
                field: "guest relation descriptor",
                reason: "invalid relation, network, generation or validity",
            }));
        }
        if PeeringRelationId::derive(self.network, &self.root, self.remote_network, &self.remote_root).ok()
            != Some(self.relation)
        {
            return Err(Error::Rpc(RpcFailure::PeeringDenied));
        }
        if let Some(delegation) = &self.delegation
            && (delegation.relation != self.relation
                || delegation.network != self.network
                || delegation.issuer != self.issuer)
        {
            return Err(Error::Rpc(RpcFailure::PeeringIssuerNotDelegated));
        }
        Ok(())
    }

    pub(crate) fn encode(&self) -> Result<Vec<u8>> {
        self.validate()?;
        if self.issuer == [0; 32] {
            return Err(Error::Decode(bee_core::DecodeError::ZeroField {
                field: "guest relation issuer",
            }));
        }
        let body = self.body();
        if body.len() + 69 > DESCRIPTOR_MAX_BYTES {
            return Err(Error::Rpc(RpcFailure::RequestTooLarge));
        }
        let mut out = DESCRIPTOR_MAGIC.to_vec();
        out.push(1);
        out.extend(body);
        out.extend(self.signature);
        Ok(out)
    }

    pub(crate) fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < 5 + 64 + 140
            || bytes.len() > DESCRIPTOR_MAX_BYTES
            || &bytes[..4] != DESCRIPTOR_MAGIC
            || bytes[4] != 1
        {
            return Err(Error::Decode(bee_core::DecodeError::InvalidLength {
                field: "guest relation descriptor",
                expected: DESCRIPTOR_MAX_BYTES,
                actual: bytes.len(),
            }));
        }
        let end = bytes.len() - 64;
        let signature = bytes[end..].try_into().expect("checked descriptor signature");
        let mut r = GgReader::new(&bytes[5..end]);
        let relation = PeeringRelationId::from_bytes(r.array::<32>()?)?;
        let network = r.array::<6>()?;
        let root = r.array::<32>()?;
        let remote_network = r.array::<6>()?;
        let remote_root = r.array::<32>()?;
        let generation = r.u64()?;
        let not_before = r.u64()?;
        let expires = r.u64()?;
        let issuer = r.array::<32>()?;
        let delegation = match r.byte()? {
            0 => None,
            1 => Some(PeeringIssuerDelegation::decode(
                r.take(PEERING_ISSUER_DELEGATION_MAX_BYTES)?,
            )?),
            _ => {
                return Err(Error::Decode(bee_core::DecodeError::InvalidValue {
                    field: "guest relation descriptor",
                    reason: "invalid delegation flag",
                }));
            }
        };
        r.done()?;
        let descriptor = Self {
            relation,
            network,
            root,
            remote_network,
            remote_root,
            generation,
            not_before,
            expires,
            issuer,
            delegation,
            signature,
        };
        descriptor.validate()?;
        Ok(descriptor)
    }

    pub(crate) fn with_delegation(mut self, delegation: PeeringIssuerDelegation) -> Result<Self> {
        if delegation.relation != self.relation
            || delegation.network != self.network
            || (self.issuer != [0; 32] && delegation.issuer != self.issuer)
        {
            return Err(Error::Rpc(RpcFailure::PeeringIssuerNotDelegated));
        }
        self.issuer = delegation.issuer;
        self.delegation = Some(delegation);
        self.validate()?;
        Ok(self)
    }

    pub(crate) fn sign(mut self, issuer: &Identity) -> Result<Self> {
        self.issuer = issuer.public();
        self.validate()?;
        self.signature = issuer.sign(&guest_signing_input(DESCRIPTOR_DOMAIN, &self.body())?);
        Ok(self)
    }

    pub(crate) fn verify(&self, roots: &[[u8; 32]], local_network: NetworkId, wall: u64) -> Result<()> {
        self.validate()?;
        if self.network != local_network
            || !roots.contains(&self.root)
            || !(self.not_before..self.expires).contains(&wall)
            || self.issuer == [0; 32]
        {
            return Err(Error::Rpc(RpcFailure::PeeringDenied));
        }
        if self.issuer != self.root {
            let delegation = self
                .delegation
                .as_ref()
                .ok_or(Error::Rpc(RpcFailure::PeeringIssuerNotDelegated))?;
            delegation.verify(
                self.root,
                self.network,
                self.relation,
                DELEGATION_PURPOSE_DISCOVERY,
                wall,
            )?;
            if self.not_before < delegation.not_before || self.expires > delegation.expires {
                return Err(Error::Rpc(RpcFailure::PeeringDelegationExpired));
            }
        }
        identity::verify_signature(
            &self.issuer,
            &guest_signing_input(DESCRIPTOR_DOMAIN, &self.body())?,
            &self.signature,
        )
    }
}

const PEERING_ISSUER_DELEGATION_MAX_BYTES: usize =
    bee_core::peering::authorization::PEERING_ISSUER_DELEGATION_MAX_BYTES;

fn guest_signing_input(domain: &[u8], body: &[u8]) -> Result<Vec<u8>> {
    if body.len() + domain.len() > 2048 {
        return Err(Error::Rpc(RpcFailure::RequestTooLarge));
    }
    let mut out = Vec::with_capacity(domain.len() + body.len());
    out.extend(domain);
    out.extend(body);
    Ok(out)
}

struct GgReader<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> GgReader<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, pos: 0 }
    }
    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        let end = self
            .pos
            .checked_add(n)
            .ok_or_else(|| Error::Decode(bee_core::DecodeError::UnexpectedEof { needed: n }))?;
        let value = self.bytes.get(self.pos..end).ok_or_else(|| {
            Error::Decode(bee_core::DecodeError::UnexpectedEof {
                needed: end.saturating_sub(self.bytes.len()),
            })
        })?;
        self.pos = end;
        Ok(value)
    }
    fn array<const N: usize>(&mut self) -> Result<[u8; N]> {
        Ok(self.take(N)?.try_into().expect("checked width"))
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
    fn byte(&mut self) -> Result<u8> {
        Ok(self.take(1)?[0])
    }
    fn ip(&mut self) -> Result<IpAddr> {
        let family = self.byte()?;
        let raw = Ipv6Addr::from(self.array::<16>()?);
        match family {
            4 => Ok(IpAddr::V4(raw.to_ipv4_mapped().ok_or_else(|| {
                Error::Decode(bee_core::DecodeError::InvalidValue {
                    field: "guest frame address",
                    reason: "non-canonical IPv4",
                })
            })?)),
            6 if raw.to_ipv4_mapped().is_none() => Ok(IpAddr::V6(raw)),
            _ => Err(Error::Decode(bee_core::DecodeError::InvalidValue {
                field: "guest frame address",
                reason: "invalid address family",
            })),
        }
    }
    fn blob_u16(&mut self) -> Result<Vec<u8>> {
        let len = usize::from(self.u16()?);
        Ok(self.take(len)?.to_vec())
    }
    fn done(&self) -> Result<()> {
        if self.pos != self.bytes.len() {
            return Err(Error::Decode(bee_core::DecodeError::TrailingBytes(
                self.bytes.len() - self.pos,
            )));
        }
        Ok(())
    }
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

fn put_blob_u16(out: &mut Vec<u8>, bytes: &[u8]) -> Result<()> {
    let len = u16::try_from(bytes.len()).map_err(|_| Error::Rpc(RpcFailure::RequestTooLarge))?;
    out.extend(len.to_be_bytes());
    out.extend(bytes);
    Ok(())
}

pub(crate) struct GgChunk {
    kind: u8,
    message_id: u16,
    total_len: u16,
    index: u16,
    count: u16,
    payload: Vec<u8>,
}

pub(crate) fn encode_gg(kind: u8, message_id: u16, body: &[u8]) -> Result<Vec<Vec<u8>>> {
    if kind == 0 || body.len() > GG_MAX_BODY {
        return Err(Error::Rpc(RpcFailure::RequestTooLarge));
    }
    let total = u16::try_from(body.len()).map_err(|_| Error::Rpc(RpcFailure::RequestTooLarge))?;
    let parts = body.len().max(1).div_ceil(GG_CHUNK);
    if parts > GG_MAX_PARTS {
        return Err(Error::Rpc(RpcFailure::RequestTooLarge));
    }
    let count = u16::try_from(parts).map_err(|_| Error::Rpc(RpcFailure::RequestTooLarge))?;
    let mut out = Vec::with_capacity(parts);
    for (index, chunk) in body
        .chunks(GG_CHUNK)
        .enumerate()
        .map(|(i, c)| if body.is_empty() { (i, &[][..]) } else { (i, c) })
    {
        let mut frame = Vec::with_capacity(16 + chunk.len());
        frame.extend(GG_MAGIC);
        frame.push(1);
        frame.push(kind);
        frame.extend(message_id.to_be_bytes());
        frame.extend(total.to_be_bytes());
        frame.extend((index as u16).to_be_bytes());
        frame.extend(count.to_be_bytes());
        frame.extend(chunk);
        out.push(frame);
    }
    Ok(out)
}

pub(crate) fn decode_gg(bytes: &[u8]) -> Option<GgChunk> {
    if bytes.len() < 14 || bytes.len() > 14 + GG_CHUNK || &bytes[..4] != GG_MAGIC || bytes[4] != 1 {
        return None;
    }
    let kind = bytes[5];
    let message_id = u16::from_be_bytes([bytes[6], bytes[7]]);
    let total_len = u16::from_be_bytes([bytes[8], bytes[9]]);
    let index = u16::from_be_bytes([bytes[10], bytes[11]]);
    let count = u16::from_be_bytes([bytes[12], bytes[13]]);
    if kind == 0 || count == 0 || count > GG_MAX_PARTS as u16 || index >= count {
        return None;
    }
    let payload = bytes[14..].to_vec();
    Some(GgChunk {
        kind,
        message_id,
        total_len,
        index,
        count,
        payload,
    })
}

#[derive(Default)]
pub(crate) struct GgReassembler {
    partial: BTreeMap<(u8, u16), GgPartial>,
}

struct GgPartial {
    total_len: usize,
    parts: Vec<Option<Vec<u8>>>,
    received: usize,
    received_bytes: usize,
}

impl GgReassembler {
    pub(crate) fn push(&mut self, chunk: GgChunk) -> Option<(u8, u16, Vec<u8>)> {
        let total = usize::from(chunk.total_len);
        let count = usize::from(chunk.count);
        if total > GG_MAX_BODY || count == 0 || count > GG_MAX_PARTS {
            return None;
        }
        let key = (chunk.kind, chunk.message_id);
        let entry = self.partial.entry(key).or_insert_with(|| GgPartial {
            total_len: total,
            parts: vec![None; count],
            received: 0,
            received_bytes: 0,
        });
        if entry.total_len != total || entry.parts.len() != count {
            self.partial.remove(&key);
            return None;
        }
        let index = usize::from(chunk.index);
        if entry.parts[index].is_some() {
            return None;
        }
        entry.received_bytes = entry.received_bytes.saturating_add(chunk.payload.len());
        if entry.received_bytes > total {
            self.partial.remove(&key);
            return None;
        }
        entry.parts[index] = Some(chunk.payload);
        entry.received += 1;
        if entry.received != count {
            return None;
        }
        let entry = self.partial.remove(&key)?;
        let mut body = Vec::with_capacity(total);
        for part in entry.parts {
            body.extend(part?);
        }
        if body.len() != total {
            return None;
        }
        Some((key.0, key.1, body))
    }

    pub(crate) fn prune(&mut self) {
        if self.partial.len() > 32 {
            self.partial.clear();
        }
    }
}

#[derive(Clone, Debug)]
pub(crate) struct GuestRegister {
    pub network: NetworkId,
    pub public: [u8; 32],
    pub noise: [u8; 32],
    pub address: IpAddr,
    pub issued_at: u64,
    pub nonce: [u8; 16],
    pub signature: [u8; 64],
}

impl GuestRegister {
    fn body(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(120);
        out.extend(self.network);
        out.extend(self.public);
        out.extend(self.noise);
        put_ip(&mut out, self.address);
        out.extend(self.issued_at.to_be_bytes());
        out.extend(self.nonce);
        out
    }

    pub(crate) fn encode(&self) -> Result<Vec<u8>> {
        let mut out = self.body();
        out.extend(self.signature);
        Ok(out)
    }

    pub(crate) fn decode(bytes: &[u8]) -> Result<Self> {
        let mut r = GgReader::new(bytes);
        let network = r.array()?;
        let public = r.array()?;
        let noise = r.array()?;
        let address = r.ip()?;
        let issued_at = r.u64()?;
        let nonce = r.array()?;
        let signature = r.array()?;
        r.done()?;
        if network == [0; 6] || public == [0; 32] || noise == [0; 32] {
            return Err(Error::Decode(bee_core::DecodeError::ZeroField {
                field: "guest register",
            }));
        }
        Ok(Self {
            network,
            public,
            noise,
            address,
            issued_at,
            nonce,
            signature,
        })
    }

    pub(crate) fn signed(
        identity: &Identity,
        network: NetworkId,
        address: IpAddr,
        nonce: [u8; 16],
        issued_at: u64,
    ) -> Result<Self> {
        let mut value = Self {
            network,
            public: identity.public(),
            noise: identity.noise_public(),
            address,
            issued_at,
            nonce,
            signature: [0; 64],
        };
        value.signature = identity.sign(&guest_signing_input(REGISTER_DOMAIN, &value.body())?);
        Ok(value)
    }

    pub(crate) fn verify(&self, wall: u64) -> Result<()> {
        if self.issued_at > wall.saturating_add(30) || wall > self.issued_at.saturating_add(120) {
            return Err(Error::Rpc(RpcFailure::PeeringSessionExpired));
        }
        identity::verify_signature(
            &self.public,
            &guest_signing_input(REGISTER_DOMAIN, &self.body())?,
            &self.signature,
        )
    }
}

#[derive(Clone, Debug)]
pub(crate) struct GuestFlowRequest {
    pub request_id: u64,
    pub network: NetworkId,
    pub public: [u8; 32],
    pub address: IpAddr,
    pub destination: IpAddr,
    pub protocol: u8,
    pub source_port: u16,
    pub destination_port: u16,
    pub signature: [u8; 64],
}

impl GuestFlowRequest {
    fn body(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(140);
        out.extend(self.request_id.to_be_bytes());
        out.extend(self.network);
        out.extend(self.public);
        put_ip(&mut out, self.address);
        put_ip(&mut out, self.destination);
        out.push(self.protocol);
        out.extend(self.source_port.to_be_bytes());
        out.extend(self.destination_port.to_be_bytes());
        out
    }

    pub(crate) fn encode(&self) -> Result<Vec<u8>> {
        let mut out = self.body();
        out.extend(self.signature);
        Ok(out)
    }

    pub(crate) fn decode(bytes: &[u8]) -> Result<Self> {
        let mut r = GgReader::new(bytes);
        let request_id = r.u64()?;
        let network = r.array()?;
        let public = r.array()?;
        let address = r.ip()?;
        let destination = r.ip()?;
        let protocol = r.byte()?;
        let source_port = r.u16()?;
        let destination_port = r.u16()?;
        let signature = r.array()?;
        r.done()?;
        if request_id == 0
            || network == [0; 6]
            || public == [0; 32]
            || address.is_unspecified()
            || destination.is_unspecified()
            || address.is_ipv4() != destination.is_ipv4()
            || !matches!(protocol, PROTOCOL_TCP | PROTOCOL_UDP | PROTOCOL_ICMP | PROTOCOL_ICMPV6)
            || matches!(protocol, PROTOCOL_TCP | PROTOCOL_UDP) && (source_port == 0 || destination_port == 0)
        {
            return Err(Error::Rpc(RpcFailure::InvalidArgument));
        }
        Ok(Self {
            request_id,
            network,
            public,
            address,
            destination,
            protocol,
            source_port,
            destination_port,
            signature,
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn signed(
        identity: &Identity,
        network: NetworkId,
        address: IpAddr,
        destination: IpAddr,
        protocol: u8,
        source_port: u16,
        destination_port: u16,
        request_id: u64,
    ) -> Result<Self> {
        let mut value = Self {
            request_id,
            network,
            public: identity.public(),
            address,
            destination,
            protocol,
            source_port,
            destination_port,
            signature: [0; 64],
        };
        value.signature = identity.sign(&guest_signing_input(FLOW_REQUEST_DOMAIN, &value.body())?);
        Ok(value)
    }

    pub(crate) fn verify(&self) -> Result<()> {
        identity::verify_signature(
            &self.public,
            &guest_signing_input(FLOW_REQUEST_DOMAIN, &self.body())?,
            &self.signature,
        )
    }
}

#[derive(Clone, Debug)]
pub(crate) struct GuestRelationGrant {
    pub role: u8,
    pub session_id: u32,
    pub relation: PeeringRelationId,
    pub source_address: IpAddr,
    pub target_address: IpAddr,
    pub protocol: u8,
    pub source_port: u16,
    pub destination_port: u16,
    pub descriptor: Vec<u8>,
    pub local_credential: Vec<u8>,
    pub local_access: Vec<u8>,
    pub remote_access: Vec<u8>,
    pub directory: Vec<u8>,
}

impl GuestRelationGrant {
    pub(crate) fn encode(&self) -> Result<Vec<u8>> {
        let mut out = Vec::new();
        out.push(self.role);
        out.extend(self.session_id.to_be_bytes());
        out.extend(self.relation.bytes());
        put_ip(&mut out, self.source_address);
        put_ip(&mut out, self.target_address);
        out.push(self.protocol);
        out.extend(self.source_port.to_be_bytes());
        out.extend(self.destination_port.to_be_bytes());
        put_blob_u16(&mut out, &self.descriptor)?;
        put_blob_u16(&mut out, &self.local_credential)?;
        put_blob_u16(&mut out, &self.local_access)?;
        put_blob_u16(&mut out, &self.remote_access)?;
        put_blob_u16(&mut out, &self.directory)?;
        Ok(out)
    }

    pub(crate) fn decode(bytes: &[u8]) -> Result<Self> {
        let mut r = GgReader::new(bytes);
        let role = r.byte()?;
        let session_id = r.u32()?;
        let relation = PeeringRelationId::from_bytes(r.array()?)?;
        let source_address = r.ip()?;
        let target_address = r.ip()?;
        let protocol = r.byte()?;
        let source_port = r.u16()?;
        let destination_port = r.u16()?;
        let descriptor = r.blob_u16()?;
        let local_credential = r.blob_u16()?;
        let local_access = r.blob_u16()?;
        let remote_access = r.blob_u16()?;
        let directory = r.blob_u16()?;
        r.done()?;
        if !matches!(role, 0 | 1)
            || session_id == 0
            || source_address.is_ipv4() != target_address.is_ipv4()
            || !matches!(protocol, PROTOCOL_TCP | PROTOCOL_UDP | PROTOCOL_ICMP | PROTOCOL_ICMPV6)
        {
            return Err(Error::Rpc(RpcFailure::InvalidArgument));
        }
        Ok(Self {
            role,
            session_id,
            relation,
            source_address,
            target_address,
            protocol,
            source_port,
            destination_port,
            descriptor,
            local_credential,
            local_access,
            remote_access,
            directory,
        })
    }
}

pub(crate) struct GuestPeering {
    identity: Arc<Identity>,
    network: NetworkId,
    roots: Vec<[u8; 32]>,
    addresses: Vec<IpAddr>,
    bootstrap: SocketAddr,
    routes: Vec<CidrPrefix>,
    socket: PermitUdp,
    registered: bool,
    registration_expires: u64,
    next_register: u64,
    register_nonce: [u8; 16],
    next_message_id: u16,
    next_request_id: u64,
    pending: BTreeMap<u64, PendingGuestFlow>,
    sessions: BTreeMap<u32, GuestSession>,
    peer_transports: BTreeMap<(PeeringRelationId, NodeId), RelationTransport>,
    direct_handshakes: BTreeMap<(PeeringRelationId, NodeId), GuestDirectHandshake>,
    direct_peers: BTreeMap<(PeeringRelationId, NodeId), GuestDirectPeer>,
    inbox: VecDeque<Vec<u8>>,
    reassembly: GgReassembler,
}

struct GuestDirectHandshake {
    relation: PeeringRelationId,
    local_subject: PeeringSubject,
    peer_subject: PeeringSubject,
    local_credential: PeeringMemberCredential,
    remote_network: NetworkId,
    remote_root: [u8; 32],
    endpoint: Option<SocketAddr>,
    relay_session: Option<u32>,
    handshake: RelationHandshake,
    first_frame: Vec<u8>,
    attempts: u8,
    next_send: u64,
    deadline: u64,
    expires: u64,
}

struct GuestDirectPeer {
    endpoint: SocketAddr,
    transport: RelationTransport,
    expires: u64,
    next_probe: u64,
    probe_nonce: u64,
    probe_sent: Option<u64>,
}

struct PendingGuestFlow {
    wire: Vec<Vec<u8>>,
    source: IpAddr,
    destination: IpAddr,
    protocol: u8,
    source_port: u16,
    destination_port: u16,
    packets: VecDeque<Vec<u8>>,
    attempts: u8,
    next_send: u64,
    deadline: u64,
}

struct GuestSession {
    session_id: u32,
    role: u8,
    relation: PeeringRelationId,
    source_address: IpAddr,
    target_address: IpAddr,
    protocol: u8,
    source_port: u16,
    destination_port: u16,
    local_subject: PeeringSubject,
    peer_subject: PeeringSubject,
    local_credential: PeeringMemberCredential,
    local_access: PeeringAccessCredential,
    remote_access: PeeringAccessCredential,
    remote_network: NetworkId,
    remote_root: [u8; 32],
    handshake: Option<RelationHandshake>,
    transport: Option<bee_core::peering::relation_link::RelationTransport>,
    queued_packets: VecDeque<Vec<u8>>,
    expires: u64,
    started_ms: u64,
}

fn local_guest_subject(network: NetworkId, identity: &Identity) -> Result<PeeringSubject> {
    PeeringSubject::guest(network, identity.public())
}

fn packet_flow(packet: &[u8]) -> Option<(IpAddr, IpAddr, u8, u16, u16)> {
    let view = PacketView::parse(packet).ok()?;
    let transport = view.firewall_transport()?;
    let protocol = transport.protocol();
    if !matches!(protocol, PROTOCOL_TCP | PROTOCOL_UDP | PROTOCOL_ICMP | PROTOCOL_ICMPV6) {
        return None;
    }
    let (source_port, destination_port) = transport.ports().unwrap_or((0, 0));
    if matches!(protocol, PROTOCOL_TCP | PROTOCOL_UDP) && (source_port == 0 || destination_port == 0) {
        return None;
    }
    Some((
        view.source(),
        view.destination(),
        protocol,
        source_port,
        destination_port,
    ))
}

impl GuestPeering {
    /// 本实例被本地配置显式授权主动发起跨网目标的精确前缀集合；空集合只允许入站流。
    pub(crate) fn allows_destination(&self, destination: IpAddr) -> bool {
        self.routes.iter().any(|route| route.contains(destination))
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn open(
        identity: Arc<Identity>,
        network: NetworkId,
        roots: Vec<[u8; 32]>,
        addresses: Vec<IpAddr>,
        bootstrap: SocketAddr,
        routes: Vec<CidrPrefix>,
        _names: BTreeMap<String, IpAddr>,
        socket: PermitUdp,
    ) -> Result<Self> {
        if roots.is_empty() || roots.len() > 4 || roots.contains(&[0; 32]) {
            return Err(Error::Invalid("GUEST_PEERING_ROOTS"));
        }
        if addresses.is_empty() || addresses.iter().any(|address| address.is_unspecified()) {
            return Err(Error::Invalid("GUEST_PEERING_CONFIG"));
        }
        if bootstrap.ip().is_unspecified() || bootstrap.port() == 0 {
            return Err(Error::Invalid("GUEST_PEERING_CONFIG"));
        }
        // 物理 UDP socket 的地址族必须对应引导端点；内层 Guest 地址可在另一地址族，
        // flow、PAC/PMC 与 TUN 投递始终使用内层地址。
        if socket.local_addr().is_ipv4() != bootstrap.is_ipv4() {
            return Err(Error::Invalid("GUEST_PEERING_CONFIG"));
        }
        socket.sender().check_remote(bootstrap)?;
        Ok(Self {
            identity,
            network,
            roots,
            addresses,
            bootstrap,
            routes,
            socket,
            registered: false,
            registration_expires: 0,
            next_register: 0,
            register_nonce: bee_core::random::<16>()?,
            next_message_id: 1,
            next_request_id: 1,
            pending: BTreeMap::new(),
            sessions: BTreeMap::new(),
            peer_transports: BTreeMap::new(),
            direct_handshakes: BTreeMap::new(),
            direct_peers: BTreeMap::new(),
            inbox: VecDeque::new(),
            reassembly: GgReassembler::default(),
        })
    }

    fn message_id(&mut self) -> u16 {
        let id = self.next_message_id;
        self.next_message_id = self.next_message_id.wrapping_add(1).max(1);
        id
    }

    fn request_id(&mut self) -> u64 {
        let id = self.next_request_id;
        self.next_request_id = self.next_request_id.wrapping_add(1).max(1);
        id
    }

    fn send_gg(&mut self, kind: u8, body: &[u8], now: u64) -> Result<()> {
        let message_id = self.message_id();
        let chunks = encode_gg(kind, message_id, body)?;
        for chunk in chunks {
            match self.socket.send_to(None, self.bootstrap, &chunk) {
                Ok(length) if length == chunk.len() => {}
                Ok(_) => return Err(Error::Invalid("GUEST_PEERING_SHORT_WRITE")),
                Err(Error::Io(error)) if matches!(error.kind(), ErrorKind::WouldBlock | ErrorKind::Interrupted) => {
                    let _ = now;
                    return Ok(());
                }
                Err(Error::Rpc(RpcFailure::PermissionDenied)) => return Ok(()),
                Err(error) => return Err(error),
            }
        }
        Ok(())
    }

    fn send_register(&mut self, wall: u64, now: u64) -> Result<()> {
        if now < self.next_register {
            return Ok(());
        }
        self.next_register = now.saturating_add(1_000);
        for address in self.addresses.clone() {
            let register = GuestRegister::signed(&self.identity, self.network, address, self.register_nonce, wall)?;
            self.send_gg(GG_KIND_REGISTER, &register.encode()?, now)?;
        }
        // 注册应答只更新时间，不解除旧会话；下一次轮询或到期后继续刷新。
        let _ = wall;
        Ok(())
    }

    fn poll_register(&mut self, wall: u64, now: u64) -> Result<()> {
        if !self.registered || self.registration_expires <= wall.saturating_add(REGISTER_REFRESH_SECS) {
            self.send_register(wall, now)?;
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn new_pending_flow(
        &mut self,
        source: IpAddr,
        destination: IpAddr,
        protocol: u8,
        source_port: u16,
        destination_port: u16,
        packet: Vec<u8>,
        wall: u64,
        now: u64,
    ) -> Result<()> {
        if self.pending.len() >= PENDING_FLOW_LIMIT {
            return Err(Error::Rpc(RpcFailure::ResourceExhausted));
        }
        let request_id = self.request_id();
        let request = GuestFlowRequest::signed(
            &self.identity,
            self.network,
            source,
            destination,
            protocol,
            source_port,
            destination_port,
            request_id,
        )?;
        let message_id = self.message_id();
        let wire = encode_gg(GG_KIND_FLOW_REQUEST, message_id, &request.encode()?)?;
        for chunk in &wire {
            let _ = self.socket.send_to(None, self.bootstrap, chunk);
        }
        let mut packets = VecDeque::new();
        packets.push_back(packet);
        self.pending.insert(
            request_id,
            PendingGuestFlow {
                wire,
                source,
                destination,
                protocol,
                source_port,
                destination_port,
                packets,
                attempts: 1,
                next_send: now.saturating_add(FLOW_REQUEST_RETRY_MS),
                deadline: now.saturating_add(FLOW_REQUEST_DEADLINE_MS),
            },
        );
        let _ = wall;
        Ok(())
    }

    fn validate_grant(
        &mut self,
        grant: &GuestRelationGrant,
        expected_destination: Option<(IpAddr, u8, u16, u16)>,
        wall: u64,
    ) -> Result<GuestSession> {
        let local_subject = local_guest_subject(self.network, &self.identity)?;
        let descriptor = GuestRelationDescriptor::decode(&grant.descriptor)?;
        descriptor.verify(&self.roots, self.network, wall)?;
        if descriptor.relation != grant.relation {
            return Err(Error::Rpc(RpcFailure::PeeringDenied));
        }
        let local_access = PeeringAccessCredential::decode(&grant.local_access)?;
        let remote_access = PeeringAccessCredential::decode(&grant.remote_access)?;
        let local_credential = PeeringMemberCredential::decode(&grant.local_credential)?;
        let local_root = descriptor.root;
        local_access.verify_for_network_context(
            self.network,
            grant.relation,
            local_root,
            descriptor.remote_network,
            wall,
        )?;
        remote_access.verify_for_network_context(
            descriptor.remote_network,
            grant.relation,
            descriptor.remote_root,
            self.network,
            wall,
        )?;
        local_credential.verify_for_peer(
            local_root,
            self.network,
            grant.relation,
            local_subject.id(),
            &self.identity.noise_public(),
            wall,
            true,
        )?;
        if local_credential.subject() != local_subject || !local_credential.is_guest() {
            return Err(Error::Rpc(RpcFailure::PeeringDenied));
        }
        if local_access.generation != descriptor.generation || remote_access.generation != descriptor.generation {
            return Err(Error::Rpc(RpcFailure::PeeringDenied));
        }
        let (role, initiator, target, source_address, target_address, protocol, source_port, destination_port) =
            match grant.role {
                0 => {
                    let initiator = local_subject;
                    let target = remote_access.target_identity;
                    if local_access.subject_identity != initiator
                        || local_access.target_identity != target
                        || remote_access.subject_identity != initiator
                        || remote_access.target_identity != target
                    {
                        return Err(Error::Rpc(RpcFailure::PeeringDenied));
                    }
                    (
                        0u8,
                        initiator,
                        target,
                        grant.source_address,
                        grant.target_address,
                        grant.protocol,
                        grant.source_port,
                        grant.destination_port,
                    )
                }
                1 => {
                    let target = local_subject;
                    let initiator = remote_access.subject_identity;
                    if local_access.subject_identity != initiator
                        || local_access.target_identity != target
                        || remote_access.subject_identity != initiator
                        || remote_access.target_identity != target
                    {
                        return Err(Error::Rpc(RpcFailure::PeeringDenied));
                    }
                    (
                        1u8,
                        initiator,
                        target,
                        grant.source_address,
                        grant.target_address,
                        grant.protocol,
                        grant.source_port,
                        grant.destination_port,
                    )
                }
                _ => return Err(Error::Rpc(RpcFailure::PeeringDenied)),
            };
        let request = AccessRequest {
            relation: grant.relation,
            direction: AccessDirection::LocalToRemote,
            initiator: initiator.id(),
            target: target.id(),
            initiator_address: source_address,
            target_address,
            protocol,
            source_port,
            destination_port,
        };
        if matches!(request.protocol, PROTOCOL_TCP | PROTOCOL_UDP)
            && (request.source_port == 0 || request.destination_port == 0)
        {
            return Err(Error::Rpc(RpcFailure::PeeringDenied));
        }
        if !local_access.matches_request(&request, wall) || !remote_access.matches_request(&request, wall) {
            return Err(Error::Rpc(RpcFailure::PeeringDenied));
        }
        if role == 0 {
            if !self.addresses.contains(&source_address) || target_address.is_ipv4() != source_address.is_ipv4() {
                return Err(Error::Rpc(RpcFailure::PeeringDenied));
            }
            if let Some((destination, expected_protocol, expected_source, expected_destination)) = expected_destination
                && (destination != target_address
                    || expected_protocol != protocol
                    || expected_source != source_port
                    || expected_destination != destination_port)
            {
                return Err(Error::Rpc(RpcFailure::PeeringDenied));
            }
            let directory = DirectoryRecord::decode(&grant.directory)?;
            directory.verify_for_requester_subject(
                descriptor.remote_root,
                descriptor.remote_network,
                grant.relation,
                &local_subject,
                wall,
            )?;
            let target_matches = directory
                .members
                .iter()
                .any(|member| member.subject == target && member.addresses.contains(&target_address));
            if !target_matches || directory.members.len() != 1 {
                return Err(Error::Rpc(RpcFailure::PeeringDenied));
            }
        } else if !self.addresses.contains(&target_address) {
            return Err(Error::Rpc(RpcFailure::PeeringDenied));
        }
        let expires = local_access
            .expires
            .min(remote_access.expires)
            .min(local_credential.expires)
            .min(descriptor.expires);
        if expires <= wall {
            return Err(Error::Rpc(RpcFailure::PeeringSessionExpired));
        }
        Ok(GuestSession {
            session_id: grant.session_id,
            role,
            relation: grant.relation,
            source_address,
            target_address,
            protocol,
            source_port,
            destination_port,
            local_subject,
            peer_subject: if role == 0 { target } else { initiator },
            local_credential,
            local_access,
            remote_access,
            remote_network: descriptor.remote_network,
            remote_root: descriptor.remote_root,
            handshake: None,
            transport: None,
            queued_packets: VecDeque::new(),
            expires,
            started_ms: 0,
        })
    }

    fn handle_flow_reply(&mut self, body: &[u8], wall: u64, now: u64) -> Result<()> {
        let mut r = GgReader::new(body);
        let request_id = r.u64()?;
        let status = r.byte()?;
        let payload = r.blob_u16()?;
        r.done()?;
        let Some(pending) = self.pending.remove(&request_id) else {
            return Ok(());
        };
        if status != 0 || payload.is_empty() {
            return Ok(());
        }
        let grant = GuestRelationGrant::decode(&payload)?;
        if grant.role != 0 {
            return Ok(());
        }
        let mut session = match self.validate_grant(
            &grant,
            Some((
                pending.destination,
                pending.protocol,
                pending.source_port,
                pending.destination_port,
            )),
            wall,
        ) {
            Ok(session) => session,
            Err(_) => return Ok(()),
        };
        if self.sessions.len() >= SESSION_LIMIT {
            return Ok(());
        }
        session.queued_packets = pending.packets;
        session.started_ms = now;
        let mut handshake = RelationHandshake::initiator_subject(
            &self.identity,
            session.relation,
            session.local_subject.id(),
            session.peer_subject.id(),
        )?;
        let message = handshake.write(None, wall)?;
        session.handshake = Some(handshake);
        let relation = session.relation;
        let local_id = session.local_subject.id();
        let session_id = session.session_id;
        self.sessions.insert(session_id, session);
        let frame = RelationHandshakeFrame {
            relation,
            peer: local_id,
            message,
        }
        .encode()?;
        let mut body = Vec::with_capacity(4 + frame.len());
        body.extend(session_id.to_be_bytes());
        body.extend(frame);
        self.send_gg(GG_KIND_OUTBOUND_RELATION, &body, now)?;
        Ok(())
    }

    fn handle_inbound_setup(&mut self, body: &[u8], wall: u64, now: u64) -> Result<()> {
        let grant = GuestRelationGrant::decode(body)?;
        if grant.role != 1 || self.sessions.contains_key(&grant.session_id) {
            return Ok(());
        }
        if self.sessions.len() >= SESSION_LIMIT {
            return Ok(());
        }
        let mut session = match self.validate_grant(&grant, None, wall) {
            Ok(session) => session,
            Err(_) => return Ok(()),
        };
        session.started_ms = now;
        self.sessions.insert(session.session_id, session);
        Ok(())
    }

    fn handle_inbound_relation(&mut self, body: &[u8], wall: u64, now: u64) -> Result<()> {
        let mut r = GgReader::new(body);
        let session_id = r.u32()?;
        let frame_bytes = r.take(r.bytes.len() - r.pos)?.to_vec();
        if self.handle_relay_handshake(&frame_bytes, wall, now) {
            return Ok(());
        }
        let Some(mut session) = self.sessions.remove(&session_id) else {
            return Ok(());
        };
        let mut outbound = Vec::new();
        if frame_bytes.starts_with(b"RLH1") {
            let frame = RelationHandshakeFrame::decode(&frame_bytes)?;
            if frame.relation != session.relation {
                return Ok(());
            }
            if frame.peer != session.peer_subject.id() {
                return Ok(());
            }
            if let Some(mut handshake) = session.handshake.take() {
                if session.role == 0 {
                    if session.transport.is_some() {
                        self.sessions.insert(session_id, session);
                        return Ok(());
                    }
                    if handshake
                        .read(
                            &frame.message,
                            session.remote_root,
                            session.remote_network,
                            session.relation,
                            session.peer_subject.id(),
                            true,
                            wall,
                        )
                        .is_err()
                    {
                        self.sessions.insert(session_id, session);
                        return Ok(());
                    }
                    if handshake
                        .peer_credential()
                        .is_none_or(|credential| credential.subject() != session.peer_subject)
                    {
                        self.sessions.insert(session_id, session);
                        return Ok(());
                    }
                    let local = session.local_credential.clone();
                    let third = match handshake.write(Some(&local), wall) {
                        Ok(message) => message,
                        Err(_) => {
                            self.sessions.insert(session_id, session);
                            return Ok(());
                        }
                    };
                    let response = RelationHandshakeFrame {
                        relation: session.relation,
                        peer: session.local_subject.id(),
                        message: third,
                    }
                    .encode()?;
                    if let Ok(transport) = handshake.finish() {
                        session.transport = Some(transport);
                    } else {
                        self.sessions.insert(session_id, session);
                        return Ok(());
                    }
                    let mut out = Vec::with_capacity(4 + response.len());
                    out.extend(session_id.to_be_bytes());
                    out.extend(response);
                    outbound.push(out);
                } else {
                    // responder 收到的是第三个消息；第二消息已由下面首次入口发送。
                    if handshake
                        .read(
                            &frame.message,
                            session.remote_root,
                            session.remote_network,
                            session.relation,
                            session.peer_subject.id(),
                            true,
                            wall,
                        )
                        .is_err()
                    {
                        self.sessions.insert(session_id, session);
                        return Ok(());
                    }
                    if handshake
                        .peer_credential()
                        .is_none_or(|credential| credential.subject() != session.peer_subject)
                    {
                        self.sessions.insert(session_id, session);
                        return Ok(());
                    }
                    if let Ok(transport) = handshake.finish() {
                        self.peer_transports
                            .insert((session.relation, session.peer_subject.id()), transport);
                    }
                }
            } else if session.role == 1 && session.transport.is_none() {
                let mut handshake = RelationHandshake::responder_subject(
                    &self.identity,
                    session.relation,
                    session.local_subject.id(),
                    session.peer_subject.id(),
                )?;
                if handshake
                    .read(
                        &frame.message,
                        session.remote_root,
                        session.remote_network,
                        session.relation,
                        session.peer_subject.id(),
                        true,
                        wall,
                    )
                    .is_err()
                {
                    self.sessions.insert(session_id, session);
                    return Ok(());
                }
                let local = session.local_credential.clone();
                let second = handshake.write(Some(&local), wall)?;
                session.handshake = Some(handshake);
                let response = RelationHandshakeFrame {
                    relation: session.relation,
                    peer: session.local_subject.id(),
                    message: second,
                }
                .encode()?;
                let mut out = Vec::with_capacity(4 + response.len());
                out.extend(session_id.to_be_bytes());
                out.extend(response);
                outbound.push(out);
            }
            self.sessions.insert(session_id, session);
            for out in outbound {
                self.send_gg(GG_KIND_OUTBOUND_RELATION, &out, now)?;
            }
            return Ok(());
        }
        if frame_bytes.starts_with(b"RLT1") {
            let frame = RelationTransportFrame::decode(&frame_bytes)?;
            if frame.relation != session.relation {
                self.sessions.insert(session_id, session);
                return Ok(());
            }
            let peer = session.peer_subject.id();
            let peer_key = (session.relation, peer);
            let open = if let Some(mut transport) = session.transport.take() {
                let result = transport.open(frame.nonce, &frame.ciphertext);
                session.transport = Some(transport);
                result
            } else if session.role == 1 {
                match self.peer_transports.get_mut(&peer_key) {
                    Some(transport) => transport.open(frame.nonce, &frame.ciphertext),
                    None => {
                        self.sessions.insert(session_id, session);
                        return Ok(());
                    }
                }
            } else {
                self.sessions.insert(session_id, session);
                return Ok(());
            };
            let Ok(plaintext) = open else {
                self.sessions.insert(session_id, session);
                return Ok(());
            };
            if wall >= session.expires {
                self.sessions.insert(session_id, session);
                return Ok(());
            }
            let Some((source, destination, protocol, source_port, destination_port)) = packet_flow(&plaintext) else {
                self.sessions.insert(session_id, session);
                return Ok(());
            };
            if !self.addresses.contains(&destination) {
                self.sessions.insert(session_id, session);
                return Ok(());
            }
            let matches = |candidate: &GuestSession| -> bool {
                if candidate.relation != session.relation || candidate.protocol != protocol || candidate.expires <= wall
                {
                    return false;
                }
                let allowed = if candidate.role == 0 {
                    source == candidate.target_address
                        && source_port == candidate.destination_port
                        && destination_port == candidate.source_port
                } else {
                    source == candidate.source_address
                        && source_port == candidate.source_port
                        && destination_port == candidate.destination_port
                };
                if !allowed {
                    return false;
                }
                let request = AccessRequest {
                    relation: candidate.relation,
                    direction: AccessDirection::LocalToRemote,
                    initiator: if candidate.role == 0 {
                        candidate.local_subject.id()
                    } else {
                        candidate.peer_subject.id()
                    },
                    target: if candidate.role == 0 {
                        candidate.peer_subject.id()
                    } else {
                        candidate.local_subject.id()
                    },
                    initiator_address: candidate.source_address,
                    target_address: candidate.target_address,
                    protocol: candidate.protocol,
                    source_port: candidate.source_port,
                    destination_port: candidate.destination_port,
                };
                candidate.local_access.matches_request(&request, wall)
                    && candidate.remote_access.matches_request(&request, wall)
            };
            let allowed = matches(&session)
                || (session.role == 1
                    && self.sessions.values().any(|candidate| {
                        candidate.role == 1 && candidate.peer_subject.id() == peer && matches(candidate)
                    }));
            if allowed && self.inbox.len() < INBOX_LIMIT {
                self.inbox.push_back(plaintext);
            }
        }
        self.sessions.insert(session_id, session);
        Ok(())
    }

    fn handle_direct_hint(&mut self, body: &[u8], wall: u64, now: u64) -> Result<()> {
        let mut r = GgReader::new(body);
        let relation = PeeringRelationId::from_bytes(r.array::<32>()?)?;
        let session_id = r.u32()?;
        let endpoint = SocketAddr::new(r.ip()?, r.u16()?);
        r.done()?;
        if endpoint.port() == 0 || endpoint.ip().is_unspecified() {
            return Ok(());
        }
        let Some(session) = self
            .sessions
            .get(&session_id)
            .filter(|session| session.role == 1 && session.relation == relation)
        else {
            return Ok(());
        };
        let local_subject = session.local_subject;
        let peer_subject = session.peer_subject;
        let local_credential = session.local_credential.clone();
        let remote_network = session.remote_network;
        let remote_root = session.remote_root;
        let expires = session.expires;
        self.start_direct_handshake(
            relation,
            local_subject,
            peer_subject,
            local_credential,
            remote_network,
            remote_root,
            expires,
            Some(endpoint),
            None,
            wall,
            now,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn start_direct_handshake(
        &mut self,
        relation: PeeringRelationId,
        local_subject: PeeringSubject,
        peer_subject: PeeringSubject,
        local_credential: PeeringMemberCredential,
        remote_network: NetworkId,
        remote_root: [u8; 32],
        expires: u64,
        endpoint: Option<SocketAddr>,
        relay_session: Option<u32>,
        wall: u64,
        now: u64,
    ) -> Result<()> {
        let peer = peer_subject.id();
        let key = (relation, peer);
        if expires <= wall {
            return Ok(());
        }
        let mut endpoint = match endpoint {
            Some(endpoint) => match self.socket.sender().check_remote(endpoint) {
                Ok(()) => Some(endpoint),
                Err(Error::Rpc(RpcFailure::PermissionDenied)) => None,
                Err(error) => return Err(error),
            },
            None => None,
        };
        if endpoint.is_none() && relay_session.is_none() {
            return Ok(());
        }
        if endpoint.is_some() && self.direct_peers.get(&key).is_some_and(|peer| peer.expires > wall) {
            return Ok(());
        }
        if self.direct_handshakes.contains_key(&key) {
            return Ok(());
        }
        let mut handshake = RelationHandshake::initiator_subject(&self.identity, relation, local_subject.id(), peer)?;
        let first = handshake.write(None, wall)?;
        let frame = RelationHandshakeFrame {
            relation,
            peer: local_subject.id(),
            message: first,
        }
        .encode()?;
        if let Some(target) = endpoint {
            match self.socket.send_to(Some(peer), target, &frame) {
                Ok(_) => {}
                Err(Error::Io(error)) if matches!(error.kind(), ErrorKind::WouldBlock | ErrorKind::Interrupted) => {}
                Err(Error::Rpc(RpcFailure::PermissionDenied)) => {
                    endpoint = None;
                    if relay_session.is_none() {
                        return Ok(());
                    }
                }
                Err(error) => return Err(error),
            }
        }
        if let Some(session_id) = relay_session {
            let mut body = Vec::with_capacity(4 + frame.len());
            body.extend(session_id.to_be_bytes());
            body.extend(&frame);
            let _ = self.send_gg(GG_KIND_OUTBOUND_RELATION, &body, now);
        }
        self.direct_handshakes.insert(
            key,
            GuestDirectHandshake {
                relation,
                local_subject,
                peer_subject,
                local_credential,
                remote_network,
                remote_root,
                endpoint,
                relay_session,
                handshake,
                first_frame: frame,
                attempts: 1,
                next_send: now.saturating_add(DIRECT_HANDSHAKE_RETRY_MS),
                deadline: now.saturating_add(DIRECT_HANDSHAKE_TIMEOUT_MS),
                expires,
            },
        );
        Ok(())
    }

    fn handle_direct_handshake(&mut self, bytes: &[u8], from: SocketAddr, wall: u64, now: u64) {
        let Ok(frame) = RelationHandshakeFrame::decode(bytes) else {
            return;
        };
        let key = (frame.relation, frame.peer);
        let Some(mut pending) = self.direct_handshakes.remove(&key) else {
            return;
        };
        if pending.endpoint.is_none() || pending.peer_subject.id() != frame.peer {
            self.direct_handshakes.insert(key, pending);
            return;
        }
        if pending
            .handshake
            .read(
                &frame.message,
                pending.remote_root,
                pending.remote_network,
                pending.relation,
                pending.peer_subject.id(),
                true,
                wall,
            )
            .is_err()
            || pending
                .handshake
                .peer_credential()
                .is_none_or(|credential| credential.subject() != pending.peer_subject)
        {
            return;
        }
        let Ok(third) = pending.handshake.write(Some(&pending.local_credential), wall) else {
            return;
        };
        let Ok(response) = RelationHandshakeFrame {
            relation: pending.relation,
            peer: pending.local_subject.id(),
            message: third,
        }
        .encode() else {
            return;
        };
        let _ = self.socket.send_to(None, from, &response);
        let Ok(transport) = pending.handshake.finish() else {
            return;
        };
        self.direct_peers.insert(
            key,
            GuestDirectPeer {
                endpoint: from,
                transport,
                expires: pending.expires,
                next_probe: now.saturating_add(DIRECT_PROBE_INTERVAL_MS),
                probe_nonce: 1,
                probe_sent: None,
            },
        );
    }

    fn handle_relay_handshake(&mut self, frame_bytes: &[u8], wall: u64, now: u64) -> bool {
        if !frame_bytes.starts_with(b"RLH1") {
            return false;
        }
        let Ok(frame) = RelationHandshakeFrame::decode(frame_bytes) else {
            return false;
        };
        let key = (frame.relation, frame.peer);
        let Some(pending) = self.direct_handshakes.get(&key) else {
            return false;
        };
        if pending.relay_session.is_none() {
            return false;
        }
        let mut pending = self.direct_handshakes.remove(&key).expect("checked pending");
        if pending
            .handshake
            .read(
                &frame.message,
                pending.remote_root,
                pending.remote_network,
                pending.relation,
                pending.peer_subject.id(),
                true,
                wall,
            )
            .is_err()
            || pending
                .handshake
                .peer_credential()
                .is_none_or(|credential| credential.subject() != pending.peer_subject)
        {
            return true;
        }
        let Ok(third) = pending.handshake.write(Some(&pending.local_credential), wall) else {
            return true;
        };
        let Ok(response) = RelationHandshakeFrame {
            relation: pending.relation,
            peer: pending.local_subject.id(),
            message: third,
        }
        .encode() else {
            return true;
        };
        if let Some(session_id) = pending.relay_session {
            let mut body = Vec::with_capacity(4 + response.len());
            body.extend(session_id.to_be_bytes());
            body.extend(&response);
            let _ = self.send_gg(GG_KIND_OUTBOUND_RELATION, &body, now);
        }
        if let Ok(transport) = pending.handshake.finish() {
            self.peer_transports.insert(key, transport);
        }
        true
    }

    fn packet_matches_session(&self, candidate: &GuestSession, plaintext: &[u8], wall: u64) -> bool {
        let Some((source, destination, protocol, source_port, destination_port)) = packet_flow(plaintext) else {
            return false;
        };
        if candidate.expires <= wall || candidate.protocol != protocol || !self.addresses.contains(&destination) {
            return false;
        }
        let allowed = if candidate.role == 0 {
            source == candidate.target_address
                && source_port == candidate.destination_port
                && destination_port == candidate.source_port
        } else {
            source == candidate.source_address
                && source_port == candidate.source_port
                && destination_port == candidate.destination_port
        };
        if !allowed {
            return false;
        }
        let request = AccessRequest {
            relation: candidate.relation,
            direction: AccessDirection::LocalToRemote,
            initiator: if candidate.role == 0 {
                candidate.local_subject.id()
            } else {
                candidate.peer_subject.id()
            },
            target: if candidate.role == 0 {
                candidate.peer_subject.id()
            } else {
                candidate.local_subject.id()
            },
            initiator_address: candidate.source_address,
            target_address: candidate.target_address,
            protocol: candidate.protocol,
            source_port: candidate.source_port,
            destination_port: candidate.destination_port,
        };
        candidate.local_access.matches_request(&request, wall)
            && candidate.remote_access.matches_request(&request, wall)
    }

    fn handle_direct_transport(&mut self, bytes: &[u8], from: SocketAddr, wall: u64, now: u64) {
        let Ok(frame) = RelationTransportFrame::decode(bytes) else {
            return;
        };
        let relation = frame.relation;
        let exact = self
            .direct_peers
            .iter()
            .find(|((entry_relation, _), peer)| *entry_relation == relation && peer.endpoint == from)
            .map(|(key, _)| *key);
        let key = exact.or_else(|| {
            let mut matching = self
                .direct_peers
                .iter()
                .filter(|((entry_relation, _), _)| *entry_relation == relation);
            let first = matching.next().map(|(key, _)| *key);
            (matching.next().is_none()).then_some(first).flatten()
        });
        let Some(key) = key else {
            return;
        };
        let Some(mut peer) = self.direct_peers.remove(&key) else {
            return;
        };
        if peer.expires <= wall {
            return;
        }
        let Ok(plaintext) = peer.transport.open(frame.nonce, &frame.ciphertext) else {
            self.direct_peers.insert(key, peer);
            return;
        };
        peer.endpoint = from;
        peer.next_probe = now.saturating_add(DIRECT_PROBE_INTERVAL_MS);
        peer.probe_sent = None;
        let mut reply = None;
        let mut deliver = false;
        if RelationProbe::is_probe(&plaintext) {
            if let Ok(probe) = RelationProbe::decode(&plaintext)
                && !probe.response
                && let Ok(response) = crate::peering::path::probe_response(probe.nonce, probe.packet_size)
                && let Ok(sealed) = peer.transport.seal(&response)
            {
                let frame = RelationTransportFrame {
                    relation: key.0,
                    nonce: sealed.nonce,
                    ciphertext: sealed.ciphertext,
                };
                if let Ok(frame) = frame.encode() {
                    reply = Some(frame);
                }
            }
        } else {
            deliver = self.sessions.values().any(|session| {
                session.role == 1
                    && session.relation == key.0
                    && session.peer_subject.id() == key.1
                    && self.packet_matches_session(session, &plaintext, wall)
            });
        }
        let endpoint = peer.endpoint;
        self.direct_peers.insert(key, peer);
        if let Some(frame) = reply {
            let _ = self.socket.send_to(None, endpoint, &frame);
        }
        if deliver && self.inbox.len() < INBOX_LIMIT {
            self.inbox.push_back(plaintext);
        }
    }

    fn poll_direct(&mut self, wall: u64, now: u64) -> Result<()> {
        let expired_peers: Vec<_> = self
            .direct_peers
            .iter()
            .filter(|(_, peer)| peer.expires <= wall)
            .map(|(key, _)| *key)
            .collect();
        for key in expired_peers {
            self.direct_peers.remove(&key);
        }
        let expired_handshakes: Vec<_> = self
            .direct_handshakes
            .iter()
            .filter(|(_, pending)| pending.expires <= wall || pending.deadline <= now)
            .map(|(key, _)| *key)
            .collect();
        for key in expired_handshakes {
            self.direct_handshakes.remove(&key);
        }
        let handshake_keys: Vec<_> = self.direct_handshakes.keys().copied().collect();
        for key in handshake_keys {
            let Some((frame, endpoint, relay_session)) = self.direct_handshakes.get_mut(&key).and_then(|pending| {
                if now < pending.next_send {
                    return None;
                }
                pending.attempts = pending.attempts.saturating_add(1);
                pending.next_send = now.saturating_add(DIRECT_HANDSHAKE_RETRY_MS);
                Some((pending.first_frame.clone(), pending.endpoint, pending.relay_session))
            }) else {
                continue;
            };
            if let Some(endpoint) = endpoint {
                let _ = self.socket.send_to(Some(key.1), endpoint, &frame);
            }
            if let Some(session_id) = relay_session {
                let mut body = Vec::with_capacity(4 + frame.len());
                body.extend(session_id.to_be_bytes());
                body.extend(&frame);
                let _ = self.send_gg(GG_KIND_OUTBOUND_RELATION, &body, now);
            }
        }
        let peer_keys: Vec<_> = self.direct_peers.keys().copied().collect();
        let mut failed = Vec::new();
        for key in peer_keys {
            let Some(peer) = self.direct_peers.get_mut(&key) else {
                continue;
            };
            if now < peer.next_probe {
                continue;
            }
            if let Some(sent) = peer.probe_sent {
                if now.saturating_sub(sent) >= DIRECT_PROBE_TIMEOUT_MS {
                    failed.push(key);
                    continue;
                }
                peer.next_probe = now.saturating_add(DIRECT_PROBE_INTERVAL_MS);
                continue;
            }
            peer.probe_nonce = peer.probe_nonce.wrapping_add(1).max(1);
            let Ok(probe) = RelationProbe::request(peer.probe_nonce, DIRECT_PROBE_PACKET_SIZE) else {
                failed.push(key);
                continue;
            };
            let probe = match probe.encode() {
                Ok(probe) => probe,
                Err(_) => {
                    failed.push(key);
                    continue;
                }
            };
            let sealed = match peer.transport.seal(&probe) {
                Ok(sealed) => sealed,
                Err(_) => {
                    failed.push(key);
                    continue;
                }
            };
            let frame = RelationTransportFrame {
                relation: key.0,
                nonce: sealed.nonce,
                ciphertext: sealed.ciphertext,
            }
            .encode()?;
            let endpoint = peer.endpoint;
            peer.probe_sent = Some(now);
            peer.next_probe = now.saturating_add(DIRECT_PROBE_INTERVAL_MS);
            let _ = self.socket.send_to(Some(key.1), endpoint, &frame);
        }
        for key in failed {
            self.direct_peers.remove(&key);
            if self.direct_handshakes.contains_key(&key) {
                continue;
            }
            let Some(session) = self.sessions.values().find(|session| {
                session.role == 1
                    && session.relation == key.0
                    && session.peer_subject.id() == key.1
                    && session.expires > wall
            }) else {
                continue;
            };
            let relation = session.relation;
            let local_subject = session.local_subject;
            let peer_subject = session.peer_subject;
            let local_credential = session.local_credential.clone();
            let remote_network = session.remote_network;
            let remote_root = session.remote_root;
            let expires = session.expires;
            let session_id = session.session_id;
            let _ = self.start_direct_handshake(
                relation,
                local_subject,
                peer_subject,
                local_credential,
                remote_network,
                remote_root,
                expires,
                None,
                Some(session_id),
                wall,
                now,
            );
        }
        Ok(())
    }

    fn handle_message(&mut self, kind: u8, body: &[u8], wall: u64, now: u64) -> Result<()> {
        match kind {
            GG_KIND_REGISTER_ACK => {
                let mut r = GgReader::new(body);
                let nonce = r.array::<16>()?;
                let _guest_id = r.array::<32>()?;
                let _address = r.ip()?;
                let _generation = r.u64()?;
                let _policy_epoch = r.u64()?;
                let expires = r.u64()?;
                r.done()?;
                if nonce == self.register_nonce {
                    self.registered = true;
                    self.registration_expires = expires;
                }
            }
            GG_KIND_FLOW_REPLY => self.handle_flow_reply(body, wall, now)?,
            GG_KIND_INBOUND_SETUP => self.handle_inbound_setup(body, wall, now)?,
            GG_KIND_INBOUND_RELATION => self.handle_inbound_relation(body, wall, now)?,
            GG_KIND_DIRECT_HINT => self.handle_direct_hint(body, wall, now)?,
            GG_KIND_SESSION_END => {
                let mut r = GgReader::new(body);
                let session_id = r.u32()?;
                r.done()?;
                self.sessions.remove(&session_id);
                self.prune_peer_transports();
            }
            _ => {}
        }
        Ok(())
    }

    fn pump_socket(&mut self, wall: u64, now: u64) -> Result<()> {
        for _ in 0..MAX_DATAGRAMS {
            // GG 控制分片最多 600 字节；直接关系帧可携带接近 TUN MTU 的密文。
            let mut buffer = [0u8; 2048];
            let (length, from) = match self.socket.recv_from(&mut buffer) {
                Ok(value) => value,
                Err(Error::Rpc(RpcFailure::PermissionDenied)) => continue,
                Err(Error::Io(error))
                    if matches!(error.kind(), ErrorKind::WouldBlock | ErrorKind::ConnectionRefused) =>
                {
                    break;
                }
                Err(Error::Io(error)) if error.kind() == ErrorKind::Interrupted => continue,
                Err(error) => return Err(error),
            };
            if from != self.bootstrap {
                let datagram = &buffer[..length];
                if datagram.starts_with(b"RLH1") {
                    self.handle_direct_handshake(datagram, from, wall, now);
                } else if datagram.starts_with(b"RLT1") {
                    self.handle_direct_transport(datagram, from, wall, now);
                }
                continue;
            }
            let Some(chunk) = decode_gg(&buffer[..length]) else {
                continue;
            };
            let Some((kind, _message_id, body)) = self.reassembly.push(chunk) else {
                continue;
            };
            let _ = self.handle_message(kind, &body, wall, now);
        }
        self.reassembly.prune();
        Ok(())
    }

    fn pump_pending(&mut self, now: u64) -> Result<()> {
        let mut expired = Vec::new();
        for (request_id, pending) in self.pending.iter_mut() {
            if now >= pending.deadline || pending.attempts >= FLOW_REQUEST_ATTEMPTS {
                expired.push(*request_id);
                continue;
            }
            if now < pending.next_send {
                continue;
            }
            pending.attempts = pending.attempts.saturating_add(1);
            pending.next_send = now.saturating_add(FLOW_REQUEST_RETRY_MS);
            for chunk in &pending.wire {
                let _ = self.socket.send_to(None, self.bootstrap, chunk);
            }
        }
        for request_id in expired {
            self.pending.remove(&request_id);
        }
        Ok(())
    }

    fn pump_sessions(&mut self, wall: u64, now: u64) -> Result<()> {
        let expired: Vec<u32> = self
            .sessions
            .iter()
            .filter(|(_, session)| session.expires <= wall)
            .map(|(session_id, _)| *session_id)
            .collect();
        for session_id in expired {
            self.sessions.remove(&session_id);
        }
        self.prune_peer_transports();
        let mut ready = Vec::new();
        for (session_id, session) in &self.sessions {
            if session.queued_packets.is_empty() {
                continue;
            }
            let peer_ready = session.role == 1
                && self
                    .peer_transports
                    .contains_key(&(session.relation, session.peer_subject.id()));
            if session.transport.is_some() || peer_ready {
                ready.push(*session_id);
            }
        }
        let mut outbound = Vec::new();
        for session_id in ready {
            let Some(mut session) = self.sessions.remove(&session_id) else {
                continue;
            };
            let peer = (session.relation, session.peer_subject.id());
            while let Some(packet) = session.queued_packets.pop_front() {
                let Some((source, destination, protocol, source_port, destination_port)) = packet_flow(&packet) else {
                    continue;
                };
                let (expected_source, expected_destination, expected_source_port, expected_destination_port) =
                    if session.role == 0 {
                        (
                            session.source_address,
                            session.target_address,
                            session.source_port,
                            session.destination_port,
                        )
                    } else {
                        (
                            session.target_address,
                            session.source_address,
                            session.destination_port,
                            session.source_port,
                        )
                    };
                if source != expected_source
                    || destination != expected_destination
                    || protocol != session.protocol
                    || source_port != expected_source_port
                    || destination_port != expected_destination_port
                    || !self.addresses.contains(&source)
                {
                    continue;
                }
                if wall >= session.expires {
                    break;
                }
                let sealed = if let Some(transport) = session.transport.as_mut() {
                    transport.seal(&packet)
                } else if session.role == 1 {
                    match self.peer_transports.get_mut(&peer) {
                        Some(transport) => transport.seal(&packet),
                        None => {
                            session.queued_packets.push_front(packet);
                            break;
                        }
                    }
                } else {
                    session.queued_packets.push_front(packet);
                    break;
                };
                let sealed = match sealed {
                    Ok(sealed) => sealed,
                    Err(_) => continue,
                };
                let frame = RelationTransportFrame {
                    relation: session.relation,
                    nonce: sealed.nonce,
                    ciphertext: sealed.ciphertext,
                }
                .encode()?;
                let mut body = Vec::with_capacity(4 + frame.len());
                body.extend(session.session_id.to_be_bytes());
                body.extend(frame);
                outbound.push(body);
            }
            self.sessions.insert(session_id, session);
        }
        for body in outbound {
            self.send_gg(GG_KIND_OUTBOUND_RELATION, &body, now)?;
        }
        Ok(())
    }

    fn prune_peer_transports(&mut self) {
        let active: BTreeSet<(PeeringRelationId, NodeId)> = self
            .sessions
            .values()
            .filter(|session| session.role == 1)
            .map(|session| (session.relation, session.peer_subject.id()))
            .collect();
        self.peer_transports.retain(|key, _| active.contains(key));
        self.direct_handshakes.retain(|key, _| active.contains(key));
        self.direct_peers.retain(|key, _| active.contains(key));
    }

    pub(crate) fn poll(&mut self, wall: u64, now: u64) -> Result<()> {
        self.poll_register(wall, now)?;
        self.pump_socket(wall, now)?;
        self.poll_direct(wall, now)?;
        self.pump_pending(now)?;
        self.pump_sessions(wall, now)?;
        Ok(())
    }

    /// 仅匹配已有入站流的回包、已有出站流或正在查询的流；不创建新跨网请求。
    pub(crate) fn send_existing_ip(&mut self, packet: &[u8], wall: u64, now: u64) -> Result<bool> {
        let Some((source, destination, protocol, source_port, destination_port)) = packet_flow(packet) else {
            return Ok(false);
        };
        if !self.addresses.contains(&source) || destination.is_ipv4() != source.is_ipv4() {
            return Ok(false);
        }
        let session_id = self
            .sessions
            .iter()
            .find(|(_, session)| {
                if session.expires <= wall || session.protocol != protocol {
                    return false;
                }
                if session.role == 0 {
                    destination == session.target_address
                        && source == session.source_address
                        && source_port == session.source_port
                        && destination_port == session.destination_port
                } else {
                    destination == session.source_address
                        && source == session.target_address
                        && source_port == session.destination_port
                        && destination_port == session.source_port
                }
            })
            .map(|(session_id, _)| *session_id);
        if let Some(session_id) = session_id {
            let mut session = self.sessions.remove(&session_id).expect("checked session");
            let peer = (session.relation, session.peer_subject.id());
            let mut direct_endpoint = None;
            let sealed = if let Some(transport) = session.transport.as_mut() {
                Some(transport.seal(packet))
            } else if session.role == 1 {
                if let Some(direct) = self.direct_peers.get_mut(&peer).filter(|peer| peer.expires > wall) {
                    direct_endpoint = Some(direct.endpoint);
                    Some(direct.transport.seal(packet))
                } else {
                    self.peer_transports
                        .get_mut(&peer)
                        .map(|transport| transport.seal(packet))
                }
            } else {
                None
            };
            let sealed = match sealed {
                Some(Ok(sealed)) => sealed,
                Some(Err(error)) => {
                    self.sessions.insert(session_id, session);
                    return Err(error);
                }
                None => {
                    if session.queued_packets.len() < PENDING_PACKETS {
                        session.queued_packets.push_back(packet.to_vec());
                    }
                    self.sessions.insert(session_id, session);
                    return Ok(true);
                }
            };
            let frame = RelationTransportFrame {
                relation: session.relation,
                nonce: sealed.nonce,
                ciphertext: sealed.ciphertext,
            }
            .encode()?;
            self.sessions.insert(session_id, session);
            if let Some(endpoint) = direct_endpoint {
                match self.socket.send_to(Some(peer.1), endpoint, &frame) {
                    Ok(_) => return Ok(true),
                    Err(Error::Rpc(RpcFailure::PermissionDenied)) => {}
                    Err(_) => return Ok(true),
                }
            }
            let mut body = Vec::with_capacity(4 + frame.len());
            body.extend(session_id.to_be_bytes());
            body.extend(frame);
            self.send_gg(GG_KIND_OUTBOUND_RELATION, &body, now)?;
            return Ok(true);
        }
        for pending in self.pending.values_mut() {
            if pending.source == source
                && pending.destination == destination
                && pending.protocol == protocol
                && pending.source_port == source_port
                && pending.destination_port == destination_port
            {
                if pending.packets.len() < PENDING_PACKETS {
                    pending.packets.push_back(packet.to_vec());
                }
                return Ok(true);
            }
        }
        Ok(false)
    }

    pub(crate) fn send_ip(&mut self, packet: &[u8], wall: u64, now: u64) -> Result<bool> {
        let Some((source, destination, protocol, source_port, destination_port)) = packet_flow(packet) else {
            return Ok(false);
        };
        if !self.addresses.contains(&source) || destination.is_ipv4() != source.is_ipv4() {
            return Ok(false);
        }
        if self.send_existing_ip(packet, wall, now)? {
            return Ok(true);
        }
        if !self.routes.iter().any(|route| route.contains(destination)) {
            return Ok(false);
        }
        if self.pending.len() >= PENDING_FLOW_LIMIT {
            return Err(Error::Rpc(RpcFailure::ResourceExhausted));
        }
        if !self.registered {
            self.send_register(wall, now)?;
        }
        self.new_pending_flow(
            source,
            destination,
            protocol,
            source_port,
            destination_port,
            packet.to_vec(),
            wall,
            now,
        )?;
        Ok(true)
    }

    pub(crate) fn receive_ip(&mut self, wall: u64, now: u64) -> Option<Vec<u8>> {
        let _ = self.poll(wall, now);
        let _ = MAX_DELIVERY;
        self.inbox.pop_front()
    }
}

// 占位字段会被新流程构造使用；保持结构体显式而不是动态 map，便于审计会话边界。

/// 受信本地成员为 Guest 维护的最小网关状态。这里只保存已登记 Guest、短期会话和
/// 转发套接字；不复制治理成员表，也不向 Guest 暴露其他节点。
type GuestKey = ([u8; 32], IpAddr);

#[derive(Default)]
pub(crate) struct GuestGatewayState {
    /// 显式配置的精确 UDP 本地 tuple 池；只在启用 HostPermit 时分配。
    binds: Vec<SocketAddr>,
    registrations: BTreeMap<GuestKey, GatewayGuest>,
    by_source: BTreeMap<SocketAddr, Vec<GuestKey>>,
    relays: BTreeMap<u16, RelayGuest>,
    relay_for_guest: BTreeMap<[u8; 32], u16>,
    outbox: VecDeque<(SocketAddr, SocketAddr, Vec<u8>)>,
    reassembly: BTreeMap<SocketAddr, GgReassembler>,
    pending: BTreeMap<(GuestKey, u64), GatewayPending>,
    flows: BTreeMap<u32, GatewayFlow>,
    inbound: BTreeMap<(u16, SocketAddr), InboundGuestSession>,
    inbound_by_id: BTreeMap<u32, InboundGuestSession>,
    next_session_id: u32,
    next_message_id: u16,
    completed: BTreeMap<(GuestKey, u64), (u64, Vec<u8>)>,
}

#[derive(Clone)]
struct GatewayGuest {
    subject: PeeringSubject,
    public: [u8; 32],
    noise: [u8; 32],
    address: IpAddr,
    generation: u64,
    policy_epoch: u64,
    valid_until: u64,
    source: SocketAddr,
    member_local: SocketAddr,
    relay_port: u16,
    last_seen: u64,
    registered_at: u64,
}

struct RelayGuest {
    guest_id: [u8; 32],
    socket: PermitUdp,
}

struct GatewayPending {
    guest_key: GuestKey,
    guest_source: SocketAddr,
    request: GuestFlowRequest,
    relations: VecDeque<PeeringRelationId>,
    relation: Option<PeeringRelationId>,
    socket: Option<PermitUdp>,
    probe: Vec<u8>,
    targets: Vec<SocketAddr>,
    stage: GatewayPendingStage,
    attempts: u8,
    sent_at: u64,
    deadline_ms: u64,
}

#[allow(clippy::large_enum_variant)]
enum GatewayPendingStage {
    Directory,
    Access {
        access_request: AccessRequest,
        target_subject: PeeringSubject,
        target_group: Option<u32>,
        target_endpoint: SocketAddr,
        target_is_guest: bool,
        directory: Vec<u8>,
        local_pmc: Vec<u8>,
        local_pac: Vec<u8>,
        descriptor: Vec<u8>,
        expires: u64,
    },
}

struct GatewayFlow {
    guest_key: GuestKey,
    guest_source: SocketAddr,
    relation: PeeringRelationId,
    socket: PermitUdp,
    remote_endpoint: SocketAddr,
    expires: u64,
    last_seen: u64,
}

#[derive(Clone)]
struct InboundGuestSession {
    session_id: u32,
    guest_key: GuestKey,
    guest_source: SocketAddr,
    relay_port: u16,
    remote_endpoint: SocketAddr,
    relation: PeeringRelationId,
    expires: u64,
    last_seen: u64,
    direct_hint_sent: bool,
}

#[derive(Clone, Copy)]
struct GuestRelationSnapshot {
    relation: PeeringRelationId,
    local_network: NetworkId,
    local_root: [u8; 32],
    remote_network: NetworkId,
    remote_root: [u8; 32],
    generation: u64,
    expires: u64,
}

enum GatewayArrival {
    Pending {
        key: (GuestKey, u64),
        from: SocketAddr,
        bytes: Vec<u8>,
    },
    Flow {
        session_id: u32,
        from: SocketAddr,
        bytes: Vec<u8>,
    },
    Relay {
        port: u16,
        guest_id: [u8; 32],
        from: SocketAddr,
        bytes: Vec<u8>,
    },
}

fn gateway_relation_snapshot(node: &Node, relation: PeeringRelationId, wall: u64) -> Result<GuestRelationSnapshot> {
    let state = node
        .management_state()
        .ok_or(Error::Rpc(RpcFailure::PolicyUnavailable))?;
    let entry = state
        .peering_relation(&relation.bytes())
        .filter(|entry| entry.relation.active_at(wall))
        .ok_or(Error::Rpc(RpcFailure::PolicyUnavailable))?;
    if entry.relation.id(state.network(), state.root()).ok() != Some(relation) {
        return Err(Error::Rpc(RpcFailure::PolicyUnavailable));
    }
    Ok(GuestRelationSnapshot {
        relation,
        local_network: state.network(),
        local_root: state.root(),
        remote_network: entry.relation.remote_network,
        remote_root: entry.relation.remote_root,
        generation: entry.relation.generation,
        expires: entry.relation.expires,
    })
}

fn gateway_ephemeral_for(endpoint: SocketAddr) -> SocketAddr {
    if endpoint.is_ipv4() {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
    } else {
        SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)
    }
}

fn gateway_bind_in_use(state: &GuestGatewayState, bind: SocketAddr) -> bool {
    state.relays.values().any(|relay| relay.socket.local_addr() == bind)
        || state.flows.values().any(|flow| flow.socket.local_addr() == bind)
        || state.pending.values().any(|pending| {
            pending
                .socket
                .as_ref()
                .is_some_and(|socket| socket.local_addr() == bind)
        })
}

fn gateway_pool_bind(
    binds: &[SocketAddr],
    ipv4: Option<bool>,
    mut in_use: impl FnMut(SocketAddr) -> bool,
) -> Result<SocketAddr> {
    if binds.is_empty() {
        return Err(Error::Invalid("GUEST_GATEWAY_BIND_UNCONFIGURED"));
    }
    binds
        .iter()
        .copied()
        .find(|bind| ipv4.is_none_or(|ipv4| bind.is_ipv4() == ipv4) && !in_use(*bind))
        .ok_or(Error::Rpc(RpcFailure::ResourceExhausted))
}

fn gateway_allocate_socket(
    state: &GuestGatewayState,
    node: &Node,
    ephemeral: SocketAddr,
    ipv4: Option<bool>,
) -> Result<PermitUdp> {
    if let Some(permit) = node.native_io.native.clone() {
        let bind = gateway_pool_bind(&state.binds, ipv4, |bind| gateway_bind_in_use(state, bind))?;
        return PermitUdp::bind(Some(permit), bind);
    }
    PermitUdp::bind(None, ephemeral)
}

fn gateway_socket_for_remote(state: &GuestGatewayState, node: &Node, endpoint: SocketAddr) -> Result<PermitUdp> {
    gateway_allocate_socket(state, node, gateway_ephemeral_for(endpoint), Some(endpoint.is_ipv4()))
}

fn gateway_guest_current(node: &Node, guest: &GatewayGuest, wall: u64) -> bool {
    if guest.valid_until <= wall {
        return false;
    }
    let Some(current) = node.guest_address_at(guest.address, wall) else {
        return false;
    };
    current.subject.kind() == SubjectKind::Guest
        && current.subject.public() == guest.public
        && current.address == guest.address
        && current.generation == guest.generation
        && current.policy_epoch == guest.policy_epoch
        && current.valid_until > wall
}

fn gateway_relay_ip(node: &Node, guest_address: IpAddr) -> IpAddr {
    [false, true]
        .into_iter()
        .find_map(|ipv6| {
            node.transports
                .udp_local_for_family(ipv6)
                .and_then(|(index, _)| node.transports.udp_local(index).ok())
                .map(|local| local.ip())
                .filter(|ip| !ip.is_unspecified())
        })
        .unwrap_or_else(|| {
            if guest_address.is_ipv4() {
                IpAddr::V4(Ipv4Addr::LOCALHOST)
            } else {
                IpAddr::V6(Ipv6Addr::LOCALHOST)
            }
        })
}

#[cfg(any(target_os = "linux", windows))]
impl Node {
    /// 配置 Gateway 在 HostPermit 下可分配的精确 UDP 本地 tuple 池；默认空。
    pub(crate) fn set_guest_gateway_binds(&mut self, binds: Vec<SocketAddr>) -> Result<()> {
        if binds.len() > 8 || binds.iter().any(|bind| bind.ip().is_unspecified() || bind.port() == 0) {
            return Err(Error::Invalid("GUEST_GATEWAY_BIND"));
        }
        let mut seen = BTreeSet::new();
        if binds.iter().any(|bind| !seen.insert(*bind)) {
            return Err(Error::Invalid("GUEST_GATEWAY_BIND"));
        }
        if self.native_io.native.is_none() && binds.iter().any(|bind| !bind.ip().is_loopback()) {
            return Err(Error::Invalid("GUEST_GATEWAY_BIND"));
        }
        self.peering.guest.binds = binds;
        Ok(())
    }

    pub(crate) fn sign_guest_relation_descriptor(
        &self,
        descriptor: GuestRelationDescriptor,
        relation: PeeringRelationId,
        wall: u64,
    ) -> Result<GuestRelationDescriptor> {
        if let Some(root) = self.management_signer() {
            return descriptor.sign(root);
        }
        if !self.peering_can_issue_purpose(relation, DELEGATION_PURPOSE_DISCOVERY, wall) {
            return Err(Error::Rpc(RpcFailure::PeeringIssuerNotDelegated));
        }
        let delegation = self
            .peering_issuer_delegation(relation)
            .cloned()
            .ok_or(Error::Rpc(RpcFailure::PeeringIssuerNotDelegated))?;
        if delegation.issuer != self.identity.public() {
            return Err(Error::Rpc(RpcFailure::PeeringIssuerNotDelegated));
        }
        descriptor.with_delegation(delegation)?.sign(&self.identity)
    }

    fn guest_local_descriptor(
        &self,
        snapshot: GuestRelationSnapshot,
        wall: u64,
        expiry_cap: u64,
    ) -> Result<(GuestRelationDescriptor, Vec<u8>)> {
        let deadline = self.peering_issuer_deadline(snapshot.relation, DELEGATION_PURPOSE_DISCOVERY, wall)?;
        let expires = wall
            .saturating_add(300)
            .min(snapshot.expires)
            .min(expiry_cap)
            .min(deadline);
        if expires <= wall {
            return Err(Error::Rpc(RpcFailure::PeeringSessionExpired));
        }
        let descriptor = GuestRelationDescriptor {
            relation: snapshot.relation,
            network: snapshot.local_network,
            root: snapshot.local_root,
            remote_network: snapshot.remote_network,
            remote_root: snapshot.remote_root,
            generation: snapshot.generation,
            not_before: wall,
            expires,
            issuer: [0; 32],
            delegation: None,
            signature: [0; 64],
        };
        let descriptor = self.sign_guest_relation_descriptor(descriptor, snapshot.relation, wall)?;
        let bytes = descriptor.encode()?;
        Ok((descriptor, bytes))
    }

    fn guest_issue_member_credential(
        &self,
        snapshot: GuestRelationSnapshot,
        guest: &GatewayGuest,
        wall: u64,
        expiry_cap: u64,
    ) -> Result<(PeeringMemberCredential, Vec<u8>)> {
        let deadline = self.peering_issuer_deadline(snapshot.relation, DELEGATION_PURPOSE_MEMBER, wall)?;
        let expires = wall
            .saturating_add(60)
            .min(snapshot.expires)
            .min(expiry_cap)
            .min(deadline);
        if expires <= wall {
            return Err(Error::Rpc(RpcFailure::PeeringSessionExpired));
        }
        let version = self
            .peering
            .enforcement
            .floors
            .minimum_version(
                snapshot.relation,
                snapshot.local_network,
                snapshot.generation,
                &[bee_core::peering::authorization::RevocationPurpose::Access],
            )
            .ok_or(Error::Rpc(RpcFailure::PeeringRevoked))?;
        let credential = PeeringMemberCredential::new_guest_public(
            snapshot.relation,
            snapshot.local_network,
            guest.public,
            guest.noise,
            snapshot.generation,
            version,
            wall,
            expires,
        )?;
        let credential = self.sign_peering_member_credential(credential, snapshot.relation, wall)?;
        let bytes = credential.encode()?;
        Ok((credential, bytes))
    }

    #[allow(clippy::too_many_arguments)]
    fn guest_issue_access_credential(
        &self,
        snapshot: GuestRelationSnapshot,
        request: &AccessRequest,
        subject: PeeringSubject,
        target: PeeringSubject,
        subject_group: Option<u32>,
        source_ports: bee_core::peering::authorization::PortRange,
        destination_ports: bee_core::peering::authorization::PortRange,
        wall: u64,
        expiry_cap: u64,
    ) -> Result<(PeeringAccessCredential, Vec<u8>)> {
        let deadline = self.peering_issuer_deadline(snapshot.relation, DELEGATION_PURPOSE_ACCESS, wall)?;
        let expires = wall
            .saturating_add(300)
            .min(snapshot.expires)
            .min(expiry_cap)
            .min(deadline);
        if expires <= wall {
            return Err(Error::Rpc(RpcFailure::PeeringSessionExpired));
        }
        let version = self
            .peering
            .enforcement
            .floors
            .minimum_version(
                snapshot.relation,
                snapshot.local_network,
                snapshot.generation,
                &[bee_core::peering::authorization::RevocationPurpose::Access],
            )
            .ok_or(Error::Rpc(RpcFailure::PeeringRevoked))?;
        let credential = PeeringAccessCredential::new(
            snapshot.relation,
            snapshot.local_network,
            request,
            snapshot.generation,
            version,
            wall,
            expires,
        )?
        .with_subjects(subject, target)?
        .with_ports(source_ports, destination_ports)?
        .with_subject_group(subject_group)?;
        let credential = self.sign_peering_access_credential(credential, snapshot.relation, wall)?;
        let bytes = credential.encode()?;
        Ok((credential, bytes))
    }

    pub(crate) fn guest_gateway_guest_datagram(
        &mut self,
        from: SocketAddr,
        local: SocketAddr,
        bytes: &[u8],
        wall: u64,
        now: u64,
    ) -> Result<()> {
        let Some(chunk) = decode_gg(bytes) else {
            return Ok(());
        };
        let mut state = std::mem::take(&mut self.peering.guest);
        let result = (|| -> Result<()> {
            if state.reassembly.len() >= 64 && !state.reassembly.contains_key(&from) {
                return Ok(());
            }
            let reassembly = state.reassembly.entry(from).or_default();
            let Some((kind, _id, body)) = reassembly.push(chunk) else {
                return Ok(());
            };
            if reassembly.partial.is_empty() {
                state.reassembly.remove(&from);
            }
            Self::guest_gateway_handle_message(&mut state, self, from, local, kind, &body, wall, now)
        })();
        self.peering.guest = state;
        result
    }

    pub(crate) fn guest_gateway_drain_outbox(&mut self) -> Vec<(SocketAddr, SocketAddr, Vec<u8>)> {
        self.peering.guest.outbox.drain(..).collect()
    }

    pub(crate) fn guest_gateway_candidates(&self, wall: u64) -> Vec<bee_core::peering::discovery::DirectoryCandidate> {
        let state = &self.peering.guest;
        let mut seen = BTreeSet::new();
        let mut out = Vec::new();
        for guest in state.registrations.values().filter(|guest| guest.valid_until > wall) {
            let guest_id = guest.subject.id();
            if !seen.insert(guest_id) {
                continue;
            }
            let Some(relay) = state.relays.get(&guest.relay_port) else {
                continue;
            };
            let endpoint = relay.socket.local_addr();
            if endpoint.port() != 0 && !endpoint.ip().is_unspecified() {
                out.push(bee_core::peering::discovery::DirectoryCandidate {
                    node: guest_id,
                    endpoint,
                });
            }
        }
        out
    }

    pub(crate) fn guest_gateway_tick(&mut self, wall: u64, now: u64) -> Result<()> {
        let mut state = std::mem::take(&mut self.peering.guest);
        let result = Self::guest_gateway_tick_inner(&mut state, self, wall, now);
        self.peering.guest = state;
        result
    }

    #[allow(clippy::too_many_arguments)]
    fn guest_gateway_handle_message(
        state: &mut GuestGatewayState,
        node: &mut Node,
        from: SocketAddr,
        local: SocketAddr,
        kind: u8,
        body: &[u8],
        wall: u64,
        now: u64,
    ) -> Result<()> {
        match kind {
            GG_KIND_REGISTER => {
                let register = GuestRegister::decode(body)?;
                register.verify(wall)?;
                let state_view = node
                    .management_state()
                    .ok_or(Error::Rpc(RpcFailure::PolicyUnavailable))?;
                let network = state_view.network();
                if register.network != network {
                    return Ok(());
                }
                let Some(guest) = node.guest_address_at(register.address, wall) else {
                    return Ok(());
                };
                if guest.subject.public() != register.public
                    || guest.subject.kind() != SubjectKind::Guest
                    || guest.address != register.address
                {
                    return Ok(());
                }
                let guest_id = guest.subject.id();
                let guest_key = (guest_id, guest.address);
                if let Some(existing) = state.registrations.get(&guest_key)
                    && existing.source != from
                    && register.issued_at <= existing.registered_at
                {
                    return Ok(());
                }
                let relay_port = if let Some(port) = state.relay_for_guest.get(&guest_id).copied() {
                    port
                } else {
                    let bind_ip = gateway_relay_ip(node, register.address);
                    let socket = gateway_allocate_socket(state, node, SocketAddr::new(bind_ip, 0), None)?;
                    let port = socket.local_addr().port();
                    state.relays.insert(port, RelayGuest { guest_id, socket });
                    state.relay_for_guest.insert(guest_id, port);
                    port
                };
                let subject = PeeringSubject::guest(network, register.public)?;
                state.registrations.insert(
                    guest_key,
                    GatewayGuest {
                        subject,
                        public: register.public,
                        noise: register.noise,
                        address: guest.address,
                        generation: guest.generation,
                        policy_epoch: guest.policy_epoch,
                        valid_until: guest.valid_until,
                        source: from,
                        member_local: local,
                        relay_port,
                        last_seen: wall,
                        registered_at: register.issued_at,
                    },
                );
                let sources = state.by_source.entry(from).or_default();
                if !sources.contains(&guest_key) {
                    sources.push(guest_key);
                }
                let mut ack = Vec::with_capacity(16 + 32 + 17 + 24);
                ack.extend(register.nonce);
                ack.extend(guest_id);
                put_ip(&mut ack, guest.address);
                ack.extend(guest.generation.to_be_bytes());
                ack.extend(guest.policy_epoch.to_be_bytes());
                ack.extend(guest.valid_until.to_be_bytes());
                gateway_queue(state, from, GG_KIND_REGISTER_ACK, &ack)?;
            }
            GG_KIND_FLOW_REQUEST => {
                let request = GuestFlowRequest::decode(body)?;
                request.verify()?;
                let Some(guest_key) = state.by_source.get(&from).and_then(|sources| {
                    sources.iter().copied().find(|key| {
                        state
                            .registrations
                            .get(key)
                            .is_some_and(|guest| guest.address == request.address && guest.public == request.public)
                    })
                }) else {
                    return Ok(());
                };
                let Some(guest) = state.registrations.get(&guest_key) else {
                    return Ok(());
                };
                if guest.public != request.public
                    || guest.address != request.address
                    || guest.valid_until <= wall
                    || request.network
                        != match guest.subject {
                            PeeringSubject::Member(_) => return Ok(()),
                            PeeringSubject::Guest { network, .. } => network,
                        }
                {
                    return Ok(());
                }
                if let Some((_, reply)) = state.completed.get(&(guest_key, request.request_id)).cloned() {
                    let mut reply_body = Vec::with_capacity(9 + reply.len());
                    reply_body.extend(request.request_id.to_be_bytes());
                    reply_body.push(0);
                    put_blob_u16(&mut reply_body, &reply)?;
                    gateway_queue(state, from, GG_KIND_FLOW_REPLY, &reply_body)?;
                    return Ok(());
                }
                if state.pending.contains_key(&(guest_key, request.request_id))
                    || state.pending.len() >= PENDING_FLOW_LIMIT
                {
                    return Ok(());
                }
                let mut relations = VecDeque::new();
                let state_view = node
                    .management_state()
                    .ok_or(Error::Rpc(RpcFailure::PolicyUnavailable))?;
                let local_network = state_view.network();
                let local_root = state_view.root();
                for entry in state_view.peering_relations() {
                    if !entry.relation.active_at(wall) {
                        continue;
                    }
                    let Ok(relation) = entry.relation.id(local_network, local_root) else {
                        continue;
                    };
                    if node.peering_can_issue_purpose(
                        relation,
                        DELEGATION_PURPOSE_DISCOVERY | DELEGATION_PURPOSE_ACCESS | DELEGATION_PURPOSE_MEMBER,
                        wall,
                    ) {
                        relations.push_back(relation);
                    }
                }
                let mut pending = GatewayPending {
                    guest_key,
                    guest_source: from,
                    request,
                    relations,
                    relation: None,
                    socket: None,
                    probe: Vec::new(),
                    targets: Vec::new(),
                    stage: GatewayPendingStage::Directory,
                    attempts: 0,
                    sent_at: 0,
                    deadline_ms: now.saturating_add(3_000),
                };
                if !Self::guest_pending_start_relation(state, node, &mut pending, wall, now)? {
                    let mut reply = Vec::with_capacity(9);
                    let request_id = pending.request.request_id;
                    reply.extend(request_id.to_be_bytes());
                    reply.push(1);
                    reply.extend(0u16.to_be_bytes());
                    gateway_queue(state, from, GG_KIND_FLOW_REPLY, &reply)?;
                } else {
                    state.pending.insert((guest_key, request_id_value(&pending)), pending);
                }
            }
            GG_KIND_OUTBOUND_RELATION => {
                let mut r = GgReader::new(body);
                let session_id = r.u32()?;
                let frame = r.take(r.bytes.len() - r.pos)?.to_vec();
                // 先更新已知 Guest 源地址，随后按 session 归属转发。
                if let Some(sources) = state.by_source.get(&from).cloned() {
                    for guest_key in sources {
                        if let Some(guest) = state.registrations.get_mut(&guest_key)
                            && guest.valid_until > wall
                        {
                            guest.source = from;
                            guest.last_seen = wall;
                        }
                    }
                }
                Self::guest_gateway_outbound_relation(state, node, from, session_id, &frame, wall)
                    .map_err(|_| Error::Invalid("GUEST_RELAY_WRITE"))?;
            }
            _ => {}
        }
        Ok(())
    }

    fn guest_pending_start_relation(
        state: &mut GuestGatewayState,
        node: &mut Node,
        pending: &mut GatewayPending,
        wall: u64,
        now: u64,
    ) -> Result<bool> {
        while let Some(relation) = pending.relations.pop_front() {
            let snapshot = match gateway_relation_snapshot(node, relation, wall) {
                Ok(snapshot) => snapshot,
                Err(_) => continue,
            };
            let Some(guest) = state.registrations.get(&pending.guest_key).cloned() else {
                return Ok(false);
            };
            let generations = node.peering_endpoint_generations();
            let endpoints = node
                .peering
                .enforcement
                .endpoints
                .select_sendable_for_guest(
                    relation,
                    wall,
                    &generations,
                    bee_core::peering::service::PEERING_SERVICE_ENDPOINT_LIMIT,
                )
                .into_iter()
                .map(|(_, endpoint)| endpoint)
                .collect::<Vec<_>>();
            let Some(first) = endpoints.first().copied() else {
                continue;
            };
            let socket = match gateway_socket_for_remote(state, node, first) {
                Ok(socket) => socket,
                Err(Error::Io(_)) => continue,
                Err(error) => return Err(error),
            };
            let family_endpoints = endpoints
                .into_iter()
                .filter(|endpoint| endpoint.is_ipv4() == first.is_ipv4())
                .collect::<Vec<_>>();
            let expires = wall.saturating_add(60).min(snapshot.expires).min(guest.valid_until);
            if expires <= wall {
                continue;
            }
            let query = bee_core::peering::discovery::DirectoryQuery::new_subject(
                relation,
                snapshot.local_network,
                guest.subject,
                None,
                DISCOVERY_FIELD_MEMBERS | DISCOVERY_FIELD_CANDIDATES,
                false,
                Some(bee_core::peering::discovery::DirectoryTarget::Address(
                    pending.request.destination,
                )),
                wall,
                expires,
            )?;
            let query = node.sign_peering_directory_query(query, relation, wall)?;
            let encoded = query.encode()?;
            pending.relation = Some(relation);
            pending.socket = Some(socket);
            pending.probe = encoded.clone();
            pending.targets = family_endpoints.clone();
            pending.stage = GatewayPendingStage::Directory;
            pending.attempts = 1;
            pending.sent_at = now;
            pending.deadline_ms = now.saturating_add(3_000);
            if let Some(socket) = &pending.socket {
                for endpoint in &family_endpoints {
                    let _ = socket.send_to(None, *endpoint, &encoded);
                }
            }
            return Ok(true);
        }
        Ok(false)
    }

    fn guest_gateway_outbound_relation(
        state: &mut GuestGatewayState,
        node: &mut Node,
        from: SocketAddr,
        session_id: u32,
        frame: &[u8],
        wall: u64,
    ) -> Result<()> {
        if let Some(flow) = state.flows.get_mut(&session_id) {
            let flow_key = flow.guest_key;
            let Some(guest_key) = state
                .by_source
                .get(&from)
                .and_then(|sources| sources.iter().copied().find(|key| *key == flow_key))
            else {
                return Ok(());
            };
            if flow.guest_key != guest_key || wall >= flow.expires {
                return Ok(());
            }
            if !state
                .registrations
                .get(&guest_key)
                .is_some_and(|guest| gateway_guest_current(node, guest, wall))
            {
                return Ok(());
            }
            let _ = flow.socket.send_to(None, flow.remote_endpoint, frame);
            flow.last_seen = wall;
            return Ok(());
        }
        let Some(inbound) = state.inbound_by_id.get_mut(&session_id) else {
            return Ok(());
        };
        let guest_key = inbound.guest_key;
        let Some(guest_key) = state
            .by_source
            .get(&from)
            .and_then(|sources| sources.iter().copied().find(|key| *key == guest_key))
        else {
            return Ok(());
        };
        if inbound.guest_key != guest_key || wall >= inbound.expires {
            return Ok(());
        }
        if !state
            .registrations
            .get(&guest_key)
            .is_some_and(|guest| gateway_guest_current(node, guest, wall))
        {
            return Ok(());
        }
        let Some(relay) = state.relays.get(&inbound.relay_port) else {
            return Ok(());
        };
        let _ = relay.socket.send_to(None, inbound.remote_endpoint, frame);
        inbound.last_seen = wall;
        Ok(())
    }

    fn guest_gateway_tick_inner(state: &mut GuestGatewayState, node: &mut Node, wall: u64, now: u64) -> Result<()> {
        let invalid_flows = state
            .flows
            .iter()
            .filter(|(_, flow)| {
                flow.expires <= wall
                    || gateway_relation_snapshot(node, flow.relation, wall).is_err()
                    || !state
                        .registrations
                        .get(&flow.guest_key)
                        .is_some_and(|guest| gateway_guest_current(node, guest, wall))
            })
            .map(|(id, _)| *id)
            .collect::<Vec<_>>();
        for id in invalid_flows {
            if let Some(flow) = state.flows.remove(&id) {
                gateway_queue(state, flow.guest_source, GG_KIND_SESSION_END, &id.to_be_bytes())?;
            }
        }
        let invalid_inbound = state
            .inbound_by_id
            .iter()
            .filter(|(_, inbound)| {
                inbound.expires <= wall
                    || gateway_relation_snapshot(node, inbound.relation, wall).is_err()
                    || !state
                        .registrations
                        .get(&inbound.guest_key)
                        .is_some_and(|guest| gateway_guest_current(node, guest, wall))
            })
            .map(|(session_id, _)| *session_id)
            .collect::<Vec<_>>();
        for session_id in invalid_inbound {
            if let Some(inbound) = state.inbound_by_id.remove(&session_id) {
                state.inbound.retain(|_, latest| latest.session_id != session_id);
                gateway_queue(
                    state,
                    inbound.guest_source,
                    GG_KIND_SESSION_END,
                    &inbound.session_id.to_be_bytes(),
                )?;
            }
        }
        state
            .registrations
            .retain(|_, guest| gateway_guest_current(node, guest, wall));
        {
            let registrations = &state.registrations;
            state.by_source.retain(|_, sources| {
                sources.retain(|key| registrations.contains_key(key));
                !sources.is_empty()
            });
        }
        state.relays.retain(|port, relay| {
            state.relay_for_guest.get(&relay.guest_id) == Some(port)
                && state
                    .registrations
                    .keys()
                    .any(|(guest_id, _)| *guest_id == relay.guest_id)
        });
        state
            .relay_for_guest
            .retain(|guest_id, _| state.registrations.keys().any(|(registered, _)| registered == guest_id));
        state.pending.retain(|_, pending| now < pending.deadline_ms + 2_000);
        state.completed.retain(|_, (at, _)| now.saturating_sub(*at) < 10_000);
        if state.completed.len() > 128 {
            let excess = state.completed.len() - 128;
            let keys = state.completed.keys().take(excess).copied().collect::<Vec<_>>();
            for key in keys {
                state.completed.remove(&key);
            }
        }
        let mut arrivals = Vec::new();
        for (port, relay) in &state.relays {
            for _ in 0..16 {
                let mut buffer = [0u8; 2048];
                match relay.socket.recv_from(&mut buffer) {
                    Ok((length, from)) => arrivals.push(GatewayArrival::Relay {
                        port: *port,
                        guest_id: relay.guest_id,
                        from,
                        bytes: buffer[..length].to_vec(),
                    }),
                    Err(Error::Rpc(RpcFailure::PermissionDenied)) => continue,
                    Err(Error::Io(error))
                        if matches!(error.kind(), ErrorKind::WouldBlock | ErrorKind::ConnectionRefused) =>
                    {
                        break;
                    }
                    Err(Error::Io(error)) if error.kind() == ErrorKind::Interrupted => continue,
                    Err(_) => break,
                }
            }
        }
        for (session_id, flow) in &state.flows {
            for _ in 0..8 {
                let mut buffer = [0u8; 2048];
                match flow.socket.recv_from(&mut buffer) {
                    Ok((length, from)) => arrivals.push(GatewayArrival::Flow {
                        session_id: *session_id,
                        from,
                        bytes: buffer[..length].to_vec(),
                    }),
                    Err(Error::Rpc(RpcFailure::PermissionDenied)) => continue,
                    Err(Error::Io(error))
                        if matches!(error.kind(), ErrorKind::WouldBlock | ErrorKind::ConnectionRefused) =>
                    {
                        break;
                    }
                    Err(Error::Io(error)) if error.kind() == ErrorKind::Interrupted => continue,
                    Err(_) => break,
                }
            }
        }
        for (key, pending) in &state.pending {
            let Some(socket) = &pending.socket else {
                continue;
            };
            for _ in 0..8 {
                let mut buffer = [0u8; 2048];
                match socket.recv_from(&mut buffer) {
                    Ok((length, from)) => arrivals.push(GatewayArrival::Pending {
                        key: *key,
                        from,
                        bytes: buffer[..length].to_vec(),
                    }),
                    Err(Error::Rpc(RpcFailure::PermissionDenied)) => continue,
                    Err(Error::Io(error))
                        if matches!(error.kind(), ErrorKind::WouldBlock | ErrorKind::ConnectionRefused) =>
                    {
                        break;
                    }
                    Err(Error::Io(error)) if error.kind() == ErrorKind::Interrupted => continue,
                    Err(_) => break,
                }
            }
        }
        for arrival in arrivals {
            match arrival {
                GatewayArrival::Relay {
                    port,
                    guest_id,
                    from,
                    bytes,
                } => {
                    if bytes.starts_with(b"PAQ1") {
                        Self::guest_gateway_relay_access(state, node, port, guest_id, from, &bytes, wall, now)?;
                    } else if (bytes.starts_with(b"RLH1") || bytes.starts_with(b"RLT1"))
                        && let Some(inbound) = state.inbound.get_mut(&(port, from))
                        && inbound.guest_key.0 == guest_id
                        && wall < inbound.expires
                    {
                        let session_id = inbound.session_id;
                        let guest_source = inbound.guest_source;
                        let relation = inbound.relation;
                        inbound.last_seen = wall;
                        let hint = bytes.starts_with(b"RLT1") && !inbound.direct_hint_sent;
                        if hint {
                            inbound.direct_hint_sent = true;
                        }
                        let mut body = Vec::with_capacity(4 + bytes.len());
                        body.extend(session_id.to_be_bytes());
                        body.extend(&bytes);
                        gateway_queue(state, guest_source, GG_KIND_INBOUND_RELATION, &body)?;
                        if hint {
                            let mut hint_body = Vec::with_capacity(32 + 4 + 19);
                            hint_body.extend(relation.bytes());
                            hint_body.extend(session_id.to_be_bytes());
                            put_ip(&mut hint_body, from.ip());
                            hint_body.extend(from.port().to_be_bytes());
                            gateway_queue(state, guest_source, GG_KIND_DIRECT_HINT, &hint_body)?;
                        }
                    }
                }
                GatewayArrival::Flow {
                    session_id,
                    from,
                    bytes,
                } => {
                    let Some(flow) = state.flows.get_mut(&session_id) else {
                        continue;
                    };
                    if from != flow.remote_endpoint || wall >= flow.expires {
                        continue;
                    }
                    if bytes.starts_with(b"RLH1") || bytes.starts_with(b"RLT1") {
                        let guest_source = flow.guest_source;
                        flow.last_seen = wall;
                        let mut body = Vec::with_capacity(4 + bytes.len());
                        body.extend(session_id.to_be_bytes());
                        body.extend(&bytes);
                        gateway_queue(state, guest_source, GG_KIND_INBOUND_RELATION, &body)?;
                    }
                }
                GatewayArrival::Pending { key, from, bytes } => {
                    Self::guest_gateway_pending_datagram(state, node, key, from, &bytes, wall, now)?;
                }
            }
        }
        Self::guest_gateway_pending_timeouts(state, node, wall, now)?;
        Ok(())
    }

    fn guest_gateway_pending_datagram(
        state: &mut GuestGatewayState,
        node: &mut Node,
        key: (GuestKey, u64),
        from: SocketAddr,
        bytes: &[u8],
        wall: u64,
        now: u64,
    ) -> Result<()> {
        let Some(mut pending) = state.pending.remove(&key) else {
            return Ok(());
        };
        if !state
            .registrations
            .get(&pending.guest_key)
            .is_some_and(|guest| gateway_guest_current(node, guest, wall))
        {
            let reply = guest_pending_error_body(&pending.request, 1);
            gateway_queue(state, pending.guest_source, GG_KIND_FLOW_REPLY, &reply)?;
            return Ok(());
        }
        let mut keep = true;
        let stage = std::mem::replace(&mut pending.stage, GatewayPendingStage::Directory);
        let result = (|| -> Result<()> {
            match stage {
                GatewayPendingStage::Directory => {
                    if !bytes.starts_with(b"PDR1") {
                        return Ok(());
                    }
                    let relation = pending.relation.ok_or(Error::Rpc(RpcFailure::PeeringDenied))?;
                    let snapshot = gateway_relation_snapshot(node, relation, wall)?;
                    let record = DirectoryRecord::decode(bytes)?;
                    let Some(guest) = state.registrations.get(&pending.guest_key).cloned() else {
                        return Ok(());
                    };
                    record.verify_for_requester_subject(
                        snapshot.remote_root,
                        snapshot.remote_network,
                        relation,
                        &guest.subject,
                        wall,
                    )?;
                    let request = &pending.request;
                    let Some(member) = record.members.iter().find(|member| {
                        member.addresses.contains(&request.destination) && member.subject.validate().is_ok()
                    }) else {
                        Self::guest_pending_try_next(state, node, &mut pending, wall, now)?;
                        return Ok(());
                    };
                    if member.group.is_some() && member.subject.is_guest() {
                        return Ok(());
                    }
                    let state_view = node
                        .management_state()
                        .ok_or(Error::Rpc(RpcFailure::PolicyUnavailable))?;
                    let access_request = AccessRequest {
                        relation,
                        direction: AccessDirection::LocalToRemote,
                        initiator: guest.subject.id(),
                        target: member.subject.id(),
                        initiator_address: guest.address,
                        target_address: request.destination,
                        protocol: request.protocol,
                        source_port: request.source_port,
                        destination_port: request.destination_port,
                    };
                    let initiator_info = PeeringSubjectInfo {
                        subject: guest.subject,
                        group: None,
                        active: true,
                    };
                    let target_info = PeeringSubjectInfo {
                        subject: member.subject,
                        group: member.group,
                        active: true,
                    };
                    let rules = state_view
                        .peering_access_rules(&relation.bytes())
                        .map(|entry| &entry.rule)
                        .collect::<Vec<_>>();
                    let bee_core::peering::authorization::AccessDecision::Allowed {
                        version: rule_version,
                        expires: rule_expires,
                        ..
                    } = evaluate_access_subject(
                        rules.iter().copied(),
                        &access_request,
                        &initiator_info,
                        &target_info,
                        wall,
                    )
                    else {
                        let reply = guest_pending_error_body(&pending.request, 1);
                        gateway_queue(state, pending.guest_source, GG_KIND_FLOW_REPLY, &reply)?;
                        keep = false;
                        return Ok(());
                    };
                    let effective = bee_core::peering::authorization::effective_access_ports_subject(
                        rules.iter().copied(),
                        &access_request,
                        &initiator_info,
                        &target_info,
                        wall,
                    );
                    let Some(ports) = bee_core::peering::authorization::select_effective_ports(
                        &effective,
                        request.source_port,
                        request.destination_port,
                    ) else {
                        let reply = guest_pending_error_body(&pending.request, 1);
                        gateway_queue(state, pending.guest_source, GG_KIND_FLOW_REPLY, &reply)?;
                        keep = false;
                        return Ok(());
                    };
                    let minimum = node
                        .peering
                        .enforcement
                        .floors
                        .minimum_version(
                            relation,
                            snapshot.local_network,
                            snapshot.generation,
                            &[bee_core::peering::authorization::RevocationPurpose::Access],
                        )
                        .ok_or(Error::Rpc(RpcFailure::PeeringRevoked))?;
                    let version = minimum.max(rule_version);
                    let mut expiry = wall
                        .saturating_add(300)
                        .min(record.expires)
                        .min(snapshot.expires)
                        .min(guest.valid_until);
                    if rule_expires != PERMANENT {
                        expiry = expiry.min(rule_expires);
                    }
                    let (descriptor, descriptor_bytes) = node.guest_local_descriptor(snapshot, wall, expiry)?;
                    expiry = expiry.min(descriptor.expires);
                    let (_, local_pmc) = node.guest_issue_member_credential(snapshot, &guest, wall, expiry)?;
                    let (mut local_pac, _) = node.guest_issue_access_credential(
                        snapshot,
                        &access_request,
                        guest.subject,
                        member.subject,
                        None,
                        ports.source,
                        ports.destination,
                        wall,
                        expiry,
                    )?;
                    // 授权版本不低于撤销水位之后的值。
                    if local_pac.policy_version < version {
                        let pac = PeeringAccessCredential::new(
                            relation,
                            snapshot.local_network,
                            &access_request,
                            snapshot.generation,
                            version,
                            wall,
                            local_pac.expires,
                        )?
                        .with_subjects(guest.subject, member.subject)?
                        .with_ports(ports.source, ports.destination)?;
                        local_pac = node.sign_peering_access_credential(pac, relation, wall)?;
                    }
                    let local_pac_bytes = local_pac.encode()?;
                    let target_endpoint = record
                        .candidates
                        .iter()
                        .find(|candidate| {
                            candidate.node == member.subject.id() && candidate.endpoint.is_ipv4() == from.is_ipv4()
                        })
                        .map(|candidate| candidate.endpoint)
                        .unwrap_or(from);
                    let query = bee_core::peering::authorization::PeeringAccessQuery::new(
                        relation,
                        access_request,
                        local_pac_bytes.clone(),
                    )?;
                    let encoded = query.encode()?;
                    let Some(socket) = &pending.socket else {
                        return Ok(());
                    };
                    let _ = socket.send_to(None, target_endpoint, &encoded);
                    pending.stage = GatewayPendingStage::Access {
                        access_request,
                        target_subject: member.subject,
                        target_group: member.group,
                        target_endpoint,
                        target_is_guest: member.subject.is_guest(),
                        directory: bytes.to_vec(),
                        local_pmc,
                        local_pac: local_pac_bytes,
                        descriptor: descriptor_bytes,
                        expires: expiry,
                    };
                    pending.probe = encoded;
                    pending.targets = vec![target_endpoint];
                    pending.attempts = 1;
                    pending.sent_at = now;
                }
                GatewayPendingStage::Access {
                    access_request,
                    target_subject,
                    target_group,
                    target_endpoint,
                    target_is_guest,
                    directory,
                    local_pmc,
                    local_pac,
                    descriptor,
                    expires,
                } => {
                    if !bytes.starts_with(b"PAC1") {
                        return Ok(());
                    }
                    let relation = pending.relation.ok_or(Error::Rpc(RpcFailure::PeeringDenied))?;
                    let snapshot = gateway_relation_snapshot(node, relation, wall)?;
                    let remote_pac = PeeringAccessCredential::decode(bytes)?;
                    remote_pac.verify_for_network_context(
                        snapshot.remote_network,
                        relation,
                        snapshot.remote_root,
                        snapshot.local_network,
                        wall,
                    )?;
                    if !remote_pac.matches_request(&access_request, wall)
                        || remote_pac.target_identity != target_subject
                        || remote_pac.generation != snapshot.generation
                    {
                        return Ok(());
                    }
                    let session_id = next_gateway_session_id(state);
                    let grant = GuestRelationGrant {
                        role: 0,
                        session_id,
                        relation,
                        source_address: access_request.initiator_address,
                        target_address: access_request.target_address,
                        protocol: access_request.protocol,
                        source_port: access_request.source_port,
                        destination_port: access_request.destination_port,
                        descriptor: descriptor.clone(),
                        local_credential: local_pmc.clone(),
                        local_access: local_pac.clone(),
                        remote_access: bytes.to_vec(),
                        directory: directory.clone(),
                    };
                    let mut reply = Vec::with_capacity(9 + 256);
                    reply.extend(pending.request.request_id.to_be_bytes());
                    reply.push(0);
                    put_blob_u16(&mut reply, &grant.encode()?)?;
                    gateway_queue(state, pending.guest_source, GG_KIND_FLOW_REPLY, &reply)?;
                    state
                        .completed
                        .insert((pending.guest_key, pending.request.request_id), (now, grant.encode()?));
                    let socket = pending.socket.take();
                    state.flows.insert(
                        session_id,
                        GatewayFlow {
                            guest_key: pending.guest_key,
                            guest_source: pending.guest_source,
                            relation,
                            socket: match socket {
                                Some(socket) => socket,
                                None => gateway_socket_for_remote(state, node, target_endpoint)?,
                            },
                            remote_endpoint: target_endpoint,
                            expires: expires.min(wall.saturating_add(300)),
                            last_seen: wall,
                        },
                    );
                    let _ = target_is_guest;
                    let _ = target_group;
                    keep = false;
                }
            }
            Ok(())
        })();
        if result.is_ok() && keep {
            state.pending.insert(key, pending);
        }
        result
    }

    fn guest_pending_try_next(
        state: &mut GuestGatewayState,
        node: &mut Node,
        pending: &mut GatewayPending,
        wall: u64,
        now: u64,
    ) -> Result<bool> {
        pending.socket = None;
        pending.relation = None;
        Self::guest_pending_start_relation(state, node, pending, wall, now)
    }

    fn guest_gateway_pending_timeouts(
        state: &mut GuestGatewayState,
        node: &mut Node,
        wall: u64,
        now: u64,
    ) -> Result<()> {
        let keys = state.pending.keys().copied().collect::<Vec<_>>();
        for key in keys {
            let Some(pending) = state.pending.get(&key) else {
                continue;
            };
            if now < pending.sent_at.saturating_add(900) {
                continue;
            }
            let stage_is_directory = matches!(pending.stage, GatewayPendingStage::Directory);
            let can_retry = pending.attempts < 2;
            if can_retry {
                if let Some(pending) = state.pending.get_mut(&key) {
                    pending.attempts = pending.attempts.saturating_add(1);
                    pending.sent_at = now;
                    if let Some(socket) = &pending.socket {
                        for endpoint in &pending.targets {
                            let _ = socket.send_to(None, *endpoint, &pending.probe);
                        }
                    }
                }
                continue;
            }
            if stage_is_directory {
                let Some(mut pending) = state.pending.remove(&key) else {
                    continue;
                };
                if !Self::guest_pending_start_relation(state, node, &mut pending, wall, now)? {
                    let reply = guest_pending_error_body(&pending.request, 1);
                    gateway_queue(state, pending.guest_source, GG_KIND_FLOW_REPLY, &reply)?;
                } else {
                    state.pending.insert(key, pending);
                }
            } else {
                let Some(pending) = state.pending.remove(&key) else {
                    continue;
                };
                let reply = guest_pending_error_body(&pending.request, 1);
                gateway_queue(state, pending.guest_source, GG_KIND_FLOW_REPLY, &reply)?;
            }
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn guest_gateway_relay_access(
        state: &mut GuestGatewayState,
        node: &mut Node,
        port: u16,
        guest_id: [u8; 32],
        from: SocketAddr,
        bytes: &[u8],
        wall: u64,
        now: u64,
    ) -> Result<()> {
        let query = bee_core::peering::authorization::PeeringAccessQuery::decode(bytes)?;
        let guest_key = (guest_id, query.request.target_address);
        let Some(guest) = state.registrations.get(&guest_key).cloned() else {
            return Ok(());
        };
        if guest.relay_port != port || !gateway_guest_current(node, &guest, wall) {
            return Ok(());
        }
        let relation = query.relation;
        let snapshot = gateway_relation_snapshot(node, relation, wall)?;
        let supplied = query.verify_for_responder_context(
            snapshot.remote_root,
            snapshot.remote_network,
            relation,
            snapshot.local_network,
            wall,
        )?;
        if supplied.target_identity != guest.subject
            || supplied.target != guest.subject.id()
            || supplied.destination != guest.address
            || query.request.target != guest.subject.id()
            || query.request.target_address != guest.address
        {
            return Ok(());
        }
        let mut local_request = query.request;
        local_request.direction = AccessDirection::RemoteToLocal;
        let initiator_info = PeeringSubjectInfo {
            subject: supplied.subject_identity,
            group: supplied.subject_group,
            active: true,
        };
        let target_info = PeeringSubjectInfo {
            subject: guest.subject,
            group: None,
            active: true,
        };
        let state_view = node
            .management_state()
            .ok_or(Error::Rpc(RpcFailure::PolicyUnavailable))?;
        let rules = state_view
            .peering_access_rules(&relation.bytes())
            .map(|entry| &entry.rule)
            .collect::<Vec<_>>();
        let bee_core::peering::authorization::AccessDecision::Allowed {
            version: rule_version,
            expires: rule_expires,
            ..
        } = evaluate_access_subject(
            rules.iter().copied(),
            &local_request,
            &initiator_info,
            &target_info,
            wall,
        )
        else {
            return Ok(());
        };
        let effective = bee_core::peering::authorization::effective_access_ports_subject(
            rules.iter().copied(),
            &local_request,
            &initiator_info,
            &target_info,
            wall,
        );
        let Some(local_ports) = bee_core::peering::authorization::select_effective_ports(
            &effective,
            query.request.source_port,
            query.request.destination_port,
        ) else {
            return Ok(());
        };
        let supplied_rect = bee_core::peering::authorization::PortRect {
            source: supplied.source_ports,
            destination: supplied.destination_ports,
        };
        let Some(ports) = bee_core::peering::authorization::intersect_port_rects(local_ports, supplied_rect) else {
            return Ok(());
        };
        let minimum = node
            .peering
            .enforcement
            .floors
            .minimum_version(
                relation,
                snapshot.local_network,
                snapshot.generation,
                &[bee_core::peering::authorization::RevocationPurpose::Access],
            )
            .ok_or(Error::Rpc(RpcFailure::PeeringRevoked))?;
        let version = minimum.max(rule_version);
        let mut expires = wall
            .saturating_add(300)
            .min(snapshot.expires)
            .min(guest.valid_until)
            .min(supplied.expires);
        if rule_expires != PERMANENT {
            expires = expires.min(rule_expires);
        }
        let (descriptor, descriptor_bytes) = node.guest_local_descriptor(snapshot, wall, expires)?;
        expires = expires.min(descriptor.expires);
        let (_, local_pmc) = node.guest_issue_member_credential(snapshot, &guest, wall, expires)?;
        let (mut local_pac, _) = node.guest_issue_access_credential(
            snapshot,
            &query.request,
            supplied.subject_identity,
            guest.subject,
            supplied.subject_group,
            ports.source,
            ports.destination,
            wall,
            expires,
        )?;
        if local_pac.policy_version < version {
            let pac = PeeringAccessCredential::new(
                relation,
                snapshot.local_network,
                &query.request,
                snapshot.generation,
                version,
                wall,
                local_pac.expires,
            )?
            .with_subjects(supplied.subject_identity, guest.subject)?
            .with_ports(ports.source, ports.destination)?
            .with_subject_group(supplied.subject_group)?;
            local_pac = node.sign_peering_access_credential(pac, relation, wall)?;
        }
        let local_pac_bytes = local_pac.encode()?;
        let session_id = next_gateway_session_id(state);
        let grant = GuestRelationGrant {
            role: 1,
            session_id,
            relation,
            source_address: query.request.initiator_address,
            target_address: query.request.target_address,
            protocol: query.request.protocol,
            source_port: query.request.source_port,
            destination_port: query.request.destination_port,
            descriptor: descriptor_bytes,
            local_credential: local_pmc,
            local_access: local_pac_bytes.clone(),
            remote_access: query.credential.clone(),
            directory: Vec::new(),
        };
        let grant_bytes = grant.encode()?;
        gateway_queue(state, guest.source, GG_KIND_INBOUND_SETUP, &grant_bytes)?;
        let Some(relay) = state.relays.get(&port) else {
            return Ok(());
        };
        let _ = relay.socket.send_to(None, from, &local_pac_bytes);
        let inbound = InboundGuestSession {
            session_id,
            guest_key,
            guest_source: guest.source,
            relay_port: port,
            remote_endpoint: from,
            relation,
            expires,
            last_seen: wall,
            direct_hint_sent: false,
        };
        state.inbound.insert((port, from), inbound.clone());
        state.inbound_by_id.insert(session_id, inbound);
        let _ = now;
        Ok(())
    }
}

fn gateway_queue(state: &mut GuestGatewayState, source: SocketAddr, kind: u8, body: &[u8]) -> Result<()> {
    let message_id = {
        let id = state.next_message_id;
        state.next_message_id = state.next_message_id.wrapping_add(1).max(1);
        id
    };
    let local = state
        .by_source
        .get(&source)
        .and_then(|sources| sources.first())
        .and_then(|key| state.registrations.get(key))
        .map(|guest| guest.member_local)
        .unwrap_or(source);
    let chunks = encode_gg(kind, message_id, body)?;
    for chunk in chunks {
        state.outbox.push_back((local, source, chunk));
    }
    Ok(())
}

fn request_id_value(pending: &GatewayPending) -> u64 {
    pending.request.request_id
}

fn guest_pending_error_body(request: &GuestFlowRequest, status: u8) -> Vec<u8> {
    let mut out = Vec::with_capacity(11);
    out.extend(request.request_id.to_be_bytes());
    out.push(status);
    out.extend(0u16.to_be_bytes());
    out
}

fn next_gateway_session_id(state: &mut GuestGatewayState) -> u32 {
    loop {
        state.next_session_id = state.next_session_id.wrapping_add(1).max(1);
        if !state.flows.contains_key(&state.next_session_id)
            && !state.inbound_by_id.contains_key(&state.next_session_id)
        {
            return state.next_session_id;
        }
    }
}
