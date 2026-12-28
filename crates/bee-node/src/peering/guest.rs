//! 跨网 Guest 自身的受限事件循环与关系终点。
//!
//! 本模块只持有 Guest 身份、自己的地址/路由、固定本地引导成员和必要的短期凭据；
//! 不构造或读取治理成员表。Guest 通过本地受信成员转交 UDP 帧，在 Guest 进程内
//! 完成目录回复/双边访问凭据校验、关系 Noise 握手、流授权与 TUN 投递。

use super::gateway_wire::{self, RouteId};
use crate::Node;
use crate::udp::PermitUdpSender;
use bee_core::{
    Error, NetworkId, NodeId, Result, RpcFailure,
    identity::{self, Identity},
    management::{DISCOVERY_FIELD_CANDIDATES, DISCOVERY_FIELD_MEMBERS},
    packet::PacketView,
    peering::{
        authorization::{
            AccessDirection, AccessRequest, DELEGATION_PURPOSE_ACCESS, DELEGATION_PURPOSE_DISCOVERY,
            DELEGATION_PURPOSE_MEMBER, PROTOCOL_ICMP, PROTOCOL_ICMPV6, PROTOCOL_TCP, PROTOCOL_UDP,
            PeeringAccessCredential, PeeringIssuerDelegation, PeeringRelationId, PeeringSubject, PeeringSubjectInfo,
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
    net::{IpAddr, Ipv6Addr, SocketAddr},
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
const GATEWAY_ROUTE_LIMIT: usize = 256;
const PENDING_PACKETS: usize = 32;
const MAX_DELIVERY: usize = 32;
const REGISTER_REFRESH_SECS: u64 = 30;
const SESSION_RENEW_BEFORE_SECS: u64 = 15;
const SESSION_RENEW_RETRY_MS: u64 = 2_000;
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
                r.take(bee_core::peering::authorization::ISSUER_DELEGATION_BYTES)?,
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

enum GuestPacketRoute {
    Direct(SocketAddr),
    Gateway,
}

/// 仅用于授权匹配。按网络地址、前缀长度排序后，同组嵌套前缀不扩大覆盖范围。
#[derive(Clone)]
pub(crate) struct GuestRoutes(Arc<[CidrPrefix]>);

impl GuestRoutes {
    pub(crate) fn new(routes: BTreeSet<CidrPrefix>) -> Self {
        let mut coverage = Vec::<CidrPrefix>::new();
        for route in routes {
            if !coverage.last().is_some_and(|outer| outer.covers(&route)) {
                coverage.push(route);
            }
        }
        Self(coverage.into())
    }

    pub(crate) fn contains(&self, address: IpAddr) -> bool {
        let end = self.0.partition_point(|route| route.addr() <= address);
        self.0[..end].last().is_some_and(|route| route.contains(address))
    }

    pub(crate) fn overlaps(&self, other: &Self) -> bool {
        self.0.iter().any(|route| other.contains(route.addr()))
            || other.0.iter().any(|route| self.contains(route.addr()))
    }
}

pub(crate) struct GuestPeering {
    identity: Arc<Identity>,
    network: NetworkId,
    roots: Vec<[u8; 32]>,
    addresses: Vec<IpAddr>,
    bootstrap: SocketAddr,
    routes: GuestRoutes,
    sender: PermitUdpSender,
    registered: bool,
    registration_expires: u64,
    next_register: u64,
    register_nonce: [u8; 16],
    next_message_id: u16,
    next_request_id: u64,
    pending: BTreeMap<u64, PendingGuestFlow>,
    sessions: BTreeMap<u32, GuestSession>,
    peer_executions: BTreeMap<(PeeringRelationId, NodeId), GuestPeerExecution>,
    inbox: VecDeque<Vec<u8>>,
    reassembly: GgReassembler,
}

/// 每个关系对端只有一个执行主体：握手、重试、transport、直连探测和网关回退
/// 都读写同一状态，流会话只持有业务凭据与排队包。
struct GuestPeerExecution {
    local_subject: PeeringSubject,
    peer_subject: PeeringSubject,
    local_credential: PeeringMemberCredential,
    remote_network: NetworkId,
    remote_root: [u8; 32],
    endpoint: Option<SocketAddr>,
    relay_session: Option<u32>,
    handshake: Option<RelationHandshake>,
    handshake_initiator: bool,
    handshake_relay: Option<u32>,
    transport: Option<RelationTransport>,
    transport_direct: bool,
    first_frame: Vec<u8>,
    attempts: u8,
    next_send: u64,
    deadline: u64,
    expires: u64,
    next_probe: u64,
    probe_nonce: u64,
    probe_sent: Option<u64>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct GuestFlowTuple {
    source: IpAddr,
    destination: IpAddr,
    protocol: u8,
    source_port: u16,
    destination_port: u16,
}

struct PendingGuestFlow {
    wire: Vec<Vec<u8>>,
    flow: GuestFlowTuple,
    packets: VecDeque<Vec<u8>>,
    renew_session: Option<u32>,
    attempts: u8,
    next_send: u64,
    deadline: u64,
}

struct GuestSession {
    session_id: u32,
    role: u8,
    relation: PeeringRelationId,
    flow: GuestFlowTuple,
    local_subject: PeeringSubject,
    peer_subject: PeeringSubject,
    local_credential: PeeringMemberCredential,
    local_access: PeeringAccessCredential,
    remote_access: PeeringAccessCredential,
    remote_network: NetworkId,
    remote_root: [u8; 32],
    queued_packets: VecDeque<Vec<u8>>,
    expires: u64,
    started_ms: u64,
    next_renew_ms: u64,
    closing: bool,
}

fn local_guest_subject(network: NetworkId, identity: &Identity) -> Result<PeeringSubject> {
    PeeringSubject::guest(network, identity.public())
}

fn packet_closes_tcp(packet: &[u8]) -> bool {
    let Ok(view) = PacketView::parse(packet) else {
        return false;
    };
    let Some(transport) = view.firewall_transport() else {
        return false;
    };
    transport.protocol() == PROTOCOL_TCP && transport.tcp().is_some_and(|tcp| tcp.flags & 0x05 != 0)
}

fn packet_flow(packet: &[u8]) -> Option<GuestFlowTuple> {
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
    Some(GuestFlowTuple {
        source: view.source(),
        destination: view.destination(),
        protocol,
        source_port,
        destination_port,
    })
}

impl GuestPeering {
    /// 本实例被本地配置显式授权主动发起跨网目标的精确前缀集合；空集合只允许入站流。
    pub(crate) fn allows_destination(&self, destination: IpAddr) -> bool {
        self.routes.contains(destination)
    }

    pub(crate) fn open(
        identity: Arc<Identity>,
        network: NetworkId,
        roots: Vec<[u8; 32]>,
        addresses: Vec<IpAddr>,
        bootstrap: SocketAddr,
        routes: GuestRoutes,
        sender: PermitUdpSender,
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
        // 外层注入的发送端地址族必须对应引导端点；内层 Guest 地址可在另一地址族，
        // flow、PAC/PMC 与 TUN 投递始终使用内层地址。
        if sender.local_addr().is_ipv4() != bootstrap.is_ipv4() {
            return Err(Error::Invalid("GUEST_PEERING_CONFIG"));
        }
        sender.check_remote(bootstrap)?;
        Ok(Self {
            identity,
            network,
            roots,
            addresses,
            bootstrap,
            routes,
            sender,
            registered: false,
            registration_expires: 0,
            next_register: 0,
            register_nonce: bee_core::random::<16>()?,
            next_message_id: 1,
            next_request_id: 1,
            pending: BTreeMap::new(),
            sessions: BTreeMap::new(),
            peer_executions: BTreeMap::new(),
            inbox: VecDeque::new(),
            reassembly: GgReassembler::default(),
        })
    }

    fn ensure_peer_execution(&mut self, session: &GuestSession) -> &mut GuestPeerExecution {
        let key = (session.relation, session.peer_subject.id());
        let execution = self.peer_executions.entry(key).or_insert_with(|| GuestPeerExecution {
            local_subject: session.local_subject,
            peer_subject: session.peer_subject,
            local_credential: session.local_credential.clone(),
            remote_network: session.remote_network,
            remote_root: session.remote_root,
            endpoint: None,
            relay_session: Some(session.session_id),
            handshake: None,
            handshake_initiator: true,
            handshake_relay: None,
            transport: None,
            transport_direct: false,
            first_frame: Vec::new(),
            attempts: 0,
            next_send: 0,
            deadline: 0,
            expires: session.expires,
            next_probe: 0,
            probe_nonce: 0,
            probe_sent: None,
        });
        // 新 grant 续签了会话后，下一次重新验签必须使用新凭据；保留仍在有效期内的
        // transport，不能把正常续期当成断链反复重建。
        execution.local_subject = session.local_subject;
        execution.peer_subject = session.peer_subject;
        execution.local_credential = session.local_credential.clone();
        execution.remote_network = session.remote_network;
        execution.remote_root = session.remote_root;
        execution.expires = execution.expires.max(session.expires);
        execution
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
            match self.sender.send_to(None, self.bootstrap, &chunk) {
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

    fn queue_flow_request(
        &mut self,
        flow: GuestFlowTuple,
        packet: Option<Vec<u8>>,
        renew_session: Option<u32>,
        now: u64,
    ) -> Result<()> {
        if self.pending.len() >= PENDING_FLOW_LIMIT {
            return Err(Error::Rpc(RpcFailure::ResourceExhausted));
        }
        let request_id = self.request_id();
        let request = GuestFlowRequest::signed(
            &self.identity,
            self.network,
            flow.source,
            flow.destination,
            flow.protocol,
            flow.source_port,
            flow.destination_port,
            request_id,
        )?;
        let message_id = self.message_id();
        let wire = encode_gg(GG_KIND_FLOW_REQUEST, message_id, &request.encode()?)?;
        for chunk in &wire {
            let _ = self.sender.send_to(None, self.bootstrap, chunk);
        }
        let mut packets = VecDeque::new();
        if let Some(packet) = packet {
            packets.push_back(packet);
        }
        self.pending.insert(
            request_id,
            PendingGuestFlow {
                wire,
                flow,
                packets,
                renew_session,
                attempts: 1,
                next_send: now.saturating_add(FLOW_REQUEST_RETRY_MS),
                deadline: now.saturating_add(FLOW_REQUEST_DEADLINE_MS),
            },
        );
        Ok(())
    }

    fn stop_session_renewal(&mut self, session_id: Option<u32>) {
        if let Some(session_id) = session_id
            && let Some(session) = self.sessions.get_mut(&session_id)
        {
            session.next_renew_ms = u64::MAX;
        }
    }

    fn validate_grant(
        &mut self,
        grant: &GuestRelationGrant,
        expected_flow: Option<GuestFlowTuple>,
        wall: u64,
    ) -> Result<GuestSession> {
        let local_subject = local_guest_subject(self.network, &self.identity)?;
        let descriptor = GuestRelationDescriptor::decode(&grant.descriptor)?;
        descriptor.verify(&self.roots, self.network, wall)?;
        if descriptor.relation != grant.relation {
            return Err(Error::Rpc(RpcFailure::PeeringDenied));
        }
        let local_access = PeeringAccessCredential::decode(&grant.local_access)?;
        // 本侧 Guest 凭据必须来自治理根或专门获委派的服务，成员不能为 Guest 代签。
        if local_access.delegation.as_ref().is_some_and(|d| d.scope.is_some()) {
            return Err(Error::Rpc(RpcFailure::PeeringGrantOutOfScope));
        }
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
        let flow = GuestFlowTuple {
            source: source_address,
            destination: target_address,
            protocol,
            source_port,
            destination_port,
        };
        let request = AccessRequest {
            relation: grant.relation,
            direction: AccessDirection::LocalToRemote,
            initiator: initiator.id(),
            target: target.id(),
            initiator_address: flow.source,
            target_address: flow.destination,
            protocol: flow.protocol,
            source_port: flow.source_port,
            destination_port: flow.destination_port,
        };
        if matches!(request.protocol, PROTOCOL_TCP | PROTOCOL_UDP)
            && (request.source_port == 0 || request.destination_port == 0)
        {
            return Err(Error::Rpc(RpcFailure::PeeringDenied));
        }
        remote_access.check_member_signer(if role == 0 { target.id() } else { initiator.id() })?;
        if !local_access.matches_request(&request, wall) || !remote_access.matches_request(&request, wall) {
            return Err(Error::Rpc(RpcFailure::PeeringDenied));
        }
        if role == 0 {
            if !self.addresses.contains(&flow.source) || flow.destination.is_ipv4() != flow.source.is_ipv4() {
                return Err(Error::Rpc(RpcFailure::PeeringDenied));
            }
            if let Some(expected) = expected_flow
                && flow != expected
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
                .any(|member| member.subject == target && member.addresses.contains(&flow.destination));
            if !target_matches || directory.members.len() != 1 {
                return Err(Error::Rpc(RpcFailure::PeeringDenied));
            }
        } else if !self.addresses.contains(&flow.destination) {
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
            flow,
            local_subject,
            peer_subject: if role == 0 { target } else { initiator },
            local_credential,
            local_access,
            remote_access,
            remote_network: descriptor.remote_network,
            remote_root: descriptor.remote_root,
            queued_packets: VecDeque::new(),
            expires,
            started_ms: 0,
            next_renew_ms: 0,
            closing: false,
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
        let renew_session = pending.renew_session;
        if status != 0 || payload.is_empty() {
            self.stop_session_renewal(renew_session);
            return Ok(());
        }
        let grant = GuestRelationGrant::decode(&payload)?;
        if grant.role != 0 {
            self.stop_session_renewal(renew_session);
            return Ok(());
        }
        let mut session = match self.validate_grant(&grant, Some(pending.flow), wall) {
            Ok(session) => session,
            Err(_) => {
                self.stop_session_renewal(renew_session);
                return Ok(());
            }
        };
        let mut preserved_packets = pending.packets;
        if let Some(old_session_id) = renew_session {
            let Some(old_session) = self.sessions.get(&old_session_id) else {
                return Ok(());
            };
            if old_session.role != 0
                || old_session.expires <= wall
                || session.role != 0
                || old_session.relation != session.relation
                || old_session.local_subject != session.local_subject
                || old_session.peer_subject != session.peer_subject
                || old_session.flow != session.flow
            {
                self.stop_session_renewal(renew_session);
                return Ok(());
            }
            if self.sessions.len() >= SESSION_LIMIT {
                let mut old_session = self.sessions.remove(&old_session_id).expect("checked session");
                old_session.queued_packets.extend(preserved_packets);
                preserved_packets = old_session.queued_packets;
            } else if let Some(old_session) = self.sessions.get_mut(&old_session_id) {
                old_session.next_renew_ms = u64::MAX;
            }
        } else if self.sessions.len() >= SESSION_LIMIT {
            return Ok(());
        }
        session.queued_packets = preserved_packets;
        session.started_ms = now;
        let relation = session.relation;
        let local_id = session.local_subject.id();
        let session_id = session.session_id;
        let peer_key = (relation, session.peer_subject.id());
        let has_live_session = self.sessions.values().any(|session| {
            session.relation == relation && session.peer_subject.id() == peer_key.1 && session.expires > wall
        });
        let needs_handshake = match self.peer_executions.get(&peer_key) {
            None => true,
            Some(execution) => {
                execution.expires <= wall
                    || (execution.handshake.is_none() && execution.transport.is_none())
                    || !has_live_session
            }
        };
        let handshake = if needs_handshake {
            let mut handshake = RelationHandshake::initiator_subject(&self.identity, relation, local_id, peer_key.1)?;
            let message = handshake.write(None, wall)?;
            let frame = RelationHandshakeFrame {
                relation,
                peer: local_id,
                message,
            }
            .encode()?;
            Some((handshake, frame))
        } else {
            None
        };
        if let Some((handshake, frame)) = handshake {
            let execution = self.ensure_peer_execution(&session);
            execution.transport = None;
            execution.transport_direct = false;
            execution.endpoint = None;
            execution.probe_sent = None;
            execution.handshake = Some(handshake);
            execution.handshake_initiator = true;
            execution.handshake_relay = Some(session_id);
            execution.relay_session = Some(session_id);
            execution.first_frame = frame.clone();
            execution.attempts = 1;
            execution.next_send = now.saturating_add(DIRECT_HANDSHAKE_RETRY_MS);
            execution.deadline = now.saturating_add(DIRECT_HANDSHAKE_TIMEOUT_MS);
            execution.expires = execution.expires.max(session.expires);
            self.sessions.insert(session_id, session);
            let mut body = Vec::with_capacity(4 + frame.len());
            body.extend(session_id.to_be_bytes());
            body.extend(frame);
            self.send_gg(GG_KIND_OUTBOUND_RELATION, &body, now)?;
        } else {
            let execution = self.ensure_peer_execution(&session);
            execution.expires = execution.expires.max(session.expires);
            execution.relay_session = Some(session_id);
            self.sessions.insert(session_id, session);
        }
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
        let session_id = session.session_id;
        let _ = self.ensure_peer_execution(&session);
        self.sessions.insert(session_id, session);
        Ok(())
    }

    fn handle_inbound_relation(&mut self, body: &[u8], wall: u64, now: u64) -> Result<()> {
        let mut r = GgReader::new(body);
        let session_id = r.u32()?;
        let frame_bytes = r.take(r.bytes.len() - r.pos)?.to_vec();
        let Some(mut session) = self.sessions.remove(&session_id) else {
            return Ok(());
        };
        let key = (session.relation, session.peer_subject.id());
        if frame_bytes.starts_with(b"RLH1") {
            let frame = RelationHandshakeFrame::decode(&frame_bytes)?;
            if frame.relation != session.relation || frame.peer != session.peer_subject.id() {
                self.sessions.insert(session_id, session);
                return Ok(());
            }
            if !self.peer_executions.contains_key(&key) {
                let _ = self.ensure_peer_execution(&session);
            }
            let mut execution = self.peer_executions.remove(&key).expect("execution inserted");
            let mut response = None;
            if let Some(mut handshake) = execution.handshake.take() {
                let read = handshake
                    .read(
                        &frame.message,
                        execution.remote_root,
                        execution.remote_network,
                        session.relation,
                        execution.peer_subject.id(),
                        true,
                        wall,
                    )
                    .is_ok()
                    && handshake
                        .peer_credential()
                        .is_some_and(|credential| credential.subject() == execution.peer_subject);
                if read && execution.handshake_initiator {
                    let local = execution.local_credential.clone();
                    match handshake.write(Some(&local), wall) {
                        Ok(third) => match handshake.finish() {
                            Ok(transport) => {
                                let response_frame = RelationHandshakeFrame {
                                    relation: session.relation,
                                    peer: execution.local_subject.id(),
                                    message: third,
                                }
                                .encode()?;
                                execution.transport = Some(transport);
                                execution.transport_direct = false;
                                execution.endpoint = None;
                                execution.probe_sent = None;
                                execution.handshake = None;
                                execution.handshake_relay = None;
                                execution.first_frame.clear();
                                execution.next_probe = now.saturating_add(DIRECT_PROBE_INTERVAL_MS);
                                response = Some(response_frame);
                            }
                            Err(_) => {
                                execution.handshake = None;
                                execution.handshake_relay = None;
                            }
                        },
                        Err(_) => execution.handshake = Some(handshake),
                    }
                } else if read {
                    match handshake.finish() {
                        Ok(transport) => {
                            execution.transport = Some(transport);
                            execution.transport_direct = false;
                            execution.endpoint = None;
                            execution.probe_sent = None;
                            execution.handshake = None;
                            execution.handshake_relay = None;
                            execution.first_frame.clear();
                            execution.probe_nonce = 1;
                            execution.next_probe = now.saturating_add(DIRECT_PROBE_INTERVAL_MS);
                        }
                        Err(_) => {
                            execution.handshake = None;
                            execution.handshake_relay = None;
                        }
                    }
                } else {
                    execution.handshake = Some(handshake);
                }
            } else {
                let mut handshake = RelationHandshake::responder_subject(
                    &self.identity,
                    session.relation,
                    execution.local_subject.id(),
                    execution.peer_subject.id(),
                )?;
                if handshake
                    .read(
                        &frame.message,
                        execution.remote_root,
                        execution.remote_network,
                        session.relation,
                        execution.peer_subject.id(),
                        true,
                        wall,
                    )
                    .is_ok()
                {
                    let local = execution.local_credential.clone();
                    let second = handshake.write(Some(&local), wall)?;
                    let response_frame = RelationHandshakeFrame {
                        relation: session.relation,
                        peer: execution.local_subject.id(),
                        message: second,
                    }
                    .encode()?;
                    execution.handshake = Some(handshake);
                    execution.handshake_initiator = false;
                    execution.handshake_relay = Some(session_id);
                    execution.first_frame = response_frame.clone();
                    execution.attempts = 1;
                    execution.next_send = now.saturating_add(DIRECT_HANDSHAKE_RETRY_MS);
                    execution.deadline = now.saturating_add(DIRECT_HANDSHAKE_TIMEOUT_MS);
                    execution.relay_session = Some(session_id);
                    response = Some(response_frame);
                }
            }
            self.peer_executions.insert(key, execution);
            self.sessions.insert(session_id, session);
            if let Some(response) = response {
                let mut out = Vec::with_capacity(4 + response.len());
                out.extend(session_id.to_be_bytes());
                out.extend(response);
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
            let opened = self.peer_executions.get_mut(&key).and_then(|execution| {
                execution
                    .transport
                    .as_mut()
                    .map(|transport| transport.open(frame.nonce, &frame.ciphertext))
            });
            let plaintext = match opened {
                Some(Ok(plaintext)) => plaintext,
                _ => {
                    self.sessions.insert(session_id, session);
                    return Ok(());
                }
            };
            if RelationProbe::is_probe(&plaintext) {
                let mut response_frame = None;
                if let Ok(probe) = RelationProbe::decode(&plaintext)
                    && !probe.response
                    && let Ok(response) = crate::peering::path::probe_response(probe.nonce, probe.packet_size)
                    && let Some(execution) = self.peer_executions.get_mut(&key)
                    && let Some(transport) = execution.transport.as_mut()
                    && let Ok(sealed) = transport.seal(&response)
                {
                    response_frame = Some(
                        RelationTransportFrame {
                            relation: session.relation,
                            nonce: sealed.nonce,
                            ciphertext: sealed.ciphertext,
                        }
                        .encode()?,
                    );
                }
                self.sessions.insert(session_id, session);
                if let Some(frame) = response_frame {
                    let mut out = Vec::with_capacity(4 + frame.len());
                    out.extend(session_id.to_be_bytes());
                    out.extend(frame);
                    self.send_gg(GG_KIND_OUTBOUND_RELATION, &out, now)?;
                }
                return Ok(());
            }
            let allowed = self.packet_matches_session(&session, &plaintext, wall)
                || self.sessions.values().any(|candidate| {
                    candidate.relation == session.relation
                        && candidate.peer_subject.id() == peer
                        && self.packet_matches_session(candidate, &plaintext, wall)
                });
            if allowed && packet_closes_tcp(&plaintext) {
                if self.packet_matches_session(&session, &plaintext, wall) {
                    session.closing = true;
                }
                let closing_ids = self
                    .sessions
                    .iter()
                    .filter(|(_, candidate)| {
                        candidate.relation == session.relation
                            && candidate.peer_subject.id() == peer
                            && self.packet_matches_session(candidate, &plaintext, wall)
                    })
                    .map(|(session_id, _)| *session_id)
                    .collect::<Vec<_>>();
                for closing_id in closing_ids {
                    if let Some(candidate) = self.sessions.get_mut(&closing_id) {
                        candidate.closing = true;
                    }
                }
            }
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
        if let Some(existing) = self.peer_executions.get(&key) {
            if existing.handshake.is_some() {
                return Ok(());
            }
            if let Some(endpoint) = endpoint
                && existing.transport.is_some()
                && existing.endpoint == Some(endpoint)
            {
                return Ok(());
            }
        }
        let mut endpoint = match endpoint {
            Some(endpoint) => match self.sender.check_remote(endpoint) {
                Ok(()) => Some(endpoint),
                Err(Error::Rpc(RpcFailure::PermissionDenied)) => None,
                Err(error) => return Err(error),
            },
            None => None,
        };
        if endpoint.is_none() && relay_session.is_none() {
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
            match self.sender.send_to(Some(peer), target, &frame) {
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
        let execution = self.peer_executions.entry(key).or_insert_with(|| GuestPeerExecution {
            local_subject,
            peer_subject,
            local_credential: local_credential.clone(),
            remote_network,
            remote_root,
            endpoint: None,
            relay_session,
            handshake: None,
            handshake_initiator: true,
            handshake_relay: None,
            transport: None,
            transport_direct: false,
            first_frame: Vec::new(),
            attempts: 0,
            next_send: 0,
            deadline: 0,
            expires,
            next_probe: 0,
            probe_nonce: 0,
            probe_sent: None,
        });
        execution.local_subject = local_subject;
        execution.peer_subject = peer_subject;
        execution.local_credential = local_credential;
        execution.remote_network = remote_network;
        execution.remote_root = remote_root;
        execution.expires = execution.expires.max(expires);
        execution.endpoint = endpoint;
        execution.relay_session = relay_session.or(execution.relay_session);
        execution.handshake = Some(handshake);
        execution.handshake_initiator = true;
        execution.handshake_relay = relay_session;
        execution.first_frame = frame;
        execution.attempts = 1;
        execution.next_send = now.saturating_add(DIRECT_HANDSHAKE_RETRY_MS);
        execution.deadline = now.saturating_add(DIRECT_HANDSHAKE_TIMEOUT_MS);
        Ok(())
    }

    fn handle_direct_handshake(&mut self, bytes: &[u8], from: SocketAddr, wall: u64, now: u64) {
        let Ok(frame) = RelationHandshakeFrame::decode(bytes) else {
            return;
        };
        let key = (frame.relation, frame.peer);
        let Some(mut execution) = self.peer_executions.remove(&key) else {
            return;
        };
        let Some(mut handshake) = execution.handshake.take() else {
            self.peer_executions.insert(key, execution);
            return;
        };
        if execution.endpoint.is_none() || execution.peer_subject.id() != frame.peer || !execution.handshake_initiator {
            execution.handshake = Some(handshake);
            self.peer_executions.insert(key, execution);
            return;
        }
        if handshake
            .read(
                &frame.message,
                execution.remote_root,
                execution.remote_network,
                frame.relation,
                execution.peer_subject.id(),
                true,
                wall,
            )
            .is_err()
            || handshake
                .peer_credential()
                .is_none_or(|credential| credential.subject() != execution.peer_subject)
        {
            execution.handshake = Some(handshake);
            self.peer_executions.insert(key, execution);
            return;
        }
        let Ok(third) = handshake.write(Some(&execution.local_credential), wall) else {
            execution.handshake = Some(handshake);
            self.peer_executions.insert(key, execution);
            return;
        };
        let Ok(response) = RelationHandshakeFrame {
            relation: frame.relation,
            peer: execution.local_subject.id(),
            message: third,
        }
        .encode() else {
            execution.handshake = Some(handshake);
            self.peer_executions.insert(key, execution);
            return;
        };
        let _ = self.sender.send_to(None, from, &response);
        let Ok(transport) = handshake.finish() else {
            execution.handshake = None;
            execution.handshake_relay = None;
            self.peer_executions.insert(key, execution);
            return;
        };
        execution.endpoint = Some(from);
        execution.transport = Some(transport);
        execution.transport_direct = true;
        execution.handshake = None;
        execution.handshake_relay = None;
        execution.first_frame.clear();
        execution.probe_nonce = 1;
        execution.probe_sent = None;
        execution.next_probe = now.saturating_add(DIRECT_PROBE_INTERVAL_MS);
        self.peer_executions.insert(key, execution);
    }

    fn packet_matches_session(&self, candidate: &GuestSession, plaintext: &[u8], wall: u64) -> bool {
        let Some(flow) = packet_flow(plaintext) else {
            return false;
        };
        if candidate.expires <= wall
            || candidate.flow.protocol != flow.protocol
            || !self.addresses.contains(&flow.destination)
        {
            return false;
        }
        let allowed = if candidate.role == 0 {
            flow.source == candidate.flow.destination
                && flow.source_port == candidate.flow.destination_port
                && flow.destination_port == candidate.flow.source_port
        } else {
            flow.source == candidate.flow.source
                && flow.source_port == candidate.flow.source_port
                && flow.destination_port == candidate.flow.destination_port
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
            initiator_address: candidate.flow.source,
            target_address: candidate.flow.destination,
            protocol: candidate.flow.protocol,
            source_port: candidate.flow.source_port,
            destination_port: candidate.flow.destination_port,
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
            .peer_executions
            .iter()
            .find(|((entry_relation, _), execution)| *entry_relation == relation && execution.endpoint == Some(from))
            .map(|(key, _)| *key);
        let key = exact.or_else(|| {
            let mut matching = self.peer_executions.iter().filter(|((entry_relation, _), execution)| {
                *entry_relation == relation && execution.endpoint.is_some() && execution.transport.is_some()
            });
            let first = matching.next().map(|(key, _)| *key);
            (matching.next().is_none()).then_some(first).flatten()
        });
        let Some(key) = key else {
            return;
        };
        let Some(mut execution) = self.peer_executions.remove(&key) else {
            return;
        };
        if execution.expires <= wall || execution.endpoint.is_none() {
            self.peer_executions.insert(key, execution);
            return;
        }
        let Some(mut transport) = execution.transport.take() else {
            self.peer_executions.insert(key, execution);
            return;
        };
        let Ok(plaintext) = transport.open(frame.nonce, &frame.ciphertext) else {
            execution.transport = Some(transport);
            self.peer_executions.insert(key, execution);
            return;
        };
        execution.endpoint = Some(from);
        execution.next_probe = now.saturating_add(DIRECT_PROBE_INTERVAL_MS);
        execution.probe_sent = None;
        let mut reply = None;
        let mut deliver = false;
        if RelationProbe::is_probe(&plaintext) {
            if let Ok(probe) = RelationProbe::decode(&plaintext)
                && !probe.response
                && let Ok(response) = crate::peering::path::probe_response(probe.nonce, probe.packet_size)
                && let Ok(sealed) = transport.seal(&response)
                && let Ok(frame) = (RelationTransportFrame {
                    relation: key.0,
                    nonce: sealed.nonce,
                    ciphertext: sealed.ciphertext,
                })
                .encode()
            {
                reply = Some(frame);
            }
        } else {
            deliver = self.sessions.values().any(|session| {
                session.relation == key.0
                    && session.peer_subject.id() == key.1
                    && self.packet_matches_session(session, &plaintext, wall)
            });
        }
        execution.transport = Some(transport);
        self.peer_executions.insert(key, execution);
        if let Some(frame) = reply {
            let _ = self.sender.send_to(None, from, &frame);
        }
        if deliver && self.inbox.len() < INBOX_LIMIT {
            self.inbox.push_back(plaintext);
        }
    }

    fn poll_direct(&mut self, wall: u64, now: u64) -> Result<()> {
        let keys: Vec<_> = self.peer_executions.keys().copied().collect();
        let mut direct_retries = Vec::new();
        let mut relay_retries = Vec::new();
        let mut probes = Vec::new();
        let mut failed_probes = Vec::new();
        let mut expired_handshakes = Vec::new();
        for key in keys {
            let Some(execution) = self.peer_executions.get_mut(&key) else {
                continue;
            };
            if execution.expires <= wall {
                execution.handshake = None;
                execution.handshake_relay = None;
                execution.first_frame.clear();
                execution.transport = None;
                execution.transport_direct = false;
                execution.endpoint = None;
                execution.probe_sent = None;
                continue;
            }
            if execution.handshake.is_some() && execution.deadline <= now {
                execution.handshake = None;
                execution.handshake_relay = None;
                execution.first_frame.clear();
                if !execution.transport_direct {
                    execution.endpoint = None;
                    execution.probe_sent = None;
                }
                if execution.transport.is_none() && execution.relay_session.is_some() {
                    expired_handshakes.push(key);
                }
            }
            if execution.handshake.is_some() && now >= execution.next_send {
                execution.attempts = execution.attempts.saturating_add(1);
                execution.next_send = now.saturating_add(DIRECT_HANDSHAKE_RETRY_MS);
                if let Some(endpoint) = execution.endpoint {
                    direct_retries.push((key.1, endpoint, execution.first_frame.clone()));
                }
                if let Some(session_id) = execution.handshake_relay {
                    relay_retries.push((session_id, execution.first_frame.clone()));
                }
            }
            if execution.handshake.is_none()
                && execution.transport.is_some()
                && execution.endpoint.is_some()
                && now >= execution.next_probe
            {
                if let Some(sent) = execution.probe_sent {
                    if now.saturating_sub(sent) >= DIRECT_PROBE_TIMEOUT_MS {
                        failed_probes.push(key);
                        continue;
                    }
                    execution.next_probe = now.saturating_add(DIRECT_PROBE_INTERVAL_MS);
                    continue;
                }
                execution.probe_nonce = execution.probe_nonce.wrapping_add(1).max(1);
                let probe = RelationProbe::request(execution.probe_nonce, DIRECT_PROBE_PACKET_SIZE)
                    .and_then(|probe| probe.encode());
                let sealed = probe.and_then(|probe| {
                    execution
                        .transport
                        .as_mut()
                        .ok_or_else(|| Error::Rpc(RpcFailure::PeeringNotReady))?
                        .seal(&probe)
                });
                if let (Ok(sealed), Some(endpoint)) = (sealed, execution.endpoint) {
                    let frame = RelationTransportFrame {
                        relation: key.0,
                        nonce: sealed.nonce,
                        ciphertext: sealed.ciphertext,
                    }
                    .encode()?;
                    execution.probe_sent = Some(now);
                    execution.next_probe = now.saturating_add(DIRECT_PROBE_INTERVAL_MS);
                    probes.push((key.1, endpoint, frame));
                } else {
                    failed_probes.push(key);
                }
            }
        }
        for (peer, endpoint, frame) in direct_retries {
            let _ = self.sender.send_to(Some(peer), endpoint, &frame);
        }
        for (session_id, frame) in relay_retries {
            let mut body = Vec::with_capacity(4 + frame.len());
            body.extend(session_id.to_be_bytes());
            body.extend(&frame);
            let _ = self.send_gg(GG_KIND_OUTBOUND_RELATION, &body, now);
        }
        for (peer, endpoint, frame) in probes {
            let _ = self.sender.send_to(Some(peer), endpoint, &frame);
        }
        for key in failed_probes {
            if let Some(execution) = self.peer_executions.get_mut(&key) {
                execution.endpoint = None;
                execution.probe_sent = None;
            }
            expired_handshakes.push(key);
        }
        for key in expired_handshakes {
            let Some(session) = self.sessions.values().find(|session| {
                session.relation == key.0 && session.peer_subject.id() == key.1 && session.expires > wall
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
                self.prune_peer_executions();
            }
            _ => {}
        }
        Ok(())
    }

    /// 外层注入已从真实物理端点收到的报文；GuestPeering 不拥有 socket 或接收循环。
    pub(crate) fn feed(&mut self, from: SocketAddr, datagram: &[u8], wall: u64, now: u64) -> Result<()> {
        if from != self.bootstrap {
            if datagram.starts_with(b"RLH1") {
                self.handle_direct_handshake(datagram, from, wall, now);
            } else if datagram.starts_with(b"RLT1") {
                self.handle_direct_transport(datagram, from, wall, now);
            }
            self.reassembly.prune();
            return Ok(());
        }
        let Some(chunk) = decode_gg(datagram) else {
            self.reassembly.prune();
            return Ok(());
        };
        if let Some((kind, _message_id, body)) = self.reassembly.push(chunk) {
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
                let _ = self.sender.send_to(None, self.bootstrap, chunk);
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
        self.prune_peer_executions();
        let renewals = self
            .sessions
            .iter()
            .filter_map(|(session_id, session)| {
                (session.role == 0
                    && !session.closing
                    && session.flow.protocol == PROTOCOL_TCP
                    && session.expires > wall
                    && session.expires <= wall.saturating_add(SESSION_RENEW_BEFORE_SECS)
                    && now >= session.next_renew_ms)
                    .then_some((*session_id, session.flow))
            })
            .collect::<Vec<_>>();
        for (session_id, flow) in renewals {
            if self.pending.len() >= PENDING_FLOW_LIMIT {
                continue;
            }
            let pending_same_flow = self
                .pending
                .values()
                .any(|pending| pending.renew_session == Some(session_id) || pending.flow == flow);
            if pending_same_flow {
                continue;
            }
            if let Some(session) = self.sessions.get_mut(&session_id) {
                session.next_renew_ms = now.saturating_add(SESSION_RENEW_RETRY_MS);
            }
            self.queue_flow_request(flow, None, Some(session_id), now)?;
        }
        let mut ready = Vec::new();
        for (session_id, session) in &self.sessions {
            if session.queued_packets.is_empty() {
                continue;
            }
            let peer_ready = self
                .peer_executions
                .get(&(session.relation, session.peer_subject.id()))
                .is_some_and(|execution| execution.transport.is_some());
            if peer_ready {
                ready.push(*session_id);
            }
        }
        for session_id in ready {
            let Some(mut session) = self.sessions.remove(&session_id) else {
                continue;
            };
            let peer = (session.relation, session.peer_subject.id());
            while let Some(packet) = session.queued_packets.pop_front() {
                let Some(flow) = packet_flow(&packet) else {
                    continue;
                };
                let (expected_source, expected_destination, expected_source_port, expected_destination_port) =
                    if session.role == 0 {
                        (
                            session.flow.source,
                            session.flow.destination,
                            session.flow.source_port,
                            session.flow.destination_port,
                        )
                    } else {
                        (
                            session.flow.destination,
                            session.flow.source,
                            session.flow.destination_port,
                            session.flow.source_port,
                        )
                    };
                if flow.source != expected_source
                    || flow.destination != expected_destination
                    || flow.protocol != session.flow.protocol
                    || flow.source_port != expected_source_port
                    || flow.destination_port != expected_destination_port
                    || !self.addresses.contains(&flow.source)
                {
                    continue;
                }
                if wall >= session.expires {
                    break;
                }
                match self.dispatch_guest_packet(&session, peer, &packet, wall, now) {
                    Ok(true) => {}
                    Ok(false) => {
                        session.queued_packets.push_front(packet);
                        break;
                    }
                    Err(error) => {
                        self.sessions.insert(session_id, session);
                        return Err(error);
                    }
                }
            }
            self.sessions.insert(session_id, session);
        }
        Ok(())
    }

    /// 选择并发送一条已授权会话报文。direct 传输只允许走已认证且未在重握手的直连路径；
    /// 直连路径不可用时保留在队列，绝不能把 direct 密文经网关 GRT1 转发。
    fn dispatch_guest_packet(
        &mut self,
        session: &GuestSession,
        peer: (PeeringRelationId, NodeId),
        packet: &[u8],
        wall: u64,
        now: u64,
    ) -> Result<bool> {
        if session.expires <= wall {
            return Ok(false);
        }
        let route = {
            let Some(execution) = self.peer_executions.get(&peer) else {
                return Ok(false);
            };
            if execution.expires <= wall || execution.transport.is_none() {
                return Ok(false);
            }
            if execution.transport_direct {
                if execution.handshake.is_some() {
                    return Ok(false);
                }
                let Some(endpoint) = execution.endpoint else {
                    return Ok(false);
                };
                if self.sender.check_remote(endpoint).is_err() {
                    if let Some(execution) = self.peer_executions.get_mut(&peer) {
                        execution.endpoint = None;
                        execution.probe_sent = None;
                    }
                    return Ok(false);
                }
                GuestPacketRoute::Direct(endpoint)
            } else {
                GuestPacketRoute::Gateway
            }
        };
        let sealed = match self
            .peer_executions
            .get_mut(&peer)
            .and_then(|execution| execution.transport.as_mut())
            .map(|transport| transport.seal(packet))
        {
            Some(Ok(sealed)) => sealed,
            Some(Err(error)) => return Err(error),
            None => return Ok(false),
        };
        let frame = RelationTransportFrame {
            relation: session.relation,
            nonce: sealed.nonce,
            ciphertext: sealed.ciphertext,
        }
        .encode()?;
        match route {
            GuestPacketRoute::Direct(endpoint) => match self.sender.send_to(Some(peer.1), endpoint, &frame) {
                Ok(_) => Ok(true),
                Err(Error::Rpc(RpcFailure::PermissionDenied)) => {
                    if let Some(execution) = self.peer_executions.get_mut(&peer) {
                        execution.endpoint = None;
                        execution.probe_sent = None;
                    }
                    Ok(false)
                }
                Err(_) => Ok(false),
            },
            GuestPacketRoute::Gateway => {
                let mut body = Vec::with_capacity(4 + frame.len());
                body.extend(session.session_id.to_be_bytes());
                body.extend(frame);
                self.send_gg(GG_KIND_OUTBOUND_RELATION, &body, now)?;
                Ok(true)
            }
        }
    }

    fn prune_peer_executions(&mut self) {
        let active: BTreeSet<(PeeringRelationId, NodeId)> = self
            .sessions
            .values()
            .map(|session| (session.relation, session.peer_subject.id()))
            .collect();
        self.peer_executions.retain(|key, _| active.contains(key));
    }

    pub(crate) fn poll(&mut self, wall: u64, now: u64) -> Result<()> {
        self.poll_register(wall, now)?;
        self.poll_direct(wall, now)?;
        self.pump_pending(now)?;
        self.pump_sessions(wall, now)?;
        Ok(())
    }

    /// 仅匹配已有入站流的回包、已有出站流或正在查询的流；不创建新跨网请求。
    pub(crate) fn send_existing_ip(&mut self, packet: &[u8], wall: u64, now: u64) -> Result<bool> {
        let Some(flow) = packet_flow(packet) else {
            return Ok(false);
        };
        if !self.addresses.contains(&flow.source) || flow.destination.is_ipv4() != flow.source.is_ipv4() {
            return Ok(false);
        }
        let session_id = self
            .sessions
            .iter()
            .find(|(_, session)| {
                if session.expires <= wall || session.flow.protocol != flow.protocol {
                    return false;
                }
                if session.role == 0 {
                    flow.destination == session.flow.destination
                        && flow.source == session.flow.source
                        && flow.source_port == session.flow.source_port
                        && flow.destination_port == session.flow.destination_port
                } else {
                    flow.destination == session.flow.source
                        && flow.source == session.flow.destination
                        && flow.source_port == session.flow.destination_port
                        && flow.destination_port == session.flow.source_port
                }
            })
            .map(|(session_id, _)| *session_id);
        if let Some(session_id) = session_id {
            let mut session = self.sessions.remove(&session_id).expect("checked session");
            if packet_closes_tcp(packet) {
                session.closing = true;
            }
            let peer = (session.relation, session.peer_subject.id());
            let sent = match self.dispatch_guest_packet(&session, peer, packet, wall, now) {
                Ok(sent) => sent,
                Err(error) => {
                    self.sessions.insert(session_id, session);
                    return Err(error);
                }
            };
            if !sent && session.queued_packets.len() < PENDING_PACKETS {
                session.queued_packets.push_back(packet.to_vec());
            }
            self.sessions.insert(session_id, session);
            return Ok(true);
        }
        for pending in self.pending.values_mut() {
            if pending.flow == flow {
                if pending.packets.len() < PENDING_PACKETS {
                    pending.packets.push_back(packet.to_vec());
                }
                return Ok(true);
            }
        }
        Ok(false)
    }

    pub(crate) fn send_ip(&mut self, packet: &[u8], wall: u64, now: u64) -> Result<bool> {
        let Some(flow) = packet_flow(packet) else {
            return Ok(false);
        };
        if !self.addresses.contains(&flow.source) || flow.destination.is_ipv4() != flow.source.is_ipv4() {
            return Ok(false);
        }
        if self.send_existing_ip(packet, wall, now)? {
            return Ok(true);
        }
        if !self.allows_destination(flow.destination) {
            return Ok(false);
        }
        if self.pending.len() >= PENDING_FLOW_LIMIT {
            return Err(Error::Rpc(RpcFailure::ResourceExhausted));
        }
        if !self.registered {
            self.send_register(wall, now)?;
        }
        self.queue_flow_request(flow, Some(packet.to_vec()), None, now)?;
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
    registrations: BTreeMap<GuestKey, GatewayGuest>,
    by_source: BTreeMap<SocketAddr, Vec<GuestKey>>,
    outbox: VecDeque<(SocketAddr, SocketAddr, Vec<u8>)>,
    reassembly: BTreeMap<SocketAddr, GgReassembler>,
    pending: BTreeMap<(GuestKey, u64), GatewayPending>,
    routes: BTreeMap<RouteId, GatewayRoute>,
    routes_by_session: BTreeMap<u32, RouteId>,
    next_session_id: u32,
    next_message_id: u16,
    completed: BTreeMap<(GuestKey, u64), (u64, Vec<u8>)>,
}

pub(crate) struct GuestGatewayMirror {
    pub from: SocketAddr,
    pub public: [u8; 32],
    pub noise: [u8; 32],
    pub address: IpAddr,
    pub issued_at: u64,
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
    last_seen: u64,
    registered_at: u64,
}

struct GatewayPending {
    guest_key: GuestKey,
    guest_source: SocketAddr,
    local: SocketAddr,
    request: GuestFlowRequest,
    relations: VecDeque<PeeringRelationId>,
    relation: Option<PeeringRelationId>,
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
        initiator_subject: PeeringSubject,
        initiator_group: Option<u32>,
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

/// 短路由标识只关联到本机已验证的关系/访问授权；不携带、也不作为授权本身。
#[derive(Clone)]
struct GatewayRoute {
    guest_key: GuestKey,
    guest_source: SocketAddr,
    local: SocketAddr,
    relation: PeeringRelationId,
    remote_peer: NodeId,
    remote_endpoint: SocketAddr,
    guest_session_id: u32,
    access: AccessRequest,
    initiator_subject: PeeringSubject,
    initiator_group: Option<u32>,
    target_subject: PeeringSubject,
    target_group: Option<u32>,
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

fn gateway_route_authorized(node: &Node, route: &GatewayRoute, wall: u64) -> bool {
    let initiator = PeeringSubjectInfo {
        subject: route.initiator_subject,
        group: route.initiator_group,
        active: true,
    };
    let target = PeeringSubjectInfo {
        subject: route.target_subject,
        group: route.target_group,
        active: true,
    };
    node.peering_authorize_access_request(route.relation, &route.access, &initiator, &target, wall)
        .is_ok_and(|verdict| verdict.expires > wall)
}

fn unique_gateway_route<'a>(
    routes: &'a BTreeMap<RouteId, GatewayRoute>,
    route_id: &RouteId,
    relation: PeeringRelationId,
    remote_peer: Option<NodeId>,
    from: SocketAddr,
    wall: u64,
) -> Option<&'a GatewayRoute> {
    let route = routes.get(route_id)?;
    (route.relation == relation
        && route.access.relation == route.relation
        && route.expires > wall
        && route.remote_endpoint == from
        && remote_peer.is_none_or(|peer| route.remote_peer == peer))
    .then_some(route)
}

fn gateway_guest_current(node: &Node, guest: &GatewayGuest, wall: u64) -> bool {
    if guest.valid_until <= wall {
        return false;
    }
    let Some(current) = node.guest_address_at(guest.address, wall) else {
        return false;
    };
    PeeringSubject::guest(node.trust.network, guest.public)
        .is_ok_and(|subject| subject.id() == current.subject.id() && subject.public() == Some(current.subject.public()))
        && current.subject.public() == guest.public
        && current.address == guest.address
        && current.generation == guest.generation
        && current.policy_epoch == guest.policy_epoch
        && current.valid_until > wall
}

#[cfg(any(target_os = "linux", windows))]
impl Node {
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
        if delegation.issuer != self.identity.public() || delegation.scope.is_some() {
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

    pub(crate) fn guest_gateway_mirror_registration(
        &mut self,
        local: SocketAddr,
        mirror: GuestGatewayMirror,
        wall: u64,
    ) -> Result<()> {
        let GuestGatewayMirror {
            from,
            public,
            noise,
            address,
            issued_at,
        } = mirror;
        let Some(state_view) = self.management_state() else {
            return Ok(());
        };
        let network = state_view.network();
        let Some(guest) = self.guest_address_at(address, wall) else {
            return Ok(());
        };
        if guest.subject.public() != public || guest.address != address {
            return Ok(());
        }
        let subject = PeeringSubject::guest(network, public)?;
        if subject.id() != guest.subject.id() {
            return Ok(());
        }
        let guest_key = (subject.id(), address);
        let mut state = std::mem::take(&mut self.peering.guest);
        if let Some(previous) = state.registrations.get(&guest_key)
            && previous.source != from
        {
            let old_source = previous.source;
            if let Some(sources) = state.by_source.get_mut(&old_source) {
                sources.retain(|key| *key != guest_key);
            }
            state.by_source.retain(|_, sources| !sources.is_empty());
        }
        state.registrations.insert(
            guest_key,
            GatewayGuest {
                subject,
                public,
                noise,
                address: guest.address,
                generation: guest.generation,
                policy_epoch: guest.policy_epoch,
                valid_until: guest.valid_until,
                source: from,
                member_local: local,
                last_seen: wall,
                registered_at: issued_at,
            },
        );
        let sources = state.by_source.entry(from).or_default();
        if !sources.contains(&guest_key) {
            sources.push(guest_key);
        }
        self.peering.guest = state;
        Ok(())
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

    pub(crate) fn guest_gateway_requeue_outbox(&mut self, frames: Vec<(SocketAddr, SocketAddr, Vec<u8>)>) {
        if frames.is_empty() {
            return;
        }
        let mut outbox = VecDeque::with_capacity(frames.len() + self.peering.guest.outbox.len());
        outbox.extend(frames);
        outbox.append(&mut self.peering.guest.outbox);
        self.peering.guest.outbox = outbox;
    }

    pub(crate) fn guest_gateway_has_route(&self, route_id: &RouteId) -> bool {
        self.peering.guest.routes.contains_key(route_id)
    }

    pub(crate) fn guest_gateway_candidates(
        &self,
        wall: u64,
        endpoints: &[SocketAddr],
    ) -> Vec<bee_core::peering::discovery::DirectoryCandidate> {
        let state = &self.peering.guest;
        let mut seen = BTreeSet::new();
        let mut out = Vec::new();
        for guest in state.registrations.values().filter(|guest| guest.valid_until > wall) {
            let guest_id = guest.subject.id();
            if !seen.insert(guest_id) {
                continue;
            }
            for endpoint in endpoints {
                if endpoint.port() == 0 || endpoint.ip().is_unspecified() {
                    continue;
                }
                out.push(bee_core::peering::discovery::DirectoryCandidate {
                    node: guest_id,
                    endpoint: *endpoint,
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
                    || !PeeringSubject::guest(network, register.public)
                        .is_ok_and(|subject| subject.id() == guest.subject.id())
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
                let subject = PeeringSubject::guest(network, register.public)?;
                if let Some(previous) = state.registrations.get(&guest_key)
                    && previous.source != from
                {
                    let old_source = previous.source;
                    if let Some(sources) = state.by_source.get_mut(&old_source) {
                        sources.retain(|key| *key != guest_key);
                    }
                    state.by_source.retain(|_, sources| !sources.is_empty());
                }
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
                    local: guest.member_local,
                    request,
                    relations,
                    relation: None,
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
            if state
                .pending
                .values()
                .any(|other| other.guest_key == pending.guest_key && other.relation == Some(relation))
            {
                pending.relations.push_front(relation);
                return Ok(true);
            }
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
            let member_ipv4 = guest.member_local.is_ipv4();
            let family_endpoints = endpoints
                .into_iter()
                .filter(|endpoint| endpoint.is_ipv4() == member_ipv4)
                .collect::<Vec<_>>();
            if family_endpoints.is_empty() {
                continue;
            }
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
            pending.local = guest.member_local;
            pending.probe = encoded.clone();
            pending.targets = family_endpoints.clone();
            pending.stage = GatewayPendingStage::Directory;
            pending.attempts = 1;
            pending.sent_at = now;
            pending.deadline_ms = now.saturating_add(3_000);
            for endpoint in &family_endpoints {
                gateway_raw_queue(state, guest.member_local, *endpoint, &encoded);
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
        let Some(route_id) = state.routes_by_session.get(&session_id).copied() else {
            return Ok(());
        };
        let Some(route) = state.routes.get(&route_id).cloned() else {
            return Ok(());
        };
        if route.guest_session_id != session_id
            || route.expires <= wall
            || !state
                .by_source
                .get(&from)
                .is_some_and(|sources| sources.contains(&route.guest_key))
        {
            return Ok(());
        }
        let Some(guest) = state.registrations.get(&route.guest_key) else {
            return Ok(());
        };
        if !gateway_guest_current(node, guest, wall) {
            return Ok(());
        }
        let relation = if frame.starts_with(b"RLH1") {
            RelationHandshakeFrame::decode(frame)?.relation
        } else if frame.starts_with(b"RLT1") {
            RelationTransportFrame::decode(frame)?.relation
        } else {
            return Ok(());
        };
        if relation != route.relation
            || route.access.relation != route.relation
            || !gateway_route_authorized(node, &route, wall)
        {
            return Ok(());
        }
        let wrapped = gateway_wire::encode(&route_id, frame)?;
        if !node.guest_gateway_outbound_fits(route.local, wrapped.len()) {
            return Ok(());
        }
        gateway_raw_queue(state, route.local, route.remote_endpoint, &wrapped);
        if let Some(entry) = state.routes.get_mut(&route_id) {
            entry.last_seen = wall;
        }
        Ok(())
    }

    fn guest_gateway_tick_inner(state: &mut GuestGatewayState, node: &mut Node, wall: u64, now: u64) -> Result<()> {
        let invalid_routes = state
            .routes
            .iter()
            .filter(|(_, route)| {
                route.expires <= wall
                    || gateway_relation_snapshot(node, route.relation, wall).is_err()
                    || !state
                        .registrations
                        .get(&route.guest_key)
                        .is_some_and(|guest| gateway_guest_current(node, guest, wall))
                    || !gateway_route_authorized(node, route, wall)
            })
            .map(|(route_id, _)| *route_id)
            .collect::<Vec<_>>();
        for route_id in invalid_routes {
            if let Some(route) = state.routes.remove(&route_id) {
                state.routes_by_session.remove(&route.guest_session_id);
                gateway_queue(
                    state,
                    route.guest_source,
                    GG_KIND_SESSION_END,
                    &route.guest_session_id.to_be_bytes(),
                )?;
            }
        }
        let routes = &state.routes;
        state
            .routes_by_session
            .retain(|_, route_id| routes.contains_key(route_id));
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
        state.pending.retain(|_, pending| now < pending.deadline_ms + 2_000);
        state.completed.retain(|_, (at, _)| now.saturating_sub(*at) < 10_000);
        if state.completed.len() > 128 {
            let excess = state.completed.len() - 128;
            let keys = state.completed.keys().take(excess).copied().collect::<Vec<_>>();
            for key in keys {
                state.completed.remove(&key);
            }
        }
        Self::guest_gateway_pending_timeouts(state, node, wall, now)?;
        Ok(())
    }

    /// 外层把从现有 Member 真实端点收到的远端帧交回 Gateway；不创建任何 per-Guest UDP socket。
    pub(crate) fn guest_gateway_peer_datagram(
        &mut self,
        local: SocketAddr,
        from: SocketAddr,
        bytes: &[u8],
        wall: u64,
        now: u64,
    ) -> Result<bool> {
        let mut state = std::mem::take(&mut self.peering.guest);
        let result = (|| -> Result<bool> {
            if bytes.starts_with(b"PAQ1") {
                let query = bee_core::peering::authorization::PeeringAccessQuery::decode(bytes)?;
                let guest_key = (query.request.target, query.request.target_address);
                let target_guest = state.registrations.values().any(|guest| {
                    guest.subject.id() == guest_key.0 && guest.subject.validate().is_ok() && guest.valid_until > wall
                });
                if !target_guest {
                    return Ok(false);
                }
                Self::guest_gateway_relay_access(&mut state, self, local, guest_key, from, bytes, wall, now)?;
                return Ok(true);
            }
            if bytes.starts_with(b"PDR1") {
                let record = bee_core::peering::discovery::DirectoryRecord::decode(bytes)?;
                if !record.requester_identity.is_guest() {
                    return Ok(false);
                }
                let keys = state
                    .pending
                    .iter()
                    .filter(|(_, pending)| {
                        pending.relation == Some(record.relation)
                            && state
                                .registrations
                                .get(&pending.guest_key)
                                .is_some_and(|guest| guest.subject == record.requester_identity)
                    })
                    .map(|(key, _)| *key)
                    .collect::<Vec<_>>();
                if keys.is_empty() {
                    return Ok(false);
                }
                if keys.len() != 1 {
                    return Ok(true);
                }
                Self::guest_gateway_pending_datagram(&mut state, self, keys[0], from, bytes, wall, now)?;
                return Ok(true);
            }
            if bytes.starts_with(b"PAC1") {
                let credential = bee_core::peering::authorization::PeeringAccessCredential::decode(bytes)?;
                if !credential.subject_identity.is_guest() {
                    return Ok(false);
                }
                let keys = state
                    .pending
                    .iter()
                    .filter(|(_, pending)| {
                        pending.relation == Some(credential.relation)
                            && matches!(
                                &pending.stage,
                                GatewayPendingStage::Access {
                                    access_request,
                                    target_subject,
                                    ..
                                } if access_request.initiator == credential.subject
                                    && access_request.target == target_subject.id()
                            )
                    })
                    .map(|(key, _)| *key)
                    .collect::<Vec<_>>();
                if keys.is_empty() {
                    return Ok(false);
                }
                if keys.len() != 1 {
                    return Ok(true);
                }
                Self::guest_gateway_pending_datagram(&mut state, self, keys[0], from, bytes, wall, now)?;
                return Ok(true);
            }
            if !gateway_wire::is_route_frame(bytes) {
                return Ok(false);
            }
            let Some((route_id, inner)) = gateway_wire::decode(bytes)? else {
                return Ok(true);
            };
            let (relation, remote_peer) = if inner.starts_with(b"RLH1") {
                let frame = RelationHandshakeFrame::decode(inner)?;
                (frame.relation, Some(frame.peer))
            } else {
                (RelationTransportFrame::decode(inner)?.relation, None)
            };
            let Some(route) =
                unique_gateway_route(&state.routes, &route_id, relation, remote_peer, from, wall).cloned()
            else {
                return Ok(true);
            };
            let Some(guest) = state.registrations.get(&route.guest_key) else {
                return Ok(true);
            };
            if !gateway_guest_current(self, guest, wall) || !gateway_route_authorized(self, &route, wall) {
                return Ok(true);
            }
            let mut body = Vec::with_capacity(4 + inner.len());
            body.extend(route.guest_session_id.to_be_bytes());
            body.extend(inner);
            gateway_queue(&mut state, route.guest_source, GG_KIND_INBOUND_RELATION, &body)?;
            if inner.starts_with(b"RLT1") && !route.direct_hint_sent {
                let mut hint_body = Vec::with_capacity(32 + 4 + 19);
                hint_body.extend(route.relation.bytes());
                hint_body.extend(route.guest_session_id.to_be_bytes());
                put_ip(&mut hint_body, from.ip());
                hint_body.extend(from.port().to_be_bytes());
                gateway_queue(&mut state, route.guest_source, GG_KIND_DIRECT_HINT, &hint_body)?;
            }
            if let Some(entry) = state.routes.get_mut(&route_id) {
                entry.last_seen = wall;
                entry.direct_hint_sent |= inner.starts_with(b"RLT1");
            }
            let _ = (local, now);
            Ok(true)
        })();
        self.peering.guest = state;
        result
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
                    let verdict = match node.peering_authorize_access_request(
                        relation,
                        &access_request,
                        &initiator_info,
                        &target_info,
                        wall,
                    ) {
                        Ok(verdict) => verdict,
                        Err(_) => {
                            let reply = guest_pending_error_body(&pending.request, 1);
                            gateway_queue(state, pending.guest_source, GG_KIND_FLOW_REPLY, &reply)?;
                            keep = false;
                            return Ok(());
                        }
                    };
                    let ports = verdict.ports;
                    let version = verdict.version;
                    let mut expiry = verdict
                        .expires
                        .min(record.expires)
                        .min(snapshot.expires)
                        .min(guest.valid_until);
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
                    gateway_raw_queue(state, pending.local, target_endpoint, &encoded);
                    pending.stage = GatewayPendingStage::Access {
                        access_request,
                        initiator_subject: guest.subject,
                        initiator_group: None,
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
                    initiator_subject,
                    initiator_group,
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
                    remote_pac.check_member_signer(access_request.target)?;
                    if !remote_pac.matches_request(&access_request, wall)
                        || remote_pac.target_identity != target_subject
                        || remote_pac.generation != snapshot.generation
                    {
                        return Ok(());
                    }
                    let route_id = gateway_wire::route_id_for_credential_bytes(&local_pac)?;
                    let flow_expires = expires.min(wall.saturating_add(300));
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
                    insert_gateway_route(
                        state,
                        route_id,
                        GatewayRoute {
                            guest_key: pending.guest_key,
                            guest_source: pending.guest_source,
                            local: pending.local,
                            relation,
                            remote_peer: target_subject.id(),
                            remote_endpoint: target_endpoint,
                            guest_session_id: session_id,
                            access: access_request,
                            initiator_subject,
                            initiator_group,
                            target_subject,
                            target_group,
                            expires: flow_expires,
                            last_seen: wall,
                            direct_hint_sent: false,
                        },
                    )?;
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
            let waiting = state
                .pending
                .get(&key)
                .is_some_and(|pending| pending.relation.is_none() && pending.sent_at == 0);
            if waiting {
                let Some(mut pending) = state.pending.remove(&key) else {
                    continue;
                };
                if !Self::guest_pending_start_relation(state, node, &mut pending, wall, now)? {
                    let reply = guest_pending_error_body(&pending.request, 1);
                    gateway_queue(state, pending.guest_source, GG_KIND_FLOW_REPLY, &reply)?;
                } else {
                    state.pending.insert(key, pending);
                }
                continue;
            }
            let Some(pending) = state.pending.get(&key) else {
                continue;
            };
            if now < pending.sent_at.saturating_add(900) {
                continue;
            }
            let stage_is_directory = matches!(pending.stage, GatewayPendingStage::Directory);
            let can_retry = pending.attempts < 2;
            if can_retry {
                let retry = state.pending.get_mut(&key).map(|pending| {
                    pending.attempts = pending.attempts.saturating_add(1);
                    pending.sent_at = now;
                    (pending.local, pending.targets.clone(), pending.probe.clone())
                });
                if let Some((local, targets, probe)) = retry {
                    for endpoint in targets {
                        gateway_raw_queue(state, local, endpoint, &probe);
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
        local: SocketAddr,
        guest_key: GuestKey,
        from: SocketAddr,
        bytes: &[u8],
        wall: u64,
        now: u64,
    ) -> Result<()> {
        let query = bee_core::peering::authorization::PeeringAccessQuery::decode(bytes)?;
        let Some(guest) = state.registrations.get(&guest_key).cloned() else {
            return Ok(());
        };
        if !gateway_guest_current(node, &guest, wall) {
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
        let remote_peer = supplied.subject_identity.id();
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
        let verdict = match node.peering_authorize_access_request(
            relation,
            &local_request,
            &initiator_info,
            &target_info,
            wall,
        ) {
            Ok(verdict) => verdict,
            Err(_) => return Ok(()),
        };
        let supplied_rect = bee_core::peering::authorization::PortRect {
            source: supplied.source_ports,
            destination: supplied.destination_ports,
        };
        let Some(ports) = bee_core::peering::authorization::intersect_port_rects(verdict.ports, supplied_rect) else {
            return Ok(());
        };
        let version = verdict.version;
        let mut expires = verdict
            .expires
            .min(snapshot.expires)
            .min(guest.valid_until)
            .min(supplied.expires);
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
        let route_id = gateway_wire::route_id_for_credential_bytes(&local_pac_bytes)?;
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
        gateway_raw_queue(state, local, from, &local_pac_bytes);
        insert_gateway_route(
            state,
            route_id,
            GatewayRoute {
                guest_key,
                guest_source: guest.source,
                local,
                relation,
                remote_peer,
                remote_endpoint: from,
                guest_session_id: session_id,
                access: local_request,
                initiator_subject: supplied.subject_identity,
                initiator_group: supplied.subject_group,
                target_subject: guest.subject,
                target_group: None,
                expires,
                last_seen: wall,
                direct_hint_sent: false,
            },
        )?;
        let _ = now;
        Ok(())
    }
}

fn gateway_raw_queue(state: &mut GuestGatewayState, local: SocketAddr, target: SocketAddr, frame: &[u8]) {
    state.outbox.push_back((local, target, frame.to_vec()));
}

fn insert_gateway_route(state: &mut GuestGatewayState, route_id: RouteId, route: GatewayRoute) -> Result<()> {
    if let Some(previous) = state.routes.remove(&route_id) {
        state.routes_by_session.remove(&previous.guest_session_id);
    }
    if state.routes.len() >= GATEWAY_ROUTE_LIMIT
        && let Some((victim, _)) = state
            .routes
            .iter()
            .min_by_key(|(_, route)| route.expires)
            .map(|(id, route)| (*id, route.guest_session_id))
        && let Some(previous) = state.routes.remove(&victim)
    {
        state.routes_by_session.remove(&previous.guest_session_id);
        gateway_queue(
            state,
            previous.guest_source,
            GG_KIND_SESSION_END,
            &previous.guest_session_id.to_be_bytes(),
        )?;
    }
    state.routes_by_session.insert(route.guest_session_id, route_id);
    state.routes.insert(route_id, route);
    Ok(())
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
        if !state.routes_by_session.contains_key(&state.next_session_id) {
            return state.next_session_id;
        }
    }
}
