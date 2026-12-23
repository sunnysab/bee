//! 本网授权签发服务的请求与响应编码。
//!
//! 普通成员通过已认证的本网控制路径向持有根签发委托的服务节点申请成员、访问、
//! 中继与目录材料。请求只表达意图并由申请者签名；服务节点从认证上下文和已提交的
//! 本侧治理状态推导主体、组、地址、权限、代次和期限，响应中的材料由服务身份签名。

use super::authorization::PeeringRelationId;
use crate::identity::{self, Identity};
use crate::{DecodeError, Error, NodeId, Result, RpcFailure};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

pub const PEERING_SERVICE_REQUEST_MAX_BYTES: usize = 512;
pub const PEERING_SERVICE_RESPONSE_MAX_BYTES: usize = 1024;
pub const PEERING_SERVICE_BODY_MAX_BYTES: usize = 256;
pub const PEERING_SERVICE_MATERIAL_MAX_BYTES: usize = 640;

const REQUEST_MAGIC: &[u8; 4] = b"PSQ1";
const RESPONSE_MAGIC: &[u8; 4] = b"PSR1";
const REQUEST_DOMAIN: &[u8] = b"bee-peering-service-request-v1\0";

pub const PEERING_SERVICE_OK: u8 = 0;
pub const PEERING_SERVICE_DENIED: u8 = 1;
pub const PEERING_SERVICE_UNAVAILABLE: u8 = 2;
pub const PEERING_SERVICE_RATE_LIMITED: u8 = 3;
pub const PEERING_SERVICE_BAD_REQUEST: u8 = 4;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum PeeringServiceKind {
    MemberCredential = 1,
    AccessCredential = 2,
    RelayCredential = 3,
    DirectoryQuery = 4,
}

impl PeeringServiceKind {
    pub fn decode(value: u8) -> Result<Self> {
        match value {
            1 => Ok(Self::MemberCredential),
            2 => Ok(Self::AccessCredential),
            3 => Ok(Self::RelayCredential),
            4 => Ok(Self::DirectoryQuery),
            _ => Err(DecodeError::InvalidValue {
                field: "peering service kind",
                reason: "unknown request or response kind",
            }
            .into()),
        }
    }
}

/// 成员请求访问凭据时表达的具体业务意图；主体、组和地址由服务按治理状态核对。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AccessIntent {
    pub source_address: IpAddr,
    pub target: NodeId,
    pub target_address: IpAddr,
    pub protocol: u8,
    pub source_port: u16,
    pub destination_port: u16,
}

impl AccessIntent {
    fn encode_into(&self, out: &mut Vec<u8>) {
        put_ip(out, self.source_address);
        out.extend(self.target);
        put_ip(out, self.target_address);
        out.push(self.protocol);
        out.extend(self.source_port.to_be_bytes());
        out.extend(self.destination_port.to_be_bytes());
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(72);
        self.encode_into(&mut out);
        out
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let mut r = Reader::new(bytes, 0)?;
        let source_address = r.ip()?;
        let target = r.array()?;
        let target_address = r.ip()?;
        let protocol = r.byte()?;
        let source_port = u16::from_be_bytes(r.array()?);
        let destination_port = u16::from_be_bytes(r.array()?);
        r.done()?;
        Ok(Self {
            source_address,
            target,
            target_address,
            protocol,
            source_port,
            destination_port,
        })
    }
}

/// 成员借用中继时只提交临时公钥；临时私钥和 RelayID 对应的会话留在借用端。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RelayIntent {
    pub provider: NodeId,
    pub holder_public: [u8; 32],
    pub holder_noise: [u8; 32],
}

impl RelayIntent {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(96);
        out.extend(self.provider);
        out.extend(self.holder_public);
        out.extend(self.holder_noise);
        out
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != 96 {
            return Err(DecodeError::InvalidLength {
                field: "peering relay intent",
                expected: 96,
                actual: bytes.len(),
            }
            .into());
        }
        Ok(Self {
            provider: bytes[..32].try_into().expect("checked width"),
            holder_public: bytes[32..64].try_into().expect("checked width"),
            holder_noise: bytes[64..96].try_into().expect("checked width"),
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DirectoryIntent {
    pub fields: u8,
    pub list: bool,
    pub target: Option<NodeId>,
}

impl DirectoryIntent {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(35);
        out.push(self.fields);
        out.push(u8::from(self.list));
        match self.target {
            Some(target) => {
                out.push(1);
                out.extend(target);
            }
            None => out.push(0),
        }
        out
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let mut r = Reader::new(bytes, 0)?;
        let fields = r.byte()?;
        let list = match r.byte()? {
            0 => false,
            1 => true,
            _ => {
                return Err(DecodeError::InvalidValue {
                    field: "peering directory intent",
                    reason: "list flag must be zero or one",
                }
                .into());
            }
        };
        let target = match r.byte()? {
            0 => None,
            1 => Some(r.array()?),
            _ => {
                return Err(DecodeError::InvalidValue {
                    field: "peering directory intent",
                    reason: "target flag must be zero or one",
                }
                .into());
            }
        };
        r.done()?;
        Ok(Self { fields, list, target })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PeeringServiceRequest {
    pub relation: PeeringRelationId,
    pub requester: NodeId,
    pub requester_public: [u8; 32],
    pub kind: PeeringServiceKind,
    pub body: Vec<u8>,
    pub signature: [u8; 64],
}

impl PeeringServiceRequest {
    fn input(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(REQUEST_DOMAIN.len() + 104 + self.body.len());
        out.extend(REQUEST_DOMAIN);
        out.extend(self.relation.bytes());
        out.extend(self.requester);
        out.extend(self.requester_public);
        out.push(self.kind as u8);
        out.extend((self.body.len() as u16).to_be_bytes());
        out.extend(&self.body);
        out
    }

    pub fn sign(
        identity: &Identity,
        relation: PeeringRelationId,
        kind: PeeringServiceKind,
        body: Vec<u8>,
    ) -> Result<Self> {
        if relation.bytes() == [0; 32] || body.len() > PEERING_SERVICE_BODY_MAX_BYTES {
            return Err(Error::Rpc(RpcFailure::RequestTooLarge));
        }
        let mut request = Self {
            relation,
            requester: identity.id(),
            requester_public: identity.public(),
            kind,
            body,
            signature: [0; 64],
        };
        request.signature = identity.sign(&request.input());
        Ok(request)
    }

    pub fn member(identity: &Identity, relation: PeeringRelationId) -> Result<Self> {
        Self::sign(
            identity,
            relation,
            PeeringServiceKind::MemberCredential,
            identity.noise_public().to_vec(),
        )
    }

    pub fn member_noise(&self) -> Result<[u8; 32]> {
        if self.kind != PeeringServiceKind::MemberCredential || self.body.len() != 32 {
            return Err(Error::Rpc(RpcFailure::InvalidArgument));
        }
        Ok(self.body.as_slice().try_into().expect("checked width"))
    }

    pub fn access(identity: &Identity, relation: PeeringRelationId, intent: &AccessIntent) -> Result<Self> {
        Self::sign(
            identity,
            relation,
            PeeringServiceKind::AccessCredential,
            intent.encode(),
        )
    }

    pub fn relay(identity: &Identity, relation: PeeringRelationId, intent: &RelayIntent) -> Result<Self> {
        Self::sign(identity, relation, PeeringServiceKind::RelayCredential, intent.encode())
    }

    pub fn directory(identity: &Identity, relation: PeeringRelationId, intent: &DirectoryIntent) -> Result<Self> {
        Self::sign(identity, relation, PeeringServiceKind::DirectoryQuery, intent.encode())
    }

    pub fn access_intent(&self) -> Result<AccessIntent> {
        if self.kind != PeeringServiceKind::AccessCredential {
            return Err(Error::Rpc(RpcFailure::InvalidArgument));
        }
        AccessIntent::decode(&self.body)
    }

    pub fn relay_intent(&self) -> Result<RelayIntent> {
        if self.kind != PeeringServiceKind::RelayCredential {
            return Err(Error::Rpc(RpcFailure::InvalidArgument));
        }
        RelayIntent::decode(&self.body)
    }

    pub fn directory_intent(&self) -> Result<DirectoryIntent> {
        if self.kind != PeeringServiceKind::DirectoryQuery {
            return Err(Error::Rpc(RpcFailure::InvalidArgument));
        }
        DirectoryIntent::decode(&self.body)
    }

    pub fn validate(&self) -> Result<()> {
        if self.relation.bytes() == [0; 32]
            || self.body.len() > PEERING_SERVICE_BODY_MAX_BYTES
            || self.requester == [0; 32]
            || self.requester_public == [0; 32]
        {
            return Err(DecodeError::InvalidValue {
                field: "peering service request",
                reason: "invalid relation, requester or body length",
            }
            .into());
        }
        if identity::node_id(&self.requester_public) != self.requester {
            return Err(Error::Rpc(RpcFailure::NotAuthorized));
        }
        identity::verify_signature(&self.requester_public, &self.input(), &self.signature)
    }

    pub fn encode(&self) -> Result<Vec<u8>> {
        self.validate()?;
        let mut out = Vec::with_capacity(REQUEST_MAGIC.len() + 1 + 32 + 32 + 32 + 1 + 2 + self.body.len() + 64);
        out.extend(REQUEST_MAGIC);
        out.push(1);
        out.extend(self.relation.bytes());
        out.extend(self.requester);
        out.extend(self.requester_public);
        out.push(self.kind as u8);
        out.extend((self.body.len() as u16).to_be_bytes());
        out.extend(&self.body);
        out.extend(self.signature);
        if out.len() > PEERING_SERVICE_REQUEST_MAX_BYTES {
            return Err(Error::Rpc(RpcFailure::RequestTooLarge));
        }
        Ok(out)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < 5 + 32 + 32 + 32 + 1 + 2 + 64
            || bytes.len() > PEERING_SERVICE_REQUEST_MAX_BYTES
            || &bytes[..4] != REQUEST_MAGIC
        {
            return Err(DecodeError::InvalidLength {
                field: "peering service request",
                expected: PEERING_SERVICE_REQUEST_MAX_BYTES,
                actual: bytes.len(),
            }
            .into());
        }
        if bytes[4] != 1 {
            return Err(DecodeError::UnsupportedVersion(bytes[4]).into());
        }
        let end = bytes.len() - 64;
        let signature = bytes[end..].try_into().expect("checked signature width");
        let mut r = Reader::new(&bytes[5..end], 0)?;
        let relation = PeeringRelationId::from_bytes(r.array()?)?;
        let requester = r.array()?;
        let requester_public = r.array()?;
        let kind = PeeringServiceKind::decode(r.byte()?)?;
        let body_len = u16::from_be_bytes(r.array()?) as usize;
        if body_len > PEERING_SERVICE_BODY_MAX_BYTES {
            return Err(DecodeError::OutOfRange {
                field: "peering service request body",
                actual: body_len as u64,
            }
            .into());
        }
        let body = r.take(body_len)?.to_vec();
        r.done()?;
        let request = Self {
            relation,
            requester,
            requester_public,
            kind,
            body,
            signature,
        };
        request.validate()?;
        Ok(request)
    }
}

/// 签发服务随响应下发的本网会合材料；只在已认证控制路径上传输。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PeeringServiceRendezvous {
    pub endpoint: SocketAddr,
    pub key: [u8; 32],
}

pub const PEERING_SERVICE_ENDPOINT_LIMIT: usize = 8;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PeeringServiceResponse {
    pub kind: PeeringServiceKind,
    pub status: u8,
    /// 本网发现入口列表：远程网络目录入口，或中继签发返回的提供者入口。
    pub endpoints: Vec<SocketAddr>,
    pub rendezvous: Option<PeeringServiceRendezvous>,
    pub material: Vec<u8>,
}

impl PeeringServiceResponse {
    pub fn ok(kind: PeeringServiceKind, material: Vec<u8>, endpoints: Vec<SocketAddr>) -> Result<Self> {
        if material.is_empty() || material.len() > PEERING_SERVICE_MATERIAL_MAX_BYTES {
            return Err(Error::Rpc(RpcFailure::RequestTooLarge));
        }
        if endpoints.len() > PEERING_SERVICE_ENDPOINT_LIMIT {
            return Err(Error::Rpc(RpcFailure::RequestTooLarge));
        }
        Ok(Self {
            kind,
            status: PEERING_SERVICE_OK,
            endpoints,
            rendezvous: None,
            material,
        })
    }

    pub fn with_rendezvous(mut self, rendezvous: Option<PeeringServiceRendezvous>) -> Result<Self> {
        if let Some(hint) = rendezvous
            && (hint.endpoint.port() == 0 || hint.key.iter().all(|byte| *byte == 0))
        {
            return Err(Error::Rpc(RpcFailure::InvalidArgument));
        }
        self.rendezvous = rendezvous;
        Ok(self)
    }

    pub fn error(kind: PeeringServiceKind, status: u8) -> Self {
        Self {
            kind,
            status,
            endpoints: Vec::new(),
            rendezvous: None,
            material: Vec::new(),
        }
    }

    pub fn encode(&self) -> Result<Vec<u8>> {
        if self.status > PEERING_SERVICE_BAD_REQUEST
            || self.material.len() > PEERING_SERVICE_MATERIAL_MAX_BYTES
            || self.status == PEERING_SERVICE_OK && self.material.is_empty()
            || self.endpoints.len() > PEERING_SERVICE_ENDPOINT_LIMIT
            || self.endpoints.iter().any(|endpoint| endpoint.port() == 0)
        {
            return Err(DecodeError::InvalidValue {
                field: "peering service response",
                reason: "invalid status, endpoints or material length",
            }
            .into());
        }
        let mut out = RESPONSE_MAGIC.to_vec();
        out.push(2);
        out.push(self.kind as u8);
        out.push(self.status);
        out.push(self.endpoints.len() as u8);
        for endpoint in &self.endpoints {
            put_ip(&mut out, endpoint.ip());
            out.extend(endpoint.port().to_be_bytes());
        }
        match self.rendezvous {
            Some(hint) => {
                out.push(1);
                put_ip(&mut out, hint.endpoint.ip());
                out.extend(hint.endpoint.port().to_be_bytes());
                out.extend(hint.key);
            }
            None => out.push(0),
        }
        out.extend((self.material.len() as u16).to_be_bytes());
        out.extend(&self.material);
        if out.len() > PEERING_SERVICE_RESPONSE_MAX_BYTES {
            return Err(Error::Rpc(RpcFailure::RequestTooLarge));
        }
        Ok(out)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < 5 + 2 + 1 + 1 + 2
            || bytes.len() > PEERING_SERVICE_RESPONSE_MAX_BYTES
            || &bytes[..4] != RESPONSE_MAGIC
        {
            return Err(DecodeError::InvalidLength {
                field: "peering service response",
                expected: PEERING_SERVICE_RESPONSE_MAX_BYTES,
                actual: bytes.len(),
            }
            .into());
        }
        if bytes[4] != 2 {
            return Err(DecodeError::UnsupportedVersion(bytes[4]).into());
        }
        let mut r = Reader::new(&bytes[5..], 0)?;
        let kind = PeeringServiceKind::decode(r.byte()?)?;
        let status = r.byte()?;
        if status > PEERING_SERVICE_BAD_REQUEST {
            return Err(DecodeError::OutOfRange {
                field: "peering service response status",
                actual: u64::from(status),
            }
            .into());
        }
        let endpoint_count = usize::from(r.byte()?);
        if endpoint_count > PEERING_SERVICE_ENDPOINT_LIMIT {
            return Err(DecodeError::OutOfRange {
                field: "peering service response endpoint count",
                actual: endpoint_count as u64,
            }
            .into());
        }
        let mut endpoints = Vec::with_capacity(endpoint_count);
        for _ in 0..endpoint_count {
            let ip = r.ip()?;
            let port = u16::from_be_bytes(r.array()?);
            if port == 0 {
                return Err(DecodeError::OutOfRange {
                    field: "peering service endpoint port",
                    actual: 0,
                }
                .into());
            }
            endpoints.push(SocketAddr::new(ip, port));
        }
        let rendezvous = match r.byte()? {
            0 => None,
            1 => {
                let ip = r.ip()?;
                let port = u16::from_be_bytes(r.array()?);
                let key = r.array()?;
                if port == 0 || key.iter().all(|byte| *byte == 0) {
                    return Err(DecodeError::InvalidValue {
                        field: "peering service rendezvous",
                        reason: "invalid rendezvous endpoint or key",
                    }
                    .into());
                }
                Some(PeeringServiceRendezvous {
                    endpoint: SocketAddr::new(ip, port),
                    key,
                })
            }
            _ => {
                return Err(DecodeError::InvalidValue {
                    field: "peering service rendezvous flag",
                    reason: "flag must be zero or one",
                }
                .into());
            }
        };
        let material_len = u16::from_be_bytes(r.array()?) as usize;
        if material_len > PEERING_SERVICE_MATERIAL_MAX_BYTES || material_len == 0 && status == PEERING_SERVICE_OK {
            return Err(DecodeError::InvalidLength {
                field: "peering service response material",
                expected: PEERING_SERVICE_MATERIAL_MAX_BYTES,
                actual: material_len,
            }
            .into());
        }
        let material = r.take(material_len)?.to_vec();
        r.done()?;
        Ok(Self {
            kind,
            status,
            endpoints,
            rendezvous,
            material,
        })
    }
}

fn valid_ip(ip: IpAddr) -> bool {
    !matches!(ip, IpAddr::V6(value) if value.to_ipv4_mapped().is_some())
}

fn put_ip(out: &mut Vec<u8>, ip: IpAddr) {
    match ip {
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

    fn ip(&mut self) -> Result<IpAddr> {
        match self.byte()? {
            4 => Ok(IpAddr::V4(Ipv4Addr::from(self.array::<4>()?))),
            6 => {
                let raw = Ipv6Addr::from(self.array::<16>()?);
                if !valid_ip(IpAddr::V6(raw)) {
                    return Err(DecodeError::InvalidValue {
                        field: "peering service address",
                        reason: "non-canonical IPv6 address",
                    }
                    .into());
                }
                Ok(IpAddr::V6(raw))
            }
            _ => Err(DecodeError::InvalidValue {
                field: "peering service address",
                reason: "unknown address family",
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

    fn relation() -> PeeringRelationId {
        PeeringRelationId::from_bytes([4; 32]).unwrap()
    }

    #[test]
    fn signed_requests_roundtrip_and_reject_forgery() {
        let identity = Identity::generate().unwrap();
        let intent = AccessIntent {
            source_address: "10.1.0.1".parse().unwrap(),
            target: [9; 32],
            target_address: "10.2.0.1".parse().unwrap(),
            protocol: 6,
            source_port: 30000,
            destination_port: 443,
        };
        let request = PeeringServiceRequest::access(&identity, relation(), &intent).unwrap();
        let encoded = request.encode().unwrap();
        let decoded = PeeringServiceRequest::decode(&encoded).unwrap();
        assert_eq!(decoded.requester, identity.id());
        assert_eq!(decoded.kind, PeeringServiceKind::AccessCredential);
        assert_eq!(decoded.access_intent().unwrap(), intent);
        let mut forged = encoded.clone();
        let last = forged.len() - 1;
        forged[last] ^= 1;
        assert!(PeeringServiceRequest::decode(&forged).is_err());

        let relay = RelayIntent {
            provider: [7; 32],
            holder_public: [8; 32],
            holder_noise: [9; 32],
        };
        let request = PeeringServiceRequest::relay(&identity, relation(), &relay).unwrap();
        assert_eq!(
            PeeringServiceRequest::decode(&request.encode().unwrap())
                .unwrap()
                .relay_intent()
                .unwrap(),
            relay
        );
        let directory = DirectoryIntent {
            fields: 3,
            list: true,
            target: Some([6; 32]),
        };
        let request = PeeringServiceRequest::directory(&identity, relation(), &directory).unwrap();
        assert_eq!(
            PeeringServiceRequest::decode(&request.encode().unwrap())
                .unwrap()
                .directory_intent()
                .unwrap(),
            directory
        );
    }

    #[test]
    fn responses_roundtrip_with_endpoint_and_status() {
        let response = PeeringServiceResponse::ok(
            PeeringServiceKind::DirectoryQuery,
            vec![1, 2, 3],
            vec!["10.1.0.2:4000".parse().unwrap(), "[2001:db8::2]:4001".parse().unwrap()],
        )
        .unwrap()
        .with_rendezvous(Some(PeeringServiceRendezvous {
            endpoint: "10.1.0.9:9000".parse().unwrap(),
            key: [9; 32],
        }))
        .unwrap();
        let decoded = PeeringServiceResponse::decode(&response.encode().unwrap()).unwrap();
        assert_eq!(decoded, response);
        let error = PeeringServiceResponse::error(PeeringServiceKind::RelayCredential, PEERING_SERVICE_DENIED);
        assert_eq!(PeeringServiceResponse::decode(&error.encode().unwrap()).unwrap(), error);
    }
}
