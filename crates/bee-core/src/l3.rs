//! 主体类别、地址代次与最小 L3 授权证明。
//!
//! 这里只依赖独立配置的信任根/显式受权签发者，不读取成员表、Guest Grant
//! 或治理副本。Guest 可以仅凭自己的身份公钥和签发方给出的证明获得 L3
//! 授权；TCP `GuestGrant` 仍然只是服务能力，不能被解释为 L3 通行证。

use crate::identity::{Identity, node_id, verify_signature};
use crate::{DecodeError, Error, NetworkId, Result, RpcFailure};
use bee_wire::l3 as wire;
use std::net::IpAddr;

pub use bee_wire::l3::{
    PROTOCOL_ANY, PROTOCOL_ICMP, PROTOCOL_ICMPV6, PROTOCOL_TCP, PROTOCOL_UDP, PortRange, SubjectKind,
};

/// 与 `peering::authorization` 的访问凭据保持同一短租约上限。
pub const MAX_TTL_SECS: u64 = wire::MAX_TTL_SECS;
pub const MAX_TRUST_ROOTS: usize = 4;
pub const MAX_TRUST_ISSUERS: usize = 256;

/// GuestID 的唯一派生入口；`service::grant::guest_id` 只重导出本函数。
pub fn guest_id(network: NetworkId, guest_public: &[u8; 32]) -> [u8; 32] {
    let mut hash = blake3::Hasher::new();
    hash.update(b"mesh-guest-id-v1\0");
    hash.update(&network);
    hash.update(guest_public);
    *hash.finalize().as_bytes()
}

/// 同一对内网端点共享会话时使用的流表作用域；不依赖成员表或拓扑。
pub fn flow_context(network: NetworkId, first: [u8; 32], second: [u8; 32]) -> [u8; 32] {
    let (low, high) = if first <= second {
        (first, second)
    } else {
        (second, first)
    };
    let mut hash = blake3::Hasher::new();
    hash.update(b"mesh-l3-flow-scope-v1\0");
    hash.update(&network);
    hash.update(&low);
    hash.update(&high);
    *hash.finalize().as_bytes()
}

fn wire_error(error: wire::L3Error) -> Error {
    let reason = match error {
        wire::L3Error::Length => "invalid length",
        wire::L3Error::Magic => "invalid magic",
        wire::L3Error::Version => "unsupported version",
        wire::L3Error::SubjectKind => "unknown subject kind",
        wire::L3Error::Invalid(reason) => reason,
    };
    Error::Decode(DecodeError::InvalidValue {
        field: "L3 proof",
        reason,
    })
}

fn denied() -> Error {
    Error::Rpc(RpcFailure::NotAuthorized)
}

fn invalid(field: &'static str, reason: &'static str) -> Error {
    Error::Decode(DecodeError::InvalidValue { field, reason })
}

/// 真实主体：Member 使用 NodeID，Guest 使用网络绑定的 GuestID。
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SubjectIdentity {
    kind: SubjectKind,
    public: [u8; 32],
    id: [u8; 32],
}

impl SubjectIdentity {
    pub fn member(public: [u8; 32]) -> Result<Self> {
        if public == [0; 32] {
            return Err(Error::Decode(DecodeError::ZeroField {
                field: "subject public key",
            }));
        }
        Ok(Self {
            kind: SubjectKind::Member,
            public,
            id: node_id(&public),
        })
    }

    pub fn guest(network: NetworkId, public: [u8; 32]) -> Result<Self> {
        if network == [0; 6] {
            return Err(Error::Decode(DecodeError::ZeroField { field: "network" }));
        }
        if public == [0; 32] {
            return Err(Error::Decode(DecodeError::ZeroField {
                field: "subject public key",
            }));
        }
        Ok(Self {
            kind: SubjectKind::Guest,
            public,
            id: guest_id(network, &public),
        })
    }

    pub fn validate(&self, network: NetworkId) -> Result<()> {
        if network == [0; 6] {
            return Err(Error::Decode(DecodeError::ZeroField { field: "network" }));
        }
        if self.public == [0; 32] || self.id == [0; 32] {
            return Err(Error::Decode(DecodeError::ZeroField { field: "subject" }));
        }
        let expected = match self.kind {
            SubjectKind::Member => node_id(&self.public),
            SubjectKind::Guest => guest_id(network, &self.public),
        };
        if self.id != expected {
            return Err(invalid("subject id", "does not match public key, class and network"));
        }
        Ok(())
    }

    pub const fn kind(&self) -> SubjectKind {
        self.kind
    }

    pub const fn public(&self) -> [u8; 32] {
        self.public
    }

    pub const fn id(&self) -> [u8; 32] {
        self.id
    }

    fn from_wire(network: NetworkId, endpoint: &wire::Endpoint) -> Result<Self> {
        let subject = Self {
            kind: endpoint.kind,
            public: endpoint.public,
            id: endpoint.id,
        };
        subject.validate(network)?;
        Ok(subject)
    }
}

/// 一份地址代次声明；地址本身不作为身份，必须与主体类别和当前证明绑定。
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AddressGeneration {
    address: IpAddr,
    generation: u64,
    policy_epoch: u64,
}

impl AddressGeneration {
    pub fn new(address: IpAddr, generation: u64, policy_epoch: u64) -> Result<Self> {
        let value = Self {
            address,
            generation,
            policy_epoch,
        };
        value.validate()?;
        Ok(value)
    }

    pub fn validate(&self) -> Result<()> {
        if self.generation == 0 {
            return Err(Error::Decode(DecodeError::ZeroField {
                field: "address generation",
            }));
        }
        crate::ipam::validate_address(self.address)
    }

    pub const fn address(&self) -> IpAddr {
        self.address
    }

    pub const fn generation(&self) -> u64 {
        self.generation
    }

    pub const fn policy_epoch(&self) -> u64 {
        self.policy_epoch
    }
}

/// 证明中的一端：Ed25519 主体、会话 Noise 静态公钥和固定/租约地址代次。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct L3Endpoint {
    subject: SubjectIdentity,
    noise: [u8; 32],
    address: AddressGeneration,
}

impl L3Endpoint {
    pub fn new(subject: SubjectIdentity, noise: [u8; 32], address: AddressGeneration) -> Result<Self> {
        if noise == [0; 32] {
            return Err(Error::Decode(DecodeError::ZeroField {
                field: "endpoint noise key",
            }));
        }
        address.validate()?;
        Ok(Self {
            subject,
            noise,
            address,
        })
    }

    /// 从本机真实身份同时取得公钥与 Noise 静态公钥，避免调用方传入不一致的半份材料。
    pub fn from_identity(identity: &Identity, subject: SubjectIdentity, address: AddressGeneration) -> Result<Self> {
        if subject.public() != identity.public() {
            return Err(invalid("endpoint subject", "does not match signer identity"));
        }
        Self::new(subject, identity.noise_public(), address)
    }

    pub const fn subject(&self) -> SubjectIdentity {
        self.subject
    }

    pub const fn noise(&self) -> [u8; 32] {
        self.noise
    }

    pub const fn address(&self) -> AddressGeneration {
        self.address
    }

    pub(crate) fn validate(&self, network: NetworkId) -> Result<()> {
        self.subject.validate(network)?;
        if self.noise == [0; 32] {
            return Err(Error::Decode(DecodeError::ZeroField {
                field: "endpoint noise key",
            }));
        }
        self.address.validate()
    }

    fn to_wire(self) -> wire::Endpoint {
        wire::Endpoint {
            kind: self.subject.kind(),
            public: self.subject.public(),
            id: self.subject.id(),
            noise: self.noise,
            address: self.address.address(),
            generation: self.address.generation(),
            policy_epoch: self.address.policy_epoch(),
        }
    }

    fn from_wire(network: NetworkId, endpoint: &wire::Endpoint) -> Result<Self> {
        let subject = SubjectIdentity::from_wire(network, endpoint)?;
        let address = AddressGeneration::new(endpoint.address, endpoint.generation, endpoint.policy_epoch)?;
        Self::new(subject, endpoint.noise, address)
    }
}

/// 管理工具签发最小证明所需的全部输入；验证只通过 [`L3Trust::verify`] 完成。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct L3IssueRequest {
    pub network: NetworkId,
    pub initiator: L3Endpoint,
    pub target: L3Endpoint,
    pub protocol: u8,
    pub source_ports: PortRange,
    pub destination_ports: PortRange,
    pub authorization: [u8; 32],
    pub generation: u64,
    pub policy_version: u64,
    pub not_before: u64,
    pub expires: u64,
}

fn validate_record_fields(
    network: NetworkId,
    initiator: &L3Endpoint,
    target: &L3Endpoint,
    issuer: [u8; 32],
    record: &wire::Record,
) -> Result<()> {
    if network == [0; 6] {
        return Err(Error::Decode(DecodeError::ZeroField { field: "network" }));
    }
    if issuer == [0; 32] {
        return Err(Error::Decode(DecodeError::ZeroField { field: "L3 issuer" }));
    }
    initiator.validate(network)?;
    target.validate(network)?;
    if initiator.subject() == target.subject()
        || initiator.subject().public() == target.subject().public()
        || initiator.subject().id() == target.subject().id()
        || initiator.address().address() == target.address().address()
    {
        return Err(invalid("L3 endpoints", "must identify distinct subjects and addresses"));
    }
    if issuer == initiator.subject().public() || issuer == target.subject().public() {
        return Err(invalid("L3 issuer", "must differ from endpoints"));
    }
    if record.authorization == [0; 32] {
        return Err(Error::Decode(DecodeError::ZeroField {
            field: "L3 authorization",
        }));
    }
    if record.generation == 0 {
        return Err(Error::Decode(DecodeError::ZeroField {
            field: "L3 authorization generation",
        }));
    }
    if record.policy_version == 0 {
        return Err(Error::Decode(DecodeError::ZeroField {
            field: "L3 policy version",
        }));
    }
    if record.expires <= record.not_before
        || record.expires == u64::MAX
        || record.expires - record.not_before > MAX_TTL_SECS
    {
        return Err(invalid("L3 proof", "invalid validity window"));
    }
    record.validate().map_err(wire_error)
}

/// 向管理工具暴露的唯一签发入口：校验后签名并返回可投递的 `L3P1` 字节。
pub fn issue(issuer: &Identity, request: &L3IssueRequest) -> Result<Vec<u8>> {
    let mut record = wire::Record {
        network: request.network,
        initiator: request.initiator.to_wire(),
        target: request.target.to_wire(),
        protocol: request.protocol,
        source_ports: request.source_ports,
        destination_ports: request.destination_ports,
        authorization: request.authorization,
        generation: request.generation,
        policy_version: request.policy_version,
        not_before: request.not_before,
        expires: request.expires,
        issuer: issuer.public(),
        signature: [0; 64],
    };
    validate_record_fields(
        request.network,
        &request.initiator,
        &request.target,
        issuer.public(),
        &record,
    )?;
    let input = record.signing_input().map_err(wire_error)?;
    record.signature = issuer.sign(&input);
    let encoded = record.encode().map_err(wire_error)?;
    Ok(Vec::from(encoded))
}

/// 独立固定的接收侧信任配置：网络根或显式受权的签发公钥。
#[derive(Clone, Debug)]
pub struct L3Trust {
    network: NetworkId,
    roots: Vec<[u8; 32]>,
    issuers: Vec<[u8; 32]>,
}

impl L3Trust {
    pub fn new(network: NetworkId, roots: Vec<[u8; 32]>, issuers: Vec<[u8; 32]>) -> Result<Self> {
        if network == [0; 6] {
            return Err(Error::Decode(DecodeError::ZeroField { field: "network" }));
        }
        if roots.len() > MAX_TRUST_ROOTS {
            return Err(Error::Decode(DecodeError::InvalidValue {
                field: "L3 trust roots",
                reason: "at most four configured roots",
            }));
        }
        if issuers.len() > MAX_TRUST_ISSUERS {
            return Err(Error::Decode(DecodeError::InvalidValue {
                field: "L3 trust issuers",
                reason: "too many configured issuers",
            }));
        }
        if roots.is_empty() && issuers.is_empty() {
            return Err(Error::Decode(DecodeError::InvalidValue {
                field: "L3 trust",
                reason: "at least one configured root or issuer is required",
            }));
        }
        if roots.iter().chain(&issuers).any(|key| *key == [0; 32]) {
            return Err(Error::Decode(DecodeError::ZeroField {
                field: "L3 trust public key",
            }));
        }
        Ok(Self {
            network,
            roots,
            issuers,
        })
    }

    pub const fn network(&self) -> NetworkId {
        self.network
    }

    /// 独立信任配置是否授权该签发公钥；响应验签前必须先核对。
    pub fn authorizes(&self, public: &[u8; 32]) -> bool {
        self.roots.contains(public) || self.issuers.contains(public)
    }

    /// 唯一验证入口：解码、核对独立信任根、时间、身份派生、地址代次、角色边界和签名。
    pub fn verify(&self, bytes: &[u8], wall: u64) -> Result<VerifiedL3Proof> {
        let record = wire::Record::decode(bytes).map_err(wire_error)?;
        if record.network != self.network {
            return Err(denied());
        }
        if !self.authorizes(&record.issuer) {
            return Err(denied());
        }
        if record.not_before > wall || wall >= record.expires {
            return Err(denied());
        }
        let initiator = L3Endpoint::from_wire(self.network, &record.initiator)?;
        let target = L3Endpoint::from_wire(self.network, &record.target)?;
        validate_record_fields(record.network, &initiator, &target, record.issuer, &record)?;
        let input = record.signing_input().map_err(wire_error)?;
        verify_signature(&record.issuer, &input, &record.signature).map_err(|_| denied())?;
        Ok(VerifiedL3Proof {
            network: record.network,
            initiator,
            target,
            protocol: record.protocol,
            source_ports: record.source_ports,
            destination_ports: record.destination_ports,
            authorization: record.authorization,
            generation: record.generation,
            policy_version: record.policy_version,
            not_before: record.not_before,
            expires: record.expires,
            issuer: record.issuer,
        })
    }
}

/// 一次已证明流的匹配输入，避免把五元组和主体拆成过多裸参数。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct L3Flow {
    pub initiator_public: [u8; 32],
    pub target_public: [u8; 32],
    pub source: IpAddr,
    pub destination: IpAddr,
    pub protocol: u8,
    pub source_port: u16,
    pub destination_port: u16,
}

/// 授权对象引用及其绑定流的输入。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct L3Authorization {
    pub network: NetworkId,
    pub initiator: SubjectIdentity,
    pub target: SubjectIdentity,
    pub source: IpAddr,
    pub destination: IpAddr,
    pub protocol: u8,
    pub source_ports: PortRange,
    pub destination_ports: PortRange,
}

/// 已经通过独立信任根验证的证明；结构体字段私有，不能从裸 wire 构造。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VerifiedL3Proof {
    network: NetworkId,
    initiator: L3Endpoint,
    target: L3Endpoint,
    protocol: u8,
    source_ports: PortRange,
    destination_ports: PortRange,
    authorization: [u8; 32],
    generation: u64,
    policy_version: u64,
    not_before: u64,
    expires: u64,
    issuer: [u8; 32],
}

impl VerifiedL3Proof {
    pub const fn network(&self) -> NetworkId {
        self.network
    }

    pub const fn initiator(&self) -> L3Endpoint {
        self.initiator
    }

    pub const fn target(&self) -> L3Endpoint {
        self.target
    }

    pub const fn protocol(&self) -> u8 {
        self.protocol
    }

    pub const fn source_ports(&self) -> PortRange {
        self.source_ports
    }

    pub const fn destination_ports(&self) -> PortRange {
        self.destination_ports
    }

    pub const fn authorization(&self) -> [u8; 32] {
        self.authorization
    }

    pub const fn generation(&self) -> u64 {
        self.generation
    }

    pub const fn policy_version(&self) -> u64 {
        self.policy_version
    }

    pub const fn not_before(&self) -> u64 {
        self.not_before
    }

    pub const fn expires(&self) -> u64 {
        self.expires
    }

    pub const fn issuer(&self) -> [u8; 32] {
        self.issuer
    }

    pub const fn is_current(&self, wall: u64) -> bool {
        self.not_before <= wall && wall < self.expires
    }

    /// 与现有 peering 撤销水位一致：同代次或更早代次一律拒绝。
    pub fn superseded_by(&self, generation: u64, policy_version: u64) -> bool {
        (self.generation, self.policy_version) <= (generation, policy_version)
    }

    /// 检查一次发起方向的流是否属于本证明；`PROTOCOL_ANY` 匹配该地址族上的任意协议。
    pub fn matches_flow(&self, flow: &L3Flow, wall: u64) -> bool {
        if !self.is_current(wall)
            || self.initiator.subject().public() != flow.initiator_public
            || self.target.subject().public() != flow.target_public
            || self.initiator.address().address() != flow.source
            || self.target.address().address() != flow.destination
        {
            return false;
        }
        let protocol_matches = match (self.protocol, flow.source.is_ipv4()) {
            (PROTOCOL_ANY, true) => matches!(flow.protocol, PROTOCOL_TCP | PROTOCOL_UDP | PROTOCOL_ICMP),
            (PROTOCOL_ANY, false) => matches!(flow.protocol, PROTOCOL_TCP | PROTOCOL_UDP | PROTOCOL_ICMPV6),
            (expected, _) => expected == flow.protocol,
        };
        let ports_match = match flow.protocol {
            PROTOCOL_TCP | PROTOCOL_UDP => {
                self.source_ports.contains(flow.source_port) && self.destination_ports.contains(flow.destination_port)
            }
            _ => self.source_ports == PortRange::ANY && self.destination_ports == PortRange::ANY,
        };
        protocol_matches && ports_match
    }
}

/// 一次 L3 流授权的稳定引用；同一对被授权流在续期时保持不变，
/// 端口、协议、地址或主体变化会产生不同的撤销水位域。
pub fn authorization_ref(parts: &L3Authorization) -> [u8; 32] {
    let mut hash = blake3::Hasher::new();
    hash.update(b"mesh-l3-authorization-v1\0");
    hash.update(&parts.network);
    hash.update(&parts.initiator.id());
    hash.update(&parts.target.id());
    hash.update(&address_tag(parts.source));
    hash.update(&address_tag(parts.destination));
    hash.update(&[parts.protocol]);
    for port in [parts.source_ports, parts.destination_ports] {
        hash.update(&port.start.to_be_bytes());
        hash.update(&port.end.to_be_bytes());
    }
    *hash.finalize().as_bytes()
}

fn address_tag(address: IpAddr) -> [u8; 17] {
    let mut out = [0; 17];
    match address {
        IpAddr::V4(v4) => {
            out[0] = 4;
            out[13..].copy_from_slice(&v4.octets());
        }
        IpAddr::V6(v6) => {
            out[0] = 6;
            out[1..].copy_from_slice(&v6.octets());
        }
    }
    out
}
