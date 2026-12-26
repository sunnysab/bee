//! 主体类别、地址代次与数据包流授权证明。
//!
//! 这里只依赖独立配置的信任根/显式受权签发者，不读取成员表或治理副本。
//! Guest 可以仅凭自己的身份公钥和签发方给出的证明获得数据包流授权；历史
//! `GuestGrant` 仅保留治理事实还原，不能作为流授权通行证。

use crate::identity::{Identity, SubjectKind, guest_id, node_id, verify_signature};
use crate::{DecodeError, Error, NetworkId, Result, RpcFailure};
use bee_wire::authorization as wire;
use std::collections::BTreeMap;
use std::net::IpAddr;

pub use bee_wire::authorization::{
    PROTOCOL_ANY, PROTOCOL_ICMP, PROTOCOL_ICMPV6, PROTOCOL_TCP, PROTOCOL_UDP, PortRange,
};

/// 与 `peering::authorization` 的访问凭据保持同一短租约上限。
pub const MAX_TTL_SECS: u64 = wire::MAX_TTL_SECS;
pub const MAX_TRUST_ROOTS: usize = 4;
pub const MAX_TRUST_ISSUERS: usize = 256;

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

fn wire_error(error: wire::Error) -> Error {
    let reason = match error {
        wire::Error::Length => "invalid length",
        wire::Error::Magic => "invalid magic",
        wire::Error::Version => "unsupported version",
        wire::Error::SubjectKind => "unknown subject kind",
        wire::Error::Invalid(reason) => reason,
    };
    Error::Decode(DecodeError::InvalidValue {
        field: "authorization proof",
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
pub struct Endpoint {
    subject: SubjectIdentity,
    noise: [u8; 32],
    address: AddressGeneration,
}

impl Endpoint {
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

/// 管理工具签发最小证明所需的全部输入；验证只通过 [`Trust::verify`] 完成。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IssueRequest {
    pub network: NetworkId,
    pub initiator: Endpoint,
    pub target: Endpoint,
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
    initiator: &Endpoint,
    target: &Endpoint,
    issuer: [u8; 32],
    record: &wire::Record,
) -> Result<()> {
    if network == [0; 6] {
        return Err(Error::Decode(DecodeError::ZeroField { field: "network" }));
    }
    if issuer == [0; 32] {
        return Err(Error::Decode(DecodeError::ZeroField {
            field: "authorization issuer",
        }));
    }
    initiator.validate(network)?;
    target.validate(network)?;
    if initiator.subject() == target.subject()
        || initiator.subject().public() == target.subject().public()
        || initiator.subject().id() == target.subject().id()
        || initiator.address().address() == target.address().address()
    {
        return Err(invalid(
            "authorization endpoints",
            "must identify distinct subjects and addresses",
        ));
    }
    if issuer == initiator.subject().public() || issuer == target.subject().public() {
        return Err(invalid("authorization issuer", "must differ from endpoints"));
    }
    if record.authorization == [0; 32] {
        return Err(Error::Decode(DecodeError::ZeroField { field: "authorization" }));
    }
    if record.generation == 0 {
        return Err(Error::Decode(DecodeError::ZeroField {
            field: "authorization generation",
        }));
    }
    if record.policy_version == 0 {
        return Err(Error::Decode(DecodeError::ZeroField {
            field: "policy version",
        }));
    }
    if record.expires <= record.not_before
        || record.expires == u64::MAX
        || record.expires - record.not_before > MAX_TTL_SECS
    {
        return Err(invalid("authorization proof", "invalid validity window"));
    }
    record.validate().map_err(wire_error)
}

/// 向管理工具暴露的唯一签发入口：校验后签名并返回可投递的 `L3P1` 字节。
pub fn issue(issuer: &Identity, request: &IssueRequest) -> Result<Vec<u8>> {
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
pub struct Trust {
    network: NetworkId,
    roots: Vec<[u8; 32]>,
    issuers: Vec<[u8; 32]>,
}

impl Trust {
    pub fn new(network: NetworkId, roots: Vec<[u8; 32]>, issuers: Vec<[u8; 32]>) -> Result<Self> {
        if network == [0; 6] {
            return Err(Error::Decode(DecodeError::ZeroField { field: "network" }));
        }
        if roots.len() > MAX_TRUST_ROOTS {
            return Err(Error::Decode(DecodeError::InvalidValue {
                field: "trust roots",
                reason: "at most four configured roots",
            }));
        }
        if issuers.len() > MAX_TRUST_ISSUERS {
            return Err(Error::Decode(DecodeError::InvalidValue {
                field: "trust issuers",
                reason: "too many configured issuers",
            }));
        }
        if roots.is_empty() && issuers.is_empty() {
            return Err(Error::Decode(DecodeError::InvalidValue {
                field: "trust",
                reason: "at least one configured root or issuer is required",
            }));
        }
        if roots.iter().chain(&issuers).any(|key| *key == [0; 32]) {
            return Err(Error::Decode(DecodeError::ZeroField {
                field: "trust public key",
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
    pub fn verify(&self, bytes: &[u8], wall: u64) -> Result<VerifiedProof> {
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
        let initiator = Endpoint::from_wire(self.network, &record.initiator)?;
        let target = Endpoint::from_wire(self.network, &record.target)?;
        validate_record_fields(record.network, &initiator, &target, record.issuer, &record)?;
        let input = record.signing_input().map_err(wire_error)?;
        verify_signature(&record.issuer, &input, &record.signature).map_err(|_| denied())?;
        Ok(VerifiedProof {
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
pub struct Flow {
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
pub struct FlowScope {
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
pub struct VerifiedProof {
    network: NetworkId,
    initiator: Endpoint,
    target: Endpoint,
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

impl VerifiedProof {
    pub const fn network(&self) -> NetworkId {
        self.network
    }

    pub const fn initiator(&self) -> Endpoint {
        self.initiator
    }

    pub const fn target(&self) -> Endpoint {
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

    /// 检查一次发起方向的流是否属于本证明；`PROTOCOL_ANY` 匹配该地址族上的任意协议。
    pub fn matches_flow(&self, flow: &Flow, wall: u64) -> bool {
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

/// 单条授权的证明版本记录。比较顺序固定为 `(generation, policy_version)` 的
/// 字典序：`generation` 优先，`policy_version` 只在同代次内比较。`revoked_through`
/// 是包含端点的撤销水位；同代次、更高 `policy_version` 的续期仍可进入，但必须重新
/// 通过证明签发与到期检查；`latest_seen` 记录已接受过的最高版本，用于拒绝旧版本
/// 下载或重放。两字段都只前进，不因证明到期而回退。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct ProofVersionState {
    latest_seen: (u64, u64),
    revoked_through: Option<(u64, u64)>,
    /// 该授权下已观察证明的最大有效期与撤销保留期的较大值；只有墙钟越过
    /// 此值后才允许回收，避免仍在有效期内的旧证明因表项消失而复活。
    retain_until: u64,
}

impl ProofVersionState {
    fn is_revoked(&self, revision: (u64, u64)) -> bool {
        self.revoked_through.is_some_and(|floor| revision <= floor)
    }

    fn rejects(&self, revision: (u64, u64)) -> bool {
        self.is_revoked(revision) || revision < self.latest_seen
    }

    fn admit(&mut self, revision: (u64, u64)) -> bool {
        if self.rejects(revision) {
            return false;
        }
        if revision > self.latest_seen {
            self.latest_seen = revision;
        }
        true
    }

    fn revoke(&mut self, revision: (u64, u64)) -> Result<()> {
        if let Some(floor) = self.revoked_through
            && revision < floor
        {
            return Err(Error::Invalid("PROOF_REVOCATION_REGRESSION"));
        }
        self.revoked_through = Some(revision);
        if revision > self.latest_seen {
            self.latest_seen = revision;
        }
        Ok(())
    }
}

/// 每条授权只占一个表项的有界版本表。表项在最大证明有效期与撤销保留期结束前
/// 不回收；容量满时只回收已过期项，仍不能容纳则拒绝新授权而不是驱逐仍需阻止
/// 的旧凭据。回收后旧证明已超过时间窗或保留窗，不会重新生效。
#[derive(Debug, Default)]
pub struct ProofVersions {
    entries: BTreeMap<[u8; 32], ProofVersionState>,
}

impl ProofVersions {
    pub fn new() -> Self {
        Self::default()
    }

    fn revision(proof: &VerifiedProof) -> (u64, u64) {
        (proof.generation(), proof.policy_version())
    }

    /// 只判断显式撤销水位；同版本续期仍需要调用方检查证明时间和到期不倒退。
    pub fn is_revoked(&self, proof: &VerifiedProof) -> bool {
        self.entries
            .get(&proof.authorization())
            .is_some_and(|state| state.is_revoked(Self::revision(proof)))
    }

    /// 统一拒绝判断：已被撤销或被同一授权已接受的更高版本超过时返回 true。
    pub fn rejects(&self, proof: &VerifiedProof) -> bool {
        self.entries
            .get(&proof.authorization())
            .is_some_and(|state| state.rejects(Self::revision(proof)))
    }

    /// 承认一次证明观察。同版本允许续期（到期必须由调用方保证不倒退）；
    /// 更高版本推进 `latest_seen`；被撤销或更旧版本一律拒绝。每次观察都把
    /// 保留期推进到至少 `wall + MAX_TTL_SECS`，覆盖尚未见过的同授权证明。
    pub fn admit(&mut self, proof: &VerifiedProof, wall: u64) -> bool {
        self.prune(wall);
        let revision = Self::revision(proof);
        let retain_until = proof.expires().max(wall.saturating_add(MAX_TTL_SECS));
        if let Some(state) = self.entries.get_mut(&proof.authorization()) {
            state.retain_until = state.retain_until.max(retain_until);
            return state.admit(revision);
        }
        if self.entries.len() >= MAX_PROOF_VERSIONS {
            return false;
        }
        self.entries.insert(
            proof.authorization(),
            ProofVersionState {
                latest_seen: revision,
                revoked_through: None,
                retain_until,
            },
        );
        true
    }

    /// 推进显式撤销水位；只允许前进。未知授权也会建立撤销记录，并保留至少一个
    /// 最大证明有效期，除非表满且无可回收项。
    pub fn revoke(&mut self, authorization: [u8; 32], generation: u64, policy_version: u64, wall: u64) -> Result<()> {
        if authorization == [0; 32] || generation == 0 {
            return Err(Error::Decode(DecodeError::ZeroField {
                field: "proof revocation",
            }));
        }
        self.prune(wall);
        let revision = (generation, policy_version);
        let retain_until = wall.saturating_add(MAX_TTL_SECS);
        if let Some(state) = self.entries.get_mut(&authorization) {
            state.retain_until = state.retain_until.max(retain_until);
            return state.revoke(revision);
        }
        if self.entries.len() >= MAX_PROOF_VERSIONS {
            return Err(Error::Rpc(RpcFailure::ResourceExhausted));
        }
        self.entries.insert(
            authorization,
            ProofVersionState {
                latest_seen: revision,
                revoked_through: Some(revision),
                retain_until,
            },
        );
        Ok(())
    }

    /// 只回收保留期已经结束的表项；仍可能验证的旧证明不会被遗忘。
    pub fn prune(&mut self, wall: u64) {
        self.entries.retain(|_, state| state.retain_until > wall);
    }
}

const MAX_PROOF_VERSIONS: usize = 16_384;

/// 一次数据包流授权的稳定引用；同一对被授权流在续期时保持不变，
/// 端口、协议、地址或主体变化会产生不同的撤销水位域。
pub fn authorization_ref(parts: &FlowScope) -> [u8; 32] {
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
