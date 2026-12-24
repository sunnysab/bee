//! 隐私中继的临时身份、注册、通道映射和隐私帧。
//!
//! 提供者只看到随机 `RelayID`、临时公钥和 `CircuitID`，看不到借用网络的真实
//! 成员 NodeID、虚拟地址或可读内层认证。双重标识都以提供者当前认证会话为边界。

use super::authorization::{DELEGATION_PURPOSE_RELAY, PeeringIssuerDelegation, PeeringRelationId};
use crate::identity::{self, Identity, NOISE};
use crate::{DecodeError, Error, NetworkId, NodeId, Result, RpcFailure, random};
use std::collections::BTreeMap;
use zeroize::Zeroizing;

const CREDENTIAL_MAGIC: &[u8; 4] = b"PRC1";
const REGISTRATION_MAGIC: &[u8; 4] = b"PRG1";
const FRAME_MAGIC: &[u8; 4] = b"PRF1";
const CREDENTIAL_DOMAIN: &[u8] = b"bee-privacy-relay-credential-v1\0";
const REGISTRATION_DOMAIN: &[u8] = b"bee-privacy-relay-registration-v1\0";

pub const RELAY_CREDENTIAL_MAX_BYTES: usize = 512;
pub const RELAY_CREDENTIAL_MAX_TTL_SECS: u64 = 300;
pub const RELAY_REGISTRATION_MAX_BYTES: usize = RELAY_CREDENTIAL_MAX_BYTES + 32 + 64 + 7;
pub const RELAY_FRAME_MAX_BYTES: usize = 4 + 1 + 4 + 8 + 2048;
pub const RELAY_FRAME_MAX_PAYLOAD: usize = 2048;
pub const RELAY_REGISTRY_MAX: usize = 1024;
pub const RELAY_SESSION_MAX: usize = 4096;
pub const RELAY_CHANNEL_MAX: usize = 1024;

/// 会合或注册用的随机临时标识，不等于长期 NodeID，也不从长期身份派生。
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RelayId([u8; 16]);

impl RelayId {
    pub fn random() -> Result<Self> {
        let value = random::<16>()?;
        Self::from_bytes(value)
    }

    pub fn from_bytes(bytes: [u8; 16]) -> Result<Self> {
        if bytes.iter().all(|byte| *byte == 0) {
            return Err(DecodeError::ZeroField { field: "relay id" }.into());
        }
        Ok(Self(bytes))
    }

    pub const fn bytes(self) -> [u8; 16] {
        self.0
    }
}

/// 某一侧相邻会话内的局部通道编号；不跨会话、代次或重连继承。
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CircuitId(u32);

impl CircuitId {
    pub fn new(value: u32) -> Result<Self> {
        if value == 0 {
            return Err(DecodeError::ZeroField { field: "circuit id" }.into());
        }
        Ok(Self(value))
    }

    pub const fn get(self) -> u32 {
        self.0
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RelaySessionKey {
    pub session: [u8; 16],
    pub generation: u32,
}

impl RelaySessionKey {
    pub fn new(session: [u8; 16], generation: u32) -> Result<Self> {
        if session == [0; 16] || generation == 0 {
            return Err(DecodeError::InvalidValue {
                field: "relay session",
                reason: "session and generation must be nonzero",
            }
            .into());
        }
        Ok(Self { session, generation })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RelayEndpoint {
    pub session: RelaySessionKey,
    pub circuit: CircuitId,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct RelayCounters {
    pub forwarded_frames: u64,
    pub forwarded_bytes: u64,
    pub rejected_frames: u64,
    pub rejected_bytes: u64,
}

/// 借用侧为临时私钥取得的短期资格。绑定签发网络、关系、提供者和临时公钥。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RelayCredential {
    pub relation: PeeringRelationId,
    pub issuing_network: NetworkId,
    pub provider: NodeId,
    pub relay_id: RelayId,
    pub holder_public: [u8; 32],
    pub holder_noise: [u8; 32],
    pub generation: u64,
    pub policy_version: u64,
    pub max_circuits: u16,
    pub max_pending: u16,
    pub max_bytes_per_sec: u32,
    pub not_before: u64,
    pub expires: u64,
    pub issuer: [u8; 32],
    pub delegation: Option<PeeringIssuerDelegation>,
    pub signature: [u8; 64],
}

impl RelayCredential {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        relation: PeeringRelationId,
        issuing_network: NetworkId,
        provider: NodeId,
        holder: &Identity,
        generation: u64,
        policy_version: u64,
        max_circuits: u16,
        max_pending: u16,
        max_bytes_per_sec: u32,
        not_before: u64,
        expires: u64,
    ) -> Result<Self> {
        Self::new_public(
            relation,
            issuing_network,
            provider,
            holder.public(),
            holder.noise_public(),
            generation,
            policy_version,
            max_circuits,
            max_pending,
            max_bytes_per_sec,
            not_before,
            expires,
        )
    }

    /// 由本网签发服务为借用成员的临时身份签发凭据；只使用临时公钥，不接触临时私钥。
    #[allow(clippy::too_many_arguments)]
    pub fn new_public(
        relation: PeeringRelationId,
        issuing_network: NetworkId,
        provider: NodeId,
        holder_public: [u8; 32],
        holder_noise: [u8; 32],
        generation: u64,
        policy_version: u64,
        max_circuits: u16,
        max_pending: u16,
        max_bytes_per_sec: u32,
        not_before: u64,
        expires: u64,
    ) -> Result<Self> {
        let relay_id = RelayId::random()?;
        if provider == [0; 32]
            || issuing_network == [0; 6]
            || generation == 0
            || policy_version == 0
            || max_circuits == 0
            || max_bytes_per_sec == 0
            || expires <= not_before
            || expires.saturating_sub(not_before) > RELAY_CREDENTIAL_MAX_TTL_SECS
        {
            return Err(DecodeError::InvalidValue {
                field: "relay credential",
                reason: "invalid provider, network, version, quota or validity",
            }
            .into());
        }
        Ok(Self {
            relation,
            issuing_network,
            provider,
            relay_id,
            holder_public,
            holder_noise,
            generation,
            policy_version,
            max_circuits,
            max_pending,
            max_bytes_per_sec,
            not_before,
            expires,
            issuer: [0; 32],
            delegation: None,
            signature: [0; 64],
        })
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
        self.signature = issuer.sign(&signed(CREDENTIAL_DOMAIN, &self.body()));
        Ok(self)
    }

    fn body(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(300);
        out.extend(self.relation.bytes());
        out.extend(self.issuing_network);
        out.extend(self.provider);
        out.extend(self.relay_id.bytes());
        out.extend(self.holder_public);
        out.extend(self.holder_noise);
        out.extend(self.generation.to_be_bytes());
        out.extend(self.policy_version.to_be_bytes());
        out.extend(self.max_circuits.to_be_bytes());
        out.extend(self.max_pending.to_be_bytes());
        out.extend(self.max_bytes_per_sec.to_be_bytes());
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
        if self.provider == [0; 32]
            || self.issuing_network == [0; 6]
            || self.relation.bytes() == [0; 32]
            || self.generation == 0
            || self.policy_version == 0
            || self.max_circuits == 0
            || self.max_bytes_per_sec == 0
            || self.expires <= self.not_before
            || self.expires.saturating_sub(self.not_before) > RELAY_CREDENTIAL_MAX_TTL_SECS
            || self.issuer == [0; 32]
            || self.holder_public == [0; 32]
            || self.holder_noise == [0; 32]
        {
            return Err(DecodeError::InvalidValue {
                field: "relay credential",
                reason: "invalid identity, quota or validity fields",
            }
            .into());
        }
        let public = ed25519_dalek::VerifyingKey::from_bytes(&self.holder_public)
            .map_err(|_| Error::Rpc(RpcFailure::BadPublicKey))?;
        if public.is_weak() {
            return Err(Error::Rpc(RpcFailure::BadPublicKey));
        }
        if let Some(delegation) = &self.delegation
            && (delegation.relation != self.relation
                || delegation.network != self.issuing_network
                || delegation.issuer != self.issuer)
        {
            return Err(Error::Rpc(RpcFailure::PeeringIssuerNotDelegated));
        }
        Ok(())
    }

    pub fn encode(&self) -> Result<Vec<u8>> {
        self.validate()?;
        let body = self.body();
        if body.len() + 5 + 64 > RELAY_CREDENTIAL_MAX_BYTES {
            return Err(DecodeError::OutOfRange {
                field: "relay credential length",
                actual: (body.len() + 69) as u64,
            }
            .into());
        }
        let mut out = CREDENTIAL_MAGIC.to_vec();
        out.push(1);
        out.extend(body);
        out.extend(self.signature);
        Ok(out)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < 5 + 64 + 195 || bytes.len() > RELAY_CREDENTIAL_MAX_BYTES || &bytes[..4] != CREDENTIAL_MAGIC {
            return Err(DecodeError::InvalidLength {
                field: "relay credential",
                expected: RELAY_CREDENTIAL_MAX_BYTES,
                actual: bytes.len(),
            }
            .into());
        }
        if bytes[4] != 1 {
            return Err(DecodeError::UnsupportedVersion(bytes[4]).into());
        }
        let body_end = bytes.len() - 64;
        let signature = bytes[body_end..]
            .try_into()
            .expect("checked credential signature width");
        let mut r = Reader::new(&bytes[5..body_end]);
        let relation = PeeringRelationId::from_bytes(r.array()?)?;
        let issuing_network = r.array()?;
        let provider = r.array()?;
        let relay_id = RelayId::from_bytes(r.array()?)?;
        let holder_public = r.array()?;
        let holder_noise = r.array()?;
        let generation = r.u64()?;
        let policy_version = r.u64()?;
        let max_circuits = r.u16()?;
        let max_pending = r.u16()?;
        let max_bytes_per_sec = r.u32()?;
        let not_before = r.u64()?;
        let expires = r.u64()?;
        let issuer = r.array()?;
        let present = r.byte()?;
        let delegation = match present {
            0 => None,
            1 => Some(PeeringIssuerDelegation::decode(
                r.take(super::authorization::PEERING_ISSUER_DELEGATION_MAX_BYTES)?,
            )?),
            _ => {
                return Err(DecodeError::InvalidValue {
                    field: "relay credential",
                    reason: "delegation flag must be zero or one",
                }
                .into());
            }
        };
        r.done()?;
        let result = Self {
            relation,
            issuing_network,
            provider,
            relay_id,
            holder_public,
            holder_noise,
            generation,
            policy_version,
            max_circuits,
            max_pending,
            max_bytes_per_sec,
            not_before,
            expires,
            issuer,
            delegation,
            signature,
        };
        result.validate()?;
        Ok(result)
    }

    pub fn verify_for_provider(
        &self,
        root: [u8; 32],
        expected_network: NetworkId,
        expected_relation: PeeringRelationId,
        expected_provider: NodeId,
        now: u64,
    ) -> Result<()> {
        self.validate()?;
        if self.issuing_network != expected_network
            || self.relation != expected_relation
            || self.provider != expected_provider
            || !(self.not_before..self.expires).contains(&now)
        {
            return Err(Error::Rpc(RpcFailure::PeeringRelayDenied));
        }
        if self.issuer == root {
            // 根直接签发。
        } else {
            let delegation = self
                .delegation
                .as_ref()
                .ok_or(Error::Rpc(RpcFailure::PeeringIssuerNotDelegated))?;
            delegation.verify(root, expected_network, expected_relation, DELEGATION_PURPOSE_RELAY, now)?;
            if self.not_before < delegation.not_before || self.expires > delegation.expires {
                return Err(Error::Rpc(RpcFailure::PeeringDelegationExpired));
            }
        }
        identity::verify_signature(&self.issuer, &signed(CREDENTIAL_DOMAIN, &self.body()), &self.signature)
    }

    pub fn proof_input(&self, nonce: &[u8; 32]) -> Result<Vec<u8>> {
        let mut input = REGISTRATION_DOMAIN.to_vec();
        input.extend(self.relation.bytes());
        input.extend(self.provider);
        input.extend(self.relay_id.bytes());
        input.extend(self.holder_public);
        input.extend(self.holder_noise);
        input.extend(nonce);
        Ok(input)
    }

    pub fn prove(&self, holder: &Identity, nonce: &[u8; 32], now: u64) -> Result<[u8; 64]> {
        if holder.public() != self.holder_public
            || holder.noise_public() != self.holder_noise
            || !(self.not_before..self.expires).contains(&now)
        {
            return Err(Error::Rpc(RpcFailure::PeeringRelayDenied));
        }
        Ok(holder.sign(&self.proof_input(nonce)?))
    }

    pub fn verify_proof(&self, nonce: &[u8; 32], proof: &[u8; 64]) -> Result<()> {
        identity::verify_signature(&self.holder_public, &self.proof_input(nonce)?, proof)
    }

    pub fn digest(&self) -> Result<[u8; 32]> {
        Ok(*blake3::hash(&self.encode()?).as_bytes())
    }
}

/// 持钥证明和一次性挑战一起提交的注册请求。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RelayRegistration {
    pub credential: RelayCredential,
    pub nonce: [u8; 32],
    pub proof: [u8; 64],
}

impl RelayRegistration {
    pub fn encode(&self) -> Result<Vec<u8>> {
        let credential = self.credential.encode()?;
        if credential.len() > RELAY_CREDENTIAL_MAX_BYTES || self.nonce == [0; 32] {
            return Err(DecodeError::InvalidValue {
                field: "relay registration",
                reason: "credential too large or challenge is zero",
            }
            .into());
        }
        let mut out = REGISTRATION_MAGIC.to_vec();
        out.push(1);
        out.extend((credential.len() as u16).to_be_bytes());
        out.extend(credential);
        out.extend(self.nonce);
        out.extend(self.proof);
        Ok(out)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        const HEADER: usize = 4 + 1 + 2 + 32 + 64;
        if bytes.len() < HEADER || bytes.len() > RELAY_REGISTRATION_MAX_BYTES || &bytes[..4] != REGISTRATION_MAGIC {
            return Err(DecodeError::InvalidLength {
                field: "relay registration",
                expected: RELAY_REGISTRATION_MAX_BYTES,
                actual: bytes.len(),
            }
            .into());
        }
        if bytes[4] != 1 {
            return Err(DecodeError::UnsupportedVersion(bytes[4]).into());
        }
        let credential_len = u16::from_be_bytes([bytes[5], bytes[6]]) as usize;
        let end = 7usize
            .checked_add(credential_len)
            .and_then(|value| value.checked_add(96))
            .ok_or(DecodeError::UnexpectedEof { needed: usize::MAX })?;
        if credential_len == 0 || end != bytes.len() {
            return Err(DecodeError::InvalidValue {
                field: "relay registration",
                reason: "length does not match credential",
            }
            .into());
        }
        let credential = RelayCredential::decode(&bytes[7..7 + credential_len])?;
        let nonce: [u8; 32] = bytes[7 + credential_len..end - 64]
            .try_into()
            .expect("checked nonce width");
        if nonce == [0; 32] {
            return Err(DecodeError::ZeroField {
                field: "relay registration nonce",
            }
            .into());
        }
        let proof = bytes[end - 64..].try_into().expect("checked proof width");
        Ok(Self {
            credential,
            nonce,
            proof,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RegisteredRelay {
    pub relation: PeeringRelationId,
    pub relay_id: RelayId,
    pub holder_public: [u8; 32],
    pub holder_noise: [u8; 32],
    pub credential_digest: [u8; 32],
    pub generation: u64,
    pub policy_version: u64,
    pub max_circuits: u16,
    pub max_pending: u16,
    pub max_bytes_per_sec: u32,
    pub expires: u64,
}

/// 提供侧注册表只按临时标识索引，不保存借用网络成员身份或虚拟地址。
#[derive(Clone, Debug, Default)]
pub struct RelayRegistry {
    entries: BTreeMap<RelayId, RegisteredRelay>,
}

impl RelayRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn register(
        &mut self,
        registration: &RelayRegistration,
        root: [u8; 32],
        expected_network: NetworkId,
        expected_relation: PeeringRelationId,
        expected_provider: NodeId,
        now: u64,
    ) -> Result<RegisteredRelay> {
        registration.credential.verify_for_provider(
            root,
            expected_network,
            expected_relation,
            expected_provider,
            now,
        )?;
        registration
            .credential
            .verify_proof(&registration.nonce, &registration.proof)?;
        self.prune(now);
        let digest = registration.credential.digest()?;
        let entry = RegisteredRelay {
            relation: registration.credential.relation,
            relay_id: registration.credential.relay_id,
            holder_public: registration.credential.holder_public,
            holder_noise: registration.credential.holder_noise,
            credential_digest: digest,
            generation: registration.credential.generation,
            policy_version: registration.credential.policy_version,
            max_circuits: registration.credential.max_circuits,
            max_pending: registration.credential.max_pending,
            max_bytes_per_sec: registration.credential.max_bytes_per_sec,
            expires: registration.credential.expires,
        };
        if let Some(existing) = self.entries.get(&entry.relay_id) {
            if existing != &entry {
                return Err(Error::Rpc(RpcFailure::Conflict));
            }
            return Ok(entry);
        }
        if self.entries.len() >= RELAY_REGISTRY_MAX {
            return Err(Error::Rpc(RpcFailure::ResourceExhausted));
        }
        self.entries.insert(entry.relay_id, entry.clone());
        Ok(entry)
    }

    pub fn lookup(&self, relay_id: RelayId, now: u64) -> Option<&RegisteredRelay> {
        self.entries.get(&relay_id).filter(|entry| entry.expires > now)
    }

    pub fn prune(&mut self, now: u64) {
        self.entries.retain(|_, entry| entry.expires > now);
    }

    pub fn revoke_relation(&mut self, relation: PeeringRelationId) {
        self.entries.retain(|_, entry| entry.relation != relation);
    }

    pub fn revoke(&mut self, relay_id: RelayId) -> bool {
        self.entries.remove(&relay_id).is_some()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RelayQuota {
    pub max_channels: usize,
    pub max_pending: usize,
    pub max_queued_bytes: usize,
    pub max_bytes_per_window: u64,
    pub window_ms: u64,
}

impl Default for RelayQuota {
    fn default() -> Self {
        Self {
            max_channels: 64,
            max_pending: 16,
            max_queued_bytes: 64 * 1024,
            max_bytes_per_window: 256 * 1024,
            window_ms: 1_000,
        }
    }
}

impl RelayQuota {
    pub fn validate(&self) -> Result<()> {
        if self.max_channels == 0 || self.max_queued_bytes == 0 || self.max_bytes_per_window == 0 || self.window_ms == 0
        {
            return Err(DecodeError::InvalidValue {
                field: "relay quota",
                reason: "limits and window must be nonzero",
            }
            .into());
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RelaySession {
    pub key: RelaySessionKey,
    pub relay_id: RelayId,
    pub relation: PeeringRelationId,
    pub max_circuits: u16,
    pub max_pending: u16,
    pub max_bytes_per_sec: u32,
    pub expires: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Channel {
    relation: PeeringRelationId,
    left: RelayEndpoint,
    right: RelayEndpoint,
    expires: u64,
    bytes: u64,
    frames: u64,
    window_start: u64,
    window_bytes: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RelayForward {
    pub channel: u64,
    pub target: RelayEndpoint,
    pub relation: PeeringRelationId,
}

/// 提供者的双向局部通道表。每帧按入站会话、代次和局部编号查找唯一对侧；
/// 关闭通道同时移除两侧映射。表内不保存真实成员标识。
#[derive(Clone, Debug)]
pub struct RelayChannelTable {
    sessions: BTreeMap<RelaySessionKey, RelaySession>,
    channels: BTreeMap<u64, Channel>,
    by_endpoint: BTreeMap<RelayEndpoint, u64>,
    next_channel: u64,
    next_circuit: BTreeMap<RelaySessionKey, u32>,
    counters: RelayCounters,
}

impl Default for RelayChannelTable {
    fn default() -> Self {
        Self {
            sessions: BTreeMap::new(),
            channels: BTreeMap::new(),
            by_endpoint: BTreeMap::new(),
            next_channel: 1,
            next_circuit: BTreeMap::new(),
            counters: RelayCounters::default(),
        }
    }
}

impl RelayChannelTable {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn counters(&self) -> RelayCounters {
        self.counters
    }

    pub fn channel_count(&self) -> usize {
        self.channels.len()
    }

    pub fn session_count(&self) -> usize {
        self.sessions.len()
    }

    pub fn relation_channel_count(&self, relation: PeeringRelationId, now: u64) -> usize {
        self.channels
            .values()
            .filter(|channel| channel.relation == relation && channel.expires > now)
            .count()
    }

    pub fn register_session(&mut self, session: RelaySession, now: u64) -> Result<()> {
        if session.expires <= now {
            return Err(Error::Rpc(RpcFailure::PeeringSessionExpired));
        }
        self.prune(now);
        if self.sessions.len() >= RELAY_SESSION_MAX && !self.sessions.contains_key(&session.key) {
            return Err(Error::Rpc(RpcFailure::ResourceExhausted));
        }
        if let Some(existing) = self.sessions.get(&session.key)
            && (existing.relay_id != session.relay_id
                || existing.relation != session.relation
                || existing.expires > session.expires)
        {
            return Err(Error::Rpc(RpcFailure::Conflict));
        }
        self.sessions.insert(session.key, session);
        Ok(())
    }

    /// 由当前会话申请一个新的局部通道编号，不跨会话复用。
    pub fn allocate_circuit(&mut self, session: RelaySessionKey, now: u64) -> Result<CircuitId> {
        let Some(info) = self.sessions.get(&session) else {
            return Err(Error::Rpc(RpcFailure::PeeringNotReady));
        };
        if info.expires <= now {
            return Err(Error::Rpc(RpcFailure::PeeringSessionExpired));
        }
        let next = self.next_circuit.entry(session).or_insert(1);
        for _ in 0..=u32::MAX {
            let value = *next;
            *next = next.wrapping_add(1);
            if value == 0 {
                continue;
            }
            let endpoint = RelayEndpoint {
                session,
                circuit: CircuitId(value),
            };
            if !self.by_endpoint.contains_key(&endpoint) {
                return Ok(CircuitId(value));
            }
        }
        Err(Error::Rpc(RpcFailure::PeeringGenerationExhausted))
    }

    pub fn bind_channel(
        &mut self,
        relation: PeeringRelationId,
        left: RelayEndpoint,
        right: RelayEndpoint,
        expires: u64,
        now: u64,
        quota: &RelayQuota,
    ) -> Result<u64> {
        quota.validate()?;
        self.prune(now);
        if expires <= now || left == right {
            return Err(Error::Rpc(RpcFailure::PeeringRelayDenied));
        }
        if self.by_endpoint.contains_key(&left) || self.by_endpoint.contains_key(&right) {
            return Err(Error::Rpc(RpcFailure::Conflict));
        }
        if self.channels.len() >= quota.max_channels {
            self.counters.rejected_frames = self.counters.rejected_frames.saturating_add(1);
            return Err(Error::Rpc(RpcFailure::RateLimited));
        }
        let left_session = self
            .sessions
            .get(&left.session)
            .ok_or(Error::Rpc(RpcFailure::PeeringNotReady))?;
        let right_session = self
            .sessions
            .get(&right.session)
            .ok_or(Error::Rpc(RpcFailure::PeeringNotReady))?;
        if left_session.relation != relation
            || right_session.relation != relation
            || left_session.relay_id == right_session.relay_id
            || left_session.expires <= now
            || right_session.expires <= now
        {
            return Err(Error::Rpc(RpcFailure::PeeringRelayDenied));
        }
        let active = self
            .channels
            .values()
            .filter(|channel| channel.relation == relation && channel.expires > now)
            .count();
        let relation_limit = usize::from(left_session.max_circuits.min(right_session.max_circuits));
        if active >= relation_limit || active >= quota.max_channels {
            return Err(Error::Rpc(RpcFailure::RateLimited));
        }
        let id = self.next_channel;
        self.next_channel = self
            .next_channel
            .checked_add(1)
            .ok_or(Error::Rpc(RpcFailure::PeeringGenerationExhausted))?;
        let channel = Channel {
            relation,
            left,
            right,
            expires: expires.min(left_session.expires).min(right_session.expires),
            bytes: 0,
            frames: 0,
            window_start: now,
            window_bytes: 0,
        };
        self.by_endpoint.insert(left, id);
        self.by_endpoint.insert(right, id);
        self.channels.insert(id, channel);
        Ok(id)
    }

    pub fn forward(&mut self, from: RelayEndpoint, bytes: usize, now: u64, quota: &RelayQuota) -> Result<RelayForward> {
        quota.validate()?;
        self.prune(now);
        if bytes == 0 || bytes > RELAY_FRAME_MAX_BYTES || bytes > quota.max_queued_bytes {
            self.counters.rejected_frames = self.counters.rejected_frames.saturating_add(1);
            return Err(Error::Rpc(RpcFailure::InvalidArgument));
        }
        let Some(&id) = self.by_endpoint.get(&from) else {
            self.counters.rejected_frames = self.counters.rejected_frames.saturating_add(1);
            return Err(Error::Rpc(RpcFailure::PeeringRelayDenied));
        };
        let Some(channel) = self.channels.get_mut(&id) else {
            self.by_endpoint.remove(&from);
            self.counters.rejected_frames = self.counters.rejected_frames.saturating_add(1);
            return Err(Error::Rpc(RpcFailure::PeeringRelayDenied));
        };
        if channel.expires <= now {
            self.close_channel(id);
            self.counters.rejected_frames = self.counters.rejected_frames.saturating_add(1);
            return Err(Error::Rpc(RpcFailure::PeeringSessionExpired));
        }
        if now.saturating_sub(channel.window_start) >= quota.window_ms {
            channel.window_start = now;
            channel.window_bytes = 0;
        }
        if channel.window_bytes.saturating_add(bytes as u64) > quota.max_bytes_per_window {
            self.counters.rejected_frames = self.counters.rejected_frames.saturating_add(1);
            return Err(Error::Rpc(RpcFailure::RateLimited));
        }
        let left_session = self.sessions.get(&channel.left.session);
        let right_session = self.sessions.get(&channel.right.session);
        if left_session.is_none_or(|session| session.expires <= now)
            || right_session.is_none_or(|session| session.expires <= now)
        {
            self.close_channel(id);
            self.counters.rejected_frames = self.counters.rejected_frames.saturating_add(1);
            return Err(Error::Rpc(RpcFailure::PeeringSessionExpired));
        }
        let target = if from == channel.left {
            channel.right
        } else if from == channel.right {
            channel.left
        } else {
            return Err(Error::Rpc(RpcFailure::PeeringRelayDenied));
        };
        let relation = channel.relation;
        channel.bytes = channel.bytes.saturating_add(bytes as u64);
        channel.frames = channel.frames.saturating_add(1);
        channel.window_bytes = channel.window_bytes.saturating_add(bytes as u64);
        self.counters.forwarded_frames = self.counters.forwarded_frames.saturating_add(1);
        self.counters.forwarded_bytes = self.counters.forwarded_bytes.saturating_add(bytes as u64);
        Ok(RelayForward {
            channel: id,
            target,
            relation,
        })
    }

    pub fn close_channel(&mut self, id: u64) -> Option<RelayForward> {
        let channel = self.channels.remove(&id)?;
        self.by_endpoint.remove(&channel.left);
        self.by_endpoint.remove(&channel.right);
        Some(RelayForward {
            channel: id,
            target: channel.right,
            relation: channel.relation,
        })
    }

    pub fn close_endpoint(&mut self, endpoint: RelayEndpoint) -> bool {
        let Some(&id) = self.by_endpoint.get(&endpoint) else {
            return false;
        };
        self.close_channel(id).is_some()
    }

    /// 关闭本端入口对应的通道，并返回发送给对端的局部编号。
    pub fn close_local(&mut self, endpoint: RelayEndpoint) -> Option<RelayForward> {
        let id = *self.by_endpoint.get(&endpoint)?;
        let channel = self.channels.remove(&id)?;
        self.by_endpoint.remove(&channel.left);
        self.by_endpoint.remove(&channel.right);
        let target = if endpoint == channel.left {
            channel.right
        } else {
            channel.left
        };
        Some(RelayForward {
            channel: id,
            target,
            relation: channel.relation,
        })
    }

    pub fn revoke_session(&mut self, session: RelaySessionKey) -> usize {
        let channels: Vec<u64> = self
            .channels
            .iter()
            .filter(|(_, channel)| channel.left.session == session || channel.right.session == session)
            .map(|(id, _)| *id)
            .collect();
        for id in &channels {
            self.close_channel(*id);
        }
        self.sessions.remove(&session);
        self.next_circuit.remove(&session);
        channels.len()
    }

    pub fn revoke_relation(&mut self, relation: PeeringRelationId) -> usize {
        let channels: Vec<u64> = self
            .channels
            .iter()
            .filter(|(_, channel)| channel.relation == relation)
            .map(|(id, _)| *id)
            .collect();
        for id in &channels {
            self.close_channel(*id);
        }
        let sessions: Vec<RelaySessionKey> = self
            .sessions
            .iter()
            .filter(|(_, session)| session.relation == relation)
            .map(|(key, _)| *key)
            .collect();
        for key in sessions {
            self.sessions.remove(&key);
            self.next_circuit.remove(&key);
        }
        channels.len()
    }

    pub fn prune(&mut self, now: u64) {
        let expired: Vec<u64> = self
            .channels
            .iter()
            .filter(|(_, channel)| channel.expires <= now)
            .map(|(id, _)| *id)
            .collect();
        for id in expired {
            self.close_channel(id);
        }
        self.sessions.retain(|_, session| session.expires > now);
    }
}

const HANDSHAKE_PROLOGUE: &[u8] = b"bee-privacy-relay-noise-v1\0";
const PROVIDER_PROOF_DOMAIN: &[u8] = b"bee-privacy-relay-provider-proof-v1\0";
const HANDSHAKE_MESSAGE_MAX: usize = 1024;

fn handshake_prologue(
    relation: PeeringRelationId,
    relay_id: RelayId,
    provider: NodeId,
    credential_digest: &[u8; 32],
) -> Vec<u8> {
    let mut out = HANDSHAKE_PROLOGUE.to_vec();
    out.extend(relation.bytes());
    out.extend(relay_id.bytes());
    out.extend(provider);
    out.extend(credential_digest);
    out
}

fn provider_proof_input(
    prologue: &[u8],
    challenge: &[u8; 32],
    provider_public: &[u8; 32],
    provider_noise: &[u8; 32],
) -> Vec<u8> {
    let mut out = PROVIDER_PROOF_DOMAIN.to_vec();
    out.extend(prologue);
    out.extend(challenge);
    out.extend(provider_public);
    out.extend(provider_noise);
    out
}

/// 临时持有者与提供者之间的独立 Noise 握手。提供者看到临时公钥和 RelayID，
/// 不看到借用网络成员身份。握手完成后产出独立加密通道，实名动态会话不能替代。
pub struct PrivacyRelayHandshake {
    state: snow::HandshakeState,
    role: RelayHandshakeRole,
    relation: PeeringRelationId,
    relay_id: RelayId,
    provider: NodeId,
    holder_noise: [u8; 32],
    prologue: Vec<u8>,
    challenge: Option<[u8; 32]>,
    provider_keys: Option<([u8; 32], [u8; 32])>,
    wrote: bool,
    finished: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RelayHandshakeRole {
    Holder,
    Provider,
}

/// 独立隐私中继加密通道；密钥和计数器不来自实名成员会话。
pub struct PrivacyRelayTransport {
    state: snow::TransportState,
    binding: [u8; 32],
}

impl PrivacyRelayTransport {
    pub fn binding(&self) -> [u8; 32] {
        self.binding
    }

    pub fn seal(&mut self, plaintext: &[u8]) -> Result<Vec<u8>> {
        let mut out = vec![0u8; plaintext.len().saturating_add(64)];
        let n = self.state.write_message(plaintext, &mut out)?;
        out.truncate(n);
        Ok(out)
    }

    pub fn open(&mut self, ciphertext: &[u8]) -> Result<Vec<u8>> {
        let mut out = vec![0u8; ciphertext.len()];
        let n = self.state.read_message(ciphertext, &mut out)?;
        out.truncate(n);
        Ok(out)
    }
}

impl PrivacyRelayHandshake {
    pub fn holder(holder: &Identity, credential: &RelayCredential) -> Result<Self> {
        if holder.public() != credential.holder_public || holder.noise_public() != credential.holder_noise {
            return Err(Error::Rpc(RpcFailure::PeeringRelayDenied));
        }
        let credential_digest = credential.digest()?;
        let prologue = handshake_prologue(
            credential.relation,
            credential.relay_id,
            credential.provider,
            &credential_digest,
        );
        let state = snow::Builder::new(NOISE.parse()?)
            .local_private_key(holder.private())?
            .prologue(&prologue)?
            .build_initiator()?;
        Ok(Self {
            state,
            role: RelayHandshakeRole::Holder,
            relation: credential.relation,
            relay_id: credential.relay_id,
            provider: credential.provider,
            holder_noise: credential.holder_noise,
            prologue,
            challenge: Some(random()?),
            provider_keys: None,
            wrote: false,
            finished: false,
        })
    }

    pub fn provider(
        provider: &Identity,
        credential: &RelayCredential,
        root: [u8; 32],
        expected_network: NetworkId,
        expected_relation: PeeringRelationId,
        now: u64,
    ) -> Result<Self> {
        credential.verify_for_provider(root, expected_network, expected_relation, provider.id(), now)?;
        let credential_digest = credential.digest()?;
        let prologue = handshake_prologue(
            credential.relation,
            credential.relay_id,
            credential.provider,
            &credential_digest,
        );
        let state = snow::Builder::new(NOISE.parse()?)
            .local_private_key(provider.private())?
            .prologue(&prologue)?
            .build_responder()?;
        Ok(Self {
            state,
            role: RelayHandshakeRole::Provider,
            relation: credential.relation,
            relay_id: credential.relay_id,
            provider: credential.provider,
            holder_noise: credential.holder_noise,
            prologue,
            challenge: None,
            provider_keys: None,
            wrote: false,
            finished: false,
        })
    }

    pub fn write(&mut self, provider_identity: Option<&Identity>, now: u64) -> Result<Vec<u8>> {
        if self.finished {
            return Err(Error::Invalid("PRIVACY_RELAY_HANDSHAKE_FINISHED"));
        }
        let mut out = vec![0u8; HANDSHAKE_MESSAGE_MAX];
        match self.role {
            RelayHandshakeRole::Holder if !self.wrote => {
                let challenge = self.challenge.ok_or(Error::Invalid("PRIVACY_RELAY_HANDSHAKE_STATE"))?;
                let n = self.state.write_message(&challenge, &mut out)?;
                out.truncate(n);
                self.wrote = true;
                Ok(out)
            }
            RelayHandshakeRole::Holder => {
                if self.provider_keys.is_none() {
                    return Err(Error::Invalid("PRIVACY_RELAY_HANDSHAKE_STATE"));
                }
                let n = self.state.write_message(&[], &mut out)?;
                out.truncate(n);
                self.finished = true;
                Ok(out)
            }
            RelayHandshakeRole::Provider => {
                if self.wrote {
                    return Err(Error::Invalid("PRIVACY_RELAY_HANDSHAKE_STATE"));
                }
                let identity = provider_identity.ok_or(Error::Invalid("PRIVACY_RELAY_HANDSHAKE_STATE"))?;
                if identity.id() != self.provider || identity.noise_public() == [0; 32] {
                    return Err(Error::Rpc(RpcFailure::PeeringRelayDenied));
                }
                let challenge = self.challenge.ok_or(Error::Invalid("PRIVACY_RELAY_HANDSHAKE_STATE"))?;
                let provider_public = identity.public();
                let provider_noise = identity.noise_public();
                let signature = identity.sign(&provider_proof_input(
                    &self.prologue,
                    &challenge,
                    &provider_public,
                    &provider_noise,
                ));
                let mut payload = Vec::with_capacity(96);
                payload.extend(provider_public);
                payload.extend(signature);
                let n = self.state.write_message(&payload, &mut out)?;
                out.truncate(n);
                self.provider_keys = Some((provider_public, provider_noise));
                self.wrote = true;
                let _ = now;
                Ok(out)
            }
        }
    }

    pub fn read(&mut self, message: &[u8], now: u64) -> Result<()> {
        if message.len() > HANDSHAKE_MESSAGE_MAX {
            return Err(DecodeError::OutOfRange {
                field: "privacy relay handshake message",
                actual: message.len() as u64,
            }
            .into());
        }
        let mut out = vec![0u8; HANDSHAKE_MESSAGE_MAX];
        let n = self.state.read_message(message, &mut out)?;
        out.truncate(n);
        match self.role {
            RelayHandshakeRole::Holder => {
                if self.provider_keys.is_some() || n != 96 || !self.wrote {
                    return Err(Error::Invalid("PRIVACY_RELAY_HANDSHAKE_STATE"));
                }
                let provider_public: [u8; 32] = out[..32].try_into().expect("checked payload width");
                let signature: [u8; 64] = out[32..].try_into().expect("checked payload width");
                if identity::node_id(&provider_public) != self.provider {
                    return Err(Error::Rpc(RpcFailure::PeeringRelayDenied));
                }
                let challenge = self.challenge.ok_or(Error::Invalid("PRIVACY_RELAY_HANDSHAKE_STATE"))?;
                let remote_noise = self
                    .state
                    .get_remote_static()
                    .ok_or(Error::Rpc(RpcFailure::PeeringRelayDenied))?;
                let provider_noise: [u8; 32] = remote_noise.try_into().map_err(|_| RpcFailure::PeeringRelayDenied)?;
                identity::verify_signature(
                    &provider_public,
                    &provider_proof_input(&self.prologue, &challenge, &provider_public, &provider_noise),
                    &signature,
                )?;
                self.provider_keys = Some((provider_public, provider_noise));
            }
            RelayHandshakeRole::Provider => {
                if self.challenge.is_none() {
                    if n != 32 || self.wrote {
                        return Err(Error::Invalid("PRIVACY_RELAY_HANDSHAKE_STATE"));
                    }
                    self.challenge = Some(out.as_slice().try_into().expect("checked challenge width"));
                } else {
                    if n != 0 || !self.wrote {
                        return Err(Error::Invalid("PRIVACY_RELAY_HANDSHAKE_STATE"));
                    }
                    let remote_noise = self
                        .state
                        .get_remote_static()
                        .ok_or(Error::Rpc(RpcFailure::PeeringRelayDenied))?;
                    if remote_noise != self.holder_noise.as_slice() {
                        return Err(Error::Rpc(RpcFailure::PeeringRelayDenied));
                    }
                    self.finished = true;
                }
            }
        }
        let _ = now;
        Ok(())
    }

    pub fn finish(self) -> Result<PrivacyRelayTransport> {
        if !self.finished || !self.state.is_handshake_finished() {
            return Err(Error::Invalid("PRIVACY_RELAY_HANDSHAKE_INCOMPLETE"));
        }
        let binding = *blake3::hash(self.state.get_handshake_hash()).as_bytes();
        let state = self.state.into_transport_mode()?;
        Ok(PrivacyRelayTransport { state, binding })
    }

    pub fn relay_id(&self) -> RelayId {
        self.relay_id
    }

    pub fn relation(&self) -> PeeringRelationId {
        self.relation
    }
}

const HANDSHAKE_FRAME_MAGIC: &[u8; 4] = b"PRH1";
const TRANSPORT_FRAME_MAGIC: &[u8; 4] = b"PRT1";
const INNER_MAGIC: &[u8; 4] = b"PRI1";
pub const RELAY_HANDSHAKE_FRAME_MAX: usize = 4 + 16 + 2 + HANDSHAKE_MESSAGE_MAX;
pub const RELAY_TRANSPORT_FRAME_MAX: usize = 4 + 16 + 2 + RELAY_FRAME_MAX_BYTES + 32;
/// `PRT1` 帧头、Noise 标签与 `PRI1` `Data` 头的固定开销（不含内层 RLT1）。
pub const RELAY_TRANSPORT_OVERHEAD: usize = 22 + 16 + 9;

/// 未经实名 CONTROL 信封承载的临时身份中继握手帧；仅含随机 RelayID 和 Noise 消息。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PrivacyRelayHandshakeFrame {
    pub relay_id: RelayId,
    pub message: Vec<u8>,
}

impl PrivacyRelayHandshakeFrame {
    pub fn encode(&self) -> Result<Vec<u8>> {
        if self.message.is_empty() || self.message.len() > HANDSHAKE_MESSAGE_MAX {
            return Err(DecodeError::OutOfRange {
                field: "privacy relay handshake frame",
                actual: self.message.len() as u64,
            }
            .into());
        }
        let mut out = HANDSHAKE_FRAME_MAGIC.to_vec();
        out.extend(self.relay_id.bytes());
        out.extend((self.message.len() as u16).to_be_bytes());
        out.extend(&self.message);
        Ok(out)
    }

    pub fn is_frame(bytes: &[u8]) -> bool {
        bytes.starts_with(HANDSHAKE_FRAME_MAGIC)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < 4 + 16 + 2 || bytes.len() > RELAY_HANDSHAKE_FRAME_MAX || !Self::is_frame(bytes) {
            return Err(DecodeError::InvalidLength {
                field: "privacy relay handshake frame",
                expected: RELAY_HANDSHAKE_FRAME_MAX,
                actual: bytes.len(),
            }
            .into());
        }
        let relay_id = RelayId::from_bytes(bytes[4..20].try_into().expect("fixed relay id"))?;
        let len = u16::from_be_bytes(bytes[20..22].try_into().expect("fixed length")) as usize;
        if len == 0 || len > HANDSHAKE_MESSAGE_MAX || bytes.len() != 22 + len {
            return Err(DecodeError::OutOfRange {
                field: "privacy relay handshake frame length",
                actual: len as u64,
            }
            .into());
        }
        Ok(Self {
            relay_id,
            message: bytes[22..].to_vec(),
        })
    }
}

/// 临时身份 Noise 传输上的加密帧；提供者只按 RelayID 找到会话，不能看到长期身份。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PrivacyRelayTransportFrame {
    pub relay_id: RelayId,
    pub ciphertext: Vec<u8>,
}

impl PrivacyRelayTransportFrame {
    pub fn encode(&self) -> Result<Vec<u8>> {
        if self.ciphertext.is_empty() || self.ciphertext.len() > RELAY_FRAME_MAX_BYTES + 32 {
            return Err(DecodeError::OutOfRange {
                field: "privacy relay transport frame",
                actual: self.ciphertext.len() as u64,
            }
            .into());
        }
        let mut out = TRANSPORT_FRAME_MAGIC.to_vec();
        out.extend(self.relay_id.bytes());
        out.extend((self.ciphertext.len() as u16).to_be_bytes());
        out.extend(&self.ciphertext);
        Ok(out)
    }

    pub fn is_frame(bytes: &[u8]) -> bool {
        bytes.starts_with(TRANSPORT_FRAME_MAGIC)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < 4 + 16 + 2 || bytes.len() > RELAY_TRANSPORT_FRAME_MAX || !Self::is_frame(bytes) {
            return Err(DecodeError::InvalidLength {
                field: "privacy relay transport frame",
                expected: RELAY_TRANSPORT_FRAME_MAX,
                actual: bytes.len(),
            }
            .into());
        }
        let relay_id = RelayId::from_bytes(bytes[4..20].try_into().expect("fixed relay id"))?;
        let len = u16::from_be_bytes(bytes[20..22].try_into().expect("fixed length")) as usize;
        if len == 0 || bytes.len() != 22 + len {
            return Err(DecodeError::OutOfRange {
                field: "privacy relay transport frame length",
                actual: len as u64,
            }
            .into());
        }
        Ok(Self {
            relay_id,
            ciphertext: bytes[22..].to_vec(),
        })
    }
}

/// 临时传输内部的控制与转发消息。全部只引用 RelayID/CircuitID，不携带成员真实身份。
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RelayInner {
    Connect { target: RelayId },
    ConnectAsk { requester: RelayId },
    ConnectAccept { requester: RelayId, accept: bool },
    ConnectResult { accepted: bool, circuit: Option<CircuitId> },
    ChannelReady { peer: RelayId, circuit: CircuitId },
    Data { circuit: CircuitId, payload: Vec<u8> },
    Close { circuit: CircuitId },
}

impl RelayInner {
    pub fn encode(&self) -> Result<Vec<u8>> {
        let mut out = INNER_MAGIC.to_vec();
        match self {
            Self::Connect { target } => {
                out.push(1);
                out.extend(target.bytes());
            }
            Self::ConnectAsk { requester } => {
                out.push(2);
                out.extend(requester.bytes());
            }
            Self::ConnectAccept { requester, accept } => {
                out.push(3);
                out.extend(requester.bytes());
                out.push(u8::from(*accept));
            }
            Self::ConnectResult { accepted, circuit } => {
                out.push(4);
                out.push(u8::from(*accepted));
                out.extend(circuit.map_or(0, CircuitId::get).to_be_bytes());
            }
            Self::ChannelReady { peer, circuit } => {
                out.push(5);
                out.extend(peer.bytes());
                out.extend(circuit.get().to_be_bytes());
            }
            Self::Data { circuit, payload } => {
                if payload.is_empty() || payload.len() > RELAY_FRAME_MAX_PAYLOAD {
                    return Err(DecodeError::OutOfRange {
                        field: "privacy relay inner payload",
                        actual: payload.len() as u64,
                    }
                    .into());
                }
                out.push(6);
                out.extend(circuit.get().to_be_bytes());
                out.extend(payload);
            }
            Self::Close { circuit } => {
                out.push(7);
                out.extend(circuit.get().to_be_bytes());
            }
        }
        Ok(out)
    }

    pub fn is_inner(bytes: &[u8]) -> bool {
        bytes.starts_with(INNER_MAGIC)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < 5 || !Self::is_inner(bytes) {
            return Err(DecodeError::InvalidMagic {
                field: "privacy relay inner",
            }
            .into());
        }
        let kind = bytes[4];
        let body = &bytes[5..];
        let relay = |slice: &[u8]| -> Result<RelayId> {
            RelayId::from_bytes(slice.try_into().map_err(|_| DecodeError::InvalidLength {
                field: "privacy relay inner relay id",
                expected: 16,
                actual: slice.len(),
            })?)
        };
        match kind {
            1 if body.len() == 16 => Ok(Self::Connect { target: relay(body)? }),
            2 if body.len() == 16 => Ok(Self::ConnectAsk {
                requester: relay(body)?,
            }),
            3 if body.len() == 17 => Ok(Self::ConnectAccept {
                requester: relay(&body[..16])?,
                accept: match body[16] {
                    0 => false,
                    1 => true,
                    _ => {
                        return Err(DecodeError::InvalidValue {
                            field: "privacy relay inner accept",
                            reason: "flag must be zero or one",
                        }
                        .into());
                    }
                },
            }),
            4 if body.len() == 5 => {
                let circuit_raw = u32::from_be_bytes(body[1..5].try_into().expect("fixed width"));
                let circuit = match (body[0], circuit_raw) {
                    (0, 0) => None,
                    (1, value) if value != 0 => Some(CircuitId::new(value)?),
                    _ => {
                        return Err(DecodeError::InvalidValue {
                            field: "privacy relay connect result",
                            reason: "result flag and circuit must agree",
                        }
                        .into());
                    }
                };
                Ok(Self::ConnectResult {
                    accepted: body[0] == 1,
                    circuit,
                })
            }
            5 if body.len() == 20 => {
                let circuit = CircuitId::new(u32::from_be_bytes(body[16..20].try_into().expect("fixed width")))?;
                Ok(Self::ChannelReady {
                    peer: relay(&body[..16])?,
                    circuit,
                })
            }
            6 if body.len() > 4 => {
                let circuit = CircuitId::new(u32::from_be_bytes(body[..4].try_into().expect("fixed width")))?;
                let payload = body[4..].to_vec();
                if payload.len() > RELAY_FRAME_MAX_PAYLOAD {
                    return Err(DecodeError::OutOfRange {
                        field: "privacy relay inner payload",
                        actual: payload.len() as u64,
                    }
                    .into());
                }
                Ok(Self::Data { circuit, payload })
            }
            7 if body.len() == 4 => Ok(Self::Close {
                circuit: CircuitId::new(u32::from_be_bytes(body.try_into().expect("fixed width")))?,
            }),
            _ => Err(DecodeError::InvalidValue {
                field: "privacy relay inner",
                reason: "unknown kind, wrong body length, or zero circuit",
            }
            .into()),
        }
    }
}

/// 隐私中继外层帧只包含关系内通道编号、计数器和不透明字节，不携带真实成员 NodeID。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PrivacyRelayFrame {
    pub circuit: CircuitId,
    pub counter: u64,
    pub payload: Vec<u8>,
}

impl PrivacyRelayFrame {
    pub fn encode(&self) -> Result<Vec<u8>> {
        if self.payload.is_empty() || self.payload.len() > RELAY_FRAME_MAX_PAYLOAD {
            return Err(DecodeError::OutOfRange {
                field: "privacy relay frame payload",
                actual: self.payload.len() as u64,
            }
            .into());
        }
        let mut out = FRAME_MAGIC.to_vec();
        out.push(1);
        out.extend(self.circuit.get().to_be_bytes());
        out.extend(self.counter.to_be_bytes());
        out.extend(&self.payload);
        Ok(out)
    }

    pub fn is_frame(bytes: &[u8]) -> bool {
        bytes.starts_with(FRAME_MAGIC)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        const HEADER: usize = 4 + 1 + 4 + 8;
        if bytes.len() < HEADER + 1 || bytes.len() > RELAY_FRAME_MAX_BYTES || &bytes[..4] != FRAME_MAGIC {
            return Err(DecodeError::InvalidLength {
                field: "privacy relay frame",
                expected: RELAY_FRAME_MAX_BYTES,
                actual: bytes.len(),
            }
            .into());
        }
        if bytes[4] != 1 {
            return Err(DecodeError::UnsupportedVersion(bytes[4]).into());
        }
        let circuit = CircuitId::new(u32::from_be_bytes(bytes[5..9].try_into().expect("fixed width")))?;
        let counter = u64::from_be_bytes(bytes[9..17].try_into().expect("fixed width"));
        let payload = bytes[17..].to_vec();
        if payload.len() > RELAY_FRAME_MAX_PAYLOAD {
            return Err(DecodeError::OutOfRange {
                field: "privacy relay frame payload",
                actual: payload.len() as u64,
            }
            .into());
        }
        Ok(Self {
            circuit,
            counter,
            payload,
        })
    }
}

pub const RENDEZVOUS_MAX_BYTES: usize = 2048;
pub const RENDEZVOUS_STORE_CAPACITY: usize = 1024;
pub const RENDEZVOUS_STORE_BYTES: usize = 256 * 1024;
const RENDEZVOUS_DOMAIN: &[u8] = b"bee-privacy-relay-rendezvous-v1\0";

/// 借用网络内部会合记录的不透明索引，不对提供者暴露可关联的长期标识。
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RendezvousId([u8; 16]);

impl RendezvousId {
    pub fn random() -> Result<Self> {
        let value = random::<16>()?;
        Self::from_bytes(value)
    }

    pub fn from_bytes(bytes: [u8; 16]) -> Result<Self> {
        if bytes.iter().all(|byte| *byte == 0) {
            return Err(DecodeError::ZeroField { field: "rendezvous id" }.into());
        }
        Ok(Self(bytes))
    }

    pub const fn bytes(self) -> [u8; 16] {
        self.0
    }
}

/// 借用网络内部的会合加密密钥。不得交给提供者或写入长期日志。
pub struct RendezvousKey {
    #[cfg_attr(
        all(target_arch = "x86_64", target_os = "linux", target_env = "gnu"),
        allow(dead_code)
    )]
    raw: Zeroizing<[u8; 32]>,
    #[cfg(all(target_arch = "x86_64", target_os = "linux", target_env = "gnu"))]
    cipher: aws_lc_rs::aead::LessSafeKey,
}

impl RendezvousKey {
    pub fn generate() -> Result<Self> {
        Self::from_bytes(Zeroizing::new(random()?))
    }

    pub fn to_bytes(&self) -> Zeroizing<[u8; 32]> {
        Zeroizing::new(*self.raw)
    }

    pub fn from_slice(raw: &[u8; 32]) -> Result<Self> {
        Self::from_bytes(Zeroizing::new(*raw))
    }

    pub fn from_bytes(raw: Zeroizing<[u8; 32]>) -> Result<Self> {
        #[cfg(all(target_arch = "x86_64", target_os = "linux", target_env = "gnu"))]
        let cipher = {
            use aws_lc_rs::aead::{CHACHA20_POLY1305, LessSafeKey, UnboundKey};
            LessSafeKey::new(
                UnboundKey::new(&CHACHA20_POLY1305, &raw[..]).map_err(|_| Error::Invalid("AEAD_KEY_INIT"))?,
            )
        };
        Ok(Self {
            raw,
            #[cfg(all(target_arch = "x86_64", target_os = "linux", target_env = "gnu"))]
            cipher,
        })
    }

    fn aad(relation: PeeringRelationId, index: RendezvousId, expires: u64) -> Vec<u8> {
        let mut aad = RENDEZVOUS_DOMAIN.to_vec();
        aad.extend(relation.bytes());
        aad.extend(index.bytes());
        aad.extend(expires.to_be_bytes());
        aad
    }

    pub fn seal(
        &self,
        relation: PeeringRelationId,
        index: RendezvousId,
        expires: u64,
        plaintext: &[u8],
    ) -> Result<SealedRendezvous> {
        if plaintext.is_empty() || plaintext.len() > RENDEZVOUS_MAX_BYTES {
            return Err(Error::Rpc(RpcFailure::RequestTooLarge));
        }
        let nonce = random::<12>()?;
        let aad = Self::aad(relation, index, expires);
        self.encrypt(&nonce, &aad, plaintext)
            .map(|ciphertext| SealedRendezvous {
                index,
                nonce,
                ciphertext,
                expires,
            })
    }

    /// 由本网会合密钥和成员身份派生不透明索引，使同网成员无需另传随机索引即可查找位置。
    pub fn index_for(&self, relation: PeeringRelationId, member: NodeId) -> Result<RendezvousId> {
        use hmac::{Hmac, KeyInit, Mac};
        use sha2::Sha256;
        let mut mac = Hmac::<Sha256>::new_from_slice(&*self.raw).map_err(|_| Error::Invalid("RENDEZVOUS_INDEX_KEY"))?;
        mac.update(b"bee-privacy-relay-rendezvous-index-v1\0");
        mac.update(&relation.bytes());
        mac.update(&member);
        let digest = mac.finalize().into_bytes();
        let mut index = [0u8; 16];
        index.copy_from_slice(&digest[..16]);
        if index.iter().all(|byte| *byte == 0) {
            index[15] = 1;
        }
        RendezvousId::from_bytes(index)
    }

    pub fn open(&self, relation: PeeringRelationId, sealed: &SealedRendezvous, now: u64) -> Result<Vec<u8>> {
        if sealed.expires != u64::MAX && now >= sealed.expires {
            return Err(Error::Rpc(RpcFailure::PeeringSessionExpired));
        }
        self.decrypt(
            &sealed.nonce,
            &Self::aad(relation, sealed.index, sealed.expires),
            &sealed.ciphertext,
        )
    }

    #[cfg(all(target_arch = "x86_64", target_os = "linux", target_env = "gnu"))]
    fn encrypt(&self, nonce: &[u8; 12], aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>> {
        use aws_lc_rs::aead::{Aad, Nonce};
        let mut out = plaintext.to_vec();
        let tag = self
            .cipher
            .seal_in_place_separate_tag(Nonce::assume_unique_for_key(*nonce), Aad::from(aad), &mut out)
            .map_err(|_| Error::Invalid("AEAD_ENCRYPT"))?;
        out.extend_from_slice(tag.as_ref());
        Ok(out)
    }

    #[cfg(not(all(target_arch = "x86_64", target_os = "linux", target_env = "gnu")))]
    fn encrypt(&self, nonce: &[u8; 12], aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>> {
        use chacha20poly1305::{
            ChaCha20Poly1305,
            aead::{Aead, KeyInit, Payload},
        };
        ChaCha20Poly1305::new((&*self.raw).into())
            .encrypt(nonce.into(), Payload { msg: plaintext, aad })
            .map_err(|_| Error::Invalid("AEAD_ENCRYPT"))
    }

    #[cfg(all(target_arch = "x86_64", target_os = "linux", target_env = "gnu"))]
    fn decrypt(&self, nonce: &[u8; 12], aad: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>> {
        use aws_lc_rs::aead::{Aad, Nonce};
        let mut packet = ciphertext.to_vec();
        let len = self
            .cipher
            .open_in_place(Nonce::assume_unique_for_key(*nonce), Aad::from(aad), &mut packet)
            .map_err(|_| Error::Invalid("AEAD_INVALID"))?
            .len();
        packet.truncate(len);
        Ok(packet)
    }

    #[cfg(not(all(target_arch = "x86_64", target_os = "linux", target_env = "gnu")))]
    fn decrypt(&self, nonce: &[u8; 12], aad: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>> {
        use chacha20poly1305::{
            ChaCha20Poly1305,
            aead::{Aead, KeyInit, Payload},
        };
        ChaCha20Poly1305::new((&*self.raw).into())
            .decrypt(nonce.into(), Payload { msg: ciphertext, aad })
            .map_err(|_| Error::Invalid("AEAD_INVALID"))
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SealedRendezvous {
    pub index: RendezvousId,
    pub nonce: [u8; 12],
    pub ciphertext: Vec<u8>,
    pub expires: u64,
}

const RENDEZVOUS_LOCATION_MAGIC: &[u8; 4] = b"RLL1";
const RENDEZVOUS_RECORD_MAGIC: &[u8; 4] = b"RVS1";
const RENDEZVOUS_REQUEST_MAGIC: &[u8; 4] = b"RVRQ";
const RENDEZVOUS_RESPONSE_MAGIC: &[u8; 4] = b"RVRS";
const RENDEZVOUS_REQUEST_DOMAIN: &[u8] = b"bee-privacy-relay-rendezvous-request-v1\0";
pub const RENDEZVOUS_REQUEST_MAX_BYTES: usize = 3072;

/// 会合密文中携带的临时转发位置：提供者身份和借用者随机 RelayID。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RendezvousLocation {
    pub provider: NodeId,
    pub relay_id: RelayId,
}

impl RendezvousLocation {
    pub fn encode(&self) -> Result<Vec<u8>> {
        if self.provider == [0; 32] || self.relay_id.bytes() == [0; 16] {
            return Err(DecodeError::InvalidValue {
                field: "rendezvous location",
                reason: "provider and relay id must be nonzero",
            }
            .into());
        }
        let mut out = RENDEZVOUS_LOCATION_MAGIC.to_vec();
        out.push(1);
        out.extend(self.provider);
        out.extend(self.relay_id.bytes());
        Ok(out)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != 4 + 1 + 32 + 16 || &bytes[..4] != RENDEZVOUS_LOCATION_MAGIC {
            return Err(DecodeError::InvalidLength {
                field: "rendezvous location",
                expected: 53,
                actual: bytes.len(),
            }
            .into());
        }
        if bytes[4] != 1 {
            return Err(DecodeError::UnsupportedVersion(bytes[4]).into());
        }
        let mut r = Reader::new(&bytes[5..]);
        let provider = r.array()?;
        let relay_id = RelayId::from_bytes(r.array()?)?;
        r.done()?;
        Ok(Self { provider, relay_id })
    }
}

impl SealedRendezvous {
    pub fn encode(&self) -> Result<Vec<u8>> {
        if self.ciphertext.is_empty() || self.ciphertext.len() > RENDEZVOUS_MAX_BYTES + 16 || self.expires == 0 {
            return Err(DecodeError::InvalidValue {
                field: "sealed rendezvous",
                reason: "ciphertext size or expiry is invalid",
            }
            .into());
        }
        let mut out = RENDEZVOUS_RECORD_MAGIC.to_vec();
        out.push(1);
        out.extend(self.index.bytes());
        out.extend(self.nonce);
        out.extend(self.expires.to_be_bytes());
        out.extend((self.ciphertext.len() as u16).to_be_bytes());
        out.extend(&self.ciphertext);
        Ok(out)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < 4 + 1 + 16 + 12 + 8 + 2 || &bytes[..4] != RENDEZVOUS_RECORD_MAGIC {
            return Err(DecodeError::InvalidLength {
                field: "sealed rendezvous",
                expected: 43,
                actual: bytes.len(),
            }
            .into());
        }
        if bytes[4] != 1 {
            return Err(DecodeError::UnsupportedVersion(bytes[4]).into());
        }
        let mut r = Reader::new(&bytes[5..]);
        let index = RendezvousId::from_bytes(r.array()?)?;
        let nonce = r.array()?;
        let expires = r.u64()?;
        let length = r.u16()? as usize;
        let ciphertext = r.take(length)?.to_vec();
        r.done()?;
        let sealed = Self {
            index,
            nonce,
            ciphertext,
            expires,
        };
        if sealed.ciphertext.is_empty() || sealed.ciphertext.len() > RENDEZVOUS_MAX_BYTES + 16 || expires == 0 {
            return Err(DecodeError::InvalidValue {
                field: "sealed rendezvous",
                reason: "ciphertext size or expiry is invalid",
            }
            .into());
        }
        Ok(sealed)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RendezvousOperation {
    Get,
    Put(SealedRendezvous),
    Delete,
}

/// 经本网成员 `PMC1` 身份签名的会合存取请求。服务端只保存不透明密文。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RendezvousRequest {
    pub credential: Vec<u8>,
    pub relation: PeeringRelationId,
    pub index: RendezvousId,
    pub issued: u64,
    pub operation: RendezvousOperation,
    pub signature: [u8; 64],
}

impl RendezvousRequest {
    pub fn new(
        credential: Vec<u8>,
        relation: PeeringRelationId,
        index: RendezvousId,
        issued: u64,
        operation: RendezvousOperation,
    ) -> Result<Self> {
        if credential.is_empty() || credential.len() > 512 || relation.bytes() == [0; 32] {
            return Err(DecodeError::InvalidValue {
                field: "rendezvous request",
                reason: "credential or relation is invalid",
            }
            .into());
        }
        Ok(Self {
            credential,
            relation,
            index,
            issued,
            operation,
            signature: [0; 64],
        })
    }

    pub fn sign(mut self, holder: &Identity) -> Result<Self> {
        self.signature = holder.sign(&signed(RENDEZVOUS_REQUEST_DOMAIN, &self.body()?));
        Ok(self)
    }

    pub fn verify_signature(&self, holder: [u8; 32]) -> Result<()> {
        identity::verify_signature(
            &holder,
            &signed(RENDEZVOUS_REQUEST_DOMAIN, &self.body()?),
            &self.signature,
        )
    }

    fn body(&self) -> Result<Vec<u8>> {
        let mut out = Vec::with_capacity(256);
        out.extend((self.credential.len() as u16).to_be_bytes());
        out.extend(&self.credential);
        out.extend(self.relation.bytes());
        out.extend(self.index.bytes());
        out.extend(self.issued.to_be_bytes());
        match &self.operation {
            RendezvousOperation::Get => out.push(1),
            RendezvousOperation::Put(sealed) => {
                out.push(2);
                let record = sealed.encode()?;
                out.extend((record.len() as u16).to_be_bytes());
                out.extend(record);
            }
            RendezvousOperation::Delete => out.push(3),
        }
        Ok(out)
    }

    pub fn encode(&self) -> Result<Vec<u8>> {
        let body = self.body()?;
        if body.len() + 5 + 64 > RENDEZVOUS_REQUEST_MAX_BYTES {
            return Err(Error::Rpc(RpcFailure::RequestTooLarge));
        }
        let mut out = RENDEZVOUS_REQUEST_MAGIC.to_vec();
        out.push(1);
        out.extend(body);
        out.extend(self.signature);
        Ok(out)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < 5 + 2 + 32 + 16 + 8 + 1 + 64
            || bytes.len() > RENDEZVOUS_REQUEST_MAX_BYTES
            || &bytes[..4] != RENDEZVOUS_REQUEST_MAGIC
        {
            return Err(DecodeError::InvalidLength {
                field: "rendezvous request",
                expected: RENDEZVOUS_REQUEST_MAX_BYTES,
                actual: bytes.len(),
            }
            .into());
        }
        if bytes[4] != 1 {
            return Err(DecodeError::UnsupportedVersion(bytes[4]).into());
        }
        let end = bytes.len() - 64;
        let signature = bytes[end..].try_into().expect("checked request signature");
        let mut r = Reader::new(&bytes[5..end]);
        let credential_len = r.u16()? as usize;
        if credential_len == 0 || credential_len > 512 {
            return Err(DecodeError::InvalidLength {
                field: "rendezvous request credential",
                expected: 512,
                actual: credential_len,
            }
            .into());
        }
        let credential = r.take(credential_len)?.to_vec();
        let relation = PeeringRelationId::from_bytes(r.array()?)?;
        let index = RendezvousId::from_bytes(r.array()?)?;
        let issued = r.u64()?;
        let operation = match r.byte()? {
            1 => RendezvousOperation::Get,
            2 => {
                let length = r.u16()? as usize;
                RendezvousOperation::Put(SealedRendezvous::decode(r.take(length)?)?)
            }
            3 => RendezvousOperation::Delete,
            _ => {
                return Err(DecodeError::InvalidValue {
                    field: "rendezvous request",
                    reason: "unknown operation",
                }
                .into());
            }
        };
        r.done()?;
        Ok(Self {
            credential,
            relation,
            index,
            issued,
            operation,
            signature,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RendezvousStatus {
    Miss,
    Hit(SealedRendezvous),
    Stored,
    Deleted,
    Denied,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RendezvousResponse {
    pub relation: PeeringRelationId,
    pub index: RendezvousId,
    pub status: RendezvousStatus,
}

impl RendezvousResponse {
    pub fn encode(&self) -> Result<Vec<u8>> {
        let mut out = RENDEZVOUS_RESPONSE_MAGIC.to_vec();
        out.push(1);
        out.extend(self.relation.bytes());
        out.extend(self.index.bytes());
        match &self.status {
            RendezvousStatus::Miss => out.push(0),
            RendezvousStatus::Hit(sealed) => {
                out.push(1);
                let record = sealed.encode()?;
                out.extend((record.len() as u16).to_be_bytes());
                out.extend(record);
            }
            RendezvousStatus::Stored => out.push(2),
            RendezvousStatus::Deleted => out.push(3),
            RendezvousStatus::Denied => out.push(4),
        }
        Ok(out)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < 5 + 32 + 16 + 1 || bytes.len() > RENDEZVOUS_REQUEST_MAX_BYTES {
            return Err(DecodeError::InvalidLength {
                field: "rendezvous response",
                expected: RENDEZVOUS_REQUEST_MAX_BYTES,
                actual: bytes.len(),
            }
            .into());
        }
        if &bytes[..4] != RENDEZVOUS_RESPONSE_MAGIC {
            return Err(DecodeError::InvalidMagic {
                field: "rendezvous response",
            }
            .into());
        }
        if bytes[4] != 1 {
            return Err(DecodeError::UnsupportedVersion(bytes[4]).into());
        }
        let mut r = Reader::new(&bytes[5..]);
        let relation = PeeringRelationId::from_bytes(r.array()?)?;
        let index = RendezvousId::from_bytes(r.array()?)?;
        let status = match r.byte()? {
            0 => RendezvousStatus::Miss,
            1 => {
                let length = r.u16()? as usize;
                RendezvousStatus::Hit(SealedRendezvous::decode(r.take(length)?)?)
            }
            2 => RendezvousStatus::Stored,
            3 => RendezvousStatus::Deleted,
            4 => RendezvousStatus::Denied,
            _ => {
                return Err(DecodeError::InvalidValue {
                    field: "rendezvous response",
                    reason: "unknown status",
                }
                .into());
            }
        };
        r.done()?;
        Ok(Self {
            relation,
            index,
            status,
        })
    }
}

#[derive(Clone, Debug)]
struct StoredRendezvous {
    nonce: [u8; 12],
    ciphertext: Vec<u8>,
    expires: u64,
}

/// 有界会合记录存储：只按随机索引返回不透明密文，不保存借用者长期身份。
#[derive(Default)]
pub struct RendezvousStore {
    entries: BTreeMap<(PeeringRelationId, RendezvousId), StoredRendezvous>,
    bytes: usize,
}

impl RendezvousStore {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert(&mut self, relation: PeeringRelationId, sealed: SealedRendezvous, now: u64) -> Result<()> {
        self.prune(now);
        if sealed.expires != u64::MAX && sealed.expires <= now {
            return Err(Error::Rpc(RpcFailure::InvalidArgument));
        }
        if sealed.ciphertext.is_empty() || sealed.ciphertext.len() > RENDEZVOUS_MAX_BYTES + 16 {
            return Err(Error::Rpc(RpcFailure::RequestTooLarge));
        }
        let key = (relation, sealed.index);
        if self.entries.contains_key(&key) {
            return Err(Error::Rpc(RpcFailure::Conflict));
        }
        if self.entries.len() >= RENDEZVOUS_STORE_CAPACITY
            || self.bytes.saturating_add(sealed.ciphertext.len()) > RENDEZVOUS_STORE_BYTES
        {
            return Err(Error::Rpc(RpcFailure::ResourceExhausted));
        }
        self.bytes += sealed.ciphertext.len();
        self.entries.insert(
            key,
            StoredRendezvous {
                nonce: sealed.nonce,
                ciphertext: sealed.ciphertext,
                expires: sealed.expires,
            },
        );
        Ok(())
    }

    /// 由获准的本网成员更新同一索引的会合记录（例如临时身份轮换或期限刷新）。
    pub fn replace(&mut self, relation: PeeringRelationId, sealed: SealedRendezvous, now: u64) -> Result<()> {
        self.prune(now);
        if sealed.expires != u64::MAX && sealed.expires <= now {
            return Err(Error::Rpc(RpcFailure::InvalidArgument));
        }
        if sealed.ciphertext.is_empty() || sealed.ciphertext.len() > RENDEZVOUS_MAX_BYTES + 16 {
            return Err(Error::Rpc(RpcFailure::RequestTooLarge));
        }
        let key = (relation, sealed.index);
        let previous = self.entries.get(&key).map(|entry| entry.ciphertext.len());
        if previous.is_none() && self.entries.len() >= RENDEZVOUS_STORE_CAPACITY {
            return Err(Error::Rpc(RpcFailure::ResourceExhausted));
        }
        let total = self
            .bytes
            .saturating_sub(previous.unwrap_or(0))
            .checked_add(sealed.ciphertext.len())
            .ok_or(Error::Rpc(RpcFailure::ResourceExhausted))?;
        if total > RENDEZVOUS_STORE_BYTES {
            return Err(Error::Rpc(RpcFailure::ResourceExhausted));
        }
        self.bytes = total;
        self.entries.insert(
            key,
            StoredRendezvous {
                nonce: sealed.nonce,
                ciphertext: sealed.ciphertext,
                expires: sealed.expires,
            },
        );
        Ok(())
    }

    pub fn lookup(&self, relation: PeeringRelationId, index: RendezvousId, now: u64) -> Option<SealedRendezvous> {
        let entry = self.entries.get(&(relation, index))?;
        if entry.expires != u64::MAX && now >= entry.expires {
            return None;
        }
        Some(SealedRendezvous {
            index,
            nonce: entry.nonce,
            ciphertext: entry.ciphertext.clone(),
            expires: entry.expires,
        })
    }

    pub fn remove(&mut self, relation: PeeringRelationId, index: RendezvousId) -> bool {
        if let Some(entry) = self.entries.remove(&(relation, index)) {
            self.bytes = self.bytes.saturating_sub(entry.ciphertext.len());
            true
        } else {
            false
        }
    }

    pub fn remove_relation(&mut self, relation: PeeringRelationId) -> usize {
        let before = self.entries.len();
        self.entries
            .retain(|(entry_relation, _), _| *entry_relation != relation);
        self.bytes = self.entries.values().map(|entry| entry.ciphertext.len()).sum();
        before - self.entries.len()
    }

    pub fn prune(&mut self, now: u64) {
        let mut freed = 0usize;
        self.entries.retain(|_, entry| {
            if entry.expires != u64::MAX && now >= entry.expires {
                freed += entry.ciphertext.len();
                false
            } else {
                true
            }
        });
        self.bytes = self.bytes.saturating_sub(freed);
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

fn signed(domain: &[u8], body: &[u8]) -> Vec<u8> {
    let mut out = domain.to_vec();
    out.extend(body);
    out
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
    use crate::peering::authorization::{DELEGATION_PURPOSE_ACCESS, DELEGATION_PURPOSE_RELAY, PeeringIssuerDelegation};

    const NET_A: NetworkId = [0xa1; 6];
    const NOW: u64 = 10_000;
    const PROVIDER: NodeId = [0x99; 32];

    fn relation() -> PeeringRelationId {
        PeeringRelationId::derive(NET_A, &[0xaa; 32], [0xb2; 6], &[0xbb; 32]).unwrap()
    }

    fn credential(root: &Identity, holder: &Identity, expires: u64) -> RelayCredential {
        RelayCredential::new(
            relation(),
            NET_A,
            PROVIDER,
            holder,
            1,
            1,
            8,
            4,
            128 * 1024,
            NOW,
            expires,
        )
        .unwrap()
        .sign(root)
        .unwrap()
    }

    fn session(byte: u8, relay: RelayId, expires: u64) -> RelaySession {
        RelaySession {
            key: RelaySessionKey::new([byte; 16], 1).unwrap(),
            relay_id: relay,
            relation: relation(),
            max_circuits: 4,
            max_pending: 2,
            max_bytes_per_sec: 128 * 1024,
            expires,
        }
    }

    #[test]
    fn relay_credential_roundtrip_and_delegated_issuer_bound_to_purpose() {
        let root = Identity::generate().unwrap();
        let issuer = Identity::generate().unwrap();
        let holder = Identity::generate().unwrap();
        let delegation = PeeringIssuerDelegation::sign(
            &root,
            NET_A,
            relation(),
            issuer.public(),
            DELEGATION_PURPOSE_RELAY,
            NOW,
            NOW + 100,
        )
        .unwrap();
        let credential = RelayCredential::new(relation(), NET_A, PROVIDER, &holder, 1, 1, 8, 4, 1000, NOW, NOW + 60)
            .unwrap()
            .with_delegation(delegation)
            .unwrap()
            .sign(&issuer)
            .unwrap();
        let encoded = credential.encode().unwrap();
        let decoded = RelayCredential::decode(&encoded).unwrap();
        assert_eq!(decoded, credential);
        decoded
            .verify_for_provider(root.public(), NET_A, relation(), PROVIDER, NOW + 1)
            .unwrap();
        assert!(
            decoded
                .verify_for_provider(root.public(), NET_A, relation(), [0x98; 32], NOW + 1)
                .is_err()
        );
        assert!(
            decoded
                .verify_for_provider(root.public(), NET_A, relation(), PROVIDER, NOW + 60)
                .is_err()
        );
        let wrong_purpose = PeeringIssuerDelegation::sign(
            &root,
            NET_A,
            relation(),
            issuer.public(),
            DELEGATION_PURPOSE_ACCESS,
            NOW,
            NOW + 100,
        )
        .unwrap();
        let wrong = RelayCredential::new(relation(), NET_A, PROVIDER, &holder, 1, 1, 8, 4, 1000, NOW, NOW + 60)
            .unwrap()
            .with_delegation(wrong_purpose)
            .unwrap()
            .sign(&issuer)
            .unwrap();
        assert!(
            wrong
                .verify_for_provider(root.public(), NET_A, relation(), PROVIDER, NOW + 1)
                .is_err()
        );
    }

    #[test]
    fn registration_requires_holder_proof_and_never_overwrites_collision() {
        let root = Identity::generate().unwrap();
        let holder = Identity::generate().unwrap();
        let credential = credential(&root, &holder, NOW + 60);
        let nonce = [7; 32];
        let proof = credential.prove(&holder, &nonce, NOW + 1).unwrap();
        let registration = RelayRegistration {
            credential: credential.clone(),
            nonce,
            proof,
        };
        let encoded = registration.encode().unwrap();
        assert_eq!(RelayRegistration::decode(&encoded).unwrap(), registration);
        let mut registry = RelayRegistry::new();
        let registered = registry
            .register(&registration, root.public(), NET_A, relation(), PROVIDER, NOW + 1)
            .unwrap();
        assert_eq!(registered.relay_id, credential.relay_id);
        assert_eq!(registry.len(), 1);
        let mut forged = registration.clone();
        forged.nonce[0] ^= 1;
        assert!(
            registry
                .register(&forged, root.public(), NET_A, relation(), PROVIDER, NOW + 1)
                .is_err()
        );
        let other = Identity::generate().unwrap();
        let other_credential =
            RelayCredential::new(relation(), NET_A, PROVIDER, &other, 1, 1, 8, 4, 1000, NOW, NOW + 60)
                .unwrap()
                .sign(&root)
                .unwrap();
        let mut replay = RelayRegistration {
            credential: other_credential,
            nonce,
            proof: [0; 64],
        };
        replay.proof = replay.credential.prove(&other, &nonce, NOW + 1).unwrap();
        // 同 RelayID 但不同持有者不能覆盖已有注册。
        let mut collision = replay.clone();
        let same_id_credential = {
            let mut c = collision.credential.clone();
            c.relay_id = credential.relay_id;
            c.sign(&root).unwrap()
        };
        collision.credential = same_id_credential;
        assert!(
            registry
                .register(&collision, root.public(), NET_A, relation(), PROVIDER, NOW + 1)
                .is_err()
        );
        assert_eq!(
            registry.lookup(credential.relay_id, NOW + 2).unwrap().holder_public,
            holder.public()
        );
    }

    #[test]
    fn provider_frames_and_channels_deny_unknown_reused_and_closed_circuits() {
        let root = Identity::generate().unwrap();
        let left = Identity::generate().unwrap();
        let right = Identity::generate().unwrap();
        let left_credential = credential(&root, &left, NOW + 60);
        let right_credential = credential(&root, &right, NOW + 60);
        let mut registry = RelayRegistry::new();
        for (credential, nonce_byte) in [(&left_credential, 1u8), (&right_credential, 2u8)] {
            let nonce = [nonce_byte; 32];
            let proof = credential
                .prove(if nonce_byte == 1 { &left } else { &right }, &nonce, NOW + 1)
                .unwrap();
            registry
                .register(
                    &RelayRegistration {
                        credential: credential.clone(),
                        nonce,
                        proof,
                    },
                    root.public(),
                    NET_A,
                    relation(),
                    PROVIDER,
                    NOW + 1,
                )
                .unwrap();
        }
        let left_relay = left_credential.relay_id;
        let right_relay = right_credential.relay_id;
        let mut table = RelayChannelTable::new();
        let left_session = session(0x11, left_relay, NOW + 30);
        let right_session = session(0x22, right_relay, NOW + 30);
        table.register_session(left_session.clone(), NOW + 1).unwrap();
        table.register_session(right_session.clone(), NOW + 1).unwrap();
        let left_circuit = table.allocate_circuit(left_session.key, NOW + 1).unwrap();
        let right_circuit = table.allocate_circuit(right_session.key, NOW + 1).unwrap();
        let left_endpoint = RelayEndpoint {
            session: left_session.key,
            circuit: left_circuit,
        };
        let right_endpoint = RelayEndpoint {
            session: right_session.key,
            circuit: right_circuit,
        };
        let quota = RelayQuota::default();
        let channel = table
            .bind_channel(relation(), left_endpoint, right_endpoint, NOW + 20, NOW + 1, &quota)
            .unwrap();
        let frame = PrivacyRelayFrame {
            circuit: left_circuit,
            counter: 1,
            payload: vec![0xaa; 64],
        };
        let bytes = frame.encode().unwrap();
        assert_eq!(PrivacyRelayFrame::decode(&bytes).unwrap(), frame);
        assert!(!bytes.windows(32).any(|window| window == [0x11; 32]));
        let forward = table.forward(left_endpoint, bytes.len(), NOW + 2, &quota).unwrap();
        assert_eq!(forward.target, right_endpoint);
        assert_eq!(forward.channel, channel);
        // 未知 CircuitID、错误会话或未知通道都拒绝。
        let other_endpoint = RelayEndpoint {
            session: left_session.key,
            circuit: CircuitId::new(99).unwrap(),
        };
        assert!(table.forward(other_endpoint, bytes.len(), NOW + 2, &quota).is_err());
        // 关闭后不再接受旧帧；通道号不能被旧映射复用。
        assert!(table.close_endpoint(left_endpoint));
        assert_eq!(table.channel_count(), 0);
        assert!(table.forward(left_endpoint, bytes.len(), NOW + 2, &quota).is_err());
        assert!(table.forward(right_endpoint, bytes.len(), NOW + 2, &quota).is_err());
        assert!(registry.lookup(left_relay, NOW + 2).is_some());
    }

    #[test]
    fn rendezvous_records_are_encrypted_bounded_and_split_by_relation() {
        let key = RendezvousKey::generate().unwrap();
        let index = RendezvousId::random().unwrap();
        let target = [0x44; 32];
        let derived = key.index_for(relation(), target).unwrap();
        assert_eq!(derived, key.index_for(relation(), target).unwrap());
        assert_ne!(derived, key.index_for(relation(), [0x45; 32]).unwrap());
        assert_ne!(
            derived,
            RendezvousKey::generate()
                .unwrap()
                .index_for(relation(), target)
                .unwrap()
        );
        let plaintext = [0x11u8; 32].repeat(4);
        let sealed = key.seal(relation(), index, NOW + 60, &plaintext).unwrap();
        let encoded = &sealed.ciphertext;
        assert!(!encoded.windows(32).any(|window| window == [0x11; 32]));
        assert_eq!(key.open(relation(), &sealed, NOW + 1).unwrap(), plaintext);
        let mut store = RendezvousStore::new();
        store.insert(relation(), sealed.clone(), NOW + 1).unwrap();
        assert_eq!(store.lookup(relation(), index, NOW + 2), Some(sealed.clone()));
        let other_relation = PeeringRelationId::derive(NET_A, &[0xaa; 32], [0xe2; 6], &[0xbb; 32]).unwrap();
        assert_eq!(store.lookup(other_relation, index, NOW + 2), None);
        assert!(store.insert(relation(), sealed.clone(), NOW + 2).is_err());
        let replacement = key.seal(relation(), index, NOW + 120, &plaintext).unwrap();
        store.replace(relation(), replacement.clone(), NOW + 2).unwrap();
        assert_eq!(store.lookup(relation(), index, NOW + 3), Some(replacement));
        assert_eq!(store.lookup(relation(), index, NOW + 120), None);
        store.prune(NOW + 120);
        assert!(store.is_empty());
        let mut tampered = sealed;
        tampered.ciphertext[0] ^= 1;
        assert!(key.open(relation(), &tampered, NOW + 1).is_err());
        assert!(key.open(other_relation, &tampered, NOW + 1).is_err());
    }

    #[test]
    fn independent_noise_handshake_authenticates_temp_holder_and_provider() {
        let root = Identity::generate().unwrap();
        let holder = Identity::generate().unwrap();
        let provider = Identity::generate().unwrap();
        let credential = RelayCredential::new(
            relation(),
            NET_A,
            provider.id(),
            &holder,
            1,
            1,
            8,
            4,
            128 * 1024,
            NOW,
            NOW + 60,
        )
        .unwrap()
        .sign(&root)
        .unwrap();
        let mut left = PrivacyRelayHandshake::holder(&holder, &credential).unwrap();
        let mut right =
            PrivacyRelayHandshake::provider(&provider, &credential, root.public(), NET_A, relation(), NOW + 1).unwrap();
        let first = left.write(None, NOW + 1).unwrap();
        right.read(&first, NOW + 1).unwrap();
        let second = right.write(Some(&provider), NOW + 1).unwrap();
        left.read(&second, NOW + 1).unwrap();
        let third = left.write(None, NOW + 1).unwrap();
        right.read(&third, NOW + 1).unwrap();
        let mut left = left.finish().unwrap();
        let mut right = right.finish().unwrap();
        assert_eq!(left.binding(), right.binding());
        let plaintext = b"member frame without long term identity";
        let ciphertext = left.seal(plaintext).unwrap();
        assert!(!ciphertext.windows(plaintext.len()).any(|window| window == plaintext));
        assert_eq!(right.open(&ciphertext).unwrap(), plaintext);
        let wrong = Identity::generate().unwrap();
        assert!(
            PrivacyRelayHandshake::provider(&wrong, &credential, root.public(), NET_A, relation(), NOW + 1).is_err()
        );
    }
    #[test]
    fn privacy_relay_wire_frames_and_inner_control_round_trip() {
        let relay_id = RelayId::from_bytes([0x33; 16]).unwrap();
        let handshake = PrivacyRelayHandshakeFrame {
            relay_id,
            message: vec![0x44; 64],
        };
        let bytes = handshake.encode().unwrap();
        assert!(PrivacyRelayHandshakeFrame::is_frame(&bytes));
        assert_eq!(PrivacyRelayHandshakeFrame::decode(&bytes).unwrap(), handshake);
        assert!(!bytes.windows(32).any(|window| window == [0x33; 32]));
        let transport = PrivacyRelayTransportFrame {
            relay_id,
            ciphertext: vec![0x55; 96],
        };
        let bytes = transport.encode().unwrap();
        assert!(PrivacyRelayTransportFrame::is_frame(&bytes));
        assert_eq!(PrivacyRelayTransportFrame::decode(&bytes).unwrap(), transport);
        let circuit = CircuitId::new(42).unwrap();
        let inner = [
            RelayInner::Connect { target: relay_id },
            RelayInner::ConnectAsk { requester: relay_id },
            RelayInner::ConnectAccept {
                requester: relay_id,
                accept: true,
            },
            RelayInner::ConnectResult {
                accepted: true,
                circuit: Some(circuit),
            },
            RelayInner::ConnectResult {
                accepted: false,
                circuit: None,
            },
            RelayInner::ChannelReady {
                peer: relay_id,
                circuit,
            },
            RelayInner::Data {
                circuit,
                payload: vec![0x77; 128],
            },
            RelayInner::Close { circuit },
        ];
        for message in inner {
            let bytes = message.encode().unwrap();
            assert!(RelayInner::is_inner(&bytes));
            assert_eq!(RelayInner::decode(&bytes).unwrap(), message);
        }
        let mut bad_result = RelayInner::ConnectResult {
            accepted: true,
            circuit: None,
        }
        .encode()
        .unwrap();
        bad_result[5] = 1;
        assert!(RelayInner::decode(&bad_result).is_err());
    }
}
