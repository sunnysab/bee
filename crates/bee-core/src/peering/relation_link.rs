//! 跨网成员身份凭据与关系内 Noise 会话。
//!
//! 两个网络按关系固定彼此治理根；成员凭据绑定签发网络、成员身份和 Noise 公钥。
//! 会话独立于实名动态 Peering 会话，不向中间节点暴露另一侧网络身份。

use super::authorization::{
    DELEGATION_PURPOSE_MEMBER, PEERING_ISSUER_DELEGATION_MAX_BYTES, PeeringIssuerDelegation, PeeringRelationId,
};
use crate::identity::{self, Identity, NOISE};
use crate::identity::{SubjectKind, guest_id};
use crate::peering::authorization::PeeringSubject;
use crate::{DecodeError, Error, NetworkId, NodeId, Result, RpcFailure};

const CREDENTIAL_MAGIC: &[u8; 4] = b"PMC1";
const CREDENTIAL_DOMAIN: &[u8] = b"bee-peering-member-credential-v1\0";
const HANDSHAKE_FRAME_MAGIC: &[u8; 4] = b"RLH1";
const MEMBER_HANDSHAKE_FRAME_MAGIC: &[u8; 4] = b"RLM1";
const TRANSPORT_FRAME_MAGIC: &[u8; 4] = b"RLT1";
const HANDSHAKE_PROLOGUE: &[u8] = b"bee-relation-noise-v1\0";
const MEMBER_HANDSHAKE_PROLOGUE: &[u8] = b"bee-privacy-member-noise-v1\0";
const HANDSHAKE_MESSAGE_MAX: usize = 1024;
const CREDENTIAL_MAX_BYTES: usize = 512;
const CREDENTIAL_MAX_TTL_SECS: u64 = 300;
const TRANSPORT_MAX_CIPHERTEXT: usize = 2048 + 64;
pub const RELATION_HANDSHAKE_FRAME_MAX: usize = 4 + 32 + 32 + 2 + HANDSHAKE_MESSAGE_MAX;
pub const MEMBER_HANDSHAKE_FRAME_MAX: usize = 4 + 32 + 2 + HANDSHAKE_MESSAGE_MAX;
pub const RELATION_TRANSPORT_FRAME_MAX: usize = 4 + 32 + 8 + 2 + TRANSPORT_MAX_CIPHERTEXT;

const PROBE_MAGIC: &[u8; 4] = b"PRB1";
const PROBE_HEADER_LEN: usize = 4 + 1 + 8 + 2;
pub const RELATION_PROBE_MAX_PACKET: usize = 2000;

/// 关系会话和隐私成员会话复用的路径探测载荷；只在会话密文中传输，不代表业务授权。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RelationProbe {
    pub response: bool,
    pub nonce: u64,
    pub packet_size: u16,
}

impl RelationProbe {
    pub fn request(nonce: u64, packet_size: u16) -> Result<Self> {
        if usize::from(packet_size) > RELATION_PROBE_MAX_PACKET {
            return Err(Error::Invalid("RELATION_PROBE_TOO_LARGE"));
        }
        Ok(Self {
            response: false,
            nonce,
            packet_size,
        })
    }

    pub fn response(nonce: u64, packet_size: u16) -> Result<Self> {
        if usize::from(packet_size) > RELATION_PROBE_MAX_PACKET {
            return Err(Error::Invalid("RELATION_PROBE_TOO_LARGE"));
        }
        Ok(Self {
            response: true,
            nonce,
            packet_size,
        })
    }

    pub fn is_probe(bytes: &[u8]) -> bool {
        bytes.starts_with(PROBE_MAGIC)
    }

    pub fn encode(&self) -> Result<Vec<u8>> {
        if usize::from(self.packet_size) > RELATION_PROBE_MAX_PACKET {
            return Err(Error::Invalid("RELATION_PROBE_TOO_LARGE"));
        }
        if usize::from(self.packet_size) < PROBE_HEADER_LEN {
            return Err(Error::Invalid("RELATION_PROBE_TOO_SMALL"));
        }
        let mut out = Vec::with_capacity(usize::from(self.packet_size));
        out.extend(PROBE_MAGIC);
        out.push(u8::from(self.response));
        out.extend(self.nonce.to_be_bytes());
        out.extend(self.packet_size.to_be_bytes());
        out.resize(usize::from(self.packet_size), 0);
        Ok(out)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < PROBE_HEADER_LEN || !Self::is_probe(bytes) {
            return Err(DecodeError::InvalidLength {
                field: "relation probe",
                expected: PROBE_HEADER_LEN,
                actual: bytes.len(),
            }
            .into());
        }
        let response = match bytes[4] {
            0 => false,
            1 => true,
            _ => {
                return Err(DecodeError::InvalidValue {
                    field: "relation probe type",
                    reason: "must be request or response",
                }
                .into());
            }
        };
        let nonce = u64::from_be_bytes(bytes[5..13].try_into().expect("checked width"));
        let packet_size = u16::from_be_bytes(bytes[13..15].try_into().expect("checked width"));
        if usize::from(packet_size) < PROBE_HEADER_LEN
            || usize::from(packet_size) > RELATION_PROBE_MAX_PACKET
            || bytes.len() != usize::from(packet_size)
        {
            return Err(DecodeError::InvalidLength {
                field: "relation probe padding",
                expected: usize::from(packet_size),
                actual: bytes.len(),
            }
            .into());
        }
        Ok(Self {
            response,
            nonce,
            packet_size,
        })
    }
}

/// 网络根签发给成员的跨网关系身份；同一个成员在关系外复用时不受信任。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PeeringMemberCredential {
    pub relation: PeeringRelationId,
    pub issuing_network: NetworkId,
    /// Member 为 NodeID，Guest 为网络绑定的 GuestID。
    pub member: NodeId,
    pub subject_kind: SubjectKind,
    pub holder_public: [u8; 32],
    pub holder_noise: [u8; 32],
    pub group: Option<u32>,
    pub data: bool,
    pub relay: bool,
    pub generation: u64,
    pub policy_version: u64,
    pub not_before: u64,
    pub expires: u64,
    pub issuer: [u8; 32],
    pub delegation: Option<PeeringIssuerDelegation>,
    pub signature: [u8; 64],
}

impl PeeringMemberCredential {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        relation: PeeringRelationId,
        issuing_network: NetworkId,
        holder: &Identity,
        group: Option<u32>,
        data: bool,
        relay: bool,
        generation: u64,
        policy_version: u64,
        not_before: u64,
        expires: u64,
    ) -> Result<Self> {
        Self::new_public(
            relation,
            issuing_network,
            holder.id(),
            holder.public(),
            holder.noise_public(),
            group,
            data,
            relay,
            generation,
            policy_version,
            not_before,
            expires,
        )
    }

    /// 由本网签发服务为其他成员构造凭据；只使用成员公开身份与 Noise 静态公钥。
    #[allow(clippy::too_many_arguments)]
    pub fn new_public(
        relation: PeeringRelationId,
        issuing_network: NetworkId,
        member: NodeId,
        holder_public: [u8; 32],
        holder_noise: [u8; 32],
        group: Option<u32>,
        data: bool,
        relay: bool,
        generation: u64,
        policy_version: u64,
        not_before: u64,
        expires: u64,
    ) -> Result<Self> {
        let value = Self {
            relation,
            issuing_network,
            member,
            subject_kind: SubjectKind::Member,
            holder_public,
            holder_noise,
            group,
            data,
            relay,
            generation,
            policy_version,
            not_before,
            expires,
            issuer: [0; 32],
            delegation: None,
            signature: [0; 64],
        };
        value.validate()?;
        Ok(value)
    }

    /// 由本网签发服务为 Guest 构造关系身份凭据；Guest 只能作为数据终点，不能转发或代理。
    #[allow(clippy::too_many_arguments)]
    pub fn new_guest_public(
        relation: PeeringRelationId,
        issuing_network: NetworkId,
        guest_public: [u8; 32],
        holder_noise: [u8; 32],
        generation: u64,
        policy_version: u64,
        not_before: u64,
        expires: u64,
    ) -> Result<Self> {
        if issuing_network == [0; 6] || guest_public == [0; 32] {
            return Err(DecodeError::ZeroField {
                field: "peering guest identity",
            }
            .into());
        }
        let member = guest_id(issuing_network, &guest_public);
        let value = Self {
            relation,
            issuing_network,
            member,
            subject_kind: SubjectKind::Guest,
            holder_public: guest_public,
            holder_noise,
            group: None,
            data: true,
            relay: false,
            generation,
            policy_version,
            not_before,
            expires,
            issuer: [0; 32],
            delegation: None,
            signature: [0; 64],
        };
        value.validate()?;
        Ok(value)
    }

    pub fn subject(&self) -> PeeringSubject {
        match self.subject_kind {
            SubjectKind::Member => PeeringSubject::Member(self.member),
            SubjectKind::Guest => PeeringSubject::Guest {
                network: self.issuing_network,
                public: self.holder_public,
                id: self.member,
            },
        }
    }

    pub fn is_guest(&self) -> bool {
        self.subject_kind == SubjectKind::Guest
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
        self.signature = issuer.sign(&signed(CREDENTIAL_DOMAIN, &self.body()));
        Ok(self)
    }

    fn validate(&self) -> Result<()> {
        let public = ed25519_dalek::VerifyingKey::from_bytes(&self.holder_public)
            .map_err(|_| Error::Rpc(RpcFailure::BadPublicKey))?;
        if public.is_weak()
            || self.relation.bytes() == [0; 32]
            || self.issuing_network == [0; 6]
            || self.member == [0; 32]
            || self.holder_noise == [0; 32]
            || self.group == Some(0)
            || !self.data && !self.relay
            || self.generation == 0
            || self.policy_version == 0
            || self.expires <= self.not_before
            || self.expires.saturating_sub(self.not_before) > CREDENTIAL_MAX_TTL_SECS
            || (self.issuer == [0; 32] && self.delegation.is_some())
        {
            return Err(DecodeError::InvalidValue {
                field: "peering member credential",
                reason: "invalid identity, permissions, generation or validity",
            }
            .into());
        }
        match self.subject_kind {
            SubjectKind::Member => {
                if identity::node_id(&self.holder_public) != self.member {
                    return Err(DecodeError::InvalidValue {
                        field: "peering member credential",
                        reason: "member id does not match public key",
                    }
                    .into());
                }
            }
            SubjectKind::Guest => {
                if guest_id(self.issuing_network, &self.holder_public) != self.member
                    || self.group.is_some()
                    || !self.data
                    || self.relay
                {
                    return Err(DecodeError::InvalidValue {
                        field: "peering member credential",
                        reason: "guest id, group or permissions do not match guest class",
                    }
                    .into());
                }
            }
        }
        if let Some(delegation) = &self.delegation
            && (delegation.relation != self.relation
                || delegation.network != self.issuing_network
                || delegation.issuer != self.issuer
                || delegation.purposes & DELEGATION_PURPOSE_MEMBER != DELEGATION_PURPOSE_MEMBER)
        {
            return Err(Error::Rpc(RpcFailure::PeeringIssuerNotDelegated));
        }
        Ok(())
    }

    fn wire_version(&self) -> u8 {
        if self.subject_kind == SubjectKind::Guest { 2 } else { 1 }
    }

    fn body(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(300);
        if self.subject_kind == SubjectKind::Guest {
            out.push(4);
        }
        out.extend(self.relation.bytes());
        out.extend(self.issuing_network);
        out.extend(self.member);
        out.extend(self.holder_public);
        out.extend(self.holder_noise);
        match self.group {
            Some(group) => {
                out.push(1);
                out.extend(group.to_be_bytes());
            }
            None => out.push(0),
        }
        out.push(u8::from(self.data) | (u8::from(self.relay) << 1));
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
        if self.issuer == [0; 32] {
            return Err(DecodeError::ZeroField {
                field: "peering member issuer",
            }
            .into());
        }
        self.validate()?;
        let body = self.body();
        if body.len() + 5 + 64 > CREDENTIAL_MAX_BYTES {
            return Err(DecodeError::OutOfRange {
                field: "peering member credential",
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
        if bytes.len() < 5 + 64 + 147 || bytes.len() > CREDENTIAL_MAX_BYTES || &bytes[..4] != CREDENTIAL_MAGIC {
            return Err(DecodeError::InvalidLength {
                field: "peering member credential",
                expected: CREDENTIAL_MAX_BYTES,
                actual: bytes.len(),
            }
            .into());
        }
        let version = bytes[4];
        if !matches!(version, 1 | 2) {
            return Err(DecodeError::UnsupportedVersion(version).into());
        }
        let end = bytes.len() - 64;
        let signature = bytes[end..].try_into().expect("checked member credential signature");
        let mut r = Reader::new(&bytes[5..end], 0)?;
        let subject_kind = if version == 2 {
            let kind = r.byte()?;
            if kind != 4 {
                return Err(DecodeError::InvalidValue {
                    field: "peering member credential",
                    reason: "version 2 credential must carry guest subject",
                }
                .into());
            }
            SubjectKind::Guest
        } else {
            SubjectKind::Member
        };
        let relation = PeeringRelationId::from_bytes(r.array()?)?;
        let issuing_network = r.array()?;
        let member = r.array()?;
        let holder_public = r.array()?;
        let holder_noise = r.array()?;
        let group = match r.byte()? {
            0 => None,
            1 => Some(r.u32()?),
            _ => {
                return Err(DecodeError::InvalidValue {
                    field: "peering member group",
                    reason: "group flag must be zero or one",
                }
                .into());
            }
        };
        let permissions = r.byte()?;
        if permissions & !3 != 0 || permissions == 0 {
            return Err(DecodeError::InvalidValue {
                field: "peering member permissions",
                reason: "unknown permission bit",
            }
            .into());
        }
        let generation = r.u64()?;
        let policy_version = r.u64()?;
        let not_before = r.u64()?;
        let expires = r.u64()?;
        let issuer = r.array()?;
        let delegation = match r.byte()? {
            0 => None,
            1 => Some(PeeringIssuerDelegation::decode(
                r.take(PEERING_ISSUER_DELEGATION_MAX_BYTES)?,
            )?),
            _ => {
                return Err(DecodeError::InvalidValue {
                    field: "peering member delegation",
                    reason: "delegation flag must be zero or one",
                }
                .into());
            }
        };
        r.done()?;
        let credential = Self {
            relation,
            issuing_network,
            member,
            subject_kind,
            holder_public,
            holder_noise,
            group,
            data: permissions & 1 != 0,
            relay: permissions & 2 != 0,
            generation,
            policy_version,
            not_before,
            expires,
            issuer,
            delegation,
            signature,
        };
        credential.validate()?;
        if credential.issuer == [0; 32] {
            return Err(DecodeError::ZeroField {
                field: "peering member issuer",
            }
            .into());
        }
        Ok(credential)
    }

    /// 验证成员凭据的签发网络、关系、有效期、委派和签名；调用方另行核对主体身份。
    pub fn verify_for_network(
        &self,
        root: [u8; 32],
        expected_network: NetworkId,
        expected_relation: PeeringRelationId,
        now: u64,
        require_data: bool,
    ) -> Result<()> {
        self.validate()?;
        if self.issuing_network != expected_network
            || self.relation != expected_relation
            || !(self.not_before..self.expires).contains(&now)
            || require_data && !self.data
            || self.issuer == [0; 32]
        {
            return Err(Error::Rpc(RpcFailure::PeeringDenied));
        }
        if self.issuer == root {
            // 根直接签发。
        } else {
            let delegation = self
                .delegation
                .as_ref()
                .ok_or(Error::Rpc(RpcFailure::PeeringIssuerNotDelegated))?;
            delegation.verify(
                root,
                expected_network,
                expected_relation,
                DELEGATION_PURPOSE_MEMBER,
                now,
            )?;
            if self.not_before < delegation.not_before || self.expires > delegation.expires {
                return Err(Error::Rpc(RpcFailure::PeeringDelegationExpired));
            }
        }
        identity::verify_signature(&self.issuer, &signed(CREDENTIAL_DOMAIN, &self.body()), &self.signature)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn verify_for_peer(
        &self,
        root: [u8; 32],
        expected_network: NetworkId,
        expected_relation: PeeringRelationId,
        expected_member: NodeId,
        expected_noise: &[u8],
        now: u64,
        require_data: bool,
    ) -> Result<()> {
        self.validate()?;
        if self.issuing_network != expected_network
            || self.relation != expected_relation
            || self.member != expected_member
            || self.holder_noise.as_slice() != expected_noise
            || !(self.not_before..self.expires).contains(&now)
            || require_data && !self.data
            || self.issuer == [0; 32]
        {
            return Err(Error::Rpc(RpcFailure::PeeringDenied));
        }
        if self.issuer == root {
            // 根直接签发。
        } else {
            let delegation = self
                .delegation
                .as_ref()
                .ok_or(Error::Rpc(RpcFailure::PeeringIssuerNotDelegated))?;
            delegation.verify(
                root,
                expected_network,
                expected_relation,
                DELEGATION_PURPOSE_MEMBER,
                now,
            )?;
            if self.not_before < delegation.not_before || self.expires > delegation.expires {
                return Err(Error::Rpc(RpcFailure::PeeringDelegationExpired));
            }
        }
        identity::verify_signature(&self.issuer, &signed(CREDENTIAL_DOMAIN, &self.body()), &self.signature)
    }
}

fn signed(domain: &[u8], body: &[u8]) -> Vec<u8> {
    let mut out = domain.to_vec();
    out.extend(body);
    out
}

/// 两端互认成员凭据的独立 Noise 握手；凭据携带在第二、第三消息中。
pub struct RelationHandshake {
    state: snow::HandshakeState,
    role: RelationRole,
    relation: PeeringRelationId,
    peer_credential: Option<PeeringMemberCredential>,
    /// 隐私成员通道中发起方预先知道的远端身份；响应方在加密凭据到达前未知双方身份。
    expected: Option<NodeId>,
    phase: u8,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RelationRole {
    Initiator,
    Responder,
}

/// 不可靠传输上的显式 nonce 密文；接收方维护重放窗口，接受乱序但拒绝重复。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SealedRelation {
    pub nonce: u64,
    pub ciphertext: Vec<u8>,
}

const REPLAY_WINDOW_BITS: u32 = 128;

#[derive(Default)]
struct ReplayWindow {
    initialized: bool,
    highest: u64,
    seen: u128,
}

impl ReplayWindow {
    fn allows(&self, nonce: u64) -> bool {
        if !self.initialized || nonce > self.highest {
            return true;
        }
        let age = self.highest - nonce;
        age < u64::from(REPLAY_WINDOW_BITS) && self.seen & (1u128 << age) == 0
    }

    fn commit(&mut self, nonce: u64) {
        if !self.initialized {
            self.initialized = true;
            self.highest = nonce;
            self.seen = 1;
            return;
        }
        if nonce > self.highest {
            let delta = nonce - self.highest;
            self.seen = if delta >= u64::from(REPLAY_WINDOW_BITS) {
                0
            } else {
                self.seen << delta
            };
            self.highest = nonce;
        }
        let age = self.highest - nonce;
        self.seen |= 1u128 << age;
    }
}

pub struct RelationTransport {
    state: snow::StatelessTransportState,
    binding: [u8; 32],
    next_nonce: u64,
    replay: ReplayWindow,
}

impl RelationTransport {
    pub fn binding(&self) -> [u8; 32] {
        self.binding
    }

    pub fn seal(&mut self, plaintext: &[u8]) -> Result<SealedRelation> {
        if plaintext.is_empty() || plaintext.len() > TRANSPORT_MAX_CIPHERTEXT - 32 {
            return Err(Error::Rpc(RpcFailure::RequestTooLarge));
        }
        let nonce = self.next_nonce;
        if nonce == u64::MAX {
            return Err(Error::Invalid("RELATION_TRANSPORT_EXHAUSTED"));
        }
        let mut out = vec![0u8; plaintext.len() + 64];
        let n = self.state.write_message(nonce, plaintext, &mut out)?;
        out.truncate(n);
        self.next_nonce += 1;
        Ok(SealedRelation { nonce, ciphertext: out })
    }

    pub fn open(&mut self, nonce: u64, ciphertext: &[u8]) -> Result<Vec<u8>> {
        if nonce == u64::MAX {
            return Err(Error::Rpc(RpcFailure::InvalidArgument));
        }
        if ciphertext.is_empty() || ciphertext.len() > TRANSPORT_MAX_CIPHERTEXT {
            return Err(Error::Rpc(RpcFailure::InvalidArgument));
        }
        if !self.replay.allows(nonce) {
            return Err(Error::Invalid("RELATION_TRANSPORT_REPLAY"));
        }
        let mut out = vec![0u8; ciphertext.len()];
        let n = self.state.read_message(nonce, ciphertext, &mut out)?;
        out.truncate(n);
        self.replay.commit(nonce);
        Ok(out)
    }
}

fn handshake_prologue(relation: PeeringRelationId, initiator: NodeId, responder: NodeId) -> Vec<u8> {
    let mut out = HANDSHAKE_PROLOGUE.to_vec();
    out.extend(relation.bytes());
    out.extend(initiator);
    out.extend(responder);
    out
}

impl RelationHandshake {
    pub fn initiator(local: &Identity, relation: PeeringRelationId, remote: NodeId) -> Result<Self> {
        Self::initiator_subject(local, relation, local.id(), remote)
    }

    pub fn initiator_subject(
        local: &Identity,
        relation: PeeringRelationId,
        local_subject: NodeId,
        remote: NodeId,
    ) -> Result<Self> {
        if relation.bytes() == [0; 32] || remote == [0; 32] || local_subject == [0; 32] || local_subject == remote {
            return Err(DecodeError::InvalidValue {
                field: "relation handshake",
                reason: "invalid relation or peer identity",
            }
            .into());
        }
        let prologue = handshake_prologue(relation, local_subject, remote);
        let state = snow::Builder::new(NOISE.parse()?)
            .local_private_key(local.private())?
            .prologue(&prologue)?
            .build_initiator()?;
        Ok(Self {
            state,
            role: RelationRole::Initiator,
            relation,
            peer_credential: None,
            expected: None,
            phase: 0,
        })
    }

    pub fn responder(local: &Identity, relation: PeeringRelationId, remote: NodeId) -> Result<Self> {
        Self::responder_subject(local, relation, local.id(), remote)
    }

    pub fn responder_subject(
        local: &Identity,
        relation: PeeringRelationId,
        local_subject: NodeId,
        remote: NodeId,
    ) -> Result<Self> {
        if relation.bytes() == [0; 32] || remote == [0; 32] || local_subject == [0; 32] || local_subject == remote {
            return Err(DecodeError::InvalidValue {
                field: "relation handshake",
                reason: "invalid relation or peer identity",
            }
            .into());
        }
        let prologue = handshake_prologue(relation, remote, local_subject);
        let state = snow::Builder::new(NOISE.parse()?)
            .local_private_key(local.private())?
            .prologue(&prologue)?
            .build_responder()?;
        Ok(Self {
            state,
            role: RelationRole::Responder,
            relation,
            peer_credential: None,
            expected: None,
            phase: 0,
        })
    }

    fn member_prologue(relation: PeeringRelationId) -> Vec<u8> {
        let mut out = MEMBER_HANDSHAKE_PROLOGUE.to_vec();
        out.extend(relation.bytes());
        out
    }

    /// 隐私成员通道内的握手前两条消息不携带任何成员身份，响应方也不需要预先知道发起者；
    /// 身份在 Noise 加密的凭据消息中才被揭示并核验。
    pub fn member_initiator(local: &Identity, relation: PeeringRelationId, remote: NodeId) -> Result<Self> {
        if relation.bytes() == [0; 32] || remote == [0; 32] || local.id() == remote {
            return Err(DecodeError::InvalidValue {
                field: "member handshake",
                reason: "invalid relation or peer identity",
            }
            .into());
        }
        let prologue = Self::member_prologue(relation);
        let state = snow::Builder::new(NOISE.parse()?)
            .local_private_key(local.private())?
            .prologue(&prologue)?
            .build_initiator()?;
        Ok(Self {
            state,
            role: RelationRole::Initiator,
            relation,
            peer_credential: None,
            expected: Some(remote),
            phase: 0,
        })
    }

    pub fn member_responder(local: &Identity, relation: PeeringRelationId) -> Result<Self> {
        if relation.bytes() == [0; 32] {
            return Err(DecodeError::InvalidValue {
                field: "member handshake",
                reason: "invalid relation",
            }
            .into());
        }
        let prologue = Self::member_prologue(relation);
        let state = snow::Builder::new(NOISE.parse()?)
            .local_private_key(local.private())?
            .prologue(&prologue)?
            .build_responder()?;
        Ok(Self {
            state,
            role: RelationRole::Responder,
            relation,
            peer_credential: None,
            expected: None,
            phase: 0,
        })
    }

    pub fn relation(&self) -> PeeringRelationId {
        self.relation
    }

    pub fn peer_credential(&self) -> Option<&PeeringMemberCredential> {
        self.peer_credential.as_ref()
    }

    pub fn write(&mut self, credential: Option<&PeeringMemberCredential>, now: u64) -> Result<Vec<u8>> {
        let _ = now;
        let mut out = vec![0u8; HANDSHAKE_MESSAGE_MAX];
        let payload = match (self.role, self.phase) {
            (RelationRole::Initiator, 0) => {
                if credential.is_some() {
                    return Err(Error::Invalid("RELATION_HANDSHAKE_PAYLOAD"));
                }
                Vec::new()
            }
            (RelationRole::Responder, 1) | (RelationRole::Initiator, 2) => {
                let credential = credential.ok_or(Error::Invalid("RELATION_HANDSHAKE_PAYLOAD"))?;
                if credential.relation != self.relation {
                    return Err(Error::Rpc(RpcFailure::PeeringDenied));
                }
                credential.encode()?
            }
            _ => return Err(Error::Invalid("RELATION_HANDSHAKE_STATE")),
        };
        let n = self.state.write_message(&payload, &mut out)?;
        out.truncate(n);
        self.phase += 1;
        Ok(out)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn read(
        &mut self,
        message: &[u8],
        root: [u8; 32],
        expected_network: NetworkId,
        expected_relation: PeeringRelationId,
        expected_member: NodeId,
        require_data: bool,
        now: u64,
    ) -> Result<()> {
        if message.len() > HANDSHAKE_MESSAGE_MAX {
            return Err(DecodeError::OutOfRange {
                field: "relation handshake message",
                actual: message.len() as u64,
            }
            .into());
        }
        if expected_relation != self.relation {
            return Err(Error::Rpc(RpcFailure::PeeringDenied));
        }
        let mut payload = vec![0u8; HANDSHAKE_MESSAGE_MAX];
        let n = self.state.read_message(message, &mut payload)?;
        payload.truncate(n);
        match (self.role, self.phase) {
            (RelationRole::Responder, 0) => {
                if !payload.is_empty() {
                    return Err(Error::Invalid("RELATION_HANDSHAKE_PAYLOAD"));
                }
                self.phase = 1;
                Ok(())
            }
            (RelationRole::Initiator, 1) | (RelationRole::Responder, 2) => {
                let credential = PeeringMemberCredential::decode(&payload)?;
                let remote_noise = self
                    .state
                    .get_remote_static()
                    .ok_or(Error::Rpc(RpcFailure::PeeringDenied))?;
                credential.verify_for_peer(
                    root,
                    expected_network,
                    expected_relation,
                    expected_member,
                    remote_noise,
                    now,
                    require_data,
                )?;
                self.peer_credential = Some(credential);
                self.phase += 1;
                Ok(())
            }
            _ => Err(Error::Invalid("RELATION_HANDSHAKE_STATE")),
        }
    }

    /// 隐私成员通道读取握手消息，返回本步验证出的对端成员身份：
    /// 响应方读取首消息时未知对端身份返回 `None`；发起方验证第二消息中的响应方凭据；
    /// 响应方验证第三消息中的发起方凭据后才得到发起者身份。
    pub fn read_member(
        &mut self,
        message: &[u8],
        root: [u8; 32],
        expected_network: NetworkId,
        expected_relation: PeeringRelationId,
        now: u64,
    ) -> Result<Option<NodeId>> {
        if message.len() > HANDSHAKE_MESSAGE_MAX {
            return Err(DecodeError::OutOfRange {
                field: "member handshake message",
                actual: message.len() as u64,
            }
            .into());
        }
        if expected_relation != self.relation {
            return Err(Error::Rpc(RpcFailure::PeeringDenied));
        }
        let mut payload = vec![0u8; HANDSHAKE_MESSAGE_MAX];
        let n = self.state.read_message(message, &mut payload)?;
        payload.truncate(n);
        match (self.role, self.phase) {
            (RelationRole::Responder, 0) => {
                if !payload.is_empty() {
                    return Err(Error::Invalid("RELATION_HANDSHAKE_PAYLOAD"));
                }
                self.phase = 1;
                Ok(None)
            }
            (RelationRole::Initiator, 1) => {
                let credential = PeeringMemberCredential::decode(&payload)?;
                let remote_noise = self
                    .state
                    .get_remote_static()
                    .ok_or(Error::Rpc(RpcFailure::PeeringDenied))?;
                let expected = self.expected.ok_or(Error::Rpc(RpcFailure::PeeringDenied))?;
                credential.verify_for_peer(
                    root,
                    expected_network,
                    expected_relation,
                    expected,
                    remote_noise,
                    now,
                    false,
                )?;
                if !credential.relay {
                    return Err(Error::Rpc(RpcFailure::PeeringDenied));
                }
                self.peer_credential = Some(credential);
                self.phase += 1;
                Ok(Some(expected))
            }
            (RelationRole::Responder, 2) => {
                let credential = PeeringMemberCredential::decode(&payload)?;
                let remote_noise = self
                    .state
                    .get_remote_static()
                    .ok_or(Error::Rpc(RpcFailure::PeeringDenied))?;
                let member = credential.member;
                credential.verify_for_peer(
                    root,
                    expected_network,
                    expected_relation,
                    member,
                    remote_noise,
                    now,
                    false,
                )?;
                if !credential.relay {
                    return Err(Error::Rpc(RpcFailure::PeeringDenied));
                }
                self.peer_credential = Some(credential);
                self.phase += 1;
                Ok(Some(member))
            }
            _ => Err(Error::Invalid("RELATION_HANDSHAKE_STATE")),
        }
    }

    pub fn finish(self) -> Result<RelationTransport> {
        let expected_phase = 3;
        if self.phase != expected_phase || !self.state.is_handshake_finished() {
            return Err(Error::Invalid("RELATION_HANDSHAKE_INCOMPLETE"));
        }
        let binding = *blake3::hash(self.state.get_handshake_hash()).as_bytes();
        let state = self.state.into_stateless_transport_mode()?;
        Ok(RelationTransport {
            state,
            binding,
            next_nonce: 0,
            replay: ReplayWindow::default(),
        })
    }
}

/// 隐私中继通道内的成员握手帧：只包含关系标识与 Noise 消息，不含成员 NodeID。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MemberHandshakeFrame {
    pub relation: PeeringRelationId,
    pub message: Vec<u8>,
}

impl MemberHandshakeFrame {
    pub fn encode(&self) -> Result<Vec<u8>> {
        if self.relation.bytes() == [0; 32] || self.message.is_empty() || self.message.len() > HANDSHAKE_MESSAGE_MAX {
            return Err(DecodeError::OutOfRange {
                field: "member handshake frame",
                actual: self.message.len() as u64,
            }
            .into());
        }
        let mut out = MEMBER_HANDSHAKE_FRAME_MAGIC.to_vec();
        out.extend(self.relation.bytes());
        out.extend((self.message.len() as u16).to_be_bytes());
        out.extend(&self.message);
        Ok(out)
    }

    pub fn is_frame(bytes: &[u8]) -> bool {
        bytes.starts_with(MEMBER_HANDSHAKE_FRAME_MAGIC)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < 4 + 32 + 2 || bytes.len() > MEMBER_HANDSHAKE_FRAME_MAX || !Self::is_frame(bytes) {
            return Err(DecodeError::InvalidLength {
                field: "member handshake frame",
                expected: MEMBER_HANDSHAKE_FRAME_MAX,
                actual: bytes.len(),
            }
            .into());
        }
        let relation = PeeringRelationId::from_bytes(
            bytes[4..36]
                .try_into()
                .expect("checked member handshake relation width"),
        )?;
        let length = usize::from(u16::from_be_bytes([bytes[36], bytes[37]]));
        if length == 0 || length > HANDSHAKE_MESSAGE_MAX || bytes.len() != 38 + length {
            return Err(DecodeError::InvalidLength {
                field: "member handshake message",
                expected: HANDSHAKE_MESSAGE_MAX,
                actual: length,
            }
            .into());
        }
        Ok(Self {
            relation,
            message: bytes[38..].to_vec(),
        })
    }
}

/// 原始 UDP 上的关系握手与加密传输帧。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RelationHandshakeFrame {
    pub relation: PeeringRelationId,
    pub peer: NodeId,
    pub message: Vec<u8>,
}

impl RelationHandshakeFrame {
    pub fn encode(&self) -> Result<Vec<u8>> {
        if self.peer == [0; 32] || self.message.is_empty() || self.message.len() > HANDSHAKE_MESSAGE_MAX {
            return Err(DecodeError::OutOfRange {
                field: "relation handshake frame",
                actual: self.message.len() as u64,
            }
            .into());
        }
        let mut out = HANDSHAKE_FRAME_MAGIC.to_vec();
        out.extend(self.relation.bytes());
        out.extend(self.peer);
        out.extend((self.message.len() as u16).to_be_bytes());
        out.extend(&self.message);
        Ok(out)
    }

    pub fn is_frame(bytes: &[u8]) -> bool {
        bytes.starts_with(HANDSHAKE_FRAME_MAGIC)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < 4 + 32 + 32 + 2 || bytes.len() > RELATION_HANDSHAKE_FRAME_MAX || !Self::is_frame(bytes) {
            return Err(DecodeError::InvalidLength {
                field: "relation handshake frame",
                expected: RELATION_HANDSHAKE_FRAME_MAX,
                actual: bytes.len(),
            }
            .into());
        }
        let relation = PeeringRelationId::from_bytes(bytes[4..36].try_into().expect("fixed relation id"))?;
        let peer: NodeId = bytes[36..68].try_into().expect("fixed peer identity");
        if peer == [0; 32] {
            return Err(DecodeError::ZeroField {
                field: "relation handshake peer",
            }
            .into());
        }
        let len = u16::from_be_bytes(bytes[68..70].try_into().expect("fixed length")) as usize;
        if len == 0 || len > HANDSHAKE_MESSAGE_MAX || bytes.len() != 70 + len {
            return Err(DecodeError::OutOfRange {
                field: "relation handshake frame length",
                actual: len as u64,
            }
            .into());
        }
        Ok(Self {
            relation,
            peer,
            message: bytes[70..].to_vec(),
        })
    }
}

const TRANSPORT_FRAME_HEADER_LEN: usize = 4 + 32 + 8 + 2;
/// Relation 帧在 UDP 载荷中除明文外的固定开销：帧头与 Noise 认证标签。
pub const RELATION_TRANSPORT_OVERHEAD: usize = TRANSPORT_FRAME_HEADER_LEN + 16;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RelationTransportFrame {
    pub relation: PeeringRelationId,
    pub nonce: u64,
    pub ciphertext: Vec<u8>,
}

impl RelationTransportFrame {
    pub fn encode(&self) -> Result<Vec<u8>> {
        if self.nonce == u64::MAX {
            return Err(DecodeError::InvalidValue {
                field: "relation transport nonce",
                reason: "nonce must not be u64::MAX",
            }
            .into());
        }
        if self.ciphertext.is_empty() || self.ciphertext.len() > TRANSPORT_MAX_CIPHERTEXT {
            return Err(DecodeError::OutOfRange {
                field: "relation transport frame",
                actual: self.ciphertext.len() as u64,
            }
            .into());
        }
        let mut out = Vec::with_capacity(TRANSPORT_FRAME_HEADER_LEN + self.ciphertext.len());
        out.extend(TRANSPORT_FRAME_MAGIC);
        out.extend(self.relation.bytes());
        out.extend(self.nonce.to_be_bytes());
        out.extend((self.ciphertext.len() as u16).to_be_bytes());
        out.extend(&self.ciphertext);
        Ok(out)
    }

    pub fn is_frame(bytes: &[u8]) -> bool {
        bytes.starts_with(TRANSPORT_FRAME_MAGIC)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < TRANSPORT_FRAME_HEADER_LEN
            || bytes.len() > RELATION_TRANSPORT_FRAME_MAX
            || !Self::is_frame(bytes)
        {
            return Err(DecodeError::InvalidLength {
                field: "relation transport frame",
                expected: RELATION_TRANSPORT_FRAME_MAX,
                actual: bytes.len(),
            }
            .into());
        }
        let relation = PeeringRelationId::from_bytes(bytes[4..36].try_into().expect("fixed relation id"))?;
        let nonce = u64::from_be_bytes(bytes[36..44].try_into().expect("fixed nonce"));
        let len = u16::from_be_bytes(bytes[44..46].try_into().expect("fixed length")) as usize;
        if nonce == u64::MAX {
            return Err(DecodeError::InvalidValue {
                field: "relation transport nonce",
                reason: "nonce must not be u64::MAX",
            }
            .into());
        }
        if len == 0 || len > TRANSPORT_MAX_CIPHERTEXT || bytes.len() != TRANSPORT_FRAME_HEADER_LEN + len {
            return Err(DecodeError::OutOfRange {
                field: "relation transport frame length",
                actual: len as u64,
            }
            .into());
        }
        Ok(Self {
            relation,
            nonce,
            ciphertext: bytes[TRANSPORT_FRAME_HEADER_LEN..].to_vec(),
        })
    }
}

struct Reader<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn new(bytes: &'a [u8], pos: usize) -> Result<Self> {
        if pos > bytes.len() {
            return Err(DecodeError::UnexpectedEof { needed: pos }.into());
        }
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

    const NET_A: NetworkId = [0xa1; 6];
    const NET_B: NetworkId = [0xb2; 6];
    const NOW: u64 = 10_000;

    fn relation() -> PeeringRelationId {
        PeeringRelationId::derive(NET_A, &[0xaa; 32], NET_B, &[0xbb; 32]).unwrap()
    }

    #[test]
    fn member_credentials_bind_network_identity_and_permissions() {
        let root = Identity::generate().unwrap();
        let holder = Identity::generate().unwrap();
        let credential =
            PeeringMemberCredential::new(relation(), NET_A, &holder, Some(7), true, false, 1, 1, NOW, NOW + 60)
                .unwrap()
                .sign(&root)
                .unwrap();
        let bytes = credential.encode().unwrap();
        let decoded = PeeringMemberCredential::decode(&bytes).unwrap();
        assert_eq!(decoded, credential);
        decoded
            .verify_for_peer(
                root.public(),
                NET_A,
                relation(),
                holder.id(),
                &holder.noise_public(),
                NOW + 1,
                true,
            )
            .unwrap();
        assert!(
            decoded
                .verify_for_peer(
                    root.public(),
                    NET_B,
                    relation(),
                    holder.id(),
                    &holder.noise_public(),
                    NOW + 1,
                    true,
                )
                .is_err()
        );
        assert!(
            decoded
                .verify_for_peer(
                    root.public(),
                    NET_A,
                    relation(),
                    holder.id(),
                    &Identity::generate().unwrap().noise_public(),
                    NOW + 1,
                    true,
                )
                .is_err()
        );
        assert!(
            decoded
                .verify_for_peer(
                    root.public(),
                    NET_A,
                    relation(),
                    holder.id(),
                    &holder.noise_public(),
                    NOW + 60,
                    true,
                )
                .is_err()
        );
    }

    #[test]
    fn privacy_member_handshake_hides_identities_until_encrypted_credentials() {
        let root_a = Identity::generate().unwrap();
        let root_b = Identity::generate().unwrap();
        let initiator_id = Identity::generate().unwrap();
        let responder_id = Identity::generate().unwrap();
        let initiator_credential =
            PeeringMemberCredential::new(relation(), NET_A, &initiator_id, None, true, true, 1, 1, NOW, NOW + 60)
                .unwrap()
                .sign(&root_a)
                .unwrap();
        let responder_credential =
            PeeringMemberCredential::new(relation(), NET_B, &responder_id, None, true, true, 1, 1, NOW, NOW + 60)
                .unwrap()
                .sign(&root_b)
                .unwrap();
        let mut initiator = RelationHandshake::member_initiator(&initiator_id, relation(), responder_id.id()).unwrap();
        let mut responder = RelationHandshake::member_responder(&responder_id, relation()).unwrap();
        let hidden = [
            initiator_id.id(),
            responder_id.id(),
            initiator_id.public(),
            responder_id.public(),
        ];
        let contains_identity = |message: &[u8]| {
            hidden
                .iter()
                .any(|value| message.windows(32).any(|window| window == value.as_slice()))
        };
        let first = initiator.write(None, NOW).unwrap();
        assert!(!contains_identity(&first));
        assert_eq!(
            responder
                .read_member(&first, root_a.public(), NET_A, relation(), NOW)
                .unwrap(),
            None
        );
        let second = responder.write(Some(&responder_credential), NOW).unwrap();
        assert!(!contains_identity(&second));
        assert_eq!(
            initiator
                .read_member(&second, root_b.public(), NET_B, relation(), NOW)
                .unwrap(),
            Some(responder_id.id())
        );
        let third = initiator.write(Some(&initiator_credential), NOW).unwrap();
        assert!(!contains_identity(&third));
        assert_eq!(
            responder
                .read_member(&third, root_a.public(), NET_A, relation(), NOW)
                .unwrap(),
            Some(initiator_id.id())
        );
        let mut left = initiator.finish().unwrap();
        let mut right = responder.finish().unwrap();
        assert_eq!(left.binding(), right.binding());
        let sealed = left.seal(b"member payload").unwrap();
        assert_eq!(right.open(sealed.nonce, &sealed.ciphertext).unwrap(), b"member payload");

        let frame = MemberHandshakeFrame {
            relation: relation(),
            message: first.clone(),
        }
        .encode()
        .unwrap();
        assert!(!contains_identity(&frame));
        assert_eq!(MemberHandshakeFrame::decode(&frame).unwrap().message, first);
    }

    #[test]
    fn relation_noise_authenticates_both_members_and_seals_transport() {
        let root_a = Identity::generate().unwrap();
        let root_b = Identity::generate().unwrap();
        let local = Identity::generate().unwrap();
        let peer = Identity::generate().unwrap();
        let local_credential =
            PeeringMemberCredential::new(relation(), NET_A, &local, None, true, false, 1, 1, NOW, NOW + 60)
                .unwrap()
                .sign(&root_a)
                .unwrap();
        let peer_credential =
            PeeringMemberCredential::new(relation(), NET_B, &peer, None, true, false, 1, 1, NOW, NOW + 60)
                .unwrap()
                .sign(&root_b)
                .unwrap();
        let mut initiator = RelationHandshake::initiator(&local, relation(), peer.id()).unwrap();
        let mut responder = RelationHandshake::responder(&peer, relation(), local.id()).unwrap();
        let first = initiator.write(None, NOW).unwrap();
        responder
            .read(&first, root_a.public(), NET_A, relation(), local.id(), true, NOW)
            .unwrap();
        let second = responder.write(Some(&peer_credential), NOW).unwrap();
        initiator
            .read(&second, root_b.public(), NET_B, relation(), peer.id(), true, NOW)
            .unwrap();
        let third = initiator.write(Some(&local_credential), NOW).unwrap();
        responder
            .read(&third, root_a.public(), NET_A, relation(), local.id(), true, NOW)
            .unwrap();
        let mut left = initiator.finish().unwrap();
        let mut right = responder.finish().unwrap();
        assert_eq!(left.binding(), right.binding());
        let sealed = left.seal(b"opaque business packet").unwrap();
        assert_eq!(
            right.open(sealed.nonce, &sealed.ciphertext).unwrap(),
            b"opaque business packet"
        );

        let handshake_frame = RelationHandshakeFrame {
            relation: relation(),
            peer: local.id(),
            message: vec![0x33; 64],
        }
        .encode()
        .unwrap();
        assert_eq!(
            RelationHandshakeFrame::decode(&handshake_frame).unwrap(),
            RelationHandshakeFrame {
                relation: relation(),
                peer: local.id(),
                message: vec![0x33; 64],
            }
        );
        let transport_frame = RelationTransportFrame {
            relation: relation(),
            nonce: 7,
            ciphertext: vec![0x44; 96],
        }
        .encode()
        .unwrap();
        assert_eq!(
            RelationTransportFrame::decode(&transport_frame).unwrap(),
            RelationTransportFrame {
                relation: relation(),
                nonce: 7,
                ciphertext: vec![0x44; 96],
            }
        );
    }
}
