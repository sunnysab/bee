//! Bounded signed topology records and the confirmed adjacency graph (ADR-0009).
//!
//! Two clocks enter this module and they are not interchangeable: `wall` is the UNIX
//! second clock that membership tickets and record windows are checked against
//! (`NotBefore <= wall < Expires`), `now` is the local monotonic millisecond clock used
//! for record liveness. The remaining wire lease is converted once at ingest into a
//! monotonic deadline, so a later wall-clock step cannot revive or shorten a record.
//!
//! 本网记录及跨网邻接由已认证的成员邻居传播；直连跨网记录绑定 peering 会话。
//! 拓扑记录仅表明邻接，不授予成员资格或转发权限。Noise 握手摘要是公开材料，
//! Hop 和会话密钥不出现在记录内。
use crate::RpcFailure;
use crate::discovery::EndpointHint;
use crate::identity::{Identity, node_id};
use crate::membership::Members;
use crate::transport::TransportKind;
use crate::{Error, HintError, NetworkId, NodeId, PathError, Result, SequenceError, TopologyError};
use ed25519_dalek::{Signature, VerifyingKey};
use std::collections::BTreeMap;

const MAGIC: [u8; 4] = *b"TOPO";
const DOMAIN: &[u8] = b"mesh-topology-v1\0";
const KIND_NODE: u8 = 1;
const KIND_LINK: u8 = 2;
const KIND_GATEWAYS: u8 = 0x05;
/// 每条签名网关公告可携带的提示总数。
pub const MAX_GATEWAY_HINTS: usize = 32;
const KIND_CROSS_LINK: u8 = 0x04;
const PREFIX_LEN: usize = 69;
const SIG_LEN: usize = 64;
const MAX_RECORD: usize = 800;
const TICKET_LEN: usize = crate::membership::TICKET_LEN;
const HINT_LEN: usize = 22;
/// Maximum number of endpoint hints in a signed Node record.
pub const MAX_HINTS: usize = 4;
/// Wire windows are UNIX seconds; the ADR caps a record at 30s with 5s of skew.
const MAX_TTL_SECS: u64 = 30;
const MAX_SKEW_SECS: u64 = 5;
const MAX_COST: u32 = 1_000_000;
const MAX_NODES: usize = 128;
const MAX_LINKS: usize = 2048;
const MAX_CROSS_LINKS: usize = 2048;
const MAX_LINKS_PER_ORIGIN: usize = 16;

const STATUS_UP: u8 = 1;
const STATUS_DOWN: u8 = 2;

// Node payload layout: static 0..32, boot 32..48, features 48..56, relay 56,
// ticket 57..220, hint count 220, hints 221...
const NODE_TICKET: std::ops::Range<usize> = 57..NODE_HINTS;
const NODE_HINTS: usize = 57 + TICKET_LEN;
const NODE_FIXED: usize = NODE_HINTS + 1;
const LINK_PAYLOAD: usize = 102;
// 跨网载荷沿用 Link 的前缀，尾部为对端 6 字节 NetworkId 和 16 字节 peering 标识。
const CROSS_PEER_END: usize = 108;
const CROSS_LINK_PAYLOAD: usize = CROSS_PEER_END + 16;

fn transport_byte(kind: TransportKind) -> u8 {
    match kind {
        TransportKind::Udp4 => 1,
        TransportKind::Udp6 => 2,
        TransportKind::Tcp4 => 3,
        TransportKind::Tcp6 => 4,
    }
}

fn transport_from(byte: u8) -> Result<TransportKind> {
    match byte {
        1 => Ok(TransportKind::Udp4),
        2 => Ok(TransportKind::Udp6),
        3 => Ok(TransportKind::Tcp4),
        4 => Ok(TransportKind::Tcp6),
        _ => Err(Error::Decode(crate::DecodeError::InvalidValue {
            field: "topology transport",
            reason: "unknown transport",
        })),
    }
}

/// Hints are deduplicated on their canonical encoding, not on struct equality.
fn unique_hints(endpoints: &[EndpointHint]) -> Result<()> {
    let mut seen: Vec<[u8; HINT_LEN]> = Vec::with_capacity(endpoints.len());
    for hint in endpoints {
        let bytes = hint.encode()?;
        if seen.iter().any(|known| known[..20] == bytes[..20]) {
            return Err(Error::Decode(crate::DecodeError::InvalidValue {
                field: "topology hints",
                reason: "duplicate endpoint",
            }));
        }
        seen.push(bytes);
    }
    Ok(())
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Body {
    /// 本网网关的已认证跨网上下文摘要。空列表撤销先前公布的可达性。
    Gateways {
        boot: [u8; 16],
        contexts: Vec<[u8; 16]>,
    },
    Node {
        noise_static: [u8; 32],
        boot: [u8; 16],
        features: u64,
        relay: bool,
        ticket: Vec<u8>,
        endpoints: Vec<EndpointHint>,
    },
    Link {
        neighbor: NodeId,
        boot: [u8; 16],
        peer_boot: [u8; 16],
        /// Public Neighbor Noise transcript hash (`h_final`), never a Hop or session key.
        proof: [u8; 32],
        up: bool,
        transport: TransportKind,
        cost: u32,
    },
    /// 跨网邻接可由已验证的会话对端或本网成员转发；签发方网络取自 `Record::network`。
    CrossLink {
        peer_network: NetworkId,
        neighbor: NodeId,
        boot: [u8; 16],
        peer_boot: [u8; 16],
        /// 公开的跨网 Noise 握手 transcript hash。
        proof: [u8; 32],
        up: bool,
        transport: TransportKind,
        cost: u32,
        peering: [u8; 16],
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Record {
    pub network: NetworkId,
    pub public: [u8; 32],
    pub sequence: u64,
    pub issued: u64,
    pub expires: u64,
    pub body: Body,
    pub signature: [u8; 64],
}

/// Membership facts a record may rely on. Kept separate from `Members` so record and
/// graph checks stay testable without authority fixtures.
#[derive(Clone, Copy)]
struct Grant {
    network: NetworkId,
    /// Raw `SubjectPublic` from the current ticket; `NodeId` is derived from it.
    public: [u8; 32],
    revision: u64,
    expires: u64,
    relay: bool,
    data: bool,
}

impl Record {
    pub fn sign(
        body: Body,
        identity: &Identity,
        network: NetworkId,
        sequence: u64,
        issued: u64,
        expires: u64,
    ) -> Result<Self> {
        let mut record = Self {
            network,
            public: identity.public(),
            sequence,
            issued,
            expires,
            body,
            signature: [0; SIG_LEN],
        };
        record.check_structure()?;
        let mut input = DOMAIN.to_vec();
        input.extend(record.unsigned()?);
        record.signature = identity.sign(&input);
        Ok(record)
    }

    pub fn encode(&self) -> Result<Vec<u8>> {
        let mut out = self.unsigned()?;
        out.extend(self.signature);
        Ok(out)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < PREFIX_LEN + SIG_LEN || bytes.len() > MAX_RECORD {
            return Err(Error::Decode(crate::DecodeError::InvalidValue {
                field: "topology record length",
                reason: "outside bounds or inconsistent with payload",
            }));
        }
        if bytes[..4] != MAGIC {
            return Err(Error::Decode(crate::DecodeError::InvalidMagic {
                field: "topology record",
            }));
        }
        let payload_len = usize::from(u16::from_be_bytes(
            bytes[67..69].try_into().expect("width checked"),
        ));
        if PREFIX_LEN + payload_len + SIG_LEN != bytes.len() {
            return Err(crate::DecodeError::length(
                "topology record",
                PREFIX_LEN + payload_len + SIG_LEN,
                bytes.len(),
            )
            .into());
        }
        let body = Body::decode(bytes[4], &bytes[PREFIX_LEN..PREFIX_LEN + payload_len])?;
        Ok(Self {
            network: bytes[5..11].try_into().expect("width checked"),
            public: bytes[11..43].try_into().expect("width checked"),
            sequence: u64::from_be_bytes(bytes[43..51].try_into().expect("width checked")),
            issued: u64::from_be_bytes(bytes[51..59].try_into().expect("width checked")),
            expires: u64::from_be_bytes(bytes[59..67].try_into().expect("width checked")),
            body,
            signature: bytes[PREFIX_LEN + payload_len..]
                .try_into()
                .expect("width checked"),
        })
    }

    /// Checks the signed origin and bounded window, but grants no membership or adjacency.
    pub fn verify_origin(&self, network: NetworkId, wall: u64) -> Result<()> {
        if self.network != network {
            return Err(Error::Topology(TopologyError::NetworkMismatch));
        }
        self.check_received(wall)
    }

    /// Signature, record window and current authorization.
    pub fn verify(&self, members: &Members, wall: u64, now: u64) -> Result<()> {
        self.verify_parts(members, wall, now).map(|_| ())
    }

    pub fn id(&self) -> NodeId {
        node_id(&self.public)
    }

    /// Convert the wire lease (UNIX seconds) into a monotonic millisecond deadline.
    fn deadline(&self, wall: u64, now: u64) -> Result<u64> {
        if self.expires <= wall {
            return Err(Error::Path(PathError::Expired));
        }
        Ok(now.saturating_add((self.expires - wall) * 1_000))
    }

    fn kind(&self) -> u8 {
        match &self.body {
            Body::Node { .. } => KIND_NODE,
            Body::Gateways { .. } => KIND_GATEWAYS,
            Body::Link { .. } => KIND_LINK,
            Body::CrossLink { .. } => KIND_CROSS_LINK,
        }
    }

    fn payload(&self) -> Result<Vec<u8>> {
        let mut out = Vec::new();
        match &self.body {
            Body::Gateways { boot, contexts } => {
                out.extend(boot);
                for context in contexts {
                    out.extend(context);
                }
            }
            Body::Node {
                noise_static,
                boot,
                features,
                relay,
                ticket,
                endpoints,
            } => {
                if ticket.len() != TICKET_LEN {
                    return Err(Error::Rpc(crate::RpcFailure::BadTicketLength));
                }
                if endpoints.len() > MAX_HINTS {
                    return Err(Error::Hint(HintError::TooMany));
                }
                out.extend(noise_static);
                out.extend(boot);
                out.extend(features.to_be_bytes());
                out.push(u8::from(*relay));
                out.extend(ticket);
                out.push(endpoints.len() as u8);
                for hint in endpoints {
                    out.extend(hint.encode()?);
                }
            }
            Body::Link {
                neighbor,
                boot,
                peer_boot,
                proof,
                up,
                transport,
                cost,
            }
            | Body::CrossLink {
                neighbor,
                boot,
                peer_boot,
                proof,
                up,
                transport,
                cost,
                ..
            } => {
                out.extend(neighbor);
                out.extend(boot);
                out.extend(peer_boot);
                out.extend(proof);
                out.push(if *up { STATUS_UP } else { STATUS_DOWN });
                out.push(transport_byte(*transport));
                out.extend(cost.to_be_bytes());
                if let Body::CrossLink {
                    peer_network,
                    peering,
                    ..
                } = &self.body
                {
                    out.extend(peer_network);
                    out.extend(peering);
                }
            }
        }
        Ok(out)
    }

    /// Every byte the signature covers, in canonical order.
    fn unsigned(&self) -> Result<Vec<u8>> {
        let payload = self.payload()?;
        let payload_len = u16::try_from(payload.len()).map_err(|_| {
            Error::Decode(crate::DecodeError::InvalidValue {
                field: "topology payload length",
                reason: "outside bounds or inconsistent with record",
            })
        })?;
        let mut out = Vec::with_capacity(PREFIX_LEN + payload.len());
        out.extend(MAGIC);
        out.push(self.kind());
        out.extend(self.network);
        out.extend(self.public);
        out.extend(self.sequence.to_be_bytes());
        out.extend(self.issued.to_be_bytes());
        out.extend(self.expires.to_be_bytes());
        out.extend(payload_len.to_be_bytes());
        out.extend(payload);
        if out.len() + SIG_LEN > MAX_RECORD {
            return Err(Error::Decode(crate::DecodeError::InvalidValue {
                field: "topology record length",
                reason: "outside bounds or inconsistent with payload",
            }));
        }
        Ok(out)
    }

    /// Structure that must hold for both signing and receiving.
    fn check_structure(&self) -> Result<()> {
        self.check_body()?;
        if self.expires <= self.issued || self.expires - self.issued > MAX_TTL_SECS {
            return Err(Error::Decode(crate::DecodeError::InvalidValue {
                field: "topology lifetime",
                reason: "expiration must follow issue time and not exceed the TTL limit",
            }));
        }
        Ok(())
    }

    fn check_body(&self) -> Result<()> {
        if self.sequence == 0 {
            return Err(Error::Decode(crate::DecodeError::ZeroField {
                field: "sequence",
            }));
        }
        if self.public == [0; 32] {
            return Err(Error::Decode(crate::DecodeError::ZeroField {
                field: "origin",
            }));
        }
        match &self.body {
            Body::Gateways { boot, contexts } => {
                if *boot == [0; 16]
                    || contexts.len() > MAX_GATEWAY_HINTS
                    || contexts.windows(2).any(|pair| pair[0] >= pair[1])
                {
                    return Err(Error::Decode(crate::DecodeError::InvalidValue {
                        field: "gateway record",
                        reason: "invalid boot, count, order or encoding",
                    }));
                }
            }
            Body::Node {
                noise_static,
                boot,
                ticket,
                endpoints,
                ..
            } => {
                if noise_static == &[0; 32] {
                    return Err(Error::Decode(crate::DecodeError::ZeroField {
                        field: "noise static key",
                    }));
                }
                if boot == &[0; 16] {
                    return Err(Error::Decode(crate::DecodeError::ZeroField {
                        field: "boot identifier",
                    }));
                }
                if ticket.len() != TICKET_LEN {
                    return Err(Error::Rpc(crate::RpcFailure::BadTicketLength));
                }
                if endpoints.len() > MAX_HINTS {
                    return Err(Error::Hint(HintError::TooMany));
                }
                unique_hints(endpoints)?;
            }
            Body::Link {
                neighbor,
                boot,
                peer_boot,
                proof,
                cost,
                ..
            }
            | Body::CrossLink {
                neighbor,
                boot,
                peer_boot,
                proof,
                cost,
                ..
            } => {
                if *neighbor == [0; 32] {
                    return Err(Error::Decode(crate::DecodeError::ZeroField {
                        field: "neighbor",
                    }));
                }
                if *neighbor == self.id() {
                    return Err(Error::Decode(crate::DecodeError::InvalidValue {
                        field: "neighbor",
                        reason: "self link",
                    }));
                }
                if boot == &[0; 16] || peer_boot == &[0; 16] {
                    return Err(Error::Decode(crate::DecodeError::ZeroField {
                        field: "boot identifier",
                    }));
                }
                if proof == &[0; 32] {
                    return Err(Error::Decode(crate::DecodeError::ZeroField {
                        field: "link proof",
                    }));
                }
                if !(1..=MAX_COST).contains(cost) {
                    return Err(Error::Decode(crate::DecodeError::InvalidValue {
                        field: "link cost",
                        reason: "outside permitted range",
                    }));
                }
            }
        }
        if let Body::CrossLink {
            peer_network,
            peering,
            ..
        } = &self.body
        {
            if self.network == [0; 6] || *peer_network == [0; 6] || self.network == *peer_network {
                return Err(Error::Decode(crate::DecodeError::InvalidValue {
                    field: "cross-link networks",
                    reason: "networks must be nonzero and distinct",
                }));
            }
            if *peering == [0; 16] {
                return Err(Error::Decode(crate::DecodeError::ZeroField {
                    field: "peering identifier",
                }));
            }
        }
        Ok(())
    }

    /// Receive check against the UNIX second clock: structure, window, signature.
    fn check_received(&self, wall: u64) -> Result<()> {
        self.check_structure()?;
        if self.issued > wall.saturating_add(MAX_SKEW_SECS) {
            return Err(Error::Topology(TopologyError::IssuedInFuture));
        }
        if self.expires <= wall {
            return Err(Error::Path(PathError::Expired));
        }
        let key = VerifyingKey::from_bytes(&self.public)
            .map_err(|_| Error::Rpc(RpcFailure::BadPublicKey))?;
        let signature = Signature::from_slice(&self.signature)
            .map_err(|_| Error::Rpc(RpcFailure::BadSignature))?;
        let mut input = DOMAIN.to_vec();
        input.extend(self.unsigned()?);
        key.verify_strict(&input, &signature)
            .map_err(|_| Error::Rpc(RpcFailure::BadSignature))
    }

    fn verify_parts(&self, members: &Members, wall: u64, now: u64) -> Result<(Grant, Option<u64>)> {
        if matches!(self.body, Body::CrossLink { .. }) {
            return Err(Error::Decode(crate::DecodeError::InvalidValue {
                field: "topology record kind",
                reason: "unsupported in this context",
            }));
        }
        self.check_received(wall)?;
        let grant = self.grant(members, wall, now)?;
        self.check_grant(grant)?;
        // Capture the far end's current grant even if its Node record hasn't arrived yet.
        let peer_revision = if let Body::Link { neighbor, .. } = &self.body {
            Some(members.get(neighbor, wall, now)?.revision)
        } else {
            None
        };
        Ok((grant, peer_revision))
    }

    /// Boundary glue to lane A: the embedded ticket must be the member's current
    /// credential and the authorization window must be open now.
    fn grant(&self, members: &Members, wall: u64, now: u64) -> Result<Grant> {
        let id = self.id();
        let claims = members.get(&id, wall, now)?;
        if let Body::Node { ticket, .. } = &self.body {
            let current = members
                .ticket(&id)
                .ok_or(Error::Topology(TopologyError::TicketMismatch))?;
            if current.encode()?.as_slice() != ticket.as_slice() {
                return Err(Error::Topology(TopologyError::TicketMismatch));
            }
        }
        Ok(Grant {
            network: claims.network,
            public: claims.subject,
            revision: claims.revision,
            expires: claims.expires,
            relay: claims.relay,
            data: claims.data,
        })
    }

    fn check_grant(&self, grant: Grant) -> Result<()> {
        if grant.network != self.network {
            return Err(Error::Topology(TopologyError::NetworkMismatch));
        }
        // The signing key must be the authorized subject: the raw public key and its
        // NodeId derivation are both checked, so a hash collision or a substituted
        // origin cannot borrow another member's ticket.
        if grant.public != self.public || node_id(&grant.public) != self.id() {
            return Err(Error::Topology(TopologyError::IdentityMismatch));
        }
        if let Body::Node { relay, .. } = &self.body {
            // A record advertises capability; it never grants Relay on its own.
            if *relay && !grant.relay {
                return Err(Error::Topology(TopologyError::RelayNotAuthorized));
            }
        }
        Ok(())
    }
}

impl Body {
    fn decode(kind: u8, payload: &[u8]) -> Result<Self> {
        match kind {
            KIND_GATEWAYS => {
                if !(16..=16 * (1 + MAX_GATEWAY_HINTS)).contains(&payload.len())
                    || !payload.len().is_multiple_of(16)
                {
                    return Err(Error::Decode(crate::DecodeError::InvalidValue {
                        field: "gateway record",
                        reason: "invalid boot, count, order or encoding",
                    }));
                }
                Ok(Self::Gateways {
                    boot: payload[..16].try_into().expect("width checked"),
                    contexts: payload[16..].as_chunks::<16>().0.to_vec(),
                })
            }
            KIND_NODE => {
                if payload.len() < NODE_FIXED {
                    return Err(Error::Decode(crate::DecodeError::InvalidValue {
                        field: "topology payload length",
                        reason: "outside bounds or inconsistent with record",
                    }));
                }
                let count = usize::from(payload[NODE_HINTS]);
                if count > MAX_HINTS {
                    return Err(Error::Hint(HintError::TooMany));
                }
                if payload.len() != NODE_FIXED + count * HINT_LEN {
                    return Err(Error::Decode(crate::DecodeError::InvalidValue {
                        field: "topology payload length",
                        reason: "outside bounds or inconsistent with record",
                    }));
                }
                let mut endpoints = Vec::with_capacity(count);
                for index in 0..count {
                    let start = NODE_FIXED + index * HINT_LEN;
                    endpoints.push(EndpointHint::decode(&payload[start..start + HINT_LEN])?);
                }
                unique_hints(&endpoints)?;
                Ok(Self::Node {
                    noise_static: payload[..32].try_into().expect("width checked"),
                    boot: payload[32..48].try_into().expect("width checked"),
                    features: u64::from_be_bytes(
                        payload[48..56].try_into().expect("width checked"),
                    ),
                    relay: match payload[56] {
                        0 => false,
                        1 => true,
                        _ => {
                            return Err(Error::Decode(crate::DecodeError::InvalidValue {
                                field: "topology relay flag",
                                reason: "must be zero or one",
                            }));
                        }
                    },
                    ticket: payload[NODE_TICKET].to_vec(),
                    endpoints,
                })
            }
            KIND_LINK | KIND_CROSS_LINK => {
                let len = if kind == KIND_LINK {
                    LINK_PAYLOAD
                } else {
                    CROSS_LINK_PAYLOAD
                };
                if payload.len() != len {
                    return Err(Error::Decode(crate::DecodeError::InvalidValue {
                        field: "topology payload length",
                        reason: "outside bounds or inconsistent with record",
                    }));
                }
                let neighbor = payload[..32].try_into().expect("width checked");
                let boot = payload[32..48].try_into().expect("width checked");
                let peer_boot = payload[48..64].try_into().expect("width checked");
                let proof = payload[64..96].try_into().expect("width checked");
                let up = match payload[96] {
                    STATUS_UP => true,
                    STATUS_DOWN => false,
                    _ => {
                        return Err(Error::Decode(crate::DecodeError::InvalidValue {
                            field: "link status",
                            reason: "unknown status",
                        }));
                    }
                };
                let transport = transport_from(payload[97])?;
                let cost = u32::from_be_bytes(
                    payload[98..LINK_PAYLOAD].try_into().expect("width checked"),
                );
                if kind == KIND_LINK {
                    Ok(Self::Link {
                        neighbor,
                        boot,
                        peer_boot,
                        proof,
                        up,
                        transport,
                        cost,
                    })
                } else {
                    Ok(Self::CrossLink {
                        peer_network: payload[LINK_PAYLOAD..CROSS_PEER_END]
                            .try_into()
                            .expect("width checked"),
                        neighbor,
                        boot,
                        peer_boot,
                        proof,
                        up,
                        transport,
                        cost,
                        peering: payload[CROSS_PEER_END..].try_into().expect("width checked"),
                    })
                }
            }
            _ => Err(Error::Decode(crate::DecodeError::InvalidValue {
                field: "topology record kind",
                reason: "unsupported in this context",
            })),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NodeView {
    pub id: NodeId,
    pub relay: bool,
    pub data: bool,
    pub boot: [u8; 16],
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LinkView {
    pub a: NodeId,
    pub b: NodeId,
    pub transport: TransportKind,
    pub cost: u32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GraphSnapshot {
    pub network: NetworkId,
    pub nodes: BTreeMap<NodeId, NodeView>,
    pub links: Vec<LinkView>,
}

/// 已验证直连会话的事实，由调用方从当前会话取得，不可从收到的记录填充。
/// 两端 BootID、标识、传输类型及 transcript hash 均须与会话绑定。
#[derive(Clone, Copy, Debug)]
pub struct CrossLinkSession {
    pub local: NodeId,
    pub peer: NodeId,
    pub peer_network: NetworkId,
    pub local_boot: [u8; 16],
    pub peer_boot: [u8; 16],
    pub peering: [u8; 16],
    pub transport: TransportKind,
    pub proof: [u8; 32],
    /// 认证凭据到期时刻，UNIX 秒。
    pub expires: u64,
    /// 会话到期时刻，本机单调毫秒。
    pub deadline: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CrossEdge {
    /// `a` 和 `b` 按 NodeId 升序排列，网络编号与该顺序一致。
    pub a_network: NetworkId,
    pub b_network: NetworkId,
    /// 双向公告共同确认的会话握手摘要。
    pub proof: [u8; 32],
    pub peering: [u8; 16],
    pub transport: TransportKind,
    pub cost: u32,
}

/// 独立的跨网邻接图，只表示已签名的邻接事实。
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CrossAdjacency {
    pub edges: BTreeMap<(NodeId, NodeId), CrossEdge>,
}

type LinkKey = (NodeId, NodeId, TransportKind);
type CrossEndpoint = (NetworkId, NodeId);
type CrossKey = (CrossEndpoint, CrossEndpoint, TransportKind);

/// A slot keeps its replay floor after the live record expires, which is why quota
/// counts retired slots too: a hostile origin can only burn its own slots.
struct NodeSlot {
    sequence: u64,
    fingerprint: [u8; 32],
    /// Monotonic millisecond deadline converted from the wire expiry at ingest.
    deadline: u64,
    /// Ticket expiry on the UNIX second clock.
    auth_expires: u64,
    revision: u64,
    relay: bool,
    boot: [u8; 16],
    record: Option<Record>,
}

impl NodeSlot {
    fn live(&self, wall: u64, now: u64) -> bool {
        self.record.is_some() && self.deadline > now && self.auth_expires > wall
    }
}

struct LinkSlot {
    sequence: u64,
    fingerprint: [u8; 32],
    deadline: u64,
    /// Membership revisions observed when the link was admitted.
    origin_revision: u64,
    peer_revision: u64,
    record: Option<Record>,
}

impl LinkSlot {
    fn live(&self, now: u64) -> bool {
        self.record.is_some() && self.deadline > now
    }

    fn matches_node(&self, outgoing: bool, boot: [u8; 16], revision: u64) -> bool {
        let Some(Body::Link {
            boot: local,
            peer_boot,
            ..
        }) = self.record.as_ref().map(|record| &record.body)
        else {
            return false;
        };
        if outgoing {
            (*local, self.origin_revision) == (boot, revision)
        } else {
            (*peer_boot, self.peer_revision) == (boot, revision)
        }
    }
}

struct CrossSlot {
    sequence: u64,
    fingerprint: [u8; 32],
    deadline: u64,
    auth_expires: u64,
    record: Option<Record>,
}

impl CrossSlot {
    fn live(&self, wall: u64, now: u64) -> bool {
        self.record.is_some() && self.deadline > now && self.auth_expires > wall
    }
}

enum Decision {
    Skip,
    Replace,
}

fn decide(
    existing: Option<(u64, [u8; 32])>,
    sequence: u64,
    fingerprint: [u8; 32],
) -> Result<Decision> {
    let Some((seen, seen_fingerprint)) = existing else {
        return Ok(Decision::Replace);
    };
    if seen > sequence {
        return Err(Error::Sequence(SequenceError::StaleSequence));
    }
    if seen == sequence {
        return if seen_fingerprint == fingerprint {
            Ok(Decision::Skip)
        } else {
            Err(Error::Sequence(SequenceError::SequenceConflict))
        };
    }
    Ok(Decision::Replace)
}

fn fingerprint(record: &Record) -> Result<[u8; 32]> {
    Ok(*blake3::hash(&record.encode()?).as_bytes())
}

/// Boot/proof/cost of an Up declaration; anything else cannot confirm an edge.
type UpParts = ([u8; 16], [u8; 16], [u8; 32], u32);

fn up_parts(record: Option<&Record>) -> Option<UpParts> {
    match record.map(|record| &record.body) {
        Some(Body::Link {
            boot,
            peer_boot,
            proof,
            up: true,
            cost,
            ..
        }) => Some((*boot, *peer_boot, *proof, *cost)),
        _ => None,
    }
}

pub struct Topology {
    network: NetworkId,
    nodes: BTreeMap<NodeId, NodeSlot>,
    gateways: BTreeMap<NodeId, NodeSlot>,
    links: BTreeMap<LinkKey, LinkSlot>,
    cross_links: BTreeMap<CrossKey, CrossSlot>,
}

impl Topology {
    pub fn new(network: NetworkId) -> Result<Self> {
        Ok(Self {
            network,
            nodes: BTreeMap::new(),
            gateways: BTreeMap::new(),
            links: BTreeMap::new(),
            cross_links: BTreeMap::new(),
        })
    }

    /// Per-origin quota is derived from the live records themselves, so expiry,
    /// boot replacement and revocation free it without a second counter to drift.
    fn live_links_for(&self, origin: NodeId, now: u64) -> usize {
        self.links
            .range((origin, [0; 32], TransportKind::Udp4)..)
            .take_while(|((owner, _, _), _)| *owner == origin)
            .filter(|(_, slot)| slot.live(now))
            .count()
    }

    /// Retained instance identity, not proof of current liveness or adjacency.
    pub fn known_boot(&self, id: &NodeId) -> Option<[u8; 16]> {
        self.nodes.get(id).map(|s| s.boot)
    }

    /// Replay preflight only; callers still need signature and authorization checks before mutation.
    pub fn check_sequence(&self, record: &Record) -> Result<bool> {
        let prior = match &record.body {
            Body::Gateways { .. } => self
                .gateways
                .get(&record.id())
                .map(|s| (s.sequence, s.fingerprint)),
            Body::Node { .. } => self
                .nodes
                .get(&record.id())
                .map(|s| (s.sequence, s.fingerprint)),
            Body::Link {
                neighbor,
                transport,
                ..
            } => self
                .links
                .get(&(record.id(), *neighbor, *transport))
                .map(|s| (s.sequence, s.fingerprint)),
            Body::CrossLink { .. } => {
                return Err(Error::Decode(crate::DecodeError::InvalidValue {
                    field: "topology record kind",
                    reason: "unsupported in this context",
                }));
            }
        };
        Ok(matches!(
            decide(prior, record.sequence, fingerprint(record)?)?,
            Decision::Replace
        ))
    }

    /// Verify first, mutate second; quota and replay decisions never consume a slot.
    pub fn insert(
        &mut self,
        record: Record,
        members: &Members,
        wall: u64,
        now: u64,
    ) -> Result<bool> {
        if record.network != self.network {
            return Err(Error::Topology(TopologyError::NetworkMismatch));
        }
        let (grant, peer_revision) = record.verify_parts(members, wall, now)?;
        self.admit_verified(record, grant, peer_revision, wall, now)
    }

    /// Post-verification state change, split out so quota and graph logic stay
    /// testable without authority fixtures. Callers must have verified `record`.
    fn admit_verified(
        &mut self,
        record: Record,
        grant: Grant,
        peer_revision: Option<u64>,
        wall: u64,
        now: u64,
    ) -> Result<bool> {
        let fingerprint = fingerprint(&record)?;
        let deadline = record.deadline(wall, now)?;
        let sequence = record.sequence;
        let origin = record.id();
        let node = match &record.body {
            Body::Gateways { boot, .. } => {
                if !grant.data {
                    return Err(Error::Rpc(RpcFailure::DataDenied));
                }
                if !self.check_sequence(&record)? {
                    return Ok(false);
                }
                if !self.gateways.contains_key(&origin) && self.gateways.len() >= MAX_NODES {
                    return Err(Error::Topology(TopologyError::NodeQuota));
                }
                self.gateways.insert(
                    origin,
                    NodeSlot {
                        sequence,
                        fingerprint,
                        deadline,
                        auth_expires: grant.expires,
                        revision: grant.revision,
                        relay: false,
                        boot: *boot,
                        record: Some(record),
                    },
                );
                return Ok(true);
            }
            Body::Node { boot, relay, .. } => Some((*boot, *relay)),
            Body::Link { .. } => None,
            Body::CrossLink { .. } => {
                return Err(Error::Decode(crate::DecodeError::InvalidValue {
                    field: "topology record kind",
                    reason: "unsupported in this context",
                }));
            }
        };
        let link = match &record.body {
            Body::Link {
                neighbor,
                transport,
                ..
            } => Some((origin, *neighbor, *transport)),
            Body::Node { .. } | Body::Gateways { .. } | Body::CrossLink { .. } => None,
        };
        if let Some((boot, relay)) = node {
            let existing = self
                .nodes
                .get(&origin)
                .map(|slot| (slot.sequence, slot.fingerprint));
            match decide(existing, sequence, fingerprint)? {
                Decision::Skip => return Ok(false),
                Decision::Replace => {}
            }
            if existing.is_none() && self.nodes.len() >= MAX_NODES {
                return Err(Error::Topology(TopologyError::NodeQuota));
            }
            if self
                .nodes
                .get(&origin)
                .is_none_or(|prior| prior.boot != boot || prior.revision != grant.revision)
            {
                // Keep out-of-order confirmations for this boot and grant, but
                // retire stale payloads without removing their replay floors.
                for ((owner, neighbor, _), slot) in &mut self.links {
                    let outgoing = *owner == origin;
                    if (outgoing || *neighbor == origin)
                        && !slot.matches_node(outgoing, boot, grant.revision)
                    {
                        slot.record = None;
                    }
                }
            }
            self.nodes.insert(
                origin,
                NodeSlot {
                    sequence,
                    fingerprint,
                    deadline,
                    auth_expires: grant.expires,
                    revision: grant.revision,
                    relay,
                    boot,
                    record: Some(record),
                },
            );
            return Ok(true);
        }
        let (Some(key), Some(peer_revision)) = (link, peer_revision) else {
            return Err(Error::Decode(crate::DecodeError::InvalidValue {
                field: "topology record kind",
                reason: "unsupported in this context",
            }));
        };
        let existing = self
            .links
            .get(&key)
            .map(|slot| (slot.sequence, slot.fingerprint));
        match decide(existing, sequence, fingerprint)? {
            Decision::Skip => return Ok(false),
            Decision::Replace => {}
        }
        if existing.is_none() && self.links.len() >= MAX_LINKS {
            return Err(Error::Topology(TopologyError::LinkQuota));
        }
        // Replacing a still-live key does not grow the origin's live set; replacing
        // a retired key does, because its replay floor no longer occupies a slot.
        let replacing_live = self.links.get(&key).is_some_and(|slot| slot.live(now));
        if !replacing_live && self.live_links_for(origin, now) >= MAX_LINKS_PER_ORIGIN {
            return Err(Error::Topology(TopologyError::LinkOriginQuota));
        }
        self.links.insert(
            key,
            LinkSlot {
                sequence,
                fingerprint,
                deadline,
                origin_revision: grant.revision,
                peer_revision,
                record: Some(record),
            },
        );
        Ok(true)
    }

    /// 收录本机签发或直接从对端收到的声明。调用方须先验证会话、授权及报文来源。
    /// 记录的签名、两端身份、BootID 与会话材料会在此核对。
    pub fn insert_cross_link(
        &mut self,
        record: Record,
        session: &CrossLinkSession,
        wall: u64,
        now: u64,
    ) -> Result<bool> {
        let Body::CrossLink {
            peer_network,
            neighbor,
            boot,
            peer_boot,
            proof,
            transport,
            peering,
            ..
        } = record.body
        else {
            return Err(Error::Decode(crate::DecodeError::InvalidValue {
                field: "topology record kind",
                reason: "unsupported in this context",
            }));
        };
        if session.expires <= wall || session.deadline <= now {
            return Err(Error::Topology(TopologyError::PeeringExpired));
        }
        let origin = ((record.network, record.id()), boot);
        let target = ((peer_network, neighbor), peer_boot);
        let local = ((self.network, session.local), session.local_boot);
        let peer = ((session.peer_network, session.peer), session.peer_boot);
        if ((origin, target) != (local, peer) && (origin, target) != (peer, local))
            || (peering, transport, proof) != (session.peering, session.transport, session.proof)
        {
            return Err(Error::Topology(TopologyError::CrossPeeringMismatch));
        }
        record.check_received(wall)?;
        self.store_cross_link(record, wall, now, session.expires, session.deadline)
    }

    /// 接收本网成员转发的跨网邻接；签名和时效有效且一端属于本网。
    ///
    /// 转发方必须是本网已知成员，本机无须参与那条跨网会话。信任边界就是成员资格：
    /// 本网每个成员都由管理员批准，成员转述的对端事实因此与它自己的邻接同等可信。
    /// 本机无法独立核对对端网络的互联授权，也不打算核对——互联域由管理员在治理里
    /// 批准，成员资格就是这份批准的委托。没有成员资格转述的记录在这里被拒绝。
    ///
    /// 双重确认仍然必需：只有两端各自签名、互相匹配的 Up 才在 `cross_adjacency`
    /// 里形成边，转述不会凭空造出一条只有一半的邻接。
    pub fn insert_forwarded_cross_link(
        &mut self,
        record: Record,
        members: &Members,
        forwarder: NodeId,
        wall: u64,
        now: u64,
    ) -> Result<bool> {
        record.check_received(wall)?;
        let Body::CrossLink { peer_network, .. } = &record.body else {
            return Err(Error::Decode(crate::DecodeError::InvalidValue {
                field: "topology record kind",
                reason: "unsupported in this context",
            }));
        };
        let forwarder_claims = members.get(&forwarder, wall, now)?;
        if forwarder_claims.network != self.network
            || (record.network != self.network && *peer_network != self.network)
        {
            return Err(Error::Topology(TopologyError::NetworkMismatch));
        }
        let expires = record.expires;
        self.store_cross_link(record, wall, now, expires, u64::MAX)
    }

    fn store_cross_link(
        &mut self,
        record: Record,
        wall: u64,
        now: u64,
        auth_expires: u64,
        session_deadline: u64,
    ) -> Result<bool> {
        let Body::CrossLink {
            peer_network,
            neighbor,
            transport,
            ..
        } = &record.body
        else {
            return Err(Error::Decode(crate::DecodeError::InvalidValue {
                field: "topology record kind",
                reason: "unsupported in this context",
            }));
        };
        let key = (
            (record.network, record.id()),
            (*peer_network, *neighbor),
            *transport,
        );
        let fingerprint = fingerprint(&record)?;
        let prior = self
            .cross_links
            .get(&key)
            .map(|s| (s.sequence, s.fingerprint));
        if matches!(decide(prior, record.sequence, fingerprint)?, Decision::Skip) {
            return Ok(false);
        }
        if prior.is_none() && self.cross_links.len() >= MAX_CROSS_LINKS {
            return Err(Error::Topology(TopologyError::CrossLinkQuota));
        }
        self.cross_links.insert(
            key,
            CrossSlot {
                sequence: record.sequence,
                fingerprint,
                deadline: record.deadline(wall, now)?.min(session_deadline),
                auth_expires,
                record: Some(record),
            },
        );
        Ok(true)
    }

    /// 撤销与指定会话完全一致的双向声明，保留序列号与指纹用于重放检查。
    pub fn remove_cross_link_session(&mut self, session: &CrossLinkSession) {
        let local = (self.network, session.local);
        let peer = (session.peer_network, session.peer);
        for (origin, target, boot, peer_boot) in [
            (local, peer, session.local_boot, session.peer_boot),
            (peer, local, session.peer_boot, session.local_boot),
        ] {
            let Some(slot) = self
                .cross_links
                .get_mut(&(origin, target, session.transport))
            else {
                continue;
            };
            if slot.record.as_ref().is_some_and(|record| {
                matches!(&record.body, Body::CrossLink {
                    boot: record_boot,
                    peer_boot: record_peer_boot,
                    proof,
                    peering,
                    ..
                } if *record_boot == boot
                    && *record_peer_boot == peer_boot
                    && *proof == session.proof
                    && *peering == session.peering)
            }) {
                slot.record = None;
            }
        }
    }

    /// Drop expired live payloads but keep the replay floor and its slot.
    pub fn expire(&mut self, wall: u64, now: u64) {
        for slot in self.nodes.values_mut().chain(self.gateways.values_mut()) {
            if slot.record.is_some() && !slot.live(wall, now) {
                slot.record = None;
            }
        }
        for slot in self.links.values_mut() {
            if slot.record.is_some() && !slot.live(now) {
                slot.record = None;
            }
        }
        for slot in self.cross_links.values_mut() {
            if !slot.live(wall, now) {
                slot.record = None;
            }
        }
    }

    /// Revocation keeps sequence floors so old records cannot come back later.
    pub fn remove_member(&mut self, id: NodeId) {
        if let Some(slot) = self.gateways.get_mut(&id) {
            slot.record = None;
        }
        if let Some(slot) = self.nodes.get_mut(&id) {
            slot.record = None;
        }
        for ((origin, neighbor, _), slot) in self.links.iter_mut() {
            if *origin == id || *neighbor == id {
                slot.record = None;
            }
        }
    }

    /// Capabilities from a live signed Node fact; never membership or path permission.
    pub fn node_features(&self, id: &NodeId, wall: u64, now: u64) -> Option<u64> {
        let slot = self.nodes.get(id)?;
        if !slot.live(wall, now) {
            return None;
        }
        match &slot.record.as_ref()?.body {
            Body::Node { features, .. } => Some(*features),
            _ => None,
        }
    }

    /// One live signed Node record, without cloning the whole graph.
    pub fn node_record(&self, id: &NodeId, wall: u64, now: u64) -> Option<&Record> {
        let slot = self.nodes.get(id)?;
        slot.live(wall, now).then_some(())?;
        slot.record.as_ref()
    }

    /// 仅返回与当前节点启动实例和票据版本一致的网关公告。
    pub fn gateway_record(&self, id: &NodeId, wall: u64, now: u64) -> Option<&Record> {
        let node = self.nodes.get(id)?;
        let slot = self.gateways.get(id)?;
        if !node.live(wall, now)
            || !slot.live(wall, now)
            || (node.boot, node.revision) != (slot.boot, slot.revision)
        {
            return None;
        }
        slot.record.as_ref()
    }

    pub fn gateway_contexts(&self, id: &NodeId, wall: u64, now: u64) -> Option<&[[u8; 16]]> {
        match &self.gateway_record(id, wall, now)?.body {
            Body::Gateways { contexts, .. } => Some(contexts),
            _ => None,
        }
    }

    /// 出口恢复时重发断网期间无法送达的撤回公告，不延长原记录期限。
    pub fn withdrawn_links(
        &self,
        origin: NodeId,
        wall: u64,
        now: u64,
    ) -> impl Iterator<Item = &Record> {
        self.links
            .iter()
            .filter_map(move |(&(author, _, _), slot)| {
                let record = slot.record.as_ref()?;
                (author == origin
                    && slot.live(now)
                    && record.expires > wall
                    && matches!(record.body, Body::Link { up: false, .. }))
                .then_some(record)
            })
    }

    pub fn records(&self, wall: u64, now: u64) -> Vec<Record> {
        let mut out = Vec::new();
        for slot in self.nodes.values().chain(self.gateways.values()) {
            if slot.live(wall, now) {
                out.extend(slot.record.clone());
            }
        }
        for slot in self.links.values() {
            if slot.live(now) {
                out.extend(slot.record.clone());
            }
        }
        out
    }

    /// One live public object for a bounded round-robin anti-entropy walk; clones only one record.
    pub fn next_record(&self, cursor: &mut usize, wall: u64, now: u64) -> Option<Record> {
        let records = || {
            self.nodes
                .values()
                .chain(self.gateways.values())
                .filter(|s| s.live(wall, now))
                .filter_map(|s| s.record.as_ref())
                .chain(
                    self.links
                        .values()
                        .filter(|s| s.live(now))
                        .filter_map(|s| s.record.as_ref()),
                )
                .chain(
                    self.cross_links
                        .values()
                        .filter(|s| s.live(wall, now))
                        .filter_map(|s| s.record.as_ref()),
                )
        };
        let record = records().nth(*cursor).or_else(|| {
            *cursor = 0;
            records().next()
        })?;
        *cursor += 1;
        Some(record.clone())
    }

    /// Retained Node and Link slots, replay floors included.
    pub fn resources(&self) -> (usize, usize) {
        (self.nodes.len(), self.links.len())
    }

    /// 只返回双向 Up 且会话、BootID 和 transcript hash 一致的跨网邻接。
    /// 每种传输取两端较大代价；同一节点对有多种传输时取代价最小的边。
    pub fn cross_adjacency(&self, wall: u64, now: u64) -> CrossAdjacency {
        let mut graph = CrossAdjacency::default();
        for (&(a, b, transport), near) in &self.cross_links {
            if a.1 >= b.1 || !near.live(wall, now) {
                continue;
            }
            let Some(far) = self.cross_links.get(&(b, a, transport)) else {
                continue;
            };
            if !far.live(wall, now) {
                continue;
            }
            let (
                Some(Body::CrossLink {
                    boot,
                    peer_boot,
                    peering,
                    proof,
                    cost,
                    up: true,
                    ..
                }),
                Some(Body::CrossLink {
                    boot: reverse_boot,
                    peer_boot: reverse_peer_boot,
                    peering: reverse_peering,
                    proof: reverse_proof,
                    cost: reverse_cost,
                    up: true,
                    ..
                }),
            ) = (
                near.record.as_ref().map(|r| &r.body),
                far.record.as_ref().map(|r| &r.body),
            )
            else {
                continue;
            };
            if (boot, peer_boot, peering, proof)
                != (
                    reverse_peer_boot,
                    reverse_boot,
                    reverse_peering,
                    reverse_proof,
                )
            {
                continue;
            }
            // 两份旧签名仍可互相匹配，本网网关的启动实例还必须与已知节点公告一致。
            let (local, advertised) = if a.0 == self.network {
                (a.1, boot)
            } else {
                (b.1, peer_boot)
            };
            if self
                .known_boot(&local)
                .is_some_and(|current| current != *advertised)
            {
                continue;
            }
            let cost = *cost.max(reverse_cost);
            let edge = CrossEdge {
                a_network: a.0,
                b_network: b.0,
                proof: *proof,
                peering: *peering,
                transport,
                cost,
            };
            graph
                .edges
                .entry((a.1, b.1))
                .and_modify(|prior| {
                    if cost < prior.cost {
                        *prior = edge.clone();
                    }
                })
                .or_insert(edge);
        }
        graph
    }

    pub fn snapshot(&self, members: &Members, wall: u64, now: u64) -> GraphSnapshot {
        self.graph(wall, now, |id| {
            members.get(id, wall, now).ok().map(|claims| Grant {
                network: claims.network,
                public: claims.subject,
                revision: claims.revision,
                expires: claims.expires,
                relay: claims.relay,
                data: claims.data,
            })
        })
    }

    /// Only edges confirmed from both sides enter the graph; a one-sided claim never
    /// does. Each undirected edge is emitted once with `a < b` and the larger cost.
    fn graph(&self, wall: u64, now: u64, auth: impl Fn(&NodeId) -> Option<Grant>) -> GraphSnapshot {
        let mut nodes = BTreeMap::new();
        for (id, slot) in &self.nodes {
            if !slot.live(wall, now) {
                continue;
            }
            let Some(grant) = auth(id) else {
                continue;
            };
            // A renewed or revoked ticket invalidates records signed under the old one.
            if grant.network != self.network
                || node_id(&grant.public) != *id
                || grant.revision != slot.revision
            {
                continue;
            }
            if slot.relay && !grant.relay {
                continue;
            }
            nodes.insert(
                *id,
                NodeView {
                    id: *id,
                    relay: slot.relay,
                    data: grant.data,
                    boot: slot.boot,
                },
            );
        }

        let mut links = Vec::new();
        for (key, slot) in &self.links {
            let (origin, neighbor, transport) = *key;
            if origin >= neighbor || !slot.live(now) {
                continue;
            }
            let (Some(node_a), Some(node_b)) = (nodes.get(&origin), nodes.get(&neighbor)) else {
                continue;
            };
            let Some(reverse) = self.links.get(&(neighbor, origin, transport)) else {
                continue;
            };
            let a_revision = self.nodes[&origin].revision;
            let b_revision = self.nodes[&neighbor].revision;
            if !reverse.live(now)
                || slot.origin_revision != a_revision
                || slot.peer_revision != b_revision
                || reverse.origin_revision != b_revision
                || reverse.peer_revision != a_revision
            {
                continue;
            }
            let (Some(near), Some(far)) = (
                up_parts(slot.record.as_ref()),
                up_parts(reverse.record.as_ref()),
            ) else {
                continue;
            };
            let (a_boot, a_peer, a_proof, a_cost) = near;
            let (b_boot, b_peer, b_proof, b_cost) = far;
            if a_peer != b_boot || b_peer != a_boot || a_proof != b_proof {
                continue;
            }
            if a_boot != node_a.boot || a_peer != node_b.boot {
                continue;
            }
            links.push(LinkView {
                a: origin,
                b: neighbor,
                transport,
                cost: a_cost.max(b_cost),
            });
        }

        GraphSnapshot {
            network: self.network,
            nodes,
            links,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NET: NetworkId = [7; 6];
    const AUTH: u64 = 100_000;
    /// UNIX seconds for wire windows.
    const WALL: u64 = 1_000;
    /// Local monotonic milliseconds.
    const NOW: u64 = 50_000;

    impl Topology {
        /// Most fixtures use revision 1 for every neighbor.
        fn admit(&mut self, record: Record, grant: Grant, wall: u64, now: u64) -> Result<bool> {
            let peer_revision = matches!(&record.body, Body::Link { .. }).then_some(1);
            self.admit_verified(record, grant, peer_revision, wall, now)
        }
    }

    /// Public keys are `[public; 32]` in fixtures so `NodeId` is derivable both ways.
    fn node_record(public: u8, sequence: u64, boot: u8, expires: u64) -> Record {
        Record {
            network: NET,
            public: [public; 32],
            sequence,
            issued: expires.saturating_sub(20),
            expires,
            body: Body::Node {
                noise_static: [public | 1; 32],
                boot: [boot; 16],
                features: 0,
                relay: true,
                ticket: vec![0; TICKET_LEN],
                endpoints: Vec::new(),
            },
            signature: [0; SIG_LEN],
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn link_record(
        public: u8,
        neighbor: u8,
        transport: TransportKind,
        boots: (u8, u8),
        proof: u8,
        up: bool,
        cost: u32,
        sequence: u64,
        expires: u64,
    ) -> Record {
        Record {
            network: NET,
            public: [public; 32],
            sequence,
            issued: expires.saturating_sub(20),
            expires,
            body: Body::Link {
                neighbor: node_id(&[neighbor; 32]),
                boot: [boots.0; 16],
                peer_boot: [boots.1; 16],
                proof: [proof; 32],
                up,
                transport,
                cost,
            },
            signature: [0; SIG_LEN],
        }
    }

    fn grant(public: u8, revision: u64) -> Grant {
        Grant {
            network: NET,
            public: [public; 32],
            revision,
            expires: AUTH,
            relay: true,
            data: true,
        }
    }

    /// Stands in for `Members` inside the graph: the subject is the node's own key.
    /// Fixture keys are `[p; 32]` for small `p`, so the originating public key is found
    /// by deriving candidates; the real `node_id` derivation stays under test.
    fn authorized(id: &NodeId, revision: u64) -> Option<Grant> {
        (1u8..=16)
            .find(|public| node_id(&[*public; 32]) == *id)
            .map(|public| grant(public, revision))
    }

    fn all_authorized(id: &NodeId) -> Option<Grant> {
        authorized(id, 1)
    }

    fn pair(expires: u64) -> (Topology, u8, u8) {
        let mut topology = Topology::new(NET).unwrap();
        for public in [1u8, 2] {
            let record = node_record(public, 1, public, expires);
            assert!(topology.admit(record, grant(public, 1), WALL, NOW).unwrap());
        }
        (topology, 1, 2)
    }

    #[test]
    fn forwarded_cross_links_require_member_and_local_scope() {
        use crate::membership::{Ticket, TicketClaims};
        let authority = Identity::generate().unwrap();
        let forwarder = Identity::generate().unwrap();
        let local = Identity::generate().unwrap();
        let remote = Identity::generate().unwrap();
        let mut members = Members::new(NET, vec![authority.public()]).unwrap();
        members
            .apply(
                Ticket::sign(
                    TicketClaims {
                        network: NET,
                        subject: forwarder.public(),
                        revision: 1,
                        not_before: WALL,
                        expires: WALL + 60,
                        relay: true,
                        data: true,
                        revoked: false,
                    },
                    &authority,
                )
                .unwrap(),
                WALL,
                NOW,
            )
            .unwrap();
        let make = |identity: &Identity, network, peer_network, neighbor, boot, peer_boot| {
            Record::sign(
                Body::CrossLink {
                    peer_network,
                    neighbor,
                    boot,
                    peer_boot,
                    proof: [4; 32],
                    up: true,
                    transport: TransportKind::Udp4,
                    cost: 7,
                    peering: [3; 16],
                },
                identity,
                network,
                1,
                WALL,
                WALL + 20,
            )
            .unwrap()
        };
        let a = make(&local, NET, [8; 6], remote.id(), [1; 16], [2; 16]);
        let b = make(&remote, [8; 6], NET, local.id(), [2; 16], [1; 16]);
        let mut topology = Topology::new(NET).unwrap();
        assert!(
            topology
                .insert_forwarded_cross_link(a.clone(), &members, local.id(), WALL, NOW)
                .is_err()
        );
        let unrelated = make(&remote, [8; 6], [9; 6], local.id(), [2; 16], [1; 16]);
        assert!(matches!(
            topology.insert_forwarded_cross_link(unrelated, &members, forwarder.id(), WALL, NOW),
            Err(Error::Topology(TopologyError::NetworkMismatch))
        ));
        let mut invalid = b.clone();
        invalid.signature[0] ^= 1;
        assert!(
            topology
                .insert_forwarded_cross_link(invalid, &members, forwarder.id(), WALL, NOW)
                .is_err()
        );
        for record in [a.clone(), b] {
            assert!(
                topology
                    .insert_forwarded_cross_link(record, &members, forwarder.id(), WALL, NOW)
                    .unwrap()
            );
        }
        assert!(
            !topology
                .insert_forwarded_cross_link(a, &members, forwarder.id(), WALL, NOW)
                .unwrap()
        );
        assert_eq!(topology.cross_adjacency(WALL, NOW).edges.len(), 1);
        let snapshot = topology.snapshot(&members, WALL, NOW);
        assert!(snapshot.nodes.is_empty() && snapshot.links.is_empty());
        assert!(
            topology
                .cross_adjacency(WALL + 20, NOW + 20_000)
                .edges
                .is_empty()
        );
    }

    #[test]
    fn cross_session_withdrawal_preserves_floors_and_new_sessions() {
        let a = Identity::generate().unwrap();
        let b = Identity::generate().unwrap();
        let session = CrossLinkSession {
            local: a.id(),
            peer: b.id(),
            peer_network: [8; 6],
            local_boot: [1; 16],
            peer_boot: [2; 16],
            peering: [3; 16],
            transport: TransportKind::Udp4,
            proof: [4; 32],
            expires: WALL + 30,
            deadline: NOW + 30_000,
        };
        let make = |session: &CrossLinkSession, reverse: bool, sequence| {
            let (identity, network, peer_network, neighbor, boot, peer_boot) = if reverse {
                (
                    &b,
                    session.peer_network,
                    NET,
                    a.id(),
                    session.peer_boot,
                    session.local_boot,
                )
            } else {
                (
                    &a,
                    NET,
                    session.peer_network,
                    b.id(),
                    session.local_boot,
                    session.peer_boot,
                )
            };
            Record::sign(
                Body::CrossLink {
                    peer_network,
                    neighbor,
                    boot,
                    peer_boot,
                    proof: session.proof,
                    up: true,
                    transport: session.transport,
                    cost: 7,
                    peering: session.peering,
                },
                identity,
                network,
                sequence,
                WALL,
                WALL + 20,
            )
            .unwrap()
        };
        let mut topology = Topology::new(NET).unwrap();
        let old_a = make(&session, false, 1);
        let old_b = make(&session, true, 1);
        for record in [old_a.clone(), old_b.clone()] {
            assert!(
                topology
                    .insert_cross_link(record, &session, WALL, NOW)
                    .unwrap()
            );
        }
        assert_eq!(topology.cross_adjacency(WALL, NOW).edges.len(), 1);

        let local_record = |sequence, boot| Record {
            public: a.public(),
            ..node_record(1, sequence, boot, WALL + 20)
        };
        let local_grant = || Grant {
            public: a.public(),
            ..grant(1, 1)
        };
        assert!(
            topology
                .admit(local_record(1, 1), local_grant(), WALL, NOW)
                .unwrap()
        );
        assert_eq!(topology.cross_adjacency(WALL, NOW).edges.len(), 1);

        let mut variants = [session; 7];
        variants[0].local = [9; 32];
        variants[1].peer = [9; 32];
        variants[2].peer_network = [9; 6];
        variants[3].local_boot = [9; 16];
        variants[4].peer_boot = [9; 16];
        variants[5].peering = [9; 16];
        variants[6].transport = TransportKind::Udp6;
        let mut other = session;
        other.proof = [5; 32];
        for mismatch in variants.iter().chain(std::iter::once(&other)) {
            topology.remove_cross_link_session(mismatch);
            assert_eq!(topology.cross_adjacency(WALL, NOW).edges.len(), 1);
        }
        topology.remove_cross_link_session(&session);
        assert!(topology.cross_adjacency(WALL, NOW).edges.is_empty());
        // 撤销后补发游标绕回唯一的本地 Node，不能再次传播旧会话的任一方向。
        let mut cursor = 1;
        assert!(matches!(
            topology.next_record(&mut cursor, WALL, NOW).unwrap().body,
            Body::Node { .. }
        ));
        for record in [old_a.clone(), old_b.clone()] {
            assert!(
                !topology
                    .insert_cross_link(record, &session, WALL, NOW)
                    .unwrap()
            );
        }
        assert!(topology.cross_adjacency(WALL, NOW).edges.is_empty());

        for record in [make(&other, false, 2), make(&other, true, 2)] {
            assert!(
                topology
                    .insert_cross_link(record, &other, WALL, NOW)
                    .unwrap()
            );
        }
        topology.remove_cross_link_session(&session);
        assert_eq!(topology.cross_adjacency(WALL, NOW).edges.len(), 1);
        assert!(matches!(
            topology.insert_cross_link(old_a, &session, WALL, NOW),
            Err(Error::Sequence(SequenceError::StaleSequence))
        ));
        // 本网网关重启后，两端仍然匹配的旧公告也不能为新实例提供跨网路径。
        assert!(
            topology
                .admit(local_record(2, 9), local_grant(), WALL, NOW)
                .unwrap()
        );
        assert!(topology.cross_adjacency(WALL, NOW).edges.is_empty());
        let restarted = CrossLinkSession {
            local_boot: [9; 16],
            ..other
        };
        for reverse in [false, true] {
            topology
                .insert_cross_link(make(&restarted, reverse, 3), &restarted, WALL, NOW)
                .unwrap();
        }
        assert_eq!(topology.cross_adjacency(WALL, NOW).edges.len(), 1);
        topology.expire(WALL, NOW + 20_000);
        assert!(
            topology
                .cross_adjacency(WALL, NOW + 20_000)
                .edges
                .is_empty()
        );
        assert!(
            !topology
                .insert_cross_link(make(&restarted, true, 3), &restarted, WALL, NOW + 20_000)
                .unwrap()
        );
    }

    #[test]
    fn signed_records_round_trip_and_keep_their_length() {
        let identity = Identity::generate().unwrap();
        let node = Record::sign(
            Body::Node {
                noise_static: [3; 32],
                boot: [4; 16],
                features: 9,
                relay: false,
                ticket: vec![5; TICKET_LEN],
                endpoints: Vec::new(),
            },
            &identity,
            NET,
            7,
            100,
            120,
        )
        .unwrap();
        let bytes = node.encode().unwrap();
        assert_eq!(bytes.len(), PREFIX_LEN + NODE_FIXED + SIG_LEN);
        assert_eq!(Record::decode(&bytes).unwrap(), node);
        assert_eq!(node.id(), identity.id());
        assert!(node.check_received(100).is_ok());
        assert_eq!(node.deadline(100, NOW).unwrap(), NOW + 20_000);

        let link = Record::sign(
            Body::Link {
                neighbor: [9; 32],
                boot: [4; 16],
                peer_boot: [6; 16],
                proof: [8; 32],
                up: true,
                transport: TransportKind::Udp6,
                cost: 42,
            },
            &identity,
            NET,
            8,
            100,
            130,
        )
        .unwrap();
        let bytes = link.encode().unwrap();
        assert_eq!(bytes.len(), PREFIX_LEN + LINK_PAYLOAD + SIG_LEN);
        assert_eq!(Record::decode(&bytes).unwrap(), link);
        assert!(link.check_received(100).is_ok());

        let gateways = Record::sign(
            Body::Gateways {
                boot: [4; 16],
                contexts: vec![[1; 16], [2; 16]],
            },
            &identity,
            NET,
            9,
            100,
            130,
        )
        .unwrap();
        let bytes = gateways.encode().unwrap();
        assert_eq!(bytes.len(), PREFIX_LEN + 3 * 16 + SIG_LEN);
        assert_eq!(Record::decode(&bytes).unwrap(), gateways);
        assert!(gateways.check_received(100).is_ok());
    }

    #[test]
    fn decode_rejects_malformed_and_non_canonical_bytes() {
        let good = node_record(1, 1, 1, 100).encode().unwrap();

        let mut bad = good.clone();
        bad[0] ^= 1;
        assert!(matches!(
            Record::decode(&bad),
            Err(Error::Decode(crate::DecodeError::InvalidMagic {
                field: "topology record"
            }))
        ));

        let mut trunc = good.clone();
        trunc.pop();
        assert!(matches!(
            Record::decode(&trunc),
            Err(Error::Decode(crate::DecodeError::InvalidLength {
                field: "topology record",
                ..
            }))
        ));

        let mut trailing = good.clone();
        trailing.push(0);
        assert!(matches!(
            Record::decode(&trailing),
            Err(Error::Decode(crate::DecodeError::InvalidLength {
                field: "topology record",
                ..
            }))
        ));

        let mut kind = good.clone();
        kind[4] = 3;
        assert!(matches!(
            Record::decode(&kind),
            Err(Error::Decode(crate::DecodeError::InvalidValue {
                field: "topology record kind",
                reason: "unsupported in this context"
            }))
        ));

        let mut flags = good.clone();
        flags[PREFIX_LEN + 56] = 2;
        assert!(matches!(
            Record::decode(&flags),
            Err(Error::Decode(crate::DecodeError::InvalidValue {
                field: "topology relay flag",
                reason: "must be zero or one"
            }))
        ));

        let mut hints = good.clone();
        hints[PREFIX_LEN + NODE_HINTS] = MAX_HINTS as u8 + 1;
        assert!(matches!(
            Record::decode(&hints),
            Err(Error::Hint(HintError::TooMany))
        ));

        let mut status = link_record(1, 2, TransportKind::Udp4, (1, 2), 3, true, 1, 1, 100)
            .encode()
            .unwrap();
        status[PREFIX_LEN + 96] = 3;
        assert!(matches!(
            Record::decode(&status),
            Err(Error::Decode(crate::DecodeError::InvalidValue {
                field: "link status",
                reason: "unknown status"
            }))
        ));
        status[PREFIX_LEN + 96] = STATUS_UP;
        status[PREFIX_LEN + 97] = 5;
        assert!(matches!(
            Record::decode(&status),
            Err(Error::Decode(crate::DecodeError::InvalidValue {
                field: "topology transport",
                reason: "unknown transport"
            }))
        ));
    }

    #[test]
    fn structure_and_window_checks_reject_abuse() {
        let identity = Identity::generate().unwrap();
        let node = || Body::Node {
            noise_static: [3; 32],
            boot: [4; 16],
            features: 0,
            relay: true,
            ticket: vec![5; TICKET_LEN],
            endpoints: Vec::new(),
        };
        assert!(matches!(
            Record::sign(node(), &identity, NET, 1, 100, 131),
            Err(Error::Decode(crate::DecodeError::InvalidValue {
                field: "topology lifetime",
                reason: "expiration must follow issue time and not exceed the TTL limit"
            }))
        ));
        assert!(matches!(
            Record::sign(node(), &identity, NET, 1, 120, 120),
            Err(Error::Decode(crate::DecodeError::InvalidValue {
                field: "topology lifetime",
                reason: "expiration must follow issue time and not exceed the TTL limit"
            }))
        ));
        assert!(matches!(
            Record::sign(node(), &identity, NET, 0, 100, 120),
            Err(Error::Decode(crate::DecodeError::ZeroField {
                field: "sequence"
            }))
        ));
        let mut zero_boot = node();
        if let Body::Node { boot, .. } = &mut zero_boot {
            *boot = [0; 16];
        }
        assert!(matches!(
            Record::sign(zero_boot, &identity, NET, 1, 100, 120),
            Err(Error::Decode(crate::DecodeError::ZeroField {
                field: "boot identifier"
            }))
        ));

        let link = |neighbor: [u8; 32], cost: u32, proof: [u8; 32]| Body::Link {
            neighbor,
            boot: [4; 16],
            peer_boot: [6; 16],
            proof,
            up: true,
            transport: TransportKind::Udp4,
            cost,
        };
        assert!(matches!(
            Record::sign(link(identity.id(), 1, [8; 32]), &identity, NET, 1, 100, 120),
            Err(Error::Decode(crate::DecodeError::InvalidValue {
                field: "neighbor",
                reason: "self link"
            }))
        ));
        assert!(matches!(
            Record::sign(link([9; 32], 0, [8; 32]), &identity, NET, 1, 100, 120),
            Err(Error::Decode(crate::DecodeError::InvalidValue {
                field: "link cost",
                reason: "outside permitted range"
            }))
        ));
        assert!(matches!(
            Record::sign(
                link([9; 32], MAX_COST + 1, [8; 32]),
                &identity,
                NET,
                1,
                100,
                120
            ),
            Err(Error::Decode(crate::DecodeError::InvalidValue {
                field: "link cost",
                reason: "outside permitted range"
            }))
        ));
        assert!(matches!(
            Record::sign(link([9; 32], 1, [0; 32]), &identity, NET, 1, 100, 120),
            Err(Error::Decode(crate::DecodeError::ZeroField {
                field: "link proof"
            }))
        ));

        let signed = Record::sign(link([9; 32], 5, [8; 32]), &identity, NET, 1, 100, 120).unwrap();
        assert!(signed.check_received(100).is_ok());
        // 5s of skew is allowed on the UNIX second clock, one more is not.
        assert!(signed.check_received(95).is_ok());
        assert!(matches!(
            signed.check_received(94),
            Err(Error::Topology(TopologyError::IssuedInFuture))
        ));
        assert!(matches!(
            signed.check_received(120),
            Err(Error::Path(PathError::Expired))
        ));
        let mut tampered = signed.encode().unwrap();
        let last = tampered.len() - 1;
        tampered[last] ^= 1;
        assert!(matches!(
            Record::decode(&tampered).unwrap().check_received(100),
            Err(Error::Rpc(RpcFailure::BadSignature))
        ));
        let mut swapped = signed.encode().unwrap();
        swapped[PREFIX_LEN + 96] = STATUS_DOWN;
        assert!(matches!(
            Record::decode(&swapped).unwrap().check_received(100),
            Err(Error::Rpc(RpcFailure::BadSignature))
        ));
    }

    #[test]
    fn authorization_gate_rejects_wrong_network_identity_and_relay_escalation() {
        let record = node_record(1, 1, 1, 100);
        let mut wrong_key = grant(1, 1);
        wrong_key.public = [3; 32];
        assert!(matches!(
            record.check_grant(wrong_key),
            Err(Error::Topology(TopologyError::IdentityMismatch))
        ));
        let mut other = grant(1, 1);
        other.network = [8; 6];
        assert!(matches!(
            record.check_grant(other),
            Err(Error::Topology(TopologyError::NetworkMismatch))
        ));
        let mut no_relay = grant(1, 1);
        no_relay.relay = false;
        assert!(matches!(
            record.check_grant(no_relay),
            Err(Error::Topology(TopologyError::RelayNotAuthorized))
        ));
        assert!(record.check_grant(grant(1, 1)).is_ok());
    }

    #[test]
    fn deadline_conversion_uses_milliseconds() {
        let record = node_record(1, 1, 1, 1_030);
        assert_eq!(record.deadline(1_000, NOW).unwrap(), NOW + 30_000);
        // A lease already over on the wire is not revived by the monotonic clock.
        assert!(matches!(
            record.deadline(1_030, NOW),
            Err(Error::Path(PathError::Expired))
        ));
    }

    #[test]
    fn replay_conflict_and_repeats_do_not_extend_lease() {
        let (mut topology, a, _) = pair(1_020);
        assert_eq!(topology.resources(), (2, 0));

        // Same bytes again: idempotent, no renewal.
        assert!(
            !topology
                .admit(node_record(a, 1, a, 1_020), grant(a, 1), WALL, NOW)
                .unwrap()
        );
        assert_eq!(topology.records(WALL, NOW + 20_000).len(), 0);

        // Same sequence, different content.
        assert!(matches!(
            topology.admit(node_record(a, 1, 9, 1_020), grant(a, 1), WALL, NOW),
            Err(Error::Sequence(SequenceError::SequenceConflict))
        ));
        assert!(
            topology
                .admit(node_record(a, 2, a, 1_020), grant(a, 1), WALL, NOW)
                .unwrap()
        );
        assert!(matches!(
            topology.admit(node_record(a, 1, a, 1_020), grant(a, 1), WALL, NOW),
            Err(Error::Sequence(SequenceError::StaleSequence))
        ));
        // An authorized high sequence burns only its own floor, not the tables.
        assert!(
            topology
                .admit(node_record(a, u64::MAX, a, 1_020), grant(a, 1), WALL, NOW)
                .unwrap()
        );
        assert_eq!(topology.resources(), (2, 0));
        assert!(matches!(
            topology.admit(node_record(a, 5, a, 1_020), grant(a, 1), WALL, NOW),
            Err(Error::Sequence(SequenceError::StaleSequence))
        ));
    }

    #[test]
    fn expiry_retires_payloads_but_keeps_floors_and_slots() {
        let (mut topology, a, _) = pair(1_020);
        assert_eq!(topology.records(WALL, NOW).len(), 2);
        assert_eq!(topology.records(WALL, NOW + 20_000).len(), 0);
        topology.expire(WALL, NOW + 20_000);
        assert_eq!(topology.resources(), (2, 0));
        // The retired record cannot be replayed into the live set.
        assert!(
            !topology
                .admit(node_record(a, 1, a, 1_020), grant(a, 1), WALL, NOW)
                .unwrap()
        );
        assert_eq!(topology.records(WALL, NOW).len(), 0);
        assert!(matches!(
            topology.admit(node_record(a, 1, 9, 1_021), grant(a, 1), WALL, NOW),
            Err(Error::Sequence(SequenceError::SequenceConflict))
        ));
        assert!(
            topology
                .admit(node_record(a, 2, a, 1_021), grant(a, 1), WALL, NOW)
                .unwrap()
        );
    }

    #[test]
    fn replica_antientropy_merge_is_idempotent() {
        let (mut left, a, b) = pair(1_020);
        let (mut right, _, _) = pair(1_020);
        for (origin, neighbor, sequence) in [(a, b, 1), (b, a, 1)] {
            let record = link_record(
                origin,
                neighbor,
                TransportKind::Udp4,
                (origin, neighbor),
                3,
                true,
                1,
                sequence,
                1_020,
            );
            assert!(
                left.admit(record.clone(), grant(origin, 1), WALL, NOW)
                    .unwrap()
            );
            assert!(right.admit(record, grant(origin, 1), WALL, NOW).unwrap());
        }
        for record in right.records(WALL, NOW) {
            // Re-merging the peer's view changes nothing and renews nothing.
            assert!(!left.admit(record, grant(1, 1), WALL, NOW).unwrap());
        }
        assert_eq!(left.records(WALL, NOW), right.records(WALL, NOW));
        assert_eq!(left.resources(), (2, 2));
        assert_eq!(left.graph(WALL, NOW, all_authorized).links.len(), 1);
    }

    #[test]
    fn node_and_link_quotas_fail_closed() {
        let mut topology = Topology::new(NET).unwrap();
        for public in 1..=MAX_NODES as u8 {
            assert!(
                topology
                    .admit(
                        node_record(public, 1, public, 1_020),
                        grant(public, 1),
                        WALL,
                        NOW
                    )
                    .unwrap()
            );
        }
        assert!(matches!(
            topology.admit(node_record(200, 1, 200, 1_020), grant(200, 1), WALL, NOW),
            Err(Error::Topology(TopologyError::NodeQuota))
        ));
        // An existing origin can still update inside its own slot.
        assert!(
            topology
                .admit(node_record(1, 2, 1, 1_020), grant(1, 1), WALL, NOW)
                .is_ok()
        );

        let neighbor_set = 2..=(MAX_LINKS_PER_ORIGIN as u8 + 1);
        for neighbor in neighbor_set {
            assert!(
                topology
                    .admit(
                        link_record(
                            1,
                            neighbor,
                            TransportKind::Udp4,
                            (1, neighbor),
                            3,
                            true,
                            1,
                            1,
                            1_020
                        ),
                        grant(1, 1),
                        WALL,
                        NOW
                    )
                    .unwrap()
            );
        }
        assert!(matches!(
            topology.admit(
                link_record(1, 99, TransportKind::Udp4, (1, 99), 3, true, 1, 2, 1_020),
                grant(1, 1),
                WALL,
                NOW
            ),
            Err(Error::Topology(TopologyError::LinkOriginQuota))
        ));

        // Global link slots: 128 origins x 16 links is exactly the ceiling.
        for origin in 2..=MAX_NODES as u8 {
            for index in 0..MAX_LINKS_PER_ORIGIN as u8 {
                let neighbor = origin.wrapping_add(index + 1);
                assert!(
                    topology
                        .admit(
                            link_record(
                                origin,
                                neighbor,
                                TransportKind::Udp4,
                                (origin, neighbor),
                                3,
                                true,
                                1,
                                1,
                                1_020
                            ),
                            grant(origin, 1),
                            WALL,
                            NOW
                        )
                        .unwrap()
                );
            }
        }
        assert_eq!(topology.resources().1, MAX_LINKS);
        assert!(matches!(
            topology.admit(
                link_record(
                    201,
                    202,
                    TransportKind::Udp4,
                    (201, 202),
                    3,
                    true,
                    1,
                    1,
                    1_020
                ),
                grant(201, 1),
                WALL,
                NOW
            ),
            Err(Error::Topology(TopologyError::LinkQuota))
        ));

        // Retired link payloads free origin quota but still hold global slots and floors.
        topology.expire(WALL, NOW + 20_000);
        assert_eq!(topology.resources().1, MAX_LINKS);
        assert!(matches!(
            topology.admit(
                link_record(1, 201, TransportKind::Udp4, (1, 201), 3, true, 1, 2, 1_020),
                grant(1, 1),
                WALL,
                NOW + 20_000
            ),
            Err(Error::Topology(TopologyError::LinkQuota))
        ));
    }

    #[test]
    fn graph_requires_two_sided_matching_proof_boot_and_transport() {
        let (mut topology, a, b) = pair(1_020);
        assert!(
            topology
                .admit(
                    link_record(a, b, TransportKind::Udp4, (a, b), 3, true, 10, 1, 1_020),
                    grant(a, 1),
                    WALL,
                    NOW
                )
                .unwrap()
        );
        // A one-sided claim never confirms an edge.
        assert!(topology.graph(WALL, NOW, all_authorized).links.is_empty());

        assert!(
            topology
                .admit(
                    link_record(b, a, TransportKind::Udp4, (b, a), 3, true, 5, 1, 1_020),
                    grant(b, 1),
                    WALL,
                    NOW
                )
                .unwrap()
        );
        let graph = topology.graph(WALL, NOW, all_authorized);
        assert_eq!(graph.nodes.len(), 2);
        let (x, y) = (node_id(&[a; 32]), node_id(&[b; 32]));
        let (low, high) = if x < y { (x, y) } else { (y, x) };
        assert_eq!(
            graph.links,
            vec![LinkView {
                a: low,
                b: high,
                transport: TransportKind::Udp4,
                cost: 10,
            }]
        );

        // Mismatched proof, mismatched transport and Down never confirm an edge.
        assert!(
            topology
                .admit(
                    link_record(b, a, TransportKind::Udp4, (b, a), 4, true, 5, 2, 1_020),
                    grant(b, 1),
                    WALL,
                    NOW
                )
                .unwrap()
        );
        assert!(topology.graph(WALL, NOW, all_authorized).links.is_empty());
        assert!(
            topology
                .admit(
                    link_record(b, a, TransportKind::Udp4, (b, a), 3, true, 5, 3, 1_020),
                    grant(b, 1),
                    WALL,
                    NOW
                )
                .unwrap()
        );
        assert!(
            topology
                .admit(
                    link_record(b, a, TransportKind::Udp6, (b, a), 3, true, 5, 4, 1_020),
                    grant(b, 1),
                    WALL,
                    NOW
                )
                .unwrap()
        );
        assert_eq!(topology.graph(WALL, NOW, all_authorized).links.len(), 1);
        assert!(
            topology
                .admit(
                    link_record(b, a, TransportKind::Udp4, (b, a), 3, false, 5, 5, 1_020),
                    grant(b, 1),
                    WALL,
                    NOW
                )
                .unwrap()
        );
        assert!(topology.graph(WALL, NOW, all_authorized).links.is_empty());
    }

    #[test]
    fn graph_requires_both_link_directions_to_be_live_before_expire_runs() {
        let (mut topology, a, b) = pair(WALL + 20);
        let (low, high) = if node_id(&[a; 32]) < node_id(&[b; 32]) {
            (a, b)
        } else {
            (b, a)
        };
        for (origin, neighbor, expires) in [(low, high, WALL + 20), (high, low, WALL + 5)] {
            let record = link_record(
                origin,
                neighbor,
                TransportKind::Udp4,
                (origin, neighbor),
                3,
                true,
                1,
                1,
                expires,
            );
            assert!(topology.admit(record, grant(origin, 1), WALL, NOW).unwrap());
        }
        assert_eq!(
            topology
                .graph(WALL, NOW + 4_999, all_authorized)
                .links
                .len(),
            1
        );
        let graph = topology.graph(WALL, NOW + 5_000, all_authorized);
        assert_eq!(graph.nodes.len(), 2);
        assert!(graph.links.is_empty());
    }

    #[test]
    fn new_boot_new_ticket_and_revocation_remove_edges() {
        let (mut topology, a, b) = pair(1_020);
        for (origin, neighbor) in [(a, b), (b, a)] {
            assert!(
                topology
                    .admit(
                        link_record(
                            origin,
                            neighbor,
                            TransportKind::Udp4,
                            (origin, neighbor),
                            3,
                            true,
                            1,
                            1,
                            1_020
                        ),
                        grant(origin, 1),
                        WALL,
                        NOW
                    )
                    .unwrap()
            );
        }
        assert_eq!(topology.graph(WALL, NOW, all_authorized).links.len(), 1);

        // A restarted peer invalidates every link that still names its old boot.
        assert!(
            topology
                .admit(node_record(b, 2, 9, 1_020), grant(b, 1), WALL, NOW)
                .unwrap()
        );
        assert!(topology.graph(WALL, NOW, all_authorized).links.is_empty());

        // Revocation drops the node and both edge directions; floors survive.
        let slots = topology.resources();
        topology.remove_member(node_id(&[b; 32]));
        assert_eq!(topology.graph(WALL, NOW, all_authorized).nodes.len(), 1);
        assert_eq!(topology.resources(), slots);

        // A renewed ticket revision invalidates records signed under the old one.
        topology.remove_member(node_id(&[a; 32]));
        assert!(
            topology
                .admit(node_record(a, 3, a, 1_020), grant(a, 2), WALL, NOW)
                .unwrap()
        );
        assert!(topology.graph(WALL, NOW, all_authorized).nodes.is_empty());
        let renewed = |id: &NodeId| authorized(id, 2);
        assert_eq!(topology.graph(WALL, NOW, renewed).nodes.len(), 1);
    }
    #[test]
    fn a_new_ticket_revision_cannot_revive_cached_links_with_the_same_boot() {
        let (mut topology, a, b) = pair(1020);
        let first = link_record(a, b, TransportKind::Udp4, (a, b), 3, true, 1, 1, 1020);
        let second = link_record(b, a, TransportKind::Udp4, (b, a), 3, true, 1, 1, 1020);
        topology
            .admit(first.clone(), grant(a, 1), WALL, NOW)
            .unwrap();
        topology
            .admit(second.clone(), grant(b, 1), WALL, NOW)
            .unwrap();
        assert_eq!(topology.graph(WALL, NOW, all_authorized).links.len(), 1);
        topology
            .admit(node_record(a, 2, a, 1020), grant(a, 2), WALL, NOW)
            .unwrap();
        let current = |id: &NodeId| authorized(id, if *id == node_id(&[a; 32]) { 2 } else { 1 });
        assert!(topology.graph(WALL, NOW, current).links.is_empty());
        assert!(!topology.admit(first, grant(a, 2), WALL, NOW).unwrap());
        assert!(!topology.admit(second, grant(b, 1), WALL, NOW).unwrap());
        assert!(topology.graph(WALL, NOW, current).links.is_empty());
    }
    #[test]
    fn links_admitted_under_current_grants_survive_out_of_order_node_arrival() {
        use crate::membership::{Ticket, TicketClaims};

        let authority = Identity::generate().unwrap();
        let a = Identity::generate().unwrap();
        let b = Identity::generate().unwrap();
        let ticket = |subject: &Identity, revision| {
            Ticket::sign(
                TicketClaims {
                    network: NET,
                    subject: subject.public(),
                    revision,
                    not_before: WALL,
                    expires: WALL + 60,
                    relay: true,
                    data: true,
                    revoked: false,
                },
                &authority,
            )
            .unwrap()
        };
        let node = |subject: &Identity, boot, ticket: &Ticket, sequence| {
            Record::sign(
                Body::Node {
                    noise_static: [3; 32],
                    boot: [boot; 16],
                    features: 0,
                    relay: true,
                    ticket: ticket.encode().unwrap().to_vec(),
                    endpoints: Vec::new(),
                },
                subject,
                NET,
                sequence,
                WALL,
                WALL + 20,
            )
            .unwrap()
        };
        let links = |transport, b_boot| {
            [(&a, &b, 1, b_boot), (&b, &a, b_boot, 1)].map(|(origin, neighbor, boot, peer_boot)| {
                Record::sign(
                    Body::Link {
                        neighbor: neighbor.id(),
                        boot: [boot; 16],
                        peer_boot: [peer_boot; 16],
                        proof: [4; 32],
                        up: true,
                        transport,
                        cost: 1,
                    },
                    origin,
                    NET,
                    1,
                    WALL,
                    WALL + 20,
                )
                .unwrap()
            })
        };
        for had_old_node in [false, true] {
            let mut topology = Topology::new(NET).unwrap();
            let mut members = Members::new(NET, vec![authority.public()]).unwrap();
            let (a_ticket, old_ticket, new_ticket) = (ticket(&a, 1), ticket(&b, 1), ticket(&b, 2));
            members.apply(a_ticket.clone(), WALL, NOW).unwrap();
            members.apply(old_ticket.clone(), WALL, NOW).unwrap();
            topology
                .insert(node(&a, 1, &a_ticket, 1), &members, WALL, NOW)
                .unwrap();
            if had_old_node {
                topology
                    .insert(node(&b, 2, &old_ticket, 1), &members, WALL, NOW)
                    .unwrap();
            }
            let stale = links(TransportKind::Udp4, 2);
            for record in &stale {
                assert!(
                    topology
                        .insert(record.clone(), &members, WALL, NOW)
                        .unwrap()
                );
            }
            members.apply(new_ticket.clone(), WALL, NOW).unwrap();
            let wrong_boot = links(TransportKind::Tcp4, 9);
            for record in links(TransportKind::Udp6, 2)
                .into_iter()
                .chain(wrong_boot.clone())
            {
                assert!(topology.insert(record, &members, WALL, NOW).unwrap());
            }
            assert!(topology.snapshot(&members, WALL, NOW).links.is_empty());

            topology
                .insert(node(&b, 2, &new_ticket, 2), &members, WALL, NOW)
                .unwrap();
            let graph = topology.snapshot(&members, WALL, NOW);
            assert_eq!(graph.links.len(), 1);
            assert_eq!(graph.links[0].transport, TransportKind::Udp6);
            assert_eq!(topology.records(WALL, NOW).len(), 4);
            assert_eq!(topology.resources(), (2, 6));
            for record in stale.into_iter().chain(wrong_boot) {
                assert!(!topology.insert(record, &members, WALL, NOW).unwrap());
            }
            assert_eq!(topology.records(WALL, NOW).len(), 4);
        }
    }

    #[test]
    fn future_boot_links_arriving_before_the_node_survive_without_replaying_retired_payloads() {
        let (mut topology, a, b) = pair(1020);
        let old_a = link_record(a, b, TransportKind::Udp4, (a, b), 3, true, 1, 1, 1020);
        let old_b = link_record(b, a, TransportKind::Udp4, (b, a), 3, true, 1, 1, 1020);
        topology
            .admit(old_a.clone(), grant(a, 1), WALL, NOW)
            .unwrap();
        topology
            .admit(old_b.clone(), grant(b, 1), WALL, NOW)
            .unwrap();
        let next_a = link_record(a, b, TransportKind::Udp4, (a, 9), 4, true, 1, 2, 1020);
        let next_b = link_record(b, a, TransportKind::Udp4, (9, a), 4, true, 1, 2, 1020);
        topology.admit(next_a, grant(a, 1), WALL, NOW).unwrap();
        assert!(topology.graph(WALL, NOW, all_authorized).links.is_empty());
        topology.admit(next_b, grant(b, 1), WALL, NOW).unwrap();
        assert!(topology.graph(WALL, NOW, all_authorized).links.is_empty());
        // A same-revision refresh of the old boot doesn't discard pending links.
        topology
            .admit(node_record(b, 2, b, 1020), grant(b, 1), WALL, NOW)
            .unwrap();
        assert!(topology.graph(WALL, NOW, all_authorized).links.is_empty());
        topology
            .admit(node_record(b, 3, 9, 1020), grant(b, 1), WALL, NOW)
            .unwrap();
        assert_eq!(topology.graph(WALL, NOW, all_authorized).links.len(), 1);
        assert!(matches!(
            topology.admit(old_a, grant(a, 1), WALL, NOW),
            Err(Error::Sequence(SequenceError::StaleSequence))
        ));
        assert!(matches!(
            topology.admit(old_b, grant(b, 1), WALL, NOW),
            Err(Error::Sequence(SequenceError::StaleSequence))
        ));
        assert_eq!(topology.graph(WALL, NOW, all_authorized).links.len(), 1);
        assert_eq!(topology.resources(), (2, 2));
    }

    #[test]
    fn expiry_frees_origin_quota_without_dropping_replay_floors() {
        let mut topology = Topology::new(NET).unwrap();
        assert!(
            topology
                .admit(node_record(1, 1, 1, 1_020), grant(1, 1), WALL, NOW)
                .unwrap()
        );
        let first = link_record(1, 2, TransportKind::Udp4, (1, 2), 3, true, 1, 1, 1_020);
        for neighbor in 2..=(MAX_LINKS_PER_ORIGIN as u8 + 1) {
            assert!(
                topology
                    .admit(
                        link_record(
                            1,
                            neighbor,
                            TransportKind::Udp4,
                            (1, neighbor),
                            3,
                            true,
                            1,
                            1,
                            1_020
                        ),
                        grant(1, 1),
                        WALL,
                        NOW
                    )
                    .unwrap()
            );
        }
        assert!(matches!(
            topology.admit(
                link_record(1, 99, TransportKind::Udp4, (1, 99), 3, true, 1, 1, 1_020),
                grant(1, 1),
                WALL,
                NOW
            ),
            Err(Error::Topology(TopologyError::LinkOriginQuota))
        ));

        let expired_now = NOW + 20_000;
        topology.expire(WALL, expired_now);
        assert_eq!(topology.resources().1, MAX_LINKS_PER_ORIGIN);

        // The retired bytes and their sequence floor survive even after expiry.
        assert!(
            !topology
                .admit(first.clone(), grant(1, 1), WALL, expired_now)
                .unwrap()
        );
        assert!(matches!(
            topology.admit(
                link_record(1, 2, TransportKind::Udp4, (1, 2), 9, true, 1, 1, 1_020),
                grant(1, 1),
                WALL,
                expired_now
            ),
            Err(Error::Sequence(SequenceError::SequenceConflict))
        ));

        // Expiry freed the origin quota, so fresh keys now fit.
        assert!(
            topology
                .admit(
                    link_record(1, 99, TransportKind::Udp4, (1, 99), 3, true, 1, 1, 1_021),
                    grant(1, 1),
                    WALL,
                    expired_now
                )
                .unwrap()
        );
        // Replacing a retired key uses the same freed slot, not an extra one.
        assert!(
            topology
                .admit(
                    link_record(1, 2, TransportKind::Udp4, (1, 2), 9, true, 1, 2, 1_021),
                    grant(1, 1),
                    WALL,
                    expired_now
                )
                .unwrap()
        );
        for neighbor in 30..=(MAX_LINKS_PER_ORIGIN as u8 + 27) {
            assert!(
                topology
                    .admit(
                        link_record(
                            1,
                            neighbor,
                            TransportKind::Udp4,
                            (1, neighbor),
                            3,
                            true,
                            1,
                            1,
                            1_021
                        ),
                        grant(1, 1),
                        WALL,
                        expired_now
                    )
                    .unwrap()
            );
        }
        // Sixteen fresh links are live; the next new key is over quota, and the
        // retired floors remain retained rather than being evicted.
        assert!(matches!(
            topology.admit(
                link_record(1, 44, TransportKind::Udp4, (1, 44), 3, true, 1, 1, 1_021),
                grant(1, 1),
                WALL,
                expired_now
            ),
            Err(Error::Topology(TopologyError::LinkOriginQuota))
        ));
        assert_eq!(
            topology.resources().1,
            MAX_LINKS_PER_ORIGIN + 1 + (MAX_LINKS_PER_ORIGIN - 2)
        );
    }

    #[test]
    fn boot_change_and_removal_free_origin_quota_without_losing_floors() {
        let mut topology = Topology::new(NET).unwrap();
        assert!(
            topology
                .admit(node_record(1, 1, 1, 1_020), grant(1, 1), WALL, NOW)
                .unwrap()
        );
        for neighbor in 2..=(MAX_LINKS_PER_ORIGIN as u8 + 1) {
            assert!(
                topology
                    .admit(
                        link_record(
                            1,
                            neighbor,
                            TransportKind::Udp4,
                            (1, neighbor),
                            3,
                            true,
                            1,
                            1,
                            1_020
                        ),
                        grant(1, 1),
                        WALL,
                        NOW
                    )
                    .unwrap()
            );
        }

        // A new boot retires the old links, and their quotas are immediately reusable.
        assert!(
            topology
                .admit(node_record(1, 2, 9, 1_020), grant(1, 1), WALL, NOW)
                .unwrap()
        );
        for neighbor in 30..=(MAX_LINKS_PER_ORIGIN as u8 + 29) {
            assert!(
                topology
                    .admit(
                        link_record(
                            1,
                            neighbor,
                            TransportKind::Udp4,
                            (9, neighbor),
                            4,
                            true,
                            1,
                            1,
                            1_020
                        ),
                        grant(1, 1),
                        WALL,
                        NOW
                    )
                    .unwrap()
            );
        }
        assert!(matches!(
            topology.admit(
                link_record(1, 99, TransportKind::Udp4, (9, 99), 4, true, 1, 1, 1_020),
                grant(1, 1),
                WALL,
                NOW
            ),
            Err(Error::Topology(TopologyError::LinkOriginQuota))
        ));

        // Revocation retires the live links too, freeing quota while keeping floors.
        let retained = topology.resources().1;
        topology.remove_member(node_id(&[1; 32]));
        assert_eq!(topology.resources().1, retained);
        for neighbor in 100..=(MAX_LINKS_PER_ORIGIN as u8 + 99) {
            assert!(
                topology
                    .admit(
                        link_record(
                            1,
                            neighbor,
                            TransportKind::Udp4,
                            (9, neighbor),
                            4,
                            true,
                            1,
                            1,
                            1_020
                        ),
                        grant(1, 1),
                        WALL,
                        NOW
                    )
                    .unwrap()
            );
        }
        assert!(matches!(
            topology.admit(
                link_record(1, 116, TransportKind::Udp4, (9, 116), 4, true, 1, 1, 1_020),
                grant(1, 1),
                WALL,
                NOW
            ),
            Err(Error::Topology(TopologyError::LinkOriginQuota))
        ));
    }
}
