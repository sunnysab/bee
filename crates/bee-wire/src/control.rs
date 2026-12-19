//! Bounded, deterministic v0.2 draft CONTROL payload codec.
//!
//! Only the message-specific Payload of the v0.2 addendum (§3–§5) is handled
//! here: no `CTRL` envelope, no signature, no cookie and no runtime state. Every
//! payload ends with `ExtensionsLen:u16_be` followed by its TLV bytes, even when
//! there are none. UDP's payload budget is enforced by the Envelope assembler
//! before it writes length fields; this codec supports stream payloads. This is not a frozen wire version.
//!
//! `ROUTE` (0x16) carries one signed route advertisement hop by hop. It is not an
//! ANNOUNCE: the envelope must address exactly one direct neighbour, so a route
//! record never uses the broadcast recipient and is never forwarded unchanged.

use crate::envelope::{STREAM_PAYLOAD_MAX, UDP_PAYLOAD_MAX};
use crate::{DATA_FRAME_MAX, DATA_FRAME_MIN};

pub mod multicast;

pub const TCP_PAYLOAD_MAX: usize = STREAM_PAYLOAD_MAX;
pub const MAX_HOPS: usize = 8;
pub const MAX_CANDIDATES: usize = 16;
/// 跨网会话实例的编码长度。
/// `PeerLinkId`（配对、两个短网络编号、两个根公钥、两个节点、两个角色）加握手编号与 epoch。
pub const PEERING_INSTANCE_LEN: usize = 32 * 5 + 6 * 2 + 2 + 32;
/// 跨网 Noise 消息与成员授权的长度上限。
pub const PEERING_NOISE_MAX: usize = 1024;
pub const PEERING_GRANT_MAX: usize = 512;
/// A relayed Punch request that commits the sender's last already charged repeat probe.
pub const PUNCH_FINAL_REQUEST: u8 = 4;
pub const MAX_EXTENSIONS: usize = 32;
pub const MAX_EXTENSION_BYTES: usize = 1024;
/// Required PATH_READY request correlation, 16 bytes, non-zero.
pub const REQUEST_ID_TLV: u16 = 0x8001;
pub const SESSION_MODE_TLV: u16 = 0x8002;
pub const INGRESS_BINDING_TLV: u16 = 0x8003;
pub const FRAGMENT_CAPABILITY: [u8; 5] = {
    let budget = (DATA_FRAME_MAX as u16).to_be_bytes();
    [1, 0xff, 0xff, budget[0], budget[1]]
};
const FRAGMENT_CAPABILITY_TLV: u16 = 0x8004;
pub const FRAME_BUDGET_TLV: u16 = 0x8005;
pub const AUTONOMY_RECORD_MAX: usize = 800;
/// Maximum bytes of one `ROUTE` record: twice [`AUTONOMY_RECORD_MAX`] (1600).
///
/// A route record must hold one signed advertisement, not just its raw bytes. The
/// canonical `ROUT` advertisement is at most 58 + 16 + 32 = 106 bytes (fixed header,
/// longest IPv6 prefix and 32-byte group name), while the signed topology record that
/// authenticates it adds a 95-byte prefix and a 64-byte signature. Budgeting two
/// `AUTONOMY_RECORD_MAX` spans gives the advertisement plus its signing envelope room
/// to grow within the same per-record bound the autonomy carrier already uses, without
/// opening this carrier to bulk transfers. Records above [`UDP_PAYLOAD_MAX`] simply
/// cannot be framed in a UDP datagram; the codec's own ceiling stays
/// [`TCP_PAYLOAD_MAX`].
pub const ROUTE_RECORD_MAX: usize = AUTONOMY_RECORD_MAX * 2;
pub const MEMBERSHIP_TICKET_TLV: u16 = 0x8006;
pub const MEMBERSHIP_TICKET_LEN: usize = 163;
/// service opaque signed objects; cryptographic and role checks belong to the receiver.
pub const SERVICE_OBJECT_MIN: usize = 150;
pub const SERVICE_OBJECT_MAX: usize = 774;
/// Wire prefix of a Bee Service Object v1.
pub const SERVICE_OBJECT_MAGIC: [u8; 4] = *b"SERV";
pub const SERVICE_PAYLOAD_MAX: usize = UDP_PAYLOAD_MAX;
/// Management messages share the UDP CONTROL budget, including both length fields.
pub const MANAGEMENT_PAYLOAD_MAX: usize = UDP_PAYLOAD_MAX;
pub const MANAGEMENT_MESSAGE_MAX: usize = MANAGEMENT_PAYLOAD_MAX - 4;
pub const HISTORICAL_MEMBERSHIP_TLV: u16 = 0x8008;
/// Non-critical E2E `SESSION_READY` TLV announcing Bench capability; value is `[1]`.
/// Old senders omit it, old receivers ignore it, and a relay forwards the signed
/// bytes unchanged. It only extends the existing signature domain.
pub const BENCH_CAPABILITY_TLV: u16 = 0x0001;
/// 一跳 PMTU 探测能力，值为所支持的最大 UDP 负载长度。
pub const PMTU_CAPABILITY_TLV: u16 = 0x0002;
/// 非关键 `PUNCH` 扩展：端口漂移验证挑战。值必须是 16 字节。
pub const PUNCH_DRIFT_CHALLENGE_TLV: u16 = 0x0003;
/// 静态网关换钥时双方签名确认的上一代 DATA 会话。
pub const PEERING_PREVIOUS_EPOCH_TLV: u16 = 0x0004;
/// 跨网 PROBE 的发送方向无法承载最小 DATA 帧。
const PEERING_MTU_BLOCKED_TLV: u16 = 0x0005;
/// Optional SESSION_READY multicast v1, algorithm bitmap, frame budget and boot ID.
pub const MULTICAST_CAPABILITY_TLV: u16 = 0x0006;
/// `PATH_MTU_REPORT` 接受的非零容量范围，单位为字节。
pub const PATH_CAPACITY_MIN: u16 = 1200;
pub const PATH_CAPACITY_MAX: u16 = 1472;
/// Fixed `SESSION_READY` fields before `ExtensionsLen`.
const SESSION_READY_FIXED: usize = 66;
pub const PEERING_READY_TLV: u16 = 0x800a;
/// `PATH_REQUEST` 所需的路径地址族。
pub const PATH_MTU_PROFILE_TLV: u16 = 0x800b;
/// 下游可承载的 Mesh 帧长，0 表示不可用。
pub const PATH_MTU_TLV: u16 = 0x800c;
/// 动态 peering 握手的必要版本声明，值为 2。
pub const DYNAMIC_PEERING_VERSION_TLV: u16 = 0x800d;
pub const DYNAMIC_PEERING_VERSION: u8 = 2;
/// 仅在已认证的直连动态 peering 上传输跨网拓扑记录。
pub const CROSS_LINK_CODE: u8 = 0x1a;
/// The only accepted `BENCH_CAPABILITY_TLV` value, and its length is 1.
const BENCH_CAPABILITY_VALUE: u8 = 1;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum SessionMode {
    EndToEnd = 1,
    NeighborAuth = 2,
    Peering = 3,
}

impl TryFrom<u8> for SessionMode {
    type Error = ControlError;
    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            1 => Ok(Self::EndToEnd),
            2 => Ok(Self::NeighborAuth),
            3 => Ok(Self::Peering),
            _ => Err(ControlError::Invalid("session mode")),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IngressMode {
    TrustedLab,
    HopAuth { epoch: [u8; 16] },
}

const CRITICAL: u16 = 0x8000;
const NIL_PATH: PathId = [0; 16];
const NIL_NODE: NodeId = [0; 32];

pub type PathId = [u8; 16];
pub type NodeId = [u8; 32];

#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum ControlError {
    /// Input ended before a fixed field, `ExtensionsLen` or a TLV value.
    #[error("control payload truncated")]
    Truncated,
    /// Bytes remained after the declared payload.
    #[error("control payload has trailing bytes")]
    TrailingBytes,
    /// Message code outside the v1 registry.
    #[error("unknown control message code 0x{0:02x}")]
    UnknownCode(u8),
    /// Fixed field outside its allowed range or shape.
    #[error("invalid control field: {0}")]
    Invalid(&'static str),
    /// Extension block violated the TLV rules.
    #[error("invalid control extensions: {0}")]
    Extensions(&'static str),
    /// Encoded payload exceeds the TCP control frame budget.
    #[error("control payload exceeds {} bytes", TCP_PAYLOAD_MAX)]
    TooLong,
}

/// One 27-byte `CandidateRecord`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Candidate {
    pub id: u32,
    pub family: u8,
    pub transport: u8,
    pub kind: u8,
    pub priority: u16,
    pub port: u16,
    pub ip: [u8; 16],
}

/// `PATH_REQUEST` on the wire: `path, epoch, source, target, hop_count, hops,
/// lease, policy_hint, generation`; the hint is opaque, never an authorization.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Request {
    pub path: PathId,
    pub generation: u32,
    pub epoch: [u8; 16],
    pub source: NodeId,
    pub target: NodeId,
    pub hops: Vec<NodeId>,
    pub lease: u16,
    pub policy_hint: u16,
    pub frame_budget: u16,
    /// 0 表示不限地址族，4 表示仅 IPv4，6 表示仅 IPv6。
    pub family: u8,
}

impl Request {
    pub fn validate(&self) -> Result<(), ControlError> {
        if !matches!(self.family, 0 | 4 | 6) {
            return Err(invalid("family"));
        }
        if !((DATA_FRAME_MIN as u16)..=(DATA_FRAME_MAX as u16)).contains(&self.frame_budget) {
            return Err(invalid("frame budget"));
        }
        path_nonzero(self.path)?;
        generation_nonzero(self.generation)?;
        if !(2..=MAX_HOPS).contains(&self.hops.len()) {
            return Err(invalid("hop count"));
        }
        if self.hops.first() != Some(&self.source) || self.hops.last() != Some(&self.target) {
            return Err(invalid("hops must start at source and end at target"));
        }
        lease_check(self.lease)?;
        for (i, hop) in self.hops.iter().enumerate() {
            if *hop == NIL_NODE {
                return Err(invalid("nil hop"));
            }
            if self.hops[..i].contains(hop) {
                return Err(invalid("duplicate hop"));
            }
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Payload {
    /// Directed one-hop multicast control; authorization is checked by the receiver.
    Multicast(Box<multicast::Control>),
    /// Bounded member rendezvous; entries are signed hints, never path authority.
    Punch {
        id: [u8; 16],
        generation: u64,
        announcement: u64,
        expires: u64,
        phase: u8,
        entries: Vec<Candidate>,
        /// 仅发往某个具体地址的验证挑战；普通轮次为 None。
        /// 对端在 phase 3 原样回显，用来证明它能在该地址收到包。
        drift_challenge: Option<[u8; 16]>,
    },
    /// Untrusted management bytes; a valid CONTROL signature grants no governance authority.
    Management {
        message: Vec<u8>,
    },
    /// Carries untrusted service object bytes, never evidence of membership or permission.
    ServiceObject {
        record: Vec<u8>,
        historical_ticket: Option<Vec<u8>>,
    },
    /// 同网成员拓扑与票据；跨网邻接记录使用独立的 `TOPO` 类型，不通过此载荷转发。
    Autonomy {
        record: Vec<u8>,
    },
    /// One signed route advertisement for the addressed direct neighbour; never broadcast.
    Route {
        record: Vec<u8>,
    },
    /// 发给路径直接上游节点的签名容量报告。
    PathMtuReport {
        path: PathId,
        generation: u32,
        capacity: u16,
        reference: [u8; 16],
    },
    Signal {
        mode: SessionMode,
        id: [u8; 16],
        step: u8,
        cookie: [u8; 16],
        noise: Vec<u8>,
        ticket: Option<Vec<u8>>,
    },
    /// 携带跨网会话实例、Noise 消息和成员授权的信令。
    PeeringSignal {
        instance: Box<[u8; PEERING_INSTANCE_LEN]>,
        step: u8,
        cookie: [u8; 16],
        noise: Vec<u8>,
        grant: Vec<u8>,
    },
    /// 携带跨网会话实例、Noise 消息和成员授权的准入消息。
    PeeringAdmit {
        instance: Box<[u8; PEERING_INSTANCE_LEN]>,
        noise: Vec<u8>,
        grant: Vec<u8>,
    },
    SessionReady {
        id: [u8; 16],
        epoch: [u8; 16],
        hash: [u8; 32],
        data_version: u8,
        control_version: u8,
        fragmentation: bool,
    },
    PeeringReady {
        id: PathId,
        previous_epoch: Option<[u8; 16]>,
        epoch: [u8; 16],
        hash: [u8; 32],
        data_version: u8,
        control_version: u8,
        fragmentation: bool,
        receive_label: u16,
        frame_budget: u16,
    },
    Candidate {
        batch: u64,
        entries: Vec<Candidate>,
    },
    Probe {
        id: [u8; 16],
        path: PathId,
        challenge: [u8; 16],
        candidate: u32,
        mtu_blocked: bool,
    },
    ProbeAck {
        id: [u8; 16],
        path: PathId,
        challenge: [u8; 16],
        candidate: u32,
        family: u8,
        port: u16,
        ip: [u8; 16],
    },
    Request(Request),
    Offer {
        ingress: IngressMode,
        path: PathId,
        index: u8,
        label: u16,
        downstream: NodeId,
        downstream_label: u16,
        generation: u32,
        action: u8,
        lease: u16,
        /// 下游可承载的最大 Mesh 帧长；None 表示没有报告。
        capacity: Option<u16>,
    },
    Commit {
        path: PathId,
        generation: u32,
    },
    Ready {
        path: PathId,
        generation: u32,
        lease: u16,
        request_id: [u8; 16],
    },
    Abort {
        path: PathId,
        generation: u32,
        reason: u16,
    },
    Release {
        path: PathId,
        generation: u32,
    },
    Refresh {
        path: PathId,
        generation: u32,
        lease: u16,
    },
    Ack {
        id: [u8; 16],
        stage: u8,
    },
    Error {
        id: [u8; 16],
        path: PathId,
        reason: u16,
    },
    NodeAnnounce {
        noise_static: [u8; 32],
        features: u64,
        relay: bool,
        ttl: u32,
    },
    LinkAnnounce {
        neighbor: NodeId,
        link: [u8; 16],
        status: u8,
        transport: u8,
        rtt: u32,
        loss: u32,
        cost: u32,
        ttl: u16,
    },
    ServiceAnnounce {
        service: [u8; 16],
        instance: [u8; 16],
        protocol: u8,
        port: u16,
        flags: u16,
        ttl: u32,
    },
}

impl Payload {
    pub fn code(&self) -> u8 {
        match self {
            Self::Multicast(_) => multicast::MESSAGE_TYPE,
            Self::Punch { .. } => 0x15,
            Self::Management { .. } => 0x14,
            Self::ServiceObject { .. } => 0x13,
            Self::Autonomy { .. } => 0x12,
            Self::Route { .. } => 0x16,
            Self::PathMtuReport { .. } => 0x17,
            Self::Signal { .. } => 0x01,
            Self::PeeringSignal { .. } => 0x18,
            Self::PeeringAdmit { .. } => 0x19,
            Self::SessionReady { .. } | Self::PeeringReady { .. } => 0x02,
            Self::Candidate { .. } => 0x03,
            Self::Probe { .. } => 0x04,
            Self::ProbeAck { .. } => 0x05,
            Self::Request(_) => 0x06,
            Self::Offer { .. } => 0x07,
            Self::Commit { .. } => 0x08,
            Self::Ready { .. } => 0x09,
            Self::Abort { .. } => 0x0a,
            Self::Release { .. } => 0x0b,
            Self::Refresh { .. } => 0x0c,
            Self::Ack { .. } => 0x0f,
            Self::Error { .. } => 0x11,
            Self::NodeAnnounce { .. } => 0x0d,
            Self::LinkAnnounce { .. } => 0x0e,
            Self::ServiceAnnounce { .. } => 0x10,
        }
    }

    /// Requests delivery tracking, not permission to answer an unverified source.
    /// Apply ingress/Cookie/signature admission first; PROBE uses PROBE_ACK, not ACK.
    pub fn needs_ack(&self) -> bool {
        // ANNOUNCE is broadcast to every member, so an ACK storm is not wanted.
        !matches!(
            self,
            Self::Multicast(_)
                | Self::Punch { .. }
                | Self::Management { .. }
                | Self::ServiceObject { .. }
                | Self::Autonomy { .. }
                // Route records are periodic and idempotent: an ACK per hop would
                // multiply traffic along every neighbour, so retransmission stays
                // on the sender's own schedule.
                | Self::Route { .. }
                | Self::PathMtuReport { .. }
                | Self::Ack { .. }
                | Self::ProbeAck { .. }
                | Self::NodeAnnounce { .. }
                | Self::LinkAnnounce { .. }
                | Self::ServiceAnnounce { .. }
        )
    }

    pub fn path(&self) -> Option<(PathId, u32)> {
        match self {
            Self::Request(request) => Some((request.path, request.generation)),
            Self::Offer {
                path, generation, ..
            }
            | Self::Commit { path, generation }
            | Self::Ready {
                path, generation, ..
            }
            | Self::Abort {
                path, generation, ..
            }
            | Self::Release { path, generation }
            | Self::Refresh {
                path, generation, ..
            }
            | Self::PathMtuReport {
                path, generation, ..
            } => Some((*path, *generation)),
            _ => None,
        }
    }

    /// Canonical encoding: fixed fields in wire order, then the mandatory
    /// `ExtensionsLen` and the message's required critical extension.
    pub fn encode(&self) -> Result<Vec<u8>, ControlError> {
        self.check()?;
        let mut b = Vec::with_capacity(96);
        let mut tlv = Vec::new();
        match self {
            Self::Multicast(control) => return control.encode(),
            Self::Punch {
                id,
                generation,
                announcement,
                expires,
                phase,
                entries,
                drift_challenge,
            } => {
                b.extend(id);
                b.extend(generation.to_be_bytes());
                b.extend(announcement.to_be_bytes());
                b.extend(expires.to_be_bytes());
                b.push(*phase);
                b.push(entries.len() as u8);
                for entry in entries {
                    b.extend(entry.id.to_be_bytes());
                    b.push(entry.family);
                    b.push(entry.transport);
                    b.push(entry.kind);
                    b.extend(entry.priority.to_be_bytes());
                    b.extend(entry.port.to_be_bytes());
                    b.extend(entry.ip);
                }
                if let Some(challenge) = drift_challenge {
                    tlv.extend(PUNCH_DRIFT_CHALLENGE_TLV.to_be_bytes());
                    tlv.extend(16u16.to_be_bytes());
                    tlv.extend(challenge);
                }
            }
            Self::Management { message } => {
                b.extend(u16_len(message.len())?.to_be_bytes());
                b.extend(message);
            }
            Self::ServiceObject {
                record,
                historical_ticket,
            } => {
                b.extend(u16_len(record.len())?.to_be_bytes());
                b.extend(record);
                if let Some(ticket) = historical_ticket {
                    tlv.extend(HISTORICAL_MEMBERSHIP_TLV.to_be_bytes());
                    tlv.extend((MEMBERSHIP_TICKET_LEN as u16).to_be_bytes());
                    tlv.extend(ticket);
                }
            }
            Self::Autonomy { record } => {
                b.extend(u16_len(record.len())?.to_be_bytes());
                b.extend(record);
            }
            Self::Route { record } => {
                b.extend(u16_len(record.len())?.to_be_bytes());
                b.extend(record);
            }
            Self::PathMtuReport {
                path,
                generation,
                capacity,
                reference,
            } => {
                b.extend(path);
                b.extend(generation.to_be_bytes());
                b.extend(capacity.to_be_bytes());
                b.extend(reference);
            }
            Self::Signal {
                mode,
                id,
                step,
                cookie,
                noise,
                ticket,
            } => {
                b.extend(id);
                b.push(*step);
                b.extend(cookie);
                b.extend(u16_len(noise.len())?.to_be_bytes());
                b.extend(noise);
                tlv.extend(SESSION_MODE_TLV.to_be_bytes());
                tlv.extend(1u16.to_be_bytes());
                tlv.push(*mode as u8);
                if let Some(ticket) = ticket {
                    tlv.extend(MEMBERSHIP_TICKET_TLV.to_be_bytes());
                    tlv.extend((MEMBERSHIP_TICKET_LEN as u16).to_be_bytes());
                    tlv.extend(ticket);
                }
            }
            Self::PeeringSignal {
                instance,
                step,
                cookie,
                noise,
                grant,
            } => {
                b.extend((PEERING_INSTANCE_LEN as u16).to_be_bytes());
                b.extend(instance.as_ref());
                b.push(*step);
                b.extend(cookie);
                b.extend(u16_len(noise.len())?.to_be_bytes());
                b.extend(noise);
                b.extend(u16_len(grant.len())?.to_be_bytes());
                b.extend(grant);
                tlv.extend(DYNAMIC_PEERING_VERSION_TLV.to_be_bytes());
                tlv.extend(1u16.to_be_bytes());
                tlv.push(DYNAMIC_PEERING_VERSION);
            }
            Self::PeeringAdmit {
                instance,
                noise,
                grant,
            } => {
                b.extend((PEERING_INSTANCE_LEN as u16).to_be_bytes());
                b.extend(instance.as_ref());
                b.extend(u16_len(noise.len())?.to_be_bytes());
                b.extend(noise);
                b.extend(u16_len(grant.len())?.to_be_bytes());
                b.extend(grant);
                tlv.extend(DYNAMIC_PEERING_VERSION_TLV.to_be_bytes());
                tlv.extend(1u16.to_be_bytes());
                tlv.push(DYNAMIC_PEERING_VERSION);
            }
            Self::SessionReady {
                id,
                epoch,
                hash,
                data_version,
                control_version,
                fragmentation,
            }
            | Self::PeeringReady {
                id,
                epoch,
                hash,
                data_version,
                control_version,
                fragmentation,
                ..
            } => {
                b.extend(id);
                b.extend(epoch);
                b.extend(hash);
                b.push(*data_version);
                b.push(*control_version);
                if let Self::PeeringReady {
                    previous_epoch: Some(previous),
                    ..
                } = self
                {
                    tlv.extend(PEERING_PREVIOUS_EPOCH_TLV.to_be_bytes());
                    tlv.extend(16u16.to_be_bytes());
                    tlv.extend(previous);
                }
                if *fragmentation {
                    tlv.extend(FRAGMENT_CAPABILITY_TLV.to_be_bytes());
                    tlv.extend((FRAGMENT_CAPABILITY.len() as u16).to_be_bytes());
                    tlv.extend(FRAGMENT_CAPABILITY);
                }
                if let Self::PeeringReady {
                    receive_label,
                    frame_budget,
                    ..
                } = self
                {
                    tlv.extend(PEERING_READY_TLV.to_be_bytes());
                    tlv.extend(4u16.to_be_bytes());
                    tlv.extend(receive_label.to_be_bytes());
                    tlv.extend(frame_budget.to_be_bytes());
                }
            }
            Self::Candidate { batch, entries } => {
                b.extend(batch.to_be_bytes());
                b.push(entries.len() as u8);
                for entry in entries {
                    b.extend(entry.id.to_be_bytes());
                    b.push(entry.family);
                    b.push(entry.transport);
                    b.push(entry.kind);
                    b.extend(entry.priority.to_be_bytes());
                    b.extend(entry.port.to_be_bytes());
                    b.extend(entry.ip);
                }
            }
            Self::Probe {
                id,
                path,
                challenge,
                candidate,
                mtu_blocked,
            } => {
                b.extend(id);
                b.extend(path);
                b.extend(challenge);
                b.extend(candidate.to_be_bytes());
                if *mtu_blocked {
                    tlv.extend(PEERING_MTU_BLOCKED_TLV.to_be_bytes());
                    tlv.extend(0u16.to_be_bytes());
                }
            }
            Self::ProbeAck {
                id,
                path,
                challenge,
                candidate,
                family,
                port,
                ip,
            } => {
                b.extend(id);
                b.extend(path);
                b.extend(challenge);
                b.extend(candidate.to_be_bytes());
                b.push(*family);
                b.extend(port.to_be_bytes());
                b.extend(ip);
            }
            Self::Request(request) => {
                b.extend(request.path);
                b.extend(request.epoch);
                b.extend(request.source);
                b.extend(request.target);
                b.push(request.hops.len() as u8);
                for hop in &request.hops {
                    b.extend(hop);
                }
                b.extend(request.lease.to_be_bytes());
                b.extend(request.policy_hint.to_be_bytes());
                b.extend(request.generation.to_be_bytes());
                if request.frame_budget != DATA_FRAME_MIN as u16 {
                    tlv.extend(FRAME_BUDGET_TLV.to_be_bytes());
                    tlv.extend(2u16.to_be_bytes());
                    tlv.extend(request.frame_budget.to_be_bytes());
                }
                if request.family != 0 {
                    tlv.extend(PATH_MTU_PROFILE_TLV.to_be_bytes());
                    tlv.extend(1u16.to_be_bytes());
                    tlv.push(request.family);
                }
            }
            Self::Offer {
                ingress,
                path,
                index,
                label,
                downstream,
                downstream_label,
                generation,
                action,
                lease,
                capacity,
            } => {
                b.extend(path);
                b.push(*index);
                b.extend(label.to_be_bytes());
                b.extend(downstream);
                b.extend(downstream_label.to_be_bytes());
                b.extend(generation.to_be_bytes());
                b.push(*action);
                b.extend(lease.to_be_bytes());
                tlv.extend(INGRESS_BINDING_TLV.to_be_bytes());
                tlv.extend(17u16.to_be_bytes());
                match ingress {
                    IngressMode::TrustedLab => {
                        tlv.push(1);
                        tlv.extend([0; 16]);
                    }
                    IngressMode::HopAuth { epoch } => {
                        tlv.push(2);
                        tlv.extend(epoch);
                    }
                }
                if let Some(capacity) = capacity {
                    tlv.extend(PATH_MTU_TLV.to_be_bytes());
                    tlv.extend(2u16.to_be_bytes());
                    tlv.extend(capacity.to_be_bytes());
                }
            }
            Self::Commit { path, generation } | Self::Release { path, generation } => {
                b.extend(path);
                b.extend(generation.to_be_bytes());
            }
            Self::Ready {
                path,
                generation,
                lease,
                request_id,
            } => {
                b.extend(path);
                b.extend(generation.to_be_bytes());
                b.extend(lease.to_be_bytes());
                tlv.extend(REQUEST_ID_TLV.to_be_bytes());
                tlv.extend(16u16.to_be_bytes());
                tlv.extend(request_id);
            }
            Self::Abort {
                path,
                generation,
                reason,
            } => {
                b.extend(path);
                b.extend(generation.to_be_bytes());
                b.extend(reason.to_be_bytes());
            }
            Self::Refresh {
                path,
                generation,
                lease,
            } => {
                b.extend(path);
                b.extend(generation.to_be_bytes());
                b.extend(lease.to_be_bytes());
            }
            Self::Ack { id, stage } => {
                b.extend(id);
                b.push(*stage);
            }
            Self::Error { id, path, reason } => {
                b.extend(id);
                b.extend(path);
                b.extend(reason.to_be_bytes());
            }
            Self::NodeAnnounce {
                noise_static,
                features,
                relay,
                ttl,
            } => {
                b.extend(noise_static);
                b.extend(features.to_be_bytes());
                b.push(u8::from(*relay));
                b.extend(ttl.to_be_bytes());
            }
            Self::LinkAnnounce {
                neighbor,
                link,
                status,
                transport,
                rtt,
                loss,
                cost,
                ttl,
            } => {
                b.extend(neighbor);
                b.extend(link);
                b.push(*status);
                b.push(*transport);
                b.extend(rtt.to_be_bytes());
                b.extend(loss.to_be_bytes());
                b.extend(cost.to_be_bytes());
                b.extend(ttl.to_be_bytes());
            }
            Self::ServiceAnnounce {
                service,
                instance,
                protocol,
                port,
                flags,
                ttl,
            } => {
                b.extend(service);
                b.extend(instance);
                b.push(*protocol);
                b.extend(port.to_be_bytes());
                b.extend(flags.to_be_bytes());
                b.extend(ttl.to_be_bytes());
            }
        }
        b.extend(u16_len(tlv.len())?.to_be_bytes());
        b.extend_from_slice(&tlv);
        if matches!(self, Self::Management { .. }) && b.len() > MANAGEMENT_PAYLOAD_MAX {
            return Err(invalid("management payload budget"));
        }
        if matches!(self, Self::ServiceObject { .. }) && b.len() > SERVICE_PAYLOAD_MAX {
            return Err(invalid("service payload budget"));
        }
        if b.len() > TCP_PAYLOAD_MAX {
            return Err(ControlError::TooLong);
        }
        Ok(b)
    }

    /// `SESSION_READY` bytes that also announce Bench support. Everything else,
    /// including the fixed fields and the Fragment TLV, keeps the canonical
    /// encoding; the non-critical TLV is inserted in ascending type order.
    pub fn encode_session_ready_with_bench(&self) -> Result<Vec<u8>, ControlError> {
        if !matches!(self, Self::SessionReady { .. }) {
            return Err(invalid("bench capability requires session ready"));
        }
        let mut b = self.encode()?;
        if b.len() < SESSION_READY_FIXED + 2 {
            return Err(ControlError::Extensions("missing extension length"));
        }
        let ext = b.split_off(SESSION_READY_FIXED);
        if ext.len() < 2 || usize::from(u16::from_be_bytes([ext[0], ext[1]])) != ext.len() - 2 {
            return Err(ControlError::Extensions("extension length mismatch"));
        }
        let mut tlv = Vec::with_capacity(ext.len() + 3);
        tlv.extend(BENCH_CAPABILITY_TLV.to_be_bytes());
        tlv.extend(1u16.to_be_bytes());
        tlv.push(BENCH_CAPABILITY_VALUE);
        tlv.extend_from_slice(&ext[2..]);
        if tlv.len() > MAX_EXTENSION_BYTES {
            return Err(ControlError::Extensions("extension block too large"));
        }
        b.extend(u16_len(tlv.len())?.to_be_bytes());
        b.extend(tlv);
        Ok(b)
    }

    /// 对邻居 SESSION_READY 增加非关键 PMTU 能力字段。
    pub fn encode_session_ready_with_pmtu(&self, max_udp: u16) -> Result<Vec<u8>, ControlError> {
        if !matches!(self, Self::SessionReady { .. }) {
            return Err(invalid("pmtu capability requires session ready"));
        }
        if !(1200..=1472).contains(&max_udp) {
            return Err(ControlError::Extensions("pmtu capability"));
        }
        let mut b = self.encode()?;
        let ext = b.split_off(SESSION_READY_FIXED);
        if ext.len() < 2 || usize::from(u16::from_be_bytes([ext[0], ext[1]])) != ext.len() - 2 {
            return Err(ControlError::Extensions("extension length mismatch"));
        }
        let len = ext.len() - 2 + 6;
        if len > MAX_EXTENSION_BYTES {
            return Err(ControlError::Extensions("extension block too large"));
        }
        b.extend(u16_len(len)?.to_be_bytes());
        b.extend(PMTU_CAPABILITY_TLV.to_be_bytes());
        b.extend(2u16.to_be_bytes());
        b.extend(max_udp.to_be_bytes());
        b.extend_from_slice(&ext[2..]);
        Ok(b)
    }

    /// Encodes SESSION_READY with the v1 multicast algorithms and optional existing capabilities.
    pub fn encode_session_ready_with_multicast(
        &self,
        boot: [u8; 16],
        bench: bool,
        pmtu: Option<u16>,
    ) -> Result<Vec<u8>, ControlError> {
        if !matches!(self, Self::SessionReady { .. }) || boot == [0; 16] {
            return Err(invalid(
                "multicast capability requires session ready and boot",
            ));
        }
        if pmtu.is_some_and(|budget| {
            !(DATA_FRAME_MIN as u16..=DATA_FRAME_MAX as u16).contains(&budget)
        }) {
            return Err(ControlError::Extensions("pmtu capability"));
        }
        let mut b = self.encode()?;
        let ext = b.split_off(SESSION_READY_FIXED);
        let extra = 24 + if bench { 5 } else { 0 } + if pmtu.is_some() { 6 } else { 0 };
        let len = ext.len() - 2 + extra;
        if len > MAX_EXTENSION_BYTES {
            return Err(ControlError::Extensions("extension block too large"));
        }
        b.extend(u16_len(len)?.to_be_bytes());
        if bench {
            b.extend(BENCH_CAPABILITY_TLV.to_be_bytes());
            b.extend(1u16.to_be_bytes());
            b.push(BENCH_CAPABILITY_VALUE);
        }
        if let Some(budget) = pmtu {
            b.extend(PMTU_CAPABILITY_TLV.to_be_bytes());
            b.extend(2u16.to_be_bytes());
            b.extend(budget.to_be_bytes());
        }
        b.extend(MULTICAST_CAPABILITY_TLV.to_be_bytes());
        b.extend(20u16.to_be_bytes());
        b.extend([1, 1]);
        b.extend((DATA_FRAME_MAX as u16).to_be_bytes());
        b.extend(boot);
        b.extend_from_slice(&ext[2..]);
        Ok(b)
    }

    pub fn decode(code: u8, b: &[u8]) -> Result<Self, ControlError> {
        if code == multicast::MESSAGE_TYPE {
            return Ok(Self::Multicast(Box::new(multicast::Control::decode(b)?)));
        }
        Self::decode_in_scope(code, b, false)
    }

    pub fn decode_peering(code: u8, b: &[u8]) -> Result<Self, ControlError> {
        if !matches!(code, 0x01 | 0x02 | 0x04 | 0x05 | 0x18 | 0x19) {
            return Err(invalid("peering message type"));
        }
        Self::decode_in_scope(code, b, true)
    }

    fn decode_in_scope(code: u8, b: &[u8], peering: bool) -> Result<Self, ControlError> {
        if b.len() > TCP_PAYLOAD_MAX {
            return Err(ControlError::TooLong);
        }
        if code == 0x14 && b.len() > MANAGEMENT_PAYLOAD_MAX {
            return Err(invalid("management payload budget"));
        }
        if code == 0x13 && b.len() > SERVICE_PAYLOAD_MAX {
            return Err(invalid("service payload budget"));
        }
        let mut c = Cursor(b);
        let mut payload = match code {
            0x15 => {
                let id = c.array()?;
                let generation = c.u64()?;
                let announcement = c.u64()?;
                let expires = c.u64()?;
                let phase = c.u8()?;
                let count = c.u8()? as usize;
                if !(1..=4).contains(&count) {
                    return Err(invalid("punch candidate count"));
                }
                let mut entries = Vec::with_capacity(count);
                for _ in 0..count {
                    entries.push(Candidate {
                        id: c.u32()?,
                        family: c.u8()?,
                        transport: c.u8()?,
                        kind: c.u8()?,
                        priority: c.u16()?,
                        port: c.u16()?,
                        ip: c.array()?,
                    });
                }
                Self::Punch {
                    id,
                    generation,
                    announcement,
                    expires,
                    phase,
                    entries,
                    drift_challenge: None,
                }
            }
            0x14 => {
                let len = c.u16()? as usize;
                if !(1..=MANAGEMENT_MESSAGE_MAX).contains(&len) {
                    return Err(invalid("management message length"));
                }
                Self::Management {
                    message: c.take(len)?.to_vec(),
                }
            }
            0x13 => {
                let len = c.u16()? as usize;
                if !(SERVICE_OBJECT_MIN..=SERVICE_OBJECT_MAX).contains(&len) {
                    return Err(invalid("service object length"));
                }
                Self::ServiceObject {
                    record: c.take(len)?.to_vec(),
                    historical_ticket: None,
                }
            }
            0x01 => {
                let id = c.array()?;
                let step = c.u8()?;
                let cookie = c.array()?;
                let len = c.u16()? as usize;
                let noise = c.take(len)?.to_vec();
                Self::Signal {
                    ticket: None,
                    mode: SessionMode::EndToEnd,
                    id,
                    step,
                    cookie,
                    noise,
                }
            }
            0x18 | 0x19 => {
                if c.u16()? as usize != PEERING_INSTANCE_LEN {
                    return Err(invalid("peering instance length"));
                }
                let instance = Box::new(c.array()?);
                let (step, cookie) = if code == 0x18 {
                    (Some(c.u8()?), Some(c.array()?))
                } else {
                    (None, None)
                };
                let noise_len = c.u16()? as usize;
                if noise_len > PEERING_NOISE_MAX {
                    return Err(invalid("peering noise length"));
                }
                let noise = c.take(noise_len)?.to_vec();
                let grant_len = c.u16()? as usize;
                if grant_len > PEERING_GRANT_MAX {
                    return Err(invalid("peering grant length"));
                }
                let grant = c.take(grant_len)?.to_vec();
                match (step, cookie) {
                    (Some(step), Some(cookie)) => Self::PeeringSignal {
                        instance,
                        step,
                        cookie,
                        noise,
                        grant,
                    },
                    _ => Self::PeeringAdmit {
                        instance,
                        noise,
                        grant,
                    },
                }
            }
            0x02 if peering => Self::PeeringReady {
                previous_epoch: None,
                id: c.array()?,
                epoch: c.array()?,
                hash: c.array()?,
                data_version: c.u8()?,
                control_version: c.u8()?,
                fragmentation: false,
                receive_label: 0,
                frame_budget: 0,
            },
            0x02 => Self::SessionReady {
                id: c.array()?,
                epoch: c.array()?,
                hash: c.array()?,
                data_version: c.u8()?,
                control_version: c.u8()?,
                fragmentation: false,
            },
            0x03 => {
                let batch = c.u64()?;
                let count = c.u8()? as usize;
                if !(1..=MAX_CANDIDATES).contains(&count) {
                    return Err(invalid("candidate count"));
                }
                let mut entries = Vec::with_capacity(count);
                for _ in 0..count {
                    entries.push(Candidate {
                        id: c.u32()?,
                        family: c.u8()?,
                        transport: c.u8()?,
                        kind: c.u8()?,
                        priority: c.u16()?,
                        port: c.u16()?,
                        ip: c.array()?,
                    });
                }
                Self::Candidate { batch, entries }
            }
            0x04 => Self::Probe {
                id: c.array()?,
                path: c.array()?,
                challenge: c.array()?,
                candidate: c.u32()?,
                mtu_blocked: false,
            },
            0x05 => {
                let id = c.array()?;
                let path = c.array()?;
                let challenge = c.array()?;
                let candidate = c.u32()?;
                let family = c.u8()?;
                let port = c.u16()?;
                let ip = c.array()?;
                Self::ProbeAck {
                    id,
                    path,
                    challenge,
                    candidate,
                    family,
                    port,
                    ip,
                }
            }
            0x06 => {
                let path = c.array()?;
                let epoch = c.array()?;
                let source = c.array()?;
                let target = c.array()?;
                let count = c.u8()? as usize;
                if !(2..=MAX_HOPS).contains(&count) {
                    return Err(invalid("hop count"));
                }
                let mut hops = Vec::with_capacity(count);
                for _ in 0..count {
                    hops.push(c.array()?);
                }
                let lease = c.u16()?;
                let policy_hint = c.u16()?;
                let generation = c.u32()?;
                Self::Request(Request {
                    path,
                    generation,
                    epoch,
                    source,
                    target,
                    hops,
                    lease,
                    policy_hint,
                    frame_budget: DATA_FRAME_MIN as u16,
                    family: 0,
                })
            }
            0x07 => {
                let path = c.array()?;
                let index = c.u8()?;
                let label = c.u16()?;
                let downstream = c.array()?;
                let downstream_label = c.u16()?;
                let generation = c.u32()?;
                let action = c.u8()?;
                let lease = c.u16()?;
                Self::Offer {
                    ingress: IngressMode::TrustedLab,
                    path,
                    index,
                    label,
                    downstream,
                    downstream_label,
                    generation,
                    action,
                    lease,
                    capacity: None,
                }
            }
            0x08 => Self::Commit {
                path: c.array()?,
                generation: c.u32()?,
            },
            0x09 => Self::Ready {
                path: c.array()?,
                generation: c.u32()?,
                lease: c.u16()?,
                request_id: NIL_PATH,
            },
            0x0a => Self::Abort {
                path: c.array()?,
                generation: c.u32()?,
                reason: c.u16()?,
            },
            0x0b => Self::Release {
                path: c.array()?,
                generation: c.u32()?,
            },
            0x0c => Self::Refresh {
                path: c.array()?,
                generation: c.u32()?,
                lease: c.u16()?,
            },
            0x0d => Self::NodeAnnounce {
                noise_static: c.array()?,
                features: c.u64()?,
                relay: match c.u8()? {
                    0 => false,
                    1 => true,
                    _ => return Err(invalid("relay flag")),
                },
                ttl: c.u32()?,
            },
            0x0e => {
                let neighbor = c.array()?;
                let link = c.array()?;
                let status = c.u8()?;
                let transport = c.u8()?;
                let rtt = c.u32()?;
                let loss = c.u32()?;
                let cost = c.u32()?;
                let ttl = c.u16()?;
                Self::LinkAnnounce {
                    neighbor,
                    link,
                    status,
                    transport,
                    rtt,
                    loss,
                    cost,
                    ttl,
                }
            }
            0x0f => Self::Ack {
                id: c.array()?,
                stage: c.u8()?,
            },
            0x10 => Self::ServiceAnnounce {
                service: c.array()?,
                instance: c.array()?,
                protocol: c.u8()?,
                port: c.u16()?,
                flags: c.u16()?,
                ttl: c.u32()?,
            },
            0x11 => Self::Error {
                id: c.array()?,
                path: c.array()?,
                reason: c.u16()?,
            },
            0x12 => {
                let len = c.u16()? as usize;
                if !(1..=AUTONOMY_RECORD_MAX).contains(&len) {
                    return Err(invalid("autonomy record length"));
                }
                Self::Autonomy {
                    record: c.take(len)?.to_vec(),
                }
            }
            0x16 => {
                let len = c.u16()? as usize;
                if !(1..=ROUTE_RECORD_MAX).contains(&len) {
                    return Err(invalid("route record length"));
                }
                Self::Route {
                    record: c.take(len)?.to_vec(),
                }
            }
            0x17 => Self::PathMtuReport {
                path: c.array()?,
                generation: c.u32()?,
                capacity: c.u16()?,
                reference: c.array()?,
            },
            _ => return Err(ControlError::UnknownCode(code)),
        };
        let ext_len = c.u16()? as usize;
        if matches!(payload, Self::Management { .. }) && ext_len != 0 {
            return Err(ControlError::Extensions(
                "management extensions must be empty",
            ));
        }
        extensions(&mut payload, c.take(ext_len)?)?;
        if !c.0.is_empty() {
            return Err(ControlError::TrailingBytes);
        }
        payload.check()?;
        if !peering
            && matches!(
                payload,
                Self::Probe {
                    mtu_blocked: true,
                    ..
                }
            )
        {
            return Err(invalid("peering mtu scope"));
        }
        if peering && matches!(payload, Self::Signal { mode, .. } if mode != SessionMode::Peering) {
            return Err(invalid("peering session mode"));
        }
        Ok(payload)
    }

    /// Encode-side semantics; `decode` runs the same checks on what it parsed.
    fn check(&self) -> Result<(), ControlError> {
        match self {
            Self::Punch {
                id,
                generation,
                announcement,
                expires,
                phase,
                entries,
                drift_challenge,
            } => {
                if drift_challenge.is_some() && !matches!(phase, 2 | 3) {
                    return Err(ControlError::Extensions(
                        "drift challenge requires phase 2 or 3",
                    ));
                }
                if *id == [0; 16]
                    || *generation == 0
                    || *announcement == 0
                    || *expires == 0
                    || *phase > PUNCH_FINAL_REQUEST
                    || !(1..=4).contains(&entries.len())
                {
                    return Err(invalid("punch fields"));
                }
                for (i, entry) in entries.iter().enumerate() {
                    entry.check()?;
                    if entry.transport != 1
                        || entries[..i].iter().any(|e| {
                            e.id == entry.id
                                || (e.family == entry.family
                                    && e.port == entry.port
                                    && e.ip == entry.ip)
                        })
                    {
                        return Err(invalid("punch endpoint"));
                    }
                }
            }
            Self::Management { message } => {
                if !(1..=MANAGEMENT_MESSAGE_MAX).contains(&message.len()) {
                    return Err(invalid("management message length"));
                }
            }
            Self::ServiceObject {
                record,
                historical_ticket,
            } => {
                let ticket_len = historical_ticket
                    .as_ref()
                    .map_or(0, |_| 4 + MEMBERSHIP_TICKET_LEN);
                if !(SERVICE_OBJECT_MIN..=SERVICE_OBJECT_MAX).contains(&record.len())
                    || !record.starts_with(&SERVICE_OBJECT_MAGIC)
                    || 4 + record.len() + ticket_len > SERVICE_PAYLOAD_MAX
                {
                    return Err(invalid("service object length or magic"));
                }
                if let Some(ticket) = historical_ticket
                    && (record[4] != 1
                        || ticket.len() != MEMBERSHIP_TICKET_LEN
                        || !ticket.starts_with(b"TCKT"))
                {
                    return Err(invalid("historical membership proof context or length"));
                }
            }
            Self::Signal {
                mode,
                step,
                cookie,
                noise,
                ticket,
                ..
            } => {
                let ticket_allowed = match mode {
                    SessionMode::EndToEnd => false,
                    SessionMode::NeighborAuth => *step == 1,
                    SessionMode::Peering => *step <= 2,
                };
                if ticket
                    .as_ref()
                    .is_some_and(|t| !ticket_allowed || t.len() != MEMBERSHIP_TICKET_LEN)
                    || (*mode == SessionMode::Peering && ticket_allowed && ticket.is_none())
                {
                    return Err(invalid("membership ticket context or length"));
                }
                if !(1..=3).contains(step) {
                    return Err(invalid("noise step"));
                }
                if *step > 1 && cookie.iter().any(|byte| *byte != 0) {
                    return Err(invalid("cookie must be zero after step 1"));
                }
                if noise.is_empty() {
                    return Err(invalid("empty noise message"));
                }
                // Fixed fields 35B + ExtensionsLen 2B + required mode TLV 5B.
                if noise.len() > TCP_PAYLOAD_MAX - 42 {
                    return Err(ControlError::TooLong);
                }
            }
            Self::PeeringSignal {
                step, noise, grant, ..
            } => {
                if *step > 1 {
                    return Err(invalid("peering step"));
                }
                if noise.len() > PEERING_NOISE_MAX {
                    return Err(invalid("peering noise length"));
                }
                if grant.len() > PEERING_GRANT_MAX {
                    return Err(invalid("peering grant length"));
                }
            }
            Self::PeeringAdmit { noise, grant, .. } => {
                if noise.len() > PEERING_NOISE_MAX {
                    return Err(invalid("peering noise length"));
                }
                if grant.len() > PEERING_GRANT_MAX {
                    return Err(invalid("peering grant length"));
                }
            }
            Self::SessionReady {
                data_version,
                control_version,
                ..
            } => {
                if *data_version != 1 || *control_version != 1 {
                    return Err(invalid("session version"));
                }
            }
            Self::PeeringReady {
                id,
                epoch,
                previous_epoch,
                data_version,
                control_version,
                receive_label,
                frame_budget,
                ..
            } => {
                path_nonzero(*id)?;
                if *epoch == NIL_PATH
                    || *data_version != 1
                    || *control_version != 1
                    || previous_epoch.is_some_and(|old| old == NIL_PATH || old == *epoch)
                    || *receive_label == 0
                    || !(DATA_FRAME_MIN as u16..=DATA_FRAME_MAX as u16).contains(frame_budget)
                {
                    return Err(invalid("peering ready fields"));
                }
            }
            Self::Candidate { entries, .. } => {
                if !(1..=MAX_CANDIDATES).contains(&entries.len()) {
                    return Err(invalid("candidate count"));
                }
                for (i, entry) in entries.iter().enumerate() {
                    entry.check()?;
                    if entries[..i].iter().any(|previous| previous.id == entry.id) {
                        return Err(invalid("duplicate candidate id"));
                    }
                }
            }
            // Probe, ProbeAck and Error legitimately carry `NilPathID`.
            Self::Probe {
                path,
                candidate,
                mtu_blocked,
                ..
            } => {
                if *mtu_blocked && (*path == [0; 16] || *candidate != 0) {
                    return Err(invalid("peering mtu probe"));
                }
            }
            Self::ProbeAck {
                family, port, ip, ..
            } => endpoint(*family, *port, ip)?,
            Self::Request(request) => request.validate()?,
            Self::Offer {
                path,
                index,
                label,
                downstream,
                downstream_label,
                generation,
                action,
                lease,
                ..
            } => {
                path_nonzero(*path)?;
                generation_nonzero(*generation)?;
                lease_check(*lease)?;
                if !(1..MAX_HOPS).contains(&usize::from(*index)) {
                    return Err(invalid("hop index"));
                }
                if *label == 0 {
                    return Err(invalid("nil input label"));
                }
                match *action {
                    1 => {
                        if downstream != &NIL_NODE || *downstream_label != 0 {
                            return Err(invalid("deliver offer must not name a next hop"));
                        }
                    }
                    2 => {
                        if downstream == &NIL_NODE || *downstream_label == 0 {
                            return Err(invalid("forward offer must name a next hop"));
                        }
                    }
                    _ => return Err(invalid("path action")),
                }
            }
            Self::Commit { path, generation } | Self::Release { path, generation } => {
                path_nonzero(*path)?;
                generation_nonzero(*generation)?;
            }
            Self::Ready {
                path,
                generation,
                lease,
                request_id,
            } => {
                path_nonzero(*path)?;
                generation_nonzero(*generation)?;
                lease_check(*lease)?;
                if *request_id == NIL_PATH {
                    return Err(invalid("nil request id"));
                }
            }
            Self::Abort {
                path,
                generation,
                reason,
            } => {
                path_nonzero(*path)?;
                generation_nonzero(*generation)?;
                if !(1..=5).contains(reason) {
                    return Err(invalid("abort reason"));
                }
            }
            Self::Refresh {
                path,
                generation,
                lease,
            } => {
                path_nonzero(*path)?;
                generation_nonzero(*generation)?;
                lease_check(*lease)?;
            }
            Self::Ack { stage, .. } => {
                if !(0..=2).contains(stage) {
                    return Err(invalid("ack stage"));
                }
            }
            Self::Error { reason, .. } => {
                // §5.3 registry: 1..=10, unregistered codes are rejected.
                if !(1..=10).contains(reason) {
                    return Err(invalid("error code"));
                }
            }
            Self::Multicast(control) => {
                control.layout()?;
            }
            Self::Autonomy { record } => {
                if !(1..=AUTONOMY_RECORD_MAX).contains(&record.len()) {
                    return Err(invalid("autonomy record length"));
                }
            }
            Self::Route { record } => {
                if !(1..=ROUTE_RECORD_MAX).contains(&record.len()) {
                    return Err(invalid("route record length"));
                }
            }
            Self::PathMtuReport {
                path,
                generation,
                capacity,
                ..
            } => {
                path_nonzero(*path)?;
                generation_nonzero(*generation)?;
                if *capacity != 0 && !(PATH_CAPACITY_MIN..=PATH_CAPACITY_MAX).contains(capacity) {
                    return Err(invalid("path capacity"));
                }
            }
            Self::NodeAnnounce { .. } => {}
            Self::LinkAnnounce {
                status, transport, ..
            } => {
                if !(1..=2).contains(status) {
                    return Err(invalid("link status"));
                }
                if !(1..=2).contains(transport) {
                    return Err(invalid("transport"));
                }
            }
            Self::ServiceAnnounce { protocol, port, .. } => {
                if !(1..=2).contains(protocol) {
                    return Err(invalid("service protocol"));
                }
                if *port == 0 {
                    return Err(invalid("zero port"));
                }
            }
        }
        Ok(())
    }
}

/// 与具体动态 peering 握手绑定的跨网拓扑记录。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CrossLink<'a> {
    pub handshake: [u8; 16],
    pub epoch: [u8; 16],
    pub record: &'a [u8],
}

/// 编码与具体动态 peering 握手绑定的跨网拓扑记录。
pub fn encode_cross_link(payload: &CrossLink<'_>) -> Result<Vec<u8>, ControlError> {
    if payload.handshake == [0; 16]
        || payload.epoch == [0; 16]
        || !(1..=AUTONOMY_RECORD_MAX).contains(&payload.record.len())
    {
        return Err(invalid("cross link fields"));
    }
    let mut out = Vec::with_capacity(36 + payload.record.len());
    out.extend(payload.handshake);
    out.extend(payload.epoch);
    out.extend(u16_len(payload.record.len())?.to_be_bytes());
    out.extend(payload.record);
    out.extend([0, 0]);
    Ok(out)
}

/// 严格读取跨网载荷；返回的记录仍须验证签名和会话来源。
pub fn decode_cross_link(payload: &[u8]) -> Result<CrossLink<'_>, ControlError> {
    let mut cursor = Cursor(payload);
    let handshake = cursor.array()?;
    let epoch = cursor.array()?;
    let len = usize::from(cursor.u16()?);
    if handshake == [0; 16] || epoch == [0; 16] || !(1..=AUTONOMY_RECORD_MAX).contains(&len) {
        return Err(invalid("cross link fields"));
    }
    let record = cursor.take(len)?;
    if cursor.u16()? != 0 {
        return Err(ControlError::Extensions(
            "cross link extensions must be empty",
        ));
    }
    if !cursor.0.is_empty() {
        return Err(ControlError::TrailingBytes);
    }
    Ok(CrossLink {
        handshake,
        epoch,
        record,
    })
}

impl Candidate {
    fn check(&self) -> Result<(), ControlError> {
        if self.id == 0 {
            return Err(invalid("nil candidate id"));
        }
        if !(1..=2).contains(&self.transport) {
            return Err(invalid("transport"));
        }
        if !(1..=3).contains(&self.kind) {
            return Err(invalid("candidate kind"));
        }
        endpoint(self.family, self.port, &self.ip)
    }
}

/// `family`, `port` and `ip` shape of an `EndpointAddress[16]`.
fn endpoint(family: u8, port: u16, ip: &[u8; 16]) -> Result<(), ControlError> {
    if port == 0 {
        return Err(invalid("zero port"));
    }
    match family {
        4 if ip[..12].iter().all(|byte| *byte == 0) => Ok(()),
        4 => Err(invalid("ipv4 must be zero prefixed")),
        // Link-local needs a scope id that this format cannot carry.
        6 if !(ip[0] == 0xfe && (ip[1] & 0xc0) == 0x80) => Ok(()),
        6 => Err(invalid("link-local ipv6")),
        _ => Err(invalid("address family")),
    }
}

fn path_nonzero(path: PathId) -> Result<(), ControlError> {
    if path == NIL_PATH {
        Err(invalid("nil path id"))
    } else {
        Ok(())
    }
}

fn generation_nonzero(generation: u32) -> Result<(), ControlError> {
    if generation == 0 {
        Err(invalid("nil generation"))
    } else {
        Ok(())
    }
}

fn lease_check(lease: u16) -> Result<(), ControlError> {
    if (5..=600).contains(&lease) {
        Ok(())
    } else {
        Err(invalid("lease seconds"))
    }
}

fn u16_len(len: usize) -> Result<u16, ControlError> {
    u16::try_from(len).map_err(|_| ControlError::TooLong)
}

fn invalid(what: &'static str) -> ControlError {
    ControlError::Invalid(what)
}

/// Reports the Bench TLV in `SESSION_READY` payload bytes that `Payload::decode`
/// already accepted. The walk stays strict so a caller cannot read a capability
/// out of malformed bytes.
pub fn session_ready_has_bench(payload: &[u8]) -> Result<bool, ControlError> {
    let mut rest = payload
        .get(SESSION_READY_FIXED..)
        .ok_or(ControlError::Truncated)?;
    if rest.len() < 2 {
        return Err(ControlError::Truncated);
    }
    let ext_len = u16::from_be_bytes([rest[0], rest[1]]) as usize;
    rest = &rest[2..];
    if rest.len() != ext_len {
        return Err(ControlError::Extensions("extension length mismatch"));
    }
    let mut bench = false;
    let mut last = None;
    let mut count = 0;
    while !rest.is_empty() {
        if rest.len() < 4 {
            return Err(ControlError::Extensions("truncated tlv header"));
        }
        let ty = u16::from_be_bytes([rest[0], rest[1]]);
        let len = u16::from_be_bytes([rest[2], rest[3]]) as usize;
        if rest.len() - 4 < len {
            return Err(ControlError::Extensions("tlv value overrun"));
        }
        count += 1;
        if count > MAX_EXTENSIONS || last.is_some_and(|previous| ty <= previous) {
            return Err(ControlError::Extensions("tlv order or count"));
        }
        last = Some(ty);
        let value = &rest[4..4 + len];
        if ty == BENCH_CAPABILITY_TLV {
            if value != [BENCH_CAPABILITY_VALUE] {
                return Err(ControlError::Extensions("bench capability"));
            }
            bench = true;
        }
        rest = &rest[4 + len..];
    }
    Ok(bench)
}

/// 从已经验证的 SESSION_READY 原始负载读取 PMTU 能力。
pub fn session_ready_pmtu(payload: &[u8]) -> Result<Option<u16>, ControlError> {
    if !matches!(
        Payload::decode(0x02, payload)?,
        Payload::SessionReady { .. }
    ) {
        return Err(invalid("pmtu capability requires session ready"));
    }
    let mut rest = &payload[SESSION_READY_FIXED + 2..];
    while !rest.is_empty() {
        let ty = u16::from_be_bytes([rest[0], rest[1]]);
        let len = usize::from(u16::from_be_bytes([rest[2], rest[3]]));
        let value = &rest[4..4 + len];
        if ty == PMTU_CAPABILITY_TLV {
            return Ok(Some(u16::from_be_bytes([value[0], value[1]])));
        }
        rest = &rest[4 + len..];
    }
    Ok(None)
}

/// Reads multicast boot only from a strictly decoded SESSION_READY payload.
/// The caller must authenticate the containing envelope before using this value.
pub fn session_ready_multicast(payload: &[u8]) -> Result<Option<[u8; 16]>, ControlError> {
    if !matches!(
        Payload::decode(0x02, payload)?,
        Payload::SessionReady { .. }
    ) {
        return Err(invalid("multicast capability requires session ready"));
    }
    let mut rest = &payload[SESSION_READY_FIXED + 2..];
    while !rest.is_empty() {
        let ty = u16::from_be_bytes([rest[0], rest[1]]);
        let len = usize::from(u16::from_be_bytes([rest[2], rest[3]]));
        if ty == MULTICAST_CAPABILITY_TLV {
            return Ok(Some(
                rest[8..24]
                    .try_into()
                    .expect("validated multicast capability"),
            ));
        }
        rest = &rest[4 + len..];
    }
    Ok(None)
}

/// Walks a bounded strictly ordered TLV block without re-encoding signed bytes.
fn extensions(payload: &mut Payload, mut rest: &[u8]) -> Result<(), ControlError> {
    if rest.len() > MAX_EXTENSION_BYTES {
        return Err(ControlError::Extensions("extension block too large"));
    }
    let mut present = false;
    let mut last = None;
    let mut count = 0;
    while !rest.is_empty() {
        if rest.len() < 4 {
            return Err(ControlError::Extensions("truncated tlv header"));
        }
        let ty = u16::from_be_bytes([rest[0], rest[1]]);
        let len = u16::from_be_bytes([rest[2], rest[3]]) as usize;
        if rest.len() - 4 < len {
            return Err(ControlError::Extensions("tlv value overrun"));
        }
        count += 1;
        if count > MAX_EXTENSIONS {
            return Err(ControlError::Extensions("too many tlvs"));
        }
        if last.is_some_and(|previous| ty <= previous) {
            return Err(ControlError::Extensions("tlv type not ascending"));
        }
        last = Some(ty);
        let value = &rest[4..4 + len];
        rest = &rest[4 + len..];
        match (ty, &mut *payload) {
            (PEERING_MTU_BLOCKED_TLV, Payload::Probe { mtu_blocked, .. }) if value.is_empty() => {
                *mtu_blocked = true;
            }
            (PEERING_MTU_BLOCKED_TLV, _) => {
                return Err(ControlError::Extensions("invalid peering mtu indication"));
            }
            (
                PUNCH_DRIFT_CHALLENGE_TLV,
                Payload::Punch {
                    drift_challenge, ..
                },
            ) => {
                let bytes: [u8; 16] = value
                    .try_into()
                    .map_err(|_| ControlError::Extensions("drift challenge length"))?;
                *drift_challenge = Some(bytes);
            }
            (PUNCH_DRIFT_CHALLENGE_TLV, _) => {
                return Err(ControlError::Extensions("drift challenge requires punch"));
            }
            (
                HISTORICAL_MEMBERSHIP_TLV,
                Payload::ServiceObject {
                    historical_ticket, ..
                },
            ) => {
                if value.len() != MEMBERSHIP_TICKET_LEN {
                    return Err(ControlError::Extensions(
                        "historical membership proof length",
                    ));
                }
                *historical_ticket = Some(value.to_vec());
            }
            (HISTORICAL_MEMBERSHIP_TLV, _) => {
                return Err(ControlError::Extensions(
                    "historical proof only allowed on service object",
                ));
            }
            (REQUEST_ID_TLV, Payload::Ready { request_id, .. }) => {
                *request_id = value
                    .try_into()
                    .map_err(|_| ControlError::Extensions("request id length"))?;
                if *request_id == NIL_PATH {
                    return Err(ControlError::Extensions("nil request id"));
                }
                present = true;
            }
            (REQUEST_ID_TLV, _) => {
                return Err(ControlError::Extensions(
                    "request id tlv only allowed on path ready",
                ));
            }
            (SESSION_MODE_TLV, Payload::Signal { mode, .. }) => {
                let [value] = value else {
                    return Err(ControlError::Extensions("session mode length"));
                };
                *mode = SessionMode::try_from(*value)?;
                present = true;
            }
            (INGRESS_BINDING_TLV, Payload::Offer { ingress, .. }) => {
                if value.len() != 17 {
                    return Err(ControlError::Extensions("ingress binding length"));
                }
                let epoch = value[1..].try_into().expect("checked epoch length");
                *ingress = match value[0] {
                    1 if epoch == [0; 16] => IngressMode::TrustedLab,
                    2 => IngressMode::HopAuth { epoch },
                    _ => return Err(invalid("ingress mode or trusted epoch")),
                };
                present = true;
            }
            (
                FRAGMENT_CAPABILITY_TLV,
                Payload::SessionReady { fragmentation, .. }
                | Payload::PeeringReady { fragmentation, .. },
            ) => {
                if value != FRAGMENT_CAPABILITY {
                    return Err(ControlError::Extensions("fragment capability"));
                }
                *fragmentation = true;
            }
            (PEERING_PREVIOUS_EPOCH_TLV, Payload::PeeringReady { previous_epoch, .. }) => {
                *previous_epoch = Some(
                    value
                        .try_into()
                        .map_err(|_| ControlError::Extensions("previous epoch length"))?,
                );
            }
            (PEERING_PREVIOUS_EPOCH_TLV, _) => {
                return Err(ControlError::Extensions(
                    "previous epoch requires peering ready",
                ));
            }
            (
                PEERING_READY_TLV,
                Payload::PeeringReady {
                    receive_label,
                    frame_budget,
                    ..
                },
            ) => {
                let [a, b, c, d] = *value else {
                    return Err(ControlError::Extensions("peering ready length"));
                };
                *receive_label = u16::from_be_bytes([a, b]);
                *frame_budget = u16::from_be_bytes([c, d]);
                present = true;
            }
            (BENCH_CAPABILITY_TLV, Payload::PeeringReady { .. }) => {
                return Err(ControlError::Extensions("bench forbidden on peering ready"));
            }
            (BENCH_CAPABILITY_TLV, Payload::SessionReady { .. }) => {
                if value != [BENCH_CAPABILITY_VALUE] {
                    return Err(ControlError::Extensions("bench capability"));
                }
            }
            (MULTICAST_CAPABILITY_TLV, Payload::SessionReady { .. }) => {
                if value.len() != 20
                    || value[0] != 1
                    || value[1] != 1
                    || !(DATA_FRAME_MIN as u16..=DATA_FRAME_MAX as u16)
                        .contains(&u16::from_be_bytes([value[2], value[3]]))
                    || value[4..] == [0; 16]
                {
                    return Err(ControlError::Extensions("multicast capability"));
                }
            }
            (PMTU_CAPABILITY_TLV, Payload::SessionReady { .. }) => {
                let [a, b] = *value else {
                    return Err(ControlError::Extensions("pmtu capability length"));
                };
                if !(1200..=1472).contains(&u16::from_be_bytes([a, b])) {
                    return Err(ControlError::Extensions("pmtu capability"));
                }
            }
            (PMTU_CAPABILITY_TLV, _) => {
                return Err(ControlError::Extensions(
                    "pmtu capability requires session ready",
                ));
            }
            (FRAME_BUDGET_TLV, Payload::Request(request)) => {
                let bytes: [u8; 2] = value
                    .try_into()
                    .map_err(|_| ControlError::Extensions("frame budget length"))?;
                request.frame_budget = u16::from_be_bytes(bytes);
            }
            (PATH_MTU_PROFILE_TLV, Payload::Request(request)) => {
                let family: [u8; 1] = value
                    .try_into()
                    .map_err(|_| ControlError::Extensions("mtu profile length"))?;
                if !matches!(family[0], 0 | 4 | 6) {
                    return Err(ControlError::Extensions("mtu profile family"));
                }
                request.family = family[0];
            }
            (PATH_MTU_PROFILE_TLV, _) => {
                return Err(ControlError::Extensions("mtu profile requires request"));
            }
            (PATH_MTU_TLV, Payload::Offer { capacity, .. }) => {
                let bytes: [u8; 2] = value
                    .try_into()
                    .map_err(|_| ControlError::Extensions("path mtu length"))?;
                let value = u16::from_be_bytes(bytes);
                if value != 0 && !(PATH_CAPACITY_MIN..=PATH_CAPACITY_MAX).contains(&value) {
                    return Err(ControlError::Extensions("path mtu range"));
                }
                *capacity = Some(value);
            }
            (PATH_MTU_TLV, _) => {
                return Err(ControlError::Extensions("path mtu requires offer"));
            }
            (
                DYNAMIC_PEERING_VERSION_TLV,
                Payload::PeeringSignal { .. } | Payload::PeeringAdmit { .. },
            ) => {
                if value != [DYNAMIC_PEERING_VERSION] {
                    return Err(ControlError::Extensions(
                        "unsupported dynamic peering version",
                    ));
                }
                present = true;
            }
            (MEMBERSHIP_TICKET_TLV, Payload::Signal { ticket, .. }) => {
                if value.len() != MEMBERSHIP_TICKET_LEN {
                    return Err(ControlError::Extensions("membership ticket length"));
                }
                *ticket = Some(value.to_vec());
            }
            (ty, _) if ty & CRITICAL != 0 => {
                return Err(ControlError::Extensions("unknown critical tlv"));
            }
            _ => {}
        }
    }
    match payload {
        Payload::Ready { .. } if !present => {
            Err(ControlError::Extensions("missing request id tlv"))
        }
        Payload::Signal { .. } if !present => {
            Err(ControlError::Extensions("missing session mode tlv"))
        }
        Payload::PeeringReady { .. } if !present => {
            Err(ControlError::Extensions("missing peering ready tlv"))
        }
        Payload::PeeringSignal { .. } | Payload::PeeringAdmit { .. } if !present => {
            Err(ControlError::Extensions("missing dynamic peering version"))
        }
        Payload::Offer { .. } if !present => {
            Err(ControlError::Extensions("missing ingress binding tlv"))
        }
        _ => Ok(()),
    }
}

struct Cursor<'a>(&'a [u8]);

impl<'a> Cursor<'a> {
    fn take(&mut self, len: usize) -> Result<&'a [u8], ControlError> {
        if self.0.len() < len {
            return Err(ControlError::Truncated);
        }
        let (head, tail) = self.0.split_at(len);
        self.0 = tail;
        Ok(head)
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N], ControlError> {
        Ok(self.take(N)?.try_into().expect("length checked"))
    }

    fn u8(&mut self) -> Result<u8, ControlError> {
        Ok(self.array::<1>()?[0])
    }

    fn u16(&mut self) -> Result<u16, ControlError> {
        Ok(u16::from_be_bytes(self.array()?))
    }

    fn u32(&mut self) -> Result<u32, ControlError> {
        Ok(u32::from_be_bytes(self.array()?))
    }

    fn u64(&mut self) -> Result<u64, ControlError> {
        Ok(u64::from_be_bytes(self.array()?))
    }
}

#[cfg(test)]
mod peering_tests {
    use super::*;

    #[test]
    fn ready_pmtu_capability_is_optional_and_strict() {
        let ready = Payload::SessionReady {
            id: [1; 16],
            epoch: [2; 16],
            hash: [3; 32],
            data_version: 1,
            control_version: 1,
            fragmentation: false,
        };
        assert_eq!(session_ready_pmtu(&ready.encode().unwrap()).unwrap(), None);
        for max in [1200, 1472] {
            let payload = ready.encode_session_ready_with_pmtu(max).unwrap();
            assert_eq!(Payload::decode(0x02, &payload).unwrap(), ready);
            assert_eq!(session_ready_pmtu(&payload).unwrap(), Some(max));
        }
        assert!(ready.encode_session_ready_with_pmtu(1199).is_err());
        assert!(ready.encode_session_ready_with_pmtu(1473).is_err());
        let mut malformed = ready.encode_session_ready_with_pmtu(1472).unwrap();
        malformed[SESSION_READY_FIXED + 6..SESSION_READY_FIXED + 8]
            .copy_from_slice(&1473u16.to_be_bytes());
        assert!(session_ready_pmtu(&malformed).is_err());
    }

    #[test]
    fn tickets_are_required_on_the_first_two_peering_signals_only() {
        for mode in [
            SessionMode::EndToEnd,
            SessionMode::NeighborAuth,
            SessionMode::Peering,
        ] {
            for step in 1..=3 {
                for with_ticket in [false, true] {
                    let signal = Payload::Signal {
                        mode,
                        id: [1; 16],
                        step,
                        cookie: [0; 16],
                        noise: vec![4; 32],
                        ticket: with_ticket.then(|| vec![0; MEMBERSHIP_TICKET_LEN]),
                    };
                    let expected = match mode {
                        SessionMode::EndToEnd => !with_ticket,
                        SessionMode::NeighborAuth => !with_ticket || step == 1,
                        SessionMode::Peering => with_ticket == (step != 3),
                    };
                    let encoded = signal.encode();
                    assert_eq!(encoded.is_ok(), expected);
                    if let Ok(encoded) = encoded {
                        assert_eq!(Payload::decode(1, &encoded).unwrap(), signal);
                        assert_eq!(
                            Payload::decode_peering(1, &encoded).is_ok(),
                            mode == SessionMode::Peering
                        );
                        if with_ticket {
                            let mut duplicate = encoded.clone();
                            duplicate.extend(&encoded[encoded.len() - 4 - MEMBERSHIP_TICKET_LEN..]);
                            let ext_len = (duplicate.len() - 35 - 32 - 2) as u16;
                            duplicate[67..69].copy_from_slice(&ext_len.to_be_bytes());
                            assert!(Payload::decode(1, &duplicate).is_err());
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn cross_link_payload_is_bounded_and_bound_to_a_session() {
        let payload = CrossLink {
            handshake: [1; 16],
            epoch: [2; 16],
            record: &[3; 800],
        };
        let encoded = encode_cross_link(&payload).unwrap();
        assert_eq!(decode_cross_link(&encoded).unwrap(), payload);
        assert!(
            encode_cross_link(&CrossLink {
                handshake: [0; 16],
                ..payload
            })
            .is_err()
        );
        assert!(
            encode_cross_link(&CrossLink {
                record: &[0; 801],
                ..payload
            })
            .is_err()
        );
        assert!(decode_cross_link(&encoded[..encoded.len() - 1]).is_err());
        let mut trailing = encoded;
        trailing.push(0);
        assert!(decode_cross_link(&trailing).is_err());
        assert!(matches!(
            Payload::decode(CROSS_LINK_CODE, &trailing),
            Err(ControlError::UnknownCode(CROSS_LINK_CODE))
        ));
    }

    #[test]
    fn dynamic_peering_version_is_required_and_unambiguous() {
        for payload in [
            Payload::PeeringSignal {
                instance: Box::new([1; PEERING_INSTANCE_LEN]),
                step: 0,
                cookie: [0; 16],
                noise: vec![1; 32],
                grant: vec![2; 32],
            },
            Payload::PeeringAdmit {
                instance: Box::new([1; PEERING_INSTANCE_LEN]),
                noise: vec![1; 32],
                grant: vec![2; 32],
            },
        ] {
            let encoded = payload.encode().unwrap();
            assert_eq!(
                Payload::decode_peering(payload.code(), &encoded).unwrap(),
                payload
            );
            assert_eq!(&encoded[encoded.len() - 7..], &[0, 5, 0x80, 0x0d, 0, 1, 2]);
            let mut missing = encoded[..encoded.len() - 5].to_vec();
            let end = missing.len();
            missing[end - 2..].copy_from_slice(&[0, 0]);
            assert!(matches!(
                Payload::decode_peering(payload.code(), &missing),
                Err(ControlError::Extensions("missing dynamic peering version"))
            ));
            let mut unknown = encoded.clone();
            *unknown.last_mut().unwrap() = 3;
            assert!(matches!(
                Payload::decode_peering(payload.code(), &unknown),
                Err(ControlError::Extensions(
                    "unsupported dynamic peering version"
                ))
            ));
            let mut duplicate = encoded.clone();
            let end = duplicate.len();
            duplicate[end - 7..end - 5].copy_from_slice(&10u16.to_be_bytes());
            duplicate.extend_from_slice(&encoded[end - 5..]);
            assert!(Payload::decode_peering(payload.code(), &duplicate).is_err());
        }
    }

    #[test]
    fn peering_ready_uses_critical_fixed_width_extension() {
        let mut ready = Payload::PeeringReady {
            previous_epoch: None,
            id: [1; 16],
            epoch: [2; 16],
            hash: [3; 32],
            data_version: 1,
            control_version: 1,
            fragmentation: false,
            receive_label: 42,
            frame_budget: DATA_FRAME_MIN as u16,
        };
        let encoded = ready.encode().unwrap();
        assert_eq!(&encoded[66..], &[0, 8, 0x80, 0x0a, 0, 4, 0, 42, 4, 176]);
        assert_eq!(Payload::decode_peering(2, &encoded).unwrap(), ready);
        assert!(Payload::decode(2, &encoded).is_err());
        assert!(Payload::decode_peering(2, &[&encoded[..66], &[0, 0]].concat()).is_err());
        for (at, value) in [(69, 0xff), (73, 0), (75, 0)] {
            let mut bad = encoded.clone();
            bad[at] = value;
            assert!(Payload::decode_peering(2, &bad).is_err());
        }
        let Payload::PeeringReady { previous_epoch, .. } = &mut ready else {
            unreachable!()
        };
        *previous_epoch = Some([4; 16]);
        let mut renewed = ready.encode().unwrap();
        assert_eq!(Payload::decode_peering(2, &renewed).unwrap(), ready);
        for invalid in [0, 2] {
            renewed[72..88].fill(invalid);
            assert!(Payload::decode_peering(2, &renewed).is_err());
        }
    }
}
