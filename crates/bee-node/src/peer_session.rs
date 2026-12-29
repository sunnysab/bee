//! 受权数据包流的端到端会话：独立信任根验证最小证明，通过调用方持有的 permit
//! 发件端建立 Noise 会话，用连接跟踪处理回包并拒绝未授权的反向新建。这里不构造
//! 成员表，不持有或读取 UDP socket，也不依赖 `service::guest` 的 TCP Grant。

use crate::udp::PermitUdpSender;
use bee_core::{
    Error, PathId, Result, RpcFailure,
    authorization::{
        self, AddressGeneration, Endpoint, Flow, PortRange, ProofVersions, SubjectIdentity, Trust, VerifiedProof,
    },
    conntrack::{Conntrack, MAX_ENTRIES},
    firewall::{self, Authorization, Direction, FirewallRule, RuleSet, Verdict},
    identity::{Identity, SubjectKind},
    management::{Effect, RuleId},
    packet::PacketView,
    routing::CidrPrefix,
    session::{E2ePayload, Handshake, Session},
};
use bee_wire::{DataHeader, authorization as wire};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, VecDeque},
    io::ErrorKind,
    net::{IpAddr, SocketAddr},
    sync::Arc,
    time::Instant,
};

pub(crate) const HANDSHAKE_MAGIC: [u8; 4] = *b"L3H1";
const RECORD_TTL: u8 = 64;
const MAX_PENDING: usize = 16;
const MAX_INBOX: usize = 64;
const PENDING_DEADLINE_MS: u64 = 2_000;
const MAX_PENDING_ATTEMPTS: u8 = 4;
const HANDSHAKE_RETRY_MS: u64 = 400;
const MAX_HANDSHAKE_ATTEMPTS: u8 = 5;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum FeedOutcome {
    Consumed,
    NotMine,
    AuthFailed,
}

#[derive(Default)]
pub(crate) struct SessionIndex {
    handshakes: BTreeMap<PathId, usize>,
    labels: BTreeMap<u16, usize>,
    cursor: u16,
}

impl SessionIndex {
    pub(crate) fn allocate_label(&mut self) -> Result<u16> {
        if self.cursor == 0 {
            self.cursor = 1;
        }
        for _ in 1..=u16::MAX {
            let label = self.cursor;
            self.cursor = label.checked_add(1).unwrap_or(1);
            if !self.labels.contains_key(&label) {
                return Ok(label);
            }
        }
        Err(Error::Rpc(RpcFailure::ResourceExhausted))
    }

    pub(crate) fn rebuild<'a>(&mut self, peers: impl Iterator<Item = &'a PeerSession>) -> Result<()> {
        self.handshakes.clear();
        self.labels.clear();
        for (index, peer) in peers.enumerate() {
            if let Some(handshake) = peer.handshake_id()
                && self.handshakes.insert(handshake, index).is_some()
            {
                return Err(Error::Invalid("SESSION_HANDSHAKE_COLLISION"));
            }
            let label = peer.local_label();
            if label != 0 && self.labels.insert(label, index).is_some() {
                return Err(Error::Invalid("SESSION_LABEL_COLLISION"));
            }
        }
        Ok(())
    }

    pub(crate) fn lookup_handshake(&self, handshake: &PathId) -> Option<usize> {
        self.handshakes.get(handshake).copied()
    }

    pub(crate) fn lookup_label(&self, label: u16) -> Option<usize> {
        self.labels.get(&label).copied()
    }
}

pub(crate) fn parse_handshake_frame(datagram: &[u8]) -> Option<(PathId, u16, &[u8])> {
    if datagram.len() <= 22 || !datagram.starts_with(&HANDSHAKE_MAGIC) {
        return None;
    }
    let handshake: PathId = datagram[4..20].try_into().ok()?;
    let label = u16::from_be_bytes([datagram[20], datagram[21]]);
    (label != 0).then_some((handshake, label, &datagram[22..]))
}

pub(crate) fn parse_data_label(datagram: &[u8]) -> Option<u16> {
    DataHeader::decode(datagram).ok().map(|header| header.label)
}

enum HandshakeState {
    Initiator(Handshake),
    Responder(Handshake),
}

struct PendingPacket {
    packet: Vec<u8>,
    proof: VerifiedProof,
    deadline_ms: u64,
    attempts: u8,
}

struct PendingConfirmation {
    second: Vec<u8>,
    last: Vec<u8>,
    first_data: Option<Vec<u8>>,
    attempts: u8,
    sent_at: u64,
}

pub(crate) enum PeerSender {
    Udp(PermitUdpSender),
    #[cfg(target_os = "linux")]
    Relay {
        endpoint: SocketAddr,
        queue: VecDeque<Vec<u8>>,
    },
}

impl From<PermitUdpSender> for PeerSender {
    fn from(sender: PermitUdpSender) -> Self {
        Self::Udp(sender)
    }
}

impl PeerSender {
    fn local_addr(&self) -> SocketAddr {
        match self {
            Self::Udp(s) => s.local_addr(),
            #[cfg(target_os = "linux")]
            Self::Relay { endpoint, .. } => *endpoint,
        }
    }
    fn check_remote(&self, remote: SocketAddr) -> Result<()> {
        match self {
            Self::Udp(s) => s.check_remote(remote),
            #[cfg(target_os = "linux")]
            Self::Relay { endpoint, .. } if *endpoint == remote => Ok(()),
            #[cfg(target_os = "linux")]
            _ => Err(Error::Invalid("GUEST_RELAY_ENDPOINT")),
        }
    }
    fn send(&mut self, remote: SocketAddr, frame: &[u8]) -> Result<()> {
        match self {
            Self::Udp(s) => s.send_to(None, remote, frame).map(|_| ()),
            #[cfg(target_os = "linux")]
            Self::Relay { endpoint, queue } => {
                if remote != *endpoint || queue.len() >= MAX_INBOX || frame.len() > 2048 {
                    return Err(Error::Rpc(RpcFailure::ResourceExhausted));
                }
                queue.push_back(frame.to_vec());
                Ok(())
            }
        }
    }
}

/// 单对端点的授权会话。只接收调用方的 permit 校验发件端，不持有或绑定 socket。
pub struct PeerSession {
    identity: Arc<Identity>,
    local: Endpoint,
    trust: Arc<Trust>,
    sender: PeerSender,
    peer_addr: Option<SocketAddr>,
    outbound: Option<VerifiedProof>,
    inbound: Option<VerifiedProof>,
    handshake_id: Option<PathId>,
    local_label: u16,
    peer_label: Option<u16>,
    versions: ProofVersions,
    handshake: Option<HandshakeState>,
    handshake_message: Option<Vec<u8>>,
    handshake_started_ms: u64,
    handshake_attempts: u8,
    confirmation: Option<PendingConfirmation>,
    replacement_label: Option<u16>,
    session: Option<Session>,
    pending: VecDeque<PendingPacket>,
    inbox: VecDeque<Vec<u8>>,
    context: [u8; 32],
    rules: RuleSet,
    table: Conntrack,
    version: u64,
    min_expires: u64,
}

impl PeerSession {
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new(
        identity: Arc<Identity>,
        kind: SubjectKind,
        address: IpAddr,
        generation: u64,
        policy_epoch: u64,
        trust: Arc<Trust>,
        sender: impl Into<PeerSender>,
    ) -> Result<Self> {
        let network = trust.network();
        let subject = match kind {
            SubjectKind::Member => SubjectIdentity::member(identity.public())?,
            SubjectKind::Guest => SubjectIdentity::guest(network, identity.public())?,
        };
        let address = AddressGeneration::new(address, generation, policy_epoch)?;
        let local = Endpoint::from_identity(&identity, subject, address)?;
        Ok(Self {
            identity,
            local,
            trust,
            sender: sender.into(),
            peer_addr: None,
            outbound: None,
            inbound: None,
            handshake_id: None,
            local_label: 0,
            peer_label: None,
            versions: ProofVersions::new(),
            handshake: None,
            handshake_message: None,
            handshake_started_ms: 0,
            handshake_attempts: 0,
            confirmation: None,
            replacement_label: None,
            session: None,
            pending: VecDeque::new(),
            inbox: VecDeque::new(),
            context: [0; 32],
            rules: Vec::<FirewallRule>::new().into_iter().collect(),
            table: Conntrack::new(MAX_ENTRIES),
            version: 0,
            min_expires: u64::MAX,
        })
    }

    pub const fn local_endpoint(&self) -> Endpoint {
        self.local
    }

    pub const fn peer_addr(&self) -> Option<SocketAddr> {
        self.peer_addr
    }

    pub const fn outbound_proof(&self) -> Option<VerifiedProof> {
        self.outbound
    }

    pub const fn inbound_proof(&self) -> Option<VerifiedProof> {
        self.inbound
    }

    pub(crate) fn handshake_id(&self) -> Option<PathId> {
        self.handshake_id
    }

    pub(crate) fn local_label(&self) -> u16 {
        self.local_label
    }

    pub(crate) fn set_local_label(&mut self, label: u16) -> Result<()> {
        if label == 0 {
            return Err(Error::Invalid("ZERO_SESSION_LABEL"));
        }
        if self.local_label != 0 && self.local_label != label {
            return Err(Error::Invalid("LOCAL_LABEL_CHANGED"));
        }
        self.local_label = label;
        Ok(())
    }

    /// 当前仍然有效的证明最早到期秒数；无证明时返回 None。
    pub fn proof_expires(&self) -> Option<u64> {
        match (self.outbound, self.inbound) {
            (Some(a), Some(b)) => Some(a.expires().min(b.expires())),
            (Some(a), None) => Some(a.expires()),
            (None, Some(b)) => Some(b.expires()),
            (None, None) => None,
        }
    }

    pub fn session_ready(&self) -> bool {
        self.session.is_some() && self.confirmation.is_none()
    }

    // 确认消息仅在已认证的会话内交换，不进入 TUN 或连接跟踪。
    fn send_confirmation(&mut self, payload: &[u8], now_ms: u64) -> Result<()> {
        let peer = self.peer_addr.ok_or(Error::Invalid("NO_PEER_ADDR"))?;
        let label = self.peer_label.ok_or(Error::Invalid("NO_PEER_LABEL"))?;
        let session = self.session.as_ref().ok_or(Error::Invalid("NO_SESSION"))?;
        for frame in session
            .prepare_guest_relay(payload, label, RECORD_TTL, 1200, now_ms / 1000)?
            .seal()?
        {
            self.sender.send(peer, &frame)?;
        }
        Ok(())
    }

    fn peer_endpoint(&self) -> Option<Endpoint> {
        self.outbound
            .map(|proof| proof.target())
            .or_else(|| self.inbound.map(|proof| proof.initiator()))
    }

    /// 配置物理直连地址；证明本身不携带物理端点，避免 Guest 侧暴露目录。
    pub fn set_peer(&mut self, address: SocketAddr) -> Result<()> {
        if let Some(current) = self.peer_addr {
            return if current == address {
                Ok(())
            } else {
                Err(Error::Invalid("PEER_CHANGED"))
            };
        }
        if address.ip().is_ipv4() != self.sender.local_addr().ip().is_ipv4() {
            return Err(Error::Invalid("PEER_FAMILY"));
        }
        self.sender.check_remote(address)?;
        self.peer_addr = Some(address);
        Ok(())
    }

    /// 只接受通过独立信任根验证、且绑定本机端点/地址代次的证明。
    pub fn install_proof(&mut self, bytes: &[u8], wall: u64) -> Result<()> {
        let proof = self.trust.verify(bytes, wall)?;
        self.install_verified_proof(proof, wall)
    }

    /// 接受已经由同一信任配置验证过的证明，避免调用方重复验签。
    pub(crate) fn install_verified_proof(&mut self, proof: VerifiedProof, wall: u64) -> Result<()> {
        self.versions.prune(wall);
        if self.versions.is_revoked(&proof) {
            return Err(Error::Invalid("PROOF_SUPERSEDED"));
        }
        let outbound = proof.initiator() == self.local;
        let inbound = proof.target() == self.local;
        let peer = match (outbound, inbound) {
            (true, false) => proof.target(),
            (false, true) => proof.initiator(),
            _ => return Err(Error::Invalid("PROOF_ENDPOINT_MISMATCH")),
        };
        if self.peer_endpoint().is_some_and(|existing| existing != peer) {
            return Err(Error::Invalid("PEER_MISMATCH"));
        }
        let old_peer = self.peer_endpoint();
        let slot = if outbound {
            &mut self.outbound
        } else {
            &mut self.inbound
        };
        if let Some(old) = slot {
            if *old == proof {
                return Ok(());
            }
            if (proof.generation(), proof.policy_version()) < (old.generation(), old.policy_version()) {
                return Err(Error::Invalid("PROOF_STALE"));
            }
            if (proof.generation(), proof.policy_version()) == (old.generation(), old.policy_version())
                && proof.expires() <= old.expires()
            {
                return Err(Error::Invalid("PROOF_STALE"));
            }
        }
        if !self.versions.admit(&proof, wall) {
            return Err(Error::Invalid("PROOF_STALE"));
        }
        let handshake_id = Self::handshake_id_for(&proof);
        if self.handshake_id.is_some_and(|current| current != handshake_id) {
            return Err(Error::Invalid("PROOF_HANDSHAKE_MISMATCH"));
        }
        self.handshake_id = Some(handshake_id);
        *slot = Some(proof);
        if old_peer == Some(peer) {
            self.rewrite_rules(true)?;
        } else {
            self.rewrite_rules(false)?;
        }
        Ok(())
    }

    /// 续期路径：陈旧/被撤销的证明只忽略，不拆除仍然有效的既有会话。
    pub(crate) fn refresh_verified_proof(&mut self, proof: VerifiedProof, wall: u64) -> Result<bool> {
        match self.install_verified_proof(proof, wall) {
            Ok(()) => Ok(true),
            Err(Error::Invalid("PROOF_STALE" | "PROOF_SUPERSEDED")) => Ok(false),
            Err(error) => Err(error),
        }
    }

    /// 续期时安装已验证的出站证明并通过既有对端通知对端，不重复验签或重建会话。
    pub(crate) fn send_renewal_offer_verified(
        &mut self,
        proof_bytes: &[u8],
        proof: VerifiedProof,
        wall: u64,
    ) -> Result<()> {
        self.install_verified_proof(proof, wall)?;
        let peer = self.peer_addr.ok_or(Error::Invalid("NO_PEER"))?;
        let proof: [u8; wire::RECORD_LEN] = proof_bytes.try_into().map_err(|_| Error::Invalid("PROOF_LENGTH"))?;
        let offer = wire::Offer {
            network: self.trust.network(),
            proof,
        }
        .encode()
        .map_err(|_| Error::Invalid("OFFER"))?;
        match self.sender.send(peer, &offer) {
            Ok(_) => Ok(()),
            Err(Error::Io(error)) if matches!(error.kind(), ErrorKind::WouldBlock | ErrorKind::Interrupted) => Ok(()),
            Err(error) => Err(error),
        }
    }

    /// 本地撤销水位；只前进，同代次或更早证明立即失效并清空会话/流表/排队包。
    pub fn revoke(&mut self, authorization: [u8; 32], generation: u64, policy_version: u64, wall: u64) -> Result<()> {
        self.versions.revoke(authorization, generation, policy_version, wall)?;
        let mut cleared = false;
        if self.outbound.is_some_and(|proof| self.versions.rejects(&proof)) {
            self.outbound = None;
            cleared = true;
        }
        if self.inbound.is_some_and(|proof| self.versions.rejects(&proof)) {
            self.inbound = None;
            cleared = true;
        }
        if cleared {
            self.rewrite_rules(false)?;
        }
        Ok(())
    }

    fn rewrite_rules(&mut self, preserve: bool) -> Result<()> {
        let peer = self.peer_endpoint();
        let (context, rules, min_expires) = match peer {
            None => ([0; 32], Vec::new(), u64::MAX),
            Some(peer) => {
                let context =
                    authorization::flow_context(self.trust.network(), self.local.subject().id(), peer.subject().id());
                let mut rules = Vec::new();
                let mut min_expires = u64::MAX;
                for (slot, proof) in [(0u8, self.outbound.as_ref()), (1u8, self.inbound.as_ref())] {
                    let Some(proof) = proof else {
                        continue;
                    };
                    min_expires = min_expires.min(proof.expires());
                    Self::append_rules(context, slot, proof, &mut rules)?;
                }
                (context, rules, min_expires)
            }
        };
        self.context = context;
        self.rules = rules.into_iter().collect();
        self.min_expires = min_expires;
        self.version = self.version.wrapping_add(1).max(1);
        if preserve && self.session.is_some() {
            self.table
                .renew_scope(context, self.version, &self.rules, self.min_expires);
            // 证明续期不重建 Noise 会话，但未完成握手使用旧证明时必须重新开始。
            if self.handshake.is_some() && self.session.is_none() {
                self.clear_handshake();
            }
        } else {
            self.clear_handshake();
            self.session = None;
            self.pending.clear();
            self.inbox.clear();
            #[cfg(target_os = "linux")]
            if let PeerSender::Relay { queue, .. } = &mut self.sender {
                queue.clear();
            }
            self.table = Conntrack::new(MAX_ENTRIES);
        }
        Ok(())
    }

    fn rebuild(&mut self) -> Result<()> {
        self.rewrite_rules(false)
    }

    fn clear_handshake(&mut self) {
        self.handshake = None;
        self.confirmation = None;
        self.replacement_label = None;
        self.handshake_message = None;
        self.handshake_started_ms = 0;
        self.handshake_attempts = 0;
    }

    fn append_rules(context: [u8; 32], slot: u8, proof: &VerifiedProof, rules: &mut Vec<FirewallRule>) -> Result<()> {
        let source = proof.initiator().address().address();
        let destination = proof.target().address().address();
        let prefix = if source.is_ipv4() { 32 } else { 128 };
        let src = CidrPrefix::new(source, prefix)?;
        let dst = CidrPrefix::new(destination, prefix)?;
        let single = [proof.protocol()];
        let protocols: &[u8] = match proof.protocol() {
            authorization::PROTOCOL_ANY if source.is_ipv4() => &[
                authorization::PROTOCOL_TCP,
                authorization::PROTOCOL_UDP,
                authorization::PROTOCOL_ICMP,
            ],
            authorization::PROTOCOL_ANY => &[
                authorization::PROTOCOL_TCP,
                authorization::PROTOCOL_UDP,
                authorization::PROTOCOL_ICMPV6,
            ],
            _ => &single,
        };
        for (index, &protocol) in protocols.iter().enumerate() {
            let (source_ports, destination_ports) =
                if matches!(protocol, authorization::PROTOCOL_TCP | authorization::PROTOCOL_UDP) {
                    let source = proof.source_ports();
                    let destination = proof.destination_ports();
                    let range = |ports: PortRange| {
                        if ports == PortRange::ANY {
                            (0, 0)
                        } else {
                            (ports.start, ports.end)
                        }
                    };
                    (range(source), range(destination))
                } else {
                    ((0, 0), (0, 0))
                };
            let mut bytes = [0u8; 16];
            bytes[0] = slot + 1;
            bytes[1] = protocol;
            bytes[2] = index as u8 + 1;
            for (offset, byte) in proof.authorization()[..12].iter().enumerate() {
                bytes[3 + offset] = *byte;
            }
            bytes[15] |= 1;
            let rule = RuleId::new(bytes).ok_or(Error::Invalid("RULE_ID"))?;
            let icmp_type = match protocol {
                authorization::PROTOCOL_ICMP => 8,
                authorization::PROTOCOL_ICMPV6 => 128,
                _ => 0,
            };
            rules.push(FirewallRule {
                context,
                rule,
                priority: 10,
                init_direction: Direction::LocalToRemote,
                src,
                dst,
                protocol,
                src_ports: source_ports,
                dst_ports: destination_ports,
                icmp_type,
                icmp_code: 0,
                effect: Effect::Allow,
                valid_until: proof.expires(),
            });
        }
        Ok(())
    }

    fn refresh(&mut self, wall: u64) -> Result<()> {
        self.versions.prune(wall);
        let outbound_expired = self
            .outbound
            .is_some_and(|proof| !proof.is_current(wall) || self.versions.rejects(&proof));
        let inbound_expired = self
            .inbound
            .is_some_and(|proof| !proof.is_current(wall) || self.versions.rejects(&proof));
        if outbound_expired || inbound_expired {
            if outbound_expired {
                self.outbound = None;
            }
            if inbound_expired {
                self.inbound = None;
            }
            self.rebuild()?;
        }
        Ok(())
    }

    fn authorization(&self, wall: u64) -> Authorization {
        Authorization {
            wall_now: wall,
            dynamic_lease: None,
            valid_until: self.min_expires,
            version: self.version,
        }
    }

    pub(crate) fn handshake_id_for(proof: &VerifiedProof) -> PathId {
        let mut hash = Sha256::new();
        hash.update(b"mesh-l3-handshake-v1\0");
        hash.update(proof.network());
        hash.update(proof.initiator().subject().id());
        hash.update(proof.target().subject().id());
        hash.update(proof.authorization());
        hash.update(proof.generation().to_be_bytes());
        let digest = hash.finalize();
        let mut id = [0u8; 16];
        id.copy_from_slice(&digest[..16]);
        if id == [0; 16] {
            id[15] = 1;
        }
        id
    }

    fn frame_handshake(&self, bytes: &[u8]) -> Result<Vec<u8>> {
        let handshake = self.handshake_id.ok_or(Error::Invalid("NO_HANDSHAKE_ID"))?;
        if self.local_label == 0 {
            return Err(Error::Invalid("NO_LOCAL_LABEL"));
        }
        let mut framed = Vec::with_capacity(22 + bytes.len());
        framed.extend_from_slice(&HANDSHAKE_MAGIC);
        framed.extend_from_slice(&handshake);
        framed.extend_from_slice(&self.local_label.to_be_bytes());
        framed.extend_from_slice(bytes);
        Ok(framed)
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn replace_relay(&mut self, label: u16, proof: VerifiedProof, wall: u64, now: u64) -> Result<()> {
        let old = self.outbound.ok_or(Error::Invalid("NO_PEER_PROOF"))?;
        if !matches!(self.sender, PeerSender::Relay { .. })
            || !proof.is_current(wall)
            || !old.is_current(wall)
            || old.authorization() != proof.authorization()
            || old.initiator() != proof.initiator()
            || old.target().subject() != proof.target().subject()
            || old.target().address() != proof.target().address()
            || (proof.generation(), proof.policy_version(), proof.not_before())
                < (old.generation(), old.policy_version(), old.not_before())
        {
            return Err(Error::Invalid("PROOF_STALE"));
        }
        let local = self.local.address();
        let endpoint = SocketAddr::new(proof.target().address().address(), label);
        let mut fresh = Self::new(
            self.identity.clone(),
            SubjectKind::Member,
            local.address(),
            local.generation(),
            local.policy_epoch(),
            self.trust.clone(),
            PeerSender::Relay {
                endpoint,
                queue: VecDeque::new(),
            },
        )?;
        fresh.set_local_label(label)?;
        fresh.set_peer(endpoint)?;
        fresh.install_verified_proof(proof, wall)?;
        fresh.start_handshake(&proof, wall, now)?;
        *self = fresh;
        Ok(())
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn relay_front(&self) -> Option<&[u8]> {
        match &self.sender {
            PeerSender::Relay { queue, .. } => queue.front().map(Vec::as_slice),
            _ => None,
        }
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn take_relay_frame(&mut self) -> Option<Vec<u8>> {
        match &mut self.sender {
            PeerSender::Relay { queue, .. } => queue.pop_front(),
            _ => None,
        }
    }

    fn send_datagram(&mut self, bytes: &[u8], to: SocketAddr) -> Result<()> {
        let framed = self.frame_handshake(bytes)?;
        self.sender.send(to, &framed)?;
        Ok(())
    }

    fn start_handshake(&mut self, proof: &VerifiedProof, wall: u64, now_ms: u64) -> Result<()> {
        if proof.initiator() != self.local {
            return Err(Error::Invalid("AUTHORIZED_HANDSHAKE_DIRECTION"));
        }
        let peer = self.peer_addr.ok_or(Error::Invalid("NO_PEER_ADDR"))?;
        let mut state = Handshake::new_authorized(
            &self.identity,
            self.local,
            proof,
            true,
            Self::handshake_id_for(proof),
            wall,
        )?;
        let message = state.write()?;
        self.send_datagram(&message, peer)?;
        self.handshake = Some(HandshakeState::Initiator(state));
        self.handshake_message = Some(message);
        self.handshake_started_ms = now_ms;
        self.handshake_attempts = 1;
        Ok(())
    }

    fn retry_handshake(&mut self, now_ms: u64) {
        let Some(message) = self.handshake_message.clone() else {
            return;
        };
        let Some(peer) = self.peer_addr else {
            return;
        };
        if now_ms.saturating_sub(self.handshake_started_ms) < HANDSHAKE_RETRY_MS {
            return;
        }
        if self.handshake_attempts >= MAX_HANDSHAKE_ATTEMPTS {
            self.clear_handshake();
            return;
        }
        if self.send_datagram(&message, peer).is_ok() {
            self.handshake_attempts = self.handshake_attempts.saturating_add(1);
            self.handshake_started_ms = now_ms;
        }
    }

    fn finish_session(&mut self, state: Handshake, now_ms: u64, wall: u64) {
        if let Ok(session) = state.finish(now_ms / 1000) {
            self.session = Some(session);
            self.clear_handshake();
            self.flush_pending(wall, now_ms);
        } else {
            self.clear_handshake();
        }
    }

    fn accept_inbound(&mut self, packet: Vec<u8>) {
        let Some(peer) = self.peer_endpoint() else {
            return;
        };
        let allowed = (|| -> Result<bool> {
            let view = PacketView::parse(&packet)?;
            Ok(view.source() == peer.address().address() && view.destination() == self.local.address().address())
        })()
        .unwrap_or(false);
        if allowed && self.inbox.len() < MAX_INBOX {
            self.inbox.push_back(packet);
        }
    }

    fn try_send(&mut self, packet: &[u8], wall: u64, now_ms: u64) -> Result<()> {
        let peer = self.peer_endpoint().ok_or(Error::Invalid("NO_PEER_PROOF"))?;
        let view = PacketView::parse(packet)?;
        if view.source() != self.local.address().address() || view.destination() != peer.address().address() {
            return Err(Error::Invalid("PACKET_ADDRESS"));
        }
        let authorization = self.authorization(wall);
        let change = match firewall::evaluate_member(
            &mut self.table,
            self.context,
            view,
            Direction::LocalToRemote,
            &self.rules,
            authorization,
            Instant::now(),
        ) {
            Verdict::Deny(_) => return Err(Error::Rpc(RpcFailure::NotAuthorized)),
            Verdict::Allow { change, .. } => change,
        };
        let session = self.session.as_ref().ok_or(Error::Invalid("NO_SESSION"))?;
        if session.needs_rekey(now_ms / 1000) {
            return Err(Error::Session(bee_core::SessionError::RekeyRequired));
        }
        let label = self.peer_label.ok_or(Error::Invalid("NO_PEER_LABEL"))?;
        let frame = session.encrypt(packet, label, RECORD_TTL, now_ms / 1000)?;
        let peer_addr = self.peer_addr.ok_or(Error::Invalid("NO_PEER_ADDR"))?;
        match self.sender.send(peer_addr, &frame) {
            Ok(_) => {
                change.commit();
                Ok(())
            }
            Err(Error::Io(error)) if matches!(error.kind(), ErrorKind::WouldBlock | ErrorKind::Interrupted) => {
                drop(change);
                Err(Error::Io(error))
            }
            Err(error) => {
                drop(change);
                Err(error)
            }
        }
    }

    fn queue_pending(&mut self, packet: &[u8], proof: VerifiedProof, now_ms: u64) -> Result<()> {
        if self.pending.len() >= MAX_PENDING {
            return Err(Error::Rpc(RpcFailure::ResourceExhausted));
        }
        self.pending.push_back(PendingPacket {
            packet: packet.to_vec(),
            proof,
            deadline_ms: now_ms.saturating_add(PENDING_DEADLINE_MS),
            attempts: 0,
        });
        Ok(())
    }

    fn flush_pending(&mut self, wall: u64, now_ms: u64) {
        let mut remaining = VecDeque::new();
        while let Some(mut pending) = self.pending.pop_front() {
            if now_ms >= pending.deadline_ms || pending.attempts >= MAX_PENDING_ATTEMPTS {
                continue;
            }
            let session_ready = self
                .session
                .as_ref()
                .is_some_and(|session| !session.needs_rekey(now_ms / 1000));
            if !session_ready {
                if self.session.is_some() {
                    self.session = None;
                    self.clear_handshake();
                }
                if self.handshake.is_none() && self.start_handshake(&pending.proof, wall, now_ms).is_err() {
                    continue;
                }
                remaining.push_back(pending);
                continue;
            }
            match self.try_send(&pending.packet, wall, now_ms) {
                Ok(()) => {}
                Err(Error::Io(error)) if matches!(error.kind(), ErrorKind::WouldBlock | ErrorKind::Interrupted) => {
                    pending.attempts = pending.attempts.saturating_add(1);
                    if now_ms < pending.deadline_ms && pending.attempts < MAX_PENDING_ATTEMPTS {
                        remaining.push_back(pending);
                    }
                }
                Err(Error::Session(bee_core::SessionError::RekeyRequired)) => {
                    self.session = None;
                    self.clear_handshake();
                    if self.start_handshake(&pending.proof, wall, now_ms).is_ok() {
                        remaining.push_back(pending);
                    }
                }
                Err(_) => {}
            }
        }
        self.pending = remaining;
    }

    /// 无预热首包入口：没有会话时排队并触发按需握手；不存在回包流时由现有防火墙拒绝反向新建。
    pub fn send_ip(&mut self, packet: &[u8], wall: u64, now_ms: u64) -> Result<()> {
        self.refresh(wall)?;
        let peer = self.peer_endpoint().ok_or(Error::Rpc(RpcFailure::NotAuthorized))?;
        let view = PacketView::parse(packet)?;
        if view.source() != self.local.address().address() || view.destination() != peer.address().address() {
            return Err(Error::Invalid("PACKET_ADDRESS"));
        }
        if self
            .session
            .as_ref()
            .is_some_and(|session| session.needs_rekey(now_ms / 1000))
        {
            self.session = None;
            self.clear_handshake();
        }
        if self.session.is_some() {
            match self.try_send(packet, wall, now_ms) {
                Ok(()) => return Ok(()),
                Err(Error::Io(error)) if matches!(error.kind(), ErrorKind::WouldBlock | ErrorKind::Interrupted) => {}
                Err(Error::Session(bee_core::SessionError::RekeyRequired)) => {
                    self.session = None;
                    self.clear_handshake();
                }
                Err(error) => return Err(error),
            }
        }
        let authorization = self.authorization(wall);
        match firewall::evaluate_member(
            &mut self.table,
            self.context,
            view,
            Direction::LocalToRemote,
            &self.rules,
            authorization,
            Instant::now(),
        ) {
            Verdict::Deny(_) => return Err(Error::Rpc(RpcFailure::NotAuthorized)),
            Verdict::Allow { .. } => {}
        }
        let transport = view.firewall_transport().ok_or(Error::Rpc(RpcFailure::NotAuthorized))?;
        let (source_port, destination_port) = transport.ports().unwrap_or((0, 0));
        let proof = self
            .outbound
            .filter(|proof| {
                proof.matches_flow(
                    &Flow {
                        initiator_public: self.local.subject().public(),
                        target_public: peer.subject().public(),
                        source: view.source(),
                        destination: view.destination(),
                        protocol: transport.protocol(),
                        source_port,
                        destination_port,
                    },
                    wall,
                )
            })
            .ok_or(Error::Invalid("PROOF_FLOW_MISMATCH"))?;
        self.queue_pending(packet, proof, now_ms)?;
        if self.session.is_none() && self.handshake.is_none() {
            self.start_handshake(&proof, wall, now_ms)?;
        }
        Ok(())
    }

    fn handle_initial_handshake(
        &mut self,
        datagram: &[u8],
        from: SocketAddr,
        wall: u64,
        now_ms: u64,
    ) -> Result<FeedOutcome> {
        let Some(proof) = self.inbound else {
            return Ok(FeedOutcome::NotMine);
        };
        let mut state = Handshake::new_authorized(
            &self.identity,
            self.local,
            &proof,
            false,
            Self::handshake_id_for(&proof),
            wall,
        )?;
        if state.read_authorized(datagram, wall).is_err() {
            return Ok(FeedOutcome::AuthFailed);
        }
        if peer_addr_family_mismatch(self.sender.local_addr(), from) {
            return Ok(FeedOutcome::AuthFailed);
        }
        // 同一 Guest 进程重启后 UDP 源端口可能变化；只有通过证明绑定身份的新握手
        // 才能替换物理端点，并清空旧会话/流表，避免旧五元组继续授权。
        if self.peer_addr.is_some_and(|current| current != from) {
            self.session = None;
            self.clear_handshake();
            self.pending.clear();
            self.inbox.clear();
            #[cfg(target_os = "linux")]
            if let PeerSender::Relay { queue, .. } = &mut self.sender {
                queue.clear();
            }
            self.table = Conntrack::new(MAX_ENTRIES);
        }
        let reply = state.write()?;
        let framed = self.frame_handshake(&reply)?;
        match self.sender.send(from, &framed) {
            Ok(_) => {}
            Err(Error::Io(error)) if matches!(error.kind(), ErrorKind::WouldBlock | ErrorKind::Interrupted) => {
                return Ok(FeedOutcome::AuthFailed);
            }
            Err(error) => return Err(error),
        }
        self.peer_addr = Some(from);
        self.handshake = Some(HandshakeState::Responder(state));
        self.handshake_message = Some(reply);
        self.handshake_started_ms = now_ms;
        self.handshake_attempts = 1;
        Ok(FeedOutcome::Consumed)
    }

    /// Drive timers for a session whose inbound datagrams are delivered by a shared dispatcher.
    pub fn tick(&mut self, wall: u64, now_ms: u64) -> Result<()> {
        self.refresh(wall)?;
        self.retry_handshake(now_ms);
        self.flush_pending(wall, now_ms);
        Ok(())
    }

    /// 从唯一索引分发器交付一条入站报文。NotMine 不消费、不尝试鉴权；
    /// AuthFailed 表示身份已命中但 Noise/授权校验失败，调用方不得回退广播。
    pub(crate) fn feed(&mut self, datagram: &[u8], from: SocketAddr, wall: u64, now_ms: u64) -> Result<FeedOutcome> {
        self.refresh(wall)?;
        self.process_datagram(datagram, from, wall, now_ms)
    }

    fn process_datagram(&mut self, datagram: &[u8], from: SocketAddr, wall: u64, now_ms: u64) -> Result<FeedOutcome> {
        if let Some((handshake, label, noise)) = parse_handshake_frame(datagram) {
            if self.handshake_id != Some(handshake) {
                return Ok(FeedOutcome::NotMine);
            }
            if let Some(pending) = &mut self.confirmation {
                // 只响应已认证的第二帧原文，不因重传延长会话或授权。
                if self.peer_addr != Some(from)
                    || pending.second != datagram
                    || pending.attempts >= MAX_HANDSHAKE_ATTEMPTS
                    || now_ms.saturating_sub(pending.sent_at) < HANDSHAKE_RETRY_MS / 2
                {
                    return Ok(FeedOutcome::AuthFailed);
                }
                pending.attempts += 1;
                pending.sent_at = now_ms;
                self.sender.send(from, &pending.last)?;
                if let Some(first) = &pending.first_data {
                    self.sender.send(from, first)?;
                }
                self.send_confirmation(b"\xf1GR1check", now_ms)?;
                return Ok(FeedOutcome::Consumed);
            }
            // 同一转发授权可能在客户端单侧重建后沿用标签。只有完整握手成功才替换旧状态。
            if self.session.is_some()
                && self.inbound.is_some()
                && self.handshake.is_none()
                && self.peer_addr == Some(from)
            {
                let result = self.handle_initial_handshake(noise, from, wall, now_ms)?;
                if result == FeedOutcome::Consumed {
                    self.replacement_label = Some(label);
                }
                return Ok(result);
            }
            if self
                .replacement_label
                .or(self.peer_label)
                .is_some_and(|current| current != label)
            {
                return Ok(FeedOutcome::AuthFailed);
            }
            if let Some(state) = self.handshake.take() {
                return match state {
                    HandshakeState::Initiator(mut state) => {
                        if state.read_authorized(noise, wall).is_err() {
                            self.handshake = Some(HandshakeState::Initiator(state));
                            return Ok(FeedOutcome::AuthFailed);
                        }
                        let third = match state.write() {
                            Ok(bytes) => bytes,
                            Err(_) => return Ok(FeedOutcome::AuthFailed),
                        };
                        let peer = self.peer_addr.ok_or(Error::Invalid("NO_PEER_ADDR"))?;
                        let last = self.frame_handshake(&third)?;
                        if let Err(e) = self.sender.send(peer, &last) {
                            self.clear_handshake();
                            return Err(e);
                        }
                        self.peer_label = Some(label);
                        self.finish_session(state, now_ms, wall);
                        #[cfg(target_os = "linux")]
                        if let PeerSender::Relay { queue, .. } = &self.sender
                            && self.session.is_some()
                        {
                            self.confirmation = Some(PendingConfirmation {
                                second: datagram.to_vec(),
                                last,
                                first_data: queue.iter().find(|f| parse_data_label(f).is_some()).cloned(),
                                attempts: 1,
                                sent_at: now_ms,
                            });
                            self.send_confirmation(b"\xf1GR1check", now_ms)?;
                        }
                        Ok(FeedOutcome::Consumed)
                    }
                    HandshakeState::Responder(mut state) => {
                        if state.read_authorized(noise, wall).is_err() {
                            self.handshake = Some(HandshakeState::Responder(state));
                            return Ok(FeedOutcome::AuthFailed);
                        }
                        if self.replacement_label.is_some() {
                            self.table = Conntrack::new(MAX_ENTRIES);
                            self.pending.clear();
                            self.inbox.clear();
                        }
                        self.peer_label = Some(label);
                        self.finish_session(state, now_ms, wall);
                        Ok(FeedOutcome::Consumed)
                    }
                };
            }
            if self.session.is_some() {
                return Ok(FeedOutcome::AuthFailed);
            }
            if self.inbound.is_some() {
                let result = self.handle_initial_handshake(noise, from, wall, now_ms)?;
                if result == FeedOutcome::Consumed {
                    self.peer_label = Some(label);
                }
                return Ok(result);
            }
            return Ok(FeedOutcome::NotMine);
        }
        if let Some(label) = parse_data_label(datagram) {
            if label != self.local_label {
                return Ok(FeedOutcome::NotMine);
            }
            if self.session.is_none() {
                return Ok(FeedOutcome::AuthFailed);
            }
            let decrypted = self.session.as_mut().expect("checked session").decrypt_e2e(datagram);
            return match decrypted {
                Ok(E2ePayload::Packet(packet)) => {
                    self.accept_inbound(packet);
                    Ok(FeedOutcome::Consumed)
                }
                Ok(E2ePayload::GuestRelay(bytes))
                    if self.peer_addr == Some(from) && self.inbound.is_some() && bytes == b"\xf1GR1check" =>
                {
                    self.send_confirmation(b"\xf1GR1ready", now_ms)?;
                    Ok(FeedOutcome::Consumed)
                }
                Ok(E2ePayload::GuestRelay(bytes))
                    if self.peer_addr == Some(from) && self.confirmation.is_some() && bytes == b"\xf1GR1ready" =>
                {
                    self.confirmation = None;
                    Ok(FeedOutcome::Consumed)
                }
                _ => Ok(FeedOutcome::AuthFailed),
            };
        }
        if datagram.starts_with(&wire::OFFER_MAGIC) {
            return Ok(FeedOutcome::NotMine);
        }
        Ok(FeedOutcome::NotMine)
    }

    /// 出队时按当前证明、策略和防火墙重新检查；排队的包不会沿用入队时的授权。
    pub fn receive_ip(&mut self, wall: u64, now_ms: u64) -> Option<Vec<u8>> {
        let _ = self.refresh(wall);
        while let Some(packet) = self.inbox.pop_front() {
            let Some(peer) = self.peer_endpoint() else {
                continue;
            };
            let allowed = (|| -> Result<bool> {
                if peer != self.peer_endpoint().ok_or(Error::Invalid("NO_PEER_PROOF"))? {
                    return Ok(false);
                }
                let view = PacketView::parse(&packet)?;
                if view.source() != peer.address().address() || view.destination() != self.local.address().address() {
                    return Ok(false);
                }
                let authorization = self.authorization(wall);
                match firewall::evaluate_member(
                    &mut self.table,
                    self.context,
                    view,
                    Direction::RemoteToLocal,
                    &self.rules,
                    authorization,
                    Instant::now(),
                ) {
                    Verdict::Allow { change, .. } => {
                        change.commit();
                        Ok(true)
                    }
                    Verdict::Deny(_) => Ok(false),
                }
            })()
            .unwrap_or(false);
            if allowed {
                self.confirmation = None;
                return Some(packet);
            }
        }
        let _ = now_ms;
        None
    }
}

fn peer_addr_family_mismatch(local: SocketAddr, remote: SocketAddr) -> bool {
    local.is_ipv4() != remote.is_ipv4()
}
