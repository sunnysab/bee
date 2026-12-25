//! 本网最短 L3 调用链：独立信任根验证最小证明，按固定地址建立真实 UDP/Noise 会话，
//! 用现有连接跟踪处理回包并拒绝未授权的反向新建。这里不构造成员表，也不依赖
//! `service::guest` 的 TCP Grant。

use crate::udp::{PermitUdp, PermitUdpSender};
use bee_core::{
    Error, PathId, Result, RpcFailure,
    conntrack::{Conntrack, MAX_ENTRIES},
    firewall::{self, Authorization, Direction, FirewallRule, RuleSet, Verdict},
    identity::Identity,
    l3::{
        self, AddressGeneration, L3Endpoint, L3Flow, L3Trust, PortRange, SubjectIdentity, SubjectKind, VerifiedL3Proof,
    },
    management::{Effect, RuleId},
    packet::PacketView,
    routing::CidrPrefix,
    session::{Decrypted, Handshake, Session},
};
use bee_wire::l3 as wire;
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, VecDeque},
    io::ErrorKind,
    net::{IpAddr, SocketAddr, UdpSocket},
    time::Instant,
};

const L3_LABEL: u16 = 1;
const L3_TTL: u8 = 64;
const MAX_PENDING: usize = 16;
const MAX_INBOX: usize = 64;
const MAX_DATAGRAMS: usize = 64;
const PENDING_DEADLINE_MS: u64 = 2_000;
const MAX_PENDING_ATTEMPTS: u8 = 4;
const HANDSHAKE_RETRY_MS: u64 = 400;
const MAX_HANDSHAKE_ATTEMPTS: u8 = 5;

enum HandshakeState {
    Initiator(Handshake),
    Responder(Handshake),
}

struct PendingPacket {
    packet: Vec<u8>,
    proof: VerifiedL3Proof,
    deadline_ms: u64,
    attempts: u8,
}

/// 单对端点的最小 L3 运行时。配置只包含独立信任根、本机固定地址和物理对端地址。
pub struct L3Node {
    identity: Identity,
    local: L3Endpoint,
    trust: L3Trust,
    sender: PermitUdpSender,
    receiver: Option<PermitUdp>,
    peer_addr: Option<SocketAddr>,
    outbound: Option<VerifiedL3Proof>,
    inbound: Option<VerifiedL3Proof>,
    floors: BTreeMap<[u8; 32], (u64, u64)>,
    handshake: Option<HandshakeState>,
    handshake_message: Option<Vec<u8>>,
    handshake_started_ms: u64,
    handshake_attempts: u8,
    session: Option<Session>,
    pending: VecDeque<PendingPacket>,
    inbox: VecDeque<Vec<u8>>,
    context: [u8; 32],
    rules: RuleSet,
    table: Conntrack,
    version: u64,
    min_expires: u64,
}

impl L3Node {
    pub fn bind(
        identity: Identity,
        kind: SubjectKind,
        address: IpAddr,
        generation: u64,
        policy_epoch: u64,
        trust: L3Trust,
        bind: SocketAddr,
    ) -> Result<Self> {
        let receiver = PermitUdp::bind(None, bind)?;
        let sender = receiver.sender();
        Self::bind_parts(
            identity,
            kind,
            address,
            generation,
            policy_epoch,
            trust,
            sender,
            Some(receiver),
        )
    }

    /// Build a session node whose datagrams share an existing listener socket. The dispatcher
    /// retains the sole receive loop; this node gets only the cloneable permit-checked sender.
    pub(crate) fn bind_shared(
        identity: Identity,
        kind: SubjectKind,
        address: IpAddr,
        generation: u64,
        policy_epoch: u64,
        trust: L3Trust,
        sender: PermitUdpSender,
    ) -> Result<Self> {
        Self::bind_parts(identity, kind, address, generation, policy_epoch, trust, sender, None)
    }

    /// Compatibility constructor for an explicitly owned raw socket (no permit checks).
    pub fn bind_socket(
        identity: Identity,
        kind: SubjectKind,
        address: IpAddr,
        generation: u64,
        policy_epoch: u64,
        trust: L3Trust,
        socket: UdpSocket,
    ) -> Result<Self> {
        let receiver = PermitUdp::from_socket(socket, None)?;
        let sender = receiver.sender();
        Self::bind_parts(
            identity,
            kind,
            address,
            generation,
            policy_epoch,
            trust,
            sender,
            Some(receiver),
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn bind_parts(
        identity: Identity,
        kind: SubjectKind,
        address: IpAddr,
        generation: u64,
        policy_epoch: u64,
        trust: L3Trust,
        sender: PermitUdpSender,
        receiver: Option<PermitUdp>,
    ) -> Result<Self> {
        let network = trust.network();
        let subject = match kind {
            SubjectKind::Member => SubjectIdentity::member(identity.public())?,
            SubjectKind::Guest => SubjectIdentity::guest(network, identity.public())?,
        };
        let address = AddressGeneration::new(address, generation, policy_epoch)?;
        let local = L3Endpoint::from_identity(&identity, subject, address)?;
        Ok(Self {
            identity,
            local,
            trust,
            sender,
            receiver,
            peer_addr: None,
            outbound: None,
            inbound: None,
            floors: BTreeMap::new(),
            handshake: None,
            handshake_message: None,
            handshake_started_ms: 0,
            handshake_attempts: 0,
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

    pub fn local_addr(&self) -> Result<SocketAddr> {
        Ok(self.sender.local_addr())
    }

    pub const fn local_endpoint(&self) -> L3Endpoint {
        self.local
    }

    pub const fn peer_addr(&self) -> Option<SocketAddr> {
        self.peer_addr
    }

    pub const fn outbound_proof(&self) -> Option<VerifiedL3Proof> {
        self.outbound
    }

    pub const fn inbound_proof(&self) -> Option<VerifiedL3Proof> {
        self.inbound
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
        self.session.is_some()
    }

    fn peer_endpoint(&self) -> Option<L3Endpoint> {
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
                Err(Error::Invalid("L3_PEER_CHANGED"))
            };
        }
        if address.ip().is_ipv4() != self.local_addr()?.ip().is_ipv4() {
            return Err(Error::Invalid("L3_PEER_FAMILY"));
        }
        self.sender.check_remote(address)?;
        self.peer_addr = Some(address);
        Ok(())
    }

    /// 只接受通过独立信任根验证、且绑定本机端点/地址代次的证明。
    pub fn install_proof(&mut self, bytes: &[u8], wall: u64) -> Result<()> {
        let proof = self.trust.verify(bytes, wall)?;
        if self.floor_supersedes(&proof) {
            return Err(Error::Invalid("L3_PROOF_SUPERSEDED"));
        }
        let outbound = proof.initiator() == self.local;
        let inbound = proof.target() == self.local;
        let peer = match (outbound, inbound) {
            (true, false) => proof.target(),
            (false, true) => proof.initiator(),
            _ => return Err(Error::Invalid("L3_PROOF_ENDPOINT_MISMATCH")),
        };
        if self.peer_endpoint().is_some_and(|existing| existing != peer) {
            return Err(Error::Invalid("L3_PEER_MISMATCH"));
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
                return Err(Error::Invalid("L3_PROOF_STALE"));
            }
            if (proof.generation(), proof.policy_version()) == (old.generation(), old.policy_version())
                && proof.expires() <= old.expires()
            {
                return Err(Error::Invalid("L3_PROOF_STALE"));
            }
        }
        *slot = Some(proof);
        if old_peer == Some(peer) {
            self.rewrite_rules(true)?;
        } else {
            self.rewrite_rules(false)?;
        }
        Ok(())
    }

    /// 续期时安装新的出站证明并通过既有对端 socket 通知对端；
    /// 对端在本机既有会话上验证证明，不重建 Noise 会话或流表。
    pub fn send_renewal_offer(&mut self, proof_bytes: &[u8], wall: u64) -> Result<()> {
        self.install_proof(proof_bytes, wall)?;
        let peer = self.peer_addr.ok_or(Error::Invalid("L3_NO_PEER"))?;
        let proof: [u8; wire::RECORD_LEN] = proof_bytes.try_into().map_err(|_| Error::Invalid("L3_PROOF_LENGTH"))?;
        let offer = wire::Offer {
            network: self.trust.network(),
            proof,
        }
        .encode()
        .map_err(|_| Error::Invalid("L3_OFFER"))?;
        match self.sender.send_to(None, peer, &offer) {
            Ok(_) => Ok(()),
            Err(Error::Io(error)) if matches!(error.kind(), ErrorKind::WouldBlock | ErrorKind::Interrupted) => Ok(()),
            Err(error) => Err(error),
        }
    }

    /// 本地撤销水位；只前进，同代次或更早证明立即失效并清空会话/流表/排队包。
    pub fn revoke(&mut self, authorization: [u8; 32], generation: u64, policy_version: u64) -> Result<()> {
        if authorization == [0; 32] || generation == 0 {
            return Err(Error::Decode(bee_core::DecodeError::ZeroField {
                field: "L3 revocation",
            }));
        }
        let floor = self.floors.get(&authorization).copied().unwrap_or((0, 0));
        if (generation, policy_version) < floor {
            return Err(Error::Invalid("L3_FLOOR_REGRESSION"));
        }
        self.floors.insert(authorization, (generation, policy_version));
        let mut cleared = false;
        if self.outbound.is_some_and(|proof| self.floor_supersedes(&proof)) {
            self.outbound = None;
            cleared = true;
        }
        if self.inbound.is_some_and(|proof| self.floor_supersedes(&proof)) {
            self.inbound = None;
            cleared = true;
        }
        if cleared {
            self.rewrite_rules(false)?;
        }
        Ok(())
    }

    fn floor_supersedes(&self, proof: &VerifiedL3Proof) -> bool {
        self.floors
            .get(&proof.authorization())
            .is_some_and(|(generation, version)| proof.superseded_by(*generation, *version))
    }

    fn rewrite_rules(&mut self, preserve: bool) -> Result<()> {
        let peer = self.peer_endpoint();
        let (context, rules, min_expires) = match peer {
            None => ([0; 32], Vec::new(), u64::MAX),
            Some(peer) => {
                let context = l3::flow_context(self.trust.network(), self.local.subject().id(), peer.subject().id());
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
            self.table = Conntrack::new(MAX_ENTRIES);
        }
        Ok(())
    }

    fn rebuild(&mut self) -> Result<()> {
        self.rewrite_rules(false)
    }

    fn clear_handshake(&mut self) {
        self.handshake = None;
        self.handshake_message = None;
        self.handshake_started_ms = 0;
        self.handshake_attempts = 0;
    }

    fn append_rules(context: [u8; 32], slot: u8, proof: &VerifiedL3Proof, rules: &mut Vec<FirewallRule>) -> Result<()> {
        let source = proof.initiator().address().address();
        let destination = proof.target().address().address();
        let prefix = if source.is_ipv4() { 32 } else { 128 };
        let src = CidrPrefix::new(source, prefix)?;
        let dst = CidrPrefix::new(destination, prefix)?;
        let single = [proof.protocol()];
        let protocols: &[u8] = match proof.protocol() {
            l3::PROTOCOL_ANY if source.is_ipv4() => &[l3::PROTOCOL_TCP, l3::PROTOCOL_UDP, l3::PROTOCOL_ICMP],
            l3::PROTOCOL_ANY => &[l3::PROTOCOL_TCP, l3::PROTOCOL_UDP, l3::PROTOCOL_ICMPV6],
            _ => &single,
        };
        for (index, &protocol) in protocols.iter().enumerate() {
            let (source_ports, destination_ports) = if matches!(protocol, l3::PROTOCOL_TCP | l3::PROTOCOL_UDP) {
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
            let rule = RuleId::new(bytes).ok_or(Error::Invalid("L3_RULE_ID"))?;
            let icmp_type = match protocol {
                l3::PROTOCOL_ICMP => 8,
                l3::PROTOCOL_ICMPV6 => 128,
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
        let outbound_expired = self
            .outbound
            .is_some_and(|proof| !proof.is_current(wall) || self.floor_supersedes(&proof));
        let inbound_expired = self
            .inbound
            .is_some_and(|proof| !proof.is_current(wall) || self.floor_supersedes(&proof));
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

    fn handshake_id(proof: &VerifiedL3Proof) -> PathId {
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

    fn send_datagram(&self, bytes: &[u8], to: SocketAddr) -> Result<()> {
        self.sender.send_to(None, to, bytes)?;
        Ok(())
    }

    fn start_handshake(&mut self, proof: &VerifiedL3Proof, wall: u64, now_ms: u64) -> Result<()> {
        if proof.initiator() != self.local {
            return Err(Error::Invalid("L3_HANDSHAKE_DIRECTION"));
        }
        let peer = self.peer_addr.ok_or(Error::Invalid("L3_NO_PEER_ADDR"))?;
        let mut state = Handshake::new_l3(&self.identity, self.local, proof, true, Self::handshake_id(proof), wall)?;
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
        let peer = self.peer_endpoint().ok_or(Error::Invalid("L3_NO_PEER_PROOF"))?;
        let view = PacketView::parse(packet)?;
        if view.source() != self.local.address().address() || view.destination() != peer.address().address() {
            return Err(Error::Invalid("L3_PACKET_ADDRESS"));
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
        let session = self.session.as_ref().ok_or(Error::Invalid("L3_NO_SESSION"))?;
        if session.needs_rekey(now_ms / 1000) {
            return Err(Error::Session(bee_core::SessionError::RekeyRequired));
        }
        let frame = session.encrypt(packet, L3_LABEL, L3_TTL, now_ms / 1000)?;
        let peer_addr = self.peer_addr.ok_or(Error::Invalid("L3_NO_PEER_ADDR"))?;
        match self.sender.send_to(None, peer_addr, &frame) {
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

    fn queue_pending(&mut self, packet: &[u8], proof: VerifiedL3Proof, now_ms: u64) -> Result<()> {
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
            return Err(Error::Invalid("L3_PACKET_ADDRESS"));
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
                    &L3Flow {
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
            .ok_or(Error::Invalid("L3_PROOF_FLOW_MISMATCH"))?;
        self.queue_pending(packet, proof, now_ms)?;
        if self.session.is_none() && self.handshake.is_none() {
            self.start_handshake(&proof, wall, now_ms)?;
        }
        Ok(())
    }

    fn handle_initial_handshake(&mut self, datagram: &[u8], from: SocketAddr, wall: u64, now_ms: u64) -> Result<bool> {
        let Some(proof) = self.inbound else {
            return Ok(false);
        };
        let mut state = Handshake::new_l3(
            &self.identity,
            self.local,
            &proof,
            false,
            Self::handshake_id(&proof),
            wall,
        )?;
        if state.read_l3(datagram, wall).is_err() {
            return Ok(false);
        }
        // 同一 Guest 进程重启后 UDP 源端口可能变化；只有通过证明绑定身份的新握手
        // 才能替换物理端点，并清空旧会话/流表，避免旧五元组继续授权。
        if self.peer_addr.is_some_and(|current| current != from) {
            self.session = None;
            self.clear_handshake();
            self.pending.clear();
            self.inbox.clear();
            self.table = Conntrack::new(MAX_ENTRIES);
        }
        let reply = state.write()?;
        if peer_addr_family_mismatch(self.sender.local_addr(), from) {
            return Ok(false);
        }
        match self.sender.send_to(None, from, &reply) {
            Ok(_) => {}
            Err(Error::Io(error)) if matches!(error.kind(), ErrorKind::WouldBlock | ErrorKind::Interrupted) => {
                return Ok(false);
            }
            Err(error) => return Err(error),
        }
        self.peer_addr = Some(from);
        self.handshake = Some(HandshakeState::Responder(state));
        self.handshake_message = Some(reply);
        self.handshake_started_ms = now_ms;
        self.handshake_attempts = 1;
        Ok(true)
    }

    /// Drive timers for a session whose inbound datagrams are delivered by a shared dispatcher.
    pub fn tick(&mut self, wall: u64, now_ms: u64) -> Result<()> {
        self.refresh(wall)?;
        self.retry_handshake(now_ms);
        self.flush_pending(wall, now_ms);
        Ok(())
    }

    /// Deliver one inbound datagram from a shared dispatcher. Returns true when this node owns
    /// or consumed the frame; false lets the bounded dispatcher try another matching session.
    pub fn feed(&mut self, datagram: &[u8], from: SocketAddr, wall: u64, now_ms: u64) -> Result<bool> {
        self.refresh(wall)?;
        self.process_datagram(datagram, from, wall, now_ms)
    }

    fn process_datagram(&mut self, datagram: &[u8], from: SocketAddr, wall: u64, now_ms: u64) -> Result<bool> {
        if self.peer_addr.is_some_and(|peer| peer != from) && !(self.inbound.is_some() && self.handshake.is_none()) {
            return Ok(false);
        }
        if datagram.starts_with(&wire::OFFER_MAGIC) {
            if self.peer_addr == Some(from)
                && self.inbound.is_some()
                && self.handshake.is_none()
                && let Ok(offer) = wire::Offer::decode(datagram)
                && offer.network == self.trust.network()
            {
                let _ = self.install_proof(&offer.proof, wall);
                return Ok(true);
            }
            return Ok(false);
        }
        if let Some(session) = self.session.as_mut()
            && let Ok(Decrypted::Packet(packet)) = session.decrypt_data(datagram)
        {
            self.accept_inbound(packet);
            return Ok(true);
        }
        if self.handshake.is_some() {
            let Some(state) = self.handshake.take() else {
                return Ok(false);
            };
            match state {
                HandshakeState::Initiator(mut state) => {
                    if state.read_l3(datagram, wall).is_err() {
                        self.handshake = Some(HandshakeState::Initiator(state));
                        return Ok(false);
                    }
                    let third = match state.write() {
                        Ok(bytes) => bytes,
                        Err(_) => return Ok(true),
                    };
                    if let Some(peer) = self.peer_addr {
                        let _ = self.sender.send_to(None, peer, &third);
                    }
                    self.finish_session(state, now_ms, wall);
                    return Ok(true);
                }
                HandshakeState::Responder(mut state) => {
                    if state.read_l3(datagram, wall).is_err() {
                        self.handshake = Some(HandshakeState::Responder(state));
                        return Ok(false);
                    }
                    self.finish_session(state, now_ms, wall);
                    return Ok(true);
                }
            }
        }
        self.handle_initial_handshake(datagram, from, wall, now_ms)
    }

    /// 处理一次有界非阻塞收包；握手成功后排队的首包继续经过同一授权检查。
    pub fn poll(&mut self, wall: u64, now_ms: u64) -> Result<()> {
        self.tick(wall, now_ms)?;
        if self.peer_addr.is_none() && self.inbound.is_none() {
            return Ok(());
        }
        for _ in 0..MAX_DATAGRAMS {
            let mut buffer = [0u8; 2048];
            let received = match self.receiver.as_ref() {
                Some(receiver) => receiver.recv_from(&mut buffer),
                None => break,
            };
            let (length, from) = match received {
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
            let _ = self.process_datagram(&buffer[..length], from, wall, now_ms)?;
        }
        self.flush_pending(wall, now_ms);
        Ok(())
    }

    /// 出队时按当前证明、策略和防火墙重新检查；排队的包不会沿用入队时的授权。
    pub fn receive_ip(&mut self, wall: u64, now_ms: u64) -> Option<Vec<u8>> {
        let _ = self.refresh(wall);
        while let Some(packet) = self.inbox.pop_front() {
            let Some(peer) = self.peer_endpoint() else {
                continue;
            };
            let allowed = (|| -> Result<bool> {
                if peer != self.peer_endpoint().ok_or(Error::Invalid("L3_NO_PEER_PROOF"))? {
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
