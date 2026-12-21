use crate::native_io::UdpPayload;
#[cfg(target_os = "linux")]
use crate::status::{GatewayDnsStatus, PeeringHandshakeState, PeeringRole};
#[cfg(any(target_os = "linux", windows))]
use crate::status::{PeeringControlStatus, PeeringTrafficStatus};
use crate::{Endpoint, HALF_OPEN_TTL_MS, Node, Received};
use bee_core::RpcFailure;
use bee_core::{
    EpochId, Error, NodeId, PathId, PeerContextId, Result, SessionScope,
    control::{Payload, SessionMode},
    label::Binding,
    membership::Ticket,
    peering::{PeeringTrust, VerifiedGateway, VerifiedPeeringControl},
    routing::CidrPrefix,
    session::{E2ePayload, PeeringHandshake, PeeringSession, REKEY_SECS, Session},
};
use bee_wire::{
    DATA_FRAME_MIN, FrameKind, classify,
    envelope::{SignedFrame, UDP_MAX},
};
use std::{
    collections::{BTreeMap, VecDeque},
    fs::File,
    net::SocketAddr,
    path::Path,
    sync::Arc,
};

use bee_core::membership::TICKET_LEN;
use std::io::Read;
#[cfg(unix)]
use std::{
    fs::{self, OpenOptions},
    io::{ErrorKind, Write},
    os::unix::fs::OpenOptionsExt,
    path::PathBuf,
};

#[cfg(target_os = "linux")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ForwardingIdentity {
    Static(EpochId),
    Dynamic([u8; 16]),
}

#[cfg(target_os = "linux")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ForwardingSession {
    pub identity: ForwardingIdentity,
    pub generation: u64,
    pub data_epoch: EpochId,
    // 静态连接受双方票据限制，动态连接受委派凭据限制。
    pub authorized_until: u64,
    // 实际可转发的单调截止时间，包括会话活性期限。
    pub expires_at_ms: u64,
    pub remote: NodeId,
}

const RETRY_MS: u64 = 500;
const KEEPALIVE_INTERVAL_MS: u64 = 10_000;
const KEEPALIVE_TIMEOUT_MS: u64 = 3 * KEEPALIVE_INTERVAL_MS;
const FRAME_BUDGET: u16 = DATA_FRAME_MIN as u16;

#[cfg(windows)]
mod windows_store;
#[cfg(windows)]
use windows_store::TicketStore;

mod dynamic;
#[cfg(any(target_os = "linux", windows))]
mod member;
#[cfg(windows)]
mod windows_member;
#[cfg(windows)]
pub(crate) use windows_member::MemberMapping;
mod mtu;
mod relay;
#[cfg(target_os = "linux")]
pub(crate) use dynamic::DYNAMIC_SESSION_LIMIT;
use dynamic::DynamicLink;
#[cfg(target_os = "linux")]
pub(crate) use dynamic::rotation::successor;
pub use dynamic::{
    DynamicLinkConfig, DynamicPeeringAttempt, DynamicPeeringEntry, DynamicPeeringTrust,
};
pub(crate) use relay::RelayState;

#[cfg(target_os = "linux")]
mod routes;
#[cfg(target_os = "linux")]
pub(crate) use routes::member_prefix;

/// 本机静态批准的跨网地址范围；仅本网指定网关建立对应的 peering 会话。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PeeringRoute {
    pub context: PeerContextId,
    pub local_gateway: NodeId,
    pub export_prefixes: Vec<CidrPrefix>,
    pub import_prefixes: Vec<CidrPrefix>,
}

#[cfg(target_os = "linux")]
pub(crate) fn validate_forwarding_mtu(mtu: usize, member_fragmentation: bool) -> Result<()> {
    let whole = usize::from(FRAME_BUDGET)
        - bee_wire::HEADER_LEN
        - bee_wire::TAG_LEN
        - bee_wire::HOP_TAG_LEN;
    let chunk = whole - bee_wire::fragment::HEADER_LEN;
    if mtu > bee_wire::fragment::MAX_PACKET_LEN
        || mtu.div_ceil(chunk) > bee_wire::fragment::MAX_FRAGMENTS
        || (mtu > whole && !member_fragmentation)
    {
        return Err(Error::Transport(
            bee_core::TransportError::PeeringMtuUnsupported,
        ));
    }
    Ok(())
}

pub struct GatewayConfig {
    pub trust: PeeringTrust,
    /// 固定地址白名单。空列表默认被动响应，服务可另行提供 DNS 拨号候选。
    pub endpoints: Vec<SocketAddr>,
}

#[cfg(target_os = "linux")]
pub(crate) struct GatewayRecovery {
    pub gateway: NodeId,
    pub boot: [u8; 16],
    pub sequence: u64,
}

#[cfg(target_os = "linux")]
pub(crate) struct GatewayGroup {
    pub candidates: Vec<(NodeId, PeerContextId)>,
    pub selected: Option<(NodeId, PeerContextId)>,
    pub recovering: Option<GatewayRecovery>,
}

#[cfg(target_os = "linux")]
#[derive(serde::Serialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub(crate) enum GatewayDns {
    Pending,
    Unavailable,
    Filtered,
    Ready { candidates: usize },
}

#[cfg(target_os = "linux")]
impl GatewayDns {
    pub(crate) fn status(&self) -> GatewayDnsStatus {
        match *self {
            Self::Pending => GatewayDnsStatus::Pending,
            Self::Unavailable => GatewayDnsStatus::Unavailable,
            Self::Filtered => GatewayDnsStatus::Filtered,
            Self::Ready { candidates } => GatewayDnsStatus::Ready { candidates },
        }
    }
}

#[derive(Default)]
pub(crate) struct Peering {
    #[cfg(target_os = "linux")]
    pub(crate) gateway_dns: BTreeMap<PeerContextId, GatewayDns>,
    next_mtu_tick: u64,
    observed_external: [Option<SocketAddr>; crate::MAX_BIND_ADDRESSES],
    peers: BTreeMap<[u8; 32], Peer>,
    pub(crate) dynamic_links: BTreeMap<[u8; 32], DynamicLink>,
    pub(crate) relay: RelayState,
    last_ingress_context: Option<(bee_core::peering::PeerLinkId, PeerContextId)>,
    endpoints: BTreeMap<SocketAddr, [u8; 32]>,
    inbox: VecDeque<Received>,
    own: Option<LocalTicket>,
    #[cfg(any(target_os = "linux", windows))]
    routes: Vec<PeeringRoute>,
    #[cfg(target_os = "linux")]
    pub(crate) gateway_groups: BTreeMap<PeerContextId, GatewayGroup>,
}

pub(super) enum PeerPayload {
    Packet(Vec<u8>),
    Relay(Vec<u8>),
}

#[derive(Default, serde::Serialize)]
pub(crate) struct PeeringTraffic {
    tx_frames: u64,
    tx_bytes: u64,
    rx_frames: u64,
    rx_bytes: u64,
    tx_packets: u64,
    tx_fragmented_packets: u64,
    rx_packets: u64,
    rx_reassembled_packets: u64,
    relay_tx_frames: u64,
    relay_tx_bytes: u64,
    relay_rx_frames: u64,
    relay_rx_bytes: u64,
}

impl PeeringTraffic {
    #[cfg(any(target_os = "linux", windows))]
    pub(crate) fn status(&self) -> PeeringTrafficStatus {
        PeeringTrafficStatus {
            tx_frames: self.tx_frames,
            tx_bytes: self.tx_bytes,
            rx_frames: self.rx_frames,
            rx_bytes: self.rx_bytes,
            tx_packets: self.tx_packets,
            tx_fragmented_packets: self.tx_fragmented_packets,
            rx_packets: self.rx_packets,
            rx_reassembled_packets: self.rx_reassembled_packets,
            relay_tx_frames: self.relay_tx_frames,
            relay_tx_bytes: self.relay_tx_bytes,
            relay_rx_frames: self.relay_rx_frames,
            relay_rx_bytes: self.relay_rx_bytes,
        }
    }

    // 只在全部分片发送成功后计整包，部分发送仍保留已发帧计数。
    fn sent_packet(&mut self, frames: usize) {
        self.tx_packets += 1;
        self.tx_fragmented_packets += u64::from(frames > 1);
    }

    fn receive_packet(
        &mut self,
        reassembler: &mut bee_core::fragment::Reassembler,
        scope: SessionScope,
        source: NodeId,
        epoch: EpochId,
        payload: E2ePayload,
        now: u64,
    ) -> Result<Option<PeerPayload>> {
        let packet = match payload {
            E2ePayload::RelayFrame(bytes) => return Ok(Some(PeerPayload::Relay(bytes))),
            E2ePayload::Packet(packet) => PeerPayload::Packet(packet),
            E2ePayload::Fragment(fragment) => {
                let Some(packet) =
                    reassembler.insert_scoped(scope, source, epoch, fragment, now)?
                else {
                    return Ok(None);
                };
                if bee_core::peering::relay::RelayFrame::is_frame(&packet) {
                    if !matches!(scope, SessionScope::Dynamic(_)) {
                        return Err(Error::Rpc(RpcFailure::PeeringRelayDenied));
                    }
                    return Ok(Some(PeerPayload::Relay(packet)));
                }
                self.rx_reassembled_packets += 1;
                PeerPayload::Packet(packet)
            }
            E2ePayload::Bench(_) => return Err(Error::Rpc(RpcFailure::PeeringBenchForbidden)),
            E2ePayload::Transit(_)
            | E2ePayload::TransitWithdrawal(_)
            | E2ePayload::TransitQuery(_) => {
                return Err(Error::Rpc(RpcFailure::TransitWrongSession));
            }
        };
        self.rx_packets += 1;
        Ok(Some(packet))
    }
}

#[derive(Default, serde::Serialize)]
pub(crate) struct StaticControl {
    sessions_established: u64,
    continuous_rekeys: u64,
    keepalive_sent: u64,
    keepalive_acked: u64,
}

impl StaticControl {
    #[cfg(any(target_os = "linux", windows))]
    pub(crate) fn status(&self) -> PeeringControlStatus {
        PeeringControlStatus {
            sessions_established: self.sessions_established,
            continuous_rekeys: self.continuous_rekeys,
            keepalive_sent: self.keepalive_sent,
            keepalive_acked: self.keepalive_acked,
        }
    }
}

#[cfg(target_os = "linux")]
pub(crate) struct PeeringLinkStatus<'a> {
    pub role: PeeringRole,
    pub handshake: PeeringHandshakeState,
    pub last_rejection: Option<String>,
    pub traffic: Option<&'a PeeringTraffic>,
    pub control: Option<&'a StaticControl>,
}

#[cfg(target_os = "linux")]
fn handshake_state(established: bool, handshaking: bool) -> PeeringHandshakeState {
    if established {
        PeeringHandshakeState::Established
    } else if handshaking {
        PeeringHandshakeState::Handshaking
    } else {
        PeeringHandshakeState::Waiting
    }
}

struct LocalTicket {
    ticket: Ticket,
    deadline: u64,
}

struct Peer {
    config: GatewayConfig,
    traffic: PeeringTraffic,
    control: StaticControl,
    tickets: TicketStore,
    attempt: Option<Attempt>,
    active: Option<Channel>,
    retiring: Option<Box<Channel>>,
    next_dial: u64,
    endpoint_cursor: usize,
    dns_candidates: Vec<SocketAddr>,
    rebind_pending: bool,
    last: Option<Accepted>,
    #[cfg(target_os = "linux")]
    last_rejection: Option<String>,
}

#[cfg(unix)]
struct TicketStore {
    path: PathBuf,
    _lock: File,
    saved_revision: Option<u64>,
}

#[cfg(unix)]
impl TicketStore {
    fn open(directory: &Path, trust: &mut PeeringTrust) -> Result<Self> {
        let path = directory.join(ticket_name(trust)).with_extension("ticket");
        let lock = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(path.with_extension("lock"))?;
        if !lock.metadata()?.is_file() {
            return Err(Error::Invalid("BAD_PEERING_TICKET_STORE"));
        }
        lock.try_lock()
            .map_err(|_| Error::Rpc(RpcFailure::PeeringTicketStoreLocked))?;
        let saved_revision = match OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(&path)
        {
            Ok(file) => {
                if !file.metadata()?.is_file() {
                    return Err(Error::Invalid("BAD_PEERING_TICKET_STORE"));
                }
                Some(load_ticket(file, trust)?)
            }
            Err(error) if error.kind() == ErrorKind::NotFound => None,
            Err(error) => return Err(error.into()),
        };
        let mut store = Self {
            path,
            _lock: lock,
            saved_revision,
        };
        store.save(trust)?;
        Ok(store)
    }

    fn save(&mut self, trust: &PeeringTrust) -> Result<()> {
        let Some(ticket) = trust.known_ticket() else {
            return Ok(());
        };
        let revision = Some(ticket.claims.revision);
        if revision == self.saved_revision {
            return Ok(());
        }
        let next = self.path.with_extension("next");
        let mut file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(&next)?;
        if !file.metadata()?.is_file() {
            return Err(Error::Invalid("BAD_PEERING_TICKET_STORE"));
        }
        file.write_all(&ticket.encode()?)?;
        file.sync_all()?;
        fs::rename(next, &self.path)?;
        File::open(self.path.parent().expect("ticket state directory"))?.sync_all()?;
        self.saved_revision = revision;
        Ok(())
    }
}

fn ticket_name(trust: &PeeringTrust) -> String {
    let mut name = format!("peering-{}-", u8::from(trust.prefers_initiation()));
    bee_core::encoding::push_hex(&mut name, &trust.context().bytes());
    bee_core::encoding::push_hex(&mut name, &trust.authority());
    name
}

fn load_ticket(file: File, trust: &mut PeeringTrust) -> Result<u64> {
    let mut bytes = Vec::new();
    file.take((TICKET_LEN + 1) as u64).read_to_end(&mut bytes)?;
    let ticket = Ticket::decode(&bytes)?;
    let revision = ticket.claims.revision;
    // 较新的本地票据优先，磁盘票据仍须通过固定 authority 的签名校验。
    match trust.observe_ticket(ticket) {
        Ok(()) | Err(Error::Rpc(RpcFailure::PeeringStaleRevision)) => Ok(revision),
        Err(error) => Err(error),
    }
}

struct Accepted {
    sequence: u64,
    id: PathId,
    endpoint: Endpoint,
    bytes: Vec<u8>,
}

struct Attempt {
    initiator: bool,
    id: PathId,
    endpoint: Endpoint,
    deadline: u64,
    local_revision: u64,
    next_send: u64,
    output: Vec<u8>,
    phase: Phase,
}

enum Phase {
    Noise(Box<NoisePhase>),
    Ready(Box<Channel>),
}

struct NoisePhase {
    state: PeeringHandshake,
    ticket: Option<Ticket>,
    initial: Option<Payload>,
    retries: u8,
}

struct Channel {
    previous_epoch: Option<EpochId>,
    continuity: EpochId,
    endpoint: Endpoint,
    id: PathId,
    local_label: u16,
    local_revision: u64,
    local_fragmentation: bool,
    remote_ready: Option<RemoteReady>,
    ticket: Ticket,
    keys: PeeringSession,
    lease: u64,
    confirm: Option<Vec<u8>>,
    keepalive: Keepalive,
}

#[derive(Default)]
struct Keepalive {
    next: u64,
    deadline: u64,
    probe_sequence: u64,
    ack_sequence: u64,
    pending: VecDeque<([u8; 16], [u8; 16])>,
}

impl Keepalive {
    fn new(now: u64) -> Self {
        Self {
            next: now.saturating_add(KEEPALIVE_INTERVAL_MS),
            deadline: now.saturating_add(KEEPALIVE_TIMEOUT_MS),
            ..Self::default()
        }
    }

    fn probe(path: PathId, mtu_blocked: bool) -> Result<Payload> {
        let id = bee_core::random()?;
        let challenge = bee_core::random()?;
        if id == [0; 16] || challenge == [0; 16] {
            return Err(Error::Invalid("BAD_PEERING_KEEPALIVE"));
        }
        Ok(Payload::Probe {
            id,
            path,
            challenge,
            candidate: 0,
            mtu_blocked,
        })
    }

    fn sent(&mut self, payload: Payload, interval: u64) {
        let Payload::Probe { id, challenge, .. } = payload else {
            unreachable!()
        };
        // 恢复常规间隔时，待确认窗口也收回到一个会话超时周期。
        let limit = (KEEPALIVE_TIMEOUT_MS / interval).max(1) as usize;
        while self.pending.len() >= limit {
            self.pending.pop_front();
        }
        self.pending.push_back((id, challenge));
    }

    fn receive(
        &mut self,
        payload: &Payload,
        path_id: PathId,
        endpoint: Endpoint,
        sequence: u64,
        now: u64,
    ) -> Result<Option<Payload>> {
        Ok(match payload {
            Payload::Probe {
                id,
                path,
                challenge,
                candidate,
                ..
            } if *id != [0; 16]
                && *challenge != [0; 16]
                && *path == path_id
                && *candidate == 0
                && sequence > self.probe_sequence =>
            {
                self.probe_sequence = sequence;
                let (family, port, ip) = crate::node::address_fields(endpoint.address);
                Some(Payload::ProbeAck {
                    id: *id,
                    path: *path,
                    challenge: *challenge,
                    candidate: 0,
                    family,
                    port,
                    ip,
                })
            }
            Payload::ProbeAck {
                id,
                path,
                challenge,
                candidate,
                ..
            } if *path == path_id && *candidate == 0 && sequence > self.ack_sequence => {
                let position = self
                    .pending
                    .iter()
                    .position(|entry| *entry == (*id, *challenge))
                    .ok_or(Error::Invalid("BAD_PEERING_KEEPALIVE"))?;
                self.pending.drain(..=position);
                self.deadline = now.saturating_add(KEEPALIVE_TIMEOUT_MS);
                self.ack_sequence = sequence;
                None
            }
            _ => return Err(Error::Invalid("BAD_PEERING_KEEPALIVE")),
        })
    }
}

impl Channel {
    fn live(&self, trust: &PeeringTrust, revision: u64, wall: u64, now: u64) -> bool {
        self.local_revision == revision
            && now < self.lease
            && now < self.keepalive.deadline
            && trust.allows(&self.keys.gateway, wall, now)
    }

    fn ready(&self, fragmentation: bool) -> Payload {
        peering_ready(
            self.id,
            &self.keys.data,
            self.local_label,
            fragmentation,
            self.previous_epoch,
        )
    }
}

fn peering_ready(
    id: PathId,
    data: &Session,
    label: u16,
    fragmentation: bool,
    previous_epoch: Option<EpochId>,
) -> Payload {
    Payload::PeeringReady {
        previous_epoch,
        id,
        epoch: data.epoch,
        hash: data.hash,
        data_version: 1,
        control_version: 1,
        fragmentation,
        receive_label: label,
        frame_budget: bee_wire::DATA_FRAME_MAX as u16,
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct RemoteReady {
    previous_epoch: Option<EpochId>,
    label: u16,
    budget: u16,
    fragmentation: bool,
}

impl RemoteReady {
    // 版本、非零 Label 和帧预算范围已由 decode_peering 校验。
    fn verify(
        payload: &Payload,
        path: PathId,
        data: &Session,
        previous: Option<Self>,
    ) -> Result<Self> {
        let Payload::PeeringReady {
            previous_epoch,
            id,
            epoch,
            hash,
            receive_label,
            frame_budget,
            fragmentation,
            ..
        } = *payload
        else {
            return Err(Error::Invalid("BAD_PEERING_READY"));
        };
        let remote = Self {
            previous_epoch,
            label: receive_label,
            budget: frame_budget,
            fragmentation,
        };
        if path != id
            || data.epoch != epoch
            || data.hash != hash
            || previous.is_some_and(|old| old != remote)
        {
            return Err(Error::Invalid("BAD_PEERING_READY"));
        }
        Ok(remote)
    }
}

impl Peering {
    fn schedule_initial_mtu_probe(&mut self, now: u64) {
        // 给对端处理 READY 留出时间，不推迟其他路径已排定的探测。
        self.next_mtu_tick = self.next_mtu_tick.min(now.saturating_add(100));
    }

    pub(crate) fn observe_mapping(
        &mut self,
        socket: usize,
        external: SocketAddr,
        now: u64,
    ) -> bool {
        // STUN 只能触发重新认证，不能提供对端地址或延长当前会话。
        let Some(previous) = self.observed_external.get_mut(socket) else {
            return false;
        };
        if previous.replace(external).is_none_or(|old| old == external) {
            return false;
        }
        self.reauthenticate_socket(socket, now);
        true
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn is_static_gateway(&self) -> bool {
        self.own.is_some()
    }

    #[cfg(any(target_os = "linux", windows))]
    pub(crate) fn local_address_changed(&mut self, socket: usize, now: u64) {
        if let Some(previous) = self.observed_external.get_mut(socket) {
            *previous = None;
        }
        self.reauthenticate_socket(socket, now);
    }

    fn reauthenticate_socket(&mut self, socket: usize, now: u64) {
        self.rebind_dynamic_socket(socket, now);
        for peer in self.peers.values_mut() {
            if (!peer.config.endpoints.is_empty() || !peer.dns_candidates.is_empty())
                && peer
                    .active
                    .as_ref()
                    .is_some_and(|ch| ch.endpoint.socket == socket)
            {
                peer.rebind_pending = true;
            }
        }
    }

    pub(crate) fn handshakes(&self) -> usize {
        self.peers
            .values()
            .filter(|peer| peer.attempt.is_some())
            .count()
            + self.dynamic_handshakes()
    }

    pub(crate) fn sessions(&self) -> usize {
        self.peers
            .values()
            .map(|peer| {
                usize::from(peer.active.is_some())
                    + usize::from(peer.retiring.is_some())
                    + usize::from(
                        peer.attempt
                            .as_ref()
                            .is_some_and(|a| matches!(a.phase, Phase::Ready(_))),
                    )
            })
            .sum::<usize>()
            + self.dynamic_session_count()
    }

    pub(crate) fn inbox_len(&self) -> usize {
        self.inbox.len()
    }

    pub(crate) fn member_limits(&self, limits: &crate::Limits) -> crate::Limits {
        let mut available = limits.clone();
        available.handshakes = available.handshakes.saturating_sub(self.handshakes());
        available.sessions = available.sessions.saturating_sub(self.sessions());
        available
    }

    pub(crate) fn occupies(&self, address: SocketAddr) -> bool {
        self.endpoints.contains_key(&address)
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn endpoint_ips(&self) -> impl Iterator<Item = std::net::IpAddr> + '_ {
        self.endpoints
            .keys()
            .copied()
            .chain(self.dynamic_endpoints(None))
            .map(|address| address.ip().to_canonical())
    }
}

impl Node {
    /// `state_dir` 是调用方管理的私有状态目录，重启后应继续使用同一目录。
    pub fn configure_peering(
        &mut self,
        configs: Vec<GatewayConfig>,
        local_ticket: Ticket,
        authorities: &[[u8; 32]],
        state_dir: &Path,
        wall: u64,
        now: u64,
    ) -> Result<()> {
        self.check_native()?;
        #[cfg(target_os = "linux")]
        if !self.peering.routes.is_empty() {
            return Err(Error::Rpc(RpcFailure::PeeringRoutesAlreadyConfigured));
        }
        if self.peering.own.is_some()
            || !self.transports.require_hop_auth
            || self.transports.tcp_only
            || configs.is_empty()
            || configs.len() > 32
            || configs.len() > self.limits.sessions.min(self.limits.handshakes)
        {
            return Err(Error::Invalid("BAD_PEERING_CONFIGURATION"));
        }
        local_ticket.verify(self.trust.network, authorities, wall)?;
        let claims = &local_ticket.claims;
        if claims.subject != self.identity.public()
            || claims.revoked
            || !claims.data
            || !self.trust.member(&self.id())?.data
        {
            return Err(Error::Rpc(RpcFailure::PeeringLocalTicketDenied));
        }
        let local = (self.trust.network, self.id());
        let state_dir = state_dir.canonicalize()?;
        let mut state = Peering::default();
        for mut config in configs {
            let context = config.trust.context().bytes();
            if self.peering.dynamic_links.contains_key(&context) {
                return Err(Error::Rpc(RpcFailure::PeeringContextCollision));
            }
            if config.trust.local() != local
                || context == crate::SessionScope::Member(local.0).bytes()
                || state.peers.contains_key(&context)
                || config.endpoints.len() > crate::MAX_BIND_ADDRESSES
            {
                return Err(Error::Invalid("BAD_PEERING_CONFIGURATION"));
            }
            for &address in &config.endpoints {
                if state.endpoints.insert(address, context).is_some()
                    || self.tuple_owner(address).is_some()
                    || self
                        .transports
                        .neighbors
                        .values()
                        .any(|n| n.endpoints.contains(&address))
                {
                    return Err(Error::Rpc(RpcFailure::PeeringEndpointCollision));
                }
                self.peering_endpoint(address)?;
                self.check_peering_transport(&config.trust, address)?;
            }
            let tickets = TicketStore::open(&state_dir, &mut config.trust)?;
            state.peers.insert(
                context,
                Peer {
                    config,
                    traffic: Default::default(),
                    control: Default::default(),
                    tickets,
                    attempt: None,
                    active: None,
                    retiring: None,
                    next_dial: now,
                    endpoint_cursor: 0,
                    dns_candidates: Vec::new(),
                    rebind_pending: false,
                    last: None,
                    #[cfg(target_os = "linux")]
                    last_rejection: None,
                },
            );
        }
        state.own = Some(LocalTicket {
            deadline: now.saturating_add((claims.expires - wall).saturating_mul(1000)),
            ticket: local_ticket,
        });
        #[cfg(target_os = "linux")]
        for socket in &self.transports.sockets {
            crate::native::configure_gateway_receive_buffer(socket);
        }
        self.peering.peers = state.peers;
        self.peering.endpoints = state.endpoints;
        self.peering.own = state.own;
        Ok(())
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn gateway_advertisement(
        &self,
        wall: u64,
        now: u64,
        periodic: bool,
    ) -> Option<Vec<[u8; 16]>> {
        if (!periodic || self.peering.peers.is_empty())
            && !self
                .peering
                .dynamic_links
                .values()
                .any(|link| link.local_declaration.is_some())
        {
            return None;
        }
        let mut contexts: Vec<_> = self
            .peering
            .peers
            .values()
            .map(|peer| peer.config.trust.context())
            .filter(|context| self.verified_gateway(*context, wall, now).is_some())
            .map(|context| context.bytes()[..16].try_into().expect("fixed width"))
            .collect();
        self.append_transit_hints(&mut contexts, wall, now);
        contexts.sort_unstable();
        contexts.dedup();
        Some(contexts)
    }

    // 状态查询还要覆盖等待首次握手或重试的配置，转发仍只使用已发布的路由。
    #[cfg(target_os = "linux")]
    pub(crate) fn peering_mappings(&self) -> impl Iterator<Item = (&PeeringRoute, bool)> {
        let routes = self.peering_routes();
        let pending = self
            .peering
            .dynamic_links
            .values()
            .filter_map(|link| link.route.as_ref())
            .filter(|route| !routes.iter().any(|r| r.context == route.context));
        routes
            .iter()
            .map(|r| (r, true))
            .chain(pending.map(|r| (r, false)))
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn peering_link_status(
        &self,
        context: PeerContextId,
        wall: u64,
        now: u64,
    ) -> PeeringLinkStatus<'_> {
        let key = context.bytes();
        let Some(peer) = self.peering.peers.get(&key) else {
            if let Some(link) = self.peering.dynamic_links.get(&key) {
                return link.status(self, wall, now);
            }
            return PeeringLinkStatus {
                role: PeeringRole::Member,
                handshake: PeeringHandshakeState::NotApplicable,
                last_rejection: None,
                traffic: None,
                control: None,
            };
        };
        let rejection = self
            .live_local_peering(wall, now)
            .err()
            .map(|_| "PEERING_LOCAL_TICKET_DENIED".to_string())
            .or_else(|| {
                peer.config
                    .trust
                    .known_ticket()
                    .filter(|ticket| ticket.claims.revoked)
                    .map(|_| "PEERING_REMOTE_TICKET_REVOKED".to_string())
            })
            .or_else(|| peer.last_rejection.clone());
        PeeringLinkStatus {
            role: PeeringRole::Gateway,
            handshake: handshake_state(
                self.verified_gateway(context, wall, now).is_some(),
                peer.attempt.is_some(),
            ),
            last_rejection: rejection,
            traffic: Some(&peer.traffic),
            control: Some(&peer.control),
        }
    }

    /// 接收部署方已验证来源的远端签发材料；不广播，也不更新成员表。
    pub fn observe_peering_ticket(
        &mut self,
        context: PeerContextId,
        ticket: Ticket,
        wall: u64,
        now: u64,
    ) -> Result<()> {
        self.with_peering(context.bytes(), |node, peer| {
            peer.config.trust.observe_ticket(ticket)?;
            node.expire_peering(peer, wall, now);
            peer.tickets.save(&peer.config.trust)
        })
    }

    pub fn verified_gateway(
        &self,
        context: PeerContextId,
        wall: u64,
        now: u64,
    ) -> Option<&VerifiedGateway> {
        let (ticket, _) = self.live_local_peering(wall, now).ok()?;
        let peer = self.peering.peers.get(&context.bytes())?;
        let channel = peer
            .active
            .as_ref()
            .filter(|c| c.live(&peer.config.trust, ticket.claims.revision, wall, now))?;
        Some(&channel.keys.gateway)
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn peering_forwarding_session(
        &self,
        context: PeerContextId,
        wall: u64,
        now: u64,
    ) -> Result<ForwardingSession> {
        let Some(peer) = self.peering.peers.get(&context.bytes()) else {
            let entry = self
                .peering
                .dynamic_session(context)
                .filter(|entry| self.live_dynamic_forwarding(entry, wall, now))
                .ok_or(Error::Rpc(RpcFailure::UnknownPeeringContext))?;
            return Ok(entry.forwarding());
        };
        let (ticket, local_deadline) = self.live_local_peering(wall, now)?;
        let channel = peer
            .active
            .as_ref()
            .filter(|c| c.live(&peer.config.trust, ticket.claims.revision, wall, now))
            .ok_or(Error::Rpc(RpcFailure::PeeringNotReady))?;
        let RemoteReady {
            budget,
            fragmentation: remote_fragmentation,
            ..
        } = channel.remote_ready.expect("active peering ready");
        let whole = usize::from(budget.min(FRAME_BUDGET))
            - bee_wire::HEADER_LEN
            - bee_wire::TAG_LEN
            - bee_wire::HOP_TAG_LEN;
        if self.transports.tun_mtu > whole && !(channel.local_fragmentation && remote_fragmentation)
        {
            return Err(Error::Transport(
                bee_core::TransportError::PeeringMtuUnsupported,
            ));
        }
        // 连接跟踪只会缩短截止时间，不能把可轮换的证书期限固定到整条连接。
        // 每代证书和密钥期限由 live 逐包校验。
        let authorized_until = channel.ticket.claims.expires.min(ticket.claims.expires);
        let forwarding_deadline = local_deadline
            .min(channel.lease)
            .min(channel.keepalive.deadline);
        Ok(ForwardingSession {
            identity: ForwardingIdentity::Static(channel.continuity),
            generation: 0,
            data_epoch: channel.keys.data.epoch,
            authorized_until,
            expires_at_ms: forwarding_deadline,
            remote: channel.keys.gateway.peer(),
        })
    }

    pub(crate) fn static_ingress_epoch(
        &self,
        context: PeerContextId,
        epoch: EpochId,
        wall: u64,
        now: u64,
    ) -> bool {
        let Some(peer) = self.peering.peers.get(&context.bytes()) else {
            return false;
        };
        let Ok((ticket, _)) = self.live_local_peering(wall, now) else {
            return false;
        };
        let live = |ch: &Channel| ch.live(&peer.config.trust, ticket.claims.revision, wall, now);
        peer.active.as_ref().is_some_and(|active| {
            live(active)
                && (active.keys.data.epoch == epoch
                    || peer
                        .retiring
                        .as_ref()
                        .is_some_and(|old| old.keys.data.epoch == epoch && live(old)))
        })
    }

    pub fn receive_peering_ip(&mut self, wall: u64, now: u64) -> Option<Received> {
        while let Some(packet) = self.peering.inbox.pop_front() {
            let valid = match packet.scope {
                SessionScope::Peering(context) => {
                    self.static_ingress_epoch(context, packet.epoch, wall, now)
                }
                SessionScope::Dynamic(link) => {
                    link.remote_node == packet.peer
                        && self
                            .dynamic_ingress_channel(link, packet.epoch, (wall, now))
                            .is_ok()
                }
                SessionScope::Member(_) => false,
            };
            if valid {
                return Some(packet);
            }
        }
        None
    }

    /// 只发送已通过上层授权的完整 IP 包，不选择业务路由或跨网转接。
    /// 有静态配置时沿用静态会话；仅在没有静态配置时查找动态会话。
    pub fn send_peering_ip(
        &mut self,
        context: PeerContextId,
        packet: &[u8],
        wall: u64,
        now: u64,
    ) -> Result<()> {
        self.check_native()?;
        if !self.peering.peers.contains_key(&context.bytes()) {
            return self.send_dynamic_peering_ip(context, packet, wall, now);
        }
        let revision = self.live_local_peering(wall, now)?.0.claims.revision;
        self.with_peering(context.bytes(), |node, peer| {
            let trust = &peer.config.trust;
            let channel = peer
                .active
                .as_ref()
                .filter(|c| c.live(trust, revision, wall, now))
                .ok_or(Error::Rpc(RpcFailure::PeeringNotReady))?;
            let RemoteReady { label, budget, .. } =
                channel.remote_ready.expect("active peering ready");
            let key = node
                .peering_key(trust.remote().1, channel.endpoint, &channel.keys.hop)
                .ok_or(Error::Rpc(RpcFailure::PeeringOutputUnavailable))?;
            let frames = channel.keys.data.encrypt_packet(
                packet,
                label,
                1,
                node.peering_budget(key, budget, now)?,
                true,
                now / 1000,
            )?;
            let frame_count = frames.len();
            for mut frame in frames {
                frame.extend(channel.keys.hop.send.tag(channel.id, 1, &frame)?);
                node.check_peering_transport(trust, channel.endpoint.address)?;
                node.send_peering_frame(key, UdpPayload::AuthenticatedData(&frame), now)?;
                peer.traffic.tx_frames += 1;
                peer.traffic.tx_bytes += frame.len() as u64;
                node.stats.wire_sent_data += 1;
            }
            peer.traffic.sent_packet(frame_count);
            node.stats.sent_data += 1;
            Ok(())
        })
    }

    fn live_local_peering(&self, wall: u64, now: u64) -> Result<(&Ticket, u64)> {
        self.native_io.check_alive()?;
        self.check_management_available()?;
        let own = self
            .peering
            .own
            .as_ref()
            .ok_or(Error::Rpc(RpcFailure::PeeringNotConfigured))?;
        let local = self.id();
        if !self.trust.member(&local)?.data {
            return Err(Error::Rpc(RpcFailure::PeeringLocalTicketDenied));
        }
        #[cfg(target_os = "linux")]
        if let Some(enrollment) = &self.enrollment {
            self.check_member_lease(local, now, true)?;
            let remaining = enrollment.members.remaining(&local, wall, now)?;
            let ticket = enrollment
                .members
                .ticket(&local)
                .ok_or(Error::Rpc(RpcFailure::PeeringLocalTicketDenied))?;
            if !ticket.claims.data || ticket.claims.subject != self.identity.public() {
                return Err(Error::Rpc(RpcFailure::PeeringLocalTicketDenied));
            }
            return Ok((ticket, now.saturating_add(remaining)));
        }
        let claims = &own.ticket.claims;
        if now >= own.deadline || !(claims.not_before..claims.expires).contains(&wall) {
            return Err(Error::Rpc(RpcFailure::PeeringLocalTicketDenied));
        }
        Ok((&own.ticket, own.deadline))
    }

    fn with_peering<T>(
        &mut self,
        context: [u8; 32],
        f: impl FnOnce(&mut Node, &mut Peer) -> Result<T>,
    ) -> Result<T> {
        let mut peer = self
            .peering
            .peers
            .remove(&context)
            .ok_or(Error::Rpc(RpcFailure::UnknownPeeringContext))?;
        let previous = peer.active.as_ref().map(|channel| channel.endpoint.address);
        let result = f(self, &mut peer);
        #[cfg(target_os = "linux")]
        if previous.is_some() != peer.active.is_some()
            && let Some(state) = &mut self.enrollment
        {
            state.autonomy.request_refresh();
        }
        // 候选地址只属于握手。双方确认 READY 后才允许 DATA，撤销时同时释放地址。
        if peer.config.endpoints.is_empty() {
            let current = peer.active.as_ref().map(|channel| channel.endpoint.address);
            if previous != current {
                if let Some(address) = previous {
                    self.peering.endpoints.remove(&address);
                }
                if let Some(address) = current {
                    self.peering.endpoints.insert(address, context);
                }
            }
        }
        #[cfg(target_os = "linux")]
        if let Err(error) = &result {
            peer.last_rejection = Some(error.to_string());
        }
        self.peering.peers.insert(context, peer);
        result
    }

    fn peering_endpoint(&self, address: SocketAddr) -> Result<Endpoint> {
        let socket = self
            .transports
            .udp_socket_for(address)
            .ok_or(Error::Invalid("NO_SOCKET_FAMILY"))?;
        Ok(Endpoint {
            address,
            socket,
            tcp: false,
        })
    }

    fn check_peering_transport(&mut self, trust: &PeeringTrust, address: SocketAddr) -> Result<()> {
        if !bee_core::transport::is_unicast_target(address) {
            return Err(Error::Invalid("BAD_PEERING_ENDPOINT"));
        }
        #[cfg(target_os = "linux")]
        self.check_host_endpoint(address.ip().to_canonical())?;
        self.native_io.transport_policy().check_peer(
            bee_core::native::Protocol::Udp,
            trust.remote().1,
            address,
        )
    }

    fn peering_send(
        &mut self,
        trust: &PeeringTrust,
        endpoint: Endpoint,
        payload: UdpPayload<'_>,
        now: u64,
    ) -> Result<()> {
        let bytes = payload.bytes();
        if self.transports.tcp_only || endpoint.tcp {
            return Err(Error::Rpc(RpcFailure::PeeringOutputUnavailable));
        }
        if bytes.len() > UDP_MAX {
            return Err(Error::Rpc(RpcFailure::PeeringOutputTooLarge));
        }
        if matches!(classify(bytes), FrameKind::Control | FrameKind::Cookie)
            && !self.output.take(bytes.len(), now)
        {
            return Err(Error::Rpc(RpcFailure::PeeringOutputRateLimited));
        }
        self.check_peering_transport(trust, endpoint.address)?;
        if self.send_udp_frame(
            endpoint.socket,
            Some(trust.remote().1),
            endpoint.address,
            payload,
        )? != bytes.len()
        {
            return Err(Error::Transport(bee_core::TransportError::PartialDatagram));
        }
        self.stats.udp_sent_frames += 1;
        self.telemetry.tx(endpoint.kind(), bytes.len(), true);
        Ok(())
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn refresh_gateway_candidates(
        &mut self,
        context: PeerContextId,
        addresses: Vec<SocketAddr>,
        now: u64,
    ) {
        let key = context.bytes();
        let remote = if let Some(peer) = self.peering.peers.get(&key) {
            if !peer.config.endpoints.is_empty() {
                return;
            }
            peer.config.trust.remote().1
        } else if let Some(link) = self.peering.dynamic_links.get(&key) {
            if !link.endpoints.is_empty() || link.route.is_none() {
                return;
            }
            link.id.remote_node
        } else {
            return;
        };
        let answered = !addresses.is_empty();
        let mut candidates = Vec::new();
        for address in addresses {
            if !candidates.contains(&address)
                && self.gateway_candidate_available(key, address)
                && self.peering_endpoint(address).is_ok()
                && self
                    .native_io
                    .transport_policy()
                    .check_peer(bee_core::native::Protocol::Udp, remote, address)
                    .is_ok()
            {
                candidates.push(address);
                if candidates.len() == crate::MAX_BIND_ADDRESSES {
                    break;
                }
            }
        }
        let state = match candidates.len() {
            0 if answered => GatewayDns::Filtered,
            0 => GatewayDns::Unavailable,
            candidates => GatewayDns::Ready { candidates },
        };
        self.peering.gateway_dns.insert(context, state);
        // 系统解析器可轮换返回顺序，不能每次刷新都从同一地址重新拨号。
        candidates.sort_unstable();
        if let Some(link) = self.peering.dynamic_links.get_mut(&key) {
            link.refresh_dns(candidates, now);
            return;
        }
        let peer = self
            .peering
            .peers
            .get_mut(&key)
            .expect("registered gateway");
        if candidates != peer.dns_candidates {
            if !candidates.is_empty()
                && peer
                    .active
                    .as_ref()
                    .is_some_and(|ch| !candidates.contains(&ch.endpoint.address))
            {
                peer.rebind_pending = true;
            }
            peer.dns_candidates = candidates;
            peer.endpoint_cursor = 0;
            peer.next_dial = now;
        }
    }

    fn gateway_candidate_available(&self, context: [u8; 32], address: SocketAddr) -> bool {
        self.accept_peering_candidate(context, address)
            && self
                .peering
                .endpoints
                .get(&address)
                .is_none_or(|owner| *owner == context)
            && !self.peering.peers.iter().any(|(key, peer)| {
                *key != context
                    && peer
                        .attempt
                        .as_ref()
                        .is_some_and(|a| a.endpoint.address == address)
            })
            && !self
                .transports
                .neighbors
                .values()
                .any(|neighbor| neighbor.configured.contains(&address))
    }

    fn accept_peering_candidate(&self, context: [u8; 32], address: SocketAddr) -> bool {
        if address.ip().to_canonical() != address.ip()
            || !bee_core::transport::is_unicast_target(address)
            || self.tuple_owner(address).is_some()
            || self
                .transports
                .sockets
                .iter()
                .any(|s| s.local_addr().ok() == Some(address))
            || self
                .transports
                .neighbors
                .values()
                .any(|n| n.endpoints.contains(&address))
            || self
                .peering
                .dynamic_endpoints(Some(context))
                .any(|other| other == address)
        {
            return false;
        }
        // 未认证的候选地址不能触发宿主路由冲突锁定。
        #[cfg(target_os = "linux")]
        if self
            .native_io
            .host_guard
            .as_ref()
            .is_some_and(|guard| guard.covers(address.ip()))
            || self
                .peering
                .routes
                .iter()
                .chain(self.configured_dynamic_routes().map(|(_, route)| route))
                .any(|route| {
                    route
                        .export_prefixes
                        .iter()
                        .chain(&route.import_prefixes)
                        .any(|prefix| prefix.contains(address.ip()))
                })
        {
            return false;
        }
        true
    }

    pub(crate) fn peering_datagram(
        &mut self,
        arrival: Endpoint,
        local: SocketAddr,
        kind: &FrameKind,
        bytes: &[u8],
        (wall, now): (u64, u64),
    ) -> Option<Result<()>> {
        if *kind == FrameKind::Pmtu && !arrival.tcp {
            return self.peering_probe(arrival, local, bytes, wall, now);
        }
        // 冷启动只借用 Binding 请求的线格式，不回复，也不参与 STUN 事务或地址学习。
        if !arrival.tcp
            && bee_wire::stun::is_binding_request(bytes)
            && self.peering.dynamic_punch_source(arrival.address)
        {
            return Some(Ok(()));
        }
        // 专用跨网帧无论校验结果如何都不得回落到成员协议。
        if *kind == FrameKind::Control
            && bytes.starts_with(b"CTRL")
            && bytes.get(5) == Some(&bee_wire::control::CROSS_LINK_CODE)
        {
            #[cfg(target_os = "linux")]
            return Some(self.receive_dynamic_cross_link(arrival, local, bytes, wall, now));
            #[cfg(not(target_os = "linux"))]
            return Some(Err(Error::Rpc(RpcFailure::PeeringIngressForbidden)));
        }
        // READY 和保活与成员、静态会话共用类型码，按签名信封内的上下文分流。
        let control_key = (*kind == FrameKind::Control && bytes.starts_with(b"CTRL"))
            .then(|| bytes.get(bee_wire::envelope::HEADER_LEN..bee_wire::envelope::HEADER_LEN + 32))
            .flatten();
        let dynamic_control = matches!(bytes.get(5), Some(0x02 | 0x04 | 0x05))
            && control_key.is_some_and(|key| {
                self.peering.dynamic_links.contains_key(key)
                    && !self.peering.peers.contains_key(key)
            });
        // 损坏的 Signal 和 Admit 也不能回落到成员协议。
        if dynamic_control
            || (*kind == FrameKind::Control
                && bytes.starts_with(b"CTRL")
                && matches!(bytes.get(5), Some(0x18 | 0x19)))
        {
            let result = self.receive_dynamic_peering(arrival, local, bytes, wall, now);
            if let (Some(key), Err(error)) = (control_key, &result) {
                self.peering.record_dynamic_rejection(key, error);
            }
            return Some(result);
        }
        if *kind == FrameKind::Data
            && let Ok((_, label)) = bee_wire::hop_fields(bytes)
            && let Ok(binding) = self.path_runtime.paths.labels.get(label)
            && let SessionScope::Dynamic(link) = binding.scope
        {
            return Some(self.dynamic_peering_data(
                link,
                label,
                arrival,
                local,
                bytes,
                (wall, now),
            ));
        }
        if self.peering.peers.is_empty() {
            return None;
        }
        let endpoint_context = (!arrival.tcp)
            .then(|| self.peering.endpoints.get(&arrival.address).copied())
            .flatten();
        let control_context = control_key.and_then(|key| {
            self.peering
                .peers
                .get_key_value(key)
                .map(|(context, _)| *context)
        });
        // Retry 不含上下文，只按正在发起的握手和完整来源匹配，不能提前登记 DATA 地址。
        let cookie_context = if *kind == FrameKind::Cookie && endpoint_context.is_none() {
            let retry = bee_wire::cookie::Retry::decode(bytes).ok()?;
            self.peering.peers.iter().find_map(|(key, peer)| {
                peer.attempt
                    .as_ref()
                    .filter(|a| a.initiator && a.endpoint == arrival && a.id == retry.handshake)
                    .map(|_| *key)
            })
        } else {
            None
        };
        let context = control_context.or(endpoint_context).or(cookie_context)?;
        Some((|| {
            if arrival.tcp
                || (*kind != FrameKind::Data && bytes.len() > UDP_MAX)
                || (*kind == FrameKind::Control && control_context != Some(context))
                || (endpoint_context != Some(context)
                    && (endpoint_context.is_some()
                        || !self.peering.peers[&context].config.endpoints.is_empty()
                        || (*kind != FrameKind::Control && cookie_context.is_none())
                        || !self.accept_peering_candidate(context, arrival.address)))
            {
                return Err(Error::Rpc(RpcFailure::PeeringIngressForbidden));
            }
            self.live_local_peering(wall, now)?;
            self.with_peering(context, |node, peer| {
                #[cfg(target_os = "linux")]
                node.native_io.check_ingress(
                    local,
                    arrival.address,
                    Some(peer.config.trust.remote().1),
                    Some(arrival.kind()),
                )?;
                #[cfg(not(target_os = "linux"))]
                let _ = local;
                node.check_peering_transport(&peer.config.trust, arrival.address)?;
                node.expire_peering(peer, wall, now);
                match kind {
                    FrameKind::Control => node.peering_control(peer, arrival, bytes, (wall, now)),
                    FrameKind::Cookie => node.peering_cookie(peer, arrival, bytes, wall, now),
                    FrameKind::Data => node.peering_data(peer, arrival, bytes, now),
                    _ => Err(Error::Rpc(RpcFailure::PeeringIngressForbidden)),
                }
            })
        })())
    }

    fn peering_control(
        &mut self,
        peer: &mut Peer,
        endpoint: Endpoint,
        bytes: &[u8],
        (wall, now): (u64, u64),
    ) -> Result<()> {
        let parsed = SignedFrame::decode(bytes, UDP_MAX)?;
        let payload = Payload::decode_peering(parsed.header.message_type, parsed.payload)?;
        if matches!(payload, Payload::Probe { .. } | Payload::ProbeAck { .. }) {
            return self.peering_keepalive_control(peer, endpoint, bytes, &parsed, wall, now);
        }
        let (id, step) = match &payload {
            Payload::Signal { id, step, .. } => (*id, *step),
            Payload::PeeringReady { id, .. } => (*id, 4),
            _ => unreachable!("peering payload types"),
        };
        if id == [0; 16]
            || parsed.network != &peer.config.trust.context().bytes()
            || parsed.recipient != &self.id()
            || parsed.header.hop_limit != 1
            || bee_core::identity::node_id(parsed.origin_public) != peer.config.trust.remote().1
        {
            return Err(Error::Invalid("BAD_PEERING_CONTROL"));
        }
        if let Some(last) = &peer.last
            && parsed.sequence <= last.sequence
        {
            if last.bytes == bytes
                && last.endpoint == endpoint
                && last.id == id
                && parsed.expires > wall
            {
                if peer.attempt.as_ref().is_some_and(|a| a.id == id) {
                    return self.flush_peering(peer, wall, now);
                }
                if let Some(channel) = peer.active.as_ref().filter(|c| c.id == id)
                    && let Some(confirm) = &channel.confirm
                {
                    return self.peering_send(
                        &peer.config.trust,
                        endpoint,
                        UdpPayload::Metered(confirm),
                        now,
                    );
                }
                return Ok(());
            }
            return Err(Error::Rpc(RpcFailure::PeeringControlReplay));
        }
        if step == 1 {
            let Payload::Signal { cookie, noise, .. } = &payload else {
                unreachable!()
            };
            if peer
                .attempt
                .as_ref()
                .is_some_and(|attempt| !attempt.initiator || peer.config.trust.prefers_initiation())
                || noise.len() != 32
                || noise.iter().all(|&b| b == 0)
            {
                return Err(Error::Invalid("PEERING_UNEXPECTED_SIGNAL"));
            }
            self.stats.unverified_input_bytes += bytes.len() as u64;
            if *cookie == [0; 16] {
                self.admission
                    .retry(endpoint.address.ip(), now, &self.limits)?;
                let retry = self
                    .session_engine
                    .cookies()
                    .retry(*parsed.network, endpoint.address, id, wall)?
                    .encode()?;
                if retry.len() > bytes.len() {
                    return Err(Error::Transport(
                        bee_core::TransportError::AmplificationLimited,
                    ));
                }
                self.peering_send(
                    &peer.config.trust,
                    endpoint,
                    UdpPayload::Metered(&retry),
                    now,
                )?;
                self.stats.cookie_retries_sent += 1;
                self.stats.unverified_response_bytes += retry.len() as u64;
                return Ok(());
            }
            if !self.session_engine.cookies().verify(
                *parsed.network,
                endpoint.address,
                id,
                cookie,
                wall,
            ) {
                return Err(Error::Invalid("COOKIE_INVALID"));
            }
            self.stats.cookies_validated += 1;
            self.peering_handshake_capacity()?;
        } else {
            let attempt = peer
                .attempt
                .as_ref()
                .filter(|a| a.id == id && a.endpoint == endpoint)
                .ok_or(Error::Rpc(RpcFailure::UnknownPeeringHandshake))?;
            let expected = match &attempt.phase {
                Phase::Noise(_) => {
                    if attempt.initiator {
                        2
                    } else {
                        3
                    }
                }
                Phase::Ready(_) => 4,
            };
            if step != expected {
                return Err(Error::Invalid("PEERING_UNEXPECTED_SIGNAL"));
            }
        }
        self.admission.signature(now)?;
        self.stats.signature_checks += 1;
        let pending_ticket = peer.attempt.as_ref().and_then(|a| match &a.phase {
            Phase::Noise(phase) => phase.ticket.as_ref(),
            Phase::Ready(channel) => Some(&channel.ticket),
        });
        let control = peer
            .config
            .trust
            .decode_control(bytes, pending_ticket, wall)?;
        if step < 4 {
            self.admission.handshake(now)?;
        }
        // 同时发起时，先验证 cookie、签名和票据，再放弃本机的握手。
        if step == 1
            && let Some(old) = peer.attempt.take()
            && let Phase::Ready(ch) = old.phase
        {
            self.retire_peering_channel(peer.config.trust.context(), &ch, now);
        }
        self.advance_peering(peer, (endpoint, id), control, (wall, now))?;
        peer.last = Some(Accepted {
            sequence: parsed.sequence,
            id,
            endpoint,
            bytes: bytes.to_vec(),
        });
        self.flush_peering(peer, wall, now)
    }

    fn peering_keepalive_control(
        &mut self,
        peer: &mut Peer,
        endpoint: Endpoint,
        bytes: &[u8],
        parsed: &SignedFrame<'_>,
        wall: u64,
        now: u64,
    ) -> Result<()> {
        let revision = self.live_local_peering(wall, now)?.0.claims.revision;
        let channel = peer
            .active
            .as_ref()
            .filter(|ch| {
                ch.endpoint == endpoint && ch.live(&peer.config.trust, revision, wall, now)
            })
            .ok_or(Error::Rpc(RpcFailure::PeeringNotReady))?;
        if parsed.network != &peer.config.trust.context().bytes()
            || parsed.recipient != &self.id()
            || parsed.header.hop_limit != 1
            || bee_core::identity::node_id(parsed.origin_public) != peer.config.trust.remote().1
        {
            return Err(Error::Invalid("BAD_PEERING_KEEPALIVE"));
        }
        self.admission.signature(now)?;
        self.stats.signature_checks += 1;
        let control = peer
            .config
            .trust
            .decode_control(bytes, Some(&channel.ticket), wall)?;
        let channel = peer.active.as_mut().expect("已检查活动会话");
        let reply = channel.keepalive.receive(
            control.payload(),
            channel.id,
            endpoint,
            parsed.sequence,
            now,
        )?;
        if reply.is_none() {
            peer.control.keepalive_acked += 1;
        }
        if let Some(reply) = reply {
            let output =
                self.signer
                    .encode_peering(&self.identity, &peer.config.trust, &reply, wall)?;
            self.peering_send(
                &peer.config.trust,
                endpoint,
                UdpPayload::Metered(&output),
                now,
            )?;
        }
        Ok(())
    }

    fn send_peering_keepalive(&mut self, peer: &mut Peer, wall: u64, now: u64) -> Result<()> {
        let Some(channel) = peer.active.as_mut().filter(|ch| now >= ch.keepalive.next) else {
            return Ok(());
        };
        channel.keepalive.next = now.saturating_add(RETRY_MS);
        let payload = Keepalive::probe(channel.id, false)?;
        let endpoint = channel.endpoint;
        let output =
            self.signer
                .encode_peering(&self.identity, &peer.config.trust, &payload, wall)?;
        self.peering_send(
            &peer.config.trust,
            endpoint,
            UdpPayload::Metered(&output),
            now,
        )?;
        let channel = peer.active.as_mut().expect("发送期间会话保持不变");
        channel.keepalive.next = now.saturating_add(KEEPALIVE_INTERVAL_MS);
        channel.keepalive.sent(payload, KEEPALIVE_INTERVAL_MS);
        peer.control.keepalive_sent += 1;
        Ok(())
    }

    fn advance_peering(
        &mut self,
        peer: &mut Peer,
        (endpoint, id): (Endpoint, PathId),
        control: VerifiedPeeringControl,
        (wall, now): (u64, u64),
    ) -> Result<()> {
        let (own_ticket, own_deadline) = self.live_local_peering(wall, now)?;
        let local_revision = own_ticket.claims.revision;
        let trust = &mut peer.config.trust;
        match *control.payload() {
            Payload::Signal { step: 1, .. } => {
                let ticket = control.ticket().clone();
                let mut state = PeeringHandshake::new(&self.identity, trust, false, id, wall)?;
                state.read(control, trust, wall)?;
                trust.observe_ticket(ticket.clone())?;
                peer.tickets.save(trust)?;
                let reply = Payload::Signal {
                    mode: SessionMode::Peering,
                    id,
                    step: 2,
                    cookie: [0; 16],
                    noise: state.write()?,
                    ticket: Some(own_ticket.encode()?),
                };
                let output = self
                    .signer
                    .encode_peering(&self.identity, trust, &reply, wall)?;
                peer.attempt = Some(Attempt {
                    initiator: false,
                    id,
                    endpoint,
                    deadline: now.saturating_add(HALF_OPEN_TTL_MS),
                    local_revision,
                    next_send: now,
                    output,
                    phase: Phase::Noise(Box::new(NoisePhase {
                        state,
                        ticket: Some(ticket),
                        initial: None,
                        retries: 0,
                    })),
                });
                self.stats.noise_started += 1;
            }
            Payload::Signal { step, .. } => {
                let ticket = control.ticket().clone();
                let mut attempt = peer.attempt.take().expect("checked handshake");
                let Phase::Noise(phase) = attempt.phase else {
                    unreachable!()
                };
                let mut state = phase.state;
                state.read(control, trust, wall)?;
                let noise = if step == 2 {
                    Some(state.write()?)
                } else {
                    None
                };
                let keys = state.finish(trust, wall, now)?;
                peer.tickets.save(trust)?;
                // 同一上下文至多占用两代会话，准备下一代前释放旧接收窗口。
                if let Some(old) = peer.retiring.take() {
                    self.retire_peering_channel(trust.context(), &old, now);
                }
                if self.session_engine.session_count()
                    + self.peering.sessions()
                    + usize::from(peer.active.is_some())
                    >= self.limits.sessions
                    || self.path_runtime.paths.labels.occupied() >= self.limits.labels
                {
                    return Err(Error::Rpc(RpcFailure::PeeringSessionResourceLimited));
                }
                let lease = keys
                    .gateway
                    .deadline()
                    .min(own_deadline)
                    .min(now.saturating_add(REKEY_SECS * 1000));
                let binding = Binding::pending_peering(
                    trust.context(),
                    id,
                    trust.remote().1,
                    keys.data.epoch,
                    keys.hop.receive.epoch(),
                    lease,
                );
                let labels = &mut self.path_runtime.paths.labels;
                let local_label = labels.allocate(binding)?;
                let previous_epoch = peer
                    .active
                    .as_ref()
                    .filter(|old| {
                        !peer.rebind_pending
                            && old.endpoint == endpoint
                            && old.ticket == ticket
                            && old.live(trust, local_revision, wall, now)
                    })
                    .map(|old| old.keys.data.epoch);
                let ch = Channel {
                    previous_epoch,
                    continuity: keys.data.epoch,
                    endpoint,
                    id,
                    local_label,
                    local_revision,
                    local_fragmentation: true,
                    remote_ready: None,
                    ticket,
                    keys,
                    lease,
                    confirm: None,
                    keepalive: Keepalive::new(now),
                };
                let reply = noise.map_or_else(
                    || ch.ready(ch.local_fragmentation),
                    |noise| Payload::Signal {
                        mode: SessionMode::Peering,
                        id,
                        step: 3,
                        cookie: [0; 16],
                        noise,
                        ticket: None,
                    },
                );
                let setup = labels
                    .authenticate(local_label, Arc::clone(&ch.keys.hop.receive))
                    .and_then(|()| {
                        self.signer
                            .encode_peering(&self.identity, trust, &reply, wall)
                    });
                attempt.output = match setup {
                    Ok(output) => output,
                    Err(error) => {
                        labels.revoke_ms(local_label, now)?;
                        return Err(error);
                    }
                };
                attempt.phase = Phase::Ready(Box::new(ch));
                peer.attempt = Some(attempt);
            }
            Payload::PeeringReady { fragmentation, .. } => {
                let attempt = peer.attempt.as_mut().expect("checked handshake");
                let Phase::Ready(ch) = &mut attempt.phase else {
                    unreachable!()
                };
                let remote =
                    RemoteReady::verify(control.payload(), ch.id, &ch.keys.data, ch.remote_ready)?;
                if !ch.live(trust, local_revision, wall, now)
                    || (!attempt.initiator && fragmentation && !ch.local_fragmentation)
                {
                    return Err(Error::Invalid("BAD_PEERING_READY"));
                }
                if ch.remote_ready.is_none() {
                    let negotiated = ch.local_fragmentation && fragmentation;
                    if attempt.initiator {
                        attempt.output = self.signer.encode_peering(
                            &self.identity,
                            trust,
                            &ch.ready(negotiated),
                            wall,
                        )?;
                    } else {
                        attempt.output.clear();
                    }
                    ch.keys.data.negotiate_fragmentation(negotiated)?;
                    ch.remote_ready = Some(remote);
                }
            }
            _ => return Err(Error::Invalid("BAD_PEERING_CONTROL")),
        }
        Ok(())
    }

    fn flush_peering(&mut self, peer: &mut Peer, wall: u64, now: u64) -> Result<()> {
        let local_revision = self.live_local_peering(wall, now)?.0.claims.revision;
        let Some(attempt) = peer.attempt.as_mut() else {
            return Ok(());
        };
        let trust = &peer.config.trust;
        attempt.next_send = now.saturating_add(RETRY_MS);
        if attempt.initiator
            && peer.config.endpoints.is_empty()
            && !self.gateway_candidate_available(trust.context().bytes(), attempt.endpoint.address)
        {
            return Err(Error::Rpc(RpcFailure::PeeringEndpointCollision));
        }
        if !attempt.output.is_empty() {
            self.peering_send(
                trust,
                attempt.endpoint,
                UdpPayload::Metered(&attempt.output),
                now,
            )?;
        }
        if let Phase::Ready(ch) = &attempt.phase
            && ch.remote_ready.is_some()
            && ch.live(trust, local_revision, wall, now)
        {
            self.path_runtime
                .paths
                .labels
                .activate_ms(ch.local_label, ch.id, 1, now)?;
            let attempt = peer.attempt.take().expect("checked attempt");
            let Phase::Ready(mut ch) = attempt.phase else {
                unreachable!()
            };
            ch.confirm = attempt.initiator.then_some(attempt.output);
            ch.keepalive.next = now;
            ch.keepalive.deadline = now.saturating_add(KEEPALIVE_TIMEOUT_MS);
            #[cfg(target_os = "linux")]
            {
                peer.last_rejection = None;
                crate::service::output::emit_level("info", || {
                    crate::service::NodeEvent::PeeringHandshakeEstablished {
                        context: crate::management_rpc::hex(&trust.context().bytes()),
                        remote_gateway: crate::management_rpc::hex(&trust.remote().1),
                        role: if attempt.initiator {
                            "initiator"
                        } else {
                            "responder"
                        },
                    }
                });
            }
            // 只有双方签名的 READY 指向同一仍有效的旧会话，才沿用连接跟踪。
            if let Some(mut old) = peer.active.take() {
                if !peer.rebind_pending
                    && old.live(trust, local_revision, wall, now)
                    && ch.previous_epoch == Some(old.keys.data.epoch)
                    && ch
                        .remote_ready
                        .is_some_and(|r| r.previous_epoch == ch.previous_epoch)
                {
                    ch.continuity = old.continuity;
                    peer.control.continuous_rekeys += 1;
                    old.lease = old.lease.min(now.saturating_add(HALF_OPEN_TTL_MS));
                    peer.retiring = Some(Box::new(old));
                } else {
                    self.retire_peering_channel(trust.context(), &old, now);
                }
            }
            peer.rebind_pending = false;
            peer.active = Some(*ch);
            self.peering.schedule_initial_mtu_probe(now);
            peer.control.sessions_established += 1;
        }
        Ok(())
    }

    fn peering_cookie(
        &mut self,
        peer: &mut Peer,
        endpoint: Endpoint,
        bytes: &[u8],
        wall: u64,
        now: u64,
    ) -> Result<()> {
        let retry = bee_wire::cookie::Retry::decode(bytes)?;
        let attempt = peer
            .attempt
            .as_mut()
            .filter(|a| a.id == retry.handshake && a.endpoint == endpoint)
            .ok_or(Error::Rpc(RpcFailure::UnknownPeeringHandshake))?;
        let Phase::Noise(phase) = &mut attempt.phase else {
            return Err(Error::Invalid("UNSOLICITED_PEERING_COOKIE"));
        };
        let Some(payload @ Payload::Signal { .. }) = &mut phase.initial else {
            return Err(Error::Invalid("UNSOLICITED_PEERING_COOKIE"));
        };
        let bucket = wall / 10;
        let issued = u64::from(retry.bucket);
        if phase.retries >= 2
            || retry.cookie == [0; 16]
            || (issued != bucket && issued + 1 != bucket)
        {
            return Err(Error::Invalid("BAD_PEERING_COOKIE_RETRY"));
        }
        let Payload::Signal { cookie, .. } = payload else {
            unreachable!()
        };
        *cookie = retry.cookie;
        attempt.output =
            self.signer
                .encode_peering(&self.identity, &peer.config.trust, payload, wall)?;
        phase.retries += 1;
        self.flush_peering(peer, wall, now)
    }

    fn peering_data(
        &mut self,
        peer: &mut Peer,
        endpoint: Endpoint,
        bytes: &[u8],
        now: u64,
    ) -> Result<()> {
        if bytes.len() > bee_wire::DATA_FRAME_MAX {
            return Err(bee_core::DecodeError::OutOfRange {
                field: "peering datagram length",
                actual: bytes.len() as u64,
            }
            .into());
        }
        let active = peer
            .active
            .as_mut()
            .filter(|c| c.endpoint == endpoint)
            .ok_or(Error::Rpc(RpcFailure::PeeringIngressNotAuthenticated))?;
        let ch = if let Some(old) = peer.retiring.as_deref_mut()
            && old.endpoint == endpoint
            && bee_wire::hop_fields(bytes)?.1 == old.local_label
        {
            old
        } else {
            active
        };
        if self.inbox.len() + self.peering.inbox.len() >= self.limits.inbox {
            return Err(Error::Transport(bee_core::TransportError::InboxLimited));
        }
        let trust = &peer.config.trust;
        let (source, epoch, len) = self.path_runtime.paths.labels.receive_peering(
            &ch.keys.gateway,
            ch.local_label,
            bytes,
            now,
        )?;
        if epoch != ch.keys.data.epoch {
            return Err(Error::Rpc(RpcFailure::PeeringEpochMismatch));
        }
        // 和成员路径一样，按 Hop/Label 校验通过的 DATA 帧计数，包含每个分片。
        peer.traffic.rx_frames += 1;
        peer.traffic.rx_bytes += bytes.len() as u64;
        let scope = SessionScope::Peering(trust.context());
        let Some(payload) = peer.traffic.receive_packet(
            &mut self.reassembler,
            scope,
            source,
            epoch,
            ch.keys.data.decrypt_e2e(&bytes[..len])?,
            now,
        )?
        else {
            return Ok(());
        };
        let PeerPayload::Packet(packet) = payload else {
            return Err(Error::Rpc(RpcFailure::PeeringRelayDenied));
        };
        self.telemetry.rx(endpoint.kind(), bytes.len());
        self.peering.inbox.push_back(Received {
            scope,
            socket: endpoint.socket,
            ingress: source,
            peer: source,
            epoch,
            packet,
        });
        self.stats.delivered += 1;
        Ok(())
    }

    fn peering_handshake_capacity(&self) -> Result<()> {
        if self.session_engine.handshakes.len() + self.peering.handshakes()
            >= self.limits.handshakes
        {
            return Err(Error::Rpc(RpcFailure::PeeringHandshakeResourceLimited));
        }
        Ok(())
    }

    fn retire_peering_channel(&mut self, context: PeerContextId, channel: &Channel, now: u64) {
        self.retire_peering_epoch(
            SessionScope::Peering(context),
            channel.keys.gateway.peer(),
            channel.keys.data.epoch,
            channel.local_label,
            now,
        );
    }

    fn retire_peering_epoch(
        &mut self,
        scope: SessionScope,
        peer: NodeId,
        epoch: EpochId,
        label: u16,
        now: u64,
    ) {
        let _ = self.path_runtime.paths.labels.revoke_ms(label, now);
        self.reassembler.remove_epoch(scope, peer, epoch);
        self.peering
            .inbox
            .retain(|p| p.scope != scope || p.epoch != epoch);
    }

    fn expire_peering(&mut self, peer: &mut Peer, wall: u64, now: u64) {
        #[cfg(target_os = "linux")]
        if peer
            .attempt
            .as_ref()
            .is_some_and(|attempt| attempt.deadline <= now)
        {
            crate::service::output::emit_level("warn", || {
                crate::service::NodeEvent::PeeringHandshakeFailed {
                    context: crate::management_rpc::hex(&peer.config.trust.context().bytes()),
                    reason: "PEERING_HANDSHAKE_TIMEOUT".to_owned(),
                }
            });
        }
        #[cfg(target_os = "linux")]
        if peer
            .attempt
            .as_ref()
            .is_some_and(|attempt| attempt.deadline <= now)
        {
            peer.last_rejection
                .get_or_insert_with(|| "PEERING_HANDSHAKE_TIMEOUT".to_string());
        }
        let trust = &peer.config.trust;
        let revision = self
            .live_local_peering(wall, now)
            .ok()
            .map(|(ticket, _)| ticket.claims.revision);
        if peer.attempt.as_ref().is_some_and(|a| {
            revision != Some(a.local_revision)
                || a.deadline <= now
                || match &a.phase {
                    Phase::Noise(phase) => phase
                        .ticket
                        .as_ref()
                        .is_some_and(|t| !trust.keeps_ticket(t, wall)),
                    Phase::Ready(ch) => !ch.live(trust, a.local_revision, wall, now),
                }
        }) && let Some(Attempt {
            phase: Phase::Ready(ch),
            ..
        }) = peer.attempt.take()
        {
            self.retire_peering_channel(trust.context(), &ch, now);
        }
        if peer
            .active
            .as_ref()
            .is_some_and(|ch| now >= ch.keepalive.deadline)
            && let Some(ch) = peer.active.take()
        {
            #[cfg(target_os = "linux")]
            {
                let missed_count = ch.keepalive.pending.len();
                if missed_count >= 3 && missed_count.is_multiple_of(3) {
                    crate::service::output::emit_level("debug", || {
                        crate::service::NodeEvent::PeeringKeepaliveMissed {
                            context: crate::management_rpc::hex(&trust.context().bytes()),
                            missed_count,
                        }
                    });
                }
                crate::service::output::emit_level("warn", || {
                    crate::service::NodeEvent::PeeringSessionRevoked {
                        context: crate::management_rpc::hex(&trust.context().bytes()),
                        reason: "PEERING_KEEPALIVE_TIMEOUT",
                        idle_secs: Some(
                            now.saturating_sub(
                                ch.keepalive.deadline.saturating_sub(KEEPALIVE_TIMEOUT_MS),
                            ) / 1000,
                        ),
                    }
                });
            }
            self.retire_peering_channel(trust.context(), &ch, now);
            peer.next_dial = now;
            #[cfg(target_os = "linux")]
            {
                peer.last_rejection = Some("PEERING_KEEPALIVE_TIMEOUT".to_string());
            }
        }
        if peer
            .active
            .as_ref()
            .is_some_and(|ch| revision.is_none_or(|revision| !ch.live(trust, revision, wall, now)))
            && let Some(ch) = peer.active.take()
        {
            self.retire_peering_channel(trust.context(), &ch, now);
        }
        if peer.retiring.as_ref().is_some_and(|old| {
            peer.active.is_none() || revision.is_none_or(|r| !old.live(trust, r, wall, now))
        }) && let Some(old) = peer.retiring.take()
        {
            self.retire_peering_channel(trust.context(), &old, now);
        }
    }

    pub(crate) fn close_peering(&mut self, now: u64) {
        let state = std::mem::take(&mut self.peering);
        for link in state.dynamic_links.into_values() {
            self.close_dynamic_link(link, now);
        }
        for peer in state.peers.into_values() {
            let context = peer.config.trust.context();
            if let Some(active) = peer.active {
                self.retire_peering_channel(context, &active, now);
            }
            if let Some(old) = peer.retiring {
                self.retire_peering_channel(context, &old, now);
            }
            if let Some(Attempt {
                phase: Phase::Ready(staged),
                ..
            }) = peer.attempt
            {
                self.retire_peering_channel(context, &staged, now);
            }
        }
    }

    pub(crate) fn peering_tick(&mut self, wall: u64, now: u64) {
        let contexts: Vec<_> = self.peering.peers.keys().copied().collect();
        for context in contexts {
            let result = self.with_peering(context, |node, peer| {
                node.expire_peering(peer, wall, now);
                if node.live_local_peering(wall, now).is_err() {
                    return Ok(());
                }
                node.send_peering_keepalive(peer, wall, now)?;
                if let Some(attempt) = &peer.attempt {
                    return if attempt.next_send <= now {
                        node.flush_peering(peer, wall, now)
                    } else {
                        Ok(())
                    };
                }
                let endpoints = if peer.config.endpoints.is_empty() {
                    &peer.dns_candidates
                } else {
                    &peer.config.endpoints
                };
                if endpoints.is_empty()
                    || now < peer.next_dial
                    || peer.active.as_ref().is_some_and(|ch| {
                        !peer.rebind_pending
                            && ch.lease > now.saturating_add(HALF_OPEN_TTL_MS)
                            && !ch.keys.data.needs_rekey(now / 1000)
                    })
                {
                    return Ok(());
                }
                peer.next_dial = now.saturating_add(HALF_OPEN_TTL_MS);
                node.peering_handshake_capacity()?;
                node.admission.handshake(now)?;
                let address = endpoints[peer.endpoint_cursor];
                peer.endpoint_cursor = (peer.endpoint_cursor + 1) % endpoints.len();
                if peer.config.endpoints.is_empty()
                    && !node.gateway_candidate_available(context, address)
                {
                    return Err(Error::Rpc(RpcFailure::PeeringEndpointCollision));
                }
                let endpoint = node.peering_endpoint(address)?;
                let trust = &peer.config.trust;
                let id = bee_core::random()?;
                let mut state = PeeringHandshake::new(&node.identity, trust, true, id, wall)?;
                let (ticket, _) = node.live_local_peering(wall, now)?;
                let local_revision = ticket.claims.revision;
                let payload = Payload::Signal {
                    mode: SessionMode::Peering,
                    id,
                    step: 1,
                    cookie: [0; 16],
                    noise: state.write()?,
                    ticket: Some(ticket.encode()?),
                };
                let output = node
                    .signer
                    .encode_peering(&node.identity, trust, &payload, wall)?;
                peer.attempt = Some(Attempt {
                    initiator: true,
                    id,
                    endpoint,
                    deadline: now.saturating_add(HALF_OPEN_TTL_MS),
                    local_revision,
                    next_send: now,
                    output,
                    phase: Phase::Noise(Box::new(NoisePhase {
                        state,
                        ticket: None,
                        initial: Some(payload),
                        retries: 0,
                    })),
                });
                node.stats.noise_started += 1;
                #[cfg(target_os = "linux")]
                crate::service::output::emit_level("info", || {
                    let (remote_network, remote_gateway) = trust.remote();
                    crate::service::NodeEvent::PeeringHandshakeStarted {
                        context: crate::management_rpc::hex(&trust.context().bytes()),
                        remote_network: crate::management_rpc::hex(&remote_network),
                        remote_gateway: crate::management_rpc::hex(&remote_gateway),
                        endpoint: endpoint.address.to_string(),
                    }
                });
                node.flush_peering(peer, wall, now)
            });
            if let Err(error) = result {
                self.record_drop(error);
            }
        }
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use crate::test_support::TempDir;
    use bee_core::{
        SessionError,
        control::Envelope,
        identity::Identity,
        management::{PeeringObservationKey, peering_content_digest},
        membership::TicketClaims,
        peering::ExportDeclaration,
        routing::CidrPrefix,
    };
    use bee_wire::DataHeader;

    pub(super) const WALL: u64 = 10_000;

    pub(super) fn bind_member(
        dir: &Path,
        identity: Identity,
        ticket: &Ticket,
        root: [u8; 32],
        name: &str,
    ) -> Node {
        let sequence_file = dir.join(name);
        let initialize = !sequence_file.with_extension("management").exists();
        let mut node = Node::bind_member(
            identity,
            crate::enrollment::Config {
                ticket: ticket.clone(),
                authorities: vec![root],
                management: bee_local_config::management_store::Config {
                    state_file: sequence_file.with_extension("management"),
                    governance_public: root,
                    realm: [1; 16].try_into().unwrap(),
                    epoch: 1,
                    initialize,
                },
                sequence_file,
            },
            &["127.0.0.1:0".parse().unwrap()],
            crate::Limits::default(),
            WALL,
            0,
        )
        .unwrap();
        if !node.management_state().unwrap().claims().is_empty() {
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
            loop {
                node.management_tick(WALL, bee_core::ipam::OBSERVE_MS)
                    .unwrap();
                if node
                    .address_view()
                    .is_some_and(|view| !view.entries.is_empty())
                {
                    break;
                }
                assert!(std::time::Instant::now() < deadline);
                std::thread::yield_now();
            }
        }
        node
    }

    fn setup(dir: &Path) -> ([Node; 2], PeerContextId, Identity, Ticket) {
        setup_with_roots(
            dir,
            Identity::generate().unwrap(),
            Identity::generate().unwrap(),
            None,
        )
    }

    pub(super) fn observation_key(d: &ExportDeclaration) -> PeeringObservationKey {
        PeeringObservationKey {
            publisher: d.publisher,
            recipient: d.recipient,
            direction: d.direction,
            scope: [3; 32],
        }
    }

    pub(super) fn approve(
        dir: &Path,
        members: &[(&str, NodeId)],
        root: &Identity,
        declaration: &ExportDeclaration,
        remotes: &[NodeId],
        transit: Option<bee_core::peering::transit::TransitScope>,
    ) {
        use bee_core::management::{
            self as gov, Action, Op, OperationClaims, PERMANENT, PeeringApproval, State,
        };
        let network = declaration.recipient;
        let mut state = State::new(network, root.public(), 1).unwrap();
        let mut apply = |action| {
            let op = Op::signed(
                root,
                OperationClaims {
                    network,
                    epoch: 1,
                    author_seq: state.next_root_sequence().unwrap(),
                    issued: WALL,
                    expires: PERMANENT,
                    capability_proof: bee_core::management::OpId::NONE,
                    parents: vec![],
                },
                action,
            )
            .unwrap();
            let commit = state.prepare(op, root, WALL).unwrap();
            state.accept(commit).unwrap();
        };
        apply(Action::SetIpPool(gov::SetIpPool {
            pool: [1; 16].try_into().unwrap(),
            realm: [1; 16].try_into().unwrap(),
            address: [10, network[0], 0, 0].into(),
            prefix_len: 24,
            kind: gov::PoolKind::Member,
            lease_secs: 3600,
        }));
        for (i, &(_, node)) in members.iter().enumerate() {
            let octet = i as u8 + 1;
            apply(Action::AddMember(gov::AddMember {
                group: None,
                node,
                expires: PERMANENT,
                relay: i != 0,
                data: true,
            }));
            apply(Action::ReserveAddress(gov::ReserveAddress {
                claim: bee_core::management::AddressClaimId::new([octet; 32]).unwrap(),
                realm: [1; 16].try_into().unwrap(),
                pool: [1; 16].try_into().unwrap(),
                node,
                address: [10, network[0], 0, octet].into(),
                kind: gov::AddressClaimKind::Static,
                generation: 1,
                valid_until: PERMANENT,
            }));
            for &(_, other) in members {
                if node != other {
                    apply(Action::PutAclRule(gov::PutAclRule {
                        rule: [octet; 16].try_into().unwrap(),
                        subject: node,
                        resource: gov::node_resource(&other),
                        effect: gov::Effect::Allow,
                        valid_until: PERMANENT,
                    }));
                }
            }
        }
        if let Some(scope) = transit {
            apply(Action::PeeringApproval(
                scope
                    .approval(1, bee_core::management::OpId::NONE, true)
                    .unwrap(),
            ));
        }
        use bee_core::firewall::{Direction, FirewallRule};
        for &(_, node) in members {
            for &remote in remotes {
                let context =
                    PeerContextId::derive((network, node), (declaration.publisher, remote))
                        .unwrap();
                apply(Action::PutFirewallRule(gov::PutFirewallRule {
                    rule: FirewallRule {
                        context: context.bytes(),
                        rule: [8; 16].try_into().unwrap(),
                        priority: 10,
                        init_direction: if network == [1; 6] {
                            Direction::LocalToRemote
                        } else {
                            Direction::RemoteToLocal
                        },
                        src: CidrPrefix::new([10, 1, 0, 1].into(), 32).unwrap(),
                        dst: CidrPrefix::new([10, 2, 0, 1].into(), 32).unwrap(),
                        protocol: 6,
                        src_ports: (0, 0),
                        dst_ports: (8443, 8443),
                        icmp_type: 0,
                        icmp_code: 0,
                        effect: gov::Effect::Allow,
                        valid_until: PERMANENT,
                    },
                    expected_op: bee_core::management::OpId::NONE,
                }));
            }
        }
        apply(Action::PeeringApproval(PeeringApproval {
            import_key: observation_key(declaration).digest().unwrap(),
            generation: declaration.generation,
            version: declaration.version,
            digest: peering_content_digest(&declaration.encode().unwrap()),
            limits: peering_content_digest(&declaration.encode().unwrap()),
            expected_op: bee_core::management::OpId::NONE,
            enabled: true,
        }));
        for &(name, node) in members {
            bee_local_config::management_store::initialize_rejoin(
                &bee_local_config::management_store::Config {
                    state_file: dir.join(name).with_extension("management"),
                    governance_public: root.public(),
                    realm: [1; 16].try_into().unwrap(),
                    epoch: 1,
                    initialize: true,
                },
                network,
                node,
                state.clone(),
            )
            .unwrap();
        }
    }

    pub(super) fn setup_with_roots(
        dir: &Path,
        a_root: Identity,
        b_root: Identity,
        declarations: Option<[&ExportDeclaration; 2]>,
    ) -> ([Node; 2], PeerContextId, Identity, Ticket) {
        let a = Identity::generate().unwrap();
        let b = Identity::generate().unwrap();
        let a_id = ([1; 6], a.id());
        let b_id = ([2; 6], b.id());
        let ticket = |issuer: &Identity, network, subject| {
            Ticket::sign(
                TicketClaims {
                    network,
                    subject,
                    revision: 1,
                    not_before: WALL,
                    expires: u64::MAX,
                    relay: false,
                    data: true,
                    revoked: false,
                },
                issuer,
            )
            .unwrap()
        };
        let a_ticket = ticket(&a_root, a_id.0, a.public());
        let b_ticket = ticket(&b_root, b_id.0, b.public());
        if let Some([local, remote]) = declarations {
            approve(dir, &[("a", a.id())], &a_root, remote, &[b.id()], None);
            approve(dir, &[("b", b.id())], &b_root, local, &[a.id()], None);
        }
        let mut a = bind_member(dir, a, &a_ticket, a_root.public(), "a");
        let mut b = bind_member(dir, b, &b_ticket, b_root.public(), "b");
        let pin_a = PeeringTrust::new(a_id, b_id, b_root.public()).unwrap();
        let context = pin_a.context();
        let pin_b = PeeringTrust::new(b_id, a_id, a_root.public()).unwrap();
        a.configure_peering(
            vec![GatewayConfig {
                trust: pin_a,
                endpoints: b.addresses().unwrap(),
            }],
            a_ticket.clone(),
            &[a_root.public()],
            dir,
            WALL,
            0,
        )
        .unwrap();
        b.configure_peering(
            vec![GatewayConfig {
                trust: pin_b,
                endpoints: a.addresses().unwrap(),
            }],
            b_ticket,
            &[b_root.public()],
            dir,
            WALL,
            0,
        )
        .unwrap();
        ([a, b], context, a_root, a_ticket)
    }

    pub(super) fn packet(len: usize) -> Vec<u8> {
        let mut packet = vec![0; len];
        packet[0] = 0x45;
        packet[2..4].copy_from_slice(&(len as u16).to_be_bytes());
        packet
    }

    #[test]
    fn static_peering_both_initiate_or_either_waits() {
        for mode in 0..3 {
            let dir = TempDir::new("bee-static-bidirectional");
            let ([mut a, mut b], context, _, _) = setup(dir.path());
            let key = context.bytes();
            if mode == 1 {
                a.peering.peers.get_mut(&key).unwrap().next_dial = HALF_OPEN_TTL_MS;
            } else if mode == 2 {
                b.peering
                    .peers
                    .get_mut(&key)
                    .unwrap()
                    .config
                    .endpoints
                    .clear();
                b.peering.endpoints.clear();
                b.peering_tick(WALL, 0);
                assert!(b.peering.peers[&key].attempt.is_none());
            }
            if mode != 1 {
                a.peering_tick(WALL, 0);
                assert!(a.peering.peers[&key].attempt.as_ref().unwrap().initiator);
            }
            if mode != 2 {
                b.peering_tick(WALL, 0);
                assert!(b.peering.peers[&key].attempt.as_ref().unwrap().initiator);
            }
            for now in 0..20 {
                a.poll(WALL, now * RETRY_MS).unwrap();
                b.poll(WALL, now * RETRY_MS).unwrap();
            }
            let a_peer = &a.peering.peers[&key];
            let b_peer = &b.peering.peers[&key];
            let a_channel = a_peer.active.as_ref().expect("A 会话已建立");
            let b_channel = b_peer.active.as_ref().expect("B 会话已建立");
            assert_eq!(a_channel.id, b_channel.id);
            assert_eq!(
                b.peering.endpoints.get(&b_channel.endpoint.address),
                Some(&key)
            );
            assert_eq!(a_channel.confirm.is_some(), mode != 1);
            assert_eq!(b_channel.confirm.is_some(), mode == 1);
            assert!(a_peer.attempt.is_none());
            assert!(b_peer.attempt.is_none());
            assert!(a.verified_gateway(context, WALL, 10_000).is_some());
            assert!(b.verified_gateway(context, WALL, 10_000).is_some());
            if mode == 2 {
                let original = a_channel.id;
                let socket = a_channel.endpoint.socket;
                let external = "192.0.2.1:4000".parse().unwrap();
                a.peering.observe_mapping(socket, external, 10_000);
                a.peering.observe_mapping(socket, external, 10_001);
                a.peering_tick(WALL, 10_001);
                assert!(a.peering.peers[&key].attempt.is_none());
                a.peering
                    .observe_mapping(socket, "192.0.2.1:4001".parse().unwrap(), 10_002);
                a.peering_tick(WALL, 10_002);
                let peer = &a.peering.peers[&key];
                assert!(peer.attempt.as_ref().unwrap().initiator);
                assert_eq!(peer.active.as_ref().unwrap().id, original);
                for step in 0..12 {
                    let now = 10_003 + step * RETRY_MS;
                    a.poll(WALL, now).unwrap();
                    b.poll(WALL, now).unwrap();
                }
                let current = a.peering.peers[&key].active.as_ref().unwrap().id;
                assert_ne!(current, original);
                assert_eq!(current, b.peering.peers[&key].active.as_ref().unwrap().id);

                let replacement = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
                crate::native::configure_mesh_buffers(&replacement);
                let old = a.replace_direct_socket(socket, replacement.into()).unwrap();
                let new = &a.transports.sockets[socket];
                assert_ne!(old.local_addr().unwrap(), new.local_addr().unwrap());
                assert_eq!(
                    bee_platform::udp::udp_receive(&old).unwrap().buffer_bytes,
                    bee_platform::udp::udp_receive(new).unwrap().buffer_bytes
                );
            }
        }
    }

    #[test]
    fn static_peering_keepalive_authenticates_and_detects_loss() {
        let dir = TempDir::new("bee-static-keepalive");
        let ([mut a, mut b], context, _, _) = setup(dir.path());
        let key = context.bytes();
        for _ in 0..8 {
            a.poll(WALL, 0).unwrap();
            b.poll(WALL, 0).unwrap();
        }
        let old_id = a.peering.peers[&key].active.as_ref().unwrap().id;
        let a_label = a.peering.peers[&key].active.as_ref().unwrap().local_label;
        let b_label = b.peering.peers[&key].active.as_ref().unwrap().local_label;
        for now in (5_000..=90_000).step_by(5_000) {
            for _ in 0..4 {
                a.poll(WALL, now).unwrap();
                b.poll(WALL, now).unwrap();
            }
            assert_eq!(a.peering.peers[&key].active.as_ref().unwrap().id, old_id);
            assert_eq!(b.peering.peers[&key].active.as_ref().unwrap().id, old_id);
        }
        let ip = packet(1280);
        a.send_peering_ip(context, &ip, WALL, 90_000).unwrap();
        b.poll(WALL, 90_000).unwrap();
        assert_eq!(b.receive_peering_ip(WALL, 90_000).unwrap().packet, ip);
        let deadline = a.peering.peers[&key]
            .active
            .as_ref()
            .unwrap()
            .keepalive
            .deadline;
        for now in [
            deadline - 2 * KEEPALIVE_INTERVAL_MS,
            deadline - KEEPALIVE_INTERVAL_MS,
        ] {
            a.peering_tick(WALL, now);
            b.peering_tick(WALL, now);
        }
        a.peering_tick(WALL, deadline);
        b.peering_tick(WALL, deadline);
        assert!(a.peering.peers[&key].active.is_none());
        assert!(b.peering.peers[&key].active.is_none());
        assert!(a.peering.peers[&key].attempt.is_some());
        assert!(b.peering.peers[&key].attempt.is_some());
        assert_eq!(
            a.path_runtime.paths.labels.get(a_label).unwrap().state,
            bee_core::label::State::Draining
        );
        assert_eq!(
            b.path_runtime.paths.labels.get(b_label).unwrap().state,
            bee_core::label::State::Draining
        );
        for offset in 0..30 {
            let now = deadline + offset * RETRY_MS;
            a.poll(WALL, now).unwrap();
            b.poll(WALL, now).unwrap();
        }
        let a_peer = &a.peering.peers[&key];
        let b_peer = &b.peering.peers[&key];
        assert_ne!(a_peer.active.as_ref().unwrap().id, old_id);
        assert_eq!(
            a_peer.active.as_ref().unwrap().id,
            b_peer.active.as_ref().unwrap().id
        );
        assert!(a_peer.attempt.is_none());
        assert!(b_peer.attempt.is_none());
    }

    #[test]
    fn static_peering_keepalive_retries_failed_send_without_extending_deadline() {
        let dir = TempDir::new("bee-static-keepalive-retry");
        let ([mut a, mut b], context, _, _) = setup(dir.path());
        let key = context.bytes();
        for _ in 0..8 {
            a.poll(WALL, 0).unwrap();
            b.poll(WALL, 0).unwrap();
        }
        let sent = a.peering.peers[&key].control.keepalive_sent;
        let deadline = a.peering.peers[&key]
            .active
            .as_ref()
            .unwrap()
            .keepalive
            .deadline;
        let output = std::mem::replace(&mut a.output, crate::Bucket::new(0, 0));
        a.peering_tick(WALL, KEEPALIVE_INTERVAL_MS);
        let channel = a.peering.peers[&key].active.as_ref().unwrap();
        assert_eq!(channel.keepalive.deadline, deadline);
        assert_eq!(channel.keepalive.next, KEEPALIVE_INTERVAL_MS + RETRY_MS);
        assert!(channel.keepalive.pending.is_empty());
        assert_eq!(a.peering.peers[&key].control.keepalive_sent, sent);
        a.peering_tick(WALL, KEEPALIVE_INTERVAL_MS + RETRY_MS - 1);
        assert_eq!(
            a.peering.peers[&key]
                .active
                .as_ref()
                .unwrap()
                .keepalive
                .next,
            KEEPALIVE_INTERVAL_MS + RETRY_MS
        );
        a.output = output;
        let retry = KEEPALIVE_INTERVAL_MS + RETRY_MS;
        a.peering_tick(WALL, retry);
        let channel = a.peering.peers[&key].active.as_ref().unwrap();
        assert_eq!(channel.keepalive.deadline, deadline);
        assert_eq!(channel.keepalive.next, retry + KEEPALIVE_INTERVAL_MS);
        assert_eq!(a.peering.peers[&key].control.keepalive_sent, sent + 1);
        assert_eq!(channel.keepalive.pending.len(), 1);
        b.poll(WALL, retry).unwrap();
        a.poll(WALL, retry).unwrap();
        assert!(
            a.peering.peers[&key]
                .active
                .as_ref()
                .unwrap()
                .keepalive
                .deadline
                > deadline
        );
    }

    #[test]
    fn static_peering_one_way_data_does_not_refresh_forwarding_deadline() {
        let dir = TempDir::new("bee-static-data-liveness");
        let ([mut a, mut b], context, _, _) = setup(dir.path());
        let key = context.bytes();
        for _ in 0..8 {
            a.poll(WALL, 0).unwrap();
            b.poll(WALL, 0).unwrap();
        }
        let a_addr = a.addresses().unwrap()[0];
        let channel = a.peering.peers[&key].active.as_ref().unwrap();
        let label = channel.remote_ready.unwrap().label;
        let frame = channel
            .keys
            .data
            .encrypt(&packet(20), label, 1, 10)
            .unwrap();
        let mut corrupted = frame.clone();
        corrupted[bee_wire::HEADER_LEN] ^= 1;
        corrupted.extend(
            channel
                .keys
                .hop
                .send
                .tag(channel.id, 1, &corrupted)
                .unwrap(),
        );
        let mut valid = channel
            .keys
            .data
            .encrypt(&packet(20), label, 1, 10)
            .unwrap();
        valid.extend(channel.keys.hop.send.tag(channel.id, 1, &valid).unwrap());
        let initial = b.peering.peers[&key]
            .active
            .as_ref()
            .unwrap()
            .keepalive
            .deadline;
        let forwarding = b.peering_forwarding_session(context, WALL, 10_000).unwrap();
        assert_eq!(forwarding.expires_at_ms, initial);
        assert!(
            b.datagram_at(0, a_addr, &mut corrupted, WALL, 10_000, true)
                .is_err()
        );
        assert_eq!(
            b.peering.peers[&key]
                .active
                .as_ref()
                .unwrap()
                .keepalive
                .deadline,
            initial
        );
        let mut authenticated = valid.clone();
        b.datagram_at(0, a_addr, &mut authenticated, WALL, 10_000, true)
            .unwrap();
        assert_eq!(
            b.peering.peers[&key]
                .active
                .as_ref()
                .unwrap()
                .keepalive
                .deadline,
            initial
        );
        assert_eq!(
            b.peering_forwarding_session(context, WALL, 10_000)
                .unwrap()
                .expires_at_ms,
            initial
        );
        b.peering_tick(WALL, 10_000);
        assert_eq!(
            b.peering.peers[&key]
                .active
                .as_ref()
                .unwrap()
                .keepalive
                .pending
                .len(),
            1
        );
        let mut replay = valid;
        assert!(
            b.datagram_at(0, a_addr, &mut replay, WALL, 11_000, true)
                .is_err()
        );
        assert_eq!(
            b.peering.peers[&key]
                .active
                .as_ref()
                .unwrap()
                .keepalive
                .deadline,
            initial
        );
        for now in [20_000, 29_000] {
            let channel = a.peering.peers[&key].active.as_ref().unwrap();
            let mut data = channel
                .keys
                .data
                .encrypt(&packet(20), label, 1, now / 1000)
                .unwrap();
            data.extend(channel.keys.hop.send.tag(channel.id, 1, &data).unwrap());
            b.datagram_at(0, a_addr, &mut data, WALL, now, true)
                .unwrap();
            b.peering_tick(WALL, now);
            assert_eq!(
                b.peering.peers[&key]
                    .active
                    .as_ref()
                    .unwrap()
                    .keepalive
                    .deadline,
                initial
            );
        }
        assert!(matches!(
            b.peering_forwarding_session(context, WALL, initial),
            Err(Error::Rpc(RpcFailure::PeeringNotReady))
        ));
        b.peering_tick(WALL, initial);
        assert!(b.peering.peers[&key].active.is_none());
        assert!(b.peering.peers[&key].attempt.is_some());
    }

    #[test]
    fn static_peering_authenticated_bidirectional_data_keeps_session_live() {
        let dir = TempDir::new("bee-static-data-activity");
        let ([mut a, mut b], context, _, _) = setup(dir.path());
        let key = context.bytes();
        for _ in 0..8 {
            a.poll(WALL, 0).unwrap();
            b.poll(WALL, 0).unwrap();
        }
        let original = a.peering.peers[&key].active.as_ref().unwrap().id;
        let ip = packet(20);
        for now in (5_000..=80_000).step_by(5_000) {
            a.send_peering_ip(context, &ip, WALL, now).unwrap();
            b.send_peering_ip(context, &ip, WALL, now).unwrap();
            for _ in 0..4 {
                a.poll(WALL, now).unwrap();
                b.poll(WALL, now).unwrap();
            }
            assert_eq!(a.receive_peering_ip(WALL, now).unwrap().packet, ip);
            assert_eq!(b.receive_peering_ip(WALL, now).unwrap().packet, ip);
            assert_eq!(a.peering.peers[&key].active.as_ref().unwrap().id, original);
            assert_eq!(b.peering.peers[&key].active.as_ref().unwrap().id, original);
        }

        let initial = a.peering_forwarding_session(context, WALL, 80_000).unwrap();
        assert_eq!(initial.authorized_until, u64::MAX);
        let mut previous = initial.data_epoch;
        let seal = |ch: &Channel, now: u64| {
            let label = ch.remote_ready.unwrap().label;
            let mut frame = ch.keys.data.encrypt(&ip, label, 1, now / 1000).unwrap();
            frame.extend(ch.keys.hop.send.tag(ch.id, 1, &frame).unwrap());
            frame
        };
        for now in [90_000, 100_000] {
            let old = a.peering.peers[&key].active.as_ref().unwrap();
            let mut delayed = seal(old, now);
            let mut expired = seal(old, now);
            // 只提前本代换钥时间，保活与票据期限不变。
            for node in [&mut a, &mut b] {
                let peer = node.peering.peers.get_mut(&key).unwrap();
                peer.active.as_mut().unwrap().lease = now + HALF_OPEN_TTL_MS;
            }
            for _ in 0..8 {
                a.poll(WALL, now).unwrap();
                b.poll(WALL, now).unwrap();
            }
            let current = a.peering_forwarding_session(context, WALL, now).unwrap();
            assert_ne!(current.data_epoch, previous);
            assert_eq!(current.identity, initial.identity);
            assert_eq!(
                b.peering_forwarding_session(context, WALL, now)
                    .unwrap()
                    .identity,
                initial.identity
            );
            let ch = a.peering.peers[&key].active.as_ref().unwrap();
            assert_eq!(ch.previous_epoch, Some(previous));
            let mut frame = seal(ch, now);
            assert_eq!(DataHeader::decode(&frame).unwrap().counter, 0);
            let from = a.addresses().unwrap()[0];
            b.datagram_at(0, from, &mut frame, WALL, now, true).unwrap();
            assert_eq!(b.receive_peering_ip(WALL, now).unwrap().packet, ip);
            assert!(matches!(
                b.datagram_at(0, from, &mut frame, WALL, now, true),
                Err(Error::Session(SessionError::ReplayOrTooOld))
            ));
            b.datagram_at(0, from, &mut delayed, WALL, now, true)
                .unwrap();
            assert_eq!(b.receive_peering_ip(WALL, now).unwrap().epoch, previous);
            assert!(matches!(
                b.datagram_at(0, from, &mut delayed, WALL, now, true),
                Err(Error::Session(SessionError::ReplayOrTooOld))
            ));
            let end = now + HALF_OPEN_TTL_MS;
            assert!(
                b.datagram_at(0, from, &mut expired, WALL, end, true)
                    .is_err()
            );
            assert!(b.peering.peers[&key].retiring.is_none());
            previous = current.data_epoch;
        }
        for node in [&a, &b] {
            let control = &node.peering.peers[&key].control;
            assert_eq!(control.sessions_established, 3);
            assert_eq!(control.continuous_rekeys, 2);
        }
    }

    #[test]
    fn static_peering_keepalive_requires_authenticated_matching_ack() {
        let dir = TempDir::new("bee-static-keepalive-auth");
        let ([mut a, mut b], context, _, _) = setup(dir.path());
        let key = context.bytes();
        for _ in 0..8 {
            a.poll(WALL, 0).unwrap();
            b.poll(WALL, 0).unwrap();
        }
        a.peering_tick(WALL, KEEPALIVE_INTERVAL_MS);
        assert_eq!(
            a.peering.peers[&key]
                .active
                .as_ref()
                .unwrap()
                .keepalive
                .pending
                .len(),
            1
        );
        let channel = a.peering.peers[&key].active.as_ref().unwrap();
        let (id, challenge) = *channel.keepalive.pending.back().unwrap();
        let path = channel.id;
        let deadline = channel.keepalive.deadline;
        let a_addr = a.addresses().unwrap()[0];
        let b_addr = b.addresses().unwrap()[0];
        let (family, port, ip) = crate::node::address_fields(a_addr);
        let ack = |challenge| Payload::ProbeAck {
            id,
            path,
            challenge,
            candidate: 0,
            family,
            port,
            ip,
        };
        let trust = &b.peering.peers[&key].config.trust;
        let acked = a.peering.peers[&key].control.keepalive_acked;
        let mut wrong = b
            .signer
            .encode_peering(&b.identity, trust, &ack([7; 16]), WALL)
            .unwrap();
        assert!(
            a.datagram_at(0, b_addr, &mut wrong, WALL, 10_001, true)
                .is_err()
        );
        let valid = b
            .signer
            .encode_peering(&b.identity, trust, &ack(challenge), WALL)
            .unwrap();
        let mut corrupted = valid.clone();
        *corrupted.last_mut().unwrap() ^= 1;
        assert!(
            a.datagram_at(0, b_addr, &mut corrupted, WALL, 10_001, true)
                .is_err()
        );
        assert_eq!(
            a.peering.peers[&key]
                .active
                .as_ref()
                .unwrap()
                .keepalive
                .deadline,
            deadline
        );
        let mut newer_probe = b
            .signer
            .encode_peering(
                &b.identity,
                trust,
                &Payload::Probe {
                    id: [8; 16],
                    path,
                    challenge: [9; 16],
                    candidate: 0,
                    mtu_blocked: false,
                },
                WALL,
            )
            .unwrap();
        a.datagram_at(0, b_addr, &mut newer_probe, WALL, 10_001, true)
            .unwrap();
        assert_eq!(a.peering.peers[&key].control.keepalive_acked, acked);
        let mut accepted = valid.clone();
        a.datagram_at(0, b_addr, &mut accepted, WALL, 10_001, true)
            .unwrap();
        let refreshed = a.peering.peers[&key]
            .active
            .as_ref()
            .unwrap()
            .keepalive
            .deadline;
        assert_eq!(refreshed, 10_001 + KEEPALIVE_TIMEOUT_MS);
        let mut replay = valid;
        assert!(
            a.datagram_at(0, b_addr, &mut replay, WALL, 10_002, true)
                .is_err()
        );
        assert_eq!(a.peering.peers[&key].control.keepalive_acked, acked + 1);
        assert_eq!(
            a.peering.peers[&key]
                .active
                .as_ref()
                .unwrap()
                .keepalive
                .deadline,
            refreshed
        );
    }

    #[test]
    fn static_peering_restart_accepts_handshake_and_rejects_old_ack() {
        let dir = TempDir::new("bee-static-peer-restart");
        let ([mut a, mut b], context, a_root, _) = setup(dir.path());
        let key = context.bytes();
        for _ in 0..8 {
            a.poll(WALL, 0).unwrap();
            b.poll(WALL, 0).unwrap();
        }
        let old_id = a.peering.peers[&key].active.as_ref().unwrap().id;
        a.peering_tick(WALL, KEEPALIVE_INTERVAL_MS);
        let (probe_id, challenge) = *a.peering.peers[&key]
            .active
            .as_ref()
            .unwrap()
            .keepalive
            .pending
            .back()
            .unwrap();
        let a_addr = a.addresses().unwrap()[0];
        let b_addr = b.addresses().unwrap()[0];
        let (family, port, ip) = crate::node::address_fields(a_addr);
        let old_ack = b
            .signer
            .encode_peering(
                &b.identity,
                &b.peering.peers[&key].config.trust,
                &Payload::ProbeAck {
                    id: probe_id,
                    path: old_id,
                    challenge,
                    candidate: 0,
                    family,
                    port,
                    ip,
                },
                WALL,
            )
            .unwrap();
        let mut identity = Vec::new();
        b.identity.write_private(&mut identity).unwrap();
        let local_ticket = b.enrollment.as_ref().unwrap().own.clone();
        let local_root = b.enrollment.as_ref().unwrap().roots[0];
        let local = (b.trust.network, b.id());
        let remote = (a.trust.network, a.id());
        drop(b);
        let sequence_file = dir.path().join("b");
        let mut b = Node::bind_member(
            Identity::read_private(&mut identity.as_slice()).unwrap(),
            crate::enrollment::Config {
                ticket: local_ticket.clone(),
                authorities: vec![local_root],
                management: bee_local_config::management_store::Config {
                    state_file: sequence_file.with_extension("management"),
                    governance_public: local_root,
                    realm: [1; 16].try_into().unwrap(),
                    epoch: 1,
                    initialize: false,
                },
                sequence_file,
            },
            &[b_addr],
            crate::Limits::default(),
            WALL,
            0,
        )
        .unwrap();
        b.configure_peering(
            vec![GatewayConfig {
                trust: PeeringTrust::new(local, remote, a_root.public()).unwrap(),
                endpoints: vec![a_addr],
            }],
            local_ticket,
            &[local_root],
            dir.path(),
            WALL,
            0,
        )
        .unwrap();
        b.peering_tick(WALL, 11_000);
        assert_eq!(a.peering.peers[&key].active.as_ref().unwrap().id, old_id);
        for i in 0..20 {
            let now = 11_000 + i * RETRY_MS;
            a.poll(WALL, now).unwrap();
            b.poll(WALL, now).unwrap();
        }
        let a_channel = a.peering.peers[&key].active.as_ref().unwrap();
        let new_id = a_channel.id;
        assert_eq!(a_channel.continuity, a_channel.keys.data.epoch);
        let deadline = a_channel.keepalive.deadline;
        assert_ne!(new_id, old_id);
        assert_eq!(b.peering.peers[&key].active.as_ref().unwrap().id, new_id);
        assert!(a.peering.peers[&key].attempt.is_none());
        assert!(b.peering.peers[&key].attempt.is_none());
        let mut old_ack = old_ack;
        assert!(
            a.datagram_at(0, b_addr, &mut old_ack, WALL, 21_000, true)
                .is_err()
        );
        assert_eq!(
            a.peering.peers[&key]
                .active
                .as_ref()
                .unwrap()
                .keepalive
                .deadline,
            deadline
        );
    }

    #[test]
    fn peering_revocation_survives_node_restart_and_rejects_conflicting_revision() {
        let dir = TempDir::new("bee-peering");
        let ([mut a, mut b], context, root, old) = setup(dir.path());
        let key = context.bytes();
        for _ in 0..4 {
            a.poll(WALL, 0).unwrap();
            b.poll(WALL, 0).unwrap();
        }
        assert!(b.verified_gateway(context, WALL, 0).is_some());
        assert_eq!(b.peering.peers[&key].tickets.saved_revision, Some(1));
        let revoked = Ticket::sign(
            TicketClaims {
                revision: 2,
                revoked: true,
                data: false,
                ..old.claims.clone()
            },
            &root,
        )
        .unwrap();
        b.observe_peering_ticket(context, revoked.clone(), WALL, 0)
            .unwrap();
        let mut identity = Vec::new();
        b.identity.write_private(&mut identity).unwrap();
        let enrollment = b.enrollment.as_ref().unwrap();
        let local_ticket = enrollment.own.clone();
        let local_root = enrollment.roots[0];
        let (local, remote) = ((b.trust.network, b.id()), (a.trust.network, a.id()));
        drop(b);

        let b_identity = Identity::read_private(&mut identity.as_slice()).unwrap();
        let mut restarted = bind_member(dir.path(), b_identity, &local_ticket, local_root, "b");
        restarted
            .configure_peering(
                vec![GatewayConfig {
                    trust: PeeringTrust::new(local, remote, root.public()).unwrap(),
                    endpoints: a.addresses().unwrap(),
                }],
                local_ticket,
                &[local_root],
                dir.path(),
                WALL,
                0,
            )
            .unwrap();
        let trust = &restarted.peering.peers[&key].config.trust;
        assert_eq!(trust.known_ticket(), Some(&revoked));
        let fresh = PeeringTrust::new(local, remote, root.public()).unwrap();
        let a_trust = &a.peering.peers[&key].config.trust;
        let id = [9; 16];
        let mut noise = PeeringHandshake::new(&a.identity, a_trust, true, id, WALL).unwrap();
        let bytes = a
            .signer
            .encode_peering(
                &a.identity,
                a_trust,
                &Payload::Signal {
                    mode: SessionMode::Peering,
                    id,
                    step: 1,
                    cookie: [0; 16],
                    noise: noise.write().unwrap(),
                    ticket: Some(old.encode().unwrap()),
                },
                WALL,
            )
            .unwrap();
        assert!(fresh.decode_control(&bytes, None, WALL).is_ok());
        assert!(matches!(
            trust.decode_control(&bytes, None, WALL),
            Err(Error::Rpc(RpcFailure::PeeringStaleRevision))
        ));
        let conflict = Ticket::sign(
            TicketClaims {
                revision: 2,
                ..old.claims
            },
            &root,
        )
        .unwrap();
        assert!(matches!(
            restarted.observe_peering_ticket(context, conflict, WALL, 0),
            Err(Error::Rpc(RpcFailure::PeeringRevisionConflict))
        ));
    }

    #[test]
    fn peering_ready_cannot_confirm_unadvertised_fragmentation() {
        let dir = TempDir::new("bee-peering");
        let ([mut a, mut b], context, _, _) = setup(dir.path());
        let key = context.bytes();
        for _ in 0..3 {
            a.poll(WALL, 0).unwrap();
            b.poll(WALL, 0).unwrap();
        }
        let a_addr = a.addresses().unwrap()[0];
        let b_addr = b.addresses().unwrap()[0];
        let responder = b.peering.peers.get_mut(&key).unwrap();
        let attempt = responder.attempt.as_mut().unwrap();
        let Phase::Ready(ch) = &mut attempt.phase else {
            panic!("READY 未准备")
        };
        ch.local_fragmentation = false;
        let mut offer = b
            .signer
            .encode_peering(&b.identity, &responder.config.trust, &ch.ready(false), WALL)
            .unwrap();
        attempt.output.clone_from(&offer);
        a.datagram_at(0, b_addr, &mut offer, WALL, 0, true).unwrap();
        let peer = &a.peering.peers[&key];
        let active = peer.active.as_ref().unwrap();
        let confirm = active.confirm.as_ref().unwrap();
        let parsed = SignedFrame::decode(confirm, UDP_MAX).unwrap();
        assert!(matches!(
            Payload::decode_peering(parsed.header.message_type, parsed.payload).unwrap(),
            Payload::PeeringReady {
                fragmentation: false,
                ..
            }
        ));
        let mut inconsistent = a
            .signer
            .encode_peering(&a.identity, &peer.config.trust, &active.ready(true), WALL)
            .unwrap();
        assert!(matches!(
            b.datagram_at(0, a_addr, &mut inconsistent, WALL, 0, true),
            Err(Error::Invalid("BAD_PEERING_READY"))
        ));
        assert!(b.verified_gateway(context, WALL, 0).is_none());
        b.poll(WALL, 0).unwrap();
        assert!(b.verified_gateway(context, WALL, 0).is_some());
        assert!(a.send_peering_ip(context, &packet(1280), WALL, 0).is_err());
        assert!(b.send_peering_ip(context, &packet(1280), WALL, 0).is_err());
    }

    #[test]
    fn peering_endpoint_conflicts_with_member_route_before_installation() {
        let dir = TempDir::new("bee-peering");
        let ([mut a, _], context, root, ticket) = setup(dir.path());
        let pin = a.peering.peers[&context.bytes()].config.trust.clone();
        a.close_peering(0);
        a.enable_host_guard();
        let endpoint: SocketAddr = "192.0.2.21:51820".parse().unwrap();
        let route = CidrPrefix::new("192.0.2.0".parse().unwrap(), 24).unwrap();
        assert!(!a.host_endpoints().unwrap().contains(&endpoint.ip()));
        a.configure_peering(
            vec![GatewayConfig {
                trust: pin,
                endpoints: vec![endpoint],
            }],
            ticket,
            &[root.public()],
            dir.path(),
            WALL,
            0,
        )
        .unwrap();
        assert!(a.host_endpoints().unwrap().contains(&endpoint.ip()));
        assert!(matches!(
            a.protect_host_routes([route].into(), true),
            Err(Error::Host(bee_core::HostError::UnderlayRouteConflict))
        ));
    }

    #[test]
    fn direct_udp_peering_ready_data_rekey_and_revocation() {
        let dir = TempDir::new("bee-peering");
        let ([mut a, mut b], context, root, ticket) = setup(dir.path());
        let key = context.bytes();
        let a_addr = a.addresses().unwrap()[0];
        let b_addr = b.addresses().unwrap()[0];
        a.poll(WALL, 0).unwrap();
        b.poll(WALL, 0).unwrap();
        a.poll(WALL, 0).unwrap();
        b.poll(WALL, 0).unwrap();
        let second = &b.peering.peers[&key]
            .attempt
            .as_ref()
            .expect("signed step 2")
            .output;
        assert_eq!(second.len(), 703);
        assert!(SignedFrame::decode(second, UDP_MAX).is_ok());
        assert!(Envelope::decode(second, &a.trust, WALL).is_err());
        a.poll(WALL, 0).unwrap();
        b.poll(WALL, 0).unwrap();
        assert!(a.verified_gateway(context, WALL, 0).is_none());
        assert!(b.verified_gateway(context, WALL, 0).is_none());
        assert!(a.send_peering_ip(context, &packet(20), WALL, 0).is_err());
        let output = std::mem::replace(&mut a.output, crate::Bucket::new(0, 0));
        a.poll(WALL, 0).unwrap();
        assert!(a.verified_gateway(context, WALL, 0).is_none());
        let peer = &b.peering.peers[&key];
        let attempt = peer.attempt.as_ref().unwrap();
        let mut original = attempt.output.clone();
        let Phase::Ready(channel) = &attempt.phase else {
            panic!("READY 未准备")
        };
        let mut changed = channel.ready(channel.local_fragmentation);
        let Payload::PeeringReady { receive_label, .. } = &mut changed else {
            unreachable!()
        };
        *receive_label = if *receive_label == 1 { 2 } else { 1 };
        let mut forged = b
            .signer
            .encode_peering(&b.identity, &peer.config.trust, &changed, WALL)
            .unwrap();
        assert!(matches!(
            a.datagram_at(0, b_addr, &mut forged, WALL, 0, true),
            Err(Error::Invalid("BAD_PEERING_READY"))
        ));
        a.output = output;
        a.datagram_at(0, b_addr, &mut original, WALL, 0, true)
            .unwrap();
        b.poll(WALL, 0).unwrap();
        assert_eq!(a.verified_gateway(context, WALL, 0).unwrap().peer(), b.id());
        assert_eq!(b.verified_gateway(context, WALL, 0).unwrap().peer(), a.id());
        assert!(a.trust.member(&b.id()).is_err());
        assert!(b.trust.member(&a.id()).is_err());
        assert!(!a.enrollment.as_ref().unwrap().members.has_history(&b.id()));
        assert!(!b.enrollment.as_ref().unwrap().members.has_history(&a.id()));
        assert!(a.session_engine.sessions.is_empty() && b.session_engine.sessions.is_empty());

        let ip = packet(1280);
        let output = std::mem::replace(&mut a.output, crate::Bucket::new(0, 0));
        a.send_peering_ip(context, &ip, WALL, 0).unwrap();
        a.output = output;
        b.poll(WALL, 0).unwrap();
        assert!(b.receive_ip().is_none());
        let received = b.receive_peering_ip(WALL, 0).unwrap();
        assert_eq!(
            (received.scope, received.peer, received.packet),
            (SessionScope::Peering(context), a.id(), ip.clone())
        );
        b.send_peering_ip(context, &ip, WALL, 0).unwrap();
        a.poll(WALL, 0).unwrap();
        assert_eq!(a.receive_peering_ip(WALL, 0).unwrap().packet, ip);
        let sent = &a.peering.peers[&key].traffic;
        let received = &b.peering.peers[&key].traffic;
        assert_eq!((sent.tx_packets, sent.tx_fragmented_packets), (1, 1));
        assert_eq!(
            (received.rx_packets, received.rx_reassembled_packets),
            (1, 1)
        );
        assert!(sent.tx_frames > 1 && sent.tx_bytes > ip.len() as u64);
        assert_eq!(
            (sent.tx_frames, sent.tx_bytes),
            (received.rx_frames, received.rx_bytes)
        );
        assert_eq!(
            (sent.rx_frames, sent.rx_bytes),
            (received.tx_frames, received.tx_bytes)
        );
        assert!(a.path_metrics().is_empty() && b.path_metrics().is_empty());

        let channel = a.peering.peers[&key].active.as_ref().unwrap();
        let old_epoch = channel.keys.data.epoch;
        let old_label = channel.remote_ready.unwrap().label;
        let mut frame = channel
            .keys
            .data
            .encrypt(&packet(20), old_label, 1, 0)
            .unwrap();
        let tag = channel.keys.hop.send.tag(channel.id, 1, &frame).unwrap();
        assert!(
            channel
                .keys
                .hop
                .receive
                .verify(channel.id, 1, &frame, &tag)
                .is_err()
        );
        frame.extend(tag);
        let mut wrong_scope = frame.clone();
        let member_label = b
            .path_runtime
            .paths
            .labels
            .allocate(Binding::pending_ms(
                b.trust.network,
                [9; 16],
                1,
                a.id(),
                bee_core::label::Action::Deliver {
                    peer: a.id(),
                    epoch: old_epoch,
                },
                bee_core::control::IngressMode::TrustedLab,
                100_000,
            ))
            .unwrap();
        b.path_runtime
            .paths
            .labels
            .activate_ms(member_label, [9; 16], 1, 0)
            .unwrap();
        wrong_scope[2..4].copy_from_slice(&member_label.to_be_bytes());
        assert!(matches!(
            b.datagram_at(0, a_addr, &mut wrong_scope, WALL, 0, true),
            Err(Error::Label(bee_core::LabelError::IngressForbidden))
        ));
        b.datagram_at(0, a_addr, &mut frame, WALL, 0, true).unwrap();
        assert!(b.receive_peering_ip(WALL, 0).is_some());
        assert!(matches!(
            b.datagram_at(0, a_addr, &mut frame, WALL, 0, true),
            Err(Error::Session(SessionError::ReplayOrTooOld))
        ));

        let now = REKEY_SECS * 1000 - HALF_OPEN_TTL_MS;
        let wall = WALL + now / 1000;
        for _ in 0..8 {
            a.poll(wall, now).unwrap();
            b.poll(wall, now).unwrap();
        }
        let new = b.peering.peers[&key].active.as_ref().unwrap();
        assert_ne!(new.keys.data.epoch, old_epoch);
        assert_ne!(new.local_label, old_label);
        assert_eq!(DataHeader::decode(&frame).unwrap().label, old_label);
        assert!(
            b.datagram_at(0, a_addr, &mut frame, wall, now, true)
                .is_err()
        );
        a.send_peering_ip(context, &ip, wall, now).unwrap();
        b.poll(wall, now).unwrap();
        assert_eq!(b.peering.inbox.len(), 1);
        let revoke = Ticket::sign(
            TicketClaims {
                revision: 2,
                revoked: true,
                data: false,
                ..ticket.claims
            },
            &root,
        )
        .unwrap();
        b.observe_peering_ticket(context, revoke, wall, now)
            .unwrap();
        assert!(b.verified_gateway(context, wall, now).is_none());
        assert!(b.receive_peering_ip(wall, now).is_none());
    }
}
