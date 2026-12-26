//! Member 侧 Guest 数据包网关：精确目标签发、持久 TUN 投递、短证明续期
//! 与最小回程路由；不导出成员表或目录。
use crate::Node;
use crate::peer_session::{FeedOutcome, PeerSession, SessionIndex, parse_data_label, parse_handshake_frame};
use crate::udp::UdpSocketHandle;
use bee_core::{
    Error, NodeId, Result, RpcFailure,
    authorization::{
        self, AddressGeneration, Endpoint, Flow, FlowScope, IssueRequest, PortRange, ProofVersions, SubjectIdentity,
        Trust,
    },
    cookie::CookieKeys,
    identity::{Identity, SubjectKind, node_id, verify_signature},
    management::{Access, AddressClaimKind, Effect, RuleId, evaluate_packet_rules},
    packet::PacketView,
    peering::SessionScope,
    topology::Body,
};
use bee_platform::host::guest::{Device, Network};
use bee_platform::host::policy::Config;
use bee_platform::tun::Tun;
use bee_wire::authorization as wire;
use std::sync::{Arc, atomic::Ordering};
use std::{
    collections::{BTreeMap, VecDeque, btree_map::Entry},
    io::ErrorKind,
    net::{IpAddr, Ipv6Addr, SocketAddr, UdpSocket},
};

const MAX_SESSIONS: usize = 64;
const PROOF_TTL_SECS: u64 = 30;
const REVALIDATE_MS: u64 = 100;
const MAX_DATAGRAMS: usize = 32;
const MAX_DELIVER: usize = 32;
const COOKIE_ROTATE_MS: u64 = 60_000;
const RATE_WINDOW_SECS: u64 = 10;
const RATE_LIMIT_PER_SOURCE: u64 = 16;
const RATE_SOURCE_LIMIT: usize = 64;
const SEEN_LIMIT: usize = 128;
const SEEN_TTL_SECS: u64 = 15;
const REGISTRATION_TTL_SECS: u64 = 30;
const MAX_REGISTRATIONS: usize = 128;
const PROOF_REFRESH_MARGIN_SECS: u64 = 10;
const PENDING_REHOME_MS: u64 = 2_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct FlowKey {
    guest: [u8; 32],
    guest_address: IpAddr,
    target_address: IpAddr,
    protocol: u8,
    source_port: u16,
    destination_port: u16,
}

struct OfferOrigin {
    bytes: Vec<u8>,
    discovery: SocketAddr,
    peer: SocketAddr,
}

struct Session {
    local: SocketAddr,
    key: FlowKey,
    member_initiated: bool,
    created_ms: u64,
    offer: Option<OfferOrigin>,
    peer: PeerSession,
    guest_public: [u8; 32],
    guest_generation: u64,
    target_generation: u64,
    authorization: [u8; 32],
    policy_version: u64,
    proof_expires: u64,
}

#[derive(Clone, Copy)]
struct GuestRegistration {
    guest_public: [u8; 32],
    guest_address: IpAddr,
    guest_noise: [u8; 32],
    source: SocketAddr,
    discovery: SocketAddr,
    expires: u64,
}

struct ServiceContext<'a> {
    policy: &'a Config,
    device: Device,
}

#[derive(Clone, Copy)]
struct ReplyTarget {
    index: usize,
    discovery: SocketAddr,
}

struct SeenQuery {
    guest: [u8; 32],
    request: [u8; 16],
    source: SocketAddr,
    expires: u64,
    reply: Vec<u8>,
}

pub(crate) struct Gateway {
    sockets: Vec<UdpSocketHandle>,
    targets: BTreeMap<NodeId, SocketAddr>,
    cookies: CookieKeys,
    next_cookie_rotate: u64,
    rate: BTreeMap<SocketAddr, (u64, u64)>,
    seen: VecDeque<SeenQuery>,
    registrations: Vec<GuestRegistration>,
    sessions: Vec<Session>,
    session_index: SessionIndex,
    routes: BTreeMap<IpAddr, Network>,
    routes_suspended: bool,
    next_revalidate: u64,
    policy: Arc<Config>,
    device: Device,
    versions: ProofVersions,
    identity: Arc<Identity>,
    proof_signer: [u8; 32],
    proof_trust: Arc<Trust>,
    offer_trust: Arc<Trust>,
}

fn bad() -> Error {
    Error::Invalid("GATEWAY_REQUEST_UNAVAILABLE")
}

fn sample_packet(
    source: IpAddr,
    destination: IpAddr,
    protocol: u8,
    source_port: u16,
    destination_port: u16,
) -> Option<Vec<u8>> {
    if source.is_ipv4() != destination.is_ipv4() {
        return None;
    }
    let payload = match protocol {
        authorization::PROTOCOL_TCP => {
            if source_port == 0 || destination_port == 0 {
                return None;
            }
            let mut payload = vec![0u8; 20];
            payload[0..2].copy_from_slice(&source_port.to_be_bytes());
            payload[2..4].copy_from_slice(&destination_port.to_be_bytes());
            payload[12] = 0x50;
            payload[13] = 0x02;
            payload
        }
        authorization::PROTOCOL_UDP => {
            if source_port == 0 || destination_port == 0 {
                return None;
            }
            let mut payload = vec![0u8; 8];
            payload[0..2].copy_from_slice(&source_port.to_be_bytes());
            payload[2..4].copy_from_slice(&destination_port.to_be_bytes());
            payload[4..6].copy_from_slice(&8u16.to_be_bytes());
            payload
        }
        authorization::PROTOCOL_ICMP if source.is_ipv4() => vec![8, 0, 0, 0, 0, 1, 0, 1],
        authorization::PROTOCOL_ICMPV6 if !source.is_ipv4() => vec![128, 0, 0, 0, 0, 1, 0, 1],
        _ => return None,
    };
    match (source, destination) {
        (IpAddr::V4(source), IpAddr::V4(destination)) => {
            let total = u16::try_from(20 + payload.len()).ok()?;
            let mut packet = vec![0u8; 20];
            packet[0] = 0x45;
            packet[2..4].copy_from_slice(&total.to_be_bytes());
            packet[6] = 0x40;
            packet[8] = 64;
            packet[9] = protocol;
            packet[12..16].copy_from_slice(&source.octets());
            packet[16..20].copy_from_slice(&destination.octets());
            packet.extend_from_slice(&payload);
            Some(packet)
        }
        (IpAddr::V6(source), IpAddr::V6(destination)) => {
            let payload_len = u16::try_from(payload.len()).ok()?;
            let mut packet = vec![0u8; 40];
            packet[0] = 0x60;
            packet[4..6].copy_from_slice(&payload_len.to_be_bytes());
            packet[6] = protocol;
            packet[7] = 64;
            packet[8..24].copy_from_slice(&source.octets());
            packet[24..40].copy_from_slice(&destination.octets());
            packet.extend_from_slice(&payload);
            Some(packet)
        }
        _ => None,
    }
}

fn local_source(node: &Node, guest: IpAddr, wall: u64) -> Option<IpAddr> {
    let family = guest.is_ipv4();
    node.address_view()?.entries.into_iter().find_map(|entry| {
        (entry.kind != AddressClaimKind::Guest
            && entry.node == node.id()
            && entry.valid_until > wall
            && entry.address.is_ipv4() == family)
            .then_some(entry.address)
    })
}

fn local_name(node: &Node, name: &str) -> bool {
    let Some(state) = node.management_state() else {
        return false;
    };
    let normalize = |value: &str| value.trim_end_matches('.').to_ascii_lowercase();
    let mut current = normalize(name);
    for _ in 0..8 {
        let Some(next) = state.dns_aliases().get(&current) else {
            break;
        };
        let next = normalize(next);
        if next == current {
            break;
        }
        current = next;
    }
    state
        .node_names()
        .get(&node.id())
        .is_some_and(|local| normalize(local) == current)
}

fn local_target(node: &Node, selector: &wire::TargetSelector, family: u8, wall: u64) -> Option<bee_core::ipam::Entry> {
    let entries = node.address_view()?.entries;
    let owns = |entry: &&bee_core::ipam::Entry| {
        entry.node == node.id() && entry.valid_until > wall && entry.address.is_ipv4() == (family == 4)
    };
    match selector {
        wire::TargetSelector::Ip(address) => entries
            .into_iter()
            .find(|entry| owns(&entry) && entry.address == *address),
        wire::TargetSelector::Name(name) => {
            if !local_name(node, name) {
                return None;
            }
            entries.into_iter().find(|entry| owns(&entry))
        }
    }
}

#[derive(Clone)]
enum QueryTargetKind {
    Local,
    Guest(GuestRegistration),
    Member,
}

struct QueryTarget {
    subject: SubjectIdentity,
    noise: [u8; 32],
    address: IpAddr,
    generation: u64,
    policy_epoch: u64,
    valid_until: u64,
    kind: QueryTargetKind,
    candidate: Option<SocketAddr>,
}

fn resolve_name_id(node: &Node, name: &str) -> Option<NodeId> {
    let state = node.management_state()?;
    let normalize = |value: &str| value.trim_end_matches('.').to_ascii_lowercase();
    let mut current = normalize(name);
    for _ in 0..8 {
        let Some(next) = state.dns_aliases().get(&current) else {
            break;
        };
        let next = normalize(next);
        if next == current {
            break;
        }
        current = next;
    }
    state
        .node_names()
        .iter()
        .find(|(_, value)| normalize(value) == current)
        .map(|(id, _)| *id)
}

fn local_query_target(node: &Node, entry: bee_core::ipam::Entry) -> Option<QueryTarget> {
    Some(QueryTarget {
        subject: SubjectIdentity::member(node.identity.public()).ok()?,
        noise: node.identity.noise_public(),
        address: entry.address,
        generation: entry.generation,
        policy_epoch: entry.policy_epoch,
        valid_until: entry.valid_until,
        kind: QueryTargetKind::Local,
        candidate: None,
    })
}

fn member_query_target(
    node: &Node,
    targets: &BTreeMap<NodeId, SocketAddr>,
    entry: bee_core::ipam::Entry,
    wall: u64,
    now: u64,
) -> Option<QueryTarget> {
    if entry.node == node.id() {
        return local_query_target(node, entry);
    }
    let state = node.management_state()?;
    let member = state.member(&entry.node, wall)?;
    let valid_until = entry.valid_until.min(member.expires);
    if valid_until <= wall {
        return None;
    }
    let record = node
        .enrollment
        .as_ref()?
        .autonomy
        .topology
        .node_record(&entry.node, wall, now)?;
    let Body::Node { noise_static, .. } = &record.body else {
        return None;
    };
    if node_id(&record.public) != entry.node || *noise_static == [0; 32] {
        return None;
    }
    let candidate = targets.get(&entry.node).copied()?;
    if candidate.ip().is_unspecified() || candidate.port() == 0 {
        return None;
    }
    Some(QueryTarget {
        subject: SubjectIdentity::member(record.public).ok()?,
        noise: *noise_static,
        address: entry.address,
        generation: entry.generation,
        policy_epoch: entry.policy_epoch,
        valid_until,
        kind: QueryTargetKind::Member,
        candidate: Some(candidate),
    })
}

fn guest_query_target(
    node: &Node,
    registrations: &[GuestRegistration],
    address: IpAddr,
    wall: u64,
) -> Option<QueryTarget> {
    let guest = node.guest_address_at(address, wall)?;
    if guest.address != address || guest.valid_until <= wall || guest.generation == 0 {
        return None;
    }
    let registration = registrations
        .iter()
        .filter(|reg| reg.guest_address == address && reg.guest_public == guest.subject.public() && reg.expires > wall)
        .max_by_key(|reg| reg.expires)
        .copied()?;
    Some(QueryTarget {
        subject: guest.subject,
        noise: registration.guest_noise,
        address,
        generation: guest.generation,
        policy_epoch: guest.policy_epoch,
        valid_until: guest.valid_until,
        kind: QueryTargetKind::Guest(registration),
        candidate: Some(registration.source),
    })
}

impl Gateway {
    fn query_target(
        &self,
        node: &Node,
        selector: &wire::TargetSelector,
        family: u8,
        wall: u64,
        now: u64,
    ) -> Option<QueryTarget> {
        let entries = node.address_view()?.entries;
        match selector {
            wire::TargetSelector::Ip(address) => {
                if let Some(entry) = entries.iter().copied().find(|entry| {
                    entry.address == *address && entry.valid_until > wall && entry.address.is_ipv4() == (family == 4)
                }) {
                    return member_query_target(node, &self.targets, entry, wall, now);
                }
                guest_query_target(node, &self.registrations, *address, wall)
            }
            wire::TargetSelector::Name(name) => {
                let id = resolve_name_id(node, name)?;
                if let Some(entry) = entries.iter().copied().find(|entry| {
                    entry.node == id && entry.valid_until > wall && entry.address.is_ipv4() == (family == 4)
                }) {
                    return member_query_target(node, &self.targets, entry, wall, now);
                }
                let active = node.active_guest_entries(wall);
                let entry = active
                    .iter()
                    .copied()
                    .find(|entry| entry.node == id && entry.address.is_ipv4() == (family == 4))
                    .or_else(|| {
                        active.iter().copied().find(|entry| {
                            entry.address.is_ipv4() == (family == 4)
                                && node
                                    .guest_address_at(entry.address, wall)
                                    .is_some_and(|guest| guest.subject.id() == id)
                        })
                    })?;
                guest_query_target(node, &self.registrations, entry.address, wall)
            }
        }
    }
}

fn offer_trust(node: &Node) -> Result<Trust> {
    let mut roots = node
        .enrollment
        .as_ref()
        .map(|enrollment| enrollment.roots.clone())
        .unwrap_or_default();
    if let Ok(state) = node.authorized_config() {
        let root = state.root();
        if !roots.contains(&root) {
            roots.push(root);
        }
    }
    if roots.is_empty() {
        return Err(bad());
    }
    Trust::new(node.trust.network, roots, Vec::new())
}

fn proof_trust(node: &Node, signer: &Identity) -> Result<Trust> {
    let mut roots = node
        .enrollment
        .as_ref()
        .map(|enrollment| enrollment.roots.clone())
        .unwrap_or_default();
    if let Ok(state) = node.authorized_config() {
        let root = state.root();
        if !roots.contains(&root) {
            roots.push(root);
        }
    }
    // 本机签发者必须被本地最小验证链信任；不因此扩大 Guest 侧信任配置。
    if !roots.contains(&signer.public()) {
        roots.push(signer.public());
    }
    Trust::new(node.trust.network, roots, Vec::new())
}

impl Gateway {
    pub(in crate::service) fn bind(
        node: &Node,
        binds: Vec<SocketAddr>,
        targets: BTreeMap<NodeId, SocketAddr>,
        policy: Arc<Config>,
        device: Device,
    ) -> Result<Self> {
        // 复用 Member 的全部 UDP bind，不再限制为 IPv4/IPv6 两个监听。
        if binds.is_empty() {
            return Err(bad());
        }
        let mut sockets = Vec::with_capacity(binds.len());
        for bind in &binds {
            if let Some(sender) = node.shared_guest_gateway_sender(*bind)? {
                sockets.push(UdpSocketHandle::shared(sender));
            } else {
                sockets.push(UdpSocketHandle::bind(node.native_io.native.clone(), *bind)?);
            }
        }
        let cookies = CookieKeys::new()?;
        let signer = current_signer(node);
        let proof_trust = Arc::new(proof_trust(node, signer)?);
        let offer_trust = Arc::new(offer_trust(node)?);
        Ok(Self {
            sockets,
            targets,
            cookies,
            next_cookie_rotate: 0,
            rate: BTreeMap::new(),
            seen: VecDeque::new(),
            registrations: Vec::new(),
            sessions: Vec::new(),
            session_index: SessionIndex::default(),
            routes: BTreeMap::new(),
            routes_suspended: false,
            next_revalidate: 0,
            policy,
            device,
            versions: ProofVersions::new(),
            identity: Arc::new(node.identity.clone()),
            proof_signer: signer.public(),
            proof_trust,
            offer_trust,
        })
    }

    fn trust_for_signer(&mut self, node: &Node, signer: &Identity) -> Result<Arc<Trust>> {
        if self.proof_signer != signer.public() {
            self.proof_trust = Arc::new(proof_trust(node, signer)?);
            self.proof_signer = signer.public();
        }
        Ok(Arc::clone(&self.proof_trust))
    }

    pub(crate) fn is_shared_local(&self, local: SocketAddr) -> bool {
        self.sockets
            .iter()
            .any(|socket| socket.is_shared() && socket.local_addr() == local)
    }

    pub(crate) fn poll_and_deliver(&mut self, node: &mut Node, tun: &mut Tun, wall: u64, now: u64) -> Result<()> {
        let policy = Arc::clone(&self.policy);
        let context = ServiceContext {
            policy: &policy,
            device: self.device,
        };
        self.read_queries(node, &context, wall, now)?;
        let _ = node.guest_gateway_tick(wall, now);
        let mut pending = node.guest_gateway_drain_outbox().into_iter();
        while let Some((local, target, frame)) = pending.next() {
            let Some(socket) = self.outbox_socket(local, target) else {
                continue;
            };
            if let Err(error) = socket.send_to(None, target, &frame)
                && gateway_outbox_retryable(&error)
            {
                let mut retry = Vec::with_capacity(1 + pending.len());
                retry.push((local, target, frame));
                retry.extend(pending);
                node.guest_gateway_requeue_outbox(retry);
                break;
            }
        }
        self.prune_registrations(node, wall);
        if now >= self.next_revalidate {
            self.next_revalidate = now.saturating_add(REVALIDATE_MS);
            self.revalidate(node, wall);
        }
        let mut delivered = 0usize;
        let mut index = 0usize;
        while index < self.sessions.len() {
            let result = self.sessions[index].peer.tick(wall, now);
            if result.is_err() {
                self.remove_session(index, node);
                continue;
            }
            while delivered < MAX_DELIVER {
                let Some(packet) = self.sessions[index].peer.receive_ip(wall, now) else {
                    break;
                };
                delivered += 1;
                match tun.write_packet(&packet) {
                    Ok(()) => {}
                    Err(Error::Io(error)) if error.kind() == ErrorKind::WouldBlock => break,
                    Err(error) => {
                        node.record_drop(error);
                        break;
                    }
                }
            }
            if self.sessions[index].peer.outbound_proof().is_none()
                && self.sessions[index].peer.inbound_proof().is_none()
            {
                self.remove_session(index, node);
                continue;
            }
            index += 1;
        }
        Ok(())
    }

    pub(crate) fn send_from_tun(&mut self, node: &mut Node, packet: &[u8], wall: u64, now: u64) -> bool {
        let Ok(view) = PacketView::parse(packet) else {
            return false;
        };
        let destination = view.destination();
        let active_guest = node.guest_address_at(destination, wall);
        let mut revoked = Vec::new();
        for (index, session) in self.sessions.iter().enumerate() {
            if session.key.guest_address != destination {
                continue;
            }
            let guest_epoch = if session.member_initiated {
                session
                    .peer
                    .outbound_proof()
                    .map(|proof| proof.target().address().policy_epoch())
            } else {
                session
                    .peer
                    .inbound_proof()
                    .map(|proof| proof.initiator().address().policy_epoch())
            };
            let valid = active_guest.as_ref().is_some_and(|guest| {
                guest.address == destination
                    && guest.subject.public() == session.guest_public
                    && guest.generation == session.guest_generation
                    && guest_epoch.is_none_or(|epoch| guest.policy_epoch == epoch)
            });
            if !valid {
                revoked.push(index);
            }
        }
        for index in revoked.into_iter().rev() {
            let session = &self.sessions[index];
            let authorization = session.authorization;
            let guest_generation = session.guest_generation;
            let policy_version = session.policy_version;
            let stale_authorization = active_guest.as_ref().is_none_or(|guest| {
                guest.address != destination
                    || guest.subject.public() != session.guest_public
                    || guest.generation != guest_generation
            });
            if stale_authorization {
                let _ = self
                    .versions
                    .revoke(authorization, guest_generation, policy_version, wall);
                let _ = self.sessions[index]
                    .peer
                    .revoke(authorization, guest_generation, policy_version, wall);
            }
            self.remove_session(index, node);
        }
        if active_guest.is_none() && node.guest_address_claimed(destination) {
            return true;
        }
        let current_source = self
            .registrations
            .iter()
            .filter(|reg| reg.guest_address == destination && reg.expires > wall)
            .max_by_key(|reg| reg.expires)
            .map(|reg| reg.source);
        let mut stale = Vec::new();
        for (index, session) in self.sessions.iter().enumerate() {
            if session.key.guest_address != destination
                || !session.member_initiated
                || session.peer.session_ready()
                || now.saturating_sub(session.created_ms) < PENDING_REHOME_MS
            {
                continue;
            }
            let Some(origin) = session.offer.as_ref() else {
                continue;
            };
            if current_source.is_some_and(|source| source != origin.peer) {
                stale.push(index);
            }
        }
        for index in stale.into_iter().rev() {
            let session = self.sessions.remove(index);
            self.seen.retain(|seen| seen.guest != session.guest_public);
            let _ = self.rebuild_session_index();
        }
        let matching: Vec<usize> = self
            .sessions
            .iter()
            .enumerate()
            .filter(|(_, session)| session.key.guest_address == destination)
            .map(|(index, _)| index)
            .collect();
        for index in matching {
            if let Some(origin) = self.sessions[index].offer.as_ref()
                && !self.sessions[index].peer.session_ready()
                && let Some(socket) = self
                    .sockets
                    .iter()
                    .find(|socket| socket.local_addr() == origin.discovery)
            {
                let _ = socket.send_to(None, origin.peer, &origin.bytes);
            }
            if let Some(session) = self.sessions.get_mut(index)
                && session.peer.send_ip(packet, wall, now).is_ok()
            {
                return true;
            }
        }
        let Some(guest) = active_guest else {
            return node.guest_address_claimed(destination);
        };
        if self.sessions.len() >= MAX_SESSIONS {
            return true;
        }
        // 目标是受管 Guest 地址时，Policy 或注册失败都必须丢弃，不能回落到旧 Host 路径。
        let Some(registration) = self
            .registrations
            .iter()
            .filter(|reg| {
                reg.guest_address == destination && reg.expires > wall && reg.guest_public == guest.subject.public()
            })
            .max_by_key(|reg| reg.expires)
            .copied()
        else {
            return true;
        };
        let Some(transport) = view.firewall_transport() else {
            return true;
        };
        let (source_port, destination_port) = transport.ports().unwrap_or((0, 0));
        if matches!(
            transport.protocol(),
            authorization::PROTOCOL_TCP | authorization::PROTOCOL_UDP
        ) && (source_port == 0 || destination_port == 0)
        {
            return true;
        }
        let source = view.source();
        let family = if source.is_ipv4() { 4 } else { 6 };
        if source.is_ipv4() != destination.is_ipv4() {
            return true;
        }
        let Some(entry) = local_target(node, &wire::TargetSelector::Ip(source), family, wall) else {
            return true;
        };
        let Some(acl_expires) = policy_expiry(
            node,
            &PolicyFlow {
                src_node: node.id(),
                dst_node: guest.subject.id(),
                source,
                destination,
                protocol: transport.protocol(),
                source_port,
                destination_port,
            },
            wall,
        ) else {
            return true;
        };
        let Some(view) = node.access_gate.management_view.as_ref() else {
            return true;
        };
        if !view.active() || node.management_pending() {
            return true;
        }
        let policy_version = view.version.load(Ordering::Acquire).max(1);
        let signer = current_signer(node);
        let Ok(member_subject) = SubjectIdentity::member(node.identity.public()) else {
            return true;
        };
        let Ok(initiator) = Endpoint::new(
            member_subject,
            node.identity.noise_public(),
            match AddressGeneration::new(source, entry.generation, entry.policy_epoch) {
                Ok(address) => address,
                Err(_) => return true,
            },
        ) else {
            return true;
        };
        let Ok(target) = Endpoint::new(
            guest.subject,
            registration.guest_noise,
            match AddressGeneration::new(destination, guest.generation, guest.policy_epoch) {
                Ok(address) => address,
                Err(_) => return true,
            },
        ) else {
            return true;
        };
        let (source_ports, destination_ports) = match transport.protocol() {
            authorization::PROTOCOL_TCP | authorization::PROTOCOL_UDP => (
                PortRange {
                    start: source_port,
                    end: source_port,
                },
                PortRange {
                    start: destination_port,
                    end: destination_port,
                },
            ),
            authorization::PROTOCOL_ICMP | authorization::PROTOCOL_ICMPV6 => (PortRange::ANY, PortRange::ANY),
            _ => return true,
        };
        let authorization = authorization::authorization_ref(&FlowScope {
            network: node.trust.network,
            initiator: member_subject,
            target: guest.subject,
            source,
            destination,
            protocol: transport.protocol(),
            source_ports,
            destination_ports,
        });
        let not_before = wall.saturating_sub(1);
        let expires = (wall.saturating_add(PROOF_TTL_SECS))
            .min(guest.valid_until)
            .min(entry.valid_until)
            .min(acl_expires);
        if expires <= not_before {
            return true;
        }
        let request = IssueRequest {
            network: node.trust.network,
            initiator,
            target,
            protocol: transport.protocol(),
            source_ports,
            destination_ports,
            authorization,
            generation: guest.generation,
            policy_version,
            not_before,
            expires,
        };
        let Ok(proof_bytes) = authorization::issue(signer, &request) else {
            return true;
        };
        let Ok(proof) = <[u8; wire::RECORD_LEN]>::try_from(proof_bytes) else {
            return true;
        };
        let offer = match (wire::Offer {
            network: node.trust.network,
            proof,
        })
        .encode()
        {
            Ok(offer) => offer,
            Err(_) => return true,
        };
        let Some(socket_index) = self
            .sockets
            .iter()
            .position(|socket| socket.local_addr() == registration.discovery)
        else {
            return true;
        };
        let Ok(trust) = self.trust_for_signer(node, signer) else {
            return true;
        };
        let Ok(verified) = trust.verify(&proof, wall) else {
            return true;
        };
        if !self.versions.admit(&verified, wall) {
            return true;
        }
        let sender = self.sockets[socket_index].sender();
        let Ok(label) = self.session_index.allocate_label() else {
            return true;
        };
        let Ok(mut peer) = PeerSession::new(
            Arc::clone(&self.identity),
            SubjectKind::Member,
            source,
            entry.generation,
            entry.policy_epoch,
            trust,
            sender,
        ) else {
            return true;
        };
        if peer.set_local_label(label).is_err()
            || peer.set_peer(registration.source).is_err()
            || peer.install_verified_proof(verified, wall).is_err()
        {
            return true;
        }
        if self.sockets[socket_index]
            .send_to(None, registration.source, &offer)
            .is_err()
        {
            return true;
        }
        let sent = peer.send_ip(packet, wall, now);
        if sent.is_err() {
            return true;
        }
        self.sessions.push(Session {
            local: registration.discovery,
            key: FlowKey {
                guest: guest.subject.id(),
                guest_address: destination,
                target_address: source,
                protocol: transport.protocol(),
                source_port,
                destination_port,
            },
            member_initiated: true,
            created_ms: now,
            offer: Some(OfferOrigin {
                bytes: offer.to_vec(),
                discovery: registration.discovery,
                peer: registration.source,
            }),
            peer,
            guest_public: guest.subject.public(),
            guest_generation: guest.generation,
            target_generation: entry.generation,
            authorization,
            policy_version,
            proof_expires: expires,
        });
        let _ = self.rebuild_session_index();
        true
    }

    /// Chooses the shared Member tuple that can actually reach the target. A relation peer is
    /// never reachable from the loopback socket a Guest used as its bootstrap, even though the
    /// gateway queued the frame against that discovery local address.
    fn outbox_socket(&self, local: SocketAddr, target: SocketAddr) -> Option<&UdpSocketHandle> {
        let family = target.is_ipv4();
        let exact = || self.sockets.iter().find(|socket| socket.local_addr() == local);
        if target.ip().is_loopback() {
            return exact().or_else(|| {
                self.sockets
                    .iter()
                    .find(|socket| socket.local_addr().is_ipv4() == family)
            });
        }
        self.sockets
            .iter()
            .find(|socket| {
                let address = socket.local_addr();
                address.is_ipv4() == family && !address.ip().is_loopback()
            })
            .or_else(exact)
            .or_else(|| {
                self.sockets
                    .iter()
                    .find(|socket| socket.local_addr().is_ipv4() == family)
            })
    }

    pub(crate) fn close(&mut self) {
        self.sessions.clear();
        self.session_index = SessionIndex::default();
        self.registrations.clear();
        self.routes.clear();
        self.routes_suspended = false;
    }

    /// Withdraw exact Guest routes before the host-owned address lifecycle removes their
    /// preferred local source addresses. Sessions and registrations stay authoritative and are
    /// filtered again when the view returns.
    pub(crate) fn withdraw_routes(&mut self) {
        self.routes.clear();
        self.routes_suspended = true;
    }

    /// Recreate only missing exact Guest routes for currently valid registrations and sessions
    /// after the host-owned address view is materialized again.
    pub(crate) fn restore_routes(&mut self, node: &Node, wall: u64) {
        if !self.routes_suspended || node.address_view().is_none() {
            return;
        }
        let mut restored = BTreeMap::new();
        for registration in &self.registrations {
            if registration.expires <= wall
                || self.routes.contains_key(&registration.guest_address)
                || restored.contains_key(&registration.guest_address)
            {
                continue;
            }
            let Some(guest) = node.guest_address_at(registration.guest_address, wall) else {
                continue;
            };
            if guest.address != registration.guest_address || guest.subject.public() != registration.guest_public {
                continue;
            }
            let source = local_source(node, registration.guest_address, wall);
            if let Ok(route) =
                Network::open_route_current(self.device, registration.guest_address, source, &self.policy)
            {
                restored.insert(registration.guest_address, route);
            }
        }
        for session in &self.sessions {
            if session.proof_expires <= wall
                || self.routes.contains_key(&session.key.guest_address)
                || restored.contains_key(&session.key.guest_address)
            {
                continue;
            }
            let Some(guest) = node.guest_address_at(session.key.guest_address, wall) else {
                continue;
            };
            if guest.address != session.key.guest_address
                || guest.subject.public() != session.guest_public
                || guest.generation != session.guest_generation
            {
                continue;
            }
            let family = if session.key.guest_address.is_ipv4() { 4 } else { 6 };
            let target_ok = local_target(
                node,
                &wire::TargetSelector::Ip(session.key.target_address),
                family,
                wall,
            )
            .is_some_and(|entry| entry.generation == session.target_generation);
            let source = if target_ok {
                Some(session.key.target_address)
            } else {
                local_source(node, session.key.guest_address, wall)
            };
            if let Ok(route) = Network::open_route_current(self.device, session.key.guest_address, source, &self.policy)
            {
                restored.insert(session.key.guest_address, route);
            }
        }
        self.routes.extend(restored);
        self.routes_suspended = false;
    }

    fn rebuild_session_index(&mut self) -> Result<()> {
        let Self {
            session_index,
            sessions,
            ..
        } = self;
        session_index.rebuild(sessions.iter().map(|session| &session.peer))
    }

    fn drop_route_if_unused(&mut self, guest: IpAddr) {
        if !self.sessions.iter().any(|session| session.key.guest_address == guest)
            && !self
                .registrations
                .iter()
                .any(|registration| registration.guest_address == guest)
        {
            self.routes.remove(&guest);
        }
    }

    fn remove_session(&mut self, index: usize, _node: &Node) {
        if index >= self.sessions.len() {
            return;
        }
        let session = self.sessions.remove(index);
        let guest = session.key.guest_address;
        self.seen.retain(|seen| seen.guest != session.guest_public);
        self.drop_route_if_unused(guest);
        let _ = self.rebuild_session_index();
    }

    fn prune_registrations(&mut self, node: &Node, wall: u64) {
        let mut removed = Vec::new();
        self.registrations.retain(|registration| {
            let active = registration.expires > wall
                && node
                    .guest_address_at(registration.guest_address, wall)
                    .is_some_and(|guest| {
                        guest.address == registration.guest_address
                            && guest.subject.public() == registration.guest_public
                    });
            if !active {
                removed.push(registration.guest_address);
            }
            active
        });
        for guest in removed {
            self.drop_route_if_unused(guest);
        }
    }

    fn revalidate(&mut self, node: &Node, wall: u64) {
        let mut remove = Vec::new();
        for index in 0..self.sessions.len() {
            let key = self.sessions[index].key;
            let member_initiated = self.sessions[index].member_initiated;
            let guest_public = self.sessions[index].guest_public;
            let guest_generation = self.sessions[index].guest_generation;
            let target_generation = self.sessions[index].target_generation;
            let authorization = self.sessions[index].authorization;
            let proof_expires = self.sessions[index].proof_expires;
            let proof_epochs = if member_initiated {
                self.sessions[index].peer.outbound_proof().map(|proof| {
                    (
                        proof.target().address().policy_epoch(),
                        proof.initiator().address().policy_epoch(),
                    )
                })
            } else {
                self.sessions[index].peer.inbound_proof().map(|proof| {
                    (
                        proof.initiator().address().policy_epoch(),
                        proof.target().address().policy_epoch(),
                    )
                })
            };
            let guest = node.guest_address_at(key.guest_address, wall);
            let guest_ok = guest.as_ref().is_some_and(|guest| {
                guest.subject.public() == guest_public
                    && guest.generation == guest_generation
                    && guest.address == key.guest_address
                    && proof_epochs.is_none_or(|(guest_epoch, _)| guest.policy_epoch == guest_epoch)
            });
            let family = if key.guest_address.is_ipv4() { 4 } else { 6 };
            let entry = local_target(node, &wire::TargetSelector::Ip(key.target_address), family, wall);
            let target_ok = entry.as_ref().is_some_and(|entry| {
                entry.generation == target_generation
                    && proof_epochs.is_none_or(|(_, target_epoch)| entry.policy_epoch == target_epoch)
            });
            let acl_expires = guest.as_ref().and_then(|guest| {
                if member_initiated {
                    policy_expiry(
                        node,
                        &PolicyFlow {
                            src_node: node.id(),
                            dst_node: guest.subject.id(),
                            source: key.target_address,
                            destination: key.guest_address,
                            protocol: key.protocol,
                            source_port: key.source_port,
                            destination_port: key.destination_port,
                        },
                        wall,
                    )
                } else {
                    policy_expiry(
                        node,
                        &PolicyFlow {
                            src_node: guest.subject.id(),
                            dst_node: node.id(),
                            source: key.guest_address,
                            destination: key.target_address,
                            protocol: key.protocol,
                            source_port: key.source_port,
                            destination_port: key.destination_port,
                        },
                        wall,
                    )
                }
            });
            if !(guest_ok && target_ok && acl_expires.is_some()) || proof_expires <= wall {
                if !guest_ok {
                    let guest_removed = guest.as_ref().is_none_or(|guest| {
                        guest.subject.public() != guest_public
                            || guest.generation != guest_generation
                            || guest.address != key.guest_address
                    });
                    if guest_removed {
                        let policy_version = self.sessions[index].policy_version;
                        let _ = self
                            .versions
                            .revoke(authorization, guest_generation, policy_version, wall);
                        let _ = self.sessions[index]
                            .peer
                            .revoke(authorization, guest_generation, policy_version, wall);
                    }
                }
                remove.push(index);
                continue;
            }
            if !member_initiated || proof_expires.saturating_sub(wall) > PROOF_REFRESH_MARGIN_SECS {
                continue;
            }
            let (Some(guest), Some(entry), Some(acl_expires)) = (guest, entry, acl_expires) else {
                remove.push(index);
                continue;
            };
            let Some(view) = node.access_gate.management_view.as_ref() else {
                remove.push(index);
                continue;
            };
            if !view.active() || node.management_pending() {
                remove.push(index);
                continue;
            }
            let policy_version = view.version.load(Ordering::Acquire).max(1);
            let Some(proof) = self.sessions[index].peer.outbound_proof() else {
                remove.push(index);
                continue;
            };
            let Some((source_ports, destination_ports)) =
                flow_ports(key.protocol, key.source_port, key.destination_port)
            else {
                remove.push(index);
                continue;
            };
            let not_before = wall.saturating_sub(1);
            let expires = wall
                .saturating_add(PROOF_TTL_SECS)
                .min(guest.valid_until)
                .min(entry.valid_until)
                .min(acl_expires);
            if expires <= not_before {
                remove.push(index);
                continue;
            }
            let request = IssueRequest {
                network: node.trust.network,
                initiator: proof.initiator(),
                target: proof.target(),
                protocol: key.protocol,
                source_ports,
                destination_ports,
                authorization,
                generation: guest.generation,
                policy_version,
                not_before,
                expires,
            };
            let signer = current_signer(node);
            let Ok(proof_bytes) = authorization::issue(signer, &request) else {
                continue;
            };
            let Ok(trust) = self.trust_for_signer(node, signer) else {
                continue;
            };
            let Ok(verified) = trust.verify(&proof_bytes, wall) else {
                continue;
            };
            if !self.versions.admit(&verified, wall) {
                continue;
            }
            if self.sessions[index]
                .peer
                .send_renewal_offer_verified(&proof_bytes, verified, wall)
                .is_ok()
            {
                let renewed = <[u8; wire::RECORD_LEN]>::try_from(proof_bytes.as_slice())
                    .ok()
                    .and_then(|proof| {
                        wire::Offer {
                            network: node.trust.network,
                            proof,
                        }
                        .encode()
                        .ok()
                    });
                let session = &mut self.sessions[index];
                if let (Some(origin), Some(renewed)) = (session.offer.as_mut(), renewed) {
                    origin.bytes = renewed.to_vec();
                }
                session.policy_version = policy_version;
                session.proof_expires = expires;
            }
        }
        for index in remove.into_iter().rev() {
            let session = self.sessions.remove(index);
            let guest = session.key.guest_address;
            self.seen.retain(|seen| seen.guest != session.guest_public);
            self.drop_route_if_unused(guest);
        }
    }

    fn rate_allow(&mut self, source: SocketAddr, wall: u64) -> bool {
        let bucket = wall / RATE_WINDOW_SECS;
        if !self.rate.contains_key(&source) && self.rate.len() >= RATE_SOURCE_LIMIT {
            self.rate.retain(|_, (start, _)| *start == bucket);
            if self.rate.len() >= RATE_SOURCE_LIMIT {
                return false;
            }
        }
        let entry = self.rate.entry(source).or_insert((bucket, 0));
        if entry.0 != bucket {
            *entry = (bucket, 0);
        }
        if entry.1 >= RATE_LIMIT_PER_SOURCE {
            return false;
        }
        entry.1 = entry.1.saturating_add(1);
        true
    }

    fn accept_offer(
        &mut self,
        node: &mut Node,
        context: &ServiceContext,
        socket_index: usize,
        offer: wire::Offer,
        wall: u64,
        now: u64,
    ) -> Result<bool> {
        if offer.network != node.trust.network {
            return Ok(false);
        }
        let proof = match self.offer_trust.verify(&offer.proof, wall) {
            Ok(proof) => proof,
            Err(_) => return Ok(false),
        };
        let target = proof.target();
        if target.subject().kind() != SubjectKind::Member
            || target.subject().public() != node.identity.public()
            || node_id(&target.subject().public()) != node.id()
            || target.noise() != node.identity.noise_public()
        {
            return Ok(false);
        }
        let family = if target.address().address().is_ipv4() { 4 } else { 6 };
        let Some(entry) = node.address_view().and_then(|view| {
            view.entries.into_iter().find(|entry| {
                entry.node == node.id()
                    && entry.address == target.address().address()
                    && entry.valid_until > wall
                    && entry.address.is_ipv4() == (family == 4)
                    && entry.generation == target.address().generation()
                    && entry.policy_epoch == target.address().policy_epoch()
            })
        }) else {
            return Ok(false);
        };
        let initiator = proof.initiator();
        if initiator.subject().kind() != SubjectKind::Guest {
            return Ok(false);
        }
        let Some(guest) = node.guest_address_at(initiator.address().address(), wall) else {
            return Ok(false);
        };
        if guest.address != initiator.address().address()
            || guest.subject.public() != initiator.subject().public()
            || guest.subject.kind() != SubjectKind::Guest
            || guest.generation != initiator.address().generation()
            || guest.policy_epoch != initiator.address().policy_epoch()
            || guest.valid_until <= wall
        {
            return Ok(false);
        }
        let protocol = proof.protocol();
        let (source_port, destination_port) = match protocol {
            authorization::PROTOCOL_TCP | authorization::PROTOCOL_UDP => {
                (proof.source_ports().start, proof.destination_ports().start)
            }
            authorization::PROTOCOL_ICMP | authorization::PROTOCOL_ICMPV6 => (0, 0),
            _ => return Ok(false),
        };
        if matches!(protocol, authorization::PROTOCOL_TCP | authorization::PROTOCOL_UDP)
            && (source_port == 0 || destination_port == 0)
        {
            return Ok(false);
        }
        let flow = Flow {
            initiator_public: initiator.subject().public(),
            target_public: node.identity.public(),
            source: initiator.address().address(),
            destination: target.address().address(),
            protocol,
            source_port,
            destination_port,
        };
        if !proof.matches_flow(&flow, wall) {
            return Ok(false);
        }
        let Some(acl_expires) = policy_expiry(
            node,
            &PolicyFlow {
                src_node: initiator.subject().id(),
                dst_node: node.id(),
                source: flow.source,
                destination: flow.destination,
                protocol,
                source_port,
                destination_port,
            },
            wall,
        ) else {
            return Ok(false);
        };
        if acl_expires <= wall || proof.expires() <= wall {
            return Ok(false);
        }
        if !self.versions.admit(&proof, wall) {
            return Ok(false);
        }
        if socket_index >= self.sockets.len() {
            return Ok(false);
        }
        let discovery = self.sockets[socket_index].local_addr();
        let key = FlowKey {
            guest: initiator.subject().id(),
            guest_address: flow.source,
            target_address: flow.destination,
            protocol,
            source_port,
            destination_port,
        };
        if let Some(index) = self
            .sessions
            .iter()
            .position(|session| !session.member_initiated && session.key == key)
        {
            let endpoint_ok = self.sessions[index].peer.inbound_proof().is_some_and(|old| {
                old.initiator().address().generation() == guest.generation
                    && old.initiator().address().policy_epoch() == guest.policy_epoch
                    && old.target().address().generation() == target.address().generation()
                    && old.target().address().policy_epoch() == target.address().policy_epoch()
            });
            if endpoint_ok {
                match self.sessions[index].peer.refresh_verified_proof(proof, wall) {
                    Ok(true) => {
                        let session = &mut self.sessions[index];
                        session.local = discovery;
                        session.guest_public = guest.subject.public();
                        session.guest_generation = guest.generation;
                        session.target_generation = entry.generation;
                        session.authorization = proof.authorization();
                        session.policy_version = proof.policy_version();
                        session.proof_expires = proof.expires();
                        return Ok(true);
                    }
                    Ok(false) => return Ok(false),
                    Err(_) => {
                        self.remove_session(index, node);
                    }
                }
            } else {
                self.remove_session(index, node);
            }
        }
        if self.sessions.len() >= MAX_SESSIONS {
            return Ok(false);
        }
        let mut new_route = false;
        if !self.routes_suspended
            && let Entry::Vacant(entry) = self.routes.entry(flow.source)
        {
            let Ok(route) =
                Network::open_route_current(context.device, flow.source, Some(flow.destination), context.policy)
            else {
                return Ok(false);
            };
            entry.insert(route);
            new_route = true;
        }
        let sender = self.sockets[socket_index].sender();
        let Ok(label) = self.session_index.allocate_label() else {
            return Ok(false);
        };
        let mut peer = match PeerSession::new(
            Arc::clone(&self.identity),
            SubjectKind::Member,
            flow.destination,
            target.address().generation(),
            target.address().policy_epoch(),
            Arc::clone(&self.offer_trust),
            sender,
        ) {
            Ok(peer) => peer,
            Err(_) => {
                if new_route {
                    self.drop_route_if_unused(flow.source);
                }
                return Ok(false);
            }
        };
        if peer.set_local_label(label).is_err() || peer.install_verified_proof(proof, wall).is_err() {
            if new_route {
                self.drop_route_if_unused(flow.source);
            }
            return Ok(false);
        }
        self.sessions.push(Session {
            local: discovery,
            key,
            member_initiated: false,
            created_ms: now,
            offer: None,
            peer,
            guest_public: initiator.subject().public(),
            guest_generation: guest.generation,
            target_generation: entry.generation,
            authorization: proof.authorization(),
            policy_version: proof.policy_version(),
            proof_expires: proof.expires(),
        });
        let _ = self.rebuild_session_index();
        Ok(true)
    }

    fn read_queries(&mut self, node: &mut Node, context: &ServiceContext, wall: u64, now: u64) -> Result<()> {
        if now >= self.next_cookie_rotate {
            self.cookies.rotate()?;
            self.next_cookie_rotate = now.saturating_add(COOKIE_ROTATE_MS);
        }
        let socket_count = self.sockets.len();
        for socket_index in 0..socket_count {
            if self.sockets[socket_index].is_shared() {
                continue;
            }
            let discovery = self.sockets[socket_index].local_addr();
            for _ in 0..MAX_DATAGRAMS {
                let mut buffer = [0u8; 2048];
                let (length, from) = match self.sockets[socket_index].recv_from(&mut buffer) {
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
                let _ = self.handle_datagram(
                    node,
                    context,
                    socket_index,
                    discovery,
                    from,
                    &buffer[..length],
                    wall,
                    now,
                )?;
            }
        }
        Ok(())
    }

    /// 处理来自实际 Member socket 的唯一读取循环交付的 Guest 数据包/GGP1 报文。
    ///
    /// 返回 `Ok(true)` 表示该报文已由 Guest 数据包入口接管（包括按既有规则静默拒绝的
    /// 控制帧），`Ok(false)` 表示不属于数据包会话，交回 Member 普通入口继续校验。
    pub(crate) fn handle_shared_datagram(
        &mut self,
        node: &mut Node,
        local: SocketAddr,
        from: SocketAddr,
        datagram: &[u8],
        wall: u64,
        now: u64,
    ) -> Result<bool> {
        let Some(socket_index) = self
            .sockets
            .iter()
            .position(|socket| socket.is_shared() && socket.local_addr() == local)
        else {
            return Err(bad());
        };
        if now >= self.next_cookie_rotate {
            self.cookies.rotate()?;
            self.next_cookie_rotate = now.saturating_add(COOKIE_ROTATE_MS);
        }
        self.sockets[socket_index].record_accepted(from);
        let policy = Arc::clone(&self.policy);
        let context = ServiceContext {
            policy: &policy,
            device: self.device,
        };
        self.handle_datagram(node, &context, socket_index, local, from, datagram, wall, now)
    }

    #[allow(clippy::too_many_arguments)]
    fn handle_datagram(
        &mut self,
        node: &mut Node,
        context: &ServiceContext,
        socket_index: usize,
        discovery: SocketAddr,
        from: SocketAddr,
        datagram: &[u8],
        wall: u64,
        now: u64,
    ) -> Result<bool> {
        if datagram.starts_with(b"GGP1") {
            let _ = node.guest_gateway_guest_datagram(from, discovery, datagram, wall, now);
            return Ok(true);
        }
        if datagram.starts_with(&wire::REGISTER_MAGIC) {
            if let Ok(register) = wire::Register::decode(datagram) {
                self.handle_registration(
                    node,
                    context,
                    ReplyTarget {
                        index: socket_index,
                        discovery,
                    },
                    &register,
                    from,
                    wall,
                )?;
            }
            return Ok(true);
        }
        if datagram.starts_with(&wire::OFFER_MAGIC) {
            if let Ok(offer) = wire::Offer::decode(datagram) {
                let _ = self.accept_offer(node, context, socket_index, offer, wall, now)?;
            }
            // Offer 只能经 accept_offer 的证明、地址代次与 ACL 校验进入，不再
            // 回落给已有会话解析，避免被拒绝的旧代次 Offer 绕过共享水位。
            return Ok(true);
        }
        let Ok(query) = wire::Query::decode(datagram) else {
            if datagram.starts_with(&wire::QUERY_MAGIC) {
                return Ok(true);
            }
            return match self.dispatch_datagram(discovery, datagram, from, wall, now)? {
                FeedOutcome::NotMine => Ok(false),
                FeedOutcome::Consumed => Ok(true),
                FeedOutcome::AuthFailed => {
                    node.record_drop(Error::Invalid("GUEST_SESSION_AUTH_FAILED"));
                    Ok(true)
                }
            };
        };
        let scope = SessionScope::Authorized(node.trust.network).bytes();
        if query.network != node.trust.network || !self.rate_allow(from, wall) {
            return Ok(true);
        }
        if !query_time_valid(&query, wall) {
            return Ok(true);
        }
        if query.cookie == [0; 16] {
            // 首次请求只发无状态 Cookie；Guest 必须用该 Cookie 重签完整查询。
            if !query_signature_valid(&query) {
                return Ok(true);
            }
            let Ok(retry) = self.cookies.retry(scope, from, query.request, wall) else {
                return Ok(true);
            };
            let Ok(encoded) = retry.encode() else {
                return Ok(true);
            };
            self.send_reply(socket_index, &encoded, from)?;
            return Ok(true);
        }
        if !self.cookies.verify(scope, from, query.request, &query.cookie, wall) {
            if query_signature_valid(&query)
                && let Ok(retry) = self.cookies.retry(scope, from, query.request, wall)
                && let Ok(encoded) = retry.encode()
            {
                self.send_reply(socket_index, &encoded, from)?;
            }
            return Ok(true);
        }
        if !query_signature_valid(&query) {
            return Ok(true);
        }
        while self.seen.front().is_some_and(|seen| seen.expires <= wall) {
            self.seen.pop_front();
        }
        if let Some(seen) = self
            .seen
            .iter()
            .find(|seen| seen.guest == query.guest_public && seen.request == query.request)
        {
            if seen.source == from {
                let reply = seen.reply.clone();
                self.send_reply(socket_index, &reply, from)?;
            }
            return Ok(true);
        }
        let signer = current_signer(node);
        let answer = self.answer_query(node, context, discovery, signer, &query, wall, now);
        let mut reply = match answer {
            Ok((proof, candidate)) => wire::Reply {
                network: query.network,
                request: query.request,
                status: wire::ReplyStatus::Ok,
                candidate: Some(candidate),
                proof: Some(proof),
                issuer: [0; 32],
                signature: [0; 64],
            },
            Err(_) => wire::Reply::unavailable(query.network, query.request),
        };
        reply.issuer = signer.public();
        let input = reply.signing_input().map_err(|_| bad())?;
        reply.signature = signer.sign(&input);
        let encoded = reply.encode().map_err(|_| bad())?;
        if self.seen.len() >= SEEN_LIMIT {
            self.seen.pop_front();
        }
        let seen = SeenQuery {
            guest: query.guest_public,
            request: query.request,
            source: from,
            expires: wall.saturating_add(SEEN_TTL_SECS),
            reply: encoded.clone(),
        };
        self.seen.push_back(seen);
        self.send_reply(socket_index, &encoded, from)?;
        Ok(true)
    }

    fn handle_registration(
        &mut self,
        node: &mut Node,
        context: &ServiceContext,
        target: ReplyTarget,
        register: &wire::Register,
        from: SocketAddr,
        wall: u64,
    ) -> Result<()> {
        let socket_index = target.index;
        let discovery = target.discovery;
        if register.network != node.trust.network
            || !register_time_valid(register, wall)
            || !self.rate_allow(from, wall)
        {
            return Ok(());
        }
        let scope = SessionScope::Authorized(node.trust.network).bytes();
        if register.cookie == [0; 16] {
            if register_signature_valid(register)
                && let Ok(retry) = self.cookies.retry(scope, from, register.request, wall)
                && let Ok(encoded) = retry.encode()
            {
                self.send_reply(socket_index, &encoded, from)?;
            }
            return Ok(());
        }
        if !self
            .cookies
            .verify(scope, from, register.request, &register.cookie, wall)
        {
            if register_signature_valid(register)
                && let Ok(retry) = self.cookies.retry(scope, from, register.request, wall)
                && let Ok(encoded) = retry.encode()
            {
                self.send_reply(socket_index, &encoded, from)?;
            }
            return Ok(());
        }
        if !register_signature_valid(register) {
            return Ok(());
        }
        let Some(guest) = node.guest_address_at(register.guest_address, wall) else {
            return Ok(());
        };
        if guest.address != register.guest_address || guest.subject.public() != register.guest_public {
            return Ok(());
        }
        if !self.routes_suspended
            && let Entry::Vacant(entry) = self.routes.entry(register.guest_address)
        {
            let source = local_source(node, register.guest_address, wall);
            let Ok(route) = Network::open_route_current(context.device, register.guest_address, source, context.policy)
            else {
                return Ok(());
            };
            entry.insert(route);
        }
        self.registrations
            .retain(|reg| !(reg.guest_address == register.guest_address && reg.guest_public == register.guest_public));
        if self.registrations.len() >= MAX_REGISTRATIONS {
            self.registrations.remove(0);
        }
        self.registrations.push(GuestRegistration {
            guest_public: register.guest_public,
            guest_address: register.guest_address,
            guest_noise: register.guest_noise,
            source: from,
            discovery,
            expires: wall.saturating_add(REGISTRATION_TTL_SECS),
        });
        if let Err(error) = node.guest_gateway_mirror_registration(
            discovery,
            crate::peering::guest::GuestGatewayMirror {
                from,
                public: register.guest_public,
                noise: register.guest_noise,
                address: register.guest_address,
                issued_at: register.issued_at,
            },
            wall,
        ) {
            node.record_drop(error);
        }
        Ok(())
    }

    fn send_reply(&self, socket_index: usize, bytes: &[u8], to: SocketAddr) -> Result<()> {
        let Some(socket) = self.sockets.get(socket_index) else {
            return Err(bad());
        };
        match socket.send_to(None, to, bytes) {
            Ok(_) => Ok(()),
            Err(Error::Io(error)) if matches!(error.kind(), ErrorKind::WouldBlock | ErrorKind::Interrupted) => Ok(()),
            Err(Error::Rpc(RpcFailure::PermissionDenied)) => Ok(()),
            Err(error) => Err(error),
        }
    }

    fn dispatch_datagram(
        &mut self,
        local: SocketAddr,
        datagram: &[u8],
        from: SocketAddr,
        wall: u64,
        now: u64,
    ) -> Result<FeedOutcome> {
        let index = if let Some((handshake, _, _)) = parse_handshake_frame(datagram) {
            self.session_index.lookup_handshake(&handshake)
        } else if let Some(label) = parse_data_label(datagram) {
            self.session_index.lookup_label(label)
        } else {
            return Ok(FeedOutcome::NotMine);
        };
        let Some(index) = index else {
            return Ok(FeedOutcome::NotMine);
        };
        let Some(session) = self.sessions.get_mut(index) else {
            return Ok(FeedOutcome::NotMine);
        };
        if session.local != local {
            return Ok(FeedOutcome::NotMine);
        }
        session.peer.feed(datagram, from, wall, now)
    }

    #[allow(clippy::too_many_arguments)]
    fn answer_query(
        &mut self,
        node: &Node,
        context: &ServiceContext,
        discovery: SocketAddr,
        signer: &Identity,
        query: &wire::Query,
        wall: u64,
        now: u64,
    ) -> Result<([u8; wire::RECORD_LEN], SocketAddr)> {
        let family = query.family;
        let guest = node.guest_address_at(query.guest_address, wall).ok_or_else(bad)?;
        if guest.address != query.guest_address || guest.subject.public() != query.guest_public {
            return Err(bad());
        }
        if guest.valid_until <= wall || guest.generation == 0 {
            return Err(bad());
        }
        let target = self
            .query_target(node, &query.selector, family, wall, now)
            .ok_or_else(bad)?;
        if target.address == guest.address {
            return Err(bad());
        }
        let acl_expires = policy_expiry(
            node,
            &PolicyFlow {
                src_node: guest.subject.id(),
                dst_node: target.subject.id(),
                source: guest.address,
                destination: target.address,
                protocol: query.protocol,
                source_port: query.source_port,
                destination_port: query.destination_port,
            },
            wall,
        )
        .ok_or_else(bad)?;
        let view = node.access_gate.management_view.as_ref().ok_or_else(bad)?;
        if !view.active() || node.management_pending() {
            return Err(bad());
        }
        let policy_version = view.version.load(Ordering::Acquire).max(1);
        let target_subject = target.subject;
        let guest_endpoint = Endpoint::new(
            guest.subject,
            query.guest_noise,
            AddressGeneration::new(guest.address, guest.generation, guest.policy_epoch)?,
        )?;
        let target_endpoint = Endpoint::new(
            target_subject,
            target.noise,
            AddressGeneration::new(target.address, target.generation, target.policy_epoch)?,
        )?;
        let (source_ports, destination_ports) = match query.protocol {
            authorization::PROTOCOL_TCP | authorization::PROTOCOL_UDP
                if query.source_port != 0 && query.destination_port != 0 =>
            {
                (
                    PortRange {
                        start: query.source_port,
                        end: query.source_port,
                    },
                    PortRange {
                        start: query.destination_port,
                        end: query.destination_port,
                    },
                )
            }
            authorization::PROTOCOL_TCP | authorization::PROTOCOL_UDP => return Err(bad()),
            authorization::PROTOCOL_ICMP | authorization::PROTOCOL_ICMPV6 => (PortRange::ANY, PortRange::ANY),
            _ => return Err(bad()),
        };
        let authorization = authorization::authorization_ref(&FlowScope {
            network: node.trust.network,
            initiator: guest.subject,
            target: target_subject,
            source: guest.address,
            destination: target.address,
            protocol: query.protocol,
            source_ports,
            destination_ports,
        });
        let not_before = wall.saturating_sub(1);
        let expires = (wall.saturating_add(PROOF_TTL_SECS))
            .min(guest.valid_until)
            .min(target.valid_until)
            .min(acl_expires);
        if expires <= not_before {
            return Err(bad());
        }
        let request = IssueRequest {
            network: node.trust.network,
            initiator: guest_endpoint,
            target: target_endpoint,
            protocol: query.protocol,
            source_ports,
            destination_ports,
            authorization,
            generation: guest.generation,
            policy_version,
            not_before,
            expires,
        };
        let proof_bytes = authorization::issue(signer, &request)?;
        let proof: [u8; wire::RECORD_LEN] = proof_bytes.try_into().map_err(|_| bad())?;
        let trust = self.trust_for_signer(node, signer)?;
        let verified = trust.verify(&proof, wall)?;
        if !matches!(target.kind, QueryTargetKind::Local) {
            let candidate = target.candidate.ok_or_else(bad)?;
            if matches!(query.selector, wire::TargetSelector::Name(_)) {
                return Ok((proof, candidate));
            }
            let offer = wire::Offer {
                network: node.trust.network,
                proof,
            }
            .encode()
            .map_err(|_| bad())?;
            if matches!(target.kind, QueryTargetKind::Member) {
                if node.native_io.native.is_some() {
                    let socket = self
                        .sockets
                        .iter()
                        .find(|socket| socket.local_addr().is_ipv4() == candidate.is_ipv4())
                        .ok_or_else(bad)?;
                    socket.send_to(None, candidate, &offer).map_err(|_| bad())?;
                } else {
                    let bind = if candidate.is_ipv4() {
                        SocketAddr::new(IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED), 0)
                    } else {
                        SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)
                    };
                    let socket = UdpSocket::bind(bind)?;
                    socket.send_to(&offer, candidate).map_err(|_| bad())?;
                }
            } else {
                let send_from = match &target.kind {
                    QueryTargetKind::Guest(registration) => registration.discovery,
                    QueryTargetKind::Member => unreachable!(),
                    QueryTargetKind::Local => unreachable!(),
                };
                let socket_index = self
                    .sockets
                    .iter()
                    .position(|socket| socket.local_addr() == send_from)
                    .ok_or_else(bad)?;
                self.sockets[socket_index]
                    .send_to(None, candidate, &offer)
                    .map_err(|_| bad())?;
            }
            return Ok((proof, candidate));
        }
        let key = FlowKey {
            guest: guest.subject.id(),
            guest_address: guest.address,
            target_address: target.address,
            protocol: query.protocol,
            source_port: query.source_port,
            destination_port: query.destination_port,
        };
        if !self.versions.admit(&verified, wall) {
            return Err(bad());
        }
        if let Some(index) = self.sessions.iter().position(|session| {
            session.key == key
                && session.guest_generation == guest.generation
                && session.target_generation == target.generation
        }) {
            let endpoint_ok = self.sessions[index].peer.inbound_proof().is_some_and(|old| {
                old.initiator().address().policy_epoch() == guest.policy_epoch
                    && old.target().address().policy_epoch() == target.policy_epoch
            });
            if endpoint_ok {
                match self.sessions[index].peer.refresh_verified_proof(verified, wall) {
                    Ok(true) => {
                        let candidate = self.sessions[index].local;
                        let session = &mut self.sessions[index];
                        session.guest_public = guest.subject.public();
                        session.authorization = verified.authorization();
                        session.policy_version = verified.policy_version();
                        session.proof_expires = verified.expires();
                        return Ok((proof, candidate));
                    }
                    Ok(false) => return Err(bad()),
                    Err(_) => self.remove_session(index, node),
                }
            } else {
                self.remove_session(index, node);
            }
        }
        if self.sessions.len() >= MAX_SESSIONS {
            return Err(bad());
        }
        // 每个 Guest 地址只安装一次精确回程路由，由最后一个会话关闭时撤销。
        if !self.routes_suspended
            && let Entry::Vacant(entry) = self.routes.entry(guest.address)
        {
            let route =
                Network::open_route_current(context.device, guest.address, Some(target.address), context.policy)?;
            entry.insert(route);
        }
        let Some(socket_index) = self.sockets.iter().position(|socket| socket.local_addr() == discovery) else {
            self.drop_route_if_unused(guest.address);
            return Err(bad());
        };
        let sender = self.sockets[socket_index].sender();
        let label = match self.session_index.allocate_label() {
            Ok(label) => label,
            Err(error) => {
                self.drop_route_if_unused(guest.address);
                return Err(error);
            }
        };
        let mut peer = match PeerSession::new(
            Arc::clone(&self.identity),
            SubjectKind::Member,
            target.address,
            target.generation,
            target.policy_epoch,
            trust,
            sender,
        ) {
            Ok(peer) => peer,
            Err(error) => {
                self.drop_route_if_unused(guest.address);
                return Err(error);
            }
        };
        if let Err(error) = peer
            .set_local_label(label)
            .and_then(|()| peer.install_verified_proof(verified, wall))
        {
            self.drop_route_if_unused(guest.address);
            return Err(error);
        }
        let candidate = discovery;
        self.sessions.push(Session {
            local: discovery,
            key,
            member_initiated: false,
            created_ms: 0,
            offer: None,
            peer,
            guest_public: guest.subject.public(),
            guest_generation: guest.generation,
            target_generation: target.generation,
            authorization: verified.authorization(),
            policy_version: verified.policy_version(),
            proof_expires: verified.expires(),
        });
        let _ = self.rebuild_session_index();
        Ok((proof, candidate))
    }
}

fn current_signer(node: &Node) -> &Identity {
    node.management_signer().unwrap_or(&node.identity)
}

fn query_signature_valid(query: &wire::Query) -> bool {
    let Ok(input) = query.signing_input() else {
        return false;
    };
    verify_signature(&query.guest_public, &input, &query.signature).is_ok()
}

fn query_time_valid(query: &wire::Query, wall: u64) -> bool {
    query.issued_at <= wall.saturating_add(1)
        && wall < query.expires
        && query.expires.saturating_sub(query.issued_at) <= wire::MAX_QUERY_TTL_SECS
}

fn flow_ports(protocol: u8, source_port: u16, destination_port: u16) -> Option<(PortRange, PortRange)> {
    match protocol {
        authorization::PROTOCOL_TCP | authorization::PROTOCOL_UDP if source_port != 0 && destination_port != 0 => {
            Some((
                PortRange {
                    start: source_port,
                    end: source_port,
                },
                PortRange {
                    start: destination_port,
                    end: destination_port,
                },
            ))
        }
        authorization::PROTOCOL_ICMP | authorization::PROTOCOL_ICMPV6 => Some((PortRange::ANY, PortRange::ANY)),
        _ => None,
    }
}

fn register_signature_valid(register: &wire::Register) -> bool {
    let Ok(input) = register.signing_input() else {
        return false;
    };
    verify_signature(&register.guest_public, &input, &register.signature).is_ok()
}

fn register_time_valid(register: &wire::Register, wall: u64) -> bool {
    register.issued_at <= wall.saturating_add(1)
        && wall < register.expires
        && register.expires.saturating_sub(register.issued_at) <= wire::MAX_QUERY_TTL_SECS
}

struct PolicyFlow {
    src_node: NodeId,
    dst_node: NodeId,
    source: IpAddr,
    destination: IpAddr,
    protocol: u8,
    source_port: u16,
    destination_port: u16,
}

fn policy_expiry(node: &Node, flow: &PolicyFlow, wall: u64) -> Option<u64> {
    let src_node = flow.src_node;
    let dst_node = flow.dst_node;
    let sample = sample_packet(
        flow.source,
        flow.destination,
        flow.protocol,
        flow.source_port,
        flow.destination_port,
    )?;
    let state = node.management_state()?;
    // Guest 不继承普通成员默认放行：packet_acl 无匹配规则时返回 Absent，只有显式 Allow 才继续。
    if state.packet_acl(src_node, dst_node, &sample, wall) != Access::Allow {
        return None;
    }
    let mut selected: Option<(u16, bool, RuleId, u64)> = None;
    for (rule, _) in state.configured_packet_acls() {
        if rule.valid_until <= wall {
            continue;
        }
        let access = evaluate_packet_rules(std::slice::from_ref(rule), src_node, dst_node, &sample);
        if access == Access::Absent {
            continue;
        }
        let key = (rule.priority, rule.effect == Effect::Allow, rule.rule, rule.valid_until);
        if selected.is_none_or(|current| (key.0, key.1, key.2) < (current.0, current.1, current.2)) {
            selected = Some(key);
        }
    }
    match selected {
        Some((_, true, _, until)) => Some(until),
        _ => None,
    }
}

fn gateway_outbox_retryable(error: &Error) -> bool {
    match error {
        Error::Transport(bee_core::TransportError::PolicyRateLimited | bee_core::TransportError::NativeRateLimited) => {
            true
        }
        Error::Io(error) => matches!(error.kind(), ErrorKind::WouldBlock | ErrorKind::Interrupted),
        _ => false,
    }
}
