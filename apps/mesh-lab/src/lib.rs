//! Bounded preset-peer UDP experiments; public admission and automatic rebinding are not implemented.
use mesh_core::{
    EpochId, Error, NodeId, PathId, Result,
    control::{ControlReplay, ControlSender, Envelope, IngressMode, Payload, Request, UDP_MAX},
    identity::{Identity, Trust},
    label::{Action, Ingress, RelayPolicy},
    random,
    session::{Handshake, Mode, NeighborSession, Session},
};
use mesh_path::{Access, Effect, Installer};
use mesh_wire::{FrameKind, classify};
use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    io::ErrorKind,
    net::{SocketAddr, UdpSocket},
};
pub mod experiment;

const MAX_PENDING: usize = 256;
const MAX_HANDSHAKES: usize = 32;
const MAX_SESSIONS: usize = 128;
const MAX_INBOX: usize = 256;
const RETRIES: [u64; 5] = [200, 400, 800, 1600, 3200];

struct Bucket {
    tokens: u64,
    last: u64,
    capacity: u64,
    rate: u64,
    remainder: u64,
}
impl Bucket {
    fn new(capacity: u64, rate: u64) -> Self {
        Self {
            tokens: capacity,
            last: 0,
            capacity,
            rate,
            remainder: 0,
        }
    }
    fn take(&mut self, n: usize, now: u64) -> bool {
        let credit = now
            .saturating_sub(self.last)
            .saturating_mul(self.rate)
            .saturating_add(self.remainder);
        self.tokens = self.capacity.min(self.tokens.saturating_add(credit / 1000));
        self.remainder = credit % 1000;
        self.last = self.last.max(now);
        if n as u64 > self.tokens {
            false
        } else {
            self.tokens -= n as u64;
            true
        }
    }
}
struct Neighbor {
    endpoints: BTreeMap<SocketAddr, u64>,
    input: Bucket,
    output: Bucket,
    signatures: Bucket,
}
#[derive(Clone)]
struct Datagram {
    next: NodeId,
    address: SocketAddr,
    bytes: Vec<u8>,
}
struct Pending {
    packet: Datagram,
    next_at: u64,
    attempt: usize,
    probe: bool,
}
struct HalfOpen {
    mode: Mode,
    neighbor: Option<NeighborSession>,
    peer: NodeId,
    state: Option<Handshake>,
    expected_epoch: Option<EpochId>,
    initiator: bool,
    expires: u64,
}
struct Challenge {
    peer: NodeId,
    address: SocketAddr,
    value: [u8; 16],
    path: PathId,
    candidate: u32,
    message_id: PathId,
    expires: u64,
}
struct Cached {
    expires: u64,
    output: Vec<Datagram>,
}

#[derive(Default, Debug)]
pub struct Stats {
    pub sent_data: u64,
    pub wire_sent_data: u64,
    pub forwarded: u64,
    pub delivered: u64,
    pub dropped: u64,
    pub retries: u64,
    pub control_errors: u64,
    pub last_drop: Option<&'static str>,
    pub drop_reasons: BTreeMap<&'static str, u64>,
}
pub struct Received {
    pub peer: NodeId,
    pub epoch: EpochId,
    pub packet: Vec<u8>,
}

pub struct Node {
    identity: Identity,
    trust: Trust,
    sockets: Vec<UdpSocket>,
    require_hop_auth: bool,
    trusted_sockets: BTreeSet<usize>,
    neighbors: BTreeMap<NodeId, Neighbor>,
    routes: BTreeMap<NodeId, NodeId>,
    pub paths: Installer,
    signer: ControlSender,
    replay: ControlReplay,
    pending: BTreeMap<PathId, Pending>,
    responses: BTreeMap<(NodeId, PathId), Cached>,
    handshakes: BTreeMap<PathId, HalfOpen>,
    sessions: BTreeMap<(NodeId, EpochId), Session>,
    preferred: BTreeMap<NodeId, EpochId>,
    hop_keys: BTreeMap<(NodeId, EpochId), NeighborSession>,
    hop_preferred: BTreeMap<NodeId, EpochId>,
    challenges: BTreeMap<PathId, Challenge>,
    candidates: BTreeMap<(NodeId, u32), (SocketAddr, u64)>,
    source_paths: BTreeSet<PathId>,
    inbox: VecDeque<Received>,
    last_probe: u64,
    last_maintenance: Option<u64>,
    input: Bucket,
    output: Bucket,
    policy: RelayPolicy,
    pub stats: Stats,
}
impl Node {
    pub fn bind(identity: Identity, trust: Trust, addresses: &[SocketAddr]) -> Result<Self> {
        Self::bind_policy(identity, trust, addresses, true)
    }
    pub fn bind_trusted_lab(
        identity: Identity,
        trust: Trust,
        addresses: &[SocketAddr],
    ) -> Result<Self> {
        Self::bind_policy(identity, trust, addresses, false)
    }
    fn bind_policy(
        identity: Identity,
        trust: Trust,
        addresses: &[SocketAddr],
        require_hop_auth: bool,
    ) -> Result<Self> {
        if addresses.is_empty() || addresses.len() > 2 {
            return Err(Error::Invalid("BAD_BIND_ADDRESSES"));
        }
        if !require_hop_auth && addresses.iter().any(|address| !address.ip().is_loopback()) {
            return Err(Error::Invalid("TRUSTED_LAB_REQUIRES_LOOPBACK"));
        }
        let allow_relay = trust.member(&identity.id())?.relay;
        let mut sockets = Vec::new();
        for address in addresses {
            let socket = UdpSocket::bind(address)?;
            socket.set_nonblocking(true)?;
            sockets.push(socket);
        }
        let mut paths = Installer::new(identity.id(), trust.network);
        paths.labels = mesh_core::label::Labels::with_start(u16::from_be_bytes(random()?));
        Ok(Self {
            identity,
            trust,
            trusted_sockets: if require_hop_auth {
                BTreeSet::new()
            } else {
                (0..sockets.len()).collect()
            },
            sockets,
            require_hop_auth,
            neighbors: BTreeMap::new(),
            routes: BTreeMap::new(),
            paths,
            signer: ControlSender::default(),
            replay: ControlReplay::default(),
            pending: BTreeMap::new(),
            responses: BTreeMap::new(),
            handshakes: BTreeMap::new(),
            sessions: BTreeMap::new(),
            preferred: BTreeMap::new(),
            hop_keys: BTreeMap::new(),
            hop_preferred: BTreeMap::new(),
            challenges: BTreeMap::new(),
            candidates: BTreeMap::new(),
            source_paths: BTreeSet::new(),
            inbox: VecDeque::new(),
            last_probe: 0,
            last_maintenance: None,
            input: Bucket::new(4 << 20, 4 << 20),
            output: Bucket::new(4 << 20, 4 << 20),
            policy: RelayPolicy {
                allow_relay,
                live_neighbors: BTreeSet::new(),
            },
            stats: Stats::default(),
        })
    }
    pub fn id(&self) -> NodeId {
        self.identity.id()
    }
    pub fn addresses(&self) -> Result<Vec<SocketAddr>> {
        self.sockets
            .iter()
            .map(|s| s.local_addr().map_err(Into::into))
            .collect()
    }
    /// Only locally configured endpoints may be probed or used as a forwarding destination.
    pub fn add_peer(&mut self, id: NodeId, addresses: Vec<SocketAddr>) -> Result<()> {
        self.trust.member(&id)?;
        if id == self.id()
            || self.neighbors.len() >= 64
            || addresses.is_empty()
            || addresses.len() > 2
        {
            return Err(Error::Invalid("BAD_NEIGHBOR"));
        }
        for address in &addresses {
            if (!self.require_hop_auth && !address.ip().is_loopback())
                || address.port() == 0
                || address.ip().is_unspecified()
                || address.ip().is_multicast()
                || self
                    .neighbors
                    .values()
                    .any(|p| p.endpoints.contains_key(address))
            {
                return Err(Error::Invalid("BAD_OR_DUPLICATE_ENDPOINT"));
            }
        }
        self.neighbors.insert(
            id,
            Neighbor {
                endpoints: addresses.into_iter().map(|a| (a, 0)).collect(),
                input: Bucket::new(1 << 20, 1 << 20),
                output: Bucket::new(1 << 20, 1 << 20),
                signatures: Bucket::new(128, 128),
            },
        );
        self.routes.insert(id, id);
        Ok(())
    }
    pub fn set_route(&mut self, destination: NodeId, next: NodeId) -> Result<()> {
        self.trust.member(&destination)?;
        if !self.neighbors.contains_key(&next) {
            return Err(Error::Invalid("NO_NEIGHBOR"));
        }
        self.routes.insert(destination, next);
        Ok(())
    }
    fn live(&self, now: u64) -> BTreeSet<NodeId> {
        self.neighbors
            .iter()
            .filter(|(_, p)| p.endpoints.values().any(|until| *until > now))
            .map(|(id, _)| *id)
            .collect()
    }
    fn links(&self, now: u64) -> BTreeMap<NodeId, IngressMode> {
        self.live(now)
            .into_iter()
            .filter_map(|peer| {
                if self.require_hop_auth {
                    self.neighbor_epoch(peer)
                        .map(|epoch| (peer, IngressMode::HopAuth { epoch }))
                } else {
                    Some((peer, IngressMode::TrustedLab))
                }
            })
            .collect()
    }
    fn epochs(&self) -> BTreeSet<(NodeId, EpochId)> {
        self.sessions.keys().copied().collect()
    }
    fn endpoint(&self, next: NodeId, now: u64, ipv6: Option<bool>) -> Result<SocketAddr> {
        self.neighbors
            .get(&next)
            .and_then(|p| {
                p.endpoints
                    .iter()
                    .find(|(a, until)| **until > now && ipv6.is_none_or(|v| a.is_ipv6() == v))
            })
            .map(|(a, _)| *a)
            .ok_or(Error::Invalid("NO_VALIDATED_TRANSPORT"))
    }
    fn route_next(&self, to: NodeId) -> Result<NodeId> {
        self.routes
            .get(&to)
            .copied()
            .ok_or(Error::Invalid("NO_CONTROL_ROUTE"))
    }
    fn transmit(&mut self, packet: &Datagram, now: u64) -> Result<()> {
        self.transmit_bytes(packet.next, packet.address, &packet.bytes, now)
    }
    fn transmit_bytes(
        &mut self,
        next: NodeId,
        address: SocketAddr,
        bytes: &[u8],
        now: u64,
    ) -> Result<()> {
        let peer = self
            .neighbors
            .get_mut(&next)
            .ok_or(Error::Invalid("NO_NEIGHBOR"))?;
        if !peer.endpoints.contains_key(&address)
            || !peer.output.take(bytes.len(), now)
            || !self.output.take(bytes.len(), now)
        {
            return Err(Error::Invalid("OUTPUT_RESOURCE_LIMITED"));
        }
        let socket = self
            .sockets
            .iter()
            .find(|s| {
                s.local_addr()
                    .is_ok_and(|a| a.is_ipv6() == address.is_ipv6())
            })
            .ok_or(Error::Invalid("NO_SOCKET_FAMILY"))?;
        if socket.send_to(bytes, address)? != bytes.len() {
            return Err(Error::Invalid("PARTIAL_DATAGRAM"));
        }
        if classify(bytes) == FrameKind::Data {
            self.stats.wire_sent_data += 1;
        }
        Ok(())
    }
    fn sign_packet(
        &mut self,
        next: NodeId,
        recipient: NodeId,
        payload: &Payload,
        wall: u64,
        now: u64,
        address: Option<SocketAddr>,
    ) -> Result<Datagram> {
        if payload.needs_ack() && self.pending.len() >= MAX_PENDING {
            return Err(Error::Invalid("PENDING_RESOURCE_LIMITED"));
        }
        let address = match address {
            Some(a) => a,
            None => self.endpoint(next, now, None)?,
        };
        let bytes =
            self.signer
                .encode(&self.identity, self.trust.network, recipient, payload, wall)?;
        let id = bytes[9..25].try_into().expect("encoded header");
        if matches!(payload, Payload::Commit { .. } | Payload::Refresh { .. }) {
            self.paths.sent(payload, id, now / 1000)?;
        }
        let packet = Datagram {
            next,
            address,
            bytes,
        };
        if payload.needs_ack() {
            self.pending.insert(
                id,
                Pending {
                    packet: packet.clone(),
                    next_at: now + RETRIES[0],
                    attempt: 0,
                    probe: matches!(payload, Payload::Probe { .. }),
                },
            );
        }
        Ok(packet)
    }
    fn send_new(
        &mut self,
        next: NodeId,
        recipient: NodeId,
        payload: &Payload,
        wall: u64,
        now: u64,
    ) -> Result<Datagram> {
        let packet = self.sign_packet(next, recipient, payload, wall, now, None)?;
        self.transmit(&packet, now)?;
        Ok(packet)
    }
    fn effects(
        &mut self,
        effects: Vec<Effect>,
        original: Option<&[u8]>,
        wall: u64,
        now: u64,
    ) -> Result<Vec<Datagram>> {
        let mut packets = Vec::new();
        for effect in effects {
            let packet = match effect {
                Effect::New {
                    next,
                    recipient,
                    payload,
                } => {
                    if let Payload::Offer {
                        label,
                        ingress: IngressMode::HopAuth { epoch },
                        ..
                    } = &payload
                    {
                        let peer = self.paths.labels.get(*label)?.ingress;
                        let key = self
                            .hop_keys
                            .get(&(peer, *epoch))
                            .ok_or(Error::Invalid("HOP_KEY_NOT_FOUND"))?;
                        self.paths
                            .labels
                            .authenticate(*label, std::sync::Arc::clone(&key.receive))?;
                    }
                    self.sign_packet(next, recipient, &payload, wall, now, None)?
                }
                Effect::Forward { next } => {
                    let bytes = Envelope::forward(
                        original.ok_or(Error::Invalid("MISSING_FORWARD_FRAME"))?,
                    )?;
                    let id = bytes[9..25].try_into().expect("validated header");
                    if self.pending.len() >= MAX_PENDING && !self.pending.contains_key(&id) {
                        return Err(Error::Invalid("PENDING_RESOURCE_LIMITED"));
                    }
                    let packet = Datagram {
                        next,
                        address: self.endpoint(next, now, None)?,
                        bytes,
                    };
                    self.pending.insert(
                        id,
                        Pending {
                            packet: packet.clone(),
                            next_at: now + 200,
                            attempt: 0,
                            probe: false,
                        },
                    );
                    packet
                }
            };
            self.transmit(&packet, now)?;
            packets.push(packet);
        }
        Ok(packets)
    }
    pub fn probe_all(&mut self, wall: u64, now: u64) -> Result<()> {
        let targets: Vec<_> = self
            .neighbors
            .iter()
            .flat_map(|(peer, n)| n.endpoints.keys().map(|a| (*peer, *a)))
            .collect();
        for (peer, address) in targets {
            if self
                .challenges
                .values()
                .any(|c| c.peer == peer && c.address == address && c.expires > now)
            {
                continue;
            }
            if self.challenges.len() >= 128 {
                return Err(Error::Invalid("PROBE_RESOURCE_LIMITED"));
            }
            let id = random()?;
            let challenge = random()?;
            let payload = Payload::Probe {
                id,
                path: [0; 16],
                challenge,
                candidate: 0,
            };
            let packet = self.sign_packet(peer, peer, &payload, wall, now, Some(address))?;
            let message_id = packet.bytes[9..25].try_into().expect("encoded header");
            self.challenges.insert(
                id,
                Challenge {
                    peer,
                    address,
                    value: challenge,
                    path: [0; 16],
                    candidate: 0,
                    message_id,
                    expires: now + 10_000,
                },
            );
            self.transmit(&packet, now)?;
        }
        self.last_probe = now;
        Ok(())
    }
    pub fn begin_session(&mut self, peer: NodeId, wall: u64, now: u64) -> Result<PathId> {
        self.begin_handshake(peer, Mode::EndToEnd, wall, now)
    }
    pub fn begin_neighbor(&mut self, peer: NodeId, wall: u64, now: u64) -> Result<PathId> {
        self.begin_handshake(peer, Mode::NeighborAuth, wall, now)
    }
    fn begin_handshake(&mut self, peer: NodeId, mode: Mode, wall: u64, now: u64) -> Result<PathId> {
        if self.handshakes.len() >= MAX_HANDSHAKES
            || (mode == Mode::EndToEnd && self.sessions.len() >= MAX_SESSIONS)
            || (mode == Mode::NeighborAuth && self.hop_keys.len() >= MAX_SESSIONS)
        {
            return Err(Error::Invalid("SESSION_RESOURCE_LIMITED"));
        }
        if mode == Mode::NeighborAuth
            && self
                .handshakes
                .values()
                .any(|h| h.mode == mode && h.peer == peer)
        {
            return Err(Error::Invalid("HOP_HANDSHAKE_BUSY"));
        }
        let next = if mode == Mode::NeighborAuth {
            peer
        } else {
            self.route_next(peer)?
        };
        self.endpoint(next, now, None)?;
        let id = random()?;
        let constructor = match mode {
            Mode::EndToEnd => Handshake::new,
            Mode::NeighborAuth => Handshake::new_neighbor,
        };
        let mut state = constructor(&self.identity, &self.trust, peer, true, id, wall)?;
        let noise = state.write()?;
        self.send_new(
            next,
            peer,
            &Payload::Signal {
                mode,
                id,
                step: 1,
                cookie: [0; 16],
                noise,
            },
            wall,
            now,
        )?;
        self.handshakes.insert(
            id,
            HalfOpen {
                mode,
                neighbor: None,
                peer,
                state: Some(state),
                expected_epoch: None,
                initiator: true,
                expires: now + 10000,
            },
        );
        Ok(id)
    }
    pub fn neighbor_epoch(&self, peer: NodeId) -> Option<EpochId> {
        self.hop_preferred.get(&peer).copied()
    }
    pub fn session_epoch(&self, peer: NodeId) -> Option<EpochId> {
        self.preferred.get(&peer).copied()
    }
    pub fn session_count(&self) -> usize {
        self.sessions.len()
    }
    pub fn install(
        &mut self,
        hops: Vec<NodeId>,
        lease: u16,
        wall: u64,
        now: u64,
    ) -> Result<PathId> {
        if hops.first() != Some(&self.id()) {
            return Err(Error::Invalid("WRONG_SOURCE"));
        }
        let target = *hops.last().ok_or(Error::Invalid("EMPTY_PATH"))?;
        let epoch = self
            .session_epoch(target)
            .ok_or(Error::Invalid("SESSION_NOT_READY"))?;
        let path = random()?;
        let request = Request {
            path,
            generation: 1,
            epoch,
            source: self.id(),
            target,
            hops,
            lease,
            policy_hint: 0,
        };
        let live = self.links(now);
        let epochs = self.epochs();
        let access = Access {
            trust: &self.trust,
            neighbors: &live,
            epochs: &epochs,
        };
        let effects = self.paths.start(request, now / 1000, &access)?;
        self.effects(effects, None, wall, now)?;
        self.source_paths.insert(path);
        Ok(path)
    }
    pub fn is_active(&self, path: PathId, now: u64) -> bool {
        self.paths.route(path, now / 1000).is_ok()
    }
    pub fn send_ip(
        &mut self,
        path: PathId,
        packet: &[u8],
        ttl: u8,
        ipv6: Option<bool>,
        now: u64,
    ) -> Result<Vec<u8>> {
        let route = self.paths.route(path, now / 1000)?;
        let overhead = if matches!(route.mode, IngressMode::HopAuth { .. }) {
            44
        } else {
            28
        };
        if packet.len() + overhead > UDP_MAX {
            return Err(Error::Invalid("MTU_TOO_SMALL"));
        }
        if self.require_hop_auth && route.mode == IngressMode::TrustedLab {
            return Err(Error::Invalid("MODE_DOWNGRADE"));
        }
        if !self.trust.member(&route.peer)?.data || !self.trust.member(&self.id())?.data {
            return Err(Error::Invalid("DATA_DENIED"));
        }
        let address = self.endpoint(route.next, now, ipv6)?;
        let session = self
            .sessions
            .get(&(route.peer, route.epoch))
            .ok_or(Error::Invalid("SESSION_NOT_FOUND"))?;
        let mut frame = session.encrypt(packet, route.label, ttl, now / 1000)?;
        if let IngressMode::HopAuth { epoch } = route.mode {
            let key = self
                .hop_keys
                .get(&(route.next, epoch))
                .ok_or(Error::Invalid("HOP_KEY_NOT_FOUND"))?;
            frame.extend(key.send.tag(path, route.generation, &frame)?);
        }
        self.transmit_bytes(route.next, address, &frame, now)?;
        self.stats.sent_data += 1;
        Ok(frame)
    }
    pub fn release(&mut self, path: PathId, wall: u64, now: u64) -> Result<()> {
        let effects = self.paths.release(path, now / 1000)?;
        self.source_paths.remove(&path);
        self.effects(effects, None, wall, now)?;
        Ok(())
    }
    pub fn receive_ip(&mut self) -> Option<Received> {
        self.inbox.pop_front()
    }
    pub fn mark_down(&mut self, peer: NodeId, wall: u64, now: u64) {
        self.policy.live_neighbors.remove(&peer);
        self.hop_preferred.remove(&peer);
        self.last_maintenance = None;
        if let Some(n) = self.neighbors.get_mut(&peer) {
            for until in n.endpoints.values_mut() {
                *until = 0;
            }
        }
        for effect in self.paths.invalidate(peer, now / 1000) {
            if self.effects(vec![effect], None, wall, now).is_err() {
                self.stats.control_errors += 1;
            }
        }
    }
    pub fn revoke_member(&mut self, peer: NodeId, wall: u64, now: u64) {
        self.trust.members.remove(&peer);
        self.mark_down(peer, wall, now);
        self.preferred.remove(&peer);
    }

    /// Process a bounded batch, then timers. Callers own the monotonic/wall clock sources.
    pub fn poll(&mut self, wall: u64, now: u64) -> Result<()> {
        self.policy.live_neighbors = self.live(now);
        self.policy.allow_relay = self.trust.member(&self.id()).is_ok_and(|m| m.relay);
        let mut buffer = [0u8; 65536];
        for socket_index in 0..self.sockets.len() {
            for _ in 0..128 {
                let (n, address) = match self.sockets[socket_index].recv_from(&mut buffer) {
                    Ok(v) => v,
                    Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                    Err(e) => return Err(e.into()),
                };
                if let Err(error) = self.datagram(
                    address,
                    &mut buffer[..n],
                    wall,
                    now,
                    !self.trusted_sockets.contains(&socket_index),
                ) {
                    self.stats.dropped += 1;
                    let reason = match error {
                        Error::Invalid(reason) => reason,
                        Error::Wire(_) => "BAD_DATA",
                        Error::Control(_) => "BAD_CONTROL_PAYLOAD",
                        Error::Noise(_) => "NOISE_INVALID",
                        Error::Io(_) => "IO_ERROR",
                    };
                    self.stats.last_drop = Some(reason);
                    *self.stats.drop_reasons.entry(reason).or_default() += 1;
                }
            }
        }
        self.maintain(wall, now)?;
        Ok(())
    }
    fn datagram(
        &mut self,
        address: SocketAddr,
        bytes: &mut [u8],
        wall: u64,
        now: u64,
        require_hop_auth: bool,
    ) -> Result<()> {
        if bytes.len() > UDP_MAX {
            return Err(Error::Invalid("DATAGRAM_TOO_LARGE"));
        }
        // shortcut: only preset validated tuples are admitted; add Cookie admission and authenticated rebinding before public discovery.
        let peer = *self
            .neighbors
            .iter()
            .find(|(_, n)| n.endpoints.contains_key(&address))
            .map(|(id, _)| id)
            .ok_or(Error::Invalid("UNKNOWN_ENDPOINT"))?;
        let neighbor = self.neighbors.get_mut(&peer).expect("found");
        if !neighbor.input.take(bytes.len(), now) || !self.input.take(bytes.len(), now) {
            return Err(Error::Invalid("INPUT_RESOURCE_LIMITED"));
        }
        self.trust.member(&peer)?;
        match classify(bytes) {
            FrameKind::Data => {
                if self.neighbors[&peer].endpoints[&address] <= now {
                    return Err(Error::Invalid("INGRESS_NOT_VALIDATED"));
                }
                let (_, label) = mesh_wire::hop_fields(bytes)?;
                let binding = self.paths.labels.get(label)?;
                let (path, generation, mode) = (binding.path, binding.generation, binding.mode);
                let data_len = if matches!(mode, IngressMode::HopAuth { .. }) {
                    bytes
                        .len()
                        .checked_sub(16)
                        .ok_or(Error::Invalid("BAD_HOP_FRAME_LENGTH"))?
                } else {
                    bytes.len()
                };
                let ingress = Ingress {
                    network: self.trust.network,
                    peer,
                    require_hop_auth,
                };
                match self
                    .paths
                    .labels
                    .receive(ingress, bytes, now / 1000, &self.policy)?
                {
                    Action::Forward {
                        next,
                        mode: outbound,
                        ..
                    } => {
                        let target = self.endpoint(next, now, None)?;
                        match outbound {
                            IngressMode::TrustedLab => {
                                self.transmit_bytes(next, target, &bytes[..data_len], now)?
                            }
                            IngressMode::HopAuth { epoch } => {
                                if data_len + 16 > UDP_MAX {
                                    return Err(Error::Invalid("MTU_TOO_SMALL"));
                                }
                                let key = self
                                    .hop_keys
                                    .get(&(next, epoch))
                                    .ok_or(Error::Invalid("HOP_KEY_NOT_FOUND"))?;
                                let tag = key.send.tag(path, generation, &bytes[..data_len])?;
                                if bytes.len() == data_len + 16 {
                                    bytes[data_len..].copy_from_slice(&tag);
                                    self.transmit_bytes(next, target, bytes, now)?;
                                } else {
                                    let mut output = bytes[..data_len].to_vec();
                                    output.extend(tag);
                                    self.transmit_bytes(next, target, &output, now)?;
                                }
                            }
                        }
                        self.stats.forwarded += 1;
                    }
                    Action::Deliver {
                        peer: source,
                        epoch,
                    } => {
                        if !self.trust.member(&source)?.data || !self.trust.member(&self.id())?.data
                        {
                            return Err(Error::Invalid("DATA_DENIED"));
                        }
                        if self.inbox.len() >= MAX_INBOX {
                            return Err(Error::Invalid("INBOX_RESOURCE_LIMITED"));
                        }
                        let packet = self
                            .sessions
                            .get_mut(&(source, epoch))
                            .ok_or(Error::Invalid("SESSION_NOT_FOUND"))?
                            .decrypt(&bytes[..data_len])?;
                        self.inbox.push_back(Received {
                            peer: source,
                            epoch,
                            packet,
                        });
                        self.stats.delivered += 1;
                    }
                }
                Ok(())
            }
            FrameKind::Control => {
                if !self
                    .neighbors
                    .get_mut(&peer)
                    .expect("found")
                    .signatures
                    .take(1, now)
                {
                    return Err(Error::Invalid("SIGNATURE_RESOURCE_LIMITED"));
                }
                let envelope = Envelope::decode(bytes, &self.trust, wall)?;
                let bootstrap = matches!(
                    envelope.payload,
                    Payload::Probe { .. } | Payload::ProbeAck { .. } | Payload::Ack { .. }
                );
                if !bootstrap && self.neighbors[&peer].endpoints[&address] <= now {
                    return Err(Error::Invalid("INGRESS_NOT_VALIDATED"));
                }
                if !self.replay.check(&envelope, bytes, wall)? {
                    let outputs = self
                        .responses
                        .get(&(envelope.origin, envelope.id))
                        .map(|c| c.output.clone())
                        .unwrap_or_default();
                    for mut packet in outputs {
                        // A retry may return through a loop with less budget: never restore cached TTL.
                        if packet.bytes[9..25] == envelope.id {
                            packet.bytes = Envelope::forward(bytes)?;
                        }
                        self.transmit(&packet, now)?;
                    }
                    return Ok(());
                }
                self.responses.retain(|_, c| c.expires > wall);
                if self.responses.len() >= 4096 {
                    self.replay.forget(&envelope);
                    return Err(Error::Invalid("RESPONSE_RESOURCE_LIMITED"));
                }
                let mut outputs = Vec::new();
                // ACK transport receipt, not business success. Probe completion uses its challenge ACK.
                if envelope.payload.needs_ack()
                    && !matches!(envelope.payload, Payload::Probe { .. })
                {
                    let ack = self.sign_packet(
                        peer,
                        peer,
                        &Payload::Ack {
                            id: envelope.id,
                            stage: 0,
                        },
                        wall,
                        now,
                        Some(address),
                    );
                    let result = ack.and_then(|ack| {
                        self.transmit(&ack, now)?;
                        Ok(ack)
                    });
                    match result {
                        Ok(ack) => outputs.push(ack),
                        Err(error) => {
                            self.replay.forget(&envelope);
                            return Err(error);
                        }
                    }
                }
                let result = self.control(&envelope, peer, address, bytes, wall, now);
                match result {
                    Ok(packets) => outputs.extend(packets),
                    Err(error) => {
                        self.stats.control_errors += 1;
                        self.replay.forget(&envelope);
                        return Err(error);
                    }
                }
                self.responses.insert(
                    (envelope.origin, envelope.id),
                    Cached {
                        expires: envelope.expires,
                        output: outputs,
                    },
                );
                Ok(())
            }
            _ => Err(Error::Invalid("UNSUPPORTED_DATAGRAM")),
        }
    }
    fn control(
        &mut self,
        e: &Envelope,
        ingress: NodeId,
        address: SocketAddr,
        raw: &[u8],
        wall: u64,
        now: u64,
    ) -> Result<Vec<Datagram>> {
        match &e.payload {
            Payload::Ack { id, .. } => {
                if e.recipient != self.id() || e.origin != ingress {
                    return Err(Error::Invalid("BAD_ACK"));
                }
                if self
                    .pending
                    .get(id)
                    .is_some_and(|p| p.packet.next == ingress && !p.probe)
                {
                    self.pending.remove(id);
                }
                Ok(Vec::new())
            }
            Payload::Probe {
                id,
                path,
                challenge,
                candidate,
            } => {
                // shortcut: this lab validates only preset endpoints; install candidate/path probing with the NAT manager.
                if e.recipient != self.id()
                    || e.origin != ingress
                    || *path != [0; 16]
                    || *candidate != 0
                {
                    return Err(Error::Invalid("BAD_PROBE"));
                }
                let (family, port, ip) = address_fields(address);
                let ack = Payload::ProbeAck {
                    id: *id,
                    path: *path,
                    challenge: *challenge,
                    candidate: *candidate,
                    family,
                    port,
                    ip,
                };
                let packet = self.sign_packet(ingress, ingress, &ack, wall, now, Some(address))?;
                self.transmit(&packet, now)?;
                Ok(vec![packet])
            }
            Payload::ProbeAck {
                id,
                path,
                challenge,
                candidate,
                ..
            } => {
                let c = self
                    .challenges
                    .get(id)
                    .ok_or(Error::Invalid("UNSOLICITED_PROBE_ACK"))?;
                if e.recipient != self.id()
                    || e.origin != ingress
                    || c.peer != ingress
                    || c.address != address
                    || c.value != *challenge
                    || c.path != *path
                    || c.candidate != *candidate
                    || c.expires <= now
                {
                    return Err(Error::Invalid("BAD_PROBE_ACK"));
                }
                let message_id = c.message_id;
                self.pending.remove(&message_id);
                self.challenges.remove(id);
                *self
                    .neighbors
                    .get_mut(&ingress)
                    .expect("known peer")
                    .endpoints
                    .get_mut(&address)
                    .expect("known address") = now + 60_000;
                self.policy.live_neighbors.insert(ingress);
                Ok(Vec::new())
            }
            Payload::Candidate { entries, .. } => {
                if e.recipient != self.id() || e.origin != ingress {
                    return Err(Error::Invalid("BAD_CANDIDATE"));
                }
                let mut staged = Vec::with_capacity(entries.len());
                for entry in entries {
                    let candidate = socket_address(entry.family, entry.port, entry.ip)?;
                    if entry.transport != 1
                        || !self.neighbors[&ingress].endpoints.contains_key(&candidate)
                    {
                        return Err(Error::Invalid("BAD_CANDIDATE"));
                    }
                    staged.push(((ingress, entry.id), (candidate, e.expires)));
                }
                let added = staged
                    .iter()
                    .filter(|(key, _)| !self.candidates.contains_key(key))
                    .count();
                if self.candidates.len() + added > 128 {
                    return Err(Error::Invalid("CANDIDATE_RESOURCE_LIMITED"));
                }
                self.candidates.extend(staged);
                Ok(Vec::new())
            }
            Payload::Signal { .. } | Payload::SessionReady { .. } => {
                let neighbor_mode = matches!(
                    &e.payload,
                    Payload::Signal {
                        mode: Mode::NeighborAuth,
                        ..
                    }
                ) || matches!(&e.payload,Payload::SessionReady {id,..} if self.handshakes.get(id).is_some_and(|h| h.mode == Mode::NeighborAuth));
                if neighbor_mode && (e.origin != ingress || e.recipient != self.id()) {
                    return Err(Error::Invalid("NEIGHBOR_NOT_DIRECT"));
                }
                if e.recipient != self.id() {
                    if !self.trust.member(&self.id())?.relay {
                        return Err(Error::Invalid("RELAY_DENIED"));
                    }
                    let next = self.route_next(e.recipient)?;
                    if next == ingress {
                        return Err(Error::Invalid("CONTROL_LOOP"));
                    }
                    return self.effects(vec![Effect::Forward { next }], Some(raw), wall, now);
                }
                self.signal(e, wall, now)
            }
            p if p.path().is_some() => {
                let neighbors = self.links(now);
                let epochs = self.epochs();
                let access = Access {
                    trust: &self.trust,
                    neighbors: &neighbors,
                    epochs: &epochs,
                };
                let effects = self.paths.handle(e, ingress, now / 1000, &access)?;
                self.effects(effects, Some(raw), wall, now)
            }
            Payload::Error { .. } => Ok(Vec::new()),
            _ => Err(Error::Invalid("UNSUPPORTED_CONTROL")),
        }
    }
    fn signal(&mut self, e: &Envelope, wall: u64, now: u64) -> Result<Vec<Datagram>> {
        match &e.payload {
            Payload::Signal {
                mode,
                id,
                step,
                noise,
                ..
            } => {
                if (*mode == Mode::EndToEnd && self.sessions.len() >= MAX_SESSIONS)
                    || (*mode == Mode::NeighborAuth && self.hop_keys.len() >= MAX_SESSIONS)
                {
                    return Err(Error::Invalid("SESSION_RESOURCE_LIMITED"));
                }
                let response = match step {
                    1 => {
                        if *mode == Mode::NeighborAuth
                            && self
                                .handshakes
                                .values()
                                .any(|h| h.mode == *mode && h.peer == e.origin)
                        {
                            return Err(Error::Invalid("HOP_HANDSHAKE_BUSY"));
                        }
                        if self.handshakes.len() >= MAX_HANDSHAKES
                            || self.handshakes.contains_key(id)
                        {
                            return Err(Error::Invalid("HANDSHAKE_RESOURCE_OR_ID_COLLISION"));
                        }
                        let constructor = match mode {
                            Mode::EndToEnd => Handshake::new,
                            Mode::NeighborAuth => Handshake::new_neighbor,
                        };
                        let mut state =
                            constructor(&self.identity, &self.trust, e.origin, false, *id, wall)?;
                        state.read(noise, &self.trust, wall)?;
                        let noise = state.write()?;
                        self.handshakes.insert(
                            *id,
                            HalfOpen {
                                mode: *mode,
                                neighbor: None,
                                peer: e.origin,
                                state: Some(state),
                                expected_epoch: None,
                                initiator: false,
                                expires: now + 10000,
                            },
                        );
                        Payload::Signal {
                            mode: *mode,
                            id: *id,
                            step: 2,
                            cookie: [0; 16],
                            noise,
                        }
                    }
                    2 | 3 => {
                        let h = self
                            .handshakes
                            .get(id)
                            .ok_or(Error::Invalid("UNKNOWN_HANDSHAKE"))?;
                        if h.peer != e.origin
                            || h.initiator != (*step == 2)
                            || h.mode != *mode
                            || h.expires <= now
                        {
                            return Err(Error::Invalid("BAD_HANDSHAKE_ROLE_OR_MODE"));
                        }
                        let mut h = self.handshakes.remove(id).expect("checked handshake");
                        let mut state = h
                            .state
                            .take()
                            .ok_or(Error::Invalid("HANDSHAKE_ALREADY_FINISHED"))?;
                        state.read(noise, &self.trust, wall)?;
                        let outgoing = if *step == 2 {
                            Some(state.write()?)
                        } else {
                            None
                        };
                        let (epoch, hash) = match mode {
                            Mode::EndToEnd => {
                                let session = state.finish(now / 1000)?;
                                let context = (session.epoch, session.hash);
                                self.sessions.insert((e.origin, session.epoch), session);
                                context
                            }
                            Mode::NeighborAuth => {
                                let session = state.finish_neighbor()?;
                                let context = (session.send.epoch(), session.hash);
                                h.neighbor = Some(session);
                                context
                            }
                        };
                        h.expected_epoch = Some(epoch);
                        self.handshakes.insert(*id, h);
                        match outgoing {
                            Some(noise) => Payload::Signal {
                                mode: *mode,
                                id: *id,
                                step: 3,
                                cookie: [0; 16],
                                noise,
                            },
                            None => Payload::SessionReady {
                                id: *id,
                                epoch,
                                hash,
                                data_version: 1,
                                control_version: 1,
                            },
                        }
                    }
                    _ => return Err(Error::Invalid("BAD_SIGNAL_STEP")),
                };
                let next = if *mode == Mode::NeighborAuth {
                    e.origin
                } else {
                    self.route_next(e.origin)?
                };
                Ok(vec![self.send_new(next, e.origin, &response, wall, now)?])
            }
            Payload::SessionReady {
                id,
                epoch,
                hash,
                data_version,
                control_version,
            } => {
                let h = self
                    .handshakes
                    .get(id)
                    .ok_or(Error::Invalid("UNSOLICITED_SESSION_READY"))?;
                let expected_hash = match h.mode {
                    Mode::EndToEnd => self
                        .sessions
                        .get(&(e.origin, *epoch))
                        .map(|session| session.hash),
                    Mode::NeighborAuth => h.neighbor.as_ref().map(|session| session.hash),
                };
                if h.peer != e.origin
                    || h.expected_epoch != Some(*epoch)
                    || h.expires <= now
                    || *data_version != 1
                    || *control_version != 1
                    || expected_hash != Some(*hash)
                {
                    return Err(Error::Invalid("BAD_SESSION_READY"));
                }
                let mode = h.mode;
                if mode == Mode::NeighborAuth && self.hop_keys.contains_key(&(e.origin, *epoch)) {
                    return Err(Error::Invalid("HOP_EPOCH_REUSE"));
                }
                if mode == Mode::NeighborAuth && self.hop_keys.len() >= MAX_SESSIONS {
                    return Err(Error::Invalid("HOP_KEY_RESOURCE_LIMITED"));
                }
                let packets = if h.initiator {
                    let next = if mode == Mode::NeighborAuth {
                        e.origin
                    } else {
                        self.route_next(e.origin)?
                    };
                    vec![self.send_new(next, e.origin, &e.payload, wall, now)?]
                } else {
                    Vec::new()
                };
                let h = self.handshakes.remove(id).expect("checked handshake");
                match mode {
                    Mode::EndToEnd => {
                        self.preferred.insert(e.origin, *epoch);
                    }
                    Mode::NeighborAuth => {
                        self.hop_keys.insert(
                            (e.origin, *epoch),
                            h.neighbor.expect("verified neighbor payload"),
                        );
                        self.hop_preferred.insert(e.origin, *epoch);
                    }
                }
                Ok(packets)
            }
            _ => Err(Error::Invalid("BAD_SIGNAL")),
        }
    }
    fn maintain(&mut self, wall: u64, now: u64) -> Result<()> {
        let expired: Vec<_> = self
            .pending
            .iter()
            .filter(|(_, p)| p.next_at <= now)
            .map(|(id, _)| *id)
            .collect();
        for id in expired {
            let mut p = self.pending.remove(&id).expect("collected");
            if p.attempt >= RETRIES.len() {
                continue;
            }
            let valid = p.probe
                || self
                    .neighbors
                    .get(&p.packet.next)
                    .and_then(|n| n.endpoints.get(&p.packet.address))
                    .is_some_and(|t| *t > now);
            if valid {
                let _ = self.transmit(&p.packet, now);
                self.stats.retries += 1;
            }
            p.attempt += 1;
            p.next_at = now + RETRIES.get(p.attempt).copied().unwrap_or(3200);
            self.pending.insert(id, p);
        }
        if self.last_maintenance == Some(now / 1000) {
            return Ok(());
        }
        self.last_maintenance = Some(now / 1000);
        let neighbors = self.links(now);
        let epochs = self.epochs();
        let access = Access {
            trust: &self.trust,
            neighbors: &neighbors,
            epochs: &epochs,
        };
        let effects = self.paths.tick(now / 1000, &access);
        let _ = self.effects(effects, None, wall, now);
        let dead: Vec<_> = self
            .handshakes
            .iter()
            .filter(|(_, h)| h.expires <= now)
            .map(|(id, _)| *id)
            .collect();
        for id in dead {
            if let Some(h) = self.handshakes.remove(&id)
                && h.mode == Mode::EndToEnd
                && let Some(epoch) = h.expected_epoch
            {
                self.sessions.remove(&(h.peer, epoch));
            }
        }
        self.challenges.retain(|_, c| c.expires > now);
        self.candidates.retain(|_, (_, expires)| *expires > wall);
        self.responses.retain(|_, c| c.expires > wall);
        // Keep old keys while labels or source paths still reference their Epoch.
        let mut needed = BTreeSet::new();
        for label in 1..=u16::MAX {
            if let Ok(b) = self.paths.labels.get(label)
                && b.lease_until > now / 1000
                && let Action::Deliver { peer, epoch } = b.action
            {
                needed.insert((peer, epoch));
            }
        }
        for path in &self.source_paths {
            if let Ok(r) = self.paths.route(*path, now / 1000) {
                needed.insert((r.peer, r.epoch));
            }
        }
        for h in self.handshakes.values() {
            if h.mode == Mode::EndToEnd
                && let Some(epoch) = h.expected_epoch
            {
                needed.insert((h.peer, epoch));
            }
        }
        for (peer, epoch) in &self.preferred {
            if self.trust.members.contains_key(peer) {
                needed.insert((*peer, *epoch));
            }
        }
        self.sessions.retain(|key, _| needed.contains(key));
        let mut hop_needed = self.paths.hop_references();
        hop_needed.extend(
            self.hop_preferred
                .iter()
                .map(|(peer, epoch)| (*peer, *epoch)),
        );
        self.hop_keys.retain(|key, _| hop_needed.contains(key));
        if now.saturating_sub(self.last_probe) >= 20_000 {
            let _ = self.probe_all(wall, now);
        }
        Ok(())
    }
    /// Diagnostic output deliberately includes the security limitation.
    pub fn diagnose(&self) -> String {
        format!(
            "node={:02x?} neighbors={} sessions={} paths={} labels={} data(sent/forwarded/delivered)={}/{}/{} dropped={} retries={} control_errors={} last_drop={:?} per_packet_ingress_auth={} trusted_udp_only={}",
            &self.id()[..4],
            self.neighbors.len(),
            self.sessions.len(),
            self.paths.active_count(),
            self.paths.labels.occupied(),
            self.stats.sent_data,
            self.stats.forwarded,
            self.stats.delivered,
            self.stats.dropped,
            self.stats.retries,
            self.stats.control_errors,
            self.stats.last_drop,
            self.require_hop_auth,
            !self.require_hop_auth,
        )
    }
}

fn address_fields(address: SocketAddr) -> (u8, u16, [u8; 16]) {
    match address.ip() {
        std::net::IpAddr::V4(ip) => {
            let mut bytes = [0; 16];
            bytes[12..].copy_from_slice(&ip.octets());
            (4, address.port(), bytes)
        }
        std::net::IpAddr::V6(ip) => (6, address.port(), ip.octets()),
    }
}

fn socket_address(family: u8, port: u16, ip: [u8; 16]) -> Result<SocketAddr> {
    let ip = match family {
        4 if ip[..12] == [0; 12] => std::net::IpAddr::V4(std::net::Ipv4Addr::from(
            <[u8; 4]>::try_from(&ip[12..]).expect("fixed size"),
        )),
        6 => std::net::IpAddr::V6(std::net::Ipv6Addr::from(ip)),
        _ => return Err(Error::Invalid("BAD_CANDIDATE_ADDRESS")),
    };
    if port == 0 {
        return Err(Error::Invalid("BAD_CANDIDATE_PORT"));
    }
    Ok(SocketAddr::new(ip, port))
}

#[cfg(test)]
mod quota_tests {
    use super::Bucket;
    #[test]
    fn fractional_refill_does_not_starve_busy_neighbors() {
        let mut b = Bucket::new(1, 128);
        assert!(b.take(1, 0));
        let accepted = (1..=1000).filter(|now| b.take(1, *now)).count();
        assert_eq!(accepted, 128);
        assert!(!b.take(1, 0));
        assert!(!b.take(1, 1000));
        assert!(b.take(1, 1008));
    }
}
