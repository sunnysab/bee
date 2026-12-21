//! 同网成员组播。只有已完成签名能力交换的 UDP 邻居可以参与。
//! 控制状态变更完成后才执行发送，出队时仍以当前授权、版本和邻接为准。
mod coordinator;
mod data;
mod gaps;
mod participant;
mod policy;

use super::{Bucket, Endpoint, Node};
use crate::member_status::{
    MulticastParticipantStatus, MulticastParticipantTreeStatus, MulticastPeerStatus,
    MulticastSourceStatus, MulticastSourceTreeStatus, MulticastStatus,
};
use bee_core::{
    DecodeError, EpochId, Error, MulticastError, NodeId, Result,
    control::{Envelope, Payload},
    multicast::{
        authorization::{DEFAULT_VIRTUAL_DOMAIN, LocalMulticastSelection, MulticastRole as Role},
        lease::*,
        membership::{FilterState, MembershipKey},
        protection::{ContentKey, Context, ReplayWindow},
    },
    transport::TransportKind,
};
use bee_path::{
    multicast::*,
    runtime::{ReservationError, Reservations, Scheduler, SessionKey},
};
use bee_wire::control::multicast::{Control, Link, LocalPlan, Message, Subscription};
use coordinator::Source;
use participant::Participant;
use std::{
    collections::{BTreeMap, BTreeSet, HashMap, VecDeque},
    net::{IpAddr, Ipv4Addr},
};

const MAX_FLOWS: usize = 64;
const MAX_PEERS: usize = 64;
const MAX_CONTROLS: usize = 256;
const ADVERTISE: u64 = 2_000;
const LEASE: u32 = 10_000;
const PLAN_LEASE: u32 = 30_000;
const RETRY: u64 = 400;
const INSTALL_TIMEOUT: u64 = 6_000;
const BROADCAST_BPS: u64 = 64_000;

pub(super) fn protocol_error(field: &'static str, reason: &'static str) -> Error {
    Error::Multicast(MulticastError::Decode(DecodeError::InvalidValue {
        field,
        reason,
    }))
}

pub(super) fn reservation_error(error: ReservationError) -> Error {
    let failure = match error {
        ReservationError::Stale => bee_core::ReservationFailure::Stale,
        ReservationError::UnknownPlan => bee_core::ReservationFailure::UnknownPlan,
        ReservationError::Capacity => bee_core::ReservationFailure::Capacity,
        ReservationError::Limit => bee_core::ReservationFailure::Limit,
    };
    Error::Multicast(MulticastError::Reservation(failure))
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Config {
    pub local: LocalMulticastSelection,
    pub rate_bps: u64,
    pub port: u16,
    pub queue_ms: u64,
    pub broadcast: BTreeSet<Ipv4Addr>,
}

#[derive(Clone, Copy, Debug)]
pub(super) struct Guard {
    pub key: SessionKey,
    pub version: u64,
    pub tree: u8,
    pub expires: u64,
    pub relay: bool,
}

#[derive(Clone, Copy)]
struct Capability {
    boot: EpochId,
    epoch: EpochId,
}

struct Output {
    peer: NodeId,
    key: SessionKey,
    message: Message,
}
#[derive(Default)]
struct Outbox(Vec<Output>);
impl Outbox {
    fn push(&mut self, peer: NodeId, key: SessionKey, message: Message) {
        if self.0.len() < MAX_CONTROLS {
            self.0.push(Output { peer, key, message });
        }
    }
}

#[derive(Default)]
struct Stats {
    published: u64,
    received: u64,
    forwarded: u64,
    delivered: u64,
    wire_bytes: u64,
    retired: u64,
    too_large: u64,
    sequence_gaps: u64,
    queue_drops: u64,
    rate_drops: u64,
    denied: u64,
    control_failures: u64,
    send_failed: u64,
    sent: BTreeMap<NodeId, u64>,
    last_error: Option<String>,
}

// 按配置速率给每棵树至多 50 ms 的突发量；只约束该树，不替代物理出口计量。
fn rate_bucket(bps: u64) -> Bucket {
    let bytes = bps.div_ceil(8);
    Bucket::new(
        (bytes / 20).clamp(bee_wire::DATA_FRAME_MAX as u64, 65536),
        bytes,
    )
}

struct BroadcastBudget {
    packets: Bucket,
    bytes: Bucket,
}
impl BroadcastBudget {
    fn new() -> Self {
        Self {
            packets: Bucket::new(20, 20),
            bytes: Bucket::new(BROADCAST_BPS / 8, BROADCAST_BPS / 8),
        }
    }
    fn admit(&mut self, bytes: usize, now: u64) -> bool {
        self.packets.take(1, now) && self.bytes.take(bytes, now)
    }
}

pub(crate) struct State {
    pub(super) boot: EpochId,
    config: Config,
    peers: BTreeMap<NodeId, Capability>,
    groups: BTreeMap<MembershipKey, FilterState>,
    sources: HashMap<SessionKey, Source>,
    participants: HashMap<SessionKey, Participant>,
    labels: BTreeMap<u16, (SessionKey, u64, u8)>,
    reservations: Reservations,
    egress: u64,
    relay: u64,
    next_tick: u64,
    next_label: u16,
    deliveries: VecDeque<(SessionKey, u64, Vec<u8>)>,
    broadcast: BroadcastBudget,
    stats: Stats,
}

fn context(k: SessionKey, plan: u64, tree: u8) -> Context {
    Context {
        network: k.network,
        domain: k.domain,
        publisher: k.publisher,
        publisher_boot: k.instance,
        source: k.source,
        group: k.group,
        protocol: k.protocol,
        flow_tag: k.flow_tag,
        plan,
        tree,
    }
}
fn control(k: SessionKey, message: Message) -> Control {
    Control {
        domain: k.domain,
        publisher: k.publisher,
        publisher_boot: k.instance,
        source: k.source,
        group: k.group,
        protocol: k.protocol,
        flow_tag: k.flow_tag,
        message,
    }
}
fn session_key(node: &Node, c: &Control) -> SessionKey {
    SessionKey {
        network: node.trust.network,
        domain: c.domain,
        publisher: c.publisher,
        instance: c.publisher_boot,
        source: c.source,
        group: c.group,
        protocol: c.protocol,
        flow_tag: c.flow_tag,
    }
}

impl State {
    fn local_key(&self, node: &Node, source: IpAddr, group: IpAddr) -> SessionKey {
        SessionKey {
            network: node.trust.network,
            domain: DEFAULT_VIRTUAL_DOMAIN,
            publisher: node.id(),
            instance: self.boot,
            source,
            group,
            protocol: 17,
            flow_tag: self.config.port.into(),
        }
    }
    fn link(&self, node: &Node, peer: NodeId, now: u64) -> Result<(Endpoint, Capability, u16)> {
        let cap = *self
            .peers
            .get(&peer)
            .ok_or(Error::Multicast(MulticastError::CapabilityRequired))?;
        if node.session_engine.hop_preferred.get(&peer) != Some(&cap.epoch)
            || !node.mc_peer_allowed(peer, now)
        {
            return Err(Error::Multicast(MulticastError::NeighborUnavailable));
        }
        let ep = node.ready_data_endpoint(peer, now, None)?;
        if ep.tcp || node.validated_until(peer, ep).is_none_or(|t| t <= now) {
            return Err(Error::Multicast(MulticastError::UdpRequired));
        }
        node.path_runtime.check_neighbor_policy(peer)?;
        node.path_runtime
            .check_policy_family(peer, ep.address.is_ipv6())?;
        Ok((
            ep,
            cap,
            node.outbound_budget(peer, ep, now)?
                .min(bee_wire::DATA_FRAME_MAX) as u16,
        ))
    }
    fn wants(&self, node: &Node, k: SessionKey, now: u64) -> bool {
        node.mc_allowed(&self.config, &k, node.id(), Role::Subscribe, now)
            && (!k.group.is_multicast()
                || self
                    .groups
                    .iter()
                    .any(|(g, f)| g.group == k.group && f.accepts(k.source)))
    }
    fn allowed(&self, node: &Node, k: SessionKey, now: u64) -> bool {
        k.domain == DEFAULT_VIRTUAL_DOMAIN
            && k.protocol == 17
            && k.flow_tag == u32::from(self.config.port)
            && (if k.publisher == node.id() {
                k.instance == self.boot
            } else {
                self.peers
                    .get(&k.publisher)
                    .is_some_and(|p| p.boot == k.instance)
            })
            && node.mc_allowed(&self.config, &k, k.publisher, Role::Publish, now)
    }
    fn check_control(
        &self,
        node: &Node,
        k: SessionKey,
        peer: NodeId,
        message: &Message,
        now: u64,
    ) -> Result<()> {
        self.link(node, peer, now)?;
        if !self.allowed(node, k, now)
            && !matches!(message, Message::Retire { .. } | Message::Withdraw(_))
        {
            return Err(Error::Multicast(MulticastError::Unauthorized));
        }
        if let Message::Key { version, .. } = message
            && !self.sources.get(&k).is_some_and(|s| {
                s.key_allowed(peer, *version, now) && s.subscribed(node, &self.config, k, peer, now)
            })
        {
            return Err(Error::Multicast(MulticastError::Revoked));
        }
        Ok(())
    }
}

impl Node {
    pub(crate) fn configure_multicast(&mut self, config: Config) -> Result<()> {
        let limits = self
            .egress_config()
            .ok_or(Error::Multicast(MulticastError::EgressRequired))?;
        if self.kernel_relay_active()
            || !self.kernel_endpoints.is_empty()
            || self.transports.tcp_only
            || self.multicast.is_some()
        {
            return Err(Error::Multicast(MulticastError::UnsupportedBackend));
        }
        if config
            .broadcast
            .iter()
            .any(|&addr| !self.mc_valid_broadcast(addr))
        {
            return Err(protocol_error(
                "multicast config",
                "broadcast address is outside a member pool",
            ));
        }
        if config.local.publish.len() + config.broadcast.len() > MAX_FLOWS
            || config.rate_bps == 0
            || config.port == 0
        {
            return Err(protocol_error(
                "multicast config",
                "flow count, rate, or port out of range",
            ));
        }
        let egress = limits.limit_bps.saturating_sub(limits.control_bps());
        let relay = limits.relay_limit_bps.min(egress);
        self.multicast = Some(Box::new(State {
            boot: bee_core::random()?,
            config,
            peers: BTreeMap::new(),
            groups: BTreeMap::new(),
            sources: HashMap::new(),
            participants: HashMap::new(),
            labels: BTreeMap::new(),
            reservations: Reservations::new(egress, relay),
            egress,
            relay,
            next_tick: 0,
            next_label: 0,
            deliveries: VecDeque::new(),
            broadcast: BroadcastBudget::new(),
            stats: Stats::default(),
        }));
        Ok(())
    }
    pub(crate) fn multicast_enabled(&self) -> bool {
        self.multicast.is_some()
    }
    pub(crate) fn multicast_broadcast(&self, group: IpAddr) -> bool {
        matches!(group,IpAddr::V4(v) if self.multicast.as_ref().is_some_and(|m| m.config.broadcast.contains(&v)) && self.mc_valid_broadcast(v))
    }
    pub(super) fn multicast_neighbor(
        &mut self,
        peer: NodeId,
        epoch: EpochId,
        boot: Option<EpochId>,
    ) {
        let Some(m) = self.multicast.as_mut() else {
            return;
        };
        if self.session_engine.hop_preferred.get(&peer) != Some(&epoch) {
            return;
        }
        if let Some(old) = m.peers.remove(&peer)
            && Some(old.boot) != boot
        {
            m.participants.retain(|k, _| k.publisher != peer);
            m.labels.retain(|_, (k, _, _)| k.publisher != peer);
            m.reservations
                .retire_instance(self.trust.network, peer, old.boot);
            for source in m.sources.values_mut() {
                source.restart(peer, old.boot, boot);
            }
        }
        if let Some(boot) = boot
            && m.peers.len() < MAX_PEERS
        {
            m.peers.insert(peer, Capability { boot, epoch });
        }
        m.next_tick = 0;
    }
    pub(crate) fn multicast_membership(
        &mut self,
        groups: &BTreeMap<MembershipKey, FilterState>,
        now: u64,
    ) {
        if let Some(m) = self.multicast.as_mut()
            && &m.groups != groups
        {
            m.groups.clone_from(groups);
            m.next_tick = now;
            for (k, p) in &mut m.participants {
                p.membership_changed(*k, groups);
            }
        }
    }
    fn mc_emit(&mut self, out: Outbox, wall: u64, now: u64) {
        for Output { peer, key, message } in out.0 {
            let send = || -> Result<()> {
                let m = self
                    .multicast
                    .as_ref()
                    .ok_or(Error::Multicast(MulticastError::Disabled))?;
                m.check_control(self, key, peer, &message, now)?;
                let (ep, _, _) = m.link(self, peer, now)?;
                let p = Payload::Multicast(Box::new(control(key, message)));
                let datagram = self.sign_packet(peer, peer, &p, wall, now, Some(ep))?;
                self.transmit(&datagram, now)
            };
            if let Err(e) = send() {
                if let Some(m) = self.multicast.as_mut() {
                    m.stats.control_failures += 1;
                }
                self.record_drop(e);
            }
        }
    }
    pub(super) fn validate_multicast_control(
        &self,
        next: NodeId,
        bytes: &[u8],
        now: u64,
    ) -> Result<()> {
        let signed = bee_wire::envelope::SignedFrame::decode(bytes, bee_wire::envelope::UDP_MAX)?;
        let c = Control::decode(signed.payload)?;
        self.multicast
            .as_ref()
            .ok_or(Error::Multicast(MulticastError::Disabled))?
            .check_control(self, session_key(self, &c), next, &c.message, now)
    }
    pub(super) fn receive_multicast_control(
        &mut self,
        e: &Envelope,
        c: &Control,
        wall: u64,
        now: u64,
    ) -> Result<()> {
        let key = session_key(self, c);
        let mut m = self
            .multicast
            .take()
            .ok_or(Error::Multicast(MulticastError::Disabled))?;
        let mut out = Outbox::default();
        let result = m.handle(self, e, key, &c.message, now, &mut out);
        if result.is_err() {
            m.stats.denied += 1;
            let reason = match &result {
                Err(Error::Multicast(MulticastError::Reservation(_))) => {
                    bee_wire::control::multicast::REJECT_CAPACITY
                }
                _ => bee_wire::control::multicast::REJECT_GENERIC,
            };
            if matches!(
                c.message,
                Message::Install(_) | Message::Activate { .. } | Message::Key { .. }
            ) && key.publisher == e.origin
            {
                out.push(
                    e.origin,
                    key,
                    Message::Reject {
                        request_id: e.id,
                        reason,
                    },
                );
            }
        }
        self.multicast = Some(m);
        self.mc_emit(out, wall, now);
        result
    }
    pub(crate) fn multicast_tick(&mut self, wall: u64, now: u64) -> Result<()> {
        if self.multicast.as_ref().is_none_or(|m| now < m.next_tick) {
            return Ok(());
        }
        self.native_operation(|node| {
            let Some(mut m) = node.multicast.take() else {
                return Ok(());
            };
            m.next_tick = now.saturating_add(50);
            let mut out = Outbox::default();
            m.maintain(node, wall, now, &mut out);
            node.multicast = Some(m);
            node.mc_emit(out, wall, now);
            Ok(())
        })
    }
    pub(crate) fn multicast_status(&self, now: u64) -> Option<MulticastStatus> {
        let m = self.multicast.as_ref()?;
        let (egress, relay) = m.reservations.reserved(now);
        let peers = m
            .peers
            .keys()
            .map(|id| MulticastPeerStatus {
                peer: *id,
                ready: m.link(self, *id, now).is_ok(),
                e2e: self.session_epoch(*id).is_some(),
                wire_bytes: m.stats.sent.get(id).copied().unwrap_or_default(),
            })
            .collect();
        let sources = m.sources.iter().map(|(k, s)| s.status(k, now)).collect();
        let plans = m
            .participants
            .iter()
            .map(|(k, p)| p.status(k, now))
            .collect();
        let stats = &m.stats;
        Some(MulticastStatus {
            enabled: true,
            peers,
            sources,
            plans,
            reserved_bps: egress,
            reserved_relay_bps: relay,
            published_bytes: stats.published,
            received: stats.received,
            forwarded: stats.forwarded,
            delivered: stats.delivered,
            wire_bytes: stats.wire_bytes,
            retired: stats.retired,
            oversize: stats.too_large,
            denied: stats.denied,
            control_failures: stats.control_failures,
            sequence_gaps: stats.sequence_gaps,
            queue_drops: stats.queue_drops,
            rate_drops: stats.rate_drops,
            send_failed: stats.send_failed,
            last_error: stats.last_error.clone(),
            egress: self.egress_stats(now).into(),
        })
    }
}
