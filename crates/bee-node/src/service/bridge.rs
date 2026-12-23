//! Complete member IP packets between an owned business TUN and existing authenticated end-to-end paths.
use bee_core::RpcFailure;
mod flow;
mod forwarding;
mod host;
use self::forwarding::{ForwardTo, Forwarding, LocalIngress};
use self::host::HostIo;
use crate::egress::TransmitOutcome;
use crate::{Node, Received};
use bee_core::{
    EpochId, Error, NodeId, Result,
    peering::authorization::{AccessDirection, AccessRequest, PeeringRelationId},
};
use bee_path::manager::{AggregatePacing, FlowKey};
use bee_platform::tun::Tun;
#[cfg(not(feature = "fuzzing"))]
use flow::ip_flow;
#[cfg(feature = "fuzzing")]
#[doc(hidden)]
pub use flow::ip_flow;
pub use flow::tcp_flow;
use std::{
    collections::{BTreeMap, VecDeque},
    net::IpAddr,
};

const PATH_WAIT_MS: u64 = 5_000;
const MAX_WAITING_PACKETS: usize = 32;
const MAX_WAITING_BYTES: usize = 32 * 1024;
const MAX_RELATION_WAITING_PACKETS: usize = 64;
const MAX_RELATION_WAITING_BYTES: usize = 64 * 1024;
const MAX_DISCOVERY_WAITING_PACKETS: usize = 32;
const MAX_DISCOVERY_WAITING_BYTES: usize = 32 * 1024;
const RELATION_WAIT_MS: u64 = 5_000;

/// A controlled aggregate flow may retain at most this many plaintext IP packets.
const MAX_QUEUED_PACKETS: usize = 64;
/// Bound on the sum of the retained packets' actual `Vec::capacity`, not their lengths.
const MAX_QUEUED_BYTES: usize = 128 * 1024;
/// Reserved room for one next TUN read, so a full queue stops reading instead of dropping.
const MAX_TUN_PACKET: usize = 65_535;

#[derive(Default, Debug, Clone, serde::Serialize)]
pub struct QueueStats {
    pub pending: usize,
    pub sent: u64,
    pub total_wait_ms: u64,
    pub max_wait_ms: u64,
    pub full: u64,
    pub invalidated: u64,
    pub send_failed: u64,
}

impl QueueStats {
    fn sent(&mut self, queued_at: u64, now: u64) {
        let wait = now.saturating_sub(queued_at);
        self.sent += 1;
        self.total_wait_ms = self.total_wait_ms.saturating_add(wait);
        self.max_wait_ms = self.max_wait_ms.max(wait);
    }
}

#[derive(Default, Debug, Clone, serde::Serialize)]
pub struct Stats {
    pub reads: u64,
    pub writes: u64,
    pub no_tun: u64,
    pub dropped: u64,
    pub membership_controls: u64,
    pub membership_accepted: u64,
    pub membership_rejected: u64,
    pub membership_transitions: u64,
    pub membership_authorized: u64,
    pub membership_denied: u64,
    pub membership_last_rejection: Option<&'static str>,
    pub membership_last_denial: Option<&'static str>,
    pub sent: u64,
    pub queued: u64,
    pub queued_packets: usize,
    pub queued_retained_bytes: usize,
    pub queue_peak_bytes: usize,
    pub paced: u64,
    pub path_wait: QueueStats,
    pub path_wait_expired: u64,
    pub aggregate_queue: QueueStats,
    pub relation_queue: QueueStats,
    pub discovery_queue: QueueStats,
}

struct DestinationWait {
    queued_at: u64,
    flow: FlowKey,
    packet: Vec<u8>,
}

struct RelationWait {
    queued_at: u64,
    relation: PeeringRelationId,
    peer: NodeId,
    flow: FlowKey,
    packet: Vec<u8>,
}

fn relation_request(relation: PeeringRelationId, local: NodeId, peer: NodeId, flow: &FlowKey) -> AccessRequest {
    AccessRequest {
        relation,
        direction: AccessDirection::LocalToRemote,
        initiator: local,
        target: peer,
        initiator_address: flow.source,
        target_address: flow.destination,
        protocol: flow.protocol,
        source_port: flow.source_port,
        destination_port: flow.destination_port,
    }
}

/// 仅保留尚未加密的本机 IP 包。
struct Queued {
    queued_at: u64,
    peer: NodeId,
    flow: FlowKey,
    epoch: Option<EpochId>,
    /// Route resolution this packet was admitted under; a changed version re-authorizes it.
    routing: u64,
    packet: Vec<u8>,
}
/// Current authorization facts for one queued packet.
struct Facts<'a> {
    epoch: Option<EpochId>,
    routing: u64,
    eligible: bool,
    local: &'a [IpAddr],
    mapped_peer: Option<NodeId>,
    lease_ok: bool,
    own: NodeId,
}

impl Queued {
    fn new(
        peer: NodeId,
        flow: FlowKey,
        epoch: Option<EpochId>,
        routing: u64,
        mut packet: Vec<u8>,
        queued_at: u64,
    ) -> Self {
        // A read buffer or a cloned large Vec must not be charged only by its shortened length.
        packet.shrink_to_fit();
        Self {
            queued_at,
            peer,
            flow,
            epoch,
            routing,
            packet,
        }
    }
    /// Current authorization facts only; the packet is still reparsed by the caller before this.
    fn live(&self, facts: Facts<'_>) -> bool {
        self.epoch.is_some()
            && self.epoch == facts.epoch
            && self.routing == facts.routing
            && facts.eligible
            && facts.local.contains(&self.flow.source)
            && facts.mapped_peer == Some(self.peer)
            && facts.lease_ok
            && self.peer != facts.own
    }
}

#[derive(Default)]
struct SendQueue {
    packets: VecDeque<Queued>,
    retained: usize,
    peak: usize,
}
impl SendQueue {
    fn len(&self) -> usize {
        self.packets.len()
    }
    fn fits(&self, capacity: usize) -> bool {
        self.packets.len() < MAX_QUEUED_PACKETS && self.retained.saturating_add(capacity) <= MAX_QUEUED_BYTES
    }
    /// Leave room for one maximum-sized TUN packet before reading another one.
    fn can_read(&self) -> bool {
        self.fits(MAX_TUN_PACKET)
    }
    fn has_flow(&self, flow: FlowKey) -> bool {
        self.packets.iter().any(|queued| queued.flow == flow)
    }
    fn push(&mut self, queued: Queued) -> bool {
        let capacity = queued.packet.capacity();
        if !self.fits(capacity) {
            return false;
        }
        self.retained += capacity;
        self.peak = self.peak.max(self.retained);
        self.packets.push_back(queued);
        true
    }
    /// Removes entries whose current authorization facts no longer match, preserving FIFO order.
    fn discard_stale(&mut self, mut live: impl FnMut(&Queued) -> bool) -> usize {
        let before = self.packets.len();
        let mut kept = VecDeque::with_capacity(before);
        while let Some(queued) = self.pop_front() {
            if live(&queued) {
                self.retained += queued.packet.capacity();
                kept.push_back(queued);
            }
        }
        self.packets = kept;
        before - self.packets.len()
    }
    fn pop_front(&mut self) -> Option<Queued> {
        let queued = self.packets.pop_front()?;
        self.retained -= queued.packet.capacity();
        Some(queued)
    }
    /// A WouldBlock-retained head goes back to the front without re-running shrink or accounting.
    fn push_front(&mut self, queued: Queued) {
        self.retained += queued.packet.capacity();
        self.peak = self.peak.max(self.retained);
        self.packets.push_front(queued);
    }
}

type AddressView = (Vec<IpAddr>, BTreeMap<IpAddr, NodeId>);

/// 调用方提供已建立的跨网会话及其已核验的路由和链路事实。
/// `expires_at_ms`、`last_active_ms` 与 `select_gateway` 的 `now` 使用同一单调毫秒时钟；
/// 调用方须将双方授权、声明、地址租约和撤销状态的期限一并折算到截止时刻。
pub struct GatewaySession<'a> {
    pub session: &'a bee_core::session::DynamicPeeringSession,
    /// 两份许可均须转换为本地发布方、远端接收方视角。
    pub local_scope: &'a bee_core::peering::PeeringScope,
    pub remote_scope: &'a bee_core::peering::PeeringScope,
    /// 该网关在已批准导入声明中可服务的目标前缀。
    pub import_prefixes: &'a [bee_core::routing::CidrPrefix],
    pub gateway_addresses: &'a [IpAddr],
    /// 已验证可达的底层端点。
    pub endpoint: std::net::SocketAddr,
    pub expires_at_ms: u64,
    pub rtt_us: Option<u64>,
    pub last_active_ms: u64,
}

/// 被选中的会话和底层端点。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GatewayCandidate {
    pub link: bee_core::peering::PeerLinkId,
    pub endpoint: std::net::SocketAddr,
}

/// 从调用方维护的已建立跨网会话中选择网关；不负责会话登记、READY 维护、数据转发或路由安装。
pub struct GatewaySelector<'a> {
    pub sessions: &'a [GatewaySession<'a>],
}

struct GatewayFacts<'a> {
    link: bee_core::peering::PeerLinkId,
    local_scope: &'a bee_core::peering::PeeringScope,
    remote_scope: &'a bee_core::peering::PeeringScope,
    import_prefixes: &'a [bee_core::routing::CidrPrefix],
    gateway_addresses: &'a [IpAddr],
    endpoint: std::net::SocketAddr,
    expires_at_ms: u64,
    needs_rekey: bool,
    rtt_us: Option<u64>,
    last_active_ms: u64,
}

impl GatewaySelector<'_> {
    /// 输入许可须统一为本地到远端的视角；无匹配时不回退至其他路由。
    pub fn select_gateway(&self, destination: IpAddr, now: u64) -> Option<GatewayCandidate> {
        select_gateway_facts(
            self.sessions.iter().map(|entry| GatewayFacts {
                link: entry.session.link,
                local_scope: entry.local_scope,
                remote_scope: entry.remote_scope,
                import_prefixes: entry.import_prefixes,
                gateway_addresses: entry.gateway_addresses,
                endpoint: entry.endpoint,
                expires_at_ms: entry.expires_at_ms,
                needs_rekey: entry.session.data.needs_rekey(now / 1000),
                rtt_us: entry.rtt_us,
                last_active_ms: entry.last_active_ms,
            }),
            destination,
            now,
        )
    }
}

fn select_gateway_facts<'a>(
    sessions: impl Iterator<Item = GatewayFacts<'a>>,
    destination: IpAddr,
    now: u64,
) -> Option<GatewayCandidate> {
    sessions
        .filter_map(|entry| {
            if entry.link.remote_role != bee_core::peering::Role::Gateway
                || now >= entry.expires_at_ms
                || entry.needs_rekey
                || !entry.import_prefixes.iter().any(|p| p.contains(destination))
            {
                return None;
            }
            let scope = bee_core::peering::effective_scope(entry.local_scope, entry.remote_scope).ok()?;
            let direction = &scope.publisher_to_recipient;
            if direction.sources.is_empty() || !direction.destinations.iter().any(|p| p.contains(destination)) {
                return None;
            }
            let candidate = GatewayCandidate {
                link: entry.link,
                endpoint: entry.endpoint,
            };
            Some((
                candidate,
                entry.gateway_addresses.contains(&destination),
                entry.rtt_us,
                entry.last_active_ms,
            ))
        })
        .min_by_key(|(candidate, exact, rtt, activity)| {
            (
                !exact,
                !candidate.endpoint.is_ipv6(),
                rtt.unwrap_or(u64::MAX),
                std::cmp::Reverse(*activity),
                candidate.link,
                candidate.endpoint,
            )
        })
        .map(|(candidate, _, _, _)| candidate)
}

/// Next hop for one destination: exact members and routed subnets come from the same table.
fn routed_peer(node: &Node, addresses: &BTreeMap<IpAddr, NodeId>, destination: IpAddr) -> Option<NodeId> {
    if !addresses.contains_key(&destination)
        && let Some(route) = node.peering_import(destination)
    {
        return (route.local_gateway != node.id() && route.imports(destination))
            .then(|| node.member_gateway(route))
            .flatten();
    }
    if node.routing_enabled() {
        match node.routing_next_hop(destination) {
            Some(bee_core::routing::RoutingNextHop::Peer(peer)) => Some(peer),
            _ => None,
        }
    } else {
        addresses.get(&destination).copied()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum MemberSource {
    SameNetwork,
    Peering,
}

/// 已有成员地址优先；命中跨网映射后，仅由该映射授权。
fn member_source(
    node: &Node,
    addresses: &BTreeMap<IpAddr, NodeId>,
    ingress: NodeId,
    source: IpAddr,
    destination: IpAddr,
    now: u64,
) -> Option<MemberSource> {
    let ordinary_allowed = if let Some(owner) = addresses.get(&source) {
        *owner == ingress
    } else if let Some(allowed) = node.peering_member_authorizes_remote(ingress, destination, source, now) {
        return allowed.then_some(MemberSource::Peering);
    } else {
        node.routing_authorizes_ingress(ingress, source, destination, now)
    };
    (ordinary_allowed && node.check_member_lease(ingress, now, true).is_ok()).then_some(MemberSource::SameNetwork)
}

/// 本机交付和已有的 LAN 出口都使用 TUN，只有本机交付受本机服务 ACL 约束。
fn inbound(destination: IpAddr, local: bool, published: Option<bee_core::routing::CidrPrefix>) -> ForwardTo {
    if local {
        return ForwardTo::Tun;
    }
    let Some(prefix) = published else {
        return ForwardTo::Refused;
    };
    if bee_core::routing::network_or_broadcast(prefix, destination) {
        return ForwardTo::Refused;
    }
    ForwardTo::Lan
}

enum WaitingSource {
    Tun(Vec<u8>),
    Peering(Box<Received>),
}

impl WaitingSource {
    fn packet(&mut self) -> &mut Vec<u8> {
        match self {
            Self::Tun(packet) => packet,
            Self::Peering(received) => &mut received.packet,
        }
    }
}

struct Waiting {
    queued_at: u64,
    peer: NodeId,
    epoch: Option<EpochId>,
    flow: FlowKey,
    routing: u64,
    source: WaitingSource,
}

#[derive(Default)]
pub struct Bridge {
    host: Option<HostIo>,
    reading: bool,
    delivery_pending: bool,
    first_peering_tx: bool,
    first_peering_rx: bool,
    queue: SendQueue,
    waiting: VecDeque<Waiting>,
    waiting_bytes: usize,
    relation_waiting: VecDeque<RelationWait>,
    relation_waiting_bytes: usize,
    discovery_waiting: VecDeque<DestinationWait>,
    discovery_waiting_bytes: usize,
    forwarding: Forwarding,
    membership: bee_core::multicast::membership::MembershipTable,
    effective_membership:
        BTreeMap<bee_core::multicast::membership::MembershipKey, bee_core::multicast::membership::FilterState>,
    membership_denials: BTreeMap<bee_core::multicast::membership::MembershipKey, &'static str>,
    interface_locals: Vec<IpAddr>,
    privacy_flows: BTreeMap<FlowKey, (NodeId, u64)>,
    membership_dirty: bool,
    last_authorization_revision: Option<crate::management::MulticastAuthorizationRevision>,
    local_multicast: bee_core::multicast::authorization::LocalMulticastSelection,
    multicast_port: Option<u16>,
    pub stats: Stats,
}
impl Bridge {
    pub(crate) fn host(tun: Tun, routes: bee_platform::routes::Routes) -> Self {
        Self {
            host: Some(HostIo::new(routes, tun)),
            ..Self::default()
        }
    }

    pub(crate) fn tun_name(&self) -> Option<&str> {
        self.host.as_ref().map(HostIo::tun_name)
    }

    pub(crate) fn refresh_owned_mtu(&mut self, requested: usize) -> Result<usize> {
        let host = self
            .host
            .as_mut()
            .ok_or(Error::Host(bee_core::HostError::HostRoutesContextRequired))?;
        host.refresh_owned_mtu(requested)
    }

    pub(crate) fn delivery_pending(&self) -> bool {
        self.delivery_pending
    }

    pub(super) fn bench_resolve(&self, node: &Node, address: IpAddr, now: u64) -> Result<NodeId> {
        node.check_host_routes()?;
        node.bench_resolve(address, now)
    }

    /// Startup materialization must never consume or forward a business packet.
    pub(crate) fn prepare(&mut self, node: &mut Node, now: u64) -> Result<bool> {
        node.check_host_routes()?;
        Ok(Self::startup_ready(self.refresh_view(node, now)?))
    }

    fn startup_ready(materialized: Option<AddressView>) -> bool {
        materialized.is_some_and(|(local, _)| !local.is_empty())
    }

    pub(crate) fn close_host(&mut self) -> Result<()> {
        self.clear_membership();
        self.host.take().map_or(Ok(()), HostIo::close)
    }

    fn clear_membership(&mut self) {
        self.membership.clear();
        self.invalidate_membership_authorization();
    }

    // 治理重新物化不等于关闭 TUN。内核不会因一次 ACL 更改重发已有 socket 的加组报告。
    fn invalidate_membership_authorization(&mut self) {
        self.effective_membership.clear();
        self.membership_denials.clear();
        self.interface_locals.clear();
        self.membership_dirty = true;
        self.last_authorization_revision = None;
    }

    pub(crate) fn set_local_multicast(
        &mut self,
        selection: bee_core::multicast::authorization::LocalMulticastSelection,
    ) {
        self.local_multicast = selection;
        self.membership_dirty = true;
    }

    pub(crate) fn set_multicast_port(&mut self, port: Option<u16>) {
        self.multicast_port = port;
    }

    /// 从原始应用意愿重新计算并保存有效授权；治理变化、租约到期、成员变化和接口变化都走这里。
    fn reconcile_effective_membership(&mut self, node: &Node, now: u64) {
        let revision = node.multicast_authorization_revision(now);
        if !self.membership_dirty && self.last_authorization_revision == Some(revision) {
            return;
        }
        self.membership_dirty = false;
        self.last_authorization_revision = Some(revision);
        let raw: Vec<_> = self
            .membership
            .iter()
            .map(|(key, filter)| (key, filter.clone()))
            .collect();
        let old_effective = std::mem::take(&mut self.effective_membership);
        let old_denials = std::mem::take(&mut self.membership_denials);
        let mut effective = BTreeMap::new();
        let mut denials = BTreeMap::new();
        for (key, application) in raw {
            match node.effective_multicast_subscription(&self.local_multicast, key.group, &application, now) {
                Ok(result) if result.subscribed() => {
                    effective.insert(key, result);
                }
                Ok(_) => {
                    denials.insert(key, "MULTICAST_SUBSCRIPTION_EMPTY");
                }
                Err(error) => {
                    denials.insert(key, error.code());
                }
            }
        }
        for key in effective.keys() {
            if !old_effective.contains_key(key) {
                self.stats.membership_authorized += 1;
            }
        }
        for (key, code) in &denials {
            if old_denials.get(key) != Some(code) {
                self.stats.membership_denied += 1;
            }
        }
        if let Some((_, code)) = denials.iter().next_back() {
            self.stats.membership_last_denial = Some(*code);
        }
        self.effective_membership = effective;
        self.membership_denials = denials;
    }

    /// 发送、发放密钥或交付前的一次性权限复查；不依赖有效订阅缓存。
    #[allow(dead_code)]
    pub(crate) fn recheck_multicast_subscription(
        &self,
        node: &Node,
        key: &bee_core::multicast::membership::MembershipKey,
        now: u64,
    ) -> std::result::Result<
        Option<bee_core::multicast::membership::FilterState>,
        bee_core::multicast::authorization::MulticastAuthError,
    > {
        let application = self.membership.state(key.interface, key.group);
        if !application.subscribed() {
            return Ok(None);
        }
        let effective = node.effective_multicast_subscription(&self.local_multicast, key.group, &application, now)?;
        Ok(effective.subscribed().then_some(effective))
    }

    /// 逐来源复查原始应用过滤与当前治理/本机/成员授权交集。
    #[allow(dead_code)]
    pub(crate) fn recheck_multicast_source_allowed(
        &self,
        node: &Node,
        interface: u32,
        group: IpAddr,
        source: IpAddr,
        now: u64,
    ) -> std::result::Result<bool, bee_core::multicast::authorization::MulticastAuthError> {
        let application = self.membership.state(interface, group);
        if !application.subscribed() {
            return Ok(false);
        }
        let effective = node.effective_multicast_subscription(&self.local_multicast, group, &application, now)?;
        if !effective.subscribed() || !effective.accepts(source) {
            return Ok(false);
        }
        node.multicast_subscription_source_allowed(&self.local_multicast, group, &application, source, now)
    }

    fn handle_membership_report(&mut self, node: &mut Node, packet: &[u8], local: &[IpAddr], now: u64) {
        self.stats.membership_controls += 1;
        if self.host.is_none() {
            return;
        }
        let interface = 0u32;
        let context = bee_core::multicast::membership::MembershipContext { local_addresses: local };
        let result = bee_core::multicast::membership::parse_membership_report(packet, &context)
            .and_then(|report| self.membership.apply_report(interface, &report));
        match result {
            Ok(transitions) => {
                self.stats.membership_accepted += 1;
                self.stats.membership_transitions += transitions.len() as u64;
                if !transitions.is_empty() {
                    self.membership_dirty = true;
                    self.reconcile_effective_membership(node, now);
                }
            }
            Err(error) => {
                self.stats.membership_rejected += 1;
                self.stats.membership_last_rejection = Some(error.code());
            }
        }
    }

    pub(crate) fn poll_ready(&mut self, cx: &mut std::task::Context<'_>) -> std::task::Poll<std::io::Result<()>> {
        let Some(host) = &mut self.host else {
            return std::task::Poll::Pending;
        };
        let mut readiness = crate::runtime::Readiness::default();
        readiness.add(host.poll_check_ready(cx));
        if self.reading && self.queue.can_read() {
            readiness.add(host.tun.poll_ready(cx));
        }
        if host.write_blocked {
            let writable = host.tun.poll_write_ready(cx);
            if matches!(writable, std::task::Poll::Ready(Ok(()))) {
                host.write_blocked = false;
            }
            readiness.add(writable);
        }
        readiness.finish()
    }

    pub(crate) fn maintenance_delay(&self) -> std::time::Duration {
        let idle = self.queue.len() == 0
            && self.waiting.is_empty()
            && self.relation_waiting.is_empty()
            && self.discovery_waiting.is_empty();
        std::time::Duration::from_millis(if idle { 20 } else { 1 })
    }

    fn sync_queue_stats(&mut self) {
        self.stats.path_wait.pending = self.waiting.len();
        self.stats.aggregate_queue.pending = self.queue.len();
        self.stats.relation_queue.pending = self.relation_waiting.len();
        self.stats.discovery_queue.pending = self.discovery_waiting.len();
        self.stats.queued_packets =
            self.queue.len() + self.waiting.len() + self.relation_waiting.len() + self.discovery_waiting.len();
        self.stats.queued_retained_bytes =
            self.queue.retained + self.waiting_bytes + self.relation_waiting_bytes + self.discovery_waiting_bytes;
        self.stats.queue_peak_bytes = self.stats.queue_peak_bytes.max(self.stats.queued_retained_bytes);
    }

    fn enqueue_discovery_waiting(&mut self, flow: FlowKey, mut packet: Vec<u8>, now: u64) -> bool {
        packet.shrink_to_fit();
        let bytes = self.discovery_waiting_bytes + packet.capacity();
        if self.discovery_waiting.len() >= MAX_DISCOVERY_WAITING_PACKETS || bytes > MAX_DISCOVERY_WAITING_BYTES {
            self.stats.discovery_queue.full += 1;
            self.stats.dropped += 1;
            return false;
        }
        self.discovery_waiting_bytes = bytes;
        self.discovery_waiting.push_back(DestinationWait {
            queued_at: now,
            flow,
            packet,
        });
        self.sync_queue_stats();
        true
    }

    fn flush_discovery_waiting(&mut self, node: &mut Node, (wall, now): (u64, u64)) {
        if self.discovery_waiting.is_empty() {
            return;
        }
        let mut remaining = VecDeque::new();
        while let Some(queued) = self.discovery_waiting.pop_front() {
            let capacity = queued.packet.capacity();
            self.discovery_waiting_bytes = self.discovery_waiting_bytes.saturating_sub(capacity);
            if now.saturating_sub(queued.queued_at) >= RELATION_WAIT_MS {
                self.stats.discovery_queue.invalidated += 1;
                self.stats.dropped += 1;
                continue;
            }
            let destination = queued.flow.destination;
            let Some((relation, peer)) = node.peering_relation_destination(destination, wall) else {
                if node.peering_has_active_relation(wall) {
                    self.discovery_waiting_bytes += capacity;
                    remaining.push_back(queued);
                } else {
                    self.stats.discovery_queue.invalidated += 1;
                    self.stats.dropped += 1;
                }
                continue;
            };
            if !node.peering_relation_owns_address(queued.flow.source, wall) {
                self.stats.discovery_queue.invalidated += 1;
                self.stats.dropped += 1;
                continue;
            }
            let request = relation_request(relation, node.id(), peer, &queued.flow);
            let route = node.peering_relation_route(destination, wall);
            if route == Some((relation, peer)) {
                match node.peering_relation_prepare_flow(request, wall, now) {
                    Ok(true) => match self.local_relation(node, relation, peer, queued.packet, (wall, now)) {
                        Ok(()) => self.stats.discovery_queue.sent(queued.queued_at, now),
                        Err(error) => {
                            self.stats.discovery_queue.send_failed += 1;
                            self.stats.dropped += 1;
                            node.record_drop(error);
                        }
                    },
                    Ok(false) => {
                        if !self.enqueue_relation_waiting(relation, peer, queued.flow, queued.packet, now) {
                            self.stats.discovery_queue.invalidated += 1;
                        }
                    }
                    Err(error) => {
                        self.stats.discovery_queue.invalidated += 1;
                        self.stats.dropped += 1;
                        node.record_drop(error);
                    }
                }
            } else {
                match node.peering_relation_demand(request, wall, now) {
                    Ok(()) => {
                        if !self.enqueue_relation_waiting(relation, peer, queued.flow, queued.packet, now) {
                            self.stats.discovery_queue.invalidated += 1;
                        }
                    }
                    Err(error) => {
                        self.stats.discovery_queue.invalidated += 1;
                        self.stats.dropped += 1;
                        node.record_drop(error);
                    }
                }
            }
        }
        self.discovery_waiting = remaining;
        self.sync_queue_stats();
    }

    fn enqueue_relation_waiting(
        &mut self,
        relation: PeeringRelationId,
        peer: NodeId,
        flow: FlowKey,
        mut packet: Vec<u8>,
        now: u64,
    ) -> bool {
        packet.shrink_to_fit();
        let bytes = self.relation_waiting_bytes + packet.capacity();
        if self.relation_waiting.len() >= MAX_RELATION_WAITING_PACKETS || bytes > MAX_RELATION_WAITING_BYTES {
            self.stats.relation_queue.full += 1;
            self.stats.dropped += 1;
            return false;
        }
        self.relation_waiting_bytes = bytes;
        self.relation_waiting.push_back(RelationWait {
            queued_at: now,
            relation,
            peer,
            flow,
            packet,
        });
        self.sync_queue_stats();
        true
    }

    fn flush_relation_waiting(&mut self, node: &mut Node, (wall, now): (u64, u64)) {
        if self.relation_waiting.is_empty() {
            return;
        }
        let mut remaining = VecDeque::new();
        let mut blocked: Vec<(PeeringRelationId, NodeId, FlowKey)> = Vec::new();
        while let Some(queued) = self.relation_waiting.pop_front() {
            let capacity = queued.packet.capacity();
            self.relation_waiting_bytes = self.relation_waiting_bytes.saturating_sub(capacity);
            let key = (queued.relation, queued.peer, queued.flow);
            if blocked.contains(&key) {
                self.relation_waiting_bytes += capacity;
                remaining.push_back(queued);
                continue;
            }
            if now.saturating_sub(queued.queued_at) >= RELATION_WAIT_MS {
                self.stats.relation_queue.invalidated += 1;
                self.stats.dropped += 1;
                continue;
            }
            let destination = queued.flow.destination;
            let selected = match node.peering_path_select(destination, queued.flow, queued.packet.len(), wall, now) {
                Ok(selected) => selected,
                Err(error) => {
                    self.stats.relation_queue.invalidated += 1;
                    self.stats.dropped += 1;
                    node.record_drop(error);
                    continue;
                }
            };
            let mut keep = None;
            match selected {
                Some((_selected, meta)) if meta.kind == crate::peering::path::PathKind::Direct => {
                    let request = relation_request(meta.relation, node.id(), meta.peer, &queued.flow);
                    match node.peering_relation_prepare_flow(request, wall, now) {
                        Ok(true) => {
                            match self.local_relation(node, meta.relation, meta.peer, queued.packet, (wall, now)) {
                                Ok(()) => self.stats.relation_queue.sent(queued.queued_at, now),
                                Err(error) => {
                                    self.stats.relation_queue.send_failed += 1;
                                    self.stats.dropped += 1;
                                    node.record_drop(error);
                                }
                            }
                        }
                        Ok(false) => keep = Some(queued),
                        Err(error) => {
                            self.stats.relation_queue.invalidated += 1;
                            self.stats.dropped += 1;
                            node.record_drop(error);
                        }
                    }
                }
                Some((_selected, meta)) if meta.kind == crate::peering::path::PathKind::Forwarded => {
                    match self.local_forwarded(node, meta, queued.flow, &queued.packet, (wall, now)) {
                        Ok(()) => self.stats.relation_queue.sent(queued.queued_at, now),
                        Err(Error::Rpc(
                            RpcFailure::PeeringNotReady | RpcFailure::Conflict | RpcFailure::PeeringMemberInactive,
                        )) => keep = Some(queued),
                        Err(error) => {
                            self.stats.relation_queue.invalidated += 1;
                            self.stats.dropped += 1;
                            node.record_drop(error);
                        }
                    }
                }
                Some(_) => {
                    self.stats.relation_queue.invalidated += 1;
                    self.stats.dropped += 1;
                }
                None => {
                    if let Some((relation, peer)) = node.peering_relation_destination(destination, wall) {
                        let request = relation_request(relation, node.id(), peer, &queued.flow);
                        let _ = node.peering_relation_demand(request, wall, now);
                        keep = Some(queued);
                    } else {
                        self.stats.relation_queue.invalidated += 1;
                        self.stats.dropped += 1;
                    }
                }
            }
            if let Some(pending) = keep {
                blocked.push(key);
                let capacity = pending.packet.capacity();
                self.relation_waiting_bytes += capacity;
                remaining.push_back(pending);
            }
        }
        self.relation_waiting = remaining;
        self.sync_queue_stats();
    }
    fn is_pacing(error: &Error) -> bool {
        matches!(error, Error::Io(error) if error.kind() == std::io::ErrorKind::WouldBlock
            && error.get_ref().is_some_and(|source| source.is::<AggregatePacing>()))
    }
    fn enqueue(
        &mut self,
        peer: NodeId,
        flow: FlowKey,
        epoch: Option<EpochId>,
        routing: u64,
        packet: Vec<u8>,
        now: u64,
    ) -> bool {
        let queued = Queued::new(peer, flow, epoch, routing, packet, now);
        let queued_ok = self.queue.push(queued);
        if !queued_ok {
            self.stats.aggregate_queue.full += 1;
        }
        self.sync_queue_stats();
        queued_ok
    }
    /// Bounded FIFO retry. Every head is re-authorized against the current state before sending.
    fn flush(&mut self, node: &mut Node, addresses: &BTreeMap<IpAddr, NodeId>, local: &[IpAddr], now: u64) {
        let removed = self.queue.discard_stale(|queued| {
            let flow_matches = ip_flow(&queued.packet).is_ok_and(|flow| flow == queued.flow);
            queued.live(Facts {
                epoch: node.session_epoch(queued.peer),
                routing: node.routing_version(),
                eligible: flow_matches
                    && node.is_aggregate_flow(queued.flow)
                    && node.mesh_target_registered(queued.peer),
                local,
                mapped_peer: routed_peer(node, addresses, queued.flow.destination),
                lease_ok: node.check_member_lease(queued.peer, now, true).is_ok(),
                own: node.id(),
            })
        });
        if removed > 0 {
            self.stats.aggregate_queue.invalidated += removed as u64;
            self.stats.dropped += removed as u64;
            self.sync_queue_stats();
        }
        for _ in 0..16 {
            let Some(queued) = self.queue.pop_front() else {
                break;
            };
            let flow_matches = ip_flow(&queued.packet).is_ok_and(|flow| flow == queued.flow);
            let live = queued.live(Facts {
                epoch: node.session_epoch(queued.peer),
                routing: node.routing_version(),
                eligible: flow_matches
                    && node.is_aggregate_flow(queued.flow)
                    && node.mesh_target_registered(queued.peer),
                local,
                mapped_peer: routed_peer(node, addresses, queued.flow.destination),
                lease_ok: node.check_member_lease(queued.peer, now, true).is_ok(),
                own: node.id(),
            });
            if !live {
                self.stats.aggregate_queue.invalidated += 1;
                self.stats.dropped += 1;
                self.sync_queue_stats();
                continue;
            }
            match node
                .send_mesh_outcome(queued.peer, queued.flow, &queued.packet, 8, now)
                .map(|(_, outcome)| outcome)
            {
                Ok(outcome) => {
                    if outcome.sent > 0 {
                        self.stats.sent += 1;
                    }
                    if outcome.queued > 0 {
                        self.stats.queued += 1;
                    }
                    self.stats.aggregate_queue.sent(queued.queued_at, now);
                    // A retained packet may leave long after it was queued; the return window
                    // starts at the actual send, not at the earlier enqueue.
                    node.routing_note_egress(queued.peer, queued.flow.source, queued.flow.destination, now);
                }
                Err(error) if Self::is_pacing(&error) => {
                    self.stats.paced += 1;
                    self.queue.push_front(queued);
                    self.sync_queue_stats();
                    break;
                }
                Err(error) => {
                    self.stats.aggregate_queue.send_failed += 1;
                    self.stats.dropped += 1;
                    if !matches!(error, Error::Rpc(RpcFailure::PacketAclDenied)) {
                        node.record_drop(error);
                    }
                }
            }
            self.sync_queue_stats();
        }
    }
    fn refresh_view(&mut self, node: &mut Node, now: u64) -> Result<Option<AddressView>> {
        let Some(view) = node.address_view() else {
            // 地址未变，内核端点的 ACL 已由治理发布路径按对端撤销。
            if self.host.is_none() && node.management_pending() && node.endpoint_acl_pending() {
                self.discard_queue();
                return Ok(None);
            }
            if let Some(host) = &mut self.host {
                host.withdraw_view(node)?;
            } else {
                node.withdraw_address_forwarding();
            }
            self.invalidate_membership_authorization();
            self.discard_queue();
            return Ok(None);
        };
        let mut local = Vec::new();
        let mut addresses = BTreeMap::new();
        for entry in view
            .entries
            .into_iter()
            .filter(|entry| entry.kind != bee_core::management::AddressClaimKind::Guest)
        {
            addresses.insert(entry.address, entry.node);
            if entry.node == node.id() {
                local.push(entry.address);
            }
        }
        if node.routing_enabled() {
            node.routing_observe_members(addresses.clone(), now);
        }
        if let Some(host) = &mut self.host
            && !host.materialize(node, view.version, &local, &addresses, now)?
        {
            self.invalidate_membership_authorization();
            self.discard_queue();
            return Ok(None);
        }
        node.confirm_address_forwarding(view.version)?;
        local.sort();
        local.dedup();
        if self.interface_locals != local {
            self.interface_locals = local.clone();
            self.membership_dirty = true;
        }
        Ok(Some((local, addresses)))
    }

    fn discard_queue(&mut self) {
        self.stats.aggregate_queue.invalidated += self.queue.len() as u64;
        self.stats.path_wait.invalidated += self.waiting.len() as u64;
        self.stats.dropped += (self.queue.len() + self.waiting.len()) as u64;
        self.waiting.clear();
        self.waiting_bytes = 0;
        self.stats.relation_queue.invalidated += self.relation_waiting.len() as u64;
        self.stats.dropped += self.relation_waiting.len() as u64;
        self.relation_waiting.clear();
        self.relation_waiting_bytes = 0;
        self.stats.discovery_queue.invalidated += self.discovery_waiting.len() as u64;
        self.stats.dropped += self.discovery_waiting.len() as u64;
        self.discovery_waiting.clear();
        self.discovery_waiting_bytes = 0;
        self.queue = SendQueue::default();
        self.sync_queue_stats();
    }

    pub fn pump(&mut self, node: &mut Node, wall: u64, now: u64) -> Result<()> {
        self.reading = false;
        self.delivery_pending = false;
        node.check_host_routes()?;
        self.privacy_flows.retain(|_, (_, at)| now.saturating_sub(*at) < 60_000);
        let view = self.refresh_view(node, now)?;
        if view.is_some() {
            self.reconcile_effective_membership(node, now);
            if node.multicast_enabled() {
                node.multicast_membership(&self.effective_membership, now);
            }
        }
        let peering = !node.peering_routes().is_empty();
        let forwarding = self.host.is_some() || peering;
        if let Some((local, addresses)) = view.filter(|_| forwarding) {
            node.check_member_lease(node.id(), now, true)?;
            if self.host.is_some() {
                self.reading = true;
                self.flush(node, &addresses, &local, now);
            }
            self.flush_waiting(node, &addresses, &local, (wall, now));
            // 写入 TUN 时内核可能立即回包；同一批次读出，避免再走一轮协议维护。
            self.deliver_member(node, &local, &addresses, wall, now);
            if self.host.is_some() {
                self.deliver_relation(node, wall, now);
                self.deliver_privacy_relay(node, wall, now);
                self.deliver_multicast(node, &addresses, now);
                self.flush_discovery_waiting(node, (wall, now));
                self.flush_relation_waiting(node, (wall, now));
                self.read_tun(node, &local, &addresses, (wall, now))?;
                if node.multicast_enabled() {
                    node.multicast_membership(&self.effective_membership, now);
                }
            }
            // 单个 UDP socket 满批接收时，同一轮也能交付这些 Peering 包，避免积压占满收件队列。
            for _ in 0..Node::UDP_RECEIVE_BATCH {
                let Some(received) = node.receive_peering_ip(wall, now) else {
                    break;
                };
                if let Err(error) = self.remote_peering(node, received, &addresses, (wall, now)) {
                    self.stats.dropped += 1;
                    node.record_drop(error);
                }
            }
        } else {
            // 无可用地址视图时逐批消费，控制与运输仍在批次之间运行。
            let count = node.inbox.len().min(32);
            node.inbox.drain(..count);
            let mut dropped = count as u64;
            if self.host.is_none() {
                self.stats.no_tun += count as u64;
            }
            // 转发暂停时也要消费一整批跨网包，避免旧报文占满与成员共用的收件队列。
            for _ in 0..Node::UDP_RECEIVE_BATCH {
                if node.receive_peering_ip(wall, now).is_none() {
                    break;
                }
                dropped += 1;
            }
            self.stats.dropped += dropped;
            if forwarding {
                node.record_drop_count(Error::Invalid("ADDRESS_FORWARDING_PAUSED"), dropped);
            }
        }
        self.delivery_pending = node.peering.inbox_len() > 0
            || (!node.inbox.is_empty() && (peering || self.host.as_ref().is_none_or(|host| !host.write_blocked)));
        Ok(())
    }

    fn wait_for_path(
        &mut self,
        node: &mut Node,
        peer: NodeId,
        flow: FlowKey,
        mut source: WaitingSource,
        now: u64,
    ) -> Result<()> {
        node.check_management_access(peer, true, Some(now))?;
        let packet = source.packet();
        node.check_packet_acl(peer, true, packet, Some(now))?;
        packet.shrink_to_fit();
        let bytes = self.waiting_bytes + packet.capacity();
        if self.waiting.len() >= MAX_WAITING_PACKETS || bytes > MAX_WAITING_BYTES {
            self.stats.path_wait.full += 1;
            return Err(Error::Transport(bee_core::TransportError::PathLimited));
        }
        // 对端重启后，首个回包可能正在等本地的反向建路重试。
        if !self.waiting.iter().any(|queued| queued.peer == peer) {
            node.resume_initial_requests(Some(peer), now);
        }
        self.waiting.push_back(Waiting {
            queued_at: now,
            peer,
            epoch: node.session_epoch(peer),
            flow,
            routing: node.routing_version(),
            source,
        });
        self.waiting_bytes = bytes;
        self.sync_queue_stats();
        Ok(())
    }

    fn flush_waiting(
        &mut self,
        node: &mut Node,
        addresses: &BTreeMap<IpAddr, NodeId>,
        local: &[IpAddr],
        clock @ (wall, now): (u64, u64),
    ) {
        if self.waiting.is_empty() {
            return;
        }
        for _ in 0..self.waiting.len() {
            let mut queued = self.waiting.pop_front().expect("bounded by initial queue length");
            let peer = queued.peer;
            let flow = queued.flow;
            let epoch = node.session_epoch(peer);
            let capacity = queued.source.packet().capacity();
            let target_matches = match &queued.source {
                WaitingSource::Tun(_) => {
                    local.contains(&flow.source)
                        && routed_peer(node, addresses, flow.destination) == Some(peer)
                        && (addresses.get(&flow.destination) == Some(&peer)
                            || node.peering_member_authorizes_remote(peer, flow.source, flow.destination, now)
                                == Some(true))
                }
                WaitingSource::Peering(_) => addresses.get(&flow.destination) == Some(&peer),
            };
            let expired = now.saturating_sub(queued.queued_at) >= PATH_WAIT_MS;
            if expired
                || queued.routing != node.routing_version()
                || queued.epoch.is_some() && queued.epoch != epoch
                || !target_matches
                || (!node.mesh_target_registered(peer) && !node.privacy_relay_member_ready(peer, wall))
                || node.is_aggregate_flow(flow)
                || node.check_management_access(peer, true, Some(now)).is_err()
            {
                if expired {
                    self.stats.path_wait_expired += 1;
                } else {
                    self.stats.path_wait.invalidated += 1;
                }
                self.stats.dropped += 1;
                self.waiting_bytes -= capacity;
                continue;
            }
            queued.epoch = epoch;
            if !node.mesh_path_ready(peer, now) && !node.privacy_relay_member_ready(peer, wall) {
                self.waiting.push_back(queued);
                continue;
            }
            self.waiting_bytes -= capacity;
            let sent = match queued.source {
                WaitingSource::Tun(packet) if !node.mesh_path_ready(peer, now) => {
                    match self.local_privacy_relay(node, peer, packet, clock) {
                        Ok(()) => {
                            self.privacy_flows.insert(flow, (peer, now));
                            true
                        }
                        Err(error) => {
                            self.stats.dropped += 1;
                            node.record_drop(error);
                            false
                        }
                    }
                }
                WaitingSource::Tun(packet) => {
                    let result = node
                        .send_mesh_outcome(peer, flow, &packet, 8, now)
                        .map(|(_, outcome)| outcome);
                    if result.as_ref().is_ok_and(|outcome| outcome.sent > 0)
                        && node.peering_import(flow.destination).is_none()
                    {
                        node.routing_note_egress(peer, flow.source, flow.destination, now);
                    }
                    let sent = result.is_ok();
                    Self::note_member_outcome(&mut self.stats, node, result);
                    sent
                }
                WaitingSource::Peering(received) => {
                    // 原始报文重新校验会话、地址和当前防火墙规则，成功发送后才登记连接。
                    self.remote_peering(node, *received, addresses, clock)
                        .map_err(|error| {
                            self.stats.dropped += 1;
                            node.record_drop(error);
                        })
                        .is_ok()
                }
            };
            if sent {
                self.stats.path_wait.sent(queued.queued_at, now);
            } else {
                self.stats.path_wait.send_failed += 1;
            }
        }
        self.sync_queue_stats();
    }

    fn read_tun(
        &mut self,
        node: &mut Node,
        local: &[IpAddr],
        addresses: &BTreeMap<IpAddr, NodeId>,
        clock: (u64, u64),
    ) -> Result<()> {
        self.host.as_mut().expect("host mode").send_cpu.enter();
        let result = self.read_tun_batch(node, local, addresses, clock);
        self.host.as_mut().expect("host mode").send_cpu.leave();
        result
    }

    fn read_tun_batch(
        &mut self,
        node: &mut Node,
        local: &[IpAddr],
        addresses: &BTreeMap<IpAddr, NodeId>,
        clock @ (_, now): (u64, u64),
    ) -> Result<()> {
        let mut batch = Vec::new();
        for _ in 0..MAX_QUEUED_PACKETS {
            // The queue owns the read headroom, so a full queue leaves the packet in the kernel.
            if !self.queue.can_read() {
                break;
            }
            let tun = &mut self.host.as_mut().expect("host mode").tun;
            let packet = tun.read_packet()?;
            self.stats.dropped += tun.take_rejected();
            let Some(packet) = packet else {
                break;
            };
            self.stats.reads += 1;
            let parsed = bee_core::packet::PacketView::parse(&packet);
            if let Ok(view) = &parsed {
                let destination = view.destination();
                if destination.is_multicast()
                    || destination == IpAddr::V4(std::net::Ipv4Addr::BROADCAST)
                    || node.multicast_broadcast(destination)
                {
                    if bee_core::multicast::membership_candidate(&packet).is_some() {
                        self.handle_membership_report(node, &packet, local, now);
                    } else if node.multicast_enabled()
                        && local.contains(&view.source())
                        && packet[if destination.is_ipv4() { 8 } else { 7 }] > 0
                        && flow::from_view(*view)
                            .is_ok_and(|flow| flow.protocol == 17 && Some(flow.destination_port) == self.multicast_port)
                    {
                        self.flush_member_batch(node, &mut batch, now)?;
                        if let Err(error) = node.multicast_publish(&packet, clock.0, now) {
                            self.stats.dropped += 1;
                            node.record_drop(error);
                        }
                    } else {
                        self.stats.dropped += 1;
                    }
                    continue;
                }
            }
            let flow = match parsed.and_then(flow::from_view) {
                Ok(flow) => flow,
                Err(_) => {
                    if bee_core::multicast::membership_candidate(&packet).is_some() {
                        self.handle_membership_report(node, &packet, local, now);
                    } else {
                        self.stats.dropped += 1;
                    }
                    continue;
                }
            };
            if local.contains(&flow.destination)
                || node.peering_relation_owns_address(flow.destination, clock.0)
                || bee_core::routing::reserved_destination(flow.destination)
            {
                self.stats.dropped += 1;
                continue;
            }
            let relation_destination = node.peering_relation_destination(flow.destination, clock.0);
            if relation_destination.is_none() && node.peering_relation_address_conflict(flow.destination, clock.0) {
                self.stats.dropped += 1;
                node.record_drop(Error::Rpc(RpcFailure::PeeringEndpointCollision));
                continue;
            }
            let privacy_target = node.privacy_relay_member_destination(flow.destination, clock.0);
            let sticky_privacy = privacy_target.is_some_and(|(_, peer)| {
                self.privacy_flows
                    .get(&flow)
                    .is_some_and(|(entry_peer, at)| *entry_peer == peer && now.saturating_sub(*at) < 60_000)
            });
            let mesh_ready = privacy_target.is_some_and(|(_, peer)| {
                addresses.get(&flow.destination) == Some(&peer) && node.mesh_path_ready(peer, now)
            });
            let use_privacy = privacy_target.is_some() && (sticky_privacy || !mesh_ready);
            if relation_destination.is_some() || use_privacy {
                if !node.peering_relation_owns_address(flow.source, clock.0) {
                    self.stats.dropped += 1;
                    continue;
                }
                self.flush_member_batch(node, &mut batch, now)?;
                let packet_len = packet.len();
                let selected = match node.peering_path_select(flow.destination, flow, packet_len, clock.0, now) {
                    Ok(selected) => selected,
                    Err(error) => {
                        self.stats.dropped += 1;
                        node.record_drop(error);
                        continue;
                    }
                };
                if let Some((selected, meta)) = selected {
                    match meta.kind {
                        crate::peering::path::PathKind::Direct => {
                            let request = relation_request(meta.relation, node.id(), meta.peer, &flow);
                            match node.peering_relation_prepare_flow(request, clock.0, now) {
                                Ok(true) => match self.local_relation(node, meta.relation, meta.peer, packet, clock) {
                                    Ok(()) => {
                                        node.peering_path_note_bytes(selected.path, packet_len, true, now);
                                        self.privacy_flows.remove(&flow);
                                    }
                                    Err(error) => {
                                        if matches!(
                                            error,
                                            Error::Rpc(
                                                RpcFailure::PeeringNotReady
                                                    | RpcFailure::PeeringMemberInactive
                                                    | RpcFailure::PeeringRevoked
                                            )
                                        ) {
                                            node.peering_path_invalidate(selected.path, now);
                                        }
                                        self.stats.dropped += 1;
                                        node.record_drop(error);
                                    }
                                },
                                Ok(false) => {
                                    self.enqueue_relation_waiting(meta.relation, meta.peer, flow, packet, now);
                                }
                                Err(error) => {
                                    self.stats.dropped += 1;
                                    node.record_drop(error);
                                }
                            }
                        }
                        crate::peering::path::PathKind::PrivacyRelay => {
                            match self.local_privacy_relay(node, meta.peer, packet, clock) {
                                Ok(()) => {
                                    node.peering_path_note_bytes(selected.path, packet_len, true, now);
                                    self.privacy_flows.insert(flow, (meta.peer, now));
                                }
                                Err(error) => {
                                    node.peering_path_invalidate(selected.path, now);
                                    self.stats.dropped += 1;
                                    node.record_drop(error);
                                }
                            }
                        }
                        crate::peering::path::PathKind::Forwarded => {
                            match self.local_forwarded(node, meta, flow, &packet, clock) {
                                Ok(()) => {
                                    node.peering_path_note_bytes(selected.path, packet_len, true, now);
                                    self.privacy_flows.remove(&flow);
                                }
                                Err(Error::Rpc(
                                    RpcFailure::PeeringNotReady
                                    | RpcFailure::Conflict
                                    | RpcFailure::PeeringMemberInactive,
                                )) => {
                                    self.enqueue_relation_waiting(meta.relation, meta.peer, flow, packet, now);
                                }
                                Err(error) => {
                                    self.stats.dropped += 1;
                                    node.record_drop(error);
                                }
                            }
                        }
                    }
                    continue;
                }
                if let Some((relation, peer)) = relation_destination {
                    let request = relation_request(relation, node.id(), peer, &flow);
                    match node.peering_relation_demand(request, clock.0, now) {
                        Ok(()) => {
                            self.enqueue_relation_waiting(relation, peer, flow, packet, now);
                        }
                        Err(error) => {
                            self.stats.dropped += 1;
                            node.record_drop(error);
                        }
                    }
                    continue;
                }
                if use_privacy && let Some((_, peer)) = privacy_target {
                    match self.local_privacy_relay(node, peer, packet, clock) {
                        Ok(()) => {
                            self.privacy_flows.insert(flow, (peer, now));
                        }
                        Err(error) => {
                            self.stats.dropped += 1;
                            node.record_drop(error);
                        }
                    }
                    continue;
                }
            }
            if !use_privacy {
                self.privacy_flows.remove(&flow);
            }
            if !addresses.contains_key(&flow.destination)
                && node
                    .peering_import(flow.destination)
                    .is_some_and(|route| route.local_gateway == node.id())
            {
                self.flush_member_batch(node, &mut batch, now)?;
                if let Err(error) = self.local_peering(node, LocalIngress::Tun, flow, packet, clock) {
                    self.stats.dropped += 1;
                    node.record_drop(error);
                }
                continue;
            }
            // 网关还要把内网回包送回 mesh：此时源是它自己发布前缀内的地址，不是本机地址。
            // 只有本机 publish 能给出这个判断，远端广告的 masquerade 位永远不会。
            if !local.contains(&flow.source) && node.routing_publishes(flow.source).is_none() {
                self.stats.dropped += 1;
                continue;
            }
            let Some(peer) = routed_peer(node, addresses, flow.destination) else {
                if node.peering_relation_owns_address(flow.source, clock.0) && node.peering_has_active_relation(clock.0)
                {
                    let _ = node.peering_material_tick(clock.0, now);
                    if self.enqueue_discovery_waiting(flow, packet, now) {
                        continue;
                    }
                }
                self.stats.dropped += 1;
                continue;
            };
            if peer == node.id() || local.contains(&flow.destination) {
                self.stats.dropped += 1;
                continue;
            }
            if addresses.get(&flow.destination) == Some(&peer)
                && !node.mesh_path_ready(peer, now)
                && node.privacy_relay_member_ready(peer, clock.0)
            {
                self.flush_member_batch(node, &mut batch, now)?;
                if let Err(error) = self.local_privacy_relay(node, peer, packet, clock) {
                    self.stats.dropped += 1;
                    node.record_drop(error);
                }
                continue;
            }
            node.connect_mesh(peer)?;
            let aggregate = node.is_aggregate_flow(flow);
            if !aggregate
                && local.contains(&flow.source)
                && !node.mesh_path_ready(peer, now)
                && (addresses.get(&flow.destination) == Some(&peer)
                    || node.peering_member_authorizes_remote(peer, flow.source, flow.destination, now) == Some(true))
            {
                if addresses.get(&flow.destination) == Some(&peer) {
                    let _ = node.privacy_relay_request_member(peer, clock.0);
                }
                if let Err(error) = self.wait_for_path(node, peer, flow, WaitingSource::Tun(packet), now) {
                    self.stats.dropped += 1;
                    node.record_drop(error);
                }
                continue;
            }
            // 跨网映射不使用旧子网路由的地址对返回窗口。
            if node.peering_import(flow.destination).is_none() {
                node.routing_note_egress(peer, flow.source, flow.destination, now);
            }
            node.connect_mesh(peer)?;
            if node.is_aggregate_flow(flow) {
                self.flush_member_batch(node, &mut batch, now)?;
                // Never let a later packet of a queued flow overtake its retained head.
                if self.queue.has_flow(flow) {
                    let epoch = node.session_epoch(peer);
                    if !self.enqueue(peer, flow, epoch, node.routing_version(), packet, now) {
                        self.stats.dropped += 1;
                        node.record_drop(Error::Invalid("AGGREGATE_QUEUE_FULL"));
                    }
                    continue;
                }
                match node
                    .send_mesh_outcome(peer, flow, &packet, 8, now)
                    .map(|(_, outcome)| outcome)
                {
                    Ok(outcome) => {
                        if outcome.sent > 0 {
                            self.stats.sent += 1;
                        }
                        if outcome.queued > 0 {
                            self.stats.queued += 1;
                        }
                    }
                    Err(error) if Self::is_pacing(&error) => {
                        self.stats.paced += 1;
                        let epoch = node.session_epoch(peer);
                        if !self.enqueue(peer, flow, epoch, node.routing_version(), packet, now) {
                            self.stats.dropped += 1;
                            node.record_drop(Error::Invalid("AGGREGATE_QUEUE_FULL"));
                        }
                    }
                    Err(error) => {
                        self.stats.dropped += 1;
                        if !matches!(error, Error::Rpc(RpcFailure::PacketAclDenied)) {
                            node.record_drop(error);
                        }
                    }
                }
            } else if !node.crypto.enabled() {
                let result = node
                    .send_mesh_outcome(peer, flow, &packet, 8, now)
                    .map(|(_, outcome)| outcome);
                Self::note_member_outcome(&mut self.stats, node, result);
            } else {
                batch.push((peer, flow, packet));
                if batch.len() == crate::native::UDP_BATCH {
                    self.flush_member_batch(node, &mut batch, now)?;
                }
            }
        }
        self.flush_member_batch(node, &mut batch, now)
    }

    fn flush_member_batch(
        &mut self,
        node: &mut Node,
        batch: &mut Vec<(NodeId, FlowKey, Vec<u8>)>,
        now: u64,
    ) -> Result<()> {
        if batch.is_empty() {
            return Ok(());
        }
        if node.egress_enabled() {
            for (peer, flow, packet) in batch.drain(..) {
                let result = node
                    .send_mesh_outcome(peer, flow, &packet, 8, now)
                    .map(|(_, outcome)| outcome);
                Self::note_member_outcome(&mut self.stats, node, result);
            }
            return Ok(());
        }
        if node.crypto.parallel(batch.len())
            && batch.iter().map(|(_, _, p)| p.len()).sum::<usize>() >= crate::crypto::MIN_BATCH_BYTES
        {
            let host = self.host.as_mut().expect("host mode");
            let results = host.send_cpu.submit(|| node.send_mesh_batch(batch, now))?;
            for result in results {
                Self::note_member_send(&mut self.stats, node, result);
            }
        } else {
            for (peer, flow, packet) in batch.drain(..) {
                let result = node.send_mesh(peer, flow, &packet, 8, now);
                Self::note_member_send(&mut self.stats, node, result);
            }
        }
        Ok(())
    }

    fn note_member_send(stats: &mut Stats, node: &mut Node, result: Result<bee_path::manager::Selected>) {
        match result {
            Ok(_) => stats.sent += 1,
            Err(error) => {
                stats.dropped += 1;
                if !matches!(error, Error::Rpc(RpcFailure::PacketAclDenied)) {
                    node.record_drop(error);
                }
            }
        }
    }

    fn note_member_outcome(stats: &mut Stats, node: &mut Node, result: Result<TransmitOutcome>) {
        match result {
            Ok(outcome) => {
                if outcome.sent > 0 {
                    stats.sent += 1;
                }
                if outcome.queued > 0 {
                    stats.queued += 1;
                }
            }
            Err(error) => {
                stats.dropped += 1;
                if !matches!(error, Error::Rpc(RpcFailure::PacketAclDenied)) {
                    node.record_drop(error);
                }
            }
        }
    }

    fn deliver_multicast(&mut self, node: &mut Node, addresses: &BTreeMap<IpAddr, NodeId>, now: u64) {
        if !node.multicast_enabled() {
            return;
        }
        for _ in 0..Node::UDP_RECEIVE_BATCH {
            if self.host.as_ref().is_none_or(|host| host.write_blocked) {
                break;
            }
            let Some((key, packet)) = node.take_multicast(now) else {
                break;
            };
            let valid = bee_core::packet::PacketView::parse(&packet).is_ok_and(|view| {
                view.source() == key.source
                    && view.destination() == key.group
                    && packet[if key.group.is_ipv4() { 8 } else { 7 }] > 0
                    && flow::from_view(view).is_ok_and(|flow| {
                        flow.protocol == 17 && key.protocol == 17 && Some(flow.destination_port) == self.multicast_port
                    })
            });
            let broadcast = node.multicast_broadcast(key.group);
            let subscribed = broadcast
                || self
                    .recheck_multicast_source_allowed(node, 0, key.group, key.source, now)
                    .unwrap_or(false);
            if !valid
                || addresses.get(&key.source) != Some(&key.publisher)
                || node.check_member_lease(key.publisher, now, true).is_err()
                || !subscribed
                || node.check_packet_acl(key.publisher, false, &packet, Some(now)).is_err()
            {
                self.stats.dropped += 1;
                continue;
            }
            let host = self.host.as_mut().expect("host mode");
            match host.tun.write_packet(&packet) {
                Ok(()) => self.stats.writes += 1,
                Err(Error::Io(error)) if error.kind() == std::io::ErrorKind::WouldBlock => {
                    self.stats.dropped += 1;
                    host.write_blocked = true;
                    break;
                }
                Err(error) => {
                    self.stats.dropped += 1;
                    node.record_drop(error);
                }
            }
        }
    }

    fn deliver_member(
        &mut self,
        node: &mut Node,
        local: &[IpAddr],
        addresses: &BTreeMap<IpAddr, NodeId>,
        wall: u64,
        now: u64,
    ) {
        let peering = !node.peering_routes().is_empty();
        // 即使这一批都是完整包，也给成员收件队列一次排空本批 UDP 的机会。
        let mut remaining = Node::UDP_RECEIVE_BATCH;
        while remaining > 0 {
            remaining -= 1;
            if !peering && self.host.as_ref().is_some_and(|host| host.write_blocked) {
                break;
            }
            let Some(received) = node.receive_ip_if(|_| true) else {
                break;
            };
            let flow = match ip_flow(&received.packet) {
                Ok(flow) => flow,
                Err(_) => {
                    self.stats.dropped += 1;
                    continue;
                }
            };
            if flow.protocol == 17
                && flow.source_port == crate::peering::forward::FORWARD_PORT
                && flow.destination_port == crate::peering::forward::FORWARD_PORT
                && local.contains(&flow.destination)
            {
                if addresses.get(&flow.source) != Some(&received.peer) {
                    self.stats.dropped += 1;
                    continue;
                }
                match node.peering_forward_member_packet(received.peer, &received.packet, wall, now) {
                    Ok(true) => continue,
                    Ok(false) => {}
                    Err(error) => {
                        self.stats.dropped += 1;
                        node.record_drop(error);
                        continue;
                    }
                }
            }
            if !addresses.contains_key(&flow.destination)
                && node
                    .peering_import(flow.destination)
                    .is_some_and(|route| route.local_gateway == node.id())
            {
                if let Err(error) = self.local_peering(
                    node,
                    LocalIngress::Member(received.peer),
                    flow,
                    received.packet,
                    (wall, now),
                ) {
                    self.stats.dropped += 1;
                    node.record_drop(error);
                }
                continue;
            }
            let Some(host) = &mut self.host else {
                self.stats.no_tun += 1;
                self.stats.dropped += 1;
                continue;
            };
            // 网关收下「目的在自己发布前缀内」的包，交给内核转发到真实内网；
            // 客户端只收自己的地址。
            let Some(source) = member_source(node, addresses, received.peer, flow.source, flow.destination, now) else {
                self.stats.dropped += 1;
                continue;
            };
            // A destination that is one of our own addresses is delivered here and this host's
            // service ACL governs it. A destination inside a prefix we publish is forwarded to the
            // underlay: that port belongs to the LAN service, so applying our own ACL would both
            // misread the port and refuse traffic the route already authorized.
            let inbound = inbound(
                flow.destination,
                local.contains(&flow.destination),
                node.routing_publishes(flow.destination),
            );
            if inbound == ForwardTo::Refused || host.write_blocked {
                self.stats.dropped += 1;
                continue;
            }
            // 只合并同一已认证成员发往本机的连续 TCP 数据。来源、端口和服务授权相同，
            // 入队后的成员租约、管理授权和包 ACL 仍由 receive_ip_if 逐包复核。
            let mut count = 1;
            let mut run = None;
            if remaining > 0
                && !node.member_firewall_configured()
                && !node.inbox.is_empty()
                && inbound.service_gated()
                && flow.protocol == 6
                && addresses.get(&flow.source) == Some(&received.peer)
                && received.ingress == received.peer
                && let Some(mut tcp) = host.tun.tcp_run(&received.packet)
            {
                while remaining > 0 {
                    let Some(next) = node.receive_ip_if(|next| {
                        next.peer == received.peer
                            && next.ingress == received.ingress
                            && next.epoch == received.epoch
                            && next.socket == received.socket
                            && tcp.accepts(&next.packet)
                    }) else {
                        break;
                    };
                    tcp.append(&next.packet);
                    remaining -= 1;
                }
                count = tcp.count() as u64;
                run = Some(tcp);
            }
            if inbound.service_gated() && flow.protocol == 6 {
                let allowed = if source == MemberSource::Peering {
                    node.service_external_tcp_allowed(flow.destination_port, wall, now)
                } else {
                    node.service_tcp_allowed(received.peer, flow.destination_port, wall, now)
                };
                let error = match allowed {
                    Ok(true) => None,
                    Ok(false) => Some(Error::Rpc(RpcFailure::ServiceAclDenied)),
                    Err(error) => Some(error),
                };
                if let Some(error) = error {
                    // The packet still fails closed. Preserve e.g. SERVICE_COMMIT_BUSY in the
                    // drop counters rather than treating an unavailable ACL as a policy denial.
                    self.stats.dropped += count;
                    node.record_drop_count(error, count);
                    continue;
                }
            }
            let result = node.deliver_member_ip(&received, Some(now), || match run {
                Some(tcp) => host.tun.write_tcp_run(tcp),
                None => host.tun.write_packet(&received.packet),
            });
            match result {
                Ok(()) => self.stats.writes += count,
                Err(Error::Io(error)) if error.kind() == std::io::ErrorKind::WouldBlock => {
                    self.stats.dropped += count;
                    host.write_blocked = peering || !node.inbox.is_empty();
                    if !peering {
                        break;
                    }
                }
                Err(error) => {
                    self.stats.dropped += count;
                    node.record_drop_count(error, count);
                }
            }
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use bee_core::SessionScope;
    use std::collections::BTreeSet;
    fn member_packet(v4: bool, protocol: u8, payload: &[u8]) -> Vec<u8> {
        let offset = if v4 { 20 } else { 40 };
        let mut p = vec![0; offset + payload.len()];
        if v4 {
            p[0] = 0x45;
            let len = p.len() as u16;
            p[2..4].copy_from_slice(&len.to_be_bytes());
            p[9] = protocol;
            p[12..16].copy_from_slice(&[172, 29, 1, 1]);
            p[16..20].copy_from_slice(&[172, 29, 1, 2]);
        } else {
            p[0] = 0x60;
            p[4..6].copy_from_slice(&(payload.len() as u16).to_be_bytes());
            p[6] = protocol;
            p[23] = 1;
            p[39] = 2;
        }
        p[offset..].copy_from_slice(payload);
        p
    }

    fn udp_payload(source: u16, destination: u16) -> Vec<u8> {
        let mut payload = vec![0; 8];
        payload[..2].copy_from_slice(&source.to_be_bytes());
        payload[2..4].copy_from_slice(&destination.to_be_bytes());
        payload[4..6].copy_from_slice(&8u16.to_be_bytes());
        payload
    }

    #[test]
    fn peering_member_accepts_first_packet_only_from_the_configured_gateway() {
        use crate::{autonomy::tests::Lab, peering::PeeringRoute};
        use bee_core::routing::{AdvertiseGroup, AdvertiseMode, CidrPrefix, Config, Published};

        let mut lab = Lab::new(3);
        let [b1, b2, other] = [lab.nodes[0].id(), lab.nodes[1].id(), lab.nodes[2].id()];
        let imported = CidrPrefix::new("10.1.0.0".parse().unwrap(), 24).unwrap();
        let exported = CidrPrefix::new("10.0.0.0".parse().unwrap(), 24).unwrap();
        for sender in [0, 2] {
            // 夹具通过已有发布地址形状发送同网加密报文，不依赖站间转发。
            lab.nodes[sender]
                .enable_routing(
                    Config {
                        accept: Default::default(),
                        grants: vec![],
                        publish: vec![Published {
                            prefix: imported,
                            group: AdvertiseGroup::new("test-gateway").unwrap(),
                            mode: AdvertiseMode::Exclusive,
                            metric: 1,
                            masquerade: true,
                            ttl_secs: 60,
                        }],
                        interval_ms: 1_000,
                    },
                    None,
                    0,
                )
                .unwrap();
            lab.nodes[sender].connect_mesh(b2).unwrap();
        }
        lab.pump(0, 6_000);
        let mut packet = member_packet(true, 17, &udp_payload(42, 80));
        packet[12..16].copy_from_slice(&[10, 1, 0, 5]);
        packet[16..20].copy_from_slice(&[10, 0, 0, 2]);
        let flow = ip_flow(&packet).unwrap();
        lab.nodes[0].send_mesh(b2, flow, &packet, 8, 6_000).unwrap();
        lab.pump(6_000, 6_000);
        assert!(lab.nodes[1].receive_ip().is_none());

        let context = bee_core::PeerContextId::derive((lab.nodes[1].trust.network, b1), ([8; 6], [9; 32])).unwrap();
        lab.nodes[1]
            .configure_peering_routes(vec![PeeringRoute {
                context,
                local_gateway: b1,
                export_prefixes: vec![exported],
                import_prefixes: vec![imported],
            }])
            .unwrap();
        lab.nodes[0].send_mesh(b2, flow, &packet, 8, 6_000).unwrap();
        lab.nodes[2].send_mesh(b2, flow, &packet, 8, 6_000).unwrap();
        lab.pump(6_000, 6_000);
        let node = &mut lab.nodes[1];
        let received = node.receive_ip().unwrap();
        assert_eq!((received.peer, received.packet), (b1, packet));
        assert!(node.receive_ip().is_none());
        let addresses = node
            .address_view()
            .unwrap()
            .entries
            .into_iter()
            .map(|entry| (entry.address, entry.node))
            .collect();
        assert_eq!(
            member_source(node, &addresses, b1, flow.source, flow.destination, 6_000),
            Some(MemberSource::Peering)
        );
        assert_eq!(
            member_source(node, &addresses, other, flow.source, flow.destination, 6_000),
            None
        );
        assert_eq!(
            member_source(
                node,
                &addresses,
                b1,
                "10.1.0.255".parse().unwrap(),
                flow.destination,
                6_000,
            ),
            None
        );
        assert_eq!(
            member_source(node, &addresses, b1, flow.source, "10.0.0.3".parse().unwrap(), 6_000,),
            None
        );
        assert_eq!(routed_peer(node, &addresses, flow.source), Some(b1));
        assert_eq!(routed_peer(node, &addresses, "10.0.0.3".parse().unwrap()), Some(other));
    }

    /// The service ACL belongs to this host's own endpoints. A forwarded packet's destination
    /// port is the LAN service's, so gating it with our ACL would both misread the port and
    /// refuse traffic the route already authorized — while a delivered packet must still be
    /// gated. This is the exact decision the receive loop makes.
    ///
    /// The forwarded half also refuses the network and broadcast address itself, instead of
    /// depending on the management gate having been consulted first.
    #[test]
    fn only_a_delivered_destination_is_gated_by_the_service_acl() {
        let published = bee_core::routing::CidrPrefix::new("10.20.0.0".parse().unwrap(), 24).unwrap();
        let host: IpAddr = "10.20.0.5".parse().unwrap();
        // Our own address: delivered, gated.
        assert_eq!(inbound(host, true, None), ForwardTo::Tun);
        assert!(inbound(host, true, None).service_gated());
        // One of our addresses that is also inside a published prefix is still delivered: local
        // delivery wins, exactly as the address view does.
        assert_eq!(inbound(host, true, Some(published)), ForwardTo::Tun);
        assert!(inbound(host, true, Some(published)).service_gated());
        // A host inside a published prefix, not ours: forwarded, never gated.
        assert_eq!(inbound(host, false, Some(published)), ForwardTo::Lan);
        assert!(!inbound(host, false, Some(published)).service_gated());
        // Neither our address nor a published prefix: refused.
        assert_eq!(inbound("8.8.8.8".parse().unwrap(), false, None), ForwardTo::Refused);
        assert!(!inbound(host, false, None).service_gated());
        // The network and broadcast addresses of the published prefix are refused here, on this
        // function's own authority.
        for special in ["10.20.0.0", "10.20.0.255"] {
            assert_eq!(
                inbound(special.parse().unwrap(), false, Some(published)),
                ForwardTo::Refused,
                "{special} is not a deliverable host"
            );
        }
        // A wider prefix covers the same two addresses, so the rule is about the matched prefix.
        let wide = bee_core::routing::CidrPrefix::new("10.0.0.0".parse().unwrap(), 8).unwrap();
        for address in ["10.0.0.0", "10.255.255.255"] {
            assert_eq!(
                inbound(address.parse().unwrap(), false, Some(wide)),
                ForwardTo::Refused,
                "{address} is not a deliverable host of {wide}"
            );
        }
        // A host route publishes its single address as both network and broadcast; it is not a
        // reachable host either, which `network_or_broadcast` already encodes.
        //
        // Both families are pinned. A `/32` or `/128` has no host bits: the broadcast half must be
        // guarded by a length check that short-circuits *before* the shift, because
        // `u32::MAX >> 32` / `u128::MAX >> 128` panic with "attempt to shift right with overflow".
        // The V4 case alone would leave the V6 arm unverified, so each is asserted separately.
        let single = bee_core::routing::CidrPrefix::new(host, 32).unwrap();
        assert_eq!(inbound(host, false, Some(single)), ForwardTo::Refused);
        let host6: IpAddr = "fd42:6::5".parse().unwrap();
        let single6 = bee_core::routing::CidrPrefix::new(host6, 128).unwrap();
        assert_eq!(inbound(host6, false, Some(single6)), ForwardTo::Refused);
    }

    /// A masqueraded prefix must not be the overlay's own member space. `172.29.0.0/16` is in the
    /// helper's `allowed_prefixes` (the helper may own addresses there), so publishing it with NAT
    /// passed every policy check and put this node's TUN address inside its own NAT prefix — the
    /// very thing that blurs "member address" against "LAN host" for both gateway predicates.
    ///
    /// A gateway is legitimately addressed *inside* the LAN it NATs, so containing another
    /// interface's address must remain allowed; only containing a TUN address disqualifies.
    #[test]
    fn a_masqueraded_prefix_never_covers_the_overlay_member_space() {
        let local: Vec<IpAddr> = vec!["172.29.0.1".parse().unwrap()];
        // The exact predicate `materialize` applies to every masqueraded prefix.
        let keeps = |address: &str, len: u8| {
            let prefix = bee_core::routing::CidrPrefix::new(address.parse().unwrap(), len).unwrap();
            prefix.is_default() || !local.iter().any(|own| prefix.contains(*own))
        };
        // The overlay's own member space, and a host route to our own address: refused.
        assert!(!keeps("172.29.0.0", 16));
        assert!(!keeps("172.29.0.1", 32));
        // The LAN this node is a host in: allowed, because `local` does not cover it.
        assert!(keeps("10.20.0.0", 24));
        // Another granted private block that is not ours: allowed.
        assert!(keeps("172.30.0.0", 16));
        // The default route is the exit role, not a network we are addressed in.
        assert!(keeps("0.0.0.0", 0));

        // The filter runs on the plan's set. Filtering the empty set a non-gateway starts with
        // dropped every masqueraded prefix while `forward` stayed true: a gateway that told the
        // helper to NAT nothing.
        let cidr = |address: &str, len: u8| bee_core::routing::CidrPrefix::new(address.parse().unwrap(), len).unwrap();
        let plan = bee_core::routing::RoutingPlan {
            routes: BTreeSet::new(),
            masquerade: [cidr("0.0.0.0", 0), cidr("10.20.0.0", 24)].into_iter().collect(),
            forward: true,
        };
        let mut filtered = plan.masquerade.clone();
        filtered.retain(|prefix: &bee_core::routing::CidrPrefix| {
            prefix.is_default() || !local.iter().any(|own| prefix.contains(*own))
        });
        assert_eq!(filtered.len(), 2, "both prefixes survive the overlay-space filter");
        assert!(filtered.contains(&cidr("0.0.0.0", 0)));
    }

    #[test]
    fn member_udp_accepts_both_families_and_zero_source_port() {
        for v4 in [true, false] {
            for source in [0, 1234] {
                let flow = ip_flow(&member_packet(v4, 17, &udp_payload(source, 443))).unwrap();
                assert_eq!(
                    (flow.protocol, flow.source_port, flow.destination_port),
                    (17, source, 443)
                );
            }
            for payload in [vec![0; 7], udp_payload(1234, 0)] {
                assert!(ip_flow(&member_packet(v4, 17, &payload)).is_err());
            }
            let mut payload = udp_payload(1234, 443);
            payload[5] = 9;
            assert!(ip_flow(&member_packet(v4, 17, &payload)).is_err());
        }
        let tcp = tcp_flow(&packet()).unwrap();
        let udp = ip_flow(&member_packet(true, 17, &udp_payload(1234, 443))).unwrap();
        assert_ne!(tcp, udp);
    }

    #[test]
    fn member_icmp_accepts_echo_and_errors_with_partial_original_payload() {
        for (v4, protocol, kinds) in [(true, 1, &[0, 8][..]), (false, 58, &[128, 129][..])] {
            for &kind in kinds {
                let mut payload = vec![0; 8];
                payload[0] = kind;
                let flow = ip_flow(&member_packet(v4, protocol, &payload)).unwrap();
                assert_eq!((flow.source_port, flow.destination_port), (0, 0));
                payload[1] = 1;
                assert!(ip_flow(&member_packet(v4, protocol, &payload)).is_err());
            }
        }
        for (v4, protocol, kinds) in [
            (true, 1, &[(3, 15), (11, 1), (12, 2)][..]),
            (false, 58, &[(1, 6), (2, 0), (3, 1), (4, 2)][..]),
        ] {
            let mut quote = member_packet(v4, 17, &udp_payload(0, 443));
            if v4 {
                quote[2..4].copy_from_slice(&1000u16.to_be_bytes());
            } else {
                quote[4..6].copy_from_slice(&1000u16.to_be_bytes());
            }
            for &(kind, max_code) in kinds {
                for code in 0..=max_code {
                    let mut payload = vec![kind, code, 0, 0, 0, 0, 0, 0];
                    payload.extend_from_slice(&quote);
                    assert!(ip_flow(&member_packet(v4, protocol, &payload)).is_ok());
                    payload.pop();
                    assert!(ip_flow(&member_packet(v4, protocol, &payload)).is_err());
                }
                let mut payload = vec![kind, max_code + 1, 0, 0, 0, 0, 0, 0];
                payload.extend_from_slice(&quote);
                assert!(ip_flow(&member_packet(v4, protocol, &payload)).is_err());
            }
        }
    }

    #[test]
    fn member_ip_rejects_unsupported_headers_and_icmp_quotes() {
        let mut p = member_packet(true, 17, &udp_payload(1, 443));
        p[0] = 0x46;
        assert!(ip_flow(&p).is_err());
        p[0] = 0x45;
        for flag in [0x80, 0x20, 0x01] {
            p[6] = flag;
            assert!(ip_flow(&p).is_err());
        }
        for (v4, protocols) in [(true, &[0, 58, 255][..]), (false, &[0, 1, 43, 44, 60, 255][..])] {
            for &protocol in protocols {
                assert!(ip_flow(&member_packet(v4, protocol, &[0; 8])).is_err());
            }
        }
        for (v4, protocol, kinds) in [
            (true, 1, &[5, 9, 10, 255][..]),
            (false, 58, &[133, 134, 135, 136, 137, 255][..]),
        ] {
            for &kind in kinds {
                let mut payload = vec![0; 8];
                payload[0] = kind;
                assert!(ip_flow(&member_packet(v4, protocol, &payload)).is_err());
            }
            let mut payload = vec![if v4 { 3 } else { 1 }, 0, 0, 0, 0, 0, 0, 0];
            payload.extend_from_slice(&member_packet(!v4, 17, &udp_payload(1, 443)));
            assert!(ip_flow(&member_packet(v4, protocol, &payload)).is_err());
            payload.truncate(8);
            payload.extend_from_slice(&member_packet(v4, 17, &udp_payload(1, 443)));
            payload[4] = 1;
            assert!(ip_flow(&member_packet(v4, protocol, &payload)).is_err());
            payload[4] = 0;
            if v4 {
                payload[8] = 0x46;
            } else {
                payload[12..14].copy_from_slice(&7u16.to_be_bytes());
            }
            assert!(ip_flow(&member_packet(v4, protocol, &payload)).is_err());
        }
    }

    fn packet() -> Vec<u8> {
        let mut p = vec![0; 40];
        p[0] = 0x45;
        p[2..4].copy_from_slice(&40u16.to_be_bytes());
        p[9] = 6;
        p[12..16].copy_from_slice(&[172, 29, 1, 1]);
        p[16..20].copy_from_slice(&[172, 29, 1, 2]);
        p[20..22].copy_from_slice(&1234u16.to_be_bytes());
        p[22..24].copy_from_slice(&443u16.to_be_bytes());
        p[32] = 0x50;
        p
    }
    #[test]
    fn tcp_tuple_is_complete_and_rejects_fragment_options_extensions_and_bad_ports() {
        let p = packet();
        let f = tcp_flow(&p).unwrap();
        assert_eq!(f.source_port, 1234);
        assert_eq!(f.destination_port, 443);
        for (index, value) in [(0, 0x46), (6, 0x20), (7, 1), (9, 17), (32, 0x40), (32, 0xf0)] {
            let mut bad = p.clone();
            bad[index] = value;
            assert!(tcp_flow(&bad).is_err());
        }
        let mut bad = p.clone();
        bad[22..24].fill(0);
        assert!(tcp_flow(&bad).is_err());
        for n in 0..p.len() {
            assert!(tcp_flow(&p[..n]).is_err());
        }
        let mut v6 = vec![0; 60];
        v6[0] = 0x60;
        v6[4..6].copy_from_slice(&20u16.to_be_bytes());
        v6[6] = 6;
        v6[40..44].copy_from_slice(&p[20..24]);
        v6[52] = 0x50;
        assert!(tcp_flow(&v6).is_ok());
        v6[6] = 44;
        assert!(tcp_flow(&v6).is_err());
    }
    #[test]
    fn startup_waits_for_an_own_address_after_managed_state_restore() {
        assert!(!Bridge::startup_ready(None));
        let remote = BTreeMap::from([("172.29.1.2".parse().unwrap(), [2; 32])]);
        assert!(!Bridge::startup_ready(Some((Vec::new(), remote))));
        for own in ["172.29.1.1", "fd42:6::1"] {
            assert!(Bridge::startup_ready(Some((
                vec![own.parse().unwrap()],
                BTreeMap::new(),
            ))));
        }
    }

    #[test]
    fn userspace_drains_in_bounded_batches_without_tun_readiness() {
        let mut lab = crate::autonomy::tests::Lab::new(2);
        let peer = lab.nodes[1].id();
        let node = &mut lab.nodes[0];
        for _ in 0..65 {
            node.inbox.push_back(crate::Received {
                scope: SessionScope::Member(node.trust.network),
                socket: 0,
                ingress: peer,
                peer,
                epoch: [1; 16],
                packet: packet(),
            });
        }
        let mut bridge = Bridge::default();
        for (dropped, remaining) in [(32, 33), (64, 1), (65, 0)] {
            bridge.pump(node, 0, 0).unwrap();
            assert_eq!(node.inbox.len(), remaining);
            assert_eq!(bridge.stats.no_tun, dropped);
            assert_eq!(bridge.stats.writes, 0);
            assert_eq!(bridge.delivery_pending(), remaining != 0);
        }
        let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
        assert!(bridge.poll_ready(&mut cx).is_pending());
    }

    fn entry(packet: Vec<u8>) -> Queued {
        Queued::new([1; 32], tcp_flow(&self::packet()).unwrap(), Some([2; 16]), 4, packet, 0)
    }
    #[test]
    fn only_pre_encryption_pacing_can_retain_a_packet_for_retry() {
        assert!(Bridge::is_pacing(&AggregatePacing.into()));
        assert!(!Bridge::is_pacing(&Error::Io(std::io::Error::new(
            std::io::ErrorKind::WouldBlock,
            "AGGREGATE_PACING",
        ))));
        assert!(!Bridge::is_pacing(&Error::Io(std::io::ErrorKind::WouldBlock.into())));
        assert!(!Bridge::is_pacing(&Error::Io(std::io::Error::new(
            std::io::ErrorKind::WouldBlock,
            "STREAM_BACKPRESSURE"
        ))));
        assert!(!Bridge::is_pacing(&Error::Transport(
            bee_core::TransportError::OutputLimited
        )));
    }

    #[test]
    fn queue_stops_at_64_packets_and_128_kib_of_real_capacity() {
        let mut queue = SendQueue::default();
        for index in 0..MAX_QUEUED_PACKETS {
            assert!(queue.push(entry(vec![index as u8])));
        }
        assert!(!queue.push(entry(vec![0])));
        assert_eq!(queue.len(), MAX_QUEUED_PACKETS);

        let mut queue = SendQueue::default();
        assert!(queue.push(entry(vec![0; MAX_QUEUED_BYTES])));
        assert!(!queue.push(entry(vec![0])));
        assert_eq!(queue.retained, MAX_QUEUED_BYTES);
        assert_eq!(queue.peak, MAX_QUEUED_BYTES);
        // A full byte bound leaves no room to reserve the next 65535-byte TUN read.
        assert!(!queue.can_read());
    }
    #[test]
    fn queue_accounts_actual_capacity_not_the_truncated_len() {
        let mut queue = SendQueue::default();
        let mut packet = Vec::with_capacity(70_000);
        packet.push(0);
        let capacity = packet.capacity();
        assert!(capacity > packet.len());
        let queued = Queued {
            peer: [1; 32],
            flow: tcp_flow(&self::packet()).unwrap(),
            epoch: Some([2; 16]),
            routing: 4,
            queued_at: 0,
            packet,
        };
        assert!(queue.push(queued));
        assert_eq!(queue.retained, capacity);
        assert!(!queue.can_read());
        // Same one-byte length, but the documented capacity bound is already spent.
        let mut second = Vec::with_capacity(capacity);
        second.push(0);
        assert!(!queue.push(Queued {
            peer: [1; 32],
            flow: tcp_flow(&self::packet()).unwrap(),
            epoch: Some([2; 16]),
            routing: 4,
            queued_at: 0,
            packet: second,
        }));
        assert_eq!(queue.len(), 1);
    }
    #[test]
    fn pop_and_requeue_preserve_fifo_and_byte_accounting() {
        let mut queue = SendQueue::default();
        for index in 0..3 {
            assert!(queue.push(entry(vec![index])));
        }
        let head = queue.pop_front().unwrap();
        assert_eq!(head.packet, vec![0]);
        assert_eq!(queue.retained, 2);
        queue.push_front(head);
        assert_eq!(queue.retained, 3);
        assert_eq!(queue.peak, 3);
        for index in 0..3 {
            assert_eq!(queue.pop_front().unwrap().packet, vec![index]);
        }
        assert_eq!(queue.retained, 0);
        assert!(queue.pop_front().is_none());
    }
    #[test]
    fn changed_epoch_lost_eligibility_or_mapping_makes_a_queued_packet_stale() {
        let local: IpAddr = "172.29.1.1".parse().unwrap();
        let peer = [3; 32];
        let queued = Queued::new(peer, tcp_flow(&packet()).unwrap(), Some([9; 16]), 4, packet(), 0);
        let local = &[local, "fd42:6::1".parse().unwrap()];
        let facts = |epoch: Option<EpochId>,
                     routing: u64,
                     eligible: bool,
                     mapped_peer: Option<NodeId>,
                     lease_ok: bool,
                     own: NodeId| Facts {
            epoch,
            routing,
            eligible,
            local,
            mapped_peer,
            lease_ok,
            own,
        };
        assert!(queued.live(facts(Some([9; 16]), 4, true, Some(peer), true, [4; 32])));
        assert!(!queued.live(facts(Some([10; 16]), 4, true, Some(peer), true, [4; 32])));
        assert!(!queued.live(facts(Some([9; 16]), 5, true, Some(peer), true, [4; 32])));
        assert!(!queued.live(facts(Some([9; 16]), 4, false, Some(peer), true, [4; 32])));
        assert!(!queued.live(facts(Some([9; 16]), 4, true, Some([5; 32]), true, [4; 32])));
        assert!(!queued.live(facts(Some([9; 16]), 4, true, Some(peer), false, [4; 32])));
        assert!(!queued.live(facts(Some([9; 16]), 4, true, Some(peer), true, peer)));

        let mut queue = SendQueue::default();
        assert!(queue.push(queued));
        assert_eq!(queue.discard_stale(|_| false), 1);
        assert_eq!((queue.len(), queue.retained), (0, 0));
        let mut queue = SendQueue::default();
        let local = &["172.29.1.1".parse().unwrap(), "fd42:6::1".parse().unwrap()];
        assert!(queue.push(Queued::new(
            peer,
            tcp_flow(&packet()).unwrap(),
            Some([9; 16]),
            4,
            packet(),
            0,
        )));
        assert_eq!(
            queue.discard_stale(|queued| {
                queued.live(Facts {
                    epoch: Some([10; 16]),
                    routing: 4,
                    eligible: true,
                    local,
                    mapped_peer: Some(peer),
                    lease_ok: true,
                    own: [4; 32],
                })
            }),
            1
        );
        assert!(queue.pop_front().is_none());
        assert!(queue.push(Queued::new(
            peer,
            tcp_flow(&packet()).unwrap(),
            Some([9; 16]),
            4,
            packet(),
            0,
        )));
        assert_eq!(
            queue.discard_stale(|queued| {
                queued.live(Facts {
                    epoch: Some([9; 16]),
                    routing: 4,
                    eligible: false,
                    local,
                    mapped_peer: Some(peer),
                    lease_ok: true,
                    own: [4; 32],
                })
            }),
            1
        );
    }
}

#[cfg(test)]
mod peering_gateway_tests {
    use super::*;
    use bee_core::peering::{AddressScope, NetworkPairId, PeerLinkId, PeeringScope, Role};
    use bee_core::routing::CidrPrefix;

    fn scope() -> PeeringScope {
        PeeringScope {
            publisher_to_recipient: AddressScope {
                sources: vec![CidrPrefix::new("10.1.0.0".parse().unwrap(), 24).unwrap()],
                destinations: vec![CidrPrefix::new("10.2.0.0".parse().unwrap(), 24).unwrap()],
            },
            ..Default::default()
        }
    }

    fn facts<'a>(scope: &'a PeeringScope, id: u8, endpoint: &str) -> GatewayFacts<'a> {
        GatewayFacts {
            link: PeerLinkId {
                pair: NetworkPairId::derive([1; 6], &[1; 32], [2; 6], &[2; 32]).unwrap(),
                local_network: [1; 6],
                remote_network: [2; 6],
                local_root: [1; 32],
                remote_root: [2; 32],
                local_node: [3; 32],
                remote_node: [id; 32],
                local_role: Role::Member,
                remote_role: Role::Gateway,
            },
            local_scope: scope,
            remote_scope: scope,
            import_prefixes: &scope.publisher_to_recipient.destinations,
            gateway_addresses: &[],
            endpoint: endpoint.parse().unwrap(),
            expires_at_ms: 5000,
            needs_rekey: false,
            rtt_us: Some(100),
            last_active_ms: 100,
        }
    }

    #[test]
    fn peering_gateway_matching_import() {
        let scope = scope();
        let found = select_gateway_facts(
            [facts(&scope, 4, "192.0.2.1:1234")].into_iter(),
            "10.2.0.20".parse().unwrap(),
            1000,
        )
        .unwrap();
        assert_eq!(found.link.remote_node, [4; 32]);
    }

    #[test]
    fn peering_gateway_rejects_nonmatching_or_unapproved_prefix() {
        let scope = scope();
        let mut entry = facts(&scope, 4, "192.0.2.1:1234");
        assert!(
            select_gateway_facts(
                [facts(&scope, 4, "192.0.2.1:1234")].into_iter(),
                "10.3.0.1".parse().unwrap(),
                1000
            )
            .is_none()
        );
        entry.import_prefixes = &[];
        assert!(select_gateway_facts([entry].into_iter(), "10.2.0.1".parse().unwrap(), 1000).is_none());
        let mut narrowed = scope.clone();
        narrowed.publisher_to_recipient.destinations.clear();
        let mut entry = facts(&scope, 4, "192.0.2.1:1234");
        entry.remote_scope = &narrowed;
        assert!(select_gateway_facts([entry].into_iter(), "10.2.0.1".parse().unwrap(), 1000).is_none());
    }

    #[test]
    fn peering_gateway_own_address_precedes_ipv6() {
        let scope = scope();
        let addresses = ["10.2.0.20".parse().unwrap()];
        let mut own = facts(&scope, 4, "192.0.2.1:1234");
        own.gateway_addresses = &addresses;
        let v6 = facts(&scope, 5, "[2001:db8::1]:1234");
        assert_eq!(
            select_gateway_facts([v6, own].into_iter(), addresses[0], 1000)
                .unwrap()
                .link
                .remote_node,
            [4; 32]
        );
    }

    #[test]
    fn peering_gateway_ranks_ipv6_rtt_and_activity() {
        let scope = scope();
        let dst = "10.2.0.1".parse().unwrap();
        let mut v4 = facts(&scope, 4, "192.0.2.1:1234");
        v4.rtt_us = Some(1);
        let mut slow = facts(&scope, 5, "[2001:db8::1]:1234");
        slow.rtt_us = Some(50);
        let mut earlier = facts(&scope, 6, "[2001:db8::2]:1234");
        earlier.rtt_us = Some(10);
        let mut recent = facts(&scope, 7, "[2001:db8::3]:1234");
        recent.rtt_us = Some(10);
        recent.last_active_ms = 200;
        assert_eq!(
            select_gateway_facts([v4, slow, earlier, recent].into_iter(), dst, 1000)
                .unwrap()
                .link
                .remote_node,
            [7; 32]
        );
    }

    #[test]
    fn peering_gateway_session_expiry_and_rekey() {
        let scope = scope();
        let dst = "10.2.0.1".parse().unwrap();
        assert!(select_gateway_facts([facts(&scope, 4, "192.0.2.1:1234")].into_iter(), dst, 4999).is_some());
        assert!(select_gateway_facts([facts(&scope, 4, "192.0.2.1:1234")].into_iter(), dst, 5000).is_none());
        let mut entry = facts(&scope, 4, "192.0.2.1:1234");
        entry.needs_rekey = true;
        assert!(select_gateway_facts([entry].into_iter(), dst, 1000).is_none());
    }

    #[test]
    fn peering_gateway_no_available_session() {
        let scope = scope();
        let dst = "10.2.0.1".parse().unwrap();
        assert!(select_gateway_facts(std::iter::empty(), dst, 1000).is_none());
        let mut entry = facts(&scope, 4, "192.0.2.1:1234");
        entry.link.remote_role = Role::Member;
        assert!(select_gateway_facts([entry].into_iter(), dst, 1000).is_none());
    }
}
