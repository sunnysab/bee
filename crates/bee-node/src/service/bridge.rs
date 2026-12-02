//! Complete member IP packets between an owned business TUN and existing authenticated end-to-end paths.
mod flow;
use crate::{Node, tun::Tun};
use bee_core::{EpochId, Error, NodeId, Result};
use bee_path::manager::FlowKey;
use flow::ip_flow;
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
};

/// A controlled aggregate flow may retain at most this many plaintext IP packets.
const MAX_QUEUED_PACKETS: usize = 64;
/// Bound on the sum of the retained packets' actual `Vec::capacity`, not their lengths.
const MAX_QUEUED_BYTES: usize = 128 * 1024;
/// Reserved room for one next TUN read, so a full queue stops reading instead of dropping.
const MAX_TUN_PACKET: usize = 65_535;

pub fn node_ips(id: NodeId) -> (IpAddr, IpAddr) {
    let v4 = Ipv4Addr::new(172, 29, id[30], id[31]);
    let mut v6 = [0; 16];
    v6[..4].copy_from_slice(&[0xfd, 0x42, 0, 6]);
    v6[8..].copy_from_slice(&id[24..]);
    (v4.into(), Ipv6Addr::from(v6).into())
}
pub fn tcp_flow(packet: &[u8]) -> Result<FlowKey> {
    flow::tcp_flow(packet)
}

#[derive(Default, Debug, Clone)]
pub struct Stats {
    pub reads: u64,
    pub writes: u64,
    pub dropped: u64,
    pub sent: u64,
    pub queued_packets: usize,
    pub queued_retained_bytes: usize,
    pub queue_peak_bytes: usize,
    pub paced: u64,
}

/// One plaintext packet waiting for aggregate pacing. It never contains encrypted bytes.
struct Queued {
    peer: NodeId,
    flow: FlowKey,
    epoch: Option<EpochId>,
    packet: Vec<u8>,
}
impl Queued {
    fn new(peer: NodeId, flow: FlowKey, epoch: Option<EpochId>, mut packet: Vec<u8>) -> Self {
        // A read buffer or a cloned large Vec must not be charged only by its shortened length.
        packet.shrink_to_fit();
        Self {
            peer,
            flow,
            epoch,
            packet,
        }
    }
    /// Current authorization facts only; the packet is still reparsed by the caller before this.
    fn live(
        &self,
        epoch: Option<EpochId>,
        eligible: bool,
        local: &[IpAddr],
        mapped_peer: Option<NodeId>,
        lease_ok: bool,
        own: NodeId,
    ) -> bool {
        self.epoch.is_some()
            && self.epoch == epoch
            && eligible
            && local.contains(&self.flow.source)
            && mapped_peer == Some(self.peer)
            && lease_ok
            && self.peer != own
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
        self.packets.len() < MAX_QUEUED_PACKETS
            && self.retained.saturating_add(capacity) <= MAX_QUEUED_BYTES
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

/// 唯一声明地址直接占表格；只有真发生重合的地址才分配这份短表。
type AddressConflicts = BTreeMap<IpAddr, Vec<NodeId>>;

/// 一次物化得到的派生地址视图，以及其中被拒绝的地址。
struct DerivedAddresses {
    local: Vec<IpAddr>,
    addresses: BTreeMap<IpAddr, NodeId>,
    conflicts: AddressConflicts,
}

/// 当前可作为业务对端的数据成员，本机除外。
fn eligible_members(node: &Node, now: u64) -> impl Iterator<Item = NodeId> + '_ {
    node.trust
        .members
        .iter()
        .filter(move |(id, member)| {
            **id != node.id() && member.data && node.check_member_lease(**id, now, true).is_ok()
        })
        .map(|(id, _)| *id)
}

/// 按 NodeID 派生业务地址，同一地址的多声明者一律拒绝。
///
/// 未重合地址只占唯一地址表一格；第一次重合时把该地址移出地址表并另存两份声明，
/// 后续声明者只追加到这份短表。IPv4（末两字节）与 IPv6（低 8 字节）用同一判定。
fn derived_addresses(own: NodeId, members: impl IntoIterator<Item = NodeId>) -> DerivedAddresses {
    let mut addresses = BTreeMap::<IpAddr, NodeId>::new();
    let mut conflicts = AddressConflicts::new();
    for id in std::iter::once(own).chain(members) {
        let (v4, v6) = node_ips(id);
        for address in [v4, v6] {
            if let Some(claimants) = conflicts.get_mut(&address) {
                claimants.push(id);
                continue;
            }
            // 同一成员重复声明确认的地址保留原主，不算歧义。
            match addresses.insert(address, id) {
                Some(previous) if previous != id => {
                    addresses.remove(&address);
                    conflicts.insert(address, vec![previous, id]);
                }
                _ => {}
            }
        }
    }
    let local = addresses
        .iter()
        .filter(|(_, owner)| **owner == own)
        .map(|(address, _)| *address)
        .collect();
    DerivedAddresses {
        local,
        addresses,
        conflicts,
    }
}

/// 冲突的只读投影，不改变任何状态。
fn conflict_list(conflicts: &AddressConflicts) -> Value {
    Value::Array(
        conflicts
            .iter()
            .map(|(address, claimants)| {
                json!({
                    "address": address.to_string(),
                    "nodes": claimants
                        .iter()
                        .map(|id| super::runtime::hex(id))
                        .collect::<Vec<_>>(),
                })
            })
            .collect(),
    )
}

/// 等待确认时把最近安全视图收缩到与本次申请一致（地址与 owner 都相等）的条目。
/// 只删不加：中间一次申请撤掉地址、最终申请又恢复它，也不会在精确确认前重新放行。
fn shrink_to_requested(
    forward: &mut BTreeMap<IpAddr, NodeId>,
    requested: &BTreeMap<IpAddr, NodeId>,
) {
    forward.retain(|address, owner| requested.get(address) == Some(owner));
}

/// 隔离地址不参与任何方向：先从本轮视图里滤掉，队列、新包与接收再共用同一张图。
fn without_quarantine(
    local: &mut Vec<IpAddr>,
    addresses: &mut BTreeMap<IpAddr, NodeId>,
    quarantine: &BTreeSet<IpAddr>,
) {
    if quarantine.is_empty() {
        return;
    }
    local.retain(|address| !quarantine.contains(address));
    addresses.retain(|address, _| !quarantine.contains(address));
}

/// 观测到歧义就把该地址加入隔离；队列暂时读空也不遗忘。
fn note_conflicts(quarantine: &mut BTreeSet<IpAddr>, conflicts: &AddressConflicts) {
    quarantine.extend(conflicts.keys().copied());
}

/// 记录每个地址最近一次的唯一归属，返回本轮发生的归属变更。
/// 中间可以有暂时无归属的间隔（如租约到期后重建），因此历史不随视图消失而清空。
fn note_reassignments(
    last: &mut BTreeMap<IpAddr, NodeId>,
    addresses: &BTreeMap<IpAddr, NodeId>,
) -> BTreeSet<IpAddr> {
    let mut changed = BTreeSet::new();
    for (address, owner) in addresses {
        if last
            .insert(*address, *owner)
            .is_some_and(|previous| previous != *owner)
        {
            changed.insert(*address);
        }
    }
    changed
}

/// 只有视图可用（无未确认视图），并且一次真实的非阻塞读已读到空，才解除不再歧义的地址。
fn release_quarantine(
    quarantine: &mut BTreeSet<IpAddr>,
    conflicts: &AddressConflicts,
    usable: bool,
    drained: bool,
) {
    if usable && drained {
        quarantine.retain(|address| conflicts.contains_key(address));
    }
}

type AddressView = (Vec<IpAddr>, BTreeMap<IpAddr, NodeId>);

pub struct Bridge {
    tun: Tun,
    reading: bool,
    delivery_pending: bool,
    queue: SendQueue,
    routes: Option<crate::management::routes::Routes>,
    host: Option<super::host::Client>,
    host_version: u64,
    host_desired: Option<(BTreeSet<IpAddr>, BTreeSet<IpAddr>)>,
    /// 非受管宿主的最近安全转发视图；等待确认时只收缩不恢复，其他模式不使用。
    host_forward: BTreeMap<IpAddr, NodeId>,
    /// 宿主非受管且当前视图尚未被精确确认；为真时不得解除隔离。
    host_unconfirmed: bool,
    /// 已观测到歧义、仍在隔离的地址；读空且无未确认视图后才解除。
    quarantine: BTreeSet<IpAddr>,
    /// 每个派生地址最近一次的唯一归属，跨暂时无归属保留，用于识别静默换手。
    last_unique: BTreeMap<IpAddr, NodeId>,
    /// 上次物化时因多个声明者被拒绝的派生地址；为空时不多占任何记录。
    conflicts: AddressConflicts,
    pub stats: Stats,
}
impl Bridge {
    pub fn new(tun: Tun) -> Self {
        Self {
            tun,
            reading: true,
            delivery_pending: false,
            queue: SendQueue::default(),
            routes: None,
            host: None,
            host_version: 0,
            host_desired: None,
            host_forward: BTreeMap::new(),
            host_unconfirmed: false,
            quarantine: BTreeSet::new(),
            last_unique: BTreeMap::new(),
            conflicts: AddressConflicts::new(),
            stats: Stats::default(),
        }
    }
    pub fn owned(tun: Tun, pid: u32, inode: u64) -> Result<Self> {
        let routes = crate::management::routes::Routes::new(pid, inode, tun.name())?;
        let mut bridge = Self::new(tun);
        bridge.routes = Some(routes);
        Ok(bridge)
    }

    pub(crate) fn host(tun: Tun, client: super::host::Client) -> Self {
        let mut bridge = Self::new(tun);
        bridge.host = Some(client);
        bridge
    }

    /// 非受管派生地址中因多个声明者被拒绝的条目，按地址升序；受管视图不使用派生地址，因此为空。
    pub(super) fn address_conflicts(&self) -> Value {
        conflict_list(&self.conflicts)
    }

    pub(super) fn bench_resolve(&self, node: &Node, address: IpAddr, now: u64) -> Result<NodeId> {
        node.check_host_routes()?;
        if node.management_state().is_some() {
            return Err(Error::Invalid("BENCH_MANAGED_IP_POLICY_REQUIRED"));
        }
        if self.host_unconfirmed {
            return Err(Error::Invalid("BENCH_ADDRESS_UNCONFIRMED"));
        }
        if self.quarantine.contains(&address) {
            return Err(Error::Invalid("BENCH_ADDRESS_UNKNOWN_OR_CONFLICT"));
        }
        let peer = if self.host.is_some() {
            self.host_forward.get(&address).copied()
        } else {
            derived_addresses(node.id(), eligible_members(node, now))
                .addresses
                .get(&address)
                .copied()
        }
        .ok_or(Error::Invalid("BENCH_ADDRESS_UNKNOWN_OR_CONFLICT"))?;
        if peer == node.id() {
            return Err(Error::Invalid("BAD_ENDPOINT"));
        }
        node.check_member_lease(node.id(), now, true)?;
        node.check_member_lease(peer, now, true)?;
        Ok(peer)
    }

    /// Startup materialization must never consume or forward a business packet.
    pub(crate) fn prepare(&mut self, node: &mut Node, now: u64) -> Result<bool> {
        Ok(Self::startup_ready(self.materialize(node, now)?))
    }

    fn startup_ready(materialized: Option<AddressView>) -> bool {
        // Restored static claims are observed again before an own address becomes active.
        materialized.is_some_and(|(local, _)| !local.is_empty())
    }

    pub(crate) async fn close_host(&mut self) -> Result<()> {
        let result = match &mut self.host {
            Some(host) => host.finish().await,
            None => return Ok(()),
        };
        self.tun.close();
        result
    }

    pub(crate) fn poll_ready(
        &mut self,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        if !self.reading {
            std::task::Poll::Pending
        } else if self.delivery_pending {
            std::task::Poll::Ready(Ok(()))
        } else if self.queue.can_read() {
            self.tun.poll_ready(cx)
        } else {
            std::task::Poll::Pending
        }
    }

    pub(crate) fn maintenance_delay(&self) -> std::time::Duration {
        std::time::Duration::from_millis(if self.queue.len() == 0 { 20 } else { 1 })
    }

    fn sync_queue_stats(&mut self) {
        self.stats.queued_packets = self.queue.len();
        self.stats.queued_retained_bytes = self.queue.retained;
        self.stats.queue_peak_bytes = self.queue.peak;
    }
    fn is_pacing(error: &Error) -> bool {
        matches!(error, Error::Io(error) if error.kind() == std::io::ErrorKind::WouldBlock
            && error.to_string() == "AGGREGATE_PACING")
    }
    fn enqueue(
        &mut self,
        peer: NodeId,
        flow: FlowKey,
        epoch: Option<EpochId>,
        packet: Vec<u8>,
    ) -> bool {
        let queued = Queued::new(peer, flow, epoch, packet);
        let queued_ok = self.queue.push(queued);
        self.sync_queue_stats();
        queued_ok
    }
    /// Bounded FIFO retry. Every head is re-authorized against the current state before sending.
    fn flush(
        &mut self,
        node: &mut Node,
        addresses: &BTreeMap<IpAddr, NodeId>,
        local: &[IpAddr],
        now: u64,
    ) {
        let removed = self.queue.discard_stale(|queued| {
            let flow_matches = ip_flow(&queued.packet).is_ok_and(|flow| flow == queued.flow);
            queued.live(
                node.session_epoch(queued.peer),
                flow_matches
                    && node.is_aggregate_flow(queued.flow)
                    && node.mesh_target_registered(queued.peer),
                local,
                addresses.get(&queued.flow.destination).copied(),
                node.check_member_lease(queued.peer, now, true).is_ok(),
                node.id(),
            )
        });
        if removed > 0 {
            self.stats.dropped += removed as u64;
            self.sync_queue_stats();
        }
        for _ in 0..16 {
            let Some(queued) = self.queue.pop_front() else {
                break;
            };
            let flow_matches = ip_flow(&queued.packet).is_ok_and(|flow| flow == queued.flow);
            let live = queued.live(
                node.session_epoch(queued.peer),
                flow_matches
                    && node.is_aggregate_flow(queued.flow)
                    && node.mesh_target_registered(queued.peer),
                local,
                addresses.get(&queued.flow.destination).copied(),
                node.check_member_lease(queued.peer, now, true).is_ok(),
                node.id(),
            );
            if !live {
                self.stats.dropped += 1;
                self.sync_queue_stats();
                continue;
            }
            match node.send_mesh(queued.peer, queued.flow, &queued.packet, 8, now) {
                Ok(_) => self.stats.sent += 1,
                Err(error) if Self::is_pacing(&error) => {
                    self.stats.paced += 1;
                    self.queue.push_front(queued);
                    self.sync_queue_stats();
                    break;
                }
                Err(error) => {
                    self.stats.dropped += 1;
                    if !matches!(error, Error::Invalid("PACKET_ACL_DENIED")) {
                        node.record_drop(error);
                    }
                }
            }
            self.sync_queue_stats();
        }
    }
    fn materialize(&mut self, node: &mut Node, now: u64) -> Result<Option<AddressView>> {
        // 派生地址的重合只在当前视图内成立，每次重新计算；受管视图不使用派生地址。
        self.conflicts.clear();
        // 宿主的未确认状态与视图在一起重评，避免上一轮残留阻止解除隔离。
        self.host_unconfirmed = false;
        let (local, addresses) = if node.management_state().is_some() {
            // 受管分支保持原语义：等待确认即全停并清空队列。
            let Some(view) = node.address_view() else {
                if let Some(host) = &mut self.host {
                    if host.fence()? {
                        node.protect_host_routes(BTreeSet::new(), false)?;
                    }
                } else if let Some(routes) = &mut self.routes {
                    routes.fence()?;
                }
                self.discard_queue();
                return Ok(None);
            };
            let mut local = Vec::new();
            let mut addresses = BTreeMap::new();
            for entry in view
                .entries
                .into_iter()
                .filter(|entry| entry.kind != bee_core::management::ClaimKind::Guest)
            {
                addresses.insert(entry.address, entry.node);
                if entry.node == node.id() {
                    local.push(entry.address);
                }
            }
            let desired = crate::management::routes::Desired {
                version: view.version,
                addresses: local.iter().copied().collect(),
                routes: addresses
                    .iter()
                    .filter(|(_, owner)| **owner != node.id())
                    .map(|(ip, _)| *ip)
                    .collect(),
            };
            if self.host.is_some() {
                if !self.materialize_host(node, &desired)? {
                    self.discard_queue();
                    return Ok(None);
                }
            } else {
                let routes = self
                    .routes
                    .as_mut()
                    .ok_or(Error::Invalid("MANAGEMENT_OWNED_ROUTES_REQUIRED"))?;
                routes.apply(&desired)?;
                if routes.version() != Some(view.version) {
                    return Err(Error::Invalid("MANAGEMENT_ROUTES_NOT_MATERIALIZED"));
                }
            }
            node.confirm_address_routes(view.version)?;
            (local, addresses)
        } else {
            let local_id = node.id();
            let derived = derived_addresses(local_id, eligible_members(node, now));
            // 静默换手（A → 无 → B，不必同时冲突）与真歧义走同一条隔离路径。
            let reassigned = note_reassignments(&mut self.last_unique, &derived.addresses);
            self.quarantine.extend(reassigned);
            // 歧义地址立即进入隔离；解除前不接受切换前写入 TUN 的旧包。
            note_conflicts(&mut self.quarantine, &derived.conflicts);
            self.conflicts = derived.conflicts;
            let (local, addresses) = (derived.local, derived.addresses);
            if self.host.is_some() {
                let own: BTreeSet<_> = local.iter().copied().collect();
                let remote: BTreeSet<_> = addresses
                    .iter()
                    .filter(|(_, id)| **id != local_id)
                    .map(|(ip, _)| *ip)
                    .collect();
                if self.host_desired.as_ref() != Some(&(own.clone(), remote.clone())) {
                    self.host_version = self
                        .host_version
                        .checked_add(1)
                        .ok_or(Error::Invalid("HOST_ROUTES_VERSION_EXHAUSTED"))?;
                    self.host_desired = Some((own.clone(), remote.clone()));
                }
                let desired = crate::management::routes::Desired {
                    version: self.host_version,
                    addresses: own,
                    routes: remote,
                };
                if self.materialize_host(node, &desired)? {
                    // 精确确认后才恢复完整视图；内容未变则直接使用本轮计算的结果。
                    if self.host_forward != addresses {
                        self.host_forward = addresses.clone();
                    }
                    (local, addresses)
                } else {
                    // 等待确认：收缩到与本次申请一致的条目，不停桥也不丢无关队列。
                    shrink_to_requested(&mut self.host_forward, &addresses);
                    self.host_unconfirmed = true;
                    let local = self
                        .host_forward
                        .iter()
                        .filter(|(_, owner)| **owner == local_id)
                        .map(|(address, _)| *address)
                        .collect();
                    (local, self.host_forward.clone())
                }
            } else {
                (local, addresses)
            }
        };
        Ok(Some((local, addresses)))
    }

    fn discard_queue(&mut self) {
        self.stats.dropped += self.queue.len() as u64;
        self.queue = SendQueue::default();
        self.sync_queue_stats();
    }

    fn materialize_host(
        &mut self,
        node: &mut Node,
        desired: &crate::management::routes::Desired,
    ) -> Result<bool> {
        let protected: BTreeSet<_> = desired.addresses.union(&desired.routes).copied().collect();
        node.protect_host_routes(protected.clone(), true)?;
        let endpoints = node.host_endpoints()?;
        let ready = self
            .host
            .as_mut()
            .ok_or(Error::Invalid("HOST_HELPER_REQUIRED"))?
            .apply(desired, &endpoints)?;
        if ready {
            node.protect_host_routes(protected, false)?;
        }
        Ok(ready)
    }

    pub fn pump(&mut self, node: &mut Node, wall: u64, now: u64) -> Result<()> {
        self.reading = false;
        self.delivery_pending = false;
        node.check_host_routes()?;
        let Some((mut local, mut addresses)) = self.materialize(node, now)? else {
            return Ok(());
        };
        // 先滤掉隔离地址：队列、新包与接收随后共用同一张图，不再逐个 contains。
        without_quarantine(&mut local, &mut addresses, &self.quarantine);
        node.check_member_lease(node.id(), now, true)?;
        self.reading = true;
        self.flush(node, &addresses, &local, now);
        // 本轮是否真的读到空：只有这一事实才能解除隔离。
        let mut drained = false;
        for _ in 0..16 {
            // The queue owns the read headroom, so a full queue leaves the packet in the kernel.
            if !self.queue.can_read() {
                break;
            }
            let Some(packet) = self.tun.read_packet()? else {
                // A refused device frame also reports `Ok(None)`, and it must not pass for an empty
                // queue: only a read that consumed nothing at all releases the quarantined
                // addresses. Both flags are taken after the read, so they describe exactly this
                // call, and a refused frame is still counted as a drop.
                self.stats.dropped += self.tun.take_rejected();
                drained = !self.tun.take_progress();
                break;
            };
            // A call that both refused frames and handed out a packet still reports the refusals.
            self.stats.dropped += self.tun.take_rejected();
            self.stats.reads += 1;
            let flow = match ip_flow(&packet) {
                Ok(flow) => flow,
                Err(_) => {
                    self.stats.dropped += 1;
                    continue;
                }
            };
            // 隔离地址已从本图滤除，因此旧包仍被有界读走并丢弃，不交给刚恢复的 owner。
            if !local.contains(&flow.source) {
                self.stats.dropped += 1;
                continue;
            }
            let Some(peer) = addresses.get(&flow.destination).copied() else {
                self.stats.dropped += 1;
                continue;
            };
            if peer == node.id() {
                self.stats.dropped += 1;
                continue;
            }
            node.connect_mesh(peer)?;
            if node.is_aggregate_flow(flow) {
                // Never let a later packet of a queued flow overtake its retained head.
                if self.queue.has_flow(flow) {
                    let epoch = node.session_epoch(peer);
                    if !self.enqueue(peer, flow, epoch, packet) {
                        self.stats.dropped += 1;
                        node.record_drop(Error::Invalid("AGGREGATE_QUEUE_FULL"));
                    }
                    continue;
                }
                match node.send_mesh(peer, flow, &packet, 8, now) {
                    Ok(_) => self.stats.sent += 1,
                    Err(error) if Self::is_pacing(&error) => {
                        self.stats.paced += 1;
                        let epoch = node.session_epoch(peer);
                        if !self.enqueue(peer, flow, epoch, packet) {
                            self.stats.dropped += 1;
                            node.record_drop(Error::Invalid("AGGREGATE_QUEUE_FULL"));
                        }
                    }
                    Err(error) => {
                        self.stats.dropped += 1;
                        if !matches!(error, Error::Invalid("PACKET_ACL_DENIED")) {
                            node.record_drop(error);
                        }
                    }
                }
            } else {
                match node.send_mesh(peer, flow, &packet, 8, now) {
                    Ok(_) => self.stats.sent += 1,
                    Err(error) => {
                        self.stats.dropped += 1;
                        if !matches!(error, Error::Invalid("PACKET_ACL_DENIED")) {
                            node.record_drop(error);
                        }
                    }
                }
            }
        }
        for _ in 0..32 {
            let Some(received) = node.receive_ip() else {
                break;
            };
            let flow = match ip_flow(&received.packet) {
                Ok(flow) => flow,
                Err(_) => {
                    self.stats.dropped += 1;
                    continue;
                }
            };
            if node.check_member_lease(received.peer, now, true).is_err()
                || addresses.get(&flow.source) != Some(&received.peer)
                || !local.contains(&flow.destination)
            {
                self.stats.dropped += 1;
                continue;
            }
            if flow.protocol == 6 {
                let error =
                    match node.service_tcp_allowed(received.peer, flow.destination_port, wall, now)
                    {
                        Ok(true) => None,
                        Ok(false) => Some(Error::Invalid("SERVICE_ACL_DENIED")),
                        Err(error) => Some(error),
                    };
                if let Some(error) = error {
                    // The packet still fails closed. Preserve e.g. SERVICE_COMMIT_BUSY in the
                    // drop counters rather than treating an unavailable ACL as a policy denial.
                    self.stats.dropped += 1;
                    node.record_drop(error);
                    continue;
                }
            }
            if self.tun.write_packet(&received.packet).is_ok() {
                self.stats.writes += 1;
            } else {
                self.stats.dropped += 1;
            }
        }
        // 用户态接收队列里的包不会再触发底层 socket 就绪。
        self.delivery_pending = !node.inbox.is_empty();
        // 无未确认视图且 TUN 已读空，才释放已不再歧义的地址；读预算不扩大。
        release_quarantine(
            &mut self.quarantine,
            &self.conflicts,
            !self.host_unconfirmed,
            drained,
        );
        Ok(())
    }
}
#[cfg(test)]
mod tests {
    use super::*;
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
    fn receive_tcp_fails_closed_and_counts_a_busy_service_store_separately() {
        let mut lab = crate::autonomy::tests::Lab::with_limits(
            2,
            true,
            crate::Limits {
                memory_bytes: crate::Limits::default().memory_bytes + super::super::MEMORY_BOUND,
                ..Default::default()
            },
        );
        lab.pump(0, 2000);
        let peer = lab.nodes[1].id();
        let node = &mut lab.nodes[0];
        let (wall, now) = (1002, 2000);
        node.enable_service_plane(&lab.dir.join("bridge-service"), true, wall, now)
            .unwrap();
        let (IpAddr::V6(source), IpAddr::V6(destination)) =
            (node_ips(peer).1, node_ips(node.id()).1)
        else {
            unreachable!();
        };
        let mut tcp = [0; 20];
        tcp[..2].copy_from_slice(&1234u16.to_be_bytes());
        tcp[2..4].copy_from_slice(&443u16.to_be_bytes());
        tcp[12] = 5 << 4;
        let mut packet = member_packet(false, 6, &tcp);
        packet[8..24].copy_from_slice(&source.octets());
        packet[24..40].copy_from_slice(&destination.octets());
        let received = || crate::Received {
            socket: 0,
            ingress: peer,
            peer,
            epoch: [0; 16],
            packet: packet.clone(),
        };
        let (tun, _wire) = Tun::test_pair().unwrap();
        let mut bridge = Bridge::new(tun);
        assert!(node.service_tcp_allowed(peer, 443, wall, now).unwrap());

        let store = &mut node.service_plane.as_mut().unwrap().store;
        store.pause_for_test();
        store.reserve(1).unwrap();
        node.inbox.push_back(received());
        let result = bridge.pump(node, wall, now);
        node.service_plane
            .as_ref()
            .unwrap()
            .store
            .release_for_test();
        result.unwrap();
        assert_eq!(bridge.stats.writes, 0);
        assert_eq!(bridge.stats.dropped, 1);
        assert_eq!(node.stats.drop_reasons.get("SERVICE_COMMIT_BUSY"), Some(&1));
        assert!(!node.stats.drop_reasons.contains_key("SERVICE_ACL_DENIED"));

        crate::runtime::handle()
            .block_on(node.flush_service())
            .unwrap();
        node.inbox.push_back(received());
        bridge.pump(node, wall, now).unwrap();
        assert_eq!(bridge.stats.writes, 1);
    }

    #[tokio::test]
    async fn received_batch_continues_without_socket_readiness() {
        use crate::experiment::{WALL, path, session, setup_hop};
        use std::task::{Context, Poll, Waker};

        let mut nodes = (0..8)
            .map(|_| setup_hop(2, &[(0, 1)], false).unwrap())
            .find(|nodes| node_ips(nodes[0].id()).0 != node_ips(nodes[1].id()).0)
            .expect("distinct derived IPv4 addresses");
        session(&mut nodes, 0, 1, 0).unwrap();
        let path = path(&mut nodes, &[0, 1], 0).unwrap();
        let (IpAddr::V4(source), IpAddr::V4(destination)) =
            (node_ips(nodes[0].id()).0, node_ips(nodes[1].id()).0)
        else {
            unreachable!();
        };
        let (tun, wire) = Tun::test_pair().unwrap();
        let mut bridge = Bridge::new(tun);
        let mut cx = Context::from_waker(Waker::noop());
        let mut packet = member_packet(true, 17, &udp_payload(1234, 443));
        packet[12..16].copy_from_slice(&source.octets());
        packet[16..20].copy_from_slice(&destination.octets());
        for sequence in 0..33 {
            packet[4] = sequence;
            nodes[0].send_ip(path, &packet, 8, None, 0).unwrap();
        }
        let receiver = &mut nodes[1];
        receiver.poll(WALL, 0).unwrap();
        assert_eq!(receiver.resources().inbox, 33);
        bridge.pump(receiver, WALL, 0).unwrap();
        assert_eq!(bridge.stats.writes, 32);
        assert_eq!(receiver.resources().inbox, 1);
        let mut received = [0; 128];
        for sequence in 0..32 {
            assert_eq!(wire.recv(&mut received).unwrap(), packet.len());
            assert_eq!(received[4], sequence);
        }
        assert!(matches!(bridge.poll_ready(&mut cx), Poll::Ready(Ok(()))));

        // 模拟受管配置正在提交，地址视图尚不可用。
        let network = receiver.trust.network;
        receiver.management_view = Some(crate::ManagementView {
            state: bee_core::management::State::new(network, [1; 32], 1)
                .unwrap()
                .into(),
            ready: Default::default(),
            version: Default::default(),
            addresses: bee_core::ipam::State::new(network, receiver.id(), [1; 16])
                .unwrap()
                .into(),
            routes_required: true,
            routes_version: 0,
            transport_version: 0,
            wall: WALL,
            now: 0,
            observed: std::time::Instant::now(),
            simulated_clock: false,
        });
        bridge.pump(receiver, WALL, 0).unwrap();
        assert_eq!(bridge.stats.writes, 32);
        assert_eq!(receiver.resources().inbox, 1);
        assert!(bridge.poll_ready(&mut cx).is_pending());
        assert!(!bridge.delivery_pending);
        receiver.management_view = None;

        bridge.pump(receiver, WALL, 0).unwrap();
        assert_eq!(wire.recv(&mut received).unwrap(), packet.len());
        assert_eq!(received[4], 32);
        assert_eq!(receiver.resources().inbox, 0);
        assert_eq!(bridge.stats.dropped, 0);
        assert!(bridge.poll_ready(&mut cx).is_pending());
    }

    #[test]
    fn packet_acl_rejects_tun_egress_without_retiring_the_path() {
        use bee_core::management::{
            Effect, PERMANENT, PacketAddrMatch, PacketFilterRule, PacketProto,
        };
        let mut lab = crate::autonomy::tests::Lab::new(2);
        lab.pump(0, 2000);
        let peer = lab.nodes[1].id();
        lab.nodes[0].connect_mesh(peer).unwrap();
        lab.pump(2025, 8000);
        assert!(!lab.nodes[0].mesh_paths(peer, 8000).is_empty());
        let (IpAddr::V6(source), IpAddr::V6(destination)) =
            (node_ips(lab.nodes[0].id()).1, node_ips(peer).1)
        else {
            unreachable!()
        };
        let (tun, wire) = Tun::test_pair().unwrap();
        let mut bridge = Bridge::new(tun);
        lab.nodes[0].set_statistics_enabled(true);
        for (index, (protocol, proto)) in [
            (17, PacketProto::Udp),
            (6, PacketProto::Tcp),
            (58, PacketProto::Icmpv6),
        ]
        .into_iter()
        .enumerate()
        {
            let payload = match protocol {
                17 => udp_payload(1234, 443),
                6 => {
                    let mut p = vec![0; 20];
                    p[..2].copy_from_slice(&1234u16.to_be_bytes());
                    p[2..4].copy_from_slice(&443u16.to_be_bytes());
                    p[12] = 0x50;
                    p
                }
                _ => {
                    let mut p = vec![0; 8];
                    p[0] = 128;
                    p
                }
            };
            let mut packet = member_packet(false, protocol, &payload);
            packet[8..24].copy_from_slice(&source.octets());
            packet[24..40].copy_from_slice(&destination.octets());
            lab.nodes[0].set_local_packet_acl(vec![PacketFilterRule {
                rule: [1; 16],
                priority: 1,
                src: PacketAddrMatch::Any,
                dst: PacketAddrMatch::Any,
                proto,
                src_port_start: 0,
                src_port_end: 0,
                dst_port_start: 0,
                dst_port_end: 0,
                effect: Effect::Deny,
                valid_until: PERMANENT,
            }]);
            wire.send(&packet).unwrap();
            bridge.pump(&mut lab.nodes[0], 1008, 8000).unwrap();
            assert_eq!(
                lab.nodes[0].statistics_snapshot(1008, 8000).drops
                    [crate::telemetry::DropReason::PacketAclDenied as usize],
                index as u64 + 1
            );
            assert!(!lab.nodes[0].mesh_paths(peer, 8000).is_empty());
        }
        assert_eq!(bridge.stats.dropped, 3);
    }

    #[test]
    fn packet_acl_blocks_real_mesh_delivery_to_tun() {
        use crate::experiment::{WALL, path, pump, session, setup_hop};
        use bee_core::management::{
            Effect, PERMANENT, PacketAddrMatch, PacketFilterRule, PacketProto,
        };
        let mut nodes = (0..8)
            .map(|_| setup_hop(2, &[(0, 1)], false).unwrap())
            .find(|nodes| node_ips(nodes[0].id()).0 != node_ips(nodes[1].id()).0)
            .unwrap();
        session(&mut nodes, 0, 1, 0).unwrap();
        let path = path(&mut nodes, &[0, 1], 0).unwrap();
        let (IpAddr::V4(source), IpAddr::V4(destination)) =
            (node_ips(nodes[0].id()).0, node_ips(nodes[1].id()).0)
        else {
            unreachable!()
        };
        let mut packet = member_packet(true, 17, &udp_payload(1234, 443));
        packet[12..16].copy_from_slice(&source.octets());
        packet[16..20].copy_from_slice(&destination.octets());
        let (tun, wire) = Tun::test_pair().unwrap();
        let mut bridge = Bridge::new(tun);
        nodes[1].set_statistics_enabled(true);
        nodes[1].set_local_packet_acl(vec![PacketFilterRule {
            rule: [1; 16],
            priority: 1,
            src: PacketAddrMatch::Any,
            dst: PacketAddrMatch::Any,
            proto: PacketProto::Udp,
            src_port_start: 0,
            src_port_end: 0,
            dst_port_start: 443,
            dst_port_end: 443,
            effect: Effect::Deny,
            valid_until: PERMANENT,
        }]);
        nodes[0].send_packet(path, &packet, 8, None, 0).unwrap();
        pump(&mut nodes, 0).unwrap();
        bridge.pump(&mut nodes[1], WALL, 0).unwrap();
        assert_eq!(bridge.stats.writes, 0);
        assert_eq!(
            nodes[1].statistics_snapshot(WALL, 0).drops
                [crate::telemetry::DropReason::PacketAclDenied as usize],
            1
        );
        nodes[1].set_local_packet_acl(vec![]);
        nodes[0].send_packet(path, &packet, 8, None, 0).unwrap();
        pump(&mut nodes, 0).unwrap();
        bridge.pump(&mut nodes[1], WALL, 0).unwrap();
        assert_eq!(bridge.stats.writes, 1);
        let mut buffer = [0; 128];
        let received = wire.recv(&mut buffer).unwrap();
        assert_eq!(&buffer[..received], packet.as_slice());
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
        for (v4, protocols) in [
            (true, &[0, 58, 255][..]),
            (false, &[0, 1, 43, 44, 60, 255][..]),
        ] {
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
        for (index, value) in [
            (0, 0x46),
            (6, 0x20),
            (7, 1),
            (9, 17),
            (32, 0x40),
            (32, 0xf0),
        ] {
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
    fn node_and_service_prefixes_are_distinct_and_deterministic() {
        let (a, b) = node_ips([1; 32]);
        assert_eq!(a.to_string(), "172.29.1.1");
        assert!(b.to_string().starts_with("fd42:6:"));
        assert_ne!(a, IpAddr::V4(bee_core::service::registry::vip4(&[1; 16])));
    }
    fn entry(packet: Vec<u8>) -> Queued {
        Queued::new(
            [1; 32],
            tcp_flow(&self::packet()).unwrap(),
            Some([2; 16]),
            packet,
        )
    }
    #[test]
    fn only_pre_encryption_pacing_can_retain_a_packet_for_retry() {
        let pacing = Error::Io(std::io::Error::new(
            std::io::ErrorKind::WouldBlock,
            "AGGREGATE_PACING",
        ));
        assert!(Bridge::is_pacing(&pacing));
        assert!(!Bridge::is_pacing(&Error::Io(
            std::io::ErrorKind::WouldBlock.into()
        )));
        assert!(!Bridge::is_pacing(&Error::Io(std::io::Error::new(
            std::io::ErrorKind::WouldBlock,
            "STREAM_BACKPRESSURE"
        ))));
        assert!(!Bridge::is_pacing(&Error::Invalid(
            "OUTPUT_RESOURCE_LIMITED"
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
        let (local, _) = node_ips([1; 32]);
        let peer = [3; 32];
        let queued = Queued::new(peer, tcp_flow(&packet()).unwrap(), Some([9; 16]), packet());
        let local = &[local, node_ips([1; 32]).1];
        assert!(queued.live(Some([9; 16]), true, local, Some(peer), true, [4; 32]));
        assert!(!queued.live(Some([10; 16]), true, local, Some(peer), true, [4; 32]));
        assert!(!queued.live(Some([9; 16]), false, local, Some(peer), true, [4; 32]));
        assert!(!queued.live(Some([9; 16]), true, local, Some([5; 32]), true, [4; 32]));
        assert!(!queued.live(Some([9; 16]), true, local, Some(peer), false, [4; 32]));
        assert!(!queued.live(Some([9; 16]), true, local, Some(peer), true, peer));

        let mut queue = SendQueue::default();
        assert!(queue.push(queued));
        assert_eq!(queue.discard_stale(|_| false), 1);
        assert_eq!((queue.len(), queue.retained), (0, 0));
        let mut queue = SendQueue::default();
        let (local, _) = node_ips([1; 32]);
        let local = &[local, node_ips([1; 32]).1];
        assert!(queue.push(Queued::new(
            peer,
            tcp_flow(&packet()).unwrap(),
            Some([9; 16]),
            packet(),
        )));
        assert_eq!(
            queue.discard_stale(|queued| queued.live(
                Some([10; 16]),
                true,
                local,
                Some(peer),
                true,
                [4; 32],
            )),
            1
        );
        assert!(queue.pop_front().is_none());
        assert!(queue.push(Queued::new(
            peer,
            tcp_flow(&packet()).unwrap(),
            Some([9; 16]),
            packet(),
        )));
        assert_eq!(
            queue.discard_stale(|queued| queued.live(
                Some([9; 16]),
                false,
                local,
                Some(peer),
                true,
                [4; 32],
            )),
            1
        );
    }

    /// 固定 synthetic NodeID：前缀字节区分成员，末两字节控制派生 IPv4。
    fn synthetic_id(prefix: u8, ipv4: [u8; 2]) -> NodeId {
        let mut id = [prefix; 32];
        id[30..].copy_from_slice(&ipv4);
        id
    }

    /// 本机与另一成员派生出同一 IPv4 时，整个地址被拒绝，双方 IPv6 继续可用。
    #[test]
    fn an_own_derived_ipv4_collision_rejects_only_that_address() {
        let own = synthetic_id(0x10, [1, 1]);
        let peer = synthetic_id(0x21, [1, 1]);
        let derived = derived_addresses(own, [peer]);
        let shared: IpAddr = "172.29.1.1".parse().unwrap();
        let own_v6 = node_ips(own).1;
        let peer_v6 = node_ips(peer).1;
        assert_ne!(own_v6, peer_v6);
        // 冲突地址只记在短表里，不静默保留其中一方。
        assert_eq!(
            derived.conflicts,
            AddressConflicts::from([(shared, vec![own, peer])])
        );
        assert_eq!(derived.addresses.get(&shared), None);
        assert_eq!(derived.local, vec![own_v6]);
        assert_eq!(derived.addresses.get(&own_v6), Some(&own));
        assert_eq!(derived.addresses.get(&peer_v6), Some(&peer));
    }

    /// 三个以上成员声明同一 IPv4 时整体拒绝；声明者减少后仍是冲突，恢复唯一声明后才可用。
    #[test]
    fn more_claimants_are_rejected_until_only_one_remains() {
        let own = synthetic_id(0x10, [1, 1]);
        let own_ips = node_ips(own);
        let peers = [
            synthetic_id(0x31, [9, 9]),
            synthetic_id(0x42, [9, 9]),
            synthetic_id(0x53, [9, 9]),
        ];
        let shared: IpAddr = "172.29.9.9".parse().unwrap();
        let derived = derived_addresses(own, peers);
        assert_eq!(
            derived.conflicts,
            AddressConflicts::from([(shared, peers.to_vec())])
        );
        assert_eq!(derived.addresses.get(&shared), None);
        assert_eq!(derived.local, vec![own_ips.0, own_ips.1]);
        for peer in peers {
            assert_eq!(derived.addresses.get(&node_ips(peer).1), Some(&peer));
            assert_eq!(derived.addresses.get(&node_ips(peer).0), None);
        }
        // 减到两个声明者仍是冲突，不退回给任何存活方，也不影响本机自己的地址。
        let derived = derived_addresses(own, [peers[0], peers[1]]);
        assert_eq!(
            derived.conflicts.get(&shared),
            Some(&vec![peers[0], peers[1]])
        );
        assert_eq!(derived.addresses.get(&shared), None);
        assert_eq!(derived.local, vec![own_ips.0, own_ips.1]);
        // 只剩一个非本机声明者时，地址恢复为该唯一对端。
        let derived = derived_addresses(own, [peers[0]]);
        assert!(derived.conflicts.is_empty());
        assert_eq!(derived.addresses.get(&shared), Some(&peers[0]));
        assert_eq!(derived.local, vec![own_ips.0, own_ips.1]);
        let unrelated = synthetic_id(0x21, [5, 6]);
        let derived = derived_addresses(own, [unrelated]);
        assert!(derived.conflicts.is_empty());
        assert_eq!(
            derived.addresses.get(&node_ips(unrelated).0),
            Some(&unrelated)
        );
        assert_eq!(derived.local, vec![own_ips.0, own_ips.1]);
    }

    /// 投影只含本地事实，不新增线上字段；空表与带冲突表都直接是数组。
    #[test]
    fn conflicts_are_projected_as_a_plain_status_array() {
        assert_eq!(conflict_list(&AddressConflicts::new()), json!([]));
        let own = synthetic_id(0x10, [1, 1]);
        let peer = synthetic_id(0x21, [1, 1]);
        let conflicts = derived_addresses(own, [peer]).conflicts;
        assert_eq!(
            conflict_list(&conflicts),
            json!([{
                "address": "172.29.1.1",
                "nodes": [
                    crate::service::runtime::hex(&own),
                    crate::service::runtime::hex(&peer),
                ],
            }])
        );
    }

    fn forwarding(pairs: &[(IpAddr, NodeId)]) -> BTreeMap<IpAddr, NodeId> {
        pairs.iter().copied().collect()
    }

    /// 中间一次申请撤掉地址、最终申请恰好恢复它，也不能在确认前重新放行；确认后恢复完整图。
    #[test]
    fn pending_forward_keeps_shrinking_even_when_a_later_request_restores_the_address() {
        let own = synthetic_id(0x10, [1, 1]);
        let peer = synthetic_id(0x21, [5, 6]);
        let kept = node_ips(peer).0;
        let removed: IpAddr = "172.29.9.9".parse().unwrap();
        let full = forwarding(&[(node_ips(own).0, own), (kept, peer), (removed, peer)]);
        let mut forward = full.clone();
        // 第一次申请移除 removed，只保留原归属不变的地址。
        let kept_view = forwarding(&[(node_ips(own).0, own), (kept, peer)]);
        shrink_to_requested(&mut forward, &kept_view);
        assert_eq!(forward, kept_view);
        // 确认之前，即使后续申请恢复 removed，也不能重新放行。
        shrink_to_requested(&mut forward, &full);
        assert_eq!(forward, kept_view);
        // 同一地址的归属变了，也要停止转发。
        shrink_to_requested(&mut forward, &forwarding(&[(kept, own)]));
        assert!(forward.is_empty());
    }

    /// 同一派生 IPv4 的唯一归属从 A 换成 B（中间可暂时无归属）也要隔离，无关地址不受影响。
    #[test]
    fn a_unique_owner_change_is_quarantined_across_a_gap() {
        let own = synthetic_id(0x10, [1, 1]);
        // A、B 的 NodeID 不同（字节 0 不同），但派生 IPv4 相同。
        let a = synthetic_id(0x31, [9, 9]);
        let b = synthetic_id(0x42, [9, 9]);
        let unrelated = synthetic_id(0x53, [5, 6]);
        assert_ne!(a, b);
        assert_eq!(node_ips(a).0, node_ips(b).0);
        assert_ne!(node_ips(a).1, node_ips(b).1);
        let shared = node_ips(a).0;

        let mut last = BTreeMap::new();
        let mut quarantine = BTreeSet::new();
        // A 首次唯一持有：不算变更。
        let first = derived_addresses(own, [a]);
        quarantine.extend(note_reassignments(&mut last, &first.addresses));
        assert!(first.conflicts.is_empty());
        assert_eq!(first.addresses.get(&shared), Some(&a));
        assert!(quarantine.is_empty());

        // 暂时无归属：视图里没了，也仍在当前可用集合之外，但不丢历史。
        let gap = derived_addresses(own, []);
        assert_eq!(gap.addresses.get(&shared), None);
        assert!(note_reassignments(&mut last, &gap.addresses).is_empty());

        // B 接手同一个地址：即使从未同时看到 A 与 B，也进入隔离。
        let taken = derived_addresses(own, [b, unrelated]);
        let changed = note_reassignments(&mut last, &taken.addresses);
        assert_eq!(changed, BTreeSet::from([shared]));
        quarantine.extend(changed);
        assert!(taken.conflicts.is_empty());
        assert_eq!(taken.addresses.get(&shared), Some(&b));

        // 隔离只滤掉换手地址，无关对端与本机地址继续可用。
        let mut local = taken.local.clone();
        let mut map = taken.addresses.clone();
        without_quarantine(&mut local, &mut map, &quarantine);
        assert_eq!(map.get(&shared), None);
        assert_eq!(map.get(&node_ips(unrelated).0), Some(&unrelated));
        assert_eq!(map.get(&node_ips(own).0), Some(&own));
        assert!(local.contains(&node_ips(own).0));

        // 无冲突且读空后可解除，与原有条件一致。
        release_quarantine(&mut quarantine, &taken.conflicts, true, true);
        assert!(quarantine.is_empty());

        // 再次变回 A 也是变更；同 owner 重复确认不算。
        assert_eq!(
            note_reassignments(&mut last, &derived_addresses(own, [a]).addresses),
            BTreeSet::from([shared])
        );
        assert!(note_reassignments(&mut last, &derived_addresses(own, [a]).addresses).is_empty());
    }

    /// 解冲突后、TUN 读空之前，旧包仍被丢弃；读空且无未确认视图后才放行。
    #[test]
    fn a_resolved_address_stays_quarantined_until_the_tun_is_empty() {
        let own = synthetic_id(0x10, [1, 1]);
        let peer = synthetic_id(0x21, [1, 1]);
        let shared: IpAddr = "172.29.1.1".parse().unwrap();
        let conflicting = derived_addresses(own, [peer]).conflicts;
        assert_eq!(conflicting.get(&shared), Some(&vec![own, peer]));
        let resolved = derived_addresses(own, [synthetic_id(0x32, [9, 9])]);
        assert!(resolved.conflicts.is_empty());
        let mut quarantine = BTreeSet::new();
        // 队列暂空不能提前遗忘仍在冲突的地址。
        note_conflicts(&mut quarantine, &conflicting);
        release_quarantine(&mut quarantine, &conflicting, true, true);
        assert_eq!(quarantine, BTreeSet::from([shared]));
        // 不再歧义，但还没读到空：继续隔离。
        release_quarantine(&mut quarantine, &resolved.conflicts, true, false);
        assert_eq!(quarantine, BTreeSet::from([shared]));
        // 宿主非受管仍待确认时，即使读到空也不解除。
        release_quarantine(&mut quarantine, &resolved.conflicts, false, true);
        assert_eq!(quarantine, BTreeSet::from([shared]));
        // 读到空且无未确认视图：解除。
        release_quarantine(&mut quarantine, &resolved.conflicts, true, true);
        assert!(quarantine.is_empty());
        // 隔离地址从本轮图上滤除，两个方向都不再匹配。
        note_conflicts(&mut quarantine, &conflicting);
        let mut local = vec![shared, node_ips(own).1];
        let mut map = forwarding(&[(shared, peer), (node_ips(peer).1, peer)]);
        without_quarantine(&mut local, &mut map, &quarantine);
        assert_eq!(local, vec![node_ips(own).1]);
        assert_eq!(map, forwarding(&[(node_ips(peer).1, peer)]));
    }
}
