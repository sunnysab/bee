//! Peering 关系与隐私路径的公共路径控制适配：ReadyPath、真实探测与指标。
//!
//! 选择器复用 `bee_path::manager::Manager`；本模块只维护受会话/授权约束的路径元数据、
//! 探测待处理表和由探测结果得到的时延、丢包与可承载 MTU，不自行决定授权。

use crate::Node;
use bee_core::{
    EpochId, Error, NodeId, PathId, Result, RpcFailure,
    peering::{
        authorization::PeeringRelationId,
        relation_link::{RELATION_PROBE_MAX_PACKET, RelationProbe},
    },
    transport::TransportKind,
};
use bee_path::manager::{FlowKey, REASON_STICKY, ReadyPath, Selected};
use std::{
    collections::BTreeMap,
    net::{IpAddr, SocketAddr},
};

const PROBE_INTERVAL_MS: u64 = 1_000;
const PROBE_TIMEOUT_MS: u64 = 3_000;
const PROBE_SMALL_PACKET: u16 = 128;
const PROBE_MISS_LIMIT: u8 = 3;
const PROBE_RTT_ALPHA_DENOMINATOR: u32 = 4;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum PathKind {
    Direct,
    PrivacyRelay,
    Forwarded,
    Relayed,
}

impl PathKind {
    fn tag(self) -> u8 {
        match self {
            Self::Direct => 0,
            Self::PrivacyRelay => 1,
            Self::Forwarded => 2,
            Self::Relayed => 3,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct PathMeta {
    pub relation: PeeringRelationId,
    pub peer: NodeId,
    pub via: NodeId,
    pub kind: PathKind,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct PathMetrics {
    pub rtt_us: Option<u32>,
    pub loss_ppm: Option<u32>,
    pub mtu: Option<u16>,
    pub probes_sent: u64,
    pub probes_recv: u64,
    pub probes_lost: u64,
    pub bytes_sent: u64,
    pub bytes_recv: u64,
    last_probe_ms: u64,
    probe_cycle: u64,
}

struct PathEntry {
    meta: PathMeta,
    metrics: PathMetrics,
    wall_expires: u64,
    monotonic_expires: u64,
    next_mtu_probe_seq: u64,
    applied_mtu_probe_seq: u64,
    // 只用最新的有序结果判断连续超时，迟到的旧回复不能复活已失效路径。
    health_nonce: u64,
    missed: u8,
    first_ack: Option<u64>,
    stable: bool,
    underlay: Option<(usize, SocketAddr)>,
}

struct PendingProbe {
    path: PathId,
    sent_ms: u64,
    /// 本机实际发出、经出口限额收缩后的探测载荷大小。
    packet_size: u16,
    /// 该探测是否为完整 MTU 探测；普通小心跳不得降低 MTU。
    mtu_probe: bool,
    /// 发出时的 MTU 探测代次；仅比已应用代次更新的超时内回复可更新 MTU。
    mtu_probe_seq: u64,
}

#[derive(Default)]
pub(crate) struct PeeringPaths {
    entries: BTreeMap<PathId, PathEntry>,
    pending: BTreeMap<u64, PendingProbe>,
    next_nonce: u64,
}

impl PeeringPaths {
    fn prune_expired_probes(&mut self, now: u64) {
        let expired = self
            .pending
            .iter()
            .filter(|(_, pending)| now.saturating_sub(pending.sent_ms) >= PROBE_TIMEOUT_MS)
            .map(|(nonce, _)| *nonce)
            .collect::<Vec<_>>();
        for nonce in expired {
            let Some(pending) = self.pending.remove(&nonce) else {
                continue;
            };
            if let Some(entry) = self.entries.get_mut(&pending.path) {
                note_probe_lost(entry, nonce);
            }
        }
    }

    fn next_nonce(&mut self) -> u64 {
        loop {
            self.next_nonce = self.next_nonce.wrapping_add(1);
            if self.next_nonce != 0 && !self.pending.contains_key(&self.next_nonce) {
                return self.next_nonce;
            }
        }
    }

    fn note_probe_sent(&mut self, path: PathId, now: u64, mtu_probe: bool) -> u64 {
        let Some(entry) = self.entries.get_mut(&path) else {
            return 0;
        };
        entry.metrics.probes_sent = entry.metrics.probes_sent.saturating_add(1);
        entry.metrics.last_probe_ms = now;
        entry.metrics.probe_cycle = entry.metrics.probe_cycle.saturating_add(1);
        if mtu_probe {
            entry.next_mtu_probe_seq = entry.next_mtu_probe_seq.saturating_add(1);
            entry.next_mtu_probe_seq
        } else {
            0
        }
    }

    fn probe_response(
        &mut self,
        relation: PeeringRelationId,
        peer: NodeId,
        kind: PathKind,
        nonce: u64,
        packet_size: u16,
        now: u64,
    ) -> bool {
        let Some(pending) = self.pending.get(&nonce).map(|pending| {
            (
                pending.path,
                pending.sent_ms,
                pending.packet_size,
                pending.mtu_probe,
                pending.mtu_probe_seq,
            )
        }) else {
            return false;
        };
        let (path, sent_ms, pending_size, mtu_probe, mtu_probe_seq) = pending;
        if now.saturating_sub(sent_ms) >= PROBE_TIMEOUT_MS {
            self.pending.remove(&nonce);
            if let Some(entry) = self.entries.get_mut(&path) {
                note_probe_lost(entry, nonce);
            }
            return false;
        }
        let Some(entry) = self.entries.get_mut(&path) else {
            self.pending.remove(&nonce);
            return false;
        };
        if entry.meta.relation != relation || entry.meta.peer != peer || entry.meta.kind != kind {
            return false;
        }
        self.pending.remove(&nonce);
        if nonce > entry.health_nonce {
            entry.health_nonce = nonce;
            entry.missed = 0;
            let first = *entry.first_ack.get_or_insert(now);
            entry.stable = now.saturating_sub(first) >= PROBE_TIMEOUT_MS;
        }
        let sample = now.saturating_sub(sent_ms).saturating_mul(1_000);
        let sample = u32::try_from(sample).unwrap_or(u32::MAX);
        entry.metrics.rtt_us = Some(match entry.metrics.rtt_us {
            Some(current) => {
                let weighted = u64::from(current)
                    .saturating_mul(u64::from(PROBE_RTT_ALPHA_DENOMINATOR - 1))
                    .saturating_add(u64::from(sample));
                u32::try_from(weighted / u64::from(PROBE_RTT_ALPHA_DENOMINATOR)).unwrap_or(u32::MAX)
            }
            None => sample,
        });
        entry.metrics.probes_recv = entry.metrics.probes_recv.saturating_add(1);
        entry.metrics.loss_ppm = loss_ppm(entry.metrics.probes_recv, entry.metrics.probes_lost);
        if mtu_probe && mtu_probe_seq > entry.applied_mtu_probe_seq {
            let size = packet_size.min(pending_size);
            entry.metrics.mtu = Some(size);
            entry.applied_mtu_probe_seq = mtu_probe_seq;
        }
        true
    }

    pub(crate) fn meta(&self, path: PathId) -> Option<PathMeta> {
        self.entries.get(&path).map(|entry| entry.meta)
    }

    #[cfg(test)]
    pub(crate) fn metrics(&self, path: PathId) -> Option<PathMetrics> {
        self.entries.get(&path).map(|entry| entry.metrics)
    }
}

fn note_probe_lost(entry: &mut PathEntry, nonce: u64) {
    if nonce > entry.health_nonce {
        entry.health_nonce = nonce;
        entry.missed = entry.missed.saturating_add(1);
        if entry.missed >= PROBE_MISS_LIMIT {
            entry.first_ack = None;
            entry.stable = false;
        }
    }
    entry.metrics.probes_lost = entry.metrics.probes_lost.saturating_add(1);
    entry.metrics.loss_ppm = loss_ppm(entry.metrics.probes_recv, entry.metrics.probes_lost);
}

fn loss_ppm(received: u64, lost: u64) -> Option<u32> {
    let total = received.saturating_add(lost);
    if total == 0 {
        return None;
    }
    Some(((lost.saturating_mul(1_000_000)) / total).min(1_000_000) as u32)
}

fn digest128(parts: &[&[u8]]) -> [u8; 16] {
    const OFFSETS: [u64; 2] = [0xcbf2_9ce4_8422_2325, 0x8422_2325_cbf2_9ce4];
    const PRIMES: [u64; 2] = [0x0000_0100_0000_01b3, 0x0000_0100_0000_01d5];
    let mut state = OFFSETS;
    for part in parts {
        for byte in *part {
            for index in 0..2 {
                state[index] ^= u64::from(*byte);
                state[index] = state[index].wrapping_mul(PRIMES[index]);
            }
        }
    }
    let mut out = [0u8; 16];
    out[..8].copy_from_slice(&state[0].to_be_bytes());
    out[8..].copy_from_slice(&state[1].to_be_bytes());
    if out == [0; 16] {
        out[15] = 1;
    }
    out
}

fn path_id(relation: PeeringRelationId, peer: NodeId, via: NodeId, kind: PathKind) -> PathId {
    digest128(&[b"bee-peering-path-v1\0", &relation.bytes(), &peer, &via, &[kind.tag()]])
}

fn epoch_id(relation: PeeringRelationId, generation: u64) -> EpochId {
    digest128(&[
        b"bee-peering-path-epoch-v1\0",
        &relation.bytes(),
        &generation.to_be_bytes(),
    ])
}

impl Node {
    fn peering_path_epoch(&self, relation: PeeringRelationId, wall: u64) -> Option<(EpochId, u64)> {
        let state = self.management_state()?;
        let entry = state
            .peering_relation(&relation.bytes())
            .filter(|entry| entry.relation.active_at(wall))?;
        Some((epoch_id(relation, entry.relation.generation), entry.relation.generation))
    }

    #[allow(clippy::too_many_arguments)]
    fn peering_path_register(
        &mut self,
        path: PathId,
        peer: NodeId,
        via: NodeId,
        epoch: EpochId,
        socket: usize,
        address: Option<SocketAddr>,
        expires_wall: u64,
        priority: u64,
        wall: u64,
        now: u64,
    ) {
        let Some(network) = self.management_state().map(|state| state.network()) else {
            return;
        };
        let remaining_ms = expires_wall.saturating_sub(wall).saturating_mul(1_000);
        if remaining_ms == 0 {
            return;
        }
        let Some(entry) = self.peering.paths.entries.get_mut(&path) else {
            return;
        };
        let underlay = address.map(|address| (socket, address));
        if entry.underlay != underlay {
            entry.underlay = underlay;
            entry.first_ack = None;
            entry.stable = false;
            entry.missed = 0;
            entry.metrics.rtt_us = None;
            entry.metrics.mtu = None;
            entry.wall_expires = 0;
            entry.monotonic_expires = 0;
            self.peering.paths.pending.retain(|_, probe| probe.path != path);
        }
        if entry.missed >= PROBE_MISS_LIMIT {
            self.peering_path_withdraw(path);
            return;
        }
        // 新直连先作为备用；加密探测应答跨过一个完整超时窗口后才能优先于已可用的转送路径。
        let priority = if entry.meta.kind == PathKind::Direct && !entry.stable {
            2
        } else {
            priority
        };
        let requested = now.saturating_add(remaining_ms);
        let expires_at = if entry.monotonic_expires != 0 && expires_wall <= entry.wall_expires {
            entry.monotonic_expires
        } else {
            entry.monotonic_expires.max(requested)
        };
        entry.wall_expires = entry.wall_expires.max(expires_wall);
        entry.monotonic_expires = expires_at;
        let metrics = entry.metrics;
        let kind = if address.is_some_and(|address| address.is_ipv6()) {
            TransportKind::Udp6
        } else {
            TransportKind::Udp4
        };
        let view = ReadyPath {
            path,
            peer,
            epoch,
            network,
            transport: if address.is_some() { socket as u64 + 1 } else { 1 },
            kind,
            next_hop: via,
            validated_at: now,
            expires_at,
            rtt_us: metrics.rtt_us,
            loss_ppm: metrics.loss_ppm,
        };
        if let Some(enrollment) = self.enrollment.as_mut() {
            let _ = enrollment
                .controller
                .peering_path_register(view, metrics.mtu, priority, now);
        }
    }

    fn peering_path_withdraw(&mut self, path: PathId) {
        if let Some(enrollment) = self.enrollment.as_mut() {
            enrollment.controller.peering_path_withdraw(path);
        }
    }

    /// 同步一个关系的直接关系会话与隐私成员会话到公共路径控制器，并按当前会话清理失效路径。
    pub(crate) fn peering_paths_sync(&mut self, relation: PeeringRelationId, wall: u64, now: u64) -> Result<()> {
        self.peering.paths.prune_expired_probes(now);
        let Some((epoch, _generation)) = self.peering_path_epoch(relation, wall) else {
            self.peering_paths_withdraw_relation(relation);
            return Ok(());
        };
        let mut sessions = Vec::new();
        for (peer, socket, address, expires) in self
            .peering
            .enforcement
            .relation_wire
            .session_descriptors(relation, wall)
        {
            sessions.push((PathKind::Direct, peer, peer, socket, Some(address), expires));
        }
        for (peer, socket, address, expires) in self
            .peering
            .enforcement
            .privacy_member
            .session_descriptors(relation, wall)
        {
            sessions.push((PathKind::PrivacyRelay, peer, peer, socket, Some(address), expires));
        }
        for (peer, gateway, expires) in self
            .peering
            .enforcement
            .relation_wire
            .relayed_session_descriptors(relation, wall)
        {
            sessions.push((PathKind::Relayed, peer, gateway, 0, None, expires));
        }
        let mut forward_routes = BTreeMap::new();
        for (peer, forwarder, expires) in self
            .peering
            .enforcement
            .relation_wire
            .forward_routes_for_relation(relation, wall)
        {
            forward_routes.insert(peer, forwarder);
            sessions.push((PathKind::Forwarded, peer, forwarder, 0, None, expires));
        }
        let current = sessions
            .iter()
            .map(|(kind, peer, via, _, _, _)| path_id(relation, *peer, *via, *kind))
            .collect::<Vec<_>>();
        let stale = self
            .peering
            .paths
            .entries
            .iter()
            .filter(|(path, entry)| {
                let route_conflict = entry.meta.relation == relation
                    && entry.meta.kind == PathKind::Forwarded
                    && forward_routes
                        .get(&entry.meta.peer)
                        .is_some_and(|forwarder| *forwarder != entry.meta.via);
                route_conflict
                    || entry.meta.relation == relation
                        && !current.contains(path)
                        && !(entry.meta.kind == PathKind::Forwarded
                            && entry.meta.via != entry.meta.peer
                            && !forward_routes.contains_key(&entry.meta.peer)
                            && entry.wall_expires > wall
                            && entry.monotonic_expires > now)
            })
            .map(|(path, _)| *path)
            .collect::<Vec<_>>();
        for path in stale {
            self.peering.paths.entries.remove(&path);
            self.peering.paths.pending.retain(|_, pending| pending.path != path);
            self.peering_path_withdraw(path);
        }
        for (kind, peer, via, socket, address, expires) in sessions {
            if expires <= wall {
                continue;
            }
            let path = path_id(relation, peer, via, kind);
            let meta = PathMeta {
                relation,
                peer,
                via,
                kind,
            };
            let entry = self.peering.paths.entries.entry(path).or_insert_with(|| PathEntry {
                meta,
                metrics: PathMetrics::default(),
                wall_expires: 0,
                monotonic_expires: 0,
                next_mtu_probe_seq: 0,
                applied_mtu_probe_seq: 0,
                health_nonce: 0,
                missed: 0,
                first_ack: None,
                stable: false,
                underlay: None,
            });
            if entry.meta != meta {
                continue;
            }
            self.peering_path_register(
                path,
                peer,
                via,
                epoch,
                socket,
                address,
                expires,
                u64::from(matches!(kind, PathKind::Forwarded | PathKind::Relayed)),
                wall,
                now,
            );
        }
        Ok(())
    }

    fn peering_paths_register_local_forwarders(
        &mut self,
        relation: PeeringRelationId,
        peer: NodeId,
        wall: u64,
        now: u64,
    ) {
        if self.peering_forward_route(relation, peer, wall).is_some() {
            return;
        }
        let Some((epoch, expires)) = self.peering_path_epoch(relation, wall).map(|(epoch, _)| {
            let expires = self
                .management_state()
                .and_then(|state| state.peering_relation(&relation.bytes()))
                .map_or(wall.saturating_add(60), |entry| entry.relation.expires);
            (epoch, expires.min(wall.saturating_add(60)))
        }) else {
            return;
        };
        let candidates = self
            .management_state()
            .map(|state| {
                state
                    .configured_members()
                    .into_iter()
                    .filter(|member| {
                        member.node != self.id() && member.node != peer && member.expires > wall && member.data
                    })
                    .map(|member| member.node)
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();
        let mut registered = 0usize;
        for candidate in candidates {
            if registered >= 4 {
                break;
            }
            let advertised = self.enrollment.as_ref().is_some_and(|enrollment| {
                enrollment
                    .autonomy
                    .topology
                    .node_features(&candidate, wall, now)
                    .is_some_and(|flags| flags & crate::peering::FORWARD_FEATURE != 0)
            });
            if !advertised || !self.mesh_path_ready(candidate, now) {
                continue;
            }
            let path = path_id(relation, peer, candidate, PathKind::Forwarded);
            let meta = PathMeta {
                relation,
                peer,
                via: candidate,
                kind: PathKind::Forwarded,
            };
            let entry = self.peering.paths.entries.entry(path).or_insert_with(|| PathEntry {
                meta,
                metrics: PathMetrics::default(),
                wall_expires: 0,
                monotonic_expires: 0,
                next_mtu_probe_seq: 0,
                applied_mtu_probe_seq: 0,
                health_nonce: 0,
                missed: 0,
                first_ack: None,
                stable: false,
                underlay: None,
            });
            if entry.meta != meta {
                continue;
            }
            self.peering_path_register(path, peer, candidate, epoch, 0, None, expires, 1, wall, now);
            registered += 1;
        }
    }

    fn peering_paths_withdraw_relation(&mut self, relation: PeeringRelationId) {
        let paths = self
            .peering
            .paths
            .entries
            .iter()
            .filter(|(_, entry)| entry.meta.relation == relation)
            .map(|(path, _)| *path)
            .collect::<Vec<_>>();
        for path in paths {
            self.peering.paths.entries.remove(&path);
            self.peering.paths.pending.retain(|_, pending| pending.path != path);
            self.peering_path_withdraw(path);
        }
    }

    /// 当前节点 TUN 出口所需的完整非分片封装开销。
    /// 没有活动关系时保持普通 Mesh 预算；任何活动关系启用关系封装；若隐私中继可被借用
    /// 或已有隐私成员会话，则按隐私中继完整开销计算，避免首个业务连接握手后才降低 MTU。
    pub(crate) fn peering_tun_overhead(&self, wall: u64) -> usize {
        let Some(state) = self.management_state() else {
            return bee_core::packetizer::MESH_DATA_OVERHEAD;
        };
        let mut relation_active = false;
        let mut privacy_relay = !self.peering.enforcement.privacy_member.active_sockets(wall).is_empty();
        for entry in state.peering_relations() {
            if !entry.relation.active_at(wall) {
                continue;
            }
            let Ok(relation) = entry.relation.id(state.network(), state.root()) else {
                continue;
            };
            relation_active = true;
            privacy_relay |= self.privacy_relay_borrow_configured(relation, wall);
        }
        if privacy_relay {
            bee_core::packetizer::PRIVACY_RELAY_INNER_OVERHEAD
        } else if relation_active {
            bee_core::packetizer::RELATION_TRANSPORT_OVERHEAD
        } else {
            bee_core::packetizer::MESH_DATA_OVERHEAD
        }
    }

    /// 关系明文在本地已知出口上的最大长度；未知出口沿用当前 TUN MTU。
    pub(crate) fn peering_relation_plaintext_limit(&self) -> usize {
        self.transports
            .udp_frame_limit_min()
            .map_or(self.transports.tun_mtu, |frame| {
                frame.saturating_sub(bee_core::packetizer::RELATION_TRANSPORT_OVERHEAD)
            })
    }

    /// 按实际 socket 的本地出口帧预算与封装开销收缩探测载荷。
    pub(crate) fn peering_probe_packet_size(&self, socket: usize, overhead: usize, requested: u16) -> u16 {
        clamp_probe_packet_size(
            self.transports.tun_mtu,
            self.transports.udp_frame_limit(socket),
            overhead,
            requested,
        )
    }

    /// 非分片关系/隐私帧必须在确认的本地出口预算内，避免进入内核后才因超限失败或排队。
    pub(crate) fn peering_wire_frame_fits(&self, socket: usize, payload: usize, overhead: usize) -> Result<()> {
        if let Some(frame_limit) = self.transports.udp_frame_limit(socket)
            && payload.saturating_add(overhead) > frame_limit
        {
            return Err(Error::Transport(bee_core::TransportError::PathMtuExceeded));
        }
        Ok(())
    }

    /// 由公共路径控制器为当前业务流选择关系/隐私路径；只提交已注册且有有效会话的路径。
    pub(crate) fn peering_path_select(
        &mut self,
        destination: IpAddr,
        flow: FlowKey,
        packet_bytes: usize,
        wall: u64,
        now: u64,
    ) -> Result<Option<(Selected, PathMeta)>> {
        let mut targets = Vec::new();
        if let Some((relation, peer)) = self.peering_relation_destination(destination, wall) {
            targets.push((relation, peer, true));
        }
        if let Some((relation, peer)) = self.privacy_relay_member_destination(destination, wall)
            && !targets
                .iter()
                .any(|(entry, peer_entry, _)| *entry == relation && *peer_entry == peer)
        {
            targets.push((relation, peer, false));
        }
        let mut mtu_exceeded = false;
        let mut pinned_missing = false;
        for (relation, peer, allow_forwarders) in targets {
            self.peering_paths_sync(relation, wall, now)?;
            let pinned_gateway = self.peering_relation_relay_flow_gateway(relation, &flow, wall);
            if allow_forwarders {
                self.peering_paths_register_local_forwarders(relation, peer, wall, now);
            }
            let Some((epoch, _)) = self.peering_path_epoch(relation, wall) else {
                continue;
            };
            if let Some(gateway) = pinned_gateway {
                let path = path_id(relation, peer, gateway, PathKind::Relayed);
                if let Some(entry) = self.peering.paths.entries.get(&path)
                    && entry.meta.kind == PathKind::Relayed
                    && entry.meta.via == gateway
                    && entry.missed < PROBE_MISS_LIMIT
                    && entry.wall_expires > wall
                    && entry.monotonic_expires > now
                {
                    if let Some(mtu) = entry.metrics.mtu
                        && packet_bytes > usize::from(mtu)
                    {
                        return Err(Error::Transport(bee_core::TransportError::PathMtuExceeded));
                    }
                    return Ok(Some((
                        Selected {
                            path,
                            peer,
                            epoch,
                            transport: 1,
                            kind: TransportKind::Udp4,
                            next_hop: gateway,
                            reason: REASON_STICKY,
                        },
                        entry.meta,
                    )));
                }
                pinned_missing = true;
                continue;
            }
            let selected = self.enrollment.as_mut().and_then(|enrollment| {
                match enrollment
                    .controller
                    .peering_path_select(peer, flow, epoch, packet_bytes, now)
                {
                    Ok(selected) => Some(selected),
                    Err(Error::Transport(bee_core::TransportError::PathMtuExceeded)) => {
                        mtu_exceeded = true;
                        None
                    }
                    Err(_) => None,
                }
            });
            let Some(selected) = selected else {
                continue;
            };
            let Some(meta) = self.peering.paths.meta(selected.path) else {
                continue;
            };
            if meta.kind == PathKind::Forwarded
                && self
                    .peering_forward_route(relation, peer, wall)
                    .is_some_and(|forwarder| forwarder != meta.via)
            {
                continue;
            }
            if meta.kind == PathKind::Relayed
                && self
                    .peering_relation_relay_session(relation, peer, wall)
                    .is_none_or(|(gateway, _)| gateway != meta.via)
            {
                continue;
            }
            if meta.relation == relation && meta.peer == peer {
                return Ok(Some((selected, meta)));
            }
        }
        if mtu_exceeded {
            return Err(Error::Transport(bee_core::TransportError::PathMtuExceeded));
        }
        if pinned_missing {
            return Err(Error::Rpc(RpcFailure::PeeringNotReady));
        }
        Ok(None)
    }

    /// 已注册且有期限的路径、其中经转发者到达的路径及本机已发业务字节数。
    pub(crate) fn peering_target_paths(&self, relation: PeeringRelationId, peer: NodeId, wall: u64, now: u64) -> u64 {
        self.peering
            .paths
            .entries
            .values()
            .filter(|entry| {
                entry.meta.relation == relation
                    && entry.meta.peer == peer
                    && entry.meta.kind != PathKind::PrivacyRelay
                    && entry.missed < PROBE_MISS_LIMIT
                    && entry.wall_expires > wall
                    && entry.monotonic_expires > now
            })
            .count() as u64
    }

    pub(crate) fn peering_relation_path_status(
        &self,
        relation: PeeringRelationId,
        wall: u64,
        now: u64,
    ) -> (u64, u64, u64) {
        let mut ready = 0u64;
        let mut forwarded = 0u64;
        let mut sent = 0u64;
        for entry in self
            .peering
            .paths
            .entries
            .values()
            .filter(|entry| entry.meta.relation == relation)
        {
            if entry.missed < PROBE_MISS_LIMIT && entry.wall_expires > wall && entry.monotonic_expires > now {
                ready = ready.saturating_add(1);
                if matches!(entry.meta.kind, PathKind::Forwarded | PathKind::Relayed) {
                    forwarded = forwarded.saturating_add(1);
                }
                sent = sent.saturating_add(entry.metrics.bytes_sent);
            }
        }
        (ready, forwarded, sent)
    }

    pub(crate) fn peering_path_note_bytes(&mut self, path: PathId, bytes: usize, sent: bool, now: u64) {
        if let Some(entry) = self.peering.paths.entries.get_mut(&path) {
            if sent {
                entry.metrics.bytes_sent = entry.metrics.bytes_sent.saturating_add(bytes as u64);
            } else {
                entry.metrics.bytes_recv = entry.metrics.bytes_recv.saturating_add(bytes as u64);
            }
        }
        if sent && let Some(enrollment) = self.enrollment.as_mut() {
            enrollment.controller.peering_path_note_bytes(path, bytes, now);
        }
    }

    pub(super) fn peering_direct_failed(&mut self, relation: PeeringRelationId, peer: NodeId, now: u64) {
        self.peering_path_invalidate(path_id(relation, peer, peer, PathKind::Direct), now);
    }

    pub(super) fn peering_direct_unhealthy(&self, relation: PeeringRelationId, peer: NodeId) -> bool {
        self.peering
            .paths
            .entries
            .get(&path_id(relation, peer, peer, PathKind::Direct))
            .is_some_and(|entry| entry.missed >= PROBE_MISS_LIMIT)
    }

    pub(crate) fn peering_path_invalidate(&mut self, path: PathId, now: u64) {
        if let Some(entry) = self.peering.paths.entries.get_mut(&path)
            && entry.meta.kind != PathKind::Forwarded
        {
            entry.missed = PROBE_MISS_LIMIT;
            entry.first_ack = None;
            entry.stable = false;
            entry.health_nonce = self.peering.paths.next_nonce;
            entry.metrics.last_probe_ms = now;
        }
        if let Some(enrollment) = self.enrollment.as_mut() {
            enrollment.controller.peering_path_invalidate(path, now);
        }
    }

    /// 周期发送加密探测：时延/丢包用于比较；超时内且代次较新的 MTU 探测可按实际发送与
    /// 对侧回包的较小值更新可承载上限（允许下降或提升），普通小心跳绝不降低 MTU，
    /// 迟到或过期回复不能覆盖已有新值。
    pub(crate) fn peering_paths_tick(&mut self, relation: PeeringRelationId, wall: u64, now: u64) -> Result<()> {
        self.peering_paths_sync(relation, wall, now)?;
        let candidates = self
            .peering
            .paths
            .entries
            .iter()
            .filter(|(_, entry)| entry.meta.relation == relation)
            .map(|(path, entry)| (*path, entry.meta, entry.metrics))
            .collect::<Vec<_>>();
        for (path, meta, metrics) in candidates {
            if now.saturating_sub(metrics.last_probe_ms) < PROBE_INTERVAL_MS {
                continue;
            }
            let mtu_probe = metrics.probe_cycle % 5 == 0 || (metrics.mtu.is_none() && metrics.probes_lost == 0);
            let packet_size = if mtu_probe {
                u16::try_from(self.transports.tun_mtu.clamp(
                    usize::from(PROBE_SMALL_PACKET),
                    bee_core::peering::relation_link::RELATION_PROBE_MAX_PACKET,
                ))
                .unwrap_or(PROBE_SMALL_PACKET)
            } else {
                PROBE_SMALL_PACKET
            };
            let nonce = self.peering.paths.next_nonce();
            let sent = match meta.kind {
                PathKind::Direct => {
                    self.peering_relation_send_probe(meta.relation, meta.peer, nonce, packet_size, wall)
                }
                PathKind::PrivacyRelay => {
                    self.privacy_member_send_probe(meta.relation, meta.peer, nonce, packet_size, wall, now)
                }
                PathKind::Forwarded => Ok(None),
                PathKind::Relayed => self.peering_relation_relay_send_probe(
                    meta.relation,
                    meta.peer,
                    meta.via,
                    nonce,
                    packet_size,
                    wall,
                    now,
                ),
            };
            match sent {
                Ok(Some(actual_size)) => {
                    let mtu_probe_seq = self.peering.paths.note_probe_sent(path, now, mtu_probe);
                    self.peering.paths.pending.insert(
                        nonce,
                        PendingProbe {
                            path,
                            sent_ms: now,
                            packet_size: actual_size,
                            mtu_probe,
                            mtu_probe_seq,
                        },
                    );
                }
                Ok(None) => {}
                Err(Error::Rpc(RpcFailure::PeeringNotReady)) => {}
                Err(_) => self.peering_path_invalidate(path, now),
            }
        }
        Ok(())
    }

    pub(crate) fn peering_path_probe_response(
        &mut self,
        relation: PeeringRelationId,
        peer: NodeId,
        kind: PathKind,
        nonce: u64,
        packet_size: u16,
        now: u64,
    ) -> bool {
        self.peering
            .paths
            .probe_response(relation, peer, kind, nonce, packet_size, now)
    }

    #[cfg(test)]
    pub(crate) fn peering_path_metrics(
        &self,
        relation: PeeringRelationId,
        peer: NodeId,
        kind: PathKind,
    ) -> Option<PathMetrics> {
        self.peering.paths.metrics(path_id(relation, peer, peer, kind))
    }
}

/// 将探测载荷收缩到真实本地出口帧预算、当前 TUN MTU 与封装开销之内。
/// 出口未知时以 TUN MTU 为准，避免虚构更小或更大的链路预算。
pub(crate) fn clamp_probe_packet_size(
    tun_mtu: usize,
    frame_limit: Option<usize>,
    overhead: usize,
    requested: u16,
) -> u16 {
    let link_limit = frame_limit.map_or(tun_mtu, |frame| frame.saturating_sub(overhead));
    let limit = tun_mtu.min(link_limit).min(RELATION_PROBE_MAX_PACKET);
    requested.min(u16::try_from(limit).unwrap_or(u16::MAX))
}

pub(crate) fn probe_request(nonce: u64, packet_size: u16) -> Result<Vec<u8>> {
    RelationProbe::request(nonce, packet_size)?.encode()
}

pub(crate) fn probe_response(nonce: u64, packet_size: u16) -> Result<Vec<u8>> {
    RelationProbe::response(nonce, packet_size)?.encode()
}
