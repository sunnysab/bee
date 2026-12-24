//! Peering 关系与隐私路径的公共路径控制适配：ReadyPath、真实探测与指标。
//!
//! 选择器复用 `bee_path::manager::Manager`；本模块只维护受会话/授权约束的路径元数据、
//! 探测待处理表和由探测结果得到的时延、丢包与可承载 MTU，不自行决定授权。

use crate::Node;
use bee_core::{
    EpochId, Error, NodeId, PathId, Result, RpcFailure,
    peering::{
        authorization::PeeringRelationId,
        relation_link::{RELATION_PROBE_MAX_PACKET, RELATION_TRANSPORT_OVERHEAD, RelationProbe},
    },
    transport::TransportKind,
};
use bee_path::manager::{FlowKey, ReadyPath, Selected};
use std::{
    collections::BTreeMap,
    net::{IpAddr, SocketAddr},
};

const PROBE_INTERVAL_MS: u64 = 1_000;
const PROBE_TIMEOUT_MS: u64 = 3_000;
const PROBE_SMALL_PACKET: u16 = 128;
const PROBE_RTT_ALPHA_DENOMINATOR: u32 = 4;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum PathKind {
    Direct,
    PrivacyRelay,
    Forwarded,
}

impl PathKind {
    fn tag(self) -> u8 {
        match self {
            Self::Direct => 0,
            Self::PrivacyRelay => 1,
            Self::Forwarded => 2,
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
}

struct PendingProbe {
    path: PathId,
    sent_ms: u64,
    packet_size: u16,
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
                entry.metrics.probes_lost = entry.metrics.probes_lost.saturating_add(1);
                entry.metrics.loss_ppm = loss_ppm(entry.metrics.probes_recv, entry.metrics.probes_lost);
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

    pub(crate) fn meta(&self, path: PathId) -> Option<PathMeta> {
        self.entries.get(&path).map(|entry| entry.meta)
    }

    #[cfg(test)]
    pub(crate) fn metrics(&self, path: PathId) -> Option<PathMetrics> {
        self.entries.get(&path).map(|entry| entry.metrics)
    }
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
                u64::from(kind == PathKind::Forwarded),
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
        for (relation, peer, allow_forwarders) in targets {
            self.peering_paths_sync(relation, wall, now)?;
            if allow_forwarders {
                self.peering_paths_register_local_forwarders(relation, peer, wall, now);
            }
            let Some((epoch, _)) = self.peering_path_epoch(relation, wall) else {
                continue;
            };
            let selected = self.enrollment.as_mut().and_then(|enrollment| {
                enrollment
                    .controller
                    .peering_path_select(peer, flow, epoch, packet_bytes, now)
                    .ok()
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
            if meta.relation == relation && meta.peer == peer {
                return Ok(Some((selected, meta)));
            }
        }
        Ok(None)
    }

    /// 已注册且有期限的路径、其中经转发者到达的路径及本机已发业务字节数。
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
            if entry.wall_expires > wall && entry.monotonic_expires > now {
                ready = ready.saturating_add(1);
                if entry.meta.kind == PathKind::Forwarded {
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

    pub(crate) fn peering_path_invalidate(&mut self, path: PathId, now: u64) {
        if let Some(enrollment) = self.enrollment.as_mut() {
            enrollment.controller.peering_path_invalidate(path, now);
        }
    }

    /// 周期发送加密探测：时延/丢包用于比较，MTU 探测只在成功响应后提升可承载上限。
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
            let mtu_probe = metrics.mtu.is_none() || metrics.probe_cycle % 5 == 0;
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
                PathKind::Forwarded => Ok(false),
            };
            match sent {
                Ok(true) => {
                    if let Some(entry) = self.peering.paths.entries.get_mut(&path) {
                        entry.metrics.probes_sent = entry.metrics.probes_sent.saturating_add(1);
                        entry.metrics.last_probe_ms = now;
                        entry.metrics.probe_cycle = entry.metrics.probe_cycle.saturating_add(1);
                    }
                    self.peering.paths.pending.insert(
                        nonce,
                        PendingProbe {
                            path,
                            sent_ms: now,
                            packet_size,
                        },
                    );
                }
                Ok(false) => {}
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
        let Some(pending) = self
            .peering
            .paths
            .pending
            .get(&nonce)
            .map(|pending| (pending.path, pending.sent_ms, pending.packet_size))
        else {
            return false;
        };
        let (path, sent_ms, pending_size) = pending;
        let Some(entry) = self.peering.paths.entries.get_mut(&path) else {
            self.peering.paths.pending.remove(&nonce);
            return false;
        };
        if entry.meta.relation != relation || entry.meta.peer != peer || entry.meta.kind != kind {
            return false;
        }
        self.peering.paths.pending.remove(&nonce);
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
        let size = packet_size.max(pending_size.min(packet_size));
        if entry.metrics.mtu.is_none_or(|current| size > current) {
            entry.metrics.mtu = Some(size);
        }
        true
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

/// 将探测载荷收缩到关系帧在已协商内层 MTU 对应的 UDP 预算内，避免封装后超过底层 MTU。
pub(crate) fn clamp_probe_packet_size(tun_mtu: usize, requested: u16) -> u16 {
    let mesh_overhead = bee_wire::HEADER_LEN + bee_wire::TAG_LEN + bee_wire::HOP_TAG_LEN;
    let mut limit = tun_mtu
        .saturating_add(mesh_overhead)
        .saturating_sub(RELATION_TRANSPORT_OVERHEAD);
    if tun_mtu == bee_core::packetizer::DEFAULT_INNER_MTU {
        // 未探测到接口 MTU 时按 IPv6 最低链路预算保守处理。
        limit = limit.min(
            bee_core::packetizer::udp_payload_limit(bee_core::packetizer::DEFAULT_INNER_MTU, true)
                .saturating_sub(RELATION_TRANSPORT_OVERHEAD),
        );
    }
    let limit = limit.min(RELATION_PROBE_MAX_PACKET);
    requested.min(u16::try_from(limit).unwrap_or(u16::MAX))
}

pub(crate) fn probe_request(nonce: u64, packet_size: u16) -> Result<Vec<u8>> {
    RelationProbe::request(nonce, packet_size)?.encode()
}

pub(crate) fn probe_response(nonce: u64, packet_size: u16) -> Result<Vec<u8>> {
    RelationProbe::response(nonce, packet_size)?.encode()
}
