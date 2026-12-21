//! A→B→A 跨网密文中继：A 网成员通过已建立的跨网 peering 会话借 B 网节点转发
//! 成员帧。中继节点只读取自己的中继信封，不加入 A 网信任，也不解密 A 端到端密文。
//!
//! 两个网络的治理必须分别显式批准同一组远端节点和中继节点；授权到期或撤销时，
//! 本地节点立即停止建立或接受该中继。本模块不读取也不推导 peering 声明、
//! 过境许可或成员普通中继资格来获得授权。

use super::Peering;
use crate::{Endpoint, Node};
use bee_core::management::{PERMANENT, PeeringRelay};
use bee_core::peering::PeerLinkId;
use bee_core::peering::relay::RelayFrame;
use bee_core::{Error, NetworkId, NodeId, PeerContextId, Result, RpcFailure};
use std::{
    collections::BTreeMap,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
};

const RELAY_VALID_MS: u64 = 10_000;

struct RelayAttach<'a> {
    peer: NodeId,
    approval: &'a PeeringRelay,
    link_context: [u8; 32],
    socket: usize,
    expires_wall: u64,
    session_deadline: u64,
    wall: u64,
    now: u64,
}

#[derive(Clone, Debug)]
pub(crate) struct RelayPeer {
    pub(crate) relay: NodeId,
    pub(crate) remote_network: NetworkId,
    pub(crate) remote_root: [u8; 32],
    pub(crate) link_context: [u8; 32],
    pub(crate) synthetic: SocketAddr,
    pub(crate) socket: usize,
    pub(crate) valid_until: u64,
}

#[derive(Default)]
pub(crate) struct RelayState {
    pub(crate) peers: BTreeMap<NodeId, RelayPeer>,
    pub(crate) forwarded_frames: u64,
    pub(crate) forwarded_bytes: u64,
    pub(crate) rejected_frames: u64,
}

impl RelayState {
    pub(crate) fn synthetic_for(&self, peer: NodeId, endpoint: Endpoint) -> bool {
        self.peers.get(&peer).is_some_and(|binding| {
            !endpoint.tcp
                && binding.socket == endpoint.socket
                && binding.synthetic == endpoint.address
        })
    }
}

impl Peering {
    #[cfg(any(target_os = "linux", windows))]
    fn relay_approvals(&self, node: &Node, wall: u64, now: u64) -> Vec<PeeringRelay> {
        let Some(view) = &node.access_gate.management_view else {
            return Vec::new();
        };
        if !view.active() {
            return Vec::new();
        }
        let wall = view.wall_at(Some(now)).max(wall);
        view.state
            .peering_relays()
            .filter(|entry| entry.relay.active_at(wall))
            .map(|entry| entry.relay.clone())
            .collect()
    }
}

#[cfg(any(target_os = "linux", windows))]
impl Node {
    fn relay_active_approval(
        &self,
        relay: NodeId,
        remote_network: NetworkId,
        remote_root: [u8; 32],
        wall: u64,
        now: u64,
    ) -> Option<PeeringRelay> {
        let view = self.access_gate.management_view.as_ref()?;
        if !view.active() {
            return None;
        }
        let wall = view.wall_at(Some(now)).max(wall);
        let key_holder = PeeringRelay {
            remote_network,
            remote_root,
            relay,
            nodes: Vec::new(),
            valid_until: PERMANENT,
            expected_op: bee_core::management::OpId::NONE,
            enabled: true,
        };
        let key = key_holder.key(self.trust.network);
        let entry = view.state.peering_relay(&key)?;
        (entry.relay.relay == relay
            && entry.relay.remote_network == remote_network
            && entry.relay.remote_root == remote_root
            && entry.relay.active_at(wall))
        .then(|| entry.relay.clone())
    }

    /// 查找发往该中继节点的动态 peering 会话；只接受当前仍可转发的活动会话。
    fn relay_dynamic_link(
        &self,
        relay: NodeId,
        remote_network: NetworkId,
        remote_root: [u8; 32],
        wall: u64,
        now: u64,
    ) -> Option<([u8; 32], usize, u64, u64)> {
        for (&key, link) in &self.peering.dynamic_links {
            if link.id.local_node != self.id()
                || link.id.local_network != self.trust.network
                || link.id.remote_node != relay
                || link.id.remote_network != remote_network
                || link.id.remote_root != remote_root
            {
                continue;
            }
            let Some(entry) = link.active.as_ref() else {
                continue;
            };
            if entry.endpoint.tcp
                || self.transports.tcp_only
                || !self.live_dynamic_forwarding(entry, wall, now)
                || !self.transports.udp_available(entry.endpoint.socket)
            {
                continue;
            }
            let deadline = entry.expires_at_ms.min(
                self.transports
                    .validated_until(relay, entry.endpoint)
                    .unwrap_or(u64::MAX),
            );
            return Some((
                key,
                entry.endpoint.socket,
                entry.credential_expires,
                deadline,
            ));
        }
        None
    }

    #[cfg(any(target_os = "linux", windows))]
    fn relay_synthetic_address(
        &self,
        peer: NodeId,
        ipv6: bool,
        previous: Option<SocketAddr>,
    ) -> SocketAddr {
        let occupied = |address: SocketAddr| {
            self.transports
                .neighbors
                .values()
                .any(|neighbor| neighbor.endpoints.contains(&address))
                || self
                    .peering
                    .relay
                    .peers
                    .iter()
                    .any(|(other, binding)| *other != peer && binding.synthetic == address)
        };
        if let Some(address) = previous
            && address.is_ipv6() == ipv6
            && !occupied(address)
        {
            return address;
        }
        let base = u16::from_be_bytes([peer[0], peer[1]]);
        for offset in 0..2048u16 {
            let port = 39000u16
                .saturating_add((base.wrapping_add(offset)) % 24000)
                .max(1024);
            let address = if ipv6 {
                SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), port)
            } else {
                SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port)
            };
            if !occupied(address) {
                return address;
            }
        }
        if ipv6 {
            SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 39999)
        } else {
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 39999)
        }
    }

    fn detach_relay_peer(&mut self, peer: NodeId, wall: u64, now: u64) {
        let Some(binding) = self.peering.relay.peers.remove(&peer) else {
            return;
        };
        let synthetic = binding.synthetic;
        let socket = binding.socket;
        let mut no_transport = false;
        if let Some(neighbor) = self.transports.neighbors.get_mut(&peer) {
            neighbor.endpoints.remove(&synthetic);
            neighbor.configured.remove(&synthetic);
            neighbor.validated.remove(&(socket, synthetic));
            neighbor.mtus.remove(&Endpoint {
                address: synthetic,
                socket,
                tcp: false,
            });
            no_transport = neighbor.validated.is_empty() && neighbor.endpoints.is_empty();
            if neighbor.endpoints.is_empty() {
                self.transports.neighbors.remove(&peer);
                self.path_runtime.routes.retain(|_, next| *next != peer);
            }
        }
        if no_transport {
            self.mark_down(peer, wall, now);
        } else if let Some(neighbor) = self.transports.neighbors.get(&peer)
            && neighbor.validated.is_empty()
        {
            self.mark_down(peer, wall, now);
        }
    }

    /// 确保 A 网对端以本机中继伪端点作为可认证邻居，并在需要时启动 NeighborAuth。
    fn attach_relay_peer(&mut self, attach: RelayAttach<'_>) -> Result<()> {
        let RelayAttach {
            peer,
            approval,
            link_context,
            socket,
            expires_wall,
            session_deadline,
            wall,
            now,
        } = attach;
        let local = self.transports.udp_local(socket)?;
        let ipv6 = local.is_ipv6();
        let previous = self
            .peering
            .relay
            .peers
            .get(&peer)
            .map(|binding| binding.synthetic);
        let synthetic = self.relay_synthetic_address(peer, ipv6, previous);
        let until = now
            .saturating_add(RELAY_VALID_MS)
            .min(session_deadline)
            .min(if expires_wall == PERMANENT {
                u64::MAX
            } else {
                now.saturating_add(expires_wall.saturating_sub(wall).saturating_mul(1000))
            });
        if until <= now {
            return Err(Error::Rpc(RpcFailure::PeeringRelayDenied));
        }
        let binding = RelayPeer {
            relay: approval.relay,
            remote_network: approval.remote_network,
            remote_root: approval.remote_root,
            link_context,
            synthetic,
            socket,
            valid_until: expires_wall,
        };
        if let Some(neighbor) = self.transports.neighbors.get_mut(&peer) {
            neighbor.endpoints.insert(synthetic);
            neighbor.configured.insert(synthetic);
            neighbor.validated.insert((socket, synthetic), until);
        } else {
            self.transports
                .insert_neighbor(peer, vec![synthetic], &self.limits);
            if let Some(neighbor) = self.transports.neighbors.get_mut(&peer) {
                neighbor.validated.insert((socket, synthetic), until);
            }
        }
        self.path_runtime.routes.entry(peer).or_insert(peer);
        self.peering.relay.peers.insert(peer, binding);
        if !self.session_engine.hop_preferred.contains_key(&peer)
            && !self
                .session_engine
                .handshakes
                .values()
                .any(|h| h.peer == peer && h.mode == bee_core::session::Mode::NeighborAuth)
        {
            let _ = self.begin_neighbor_on(peer, socket, synthetic, wall, now);
        }
        Ok(())
    }

    /// 每个轮询周期核对治理授权、中继会话和成员租约，刷新 A 端的中继伪邻居。
    pub(crate) fn peering_relay_tick(&mut self, wall: u64, now: u64) -> Result<()> {
        self.clock_wall = wall;
        self.check_management_available()?;
        let approvals = self.peering.relay_approvals(self, wall, now);
        let mut desired: BTreeMap<NodeId, (PeeringRelay, [u8; 32], usize, u64, u64)> =
            BTreeMap::new();
        for approval in approvals {
            if approval.relay == self.id()
                || approval.remote_network == self.trust.network
                || !approval.allows(&self.id())
            {
                continue;
            }
            if self.check_member_lease(self.id(), now, true).is_err() {
                continue;
            }
            let Some((key, socket, expires, deadline)) = self.relay_dynamic_link(
                approval.relay,
                approval.remote_network,
                approval.remote_root,
                wall,
                now,
            ) else {
                continue;
            };
            for peer in &approval.nodes {
                if *peer == self.id()
                    || peer == &approval.relay
                    || self.trust.member(peer).is_err()
                    || self.check_member_lease(*peer, now, true).is_err()
                {
                    continue;
                }
                desired
                    .entry(*peer)
                    .or_insert((approval.clone(), key, socket, expires, deadline));
            }
        }
        // 先撤销失效或不再获准的中继绑定；原直连端点仍有效时不清理直连。
        let remove: Vec<NodeId> = self
            .peering
            .relay
            .peers
            .keys()
            .copied()
            .filter(|peer| !desired.contains_key(peer))
            .collect();
        for peer in remove {
            self.detach_relay_peer(peer, wall, now);
        }
        for (peer, (approval, key, socket, expires, deadline)) in desired {
            let current = self.peering.relay.peers.get(&peer).map(|binding| {
                (
                    binding.relay,
                    binding.remote_network,
                    binding.remote_root,
                    binding.link_context,
                    binding.socket,
                )
            });
            if current
                == Some((
                    approval.relay,
                    approval.remote_network,
                    approval.remote_root,
                    key,
                    socket,
                ))
            {
                // 续期伪端点的本地验证期限；授权或中继会话到期前会自动失效。
                if let Some(binding) = self.peering.relay.peers.get(&peer) {
                    let synthetic = binding.synthetic;
                    let until = now.saturating_add(RELAY_VALID_MS).min(deadline).min(
                        if expires == PERMANENT {
                            u64::MAX
                        } else {
                            now.saturating_add(expires.saturating_sub(wall).saturating_mul(1000))
                        },
                    );
                    if let Some(neighbor) = self.transports.neighbors.get_mut(&peer) {
                        neighbor.endpoints.insert(synthetic);
                        neighbor.configured.insert(synthetic);
                        neighbor.validated.insert((socket, synthetic), until);
                    }
                }
            } else {
                self.detach_relay_peer(peer, wall, now);
                if let Err(error) = self.attach_relay_peer(RelayAttach {
                    peer,
                    approval: &approval,
                    link_context: key,
                    socket,
                    expires_wall: expires,
                    session_deadline: deadline,
                    wall,
                    now,
                }) {
                    self.record_drop(error);
                }
            }
            let _ = self.connect_mesh(peer);
        }
        Ok(())
    }

    pub(crate) fn peering_relay_status(
        &self,
        wall: u64,
        now: u64,
    ) -> crate::status::PeeringRelayStatus {
        let configured = self.peering.relay_approvals(self, wall, now).len();
        let peers = self
            .peering
            .relay
            .peers
            .iter()
            .map(|(peer, binding)| crate::status::PeeringRelayPeerStatus {
                peer: *peer,
                relay: binding.relay,
                remote_network: binding.remote_network,
                synthetic: binding.synthetic,
                valid_until: binding.valid_until,
            })
            .collect::<Vec<_>>();
        crate::status::PeeringRelayStatus {
            configured,
            active: peers.len(),
            forwarded_frames: self.peering.relay.forwarded_frames,
            forwarded_bytes: self.peering.relay.forwarded_bytes,
            rejected_frames: self.peering.relay.rejected_frames,
            peers,
        }
    }

    fn relay_peer_approval(
        &self,
        peer: NodeId,
        relay: NodeId,
        remote_network: NetworkId,
        remote_root: [u8; 32],
        wall: u64,
        now: u64,
    ) -> Option<PeeringRelay> {
        let approval = self.relay_active_approval(relay, remote_network, remote_root, wall, now)?;
        (approval.allows(&self.id()) && approval.allows(&peer)).then_some(approval)
    }

    /// 拦截到中继伪端点的成员帧，封装后经已认证的跨网 peering 会话发送。
    /// 返回 `None` 表示不是中继端点，继续原有直连传输。
    pub(crate) fn relay_transmit(
        &mut self,
        next: NodeId,
        endpoint: Endpoint,
        frames: &[&[u8]],
        now: u64,
    ) -> Option<Result<crate::egress::TransmitOutcome>> {
        if !self.peering.relay.synthetic_for(next, endpoint) {
            return None;
        }
        Some((|| {
            self.check_native()?;
            self.trust.member(&self.id())?;
            self.trust.member(&next)?;
            self.check_member_lease(next, now, false)?;
            let wall = self.clock_wall;
            let binding = self
                .peering
                .relay
                .peers
                .get(&next)
                .cloned()
                .ok_or(Error::Rpc(RpcFailure::PeeringRelayDenied))?;
            if wall == 0 || (binding.valid_until != PERMANENT && wall >= binding.valid_until) {
                return Err(Error::Rpc(RpcFailure::PeeringRelayDenied));
            }
            let approval = self
                .relay_peer_approval(
                    next,
                    binding.relay,
                    binding.remote_network,
                    binding.remote_root,
                    wall,
                    now,
                )
                .ok_or(Error::Rpc(RpcFailure::PeeringRelayDenied))?;
            let context = PeerContextId::derive(
                (self.trust.network, self.id()),
                (binding.remote_network, binding.relay),
            )?;
            // 发送前再次确认中继会话当前仍有效。
            let live = self
                .relay_dynamic_link(
                    binding.relay,
                    binding.remote_network,
                    binding.remote_root,
                    wall,
                    now,
                )
                .is_some();
            if !live || !approval.allows(&next) {
                return Err(Error::Rpc(RpcFailure::PeeringRelayDenied));
            }
            let mut sent = 0usize;
            for frame in frames {
                if !matches!(
                    bee_wire::classify(frame),
                    bee_wire::FrameKind::Control | bee_wire::FrameKind::Data
                ) {
                    return Err(Error::Rpc(RpcFailure::PeeringRelayDenied));
                }
                let relay_frame = RelayFrame {
                    source: self.id(),
                    target: next,
                    payload: frame.to_vec(),
                }
                .encode()?;
                self.send_dynamic_peering_relay(context, &relay_frame, wall, now)?;
                sent += 1;
            }
            Ok(crate::egress::TransmitOutcome { sent, queued: 0 })
        })())
    }

    /// 处理对端动态 peering 会话送达的密文中继帧：B 节点按双侧治理授权转发，
    /// A 目标经伪邻居送入原有成员认证、路径与 ACL 流程。
    pub(crate) fn receive_relay_frame(
        &mut self,
        link_id: PeerLinkId,
        context_key: [u8; 32],
        socket: usize,
        raw: Vec<u8>,
        wall: u64,
        now: u64,
    ) -> Result<()> {
        let frame = RelayFrame::decode(&raw)?;
        self.clock_wall = wall;
        self.check_management_available()?;
        self.check_member_lease(self.id(), now, false)?;
        let remote = link_id.remote_node;
        let remote_network = link_id.remote_network;
        let remote_root = link_id.remote_root;
        // 首先确认承载该帧的动态链路属于当前身份并仍处于活动状态。
        let active = self
            .peering
            .dynamic_links
            .get(&context_key)
            .filter(|link| link.id == link_id)
            .and_then(|link| link.active.as_ref())
            .is_some_and(|entry| {
                entry.endpoint.socket == socket
                    && !entry.endpoint.tcp
                    && self.live_dynamic_forwarding(entry, wall, now)
            });
        if !active {
            self.peering.relay.rejected_frames += 1;
            return Err(Error::Rpc(RpcFailure::PeeringRelayDenied));
        }
        if frame.source == frame.target || frame.source == self.id() {
            self.peering.relay.rejected_frames += 1;
            return Err(Error::Rpc(RpcFailure::PeeringRelayDenied));
        }
        // B 侧中继：本机作为获准中继节点，来源必须是链路对端，目标和来源都在
        // 同一远端网络的显式批准集合中；绝不转发到本网或第三个网络。
        let relay_approval = self
            .relay_active_approval(self.id(), remote_network, remote_root, wall, now)
            .filter(|approval| {
                approval.relay == self.id()
                    && frame.source == remote
                    && approval.allows(&frame.source)
                    && approval.allows(&frame.target)
                    && frame.target != self.id()
                    && frame.target != remote
            });
        if let Some(_approval) = relay_approval {
            let target_context = self
                .peering
                .dynamic_links
                .values()
                .find_map(|link| {
                    if link.id.local_node != self.id()
                        || link.id.local_network != self.trust.network
                        || link.id.remote_node != frame.target
                        || link.id.remote_network != remote_network
                        || link.id.remote_root != remote_root
                    {
                        return None;
                    }
                    let entry = link.active.as_ref()?;
                    if entry.endpoint.tcp
                        || self.transports.tcp_only
                        || !self.live_dynamic_forwarding(entry, wall, now)
                        || !self.transports.udp_available(entry.endpoint.socket)
                    {
                        return None;
                    }
                    PeerContextId::derive(
                        (self.trust.network, self.id()),
                        (remote_network, frame.target),
                    )
                    .ok()
                })
                .ok_or_else(|| {
                    self.peering.relay.rejected_frames += 1;
                    Error::Rpc(RpcFailure::PeeringRelayDenied)
                })?;
            self.send_dynamic_peering_relay(target_context, &raw, wall, now)?;
            self.peering.relay.forwarded_frames += 1;
            self.peering.relay.forwarded_bytes += raw.len() as u64;
            return Ok(());
        }
        // A 目标侧：只接受本网批准的中继节点从已认证 peering 会话送回的帧。
        if frame.target != self.id() {
            self.peering.relay.rejected_frames += 1;
            return Err(Error::Rpc(RpcFailure::PeeringRelayDenied));
        }
        let approval = self
            .relay_peer_approval(frame.source, remote, remote_network, remote_root, wall, now)
            .ok_or_else(|| {
                self.peering.relay.rejected_frames += 1;
                Error::Rpc(RpcFailure::PeeringRelayDenied)
            })?;
        let deadline = self
            .peering
            .dynamic_links
            .get(&context_key)
            .and_then(|link| link.active.as_ref())
            .map(|entry| (entry.credential_expires, entry.expires_at_ms))
            .ok_or_else(|| {
                self.peering.relay.rejected_frames += 1;
                Error::Rpc(RpcFailure::PeeringRelayDenied)
            })?;
        let binding = self
            .peering
            .relay
            .peers
            .get(&frame.source)
            .cloned()
            .filter(|binding| {
                binding.relay == remote
                    && binding.remote_network == remote_network
                    && binding.remote_root == remote_root
                    && binding.link_context == context_key
            });
        let binding = match binding {
            Some(binding) => binding,
            None => {
                self.detach_relay_peer(frame.source, wall, now);
                self.attach_relay_peer(RelayAttach {
                    peer: frame.source,
                    approval: &approval,
                    link_context: context_key,
                    socket,
                    expires_wall: deadline.0,
                    session_deadline: deadline.1,
                    wall,
                    now,
                })?;
                self.peering
                    .relay
                    .peers
                    .get(&frame.source)
                    .cloned()
                    .ok_or(Error::Rpc(RpcFailure::PeeringRelayDenied))?
            }
        };
        let until =
            now.saturating_add(RELAY_VALID_MS)
                .min(deadline.1)
                .min(if deadline.0 == PERMANENT {
                    u64::MAX
                } else {
                    now.saturating_add(deadline.0.saturating_sub(wall).saturating_mul(1000))
                });
        if until <= now {
            self.peering.relay.rejected_frames += 1;
            return Err(Error::Rpc(RpcFailure::PeeringRelayDenied));
        }
        if let Some(neighbor) = self.transports.neighbors.get_mut(&frame.source) {
            neighbor.endpoints.insert(binding.synthetic);
            neighbor.configured.insert(binding.synthetic);
            neighbor
                .validated
                .insert((binding.socket, binding.synthetic), until);
        } else {
            self.peering.relay.rejected_frames += 1;
            return Err(Error::Rpc(RpcFailure::PeeringRelayDenied));
        }
        let mut payload = frame.payload;
        self.datagram_relay_at(frame.source, &mut payload, wall, now)
    }
}

#[cfg(not(any(target_os = "linux", windows)))]
impl Node {
    pub(crate) fn peering_relay_tick(&mut self, _wall: u64, _now: u64) -> Result<()> {
        Ok(())
    }
    pub(crate) fn relay_transmit(
        &mut self,
        _next: NodeId,
        _endpoint: Endpoint,
        _frames: &[&[u8]],
        _now: u64,
    ) -> Option<Result<crate::egress::TransmitOutcome>> {
        None
    }
    pub(crate) fn receive_relay_frame(
        &mut self,
        _link_id: PeerLinkId,
        _context_key: [u8; 32],
        _socket: usize,
        _raw: Vec<u8>,
        _wall: u64,
        _now: u64,
    ) -> Result<()> {
        Err(Error::Rpc(RpcFailure::PeeringRelayDenied))
    }
}
