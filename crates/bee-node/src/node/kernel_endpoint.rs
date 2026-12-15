use super::Node;
use crate::dco::{Binding, Mode};
use bee_core::{
    EpochId, Error, NodeId, Result, SessionScope,
    control::IngressMode,
    label::{Action, State},
    session::dco::{DirectEndpoint, Path},
};
use std::net::IpAddr;

pub(crate) struct Peer {
    peer: NodeId,
    active: Option<Active>,
}

struct Active {
    binding: Binding,
    grant: Grant,
    renew_at: u64,
    lease_until: u64,
}

#[derive(PartialEq, Eq)]
struct Grant {
    endpoint: DirectEndpoint,
    next: NodeId,
    epoch: EpochId,
    hop: EpochId,
}

fn is_local_install_error(error: &Error) -> bool {
    match error {
        Error::Invalid(
            "NO_SESSION"
            | "HOP_KEY_NOT_FOUND"
            | "NOT_AUTHORIZED"
            | "DATA_DENIED"
            | "DCO_RELAY_DENIED"
            | "DCO_BAD_ENDPOINT"
            | "DCO_SESSION_IN_USE"
            | "DCO_CONTEXT_MISMATCH"
            | "HANDSHAKE_NOT_AUTHENTICATED"
            | "DCO_CERTIFICATE_TIME",
        ) => true,
        Error::Io(io) => matches!(
            io.raw_os_error(),
            Some(
                libc::ETIME
                    | libc::ESTALE
                    | libc::EEXIST
                    | libc::ENOSPC
                    | libc::EKEYEXPIRED
                    | libc::EKEYREVOKED
            )
        ),
        _ => false,
    }
}

impl Node {
    pub(crate) const MAX_KERNEL_ENDPOINTS: usize = 4;

    pub(crate) fn enable_member_endpoint(&mut self) -> Result<()> {
        let peers: Vec<_> = self
            .transports
            .neighbors
            .keys()
            .filter(|id| self.trust.member(id).is_ok_and(|m| m.data))
            .copied()
            .map(|peer| Peer { peer, active: None })
            .collect();
        if peers.is_empty()
            || peers.len() > Self::MAX_KERNEL_ENDPOINTS
            || self.enrollment.is_none()
            || self.access_gate.management_view.is_none()
            || self.native_io.native.is_some()
            || self.relay.is_some()
            || !self.kernel_endpoints.is_empty()
            || !self.transports.require_hop_auth
            || !self.session_engine.sessions.is_empty()
            || !self.session_engine.handshakes.is_empty()
        {
            return Err(Error::Invalid("DCO_BAD_ENDPOINT"));
        }
        for entry in &peers {
            self.connect_mesh(entry.peer)?;
        }
        self.kernel_endpoints = peers;
        Ok(())
    }

    pub(crate) fn kernel_endpoint_epochs(&self) -> impl Iterator<Item = (NodeId, EpochId)> + '_ {
        self.kernel_endpoints.iter().filter_map(|runtime| {
            let active = runtime.active.as_ref()?;
            active.binding.key.as_ref()?;
            Some((runtime.peer, active.grant.epoch))
        })
    }

    pub(super) fn endpoint_binding(&self) -> Option<&Binding> {
        self.kernel_endpoints.iter().find_map(|entry| {
            let active = entry.active.as_ref()?;
            active.binding.key.as_ref()?;
            Some(&active.binding)
        })
    }

    pub(crate) fn retain_kernel_endpoints(&mut self, keep: impl Fn(&[NodeId]) -> bool) {
        for active in self
            .kernel_endpoints
            .iter_mut()
            .filter_map(|entry| entry.active.as_mut())
        {
            let path = active.grant.endpoint.outbound.id;
            if !self.path_runtime.paths.hops(path).is_some_and(&keep) {
                active.binding.key = None;
            }
        }
    }

    pub(crate) fn revoke_kernel_endpoint(&mut self) {
        self.retain_kernel_endpoints(|_| false);
    }

    pub(crate) fn revalidate_kernel_endpoints(&mut self, now: u64) {
        for index in 0..self.kernel_endpoints.len() {
            let entry = &self.kernel_endpoints[index];
            if !entry
                .active
                .as_ref()
                .is_some_and(|a| a.binding.key.is_some())
            {
                continue;
            }
            let grant = match self.endpoint_grant(entry.peer, now) {
                Ok(grant) => grant,
                Err(Error::Invalid(_)) => None,
                Err(error) => {
                    self.revoke_kernel_endpoint();
                    self.record_drop(error);
                    return;
                }
            };
            // 新视图必须覆盖已交给内核的整个剩余租期，不能等到下次续约才撤销。
            if let Some(active) = &mut self.kernel_endpoints[index].active
                && !grant.is_some_and(|(grant, seconds)| {
                    grant == active.grant
                        && now < active.lease_until
                        && now.saturating_add(u64::from(seconds) * 1000) >= active.lease_until
                })
            {
                active.binding.key = None;
            }
        }
    }

    pub(crate) fn stop_kernel_endpoint(&mut self, wall: u64, now: u64) -> Result<()> {
        self.revoke_kernel_endpoint();
        let mut result = Ok(());
        for index in 0..self.kernel_endpoints.len() {
            result = result.and(self.stop_endpoint(index, wall, now));
        }
        result
    }

    pub(crate) fn disconnect_kernel_endpoint(
        &mut self,
        peer: NodeId,
        wall: u64,
        now: u64,
    ) -> Result<()> {
        if let Some(index) = self
            .kernel_endpoints
            .iter()
            .position(|entry| entry.peer == peer)
        {
            self.stop_endpoint(index, wall, now)?;
        }
        Ok(())
    }

    fn stop_endpoint(&mut self, index: usize, wall: u64, now: u64) -> Result<()> {
        let runtime = &mut self.kernel_endpoints[index];
        let Some(active) = &mut runtime.active else {
            return Ok(());
        };
        active.binding.key = None;
        if let Err(error) = active.binding.clear()
            && error.raw_os_error() != Some(libc::ESTALE)
        {
            return Err(error.into());
        }
        let grant = runtime.active.take().expect("已绑定").grant;
        self.retire_endpoint(grant, wall, now);
        Ok(())
    }

    fn retire_endpoint(&mut self, grant: Grant, wall: u64, now: u64) {
        let peer = grant.endpoint.peer;
        if self.session_engine.preferred.get(&peer) == Some(&grant.epoch) {
            self.session_engine.preferred.remove(&peer);
        }
        for path in [grant.endpoint.inbound.id, grant.endpoint.outbound.id] {
            self.path_runtime.source_paths.remove(&path);
            let effects = self.path_runtime.paths.retire_path(path, now / 1000);
            if let Err(error) = self.effects(effects, None, wall, now) {
                self.record_drop(error);
            }
        }
    }

    fn endpoint_grant(&self, peer: NodeId, now: u64) -> Result<Option<(Grant, u32)>> {
        let Some(epoch) = self.session_epoch(peer) else {
            return Ok(None);
        };
        let local = self.id();
        let runtime = &self.path_runtime;
        if runtime.bind_stale || !self.access_gate.local_packet_acl.is_empty() {
            return Ok(None);
        }
        let prefer_relay = matches!(
            runtime.effective_path_rule(peer),
            Some(bee_core::path_policy::Effective::Rule {
                route: bee_core::path_policy::RoutePolicy::PreferRelay,
                ..
            })
        );
        let mut best = None;
        let mut rejected = None;
        for &out in &runtime.source_paths {
            let Ok(route) = runtime.paths.route(out, now / 1000) else {
                continue;
            };
            if route.peer != peer
                || route.epoch != epoch
                || !runtime.policy.live_neighbors.contains(&route.next)
            {
                continue;
            }
            let Some(hops) = runtime.paths.hops(out) else {
                continue;
            };
            let Some(hop) = self.neighbor_epoch(route.next) else {
                continue;
            };
            if route.mode != (IngressMode::HopAuth { epoch: hop }) {
                continue;
            }
            for (label, input) in runtime.paths.labels.bindings() {
                if input.state != State::Active
                    || input.scope != SessionScope::Member(self.trust.network)
                    || input.ingress != route.next
                    || input.mode != route.mode
                    || input.action != (Action::Deliver { peer, epoch })
                    || !runtime
                        .paths
                        .hops(input.path)
                        .is_some_and(|incoming| incoming.iter().rev().eq(hops))
                {
                    continue;
                }
                // 两端看到的收发方向相反，按同一节点顺序比较路径对，避免各自选中不同的中继。
                let pair = if local < peer {
                    (out, input.path)
                } else {
                    (input.path, out)
                };
                let rank = (prefer_relay && hops.len() == 2, hops.len(), pair);
                if best.as_ref().is_some_and(|(current, _)| *current <= rank) {
                    continue;
                }
                match self.authorize_pair(out, &route, label, input, now) {
                    Ok(Some(grant)) => best = Some((rank, grant)),
                    Ok(None) => {}
                    Err(error @ Error::Invalid(_)) => rejected = Some(error),
                    Err(error) => return Err(error),
                }
            }
        }
        match (best, rejected) {
            (Some((_, grant)), _) => Ok(Some(grant)),
            (None, Some(error)) => Err(error),
            (None, None) => Ok(None),
        }
    }

    fn authorize_pair(
        &self,
        out: bee_core::PathId,
        route: &bee_path::Outbound,
        label: u16,
        input: &bee_core::label::Binding,
        now: u64,
    ) -> Result<Option<(Grant, u32)>> {
        let local = self.id();
        let peer = route.peer;
        let epoch = route.epoch;
        let IngressMode::HopAuth { epoch: hop } = route.mode else {
            return Ok(None);
        };
        let runtime = &self.path_runtime;
        let hops = runtime
            .paths
            .hops(out)
            .ok_or(Error::Invalid("UNKNOWN_PATH"))?;
        self.check_data_access(input.path, route.next, input.action, now)?;
        let (remote, until) = self.kernel_address(route.next, now)?;
        runtime.path_policy_family(input.path, Some(remote.is_ipv6()), local)?;
        runtime.path_policy_family(out, Some(remote.is_ipv6()), local)?;
        let mut budget = route.frame_budget.min(
            runtime
                .paths
                .signed_frame_budget(input.path, input.generation)?,
        );
        for (path, generation) in [(input.path, input.generation), (out, route.generation)] {
            match runtime.paths.remote_capacity(path, generation, now) {
                Some(bee_path::Capacity::Unusable) => return Ok(None),
                Some(bee_path::Capacity::Bytes(limit)) => budget = budget.min(limit),
                None => {}
            }
        }
        self.ready_forward_endpoint(route.next, now, usize::from(budget), Some(remote.is_ipv6()))?;
        let view = self
            .access_gate
            .management_view
            .as_ref()
            .ok_or(Error::Invalid("MANAGEMENT_VIEW_UNAVAILABLE"))?;
        let enrollment = self
            .enrollment
            .as_ref()
            .ok_or(Error::Invalid("MEMBERSHIP_NOT_ENABLED"))?;
        let wall = view.wall_at(Some(now)).max(enrollment.wall);
        let pair = |ipv6| {
            view.address_for(local, ipv6, wall)
                .zip(view.address_for(peer, ipv6, wall))
        };
        let v4 = pair(false);
        let v6 = pair(true);
        if v4.is_none() && v6.is_none() {
            return Ok(None);
        }
        let mut remaining = until
            .min(input.lease_until_ms())
            .min(route.lease_deadline_secs.saturating_mul(1000))
            .saturating_sub(now);
        for (index, member) in hops.iter().enumerate() {
            let ticket = enrollment.members.remaining(member, wall, now)?;
            if index > 0 && index + 1 < hops.len() && !self.trust.member(member)?.relay {
                return Err(Error::Invalid("DCO_RELAY_DENIED"));
            }
            remaining = remaining.min(ticket.saturating_sub(1000));
        }
        let mut seconds = (remaining / 1000).min(3) as u32;
        // 内核只检查地址对。授权必须覆盖整个租约，逐包策略需要用户态。
        for offset in 0..=seconds {
            let at = now.saturating_add(u64::from(offset) * 1000);
            let time = wall.saturating_add(u64::from(offset));
            if self.check_management_access(peer, true, Some(at)).is_err()
                || self.check_management_hops(hops, at).is_err()
                || self.check_management_access(peer, false, Some(at)).is_err()
                || view.state.has_active_packet_rules(time)
                || v4.into_iter().chain(v6).any(|(src, dst)| {
                    view.addresses.member_owner_at(src, &view.state, time) != Some(local)
                        || view.addresses.member_owner_at(dst, &view.state, time) != Some(peer)
                })
            {
                seconds = offset.saturating_sub(1);
                break;
            }
        }
        if seconds == 0 {
            return Ok(None);
        }
        let endpoint = DirectEndpoint {
            local,
            peer,
            ipv4: match v4 {
                Some((IpAddr::V4(a), IpAddr::V4(b))) => Some((a, b)),
                _ => None,
            },
            ipv6: match v6 {
                Some((IpAddr::V6(a), IpAddr::V6(b))) => Some((a, b)),
                _ => None,
            },
            remote,
            budget,
            ttl: u8::try_from(hops.len() - 1).map_err(|_| Error::Invalid("PATH_TOO_LONG"))?,
            inbound: Path {
                id: input.path,
                generation: input.generation,
                label,
            },
            outbound: Path {
                id: out,
                generation: route.generation,
                label: route.label,
            },
        };
        Ok(Some((
            Grant {
                endpoint,
                next: route.next,
                epoch,
                hop,
            },
            seconds,
        )))
    }

    pub(super) fn poll_kernel_endpoint(&mut self, wall: u64, now: u64) -> Result<()> {
        // 先撤销失效项，再允许新会话以仍有效的绑定为凭据加入同一 socket。
        for installed in [true, false] {
            for index in 0..self.kernel_endpoints.len() {
                if self.kernel_endpoints[index].active.is_some() == installed {
                    self.sync_endpoint(index, wall, now)?;
                }
            }
        }
        Ok(())
    }

    fn sync_endpoint(&mut self, index: usize, wall: u64, now: u64) -> Result<()> {
        let peer = self.kernel_endpoints[index].peer;
        let (grant, seconds) = match self.endpoint_grant(peer, now) {
            Ok(Some(grant)) => grant,
            Ok(None) => return self.stop_endpoint(index, wall, now),
            Err(error @ Error::Invalid(_)) => {
                if self.kernel_endpoints[index].active.is_some() {
                    self.record_drop(error);
                }
                return self.stop_endpoint(index, wall, now);
            }
            Err(error) => return Err(error),
        };
        if let Some(active) = &mut self.kernel_endpoints[index].active {
            if active.binding.key.is_none() || active.grant != grant {
                return self.stop_endpoint(index, wall, now);
            }
            if now >= active.renew_at {
                if let Err(error) = active.binding.renew(seconds) {
                    if matches!(
                        error.raw_os_error(),
                        Some(libc::ETIME | libc::ESTALE | libc::EKEYEXPIRED | libc::EKEYREVOKED)
                    ) {
                        self.record_drop(error.into());
                        return self.stop_endpoint(index, wall, now);
                    }
                    return Err(error.into());
                }
                active.renew_at = now.saturating_add(500);
                active.lease_until = now.saturating_add(u64::from(seconds) * 1000);
            }
            return Ok(());
        }
        let binding = match self.install_endpoint(&grant, seconds, now) {
            Ok(binding) => binding,
            Err(error) => {
                // 授权可能已消耗会话，任何失败都必须退役原路径。
                self.retire_endpoint(grant, wall, now);
                if !is_local_install_error(&error) {
                    return Err(error);
                }
                self.record_drop(error);
                return Ok(());
            }
        };
        self.kernel_endpoints[index].active = Some(Active {
            binding,
            grant,
            renew_at: now.saturating_add(500),
            lease_until: now.saturating_add(u64::from(seconds) * 1000),
        });
        Ok(())
    }

    fn install_endpoint(&mut self, grant: &Grant, seconds: u32, now: u64) -> Result<Binding> {
        let socket = self.transports.sockets[0].try_clone()?;
        let neighbor = self
            .session_engine
            .hop_keys
            .get(&(grant.next, grant.hop))
            .ok_or(Error::Invalid("HOP_KEY_NOT_FOUND"))?;
        let session = self
            .session_engine
            .sessions
            .remove(&(grant.endpoint.peer, grant.epoch))
            .ok_or(Error::Invalid("NO_SESSION"))?;
        let key = grant.endpoint.authorize_session(
            &self.trust,
            session,
            grant.next,
            neighbor,
            now / 1000,
        )?;
        if let Some(owner) = self.endpoint_binding() {
            Ok(owner.add_endpoint(socket, key, seconds)?)
        } else {
            Binding::install(socket, Mode::Endpoint, key, seconds)
        }
    }
}

impl Node {
    pub(crate) fn reload_kernel_endpoints(
        &mut self,
        peers: &[NodeId],
        wall: u64,
        now: u64,
    ) -> Result<()> {
        if self.kernel_endpoints.is_empty() {
            return Ok(());
        }
        // 端点集合非空也表示禁止用户态收发，整组替换时仍要保持该限制。
        debug_assert!(!peers.is_empty());
        for &peer in peers {
            if !self.kernel_endpoints.iter().any(|entry| entry.peer == peer) {
                self.kernel_endpoints.push(Peer { peer, active: None });
            }
        }

        // 邻居撤下时已吊销相关路径的密钥。清理失败也要继续撤销其余端点，避免轮询重新安装。
        let mut result = Ok(());
        for index in (0..self.kernel_endpoints.len()).rev() {
            let entry = &self.kernel_endpoints[index];
            let peer = entry.peer;
            if !peers.contains(&peer) {
                result = result.and(self.stop_endpoint(index, wall, now));
                if let Some(active) = self.kernel_endpoints.remove(index).active {
                    self.retire_endpoint(active.grant, wall, now);
                }
                result = result.and(self.disconnect_mesh(peer, wall, now));
                self.retire_peer_business(peer, wall, now);
            } else if entry
                .active
                .as_ref()
                .is_some_and(|active| active.binding.key.is_none())
            {
                result = result.and(self.stop_endpoint(index, wall, now));
            }
        }
        for &peer in peers {
            result = result.and(self.connect_mesh(peer));
        }
        result
    }
}
