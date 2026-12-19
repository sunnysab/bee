use super::Node;
use bee_core::RpcFailure;
use bee_core::{
    EpochId, Error, NodeId, Result, SessionScope,
    control::IngressMode,
    label::{Action, State},
    session::dco::{DirectEndpoint, Path},
};
use bee_platform::dco::{Binding, Mode};
use std::net::IpAddr;

pub(crate) struct Peer {
    peer: NodeId,
    active: Option<Active>,
}

struct Active {
    binding: Binding,
    grants: Vec<Grant>,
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

impl Grant {
    fn path_live(&self, node: &Node, now: u64) -> bool {
        node.session_epoch(self.endpoint.peer) == Some(self.epoch)
            && node.neighbor_epoch(self.next) == Some(self.hop)
            && node
                .kernel_address(self.next, now)
                .is_ok_and(|(addr, _)| addr == self.endpoint.remote)
            && [self.endpoint.inbound.id, self.endpoint.outbound.id]
                .into_iter()
                .all(|id| node.path_runtime.paths.phase(id) == Some(bee_path::Phase::Active))
    }
}

fn is_local_install_error(error: &Error) -> bool {
    match error {
        Error::Rpc(
            RpcFailure::NotAuthorized | RpcFailure::DataDenied | RpcFailure::DcoIncompatibleConfig,
        )
        | Error::Label(bee_core::LabelError::HopAuthNotInstalled)
        | Error::Access(bee_core::AccessError::DcoRelayDenied)
        | Error::Path(bee_core::PathError::NoSession) => true,
        Error::Invalid(
            "NO_SESSION"
            | "HOP_KEY_NOT_FOUND"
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

    pub(crate) fn set_endpoint_backend(&mut self, kernel: bool, wall: u64, now: u64) -> Result<()> {
        let enabled = !self.kernel_endpoints.is_empty();
        if kernel == enabled {
            return Ok(());
        }
        if !kernel {
            // 全部解绑确认后才能开放用户态 DATA。解绑失败时保留内核所有权标记。
            self.stop_kernel_endpoint(wall, now)?;
            for entry in std::mem::take(&mut self.kernel_endpoints) {
                self.retire_peer_business(entry.peer, wall, now);
            }
            return Ok(());
        }

        if self.member_firewall_configured() {
            return Err(Error::Rpc(RpcFailure::DcoIncompatibleConfig));
        }
        let enrollment = self
            .enrollment
            .as_ref()
            .ok_or(Error::Rpc(RpcFailure::DcoIncompatibleConfig))?;
        // 运行中可能发现了更多邻居，只有明确配置的引导对端可以接管内核槽位。
        let peers: Vec<_> = enrollment
            .autonomy
            .bootstrap_peers()
            .filter(|id| self.trust.member(id).is_ok_and(|m| m.data))
            .map(|peer| Peer { peer, active: None })
            .collect();
        if peers.is_empty()
            || peers.len() > Self::MAX_KERNEL_ENDPOINTS
            || self.access_gate.management_view.is_none()
            || self.native_io.native.is_some()
            || self.relay.is_some()
            || !self.transports.require_hop_auth
            || !self.access_gate.local_packet_acl.is_empty()
        {
            return Err(Error::Rpc(RpcFailure::DcoIncompatibleConfig));
        }
        let switching = self.endpoint_configured();
        if switching {
            // 持久化配置期间模块可能已卸载。先确认能力再停用原会话。
            Binding::check_endpoint(self.transports.udp_local(0)?.is_ipv6())?;
        } else if !self.session_engine.sessions.is_empty()
            || !self.session_engine.handshakes.is_empty()
        {
            return Err(Error::Rpc(RpcFailure::DcoIncompatibleConfig));
        }
        for entry in &peers {
            self.connect_mesh(entry.peer)?;
        }
        // 已经处理过 DATA 的会话不再移交。新路径和计数器由新握手建立。
        if switching {
            for entry in &peers {
                self.retire_peer_business(entry.peer, wall, now);
            }
        }
        self.kernel_endpoints = peers;
        Ok(())
    }

    pub(crate) fn kernel_endpoint_epochs(&self) -> impl Iterator<Item = (NodeId, EpochId)> + '_ {
        self.kernel_endpoints.iter().filter_map(|runtime| {
            let active = runtime.active.as_ref()?;
            active.binding.key()?;
            Some((runtime.peer, active.grants[0].epoch))
        })
    }

    pub(super) fn kernel_session_live(&self, peer: NodeId, epoch: EpochId, now: u64) -> bool {
        self.kernel_endpoints.iter().any(|entry| {
            entry.peer == peer
                && entry.active.as_ref().is_some_and(|active| {
                    active.binding.key().is_some()
                        && active.grants[0].epoch == epoch
                        && active.lease_until > now
                })
        })
    }

    pub(super) fn endpoint_binding(&self) -> Option<&Binding> {
        self.kernel_endpoints.iter().find_map(|entry| {
            let active = entry.active.as_ref()?;
            active.binding.key()?;
            Some(&active.binding)
        })
    }

    pub(super) fn kernel_endpoint_path_count(&self, now: u64) -> usize {
        self.kernel_endpoints
            .iter()
            .filter_map(|peer| peer.active.as_ref())
            .filter(|active| active.binding.key().is_some() && active.lease_until > now)
            .map(|active| active.grants.len())
            .sum()
    }

    pub(crate) fn retain_kernel_endpoints(&mut self, now: u64, keep: impl Fn(&[NodeId]) -> bool) {
        for index in 0..self.kernel_endpoints.len() {
            let Some(active) = &mut self.kernel_endpoints[index].active else {
                continue;
            };
            if active.binding.key().is_none() {
                continue;
            }
            let previous = active.grants.len();
            let allowed = |grant: &Grant| {
                self.path_runtime
                    .paths
                    .hops(grant.endpoint.outbound.id)
                    .is_some_and(&keep)
            };
            if !active.grants.iter().any(allowed) {
                active.binding.revoke();
                continue;
            }
            active.grants.retain(allowed);
            if previous == active.grants.len() {
                continue;
            }
            // 只缩短旧授权，下一次完整复核前不延长租约。
            let seconds = (active.lease_until.saturating_sub(now) / 1000) as u32;
            if seconds == 0 {
                active.binding.revoke();
                continue;
            }
            let active = self.kernel_endpoints[index]
                .active
                .as_ref()
                .expect("已绑定");
            let key = self.endpoint_path_key(&active.grants);
            let active = self.kernel_endpoints[index]
                .active
                .as_mut()
                .expect("已绑定");
            if let Err(error) = key.and_then(|key| {
                active
                    .binding
                    .replace_endpoint(key, seconds)
                    .map_err(Into::into)
            }) {
                active.binding.revoke();
                self.record_drop(error);
            } else {
                active.lease_until = now.saturating_add(u64::from(seconds) * 1000);
                active.renew_at = now;
            }
        }
    }

    pub(crate) fn revoke_kernel_endpoint(&mut self) {
        for active in self
            .kernel_endpoints
            .iter_mut()
            .filter_map(|peer| peer.active.as_mut())
        {
            active.binding.revoke();
        }
    }

    pub(crate) fn revalidate_kernel_endpoints(&mut self, now: u64) {
        for index in 0..self.kernel_endpoints.len() {
            let entry = &self.kernel_endpoints[index];
            if !entry
                .active
                .as_ref()
                .is_some_and(|a| a.binding.key().is_some())
            {
                continue;
            }
            let grant = match self.endpoint_grant(entry.peer, now) {
                Ok(grant) => grant,
                Err(
                    Error::Invalid(_)
                    | Error::Rpc(_)
                    | Error::Access(bee_core::AccessError::DcoRelayDenied),
                ) => None,
                Err(error) => {
                    self.revoke_kernel_endpoint();
                    self.record_drop(error);
                    return;
                }
            };
            // 新视图必须覆盖已交给内核的整个剩余租期，不能等到下次续约才撤销。
            if let Some(active) = &mut self.kernel_endpoints[index].active
                && !grant.is_some_and(|(grant, seconds)| {
                    grant == active.grants
                        && now < active.lease_until
                        && now.saturating_add(u64::from(seconds) * 1000) >= active.lease_until
                })
            {
                active.binding.revoke();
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
        active.binding.revoke();
        if let Err(error) = active.binding.clear()
            && error.raw_os_error() != Some(libc::ESTALE)
        {
            return Err(error.into());
        }
        let grant = runtime.active.take().expect("已绑定").grants;
        self.retire_endpoint(grant, wall, now);
        Ok(())
    }

    fn retire_endpoint(&mut self, grants: Vec<Grant>, wall: u64, now: u64) {
        let grant = &grants[0];
        let peer = grant.endpoint.peer;
        if self.session_engine.preferred.get(&peer) == Some(&grant.epoch) {
            self.session_engine.preferred.remove(&peer);
        }
        for path in grants
            .iter()
            .flat_map(|g| [g.endpoint.inbound.id, g.endpoint.outbound.id])
        {
            self.path_runtime.source_paths.remove(&path);
            let effects = self.path_runtime.paths.retire_path(path, now / 1000);
            if let Err(error) = self.effects(effects, None, wall, now) {
                self.record_drop(error);
            }
        }
    }

    fn endpoint_grant(&self, peer: NodeId, now: u64) -> Result<Option<(Vec<Grant>, u32)>> {
        let Some(epoch) = self.session_epoch(peer) else {
            return Ok(None);
        };
        let local = self.id();
        let runtime = &self.path_runtime;
        if runtime.bind_stale
            || !self.access_gate.local_packet_acl.is_empty()
            || self.member_firewall_configured()
        {
            return Ok(None);
        }
        let prefer_relay = matches!(
            runtime.effective_path_rule(peer),
            Some(bee_core::path_policy::Effective::Rule {
                route: bee_core::path_policy::RoutePolicy::PreferRelay,
                ..
            })
        );
        let limit = if self.path_mode() == Some(bee_path::manager::ScheduleMode::FlowBalance) {
            4
        } else {
            1
        };
        let mut candidates = Vec::new();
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
                match self.authorize_pair(out, &route, label, input, now) {
                    Ok(Some((grant, seconds))) => candidates.push((rank, grant, seconds)),
                    Ok(None) => {}
                    Err(
                        error @ (Error::Invalid(_)
                        | Error::Rpc(_)
                        | Error::Access(bee_core::AccessError::DcoRelayDenied)
                        | Error::Governance(
                            bee_core::management::GovernanceError::ViewUnavailable,
                        )),
                    ) => rejected = Some(error),
                    Err(error) => return Err(error),
                }
            }
        }
        // 双方使用相同的方向排序。同一跳序列只选一对，避免续租交叠时重复计权。
        candidates.sort_unstable_by_key(|(rank, _, _)| *rank);
        let mut grants: Vec<Grant> = Vec::new();
        let mut lease = u32::MAX;
        for (_, grant, seconds) in candidates {
            if grants.iter().any(|g| g.next == grant.next) {
                continue;
            }
            grants.push(grant);
            lease = lease.min(seconds);
            if grants.len() == limit {
                break;
            }
        }
        if grants.is_empty() {
            return rejected.map_or(Ok(None), Err);
        }
        Ok(Some((grants, lease)))
    }

    fn endpoint_path_key(&self, grants: &[Grant]) -> Result<bee_core::session::dco::KernelKey> {
        let paths = grants
            .iter()
            .map(|grant| {
                let neighbor = self
                    .session_engine
                    .hop_keys
                    .get(&(grant.next, grant.hop))
                    .ok_or(Error::Label(bee_core::LabelError::HopAuthNotInstalled))?;
                Ok((&grant.endpoint, grant.next, neighbor))
            })
            .collect::<Result<Vec<_>>>()?;
        bee_core::session::dco::authorize_paths(&self.trust, grants[0].epoch, &paths)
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
            .ok_or(Error::Governance(
                bee_core::management::GovernanceError::ViewUnavailable,
            ))?;
        let enrollment = self
            .enrollment
            .as_ref()
            .ok_or(Error::Rpc(RpcFailure::MembershipNotEnabled))?;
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
                return Err(Error::Access(bee_core::AccessError::DcoRelayDenied));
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
        // 自动模式必须先确认内核解绑，才可把明文交给用户态策略。
        if !self.kernel_endpoints.is_empty()
            && self.member_firewall_configured()
            && let Some(selection) = self.dataplane
            && selection.requested == crate::dco::Preference::Auto
        {
            self.set_endpoint_backend(false, wall, now)?;
            self.dataplane = Some(selection.for_member_policy(true));
            return Ok(());
        }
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
        if self.member_firewall_configured() {
            return self.stop_endpoint(index, wall, now);
        }
        // 单条 ACL 写盘和转发表确认期间，未受影响的端点只保留原租期，不安装或续约。
        if self.endpoint_acl_pending() {
            if let Some(active) = &self.kernel_endpoints[index].active
                && (active.binding.key().is_none()
                    || now >= active.lease_until
                    || !active.grants.iter().all(|grant| grant.path_live(self, now)))
            {
                return self.stop_endpoint(index, wall, now);
            }
            return Ok(());
        }
        let peer = self.kernel_endpoints[index].peer;
        let (grants, seconds) = match self.endpoint_grant(peer, now) {
            Ok(Some(grant)) => grant,
            Ok(None) => return self.stop_endpoint(index, wall, now),
            Err(
                error @ (Error::Invalid(_)
                | Error::Rpc(_)
                | Error::Access(bee_core::AccessError::DcoRelayDenied)
                | Error::Governance(bee_core::management::GovernanceError::ViewUnavailable)),
            ) => {
                if self.kernel_endpoints[index].active.is_some() {
                    self.record_drop(error);
                }
                return self.stop_endpoint(index, wall, now);
            }
            Err(error) => return Err(error),
        };
        if let Some(active) = &self.kernel_endpoints[index].active {
            let prior = &active.grants[0];
            let next = &grants[0];
            if active.binding.key().is_none()
                || prior.epoch != next.epoch
                || prior.endpoint.ipv4 != next.endpoint.ipv4
                || prior.endpoint.ipv6 != next.endpoint.ipv6
            {
                return self.stop_endpoint(index, wall, now);
            }
            if active.grants != grants {
                let result = self.endpoint_path_key(&grants).and_then(|key| {
                    self.kernel_endpoints[index]
                        .active
                        .as_mut()
                        .expect("已绑定")
                        .binding
                        .replace_endpoint(key, seconds)
                        .map_err(Into::into)
                });
                if let Err(error) = result {
                    self.stop_endpoint(index, wall, now)?;
                    if !is_local_install_error(&error) {
                        return Err(error);
                    }
                    self.record_drop(error);
                    return Ok(());
                }
                let active = self.kernel_endpoints[index]
                    .active
                    .as_mut()
                    .expect("已绑定");
                active.grants = grants;
                active.renew_at = now.saturating_add(500);
                active.lease_until = now.saturating_add(u64::from(seconds) * 1000);
                return Ok(());
            }
            if now >= active.renew_at {
                let active = self.kernel_endpoints[index]
                    .active
                    .as_mut()
                    .expect("已绑定");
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
        let binding =
            match self
                .install_endpoint(&grants[0], seconds, now)
                .and_then(|mut binding| {
                    if grants.len() > 1 {
                        let update = self.endpoint_path_key(&grants).and_then(|key| {
                            binding.replace_endpoint(key, seconds).map_err(Into::into)
                        });
                        if let Err(error) = update {
                            binding.clear()?;
                            return Err(error);
                        }
                    }
                    Ok(binding)
                }) {
                Ok(binding) => binding,
                Err(error) => {
                    // 授权可能已消耗会话，任何失败都必须退役原路径。
                    self.retire_endpoint(grants, wall, now);
                    if !is_local_install_error(&error) {
                        return Err(error);
                    }
                    self.record_drop(error);
                    return Ok(());
                }
            };
        self.kernel_endpoints[index].active = Some(Active {
            binding,
            grants,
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
            .ok_or(Error::Label(bee_core::LabelError::HopAuthNotInstalled))?;
        let session = self
            .session_engine
            .sessions
            .remove(&(grant.endpoint.peer, grant.epoch))
            .ok_or(Error::Path(bee_core::PathError::NoSession))?;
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
                    self.retire_endpoint(active.grants, wall, now);
                }
                result = result.and(self.disconnect_mesh(peer, wall, now));
                self.retire_peer_business(peer, wall, now);
            } else if entry
                .active
                .as_ref()
                .is_some_and(|active| active.binding.key().is_none())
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
