use super::Node;
use bee_core::{
    EpochId, Error, NodeId, PathId, Result, SessionScope,
    control::IngressMode,
    identity::{Identity, Trust},
    label::{
        Action, State,
        dco::{RelayIngress, RelayRoute},
    },
};
use bee_platform::dco::{Binding, Mode, RelayBackend};
use std::net::SocketAddr;

pub(super) struct Runtime {
    backend: RelayBackend,
    active: Option<Active>,
    candidates: Vec<Route>,
}

struct Active {
    binding: Binding,
    routes: Vec<Route>,
    key_deadline_ms: u64,
    renew_at: u64,
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct Route {
    label: u16,
    path: PathId,
    generation: u32,
    ingress: NodeId,
    next: NodeId,
    receive_epoch: EpochId,
    send_epoch: EpochId,
    source: SocketAddr,
    target: SocketAddr,
    budget: u16,
}

impl Node {
    pub fn bind_relay<const N: usize>(
        identity: Identity,
        trust: Trust,
        local: SocketAddr,
        peers: [(NodeId, SocketAddr); N],
        backend: RelayBackend,
    ) -> Result<Self> {
        if !trust.member(&identity.id())?.relay || N < 2 {
            return Err(Error::Invalid("DCO_BAD_RELAY"));
        }
        if backend == RelayBackend::Kernel {
            Binding::check_relay(local.is_ipv6())?;
        }
        let mut node = Self::bind(identity, trust, &[local])?;
        for (peer, address) in peers {
            if node.transports.neighbors.contains_key(&peer)
                || !bee_platform::dco::compatible_neighbor(local, &[address])
            {
                return Err(Error::Invalid("DCO_BAD_RELAY"));
            }
            node.add_peer(peer, vec![address])?;
        }
        node.relay = Some(Runtime {
            backend,
            active: None,
            candidates: Vec::new(),
        });
        Ok(node)
    }

    pub fn kernel_relay_active(&self) -> bool {
        self.relay_binding()
            .is_some_and(|binding| binding.key().is_some())
    }

    pub(super) fn relay_binding(&self) -> Option<&Binding> {
        Some(&self.relay.as_ref()?.active.as_ref()?.binding)
    }

    pub(crate) fn revoke_kernel_relay(&mut self) {
        if let Some(active) = self.relay.as_mut().and_then(|relay| relay.active.as_mut()) {
            active.binding.revoke();
        }
    }

    pub fn revoke_relay_peer(&mut self, peer: NodeId, wall: u64, now: u64) -> Result<()> {
        if self.relay.is_none() || !self.transports.neighbors.contains_key(&peer) {
            return Err(Error::Invalid("DCO_NOT_RELAY_PEER"));
        }
        let result = self.withdraw_relay_peer(peer, wall, now);
        self.retire_member(peer, wall, now);
        result
    }

    pub(crate) fn enable_member_relay(&mut self, backend: RelayBackend) -> Result<()> {
        if self.enrollment.is_none()
            || self.access_gate.management_view.is_none()
            || self.native_io.native.is_some()
            || self.transports.neighbors.len() < 2
            || !self.transports.require_hop_auth
            || self.relay.is_some()
        {
            return Err(Error::Invalid("DCO_BAD_RELAY"));
        }
        self.relay = Some(Runtime {
            backend,
            active: None,
            candidates: Vec::new(),
        });
        Ok(())
    }

    pub(crate) fn kernel_relay_selected(&self) -> bool {
        self.relay
            .as_ref()
            .is_some_and(|relay| relay.backend == RelayBackend::Kernel)
    }

    pub(crate) fn dedicated_relay(&self) -> bool {
        self.relay.is_some()
    }

    pub fn set_relay_backend(&mut self, backend: RelayBackend, wall: u64, now: u64) -> Result<()> {
        let relay = self
            .relay
            .as_ref()
            .ok_or(Error::Invalid("NOT_DEDICATED_RELAY"))?;
        if relay.backend == backend {
            return Ok(());
        }
        if backend == RelayBackend::Kernel {
            Binding::check_relay(self.transports.udp_local(0)?.is_ipv6())?;
            self.sync_kernel_relay(wall, now, None)?;
        } else if self.kernel_relay_active() {
            if let Err(error) = self.sync_kernel_relay(wall, now, None) {
                self.stop_kernel_relay(wall, now)?;
                return Err(error);
            }
            if let Some(active) = self.relay.as_ref().and_then(|relay| relay.active.as_ref()) {
                let routes = active
                    .routes
                    .iter()
                    .map(|route| {
                        let hop = self
                            .session_engine
                            .hop_keys
                            .get(&(route.ingress, route.receive_epoch))
                            .ok_or(Error::Label(bee_core::LabelError::HopAuthNotInstalled))?;
                        Ok(RelayIngress {
                            label: route.label,
                            path: route.path,
                            generation: route.generation,
                            key: hop.receive.clone(),
                        })
                    })
                    .collect::<Result<Vec<_>>>()?;
                let windows = match active.binding.release_relay() {
                    Ok(windows) => windows,
                    Err(error) => {
                        // 回复丢失时内核可能已经解绑，禁止用初始窗口继续转发。
                        self.stop_kernel_relay(wall, now)?;
                        return Err(error.into());
                    }
                };
                let active = self
                    .relay
                    .as_mut()
                    .expect("专用中继")
                    .active
                    .take()
                    .expect("已绑定");
                if let Err(error) = self
                    .path_runtime
                    .paths
                    .labels
                    .resume_relay(routes, &windows, now)
                {
                    self.retire_relay_paths(
                        active.routes.into_iter().map(|route| route.path),
                        wall,
                        now,
                    );
                    return Err(error);
                }
            }
        } else {
            self.stop_kernel_relay(wall, now)?;
        }
        self.relay.as_mut().expect("专用中继").backend = backend;
        Ok(())
    }

    fn retire_relay_paths(&mut self, paths: impl IntoIterator<Item = PathId>, wall: u64, now: u64) {
        for path in paths {
            let effects = self.path_runtime.paths.retire_path(path, now / 1000);
            if let Err(error) = self.effects(effects, None, wall, now) {
                self.record_drop(error);
            }
        }
    }

    pub(crate) fn stop_kernel_relay(&mut self, wall: u64, now: u64) -> Result<()> {
        if let Some(relay) = &mut self.relay
            && let Some(active) = &mut relay.active
        {
            active.binding.revoke();
            if let Err(error) = active.binding.clear()
                && error.raw_os_error() != Some(libc::ESTALE)
            {
                return Err(error.into());
            }
            let paths = relay
                .active
                .take()
                .expect("已绑定")
                .routes
                .into_iter()
                .map(|route| route.path);
            self.retire_relay_paths(paths, wall, now);
        }
        Ok(())
    }

    pub(super) fn kernel_address(&self, peer: NodeId, now: u64) -> Result<(SocketAddr, u64)> {
        let mut transports = self.ready_transports(peer, now);
        let (endpoint, until) = transports
            .next()
            .ok_or(Error::Label(bee_core::LabelError::NextHopDown))?;
        let address = endpoint.address;
        if endpoint.tcp
            || !bee_platform::dco::compatible_neighbor(self.transports.udp_local(0)?, &[address])
            || endpoint.socket != 0
            || transports.next().is_some()
            || self.tuple_owner(endpoint.address) != Some(peer)
            || !self.peer_address_permitted(peer, endpoint.address)
        {
            return Err(Error::Invalid("DCO_AMBIGUOUS_ENDPOINT"));
        }
        Ok((address, until))
    }

    fn relay_deadline(&self, now: u64, hops: &[NodeId]) -> Result<u64> {
        let mut deadline = now.saturating_add(3000);
        for member in &hops[1..hops.len() - 1] {
            if !self.trust.member(member)?.relay {
                return Err(Error::Access(bee_core::AccessError::DcoRelayDenied));
            }
        }
        if let Some(enrollment) = &self.enrollment {
            let view = self
                .access_gate
                .management_view
                .as_ref()
                .filter(|view| view.active())
                .ok_or(Error::Governance(
                    bee_core::management::GovernanceError::ViewUnavailable,
                ))?;
            let wall = view.wall_at(Some(now)).max(enrollment.wall);
            let local = self.id();
            for (index, member) in hops.iter().enumerate() {
                let remaining = enrollment.members.remaining(member, wall, now)?;
                let grant = view
                    .state
                    .member(member, wall)
                    .ok_or(Error::Invalid("MANAGEMENT_PATH_MEMBER_DENIED"))?;
                let ticket = enrollment.members.get(member, wall, now)?;
                let endpoint = index == 0 || index + 1 == hops.len();
                if (endpoint && (!grant.data || !ticket.data))
                    || (!endpoint && (!grant.relay || !ticket.relay))
                    || (*member == local && ticket.data)
                {
                    return Err(Error::Invalid("MANAGEMENT_PATH_ROLE_DENIED"));
                }
                let governance = grant.expires.saturating_sub(wall).saturating_mul(1000);
                deadline = deadline
                    .min(now.saturating_add(remaining.min(governance).saturating_sub(1000)));
            }
        }
        Ok(deadline)
    }

    pub(super) fn withdraw_relay_peer(&mut self, peer: NodeId, wall: u64, now: u64) -> Result<()> {
        self.retain_kernel_paths(wall, now, |hops| !hops.contains(&peer))
    }

    pub(crate) fn retain_kernel_paths(
        &mut self,
        wall: u64,
        now: u64,
        keep: impl Fn(&[NodeId]) -> bool,
    ) -> Result<()> {
        let Some(active) = self.relay.as_ref().and_then(|relay| relay.active.as_ref()) else {
            return Ok(());
        };
        let mut removed = Vec::new();
        let mut retained = Vec::new();
        for route in &active.routes {
            if self.path_runtime.paths.hops(route.path).is_some_and(&keep) {
                retained.push(route.label);
            } else {
                removed.push(route.path);
            }
        }
        if removed.is_empty() {
            return Ok(());
        }
        if retained.is_empty() || active.binding.key().is_none() {
            return self.stop_kernel_relay(wall, now);
        }
        // 撤销完成前只允许保留已授权的标签，不能把同时建好的新路径带入旧策略。
        if let Err(error) = self.sync_kernel_relay(wall, now, Some(&retained)) {
            self.stop_kernel_relay(wall, now)?;
            return Err(error);
        }
        if self.kernel_relay_active() {
            self.retire_relay_paths(removed, wall, now);
        }
        Ok(())
    }

    fn relay_routes(
        &self,
        now: u64,
        retained: Option<&[u16]>,
        routes: &mut Vec<Route>,
    ) -> Result<Option<(u32, u64)>> {
        let runtime = &self.path_runtime;
        if self.transports.neighbors.len() < 2
            || !runtime.policy.allow_relay
            || runtime.bind_stale
            || !self.trust.member(&self.id())?.relay
        {
            return Err(Error::Access(bee_core::AccessError::DcoRelayDenied));
        }
        routes.clear();
        let mut deadline = now.saturating_add(3000);
        let mut key_deadline_ms = u64::MAX;
        for (label, binding) in runtime.paths.labels.bindings() {
            if binding.state != State::Active
                || retained.is_some_and(|labels| labels.binary_search(&label).is_err())
            {
                continue;
            }
            let Action::Forward {
                next,
                mode: IngressMode::HopAuth { epoch: send_epoch },
                ..
            } = binding.action
            else {
                return Err(Error::Invalid("DCO_NOT_RELAY"));
            };
            let IngressMode::HopAuth {
                epoch: receive_epoch,
            } = binding.mode
            else {
                return Err(Error::Invalid("DCO_HOP_AUTH_REQUIRED"));
            };
            let ingress = binding.ingress;
            let path = binding.path;
            let generation = binding.generation;
            let hops = runtime
                .paths
                .hops(path)
                .ok_or(Error::Invalid("UNKNOWN_PATH"))?;
            if binding.scope != SessionScope::Member(self.trust.network)
                || !hops
                    .windows(3)
                    .any(|window| window == [ingress, self.id(), next])
                || self.neighbor_epoch(ingress) != Some(receive_epoch)
                || self.neighbor_epoch(next) != Some(send_epoch)
                || !runtime.policy.live_neighbors.contains(&next)
            {
                return Err(Error::Invalid("DCO_PATH_CHANGED"));
            }
            self.check_data_access(path, ingress, binding.action, now)?;
            let (source, source_until) = self.kernel_address(ingress, now)?;
            let (target, target_until) = self.kernel_address(next, now)?;
            runtime.path_policy_family(path, Some(target.is_ipv6()), self.id())?;
            key_deadline_ms = key_deadline_ms.min(binding.lease_until_ms());
            deadline = deadline
                .min(self.relay_deadline(now, hops)?)
                .min(source_until)
                .min(target_until);
            let mut budget = runtime.paths.signed_frame_budget(path, generation)?;
            match runtime.paths.remote_capacity(path, generation, now) {
                Some(bee_path::Capacity::Unusable) => {
                    return Err(Error::Transport(bee_core::TransportError::MtuTooSmall));
                }
                Some(bee_path::Capacity::Bytes(limit)) => budget = budget.min(limit),
                None => {}
            }
            self.ready_forward_endpoint(next, now, usize::from(budget), Some(target.is_ipv6()))?;
            routes.push(Route {
                label,
                path,
                generation,
                ingress,
                next,
                receive_epoch,
                send_epoch,
                source,
                target,
                budget,
            });
        }
        let seconds = (deadline.min(key_deadline_ms).saturating_sub(now) / 1000) as u32;
        Ok((!routes.is_empty() && seconds > 0).then_some((seconds, key_deadline_ms)))
    }

    pub(super) fn sync_kernel_relay(
        &mut self,
        wall: u64,
        now: u64,
        retained: Option<&[u16]>,
    ) -> Result<()> {
        let mut routes = std::mem::take(&mut self.relay.as_mut().expect("专用中继").candidates);
        let (seconds, key_deadline_ms) = match self.relay_routes(now, retained, &mut routes) {
            Ok(Some(ready)) => ready,
            Ok(None) => return self.stop_kernel_relay(wall, now),
            Err(
                error @ (Error::Invalid(_)
                | Error::Rpc(_)
                | Error::Access(bee_core::AccessError::DcoRelayDenied)
                | Error::Path(bee_core::PathError::NoValidatedPath)),
            ) if self.enrollment.is_some() => {
                if self.kernel_relay_active() {
                    self.record_drop(error);
                }
                return self.stop_kernel_relay(wall, now);
            }
            Err(error) => return Err(error),
        };
        let relay = self.relay.as_mut().expect("专用中继");
        if let Some(active) = &mut relay.active {
            if active.binding.key().is_none() {
                return self.stop_kernel_relay(wall, now);
            }
            // LEASE_SET 不改变密钥环的过期时间。签名刷新改变最早期限时换表，复用原重放窗口。
            if active.routes == routes && active.key_deadline_ms == key_deadline_ms {
                relay.candidates = routes;
                if now >= active.renew_at {
                    if let Err(error) = active.binding.renew(seconds) {
                        if error.raw_os_error() == Some(libc::ETIME) {
                            return self.stop_kernel_relay(wall, now);
                        }
                        return Err(error.into());
                    }
                    active.renew_at = now.saturating_add(500);
                }
                return Ok(());
            }
            for route in &routes {
                if let Ok(index) = active
                    .routes
                    .binary_search_by_key(&route.label, |old| old.label)
                    && active.routes[index] != *route
                {
                    return self.stop_kernel_relay(wall, now);
                }
            }
        }
        let records = routes
            .iter()
            .map(|route| {
                let hop = self
                    .session_engine
                    .hop_keys
                    .get(&(route.next, route.send_epoch))
                    .ok_or(Error::Label(bee_core::LabelError::HopAuthNotInstalled))?;
                Ok(RelayRoute {
                    label: route.label,
                    source: route.source,
                    target: route.target,
                    budget: route.budget,
                    send: &hop.send,
                })
            })
            .collect::<Result<Vec<_>>>()?;
        let labels = &mut self.path_runtime.paths.labels;
        let renew_at = now.saturating_add(500);
        let error = if let Some(active) = &mut relay.active {
            let key = labels.update_relay(&records, now)?;
            match active.binding.replace(key, seconds) {
                Ok(()) => {
                    relay.candidates = std::mem::replace(&mut active.routes, routes);
                    active.key_deadline_ms = key_deadline_ms;
                    active.renew_at = renew_at;
                    return Ok(());
                }
                Err(error) => Error::from(error),
            }
        } else {
            let socket = self.transports.sockets[0].try_clone()?;
            let installed = if relay.backend == RelayBackend::Userspace {
                let (key, windows) = labels.handoff_relay(&records, now)?;
                Binding::take_relay(socket, key, seconds, &windows).map_err(Error::from)
            } else {
                let key = labels.transfer_relay(&records, now)?;
                Binding::install(socket, Mode::Relay, key, seconds)
            };
            match installed {
                Ok(binding) => {
                    relay.active = Some(Active {
                        binding,
                        routes,
                        key_deadline_ms,
                        renew_at,
                    });
                    return Ok(());
                }
                Err(error) => error,
            }
        };
        // 已移交的标签不能返回用户态。旧表路径由 poll 的错误处理统一撤销。
        if let Some(active) = &mut relay.active {
            active.binding.revoke();
        }
        let fresh = routes
            .into_iter()
            .filter(|route| {
                relay.active.as_ref().is_none_or(|active| {
                    active
                        .routes
                        .binary_search_by_key(&route.label, |old| old.label)
                        .is_err()
                })
            })
            .map(|route| route.path)
            .collect::<Vec<_>>();
        self.retire_relay_paths(fresh, wall, now);
        Err(error)
    }
}
