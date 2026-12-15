use super::Node;
use crate::dco::{Binding, Mode};
use bee_core::{
    EpochId, Error, NodeId, Result, SessionScope,
    control::IngressMode,
    label::{Action, State},
    session::dco::{DirectEndpoint, Path},
};
use std::net::IpAddr;

pub(crate) struct Runtime {
    pub(crate) peer: NodeId,
    active: Option<Active>,
}

struct Active {
    binding: Binding,
    grant: Grant,
    renew_at: u64,
}

#[derive(PartialEq, Eq)]
struct Grant {
    endpoint: DirectEndpoint,
    next: NodeId,
    epoch: EpochId,
    hop: EpochId,
}

impl Node {
    pub(crate) fn enable_member_endpoint(&mut self) -> Result<()> {
        let mut peers = self
            .transports
            .neighbors
            .keys()
            .filter(|id| self.trust.member(id).is_ok_and(|m| m.data));
        let peer = *peers.next().ok_or(Error::Invalid("DCO_NO_PEER"))?;
        if peers.next().is_some()
            || self.enrollment.is_none()
            || self.access_gate.management_view.is_none()
            || self.native_io.native.is_some()
            || self.relay.is_some()
            || self.direct.is_some()
            || !self.transports.require_hop_auth
            || !self.session_engine.sessions.is_empty()
            || !self.session_engine.handshakes.is_empty()
        {
            return Err(Error::Invalid("DCO_BAD_ENDPOINT"));
        }
        self.connect_mesh(peer)?;
        self.direct = Some(Runtime { peer, active: None });
        Ok(())
    }

    pub(crate) fn kernel_endpoint_epoch(&self) -> Option<(NodeId, EpochId)> {
        let runtime = self.direct.as_ref()?;
        let active = runtime.active.as_ref()?;
        active.binding.key.as_ref()?;
        Some((runtime.peer, active.grant.epoch))
    }

    pub(super) fn endpoint_binding(&self) -> Option<&Binding> {
        Some(&self.direct.as_ref()?.active.as_ref()?.binding)
    }

    pub(crate) fn kernel_endpoint_path(&self) -> Option<&[NodeId]> {
        let active = self.direct.as_ref()?.active.as_ref()?;
        self.path_runtime
            .paths
            .hops(active.grant.endpoint.outbound.id)
    }

    pub(crate) fn revoke_kernel_endpoint(&mut self) {
        if let Some(active) = self.direct.as_mut().and_then(|d| d.active.as_mut()) {
            active.binding.key = None;
        }
    }

    pub(crate) fn stop_kernel_endpoint(&mut self, wall: u64, now: u64) -> Result<()> {
        let Some(runtime) = self.direct.as_mut() else {
            return Ok(());
        };
        let Some(active) = &mut runtime.active else {
            return Ok(());
        };
        active.binding.key = None;
        active.binding.clear()?;
        let grant = runtime.active.take().expect("已绑定").grant;
        if self.session_engine.preferred.get(&runtime.peer) == Some(&grant.epoch) {
            self.session_engine.preferred.remove(&runtime.peer);
        }
        for path in [grant.endpoint.inbound.id, grant.endpoint.outbound.id] {
            self.path_runtime.source_paths.remove(&path);
            let effects = self.path_runtime.paths.retire_path(path, now / 1000);
            if let Err(error) = self.effects(effects, None, wall, now) {
                self.record_drop(error);
            }
        }
        Ok(())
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
        // 同一个内核 UDP 绑定只使用一个相邻节点。两个方向必须是相反的已签名路径。
        let Some((out, route, hops, hop, label, input)) =
            runtime.source_paths.iter().find_map(|&id| {
                let route = runtime.paths.route(id, now / 1000).ok()?;
                let hops = runtime.paths.hops(id)?;
                let hop = self.neighbor_epoch(route.next)?;
                let mode = IngressMode::HopAuth { epoch: hop };
                if route.peer != peer
                    || route.epoch != epoch
                    || route.mode != mode
                    || !runtime.policy.live_neighbors.contains(&route.next)
                {
                    return None;
                }
                let (label, input) = runtime.paths.labels.bindings().find(|(_, b)| {
                    b.state == State::Active
                        && b.scope == SessionScope::Member(self.trust.network)
                        && b.ingress == route.next
                        && b.mode == mode
                        && b.action == Action::Deliver { peer, epoch }
                        && runtime
                            .paths
                            .hops(b.path)
                            .is_some_and(|incoming| incoming.iter().rev().eq(hops))
                })?;
                Some((id, route, hops, hop, label, input))
            })
        else {
            return Ok(None);
        };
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
        let peer = self.direct.as_ref().expect("专用端点").peer;
        let (grant, seconds) = match self.endpoint_grant(peer, now) {
            Ok(Some(grant)) => grant,
            Ok(None) => return self.stop_kernel_endpoint(wall, now),
            Err(error @ Error::Invalid(_)) => {
                if self.kernel_endpoint_epoch().is_some() {
                    self.record_drop(error);
                }
                return self.stop_kernel_endpoint(wall, now);
            }
            Err(error) => return Err(error),
        };
        let runtime = self.direct.as_mut().expect("专用端点");
        if let Some(active) = &mut runtime.active {
            if active.binding.key.is_none() || active.grant != grant {
                return self.stop_kernel_endpoint(wall, now);
            }
            if now >= active.renew_at {
                if let Err(error) = active.binding.renew(seconds) {
                    if error.raw_os_error() == Some(libc::ETIME) {
                        return self.stop_kernel_endpoint(wall, now);
                    }
                    return Err(error.into());
                }
                active.renew_at = now.saturating_add(500);
            }
            return Ok(());
        }
        let socket = self.transports.sockets[0].try_clone()?;
        let neighbor = self
            .session_engine
            .hop_keys
            .get(&(grant.next, grant.hop))
            .ok_or(Error::Invalid("HOP_KEY_NOT_FOUND"))?;
        let session = self
            .session_engine
            .sessions
            .remove(&(peer, grant.epoch))
            .ok_or(Error::Invalid("NO_SESSION"))?;
        let key = grant.endpoint.authorize_session(
            &self.trust,
            session,
            grant.next,
            neighbor,
            now / 1000,
        )?;
        let binding = Binding::install(socket, Mode::Endpoint, key, seconds)?;
        runtime.active = Some(Active {
            binding,
            grant,
            renew_at: now.saturating_add(500),
        });
        Ok(())
    }
}
