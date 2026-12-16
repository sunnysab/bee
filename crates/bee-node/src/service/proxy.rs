//! Converts current signed discovery and local ACL into a narrow, expiring TCP forwarding plan.
use bee_core::RpcFailure;
use super::*;
use std::{
    collections::BTreeMap,
    net::{IpAddr, SocketAddr},
};
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Plan {
    pub listen: SocketAddr,
    pub backends: Vec<SocketAddr>,
    pub policy_head: Option<[u8; 32]>,
}
impl Node {
    /// 当前服务策略只识别本网主体；跨网来源只能交付给未设限的端口。
    pub(crate) fn service_external_tcp_allowed(
        &mut self,
        port: u16,
        wall: u64,
        now: u64,
    ) -> Result<bool> {
        let own = self.id();
        let Some(plane) = &mut self.service_plane else {
            return Ok(true);
        };
        plane.advance(wall, now)?;
        Ok(plane.registry.endpoint_restrictions(own, port).is_empty())
    }

    /// Enforces retained local Service port restrictions at the authenticated member leaf.
    pub fn service_tcp_allowed(
        &mut self,
        peer: NodeId,
        port: u16,
        wall: u64,
        now: u64,
    ) -> Result<bool> {
        self.check_member_lease(peer, now, true)?;
        let own = self.id();
        let e = self
            .enrollment
            .as_ref()
            .ok_or(Error::Rpc(RpcFailure::ServiceRequiresEnrollment))?;
        let p = self
            .service_plane
            .as_mut()
            .ok_or(Error::Rpc(RpcFailure::ServiceNotEnabled))?;
        p.advance(wall, now)?;
        for service in p.registry.endpoint_restrictions(own, port) {
            let resource = service.try_into()?;
            if self
                .access_gate
                .management_view
                .as_ref()
                .is_some_and(|view| {
                    !view.ready.load(std::sync::atomic::Ordering::Acquire)
                        || !self
                            .access_gate
                            .service_resource_allowed(view, peer, resource, wall)
                        || !self
                            .access_gate
                            .service_resource_allowed(view, own, resource, wall)
                })
            {
                return Ok(false);
            }
            if !p
                .registry
                .candidates(&service, &e.members, wall, now)
                .iter()
                .any(|c| c.target == own && c.port == port)
            {
                return Ok(false);
            }
            for (subject, action) in [(peer, 1), (own, 3)] {
                let key = Key {
                    resource_kind: 1,
                    resource: service,
                    subject_kind: 1,
                    subject,
                    action,
                    direction: 1,
                };
                if !matches!(
                    p.policy.authorize(key, &e.members, wall, now),
                    Decision::Absent | Decision::Allow(_)
                ) {
                    return Ok(false);
                }
            }
        }
        Ok(true)
    }
    pub fn service_proxy_plan(
        &mut self,
        service: [u8; 16],
        ipv6: bool,
        wall: u64,
        now: u64,
    ) -> Result<Plan> {
        self.service_proxy_plan_with_targets(service, ipv6, wall, now)
            .map(|(plan, _)| plan)
    }

    /// Keeps the node identity behind every authorized backend for further policy checks.
    pub(super) fn service_proxy_plan_with_targets(
        &mut self,
        service: [u8; 16],
        ipv6: bool,
        wall: u64,
        now: u64,
    ) -> Result<(Plan, BTreeMap<IpAddr, NodeId>)> {
        self.check_member_lease(self.id(), now, true)?;
        let resource = service.try_into()?;
        let key = Key {
            resource_kind: 1,
            resource: service,
            subject_kind: 1,
            subject: self.id(),
            action: 1,
            direction: 1,
        };
        let policy_head = match self.service_policy(key, wall, now)? {
            Decision::Absent => None,
            Decision::Allow(id) => Some(id),
            _ => return Err(Error::Rpc(RpcFailure::ServiceAclDenied)),
        };
        let e = self
            .enrollment
            .as_ref()
            .ok_or(Error::Rpc(RpcFailure::ServiceRequiresEnrollment))?;
        let p = self
            .service_plane
            .as_mut()
            .ok_or(Error::Rpc(RpcFailure::ServiceNotEnabled))?;
        let (_, definition) = p
            .registry
            .definition(&service, &e.members, wall, now)
            .ok_or(Error::Rpc(RpcFailure::ServiceDefinitionUnavailable))?;
        let vip: IpAddr = if ipv6 {
            bee_core::service::registry::vip6(&service).into()
        } else {
            bee_core::service::registry::vip4(&service).into()
        };
        let mut targets = BTreeMap::new();
        let mut backends = Vec::new();
        for candidate in p.registry.candidates(&service, &e.members, wall, now) {
            let receive = Key {
                resource_kind: 1,
                resource: service,
                subject_kind: 1,
                subject: candidate.target,
                action: 3,
                direction: 1,
            };
            if !matches!(
                p.policy.authorize(receive, &e.members, wall, now),
                Decision::Absent | Decision::Allow(_)
            ) {
                continue;
            }

            if self
                .access_gate
                .management_view
                .as_ref()
                .is_some_and(|view| {
                    !view.ready.load(std::sync::atomic::Ordering::Acquire)
                        || !self.access_gate.service_resource_allowed(
                            view,
                            candidate.target,
                            resource,
                            wall,
                        )
                })
            {
                continue;
            }
            let Some(address) = self
                .access_gate
                .management_view
                .as_ref()
                .and_then(|view| view.address_for(candidate.target, ipv6, wall))
            else {
                continue;
            };
            if address == vip
                || targets
                    .insert(address, candidate.target)
                    .is_some_and(|old| old != candidate.target)
            {
                return Err(Error::Rpc(RpcFailure::ServiceProxyAddressConflict));
            }
            backends.push(SocketAddr::new(address, candidate.port));
        }
        backends.sort();
        backends.dedup();
        for peer in targets.values() {
            if *peer != self.id() {
                self.connect_mesh(*peer)?;
            }
        }
        Ok((
            Plan {
                listen: SocketAddr::new(vip, definition.virtual_port),
                backends,
                policy_head,
            },
            targets,
        ))
    }
}
