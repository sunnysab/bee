//! Converts current signed discovery and local ACL into a narrow, expiring TCP forwarding plan.
use super::*;
use std::net::{IpAddr, SocketAddr};
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Plan {
    pub listen: SocketAddr,
    pub backends: Vec<SocketAddr>,
    pub policy_head: Option<[u8; 32]>,
}
impl Node {
    pub fn service_proxy_plan(
        &mut self,
        service: [u8; 16],
        ipv6: bool,
        wall: u64,
        now: u64,
    ) -> Result<Plan> {
        self.check_member_lease(self.id(), now, true)?;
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
            _ => return Err(Error::Invalid("M6_SERVICE_ACL_DENIED")),
        };
        let e = self
            .enrollment
            .as_ref()
            .ok_or(Error::Invalid("M6_REQUIRES_ENROLLMENT"))?;
        let p = self
            .service_plane
            .as_mut()
            .ok_or(Error::Invalid("M6_SERVICE_NOT_ENABLED"))?;
        let (_, definition) = p
            .registry
            .definition(&service, &e.members, wall, now)
            .ok_or(Error::Invalid("SERVICE_DEFINITION_UNAVAILABLE"))?;
        let vip: IpAddr = if ipv6 {
            mesh_core::service::registry::vip6(&service).into()
        } else {
            mesh_core::service::registry::vip4(&service).into()
        };
        let mut members = std::collections::BTreeMap::new();
        let mut backends = Vec::new();
        for candidate in p.registry.candidates(&service, &e.members, wall, now) {
            let pair = super::bridge::node_ips(candidate.target);
            let address = if ipv6 { pair.1 } else { pair.0 };
            if address == vip
                || members
                    .insert(address, candidate.target)
                    .is_some_and(|old| old != candidate.target)
            {
                return Err(Error::Invalid("M6_PROXY_ADDRESS_CONFLICT"));
            }
            backends.push(SocketAddr::new(address, candidate.port));
        }
        backends.sort();
        backends.dedup();
        for peer in members.values() {
            self.connect_mesh(*peer)?;
        }
        Ok(Plan {
            listen: SocketAddr::new(vip, definition.virtual_port),
            backends,
            policy_head,
        })
    }
}
