//! Bootstrap observations are finite local facts, never a membership or path grant.
use crate::{Endpoint, Node};
use mesh_core::NodeId;
use std::net::SocketAddr;

const MAX_OBSERVATIONS: usize = 8;
const OBSERVATION_TTL_MS: u64 = 30_000;

/// The address an explicitly configured bootstrap reported after a matching UDP PROBE.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BootstrapObservation {
    pub bootstrap: NodeId,
    pub socket: usize,
    pub generation: u64,
    pub local_addr: SocketAddr,
    pub server: SocketAddr,
    pub external_addr: SocketAddr,
    pub observed_at: u64,
    pub expires_at: u64,
}

impl Node {
    /// Current observations only; neither these facts nor their publication establish a path.
    pub fn bootstrap_observations(&self, now: u64) -> Vec<BootstrapObservation> {
        if self
            .native
            .as_ref()
            .is_some_and(|permit| permit.check().is_err())
            || self.check_member_lease(self.id(), now, false).is_err()
        {
            return Vec::new();
        }
        let Some(e) = &self.enrollment else {
            return Vec::new();
        };
        e.autonomy
            .reflections
            .values()
            .filter(|fact| {
                fact.expires_at > now
                    && self
                        .sockets
                        .get(fact.socket)
                        .is_some_and(|s| s.generation() == fact.generation)
                    && e.autonomy.seeds.contains_key(&fact.bootstrap)
                    && self.check_member_lease(fact.bootstrap, now, false).is_ok()
                    && self
                        .sockets
                        .get(fact.socket)
                        .and_then(|s| s.local_addr().ok())
                        == Some(fact.local_addr)
                    && !self.tcp.contains_key(&(fact.socket, fact.server))
                    && self.neighbors.get(&fact.bootstrap).is_some_and(|n| {
                        n.validated
                            .get(&(fact.socket, fact.server))
                            .is_some_and(|until| *until > now)
                    })
            })
            .cloned()
            .collect()
    }

    // Called only after signature, origin, exact tuple and pending challenge validation.
    pub(crate) fn observe_bootstrap_address(
        &mut self,
        bootstrap: NodeId,
        endpoint: Endpoint,
        external_addr: SocketAddr,
        now: u64,
    ) {
        if self.check_native().is_err()
            || self.check_member_lease(bootstrap, now, false).is_err()
            || self.tcp.contains_key(&(endpoint.socket, endpoint.address))
        {
            return;
        }
        let Some(local_addr) = self
            .sockets
            .get(endpoint.socket)
            .and_then(|s| s.local_addr().ok())
        else {
            return;
        };
        let ip = external_addr.ip();
        if local_addr.is_ipv4() != external_addr.is_ipv4()
            || external_addr.port() == 0
            || ip.is_unspecified()
            || ip.is_multicast()
            || matches!(ip, std::net::IpAddr::V4(ip) if ip.is_broadcast())
            || matches!(ip, std::net::IpAddr::V6(ip) if ip.to_ipv4_mapped().is_some())
            || (self.native.is_none() && !self.scope.permits_address(ip))
        {
            return;
        }
        let Some(e) = self.enrollment.as_mut() else {
            return;
        };
        if !e.autonomy.seeds.contains_key(&bootstrap) {
            return;
        }
        let key = (bootstrap, endpoint.socket);
        // An already advertised local tuple needs no expiring reflection or extra signed version.
        if external_addr == local_addr {
            e.autonomy.reflections.remove(&key);
            return;
        }
        if !e.autonomy.reflections.contains_key(&key)
            && e.autonomy.reflections.len() >= MAX_OBSERVATIONS
        {
            return;
        }
        e.autonomy.reflections.insert(
            key,
            BootstrapObservation {
                bootstrap,
                socket: endpoint.socket,
                generation: self.sockets[endpoint.socket].generation(),
                local_addr,
                server: endpoint.address,
                external_addr,
                observed_at: now,
                expires_at: now.saturating_add(OBSERVATION_TTL_MS),
            },
        );
    }
}
