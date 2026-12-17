//! Bootstrap observations are finite local facts, never a membership or path grant.
use crate::{Endpoint, Node};
use bee_core::NodeId;
use std::net::SocketAddr;

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
const MAX_OBSERVATIONS: usize = 8;
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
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
            .native_io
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
                    && self.transports.udp_available(fact.socket)
                    && self
                        .transports
                        .sockets
                        .get(fact.socket)
                        .is_some_and(|s| s.generation() == fact.generation)
                    && e.autonomy.seeds.contains_key(&fact.bootstrap)
                    && self.check_member_lease(fact.bootstrap, now, false).is_ok()
                    && self
                        .transports
                        .sockets
                        .get(fact.socket)
                        .and_then(|s| s.local_addr().ok())
                        == Some(fact.local_addr)
                    && !self
                        .transports
                        .tcp
                        .contains_key(&(fact.socket, fact.server))
                    && self
                        .transports
                        .neighbors
                        .get(&fact.bootstrap)
                        .is_some_and(|n| {
                            n.validated
                                .get(&(fact.socket, fact.server))
                                .is_some_and(|until| *until > now)
                        })
            })
            .cloned()
            .collect()
    }

    /// Whether a reflected external address is outside what this Node may publish.
    ///
    /// A bootstrap peer is untrusted for this fact: a hostile member can report any address, and
    /// the observation is stored, published as an endpoint hint and used to suppress DHT and punch
    /// families. See [`reflected_observation_refused`] for the rule itself.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    fn external_observation_refused(&self, ip: std::net::IpAddr) -> bool {
        // A permit that declares the address keeps its own answer: `check_endpoint` above already
        // decided whether the declaration admits this tuple.
        if self.native_io.native.is_some() {
            return false;
        }
        let local: Vec<SocketAddr> = self
            .transports
            .sockets
            .iter()
            .filter_map(|socket| socket.local_addr().ok())
            .collect();
        reflected_observation_refused(ip, &local)
    }

    // Called only after signature, origin, exact tuple and pending challenge validation.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub(crate) fn observe_bootstrap_address(
        &mut self,
        bootstrap: NodeId,
        endpoint: Endpoint,
        external_addr: SocketAddr,
        now: u64,
    ) {
        if self.check_native().is_err()
            || self.check_member_lease(bootstrap, now, false).is_err()
            || self
                .transports
                .tcp
                .contains_key(&(endpoint.socket, endpoint.address))
        {
            return;
        }
        let Some(local_addr) = self
            .transports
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
            || self.external_observation_refused(ip)
            || self
                .transport_policy()
                .check_endpoint(bee_core::native::Protocol::Udp, external_addr)
                .is_err()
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
                generation: self.transports.sockets[endpoint.socket].generation(),
                local_addr,
                server: endpoint.address,
                external_addr,
                observed_at: now,
                expires_at: now.saturating_add(OBSERVATION_TTL_MS),
            },
        );
    }
}

/// The address-shape rule for a reflected external observation on a permit-less Node.
///
/// A host whose every bound socket is loopback (or a CGNAT wildcard socket) runs a loopback lab,
/// where a reflected loopback tuple is the honest answer. Any other host keeps only a public,
/// routable WAN observation, so a member cannot turn it into an advertised loopback/LAN/CGNAT
/// endpoint hint that then suppresses DHT and punch families.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) fn reflected_observation_refused(ip: std::net::IpAddr, local: &[SocketAddr]) -> bool {
    let local_lab = !local.is_empty()
        && local.iter().all(|address| {
            address.ip().is_loopback()
                || bee_core::transport::is_shared_address_space(address.ip())
                || address.ip().is_unspecified()
        });
    if local_lab {
        return false;
    }
    match ip {
        std::net::IpAddr::V4(ip) => {
            !bee_core::native::public_dht_target(std::net::SocketAddrV4::new(ip, 1))
        }
        std::net::IpAddr::V6(_) => true,
    }
}
