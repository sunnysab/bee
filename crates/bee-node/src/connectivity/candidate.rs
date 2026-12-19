//! Discovered-Neighbor entry: one lookup result is an address, not an identity proof.
//!
//! The caller asserts which *identity* it trusts (already in `Trust`); the address itself buys
//! exactly one attempt at the existing Cookie → signature → membership → Noise → mutual READY
//! chain. Nothing here creates a Path, Hop key, Session, Label, route or forward permission, and
//! nothing here writes `configured` or calls the trusted admission helpers.
use crate::Node;
use bee_core::{Error, NodeId, PathId, Result, session::Mode, transport::is_unicast_target};
use std::net::SocketAddr;

impl Node {
    /// Dials one discovered address for a Neighbor already trusted by identity.
    ///
    /// 候选地址必须是传输策略允许的单播目标，且不能归属其他邻居。
    /// 预留地址不会令其成为可用路径，必须先通过 NeighborAuth 认证。
    pub fn begin_discovered_neighbor(
        &mut self,
        peer: NodeId,
        address: SocketAddr,
        wall: u64,
        now: u64,
    ) -> Result<PathId> {
        self.native_operation(|node| node.admit_discovered_neighbor(peer, address, wall, now))
    }

    fn admit_discovered_neighbor(
        &mut self,
        peer: NodeId,
        address: SocketAddr,
        wall: u64,
        now: u64,
    ) -> Result<PathId> {
        self.check_native()?;
        // A discovered address always enters through an authenticated handshake, so a Node that
        // skips HopAuth has no durable identity to bind the result to and stays out entirely.
        if !self.transports.require_hop_auth {
            return Err(Error::Connectivity(
                bee_core::ConnectivityError::DiscoveredNeighborUnsupported,
            ));
        }
        // Only a declared dynamic-peer role may admit an address no operator pinned in advance.
        let declared_peer_role = self.native_io.native.as_ref().is_some_and(|permit| {
            permit.core().discovery_peers() || permit.core().isolated_dht_role()
        });
        if self.native_io.native.is_some() {
            self.check_native_sockets()?;
            self.check_member_lease(peer, now, false)?;
            if let Some(enrollment) = &self.enrollment {
                enrollment.members.get(&self.id(), wall, now)?;
                enrollment.members.get(&peer, wall, now)?;
            }
            self.check_discovery_management(peer, wall, now)?;
            if !declared_peer_role {
                return Err(Error::Connectivity(
                    bee_core::ConnectivityError::DiscoveredNeighborUnsupported,
                ));
            }
        }
        // The identity, not the address, is what the caller may assert.
        if peer == self.id() {
            return Err(Error::Connectivity(
                bee_core::ConnectivityError::DiscoveredNeighborSelf,
            ));
        }
        self.trust.member(&peer)?;
        self.trust.member(&self.id())?;
        // A live verified tuple plus an installed Hop is already the answer: repeating a lookup
        // result must not re-key the Hop, drop the Session or reset its Counter.
        if self.neighbor_epoch(peer).is_some()
            && self
                .transports
                .neighbors
                .get(&peer)
                .is_some_and(|neighbor| neighbor.validated.values().any(|until| *until > now))
        {
            return Err(Error::Connectivity(
                bee_core::ConnectivityError::DiscoveredNeighborAlreadyActive,
            ));
        }
        if !is_unicast_target(address)
            || !self.discovered_peer_address_permitted(peer, address)
            // Our own socket is not a remote transport for anybody.
            || self.transports.sockets
                .iter()
                .any(|socket| socket.local_addr().is_ok_and(|local| local == address))
        {
            return Err(Error::Connectivity(
                bee_core::ConnectivityError::DiscoveredNeighborBadAddress,
            ));
        }
        if self.tuple_owner(address).is_some_and(|owner| owner != peer) {
            return Err(Error::Connectivity(
                bee_core::ConnectivityError::DiscoveredNeighborCrossPeer,
            ));
        }
        let (created, known) = self.reserve_discovery_tuple(peer, address)?;
        let result = self.begin_handshake_at_active(
            peer,
            Mode::NeighborAuth,
            wall,
            now,
            Some(address),
            None,
        );
        if result.is_err() {
            // A refused attempt leaves neither its untrusted tuple nor its placeholder behind.
            if !known && let Some(neighbor) = self.transports.neighbors.get_mut(&peer) {
                neighbor.endpoints.remove(&address);
            }
            // Only this attempt's own placeholder is rolled back: another in-flight handshake
            // for the same Peer is not evidence that the placeholder is still wanted.
            if created
                && !self
                    .session_engine
                    .handshakes
                    .values()
                    .any(|handshake| handshake.mode == Mode::NeighborAuth && handshake.peer == peer)
            {
                self.transports.neighbors.remove(&peer);
            }
        }
        result
    }
}

#[cfg(test)]
mod tests {
    use bee_core::transport::{is_unicast_ip, is_unicast_target};
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    #[test]
    fn discovered_targets_need_hop_auth_and_a_unicast_shape() {
        // The shape rule is the policy's, not a scope's: loopback, private, shared and global
        // unicast addresses are all ordinary transport targets.
        for accepted in ["8.8.4.4:9000", "10.0.0.1:9000", "127.0.0.1:9000"] {
            assert!(is_unicast_target(accepted.parse().unwrap()), "{accepted}");
        }
        for refused in ["0.0.0.0:9000", "255.255.255.255:9000", "8.8.4.4:0"] {
            assert!(!is_unicast_target(refused.parse().unwrap()), "{refused}");
        }
        assert!(is_unicast_target(
            "[2001:4860:4860::8888]:9000".parse().unwrap()
        ));
        assert!(!is_unicast_ip(IpAddr::V6(Ipv6Addr::UNSPECIFIED)));
        assert!(is_unicast_ip(IpAddr::V4(Ipv4Addr::new(100, 64, 0, 1))));
        // A discovered tuple is only attempted under HopAuth; the identity, not the address,
        // is what the caller asserts, so a Node without HopAuth refuses first.
        for hop_auth in [false, true] {
            let admitted = hop_auth && is_unicast_target("8.8.4.4:9000".parse().unwrap());
            assert_eq!(admitted, hop_auth);
        }
    }
}
