//! Discovered-Neighbor entry: one lookup result is an address, not an identity proof.
//!
//! The caller asserts which *identity* it trusts (already in `Trust`); the address itself buys
//! exactly one attempt at the existing Cookie → signature → membership → Noise → mutual READY
//! chain. Nothing here creates a Path, Hop key, Session, Label, route or forward permission, and
//! nothing here writes `configured` or calls the trusted admission helpers.
use crate::Node;
use mesh_core::{Error, NodeId, PathId, Result, session::Mode, transport::NetScope};
use std::net::SocketAddr;

fn supported_scope(
    hop_auth: bool,
    scope: NetScope,
    native_role: bool,
    address: SocketAddr,
) -> bool {
    hop_auth
        && (matches!(scope, NetScope::LoopbackLab | NetScope::IsolatedLab)
            || (scope == NetScope::ControlledPublic && native_role && address.is_ipv4()))
}

impl Node {
    /// Dials one discovered address for a Neighbor already trusted by identity.
    ///
    /// The address is untrusted: it must be permitted by the active scope, may not already belong
    /// to another Peer, and is admitted with a zero deadline so no send target, probe, live link
    /// or route can select it. Only the authenticated install path of the existing NeighborAuth
    /// chain promotes the tuple afterwards.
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
        let native_role = self
            .native
            .as_ref()
            .is_some_and(|permit| permit.core().discovery_peers());
        let native_allowed =
            self.scope == NetScope::ControlledPublic && native_role && address.is_ipv4();
        if !supported_scope(self.require_hop_auth, self.scope, native_role, address) {
            return Err(Error::Invalid("DISCOVERED_NEIGHBOR_UNSUPPORTED"));
        }
        if native_allowed {
            self.check_native_sockets()?;
            self.check_member_lease(peer, now, false)?;
            if let Some(enrollment) = &self.enrollment {
                enrollment.members.get(&self.id(), wall, now)?;
                enrollment.members.get(&peer, wall, now)?;
            }
            self.check_discovery_management(peer, wall, now)?;
        }
        // The identity, not the address, is what the caller may assert.
        if peer == self.id() {
            return Err(Error::Invalid("DISCOVERED_NEIGHBOR_SELF"));
        }
        self.trust.member(&peer)?;
        self.trust.member(&self.id())?;
        // A live verified tuple plus an installed Hop is already the answer: repeating a lookup
        // result must not re-key the Hop, drop the Session or reset its Counter.
        if self.neighbor_epoch(peer).is_some()
            && self
                .neighbors
                .get(&peer)
                .is_some_and(|neighbor| neighbor.validated.values().any(|until| *until > now))
        {
            return Err(Error::Invalid("DISCOVERED_NEIGHBOR_ALREADY_ACTIVE"));
        }
        if address.port() == 0
            || address.ip().is_unspecified()
            || address.ip().is_multicast()
            || !self.discovered_peer_address_permitted(peer, address)
            // Our own socket is not a remote transport for anybody.
            || self
                .sockets
                .iter()
                .any(|socket| socket.local_addr().is_ok_and(|local| local == address))
        {
            return Err(Error::Invalid("DISCOVERED_NEIGHBOR_BAD_ADDRESS"));
        }
        if self.tuple_owner(address).is_some_and(|owner| owner != peer) {
            return Err(Error::Invalid("DISCOVERED_NEIGHBOR_CROSS_PEER"));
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
            if !known && let Some(neighbor) = self.neighbors.get_mut(&peer) {
                neighbor.endpoints.remove(&address);
            }
            // Only this attempt's own placeholder is rolled back: another in-flight handshake
            // for the same Peer is not evidence that the placeholder is still wanted.
            if created
                && !self
                    .handshakes
                    .values()
                    .any(|handshake| handshake.mode == Mode::NeighborAuth && handshake.peer == peer)
            {
                self.neighbors.remove(&peer);
            }
        }
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn discovered_scope_requires_hop_auth_and_explicit_native_udp4_role() {
        let v4 = "8.8.4.4:9000".parse().unwrap();
        let v6 = "[2001:4860:4860::8888]:9000".parse().unwrap();
        assert!(!supported_scope(false, NetScope::LoopbackLab, false, v4));
        assert!(supported_scope(true, NetScope::LoopbackLab, false, v4));
        assert!(supported_scope(true, NetScope::IsolatedLab, false, v6));
        assert!(!supported_scope(
            true,
            NetScope::ControlledPublic,
            false,
            v4
        ));
        assert!(!supported_scope(true, NetScope::ControlledPublic, true, v6));
        assert!(!supported_scope(
            false,
            NetScope::ControlledPublic,
            true,
            v4
        ));
        assert!(supported_scope(true, NetScope::ControlledPublic, true, v4));
    }
}
