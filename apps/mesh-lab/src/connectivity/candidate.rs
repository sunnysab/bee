//! Discovered-Neighbor entry: one lookup result is an address, not an identity proof.
//!
//! The caller asserts which *identity* it trusts (already in `Trust`); the address itself buys
//! exactly one attempt at the existing Cookie → signature → membership → Noise → mutual READY
//! chain. Nothing here creates a Path, Hop key, Session, Label, route or forward permission, and
//! nothing here writes `configured` or calls the trusted admission helpers.
use crate::{Bucket, Neighbor, Node, PEER_IO_BUDGET_BYTES, REBIND_MAX_ENDPOINTS};
use mesh_core::{Error, NodeId, PathId, Result, session::Mode, transport::NetScope};
use std::{
    collections::{BTreeMap, BTreeSet},
    net::SocketAddr,
};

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
        // Explicit lab scopes only: a Native permit or a ControlledPublic deployment must decide
        // this through its own reviewed gate, never through a lookup result.
        if !self.require_hop_auth
            || !matches!(self.scope, NetScope::LoopbackLab | NetScope::IsolatedLab)
        {
            return Err(Error::Invalid("DISCOVERED_NEIGHBOR_UNSUPPORTED"));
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
            || !self.peer_address_permitted(peer, address)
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
        let mut created = false;
        if !self.neighbors.contains_key(&peer) {
            if self.neighbors.len() >= self.limits.neighbors {
                return Err(Error::Invalid("NEIGHBOR_RESOURCE_LIMITED"));
            }
            let (burst, per_second) = (self.limits.neighbor.burst, self.limits.neighbor.per_second);
            // Placeholder for a trusted identity: no configured address, no validated tuple and no
            // route. `dynamic` is the existing marker for "not operator-configured", so the
            // ordinary idle reaping and the post-auth route publication apply unchanged.
            self.neighbors.insert(
                peer,
                Neighbor {
                    mtus: BTreeMap::new(),
                    configured: BTreeSet::new(),
                    validated: BTreeMap::new(),
                    endpoints: BTreeMap::new(),
                    dynamic: true,
                    input: Bucket::new(PEER_IO_BUDGET_BYTES, PEER_IO_BUDGET_BYTES),
                    output: Bucket::new(PEER_IO_BUDGET_BYTES, PEER_IO_BUDGET_BYTES),
                    signatures: Bucket::new(burst, per_second),
                },
            );
            created = true;
        }
        let known = self.neighbors[&peer].endpoints.contains_key(&address);
        if !known && self.neighbors[&peer].endpoints.len() >= REBIND_MAX_ENDPOINTS {
            if created {
                self.neighbors.remove(&peer);
            }
            return Err(Error::Invalid("REBIND_ENDPOINT_CAPACITY"));
        }
        if !known {
            // Zero deadline: addressable for this attempt only. A live deadline would make the
            // address a send target and a PROBE destination before any authentication.
            self.neighbors
                .get_mut(&peer)
                .expect("checked neighbor")
                .endpoints
                .insert(address, 0);
        }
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
