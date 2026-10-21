//! The explicitly clocked TLS attach seam of one validated direct Neighbor.
//!
//! Replacing the byte-stream mapping never moves Session, Counter, Path, Label or Hop key state:
//! the retired paths die through the existing `mark_down`, and every artifact of the replaced edge
//! is dropped, so neither an old verification context nor an old retransmission can continue on
//! the new connection.
use crate::{Node, stream::TlsFrames};
use mesh_core::{Error, NodeId, Result, session::Mode, transport::NetScope};
use std::net::SocketAddr;

impl Node {
    /// A transport mapping only: it grants no reachability, Noise identity or Label permission.
    /// `wall` signs protocol frames and their expiry; `now` is the local monotonic millisecond
    /// clock that owns every lease, deadline and retransmission.
    pub fn attach_tls(
        &mut self,
        peer: NodeId,
        socket: usize,
        address: SocketAddr,
        transport: TlsFrames,
        wall: u64,
        now: u64,
    ) -> Result<()> {
        if self.scope != NetScope::LoopbackLab
            || !address.ip().is_loopback()
            || !transport.peer_addr()?.ip().is_loopback()
            || !transport.local_addr()?.ip().is_loopback()
        {
            return Err(Error::Invalid("TLS_LAB_SCOPE_REQUIRED"));
        }
        self.trust.member(&peer)?;
        if self.sockets.get(socket).is_none()
            || !self
                .neighbors
                .get(&peer)
                .is_some_and(|n| n.configured.contains(&address))
        {
            return Err(Error::Invalid("TLS_BOOTSTRAP_MISMATCH"));
        }
        if !self.tls.contains_key(&(socket, address)) && self.tls.len() >= self.limits.neighbors * 2
        {
            return Err(Error::Invalid("TLS_RESOURCE_LIMITED"));
        }
        // A Noise half-open of the replaced edge must not resume over the new connection, so its
        // state and the local challenges of the retired tuple go before the old paths die.
        self.retire_edge(peer);
        self.mark_down(peer, wall, now);
        // Invalidation may stage ABORT retries to the failed leg; never migrate those retries
        // onto the new mapping. Notifications to surviving legs remain queued normally.
        self.retire_queues(peer);
        self.tls.insert((socket, address), (peer, transport));
        Ok(())
    }

    /// Drops only this Neighbor's unverified edge context: NeighborAuth HalfOpen states and the
    /// local probe challenges of the retired tuple. End-to-end Sessions, Counters and unrelated
    /// Neighbors are untouched.
    fn retire_edge(&mut self, peer: NodeId) {
        self.handshakes
            .retain(|_, h| h.peer != peer || h.mode != Mode::NeighborAuth);
        self.challenges
            .retain(|_, challenge| challenge.peer != peer);
    }

    /// Drops the queued control frames and cached answers still addressed to the replaced
    /// Neighbor. A NeighborAuth Signal is always direct, so `next == peer` covers it. The replay
    /// cache, the rate buckets and confirmed end-to-end state stay; a late ABORT is still bounded
    /// by its own PathID/generation.
    fn retire_queues(&mut self, peer: NodeId) {
        self.pending
            .retain(|_, pending| pending.packet.next != peer);
        for cached in self.responses.values_mut() {
            cached.output.retain(|packet| packet.next != peer);
        }
    }
}
