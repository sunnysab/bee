//! The explicitly clocked TCP attach seam of one validated direct Neighbor.
//!
//! Replacing the byte-stream mapping never moves Session, Counter, Path, Label or Hop key state:
//! the retired paths die through the existing `mark_down`, and every artifact of the replaced edge
//! is dropped, so neither an old verification context nor an old retransmission can continue on
//! the new connection.
use crate::{Node, stream::TcpFrames};
use bee_core::{Error, NodeId, Result, session::Mode, transport::is_unicast_target};
use std::{io, net::SocketAddr};

pub(crate) enum Carrier {
    Lab(TcpFrames),
    #[cfg(any(target_os = "linux", target_os = "windows"))]
    Native {
        frames: Box<crate::stream::NativeTcpFrames>,
        local: SocketAddr,
        remote: SocketAddr,
    },
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum SignalRole {
    Initiator,
    Responder,
}

/// Validation belongs to this stream, not to the UDP address used as its logical seat.
pub(crate) struct Edge {
    pub(crate) peer: NodeId,
    pub(crate) carrier: Carrier,
    pub(crate) until: u64,
    pub(crate) ready: bool,
    pub(crate) initial_signal_role: Option<SignalRole>,
}
impl Edge {
    pub(crate) fn new(peer: NodeId, carrier: Carrier) -> Self {
        Self {
            peer,
            carrier,
            until: 0,
            ready: false,
            initial_signal_role: None,
        }
    }

    /// Direction only governs the first handshake, not reauthentication of a READY carrier.
    pub(crate) fn allows_signal1(&self, local_role: SignalRole) -> bool {
        self.ready
            || self
                .initial_signal_role
                .is_none_or(|role| role == local_role)
    }
}

impl Carrier {
    pub(crate) fn poll_ready(
        &mut self,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        match self {
            Self::Lab(frames) => frames.poll_ready(cx),
            #[cfg(any(target_os = "linux", target_os = "windows"))]
            Self::Native { frames, .. } => frames.poll_ready(cx),
        }
    }

    pub(crate) fn enqueue(&mut self, frame: &[u8]) -> io::Result<()> {
        match self {
            Self::Lab(frames) => frames.enqueue(frame),
            #[cfg(any(target_os = "linux", target_os = "windows"))]
            Self::Native { frames, .. } => frames.enqueue(frame),
        }
    }
    /// Charges one verified Member CONTROL unit to this carrier, never to plain framing.
    ///
    /// Outbound Guest/TCP call sites charge through the carrier after verification; incoming
    /// control is already charged once by the Node's verified native path. Lab is a no-op.
    #[allow(dead_code)] // Outbound call sites land outside this file; framing never charges.
    pub(crate) fn charge_control(&self) -> Result<()> {
        match self {
            Self::Lab(_) => Ok(()),
            #[cfg(any(target_os = "linux", target_os = "windows"))]
            Self::Native { frames, .. } => charge_control(frames.permit()),
        }
    }
    pub(crate) fn enqueue_path(&mut self, path: bee_core::PathId, frame: &[u8]) -> io::Result<()> {
        match self {
            Self::Lab(frames) => frames.enqueue_path(path, frame),
            #[cfg(any(target_os = "linux", target_os = "windows"))]
            Self::Native { frames, .. } => frames.enqueue_path(path, frame),
        }
    }
    /// 无追踪的批次读取只被 Guest 数据面与测试使用。
    #[cfg(any(test, target_os = "linux"))]
    pub(crate) fn poll(&mut self, now: u64) -> io::Result<Vec<Vec<u8>>> {
        self.poll_tracked(now, |_, _, _| {})
    }
    #[cfg(any(test, target_os = "linux"))]
    pub(crate) fn poll_tracked(
        &mut self,
        now: u64,
        written: impl FnMut(bee_core::PathId, usize, bool),
    ) -> io::Result<Vec<Vec<u8>>> {
        match self {
            Self::Lab(frames) => frames.poll_tracked(now, written),
            #[cfg(any(target_os = "linux", target_os = "windows"))]
            Self::Native { frames, .. } => frames.poll_tracked(now, written),
        }
    }
    pub(crate) fn enqueue_local_publication(
        &mut self,
        sequence: u64,
        frame: &[u8],
    ) -> io::Result<()> {
        match self {
            Self::Lab(frames) => frames.enqueue_local_publication(sequence, frame),
            #[cfg(any(target_os = "linux", target_os = "windows"))]
            Self::Native { frames, .. } => frames.enqueue_local_publication(sequence, frame),
        }
    }
    #[cfg(any(target_os = "linux", windows))]
    pub(crate) fn discard_local_publications(&mut self, current: Option<u64>) {
        match self {
            Self::Lab(frames) => frames.discard_local_publications(current),
            #[cfg(any(target_os = "linux", target_os = "windows"))]
            Self::Native { frames, .. } => frames.discard_local_publications(current),
        }
    }
    pub(crate) fn mark_member_frames(
        &mut self,
        count: usize,
        packet: crate::node::member_firewall::QueuedPacket,
    ) -> io::Result<()> {
        match self {
            Self::Lab(frames) => frames.mark_member_frames(count, packet),
            #[cfg(any(target_os = "linux", target_os = "windows"))]
            Self::Native { frames, .. } => frames.mark_member_frames(count, packet),
        }
    }
    pub(crate) fn discard_member_tail(&mut self, count: usize) -> io::Result<()> {
        match self {
            Self::Lab(frames) => frames.discard_member_tail(count),
            #[cfg(any(target_os = "linux", target_os = "windows"))]
            Self::Native { frames, .. } => frames.discard_member_tail(count),
        }
    }
    pub(crate) fn poll_member_frames(
        &mut self,
        now: u64,
        current: Option<u64>,
        written: impl FnMut(bee_core::PathId, usize, bool),
        member: impl FnMut(&crate::node::member_firewall::QueuedPacket, bool) -> io::Result<()>,
    ) -> io::Result<Vec<Vec<u8>>> {
        match self {
            Self::Lab(frames) => frames.poll_member_frames(now, current, written, member),
            #[cfg(any(target_os = "linux", target_os = "windows"))]
            Self::Native { frames, .. } => frames.poll_member_frames(now, current, written, member),
        }
    }
    pub(crate) fn queued_path(&self, path: bee_core::PathId) -> (usize, usize) {
        match self {
            Self::Lab(frames) => frames.queued_path(path),
            #[cfg(any(target_os = "linux", target_os = "windows"))]
            Self::Native { frames, .. } => frames.queued_path(path),
        }
    }
    pub(crate) fn retain_path_ids(&self, paths: &mut std::collections::BTreeSet<bee_core::PathId>) {
        match self {
            Self::Lab(frames) => frames.retain_path_ids(paths),
            #[cfg(any(target_os = "linux", target_os = "windows"))]
            Self::Native { frames, .. } => frames.retain_path_ids(paths),
        }
    }
    pub(crate) fn has_queued_data(&self) -> bool {
        match self {
            Self::Lab(frames) => frames.has_queued_data(),
            #[cfg(any(target_os = "linux", target_os = "windows"))]
            Self::Native { frames, .. } => frames.has_queued_data(),
        }
    }
    pub(crate) fn queued_frames(&self) -> usize {
        match self {
            Self::Lab(frames) => frames.queued_frames(),
            #[cfg(any(target_os = "linux", target_os = "windows"))]
            Self::Native { frames, .. } => frames.queued_frames(),
        }
    }
    pub(crate) fn retained_bytes(&self) -> usize {
        match self {
            Self::Lab(frames) => frames.retained_bytes(),
            #[cfg(any(target_os = "linux", target_os = "windows"))]
            Self::Native { frames, .. } => frames.retained_bytes(),
        }
    }
    pub(crate) fn local_addr(&self) -> io::Result<SocketAddr> {
        match self {
            Self::Lab(frames) => frames.local_addr(),
            #[cfg(any(target_os = "linux", target_os = "windows"))]
            Self::Native { local, .. } => Ok(*local),
        }
    }
    pub(crate) fn peer_addr(&self) -> io::Result<SocketAddr> {
        match self {
            Self::Lab(frames) => frames.peer_addr(),
            #[cfg(any(target_os = "linux", target_os = "windows"))]
            Self::Native { remote, .. } => Ok(*remote),
        }
    }
    #[cfg(target_os = "linux")]
    pub(crate) fn check_native(&mut self, permit: &crate::permit::HostPermit) -> Result<()> {
        let Self::Native { frames, .. } = self else {
            return Err(Error::Invalid("TCP_NATIVE_CONTEXT_REQUIRED"));
        };
        require_native_context(Some(permit), frames.permit())?;
        let result = frames.check_live();
        // A closed carrier must reach poll's existing disconnect retirement, not block it.
        if result
            .as_ref()
            .is_err_and(|error| error.kind() == io::ErrorKind::NotConnected)
        {
            permit.check()?;
            return Ok(());
        }
        result.map_err(Into::into)
    }
}

#[cfg(target_os = "linux")]
fn charge_control(permit: &crate::permit::HostPermit) -> Result<()> {
    permit.core().charge_control(1)
}

#[cfg(target_os = "windows")]
fn charge_control(permit: &crate::permit::HostPermit) -> Result<()> {
    permit.check()?;
    permit.policy().charge_control(1)
}

#[cfg(target_os = "linux")]
fn require_native_context(
    node: Option<&crate::permit::HostPermit>,
    carrier: &crate::permit::HostPermit,
) -> Result<()> {
    let node = node.ok_or(Error::Invalid("TCP_NATIVE_CONTEXT_REQUIRED"))?;
    if !node.shares_state(carrier) {
        return Err(Error::Invalid("TCP_NATIVE_CAPABILITY_MISMATCH"));
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn validate_native_tuple(
    permit: &crate::permit::HostPermit,
    peer: NodeId,
    address: SocketAddr,
    udp_local: SocketAddr,
    tuple: (SocketAddr, SocketAddr),
    expected_peer: Option<NodeId>,
) -> Result<()> {
    use bee_core::native::Protocol;
    let (local, remote) = tuple;
    if expected_peer.is_some_and(|expected| expected != peer) {
        return Err(Error::Invalid("TCP_PEER_MISMATCH"));
    }
    permit.core().check_identity(peer)?;
    permit.core().check_peer(Protocol::Udp, peer, address)?;
    let udp_interface = permit.core().check_bind(Protocol::Udp, udp_local)?;
    let tcp_interface = match expected_peer {
        Some(_) => permit.core().check_outbound_source(Protocol::Tcp, local)?,
        None => permit.core().check_bind(Protocol::Tcp, local)?,
    };
    if udp_interface != tcp_interface
        || udp_local.is_ipv6() != local.is_ipv6()
        || address.is_ipv6() != remote.is_ipv6()
        || local.is_ipv6() != remote.is_ipv6()
    {
        return Err(Error::Invalid("TCP_NATIVE_TUPLE_MISMATCH"));
    }
    match expected_peer {
        Some(_) => {
            permit.core().check_peer(Protocol::Tcp, peer, remote)?;
        }
        None => {
            // Accepted source permission is not a claim that this source owns `peer`.
            permit.core().check_accept(Protocol::Tcp, local, remote)?;
        }
    }
    Ok(())
}

impl Node {
    /// Attaches one direct (ungoverned) TCP carrier.
    ///
    /// This is the ordinary-OS counterpart of [`Self::attach_native_tcp`]: the Node's transport
    /// policy admitted the tuple, and no permit owns the socket, so the carrier is attached as-is.
    pub fn attach_direct_tcp(
        &mut self,
        peer: NodeId,
        socket: usize,
        address: SocketAddr,
        transport: TcpFrames,
        wall: u64,
        now: u64,
    ) -> Result<()> {
        if self.native_io.native.is_some() {
            // A permit-backed Node opens its streams through the permit; a hand-built carrier
            // would bypass the declaration that is supposed to own it.
            return Err(Error::Invalid("TCP_UNGOVERNED_CARRIER_DENIED"));
        }
        self.attach_tcp(peer, socket, address, transport, wall, now)
    }

    /// A transport mapping only: it grants no reachability, Noise identity or Label permission.
    /// `wall` signs protocol frames and their expiry; `now` is the local monotonic millisecond
    /// clock that owns every lease, deadline and retransmission.
    pub fn attach_tcp(
        &mut self,
        peer: NodeId,
        socket: usize,
        address: SocketAddr,
        transport: TcpFrames,
        wall: u64,
        now: u64,
    ) -> Result<()> {
        // An unguarded carrier is a direct OS stream, so it is admissible only while this Node
        // runs the direct policy: a permit-backed Node opens its streams through the permit, and
        // attaching a hand-built one would bypass that declaration.
        if self.native_io.native.is_some() {
            return Err(Error::Invalid("TCP_UNGOVERNED_CARRIER_DENIED"));
        }
        let tuple = (transport.local_addr()?, transport.peer_addr()?);
        // Two different refusals, each with its own code: an unusable address *shape* is a
        // malformed carrier, while a well-shaped tuple the policy does not admit is a policy
        // decision. Collapsing them would report a policy refusal as a bad address.
        if !is_unicast_target(address) || !is_unicast_target(tuple.0) || !is_unicast_target(tuple.1)
        {
            return Err(Error::Decode(bee_core::DecodeError::InvalidValue {
                field: "TCP carrier tuple",
                reason: "addresses must be unicast targets",
            }));
        }
        self.transport_policy()
            .check_accept(bee_core::native::Protocol::Tcp, tuple.0, tuple.1)?;
        self.trust.member(&peer)?;
        if self.transports.sockets.get(socket).is_none()
            || !self
                .transports
                .neighbors
                .get(&peer)
                .is_some_and(|n| n.configured.contains(&address))
        {
            return Err(Error::Invalid("TCP_BOOTSTRAP_MISMATCH"));
        }
        // Two ceilings bound the direct carrier count, and the tighter one wins: the neighbor
        // table's carrier cap and the transport policy's declared connection ceiling. The latter
        // is the number `DirectPolicy` advertises, so it has to be enforced where carriers are
        // actually attached instead of only being declared.
        let ceiling = (self.limits.neighbors * 2).min(usize::from(
            self.transport_policy().limits().max_connections,
        ));
        if !self.transports.tcp.contains_key(&(socket, address))
            && self.transports.tcp.len() >= ceiling
        {
            return Err(Error::Transport(bee_core::TransportError::TcpLimited));
        }
        self.install_tcp(peer, socket, address, Carrier::Lab(transport), wall, now);
        Ok(())
    }

    /// Attaches a guarded native carrier; TCP/source addresses do not authenticate Mesh identity.
    #[cfg(target_os = "linux")]
    pub fn attach_native_tcp(
        &mut self,
        peer: NodeId,
        socket: usize,
        address: SocketAddr,
        mut transport: crate::stream::NativeTcpFrames,
        wall: u64,
        now: u64,
    ) -> Result<()> {
        self.native_operation(move |node| {
            node.check_native()?;
            require_native_context(node.native_io.native.as_ref(), transport.permit())?;
            node.trust.member(&node.id())?;
            node.trust.member(&peer)?;
            node.check_member_lease(peer, now, false)?;
            let permit = node
                .native_io
                .native
                .as_ref()
                .expect("checked native context");
            permit.core().check_identity(peer)?;
            if !node
                .transports
                .neighbors
                .get(&peer)
                .is_some_and(|n| n.configured.contains(&address))
            {
                return Err(Error::Invalid("TCP_BOOTSTRAP_MISMATCH"));
            }
            let udp = node
                .transports
                .sockets
                .get(socket)
                .ok_or(Error::Invalid("TCP_BOOTSTRAP_MISMATCH"))?;
            let udp_local = crate::native::check_udp_socket(permit, udp)?;
            let local = transport.local_addr()?;
            let remote = transport.peer_addr()?;
            node.check_host_endpoint(local.ip())?;
            node.check_host_endpoint(remote.ip())?;
            let permit = node
                .native_io
                .native
                .as_ref()
                .expect("checked native context");
            validate_native_tuple(
                permit,
                peer,
                address,
                udp_local,
                (local, remote),
                transport.expected_peer(),
            )?;
            if !node.transports.tcp.contains_key(&(socket, address))
                && node.transports.tcp.len() >= node.limits.neighbors * 2
            {
                return Err(Error::Transport(bee_core::TransportError::TcpLimited));
            }
            node.install_tcp(
                peer,
                socket,
                address,
                Carrier::Native {
                    frames: Box::new(transport),
                    local,
                    remote,
                },
                wall,
                now,
            );
            Ok(())
        })
    }

    /// 为指定 UDP socket 创建绑定同一网卡的出站 TCP 通道。
    #[cfg(target_os = "windows")]
    pub async fn native_tcp_client(
        &self,
        socket: usize,
        local: SocketAddr,
        peer: NodeId,
        remote: SocketAddr,
        now: u64,
    ) -> io::Result<crate::stream::NativeTcpFrames> {
        let permit = self.native_io.native.as_ref().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::PermissionDenied,
                "TCP_NATIVE_CONTEXT_REQUIRED",
            )
        })?;
        let udp =
            self.transports.sockets.get(socket).ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidInput, "TCP_BOOTSTRAP_MISMATCH")
            })?;
        crate::stream::native_client(permit, udp, local, peer, remote, now).await
    }

    /// 为指定 UDP socket 创建绑定同一网卡的 TCP 监听器。
    #[cfg(target_os = "windows")]
    pub fn native_tcp_listener(
        &self,
        socket: usize,
        local: SocketAddr,
    ) -> io::Result<crate::stream::NativeTcpListener> {
        let permit = self.native_io.native.as_ref().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::PermissionDenied,
                "TCP_NATIVE_CONTEXT_REQUIRED",
            )
        })?;
        let udp =
            self.transports.sockets.get(socket).ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidInput, "TCP_BOOTSTRAP_MISMATCH")
            })?;
        crate::stream::native_listener(permit, udp, local)
    }

    /// 绑定同一 Windows permit 的 TCP 通道，逐项核对 UDP 的网卡和传输策略。
    #[cfg(target_os = "windows")]
    pub fn attach_native_tcp(
        &mut self,
        peer: NodeId,
        socket: usize,
        address: SocketAddr,
        mut transport: crate::stream::NativeTcpFrames,
        wall: u64,
        now: u64,
    ) -> Result<()> {
        self.native_operation(move |node| {
            node.check_native()?;
            let permit = node
                .native_io
                .native
                .as_ref()
                .ok_or(Error::Invalid("TCP_NATIVE_CONTEXT_REQUIRED"))?;
            if !permit.shares_state(transport.permit()) {
                return Err(Error::Invalid("TCP_NATIVE_CAPABILITY_MISMATCH"));
            }
            node.trust.member(&node.id())?;
            node.trust.member(&peer)?;
            let policy = permit.policy();
            policy.check_identity(peer)?;
            policy.check_peer(bee_core::native::Protocol::Udp, peer, address)?;
            if !node
                .transports
                .neighbors
                .get(&peer)
                .is_some_and(|neighbor| neighbor.configured.contains(&address))
            {
                return Err(Error::Invalid("TCP_BOOTSTRAP_MISMATCH"));
            }
            let udp = node
                .transports
                .sockets
                .get(socket)
                .ok_or(Error::Invalid("TCP_BOOTSTRAP_MISMATCH"))?;
            let local = transport.local_addr()?;
            let remote = transport.peer_addr()?;
            transport.check_udp(udp)?;
            if udp.local_addr()?.is_ipv6() != local.is_ipv6()
                || address.is_ipv6() != remote.is_ipv6()
                || local.is_ipv6() != remote.is_ipv6()
            {
                return Err(Error::Invalid("TCP_NATIVE_TUPLE_MISMATCH"));
            }
            match transport.expected_peer() {
                Some(expected) if expected == peer => {
                    policy.check_peer(bee_core::native::Protocol::Tcp, peer, remote)?
                }
                Some(_) => return Err(Error::Invalid("TCP_PEER_MISMATCH")),
                None => {
                    policy.check_accept(bee_core::native::Protocol::Tcp, local, remote)?;
                }
            }
            let ceiling =
                (node.limits.neighbors * 2).min(usize::from(policy.limits().max_connections));
            if !node.transports.tcp.contains_key(&(socket, address))
                && node.transports.tcp.len() >= ceiling
            {
                return Err(Error::Transport(bee_core::TransportError::TcpLimited));
            }
            node.install_tcp(
                peer,
                socket,
                address,
                Carrier::Native {
                    frames: Box::new(transport),
                    local,
                    remote,
                },
                wall,
                now,
            );
            Ok(())
        })
    }

    fn install_tcp(
        &mut self,
        peer: NodeId,
        socket: usize,
        address: SocketAddr,
        transport: Carrier,
        wall: u64,
        now: u64,
    ) {
        let endpoint = crate::Endpoint {
            socket,
            address,
            tcp: true,
        };
        if self.retire_tcp(peer, endpoint) && !self.live(now).contains(&peer) {
            self.mark_down(peer, wall, now);
        }
        self.transports
            .tcp
            .insert((socket, address), Edge::new(peer, transport));
    }

    /// A replacement must never inherit authentication, retransmits or partial writes
    /// from the old stream. UDP and other streams on the same peer are independent.
    pub(super) fn retire_tcp(&mut self, peer: NodeId, endpoint: crate::Endpoint) -> bool {
        let key = (endpoint.socket, endpoint.address);
        if self
            .transports
            .tcp
            .get(&key)
            .is_none_or(|edge| edge.peer != peer)
        {
            return false;
        }
        self.transports.tcp.remove(&key);
        self.clear_neighbor_probe(peer, endpoint);
        self.session_engine.handshakes.retain(|_, h| {
            !(h.peer == peer
                && h.tcp
                && h.mode == Mode::NeighborAuth
                && h.socket == endpoint.socket
                && h.address == Some(endpoint.address))
        });
        self.challenges.retain(|_, c| {
            !(c.peer == peer
                && c.tcp
                && c.socket == endpoint.socket
                && c.address == endpoint.address)
        });
        let owned = |packet: &crate::Datagram| {
            packet.next == peer
                && packet.tcp
                && packet.socket == endpoint.socket
                && packet.address == endpoint.address
        };
        self.pending.retain(|_, p| !owned(&p.packet));
        self.responses.retain(|_, cached| {
            cached
                .ready_ingress
                .is_none_or(|(ingress, _)| ingress != endpoint)
        });
        for cached in self.responses.values_mut() {
            cached.output.retain(|packet| !owned(packet));
        }
        self.stats.tcp_disconnects += 1;
        true
    }
}

#[cfg(all(test, target_os = "linux"))]
mod native_tests {
    use super::*;

    #[test]
    fn verified_control_charge_is_one_shared_unit_per_carrier_frame() {
        let mut nodes = crate::experiment::setup_hop(1, &[], false).unwrap();
        // Synthetic metadata only; no native socket, frame or handshake is exercised here.
        crate::permit::tests::with_synthetic_native(&mut nodes[0], &[], |node| {
            let permit = node.native_io.native.as_ref().unwrap();
            let mut charged = 0;
            while charge_control(permit).is_ok() {
                charged += 1;
            }
            assert!(
                charged > 0,
                "the synthetic permit has a finite control budget"
            );
            assert!(charge_control(permit).is_err());
            assert!(
                permit.check().is_ok(),
                "budget exhaustion is not a revocation"
            );
        });
    }

    #[test]
    fn lab_carrier_never_charges_native_control() {
        let (frames, _other) = crate::stream::lab_pair(0).unwrap();
        let carrier = Carrier::Lab(frames);
        for _ in 0..128 {
            assert!(carrier.charge_control().is_ok());
        }
    }

    #[test]
    fn native_context_and_tuple_checks_do_not_fall_back_to_lab() {
        let mut nodes = crate::experiment::setup_hop(1, &[], false).unwrap();
        // Synthetic metadata only: no native socket, TCP handshake or successful attach.
        crate::permit::tests::with_synthetic_native(&mut nodes[0], &[], |node| {
            let permit = node.native_io.native.as_ref().unwrap();
            let clone = permit.clone();
            assert!(require_native_context(Some(permit), &clone).is_ok());
            assert!(matches!(
                require_native_context(None, &clone),
                Err(Error::Invalid("TCP_NATIVE_CONTEXT_REQUIRED"))
            ));
            let logical: SocketAddr = "192.0.2.2:49000".parse().unwrap();
            let local: SocketAddr = "192.0.2.1:49001".parse().unwrap();
            let remote: SocketAddr = "192.0.2.2:49001".parse().unwrap();
            assert!(matches!(
                validate_native_tuple(
                    permit,
                    node.id(),
                    logical,
                    local,
                    (local, remote),
                    Some([0; 32])
                ),
                Err(Error::Invalid("TCP_PEER_MISMATCH"))
            ));
            // A UDP-only authorization grants neither an active TCP source nor a listener.
            assert!(matches!(
                validate_native_tuple(
                    permit,
                    node.id(),
                    logical,
                    local,
                    (local, remote),
                    Some(node.id())
                ),
                Err(Error::Rpc(bee_core::RpcFailure::PermissionDenied))
            ));
            assert!(matches!(
                validate_native_tuple(permit, node.id(), logical, local, (local, remote), None),
                Err(Error::Rpc(bee_core::RpcFailure::PermissionDenied))
            ));
            assert!(permit.check().is_ok());
        });
    }
}
