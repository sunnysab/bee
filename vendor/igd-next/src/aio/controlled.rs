//! Host-provided datagram transport for controlled mapping requests.

use std::{future::Future, io, net::SocketAddr, pin::Pin};

use crate::GatewayBinding;

/// A cancellable I/O operation owned by its caller.
pub type IoFuture<'a, T> = Pin<Box<dyn Future<Output = io::Result<T>> + Send + 'a>>;

/// Gateway protocol using the datagram.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Protocol {
    /// Port Control Protocol.
    Pcp,
    /// NAT Port Mapping Protocol.
    NatPmp,
    /// UPnP SSDP discovery (not yet supported by portmapper).
    UpnpSsdp,
}

/// Scope of a datagram's use.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Purpose {
    /// Probe, create, or renew while the host permits live operations.
    Live,
    /// Delete only the specified owned lease, even if live authorization was revoked.
    Cleanup {
        /// Internal port of the owned lease.
        internal_port: u16,
        /// Granted external port.
        external_port: u16,
        /// PCP mapping nonce, absent for NAT-PMP.
        nonce: Option<[u8; 12]>,
    },
}

/// One exclusively owned datagram; implementations enforce the actual socket, peer and bytes.
///
/// `recv` must reject truncated datagrams, and return at most the supplied buffer length.
/// `connect` must not transmit data. No operation may silently replace or rebind the socket.
pub trait Datagram: std::fmt::Debug + Send + Sync {
    /// Actual local socket address.
    fn local_addr(&self) -> io::Result<SocketAddr>;
    /// Connect to the checked peer without sending.
    fn connect(&self, target: SocketAddr) -> io::Result<()>;
    /// Send a complete datagram after checking the actual bytes and peer.
    fn send<'a>(&'a self, bytes: &'a [u8]) -> IoFuture<'a, usize>;
    /// Receive from the connected peer, rejecting truncation.
    fn recv<'a>(&'a self, bytes: &'a mut [u8]) -> IoFuture<'a, usize>;
}

/// Creates an owned checked socket; this interface is plumbing, not host authorization.
///
/// The implementation must enforce binding, target, bytes, lifetime and purpose at I/O time.
pub trait Factory: std::fmt::Debug + Send + Sync {
    /// Create a socket for precisely this binding, protocol and purpose.
    fn datagram(&self, binding: &GatewayBinding, protocol: Protocol, purpose: Purpose)
        -> io::Result<Box<dyn Datagram>>;
}
