//! Host-provided transports for controlled mapping requests.

use std::{future::Future, io, net::SocketAddr, pin::Pin};

use crate::GatewayBinding;

/// HTTP/1 codec for a caller-owned stream; it performs no authorization or connection.
#[cfg(feature = "aio_tokio")]
pub use super::tokio::http_with_io;

/// A cancellable I/O operation owned by its caller.
pub type IoFuture<'a, T> = Pin<Box<dyn Future<Output = io::Result<T>> + Send + 'a>>;

/// Gateway protocol using the datagram.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Protocol {
    /// Port Control Protocol.
    Pcp,
    /// NAT Port Mapping Protocol.
    NatPmp,
    /// UPnP SSDP discovery over an unconnected controlled datagram.
    UpnpSsdp,
}

/// Scope of a datagram's use.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Purpose {
    /// Probe, create, or renew while the host permits live operations.
    Live,
    /// Bounded ownership queries and deletion of the specified lease when the host permits cleanup.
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
    /// Send to an explicit destination without connecting the socket.
    fn send_to<'a>(&'a self, _bytes: &'a [u8], _target: SocketAddr) -> IoFuture<'a, usize> {
        Box::pin(async { Err(io::ErrorKind::Unsupported.into()) })
    }
    /// Receive an unconnected datagram and its source; reject truncation.
    fn recv_from<'a>(&'a self, _bytes: &'a mut [u8]) -> IoFuture<'a, (usize, SocketAddr)> {
        Box::pin(async { Err(io::ErrorKind::Unsupported.into()) })
    }
}

/// HTTP method supported by the controlled transport.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Method {
    /// Fetch a device description or schema.
    Get,
    /// Send a SOAP action.
    Post,
}

/// Owned HTTP request metadata; this is not authorization.
#[derive(Debug, Clone)]
pub struct HttpRequest {
    /// Literal destination.
    pub target: SocketAddr,
    /// Request method.
    pub method: Method,
    /// Origin-form path and optional query.
    pub path_and_query: String,
    /// Additional SOAPAction and Content-Type headers.
    pub headers: Vec<(String, String)>,
    /// Request body.
    pub body: Vec<u8>,
}

/// Creates an owned checked socket; this interface is plumbing, not host authorization.
///
/// The implementation must enforce binding, target, bytes, lifetime and purpose at I/O time.
pub trait Factory: std::fmt::Debug + Send + Sync {
    /// Create a socket for precisely this binding, protocol and purpose.
    fn datagram(&self, binding: &GatewayBinding, protocol: Protocol, purpose: Purpose)
        -> io::Result<Box<dyn Datagram>>;

    /// Execute one HTTP request without fallback; dropping the future cancels its I/O.
    fn http<'a>(
        &'a self,
        _binding: &'a GatewayBinding,
        _purpose: Purpose,
        _request: HttpRequest,
    ) -> IoFuture<'a, Vec<u8>> {
        Box::pin(async {
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "controlled HTTP is not supported",
            ))
        })
    }
}
