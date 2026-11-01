//! Owned datagram transport for a client-only DHT actor.
use std::{
    fmt::Debug,
    io,
    net::{SocketAddr, SocketAddrV4, UdpSocket},
};

/// A uniquely owned datagram transport, not an authorization to access any network.
///
/// All methods must complete in bounded time. `recv_from` may return `WouldBlock`; implementers
/// must arrange nonblocking or short-timeout I/O themselves. The actor never changes socket flags.
/// A host adapter must enforce its own authorization and per-packet budget on actual I/O.
pub trait DatagramIo: Debug + Send + 'static {
    /// Return the actual bound socket address without rebinding it.
    fn local_addr(&self) -> io::Result<SocketAddr>;
    /// Receive at most one datagram into `buffer` within the implementer's bounded time.
    fn recv_from(&mut self, buffer: &mut [u8]) -> io::Result<(usize, SocketAddr)>;
    /// Send one datagram within the implementer's bounded time; partial sends are failures.
    fn send_to(&mut self, bytes: &[u8], target: SocketAddrV4) -> io::Result<usize>;
    /// Check a request target without dispatching traffic or spending packet budget.
    /// Local liveness checks may fail closed. `send_to` must recheck authorization and charge
    /// the provider's packet budget for actual bytes.
    fn check_target(&self, _target: SocketAddrV4) -> io::Result<()> {
        Ok(())
    }
}

impl DatagramIo for UdpSocket {
    fn local_addr(&self) -> io::Result<SocketAddr> {
        UdpSocket::local_addr(self)
    }
    fn recv_from(&mut self, buffer: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        UdpSocket::recv_from(self, buffer)
    }
    fn send_to(&mut self, bytes: &[u8], target: SocketAddrV4) -> io::Result<usize> {
        UdpSocket::send_to(self, bytes, target)
    }
}
