//! Trusted egress for port mapping clients.
//!
//! A bound client pins every port mapping request to one local address, one gateway and one
//! network device. Anything that would leave through another exit is refused before a packet is
//! sent, so a bound client never falls back to the default route.

use std::{io, net::Ipv4Addr};

#[cfg(target_os = "linux")]
use netwatch::BindOptions;
use netwatch::UdpSocket;

/// Trusted egress context, shared with [`crate::Client::new_bound`] callers.
pub use igd_next::GatewayBinding;

/// Binds an IPv4 UDP socket to the bound address, pinned to the bound device.
///
/// The device is set through `SO_BINDTODEVICE` for every bind, including the rebinds
/// [`netwatch::UdpSocket`] performs on network changes.
#[cfg(target_os = "linux")]
fn bind_bound(binding: &GatewayBinding) -> io::Result<UdpSocket> {
    let interface = binding.interface.clone();
    let options = BindOptions::new().configure_socket(move |socket, _family| {
        socket2::SockRef::from(&socket).bind_device(Some(interface.as_bytes()))
    });
    UdpSocket::bind_with((binding.local_addr, 0), options)
}

#[cfg(not(target_os = "linux"))]
fn bind_bound(_binding: &GatewayBinding) -> io::Result<UdpSocket> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "bound sockets are only supported on Linux",
    ))
}

/// Binds a UDP socket for one request.
///
/// Without a binding this is the socket the client always used. With one, the socket can only
/// leave through the bound address and device.
pub(crate) fn udp(binding: Option<&GatewayBinding>, local_ip: Ipv4Addr) -> io::Result<UdpSocket> {
    match binding {
        Some(binding) => bind_bound(binding),
        None => UdpSocket::bind_full((local_ip, 0)),
    }
}

/// Rejects a request that would leave through anything but the bound egress.
///
/// Runs before any socket is created, so a mismatch cannot even reach the network.
pub(crate) fn check(
    binding: Option<&GatewayBinding>,
    local_ip: Ipv4Addr,
    gateway: Ipv4Addr,
) -> io::Result<()> {
    let Some(binding) = binding else {
        return Ok(());
    };
    if binding.local_addr != local_ip || binding.gateway_addr != gateway {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "request does not match the gateway binding",
        ));
    }
    Ok(())
}

#[cfg(all(test, not(target_os = "linux")))]
mod tests {
    use super::*;

    #[test]
    fn bound_udp_is_unsupported() {
        let binding = GatewayBinding {
            local_addr: Ipv4Addr::LOCALHOST,
            gateway_addr: Ipv4Addr::LOCALHOST,
            interface: "test".to_string(),
        };
        let error = match udp(Some(&binding), Ipv4Addr::LOCALHOST) {
            Err(error) => error,
            Ok(_) => panic!("bound UDP must be unsupported"),
        };
        assert_eq!(error.kind(), io::ErrorKind::Unsupported);
    }
}
