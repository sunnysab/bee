//! Production gateway discovery for one Node socket.
//!
//! A mapping needs three facts only the host knows: which local address the mesh socket really
//! uses, which gateway answers on that link, and which device carries it. This module derives
//! them and hands them to `portmapper` as a `GatewayBinding`, so every later request is pinned to
//! that egress instead of the default route.
//!
//! Two paths exist and both end in the same declaration:
//!
//! * an explicit `gateway_addr` names the gateway, which then has to be provably reachable from
//!   the socket's own address out of the same device;
//! * `"gateway": "auto"` reads the default route and requires the socket to live on the device
//!   that route names.
//!
//! The device is resolved from the kernel's live address table, never from a route-table guess:
//! only an address table names a device for an address. Nothing here opens a mapping socket, and
//! the resulting binding is validated again by `portmapper` before any request leaves the host.

#[cfg(target_os = "linux")]
use crate::netif;
use bee_core::{Error, Result};
use portmapper::GatewayBinding;
use std::net::{Ipv4Addr, SocketAddrV4};

/// RTF_UP and RTF_GATEWAY, the two flags a default route needs to be usable.
#[cfg(target_os = "linux")]
const USABLE_ROUTE: u16 = 0x0003;
/// `AF_INET` route table of this thread's namespace.
#[cfg(target_os = "linux")]
const ROUTE_FILE: &str = "/proc/thread-self/net/route";

/// How a deployment named the gateway of one Node socket.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Gateway {
    /// Read the default route and keep its gateway.
    Auto,
    /// Use this exact IPv4 gateway.
    Explicit(Ipv4Addr),
}

/// One default route as the kernel reports it.
#[cfg(target_os = "linux")]
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct DefaultRoute {
    pub(crate) gateway: Ipv4Addr,
    pub(crate) interface: String,
}

/// Reads the IPv4 default route of this thread's namespace.
///
/// A missing or unusable default route is reported as such: an automatic mapping never falls
/// back to a guess, because a mapping requested through the wrong gateway describes a tuple this
/// host does not own.
#[cfg(target_os = "linux")]
fn default_route() -> Result<DefaultRoute> {
    let text =
        std::fs::read_to_string(ROUTE_FILE).map_err(|_| Error::PortMapping(bee_core::PortMappingError::NoGateway))?;
    parse_default_route(&text)
}

/// Parses the IPv4 route table, accepting only a usable default route.
#[cfg(target_os = "linux")]
fn parse_default_route(text: &str) -> Result<DefaultRoute> {
    for line in text.lines().skip(1) {
        let fields: Vec<&str> = line.split_whitespace().collect();
        let [iface, destination, gateway, flags, ..] = fields.as_slice() else {
            continue;
        };
        let parse = |value: &str| u32::from_str_radix(value, 16).ok();
        let (Some(destination), Some(gateway), Some(flags)) = (parse(destination), parse(gateway), parse(flags)) else {
            continue;
        };
        // The table stores every address in host order as a big-endian hex word, so a default
        // route is a zero destination; a host route to some address is not a router we can map
        // through, and neither is a route that is down or has no next hop.
        if destination == 0
            && gateway != 0
            && flags & u32::from(USABLE_ROUTE) == u32::from(USABLE_ROUTE)
            && !iface.is_empty()
        {
            return Ok(DefaultRoute {
                gateway: Ipv4Addr::from(gateway.swap_bytes()),
                interface: (*iface).to_owned(),
            });
        }
    }
    Err(Error::PortMapping(bee_core::PortMappingError::NoGateway))
}

/// The one device this host owns `address` on, from the kernel's live address table.
///
/// The lookup proves which device owns the address, not that the device can carry traffic.
#[cfg(target_os = "linux")]
pub(crate) fn interface_for(address: Ipv4Addr) -> Result<String> {
    netif::interface_for(std::net::IpAddr::V4(address))
}

/// Resolves the binding of one already bound mesh socket.
///
/// `local` is the socket's own address, so the mapped port is always the port this Node really
/// listens on. An explicit gateway keeps that local address; the automatic path additionally
/// requires the socket to live on the device that carries the declared interface, because a
/// mapping requested from another address would describe a tuple this Node never uses.
#[cfg(target_os = "linux")]
pub(crate) fn resolve(gateway: Gateway, local: SocketAddrV4, interface: Option<&str>) -> Result<GatewayBinding> {
    if local.port() == 0 || local.ip().is_unspecified() {
        return Err(Error::Invalid("PORT_MAPPING_BAD_PORT"));
    }
    let owned = interface_for(*local.ip())?;
    let interface = match interface {
        // An operator-named device has to be one this host really owns the address on.
        Some(named) if named != owned => {
            return Err(Error::PortMapping(bee_core::PortMappingError::BindingMismatch));
        }
        Some(named) => named.to_owned(),
        None => owned,
    };
    if interface.is_empty() {
        return Err(Error::PortMapping(bee_core::PortMappingError::BindingMismatch));
    }
    let gateway_addr = match gateway {
        Gateway::Explicit(gateway_addr) => gateway_addr,
        Gateway::Auto => {
            let route = default_route()?;
            if route.interface != interface {
                return Err(Error::PortMapping(bee_core::PortMappingError::BindingMismatch));
            }
            route.gateway
        }
    };
    let binding = GatewayBinding {
        local_addr: *local.ip(),
        gateway_addr,
        interface,
    };
    binding
        .validate()
        .map_err(|_| Error::PortMapping(bee_core::PortMappingError::BindingMismatch))?;
    // Use the same route proof that the SDK will re-check after every kernel change.
    if matches!(gateway, Gateway::Explicit(_)) && (gateway_addr.is_loopback() || !portmapper::gateway_on_link(&binding))
    {
        return Err(Error::PortMapping(bee_core::PortMappingError::BindingMismatch));
    }
    Ok(binding)
}

#[cfg(windows)]
pub(crate) fn resolve(gateway: Gateway, local: SocketAddrV4, interface: Option<&str>) -> Result<GatewayBinding> {
    use bee_core::PortMappingError;
    let missing = Error::PortMapping(PortMappingError::NoInterface);
    let owner = bee_interface::windows_ipv4_owner(*local.ip()).map_err(|_| missing)?;
    if interface.is_some_and(|name| name != owner.name) {
        return Err(Error::PortMapping(PortMappingError::BindingMismatch));
    }
    let pinned = match gateway {
        Gateway::Auto => None,
        Gateway::Explicit(addr) => Some(addr),
    };
    let index = owner
        .ipv4_index
        .ok_or(Error::PortMapping(PortMappingError::NoInterface))?;
    let gateway_addr =
        bee_interface::windows_gateway(index, pinned).map_err(|_| Error::PortMapping(PortMappingError::NoGateway))?;
    let binding = GatewayBinding {
        local_addr: *local.ip(),
        gateway_addr,
        interface: owner.name,
    };
    binding
        .validate()
        .map_err(|_| Error::PortMapping(PortMappingError::BindingMismatch))?;
    Ok(binding)
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use bee_core::PortMappingError;

    /// The refusal of one call, so a test names the predicate that failed.
    fn refusal<T: std::fmt::Debug>(result: Result<T>) -> Error {
        match result {
            Err(error) => error,
            Ok(other) => panic!("expected a refusal, got {other:?}"),
        }
    }

    #[test]
    fn a_route_table_entry_is_read_in_host_order() {
        // The kernel prints the gateway as a little-endian hex word, so `0101A8C0` is 192.168.1.1.
        let text = "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n\
                    eth0\t00000000\t0101A8C0\t0003\t0\t0\t0\t00000000\t0\t0\t0\n";
        assert_eq!(
            parse_default_route(text).unwrap().gateway,
            Ipv4Addr::new(192, 168, 1, 1)
        );
    }

    #[test]
    fn a_route_without_a_usable_next_hop_is_not_a_gateway() {
        for text in [
            // No default route at all.
            "Iface\tDestination\tGateway \tFlags\neth0\t0000A8C0\t0001A8C0\t0003\n",
            // A default route that is down.
            "Iface\tDestination\tGateway \tFlags\neth0\t00000000\t0101A8C0\t0002\n",
            // A default route with no next hop, which cannot answer a mapping request.
            "Iface\tDestination\tGateway \tFlags\neth0\t00000000\t00000000\t0003\n",
            "",
        ] {
            assert!(
                matches!(
                    refusal(parse_default_route(text)),
                    Error::PortMapping(PortMappingError::NoGateway)
                ),
                "{text:?}"
            );
        }
    }

    #[test]
    fn an_explicit_gateway_keeps_the_sockets_own_address() {
        let (interface, gateway) = match default_route() {
            Ok(route) => (route.interface, route.gateway),
            Err(_) => return,
        };
        let local: SocketAddrV4 = match netif::local_ipv4().ok().and_then(|addresses| {
            addresses.into_iter().find_map(|(name, ip)| {
                (name == interface && !ip.is_loopback() && !ip.is_unspecified()).then_some(SocketAddrV4::new(ip, 47817))
            })
        }) {
            Some(address) => address,
            None => return,
        };
        let binding = resolve(Gateway::Explicit(gateway), local, Some(&interface))
            .expect("a local address has one device and a reachable gateway");
        assert_eq!(binding.local_addr, *local.ip());
        assert_eq!(binding.gateway_addr, gateway);
        assert!(binding.validate().is_ok());
        // A device this host does not own the address on is refused, not silently replaced.
        assert!(matches!(
            refusal(resolve(Gateway::Explicit(gateway), local, Some("not-this-host"))),
            Error::PortMapping(bee_core::PortMappingError::BindingMismatch)
        ));
    }

    #[test]
    fn a_declaration_that_cannot_leave_is_refused_before_any_request() {
        let local: SocketAddrV4 = match local_address() {
            Some(address) => address,
            None => return,
        };
        for gateway in [
            Ipv4Addr::UNSPECIFIED,
            Ipv4Addr::BROADCAST,
            Ipv4Addr::LOCALHOST,
            Ipv4Addr::new(224, 0, 0, 1),
        ] {
            assert!(
                matches!(
                    refusal(resolve(Gateway::Explicit(gateway), local, None)),
                    Error::PortMapping(bee_core::PortMappingError::BindingMismatch)
                ),
                "{gateway}"
            );
        }
        for local in ["192.168.1.5:0", "0.0.0.0:47817"] {
            assert!(
                matches!(
                    refusal(resolve(
                        Gateway::Explicit(Ipv4Addr::new(192, 168, 1, 1)),
                        local.parse().unwrap(),
                        None
                    )),
                    Error::Invalid("PORT_MAPPING_BAD_PORT")
                ),
                "{local}"
            );
        }
    }

    #[test]
    fn an_address_no_device_owns_has_no_interface() {
        assert!(matches!(
            refusal(interface_for(Ipv4Addr::new(203, 0, 113, 7))),
            Error::PortMapping(PortMappingError::NoInterface)
        ));
    }

    #[test]
    fn a_loopback_address_resolves_to_the_loopback_device() {
        assert_eq!(interface_for(Ipv4Addr::LOCALHOST).unwrap(), "lo");
    }

    /// The first non-loopback IPv4 address this host owns, when it has one.
    fn local_address() -> Option<SocketAddrV4> {
        netif::local_ipv4()
            .ok()?
            .into_iter()
            .find_map(|(_, ip)| (!ip.is_loopback() && !ip.is_unspecified()).then_some(SocketAddrV4::new(ip, 47817)))
    }
}
