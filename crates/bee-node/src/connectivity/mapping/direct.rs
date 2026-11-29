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

use crate::netif;
use bee_core::{Error, Result};
use std::net::{Ipv4Addr, SocketAddrV4};

/// RTF_UP and RTF_GATEWAY, the two flags a default route needs to be usable.
const USABLE_ROUTE: u16 = 0x0003;
/// `AF_INET` route table of this thread's namespace.
const ROUTE_FILE: &str = "/proc/thread-self/net/route";

/// How a deployment named the gateway of one Node socket.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Gateway {
    /// Read the default route and keep its gateway.
    Auto,
    /// Use this exact IPv4 gateway.
    Explicit(Ipv4Addr),
}

/// Where one mapping request may leave from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct DirectBinding {
    pub(crate) local_addr: Ipv4Addr,
    pub(crate) gateway_addr: Ipv4Addr,
    pub(crate) interface: String,
}

impl DirectBinding {
    /// Hands this declaration to `portmapper`, which validates it again before any I/O.
    pub(crate) fn gateway_binding(&self) -> Result<portmapper::GatewayBinding> {
        let binding = portmapper::GatewayBinding {
            local_addr: self.local_addr,
            gateway_addr: self.gateway_addr,
            interface: self.interface.clone(),
        };
        binding
            .validate()
            .map_err(|_| Error::Invalid("PORT_MAPPING_BAD_BINDING"))?;
        Ok(binding)
    }
}

/// One default route as the kernel reports it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct DefaultRoute {
    pub(crate) gateway: Ipv4Addr,
}

/// Reads the IPv4 default route of this thread's namespace.
///
/// A missing or unusable default route is reported as such: an automatic mapping never falls
/// back to a guess, because a mapping requested through the wrong gateway describes a tuple this
/// host does not own.
fn default_route() -> Result<DefaultRoute> {
    let text = std::fs::read_to_string(ROUTE_FILE)
        .map_err(|_| Error::Invalid("PORT_MAPPING_NO_GATEWAY"))?;
    parse_default_route(&text)
}

/// Parses the IPv4 route table, accepting only a usable default route.
fn parse_default_route(text: &str) -> Result<DefaultRoute> {
    for line in text.lines().skip(1) {
        let fields: Vec<&str> = line.split_whitespace().collect();
        let [iface, destination, gateway, flags, ..] = fields.as_slice() else {
            continue;
        };
        let parse = |value: &str| u32::from_str_radix(value, 16).ok();
        let (Some(destination), Some(gateway), Some(flags)) =
            (parse(destination), parse(gateway), parse(flags))
        else {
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
            });
        }
    }
    Err(Error::Invalid("PORT_MAPPING_NO_GATEWAY"))
}

/// The one device this host owns `address` on, from the kernel's live address table.
///
/// The lookup proves which device owns the address, not that the device can carry traffic.
pub(crate) fn interface_for(address: Ipv4Addr) -> Result<String> {
    netif::interface_for(std::net::IpAddr::V4(address))
}

/// Resolves the binding of one already bound mesh socket.
///
/// `local` is the socket's own address, so the mapped port is always the port this Node really
/// listens on. An explicit gateway keeps that local address; the automatic path additionally
/// requires the socket to live on the device that carries the declared interface, because a
/// mapping requested from another address would describe a tuple this Node never uses.
pub(crate) fn resolve(
    gateway: Gateway,
    local: SocketAddrV4,
    interface: Option<&str>,
) -> Result<DirectBinding> {
    if local.port() == 0 || local.ip().is_unspecified() {
        return Err(Error::Invalid("PORT_MAPPING_BAD_PORT"));
    }
    let owned = interface_for(*local.ip())?;
    let interface = match interface {
        // An operator-named device has to be one this host really owns the address on.
        Some(named) if named != owned => return Err(Error::Invalid("PORT_MAPPING_BAD_BINDING")),
        Some(named) => named.to_owned(),
        None => owned,
    };
    if interface.is_empty() {
        return Err(Error::Invalid("PORT_MAPPING_BAD_BINDING"));
    }
    let gateway_addr = match gateway {
        Gateway::Explicit(gateway_addr) => {
            // A declared gateway is only usable where the kernel's own route table proves this
            // device reaches it from this address. Otherwise the request could leave through an
            // egress this host does not own, describing a mapping it could never keep.
            if !netif::gateway_reachable(*local.ip(), gateway_addr, &interface) {
                return Err(Error::Invalid("PORT_MAPPING_BAD_BINDING"));
            }
            gateway_addr
        }
        Gateway::Auto => default_route()?.gateway,
    };
    let binding = DirectBinding {
        local_addr: *local.ip(),
        gateway_addr,
        interface,
    };
    // Validate here too, so a rejected declaration never reaches the client constructor.
    binding.gateway_binding()?;
    Ok(binding)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The stable error code of one refusal, so a test names the predicate that failed.
    fn code<T>(result: Result<T>) -> &'static str {
        match result.err() {
            Some(Error::Invalid(code)) => code,
            other => panic!("expected a refusal, got {other:?}"),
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
            assert_eq!(
                code(parse_default_route(text)),
                "PORT_MAPPING_NO_GATEWAY",
                "{text:?}"
            );
        }
    }

    #[test]
    fn an_explicit_gateway_keeps_the_sockets_own_address() {
        let local: SocketAddrV4 = match local_address() {
            Some(address) => address,
            None => return,
        };
        let gateway = match reachable_gateway() {
            Some(gateway) => gateway,
            None => return,
        };
        let binding = resolve(Gateway::Explicit(gateway), local, None)
            .expect("a local address has one device and a reachable gateway");
        assert_eq!(binding.local_addr, *local.ip());
        assert_eq!(binding.gateway_addr, gateway);
        assert!(binding.gateway_binding().is_ok());
        // A device this host does not own the address on is refused, not silently replaced.
        assert_eq!(
            code(resolve(
                Gateway::Explicit(gateway),
                local,
                Some("not-this-host")
            )),
            "PORT_MAPPING_BAD_BINDING"
        );
    }

    #[test]
    fn an_explicit_gateway_must_be_provably_reachable_from_the_socket() {
        let local = Ipv4Addr::new(192, 0, 2, 10);
        // A gateway the kernel's own route table never names for this device is refused even when
        // it is an ordinary unicast address: it could direct a request out of another egress.
        assert!(!netif::gateway_reachable(
            local,
            Ipv4Addr::new(203, 0, 113, 1),
            "not-this-host"
        ));
        // A loopback, wildcard, broadcast or group next hop is never a mapping gateway.
        assert!(!netif::gateway_reachable(local, Ipv4Addr::LOCALHOST, "lo"));
        for refused in [
            Ipv4Addr::UNSPECIFIED,
            Ipv4Addr::BROADCAST,
            Ipv4Addr::new(224, 0, 0, 1),
        ] {
            assert!(!netif::gateway_reachable(local, refused, "lo"), "{refused}");
        }
    }

    #[test]
    fn a_declaration_that_cannot_leave_is_refused_before_any_request() {
        let local: SocketAddrV4 = match local_address() {
            Some(address) => address,
            None => return,
        };
        for gateway in [Ipv4Addr::UNSPECIFIED, Ipv4Addr::BROADCAST] {
            assert_eq!(
                code(resolve(Gateway::Explicit(gateway), local, None)),
                "PORT_MAPPING_BAD_BINDING",
                "{gateway}"
            );
        }
        for local in ["192.168.1.5:0", "0.0.0.0:47817"] {
            assert_eq!(
                code(resolve(
                    Gateway::Explicit(Ipv4Addr::new(192, 168, 1, 1)),
                    local.parse().unwrap(),
                    None
                )),
                "PORT_MAPPING_BAD_PORT",
                "{local}"
            );
        }
    }

    #[test]
    fn an_address_no_device_owns_has_no_interface() {
        assert_eq!(
            code(interface_for(Ipv4Addr::new(203, 0, 113, 7))),
            "PORT_MAPPING_NO_INTERFACE"
        );
    }

    #[test]
    fn a_loopback_address_resolves_to_the_loopback_device() {
        assert_eq!(interface_for(Ipv4Addr::LOCALHOST).unwrap(), "lo");
    }

    #[test]
    fn the_route_table_proof_prefers_the_most_specific_matching_route() {
        // A host with two devices: one default route through a gateway, one on-link subnet.
        let text = "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n\
                    eth0\t00000000\t0101A8C0\t0003\t0\t0\t100\t00000000\t0\t0\t0\n\
                    eth0\t0001A8C0\t00000000\t0001\t0\t0\t100\t00FFFFFF\t0\t0\t0\n";
        let routes = netif::parse_routes(text);
        assert_eq!(routes.len(), 2);
        assert_eq!(routes[0].0, "eth0");
        assert!(routes[0].1.covers(Ipv4Addr::new(10, 1, 2, 3)));
        // The subnet route only covers its own /24 and never the default route's reach.
        assert!(routes[1].1.covers(Ipv4Addr::new(192, 168, 1, 133)));
        assert!(!routes[1].1.covers(Ipv4Addr::new(192, 168, 2, 1)));
        assert!(routes[0].1.uses_gateway && !routes[1].1.uses_gateway);
    }

    /// The first non-loopback IPv4 address this host owns, when it has one.
    fn local_address() -> Option<SocketAddrV4> {
        netif::local_ipv4().ok()?.into_iter().find_map(|(_, ip)| {
            (!ip.is_loopback() && !ip.is_unspecified()).then_some(SocketAddrV4::new(ip, 47817))
        })
    }

    /// A gateway this host really reaches, when the host has a default route.
    fn reachable_gateway() -> Option<Ipv4Addr> {
        let text = std::fs::read_to_string("/proc/thread-self/net/route").ok()?;
        netif::parse_routes(&text)
            .into_iter()
            .find(|(_, route)| route.uses_gateway && route.destination == Ipv4Addr::UNSPECIFIED)
            .map(|(_, route)| route.gateway)
    }
}
