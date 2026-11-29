//! Live IPv4 interface and route facts of the calling thread's network namespace.
//!
//! Two local queries with two different owners: the kernel's address table comes from
//! `getifaddrs(3)`, and the IPv4 routes from `/proc/thread-self/net/route`. Both are read-only
//! observations; nothing here opens a mapping socket, changes routing or grants any authority.
//!
//! The address table is the only source that names a *device* for an address. The kernel's
//! `fib_trie` table does not: it lists prefixes, route types and flags, never an interface name, so
//! a parser over it can only ever answer "no device".
use bee_core::{Error, Result};
use std::ffi::CStr;
use std::net::{IpAddr, Ipv4Addr};

/// A live route table probe that cannot be bounded would be a denial of service of its own.
const ROUTE_FILE: &str = "/proc/thread-self/net/route";

/// `RTF_UP` and `RTF_GATEWAY`.
const RTF_UP: u32 = 0x0001;
const RTF_GATEWAY: u32 = 0x0002;

/// One `getifaddrs` entry as this module needs it: a device name and the address it owns.
struct Observed {
    name: String,
    address: IpAddr,
}

/// The kernel's live address table for this thread's namespace.
///
/// `getifaddrs` returns an owned, sentinel-terminated list; the wrapper frees it exactly once and
/// never lets a pointer out of this function, so no caller can observe a stale entry.
fn addresses() -> Result<Vec<Observed>> {
    let mut head = std::ptr::null_mut();
    // SAFETY: head is writable and the returned list stays owned until freeifaddrs below.
    if unsafe { libc::getifaddrs(&mut head) } != 0 {
        return Err(Error::Invalid("PORT_MAPPING_OBSERVATION_FAILED"));
    }
    struct List(*mut libc::ifaddrs);
    impl Drop for List {
        fn drop(&mut self) {
            // SAFETY: this is the original successful getifaddrs allocation, freed once.
            unsafe { libc::freeifaddrs(self.0) };
        }
    }
    let _list = List(head);
    let mut observed = Vec::new();
    let mut cursor = head;
    while !cursor.is_null() {
        // SAFETY: every entry, name and sockaddr pointer belongs to the live list; the family is
        // checked before each cast and no pointer escapes this loop.
        unsafe {
            let entry = &*cursor;
            if !entry.ifa_name.is_null() && !entry.ifa_addr.is_null() {
                let name = CStr::from_ptr(entry.ifa_name)
                    .to_string_lossy()
                    .into_owned();
                match i32::from((*entry.ifa_addr).sa_family) {
                    libc::AF_INET => {
                        let address = &*entry.ifa_addr.cast::<libc::sockaddr_in>();
                        observed.push(Observed {
                            name,
                            address: IpAddr::V4(Ipv4Addr::from(
                                address.sin_addr.s_addr.to_ne_bytes(),
                            )),
                        });
                    }
                    libc::AF_INET6 => {
                        let address = &*entry.ifa_addr.cast::<libc::sockaddr_in6>();
                        observed.push(Observed {
                            name,
                            address: IpAddr::V6(std::net::Ipv6Addr::from(
                                address.sin6_addr.s6_addr,
                            )),
                        });
                    }
                    _ => {}
                }
            }
            cursor = entry.ifa_next;
        }
    }
    Ok(observed)
}

/// Every device this host owns `address` on, de-duplicated and bounded by the kernel's own table.
pub(crate) fn local_devices(address: IpAddr) -> Result<Vec<String>> {
    let mut devices = Vec::new();
    for entry in addresses()? {
        if entry.address == address && !devices.contains(&entry.name) {
            devices.push(entry.name);
        }
    }
    Ok(devices)
}

/// Every IPv4 address this thread's namespace currently owns, with its device.
#[cfg(test)]
pub(crate) fn local_ipv4() -> Result<Vec<(String, Ipv4Addr)>> {
    Ok(addresses()?
        .into_iter()
        .filter_map(|entry| match entry.address {
            IpAddr::V4(address) => Some((entry.name, address)),
            IpAddr::V6(_) => None,
        })
        .collect())
}

/// The one device this host owns `address` on.
///
/// Zero owners is a refusal and so is more than one: a host configuration where two devices carry
/// the same address is one no mapping may pick from.
pub(crate) fn interface_for(address: IpAddr) -> Result<String> {
    match local_devices(address)?.as_slice() {
        [device] => Ok(device.clone()),
        [] => Err(Error::Invalid("PORT_MAPPING_NO_INTERFACE")),
        _ => Err(Error::Invalid("PORT_MAPPING_AMBIGUOUS_INTERFACE")),
    }
}

/// One IPv4 route as the kernel reports it in this thread's namespace.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Route {
    pub(crate) destination: Ipv4Addr,
    pub(crate) prefix: u8,
    pub(crate) gateway: Ipv4Addr,
    pub(crate) metric: u32,
    pub(crate) up: bool,
    pub(crate) uses_gateway: bool,
}

impl Route {
    /// Whether this route applies to `address`, i.e. the address is inside its prefix.
    pub(crate) fn covers(&self, address: Ipv4Addr) -> bool {
        let mask = prefix_mask(self.prefix);
        u32::from(address) & mask == u32::from(self.destination) & mask
    }
}

fn prefix_mask(prefix: u8) -> u32 {
    if prefix == 0 {
        0
    } else {
        u32::MAX << (32 - prefix.min(32))
    }
}

/// The kernel prints every IPv4 address as a big-endian hex word, so the table value is byte
/// swapped before it becomes an `Ipv4Addr`.
fn table_address(value: u32) -> Ipv4Addr {
    Ipv4Addr::from(value.swap_bytes())
}

fn prefix_of(mask: u32) -> u8 {
    mask.count_ones() as u8
}

/// Parses the IPv4 route table, keeping only entries a mapping could use.
pub(crate) fn parse_routes(text: &str) -> Vec<(String, Route)> {
    let mut routes = Vec::new();
    for line in text.lines().skip(1) {
        let fields: Vec<&str> = line.split_whitespace().collect();
        // Iface Destination Gateway Flags RefCnt Use Metric Mask MTU Window IRTT
        let (Some(iface), Some(destination), Some(gateway), Some(flags), Some(metric), Some(mask)) = (
            fields.first(),
            fields.get(1),
            fields.get(2),
            fields.get(3),
            fields.get(6),
            fields.get(7),
        ) else {
            continue;
        };
        let parse = |value: &str| u32::from_str_radix(value, 16).ok();
        let (Some(destination), Some(gateway), Some(flags), Some(metric), Some(mask)) = (
            parse(destination),
            parse(gateway),
            parse(flags),
            parse(metric),
            parse(mask),
        ) else {
            continue;
        };
        if iface.is_empty() {
            continue;
        }
        routes.push((
            (*iface).to_owned(),
            Route {
                destination: table_address(destination),
                prefix: prefix_of(mask),
                gateway: table_address(gateway),
                metric,
                up: flags & RTF_UP != 0,
                uses_gateway: flags & RTF_GATEWAY != 0,
            },
        ));
    }
    routes
}

fn routes() -> Result<Vec<(String, Route)>> {
    let text = std::fs::read_to_string(ROUTE_FILE)
        .map_err(|_| Error::Invalid("PORT_MAPPING_OBSERVATION_FAILED"))?;
    Ok(parse_routes(&text))
}

/// Whether `gateway` is provably reachable from `local` out of `interface`.
///
/// The proof is one kernel rule: an up route in this namespace that covers `local`, uses
/// `interface`, and either names `gateway` as its next hop or has no next hop at all and covers
/// `gateway` on-link. A gateway the host cannot reach that way may direct a mapping request out of
/// an egress this host does not own, so it is refused rather than trusted.
pub(crate) fn gateway_reachable(local: Ipv4Addr, gateway: Ipv4Addr, interface: &str) -> bool {
    if gateway.is_unspecified()
        || gateway.is_broadcast()
        || gateway.is_multicast()
        || gateway.is_loopback()
    {
        return false;
    }
    let Ok(routes) = routes() else {
        return false;
    };
    // The most specific applicable route is the one the kernel would use; the metric breaks ties.
    let mut applicable: Vec<&Route> = routes
        .iter()
        .filter(|(device, route)| route.up && device == interface && route.covers(local))
        .map(|(_, route)| route)
        .collect();
    applicable.sort_by_key(|route| (std::cmp::Reverse(route.prefix), route.metric));
    applicable.first().is_some_and(|route| {
        if route.uses_gateway && route.gateway == gateway {
            return true;
        }
        // An on-link route (or a subnet route with no next hop) proves reachability by prefix.
        (!route.uses_gateway || route.gateway == gateway) && route.covers(gateway)
    })
}
