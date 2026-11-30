//! Live interface-address facts of the calling thread's network namespace.
//!
//! Only the kernel's address table names the device that owns an address. A route prefix alone
//! does not prove that a local address is assigned to a device.
use bee_core::{Error, Result};
use std::ffi::CStr;
use std::net::{IpAddr, Ipv4Addr};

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
