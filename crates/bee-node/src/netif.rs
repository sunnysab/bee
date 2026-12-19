//! Live interface-address facts of the calling thread's network namespace.
//!
//! `bee-interface` owns the platform query. This module only relates one host address to the
//! devices that own it, keeping the mapping policy local to the node.
use bee_core::{Error, Result};
use bee_interface::enumerate;
use std::net::IpAddr;
#[cfg(test)]
use std::net::Ipv4Addr;

/// Every device this host owns `address` on, de-duplicated.
pub(crate) fn local_devices(address: IpAddr) -> Result<Vec<String>> {
    let interfaces = enumerate().map_err(|_| {
        Error::Connectivity(bee_core::ConnectivityError::PortMappingObservationFailed)
    })?;
    let mut devices = Vec::new();
    for interface in interfaces {
        if interface.addresses.iter().any(|entry| entry.ip == address)
            && !devices.contains(&interface.name)
        {
            devices.push(interface.name);
        }
    }
    Ok(devices)
}

/// Every IPv4 address this thread's namespace currently owns, with its device.
#[cfg(test)]
pub(crate) fn local_ipv4() -> Result<Vec<(String, Ipv4Addr)>> {
    let interfaces = enumerate().map_err(|_| {
        Error::Connectivity(bee_core::ConnectivityError::PortMappingObservationFailed)
    })?;
    let mut addresses = Vec::new();
    for interface in interfaces {
        for entry in interface.addresses {
            if let IpAddr::V4(address) = entry.ip {
                addresses.push((interface.name.clone(), address));
            }
        }
    }
    Ok(addresses)
}

/// The one device this host owns `address` on.
///
/// Zero owners is a refusal and so is more than one: a host configuration where two devices carry
/// the same address is one no mapping may pick from.
pub(crate) fn interface_for(address: IpAddr) -> Result<String> {
    match local_devices(address)?.as_slice() {
        [device] => Ok(device.clone()),
        [] => Err(Error::Connectivity(
            bee_core::ConnectivityError::PortMappingNoInterface,
        )),
        _ => Err(Error::Connectivity(
            bee_core::ConnectivityError::PortMappingAmbiguousInterface,
        )),
    }
}
