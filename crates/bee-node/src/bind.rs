//! Bind discovery in the calling thread's network namespace.
//!
//! 取数与类型判定由 `bee-interface` 提供；这里只保留选路策略。
use bee_core::{Error, Result};
use bee_interface::{Address, InterfaceInfo, enumerate};
use std::net::{IpAddr, SocketAddr};

/// Maximum number of automatically selected devices or explicit bind declarations.
pub const MAX_BIND_INTERFACES: usize = 4;
/// UDP listen port used by automatic discovery and portless interface declarations.
pub const DEFAULT_LISTEN_PORT: u16 = 51830;

/// A device-level preference, not a peer-level address-family constraint.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum FamilyPreference {
    #[default]
    Auto,
    PreferIpv4,
    PreferIpv6,
}
impl FamilyPreference {
    /// Parse the three device-level configuration spellings.
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "auto" => Some(Self::Auto),
            "prefer_ipv4" => Some(Self::PreferIpv4),
            "prefer_ipv6" => Some(Self::PreferIpv6),
            _ => None,
        }
    }
}

pub(crate) type Interfaces = Vec<InterfaceInfo>;

fn failed() -> Error {
    Error::Invalid("BIND_DISCOVERY_FAILED")
}

fn usable(address: &Address) -> bool {
    let ip = address.ip;
    let flags = address.flags;
    !flags.tentative
        && !flags.duplicate
        && !flags.deprecated
        // IPv6 隐私地址；IPv4 的同一位表示次要地址，仍可绑定。
        && !(ip.is_ipv6() && flags.temporary)
        && !ip.is_unspecified()
        && !ip.is_multicast()
        && !ip.is_loopback()
        && match ip {
            IpAddr::V4(ip) => {
                !ip.is_link_local()
                    && !ip.is_broadcast()
                    && ip.octets()[0] != 0
                    && ip.octets()[0] < 224
            }
            IpAddr::V6(ip) => !ip.is_unicast_link_local() && ip.to_ipv4_mapped().is_none(),
        }
}

/// 硬禁止档：任何显式声明都不能覆盖。
fn permitted(interface: &InterfaceInfo) -> bool {
    interface.up && !interface.loopback
}

/// 自动选择：硬禁止档之上再加设备类型判断。
fn eligible(interface: &InterfaceInfo) -> bool {
    permitted(interface) && bee_interface::is_eligible(interface)
}

/// Pure selection: snapshot order (names), then IPv4/IPv6 and address bytes; never
/// truncates. An explicit interface bypasses the device-type exclusions, not the hard
/// tier or address qualification.
pub(crate) fn select(
    interfaces: &[InterfaceInfo],
    explicit: Option<&str>,
    port: u16,
) -> Result<Vec<(String, SocketAddr)>> {
    if let Some(name) = explicit
        && !interfaces.iter().any(|interface| interface.name == name)
    {
        return Err(Error::Invalid("BIND_INTERFACE_NOT_FOUND"));
    }
    let mut result = Vec::new();
    let mut count = 0;
    for interface in interfaces {
        let name = interface.name.as_str();
        let selected = match explicit {
            Some(wanted) => wanted == name && permitted(interface),
            None => eligible(interface),
        };
        if !selected {
            continue;
        }
        let mut addresses: Vec<_> = interface
            .addresses
            .iter()
            .filter(|a| usable(a))
            .map(|a| a.ip)
            .collect();
        addresses.sort_unstable();
        addresses.dedup();
        if addresses.is_empty() {
            continue;
        }
        count += 1;
        if count > MAX_BIND_INTERFACES {
            return Err(Error::Invalid("TOO_MANY_BIND_INTERFACES"));
        }
        if result.len() + addresses.len() > crate::MAX_BIND_ADDRESSES {
            return Err(Error::Invalid("TOO_MANY_BIND_ADDRESSES"));
        }
        result.extend(
            addresses
                .into_iter()
                .map(|ip| (name.to_owned(), SocketAddr::new(ip, port))),
        );
    }
    if result.is_empty() {
        return Err(Error::Invalid(if explicit.is_some() {
            "BIND_INTERFACE_EMPTY"
        } else {
            "BIND_AUTO_EMPTY"
        }));
    }
    Ok(result)
}

/// 采集当前命名空间的网卡。失败时没有名字可供回退，只能整体失败。
pub(crate) fn discover() -> Result<Interfaces> {
    enumerate().map_err(|error| {
        eprintln!("BIND_DISCOVERY_FAILED: {error}");
        failed()
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use bee_interface::{AddressFlags, InterfaceKind, Medium};

    fn device(name: &str, kind: InterfaceKind, medium: Medium, ips: &[&str]) -> InterfaceInfo {
        InterfaceInfo {
            name: name.to_owned(),
            index: 1,
            mtu: Some(1500),
            kind,
            up: true,
            loopback: false,
            point_to_point: false,
            medium,
            addresses: ips
                .iter()
                .map(|ip| Address {
                    ip: ip.parse().unwrap(),
                    flags: AddressFlags::default(),
                })
                .collect(),
        }
    }

    fn wired(name: &str, ips: &[&str]) -> InterfaceInfo {
        let medium = Medium::Ethernet;
        device(name, InterfaceKind::Wired, medium, ips)
    }

    #[test]
    fn selection_is_dual_stack_sorted_and_deduplicated() {
        for ips in [
            &["10.0.0.1"][..],
            &["fd00::1"][..],
            &["fd00::1", "10.0.0.2", "10.0.0.1", "10.0.0.1"][..],
        ] {
            let table = vec![wired("eth0", ips)];
            let actual = select(&table, None, 42).unwrap();
            let mut expected: Vec<IpAddr> = ips.iter().map(|ip| ip.parse().unwrap()).collect();
            expected.sort_unstable();
            expected.dedup();
            assert_eq!(
                actual,
                expected
                    .into_iter()
                    .map(|ip| ("eth0".into(), SocketAddr::new(ip, 42)))
                    .collect::<Vec<_>>()
            );
        }
    }

    #[test]
    fn excludes_virtual_down_loopback_and_uplinkless_bridges() {
        let ethernet = Medium::Ethernet;
        for kind in [
            InterfaceKind::Tunnel,
            InterfaceKind::Container,
            InterfaceKind::Loopback,
            InterfaceKind::Bridge { has_uplink: false },
        ] {
            let table = vec![device("renamed", kind, ethernet, &["10.0.0.1"])];
            assert!(matches!(
                select(&table, None, 42),
                Err(Error::Invalid("BIND_AUTO_EMPTY"))
            ));
        }
        // 无链路层头、带上行口的网桥、无线与未知类型仍然合格。
        let ethernet = Medium::Ethernet;
        for interface in [
            device(
                "vmbr0",
                InterfaceKind::Bridge { has_uplink: true },
                ethernet,
                &["10.0.0.1"],
            ),
            device("wlan0", InterfaceKind::Wireless, ethernet, &["10.0.0.1"]),
            device("mystery0", InterfaceKind::Unknown, ethernet, &["10.0.0.1"]),
        ] {
            let kind = interface.kind;
            let medium = interface.medium;
            let name = interface.name.clone();
            assert!(
                select(std::slice::from_ref(&interface), None, 42).is_ok(),
                "{name} {kind:?} {medium:?}"
            );
        }
        // 硬禁止档：显式声明也覆盖不了。
        let hard: [fn(&mut InterfaceInfo); 2] = [
            |interface| interface.up = false,
            |interface| interface.loopback = true,
        ];
        for mutate in hard {
            let mut interface = wired("eth0", &["10.0.0.1"]);
            mutate(&mut interface);
            let table = vec![interface];
            assert!(select(&table, None, 42).is_err());
            assert!(matches!(
                select(&table, Some("eth0"), 42),
                Err(Error::Invalid("BIND_INTERFACE_EMPTY"))
            ));
        }
    }

    #[test]
    fn rejects_unstable_and_nonglobal_addresses() {
        let mut interface = wired(
            "eth0",
            &[
                "0.0.0.0",
                "127.0.0.1",
                "169.254.1.1",
                "224.0.0.1",
                "::",
                "::1",
                "fe80::1",
                "ff02::1",
                "::ffff:127.0.0.1",
            ],
        );
        for flags in [
            AddressFlags {
                tentative: true,
                ..AddressFlags::default()
            },
            AddressFlags {
                duplicate: true,
                ..AddressFlags::default()
            },
            AddressFlags {
                deprecated: true,
                ..AddressFlags::default()
            },
            AddressFlags {
                temporary: true,
                ..AddressFlags::default()
            },
        ] {
            interface.addresses.push(Address {
                ip: "fd00::1".parse().unwrap(),
                flags,
            });
        }
        let table = vec![interface];
        assert!(matches!(
            select(&table, None, 42),
            Err(Error::Invalid("BIND_AUTO_EMPTY"))
        ));
        assert!(matches!(
            select(&table, Some("eth0"), 42),
            Err(Error::Invalid("BIND_INTERFACE_EMPTY"))
        ));
        assert!(matches!(
            select(&table, Some("missing"), 42),
            Err(Error::Invalid("BIND_INTERFACE_NOT_FOUND"))
        ));
        // IPv4 的 IFA_F_SECONDARY 表示次要地址，不走 IPv6 临时地址的排除。
        let mut secondary = wired("eth1", &["10.0.0.5"]);
        secondary.addresses[0].flags = AddressFlags {
            temporary: true,
            ..AddressFlags::default()
        };
        assert!(select(std::slice::from_ref(&secondary), None, 42).is_ok());
    }

    #[test]
    fn explicit_tun_is_allowed_but_unstable_addresses_are_not() {
        let mut interface = device(
            "vpn",
            InterfaceKind::Tunnel,
            Medium::None,
            &["10.10.0.1", "fd00::1", "fe80::1"],
        );
        interface.point_to_point = true;
        interface.addresses[1].flags = AddressFlags {
            tentative: true,
            ..AddressFlags::default()
        };
        let table = vec![interface];
        assert!(matches!(
            select(&table, None, 42),
            Err(Error::Invalid("BIND_AUTO_EMPTY"))
        ));
        assert_eq!(
            select(&table, Some("vpn"), 42).unwrap(),
            vec![("vpn".into(), "10.10.0.1:42".parse().unwrap())]
        );
    }

    #[test]
    fn limits_are_errors_not_truncation() {
        let table: Vec<_> = (0..5)
            .map(|n| wired(&format!("eth{n}"), &["10.0.0.1"]))
            .collect();
        assert!(matches!(
            select(&table, None, 42),
            Err(Error::Invalid("TOO_MANY_BIND_INTERFACES"))
        ));
        let mut interface = wired("eth0", &[]);
        interface.addresses = (1..=9)
            .map(|n| Address {
                ip: IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 0, n)),
                flags: AddressFlags::default(),
            })
            .collect();
        assert!(matches!(
            select(std::slice::from_ref(&interface), None, 42),
            Err(Error::Invalid("TOO_MANY_BIND_ADDRESSES"))
        ));
    }
}
