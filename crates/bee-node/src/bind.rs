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

/// 本地源地址是否存在与链路能否提供 MTU 是两个独立事实。
pub(crate) fn udp_link(
    interfaces: &[InterfaceInfo],
    bind: SocketAddr,
    name: Option<&str>,
) -> crate::neighbor_transports::UdpLink {
    use crate::neighbor_transports::UdpLink;
    let ip = bind.ip();
    if ip.is_unspecified() || ip.is_loopback() {
        return UdpLink::default();
    }
    let mut result = UdpLink {
        unavailable: true,
        frame_limit: None,
    };
    for link in interfaces {
        if !permitted(link) || name.is_some_and(|name| name != link.name) {
            continue;
        }
        for addr in &link.addresses {
            if addr.ip != ip || addr.flags.tentative || addr.flags.duplicate {
                continue;
            }
            // 显式 IP 可以绑定隐私地址，接口声明仍使用启动时的筛选规则。
            if name.is_some() && !usable(addr) {
                continue;
            }
            result.unavailable = false;
            if usable(addr)
                && let Some(mtu) = link.mtu.filter(|&mtu| mtu != 0)
            {
                let limit =
                    bee_core::packetizer::udp_payload_limit(mtu as usize, ip.is_ipv6()) as u16;
                result.frame_limit = Some(result.frame_limit.map_or(limit, |old| old.min(limit)));
            }
        }
    }
    result
}

/// 以实际许可的绑定地址计算成员 TUN 的内层 MTU。
/// 无法确定出口或链路 MTU 时返回 None，由调用方采用保守值。
pub(crate) fn member_tun_mtu(
    interfaces: &[InterfaceInfo],
    binds: &[SocketAddr],
    names: &[Option<String>],
    tun_name: &str,
) -> Option<usize> {
    if binds.is_empty() || binds.len() != names.len() {
        return None;
    }
    let mut links = Vec::new();
    for (bind, name) in binds.iter().zip(names) {
        let ip = bind.ip();
        // 通配地址没有足够信息确定所有可能的出口。
        if ip.is_unspecified() {
            return None;
        }
        if let Some(name) = name {
            if name == tun_name || name == "bee-guest0" {
                return None;
            }
            // 指定地址出现在其他接口时，原来源无法确认。
            if interfaces.iter().any(|interface| {
                &interface.name != name
                    && interface.addresses.iter().any(|address| address.ip == ip)
            }) {
                return None;
            }
            let Some(interface) = interfaces.iter().find(|interface| &interface.name == name)
            else {
                continue;
            };
            if !permitted(interface)
                || !interface
                    .addresses
                    .iter()
                    .any(|address| address.ip == ip && usable(address))
            {
                continue;
            }
            let mtu = usize::try_from(interface.mtu.filter(|mtu| *mtu != 0)?).ok()?;
            links.push((mtu, ip.is_ipv6()));
            continue;
        }
        let mut matched = false;
        for interface in interfaces {
            if !interface
                .addresses
                .iter()
                .any(|address| address.ip == ip && usable(address))
            {
                continue;
            }
            if interface.name == tun_name || interface.name == "bee-guest0" || !permitted(interface)
            {
                return None;
            }
            let mtu = usize::try_from(interface.mtu.filter(|mtu| *mtu != 0)?).ok()?;
            links.push((mtu, ip.is_ipv6()));
            matched = true;
        }
        if !matched {
            return None;
        }
    }
    bee_core::packetizer::inner_ip_mtu(links)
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
            stable_id: None,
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
    fn member_mtu_uses_only_bound_addresses_and_named_sources() {
        let mut eth = wired("eth0", &["10.0.0.1", "fd00::1"]);
        eth.mtu = Some(1500);
        let mut other = wired("eth1", &["10.0.1.1"]);
        other.mtu = Some(1000);
        let mut tun = device("bee0", InterfaceKind::Tunnel, Medium::None, &["10.0.2.1"]);
        tun.mtu = Some(500);
        let mut guest = device(
            "bee-guest0",
            InterfaceKind::Tunnel,
            Medium::None,
            &["10.0.3.1"],
        );
        guest.mtu = Some(600);
        let mut outer = device("vpn0", InterfaceKind::Tunnel, Medium::None, &["10.0.4.1"]);
        outer.mtu = Some(1300);
        let interfaces = vec![eth, other, tun, guest, outer];
        let v4 = ["10.0.0.1:51830".parse().unwrap()];
        let v6 = ["[fd00::1]:51830".parse().unwrap()];
        let named = [Some("eth0".to_owned())];
        let literal = [None];
        assert_eq!(
            udp_link(&interfaces, v4[0], Some("eth0")).frame_limit,
            Some(1472)
        );
        assert_eq!(udp_link(&interfaces, v6[0], None).frame_limit, Some(1452));
        let wrong_link = udp_link(&interfaces, v4[0], Some("eth1"));
        assert_eq!(wrong_link.frame_limit, None);
        assert!(wrong_link.unavailable);
        let mut changed = interfaces.clone();
        changed[0].mtu = None;
        assert!(!udp_link(&changed, v6[0], None).unavailable);
        changed[0]
            .addresses
            .retain(|address| address.ip != v6[0].ip());
        assert!(udp_link(&changed, v6[0], None).unavailable);
        assert!(!udp_link(&changed, v4[0], None).unavailable);
        let v4_mtu = member_tun_mtu(&interfaces, &v4, &named, "bee0").unwrap();
        let v6_mtu = member_tun_mtu(&interfaces, &v6, &named, "bee0").unwrap();
        assert_eq!(
            v4_mtu,
            bee_core::packetizer::inner_ip_mtu([(1500, false)]).unwrap()
        );
        assert_eq!(
            v6_mtu,
            bee_core::packetizer::inner_ip_mtu([(1500, true)]).unwrap()
        );
        assert_eq!(
            member_tun_mtu(&interfaces, &v4, &literal, "bee0"),
            Some(v4_mtu)
        );
        assert_eq!(
            member_tun_mtu(&interfaces, &v4, &[Some("eth1".into())], "bee0"),
            None
        );
        assert_eq!(
            member_tun_mtu(
                &interfaces,
                &["0.0.0.0:51830".parse().unwrap()],
                &literal,
                "bee0"
            ),
            None
        );
        assert_eq!(
            member_tun_mtu(
                &interfaces,
                &["10.0.2.1:51830".parse().unwrap()],
                &literal,
                "bee0"
            ),
            None
        );
        assert_eq!(
            member_tun_mtu(
                &interfaces,
                &["10.0.3.1:51830".parse().unwrap()],
                &literal,
                "bee0"
            ),
            None
        );
        assert_eq!(
            member_tun_mtu(
                &interfaces,
                &["10.0.4.1:51830".parse().unwrap()],
                &literal,
                "bee0"
            ),
            bee_core::packetizer::inner_ip_mtu([(1300, false)])
        );
    }

    #[test]
    fn member_mtu_tracks_changes_and_rejects_unknown_links() {
        let mut interface = wired("vmbr0", &["10.0.0.1"]);
        interface.kind = InterfaceKind::Bridge { has_uplink: false };
        let binds = ["10.0.0.1:51830".parse().unwrap()];
        let names = [Some("vmbr0".to_owned())];
        let initial =
            member_tun_mtu(std::slice::from_ref(&interface), &binds, &names, "bee0").unwrap();
        interface.mtu = Some(1400);
        let changed =
            member_tun_mtu(std::slice::from_ref(&interface), &binds, &names, "bee0").unwrap();
        assert!(changed < initial);
        interface.mtu = None;
        assert_eq!(
            member_tun_mtu(std::slice::from_ref(&interface), &binds, &names, "bee0"),
            None
        );
        interface.up = false;
        assert_eq!(member_tun_mtu(&[interface], &binds, &names, "bee0"), None);
        assert_eq!(member_tun_mtu(&[], &binds, &[], "bee0"), None);
    }

    /// 在独立测试进程执行；父进程须准备隔离 sibling netns 和双栈 dummy。
    #[cfg(target_os = "linux")]
    #[test]
    #[ignore = "需要父进程持有隔离 netns、双栈 beemtutest0 和 /dev/net/tun"]
    fn isolated_dummy_bind_mtu_updates_owned_tun() {
        use std::{ffi::CString, net::UdpSocket};

        assert!(std::env::var_os("BEE_LAB_OWNED_NETNS_OPT_IN").is_some());
        let pid: u32 = std::env::var("BEE_LAB_NETNS_PID").unwrap().parse().unwrap();
        let inode: u64 = std::env::var("BEE_LAB_NETNS_INODE")
            .unwrap()
            .parse()
            .unwrap();
        bee_platform::tun::in_owned_namespace(pid, inode, || {
            const DUMMY: &str = "beemtutest0";
            const TUN: &str = "bee-mtu-test0";
            let interfaces = discover()?;
            let dummy = interfaces.iter().find(|entry| entry.name == DUMMY).unwrap();
            assert_eq!(dummy.mtu, Some(1500));
            let selected = select(&interfaces, Some(DUMMY), 0)?;
            let v4 = selected
                .iter()
                .find(|(_, address)| address.is_ipv4())
                .unwrap()
                .1;
            let v6 = selected
                .iter()
                .find(|(_, address)| address.is_ipv6())
                .unwrap()
                .1;
            // 只绑定固定 dummy 上发现的地址，不自动选择其他接口。
            let socket4 = UdpSocket::bind(v4)?;
            let socket6 = UdpSocket::bind(v6)?;
            let binds4 = [socket4.local_addr()?];
            let binds6 = [socket6.local_addr()?];
            let names = [Some(DUMMY.to_owned())];
            let mtu4 = member_tun_mtu(&interfaces, &binds4, &names, TUN).unwrap();
            let mtu6 = member_tun_mtu(&interfaces, &binds6, &names, TUN).unwrap();
            assert!(mtu6 < mtu4);
            let file =
                bee_platform::tun::create_exclusive_with_mtu(
                    TUN,
                    false,
                    mtu4.max(bee_platform::tun::MTU),
                )?;
            let name = CString::new(TUN).unwrap();
            // SAFETY: CString 包含有效且以 NUL 结尾的固定接口名。
            let index = unsafe { libc::if_nametoindex(name.as_ptr()) };
            assert_ne!(index, 0);
            let mut tun = bee_platform::tun::Tun::from_owned_file(file, TUN, index, false)?;
            assert_eq!(tun.mtu(), mtu4.max(bee_platform::tun::MTU));
            let next = mtu6.max(bee_platform::tun::MTU);
            assert!(next < tun.mtu());
            assert_eq!(tun.set_owned_mtu(next)?, next);
            assert_eq!(tun.mtu(), next);
            let readback = discover()?;
            assert_eq!(
                readback.iter().find(|entry| entry.name == TUN).unwrap().mtu,
                Some(next as u32)
            );
            Ok(())
        })
        .unwrap();
    }

    #[test]
    fn member_mtu_recalculates_when_named_bind_disappears_and_returns() {
        let v4 = wired("eth0", &["10.0.0.1"]);
        let v6 = wired("eth1", &["fd00::1"]);
        let binds = [
            "10.0.0.1:51830".parse().unwrap(),
            "[fd00::1]:51830".parse().unwrap(),
        ];
        let names = [Some("eth0".to_owned()), Some("eth1".to_owned())];
        let both = member_tun_mtu(&[v4.clone(), v6.clone()], &binds, &names, "bee0").unwrap();
        let ipv4 = member_tun_mtu(std::slice::from_ref(&v4), &binds, &names, "bee0").unwrap();
        assert_eq!(
            ipv4,
            bee_core::packetizer::inner_ip_mtu([(1500, false)]).unwrap()
        );
        assert!(both < ipv4);
        let mut down = v6.clone();
        down.up = false;
        assert_eq!(
            member_tun_mtu(&[v4.clone(), down], &binds, &names, "bee0"),
            Some(ipv4)
        );
        let mut removed = v6.clone();
        removed.addresses.clear();
        assert_eq!(
            member_tun_mtu(&[v4.clone(), removed], &binds, &names, "bee0"),
            Some(ipv4)
        );
        assert_eq!(
            member_tun_mtu(&[v4, v6], &binds, &names, "bee0"),
            Some(both)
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
