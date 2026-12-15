//! 跨平台分类器：只吃事实，不碰内核。
use crate::{
    info::{InterfaceInfo, LinkFacts, Medium, RawClass},
    kind::InterfaceKind,
};

/// 原始类型信号归一后的粗分类，用来避免分类器里出现两套并列逻辑。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Group {
    Loopback,
    Wired,
    Wireless,
    Tunnel,
    Bridge,
    Stacked,
    Container,
}

/// 把平台的原始类型信号映射到粗分类。Linux 给字符串，Windows 给数字，
/// 两者语义等价但表示不同，都在这里归一。
fn group(class: &RawClass) -> Option<Group> {
    match class {
        RawClass::KernelKind(kind) => Some(match kind.as_str() {
            "tun" | "tap" | "wireguard" | "ipip" | "ip6tnl" | "gre" | "gretap" | "ip6gre"
            | "ip6gretap" | "sit" | "vxlan" | "geneve" | "vti" | "vti6" | "xfrm" | "nlmon" => {
                Group::Tunnel
            }
            "veth" | "ifb" | "dummy" => Group::Container,
            "bridge" => Group::Bridge,
            "vlan" | "macvlan" | "ipvlan" | "bond" | "vrf" | "bond_slave" | "team" => {
                Group::Stacked
            }
            _ => return None,
        }),
        // IF_TYPE_TUNNEL / IF_TYPE_PPP
        RawClass::NumericType(131 | 23) => Some(Group::Tunnel),
        // IF_TYPE_SOFTWARE_LOOPBACK
        RawClass::NumericType(24) => Some(Group::Loopback),
        // IF_TYPE_IEEE80211
        RawClass::NumericType(71) => Some(Group::Wireless),
        // IF_TYPE_WWANPP / IF_TYPE_WWANPP2
        RawClass::NumericType(243 | 244) => Some(Group::Wired),
        // IF_TYPE_ETHERNET_CSMACD 同时用于物理网卡和 TAP 等虚拟网卡。
        RawClass::NumericType(_) | RawClass::Absent => None,
    }
}

/// 分类一个已采集的网卡。
///
/// 需要整张快照，因为网桥要按挂在它上面的端口判断：Windows 没有网桥从属关系，
/// 那里的 `Bridge` 分支自然是空的。
pub fn classify(links: &[LinkFacts], link: &LinkFacts) -> InterfaceKind {
    if link.loopback || link.medium == Medium::Loopback {
        return InterfaceKind::Loopback;
    }
    match group(&link.class) {
        Some(Group::Loopback) => return InterfaceKind::Loopback,
        Some(Group::Tunnel) => return InterfaceKind::Tunnel,
        Some(Group::Container) => return InterfaceKind::Container,
        Some(Group::Stacked) => return InterfaceKind::Stacked,
        Some(Group::Bridge) => return bridge(links, link),
        Some(Group::Wireless) => return InterfaceKind::Wireless,
        Some(Group::Wired) => return InterfaceKind::Wired,
        None => {}
    }
    if link.wireless {
        return InterfaceKind::Wireless;
    }
    match link.medium {
        // 三层链路：TUN 与 WireGuard，没有链路层头。
        Medium::None => InterfaceKind::Tunnel,
        // 总线名是物理设备的证据；容器网桥的从端口没有它。
        Medium::Ethernet if link.parent_bus.is_some() => InterfaceKind::Wired,
        Medium::Ethernet | Medium::Other(_) => InterfaceKind::Unknown,
        Medium::Loopback => InterfaceKind::Loopback,
    }
}

/// 网桥的上行判定：存在非容器、非隧道的从端口，或空从端口但自己持有默认路由。
///
/// 没有从端口的网桥不能一律排除：部分 VPS 与某些 Proxmox 布局里网桥只带 LAN 地址，
/// 是整机唯一出口。但空着的容器网桥形状完全相同，区别在于它们不持有默认路由，
/// 因此空从端口这一档要求默认路由事实。
fn bridge(links: &[LinkFacts], link: &LinkFacts) -> InterfaceKind {
    let mut ports = links
        .iter()
        .filter(|candidate| candidate.master == Some(link.index))
        .peekable();
    let has_uplink = match ports.peek() {
        Some(_) => {
            ports.any(|port| !matches!(group(&port.class), Some(Group::Container | Group::Tunnel)))
        }
        None => link.default_route,
    };
    InterfaceKind::Bridge { has_uplink }
}

/// 把整张快照装配成按名字排序的结果，分类在同一次遍历里完成。
pub(crate) fn interfaces(links: Vec<LinkFacts>) -> Vec<InterfaceInfo> {
    let mut result: Vec<_> = links
        .iter()
        .map(|link| {
            let mut interface = InterfaceInfo {
                name: link.name.clone(),
                stable_id: link.stable_id.clone(),
                index: link.index,
                mtu: link.mtu,
                kind: classify(&links, link),
                up: link.up,
                loopback: link.loopback,
                point_to_point: link.point_to_point,
                medium: link.medium,
                addresses: link.addresses.clone(),
            };
            interface
                .addresses
                .sort_unstable_by_key(|address| address.ip);
            interface
        })
        .collect();
    result.sort_unstable_by(|left, right| left.name.cmp(&right.name));
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::info::{Address, AddressFlags};

    fn link(index: u32, name: &str) -> LinkFacts {
        LinkFacts {
            index,
            name: name.to_owned(),
            stable_id: None,
            mtu: Some(1500),
            up: true,
            loopback: false,
            point_to_point: false,
            medium: Medium::Ethernet,
            class: RawClass::Absent,
            master: None,
            parent_link: None,
            parent_bus: None,
            wireless: false,
            default_route: false,
            addresses: Vec::new(),
        }
    }

    fn kinds(links: &[LinkFacts]) -> Vec<(String, InterfaceKind)> {
        links
            .iter()
            .map(|link| (link.name.clone(), classify(links, link)))
            .collect()
    }

    #[test]
    fn kernel_kinds_map_onto_one_kind_set() {
        let mut links = vec![
            link(1, "lo"),
            link(2, "bee"),
            link(3, "wg0"),
            link(4, "vmbr0"),
            link(5, "vlan10"),
            link(6, "veth1"),
            link(7, "tap0"),
        ];
        links[0].loopback = true;
        links[1].class = RawClass::KernelKind("tun".into());
        links[2].class = RawClass::KernelKind("wireguard".into());
        links[3].class = RawClass::KernelKind("bridge".into());
        links[3].default_route = true;
        links[4].class = RawClass::KernelKind("vlan".into());
        links[5].class = RawClass::KernelKind("veth".into());
        links[6].class = RawClass::KernelKind("tun".into());
        links[6].medium = Medium::Ethernet;
        assert_eq!(
            kinds(&links),
            vec![
                ("lo".to_owned(), InterfaceKind::Loopback),
                ("bee".to_owned(), InterfaceKind::Tunnel),
                ("wg0".to_owned(), InterfaceKind::Tunnel),
                (
                    "vmbr0".to_owned(),
                    InterfaceKind::Bridge { has_uplink: true }
                ),
                ("vlan10".to_owned(), InterfaceKind::Stacked),
                ("veth1".to_owned(), InterfaceKind::Container),
                ("tap0".to_owned(), InterfaceKind::Tunnel),
            ]
        );
    }

    #[test]
    fn bridges_are_judged_by_their_ports() {
        let mut container = link(11, "docker0");
        container.class = RawClass::KernelKind("bridge".into());
        let mut physical = link(12, "vmbr0");
        physical.class = RawClass::KernelKind("bridge".into());
        let mut portless = link(13, "vmbr1");
        portless.class = RawClass::KernelKind("bridge".into());
        portless.default_route = true;
        let mut veth = link(21, "veth0");
        veth.class = RawClass::KernelKind("veth".into());
        veth.master = Some(11);
        let mut wired = link(22, "eno1");
        wired.parent_bus = Some("pci".into());
        wired.master = Some(12);
        let mut mixed_veth = link(23, "veth1");
        mixed_veth.class = RawClass::KernelKind("veth".into());
        mixed_veth.master = Some(12);
        let links = vec![container, physical, portless, veth, wired, mixed_veth];
        assert_eq!(
            kinds(&links),
            vec![
                (
                    "docker0".to_owned(),
                    InterfaceKind::Bridge { has_uplink: false }
                ),
                (
                    "vmbr0".to_owned(),
                    InterfaceKind::Bridge { has_uplink: true }
                ),
                (
                    "vmbr1".to_owned(),
                    InterfaceKind::Bridge { has_uplink: true }
                ),
                ("veth0".to_owned(), InterfaceKind::Container),
                ("eno1".to_owned(), InterfaceKind::Wired),
                ("veth1".to_owned(), InterfaceKind::Container),
            ]
        );
    }

    #[test]
    fn portless_bridges_follow_the_default_route() {
        // 形状相同：都是没有从端口的网桥。区别只在默认路由，空着的容器网桥没有它。
        let mut empty_network = link(31, "br-ec2b1f0ebc32");
        empty_network.class = RawClass::KernelKind("bridge".into());
        let mut vps = link(32, "vmbr0");
        vps.class = RawClass::KernelKind("bridge".into());
        vps.default_route = true;
        let links = vec![empty_network, vps];
        assert_eq!(
            kinds(&links),
            vec![
                (
                    "br-ec2b1f0ebc32".to_owned(),
                    InterfaceKind::Bridge { has_uplink: false }
                ),
                (
                    "vmbr0".to_owned(),
                    InterfaceKind::Bridge { has_uplink: true }
                ),
            ]
        );
        // 默认路由与从端口无关：挂着物理端口的网桥不看路由事实。
        let mut ported = link(33, "vmbr2");
        ported.class = RawClass::KernelKind("bridge".into());
        let mut wired = link(34, "eno2");
        wired.parent_bus = Some("pci".into());
        wired.master = Some(33);
        let links = vec![ported, wired];
        assert_eq!(
            kinds(&links)[0].1,
            InterfaceKind::Bridge { has_uplink: true }
        );
    }

    #[test]
    fn absence_of_a_class_falls_back_to_medium_and_bus() {
        let mut physical = link(1, "eno1");
        physical.parent_bus = Some("pci".into());
        let mut virtio = link(2, "enp0s3");
        virtio.parent_bus = Some("virtio".into());
        let unknown = link(3, "mystery0");
        let mut headerless = link(4, "tun9");
        headerless.medium = Medium::None;
        let mut wireless = link(5, "wlan1");
        wireless.wireless = true;
        let mut loopback = link(6, "lo0");
        loopback.medium = Medium::Loopback;
        let mut protocol = link(7, "ppp0");
        protocol.medium = Medium::Other(512);
        let links = vec![
            physical, virtio, unknown, headerless, wireless, loopback, protocol,
        ];
        assert_eq!(
            kinds(&links),
            vec![
                ("eno1".to_owned(), InterfaceKind::Wired),
                ("enp0s3".to_owned(), InterfaceKind::Wired),
                ("mystery0".to_owned(), InterfaceKind::Unknown),
                ("tun9".to_owned(), InterfaceKind::Tunnel),
                ("wlan1".to_owned(), InterfaceKind::Wireless),
                ("lo0".to_owned(), InterfaceKind::Loopback),
                ("ppp0".to_owned(), InterfaceKind::Unknown),
            ]
        );
    }

    #[test]
    fn numeric_types_follow_the_windows_mapping() {
        let mut links = Vec::new();
        for (index, (name, value)) in [
            ("wired", 6u32),
            ("wireless", 71),
            ("tunnel", 131),
            ("loopback", 24),
            ("ppp", 23),
            ("wwan", 243),
            ("other", 1),
        ]
        .into_iter()
        .enumerate()
        {
            let mut facts = link(index as u32 + 1, name);
            facts.class = RawClass::NumericType(value);
            links.push(facts);
        }
        assert_eq!(
            kinds(&links),
            vec![
                ("wired".to_owned(), InterfaceKind::Unknown),
                ("wireless".to_owned(), InterfaceKind::Wireless),
                ("tunnel".to_owned(), InterfaceKind::Tunnel),
                ("loopback".to_owned(), InterfaceKind::Loopback),
                ("ppp".to_owned(), InterfaceKind::Tunnel),
                ("wwan".to_owned(), InterfaceKind::Wired),
                ("other".to_owned(), InterfaceKind::Unknown),
            ]
        );
    }

    #[test]
    fn assembled_interfaces_inherit_facts_and_sort_by_name() {
        let mut beta = link(2, "beta");
        beta.addresses = vec![
            Address {
                ip: "fd00::1".parse().unwrap(),
                flags: AddressFlags::default(),
            },
            Address {
                ip: "10.0.0.2".parse().unwrap(),
                flags: AddressFlags {
                    tentative: true,
                    ..AddressFlags::default()
                },
            },
        ];
        let alpha = link(1, "alpha");
        let assembled = interfaces(vec![beta, alpha]);
        assert_eq!(
            assembled
                .iter()
                .map(|i| i.name.as_str())
                .collect::<Vec<_>>(),
            vec!["alpha", "beta"]
        );
        assert_eq!(assembled[1].index, 2);
        assert_eq!(
            assembled[1]
                .addresses
                .iter()
                .map(|address| address.ip)
                .collect::<Vec<_>>(),
            vec![
                "10.0.0.2".parse::<std::net::IpAddr>().unwrap(),
                "fd00::1".parse().unwrap()
            ]
        );
        assert!(assembled[1].addresses[0].flags.tentative);
    }
}
