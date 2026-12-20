//! `RTM_GETLINK` 与 `RTM_GETADDR` dump 到事实结构。类型化解码省掉了全部属性偏移计算。
use crate::info::{Address, AddressFlags, LinkFacts, Medium, RawClass};
use futures_util::stream::TryStreamExt;
use netlink_packet_route::{
    AddressFamily,
    address::{AddressAttribute, AddressFlags as NetlinkFlags, AddressMessage},
    link::{LinkAttribute, LinkFlags, LinkInfo, LinkLayerType, LinkMessage},
    route::{RouteAddress, RouteAttribute, RouteMessage, RouteType},
};
use rtnetlink::Handle;
use std::{
    collections::{BTreeMap, HashSet},
    io,
    path::Path,
};

/// 每轮返回的事实数据保持有界。
const DUMP_LIMIT: usize = 1 << 20;

pub(super) async fn routes(
    handle: &Handle,
    family: crate::AddressFamily,
) -> io::Result<Vec<crate::RouteInfo>> {
    let mut request = RouteMessage::default();
    request.header.address_family = match family {
        crate::AddressFamily::Ipv4 => AddressFamily::Inet,
        crate::AddressFamily::Ipv6 => AddressFamily::Inet6,
    };
    let mut dump = handle.route().get(request).execute();
    let mut result = Vec::new();
    while let Some(message) = dump
        .try_next()
        .await
        .map_err(|error| io::Error::other(format!("route dump: {error}")))?
    {
        let width = match family {
            crate::AddressFamily::Ipv4 => 32,
            crate::AddressFamily::Ipv6 => 128,
        };
        let mut has_destination = false;
        let mut route = crate::RouteInfo {
            destination: match family {
                crate::AddressFamily::Ipv4 => std::net::Ipv4Addr::UNSPECIFIED.into(),
                crate::AddressFamily::Ipv6 => std::net::Ipv6Addr::UNSPECIFIED.into(),
            },
            prefix_len: message.header.destination_prefix_length,
            table: u32::from(message.header.table),
            kind: message.header.kind.into(),
            protocol: message.header.protocol.into(),
            interface: None,
            has_gateway: false,
            has_via: false,
            has_multipath: false,
            has_nhid: false,
            has_encap: false,
            has_source: message.header.source_prefix_length != 0,
            has_tos: message.header.tos != 0,
        };
        for attribute in message.attributes {
            match attribute {
                RouteAttribute::Destination(RouteAddress::Inet(ip)) => {
                    route.destination = ip.into();
                    has_destination = true;
                }
                RouteAttribute::Destination(RouteAddress::Inet6(ip)) => {
                    route.destination = ip.into();
                    has_destination = true;
                }
                RouteAttribute::Destination(_) => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "unexpected route destination",
                    ));
                }
                RouteAttribute::Table(table) => route.table = table,
                RouteAttribute::Oif(index) => route.interface = Some(index),
                RouteAttribute::Gateway(_) => route.has_gateway = true,
                RouteAttribute::Via(_) => route.has_via = true,
                RouteAttribute::MultiPath(_) => route.has_multipath = true,
                RouteAttribute::NhId(_) => route.has_nhid = true,
                RouteAttribute::Encap(_) | RouteAttribute::EncapType(_) => route.has_encap = true,
                RouteAttribute::Source(_) => route.has_source = true,
                _ => {}
            }
        }
        if route.prefix_len > width
            || (route.prefix_len != 0 && !has_destination)
            || route.destination.is_ipv4() != matches!(family, crate::AddressFamily::Ipv4)
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid route destination",
            ));
        }
        if result.len() >= DUMP_LIMIT / std::mem::size_of::<crate::RouteInfo>() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "route dump too large",
            ));
        }
        result.push(route);
    }
    Ok(result)
}

pub(super) async fn addresses(handle: &Handle) -> io::Result<Vec<crate::AddressInfo>> {
    let mut result = Vec::new();
    let mut dump = handle.address().get().execute();
    while let Some(message) = dump
        .try_next()
        .await
        .map_err(|error| io::Error::other(format!("address dump: {error}")))?
    {
        let prefix_len = message.header.prefix_len;
        let family = message.header.family;
        if let Some((index, address)) = address(message) {
            let width = if address.ip.is_ipv4() { 32 } else { 128 };
            if prefix_len > width
                || index == 0
                || (family == AddressFamily::Inet && !address.ip.is_ipv4())
                || (family == AddressFamily::Inet6 && !address.ip.is_ipv6())
            {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid address",
                ));
            }
            if result.len() >= DUMP_LIMIT / std::mem::size_of::<crate::AddressInfo>() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "address dump too large",
                ));
            }
            result.push(crate::AddressInfo {
                index,
                ip: address.ip,
                prefix_len,
                flags: address.flags,
            });
        } else if matches!(family, AddressFamily::Inet | AddressFamily::Inet6) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "missing address",
            ));
        }
    }
    Ok(result)
}

pub(super) async fn links(handle: &Handle) -> io::Result<Vec<LinkFacts>> {
    let messages: Vec<LinkMessage> = handle
        .link()
        .get()
        .execute()
        .try_collect()
        .await
        .map_err(|error| io::Error::other(format!("link dump: {error}")))?;
    let mut facts = Vec::with_capacity(messages.len());
    for message in messages {
        let mut link = collect(message)?;
        link.wireless = has_sysfs_marker(&link.name);
        facts.push(link);
    }
    let mut addresses: BTreeMap<u32, Vec<Address>> = BTreeMap::new();
    let mut dump = handle.address().get().execute();
    while let Some(message) = dump
        .try_next()
        .await
        .map_err(|error| io::Error::other(format!("address dump: {error}")))?
    {
        if let Some(address) = address(message) {
            let list = addresses.entry(address.0).or_default();
            // 一条地址消息对应一个地址；重复只可能来自内核的二次播报。
            if !list.iter().any(|existing| existing.ip == address.1.ip) {
                list.push(address.1);
            }
        }
    }
    for link in &mut facts {
        if let Some(list) = addresses.remove(&link.index) {
            link.addresses = list;
        }
    }
    // 默认路由事实只用来区分空着的容器网桥与 VPS 上唯一出口的物理网桥，而路由表
    // 可能远大于网卡表，所以在快照里真的存在无从端口网桥时才去 dump 一次。
    if facts.iter().any(|link| portless_bridge(&facts, link)) {
        let holders = default_route_holders(handle).await?;
        for link in &mut facts {
            link.default_route = holders.contains(&link.index);
        }
    }
    Ok(facts)
}

/// 没有任何从端口的网桥。分类器会给它单独判定，本模块用它决定是否需要路由事实。
fn portless_bridge(facts: &[LinkFacts], link: &LinkFacts) -> bool {
    matches!(&link.class, RawClass::KernelKind(kind) if kind == "bridge")
        && !facts.iter().any(|other| other.master == Some(link.index))
}

/// 持有默认路由的网卡 index。默认路由指前缀长度为 0 的单播路由，IPv4 与 IPv6
/// 各 dump 一次；`local` 表里的零前缀条目是本地地址而非出口，由单播类型筛掉。
async fn default_route_holders(handle: &Handle) -> io::Result<HashSet<u32>> {
    let mut holders = HashSet::new();
    for family in [AddressFamily::Inet, AddressFamily::Inet6] {
        let mut request = RouteMessage::default();
        request.header.address_family = family;
        let mut dump = handle.route().get(request).execute();
        while let Some(route) = dump
            .try_next()
            .await
            .map_err(|error| io::Error::other(format!("route dump: {error}")))?
        {
            if route.header.destination_prefix_length != 0
                || route.header.kind != RouteType::Unicast
            {
                continue;
            }
            if let Some(index) = route
                .attributes
                .iter()
                .find_map(|attribute| match attribute {
                    RouteAttribute::Oif(index) => Some(*index),
                    _ => None,
                })
            {
                holders.insert(index);
            }
        }
    }
    Ok(holders)
}

fn collect(message: LinkMessage) -> io::Result<LinkFacts> {
    let header = message.header;
    let mut facts = LinkFacts {
        index: header.index,
        name: String::new(),
        stable_id: None,
        mtu: None,
        up: header.flags.contains(LinkFlags::Up),
        loopback: header.flags.contains(LinkFlags::Loopback),
        point_to_point: header.flags.contains(LinkFlags::Pointopoint),
        medium: medium(header.link_layer_type),
        class: RawClass::Absent,
        master: None,
        parent_link: None,
        parent_bus: None,
        wireless: false,
        default_route: false,
        addresses: Vec::new(),
    };
    for attribute in message.attributes {
        match attribute {
            LinkAttribute::IfName(name) => facts.name = name,
            LinkAttribute::Mtu(mtu) => facts.mtu = Some(mtu),
            LinkAttribute::LinkInfo(infos) => {
                for info in infos {
                    if let LinkInfo::Kind(kind) = info {
                        facts.class = RawClass::KernelKind(kind.to_string());
                    }
                }
            }
            LinkAttribute::Controller(index) => facts.master = Some(index),
            LinkAttribute::Link(index) => facts.parent_link = Some(index),
            LinkAttribute::ParentDevBusName(bus) => facts.parent_bus = Some(bus),
            _ => {}
        }
    }
    if facts.name.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "a link message carried no interface name",
        ));
    }
    Ok(facts)
}

fn address(message: AddressMessage) -> Option<(u32, Address)> {
    let mut flags = NetlinkFlags::from_bits_truncate(u32::from(message.header.flags.bits()));
    let mut global = None;
    let mut local = None;
    for attribute in &message.attributes {
        match attribute {
            AddressAttribute::Flags(value) => flags = *value,
            AddressAttribute::Address(ip) => global = Some(*ip),
            // 点对点链路把对端放在 IFA_ADDRESS，本端地址在 IFA_LOCAL。
            AddressAttribute::Local(ip) => local = Some(*ip),
            _ => {}
        }
    }
    // IFA_F_TEMPORARY 与 IFA_F_SECONDARY 是同一位置位。
    let flags = AddressFlags {
        tentative: flags.contains(NetlinkFlags::Tentative),
        duplicate: flags.contains(NetlinkFlags::Dadfailed),
        deprecated: flags.contains(NetlinkFlags::Deprecated),
        temporary: flags.contains(NetlinkFlags::Secondary),
    };
    let ip = local.or(global)?;
    Some((message.header.index, Address { ip, flags }))
}

fn medium(layer: LinkLayerType) -> Medium {
    match layer {
        LinkLayerType::Ether => Medium::Ethernet,
        LinkLayerType::Loopback => Medium::Loopback,
        LinkLayerType::None => Medium::None,
        other => Medium::Other(other.into()),
    }
}

/// netlink 属性分不出有线与无线（两者都是 `ARPHRD_ETHER` 加 `pci` 总线），
/// sysfs 能。读不到就当作有线：`/sys/class/net` 反映宿主命名空间，而 dump 跟随
/// 调用线程所在命名空间，在 guest 或测试 namespace 里名字可能不存在。
fn has_sysfs_marker(name: &str) -> bool {
    let path = Path::new("/sys/class/net").join(name);
    path.join("wireless").exists() || path.join("phy80211").exists()
}
