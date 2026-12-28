//! 通过 IP Helper 物化当前设备的成员地址和 on-link 路由。
use super::{MTU, device::Device};
use crate::{AddressPlan, Applied};
use bee_core::routing::CidrPrefix;
use std::{
    collections::{BTreeMap, BTreeSet},
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    ptr,
};
use windows::Win32::{
    Foundation::{ERROR_FILE_NOT_FOUND, ERROR_NOT_FOUND, WIN32_ERROR},
    NetworkManagement::{IpHelper::*, Ndis::NET_LUID_LH},
    Networking::WinSock::*,
};

#[derive(Default)]
pub(super) struct Routes {
    addresses: BTreeMap<IpAddr, i64>,
    routes: BTreeSet<CidrPrefix>,
}

pub fn host_prefix(ip: IpAddr) -> CidrPrefix {
    CidrPrefix::new(ip, if ip.is_ipv4() { 32 } else { 128 }).expect("IP host prefix")
}

fn sockaddr(ip: IpAddr) -> SOCKADDR_INET {
    match ip {
        IpAddr::V4(ip) => SOCKADDR_INET {
            Ipv4: SOCKADDR_IN {
                sin_family: AF_INET,
                sin_addr: IN_ADDR {
                    S_un: IN_ADDR_0 {
                        S_addr: u32::from_ne_bytes(ip.octets()),
                    },
                },
                ..Default::default()
            },
        },
        IpAddr::V6(ip) => SOCKADDR_INET {
            Ipv6: SOCKADDR_IN6 {
                sin6_family: AF_INET6,
                sin6_addr: IN6_ADDR {
                    u: IN6_ADDR_0 { Byte: ip.octets() },
                },
                ..Default::default()
            },
        },
    }
}

fn ip_address(address: SOCKADDR_INET) -> Option<IpAddr> {
    // SAFETY: IP Helper 返回的 SOCKADDR_INET 以地址族区分 union 成员。
    unsafe {
        match address.si_family {
            AF_INET => Some(Ipv4Addr::from(address.Ipv4.sin_addr.S_un.S_addr.to_ne_bytes()).into()),
            AF_INET6 => Some(Ipv6Addr::from(address.Ipv6.sin6_addr.u.Byte).into()),
            _ => None,
        }
    }
}

fn unicast(luid: NET_LUID_LH, ip: IpAddr) -> MIB_UNICASTIPADDRESS_ROW {
    let mut row = MIB_UNICASTIPADDRESS_ROW::default();
    // SAFETY: row 为完整可写的 IP Helper 结构。
    unsafe { InitializeUnicastIpAddressEntry(&mut row) };
    row.InterfaceLuid = luid;
    row.Address = sockaddr(ip);
    row.OnLinkPrefixLength = host_prefix(ip).prefix_len();
    row.PrefixOrigin = IpPrefixOriginManual;
    row.SuffixOrigin = IpSuffixOriginManual;
    row.DadState = IpDadStatePreferred;
    row
}

fn forward(luid: NET_LUID_LH, prefix: CidrPrefix) -> MIB_IPFORWARD_ROW2 {
    let mut row = MIB_IPFORWARD_ROW2::default();
    // SAFETY: row 为完整可写的 IP Helper 结构。
    unsafe { InitializeIpForwardEntry(&mut row) };
    row.InterfaceLuid = luid;
    row.DestinationPrefix.Prefix = sockaddr(prefix.addr());
    row.DestinationPrefix.PrefixLength = prefix.prefix_len();
    row.NextHop = sockaddr(if prefix.addr().is_ipv4() {
        Ipv4Addr::UNSPECIFIED.into()
    } else {
        Ipv6Addr::UNSPECIFIED.into()
    });
    row.SitePrefixLength = 0;
    row.Metric = 0;
    row.Protocol = RouteProtocolNetMgmt;
    row.Origin = NlroManual;
    row.Immortal = 1;
    // InitializeIpForwardEntry 默认开启自动配置；Bee 只安装显式授权的路由。
    row.AutoconfigureAddress = 0;
    row
}

fn owned_route(row: &MIB_IPFORWARD_ROW2) -> bool {
    row.Protocol == RouteProtocolNetMgmt
        && row.Origin == NlroManual
        && row.Metric == 0
        && row.SitePrefixLength == 0
        && row.Loopback == 0
        && row.AutoconfigureAddress == 0
        && row.Publish == 0
        && row.Immortal != 0
}

fn route_details(row: &MIB_IPFORWARD_ROW2) -> String {
    format!(
        "interface={} protocol={} origin={} metric={} site_prefix={} loopback={} auto={} publish={} immortal={}",
        row.InterfaceIndex,
        row.Protocol.0,
        row.Origin.0,
        row.Metric,
        row.SitePrefixLength,
        row.Loopback != 0,
        row.AutoconfigureAddress != 0,
        row.Publish != 0,
        row.Immortal != 0,
    )
}

fn missing(status: WIN32_ERROR) -> bool {
    matches!(status, ERROR_NOT_FOUND | ERROR_FILE_NOT_FOUND)
}

fn ip_interface(luid: NET_LUID_LH, family: ADDRESS_FAMILY) -> io::Result<MIB_IPINTERFACE_ROW> {
    let mut row = MIB_IPINTERFACE_ROW {
        Family: family,
        InterfaceLuid: luid,
        ..Default::default()
    };
    // SAFETY: row 指向以接口 LUID 和地址族为键的可写结构。
    unsafe { GetIpInterfaceEntry(&mut row) }.ok()?;
    Ok(row)
}

fn interface_configured(row: &MIB_IPINTERFACE_ROW) -> bool {
    row.NlMtu == MTU as u32
        && row.ForwardingEnabled == 0
        && row.WeakHostSend == 0
        && row.WeakHostReceive == 0
        && row.DisableDefaultRoutes != 0
        && row.DadTransmits == 0
        && row.RouterDiscoveryBehavior == RouterDiscoveryDisabled
}

pub(super) fn configure(device: &Device) -> io::Result<()> {
    device.check()?;
    for family in [AF_INET, AF_INET6] {
        let mut row = ip_interface(device.luid, family)?;
        // GetIpInterfaceEntry 可能返回 SetIpInterfaceEntry 不接受的现有值。
        row.SitePrefixLength = 0;
        row.NlMtu = MTU as u32;
        row.ForwardingEnabled = 0;
        row.WeakHostSend = 0;
        row.WeakHostReceive = 0;
        row.DisableDefaultRoutes = 1;
        // Wintun 为三层设备，不存在可探查的二层邻居；本机地址冲突由 IP Helper 另行检查。
        row.DadTransmits = 0;
        row.RouterDiscoveryBehavior = RouterDiscoveryDisabled;
        // SAFETY: row 来自同一设备和地址族的回读，只修改本接口的 IP 参数。
        unsafe { SetIpInterfaceEntry(&mut row) }.ok()?;
        if !interface_configured(&ip_interface(device.luid, family)?) {
            return Err(io::Error::other("WINDOWS_HOST_INTERFACE_NOT_APPLIED"));
        }
    }
    Ok(())
}

fn is_host(prefix: CidrPrefix) -> bool {
    prefix.prefix_len() == if prefix.addr().is_ipv4() { 32 } else { 128 }
}

/// 前缀完整落在 RFC1918 或 ULA 范围内，包括主机前缀。
pub fn private_prefix(prefix: CidrPrefix) -> bool {
    let ranges = [
        (IpAddr::V4(Ipv4Addr::new(10, 0, 0, 0)), 8),
        (IpAddr::V4(Ipv4Addr::new(172, 16, 0, 0)), 12),
        (IpAddr::V4(Ipv4Addr::new(192, 168, 0, 0)), 16),
        (IpAddr::V6(Ipv6Addr::new(0xfc00, 0, 0, 0, 0, 0, 0, 0)), 7),
    ];
    ranges
        .into_iter()
        .any(|(ip, len)| CidrPrefix::new(ip, len).expect("private prefix").covers(&prefix))
}

fn check_plan(plan: &AddressPlan) -> io::Result<()> {
    if !plan.routes.iter().copied().all(private_prefix) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "WINDOWS_HOST_PREFIX_INVALID",
        ));
    }
    let prefixes: Vec<_> = plan.routes.iter().copied().filter(|p| !is_host(*p)).collect();
    for (index, prefix) in prefixes.iter().enumerate() {
        if plan.addresses.iter().any(|ip| prefix.contains(*ip))
            || prefixes[index + 1..].iter().any(|other| prefix.overlaps(other))
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "WINDOWS_HOST_PREFIX_INVALID",
            ));
        }
    }
    Ok(())
}

/// 地址冲突须在改动前检查；Windows 不保证拒绝在另一接口上分配相同地址。
fn check_addresses(device: &Device, plan: &AddressPlan) -> io::Result<()> {
    let mut table = ptr::null_mut();
    // SAFETY: IP Helper 把输出指针写为成功分配的表。
    unsafe { GetUnicastIpAddressTable(AF_UNSPEC, &mut table) }.ok()?;
    // SAFETY: 成功返回的表含 NumEntries 行，直到 FreeMibTable 时有效。
    let conflict = unsafe {
        let rows = std::slice::from_raw_parts(
            ptr::addr_of!((*table).Table).cast::<MIB_UNICASTIPADDRESS_ROW>(),
            (*table).NumEntries as usize,
        );
        let conflict = rows.iter().any(|row| {
            ip_address(row.Address).is_some_and(|ip| {
                (row.InterfaceLuid.Value != device.luid.Value
                    && (plan.addresses.contains(&ip) || plan.routes.contains(&host_prefix(ip))))
                    || plan
                        .routes
                        .iter()
                        .any(|prefix| !is_host(*prefix) && prefix.contains(ip))
            })
        });
        FreeMibTable(table.cast());
        conflict
    };
    if conflict {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "WINDOWS_HOST_ADDRESS_CONFLICT",
        ));
    }
    Ok(())
}

/// Windows 可能为本接口网段生成本地广播主机路由；它不影响网段的单播路由。
fn own_broadcast_route(
    row: &MIB_IPFORWARD_ROW2,
    route: CidrPrefix,
    prefixes: &[CidrPrefix],
    owned: &BTreeSet<CidrPrefix>,
    plan: &AddressPlan,
) -> bool {
    let IpAddr::V4(address) = route.addr() else {
        return false;
    };
    is_host(route)
        && row.Protocol == RouteProtocolLocal
        && ip_address(row.NextHop).is_some_and(|ip| ip.is_unspecified())
        && !plan.routes.contains(&route)
        && prefixes.iter().any(|prefix| {
            let IpAddr::V4(network) = prefix.addr() else {
                return false;
            };
            prefix.prefix_len() <= 30
                && owned.contains(prefix)
                && u32::from(address) == u32::from(network) | (u32::MAX >> prefix.prefix_len())
        })
}

/// 检查完整路由表，而不是仅对网络地址查询最佳路由；后者无法发现更具体的路由。
fn check_prefix_routes(device: &Device, plan: &AddressPlan, owned: &BTreeSet<CidrPrefix>) -> io::Result<()> {
    let prefixes: Vec<_> = plan.routes.iter().copied().filter(|p| !is_host(*p)).collect();
    if prefixes.is_empty() {
        return Ok(());
    }
    let mut table = ptr::null_mut();
    // SAFETY: 成功时 IP Helper 返回的表必须由 FreeMibTable 释放。
    unsafe { GetIpForwardTable2(AF_UNSPEC, &mut table) }.ok()?;
    unsafe {
        let rows = std::slice::from_raw_parts(
            ptr::addr_of!((*table).Table).cast::<MIB_IPFORWARD_ROW2>(),
            (*table).NumEntries as usize,
        );
        let result = rows.iter().try_for_each(|row| {
            let Some(ip) = ip_address(row.DestinationPrefix.Prefix) else {
                return Ok(());
            };
            let route = CidrPrefix::new(ip, row.DestinationPrefix.PrefixLength)
                .map_err(|_| io::Error::other("WINDOWS_HOST_ROUTE_INVALID"))?;
            if route.is_default() || !prefixes.iter().any(|prefix| prefix.overlaps(&route)) {
                return Ok(());
            }
            let on_link = ip_address(row.NextHop).is_some_and(|ip| ip.is_unspecified());
            if row.InterfaceLuid.Value == device.luid.Value
                && ((owned.contains(&route) && on_link && owned_route(row))
                    || own_broadcast_route(row, route, &prefixes, owned, plan))
            {
                return Ok(());
            }
            Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                format!("WINDOWS_HOST_ROUTE_CONFLICT {route} {}", route_details(row)),
            ))
        });
        FreeMibTable(table.cast());
        result
    }
}

impl super::Tunnel {
    /// 只检查本设备持有的目标主机路由；缓存命中也不能假定系统选路不变。
    pub fn verify_host_route(&self, remote: IpAddr) -> io::Result<()> {
        self.device.check()?;
        let prefix = host_prefix(remote);
        if !self.routes.routes.contains(&prefix) {
            return Err(io::Error::other("WINDOWS_HOST_ROUTE_NOT_APPLIED"));
        }
        verify_route(&self.device, prefix, true)
    }
}

fn verify_route(device: &Device, prefix: CidrPrefix, check_best: bool) -> io::Result<()> {
    let mut row = forward(device.luid, prefix);
    // SAFETY: row 为以本设备、目标前缀及 on-link 下一跳为键的可写结构。
    unsafe { GetIpForwardEntry2(&mut row) }.ok()?;
    if !owned_route(&row) {
        return Err(io::Error::other(format!(
            "WINDOWS_HOST_ROUTE_NOT_APPLIED {prefix} {}",
            route_details(&row)
        )));
    }
    if check_best {
        let mut source = SOCKADDR_INET::default();
        let mut best = MIB_IPFORWARD_ROW2::default();
        let dst = sockaddr(prefix.addr());
        // SAFETY: 三个结构的缓冲区在同步调用期间有效；不限制候选接口。
        unsafe { GetBestRoute2(None, 0, None, &dst, 0, &mut best, &mut source) }.ok()?;
        // SAFETY: 成功返回的路由行和设备均持有已初始化的 LUID。
        if unsafe { best.InterfaceLuid.Value != device.luid.Value } {
            return Err(io::Error::other(format!(
                "WINDOWS_HOST_ROUTE_CONFLICT {prefix} best_interface={}",
                best.InterfaceIndex
            )));
        }
    }
    Ok(())
}

impl Routes {
    pub fn apply(&mut self, device: &Device, plan: &AddressPlan) -> io::Result<()> {
        device.check()?;
        check_plan(plan)?;
        check_addresses(device, plan)?;
        check_prefix_routes(device, plan, &self.routes)?;
        self.remove_except(device, plan)?;
        for &ip in &plan.addresses {
            if self.addresses.contains_key(&ip) {
                continue;
            }
            let mut row = unicast(device.luid, ip);
            // SAFETY: 初始化的行只指向本实例拥有的 LUID。
            unsafe { CreateUnicastIpAddressEntry(&row) }.ok()?;
            self.addresses.insert(ip, 0);
            unsafe { GetUnicastIpAddressEntry(&mut row) }.ok()?;
            self.addresses.insert(ip, row.CreationTimeStamp);
        }
        for prefix in plan.routes.difference(&self.routes).copied().collect::<Vec<_>>() {
            let row = forward(device.luid, prefix);
            // SAFETY: 初始化的行只指向本实例拥有的 LUID。
            unsafe { CreateIpForwardEntry2(&row) }.ok()?;
            self.routes.insert(prefix);
        }
        Ok(())
    }

    pub fn verify(&self, device: &Device, plan: &AddressPlan) -> io::Result<Option<Applied>> {
        device.check()?;
        check_plan(plan)?;
        check_addresses(device, plan)?;
        check_prefix_routes(device, plan, &self.routes)?;
        if self.routes != plan.routes || self.addresses.keys().copied().collect::<BTreeSet<_>>() != plan.addresses {
            return Err(io::Error::other("WINDOWS_HOST_PLAN_NOT_APPLIED"));
        }
        for family in [AF_INET, AF_INET6] {
            if !interface_configured(&ip_interface(device.luid, family)?) {
                return Err(io::Error::other("WINDOWS_HOST_INTERFACE_CHANGED"));
            }
        }
        let mut tentative = false;
        for (&ip, &created) in &self.addresses {
            let mut row = unicast(device.luid, ip);
            // SAFETY: row 为以本设备和目标地址为键的可写结构。
            unsafe { GetUnicastIpAddressEntry(&mut row) }.ok()?;
            if row.CreationTimeStamp != created
                || row.SkipAsSource != 0
                || row.OnLinkPrefixLength != host_prefix(ip).prefix_len()
                || (row.DadState != IpDadStateTentative && row.DadState != IpDadStatePreferred)
            {
                return Err(io::Error::other("WINDOWS_HOST_ADDRESS_NOT_APPLIED"));
            }
            tentative |= row.DadState == IpDadStateTentative;
        }
        for &prefix in &self.routes {
            verify_route(device, prefix, !tentative)?;
        }
        Ok((!tentative).then_some(Applied {
            version: plan.version,
            generation: device.generation,
        }))
    }

    pub fn fence(&mut self, device: &Device) -> io::Result<()> {
        self.remove_except(device, &AddressPlan::default())
    }

    fn remove_except(&mut self, device: &Device, plan: &AddressPlan) -> io::Result<()> {
        device.check()?;
        for prefix in self.routes.difference(&plan.routes).copied().collect::<Vec<_>>() {
            let mut row = forward(device.luid, prefix);
            // SAFETY: 查询精确的键；只删除创建成功且仍保有预期属性的自有行。
            let status = unsafe { GetIpForwardEntry2(&mut row) };
            if !missing(status) {
                status.ok()?;
                if owned_route(&row) {
                    unsafe { DeleteIpForwardEntry2(&row) }.ok()?;
                }
            }
            self.routes.remove(&prefix);
        }
        for (ip, created) in self
            .addresses
            .iter()
            .filter(|(ip, _)| !plan.addresses.contains(ip))
            .map(|(&ip, &created)| (ip, created))
            .collect::<Vec<_>>()
        {
            let mut row = unicast(device.luid, ip);
            // SAFETY: 查询精确的键；创建时间戳用于避免误删替换后的地址。
            let status = unsafe { GetUnicastIpAddressEntry(&mut row) };
            if !missing(status) {
                status.ok()?;
                if (created == 0 || row.CreationTimeStamp == created)
                    && row.PrefixOrigin == IpPrefixOriginManual
                    && row.SuffixOrigin == IpSuffixOriginManual
                {
                    unsafe { DeleteUnicastIpAddressEntry(&row) }.ok()?;
                }
            }
            self.addresses.remove(&ip);
        }
        Ok(())
    }
}
