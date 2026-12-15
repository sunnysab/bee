//! 通过 IP Helper 物化当前设备的成员地址和 on-link 主机路由。
use super::{MTU, device::Device};
use crate::platform::{AddressPlan, Applied};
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

pub(super) fn host_prefix(ip: IpAddr) -> CidrPrefix {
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
    row.Immortal = true;
    row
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
        && !row.ForwardingEnabled
        && !row.WeakHostSend
        && !row.WeakHostReceive
        && row.DisableDefaultRoutes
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
        row.ForwardingEnabled = false;
        row.WeakHostSend = false;
        row.WeakHostReceive = false;
        row.DisableDefaultRoutes = true;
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
            row.InterfaceLuid.Value != device.luid.Value
                && ip_address(row.Address).is_some_and(|ip| {
                    plan.addresses.contains(&ip) || plan.routes.contains(&host_prefix(ip))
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

impl Routes {
    pub fn apply(&mut self, device: &Device, plan: &AddressPlan) -> io::Result<()> {
        device.check()?;
        check_addresses(device, plan)?;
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
        for prefix in plan
            .routes
            .difference(&self.routes)
            .copied()
            .collect::<Vec<_>>()
        {
            let row = forward(device.luid, prefix);
            // SAFETY: 初始化的行只指向本实例拥有的 LUID。
            unsafe { CreateIpForwardEntry2(&row) }.ok()?;
            self.routes.insert(prefix);
        }
        Ok(())
    }

    pub fn verify(&self, device: &Device, plan: &AddressPlan) -> io::Result<Option<Applied>> {
        device.check()?;
        check_addresses(device, plan)?;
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
                || row.SkipAsSource
                || row.OnLinkPrefixLength != host_prefix(ip).prefix_len()
                || (row.DadState != IpDadStateTentative && row.DadState != IpDadStatePreferred)
            {
                return Err(io::Error::other("WINDOWS_HOST_ADDRESS_NOT_APPLIED"));
            }
            tentative |= row.DadState == IpDadStateTentative;
        }
        for &prefix in &self.routes {
            let mut row = forward(device.luid, prefix);
            // SAFETY: row 为以本设备、目标前缀及 on-link 下一跳为键的可写结构。
            unsafe { GetIpForwardEntry2(&mut row) }.ok()?;
            if row.Protocol != RouteProtocolNetMgmt || row.Metric != 0 || !row.Immortal {
                return Err(io::Error::other("WINDOWS_HOST_ROUTE_NOT_APPLIED"));
            }
            if !tentative {
                let mut source = SOCKADDR_INET::default();
                let mut best = MIB_IPFORWARD_ROW2::default();
                let dst = sockaddr(prefix.addr());
                // SAFETY: 三个结构的缓冲区在同步调用期间有效；不限制候选接口。
                unsafe { GetBestRoute2(None, 0, None, &dst, 0, &mut best, &mut source) }.ok()?;
                if unsafe { best.InterfaceLuid.Value != device.luid.Value } {
                    return Err(io::Error::other("WINDOWS_HOST_ROUTE_CONFLICT"));
                }
            }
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
        for prefix in self
            .routes
            .difference(&plan.routes)
            .copied()
            .collect::<Vec<_>>()
        {
            let mut row = forward(device.luid, prefix);
            // SAFETY: 查询精确的键；只删除创建成功且仍保有预期属性的自有行。
            let status = unsafe { GetIpForwardEntry2(&mut row) };
            if !missing(status) {
                status.ok()?;
                if row.Protocol == RouteProtocolNetMgmt && row.Metric == 0 && row.Immortal {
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
