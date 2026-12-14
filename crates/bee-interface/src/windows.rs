//! Windows IP Helper 数据采集。
use crate::{
    Address, AddressFamily, AddressFlags, AddressInfo, InterfaceSource, LinkFacts, Medium,
    RawClass, RouteInfo,
};
use std::{
    collections::HashMap,
    io,
    mem::size_of,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    ptr,
    sync::mpsc,
    time::{Duration, Instant},
};
use windows::Win32::{
    Foundation::{ERROR_BUFFER_OVERFLOW, ERROR_NO_DATA},
    NetworkManagement::{IpHelper::*, Ndis::*},
    Networking::WinSock::*,
};

pub(crate) struct Platform;

struct Adapter {
    luid: u64,
    link: LinkFacts,
    addresses: Vec<AddressInfo>,
}

fn timed<T: Send + 'static>(
    deadline: Instant,
    work: impl FnOnce() -> io::Result<T> + Send + 'static,
) -> io::Result<T> {
    let remaining = deadline
        .checked_duration_since(Instant::now())
        .filter(|d| !d.is_zero())
        .ok_or_else(timeout)?;
    let (tx, rx) = mpsc::sync_channel(1);
    std::thread::Builder::new()
        .name("bee-ip-helper".into())
        .spawn(move || {
            let _ = tx.send(work());
        })?;
    let result = rx.recv_timeout(remaining).map_err(|e| match e {
        mpsc::RecvTimeoutError::Timeout => timeout(),
        mpsc::RecvTimeoutError::Disconnected => io::Error::other("IP Helper worker stopped"),
    })?;
    if Instant::now() >= deadline {
        return Err(timeout());
    }
    result
}

fn timeout() -> io::Error {
    io::Error::new(io::ErrorKind::TimedOut, "IP Helper deadline expired")
}

impl InterfaceSource for Platform {
    fn links(&self) -> io::Result<Vec<LinkFacts>> {
        timed(Instant::now() + Duration::from_secs(2), || {
            Ok(adapters()?.into_iter().map(|a| a.link).collect())
        })
    }
}

pub(crate) fn addresses(deadline: Instant) -> io::Result<Vec<AddressInfo>> {
    timed(deadline, || {
        Ok(adapters()?.into_iter().flat_map(|a| a.addresses).collect())
    })
}

pub(crate) fn routes(family: AddressFamily, deadline: Instant) -> io::Result<Vec<RouteInfo>> {
    timed(deadline, move || collect_routes(family))
}

fn adapters() -> io::Result<Vec<Adapter>> {
    let mut size = 15_000u32;
    for _ in 0..3 {
        // u64 保证返回的 Windows 结构有足够的对齐。
        let mut buffer = vec![0u64; (size as usize).div_ceil(size_of::<u64>())];
        let ptr = buffer.as_mut_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>();
        // SAFETY: 缓冲区对齐且大小由 size 给出，API 在返回前完成写入。
        let status = unsafe {
            GetAdaptersAddresses(
                AF_UNSPEC.0.into(),
                GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER,
                None,
                Some(ptr),
                &mut size,
            )
        };
        if status == ERROR_NO_DATA.0 {
            return Ok(Vec::new());
        }
        if status == ERROR_BUFFER_OVERFLOW.0 {
            continue;
        }
        if status != 0 {
            return Err(io::Error::from_raw_os_error(status as i32));
        }
        let mut result = Vec::new();
        let mut current = ptr;
        while !current.is_null() {
            // SAFETY: GetAdaptersAddresses 返回的链表和字符串均在 buffer 存续期间有效。
            let adapter = unsafe { &*current };
            let index = unsafe { adapter.Anonymous1.Anonymous.IfIndex };
            let index = if index == 0 {
                adapter.Ipv6IfIndex
            } else {
                index
            };
            if index == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "adapter has no interface index",
                ));
            }
            if adapter.FriendlyName.is_null() || adapter.AdapterName.is_null() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "adapter has no name or identifier",
                ));
            }
            let name = unsafe { adapter.FriendlyName.to_string() }
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid adapter alias"))?;
            let stable_id = unsafe { adapter.AdapterName.to_string() }.map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidData, "invalid adapter identifier")
            })?;
            let if_type = adapter.IfType;
            let medium = match if_type {
                24 => Medium::Loopback,
                23 | 131 => Medium::None,
                6 | 71 | 243 | 244 => Medium::Ethernet,
                n => Medium::Other(u16::try_from(n).unwrap_or(u16::MAX)),
            };
            let mut infos = Vec::new();
            let mut addr = adapter.FirstUnicastAddress;
            while !addr.is_null() {
                // SAFETY: 由 IP Helper 填充的链表指针在 buffer 存续期间有效。
                let a = unsafe { &*addr };
                let ip = unsafe {
                    socket_address(a.Address.lpSockaddr, a.Address.iSockaddrLength as usize)
                }?;
                let flags = AddressFlags {
                    tentative: a.DadState == IpDadStateTentative,
                    duplicate: a.DadState == IpDadStateDuplicate,
                    deprecated: a.DadState == IpDadStateDeprecated,
                    temporary: ip.is_ipv6() && a.SuffixOrigin == IpSuffixOriginRandom,
                };
                if a.OnLinkPrefixLength > if ip.is_ipv4() { 32 } else { 128 } {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "invalid address prefix",
                    ));
                }
                infos.push(AddressInfo {
                    index,
                    ip,
                    prefix_len: a.OnLinkPrefixLength,
                    flags,
                });
                addr = a.Next;
            }
            let link = LinkFacts {
                index,
                name,
                stable_id: Some(stable_id),
                mtu: Some(adapter.Mtu),
                up: adapter.OperStatus == IfOperStatusUp,
                loopback: if_type == 24,
                point_to_point: if_type == 23,
                medium,
                class: RawClass::NumericType(if_type),
                master: None,
                parent_link: None,
                parent_bus: None,
                wireless: if_type == 71,
                default_route: false,
                addresses: infos
                    .iter()
                    .map(|a| Address {
                        ip: a.ip,
                        flags: a.flags,
                    })
                    .collect(),
            };
            // SAFETY: Luid 的 Value 与 Windows 所提供的联合体字段共享表示。
            let luid = unsafe { adapter.Luid.Value };
            result.push(Adapter {
                luid,
                link,
                addresses: infos,
            });
            current = adapter.Next;
        }
        return Ok(result);
    }
    Err(io::Error::other("adapter list changed repeatedly"))
}

unsafe fn socket_address(ptr: *const SOCKADDR, len: usize) -> io::Result<IpAddr> {
    if ptr.is_null() || len < size_of::<ADDRESS_FAMILY>() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid socket address",
        ));
    }
    // SAFETY: 调用方保证指针在 len 范围内有效，分别检查地址结构长度。
    unsafe {
        match (*ptr).sa_family {
            AF_INET if len >= size_of::<SOCKADDR_IN>() => Ok(Ipv4Addr::from(
                (*(ptr.cast::<SOCKADDR_IN>()))
                    .sin_addr
                    .S_un
                    .S_addr
                    .to_ne_bytes(),
            )
            .into()),
            AF_INET6 if len >= size_of::<SOCKADDR_IN6>() => {
                Ok(Ipv6Addr::from((*(ptr.cast::<SOCKADDR_IN6>())).sin6_addr.u.Byte).into())
            }
            _ => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "unsupported socket address",
            )),
        }
    }
}

struct RouteTable(*mut MIB_IPFORWARD_TABLE2);
impl Drop for RouteTable {
    fn drop(&mut self) {
        unsafe { FreeMibTable(self.0.cast()) }
    }
}

fn collect_routes(family: AddressFamily) -> io::Result<Vec<RouteInfo>> {
    let adapters: HashMap<u64, u32> = adapters()?
        .into_iter()
        .map(|a| (a.luid, a.link.index))
        .collect();
    let mut ptr = ptr::null_mut();
    let af = match family {
        AddressFamily::Ipv4 => AF_INET,
        AddressFamily::Ipv6 => AF_INET6,
    };
    // SAFETY: 指针输出参数有效；成功后由 FreeMibTable 释放。
    let status = unsafe { GetIpForwardTable2(af, &mut ptr) };
    if status.0 != 0 {
        return Err(io::Error::from_raw_os_error(status.0 as i32));
    }
    if ptr.is_null() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "missing route table",
        ));
    }
    let table = RouteTable(ptr);
    // SAFETY: IP Helper 返回带 NumEntries 行的变长表，table 保持分配存活。
    if unsafe { (*table.0).NumEntries } == 0 {
        return Ok(Vec::new());
    }
    let rows = unsafe {
        std::slice::from_raw_parts(
            ptr::addr_of!((*table.0).Table).cast::<MIB_IPFORWARD_ROW2>(),
            (*table.0).NumEntries as usize,
        )
    };
    let mut result = Vec::with_capacity(rows.len());
    for row in rows {
        // SAFETY: SOCKADDR_INET 根据 family 使用对应联合体字段。
        let destination = unsafe {
            socket_address(
                ptr::addr_of!(row.DestinationPrefix.Prefix).cast(),
                size_of::<SOCKADDR_INET>(),
            )
        }?;
        let next_hop = unsafe {
            socket_address(
                ptr::addr_of!(row.NextHop).cast(),
                size_of::<SOCKADDR_INET>(),
            )
        }?;
        if destination.is_ipv4() != matches!(family, AddressFamily::Ipv4)
            || row.DestinationPrefix.PrefixLength > if destination.is_ipv4() { 32 } else { 128 }
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid route prefix",
            ));
        }
        let luid = unsafe { row.InterfaceLuid.Value };
        let interface = adapters.get(&luid).copied();
        result.push(RouteInfo {
            destination,
            prefix_len: row.DestinationPrefix.PrefixLength,
            table: 0,
            kind: 0,
            interface,
            has_gateway: !next_hop.is_unspecified(),
            has_via: false,
            has_multipath: false,
            has_nhid: false,
            has_encap: false,
            has_source: false,
            has_tos: false,
        });
    }
    Ok(result)
}
