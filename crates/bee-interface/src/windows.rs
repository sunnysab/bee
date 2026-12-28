//! Windows IP Helper 数据采集。
use crate::{
    Address, AddressFamily, AddressFlags, AddressInfo, InterfaceSource, LinkFacts, Medium, RawClass, RouteInfo,
};
use std::{
    collections::HashMap,
    io,
    mem::size_of,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    ptr,
    sync::{
        atomic::{AtomicUsize, Ordering},
        mpsc,
    },
    time::{Duration, Instant},
};
use windows::Win32::{
    Foundation::{ERROR_BUFFER_OVERFLOW, ERROR_NO_DATA},
    NetworkManagement::{IpHelper::*, Ndis::*},
    Networking::WinSock::*,
};

pub(crate) struct Platform;

/// 同一次 Windows 网卡枚举中采集的身份、地址族索引和地址。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WindowsAdapter {
    /// IP Helper 在本次枚举中返回的网卡友好名称。
    pub name: String,
    /// Windows AdapterName 标识；按不透明字符串比较，设备重建时重新核对。
    pub stable_id: String,
    /// IPv4 接口索引；Windows 未提供索引时为 None。
    pub ipv4_index: Option<u32>,
    /// IPv6 接口索引；链路本地地址的 scope ID 对应此索引。
    pub ipv6_index: Option<u32>,
    /// Windows 运行状态为 IfOperStatusUp。
    pub up: bool,
    /// 同一次采集得到的单播地址及地址状态。
    pub addresses: Vec<Address>,
}

/// 获取单次 Windows 网卡快照，使用调用方的绝对期限。
/// 并行数量与超时语义和 [`crate::enumerate`] 相同。
/// 调用方需自行检查地址归属唯一性、地址状态与网卡运行状态。
/// 任一适配器记录无效时返回错误，不提供部分结果。
pub fn windows_adapters(deadline: Instant) -> io::Result<Vec<WindowsAdapter>> {
    timed(deadline, move || {
        adapters(deadline)?
            .into_iter()
            .map(|adapter| {
                Ok(WindowsAdapter {
                    name: adapter.link.name,
                    stable_id: adapter
                        .link
                        .stable_id
                        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "adapter has no identifier"))?,
                    ipv4_index: adapter.ipv4_index,
                    ipv6_index: adapter.ipv6_index,
                    up: adapter.link.up,
                    addresses: adapter.link.addresses,
                })
            })
            .collect()
    })
}

struct Adapter {
    luid: u64,
    ipv4_index: Option<u32>,
    ipv6_index: Option<u32>,
    link: LinkFacts,
    addresses: Vec<AddressInfo>,
}

// IP Helper 调用无法取消；超时后占用名额直到系统调用实际返回。
const MAX_QUERIES: usize = 4;
static ACTIVE_QUERIES: AtomicUsize = AtomicUsize::new(0);

struct QuerySlot;
impl Drop for QuerySlot {
    fn drop(&mut self) {
        ACTIVE_QUERIES.fetch_sub(1, Ordering::Release);
    }
}

fn timed<T: Send + 'static>(deadline: Instant, work: impl FnOnce() -> io::Result<T> + Send + 'static) -> io::Result<T> {
    deadline
        .checked_duration_since(Instant::now())
        .filter(|d| !d.is_zero())
        .ok_or_else(timeout)?;
    #[allow(deprecated)] // 兼容仍使用 fetch_update 的 Rust 工具链。
    ACTIVE_QUERIES
        .fetch_update(Ordering::Acquire, Ordering::Relaxed, |active| {
            (active < MAX_QUERIES).then_some(active + 1)
        })
        .map_err(|_| io::Error::new(io::ErrorKind::WouldBlock, "IP Helper query limit reached"))?;
    let slot = QuerySlot;
    let (tx, rx) = mpsc::sync_channel(1);
    std::thread::Builder::new()
        .name("bee-ip-helper".into())
        .spawn(move || {
            let _slot = slot;
            let result = if Instant::now() >= deadline {
                Err(timeout())
            } else {
                work()
            };
            drop(_slot);
            let _ = tx.send(result);
        })?;
    let remaining = deadline.saturating_duration_since(Instant::now());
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
        let deadline = Instant::now() + Duration::from_secs(2);
        timed(deadline, move || {
            Ok(adapters(deadline)?.into_iter().map(|a| a.link).collect())
        })
    }
}

pub(crate) fn addresses(deadline: Instant) -> io::Result<Vec<AddressInfo>> {
    timed(deadline, move || {
        Ok(adapters(deadline)?.into_iter().flat_map(|a| a.addresses).collect())
    })
}

pub(crate) fn routes(family: AddressFamily, deadline: Instant) -> io::Result<Vec<RouteInfo>> {
    timed(deadline, move || collect_routes(family, deadline))
}

fn adapters(deadline: Instant) -> io::Result<Vec<Adapter>> {
    let mut size = 15_000u32;
    for _ in 0..3 {
        if Instant::now() >= deadline {
            return Err(timeout());
        }
        // u64 保证返回的 Windows 结构有足够的对齐。
        let mut buffer = vec![0u64; (size as usize).div_ceil(size_of::<u64>())];
        let ptr = buffer.as_mut_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>();
        if Instant::now() >= deadline {
            return Err(timeout());
        }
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
            let ipv4_index = unsafe { adapter.Anonymous1.Anonymous.IfIndex };
            let ipv6_index = adapter.Ipv6IfIndex;
            let index = if ipv4_index == 0 { ipv6_index } else { ipv4_index };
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
            let name = unsafe { wide_name(adapter.FriendlyName) }?;
            let stable_id = unsafe { adapter.AdapterName.to_string() }
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid adapter identifier"))?;
            if stable_id.is_empty() {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "empty adapter identifier"));
            }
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
                let ip = unsafe { socket_address(a.Address.lpSockaddr, a.Address.iSockaddrLength as usize) }?;
                let flags = address_flags(a.DadState.0, ip.is_ipv6() && a.SuffixOrigin == IpSuffixOriginRandom);
                if a.OnLinkPrefixLength > if ip.is_ipv4() { 32 } else { 128 } {
                    return Err(io::Error::new(io::ErrorKind::InvalidData, "invalid address prefix"));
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
                ipv4_index: (ipv4_index != 0).then_some(ipv4_index),
                ipv6_index: (ipv6_index != 0).then_some(ipv6_index),
                link,
                addresses: infos,
            });
            current = adapter.Next;
        }
        return Ok(result);
    }
    Err(io::Error::other("adapter list changed repeatedly"))
}

fn address_flags(dad_state: i32, temporary: bool) -> AddressFlags {
    AddressFlags {
        // Windows 的非 Preferred 状态一律不作为新连接的源地址，包括未知状态。
        tentative: dad_state != IpDadStatePreferred.0,
        duplicate: dad_state == IpDadStateDuplicate.0,
        deprecated: dad_state == IpDadStateDeprecated.0,
        temporary,
    }
}

unsafe fn wide_name(name: windows::core::PWSTR) -> io::Result<String> {
    // SAFETY: 调用方保证 name 指向有效的以零结尾的 UTF-16 字符串。
    unsafe { name.to_string() }.map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid adapter alias"))
}

unsafe fn socket_address(ptr: *const SOCKADDR, len: usize) -> io::Result<IpAddr> {
    if ptr.is_null() || len < size_of::<ADDRESS_FAMILY>() {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "invalid socket address"));
    }
    // SAFETY: 调用方保证指针在 len 范围内有效，分别检查地址结构长度。
    unsafe {
        match (*ptr).sa_family {
            AF_INET if len >= size_of::<SOCKADDR_IN>() => {
                Ok(Ipv4Addr::from((*(ptr.cast::<SOCKADDR_IN>())).sin_addr.S_un.S_addr.to_ne_bytes()).into())
            }
            AF_INET6 if len >= size_of::<SOCKADDR_IN6>() => {
                Ok(Ipv6Addr::from((*(ptr.cast::<SOCKADDR_IN6>())).sin6_addr.u.Byte).into())
            }
            _ => Err(io::Error::new(io::ErrorKind::InvalidData, "unsupported socket address")),
        }
    }
}

/// 确认一个本地 IPv4 地址只属于一张当前可用的网卡。
pub fn windows_ipv4_owner(local: Ipv4Addr) -> io::Result<WindowsAdapter> {
    let mut owners = windows_adapters(Instant::now() + Duration::from_millis(500))?
        .into_iter()
        .filter(|adapter| {
            adapter.up
                && adapter.ipv4_index.is_some()
                && adapter.addresses.iter().any(|addr| {
                    addr.ip == IpAddr::V4(local)
                        && !addr.flags.deprecated
                        && !addr.flags.duplicate
                        && !addr.flags.tentative
                })
        });
    owners
        .next()
        .filter(|_| owners.next().is_none())
        .ok_or_else(|| io::ErrorKind::AddrNotAvailable.into())
}

/// 仅接受指定出口上唯一的默认网关或显式网关，并证明到网关的最长匹配路由直连。
pub fn windows_gateway(index: u32, pinned: Option<Ipv4Addr>) -> io::Result<Ipv4Addr> {
    let invalid = || io::Error::from(io::ErrorKind::NetworkUnreachable);
    let table = routes(AddressFamily::Ipv4, Instant::now() + Duration::from_millis(500))?;
    let rows = table.iter().filter(|r| r.interface == Some(index));
    let gateway = match pinned {
        Some(ip) => ip,
        None => {
            let mut defaults = rows.clone().filter(|r| r.prefix_len == 0);
            let IpAddr::V4(ip) = defaults.next().ok_or_else(invalid)?.next_hop else {
                return Err(invalid());
            };
            if defaults.next().is_some() {
                return Err(invalid());
            }
            ip
        }
    };
    if gateway.is_unspecified() || gateway.is_multicast() || gateway.is_loopback() || gateway.is_broadcast() {
        return Err(invalid());
    }
    let matching = rows.filter(|r| {
        let IpAddr::V4(dst) = r.destination else {
            return false;
        };
        r.prefix_len > 0 && (u32::from(dst) ^ u32::from(gateway)).leading_zeros() >= u32::from(r.prefix_len)
    });
    let longest = matching.clone().map(|r| r.prefix_len).max().ok_or_else(invalid)?;
    if matching.filter(|r| r.prefix_len == longest).any(|r| r.has_gateway) {
        return Err(invalid());
    }
    Ok(gateway)
}

/// 固定 IPv4 单播出口；Winsock 要求网络字节序的接口索引。
pub fn pin_ipv4(socket: &impl std::os::windows::io::AsSocket, index: u32) -> io::Result<()> {
    use std::os::windows::io::AsRawSocket;
    if index == 0 {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    // SAFETY: 借用期间套接字有效，选项值是完整的四字节索引。
    if unsafe {
        setsockopt(
            SOCKET(socket.as_socket().as_raw_socket() as usize),
            IPPROTO_IP.0,
            IP_UNICAST_IF,
            Some(&index.to_be_bytes()),
        )
    } != 0
    {
        // SAFETY: 立即读取当前线程的 Winsock 错误码。
        return Err(io::Error::from_raw_os_error(unsafe { WSAGetLastError() }.0));
    }
    Ok(())
}

struct RouteTable(*mut MIB_IPFORWARD_TABLE2);
impl Drop for RouteTable {
    fn drop(&mut self) {
        unsafe { FreeMibTable(self.0.cast()) }
    }
}

fn collect_routes(family: AddressFamily, deadline: Instant) -> io::Result<Vec<RouteInfo>> {
    let adapters: HashMap<u64, u32> = adapters(deadline)?
        .into_iter()
        .map(|a| (a.luid, a.link.index))
        .collect();
    let mut ptr = ptr::null_mut();
    let af = match family {
        AddressFamily::Ipv4 => AF_INET,
        AddressFamily::Ipv6 => AF_INET6,
    };
    if Instant::now() >= deadline {
        return Err(timeout());
    }
    // SAFETY: 指针输出参数有效；成功后由 FreeMibTable 释放。
    let status = unsafe { GetIpForwardTable2(af, &mut ptr) };
    if status.0 != 0 {
        return Err(io::Error::from_raw_os_error(status.0 as i32));
    }
    if ptr.is_null() {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "missing route table"));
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
    parse_routes(rows, family, &adapters)
}

fn parse_routes(
    rows: &[MIB_IPFORWARD_ROW2],
    family: AddressFamily,
    adapters: &HashMap<u64, u32>,
) -> io::Result<Vec<RouteInfo>> {
    let mut result = Vec::with_capacity(rows.len());
    for row in rows {
        // SAFETY: SOCKADDR_INET 根据 family 使用对应联合体字段。
        let destination = unsafe {
            socket_address(
                ptr::addr_of!(row.DestinationPrefix.Prefix).cast(),
                size_of::<SOCKADDR_INET>(),
            )
        }?;
        let next_hop = unsafe { socket_address(ptr::addr_of!(row.NextHop).cast(), size_of::<SOCKADDR_INET>()) }?;
        if destination.is_ipv4() != matches!(family, AddressFamily::Ipv4)
            || row.DestinationPrefix.PrefixLength > if destination.is_ipv4() { 32 } else { 128 }
        {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "invalid route prefix"));
        }
        let luid = unsafe { row.InterfaceLuid.Value };
        let interface = adapters.get(&luid).copied();
        result.push(RouteInfo {
            destination,
            prefix_len: row.DestinationPrefix.PrefixLength,
            // Windows 无 Linux 路由表号、路由类型或路由协议；0 是缺省占位，不能按 Linux 合约解释。
            table: 0,
            kind: 0,
            protocol: 0,
            interface,
            next_hop,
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_preferred_dad_state_is_usable() {
        let preferred = address_flags(IpDadStatePreferred.0, true);
        assert!(!preferred.tentative);
        assert!(preferred.temporary);
        for state in [
            IpDadStateInvalid.0,
            IpDadStateTentative.0,
            IpDadStateDuplicate.0,
            IpDadStateDeprecated.0,
            i32::MAX,
        ] {
            assert!(address_flags(state, false).tentative);
        }
        assert!(address_flags(IpDadStateDuplicate.0, false).duplicate);
        assert!(address_flags(IpDadStateDeprecated.0, false).deprecated);
    }

    #[test]
    fn utf16_alias_converts_to_utf8() {
        let mut name: Vec<u16> = "网络适配器 𐐀".encode_utf16().chain(Some(0)).collect();
        let converted = unsafe { wide_name(windows::core::PWSTR(name.as_mut_ptr())) }.unwrap();
        assert_eq!(converted, "网络适配器 𐐀");
        let mut invalid = [0xd800, 0];
        assert_eq!(
            unsafe { wide_name(windows::core::PWSTR(invalid.as_mut_ptr())) }
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidData
        );
    }

    #[test]
    fn timed_out_queries_remain_bounded_until_workers_finish() {
        use std::sync::{Arc, Condvar, Mutex};
        let gate = Arc::new((Mutex::new(false), Condvar::new()));
        for _ in 0..MAX_QUERIES {
            let gate = Arc::clone(&gate);
            let (started_tx, started_rx) = mpsc::channel();
            let caller = std::thread::spawn(move || {
                timed(Instant::now() + Duration::from_millis(250), move || {
                    started_tx.send(()).unwrap();
                    let (lock, ready) = &*gate;
                    let mut released = lock.lock().unwrap();
                    while !*released {
                        released = ready.wait(released).unwrap();
                    }
                    Ok(())
                })
            });
            started_rx.recv_timeout(Duration::from_secs(5)).unwrap();
            assert_eq!(caller.join().unwrap().unwrap_err().kind(), io::ErrorKind::TimedOut);
        }
        assert_eq!(
            timed(Instant::now() + Duration::from_secs(1), || Ok(()))
                .unwrap_err()
                .kind(),
            io::ErrorKind::WouldBlock
        );
        let (lock, ready) = &*gate;
        *lock.lock().unwrap() = true;
        ready.notify_all();
        let deadline = Instant::now() + Duration::from_secs(5);
        while ACTIVE_QUERIES.load(Ordering::Acquire) != 0 && Instant::now() < deadline {
            std::thread::yield_now();
        }
        assert_eq!(ACTIVE_QUERIES.load(Ordering::Acquire), 0);
        timed(Instant::now() + Duration::from_secs(1), || Ok(())).unwrap();
    }

    #[test]
    fn adapter_ids_and_route_luids() {
        let adapters = adapters(Instant::now() + Duration::from_secs(5)).unwrap();
        assert!(!adapters.is_empty());
        let links: Vec<_> = adapters.iter().map(|a| a.link.clone()).collect();
        for adapter in &adapters {
            println!(
                "interface {:?}, type {:?}, classified {:?}",
                adapter.link.name,
                adapter.link.class,
                crate::classify(&links, &adapter.link)
            );
            let id = adapter.link.stable_id.as_deref().unwrap();
            let bytes = id.as_bytes();
            assert!(
                bytes.len() == 38
                    && bytes[0] == b'{'
                    && bytes[37] == b'}'
                    && bytes[1..37].iter().enumerate().all(|(i, c)| {
                        if [8, 13, 18, 23].contains(&i) {
                            *c == b'-'
                        } else {
                            c.is_ascii_hexdigit()
                        }
                    }),
                "invalid adapter GUID: {id}"
            );
            assert_ne!(adapter.luid, 0);
        }
        let map: HashMap<_, _> = adapters.iter().map(|a| (a.luid, a.link.index)).collect();
        for family in [AddressFamily::Ipv4, AddressFamily::Ipv6] {
            let af = if family == AddressFamily::Ipv4 {
                AF_INET
            } else {
                AF_INET6
            };
            let mut ptr = ptr::null_mut();
            assert_eq!(unsafe { GetIpForwardTable2(af, &mut ptr) }.0, 0);
            assert!(!ptr.is_null());
            let table = RouteTable(ptr);
            let count = unsafe { (*table.0).NumEntries as usize };
            let rows = unsafe {
                std::slice::from_raw_parts(ptr::addr_of!((*table.0).Table).cast::<MIB_IPFORWARD_ROW2>(), count)
            };
            let routes = parse_routes(rows, family, &map).unwrap();
            assert_eq!(rows.len(), routes.len());
            for (row, route) in rows.iter().zip(&routes) {
                let luid = unsafe { row.InterfaceLuid.Value };
                assert_eq!(route.interface, map.get(&luid).copied());
                if let Some(&index) = map.get(&luid) {
                    let destination = unsafe {
                        socket_address(
                            ptr::addr_of!(row.DestinationPrefix.Prefix).cast(),
                            size_of::<SOCKADDR_INET>(),
                        )
                    }
                    .unwrap();
                    assert!(
                        routes.iter().any(|r| r.destination == destination
                            && r.prefix_len == row.DestinationPrefix.PrefixLength
                            && r.interface == Some(index)),
                        "route LUID {luid} not associated with interface {index}"
                    );
                }
            }
        }
    }
}
