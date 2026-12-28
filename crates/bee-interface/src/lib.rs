//! 跨平台网卡枚举与类型判定。
//!
//! 平台实现只负责采集事实（[`LinkFacts`]），类型判定在跨平台分类器
//! （[`classify`]）里完成。Linux 后端用 `rtnetlink` 做
//! `RTM_GETLINK` 与 `RTM_GETADDR` dump，每次查询在调用线程继承的 network namespace
//! 中通过临时线程暴露成同步 API。
//! Windows 使用 IP Helper；其他平台返回 [`std::io::ErrorKind::Unsupported`]。
use std::{io, net::IpAddr, time::Instant};

mod classify;
mod info;
mod kind;

#[cfg(target_os = "linux")]
mod linux;
#[cfg(not(any(target_os = "linux", target_os = "windows")))]
mod unsupported;
#[cfg(target_os = "windows")]
mod windows;

#[cfg(target_os = "linux")]
use linux as platform;
#[cfg(not(any(target_os = "linux", target_os = "windows")))]
use unsupported as platform;
#[cfg(target_os = "windows")]
use windows as platform;

pub use classify::classify;
pub use info::{Address, AddressFlags, InterfaceInfo, LinkFacts, Medium, RawClass};
pub use kind::InterfaceKind;
#[cfg(target_os = "windows")]
pub use windows::{WindowsAdapter, pin_ipv4, windows_adapters, windows_gateway, windows_ipv4_owner};

/// 平台实现的取数接口。每种受支持的操作系统提供一份实现，返回事实，不返回结论。
pub trait InterfaceSource {
    /// 采集调用线程所在 network namespace 里的全部网卡。
    fn links(&self) -> io::Result<Vec<LinkFacts>>;
}

/// 网卡名称的预留长度限额。
///
/// Linux 与 Android 受 `IFNAMSIZ` 限制；Windows 名称是 UTF-16，128 不是 UTF-8 字节上限。
#[cfg(any(target_os = "linux", target_os = "android"))]
pub const NAME_MAX: usize = 15;
#[cfg(not(any(target_os = "linux", target_os = "android")))]
pub const NAME_MAX: usize = 128;

/// 枚举调用线程所在 network namespace 的全部网卡，按名字排序，并已完成分类。
///
/// Windows 的查询共用最多四个并行名额；占满时立即返回 `WouldBlock`。
/// 调用超时不取消系统调用，名额在系统调用返回后释放。
pub fn enumerate() -> io::Result<Vec<InterfaceInfo>> {
    Ok(classify::interfaces(platform::Platform.links()?))
}

/// 网卡上的地址及其所属接口和内核前缀长度。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AddressInfo {
    pub index: u32,
    pub ip: IpAddr,
    pub prefix_len: u8,
    pub flags: AddressFlags,
}

/// 在调用线程所在的 network namespace 中采集地址，使用调用方的绝对期限。
/// Windows 查询并行数量和超时语义与 [`enumerate`] 相同。
pub fn addresses(deadline: Instant) -> io::Result<Vec<AddressInfo>> {
    platform::addresses(deadline)
}

/// 路由地址族。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AddressFamily {
    Ipv4,
    Ipv6,
}

/// 内核路由中用于宿主冲突和已安装路由检查的字段。
///
/// Windows 不提供 Linux 路由表号、路由类型和路由协议，`table`、`kind` 与
/// `protocol` 均为 0，这是缺省占位，Windows 消费方不得按 Linux 路由字段的合约解释；
/// Windows 按条目返回下一跳，不提供 Linux 特有的路由属性。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RouteInfo {
    pub destination: IpAddr,
    pub prefix_len: u8,
    pub table: u32,
    pub kind: u8,
    pub protocol: u8,
    pub interface: Option<u32>,
    #[cfg(windows)]
    pub next_hop: IpAddr,
    pub has_gateway: bool,
    pub has_via: bool,
    pub has_multipath: bool,
    pub has_nhid: bool,
    pub has_encap: bool,
    pub has_source: bool,
    pub has_tos: bool,
}

#[cfg(target_os = "linux")]
const DUMP_LIMIT: usize = 1 << 20;

/// Linux 每个地址族的路由快照容量；下发前也须保证能完整读回。
#[cfg(target_os = "linux")]
pub const ROUTE_DUMP_CAPACITY: usize = DUMP_LIMIT / std::mem::size_of::<RouteInfo>();

/// 在调用线程所在的 network namespace 中采集指定地址族的所有路由。
/// Windows 查询并行数量和超时语义与 [`enumerate`] 相同。
pub fn routes(family: AddressFamily, deadline: Instant) -> io::Result<Vec<RouteInfo>> {
    platform::routes(family, deadline)
}

/// 自动模式是否允许把该网卡当作出口。
///
/// 这是类型维度的判断：这里不含自有 TUN 的排除，因为那个条件属于调用方的策略，
/// 平台层拿不到设备名的所有权关系。
pub fn is_eligible(interface: &InterfaceInfo) -> bool {
    interface.up
        && !interface.loopback
        && !interface.point_to_point
        && interface.medium != Medium::None
        && interface.kind.allows_egress()
}
