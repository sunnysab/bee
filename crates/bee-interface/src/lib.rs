//! 跨平台网卡枚举与类型判定。
//!
//! 平台实现只负责采集事实（[`LinkFacts`]），类型判定在跨平台分类器
//! （[`classify`]）里完成。目前只有 Linux 后端：它用 `rtnetlink` 做
//! `RTM_GETLINK` 与 `RTM_GETADDR` dump，经由一个常驻线程暴露成同步 API。
//! 其他平台返回 [`std::io::ErrorKind::Unsupported`]，不猜名字，也不写没有构建
//! 与测试覆盖的分支。
use std::{io, net::IpAddr, time::Instant};

mod classify;
mod info;
mod kind;

#[cfg(target_os = "linux")]
mod linux;
#[cfg(not(target_os = "linux"))]
mod unsupported;

#[cfg(target_os = "linux")]
use linux as platform;
#[cfg(not(target_os = "linux"))]
use unsupported as platform;

pub use classify::classify;
pub use info::{Address, AddressFlags, InterfaceInfo, LinkFacts, Medium, RawClass};
pub use kind::InterfaceKind;

/// 平台实现的取数接口。每种受支持的操作系统提供一份实现，返回事实，不返回结论。
pub trait InterfaceSource {
    /// 采集调用线程所在 network namespace 里的全部网卡。
    fn links(&self) -> io::Result<Vec<LinkFacts>>;
}

/// 本平台网卡名的最大字节数。
///
/// Linux 与 Android 受 `IFNAMSIZ` 限制；Windows 的 `FriendlyName` 是 128 个字符。
#[cfg(any(target_os = "linux", target_os = "android"))]
pub const NAME_MAX: usize = 15;
#[cfg(not(any(target_os = "linux", target_os = "android")))]
pub const NAME_MAX: usize = 128;

/// 枚举调用线程所在 network namespace 的全部网卡，按名字排序，并已完成分类。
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
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RouteInfo {
    pub destination: IpAddr,
    pub prefix_len: u8,
    pub table: u32,
    pub kind: u8,
    pub interface: Option<u32>,
    pub has_gateway: bool,
    pub has_via: bool,
    pub has_multipath: bool,
    pub has_nhid: bool,
    pub has_encap: bool,
    pub has_source: bool,
    pub has_tos: bool,
}

/// 在调用线程所在的 network namespace 中采集指定地址族的所有路由。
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
