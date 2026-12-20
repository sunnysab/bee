//! 设备、地址与路由的系统接口。平台确认同时绑定配置版本和设备代次。
#[cfg(target_os = "linux")]
pub mod dco;
#[cfg(any(target_os = "linux", target_os = "android"))]
pub mod floors;
#[cfg(any(target_os = "linux", target_os = "android"))]
pub mod fs;
#[cfg(target_os = "linux")]
pub mod host;
#[cfg(windows)]
pub mod pipe;
#[cfg(target_os = "linux")]
pub mod routes;
#[cfg(any(unix, windows))]
pub mod socket;
#[cfg(any(target_os = "linux", target_os = "android"))]
pub mod stdio;
#[cfg(any(target_os = "linux", windows))]
pub mod tun;
#[cfg(target_os = "linux")]
pub mod udp;
#[cfg(any(unix, windows))]
pub mod worker;

use std::{collections::BTreeSet, net::IpAddr};

/// 平台对一次地址与路由物化的确认。
///
/// 两个字段都是确认的一部分：版本说明应用的是哪一份意图，代次说明使用的是哪一台设备。
/// 版本相同但设备换了，旧的确认就作废——这是重连、重建 TUN 之后的常见情形。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Applied {
    /// 已完整应用的配置版本。
    pub version: u64,
    /// 应用这份配置的设备代次。
    pub generation: u64,
}

impl Applied {
    /// 版本与设备代次必须同时匹配，确认才算数。
    pub fn matches(&self, version: u64, generation: u64) -> bool {
        self.version == version && self.generation == generation
    }
}

/// 平台无关的地址与路由意图。
///
/// 平台实现只按这份完整版本物化；它不读取「当前已有的路由再补差」，也不接受部分更新。
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AddressPlan {
    /// 这份意图的版本。
    pub version: u64,
    /// 归属于本节点的宿主地址（`/32`、`/128`）。
    pub addresses: BTreeSet<IpAddr>,
    /// 指向其他节点或转接前缀的路由，与 `addresses` 不相交。
    pub routes: BTreeSet<bee_core::routing::CidrPrefix>,
}

impl AddressPlan {
    /// 只描述一份完整意图，不做校验：校验属于平台实现与调用方各自的边界。
    pub fn new(
        version: u64,
        addresses: impl IntoIterator<Item = IpAddr>,
        routes: impl IntoIterator<Item = bee_core::routing::CidrPrefix>,
    ) -> Self {
        Self {
            version,
            addresses: addresses.into_iter().collect(),
            routes: routes.into_iter().collect(),
        }
    }
}
