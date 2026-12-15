//! 网卡事实与对外结果结构。字段名不含任何平台术语。
use crate::kind::InterfaceKind;
use std::net::IpAddr;

/// 链路层介质，归一化自平台自己的枚举值。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Medium {
    /// 有链路层头，典型的以太网。
    Ethernet,
    /// 回环。
    Loopback,
    /// 没有链路层头，三层设备。TUN 与 WireGuard 落在这里。
    None,
    /// 其他平台值，保留原数字用于诊断。
    Other(u16),
}

/// 平台给出的设备类型信号，各平台原样值。
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RawClass {
    /// Linux 的 `IFLA_INFO_KIND`，例如 `bridge` / `veth` / `wireguard`。
    KernelKind(String),
    /// Windows 的 `IP_ADAPTER_ADDRESSES.IfType`，例如 6 / 71 / 131 / 24。
    NumericType(u32),
    /// 平台没有提供类型信号。分类器不得据此猜名字。
    Absent,
}

/// 地址的稳定性标志，各平台把自己的一位映射到这里。
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AddressFlags {
    /// 重复地址检测仍在进行；Windows 上也用于排除非 Preferred 或未知状态。
    pub tentative: bool,
    /// 重复地址检测失败。
    pub duplicate: bool,
    /// 已废弃：还能当源地址，但新连接应当避开。
    pub deprecated: bool,
    /// 隐私扩展地址（RFC 4941）。
    pub temporary: bool,
}

/// 网卡上的一个地址。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Address {
    pub ip: IpAddr,
    pub flags: AddressFlags,
}

/// 平台采集到的原始事实。分类在这里之外进行，平台实现不判断类型。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LinkFacts {
    pub index: u32,
    pub name: String,
    /// 平台提供的稳定标识；Windows 使用适配器 GUID，Linux 暂未提供。
    pub stable_id: Option<String>,
    /// 链路 MTU，未由平台提供时为 None。
    pub mtu: Option<u32>,
    /// Linux 的管理状态，Windows 的运行状态。
    pub up: bool,
    /// 回环设备。
    pub loopback: bool,
    /// 点对点链路。
    pub point_to_point: bool,
    pub medium: Medium,
    pub class: RawClass,
    /// 所属网桥或 bond 的 index。
    pub master: Option<u32>,
    /// 底层设备的 index（VLAN、macvlan）。
    pub parent_link: Option<u32>,
    /// 父设备总线名：`pci` / `usb` / `virtio` / `platform`。
    pub parent_bus: Option<String>,
    /// 平台在类型信号之外给出的无线证据（Linux 读 sysfs）。只影响类型标签，
    /// 不参与准入：有线与无线在出口策略里同档。
    pub wireless: bool,
    /// 该网卡持有一条前缀长度为 0 的单播路由，即默认路由。
    ///
    /// 这个事实只用来区分形状相同的两种网桥：空着的容器网桥与 VPS 上唯一出口的
    /// 物理网桥。采集成本随路由表规模增长，所以平台只在快照里存在无从端口网桥时
    /// 才填充，其余情况保持假。
    pub default_route: bool,
    pub addresses: Vec<Address>,
}

/// 分类之后的网卡。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InterfaceInfo {
    pub name: String,
    /// 平台提供的稳定标识；Windows 使用适配器 GUID，Linux 暂未提供。
    pub stable_id: Option<String>,
    pub index: u32,
    /// 链路 MTU，未由平台提供时为 None。
    pub mtu: Option<u32>,
    pub kind: InterfaceKind,
    pub up: bool,
    pub loopback: bool,
    pub point_to_point: bool,
    pub medium: Medium,
    pub addresses: Vec<Address>,
}
