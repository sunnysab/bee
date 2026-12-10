//! 归一化后的网卡类型。

/// 一个网卡的出口类型。各平台的原始信号表示不同，分类器把它们归一到这里。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InterfaceKind {
    /// 回环设备，永远不能作为出口。
    Loopback,
    /// 物理有线网卡，或平台明确报告为该类。
    Wired,
    /// 物理无线网卡。
    Wireless,
    /// 封装设备：TUN、TAP、WireGuard、GRE、VXLAN 等。
    Tunnel,
    /// 软件网桥。`has_uplink` 为假表示没有可用的上行口：端口全是容器或隧道设备，
    /// 或者根本无从端口且网桥自己不持有默认路由。
    Bridge { has_uplink: bool },
    /// VLAN、macvlan、bond、VRF：出口实际取决于底层设备。
    Stacked,
    /// veth、ifb、dummy。
    Container,
    /// 平台没有类型信号，或信号没有已知映射。
    Unknown,
}

impl InterfaceKind {
    /// 自动模式是否允许把该类型当作出口。
    ///
    /// `Unknown` 落在允许侧：地址合格性与路由可达性仍会兜底，
    /// 而排除它会让内核较新或实现不全的平台整机断网。
    pub fn allows_egress(&self) -> bool {
        match self {
            Self::Wired | Self::Wireless | Self::Stacked | Self::Unknown => true,
            Self::Bridge { has_uplink } => *has_uplink,
            Self::Loopback | Self::Tunnel | Self::Container => false,
        }
    }
}
