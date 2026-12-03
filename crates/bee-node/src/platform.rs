//! 平台边界：成员运行时与宿主操作系统之间的唯一契约。
//!
//! 运行时不认识「Linux」或「Android」，只认识这里的四件事：从一个已经打开的描述符接入
//! 设备、把一份完整的地址与路由意图物化并取得平台确认、在新建外层 socket 之后做平台自己的
//! 初始化、以及报告本平台真正具备的能力。Linux 由 `tun`、`ip` 与 permit 实现；Android 由
//! VpnService 实现，两条路径都必须返回同一种确认：**已应用的配置版本 + 设备代次**。
//!
//! 地址物化没有捷径。平台没有对某个版本与某台设备同时确认，调用方就不得把地址视为已物化；
//! 这里不提供跳过检查的开关，也不提供「先声明后补确认」的默认实现。

use bee_core::Result;
use std::{
    collections::BTreeSet,
    net::{IpAddr, UdpSocket},
    os::fd::OwnedFd,
};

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

/// 平台能力报告：运行时按能力而不是按平台名字选择路径。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Capabilities {
    /// 能否收发 ICMP（需要原始套接字或在设备上自行合成）。
    pub icmp: bool,
    /// 能否让内核按已安装的路由转发，而不是只在本进程内调度。
    pub kernel_forwarding: bool,
    /// 能否创建原始套接字。
    pub raw_sockets: bool,
}

/// Linux 上运行时具备完整的内核能力：原始套接字、ICMP 与内核转发都由内核提供。
#[cfg(target_os = "linux")]
pub const fn capabilities() -> Capabilities {
    Capabilities {
        icmp: true,
        kernel_forwarding: true,
        raw_sockets: true,
    }
}

/// Android 应用进程没有原始套接字，也没有内核转发的处置权；二者都只能由 VpnService 承担。
#[cfg(target_os = "android")]
pub const fn capabilities() -> Capabilities {
    Capabilities {
        icmp: false,
        kernel_forwarding: false,
        raw_sockets: false,
    }
}

/// 平台无关的地址与路由意图，与 [`crate::management::routes::Desired`] 同形。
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

/// 接入设备所需的一切：一个已就绪的描述符，以及它的声明。
///
/// 描述符的所有权随结构转移；实现负责在失败时关闭它。
pub struct DeviceSpec {
    /// 平台已经打开、已经配置好且应当已设为非阻塞的设备描述符。
    pub fd: OwnedFd,
    /// 设备接口名，调用方常量，绝不来自远端输入。
    pub name: String,
    /// 设备是否带 `virtio_net_hdr` 离载头。Linux 的外部交接会声明它，VpnService 不会。
    pub vnet: bool,
}

/// 一个已经就绪的设备描述符：不创建、不配置，只做整帧读写。
///
/// 这是 Android VpnService 的接入入口：VpnService 交付的是一个已建好的 TUN 描述符，
/// 运行时没有 `ioctl(TUNSETIFF)` 的余地，也不该有。同一个类型在 Linux 上同样可用，
/// 用于接管外部已经建好的设备。
pub struct Attached {
    file: std::fs::File,
    name: String,
}

impl Attached {
    /// 接管一个已经配置好的描述符。非阻塞由调用方保证，这里只核验，不修改。
    pub fn adopt(spec: DeviceSpec) -> Result<Self> {
        let file = std::fs::File::from(spec.fd);
        let flags = unsafe {
            // SAFETY: fcntl 只读取这个已拥有描述符的状态位，不保留任何指针。
            libc::fcntl(
                std::os::fd::AsRawFd::as_raw_fd(&file),
                libc::F_GETFL,
            )
        };
        if flags < 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        if flags & libc::O_NONBLOCK == 0 {
            return Err(bee_core::Error::Invalid("PLATFORM_DEVICE_BLOCKING"));
        }
        Ok(Self {
            file,
            name: spec.name,
        })
    }

    /// 设备接口名。
    pub fn name(&self) -> &str {
        &self.name
    }

    /// 读取一帧；没有待处理帧时返回 `Ok(None)`。
    pub fn read_frame(&mut self, buffer: &mut [u8]) -> Result<Option<usize>> {
        use std::io::Read;

        match self.file.read(buffer) {
            Ok(0) => Ok(None),
            Ok(read) => Ok(Some(read)),
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => Ok(None),
            Err(error) => Err(error.into()),
        }
    }

    /// 写入一帧；写不进去就原样返回错误，由调用方决定重试还是丢弃。
    pub fn write_frame(&mut self, frame: &[u8]) -> Result<()> {
        use std::io::Write;

        match self.file.write(frame) {
            Ok(written) if written == frame.len() => Ok(()),
            Ok(written) => Err(std::io::Error::new(
                std::io::ErrorKind::WriteZero,
                format!("PLATFORM_DEVICE_SHORT_WRITE:{written}"),
            )
            .into()),
            Err(error) => Err(error.into()),
        }
    }
}

/// 平台边界。四条能力构成运行时对宿主的全部假设。
pub trait Platform {
    /// 接入后的设备句柄。
    type Device;

    /// 从一个已经打开的描述符接入设备。实现必须验证描述符确实符合声明。
    fn attach_device(&self, spec: DeviceSpec) -> Result<Self::Device>;

    /// 物化一份完整版本，返回平台确认。
    ///
    /// 只有对这份版本完整成功，实现才能返回确认；部分应用必须返回错误而不是确认。
    fn apply_routes(&mut self, plan: &AddressPlan) -> Result<Applied>;

    /// 撤下本平台已经应用的全部地址与路由。这不是一次新版本，撤销后旧确认不再有效。
    fn fence_routes(&mut self) -> Result<()>;

    /// 外层 socket 创建后的平台初始化；Android 在此 `protect` 自己。
    fn prepare_socket(&self, socket: &UdpSocket) -> Result<()>;

    /// 本平台真正具备的能力。
    fn capabilities(&self) -> Capabilities;
}

/// Linux 平台实现：设备来自 `tun`，地址与路由走 `ip`，socket 初始化就是本机的 PMTU 配置。
#[cfg(target_os = "linux")]
pub struct Linux {
    routes: crate::management::routes::Routes,
    generation: u64,
}

#[cfg(target_os = "linux")]
impl Linux {
    /// 在已验证的兄弟网络命名空间里物化地址与路由。
    ///
    /// `pid`/`inode` 在每次操作前都会重新核对；`interface` 必须是调用方常量的 TUN 名；
    /// `generation` 是这台设备的代次，换过设备就必须换一个代次，否则旧确认会继续生效。
    pub fn new(pid: u32, inode: u64, interface: &str, generation: u64) -> Result<Self> {
        Ok(Self {
            routes: crate::management::routes::Routes::new(pid, inode, interface)?,
            generation,
        })
    }
}

#[cfg(target_os = "linux")]
impl Platform for Linux {
    type Device = crate::tun::Tun;

    fn attach_device(&self, spec: DeviceSpec) -> Result<Self::Device> {
        let name = std::ffi::CString::new(spec.name.as_bytes())
            .map_err(|_| bee_core::Error::Invalid("PLATFORM_DEVICE_NAME"))?;
        // SAFETY: name 在调用期间保持有效；if_nametoindex 只读取它，不保留指针。
        let index = unsafe { libc::if_nametoindex(name.as_ptr()) };
        crate::tun::Tun::from_host_file(
            std::fs::File::from(spec.fd),
            &spec.name,
            index,
            spec.vnet,
        )
    }

    fn apply_routes(&mut self, plan: &AddressPlan) -> Result<Applied> {
        let desired = crate::management::routes::Desired {
            version: plan.version,
            addresses: plan.addresses.clone(),
            routes: plan.routes.clone(),
            // 平台边界只描述地址与路由；网关的转发与 NAT 属于宿主 helper，不属于这里。
            masquerade: BTreeSet::new(),
            forward: false,
        };
        self.routes.apply(&desired)?;
        // 版本没到就说明这次应用没有完整落地，不能返回确认。
        if self.routes.version() != Some(plan.version) {
            return Err(bee_core::Error::Invalid(
                "PLATFORM_ROUTES_NOT_MATERIALIZED",
            ));
        }
        Ok(Applied {
            version: plan.version,
            generation: self.generation,
        })
    }

    fn fence_routes(&mut self) -> Result<()> {
        self.routes.fence()
    }

    fn prepare_socket(&self, socket: &UdpSocket) -> Result<()> {
        Ok(crate::native::configure_mesh_pmtu(socket)?)
    }

    fn capabilities(&self) -> Capabilities {
        capabilities()
    }
}
