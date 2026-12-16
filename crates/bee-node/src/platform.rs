//! Linux 成员运行时对设备、治理路由和外层套接字的适配。
use bee_core::Result;
use bee_platform::{AddressPlan, Applied, Capabilities, DeviceSpec, Platform, capabilities};
use std::{collections::BTreeSet, net::UdpSocket};

/// Linux 平台实现：设备来自 `tun`，地址与路由走 `ip`，socket 初始化就是本机的 PMTU 配置。
pub struct Linux {
    routes: crate::management::routes::Routes,
    generation: u64,
}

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

impl Platform for Linux {
    type Device = crate::tun::Tun;

    fn attach_device(&self, spec: DeviceSpec) -> Result<Self::Device> {
        let name = std::ffi::CString::new(spec.name.as_bytes())
            .map_err(|_| bee_core::Error::Invalid("PLATFORM_DEVICE_NAME"))?;
        // SAFETY: name 在调用期间保持有效；if_nametoindex 只读取它，不保留指针。
        let index = unsafe { libc::if_nametoindex(name.as_ptr()) };
        crate::tun::Tun::from_file(std::fs::File::from(spec.fd), &spec.name, index, spec.vnet)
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
            return Err(bee_core::Error::Invalid("PLATFORM_ROUTES_NOT_MATERIALIZED"));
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
