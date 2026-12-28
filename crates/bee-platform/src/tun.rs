//! 桌面平台 TUN 设备。Linux 为独占 L3 设备，Windows 使用 Wintun。
#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "linux")]
pub use linux::*;

#[cfg(windows)]
mod device;
#[cfg(windows)]
mod routes;

#[cfg(windows)]
use crate::{AddressPlan, Applied};
#[cfg(windows)]
use std::io;

#[cfg(windows)]
pub use device::{TunnelIdentity, require_admin};
#[cfg(windows)]
pub use routes::{host_prefix, private_prefix};

#[cfg(windows)]
pub const MTU: usize = bee_core::packetizer::DEFAULT_INNER_MTU;

/// 将地址和路由的所有权绑定到创建它们的设备。
#[cfg(windows)]
pub struct Tunnel {
    device: device::Device,
    routes: routes::Routes,
}

#[cfg(windows)]
fn with_cleanup(error: io::Error, cleanup: io::Result<()>) -> io::Error {
    match cleanup {
        Ok(()) => error,
        Err(close) => io::Error::other(format!("{error}; cleanup: {close}")),
    }
}

#[cfg(windows)]
impl Tunnel {
    pub async fn create(identity: TunnelIdentity) -> io::Result<Self> {
        let device = device::Device::create(identity).await?;
        if let Err(error) = routes::configure(&device) {
            return Err(with_cleanup(error, device.close().await));
        }
        Ok(Self {
            device,
            routes: routes::Routes::default(),
        })
    }

    pub fn name(&self) -> &str {
        &self.device.name
    }
    pub fn index(&self) -> u32 {
        self.device.index
    }
    pub fn generation(&self) -> u64 {
        self.device.generation
    }

    pub async fn ready(&self) -> io::Result<()> {
        self.device.ready().await
    }
    pub fn read(&self) -> io::Result<Option<Vec<u8>>> {
        self.device.read()
    }
    pub fn write(&self, packet: &[u8]) -> io::Result<()> {
        self.device.write(packet)
    }

    pub fn apply(&mut self, plan: &AddressPlan) -> io::Result<()> {
        self.routes.apply(&self.device, plan)
    }

    pub fn verify(&self, plan: &AddressPlan) -> io::Result<Option<Applied>> {
        self.routes.verify(&self.device, plan)
    }

    pub async fn close(mut self) -> io::Result<()> {
        let withdraw = self.fence();
        let close = self.device.close().await;
        match withdraw {
            Ok(()) => close,
            Err(error) => Err(with_cleanup(error, close)),
        }
    }

    pub fn fence(&mut self) -> io::Result<()> {
        self.routes.fence(&self.device)
    }
}
