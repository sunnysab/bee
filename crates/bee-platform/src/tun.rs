//! Wintun 设备和属于这台设备的 IP Helper 路由。
mod device;
mod routes;

use crate::{AddressPlan, Applied};
use std::io;

pub use device::require_admin;
pub use routes::host_prefix;

pub const MTU: usize = bee_core::packetizer::DEFAULT_INNER_MTU;

/// 将地址和路由的所有权绑定到创建它们的设备。
pub struct Tunnel {
    device: device::Device,
    routes: routes::Routes,
}

impl Tunnel {
    pub fn create() -> io::Result<Self> {
        let device = device::Device::create()?;
        routes::configure(&device)?;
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

    pub fn fence(&mut self) -> io::Result<()> {
        self.routes.fence(&self.device)
    }
}
