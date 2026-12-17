//! Linux 宿主 TUN、路由和防火墙执行。
pub mod check;
pub mod guard;
pub mod guest;
mod nat;
pub mod policy;
pub mod resource;

use crate::{routes::Routes, tun::Tun};
use bee_core::Result;
use std::{
    path::Path,
    time::{Duration, Instant},
};

pub const TIMEOUT: Duration = Duration::from_secs(5);

/// Load the configured host policy; a missing default path selects built-in defaults.
pub fn load(path: Option<&Path>) -> Result<policy::Config> {
    match path {
        Some(path) => policy::Config::load(path),
        None => {
            let path = Path::new(policy::DEFAULT_CONFIG_PATH);
            match path.symlink_metadata() {
                Ok(_) => policy::Config::load(path),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    policy::Config::defaults()
                }
                Err(error) => Err(error.into()),
            }
        }
    }
}

/// Create the owned host TUN and its address/route executor.
pub fn open(config: policy::Config, mtu: usize) -> Result<(Tun, Routes, u32)> {
    let (resource, tun) = resource::Resource::create(config, mtu, Instant::now() + TIMEOUT)?;
    let index = resource.index();
    Ok((tun, Routes::host(resource), index))
}
