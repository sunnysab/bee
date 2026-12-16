//! 当前 network namespace 中的宿主 TUN 与路由执行。
pub(crate) mod guard;
mod nat;
pub(crate) use bee_platform::host_policy as policy;
pub(crate) mod resource;

use crate::{management::routes::Routes, tun::Tun};
use bee_core::Result;
use std::{
    path::Path,
    time::{Duration, Instant},
};

pub(crate) const TIMEOUT: Duration = Duration::from_secs(5);

pub(super) fn load(path: Option<&Path>) -> Result<policy::Config> {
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

pub(super) fn open(config: policy::Config, mtu: usize) -> Result<(Tun, Routes, u32)> {
    let (resource, tun) = resource::Resource::create(config, mtu, Instant::now() + TIMEOUT)?;
    let index = resource.index();
    Ok((tun, Routes::host(resource), index))
}
