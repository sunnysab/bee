//! 当前 network namespace 中的宿主 TUN 与路由执行。
pub(crate) mod guard;
pub(crate) use bee_platform::host::{TIMEOUT, policy, resource};

use crate::management::routes::Routes;
use bee_platform::tun::Tun;
use bee_core::Result;
use std::{
    path::Path,
    time::Instant,
};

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
