//! Linux 宿主 TUN、路由和防火墙执行。
pub mod guard;
mod nat;
pub mod policy;
pub mod resource;

use std::time::Duration;

pub const TIMEOUT: Duration = Duration::from_secs(5);
