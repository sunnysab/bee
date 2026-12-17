//! 离线材料的受保护读取和无覆盖发布。
use bee_core::Result;
use std::path::Path;

#[cfg(any(target_os = "linux", target_os = "android"))]
mod unix;
#[cfg(any(target_os = "linux", target_os = "android"))]
pub(crate) use unix::publish_new;
#[cfg(any(target_os = "linux", target_os = "android"))]
pub use unix::read_protected;

#[cfg(windows)]
mod windows;
#[cfg(windows)]
pub(crate) use windows::publish_new;
#[cfg(windows)]
pub use windows::read_protected;

/// 在目标目录原子发布新文件，拒绝覆盖并发创建的同名文件。
pub fn publish(path: &Path, bytes: &[u8]) -> Result<()> {
    publish_new(path, bytes, "bee-provision")
}
