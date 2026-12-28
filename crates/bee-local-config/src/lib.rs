//! Bee 本机配置文件的读取与编辑。

#[cfg(any(target_os = "linux", target_os = "android"))]
pub mod android;
#[cfg(any(target_os = "linux", windows))]
pub mod authorization;
#[cfg(any(target_os = "linux", windows))]
pub mod discovery;
#[cfg(any(target_os = "linux", target_os = "android"))]
pub mod identity;
#[cfg(windows)]
#[path = "identity/windows.rs"]
pub mod identity;
#[cfg(any(target_os = "linux", windows))]
pub mod ipam_store;
#[cfg(any(target_os = "linux", target_os = "android", windows))]
pub mod journal;
#[cfg(any(target_os = "linux", windows))]
pub mod management_store;
#[cfg(any(target_os = "linux", windows))]
pub mod network_registry;
#[cfg(any(target_os = "linux", windows))]
mod protected;
#[cfg(any(target_os = "linux", windows))]
pub mod service_store;
#[cfg(any(target_os = "linux", target_os = "windows"))]
pub use protected::open_readonly;
#[cfg(any(target_os = "linux", windows))]
pub use protected::{ConfigError, ConfigIssue, protected};
#[cfg(windows)]
pub use protected::{ProtectedDir, service_log_dir, valid_private_path};
pub mod network_config;
#[cfg(all(test, unix))]
mod test_support;
pub mod toml_config;

/// 双槽持久记录的校验值。域标识、文件前缀和槽内容的顺序属于磁盘格式。
pub fn slot_checksum(domain: &[u8], prefix: &[u8], bytes: &[u8]) -> [u8; 32] {
    use sha2::{Digest, Sha256};

    Sha256::new()
        .chain_update(domain)
        .chain_update(prefix)
        .chain_update(bytes)
        .finalize()
        .into()
}
