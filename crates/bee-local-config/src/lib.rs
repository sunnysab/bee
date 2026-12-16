//! Bee 本机配置文件的读取与编辑。

#[cfg(any(target_os = "linux", target_os = "android"))]
pub mod identity;
#[cfg(any(target_os = "linux", target_os = "android"))]
pub mod android;
#[cfg(windows)]
#[path = "identity/windows.rs"]
pub mod identity;
#[cfg(target_os = "linux")]
pub mod network_registry;
#[cfg(target_os = "linux")]
pub mod discovery;
#[cfg(any(target_os = "linux", windows))]
pub mod authorization;
#[cfg(any(target_os = "linux", windows))]
pub mod management_store;
#[cfg(any(target_os = "linux", target_os = "android", windows))]
pub mod journal;
#[cfg(target_os = "linux")]
pub mod service_store;
#[cfg(any(target_os = "linux", windows))]
pub mod ipam_store;
#[cfg(any(target_os = "linux", windows))]
mod protected;
#[cfg(windows)]
pub use protected::ProtectedDir;
#[cfg(any(target_os = "linux", windows))]
pub use protected::{ConfigError, protected};
#[cfg(all(test, unix))]
mod test_support;
pub mod network_config;
pub mod toml_config;
