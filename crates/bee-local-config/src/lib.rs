//! Bee 本机配置文件的读取与编辑。

#[cfg(target_os = "linux")]
pub mod network_registry;
#[cfg(any(target_os = "linux", windows))]
mod protected;
#[cfg(windows)]
pub use protected::ProtectedDir;
#[cfg(any(target_os = "linux", windows))]
pub use protected::{ConfigError, protected};
pub mod toml_config;
