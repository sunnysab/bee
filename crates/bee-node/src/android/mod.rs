//! Android 嵌入式成员运行时。治理采用签名快照构造的只读视图，沿用数据面 ACL 与 IPAM。
//!
//! 该快照不会在线同步，也不能防止首次导入旧快照；治理变更须重新导入刷新的成员包。
//! TUN 仍未接通，不能据此声称 IP 隧道可用。

#[cfg(any(target_os = "android", test))]
mod config;
mod view;

#[cfg(feature = "test-harness")]
#[doc(hidden)]
pub use view::test_snapshot_access;

// 运行时本体只在 Android 目标上存在；配置解析与判定在宿主测试轮次也编译。
#[cfg(target_os = "android")]
mod runtime;
#[cfg(target_os = "android")]
pub(crate) use runtime::{last_error, set_tun, start, stop};
