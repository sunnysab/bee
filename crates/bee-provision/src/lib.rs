//! 离线建网、成员签发、验包与设备入网。

#[cfg(any(target_os = "linux", target_os = "android"))]
#[path = "device/unix.rs"]
pub mod device;
#[cfg(windows)]
#[path = "device/windows.rs"]
pub mod device;
#[cfg(any(target_os = "linux", windows))]
pub mod identity;
#[cfg(target_os = "linux")]
mod network;
#[cfg(any(target_os = "linux", target_os = "android", windows))]
mod package;
#[cfg(target_os = "linux")]
pub mod storage;
#[cfg(target_os = "linux")]
pub mod ticket;

#[cfg(any(target_os = "linux", target_os = "android"))]
pub use package::{
    AndroidBootstrap, AndroidJoined, AndroidOptions, AndroidRoute, join_android_package,
};
#[cfg(any(target_os = "linux", target_os = "android", windows))]
pub use package::{VerifiedPackage, verify_package};

#[cfg(target_os = "linux")]
pub use network::member::{MemberAdd, MemberPackage, add_member, refresh_member};
#[cfg(target_os = "linux")]
pub use network::{CreateError, NetworkCreated, create_network};
#[cfg(any(target_os = "linux", windows))]
pub use package::{JoinOptions, MemberInstallation, join};

#[cfg(target_os = "linux")]
pub use package::ControlLocation;
