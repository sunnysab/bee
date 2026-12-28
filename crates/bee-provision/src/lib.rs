//! 离线建网、成员签发、验包与设备入网。

#[cfg(any(target_os = "linux", windows))]
#[path = "device/address.rs"]
mod address;
#[cfg(any(target_os = "linux", target_os = "android"))]
#[path = "device/unix.rs"]
mod device;
#[cfg(windows)]
#[path = "device/windows.rs"]
mod device;
#[cfg(target_os = "linux")]
pub mod hostconfig;
#[cfg(any(target_os = "linux", windows))]
pub mod identity;
#[cfg(target_os = "linux")]
mod network;
#[cfg(any(target_os = "linux", windows))]
pub mod onboarding;
#[cfg(any(target_os = "linux", target_os = "android", windows))]
mod package;
#[cfg(any(target_os = "linux", windows))]
pub mod profile;
#[cfg(target_os = "linux")]
pub mod rejoin;
#[cfg(any(target_os = "linux", windows))]
pub mod storage;
#[cfg(any(target_os = "linux", windows))]
pub mod ticket;

#[cfg(any(target_os = "linux", target_os = "android"))]
pub use package::{AndroidBootstrap, AndroidJoined, AndroidOptions, AndroidRoute, join_android_package};
#[cfg(any(target_os = "linux", target_os = "android", windows))]
pub use package::{VerifiedPackage, verify_package};

#[cfg(target_os = "linux")]
pub use network::member::{
    Bootstrap, CommittedMember, MemberAdd, MemberPackage, add_member, invite_member, issue_committed_member,
    refresh_invitation, refresh_member,
};
#[cfg(target_os = "linux")]
pub use network::{CreateError, NetworkCreated, create_network, create_network_with_authority};
#[cfg(any(target_os = "linux", windows))]
pub use package::{JoinOptions, MemberInstallation, join};

#[cfg(target_os = "linux")]
pub use package::ControlLocation;

#[cfg(any(target_os = "linux", windows))]
pub use device::wall as unix_seconds;

/// 目录入口只接受当前用户独占的设备目录。
#[cfg(target_os = "linux")]
pub fn member_config_path(path: &std::path::Path) -> bee_core::Result<std::path::PathBuf> {
    if path.is_dir() {
        Ok(device::checked_directory(path)?.join("member.toml"))
    } else {
        Ok(path.to_owned())
    }
}
