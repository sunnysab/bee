//! 离线成员包的校验和设备安装。
#[cfg(any(target_os = "linux", target_os = "android"))]
mod android;
#[cfg(any(target_os = "linux", windows))]
mod member;
mod verify;

#[cfg(any(target_os = "linux", target_os = "android"))]
pub use android::{
    AndroidBootstrap, AndroidJoined, AndroidOptions, AndroidRoute, join_android_package,
};
#[cfg(any(target_os = "linux", windows))]
pub use member::{JoinOptions, MemberInstallation, join};
pub use verify::{VerifiedPackage, verify_package};

#[cfg(target_os = "linux")]
pub use member::ControlLocation;
