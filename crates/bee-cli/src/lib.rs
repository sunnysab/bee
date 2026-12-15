//! Offline network creation and member package operations.

#[cfg(target_os = "linux")]
mod network;
#[cfg(any(target_os = "linux", target_os = "android"))]
#[path = "onboarding/common.rs"]
mod onboarding_common;
#[cfg(windows)]
#[path = "onboarding/windows.rs"]
mod onboarding_common;
#[cfg(any(target_os = "linux", target_os = "android", windows))]
mod package;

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
pub use package::JoinedMember;

#[cfg(target_os = "linux")]
pub use package::{JoinSettings, join_package_with_settings};

/// Redeems an offline member package for an existing device identity.
#[cfg(any(target_os = "linux", windows))]
pub fn join_package(
    package: &std::path::Path,
    directory: &std::path::Path,
    config_output: Option<&std::path::Path>,
) -> bee_core::Result<JoinedMember> {
    #[cfg(target_os = "linux")]
    {
        join_package_with_settings(package, directory, config_output, JoinSettings::default())
    }
    #[cfg(windows)]
    package::join(package, directory, config_output)
}
