//! Offline network creation and member package operations.

#[cfg(target_os = "linux")]
mod network;
#[cfg(target_os = "linux")]
#[path = "onboarding/common.rs"]
mod onboarding_common;
#[cfg(target_os = "linux")]
mod package;

#[cfg(target_os = "linux")]
pub use network::member::{MemberAdd, MemberPackage, add_member, refresh_member};
#[cfg(target_os = "linux")]
pub use network::{CreateError, NetworkCreated, create_network};
#[cfg(target_os = "linux")]
pub use package::JoinedMember;

/// Redeems an offline member package for an existing device identity.
#[cfg(target_os = "linux")]
pub fn join_package(
    package: &std::path::Path,
    directory: &std::path::Path,
    config_output: Option<&std::path::Path>,
) -> bee_core::Result<JoinedMember> {
    package::join(package, directory, config_output)
}
