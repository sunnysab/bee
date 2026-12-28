//! 成员配置安装和前台运行。
use bee_node::service::runtime;

pub use bee_node::service::runtime::{Mode, RunOptions};
#[cfg(target_os = "linux")]
pub use bee_provision::{ControlLocation, rejoin};
pub use bee_provision::{JoinOptions, MemberInstallation, VerifiedPackage, join, verify_package};

/// 阻塞运行至成员停止。请在 Tokio 异步任务之外调用。
pub fn run(options: RunOptions<'_>) -> bee_core::Result<()> {
    #[cfg(target_os = "linux")]
    let config = bee_provision::member_config_path(options.config)?;
    #[cfg(target_os = "linux")]
    let options = RunOptions {
        config: &config,
        ..options
    };
    runtime::run(options)
}

pub use bee_provision::onboarding::{DiscoveryFiles, Profile, discovery};
#[cfg(any(target_os = "linux", windows))]
pub use bee_provision::onboarding::{
    InitializedDevice, JoinTarget, TicketInstallation, TicketJoin, initialize, join_with_ticket,
};
