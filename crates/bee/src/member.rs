//! 成员配置安装和前台运行。
use bee_node::service::runtime;
use std::path::Path;

pub use bee_node::service::runtime::Mode;
#[cfg(target_os = "linux")]
pub use bee_provision::ControlLocation;
pub use bee_provision::{JoinOptions, MemberInstallation, VerifiedPackage, join, verify_package};

pub struct RunOptions<'a> {
    /// 配置文件。Linux 也接受含 member.toml 的私有状态目录。
    pub config: &'a Path,
    pub mode: Mode,
    /// 指定传输策略文件。Windows 不接受此选项。
    pub policy: Option<&'a Path>,
}

/// 阻塞运行至成员停止。请在 Tokio 异步任务之外调用。
pub fn run(options: RunOptions<'_>) -> bee_core::Result<()> {
    #[cfg(target_os = "linux")]
    {
        let config = bee_provision::member_config_path(options.config)?;
        runtime::run(&config, options.policy, options.mode)
    }
    #[cfg(windows)]
    {
        if options.policy.is_some() {
            return Err(bee_core::Error::Invalid("MEMBER_POLICY_UNSUPPORTED"));
        }
        runtime::run(options.config, options.mode)
    }
}

#[cfg(target_os = "linux")]
pub use bee_provision::onboarding::{
    DiscoveryFiles, InitializedDevice, JoinTarget, Profile, TicketInstallation, TicketJoin,
    discovery, initialize, join_with_ticket,
};
