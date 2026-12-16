use bee_node::service;
use std::{path::PathBuf, process::ExitCode};

#[derive(clap::Subcommand)]
pub(super) enum Command {
    /// 按配置启动访客
    Run {
        /// 使用指定的本地传输策略
        #[arg(long, value_name = "FILE")]
        policy: Option<PathBuf>,
        config: PathBuf,
    },
    /// 为指定网络创建访客身份
    KeyCreate { network_id: String, path: PathBuf },
}

pub(super) fn run(command: Command) -> ExitCode {
    match command {
        Command::Run { config, policy } => super::result(
            "GUEST_FAILED",
            match policy {
                Some(policy) => service::run_native_guest(&config, &policy),
                None => service::run_guest(&config),
            },
        ),
        Command::KeyCreate { network_id, path } => super::result(
            "GUEST_KEY_FAILED",
            service::create_guest_key(&network_id, &path),
        ),
    }
}
