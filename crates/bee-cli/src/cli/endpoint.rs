//! 成员控制入口只在参数解析成功后解析，帮助与版本命令不读取本机文件。
use std::{path::PathBuf, process::ExitCode};

#[derive(clap::Args)]
pub(crate) struct Endpoint {
    /// 本地控制入口，显式指定时跳过实例注册表
    #[arg(long, value_name = "PATH")]
    #[cfg_attr(windows, arg(required = true))]
    pub(super) socket: Option<PathBuf>,
    /// 已启用的本机实例名
    #[cfg(target_os = "linux")]
    #[arg(long, conflicts_with = "socket", value_name = "NAME")]
    pub(super) instance: Option<bee_local_config::network_registry::Instance>,
}

impl Endpoint {
    #[cfg(target_os = "linux")]
    pub(super) fn resolve(
        self,
        admin: bool,
    ) -> Result<PathBuf, bee_local_config::network_registry::SelectionError> {
        bee_local_config::network_registry::control_socket(
            self.socket,
            self.instance.as_ref(),
            admin,
        )
    }

    pub(crate) fn with_member(self, run: impl FnOnce(PathBuf) -> ExitCode) -> ExitCode {
        #[cfg(target_os = "linux")]
        match self.resolve(false) {
            Ok(socket) => run(socket),
            Err(error) => {
                eprintln!("INSTANCE_SELECTION_FAILED: {error}。也可用 --socket 显式指定控制入口。");
                ExitCode::FAILURE
            }
        }
        #[cfg(windows)]
        match self.socket {
            Some(pipe) => run(pipe),
            None => ExitCode::from(2),
        }
    }
}

pub(super) fn control(socket: &std::path::Path, command: &str, json: bool) -> ExitCode {
    // 区分明确拒绝和结果未知，避免调用方重放可能已生效的命令。
    match bee_node::control(socket, command) {
        Ok(value) => {
            let rejected = value["event"] == "command_error";
            match super::output::write(&value, json) {
                Ok(()) => ExitCode::from(if rejected { 3 } else { 0 }),
                Err(error) => {
                    eprintln!("CONTROL_RESULT_UNDELIVERED: {error}");
                    ExitCode::from(4)
                }
            }
        }
        Err(error) => {
            eprintln!("CONTROL_FAILED: {error}");
            if matches!(error, bee_core::Error::Invalid("CONTROL_RESULT_UNKNOWN")) {
                ExitCode::from(4)
            } else {
                ExitCode::FAILURE
            }
        }
    }
}
