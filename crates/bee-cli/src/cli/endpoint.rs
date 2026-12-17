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
    pub(super) instance: Option<bee::network_registry::Instance>,
}

impl Endpoint {
    fn resolve(self, admin: bool) -> Result<PathBuf, String> {
        #[cfg(target_os = "linux")]
        {
            bee::network_registry::control_socket(self.socket, self.instance.as_ref(), admin)
                .map_err(|error| {
                    format!(
                        "INSTANCE_SELECTION_FAILED: {error}。也可用 --socket 显式指定控制入口。"
                    )
                })
        }
        #[cfg(windows)]
        {
            let _ = admin;
            self.socket
                .ok_or_else(|| "MEMBER_SOCKET_REQUIRED".to_owned())
        }
    }

    pub(crate) fn with_member(self, run: impl FnOnce(PathBuf) -> ExitCode) -> ExitCode {
        match self.resolve(false) {
            Ok(socket) => run(socket),
            Err(error) => {
                eprintln!("{error}");
                ExitCode::FAILURE
            }
        }
    }
}

#[derive(clap::Args)]
pub(super) struct Connection {
    #[command(flatten)]
    pub endpoint: Endpoint,
    /// 用于管理认证的身份文件
    #[arg(long, value_name = "FILE")]
    pub admin_key: Option<PathBuf>,
    /// 输出 JSON
    #[arg(long)]
    pub json: bool,
}

pub(super) fn client_failure(error: bee::ClientError) -> (String, u8) {
    let code = match &error {
        bee::ClientError::InvalidKey | bee::ClientError::TooLarge => 2,
        bee::ClientError::Rejected { .. } | bee::ClientError::ViewChanged => 3,
        bee::ClientError::Unknown { .. } | bee::ClientError::WriteUnknown { .. } => 4,
        bee::ClientError::Transport(_) | bee::ClientError::InvalidResponse => 1,
    };
    let message = match &error {
        bee::ClientError::ViewChanged => {
            "CURSOR_EXPIRED  查询期间视图已变化或游标已过期，请重新查询。".to_owned()
        }
        bee::ClientError::Rejected {
            code,
            reason,
            message,
        } => {
            let base = error.to_string();
            let specific = (reason != code)
                .then(|| super::diagnostic::hint(reason))
                .flatten();
            match specific
                .or_else(|| super::diagnostic::hint(message))
                .or_else(|| super::diagnostic::hint(code))
            {
                Some(hint) => format!("{base}  {hint}"),
                None => base,
            }
        }
        _ => match error.uncertain_operation() {
            Some(bee::UncertainOperation::RejoinPublish) => {
                format!("{error}  身份文件可能已发布。请按原绝对路径核对现有状态，不要重新初始化。")
            }
            Some(_) if matches!(error, bee::ClientError::WriteUnknown { .. }) => {
                format!("{error}  写入可能已生效，请先查询当前状态，不要更换幂等键重试。")
            }
            _ => error.to_string(),
        },
    };
    (message, code)
}

impl Connection {
    pub(super) fn connect(self) -> Result<bee::Client, (String, u8)> {
        let socket = self
            .endpoint
            .resolve(self.admin_key.is_some())
            .map_err(|message| (message, 1))?;
        let client = bee::Client::new(socket);
        match self.admin_key {
            Some(file) => client.with_admin(&file).map_err(client_failure),
            None => Ok(client),
        }
    }

    fn query<T: serde::Serialize>(
        self,
        call: impl FnOnce(&bee::Client) -> Result<T, bee::ClientError>,
    ) -> ExitCode {
        let json = self.json;
        let result = self.connect().and_then(|client| {
            let value = call(&client).map_err(client_failure)?;
            serde_json::to_value(value)
                .map_err(|_| client_failure(bee::ClientError::InvalidResponse))
        });
        match result {
            Ok(value) => match super::output::write(&value, json) {
                Ok(()) => ExitCode::SUCCESS,
                Err(error) => {
                    eprintln!("无法输出查询结果，{error}");
                    ExitCode::FAILURE
                }
            },
            Err((message, code)) => {
                eprintln!("{message}");
                ExitCode::from(code)
            }
        }
    }

    pub(super) fn status(self) -> ExitCode {
        self.query(|client| client.status())
    }

    #[cfg(target_os = "linux")]
    pub(super) fn connectivity(self) -> ExitCode {
        self.query(|client| client.connectivity().status())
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
            if matches!(error, bee_core::Error::OutcomeUnknown { .. }) {
                ExitCode::from(4)
            } else {
                ExitCode::FAILURE
            }
        }
    }
}
