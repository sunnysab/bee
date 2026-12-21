//! 成员控制入口只在参数解析成功后解析，帮助与版本命令不读取本机文件。
use super::diagnostic::Exit;
use super::error::CliError;
use std::{path::PathBuf, process::ExitCode};

/// 本地控制入口解析失败。
#[derive(Debug, thiserror::Error)]
pub(crate) enum EndpointError {
    /// Windows 上未指定成员控制命名管道。
    #[cfg(windows)]
    #[error("MEMBER_SOCKET_REQUIRED")]
    SocketRequired,
    /// 实例注册表或显式目标无法解析。
    #[cfg(target_os = "linux")]
    #[error("INSTANCE_SELECTION_FAILED: {source}。也可用 --socket 显式指定控制入口。")]
    Selection {
        #[source]
        source: bee::network_registry::SelectionError,
    },
}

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
    fn resolve(self, admin: bool) -> Result<PathBuf, EndpointError> {
        #[cfg(target_os = "linux")]
        {
            bee::network_registry::control_socket(self.socket, self.instance.as_ref(), admin)
                .map_err(|source| EndpointError::Selection { source })
        }
        #[cfg(windows)]
        {
            let _ = admin;
            self.socket.ok_or(EndpointError::SocketRequired)
        }
    }

    pub(crate) fn with_member(self, run: impl FnOnce(PathBuf) -> ExitCode) -> ExitCode {
        match self.resolve(false) {
            Ok(socket) => run(socket),
            Err(error) => super::error::report(&CliError::from(error)),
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

impl Connection {
    pub(super) fn connect(self) -> Result<bee::Client, CliError> {
        let socket = self
            .endpoint
            .resolve(self.admin_key.is_some())
            .map_err(CliError::from)?;
        let client = bee::Client::new(socket);
        match self.admin_key {
            Some(file) => client.with_admin(&file).map_err(CliError::from),
            None => Ok(client),
        }
    }

    fn query<T: serde::Serialize>(
        self,
        call: impl FnOnce(&bee::Client) -> Result<T, bee::ClientError>,
    ) -> ExitCode {
        let json = self.json;
        let result = self.connect().and_then(|client| {
            let value = call(&client).map_err(CliError::from)?;
            serde_json::to_value(value)
                .map_err(|_| CliError::from(bee::ClientError::InvalidResponse))
        });
        match result {
            Ok(value) => match super::output::write(&value, json) {
                Ok(()) => ExitCode::SUCCESS,
                Err(error) => {
                    eprintln!("无法输出查询结果，{error}");
                    Exit::Failure.process()
                }
            },
            Err(error) => super::error::report(&error),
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
    match bee_apiary_client::control(socket, command) {
        Ok(value) => {
            let rejected = value["event"] == "command_error";
            match super::output::write(&value, json) {
                Ok(()) => {
                    if rejected {
                        Exit::Rejected.process()
                    } else {
                        ExitCode::SUCCESS
                    }
                }
                Err(error) => {
                    eprintln!("CONTROL_RESULT_UNDELIVERED: {error}");
                    Exit::Unknown.process()
                }
            }
        }
        Err(error) => {
            eprintln!("CONTROL_FAILED: {error}");
            if matches!(error, bee_core::Error::OutcomeUnknown { .. }) {
                Exit::Unknown.process()
            } else {
                Exit::Failure.process()
            }
        }
    }
}

/// 通过类型化本地控制请求停止成员，保留既有输出形状与退出类别。
pub(super) fn stop(socket: &std::path::Path, json: bool) -> ExitCode {
    let client = bee::Client::new(socket);
    match client.local_control().stop() {
        Ok(_) => finish_local(json, serde_json::json!({"event":"stopped"}), false),
        Err(bee::ClientError::Rejected { reason, .. }) => finish_local(
            json,
            serde_json::json!({"event":"command_error","reason":reason}),
            true,
        ),
        Err(error) => {
            eprintln!("CONTROL_FAILED: {error}");
            if error.uncertain_operation().is_some() {
                Exit::Unknown.process()
            } else {
                Exit::Failure.process()
            }
        }
    }
}

fn finish_local(json: bool, value: serde_json::Value, rejected: bool) -> ExitCode {
    match super::output::write(&value, json) {
        Ok(()) => {
            if rejected {
                Exit::Rejected.process()
            } else {
                ExitCode::SUCCESS
            }
        }
        Err(error) => {
            eprintln!("CONTROL_RESULT_UNDELIVERED: {error}");
            Exit::Unknown.process()
        }
    }
}
