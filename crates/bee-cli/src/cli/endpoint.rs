//! 成员控制入口只在参数解析成功后解析，帮助与版本命令不读取本机文件。
use super::diagnostic::Exit;
use super::error::CliError;
use std::{path::PathBuf, process::ExitCode};

/// 本地控制入口解析失败。
#[derive(Debug, thiserror::Error)]
pub(crate) enum EndpointError {
    /// 实例注册表或显式目标无法解析。
    #[cfg(any(target_os = "linux", windows))]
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
    pub(super) socket: Option<PathBuf>,
    /// 已启用的本机实例名
    #[cfg(any(target_os = "linux", windows))]
    #[arg(long, conflicts_with = "socket", value_name = "NAME")]
    pub(super) instance: Option<bee::network_registry::Instance>,
}

impl Endpoint {
    fn resolve(self, admin: bool) -> Result<PathBuf, EndpointError> {
        bee::network_registry::control_socket(self.socket, self.instance.as_ref(), admin)
            .map_err(|source| EndpointError::Selection { source })
    }

    /// 按注册实例解析预期网络标识，供管理挑战核对；显式 socket 没有可核对的网络元数据。
    #[cfg(any(target_os = "linux", windows))]
    fn expected_network(&self) -> Option<[u8; 6]> {
        let instance = self.instance.as_ref()?;
        let network = bee::network_registry::resolve(Some(instance)).ok()?;
        bee_core::encoding::decode::<6>(&network.network)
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
        #[cfg(any(target_os = "linux", windows))]
        let expected_network = self.endpoint.expected_network();
        let socket = self
            .endpoint
            .resolve(self.admin_key.is_some())
            .map_err(CliError::from)?;
        let client = bee::Client::new(socket);
        match self.admin_key {
            Some(file) => {
                let client = client.with_admin(&file).map_err(CliError::from)?;
                #[cfg(any(target_os = "linux", windows))]
                let client = match expected_network {
                    Some(network) => client.with_network(network),
                    None => client,
                };
                Ok(client)
            }
            None => Ok(client),
        }
    }

    fn query<T: serde::Serialize>(self, call: impl FnOnce(&bee::Client) -> Result<T, bee::ClientError>) -> ExitCode {
        let json = self.json;
        let result = self.connect().and_then(|client| {
            let value = call(&client).map_err(CliError::from)?;
            serde_json::to_value(value).map_err(|_| CliError::from(bee::ClientError::InvalidResponse))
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
    let result = (|| {
        let envelope = serde_json::from_str(command).map_err(|_| bee_core::Error::Invalid("BAD_CONTROL_COMMAND"))?;
        let request = bee_control_json::request_from_envelope_json(&envelope).map_err(|error| match error.code() {
            bee_control_protocol::ErrorCode::RequestTooLarge => {
                bee_core::Error::Rpc(bee_core::RpcFailure::RequestTooLarge)
            }
            _ => bee_core::Error::Invalid("BAD_CONTROL_COMMAND"),
        })?;
        bee_control_client::exchange_blocking(socket, &request, None, None)
            .map(|response| bee_control_json::decoded_response_to_value(&response))
    })();
    match result {
        Ok(value) => {
            let rejected = value.get("error").is_some();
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
        Err(bee::ClientError::Rejected { reason, .. }) => {
            finish_local(json, serde_json::json!({"event":"command_error","reason":reason}), true)
        }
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
