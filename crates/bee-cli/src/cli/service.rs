//! Windows 网络实例服务管理。
use super::output::report;
use bee::network_registry::Instance;
use bee_node::service::windows_service;
use serde_json::{Value, json};
use std::path::PathBuf;
use std::process::ExitCode;

#[derive(clap::Subcommand)]
pub(super) enum Command {
    /// 注册一个网络实例的 Windows 服务
    Install(Install),
    /// 停止并移除一个网络实例的 Windows 服务
    Uninstall(InstanceArgs),
    /// 启动 Windows 服务
    Start(InstanceArgs),
    /// 停止 Windows 服务
    Stop(InstanceArgs),
    /// 查看 Windows 服务状态
    Status(InstanceArgs),
    /// 由服务控制管理器调用的运行入口
    #[command(hide = true)]
    Run(InstanceArgs),
}

#[derive(clap::Args)]
pub(super) struct Install {
    /// 网络实例名
    #[arg(long, value_name = "NAME")]
    instance: Instance,
    /// 成员配置文件
    #[arg(long, value_name = "FILE")]
    config: PathBuf,
    /// 实例注册表中的网络显示名称
    #[arg(long, value_name = "LABEL")]
    name: Option<String>,
    /// 输出 JSON
    #[arg(long)]
    json: bool,
}

#[derive(clap::Args)]
pub(super) struct InstanceArgs {
    /// 网络实例名
    #[arg(long, value_name = "NAME")]
    instance: Instance,
    /// 输出 JSON
    #[arg(long)]
    json: bool,
}

fn io_error(error: std::io::Error) -> bee_core::Error {
    bee_core::Error::Io(error)
}

pub(super) fn run(command: Command) -> ExitCode {
    match command {
        Command::Install(options) => {
            let json = options.json;
            let instance = options.instance.as_str().to_owned();
            let label = options.name.unwrap_or_else(|| instance.clone());
            let result: bee_core::Result<Value> = (|| {
                bee::network_registry::register(&instance, &label, &options.config)
                    .map_err(io_error)?;
                let info = match windows_service::install(&instance) {
                    Ok(info) => info,
                    Err(error) => {
                        let _ = bee::network_registry::unregister(&instance);
                        return Err(io_error(error));
                    }
                };
                Ok(json!({
                    "event":"service_installed",
                    "instance":instance,
                    "name":info.name,
                    "state":info.state,
                    "start":"auto",
                }))
            })();
            report("SERVICE_FAILED", json, result)
        }
        Command::Uninstall(options) => {
            let json = options.json;
            let instance = options.instance.as_str().to_owned();
            let result: bee_core::Result<Value> = (|| {
                windows_service::uninstall(&instance).map_err(io_error)?;
                match bee::network_registry::unregister(&instance) {
                    Ok(()) => {}
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                    Err(error) => return Err(io_error(error)),
                }
                Ok(json!({
                    "event":"service_uninstalled",
                    "instance":instance,
                    "name":windows_service::service_name(&instance),
                }))
            })();
            report("SERVICE_FAILED", json, result)
        }
        Command::Start(options) => {
            let json = options.json;
            let instance = options.instance.as_str();
            let result = windows_service::start(instance)
                .map(|info| {
                    json!({
                        "event":"service_started",
                        "instance":instance,
                        "name":info.name,
                        "state":info.state,
                        "pid":info.pid,
                    })
                })
                .map_err(io_error);
            report("SERVICE_FAILED", json, result)
        }
        Command::Stop(options) => {
            let json = options.json;
            let instance = options.instance.as_str();
            let result = windows_service::stop(instance)
                .map(|info| {
                    json!({
                        "event":"service_stopped",
                        "instance":instance,
                        "name":info.name,
                        "state":info.state,
                        "pid":info.pid,
                    })
                })
                .map_err(io_error);
            report("SERVICE_FAILED", json, result)
        }
        Command::Status(options) => {
            let json = options.json;
            let instance = options.instance.as_str();
            let result = windows_service::status(instance)
                .map_err(io_error)
                .and_then(|info| {
                    serde_json::to_value(info)
                        .map_err(|error| bee_core::Error::Io(std::io::Error::other(error)))
                });
            report("SERVICE_FAILED", json, result)
        }
        Command::Run(options) => {
            let instance = options.instance.as_str();
            super::result(
                "SERVICE_FAILED",
                windows_service::run(instance).map_err(io_error),
            )
        }
    }
}
