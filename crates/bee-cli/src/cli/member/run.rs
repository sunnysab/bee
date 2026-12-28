//! 前台运行入口。实例解析完成后只向运行时传递配置路径。
use crate::cli::diagnostic::Exit;
use bee::member::{self, Mode, RunOptions};
use std::{path::PathBuf, process::ExitCode};

#[derive(Clone, Copy, clap::ValueEnum)]
enum RunMode {
    Host,
    Userspace,
}

#[derive(clap::Args)]
pub(crate) struct Options {
    /// 每个运行事件输出一行 JSON
    #[arg(long)]
    json: bool,
    /// host 使用系统 TUN，需要管理权限。userspace 不创建 TUN 和内核路由
    #[arg(long, value_enum)]
    #[cfg_attr(target_os = "linux", arg(default_value = "host"))]
    #[cfg_attr(windows, arg(default_value = "userspace"))]
    mode: RunMode,
    /// 本地传输策略文件
    #[cfg(target_os = "linux")]
    #[arg(long, value_name = "FILE")]
    policy: Option<PathBuf>,
    /// 成员配置文件，Linux 也可指定含 member.toml 的私有状态目录
    #[arg(required_unless_present = "instance", value_name = "FILE")]
    config: Option<PathBuf>,
    /// 从注册表读取指定实例的成员配置
    #[arg(long, conflicts_with = "config", value_name = "NAME")]
    instance: Option<bee::network_registry::Instance>,

    /// 记录启动阶段和 Unix 微秒时间戳
    #[cfg(target_os = "linux")]
    #[arg(long)]
    trace_startup: bool,
}

/// 在前台启动成员；默认 userspace，不安装服务、不创建 TUN 或内核路由
#[derive(clap::Args)]
pub(in crate::cli) struct Up {
    /// 已注册实例名，与网络显示名无关
    #[arg(required_unless_present = "config")]
    instance: Option<bee::network_registry::Instance>,
    /// 未注册的独立成员配置文件路径
    #[arg(long, conflicts_with = "instance")]
    config: Option<PathBuf>,
    /// 显式选择 host 才接管宿主网络，需要管理权限
    #[arg(long, value_enum, default_value = "userspace")]
    mode: RunMode,
    /// 每个事件输出一行 JSON
    #[arg(long)]
    json: bool,
}

impl Up {
    pub(in crate::cli) fn execute(self) -> ExitCode {
        Options {
            config: self.config,
            instance: self.instance,
            mode: self.mode,
            json: self.json,
            #[cfg(target_os = "linux")]
            policy: None,
            #[cfg(target_os = "linux")]
            trace_startup: false,
        }
        .execute()
    }
}

impl Options {
    pub(super) fn execute(self) -> ExitCode {
        let config = match self.config {
            Some(path) => path,
            None => match bee::network_registry::resolve(self.instance.as_ref()) {
                Ok(network) => network.member_config,
                Err(error) => {
                    eprintln!("INSTANCE_SELECTION_FAILED: {error}");
                    return Exit::Failure.process();
                }
            },
        };
        let options = RunOptions {
            config: &config,
            mode: match self.mode {
                RunMode::Host => Mode::Host,
                RunMode::Userspace => Mode::Userspace,
            },
            #[cfg(target_os = "linux")]
            policy: self.policy.as_deref(),
            #[cfg(target_os = "linux")]
            trace_startup: self.trace_startup,
        };
        super::result(
            "MEMBER_FAILED",
            super::super::output::events(self.json).and_then(|()| member::run(options)),
        )
    }
}
