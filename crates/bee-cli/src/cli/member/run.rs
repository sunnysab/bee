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
    #[cfg_attr(target_os = "linux", arg(required_unless_present = "instance"))]
    #[cfg_attr(windows, arg(required = true))]
    config: Option<PathBuf>,
    /// 从注册表读取指定实例的成员配置
    #[cfg(target_os = "linux")]
    #[arg(long, conflicts_with = "config", value_name = "NAME")]
    instance: Option<bee::network_registry::Instance>,

    /// 记录启动阶段和 Unix 微秒时间戳
    #[cfg(target_os = "linux")]
    #[arg(long)]
    trace_startup: bool,
}

impl Options {
    pub(super) fn execute(self) -> ExitCode {
        let config = match self.config {
            Some(path) => path,
            #[cfg(target_os = "linux")]
            None => match bee::network_registry::resolve(self.instance.as_ref()) {
                Ok(network) => network.member_config,
                Err(error) => {
                    eprintln!("INSTANCE_SELECTION_FAILED: {error}");
                    return Exit::Failure.process();
                }
            },
            #[cfg(windows)]
            None => return Exit::Usage.process(),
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
