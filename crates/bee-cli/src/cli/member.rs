mod join;

#[cfg(target_os = "linux")]
use super::{MEMBER_SOCKET, admin, tools};
use super::{output::report, result};
#[cfg(target_os = "linux")]
use crate::{inspect, onboarding};
use bee_core::Error;
use bee_node::service::runtime::{self, Mode};
use std::{io::IsTerminal, path::PathBuf, process::ExitCode};

#[derive(clap::Subcommand)]
pub(super) enum Command {
    /// 在前台运行成员，使用本地控制入口或终止信号停止
    Run {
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
        config: PathBuf,
    },
    /// 查看节点状态
    #[cfg(target_os = "linux")]
    Status(admin::Connection),
    /// 查看节点状态
    #[cfg(windows)]
    Status {
        #[arg(long, value_name = "PIPE")]
        socket: PathBuf,
        #[arg(long, value_name = "FILE")]
        admin_key: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// 通过本地控制入口停止成员
    Stop {
        #[command(flatten)]
        control: Socket,
        /// 输出 JSON
        #[arg(long)]
        json: bool,
    },
    /// 查看对端、路由和路径流量
    #[cfg(target_os = "linux")]
    Show(Socket),
    /// 查看进程启动以来的计数
    #[cfg(target_os = "linux")]
    Stats {
        #[command(flatten)]
        control: Socket,
        /// 输出 bee.stats.v1 JSON
        #[arg(long)]
        json: bool,
    },
    Bench(crate::bench_cli::Args),
    /// 查看本机连通性
    #[cfg(target_os = "linux")]
    Connectivity(admin::Connection),
    /// 根据可信网络配置创建设备身份
    #[cfg(target_os = "linux")]
    Init {
        profile: PathBuf,
        #[arg(value_name = "state-dir")]
        directory: PathBuf,
        /// 输出 JSON
        #[arg(long)]
        json: bool,
    },
    /// 为可信引导节点创建发现材料
    #[cfg(target_os = "linux")]
    Discovery {
        /// 允许发布发现公告
        #[arg(long)]
        announce: bool,
        /// 导入发现密钥
        #[arg(long, value_name = "FILE")]
        secret: Option<PathBuf>,
        profile: PathBuf,
        #[arg(value_name = "state-dir")]
        directory: PathBuf,
        /// 输出 JSON
        #[arg(long)]
        json: bool,
    },
    Join(join::Join),
    /// 写入由 root 持有的宿主 TUN 策略
    #[cfg(target_os = "linux")]
    HostConfig {
        /// 虚拟网卡名称
        #[arg(long, value_name = "NAME")]
        tun_name: Option<String>,
        /// 允许的网段，可重复指定
        #[arg(long = "prefix", value_name = "CIDR")]
        prefixes: Vec<String>,
        /// 共存路由标记，可重复指定
        #[arg(long = "coexist-fwmark", value_name = "MARK/MASK@PRIO")]
        marks: Vec<String>,
        /// 宿主策略文件的绝对路径
        output: PathBuf,
        /// 输出 JSON
        #[arg(long)]
        json: bool,
    },
    /// 离线更新托管成员的身份
    #[cfg(target_os = "linux")]
    #[command(subcommand)]
    Rejoin(Rejoin),
}

#[derive(clap::Args)]
pub(super) struct Socket {
    /// 本地控制入口
    #[arg(long, value_name = "PATH")]
    #[cfg_attr(target_os="linux", arg(default_value=MEMBER_SOCKET))]
    socket: PathBuf,
}

#[derive(Clone, Copy, clap::ValueEnum)]
pub(super) enum RunMode {
    Host,
    Userspace,
}

#[cfg(target_os = "linux")]
#[derive(clap::Subcommand)]
pub(super) enum Rejoin {
    /// 请求新身份
    Begin {
        #[arg(value_name = "config")]
        config: PathBuf,
    },
    /// 批准成员重新入网
    Issue {
        #[arg(value_name = "config")]
        config: PathBuf,
    },
}

pub(super) fn run(command: Command) -> ExitCode {
    match command {
        Command::Run {
            mode,
            config,
            #[cfg(target_os = "linux")]
            policy,
        } => {
            let mode = match mode {
                RunMode::Host => Mode::Host,
                RunMode::Userspace => Mode::Userspace,
            };
            #[cfg(target_os = "linux")]
            let started = {
                let path = if config.is_dir() {
                    onboarding::checked_directory(&config).map(|dir| dir.join("member.toml"))
                } else {
                    Ok(config)
                };
                path.and_then(|path| runtime::run(&path, policy.as_deref(), mode))
            };
            #[cfg(windows)]
            let started = runtime::run(&config, mode);
            result("MEMBER_FAILED", started)
        }
        #[cfg(target_os = "linux")]
        Command::Status(options) => admin::read_status(admin::Status::Node, options),
        #[cfg(windows)]
        Command::Status {
            socket,
            admin_key,
            json,
        } => super::member_windows::request(&socket, false, admin_key.as_deref(), json),
        #[cfg(target_os = "linux")]
        Command::Connectivity(options) => admin::read_status(admin::Status::Connectivity, options),
        Command::Stop { control, json } => {
            #[cfg(target_os = "linux")]
            {
                tools::control(&control.socket, r#"{"op":"stop"}"#, json)
            }
            #[cfg(windows)]
            {
                super::member_windows::request(&control.socket, true, None, json)
            }
        }
        #[cfg(target_os = "linux")]
        Command::Show(control) => show_stats(&control.socket, false, false),
        #[cfg(target_os = "linux")]
        Command::Stats { control, json } => show_stats(&control.socket, true, json),
        Command::Bench(args) => crate::bench_cli::run(args),
        #[cfg(target_os = "linux")]
        Command::Init {
            profile,
            directory,
            json,
        } => report(
            "ONBOARDING_FAILED",
            json,
            onboarding::init(&profile, &directory),
        ),
        #[cfg(target_os = "linux")]
        Command::Discovery {
            profile,
            directory,
            announce,
            secret,
            json,
        } => report(
            "ONBOARDING_FAILED",
            json,
            onboarding::discovery(&profile, &directory, announce, secret.as_deref()),
        ),
        Command::Join(options) => {
            let installed = options.install();
            let hint = match &installed {
                Err(Error::Invalid(code)) if std::io::stderr().is_terminal() => options.hint(code),
                _ => None,
            };
            let status = report("ONBOARDING_FAILED", options.json, installed);
            if let Some(hint) = hint {
                eprintln!("提示：{hint}");
            }
            status
        }
        #[cfg(target_os = "linux")]
        Command::HostConfig {
            output,
            tun_name,
            prefixes,
            marks,
            json,
        } => {
            use bee_node::hostconfig;
            report(
                "PROVISION_FAILED",
                json,
                hostconfig::Options::new(output, tun_name, prefixes, &marks)
                    .and_then(hostconfig::create),
            )
        }
        #[cfg(target_os = "linux")]
        Command::Rejoin(action) => {
            let (config, issue) = match action {
                Rejoin::Begin { config } => (config, false),
                Rejoin::Issue { config } => (config, true),
            };
            match bee_node::rejoin::cli::run(&config, issue) {
                Ok(()) => ExitCode::SUCCESS,
                Err(_) => ExitCode::FAILURE,
            }
        }
    }
}

#[cfg(target_os = "linux")]
fn show_stats(socket: &std::path::Path, stats: bool, json: bool) -> ExitCode {
    let mut stdout = std::io::stdout().lock();
    let result = if stats {
        inspect::stats(socket, json, &mut stdout)
    } else {
        inspect::show(socket, &mut stdout)
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            let prefix = if stats { "STATS_FAILED" } else { "SHOW_FAILED" };
            eprintln!("{prefix}: {error}");
            ExitCode::from(match error {
                Error::Invalid("SHOW_CONTROL_REJECTED" | "STATS_CONTROL_REJECTED") => 3,
                Error::Invalid("CONTROL_RESULT_UNKNOWN") => 4,
                Error::Invalid("STATS_STATISTICS_UNAVAILABLE") => 5,
                _ => 1,
            })
        }
    }
}
