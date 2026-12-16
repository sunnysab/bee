mod join;

use super::endpoint::Connection;
use super::{Endpoint, output::report, result};
#[cfg(target_os = "linux")]
use crate::inspect;
use bee::member::{self, Mode};
use bee_core::Error;
#[cfg(target_os = "linux")]
use bee_node::management_rpc::hex;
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
        #[cfg_attr(target_os = "linux", arg(required_unless_present = "instance"))]
        #[cfg_attr(windows, arg(required = true))]
        config: Option<PathBuf>,
        /// 从注册表读取指定实例的成员配置
        #[cfg(target_os = "linux")]
        #[arg(long, conflicts_with = "config", value_name = "NAME")]
        instance: Option<bee::network_registry::Instance>,
    },
    /// 查看节点状态
    Status(Connection),
    /// 通过本地控制入口停止成员
    Stop {
        #[command(flatten)]
        control: Endpoint,
        /// 输出 JSON
        #[arg(long)]
        json: bool,
    },
    /// 查看对端、路由和路径流量
    #[cfg(target_os = "linux")]
    Show(Endpoint),
    /// 查看进程启动以来的计数
    #[cfg(target_os = "linux")]
    Stats {
        #[command(flatten)]
        control: Endpoint,
        /// 输出 bee.stats.v1 JSON
        #[arg(long)]
        json: bool,
    },
    Bench(crate::bench_cli::Args),
    /// 查看本机连通性
    #[cfg(target_os = "linux")]
    Connectivity(Connection),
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

#[cfg(target_os = "linux")]
fn load_profile(path: &std::path::Path) -> bee_core::Result<member::Profile> {
    let profile = member::Profile::load(path)?;
    if let Some(scope) = profile.ignored_scope() {
        eprintln!("PROFILE_SCOPE_IGNORED：配置中的旧 scope 值 {scope} 不限制地址范围。");
    }
    Ok(profile)
}

pub(super) fn run(command: Command) -> ExitCode {
    match command {
        Command::Run {
            mode,
            config,
            #[cfg(target_os = "linux")]
            policy,
            #[cfg(target_os = "linux")]
            instance,
        } => {
            let config = match config {
                Some(path) => path,
                #[cfg(target_os = "linux")]
                None => match bee::network_registry::resolve(instance.as_ref()) {
                    Ok(network) => network.member_config,
                    Err(error) => {
                        eprintln!("INSTANCE_SELECTION_FAILED: {error}");
                        return ExitCode::FAILURE;
                    }
                },
                #[cfg(windows)]
                None => return ExitCode::from(2),
            };
            let mode = match mode {
                RunMode::Host => Mode::Host,
                RunMode::Userspace => Mode::Userspace,
            };
            #[cfg(windows)]
            let policy: Option<PathBuf> = None;
            result(
                "MEMBER_FAILED",
                member::run(member::RunOptions {
                    config: &config,
                    policy: policy.as_deref(),
                    mode,
                }),
            )
        }
        Command::Status(options) => options.query("node.status"),
        #[cfg(target_os = "linux")]
        Command::Connectivity(options) => options.query("connectivity.status"),
        Command::Stop { control, json } => control
            .with_member(|socket| super::endpoint::control(&socket, r#"{"op":"stop"}"#, json)),
        #[cfg(target_os = "linux")]
        Command::Show(control) => control.with_member(|socket| show_stats(&socket, false, false)),
        #[cfg(target_os = "linux")]
        Command::Stats { control, json } => {
            control.with_member(|socket| show_stats(&socket, true, json))
        }
        Command::Bench(args) => crate::bench_cli::run(args),
        #[cfg(target_os = "linux")]
        Command::Init {
            profile,
            directory,
            json,
        } => report(
            "ONBOARDING_FAILED",
            json,
            load_profile(&profile).and_then(|profile|member::initialize(&profile,&directory)).map(|device|serde_json::json!({
                "event":"initialized","node":hex(&device.node_id),"public":hex(&device.public),
                "network":hex(&device.network_id),"identity_file":device.identity_file,
                "next":"request a ticket for this public key, then run bee member join",
            })),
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
            load_profile(&profile).and_then(|profile|member::discovery(&profile,&directory,announce,secret.as_deref())).map(|files|serde_json::json!({
                "event":"discovery_ready","network":hex(&files.network_id),"secret_file":files.secret_file,
                "seeds_file":files.seeds_file,"bootstrap":files.bootstrap,"announce":files.announce,
            })),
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
