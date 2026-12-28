mod join;
pub(super) use join::Join;
pub(super) use run::Up;
#[cfg(target_os = "linux")]
mod rejoin;
mod run;

use super::endpoint::Connection;
use super::output::report;
use super::{Endpoint, result};
#[cfg(any(target_os = "linux", windows))]
use crate::inspect;
use bee::member;
use bee_core::encoding::hex;
use std::path::PathBuf;
use std::process::ExitCode;

#[cfg(any(target_os = "linux", windows))]
#[derive(clap::Args)]
pub(super) struct Inspection {
    #[command(flatten)]
    control: Endpoint,
    /// 输出单行 JSON。show 默认返回 status，指定成员时返回 member；stats 返回 bee.stats.v1
    #[arg(long)]
    json: bool,
}

#[cfg(any(target_os = "linux", windows))]
#[derive(clap::Args)]
pub(super) struct ShowInspection {
    #[command(flatten)]
    inspection: Inspection,
    /// 成员名称或完整节点 ID
    #[arg(value_name = "MEMBER")]
    member: Option<String>,
}

#[cfg(any(target_os = "linux", windows))]
fn inspection_result(command: &str, result: Result<(), inspect::Failure>) -> ExitCode {
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("{command}_FAILED: {}", error.message(command));
            super::diagnostic::print_hint(&error.hint_code(command));
            error.exit().process()
        }
    }
}

#[derive(clap::Subcommand)]
pub(super) enum Command {
    /// 在前台运行成员，默认 userspace，不启动服务；通过本地控制入口或终止信号停止
    Run(run::Options),
    /// 仅为从未启用服务面的旧 Windows 成员离线创建服务状态，不用于恢复丢失的历史
    #[cfg(windows)]
    InitServiceState {
        #[arg(long)]
        config: PathBuf,
        /// 确认该成员从未有过服务历史
        #[arg(long, required = true, action = clap::ArgAction::SetTrue)]
        confirm_no_history: bool,
        #[arg(long)]
        json: bool,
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
    Show(ShowInspection),
    /// 查看进程启动以来的计数
    Stats(Inspection),
    Bench(crate::bench_cli::Args),
    /// 查看本机连通性
    #[cfg(target_os = "linux")]
    Connectivity(Connection),
    /// 根据可信网络配置创建设备身份
    #[cfg(any(target_os = "linux", windows))]
    Init {
        profile: PathBuf,
        #[arg(value_name = "state-dir")]
        directory: PathBuf,
        /// 输出 JSON
        #[arg(long)]
        json: bool,
    },
    /// 为可信引导节点创建发现材料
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
    /// 从可信 profile 和成员票据安装配置；Windows 需要完整成员包
    #[cfg(any(target_os = "linux", windows))]
    Join(join::TicketJoin),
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
        /// 本实例私有 peering 路由表 ID；指定后启用跨网策略路由
        #[arg(long, value_name = "TABLE")]
        peering_table: Option<u32>,
        /// 源规则起始优先级，默认 10000
        #[arg(long, value_name = "PRIORITY")]
        peering_source_priority: Option<u32>,
        /// 目的规则起始优先级，默认 10256，位于 main 之前
        #[arg(long, value_name = "PRIORITY")]
        peering_fallback_priority: Option<u32>,
        /// 宿主策略文件的绝对路径
        output: PathBuf,
        /// 输出 JSON
        #[arg(long)]
        json: bool,
    },
    /// 离线更新托管成员的身份
    #[cfg(target_os = "linux")]
    #[command(subcommand)]
    Rejoin(rejoin::Command),
}

fn load_profile(path: &std::path::Path) -> bee_core::Result<member::Profile> {
    let profile = member::Profile::load(path)?;
    if let Some(scope) = profile.ignored_scope() {
        eprintln!("PROFILE_SCOPE_IGNORED：配置中的旧 scope 值 {scope} 不限制地址范围。");
    }
    Ok(profile)
}

pub(super) fn run(command: Command) -> ExitCode {
    match command {
        Command::Run(options) => options.execute(),
        #[cfg(windows)]
        Command::InitServiceState {
            config,
            confirm_no_history,
            json,
        } => report(
            "SERVICE_STATE_INIT_FAILED",
            json,
            if confirm_no_history {
                bee_node::service::runtime::initialize_service_state(&config)
                    .map(|()| serde_json::json!({"event":"service_state_initialized"}))
            } else {
                Err(bee_core::Error::Invalid("SERVICE_HISTORY_CONFIRMATION_REQUIRED"))
            },
        ),
        Command::Status(options) => options.status(),
        #[cfg(target_os = "linux")]
        Command::Connectivity(options) => options.connectivity(),
        Command::Stop { control, json } => control.with_member(|socket| super::endpoint::stop(&socket, json)),
        Command::Show(ShowInspection {
            inspection: Inspection { control, json },
            member,
        }) => control.with_member(|socket| {
            inspection_result(
                "SHOW",
                inspect::show(&socket, member.as_deref(), json, &mut std::io::stdout().lock()),
            )
        }),
        Command::Stats(Inspection { control, json }) => control.with_member(|socket| {
            inspection_result("STATS", inspect::stats(&socket, json, &mut std::io::stdout().lock()))
        }),
        Command::Bench(args) => crate::bench_cli::run(args),
        #[cfg(any(target_os = "linux", windows))]
        Command::Init {
            profile,
            directory,
            json,
        } => report(
            "ONBOARDING_FAILED",
            json,
            load_profile(&profile)
                .and_then(|profile| member::initialize(&profile, &directory))
                .map(|device| {
                    serde_json::json!({
                        "event":"initialized","node":hex(&device.node_id),"public":hex(&device.public),
                        "network":hex(&device.network_id),"identity_file":device.identity_file,
                        "next":if cfg!(windows) { "request a member package for this public key, then run bee member join with its member.tckt" } else { "request a ticket for this public key, then run bee member join" },
                    })
                }),
        ),
        Command::Discovery {
            profile,
            directory,
            announce,
            secret,
            json,
        } => report(
            "ONBOARDING_FAILED",
            json,
            load_profile(&profile)
                .and_then(|profile| member::discovery(&profile, &directory, announce, secret.as_deref()))
                .map(|files| {
                    serde_json::json!({
                        "event":"discovery_ready","network":hex(&files.network_id),"secret_file":files.secret_file,
                        "seeds_file":files.seeds_file,"bootstrap":files.bootstrap,"announce":files.announce,
                    })
                }),
        ),
        #[cfg(any(target_os = "linux", windows))]
        Command::Join(options) => super::output::report_with(
            "ONBOARDING_FAILED",
            options.json,
            options.install(),
            Some(super::diagnostic::Context::Join(super::diagnostic::JoinMode::Ticket)),
        ),
        #[cfg(target_os = "linux")]
        Command::HostConfig {
            output,
            tun_name,
            prefixes,
            marks,
            peering_table,
            peering_source_priority,
            peering_fallback_priority,
            json,
        } => {
            use bee::hostconfig;
            report(
                "PROVISION_FAILED",
                json,
                hostconfig::Options::new(output, tun_name, prefixes, &marks)
                    .and_then(|options| {
                        options.with_peering_routing(peering_table, peering_source_priority, peering_fallback_priority)
                    })
                    .and_then(hostconfig::create),
            )
        }
        #[cfg(target_os = "linux")]
        Command::Rejoin(action) => action.execute(),
    }
}
