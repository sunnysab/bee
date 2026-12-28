use std::{
    ffi::{OsStr, OsString},
    process::ExitCode,
};

#[cfg(any(target_os = "linux", windows))]
mod admin;
pub(crate) mod diagnostic;
#[cfg(any(target_os = "linux", windows))]
mod doctor;
#[cfg(any(target_os = "linux", windows))]
mod endpoint;
#[cfg(any(target_os = "linux", windows))]
mod error;
#[cfg(any(target_os = "linux", windows))]
mod guest;
#[cfg(any(target_os = "linux", windows))]
mod identity;
#[cfg(any(target_os = "linux", windows))]
mod management;
#[cfg(any(target_os = "linux", windows))]
mod member;
#[cfg(any(target_os = "linux", windows))]
mod network;
#[cfg(any(target_os = "linux", windows))]
mod output;
#[cfg(any(target_os = "linux", windows))]
mod peering;
#[cfg(windows)]
mod service;
#[cfg(any(target_os = "linux", windows))]
mod status;
#[cfg(any(target_os = "linux", windows))]
mod ticket;
#[cfg(target_os = "linux")]
mod tools;
mod version;

#[cfg(any(target_os = "linux", windows))]
fn bad_arguments() -> ExitCode {
    diagnostic::Exit::Usage.process()
}
#[cfg(any(target_os = "linux", windows))]
pub(crate) use endpoint::Endpoint;

use clap::{CommandFactory, Parser};

/// Bee 虚拟网络管理工具
#[derive(Parser)]
#[command(name = "bee", disable_help_subcommand = true, args_conflicts_with_subcommands = true)]
#[cfg_attr(
    target_os = "linux",
    command(
        after_help = "up 和 member run 在前台运行，默认 userspace；接管宿主网络需显式指定 --mode host。随附的 systemd bee@ 服务使用 host。"
    )
)]
#[cfg_attr(
    windows,
    command(
        after_help = "up 和 member run 在前台运行，默认 userspace；接管宿主网络需显式指定 --mode host。Windows 服务使用 host，详见 bee service --help。"
    )
)]
struct Cli {
    /// 显示版本号
    #[arg(short = 'V', long)]
    version: bool,
    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(clap::Subcommand)]
enum Command {
    #[cfg(any(target_os = "linux", windows))]
    Join(member::Join),
    #[cfg(any(target_os = "linux", windows))]
    Up(member::Up),
    #[cfg(any(target_os = "linux", windows))]
    Status(status::Status),
    /// 管理成员、运行节点和查看连接
    #[cfg(any(target_os = "linux", windows))]
    #[command(subcommand)]
    Member(member::Command),
    /// 管理 Windows 网络实例服务（host 模式，接管宿主网络）
    #[cfg(windows)]
    #[command(subcommand)]
    Service(service::Command),
    /// 运行访客或创建访客密钥
    #[cfg(any(target_os = "linux", windows))]
    #[command(subcommand)]
    Guest(guest::Command),
    #[cfg_attr(target_os = "linux", doc = "创建网络、配置网络和签发成员包")]
    #[cfg_attr(windows, doc = "生成可信网络配置")]
    #[cfg(any(target_os = "linux", windows))]
    #[command(subcommand)]
    Network(network::Command),
    /// 创建或查看身份
    #[cfg(any(target_os = "linux", windows))]
    #[command(subcommand)]
    Identity(identity::Command),
    /// 签发成员票据
    #[cfg(any(target_os = "linux", windows))]
    #[command(subcommand)]
    Ticket(ticket::Command),
    #[cfg(any(target_os = "linux", windows))]
    #[command(flatten)]
    Management(management::Management),
    /// 使用本地控制工具
    #[cfg(target_os = "linux")]
    #[command(subcommand)]
    Tools(tools::Command),
    Version(version::Version),
    #[cfg(any(target_os = "linux", windows))]
    Doctor(doctor::Options),
}

pub(crate) fn run(args: &[OsString]) -> ExitCode {
    let cli = match Cli::try_parse_from(std::iter::once(OsStr::new("bee")).chain(args.iter().map(OsString::as_os_str)))
    {
        Ok(cli) => cli,
        Err(error) => {
            if error.use_stderr() {
                let code = match args {
                    [group, ..] if group == OsStr::new("doctor") => "DOCTOR_BAD_ARGUMENTS",
                    [group, action, ..] if group == OsStr::new("member") && action == OsStr::new("bench") => {
                        if error.kind() == clap::error::ErrorKind::InvalidValue {
                            "BENCH_BAD_CHANNEL"
                        } else {
                            "BENCH_BAD_ARGUMENTS"
                        }
                    }
                    _ if error.kind() == clap::error::ErrorKind::InvalidSubcommand => "未知命令",
                    _ => "BAD_ARGUMENTS",
                };
                eprintln!("{code}");
            }
            let _ = error.print();
            return ExitCode::from(error.exit_code() as u8);
        }
    };
    match cli.command {
        None if cli.version => version::run(version::Version::default()),
        None => match Cli::command().print_help() {
            Ok(()) => ExitCode::SUCCESS,
            Err(_) => ExitCode::FAILURE,
        },
        Some(Command::Version(options)) => version::run(options),
        #[cfg(any(target_os = "linux", windows))]
        Some(Command::Doctor(options)) => doctor::run(options),
        #[cfg(any(target_os = "linux", windows))]
        Some(Command::Guest(command)) => guest::run(command),
        #[cfg(any(target_os = "linux", windows))]
        Some(Command::Join(options)) => output::report_with(
            "ONBOARDING_FAILED",
            options.json,
            options.install(),
            Some(diagnostic::Context::Join(diagnostic::JoinMode::Package)),
        ),
        #[cfg(any(target_os = "linux", windows))]
        Some(Command::Up(options)) => options.execute(),
        #[cfg(any(target_os = "linux", windows))]
        Some(Command::Status(options)) => status::run(options),
        #[cfg(any(target_os = "linux", windows))]
        Some(Command::Member(command)) => member::run(command),
        #[cfg(windows)]
        Some(Command::Service(command)) => service::run(command),
        #[cfg(any(target_os = "linux", windows))]
        Some(Command::Network(command)) => network::run(command),
        #[cfg(any(target_os = "linux", windows))]
        Some(Command::Identity(command)) => identity::run(command),
        #[cfg(any(target_os = "linux", windows))]
        Some(Command::Ticket(command)) => ticket::run(command),
        #[cfg(any(target_os = "linux", windows))]
        Some(Command::Management(command)) => command.run(),
        #[cfg(target_os = "linux")]
        Some(Command::Tools(command)) => tools::dispatch(command),
    }
}

#[cfg(any(target_os = "linux", windows))]
fn result(error_prefix: &str, result: bee_core::Result<()>) -> ExitCode {
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => diagnostic::fail(error_prefix, &error),
    }
}

#[cfg(any(target_os = "linux", windows))]
fn decode<const N: usize>(value: &str) -> bee_core::Result<[u8; N]> {
    bee_node::management_rpc::decode(value).map_err(|_| bee_core::Error::Rpc(bee_core::RpcFailure::BadProvisionConfig))
}
