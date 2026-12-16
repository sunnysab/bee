use std::process::ExitCode;

#[cfg(target_os = "linux")]
mod admin;
#[cfg(target_os = "linux")]
mod doctor;
#[cfg(target_os = "linux")]
mod guest;
#[cfg(any(target_os = "linux", feature = "test-harness"))]
mod help;
#[cfg(any(target_os = "linux", windows))]
mod identity;
#[cfg(any(target_os = "linux", windows))]
mod member;
#[cfg(windows)]
mod member_windows;
#[cfg(target_os = "linux")]
mod network;
#[cfg(target_os = "linux")]
mod peering;
#[cfg(target_os = "linux")]
mod provision;
#[cfg(any(target_os = "linux", feature = "test-harness"))]
mod tools;
mod version;

#[cfg(any(target_os = "linux", feature = "test-harness"))]
fn bad_arguments() -> ExitCode {
    ExitCode::from(2)
}
#[cfg(target_os = "linux")]
pub(crate) const MEMBER_SOCKET: &str = "/run/bee/home/member.sock";

use clap::{CommandFactory, Parser};

/// Bee 虚拟网络管理工具
#[derive(Parser)]
#[command(
    name = "bee",
    disable_help_subcommand = true,
    args_conflicts_with_subcommands = true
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
    /// 管理成员、运行节点和查看连接
    #[cfg(any(target_os = "linux", windows))]
    #[command(subcommand)]
    Member(member::Command),
    /// 运行访客或创建访客密钥
    #[cfg(target_os = "linux")]
    #[command(subcommand)]
    Guest(guest::Command),
    /// 创建网络、配置网络和签发成员包
    #[cfg(target_os = "linux")]
    Network(help::Arguments),
    /// 创建或查看身份
    #[cfg(any(target_os = "linux", windows))]
    #[command(subcommand)]
    Identity(identity::Command),
    /// 签发成员票据
    #[cfg(target_os = "linux")]
    Ticket(help::Arguments),
    /// 准备跨网互联材料
    #[cfg(target_os = "linux")]
    Peering(help::Arguments),
    /// 管理运行中的成员和网络治理
    #[cfg(target_os = "linux")]
    Admin(help::Arguments),
    /// 使用本地控制与实验工具
    #[cfg(any(target_os = "linux", feature = "test-harness"))]
    Tools(help::Arguments),
    Version(version::Version),
    #[cfg(target_os = "linux")]
    Doctor(doctor::Options),
}

pub(crate) fn run(args: &[String]) -> ExitCode {
    let cli =
        match Cli::try_parse_from(std::iter::once("bee").chain(args.iter().map(String::as_str))) {
            Ok(cli) => cli,
            Err(error) => {
                if error.use_stderr() {
                    let code = match args {
                        [group, ..] if group == "doctor" => "DOCTOR_BAD_ARGUMENTS",
                        [group, action, ..] if group == "member" && action == "bench" => {
                            if error.kind() == clap::error::ErrorKind::InvalidValue {
                                "BENCH_BAD_CHANNEL"
                            } else {
                                "BENCH_BAD_ARGUMENTS"
                            }
                        }
                        _ if error.kind() == clap::error::ErrorKind::InvalidSubcommand => {
                            "未知命令"
                        }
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
        None => match Cli::command().print_long_help() {
            Ok(()) => ExitCode::SUCCESS,
            Err(_) => ExitCode::FAILURE,
        },
        Some(Command::Version(options)) => version::run(options),
        #[cfg(target_os = "linux")]
        Some(Command::Doctor(options)) => doctor::run(options),
        #[cfg(target_os = "linux")]
        Some(Command::Guest(command)) => guest::run(command),
        #[cfg(any(target_os = "linux", windows))]
        Some(Command::Member(command)) => member::run(command),
        #[cfg(target_os = "linux")]
        Some(Command::Network(args)) => dispatch("network", &args.values),
        #[cfg(any(target_os = "linux", windows))]
        Some(Command::Identity(command)) => identity::run(command),
        #[cfg(target_os = "linux")]
        Some(Command::Ticket(args)) => dispatch("ticket", &args.values),
        #[cfg(target_os = "linux")]
        Some(Command::Peering(args)) => dispatch("peering", &args.values),
        #[cfg(target_os = "linux")]
        Some(Command::Admin(args)) => dispatch("admin", &args.values),
        #[cfg(any(target_os = "linux", feature = "test-harness"))]
        Some(Command::Tools(args)) => dispatch("tools", &args.values),
    }
}

#[cfg(any(target_os = "linux", feature = "test-harness"))]
fn dispatch(domain: &str, args: &[String]) -> ExitCode {
    let wants_help = args
        .iter()
        .any(|arg| matches!(arg.as_str(), "-h" | "--help"));
    let Some(command) = help::resolve(domain, args, wants_help) else {
        eprintln!("未知命令，请查看 bee --help。");
        return bad_arguments();
    };
    if wants_help {
        help::print(&command);
        return ExitCode::SUCCESS;
    }
    if !command.entry.children.is_empty() {
        eprintln!("缺少子命令，请查看 {} --help。", command.path());
        return bad_arguments();
    }
    let leaf = command.entry.name;
    match command.domain {
        #[cfg(target_os = "linux")]
        "network" if leaf == "create" => network::dispatch(command.tail),
        #[cfg(target_os = "linux")]
        "network" if matches!(leaf, "add" | "refresh") => {
            network::member::dispatch(leaf, command.tail)
        }
        #[cfg(target_os = "linux")]
        "network" | "ticket" => provision::dispatch(leaf, command.tail),
        #[cfg(target_os = "linux")]
        "peering" => peering::dispatch(leaf, command.tail),
        #[cfg(target_os = "linux")]
        "admin" => admin::dispatch(args),
        #[cfg(any(target_os = "linux", feature = "test-harness"))]
        "tools" => tools::dispatch(leaf, command.tail),
        #[cfg(windows)]
        _ => {
            eprintln!("COMMAND_UNSUPPORTED_ON_WINDOWS");
            ExitCode::from(2)
        }
        #[cfg(not(windows))]
        _ => unreachable!("leaf without a command domain"),
    }
}

#[cfg(any(target_os = "linux", windows))]
fn result(error_prefix: &str, result: bee_core::Result<()>) -> ExitCode {
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("{error_prefix}: {error}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(any(target_os = "linux", windows))]
fn json_result(error_prefix: &str, result: bee_core::Result<serde_json::Value>) -> ExitCode {
    use std::io::Write;
    match result {
        Ok(value) => match writeln!(std::io::stdout().lock(), "{value}") {
            Ok(()) => ExitCode::SUCCESS,
            Err(_) => ExitCode::FAILURE,
        },
        Err(error) => {
            eprintln!("{error_prefix}: {error}");
            ExitCode::FAILURE
        }
    }
}
