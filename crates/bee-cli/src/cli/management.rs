//! 管理和跨网命令共用的 Clap 选项。业务处理只接收已匹配的子命令。
use clap::{Arg, ArgAction, ArgMatches, Command, FromArgMatches, Subcommand};
use std::process::ExitCode;

pub(super) enum Management {
    #[cfg(target_os = "linux")]
    Admin(ArgMatches),
    Peering(ArgMatches),
}

impl Subcommand for Management {
    fn augment_subcommands(command: Command) -> Command {
        let command = command.subcommand(super::peering::command());
        #[cfg(target_os = "linux")]
        let command = command.subcommand(super::admin::commands::command());
        command
    }
    fn augment_subcommands_for_update(command: Command) -> Command {
        Self::augment_subcommands(command)
    }
    fn has_subcommand(name: &str) -> bool {
        name == "peering" || (cfg!(target_os = "linux") && name == "admin")
    }
}

impl FromArgMatches for Management {
    fn from_arg_matches(matches: &ArgMatches) -> clap::error::Result<Self> {
        Self::from_arg_matches_mut(&mut matches.clone())
    }
    fn from_arg_matches_mut(matches: &mut ArgMatches) -> clap::error::Result<Self> {
        match matches.remove_subcommand() {
            #[cfg(target_os = "linux")]
            Some((name, args)) if name == "admin" => Ok(Self::Admin(args)),
            Some((name, args)) if name == "peering" => Ok(Self::Peering(args)),
            _ => Err(clap::Error::raw(
                clap::error::ErrorKind::MissingSubcommand,
                "缺少管理命令",
            )),
        }
    }
    fn update_from_arg_matches(&mut self, matches: &ArgMatches) -> clap::error::Result<()> {
        *self = Self::from_arg_matches(matches)?;
        Ok(())
    }
}

impl Management {
    pub(super) fn run(self) -> ExitCode {
        match self {
            #[cfg(target_os = "linux")]
            Self::Admin(args) => super::admin::dispatch(&args),
            Self::Peering(args) => super::peering::dispatch(&args),
        }
    }
}

pub(super) fn option(name: &'static str, value: &'static str) -> Arg {
    Arg::new(name)
        .long(name.trim_start_matches('-'))
        .value_name(value)
        .value_parser(clap::builder::NonEmptyStringValueParser::new())
}
pub(super) fn required(name: &'static str, value: &'static str) -> Arg {
    option(name, value).required(true)
}
pub(super) fn flag(name: &'static str) -> Arg {
    Arg::new(name)
        .long(name.trim_start_matches('-'))
        .action(ArgAction::SetTrue)
}
#[cfg(target_os = "linux")]
pub(super) fn signed(command: Command) -> Command {
    command.args([
        required("--signer", "FILE").help("治理签名身份，须与指定的 --admin-key 匹配"),
        option("--proof", "OP_ID").help("委托签名者的授权操作 ID"),
        flag("--wait").help("等待操作提交"),
        flag("--wait-materialized").help("等待操作提交并在本机生效"),
        option("--timeout", "MS").help("等待上限，最多 30000 毫秒"),
    ])
}

#[cfg(target_os = "linux")]
pub(super) fn connection(command: Command) -> Command {
    command.args([
        option("--instance", "NAME")
            .help("已启用的本机实例名")
            .conflicts_with("--socket")
            .global(true),
        option("--socket", "PATH").help("本地控制入口").global(true),
        option("--admin-key", "FILE").help("本地管理认证身份").global(true),
        flag("--json").help("输出 JSON").global(true),
    ])
}
