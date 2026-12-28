//! 管理和跨网命令共用的 Clap 选项。业务处理只接收已匹配的子命令。
use clap::{ArgMatches, Command, FromArgMatches, Subcommand};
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
