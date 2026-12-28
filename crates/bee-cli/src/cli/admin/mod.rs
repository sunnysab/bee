//! 在本地管理请求发出前解析业务字段。
mod access;
mod client;
pub(super) mod commands;
mod declaration;
mod directory;
mod display;
#[cfg(target_os = "linux")]
mod epoch;
mod governance;
mod local;
mod operations;
pub(super) mod peering;
mod peering_policy;
mod policy;

use self::client::Client;
use super::error::CliError;
use std::{io::Read, path::Path, process::ExitCode};

const BAD: &str = "MANAGEMENT_BAD_ARGUMENTS";
const TIMEOUT: u32 = 30_000;
type Result<T, E = CliError> = std::result::Result<T, E>;

/// 管理命令统一的参数错误出口。
fn bad() -> CliError {
    CliError::bad_arguments(BAD)
}

fn read_bounded(path: &Path, limit: usize) -> Result<Vec<u8>> {
    let (file, _) = match bee_local_config::open_readonly(path) {
        Ok(file) => file,
        Err(bee_local_config::ConfigError::Invalid(_)) => return Err(bad()),
        Err(bee_local_config::ConfigError::Io(source)) => return Err(CliError::Io { source }),
    };
    read_limited(file, limit)
}

fn read_limited(mut file: std::fs::File, limit: usize) -> Result<Vec<u8>> {
    if !file.metadata()?.is_file() {
        return Err(bad());
    }
    let mut bytes = Vec::new();
    Read::by_ref(&mut file).take(limit as u64 + 1).read_to_end(&mut bytes)?;
    if bytes.len() > limit {
        return Err(CliError::bad_arguments("MANAGEMENT_INPUT_TOO_LARGE"));
    }
    Ok(bytes)
}

pub(super) fn dispatch(matches: &clap::ArgMatches) -> ExitCode {
    use clap::FromArgMatches;
    let result = commands::Admin::from_arg_matches(matches)
        .map_err(anyhow::Error::from)
        .and_then(commands::Admin::run);
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => super::error::report_anyhow(&error),
    }
}
