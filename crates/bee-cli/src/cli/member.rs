use super::{MEMBER_SOCKET, admin, bad_arguments, json_result, result, tools};
use crate::{bench_cli, inspect, onboarding};
use bee_core::Error;
use bee_node::service::runtime;
use std::{path::Path, process::ExitCode};

pub(super) fn dispatch(command: &str, args: &[String]) -> ExitCode {
    match command {
        "run" => run(args),
        "supervise" => super::supervise::run(args),
        "status" => admin::read_status(admin::Status::Node, args),
        "connectivity" => admin::read_status(admin::Status::Connectivity, args),
        "stop" => match inspect_options(args, false) {
            Some((socket, _)) => tools::control(socket, r#"{"op":"stop"}"#),
            None => bad_arguments(),
        },
        "show" | "stats" => show_stats(command == "stats", args),
        "bench" => match bench_cli::run(args) {
            Ok(()) => ExitCode::SUCCESS,
            Err(failure) => {
                eprintln!("BENCH_FAILED: {failure}");
                ExitCode::from(failure.exit_code())
            }
        },
        "init" | "join" | "discovery" => {
            let result = match (command, args) {
                ("init", [profile, directory]) => {
                    onboarding::init(Path::new(profile), Path::new(directory))
                }
                ("join", _) => onboarding::join_arguments(args),
                ("discovery", _) => onboarding::discovery_arguments(args),
                _ => Err(Error::Invalid("BAD_ONBOARDING_ARGUMENTS")),
            };
            json_result("ONBOARDING_FAILED", result)
        }
        "host-config" => json_result("PROVISION_FAILED", bee_node::hostconfig::run(args)),
        "begin" | "issue" => {
            let [config] = args else {
                return bad_arguments();
            };
            match bee_node::rejoin::cli::run(Path::new(config), command == "issue") {
                Ok(()) => ExitCode::SUCCESS,
                Err(_) => ExitCode::FAILURE,
            }
        }
        _ => unreachable!("unknown member action"),
    }
}

#[derive(Clone, Copy)]
enum Mode {
    Once,
    Daemon,
    Host,
}

impl Mode {
    fn bad_arguments(self) -> ExitCode {
        match self {
            Self::Once => {
                eprintln!("MEMBER_BAD_ARGUMENTS");
                bad_arguments()
            }
            Self::Daemon => {
                eprintln!("MEMBER_DAEMON_BAD_ARGUMENTS");
                ExitCode::FAILURE
            }
            Self::Host => result(
                "MEMBER_HOST_FAILED",
                Err(Error::Invalid("HOST_BAD_ARGUMENTS")),
            ),
        }
    }
}

fn run(mut args: &[String]) -> ExitCode {
    let mut mode = None;
    let mut policy = None;
    let config = loop {
        match args {
            [flag, value, rest @ ..] if flag == "--mode" && mode.is_none() => {
                mode = Some(match value.as_str() {
                    "once" => Mode::Once,
                    "daemon" => Mode::Daemon,
                    "host" => Mode::Host,
                    _ => {
                        eprintln!("--mode requires once, daemon, or host");
                        return bad_arguments();
                    }
                });
                args = rest;
            }
            [flag, ..] if flag == "--mode" => {
                eprintln!("--mode requires one of once, daemon, or host");
                return bad_arguments();
            }
            [flag, value, rest @ ..]
                if flag == "--policy" && policy.is_none() && !value.starts_with("--") =>
            {
                policy = Some(Path::new(value));
                args = rest;
            }
            [config] if !config.starts_with("--") => break Path::new(config),
            _ => return mode.unwrap_or(Mode::Daemon).bad_arguments(),
        }
    };
    match mode.unwrap_or(Mode::Daemon) {
        Mode::Once => result(
            "MEMBER_FAILED",
            match policy {
                Some(policy) => runtime::run_native(config, policy),
                None => runtime::run(config),
            },
        ),
        Mode::Daemon => result("MEMBER_DAEMON_FAILED", runtime::run_daemon(config, policy)),
        Mode::Host => result("MEMBER_HOST_FAILED", runtime::run_host(config, policy)),
    }
}

fn inspect_options(mut args: &[String], allow_json: bool) -> Option<(&Path, bool)> {
    let mut socket = None;
    let mut json = false;
    loop {
        match args {
            [flag, value, rest @ ..]
                if flag == "--socket" && socket.is_none() && !value.starts_with("--") =>
            {
                socket = Some(Path::new(value));
                args = rest;
            }
            [flag, rest @ ..] if flag == "--json" && allow_json && !json => {
                json = true;
                args = rest;
            }
            [] => return Some((socket.unwrap_or_else(|| Path::new(MEMBER_SOCKET)), json)),
            _ => return None,
        }
    }
}

fn show_stats(stats: bool, args: &[String]) -> ExitCode {
    let Some((socket, json)) = inspect_options(args, stats) else {
        eprintln!("SHOW_STATS_BAD_ARGUMENTS");
        return bad_arguments();
    };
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
