use super::{MEMBER_SOCKET, admin, bad_arguments, json_result, result, tools};
use crate::{bench_cli, inspect, onboarding};
use bee_core::Error;
use bee_node::service::runtime::{self, Mode};
use std::{io::IsTerminal, path::Path, process::ExitCode};

pub(super) fn dispatch(command: &str, args: &[String]) -> ExitCode {
    match command {
        "run" => run(args),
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
            let hint = match &result {
                Err(Error::Invalid(code))
                    if command == "join" && std::io::stderr().is_terminal() =>
                {
                    join_hint(code, args.first().is_some_and(|arg| arg == "--package"))
                }
                _ => None,
            };
            let status = json_result("ONBOARDING_FAILED", result);
            if let Some(hint) = hint {
                eprintln!("Hint: {hint}");
            }
            status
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

fn run(mut args: &[String]) -> ExitCode {
    let mut mode = None;
    let mut policy = None;
    let config = loop {
        match args {
            [flag, value, rest @ ..] if flag == "--mode" && mode.is_none() => {
                mode = Some(match value.as_str() {
                    "host" => Mode::Host,
                    "userspace" => Mode::Userspace,
                    _ => {
                        eprintln!("--mode requires host or userspace");
                        return bad_arguments();
                    }
                });
                args = rest;
            }
            [flag, ..] if flag == "--mode" => {
                eprintln!("--mode requires a single host or userspace value");
                return bad_arguments();
            }
            [flag, value, rest @ ..]
                if flag == "--policy" && policy.is_none() && !value.starts_with("--") =>
            {
                policy = Some(Path::new(value));
                args = rest;
            }
            [config] if !config.starts_with("--") => break Path::new(config),
            _ => {
                eprintln!("MEMBER_BAD_ARGUMENTS");
                return bad_arguments();
            }
        }
    };
    let config = if config.is_dir() {
        onboarding::checked_directory(config).map(|directory| directory.join("member.toml"))
    } else {
        Ok(config.to_owned())
    };
    result(
        "MEMBER_FAILED",
        config.and_then(|path| runtime::run(&path, policy, mode.unwrap_or_default())),
    )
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

fn join_hint(code: &str, package: bool) -> Option<&'static str> {
    Some(match code {
        "BAD_ONBOARDING_ARGUMENTS" => {
            "Run 'bee member join --help'. Start with --package or --ticket and put the state directory last."
        }
        "BAD_ONBOARDING_PATH" => {
            "Use absolute paths for the state directory and input and output files."
        }
        "UNSAFE_STATE_DIRECTORY" => {
            "Check the directory with 'ls -ld'. It must be a real directory owned by the current user with mode 0700."
        }
        "JOIN_BIND_ADDRESS" => {
            "Use up to four distinct --bind IP:PORT or --bind IFACE:PORT entries allowed by the network scope."
        }
        "JOIN_BOOTSTRAP_ADDRESS" if package => {
            "Use a distinct unicast IP:PORT for each --bootstrap TICKET IP:PORT. Use brackets for IPv6."
        }
        "JOIN_BOOTSTRAP_ADDRESS" => {
            "Set --bootstrap HOST:PORT to an endpoint allowed by the network profile."
        }
        "JOIN_BOOTSTRAP_IDENTITY_MISMATCH" => {
            "Check the bootstrap ticket against the public key and authority in the network profile."
        }
        "JOIN_DISCOVERY_REQUIRED" => {
            "Check discovery.secret and discovery.seeds for this network and device. See 'bee member discovery --help'."
        }
        "JOIN_BOOTSTRAP_LIMIT" => {
            "Use up to four bootstrap ticket paths and up to four endpoints per ticket."
        }
        "SELF_ENDPOINT_HINT" | "SELF_BOOTSTRAP_TICKET" => {
            "Use another member's ticket and endpoint for --bootstrap."
        }
        "JOIN_CONTROL_SOCKET" if package => {
            "Check that member.sock is unused and the path is short enough, or omit --local-socket to use the service socket."
        }
        "JOIN_CONFIG_EXISTS" if package => {
            "Check for an existing config, member.tckt or state directory. Keep existing state and verify the device path before retrying."
        }
        "JOIN_CONFIG_EXISTS" => {
            "Check the config and its .previous file. See 'bee member join --help' before using --replace-config."
        }
        "JOIN_IDENTITY_REQUIRED" => {
            "Select the state directory containing the original identity file for this device."
        }
        "JOIN_CERTIFICATE_REQUIRED" | "JOIN_CERTIFICATE_MISMATCH" if package => {
            "Use an intact package with matching invite.tckt and member.tckt. Ask the administrator to run 'bee network member refresh' if needed."
        }
        "JOIN_TICKET_MISMATCH" => {
            "Check the network and device public key. Ask the administrator for a valid ticket for this device if the ticket was revoked or issued for another identity."
        }
        _ => return None,
    })
}
