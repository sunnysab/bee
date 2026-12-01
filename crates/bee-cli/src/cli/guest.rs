use super::{bad_arguments, result};
use bee_node::service;
use std::{path::Path, process::ExitCode};

pub(super) fn dispatch(command: &str, args: &[String]) -> ExitCode {
    match (command, args) {
        ("run", [config]) if !config.starts_with("--") => {
            result("GUEST_FAILED", service::run_guest(Path::new(config)))
        }
        ("run", [flag, policy, config])
            if flag == "--policy" && !policy.starts_with("--") && !config.starts_with("--") =>
        {
            result(
                "GUEST_FAILED",
                service::run_native_guest(Path::new(config), Path::new(policy)),
            )
        }
        ("key-create", [network, path]) => result(
            "GUEST_KEY_FAILED",
            service::create_guest_key(network, Path::new(path)),
        ),
        ("run", _) => {
            eprintln!("GUEST_BAD_ARGUMENTS");
            bad_arguments()
        }
        _ => bad_arguments(),
    }
}
