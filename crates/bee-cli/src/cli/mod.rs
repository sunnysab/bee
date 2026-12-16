use std::process::ExitCode;

#[cfg(target_os = "linux")]
mod admin;
#[cfg(target_os = "linux")]
mod doctor;
#[cfg(target_os = "linux")]
mod guest;
mod help;
#[cfg(target_os = "linux")]
mod member;
#[cfg(windows)]
#[path = "member_windows.rs"]
mod member;
#[cfg(target_os = "linux")]
mod network;
#[cfg(target_os = "linux")]
mod peering;
#[cfg(target_os = "linux")]
mod provision;
#[cfg(any(target_os = "linux", feature = "test-harness"))]
mod tools;
mod version;

fn bad_arguments() -> ExitCode {
    ExitCode::from(2)
}
#[cfg(target_os = "linux")]
pub(crate) const MEMBER_SOCKET: &str = "/run/bee/home/member.sock";

pub(crate) fn run(args: &[String]) -> ExitCode {
    if matches!(args, [version] if version == "--version" || version == "-V")
        || args.first().is_some_and(|cmd| cmd == "version")
    {
        return version::run(args);
    }

    #[cfg(target_os = "linux")]
    if let Some((command, tail)) = args.split_first()
        && command == "doctor"
    {
        return doctor::run(tail);
    }

    let wants_help = args
        .iter()
        .any(|arg| matches!(arg.as_str(), "-h" | "--help"));
    let Some(command) = help::resolve(args, wants_help) else {
        eprintln!("Unknown command. See 'bee --help'.");
        return bad_arguments();
    };
    if wants_help || args.is_empty() {
        help::print(&command);
        #[cfg(target_os = "linux")]
        if command.domain.is_empty() {
            println!(
                "\nAdditional command:\n  doctor           Check the running member and its configuration"
            );
        }
        return ExitCode::SUCCESS;
    }
    if !command.entry.children.is_empty() {
        eprintln!("Missing subcommand. See '{} --help'.", command.path());
        return bad_arguments();
    }
    let leaf = command.entry.name;
    match command.domain {
        #[cfg(any(target_os = "linux", windows))]
        "member" => member::dispatch(leaf, command.tail),
        #[cfg(target_os = "linux")]
        "guest" => guest::dispatch(leaf, command.tail),
        #[cfg(target_os = "linux")]
        "network" if leaf == "create" => network::dispatch(command.tail),
        #[cfg(target_os = "linux")]
        "network" if matches!(leaf, "add" | "refresh") => {
            network::member::dispatch(leaf, command.tail)
        }
        #[cfg(windows)]
        "identity" => member::identity(leaf, command.tail),
        #[cfg(target_os = "linux")]
        "identity" | "network" | "ticket" => provision::dispatch(leaf, command.tail),
        #[cfg(target_os = "linux")]
        "peering" => peering::dispatch(leaf, command.tail),
        #[cfg(target_os = "linux")]
        "admin" => admin::dispatch(&args[1..]),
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
