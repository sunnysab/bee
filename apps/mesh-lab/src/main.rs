use mesh_lab::experiment::{SCENARIOS, run};
use serde_json::json;
use std::{
    process::Command,
    time::{SystemTime, UNIX_EPOCH},
};

#[cfg(target_os = "linux")]
mod provision;

const HELP: &str = "Bee Mesh

Usage:
  mesh-lab member <config>
  mesh-lab member-native <config> <permit>
  mesh-lab member-daemon <config>
  mesh-lab member-daemon-native <config> <permit>
  mesh-lab member-host <host-config>
  mesh-lab member-host-native <host-config> <permit>
  mesh-lab control <socket> <command-json>
  mesh-lab guest <config>
  mesh-lab guest-native <config> <permit>
  mesh-lab guest-key <network-id> <path>
  mesh-lab identity-create <path>
  mesh-lab identity-show <path>
  mesh-lab ticket-issue <config>
  mesh-lab member-rejoin <config>
  mesh-lab member-rejoin-issue <config>
  mesh-lab fixture <directory> <count>
  mesh-lab [--json] <scenario>
  mesh-lab --help

Members and guests:
  member                 Run a member with the supplied configuration
  member-native          Run a member with an explicit host permit
  member-daemon          Run until a local stop command or SIGINT/SIGTERM
  member-daemon-native   Run until stopped or the explicit host permit retires
  member-host            Run with an explicit administrator-owned host TUN policy
  member-host-native     Run a host member with an explicit native permit
  control                Submit one command to a local member daemon
  guest                  Run a guest with the supplied configuration
  guest-native           Run a guest with an explicit host permit
  guest-key              Create a new guest identity for a network
  identity-create        Create a local identity without sharing its private key
  identity-show          Show an identity's public key and identifiers
  ticket-issue           Issue a membership ticket for a device's public key
  member-rejoin          Request a fresh identity for a managed member
  member-rejoin-issue    Authorize a managed member's rejoin request

Experiments:
  fixture                Create fresh local test identities (2 to 4 nodes)
  all                    Run all loopback scenarios
  direct relay multihop dualstack rekey failover faults hopauth hop_rekey

Configuration and operating instructions: docs/operations.md
";

#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

fn command_output(program: &str, args: &[&str]) -> Option<String> {
    let output = Command::new(program).args(args).output().ok()?;
    output
        .status
        .success()
        .then(|| String::from_utf8_lossy(&output.stdout).trim().to_string())
}

fn main() -> std::process::ExitCode {
    let mut args: Vec<_> = std::env::args().skip(1).collect();
    if matches!(args.as_slice(), [arg] if matches!(arg.as_str(), "--help" | "-h" | "help")) {
        print!("{HELP}");
        return std::process::ExitCode::SUCCESS;
    }
    #[cfg(target_os = "linux")]
    if matches!(
        args.first().map(String::as_str),
        Some("member-host" | "member-host-native" | "__member-host-child")
    ) {
        use std::path::Path;
        let result = match args.as_slice() {
            [mode, config] if mode == "member-host" => {
                mesh_lab::service::runtime::run_host(Path::new(config), None)
            }
            [mode, config, permit] if mode == "member-host-native" => {
                mesh_lab::service::runtime::run_host(Path::new(config), Some(Path::new(permit)))
            }
            [mode, fd, config, rest @ ..] if mode == "__member-host-child" && rest.len() <= 1 => {
                match fd.parse::<i32>() {
                    Ok(fd) if fd >= 3 => {
                        // SAFETY: this fresh process transfers the inherited CLI descriptor;
                        // the child entry validates its private root-parent socket before use.
                        unsafe {
                            mesh_lab::service::runtime::run_host_internal(
                                fd,
                                Path::new(config),
                                rest.first().map(Path::new),
                            )
                        }
                    }
                    _ => Err(mesh_core::Error::Invalid("HOST_BAD_ARGUMENTS")),
                }
            }
            _ => Err(mesh_core::Error::Invalid("HOST_BAD_ARGUMENTS")),
        };
        return match result {
            Ok(()) => std::process::ExitCode::SUCCESS,
            Err(error) => {
                eprintln!("MEMBER_HOST_FAILED: {error}");
                std::process::ExitCode::FAILURE
            }
        };
    }
    let structured = args.first().is_some_and(|arg| arg == "--json");
    if structured {
        args.remove(0);
    }
    #[cfg(target_os = "linux")]
    if let [mode, socket, command] = args.as_slice()
        && mode == "control"
    {
        use std::io::Write;
        // 退出码区分明确拒绝、结果未知与本地失败，调用方不会重放可能已提交的变更。
        return match mesh_lab::service::runtime::control(std::path::Path::new(socket), command) {
            Ok(value) => {
                let rejected =
                    value.get("event").and_then(|event| event.as_str()) == Some("command_error");
                match writeln!(std::io::stdout().lock(), "{value}") {
                    Ok(()) => std::process::ExitCode::from(if rejected { 3 } else { 0 }),
                    // 结果已拿到但没能交付：只报告标识和 IO 原因，结果本身不能另存到 stderr。
                    Err(error) => {
                        eprintln!("CONTROL_RESULT_UNDELIVERED: {error}");
                        std::process::ExitCode::from(4)
                    }
                }
            }
            Err(error) => {
                eprintln!("CONTROL_FAILED: {error}");
                if matches!(error, mesh_core::Error::Invalid("CONTROL_RESULT_UNKNOWN")) {
                    std::process::ExitCode::from(4)
                } else {
                    std::process::ExitCode::FAILURE
                }
            }
        };
    }
    #[cfg(target_os = "linux")]
    if matches!(
        args.first().map(String::as_str),
        Some("member-daemon" | "member-daemon-native")
    ) {
        let entry = match args.as_slice() {
            [mode, config] if mode == "member-daemon" => Some((config, None)),
            [mode, config, permit] if mode == "member-daemon-native" => {
                Some((config, Some(permit)))
            }
            _ => None,
        };
        return match entry {
            Some((config, permit)) => match mesh_lab::service::runtime::run_daemon(
                std::path::Path::new(config),
                permit.map(std::path::Path::new),
            ) {
                Ok(()) => std::process::ExitCode::SUCCESS,
                Err(error) => {
                    eprintln!("MEMBER_DAEMON_FAILED: {error}");
                    std::process::ExitCode::FAILURE
                }
            },
            None => {
                eprintln!("MEMBER_DAEMON_BAD_ARGUMENTS");
                std::process::ExitCode::FAILURE
            }
        };
    }
    #[cfg(target_os = "linux")]
    if let [mode, path] = args.as_slice()
        && matches!(
            mode.as_str(),
            "identity-create" | "identity-show" | "ticket-issue"
        )
    {
        return match provision::run(mode, std::path::Path::new(path)) {
            Ok(value) => {
                use std::io::Write;
                match writeln!(std::io::stdout().lock(), "{value}") {
                    Ok(()) => std::process::ExitCode::SUCCESS,
                    Err(_) => std::process::ExitCode::FAILURE,
                }
            }
            Err(error) => {
                eprintln!("PROVISION_FAILED: {error}");
                std::process::ExitCode::FAILURE
            }
        };
    }
    #[cfg(target_os = "linux")]
    if let [mode, config] = args.as_slice()
        && matches!(mode.as_str(), "member-rejoin" | "member-rejoin-issue")
    {
        return match mesh_lab::rejoin::cli::run(
            std::path::Path::new(config),
            mode == "member-rejoin-issue",
        ) {
            Ok(()) => std::process::ExitCode::SUCCESS,
            Err(_) => std::process::ExitCode::FAILURE,
        };
    }
    #[cfg(target_os = "linux")]
    if let [mode, directory, count] = args.as_slice()
        && mode == "fixture"
    {
        return match count.parse::<usize>().ok().and_then(|count| {
            mesh_lab::service::fixture::create(std::path::Path::new(directory), count).ok()
        }) {
            Some(()) => std::process::ExitCode::SUCCESS,
            None => {
                eprintln!("FIXTURE_FAILED");
                std::process::ExitCode::FAILURE
            }
        };
    }
    #[cfg(target_os = "linux")]
    if let [mode, config] = args.as_slice()
        && mode == "member"
    {
        return match mesh_lab::service::runtime::run(std::path::Path::new(config)) {
            Ok(()) => std::process::ExitCode::SUCCESS,
            Err(error) => {
                eprintln!("MEMBER_FAILED: {error}");
                std::process::ExitCode::FAILURE
            }
        };
    }
    #[cfg(target_os = "linux")]
    if let [mode, config, permit] = args.as_slice()
        && mode == "member-native"
    {
        return match mesh_lab::service::runtime::run_native(
            std::path::Path::new(config),
            std::path::Path::new(permit),
        ) {
            Ok(()) => std::process::ExitCode::SUCCESS,
            Err(error) => {
                eprintln!("MEMBER_NATIVE_FAILED: {error}");
                std::process::ExitCode::FAILURE
            }
        };
    }
    #[cfg(target_os = "linux")]
    if let [mode, config] = args.as_slice()
        && mode == "guest"
    {
        return match mesh_lab::service::run_guest(std::path::Path::new(config)) {
            Ok(()) => std::process::ExitCode::SUCCESS,
            Err(error) => {
                eprintln!("GUEST_FAILED: {error}");
                std::process::ExitCode::FAILURE
            }
        };
    }
    #[cfg(target_os = "linux")]
    if let [mode, config, permit] = args.as_slice()
        && mode == "guest-native"
    {
        return match mesh_lab::service::run_native_guest(
            std::path::Path::new(config),
            std::path::Path::new(permit),
        ) {
            Ok(()) => std::process::ExitCode::SUCCESS,
            Err(error) => {
                eprintln!("GUEST_NATIVE_FAILED: {error}");
                std::process::ExitCode::FAILURE
            }
        };
    }
    #[cfg(target_os = "linux")]
    if let [mode, network, path] = args.as_slice()
        && mode == "guest-key"
    {
        return match mesh_lab::service::create_guest_key(network, std::path::Path::new(path)) {
            Ok(()) => std::process::ExitCode::SUCCESS,
            Err(error) => {
                eprintln!("GUEST_KEY_FAILED: {error}");
                std::process::ExitCode::FAILURE
            }
        };
    }
    let name = match args.as_slice() {
        [] => "all",
        [name] => name.as_str(),
        _ => "help",
    };
    if name != "all" && !SCENARIOS.contains(&name) {
        eprint!("{HELP}");
        return std::process::ExitCode::from(2);
    }
    let scenarios: Vec<_> = if name == "all" {
        SCENARIOS.to_vec()
    } else {
        vec![name]
    };
    let timestamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock before Unix epoch");
    let run_id = format!("{}-{}", timestamp.as_nanos(), std::process::id());
    let context = json!({
        "run_id": run_id,
        "timestamp_utc": timestamp.as_secs(),
        "timestamp_format": "unix_seconds_utc",
        "commit": command_output("git", &["-C", env!("CARGO_MANIFEST_DIR"), "rev-parse", "HEAD"]),
        "source_dirty": command_output("git", &["-C", env!("CARGO_MANIFEST_DIR"), "status", "--porcelain", "--untracked-files=no"]).map(|status| !status.is_empty()),
        "rustc_version": env!("MESH_RUSTC_VERSION"),
        "controlled_public_relay_test_allowed": mesh_lab::CONTROLLED_PUBLIC_RELAY_TEST_ALLOWED,
        "public_deployment_allowed": mesh_lab::PUBLIC_DEPLOYMENT_ALLOWED,
        "os_kernel": command_output("uname", &["-sr"]),
    });
    let mut passed = true;
    for scenario in scenarios {
        let report = run(scenario);
        passed &= report.passed;
        if structured {
            let mut evidence = report.evidence;
            evidence
                .as_object_mut()
                .expect("report object")
                .extend(context.as_object().expect("context object").clone());
            println!("{evidence}");
            for line in report.lines {
                eprintln!("{line}");
            }
        } else {
            for line in report.lines {
                println!("{line}");
            }
        }
    }
    eprintln!(
        "仅验证本机 loopback 通信，不测试 NAT 穿越或 TUN。controlled_public_relay_test_allowed=false public_deployment_allowed=false。"
    );
    if passed {
        std::process::ExitCode::SUCCESS
    } else {
        std::process::ExitCode::FAILURE
    }
}
