use mesh_lab::experiment::{SCENARIOS, run};
use serde_json::json;
use std::{
    process::Command,
    time::{SystemTime, UNIX_EPOCH},
};

// `nat_stun`, `nat_peer` and `nat_relay` are binary-only real-network entries: none is a
// `SCENARIOS` loopback scenario, and the latter two are one role of an externally held group.
mod dual;
mod failover;
mod hidden;
mod peer;
mod probe;
mod relay;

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
    let structured = args.first().is_some_and(|arg| arg == "--json");
    if structured {
        args.remove(0);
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
                eprintln!("M6_FIXTURE_FAILED");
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
                eprintln!("M6_MEMBER_FAILED: {error}");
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
                eprintln!("M6_MEMBER_NATIVE_FAILED: {error}");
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
                eprintln!("M6_GUEST_FAILED: {error}");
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
                eprintln!("M6_GUEST_NATIVE_FAILED: {error}");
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
                eprintln!("M6_GUEST_KEY_FAILED: {error}");
                std::process::ExitCode::FAILURE
            }
        };
    }
    let name = match args.as_slice() {
        [] => "all",
        [name] => name.as_str(),
        _ => "help",
    };
    // Independent mode, branched before the loopback scenario table: it measures four same-socket
    // STUN observations in one real Node socket and stays out of `all`.
    #[cfg(target_os = "linux")]
    if name == "l3" {
        return match mesh_lab::l3::run() {
            Ok(()) => std::process::ExitCode::SUCCESS,
            Err(error) => {
                eprintln!("L3_FAILED: {error}");
                std::process::ExitCode::FAILURE
            }
        };
    }
    if name == "nat_stun" {
        let probe = probe::run();
        println!("{}", probe.line());
        return probe.exit_code();
    }
    // One half of the controlled single-NAT pair; the harness owns the other half, the stdin
    // config and the deadline wrapper.
    if name == "nat_peer" {
        let pair = peer::run();
        println!("{}", pair.line());
        return std::process::ExitCode::from(pair.exit_code());
    }
    // One role of the controlled four-NAT failover cell; never part of the loopback suite.
    if name == "nat_failover" {
        let actor = failover::run();
        println!("{}", actor.line());
        return std::process::ExitCode::from(actor.exit_code());
    }
    if name == "nat_dual" {
        let actor = dual::run();
        println!("{}", actor.line());
        return std::process::ExitCode::from(actor.exit_code());
    }
    if name == "nat_hidden" {
        let cell = hidden::run();
        println!("{}", cell.line());
        return std::process::ExitCode::from(cell.exit_code());
    }
    if name == "nat_relay" {
        let cell = relay::run();
        println!("{}", cell.line());
        return std::process::ExitCode::from(cell.exit_code());
    }
    if name != "all" && !SCENARIOS.contains(&name) {
        eprintln!(
            "usage: mesh-lab [--json] [all|nat_stun|nat_peer|nat_relay|nat_hidden|nat_dual|nat_failover|{}]",
            SCENARIOS.join("|")
        );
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
        "safety_level": "G_S0_INITIAL",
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
        "Controlled loopback evidence only; the safety scope this run may claim is the one recorded in the source-bound gate artifacts, not in this banner. controlled_public_relay_test_allowed=false public_deployment_allowed=false. NAT traversal, TUN and independent security certification remain unavailable."
    );
    if passed {
        std::process::ExitCode::SUCCESS
    } else {
        std::process::ExitCode::FAILURE
    }
}
