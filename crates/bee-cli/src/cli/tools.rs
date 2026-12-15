use super::bad_arguments;
#[cfg(feature = "test-harness")]
use crate::{build_commit, build_dirty};
#[cfg(feature = "test-harness")]
use bee_node::experiment::{SCENARIOS, run, run_structured};
#[cfg(feature = "test-harness")]
use serde_json::json;
use std::process::ExitCode;
#[cfg(target_os = "linux")]
use std::{io::Write, path::Path};
#[cfg(feature = "test-harness")]
use std::{
    process::Command,
    time::{SystemTime, UNIX_EPOCH},
};

pub(super) fn dispatch(command: &str, args: &[String]) -> ExitCode {
    // Also used on non-Linux lab builds, where only scenario is available.
    match (command, args) {
        #[cfg(target_os = "linux")]
        ("control", [socket, command]) => control(Path::new(socket), command),
        #[cfg(all(target_os = "linux", feature = "test-harness"))]
        ("fixture", [directory, count]) => {
            match count.parse::<usize>().ok().and_then(|count| {
                bee_node::service::fixture::create(Path::new(directory), count).ok()
            }) {
                Some(()) => ExitCode::SUCCESS,
                None => {
                    eprintln!("FIXTURE_FAILED");
                    ExitCode::FAILURE
                }
            }
        }
        #[cfg(feature = "test-harness")]
        ("scenario", args) => {
            let (name, structured) = match args {
                [name] => (name.as_str(), false),
                [flag, name] | [name, flag] if flag == "--json" => (name.as_str(), true),
                _ => return bad_arguments(),
            };
            if name == "all" || SCENARIOS.contains(&name) {
                run_scenarios(name, structured)
            } else {
                eprintln!("Unknown scenario. See 'bee tools scenario --help'.");
                bad_arguments()
            }
        }
        _ => bad_arguments(),
    }
}

#[cfg(target_os = "linux")]
pub(super) fn control(socket: &Path, command: &str) -> ExitCode {
    // Distinguish an explicit rejection from an unknown result so callers do not retry a
    // command that may already have taken effect.
    match bee_node::service::runtime::control(socket, command) {
        Ok(value) => {
            let rejected = value["event"] == "command_error";
            match writeln!(std::io::stdout().lock(), "{value}") {
                Ok(()) => ExitCode::from(if rejected { 3 } else { 0 }),
                Err(error) => {
                    eprintln!("CONTROL_RESULT_UNDELIVERED: {error}");
                    ExitCode::from(4)
                }
            }
        }
        Err(error) => {
            eprintln!("CONTROL_FAILED: {error}");
            if matches!(error, bee_core::Error::Invalid("CONTROL_RESULT_UNKNOWN")) {
                ExitCode::from(4)
            } else {
                ExitCode::FAILURE
            }
        }
    }
}

/// 一次 loopback 场景实际使用的运输策略名，取自该场景自己的 `mode` 字段。
///
/// 场景用 `Node::bind` 时逐跳认证开着（`HOP_AUTH`），用 `Node::bind_trusted_lab` 时它关着
/// （`TRUSTED_LAB`）。这两个姿势不能都写成 `direct`：那是没有策略文件的成员入口的名字，
/// 与一个关闭了逐跳认证的本地实验不是一回事。
#[cfg(feature = "test-harness")]
fn transport_policy(evidence: &serde_json::Value) -> &'static str {
    match evidence.get("mode").and_then(serde_json::Value::as_str) {
        Some("HOP_AUTH") => "direct",
        Some("TRUSTED_LAB") => "trusted_lab",
        _ => "unknown",
    }
}

#[cfg(feature = "test-harness")]
fn command_output(program: &str, args: &[&str]) -> Option<String> {
    let output = Command::new(program).args(args).output().ok()?;
    output
        .status
        .success()
        .then(|| String::from_utf8_lossy(&output.stdout).trim().to_string())
}

#[cfg(feature = "test-harness")]
fn run_scenarios(name: &str, structured: bool) -> std::process::ExitCode {
    let scenarios = if name == "all" {
        SCENARIOS
    } else {
        std::slice::from_ref(&name)
    };
    let timestamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock before Unix epoch");
    let run_id = format!("{}-{}", timestamp.as_nanos(), std::process::id());
    let context = json!({
        "run_id": run_id,
        "timestamp_utc": timestamp.as_secs(),
        "timestamp_format": "unix_seconds_utc",
        "version": env!("CARGO_PKG_VERSION"),
        "commit": build_commit(),
        // 与 `--version` 共用构建期快照，运行时不再调用 git。
        "source_dirty": build_dirty(),
        "rustc_version": env!("MESH_RUSTC_VERSION"),
        "os_kernel": command_output("uname", &["-sr"]),
    });
    let mut passed = true;
    for &scenario in scenarios {
        let report = if structured {
            run_structured(scenario)
        } else {
            run(scenario)
        };
        passed &= report.passed;
        if structured {
            let mut evidence = report.evidence;
            // The transport posture belongs to the scenario, not to the binary: two loopback
            // runs can differ (`hopauth` keeps per-hop authentication, the trusted-lab setups
            // turn it off), so a single constant would describe both as the same thing.
            let transport_policy = transport_policy(&evidence);
            evidence
                .as_object_mut()
                .expect("report object")
                .extend(context.as_object().expect("context object").clone());
            evidence["transport_policy"] = json!(transport_policy);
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
    eprintln!("仅验证本机 loopback 通信，不测试 NAT 穿越或 TUN；不证明公网可达性。");
    if passed {
        std::process::ExitCode::SUCCESS
    } else {
        std::process::ExitCode::FAILURE
    }
}
