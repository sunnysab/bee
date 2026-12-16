#[cfg(feature = "test-harness")]
use super::bad_arguments;
#[cfg(feature = "test-harness")]
use super::version;
#[cfg(feature = "test-harness")]
use bee_node::experiment::{SCENARIOS, run, run_structured};
#[cfg(feature = "test-harness")]
use serde_json::json;
#[cfg(target_os = "linux")]
use std::path::{Path, PathBuf};
use std::process::ExitCode;
#[cfg(feature = "test-harness")]
use std::{
    process::Command as Process,
    time::{SystemTime, UNIX_EPOCH},
};

#[derive(clap::Subcommand)]
pub(super) enum Command {
    /// 向本机成员提交控制请求。退出码 3 表示被拒绝，4 表示提交后结果未知
    #[cfg(target_os = "linux")]
    Control {
        socket: PathBuf,
        #[arg(value_name = "command-json")]
        request: String,
        /// 以 JSON 输出原始响应
        #[arg(long)]
        json: bool,
    },
    /// 创建 2 到 4 个本机测试身份
    #[cfg(all(target_os = "linux", feature = "test-harness"))]
    Fixture {
        directory: PathBuf,
        #[arg(value_name="count", value_parser=clap::value_parser!(u8).range(2..=4))]
        count: u8,
    },
    /// 在本机回环接口运行指定场景，或用 all 运行全部场景
    #[cfg(feature = "test-harness")]
    #[command(after_help=format!("可选场景  {}", SCENARIOS.join(", ")))]
    Scenario {
        name: String,
        /// 每个场景输出一行 JSON
        #[arg(long)]
        json: bool,
    },
}

pub(super) fn dispatch(command: Command) -> ExitCode {
    match command {
        #[cfg(target_os = "linux")]
        Command::Control {
            socket,
            request,
            json,
        } => control(&socket, &request, json),
        #[cfg(all(target_os = "linux", feature = "test-harness"))]
        Command::Fixture { directory, count } => super::result(
            "FIXTURE_FAILED",
            bee_node::service::fixture::create(&directory, usize::from(count)),
        ),
        #[cfg(feature = "test-harness")]
        Command::Scenario { name, json } => {
            if name == "all" || SCENARIOS.contains(&name.as_str()) {
                run_scenarios(&name, json)
            } else {
                eprintln!("未知场景，请查看 bee tools scenario --help。");
                bad_arguments()
            }
        }
    }
}

#[cfg(target_os = "linux")]
pub(super) fn control(socket: &Path, command: &str, json: bool) -> ExitCode {
    // 区分明确拒绝和结果未知，避免调用方重放可能已生效的命令。
    match bee_node::service::runtime::control(socket, command) {
        Ok(value) => {
            let rejected = value["event"] == "command_error";
            match super::output::write(&value, json) {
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
    let output = Process::new(program).args(args).output().ok()?;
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
        "commit": version::COMMIT,
        "rustc_version": version::RUSTC,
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
