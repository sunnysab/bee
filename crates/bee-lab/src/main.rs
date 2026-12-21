use bee_node::experiment::{SCENARIOS, run};
use bee_node::service::PublishedEvent;
use clap::Parser;
use serde_json::json;
#[cfg(target_os = "linux")]
use std::path::PathBuf;
use std::{
    io::Write,
    process::{Command as Process, ExitCode},
    time::{SystemTime, UNIX_EPOCH},
};

#[allow(dead_code)]
mod version {
    include!(concat!(env!("OUT_DIR"), "/version.rs"));
}

/// Bee 本地实验工具
#[derive(Parser)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(clap::Subcommand)]
enum Command {
    /// 创建 2 到 4 个本机测试身份
    #[cfg(target_os = "linux")]
    Fixture {
        directory: PathBuf,
        #[arg(value_name="count", value_parser=clap::value_parser!(u8).range(2..=4))]
        count: u8,
    },
    /// 在本机回环接口运行指定场景，或用 all 运行全部场景
    #[command(after_help=format!("可选场景  {}", SCENARIOS.join(", ")))]
    Scenario {
        name: String,
        /// 每个场景输出一行 JSON
        #[arg(long)]
        json: bool,
    },
}

fn main() -> ExitCode {
    match Cli::parse().command {
        #[cfg(target_os = "linux")]
        Command::Fixture { directory, count } => {
            match bee_node::service::fixture::create(&directory, usize::from(count)) {
                Ok(()) => ExitCode::SUCCESS,
                Err(error) => {
                    eprintln!("FIXTURE_FAILED: {error}");
                    if matches!(error, bee_core::Error::OutcomeUnknown { .. }) {
                        ExitCode::from(4)
                    } else {
                        ExitCode::FAILURE
                    }
                }
            }
        }
        Command::Scenario { name, json } => {
            if name == "all" || SCENARIOS.contains(&name.as_str()) {
                if json && bee_node::service::set_event_writer(stderr_event).is_err() {
                    eprintln!("EVENT_WRITER_ALREADY_SET");
                    return ExitCode::FAILURE;
                }
                run_scenarios(&name, json)
            } else {
                eprintln!("未知场景，请查看 bee-lab scenario --help。");
                ExitCode::from(2)
            }
        }
    }
}

/// 运输策略取自每个场景实际使用的模式。
fn transport_policy(evidence: &serde_json::Value) -> &'static str {
    match evidence.get("mode").and_then(serde_json::Value::as_str) {
        Some("HOP_AUTH") => "direct",
        Some("TRUSTED_LAB") => "trusted_lab",
        _ => "unknown",
    }
}

fn command_output(program: &str, args: &[&str]) -> Option<String> {
    let output = Process::new(program).args(args).output().ok()?;
    output
        .status
        .success()
        .then(|| String::from_utf8_lossy(&output.stdout).trim().to_string())
}

/// 结构化场景报告独占 stdout；观测事件走 stderr。
fn stderr_event(event: &PublishedEvent) -> std::io::Result<()> {
    let stderr = std::io::stderr();
    let mut out = stderr.lock();
    writeln!(out, "{}", event.to_value())?;
    out.flush()
}

fn run_scenarios(name: &str, structured: bool) -> ExitCode {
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
        let report = run(scenario);
        passed &= report.passed;
        if structured {
            let mut evidence = report.evidence;
            let policy = transport_policy(&evidence);
            evidence
                .as_object_mut()
                .expect("report object")
                .extend(context.as_object().expect("context object").clone());
            evidence["transport_policy"] = json!(policy);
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
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}
