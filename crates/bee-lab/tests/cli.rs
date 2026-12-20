#![cfg(target_os = "linux")]
use std::{fs, path::Path, process::Command};
fn run_in(directory: &Path, args: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_bee-lab"))
        .args(args)
        .current_dir(directory)
        .output()
        .unwrap()
}

#[test]
fn fixture_command_creates_local_test_identities() {
    let directory = tempfile::tempdir().unwrap();
    let fixture = directory.path().join("fixture");
    let output = run_in(
        directory.path(),
        &["fixture", fixture.to_str().unwrap(), "2"],
    );
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    let public: serde_json::Value =
        serde_json::from_slice(&fs::read(fixture.join("public.json")).unwrap()).unwrap();
    assert_eq!(public["members"].as_array().unwrap().len(), 2);
    assert_eq!(public["authority_private_exported"], false);
}

#[test]
fn fixture_rejects_relative_directory_without_show_stats_error() {
    let output = run_in(Path::new("/"), &["fixture", "show", "2"]);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!stderr.contains("SHOW_STATS_BAD_ARGUMENTS"));
    assert!(stderr.contains("FIXTURE_FAILED"));
    assert_eq!(output.status.code(), Some(1), "{stderr}");
    assert!(output.stdout.is_empty());
}

#[test]
fn lab_subcommand_help_resolves_without_reading_inputs() {
    for (command, option) in [("fixture", "<count>"), ("scenario", "--json")] {
        for flag in ["-h", "--help"] {
            let output = run_in(
                Path::new("/"),
                &[command, "/nonexistent/bee/config.toml", flag],
            );
            assert_eq!(output.status.code(), Some(0));
            assert!(output.stderr.is_empty());
            let help = String::from_utf8(output.stdout).unwrap();
            assert!(help.contains("Usage:"));
            assert!(help.contains(&format!("bee-lab {command}")));
            assert!(help.contains(option));
        }
    }
}

#[test]
fn scenario_requires_one_name_and_does_not_enable_root_options() {
    for args in [
        &["scenario", "--json"][..],
        &["scenario", "--json", "--json", "direct"],
        &["scenario", "--json", "no-such-scenario"],
        &["--json", "--help"],
        &["--json", "--version"],
        &["--json", "scenario", "all"],
    ] {
        let output = run_in(Path::new("/"), args);
        assert_eq!(output.status.code(), Some(2), "{args:?}");
        assert!(output.stdout.is_empty(), "{args:?}");
    }
}

#[test]
fn explicit_loopback_scenarios_still_report_json() {
    for (command, expected) in [
        ("direct", &["direct"][..]),
        ("all", bee_node::experiment::SCENARIOS),
    ] {
        let output = run_in(Path::new("/"), &["scenario", "--json", command]);
        assert!(output.status.success(), "{command}");
        let stdout = String::from_utf8(output.stdout).unwrap();
        let scenarios: Vec<_> = stdout
            .lines()
            .map(|line| {
                let result: serde_json::Value = serde_json::from_str(line).unwrap();
                assert_eq!(result["status"], "passed");
                for field in [
                    "run_id",
                    "timestamp_utc",
                    "timestamp_format",
                    "version",
                    "commit",
                    "rustc_version",
                    "os_kernel",
                    "transport_policy",
                ] {
                    assert!(result.get(field).is_some(), "{field}: {result}");
                }
                result["scenario_id"].as_str().unwrap().to_owned()
            })
            .collect();
        assert_eq!(scenarios, expected);
    }
}

/// 每个场景的 `transport_policy` 来自它自己实际用的绑定姿势，不是一个固定字符串。
///
/// 开了逐跳认证的场景报 `direct`（生产默认策略的名字），关掉它的可信实验报
/// `trusted_lab`；两者不能写成同一个值。
#[test]
fn experiment_json_reports_the_policy_each_scenario_actually_used() {
    let output = run_in(Path::new("/"), &["scenario", "all", "--json"]);
    assert!(output.status.success(), "{output:?}");
    let stdout = String::from_utf8(output.stdout).unwrap();
    for line in stdout.lines() {
        let result: serde_json::Value = serde_json::from_str(line).unwrap();
        let scenario = result["scenario_id"].as_str().unwrap();
        let mode = result["mode"].as_str().unwrap();
        let policy = result["transport_policy"].as_str().unwrap();
        let expected = match mode {
            "HOP_AUTH" => "direct",
            "TRUSTED_LAB" => "trusted_lab",
            other => panic!("{scenario} reported an unknown mode {other}"),
        };
        assert_eq!(policy, expected, "{scenario} ({mode})");
    }
    // 两种姿势都真的出现过：一个恒定值不可能同时通过上面两条分支。
    let policies: std::collections::BTreeSet<String> = stdout
        .lines()
        .map(|line| {
            serde_json::from_str::<serde_json::Value>(line).unwrap()["transport_policy"]
                .as_str()
                .unwrap()
                .to_owned()
        })
        .collect();
    assert_eq!(policies.len(), 2, "{policies:?}");
}
