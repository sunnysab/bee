//! One-shot CLI responses must be written before process exit.
//! Help and version answer from arguments and build-time constants alone.
#![cfg(target_os = "linux")]
#[cfg(feature = "test-harness")]
mod common;

use std::{fs, path::Path, process::Command};

fn run_in(directory: &Path, args: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_bee"))
        .args(args)
        .current_dir(directory)
        .output()
        .unwrap()
}

#[test]
fn guest_key_cli_finishes_its_json_response_before_exiting() {
    let nonce = u64::from_be_bytes(bee_core::random().unwrap());
    let path = std::env::temp_dir().join(format!("bee-cli-guest-{}-{nonce:x}", std::process::id()));
    let network = "07".repeat(6);
    let output = Command::new(env!("CARGO_BIN_EXE_bee"))
        .args(["guest", "key-create", &network])
        .arg(&path)
        .output()
        .unwrap();
    let cleanup = fs::remove_file(&path);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    cleanup.unwrap();
    let response: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(response["event"], "guest_key");
    assert_eq!(response["authority_private_exported"], false);
    assert_eq!(response["public"].as_str().unwrap().len(), 64);
    assert_eq!(response["guest"].as_str().unwrap().len(), 64);
}

#[test]
fn member_cli_does_not_offer_network_fixture_modes() {
    let run = |args: &[&str]| run_in(Path::new("/"), args);
    let help = run(&["--help"]);
    assert!(help.status.success());
    let help = String::from_utf8(help.stdout).unwrap();
    for mode in [
        "tun-forwarding",
        "nat_stun",
        "nat_peer",
        "nat_relay",
        "nat_hidden",
        "nat_dual",
        "nat_failover",
    ] {
        assert!(!help.split_whitespace().any(|word| word == mode), "{mode}");
        let rejected = run(&["tools", "scenario", "--json", mode]);
        assert_eq!(rejected.status.code(), Some(2), "{mode}");
        assert!(rejected.stdout.is_empty(), "{mode}");
    }
}

/// Help resolves the full command path without opening a configuration, socket, or key.
#[test]
fn subcommand_help_exits_zero_before_reading_inputs() {
    for (path, option) in [
        (&["member", "run"][..], "--mode host|userspace"),
        (&["member", "run"], "--policy"),
        (&["member", "status"], "--admin-key"),
        (&["member", "connectivity"], "--json"),
        (&["member", "bench"], "--channel"),
        (&["member", "join"], "--replace-config"),
        (&["member", "rejoin", "begin"], "<config>"),
        (&["member", "rejoin", "issue"], "<config>"),
        (&["guest", "run"], "--policy"),
        (&["ticket", "issue"], "--relay"),
        (&["admin", "governance", "wait"], "--timeout"),
        (&["admin", "guest", "bindings"], "--resource"),
        (&["admin", "connectivity", "mapping-set"], "--enabled"),
        (&["admin", "connectivity", "dht-set"], "--mode"),
        (
            &["admin", "connectivity", "seeds-replace"],
            "--base-generation",
        ),
        (&["admin", "tickets", "inspect"], "<FILE>"),
        (&["admin", "tickets", "admit"], "--subject-proof"),
        (&["admin", "tickets", "issue"], "--authority-ref"),
        (&["admin", "tickets", "revoke"], "--revision"),
        (&["admin", "rejoin", "prepare"], "--checkpoint-id"),
        (&["admin", "rejoin", "import"], "--rejoin-id"),
        (&["admin", "requests", "get"], "--params"),
        (&["admin", "guest", "resource"], "--service"),
        (&["admin", "guest", "bundle"], "--output"),
        (&["admin", "bench", "start"], "--channel"),
        (&["admin", "bench", "status"], "<RUN_ID>"),
        (&["admin", "observability", "nodes"], "--cursor"),
        (&["tools", "control"], "<command-json>"),
        #[cfg(feature = "test-harness")]
        (&["tools", "fixture"], "<count>"),
        #[cfg(feature = "test-harness")]
        (&["tools", "scenario"], "--json"),
    ] {
        for flag in ["-h", "--help"] {
            let mut args = path.to_vec();
            args.extend(["/nonexistent/bee/config.toml", flag]);
            let output = run_in(Path::new("/"), &args);
            assert_eq!(output.status.code(), Some(0), "{args:?}");
            assert!(output.stderr.is_empty(), "{args:?}");
            let help = String::from_utf8(output.stdout).unwrap();
            assert!(help.contains("Usage:"), "{args:?}");
            assert!(help.contains(&format!("bee {}", path.join(" "))), "{help}");
            assert!(help.contains(option), "{help}");
        }
    }
    let output = run_in(
        Path::new("/"),
        &[
            "admin",
            "--admin-key",
            "/nonexistent/key",
            "node",
            "peers",
            "--help",
        ],
    );
    assert!(output.status.success());
    assert!(
        String::from_utf8(output.stdout)
            .unwrap()
            .contains("bee admin node peers")
    );
}

#[test]
fn no_arguments_print_top_level_help() {
    let run = |args: &[&str]| run_in(Path::new("/"), args);
    let output = run(&[]);
    assert_eq!(output.status.code(), Some(0));
    assert!(output.stderr.is_empty());
    assert_eq!(output.stdout, run(&["--help"]).stdout);
}

#[test]
fn help_lists_only_immediate_commands() {
    for (path, expected) in [
        (
            &[][..],
            &[
                "member", "guest", "network", "identity", "ticket", "peering", "admin", "tools",
            ][..],
        ),
        (
            &["member"][..],
            &[
                "run",
                "status",
                "stop",
                "show",
                "stats",
                "bench",
                "connectivity",
                "init",
                "discovery",
                "join",
                "host-config",
                "rejoin",
            ][..],
        ),
        (&["member", "rejoin"], &["begin", "issue"]),
        (&["guest"], &["run", "key-create"]),
        (&["network"], &["create", "profile", "member"]),
        (&["identity"], &["create", "show"]),
        (&["ticket"], &["issue"]),
        (
            &["peering"],
            &[
                "declaration",
                "observation",
                "approve",
                "transit-approve",
                "transit-issue",
                "transit-revoke",
                "expectation",
                "grant",
            ],
        ),
        (
            &["admin"],
            &[
                "node",
                "config",
                "governance",
                "member",
                "guest",
                "firewall",
                "acl",
                "ipam",
                "connectivity",
                "network",
                "audit",
                "tickets",
                "rejoin",
                "requests",
                "bench",
                "observability",
            ],
        ),
        (
            &["admin", "node"],
            &["peers", "paths", "disconnect", "stop"],
        ),
        (&["admin", "member"], &["list", "add", "remove"]),
        (&["admin", "firewall"], &["list", "set", "remove"]),
        (&["admin", "network"], &["export", "plan", "apply"]),
        (
            &["tools"],
            &[
                "control",
                #[cfg(feature = "test-harness")]
                "fixture",
                #[cfg(feature = "test-harness")]
                "scenario",
            ],
        ),
    ] {
        let mut args = path.to_vec();
        args.push("--help");
        let output = run_in(Path::new("/"), &args);
        assert!(output.status.success(), "{args:?}");
        let help = String::from_utf8(output.stdout).unwrap();
        let commands: Vec<_> = help
            .split_once("Commands:\n")
            .unwrap()
            .1
            .lines()
            .take_while(|line| line.starts_with("  "))
            .filter_map(|line| line.split_whitespace().next())
            .collect();
        assert_eq!(commands, expected, "{help}");
    }
}

#[cfg(not(feature = "test-harness"))]
#[test]
fn production_help_and_dispatch_exclude_lab_commands() {
    for args in [
        &["tools", "scenario", "--help"][..],
        &["tools", "scenario", "direct", "--json"],
        &["tools", "fixture", "/nonexistent/bee/fixture", "2"],
    ] {
        let output = run_in(Path::new("/"), args);
        assert_eq!(output.status.code(), Some(2), "{args:?}: {output:?}");
        assert!(output.stdout.is_empty(), "{args:?}");
    }
}

#[cfg(feature = "test-harness")]
#[test]
fn fixture_command_creates_local_test_identities() {
    let directory = common::OwnedDir::new("bee-cli");
    let fixture = directory.path().join("fixture");
    let output = run_in(
        directory.path(),
        &["tools", "fixture", fixture.to_str().unwrap(), "2"],
    );
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    let public: serde_json::Value =
        serde_json::from_slice(&fs::read(fixture.join("public.json")).unwrap()).unwrap();
    assert_eq!(public["members"].as_array().unwrap().len(), 2);
    assert_eq!(public["authority_private_exported"], false);
}

#[cfg(feature = "test-harness")]
#[test]
fn scenario_requires_one_name_and_does_not_enable_root_options() {
    for args in [
        &["tools", "scenario", "--json"][..],
        &["tools", "scenario", "--json", "--json", "direct"],
        &["tools", "scenario", "--json", "no-such-scenario"],
        &["--json", "--help"],
        &["--json", "--version"],
        &["--json", "tools", "scenario", "all"],
    ] {
        let output = run_in(Path::new("/"), args);
        assert_eq!(output.status.code(), Some(2), "{args:?}");
        assert!(output.stdout.is_empty(), "{args:?}");
    }
}

#[cfg(feature = "test-harness")]
#[test]
fn explicit_loopback_scenarios_still_report_json() {
    for (command, expected) in [
        ("direct", &["direct"][..]),
        ("all", bee_node::experiment::SCENARIOS),
    ] {
        let output = run_in(Path::new("/"), &["tools", "scenario", "--json", command]);
        assert!(output.status.success(), "{command}");
        let stdout = String::from_utf8(output.stdout).unwrap();
        let scenarios: Vec<_> = stdout
            .lines()
            .map(|line| {
                let result: serde_json::Value = serde_json::from_str(line).unwrap();
                assert_eq!(result["status"], "passed");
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
#[cfg(feature = "test-harness")]
#[test]
fn experiment_json_reports_the_policy_each_scenario_actually_used() {
    let output = run_in(Path::new("/"), &["tools", "scenario", "all", "--json"]);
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

/// 未知参数仍然失败；带 `--help` 也不会把未知名字当成已知子命令。
#[test]
fn unknown_arguments_still_fail() {
    for args in [
        &["no-such-subcommand"][..],
        &["--json", "no-such-subcommand"],
        &["no-such-subcommand", "--help"],
        &["--version", "extra"],
        &["member", "no-such-subcommand", "--help"],
        &["member", "rejoin", "no-such-subcommand"],
        &["admin", "node", "status", "--help"],
        &["admin", "network", "status"],
        &["admin", "member", "issue-rejoin", "--help"],
        &[
            "admin",
            "--socket",
            "/missing",
            "node",
            "no-such-subcommand",
        ],
    ] {
        let output = run_in(Path::new("/"), args);
        assert!(!output.status.success(), "{args:?}");
        assert!(output.stdout.is_empty(), "{args:?}");
    }
}

/// 版本行只由构建期常量拼成：换工作目录、清空环境（含 `PATH` 和 `git`）都不改变它。
#[test]
fn version_line_ignores_runtime_directory_and_environment() {
    let from_root = Command::new(env!("CARGO_BIN_EXE_bee"))
        .arg("--version")
        .output()
        .unwrap();
    assert!(from_root.status.success());
    assert!(from_root.stderr.is_empty());
    let elsewhere = Command::new(env!("CARGO_BIN_EXE_bee"))
        .arg("--version")
        .current_dir("/")
        .env_clear()
        .output()
        .unwrap();
    assert!(elsewhere.status.success());
    // 运行目录和 PATH 不参与拼装，两行的字节完全一致。
    assert_eq!(from_root.stdout, elsewhere.stdout);

    let stdout = String::from_utf8(from_root.stdout).unwrap();
    let line = stdout.trim_end();
    assert_eq!(line.lines().count(), 1, "{line}");
    let prefix = format!("bee {} (", env!("CARGO_PKG_VERSION"));
    assert!(line.starts_with(&prefix), "{line}");
    assert!(line.ends_with(')'), "{line}");
    // 编译器标识在构建时写入，运行时不必再跑 `rustc --version`。
    if let Some(rustc) = option_env!("MESH_RUSTC_VERSION") {
        assert!(line.contains(rustc), "{line}");
    }

    // 二进制报告的标识应当就是 build.rs 写进本包的那一份；拿不到时跳过交叉核对。
    let Some(commit) = option_env!("MESH_GIT_COMMIT") else {
        return;
    };
    if commit.is_empty() {
        // 源码归档或无可识别 Git 来源：明确写出，不假装有提交号。
        assert!(line.contains("no build-time git source"), "{line}");
        assert!(!line.contains("(commit "), "{line}");
    } else {
        let short = &commit[..commit.len().min(12)];
        assert!(line.contains(&format!("(commit {short}")), "{line}");
        assert!(!line.contains("no build-time git source"), "{line}");
        match option_env!("MESH_GIT_DIRTY") {
            // dirty 快照只说明 tracked 文件是否改动，不列文件名或哈希。
            Some("dirty") => assert!(line.contains(", dirty;"), "{line}"),
            Some("clean") => assert!(!line.contains("dirty"), "{line}"),
            Some("unknown") => assert!(line.contains(", dirty unknown;"), "{line}"),
            other => panic!("unexpected dirty state {other:?}"),
        }
    }
}
