//! Process-level refusal checks need no host network or existing credentials.
#![cfg(target_os = "linux")]
mod common;

use bee_core::identity::{Identity, network_id};
use serde_json::json;
use std::{
    ffi::OsStr,
    fs,
    io::{BufRead, BufReader, Write},
    os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    thread::JoinHandle,
    time::Duration,
};

/// 创建自有的 0700 目录并解析临时目录符号链接：控制客户端只接受规范化父目录。
fn owned_directory() -> PathBuf {
    // Keep room for the socket basename even when TMPDIR is a nested worktree.
    let nonce = u64::from_be_bytes(bee_core::random().unwrap());
    let path = std::env::temp_dir().join(format!("bee-{nonce:016x}"));
    fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
    path.canonicalize().unwrap()
}

fn run_control(socket: &Path, command: &str) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_bee"))
        .arg("control")
        .arg(socket)
        .arg(command)
        .output()
        .unwrap()
}

/// 测试自有的本地控制 socket：无需 daemon、namespace 或 TUN。
struct FakeControl {
    directory: PathBuf,
    socket: PathBuf,
}

impl FakeControl {
    fn new() -> Self {
        let directory = owned_directory();
        let socket = directory.join("control.sock");
        Self { directory, socket }
    }

    fn socket(&self) -> &Path {
        &self.socket
    }

    /// 服务一次请求并返回收到的行；不回复就是提交后结果未知。
    fn serve(&self, reply: Option<&'static str>) -> JoinHandle<String> {
        let _ = fs::remove_file(&self.socket);
        let listener = std::os::unix::net::UnixListener::bind(&self.socket).unwrap();
        fs::set_permissions(&self.socket, fs::Permissions::from_mode(0o600)).unwrap();
        std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(10)))
                .unwrap();
            let mut line = String::new();
            BufReader::new(&stream).read_line(&mut line).unwrap();
            if let Some(reply) = reply {
                stream.write_all(reply.as_bytes()).unwrap();
            }
            line
        })
    }
}

impl Drop for FakeControl {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.directory);
    }
}

#[test]
fn control_exit_codes_separate_acceptance_rejection_and_unknown_results() {
    let control = FakeControl::new();

    let server = control.serve(Some("{\"event\":\"status\"}\n"));
    let accepted = run_control(control.socket(), r#"{"op":"status"}"#);
    assert_eq!(accepted.status.code(), Some(0), "{accepted:?}");
    assert_eq!(accepted.stdout, b"{\"event\":\"status\"}\n");
    assert!(accepted.stderr.is_empty(), "{accepted:?}");
    // 协议行仍是调用方 JSON 加换行，未变。
    assert_eq!(server.join().unwrap(), "{\"op\":\"status\"}\n");

    let server = control.serve(Some(
        "{\"event\":\"command_error\",\"reason\":\"MANAGEMENT_NOT_ENABLED\"}\n",
    ));
    let rejected = run_control(control.socket(), r#"{"op":"config_status"}"#);
    assert_eq!(rejected.status.code(), Some(3), "{rejected:?}");
    // 拒绝也是 owner 交付的结果，仍在 stdout 上保持 JSON。
    let value: serde_json::Value = serde_json::from_slice(&rejected.stdout).unwrap();
    assert_eq!(value["event"], "command_error");
    assert_eq!(value["reason"], "MANAGEMENT_NOT_ENABLED");
    assert!(rejected.stderr.is_empty(), "{rejected:?}");
    server.join().unwrap();

    let server = control.serve(None);
    let unknown = run_control(control.socket(), r#"{"op":"instance"}"#);
    assert_eq!(unknown.status.code(), Some(4), "{unknown:?}");
    assert!(unknown.stdout.is_empty(), "{unknown:?}");
    let stderr = String::from_utf8(unknown.stderr).unwrap();
    assert!(stderr.starts_with("CONTROL_FAILED: "), "{stderr}");
    assert!(stderr.contains("CONTROL_RESULT_UNKNOWN"), "{stderr}");
    assert_eq!(server.join().unwrap(), "{\"op\":\"instance\"}\n");
}

#[test]
fn local_control_failures_stay_at_exit_one() {
    let control = FakeControl::new();
    let missing = run_control(control.socket(), r#"{"op":"status"}"#);
    assert_eq!(missing.status.code(), Some(1), "{missing:?}");
    assert!(missing.stdout.is_empty(), "{missing:?}");
    let stderr = String::from_utf8(missing.stderr).unwrap();
    assert!(stderr.starts_with("CONTROL_FAILED: "), "{stderr}");
    // 本地失败不是未知结果：bytes 没进到 owner。
    assert!(!stderr.contains("CONTROL_RESULT_UNKNOWN"), "{stderr}");

    let malformed = run_control(control.socket(), "{");
    assert_eq!(malformed.status.code(), Some(1), "{malformed:?}");
    assert!(malformed.stdout.is_empty(), "{malformed:?}");
    assert!(
        String::from_utf8(malformed.stderr)
            .unwrap()
            .starts_with("CONTROL_FAILED: "),
    );
}

#[test]
fn a_result_that_stdout_cannot_take_is_reported_on_stderr() {
    let Ok(device) = fs::OpenOptions::new().write(true).open("/dev/full") else {
        eprintln!("skipping: /dev/full is unavailable in this environment");
        return;
    };
    let control = FakeControl::new();
    let server = control.serve(Some("{\"event\":\"stopped\"}\n"));
    let result = Command::new(env!("CARGO_BIN_EXE_bee"))
        .arg("control")
        .arg(control.socket())
        .arg(r#"{"op":"stop"}"#)
        .stdout(Stdio::from(device))
        .output()
        .unwrap();
    // 结果已拿到但未交付：保持 4 防止重试；stderr 只有标识和 IO 原因，不含控制 JSON。
    assert_eq!(result.status.code(), Some(4), "{result:?}");
    let stderr = String::from_utf8(result.stderr).unwrap();
    assert!(
        stderr.starts_with("CONTROL_RESULT_UNDELIVERED: "),
        "{stderr}"
    );
    // 状态输出可能含拓扑，不能借 stderr 另存一份。
    assert!(!stderr.contains("event"), "{stderr}");
    assert!(!stderr.contains('{'), "{stderr}");
    assert_eq!(server.join().unwrap(), "{\"op\":\"stop\"}\n");
}

#[test]
fn daemon_and_legacy_configs_cannot_silently_use_each_others_lifecycle() {
    let directory = owned_directory();
    for (index, mode, cfg) in [
        (
            0,
            "member-daemon",
            json!({"duration_seconds": 1, "control_socket": directory.join("control.sock")}),
        ),
        (
            1,
            "member",
            json!({"duration_seconds": 1, "control_socket": directory.join("control.sock")}),
        ),
        (2, "member-daemon", json!({})),
        (
            3,
            "member-daemon",
            json!({"control_socket": "relative.sock"}),
        ),
    ] {
        let path = directory.join(format!("{index}.json"));
        let mut file = fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(&path)
            .unwrap();
        write!(file, "{cfg}").unwrap();
        let result = Command::new("timeout")
            .args(["--kill-after=1s", "10s", env!("CARGO_BIN_EXE_bee"), mode])
            .arg(&path)
            .output()
            .unwrap();
        assert_eq!(result.status.code(), Some(1), "{result:?}");
        assert!(result.stdout.is_empty());
        assert!(!directory.join("control.sock").exists());
    }
    fs::remove_dir_all(directory).unwrap();
}

/// `--policy FILE` 与 `*-native` 别名上的位置式 `<config> <policy>` 是同一种形状。
///
/// 没有策略文件时入口必须落到 `DirectPolicy`，而不是拒绝运行；因此这里核对的是参数解析
/// 没有把它提前判成“坏参数”——真正的退出码来自随后加载配置，与配置内容有关。
///
/// 生产名字（`member`、`member-daemon`、`member-host`、`guest`）只接受 `--policy` 形式：
/// 一段截断的 unit 文件把第二个词当成了策略路径时，那是个错误，而不是悄悄加载文件。
/// 只有 `-native` 别名继续接受旧的 `<config> <policy>` 尾巴。
#[test]
fn every_run_entry_accepts_an_optional_policy_file() {
    let directory = owned_directory();
    let config = directory.join("config.toml");
    let policy = directory.join("policy.toml");
    let missing = directory.join("missing.toml");
    let mut file = fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(&config)
        .unwrap();
    write!(file, "{{}}").unwrap();
    drop(file);

    // `(name, keeps the legacy positional tail, exit code for a bad shape)`
    for (mode, positional, bad_exit) in [
        ("member", false, 2),
        ("member-native", true, 2),
        ("member-daemon", false, 1),
        ("member-daemon-native", true, 1),
        ("guest", false, 2),
        ("guest-native", true, 2),
        ("member-host", false, 1),
        ("member-host-native", true, 1),
    ] {
        let mut shapes = vec![
            vec![config.as_os_str()],
            vec![
                OsStr::new("--policy"),
                missing.as_os_str(),
                config.as_os_str(),
            ],
        ];
        if positional {
            shapes.push(vec![config.as_os_str(), missing.as_os_str()]);
        }
        for args in shapes {
            let output = Command::new("timeout")
                .args(["--kill-after=1s", "10s", env!("CARGO_BIN_EXE_bee"), mode])
                .args(&args)
                .output()
                .unwrap();
            // 参数本身被接受：失败只来自配置内容或策略文件，而不是形状检查。
            let stderr = String::from_utf8_lossy(&output.stderr);
            assert!(
                !stderr.contains("BAD_ARGUMENTS"),
                "{mode} {args:?}: {stderr}"
            );
            // 形状错误会以此退出码收场；正常走到加载配置的入口不能报它。
            assert_ne!(output.status.code(), Some(2), "{mode} {args:?}");
        }
        // 生产名字拒绝位置式的第二个词：那个词会被当成配置后的多余参数。
        if !positional {
            let output = Command::new("timeout")
                .args(["--kill-after=1s", "10s", env!("CARGO_BIN_EXE_bee"), mode])
                .arg(&config)
                .arg(&policy)
                .output()
                .unwrap();
            assert_eq!(output.status.code(), Some(bad_exit), "{mode}: {output:?}");
            let stderr = String::from_utf8_lossy(&output.stderr);
            assert!(stderr.contains("BAD_ARGUMENTS"), "{mode}: {stderr}");
        }
    }
    // 多余的位置参数仍然被拒：形状检查没有放宽成一个自由列表。
    for (mode, bad_exit) in [
        ("member", 2),
        ("member-native", 2),
        ("guest", 2),
        ("guest-native", 2),
    ] {
        let output = Command::new("timeout")
            .args(["--kill-after=1s", "10s", env!("CARGO_BIN_EXE_bee"), mode])
            .arg(&config)
            .arg(&policy)
            .arg(&missing)
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(bad_exit), "{mode}: {output:?}");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stderr.contains("BAD_ARGUMENTS"), "{mode}: {stderr}");
    }
    fs::remove_dir_all(directory).unwrap();
}

/// 一个无效或缺失的策略文件必须给出策略加载失败，而不是被当成“参数错误”跳过。
///
/// 仅比较“不是 2”会让一个丢掉了 `--policy` 的入口也能通过；这里核对的是那条路径真的被读了。
/// 配置本身仍然是一份空文档：入口要么在读取配置时先拒绝，要么把那份无效策略当作拒绝原因，
/// 两者都不能把“给了策略”退回成“没给策略”。`member-host` 是例外：它在读策略之前就先要求
/// root，因此无特权跑不出策略错误，只核对它没有被当成参数形状问题。
#[test]
fn an_invalid_policy_file_fails_while_loading_it() {
    let directory = owned_directory();
    let mut file = fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(directory.join("config.toml"))
        .unwrap();
    write!(file, "{{}}").unwrap();
    drop(file);
    // 一个 0600 普通文件，内容不可能是任何有效的策略文档。
    fs::write(directory.join("policy.toml"), b"{}").unwrap();
    fs::set_permissions(
        directory.join("policy.toml"),
        fs::Permissions::from_mode(0o600),
    )
    .unwrap();
    let config = directory.join("config.toml");
    let invalid = directory.join("policy.toml");
    let missing = directory.join("absent-policy.toml");

    // 一份真实成员配置，让 `member` 走到读取策略这一步而不是先死在配置上。
    let authority = Identity::generate().unwrap();
    let network = network_id(&authority.public());
    let identity_path = directory.join("member.id");
    let identity = bee_node::identity::create(&identity_path).unwrap();
    let ticket_path = directory.join("member.ticket");
    let ticket = common::onboarding::ticket(&authority, network, identity.public(), false);
    common::write(&ticket_path, &ticket);
    let member = directory.join("member.toml");
    fs::write(
        &member,
        toml_edit::ser::to_string(&json!({
            "identity_file": identity_path,
            "ticket_file": ticket_path,
            "roots": [common::hex(&authority.public())],
            "state_dir": directory.join("state"),
            "bind": ["127.0.0.1:47817"],
            "bootstraps": [],
            "duration_seconds": 1,
            "initialize": true,
        }))
        .unwrap(),
    )
    .unwrap();
    fs::set_permissions(&member, fs::Permissions::from_mode(0o600)).unwrap();
    fs::DirBuilder::new()
        .mode(0o700)
        .create(directory.join("state"))
        .unwrap();

    // `member` 与它的别名都真的读了那份文件：缺失与无效各有一个不同的代码。
    for mode in ["member", "member-native"] {
        for (policy, expected) in [(&invalid, "NATIVE_JSON"), (&missing, "NATIVE_FILE_OPEN")] {
            let output = Command::new("timeout")
                .args(["--kill-after=1s", "10s", env!("CARGO_BIN_EXE_bee"), mode])
                .arg("--policy")
                .arg(policy)
                .arg(&member)
                .output()
                .unwrap();
            // 不是形状错误：入口接受了这次调用，只是那份策略文件不能使用。
            assert_ne!(output.status.code(), Some(2), "{mode} {policy:?}");
            let stderr = String::from_utf8_lossy(&output.stderr);
            assert!(stderr.contains(expected), "{mode} {policy:?}: {stderr}");
        }
    }

    // 其余入口：给了无效或缺失的策略也不能被当成“没给”。
    for mode in [
        "member-daemon",
        "member-daemon-native",
        "guest",
        "guest-native",
        "member-host",
        "member-host-native",
    ] {
        for policy in [&invalid, &missing] {
            let output = Command::new("timeout")
                .args(["--kill-after=1s", "10s", env!("CARGO_BIN_EXE_bee"), mode])
                .arg("--policy")
                .arg(policy)
                .arg(&config)
                .output()
                .unwrap();
            assert_ne!(output.status.code(), Some(2), "{mode} {policy:?}");
            let stderr = String::from_utf8_lossy(&output.stderr);
            assert!(
                !stderr.contains("BAD_ARGUMENTS"),
                "{mode} {policy:?}: {stderr}"
            );
        }
    }
    fs::remove_dir_all(directory).unwrap();
}

#[test]
fn help_lists_the_daemon_and_local_control_entries() {
    let result = Command::new(env!("CARGO_BIN_EXE_bee"))
        .arg("--help")
        .output()
        .unwrap();
    assert!(result.status.success());
    let help = String::from_utf8(result.stdout).unwrap();
    for command in [
        "member-daemon [--policy FILE] <config>",
        "member-daemon-native [--policy FILE] <config>",
        "control <socket> <command-json>",
    ] {
        assert!(help.contains(command));
    }
}
