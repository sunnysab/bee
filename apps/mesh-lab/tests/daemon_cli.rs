//! Process-level refusal checks need no host network or existing credentials.
#![cfg(target_os = "linux")]
use serde_json::json;
use std::{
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
    let nonce = u64::from_be_bytes(mesh_core::random().unwrap());
    let path = std::env::temp_dir().join(format!("bee-{nonce:016x}"));
    fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
    path.canonicalize().unwrap()
}

fn run_control(socket: &Path, command: &str) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_mesh-lab"))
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
    let result = Command::new(env!("CARGO_BIN_EXE_mesh-lab"))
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
            .args([
                "--kill-after=1s",
                "10s",
                env!("CARGO_BIN_EXE_mesh-lab"),
                mode,
            ])
            .arg(&path)
            .output()
            .unwrap();
        assert_eq!(result.status.code(), Some(1), "{result:?}");
        assert!(result.stdout.is_empty());
        assert!(!directory.join("control.sock").exists());
    }
    fs::remove_dir_all(directory).unwrap();
}

#[test]
fn help_lists_the_daemon_and_local_control_entries() {
    let result = Command::new(env!("CARGO_BIN_EXE_mesh-lab"))
        .arg("--help")
        .output()
        .unwrap();
    assert!(result.status.success());
    let help = String::from_utf8(result.stdout).unwrap();
    for command in [
        "member-daemon <config>",
        "member-daemon-native <config> <permit>",
        "control <socket> <command-json>",
    ] {
        assert!(help.contains(command));
    }
}
