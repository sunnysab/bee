//! Process-level refusal checks need no host network or existing credentials.
#![cfg(target_os = "linux")]
mod common;

use bee_core::identity::{Identity, network_id};
use serde_json::json;
use std::{
    ffi::OsStr,
    fs,
    io::Write,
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
        .args(["tools", "control", "--json"])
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

    /// 服务一次请求并返回收到的请求；不回复就是提交后结果未知。
    fn serve(&self, reply: Option<&'static str>) -> JoinHandle<serde_json::Value> {
        let _ = fs::remove_file(&self.socket);
        let listener = std::os::unix::net::UnixListener::bind(&self.socket).unwrap();
        fs::set_permissions(&self.socket, fs::Permissions::from_mode(0o600)).unwrap();
        std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            stream.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
            let request = common::control::read_request(&mut stream).unwrap();
            if let Some(reply) = reply {
                let envelope: serde_json::Value = serde_json::from_str(reply).unwrap();
                common::control::write_response(&mut stream, &request.method, &envelope).unwrap();
            }
            common::control::request_value(&request)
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

    let status_request = r#"{"v":1,"id":"local.stop","method":"local.stop","params":{}}"#;
    let status_success = "{\"v\":1,\"id\":\"local.stop\",\"result\":{}}";
    let server = control.serve(Some(status_success));
    let accepted = run_control(control.socket(), status_request);
    assert_eq!(accepted.status.code(), Some(0), "{accepted:?}");
    let accepted_value: serde_json::Value = serde_json::from_slice(&accepted.stdout).unwrap();
    assert_eq!(accepted_value["v"], 1);
    assert_eq!(accepted_value["id"], "local.stop");
    assert_eq!(accepted_value["result"], serde_json::json!({}));
    assert!(accepted.stderr.is_empty(), "{accepted:?}");
    let sent = server.join().unwrap();
    assert_eq!(sent["id"], "local.stop");
    assert_eq!(sent["method"], "local.stop");
    assert_eq!(sent["params"], serde_json::json!({}));

    let config_request = r#"{"v":1,"id":"local.config_status","method":"local.config_status","params":{}}"#;
    let config_error = "{\"v\":1,\"id\":\"local.config_status\",\"error\":{\"code\":\"INTERNAL\",\"reason\":\"MANAGEMENT_NOT_ENABLED\",\"message\":\"management disabled\",\"retryable\":false}}\n";
    let server = control.serve(Some(config_error));
    let rejected = run_control(control.socket(), config_request);
    assert_eq!(rejected.status.code(), Some(3), "{rejected:?}");
    // 拒绝也是 owner 交付的结果，仍在 stdout 上保持 JSON。
    let value: serde_json::Value = serde_json::from_slice(&rejected.stdout).unwrap();
    assert_eq!(value["error"]["code"], "INTERNAL");
    assert_eq!(value["error"]["reason"], "MANAGEMENT_NOT_ENABLED");
    assert!(rejected.stderr.is_empty(), "{rejected:?}");
    server.join().unwrap();

    let instance_request = r#"{"v":1,"id":"local.instance","method":"local.instance","params":{"body":""}}"#;
    let server = control.serve(None);
    let unknown = run_control(control.socket(), instance_request);
    assert_eq!(unknown.status.code(), Some(4), "{unknown:?}");
    assert!(unknown.stdout.is_empty(), "{unknown:?}");
    let stderr = String::from_utf8(unknown.stderr).unwrap();
    assert!(stderr.starts_with("CONTROL_FAILED: "), "{stderr}");
    assert!(stderr.contains("control request outcome is unknown"), "{stderr}");
    let sent = server.join().unwrap();
    assert_eq!(sent["id"], "local.instance");
    assert_eq!(sent["method"], "local.instance");
    assert_eq!(sent["params"], serde_json::json!({"body": ""}));
}

#[test]
fn local_control_failures_stay_at_exit_one() {
    let control = FakeControl::new();
    let missing = run_control(
        control.socket(),
        r#"{"v":1,"id":"local.status","method":"local.status","params":{}}"#,
    );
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
    let device = fs::OpenOptions::new()
        .write(true)
        .open("/dev/full")
        .expect("this test requires a writable /dev/full device");
    let control = FakeControl::new();
    let server = control.serve(Some("{\"v\":1,\"id\":\"bee-cli\",\"result\":{}}"));
    let result = Command::new(env!("CARGO_BIN_EXE_bee"))
        .args(["member", "stop", "--socket"])
        .arg(control.socket())
        .stdout(Stdio::from(device))
        .output()
        .unwrap();
    // 结果已拿到但未交付：保持 4 防止重试；stderr 只有标识和 IO 原因，不含控制 JSON。
    assert_eq!(result.status.code(), Some(4), "{result:?}");
    let stderr = String::from_utf8(result.stderr).unwrap();
    assert!(stderr.starts_with("CONTROL_RESULT_UNDELIVERED: "), "{stderr}");
    // 状态输出可能含拓扑，不能借 stderr 另存一份。
    assert!(!stderr.contains("event"), "{stderr}");
    assert!(!stderr.contains('{'), "{stderr}");
    let sent = server.join().unwrap();
    assert_eq!(sent["id"], "bee-cli");
    assert_eq!(sent["method"], "local.stop");
    assert_eq!(sent["params"], serde_json::json!({}));
    assert!(sent.get("idempotency_key").is_none());
}

fn bounded_bee(path: &[&str]) -> Command {
    let mut command = Command::new("timeout");
    command
        .args(["--kill-after=1s", "10s", env!("CARGO_BIN_EXE_bee")])
        .args(path);
    command
}

#[test]
fn member_mode_is_selected_by_args_not_config() {
    let directory = owned_directory();
    let socket = directory.join("control.sock");
    for (index, path, cfg, code, error) in [
        (
            0,
            &["member", "run"][..],
            json!({"duration_seconds": 1}),
            1,
            "REMOVED_MEMBER_CONFIG_FIELDS",
        ),
        (
            1,
            &["member", "run", "--mode", "daemon"],
            json!({"control_socket": socket}),
            2,
            "possible values: host, userspace",
        ),
        (
            2,
            &["member", "run", "--mode", "once"],
            json!({"control_socket": socket}),
            2,
            "possible values: host, userspace",
        ),
        (
            3,
            &["member", "run", "--mode", "userspace"],
            json!({"control_socket": "relative.sock"}),
            1,
            "UNSAFE_CONTROL_SOCKET",
        ),
        (
            4,
            &["member", "supervise"],
            json!({"control_socket": socket}),
            2,
            "未知命令",
        ),
    ] {
        let config = directory.join(format!("{index}.toml"));
        let mut file = fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(&config)
            .unwrap();
        write!(file, "{}", toml_edit::ser::to_string(&cfg).unwrap()).unwrap();
        let result = bounded_bee(path).arg(&config).output().unwrap();
        assert_eq!(result.status.code(), Some(code), "{result:?}");
        assert!(result.stdout.is_empty());
        assert!(
            String::from_utf8_lossy(&result.stderr).contains(error),
            "{path:?}: {result:?}"
        );
        assert!(!directory.join("control.sock").exists());
    }
    for entry in [
        "__namespace-keeper",
        "__namespace-daemon",
        "__host-service",
        "__host-helper",
        "__host-child",
    ] {
        let result = bounded_bee(&[entry]).output().unwrap();
        assert_eq!(result.status.code(), Some(2), "{entry}: {result:?}");
        assert!(String::from_utf8_lossy(&result.stderr).contains("未知命令"));
    }
    fs::remove_dir_all(directory).unwrap();
}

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

    for (path, bad_exit) in [
        (&["member", "run", "--mode", "userspace"][..], 2),
        (&["member", "run"], 2),
        (&["member", "run", "--mode", "host"], 2),
        (&["guest", "run"], 2),
    ] {
        for args in [
            &[config.as_os_str()][..],
            &[OsStr::new("--policy"), missing.as_os_str(), config.as_os_str()],
        ] {
            let output = bounded_bee(path).args(args).output().unwrap();
            // 参数本身被接受：失败只来自配置内容或策略文件，而不是形状检查。
            let stderr = String::from_utf8_lossy(&output.stderr);
            assert!(!stderr.contains("BAD_ARGUMENTS"), "{path:?} {args:?}: {stderr}");
            // 形状错误会以此退出码收场；正常走到加载配置的入口不能报它。
            assert_ne!(output.status.code(), Some(2), "{path:?} {args:?}");
        }
        let output = bounded_bee(path).arg(&config).arg(&policy).output().unwrap();
        assert_eq!(output.status.code(), Some(bad_exit), "{path:?}: {output:?}");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stderr.contains("BAD_ARGUMENTS"), "{path:?}: {stderr}");
    }
    fs::remove_dir_all(directory).unwrap();
}

/// 显式策略加载失败不能静默换成 DirectPolicy，也不属于命令行参数错误。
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
    fs::set_permissions(directory.join("policy.toml"), fs::Permissions::from_mode(0o600)).unwrap();
    let config = directory.join("config.toml");
    let invalid = directory.join("policy.toml");
    let missing = directory.join("absent-policy.toml");

    // 用通过身份和票据检查的配置验证两种成员模式确实加载显式策略。
    let authority = Identity::generate().unwrap();
    let network = network_id(&authority.public());
    let identity_path = directory.join("member.id");
    let identity = bee_local_config::identity::create(&identity_path).unwrap();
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
            "control_socket": directory.join("control.sock"),
            "initialize": true,
            "management": {
                "state_file": directory.join("management"),
                "root": common::hex(&authority.public()),
                "epoch": 1,
                "realm": "01".repeat(16),
            },
        }))
        .unwrap(),
    )
    .unwrap();
    fs::set_permissions(&member, fs::Permissions::from_mode(0o600)).unwrap();
    fs::DirBuilder::new()
        .mode(0o700)
        .create(directory.join("state"))
        .unwrap();

    // 缺失与无效各有一个不同的代码，不能把显式策略降级为默认策略。
    for mode in ["host", "userspace"] {
        for (policy, expected) in [(&invalid, "NATIVE_JSON"), (&missing, "NATIVE_FILE_OPEN")] {
            let output = bounded_bee(&["member", "run", "--mode", mode])
                .arg("--policy")
                .arg(policy)
                .arg(if mode == "userspace" { &directory } else { &member })
                .output()
                .unwrap();
            assert_eq!(output.status.code(), Some(1), "{mode}: {policy:?}");
            let stderr = String::from_utf8_lossy(&output.stderr);
            assert!(stderr.contains(expected), "{mode}: {policy:?}: {stderr}");
        }
    }

    for path in [
        &["member", "run"][..],
        &["guest", "run"],
        &["member", "run", "--mode", "host"],
    ] {
        for policy in [&invalid, &missing] {
            let output = bounded_bee(path)
                .arg("--policy")
                .arg(policy)
                .arg(&config)
                .output()
                .unwrap();
            assert_ne!(output.status.code(), Some(2), "{path:?} {policy:?}");
            let stderr = String::from_utf8_lossy(&output.stderr);
            assert!(!stderr.contains("BAD_ARGUMENTS"), "{path:?} {policy:?}: {stderr}");
        }
    }
    fs::remove_dir_all(directory).unwrap();
}
