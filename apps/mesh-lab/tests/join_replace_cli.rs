//! `join --replace-config`：显式改写既有成员配置，保留旧文档与整个状态目录。
//!
//! 复用 `onboarding_cli.rs` 的夹具语义，但独立成文件：既有用例的断言一条都不改。
#![cfg(target_os = "linux")]
use mesh_core::{
    identity::Identity,
    membership::{Ticket, TicketClaims},
};
use serde_json::{Value, json};
use std::{
    ffi::OsStr,
    fs::{self, DirBuilder},
    io::Write,
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    process::{Command, Output},
    time::{SystemTime, UNIX_EPOCH},
};

const NETWORK: [u8; 32] = [9; 32];
const BIND: &str = "172.29.0.1:47817";
const OTHER_BIND: &str = "172.29.0.1:47819";
const BOOTSTRAP: &str = "172.29.0.2:47818";

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn wall() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

/// 每个用例自有的临时根目录；`temp_dir` 本身可能是符号链接，先规范化再用绝对路径。
struct Owned(PathBuf);
impl Owned {
    fn new(label: &str) -> Self {
        let path = std::env::temp_dir().join(format!(
            "bee-replace-{label}-{}-{:x}",
            std::process::id(),
            u64::from_be_bytes(mesh_core::random().unwrap())
        ));
        DirBuilder::new().mode(0o700).create(&path).unwrap();
        Self(path.canonicalize().unwrap())
    }
}
impl Drop for Owned {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn directory(parent: &Path, name: &str) -> PathBuf {
    let path = parent.join(name);
    DirBuilder::new().mode(0o700).create(&path).unwrap();
    path
}

fn write(path: &Path, bytes: &[u8]) {
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .unwrap();
    file.write_all(bytes).unwrap();
}

/// 测试需要改内容时先删再建；产品入口本身从不覆盖。
fn rewrite(path: &Path, bytes: &[u8]) {
    fs::remove_file(path).unwrap();
    write(path, bytes);
}

fn cli(args: &[&OsStr]) -> Output {
    Command::new("timeout")
        .args(["--kill-after=1s", "10s", env!("CARGO_BIN_EXE_mesh-lab")])
        .args(args)
        .output()
        .unwrap()
}

fn success(output: Output) -> Value {
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(output.stderr.is_empty());
    serde_json::from_slice(&output.stdout).unwrap()
}

fn rejected(output: Output) -> String {
    assert_eq!(output.status.code(), Some(1));
    assert!(output.stdout.is_empty());
    let error = String::from_utf8(output.stderr).unwrap();
    error
        .strip_prefix("ONBOARDING_FAILED: ")
        .unwrap_or_else(|| panic!("unexpected stderr: {error}"))
        .trim_end()
        .to_owned()
}

fn ticket(authority: &Identity, subject: [u8; 32], revoked: bool) -> Vec<u8> {
    Ticket::sign(
        TicketClaims {
            network: NETWORK,
            subject,
            revision: if revoked { 2 } else { 1 },
            not_before: wall().saturating_sub(1),
            expires: u64::MAX,
            relay: !revoked,
            data: !revoked,
            revoked,
        },
        authority,
    )
    .unwrap()
    .encode()
    .unwrap()
}

/// 一套隔离的 Authority、bootstrap 节点和设备身份。
struct Lab {
    owned: Owned,
    authority: Identity,
    bootstrap: Identity,
    device: PathBuf,
    device_ticket: PathBuf,
    profile: PathBuf,
}

impl Lab {
    fn new(label: &str) -> Self {
        let owned = Owned::new(label);
        let root = owned.0.clone();
        let authority = mesh_lab::identity::create(&root.join("authority")).unwrap();
        let bootstrap =
            mesh_lab::identity::create(&directory(&root, "bootstrap").join("identity")).unwrap();
        write(
            &root.join("bootstrap.ticket"),
            &ticket(&authority, bootstrap.public(), false),
        );
        let device = directory(&root, "device");
        let identity = mesh_lab::identity::create(&device.join("identity")).unwrap();
        let device_ticket = root.join("device.ticket");
        write(
            &device_ticket,
            &ticket(&authority, identity.public(), false),
        );
        let profile = root.join("network.json");
        write(
            &profile,
            &serde_json::to_vec(&json!({
                "alias": "lab-home",
                "network": hex(&NETWORK),
                "authorities": [hex(&authority.public())],
                "bootstrap": {
                    "public": hex(&bootstrap.public()),
                    "ticket_file": root.join("bootstrap.ticket"),
                },
                "bind": [BIND],
                "scope": "isolated",
                "bootstrap_endpoints": [BOOTSTRAP],
            }))
            .unwrap(),
        );
        Self {
            owned,
            authority,
            bootstrap,
            device,
            device_ticket,
            profile,
        }
    }

    fn root(&self) -> &Path {
        &self.owned.0
    }

    /// 首次接入，与既有 `join` 的调用形状一致。
    fn join(&self) -> Output {
        cli(&[
            OsStr::new("join"),
            OsStr::new("--ticket"),
            self.device_ticket.as_os_str(),
            OsStr::new("--network"),
            self.profile.as_os_str(),
            self.device.as_os_str(),
        ])
    }

    /// 带绑定覆盖与改写开关的那一次。
    fn replace(&self, bind: &str) -> Output {
        cli(&[
            OsStr::new("join"),
            OsStr::new("--ticket"),
            self.device_ticket.as_os_str(),
            OsStr::new("--network"),
            self.profile.as_os_str(),
            OsStr::new("--bind"),
            OsStr::new(bind),
            OsStr::new("--replace-config"),
            self.device.as_os_str(),
        ])
    }

    fn config(&self) -> PathBuf {
        self.device.join("member.json")
    }
}

/// 状态目录里的两份文件与它们的字节和 mtime。
fn state_snapshot(device: &Path) -> Vec<(PathBuf, Vec<u8>, i64)> {
    let state = device.join("state");
    [".first-start", "m6.sequence"]
        .into_iter()
        .map(|name| state.join(name))
        .map(|path| {
            let bytes = fs::read(&path).unwrap();
            let modified = fs::metadata(&path).unwrap().mtime();
            (path, bytes, modified)
        })
        .collect()
}

#[test]
fn replace_config_keeps_the_old_document_and_the_whole_state_directory() {
    let lab = Lab::new("keep");
    let config_path = lab.config();
    success(lab.join());
    // 首次接入留下的状态：这里写两份稳定内容，改写后核对字节与 mtime 都不变。
    let state = lab.device.join("state");
    write(&state.join(".first-start"), b"first\n");
    write(&state.join("m6.sequence"), b"sequence\n");
    let before_state = state_snapshot(&lab.device);
    let old = fs::read(&config_path).unwrap();
    let old_value: Value = serde_json::from_slice(&old).unwrap();
    assert_eq!(old_value["bind"], json!([BIND]));
    assert_eq!(
        fs::metadata(&config_path).unwrap().permissions().mode() & 0o077,
        0
    );

    // 一次显式改写：新地址生效，旧文档逐字节留在 `.previous`。
    let joined = success(lab.replace(OTHER_BIND));
    assert_eq!(joined["event"], "joined");
    assert_eq!(joined["bootstraps"], json!([BOOTSTRAP]));
    let new = fs::read(&config_path).unwrap();
    let new_value: Value = serde_json::from_slice(&new).unwrap();
    assert_eq!(new_value["bind"], json!([OTHER_BIND]));
    // 内容与首次 join 同构：只有一个字段变了。
    let mut expected = old_value.clone();
    expected["bind"] = json!([OTHER_BIND]);
    assert_eq!(new_value, expected);
    assert_eq!(
        fs::metadata(&config_path).unwrap().permissions().mode() & 0o077,
        0
    );
    let previous = lab.device.join("member.json.previous");
    assert_eq!(old, fs::read(&previous).unwrap());
    assert_eq!(
        fs::metadata(&previous).unwrap().permissions().mode() & 0o077,
        0
    );
    assert!(
        !fs::symlink_metadata(&previous)
            .unwrap()
            .file_type()
            .is_symlink()
    );

    // 状态目录一个字节都不动，mtime 也不变。
    for (path, bytes, modified) in before_state {
        assert_eq!(bytes, fs::read(&path).unwrap(), "{}", path.display());
        assert_eq!(
            modified,
            fs::metadata(&path).unwrap().mtime(),
            "{}",
            path.display()
        );
    }
    // 身份与票据同样原样。
    assert_eq!(
        lab.authority.public(),
        mesh_lab::identity::load(&lab.root().join("authority"))
            .unwrap()
            .public()
    );
    assert_eq!(
        lab.bootstrap.public(),
        mesh_lab::identity::load(&lab.root().join("bootstrap/identity"))
            .unwrap()
            .public()
    );

    // 第二次改写被拒：不会覆盖上一份证据，也不会改动当前文档。
    let error = rejected(lab.replace(BIND));
    assert!(error.ends_with("JOIN_CONFIG_EXISTS"), "{error}");
    assert_eq!(new, fs::read(&config_path).unwrap());
    assert_eq!(old, fs::read(&previous).unwrap());
}

#[test]
fn without_the_switch_an_existing_configuration_is_still_refused() {
    let lab = Lab::new("default");
    success(lab.join());
    let before = fs::read(lab.config()).unwrap();
    let error = rejected(lab.join());
    assert!(error.ends_with("JOIN_CONFIG_EXISTS"), "{error}");
    assert_eq!(before, fs::read(lab.config()).unwrap());
    assert!(!lab.device.join("member.json.previous").exists());
}

#[test]
fn the_switch_keeps_every_existing_check() {
    let lab = Lab::new("checks");
    success(lab.join());
    let before = fs::read(lab.config()).unwrap();
    let identity = mesh_lab::identity::load(&lab.device.join("identity")).unwrap();
    // 已撤销的票据仍然被拒：改写开关不为它开新分支。
    rewrite(
        &lab.device_ticket,
        &ticket(&lab.authority, identity.public(), true),
    );
    let error = rejected(lab.replace(OTHER_BIND));
    assert!(error.ends_with("JOIN_TICKET_MISMATCH"), "{error}");
    assert_eq!(before, fs::read(lab.config()).unwrap());
    assert!(!lab.device.join("member.json.previous").exists());
    // 落在 scope 外的绑定地址同样被拒。
    rewrite(
        &lab.device_ticket,
        &ticket(&lab.authority, identity.public(), false),
    );
    let error = rejected(lab.replace("8.8.8.8:47817"));
    assert!(error.ends_with("JOIN_BIND_ADDRESS"), "{error}");
    assert_eq!(before, fs::read(lab.config()).unwrap());
    assert!(!lab.device.join("member.json.previous").exists());
}
