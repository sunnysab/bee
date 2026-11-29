//! `join --replace-config`：显式改写既有成员配置，保留旧文档与整个状态目录。
#![cfg(target_os = "linux")]

mod common;

use bee_core::identity::Identity;
use common::{
    OwnedDir, cli, directory, hex, mode,
    onboarding::{rejected, success},
    rewrite, write,
};
use serde_json::{Value, json};
use std::{
    ffi::OsStr,
    fs,
    path::{Path, PathBuf},
    process::Output,
    time::SystemTime,
};

const NETWORK: [u8; 32] = [9; 32];
const BIND: &str = "172.29.0.1:47817";
const OTHER_BIND: &str = "172.29.0.1:47819";
const BOOTSTRAP: &str = "172.29.0.2:47818";

fn ticket(authority: &Identity, subject: [u8; 32], revoked: bool) -> Vec<u8> {
    common::onboarding::ticket(authority, NETWORK, subject, revoked)
}

/// 一套隔离的 Authority、bootstrap 节点和设备身份。
struct Lab {
    owned: OwnedDir,
    authority: Identity,
    bootstrap: Identity,
    device: PathBuf,
    device_ticket: PathBuf,
    profile: PathBuf,
}

impl Lab {
    fn new(label: &str) -> Self {
        let owned = OwnedDir::new(&format!("bee-replace-{label}"));
        let root = owned.path();
        let authority = bee_node::identity::create(&root.join("authority")).unwrap();
        let bootstrap =
            bee_node::identity::create(&directory(root, "bootstrap").join("identity")).unwrap();
        write(
            &root.join("bootstrap.ticket"),
            &ticket(&authority, bootstrap.public(), false),
        );
        let device = directory(root, "device");
        let identity = bee_node::identity::create(&device.join("identity")).unwrap();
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
        self.owned.path()
    }

    fn join(&self, extra: &[&OsStr]) -> Output {
        let mut args = vec![
            OsStr::new("join"),
            OsStr::new("--ticket"),
            self.device_ticket.as_os_str(),
            OsStr::new("--network"),
            self.profile.as_os_str(),
        ];
        args.extend_from_slice(extra);
        args.push(self.device.as_os_str());
        cli(&args)
    }

    fn replace(&self, bind: &str) -> Output {
        self.join(&[
            OsStr::new("--bind"),
            OsStr::new(bind),
            OsStr::new("--replace-config"),
        ])
    }

    fn config(&self) -> PathBuf {
        self.device.join("member.json")
    }
}

/// 状态目录中所有文件的路径、字节和 mtime。
fn state_snapshot(state: &Path) -> Vec<(PathBuf, Vec<u8>, SystemTime)> {
    let mut files: Vec<_> = fs::read_dir(state)
        .unwrap()
        .map(|entry| {
            let entry = entry.unwrap();
            let path = entry.path();
            let bytes = fs::read(&path).unwrap();
            let modified = entry.metadata().unwrap().modified().unwrap();
            (path, bytes, modified)
        })
        .collect();
    files.sort_unstable_by(|a, b| a.0.cmp(&b.0));
    files
}

#[test]
fn replace_config_keeps_the_old_document_and_the_whole_state_directory() {
    let lab = Lab::new("keep");
    let config_path = lab.config();
    let previous = lab.device.join("member.json.previous");
    success(lab.join(&[]));
    // 首次接入留下的状态：这里写两份稳定内容，改写后核对字节与 mtime 都不变。
    let state = lab.device.join("state");
    write(&state.join(".first-start"), b"first\n");
    write(&state.join("m6.sequence"), b"sequence\n");
    let before_state = state_snapshot(&state);
    let old = fs::read(&config_path).unwrap();
    let mut expected: Value = serde_json::from_slice(&old).unwrap();
    assert_eq!(expected["bind"], json!([BIND]));

    // 同样的绑定改动，省略开关时不能覆盖也不能创建备份。
    let error = rejected(lab.join(&[OsStr::new("--bind"), OsStr::new(OTHER_BIND)]));
    assert!(error.ends_with("JOIN_CONFIG_EXISTS"), "{error}");
    assert_eq!(old, fs::read(&config_path).unwrap());
    assert!(!previous.exists());
    assert_eq!(before_state, state_snapshot(&state));

    // 一次显式改写：新地址生效，旧文档逐字节留在 `.previous`。
    let joined = success(lab.replace(OTHER_BIND));
    assert_eq!(joined["event"], "joined");
    assert_eq!(joined["bootstraps"], json!([BOOTSTRAP]));
    let new = fs::read(&config_path).unwrap();
    let new_value: Value = serde_json::from_slice(&new).unwrap();
    // 内容与首次 join 同构：只有一个字段变了。
    expected["bind"] = json!([OTHER_BIND]);
    assert_eq!(new_value, expected);
    assert_eq!(mode(&config_path) & 0o077, 0);
    assert_eq!(old, fs::read(&previous).unwrap());
    assert_eq!(mode(&previous) & 0o077, 0);
    assert!(
        !fs::symlink_metadata(&previous)
            .unwrap()
            .file_type()
            .is_symlink()
    );

    // 状态目录一个字节都不动，mtime 也不变。
    assert_eq!(before_state, state_snapshot(&state));
    // Authority 与 bootstrap 的身份同样原样。
    assert_eq!(
        lab.authority.public(),
        bee_node::identity::load(&lab.root().join("authority"))
            .unwrap()
            .public()
    );
    assert_eq!(
        lab.bootstrap.public(),
        bee_node::identity::load(&lab.root().join("bootstrap/identity"))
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
fn the_switch_keeps_every_existing_check() {
    let lab = Lab::new("checks");
    success(lab.join(&[]));
    let before = fs::read(lab.config()).unwrap();
    let identity = bee_node::identity::load(&lab.device.join("identity")).unwrap();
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
