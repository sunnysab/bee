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

const NETWORK: bee_core::NetworkId = [9; 6];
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
        let authority = bee_local_config::identity::create(&root.join("authority")).unwrap();
        let bootstrap =
            bee_local_config::identity::create(&directory(root, "bootstrap").join("identity"))
                .unwrap();
        write(
            &root.join("bootstrap.ticket"),
            &ticket(&authority, bootstrap.public(), false),
        );
        let device = directory(root, "device");
        let identity = bee_local_config::identity::create(&device.join("identity")).unwrap();
        let device_ticket = root.join("device.ticket");
        write(
            &device_ticket,
            &ticket(&authority, identity.public(), false),
        );
        let profile = root.join("network.toml");
        write(
            &profile,
            toml_edit::ser::to_string(&json!({
                "alias": "lab-home",
                "network": hex(&NETWORK),
                "authorities": [hex(&authority.public())],
                "bootstrap": {
                    "public": hex(&bootstrap.public()),
                    "ticket_file": root.join("bootstrap.ticket"),
                },
                "bind": [BIND],
                "bootstrap_endpoints": [BOOTSTRAP],
            }))
            .unwrap()
            .as_bytes(),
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
            OsStr::new("member"),
            OsStr::new("join"),
            OsStr::new("--json"),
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
        self.device.join("member.toml")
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

fn bind_flags<'a>(binds: &[&'a str]) -> Vec<&'a OsStr> {
    binds
        .iter()
        .copied()
        .flat_map(|bind| [OsStr::new("--bind"), OsStr::new(bind)])
        .collect()
}

fn member_binds(lab: &Lab) -> Value {
    let member =
        bee_local_config::toml_config::value_tree(&fs::read(lab.config()).unwrap()).unwrap();
    member["bind"].clone()
}

#[test]
fn node_config_selects_local_filename_and_keeps_legacy_config_intact() {
    let lab = Lab::new("node-config");
    let flag = OsStr::new("--node-config");
    let path = lab.device.join("node.toml");
    let previous = lab.device.join("node.toml.previous");
    success(lab.join(&[flag]));
    assert!(!lab.config().exists());
    assert_eq!(mode(&path), 0o600);
    let original = fs::read_to_string(&path).unwrap();
    assert!(original.contains("不随治理在网络内同步"));
    assert!(rejected(lab.join(&[flag])).ends_with("The join configuration already exists"));
    success(lab.join(&[]));
    let legacy = fs::read(lab.config()).unwrap();
    let mut flags = bind_flags(&[OTHER_BIND]);
    flags.extend([OsStr::new("--replace-config"), flag]);
    success(lab.join(&flags));
    assert_eq!(fs::read_to_string(previous).unwrap(), original);
    assert_eq!(fs::read(lab.config()).unwrap(), legacy);
    assert!(!lab.device.join("member.toml.previous").exists());
    let replacement = bee_local_config::toml_config::value_tree(&fs::read(&path).unwrap()).unwrap();
    assert_eq!(replacement["bind"], json!([OTHER_BIND]));
}

#[test]
fn join_and_replace_config_use_all_overrides_in_order() {
    let binds = [BIND, OTHER_BIND, "172.29.0.3:47817", "192.168.50.5:47817"];
    for count in 2..=binds.len() {
        let lab = Lab::new("multi-bind");
        success(lab.join(&bind_flags(&binds[..count])));
        let old = fs::read(lab.config()).unwrap();
        assert_eq!(member_binds(&lab), json!(&binds[..count]));

        // A duplicate replacement leaves the old file untouched and doesn't create a backup.
        let mut duplicate = bind_flags(&[OTHER_BIND, OTHER_BIND]);
        duplicate.push(OsStr::new("--replace-config"));
        let error = rejected(lab.join(&duplicate));
        assert!(
            error.ends_with("The join bind address is invalid"),
            "{error}"
        );
        let previous = lab.device.join("member.toml.previous");
        assert!(!previous.exists());
        assert_eq!(fs::read(lab.config()).unwrap(), old);

        let replacement = ["192.168.50.6:47817", "192.168.50.7:47817"];
        let mut flags = bind_flags(&replacement);
        flags.push(OsStr::new("--replace-config"));
        success(lab.join(&flags));
        assert_eq!(member_binds(&lab), json!(replacement));
        assert_eq!(fs::read(previous).unwrap(), old);
    }
}

#[test]
fn join_inherits_profile_binds_and_refuses_duplicate_profiles_even_with_overrides() {
    let lab = Lab::new("profile-binds");
    let mut profile =
        bee_local_config::toml_config::value_tree(&fs::read(&lab.profile).unwrap()).unwrap();
    let binds = [BIND, OTHER_BIND, "172.29.0.3:47817", "192.168.50.5:47817"];
    profile["bind"] = json!(["[2001:db8::1]:47817", "[2001:0db8:0:0:0:0:0:1]:47817"]);
    rewrite(
        &lab.profile,
        toml_edit::ser::to_string(&profile).unwrap().as_bytes(),
    );
    let error = rejected(lab.join(&bind_flags(&binds)));
    assert!(
        error.ends_with("The network profile bind addresses are invalid"),
        "{error}"
    );
    profile["bind"] = json!(binds);
    rewrite(
        &lab.profile,
        toml_edit::ser::to_string(&profile).unwrap().as_bytes(),
    );
    for invalid in [
        &[BIND, BIND][..],
        &[BIND, "0.0.0.0:47817"][..],
        &[binds[0], binds[1], binds[2], binds[3], "192.168.50.6:47817"][..],
    ] {
        let error = rejected(lab.join(&bind_flags(invalid)));
        assert!(
            error.ends_with("The join bind address is invalid"),
            "{error}"
        );
        assert!(!lab.config().exists());
        assert!(!lab.device.join("state").exists());
    }
    success(lab.join(&[]));
    assert_eq!(member_binds(&lab), json!(binds));
}

#[test]
fn replace_config_keeps_the_old_document_and_the_whole_state_directory() {
    let lab = Lab::new("keep");
    let config_path = lab.config();
    let previous = lab.device.join("member.toml.previous");
    success(lab.join(&[]));
    // 首次接入留下的状态：这里写两份稳定内容，改写后核对字节与 mtime 都不变。
    let state = lab.device.join("state");
    write(&state.join(".first-start"), b"first\n");
    write(&state.join("member.sequence"), b"sequence\n");
    let before_state = state_snapshot(&state);
    let old = fs::read(&config_path).unwrap();
    let mut expected: Value = bee_local_config::toml_config::value_tree(&old).unwrap();
    assert_eq!(expected["bind"], json!([BIND]));

    // 同样的绑定改动，省略开关时不能覆盖也不能创建备份。
    let error = rejected(lab.join(&[OsStr::new("--bind"), OsStr::new(OTHER_BIND)]));
    assert!(
        error.ends_with("The join configuration already exists"),
        "{error}"
    );
    assert_eq!(old, fs::read(&config_path).unwrap());
    assert!(!previous.exists());
    assert_eq!(before_state, state_snapshot(&state));

    // 一次显式改写：新地址生效，旧文档逐字节留在 `.previous`。
    let joined = success(lab.replace(OTHER_BIND));
    assert_eq!(joined["event"], "joined");
    assert_eq!(joined["bootstraps"], json!([BOOTSTRAP]));
    let new = fs::read(&config_path).unwrap();
    let text = std::str::from_utf8(&new).unwrap();
    assert!(text.contains("# Bee 成员配置") && text.contains("# 受信的引导节点"));
    let new_value: Value = bee_local_config::toml_config::value_tree(&new).unwrap();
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
        bee_local_config::identity::load(&lab.root().join("authority"))
            .unwrap()
            .public()
    );
    assert_eq!(
        lab.bootstrap.public(),
        bee_local_config::identity::load(&lab.root().join("bootstrap/identity"))
            .unwrap()
            .public()
    );

    // 第二次改写被拒：不会覆盖上一份证据，也不会改动当前文档。
    let error = rejected(lab.replace(BIND));
    assert!(
        error.ends_with("The join configuration already exists"),
        "{error}"
    );
    assert_eq!(new, fs::read(&config_path).unwrap());
    assert_eq!(old, fs::read(&previous).unwrap());
}

#[test]
fn the_switch_keeps_every_existing_check() {
    let lab = Lab::new("checks");
    success(lab.join(&[]));
    let before = fs::read(lab.config()).unwrap();
    let identity = bee_local_config::identity::load(&lab.device.join("identity")).unwrap();
    // 已撤销的票据仍然被拒：改写开关不为它开新分支。
    rewrite(
        &lab.device_ticket,
        &ticket(&lab.authority, identity.public(), true),
    );
    let error = rejected(lab.replace(OTHER_BIND));
    assert!(
        error.ends_with("The invitation does not match the member or network"),
        "{error}"
    );
    assert_eq!(before, fs::read(lab.config()).unwrap());
    assert!(!lab.device.join("member.toml.previous").exists());
    // 通配、组播和端口 0 名不到任何单个本机地址，仍然被拒；公网单播不在这个列表里。
    rewrite(
        &lab.device_ticket,
        &ticket(&lab.authority, identity.public(), false),
    );
    for bind in [
        "0.0.0.0:47817",
        "[::]:47817",
        "239.1.1.1:47817",
        "172.29.0.1:0",
    ] {
        let error = rejected(lab.replace(bind));
        assert!(
            error.ends_with("The join bind address is invalid"),
            "{bind}: {error}"
        );
        assert_eq!(before, fs::read(lab.config()).unwrap(), "{bind}");
        assert!(!lab.device.join("member.toml.previous").exists(), "{bind}");
    }
}

/// 公网单播绑定和公网 bootstrap 与私网地址走同一条路径：改写只替换值，不改变任何检查。
#[test]
fn a_public_unicast_bind_and_bootstrap_replace_like_a_private_one() {
    const PUBLIC_BIND: &str = "203.0.113.7:47817";
    const PUBLIC_BOOTSTRAP: &str = "198.51.100.9:6881";
    let lab = Lab::new("public");
    success(lab.join(&[]));
    let old = fs::read(lab.config()).unwrap();
    let joined = success(lab.join(&[
        OsStr::new("--bootstrap-endpoint"),
        OsStr::new(PUBLIC_BOOTSTRAP),
        OsStr::new("--bind"),
        OsStr::new(PUBLIC_BIND),
        OsStr::new("--replace-config"),
    ]));
    assert_eq!(joined["event"], "joined");
    assert_eq!(joined["bootstraps"], json!([PUBLIC_BOOTSTRAP]));
    let mut expected: Value = bee_local_config::toml_config::value_tree(&old).unwrap();
    expected["bind"] = json!([PUBLIC_BIND]);
    expected["bootstraps"][0]["endpoints"] = json!([PUBLIC_BOOTSTRAP]);
    let replaced: Value =
        bee_local_config::toml_config::value_tree(&fs::read(lab.config()).unwrap()).unwrap();
    assert_eq!(replaced, expected);
    assert!(replaced.get("scope").is_none());
    assert_eq!(
        old,
        fs::read(lab.device.join("member.toml.previous")).unwrap()
    );
}

/// 旧版 profile 里的 `"scope": "loopback"` 仍描述它自己声明的约束，非 loopback 地址被拒。
#[test]
fn a_legacy_loopback_scope_label_still_constrains_the_address() {
    let lab = Lab::new("legacy-loopback");
    let mut value: Value =
        bee_local_config::toml_config::value_tree(&fs::read(&lab.profile).unwrap()).unwrap();
    value["scope"] = json!("loopback");
    value["bind"] = json!(["127.0.0.1:47817"]);
    value["bootstrap_endpoints"] = json!(["127.0.0.2:47818"]);
    rewrite(
        &lab.profile,
        toml_edit::ser::to_string(&value).unwrap().as_bytes(),
    );
    let error = rejected(lab.join(&[OsStr::new("--bind"), OsStr::new("203.0.113.7:47817")]));
    assert!(
        error.ends_with("The join bind address is invalid"),
        "{error}"
    );
    assert!(!lab.config().exists());
    // 同一份 profile 里 loopback 地址照旧接受。
    success(lab.join(&[OsStr::new("--bind"), OsStr::new("127.0.0.1:47817")]));
}

/// 旧版 `"scope": "isolated"` 只是部署名字：读取时忽略，不阻断任何单播地址。
///
/// 忽略本身不是静默行为：进程在 stderr 留一行 `PROFILE_SCOPE_IGNORED`，stdout 仍是严格
/// 可解析的一行 JSON，因此只看 stdout 的调用方不会被打断。
#[test]
fn a_legacy_isolated_scope_label_does_not_restrict_the_address() {
    let lab = Lab::new("legacy-isolated");
    let mut value: Value =
        bee_local_config::toml_config::value_tree(&fs::read(&lab.profile).unwrap()).unwrap();
    value["scope"] = json!("isolated");
    rewrite(
        &lab.profile,
        toml_edit::ser::to_string(&value).unwrap().as_bytes(),
    );
    let output = lab.join(&[OsStr::new("--bind"), OsStr::new("203.0.113.7:47817")]);
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    // stdout 仍是单行 JSON：提示只走 stderr。
    assert_eq!(
        output.stdout.iter().filter(|byte| **byte == b'\n').count(),
        1
    );
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(stderr.contains("PROFILE_SCOPE_IGNORED"), "{stderr}");
    assert!(stderr.contains("isolated"), "{stderr}");
    let config: Value =
        bee_local_config::toml_config::value_tree(&fs::read(lab.config()).unwrap()).unwrap();
    assert_eq!(config["bind"], json!(["203.0.113.7:47817"]));
    assert!(config.get("scope").is_none());
}

/// 旧版 `"scope": "native"` 同样是部署名字，同样在 stderr 提示一次。
#[test]
fn a_legacy_native_scope_label_is_reported_but_not_enforced() {
    let lab = Lab::new("legacy-native");
    let mut value: Value =
        bee_local_config::toml_config::value_tree(&fs::read(&lab.profile).unwrap()).unwrap();
    value["scope"] = json!("native");
    rewrite(
        &lab.profile,
        toml_edit::ser::to_string(&value).unwrap().as_bytes(),
    );
    let output = lab.join(&[]);
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(stderr.contains("PROFILE_SCOPE_IGNORED"), "{stderr}");
    assert!(stderr.contains("native"), "{stderr}");
}

/// 当前文档不带 `scope`：既没有提示，也没有多余的 stderr 输出。
#[test]
fn a_profile_without_a_scope_stays_quiet_on_stderr() {
    let lab = Lab::new("legacy-none");
    let output = lab.join(&[]);
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    assert!(output.stderr.is_empty(), "{output:?}");
}
