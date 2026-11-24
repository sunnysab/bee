//! 固定入口 `init` / `join`：真实一次性子进程，自建 0700 目录，不联网也不需要 root。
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
    os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt, symlink},
    path::{Path, PathBuf},
    process::{Command, Output},
    time::{SystemTime, UNIX_EPOCH},
};

const NETWORK: [u8; 32] = [7; 32];
const BIND: &str = "127.0.0.1:47817";
const BOOTSTRAP: &str = "127.0.0.1:47818";
const PROFILE_BOOTSTRAP: &str = "127.0.0.1:47819";

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn wall() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

/// 每个测试自有的临时根目录；`temp_dir` 本身可能是符号链接，先规范化再用绝对路径。
struct Owned(PathBuf);
impl Owned {
    fn new(label: &str) -> Self {
        let path = std::env::temp_dir().join(format!(
            "bee-onboarding-{label}-{}-{:x}",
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

/// 测试自己的夹具需要改内容时先删再建，产品入口本身则从不覆盖。
fn rewrite(path: &Path, bytes: &[u8]) {
    fs::remove_file(path).unwrap();
    write(path, bytes);
}

fn mode(path: &Path) -> u32 {
    fs::symlink_metadata(path).unwrap().permissions().mode() & 0o777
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
    let line = String::from_utf8(output.stdout).unwrap();
    assert_eq!(line.lines().count(), 1, "{line}");
    serde_json::from_str(&line).unwrap()
}

/// 拒绝时退出码为 1、stdout 为空、stderr 只有一个稳定的前缀和错误码。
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

/// 一套隔离的 Authority、bootstrap 节点和设备身份；票据都用真实的 Authority 私钥签发。
struct Lab {
    /// 持有临时根目录，测试结束才删除。
    owned: Owned,
    authority: Identity,
    home: Identity,
    device: PathBuf,
    device_ticket: PathBuf,
}

impl Lab {
    fn new(label: &str) -> Self {
        let owned = Owned::new(label);
        let root = owned.0.clone();
        let authority = mesh_lab::identity::create(&root.join("authority")).unwrap();
        let home = mesh_lab::identity::create(&directory(&root, "home").join("identity")).unwrap();
        write(
            &root.join("home/home.ticket"),
            &ticket(&authority, home.public(), false),
        );
        let device = directory(&root, "device");
        let identity = mesh_lab::identity::create(&device.join("identity")).unwrap();
        let device_ticket = root.join("device.ticket");
        write(
            &device_ticket,
            &ticket(&authority, identity.public(), false),
        );
        Self {
            owned,
            authority,
            home,
            device,
            device_ticket,
        }
    }

    fn root(&self) -> &Path {
        &self.owned.0
    }

    fn profile(&self, endpoints: Option<[&str; 1]>) -> PathBuf {
        let mut value = json!({
            "alias": "lab-home",
            "network": hex(&NETWORK),
            "authorities": [hex(&self.authority.public())],
            "bootstrap": {
                "public": hex(&self.home.public()),
                "ticket_file": self.root().join("home/home.ticket"),
            },
            "bind": [BIND],
            "scope": "loopback",
        });
        if let Some([endpoint]) = endpoints {
            value["bootstrap_endpoints"] = json!([endpoint]);
        }
        let path = self.root().join("network.json");
        if path.exists() {
            fs::remove_file(&path).unwrap();
        }
        write(&path, &serde_json::to_vec(&value).unwrap());
        path
    }

    fn join(&self, profile: &Path, extra: &[&OsStr]) -> Output {
        let mut args = vec![
            OsStr::new("join"),
            OsStr::new("--ticket"),
            self.device_ticket.as_os_str(),
            OsStr::new("--network"),
            profile.as_os_str(),
        ];
        args.extend_from_slice(extra);
        args.push(self.device.as_os_str());
        cli(&args)
    }
}

fn ticket(authority: &Identity, subject: [u8; 32], revoked: bool) -> Vec<u8> {
    let now = wall();
    let claims = TicketClaims {
        network: NETWORK,
        subject,
        revision: if revoked { 2 } else { 1 },
        not_before: now.saturating_sub(1),
        expires: u64::MAX,
        relay: !revoked,
        data: !revoked,
        revoked,
    };
    Ticket::sign(claims, authority).unwrap().encode().unwrap()
}

#[test]
fn init_creates_one_identity_and_never_replaces_it() {
    let lab = Lab::new("init");
    let profile = lab.profile(None);
    fs::remove_file(lab.device.join("identity")).unwrap();
    let output = cli(&[
        OsStr::new("init"),
        profile.as_os_str(),
        lab.device.as_os_str(),
    ]);
    let value = success(output);
    assert_eq!(value["event"], "initialized");
    assert_eq!(value["network"], hex(&NETWORK));
    assert_eq!(
        value["identity_file"],
        json!(lab.device.join("identity").to_string_lossy())
    );
    assert_eq!(
        value["next"],
        "request a ticket for this public key, then run bee join"
    );
    assert_eq!(value.as_object().unwrap().len(), 6);
    let identity = mesh_lab::identity::load(&lab.device.join("identity")).unwrap();
    assert_eq!(value["public"], hex(&identity.public()));
    assert_eq!(value["node"], hex(&identity.id()));
    assert_eq!(mode(&lab.device.join("identity")), 0o600);
    assert_eq!(mode(&lab.device), 0o700);

    // 第二次 init 不覆盖、不重新生成密钥，也不改动任何字节。
    let before = fs::read(lab.device.join("identity")).unwrap();
    let error = rejected(cli(&[
        OsStr::new("init"),
        profile.as_os_str(),
        lab.device.as_os_str(),
    ]));
    assert!(error.ends_with("INIT_IDENTITY_EXISTS"), "{error}");
    assert_eq!(before, fs::read(lab.device.join("identity")).unwrap());

    // 身份文件位置上的符号链接同样不会被跟随或替换。
    let other = directory(lab.root(), "other");
    let other_identity = mesh_lab::identity::create(&other.join("identity")).unwrap();
    symlink(
        other.join("identity"),
        lab.device.join("identity").with_file_name("link"),
    )
    .unwrap();
    let error = rejected(cli(&[
        OsStr::new("init"),
        profile.as_os_str(),
        other.as_os_str(),
    ]));
    assert!(error.ends_with("INIT_IDENTITY_EXISTS"), "{error}");
    assert_eq!(
        other_identity.id(),
        mesh_lab::identity::load(&other.join("identity"))
            .unwrap()
            .id()
    );
}

#[test]
fn join_writes_one_protected_member_configuration_and_refuses_a_second_one() {
    let lab = Lab::new("join");
    let profile = lab.profile(Some([PROFILE_BOOTSTRAP]));
    let value = success(lab.join(
        &profile,
        &[OsStr::new("--bootstrap"), OsStr::new(BOOTSTRAP)],
    ));
    assert_eq!(value["event"], "joined");
    assert_eq!(value["network"], hex(&NETWORK));
    assert_eq!(
        value["member_config"],
        json!(lab.device.join("member.json").to_string_lossy())
    );
    assert_eq!(value["bootstraps"], json!([BOOTSTRAP]));
    assert_eq!(value["public_deployment_allowed"], json!(false));
    assert_eq!(
        value["first_start"],
        "run bee.service once to create state; later starts restore only"
    );

    let config_path = lab.device.join("member.json");
    assert_eq!(mode(&config_path), 0o600);
    assert!(
        !fs::symlink_metadata(&config_path)
            .unwrap()
            .file_type()
            .is_symlink()
    );
    let bytes = fs::read(&config_path).unwrap();
    let config: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(config.as_object().unwrap().len(), 9);
    assert_eq!(config["initialize"], json!(true));
    assert_eq!(config["control_socket"], json!("/run/bee/member.sock"));
    assert_eq!(config["scope"], json!("loopback"));
    assert_eq!(config["roots"], json!([hex(&lab.authority.public())]));
    assert_eq!(config["bind"], json!([BIND]));
    assert_eq!(
        config["ticket_file"],
        json!(lab.device_ticket.to_string_lossy())
    );
    assert_eq!(
        config["identity_file"],
        json!(lab.device.join("identity").to_string_lossy())
    );
    assert_eq!(
        config["state_dir"],
        json!(lab.device.join("state").to_string_lossy())
    );
    assert_eq!(mode(&lab.device.join("state")), 0o700);
    assert_eq!(
        config["bootstraps"],
        json!([{
            "ticket_file": lab.root().join("home/home.ticket").to_string_lossy(),
            "endpoints": [BOOTSTRAP],
        }])
    );

    // 即使内容完全相同也拒绝重复 join，既有文件一个字节都不改。
    let error = rejected(lab.join(
        &profile,
        &[OsStr::new("--bootstrap"), OsStr::new(BOOTSTRAP)],
    ));
    assert!(error.ends_with("JOIN_CONFIG_EXISTS"), "{error}");
    assert_eq!(bytes, fs::read(&config_path).unwrap());

    // 省略 --bootstrap 时使用 profile 里钉住的候选地址。
    let second = directory(lab.root(), "device-b");
    let identity = mesh_lab::identity::create(&second.join("identity")).unwrap();
    let second_ticket = lab.root().join("device-b.ticket");
    write(
        &second_ticket,
        &ticket(&lab.authority, identity.public(), false),
    );
    let output = cli(&[
        OsStr::new("join"),
        OsStr::new("--ticket"),
        second_ticket.as_os_str(),
        OsStr::new("--network"),
        profile.as_os_str(),
        second.as_os_str(),
    ]);
    assert_eq!(success(output)["bootstraps"], json!([PROFILE_BOOTSTRAP]));
}

#[test]
fn join_rejects_tickets_and_bootstraps_that_do_not_match_the_pinned_identities() {
    let lab = Lab::new("mismatch");
    let profile = lab.profile(None);
    // 票据签给了另一台设备：本地身份不能使用别人的成员资格。
    rewrite(
        &lab.device_ticket,
        &ticket(&lab.authority, lab.home.public(), false),
    );
    let error = rejected(lab.join(&profile, &[]));
    assert!(error.ends_with("JOIN_TICKET_MISMATCH"), "{error}");
    assert!(!lab.device.join("member.json").exists());

    // 恢复本设备自己的票据，改让 profile 钉住另一个 bootstrap 公钥。
    let identity = mesh_lab::identity::load(&lab.device.join("identity")).unwrap();
    rewrite(
        &lab.device_ticket,
        &ticket(&lab.authority, identity.public(), false),
    );
    let mut value: Value = serde_json::from_slice(&fs::read(&profile).unwrap()).unwrap();
    value["bootstrap"]["public"] = json!(hex(&lab.authority.public()));
    rewrite(&profile, &serde_json::to_vec(&value).unwrap());
    let error = rejected(lab.join(&profile, &[]));
    assert!(
        error.ends_with("JOIN_BOOTSTRAP_IDENTITY_MISMATCH"),
        "{error}"
    );
    assert!(!lab.device.join("member.json").exists());

    // 撤销的自身票据同样不建立成员配置。
    value["bootstrap"]["public"] = json!(hex(&lab.home.public()));
    rewrite(&profile, &serde_json::to_vec(&value).unwrap());
    rewrite(
        &lab.device_ticket,
        &ticket(&lab.authority, identity.public(), true),
    );
    let error = rejected(lab.join(&profile, &[]));
    assert!(error.ends_with("JOIN_TICKET_MISMATCH"), "{error}");
    assert!(!lab.device.join("member.json").exists());
}

#[test]
fn join_rejects_wildcard_multicast_and_malformed_addresses() {
    let lab = Lab::new("address");
    let profile = lab.profile(None);
    for (flag, value) in [
        ("--bind", "0.0.0.0:47817"),
        ("--bind", "[::]:47817"),
        ("--bind", "239.1.1.1:47817"),
        ("--bind", "127.0.0.1:0"),
        ("--bind", "192.0.2.1:47817"),
        ("--bootstrap", "0.0.0.0:47818"),
        ("--bootstrap", "239.1.1.1:47818"),
        ("--bootstrap", "127.0.0.1:0"),
        ("--bootstrap", "192.0.2.1:47818"),
        ("--bootstrap", "not-an-address"),
    ] {
        let error = rejected(lab.join(&profile, &[OsStr::new(flag), OsStr::new(value)]));
        let expected = if flag == "--bind" {
            "JOIN_BIND_ADDRESS"
        } else {
            "JOIN_BOOTSTRAP_ADDRESS"
        };
        assert!(error.ends_with(expected), "{value}: {error}");
        assert!(!lab.device.join("member.json").exists());
    }
}

#[test]
fn missing_extra_or_reordered_arguments_fail_before_any_file_is_written() {
    let lab = Lab::new("arguments");
    let profile = lab.profile(None);
    let device = lab.device.as_os_str();
    let ticket_path = lab.device_ticket.as_os_str();
    let profile_path = profile.as_os_str();
    for args in [
        vec![OsStr::new("init")],
        vec![OsStr::new("init"), profile_path],
        vec![OsStr::new("init"), profile_path, device, device],
        vec![OsStr::new("join")],
        vec![OsStr::new("join"), OsStr::new("--ticket"), ticket_path],
        vec![
            OsStr::new("join"),
            OsStr::new("--network"),
            profile_path,
            device,
        ],
        vec![
            OsStr::new("join"),
            OsStr::new("--network"),
            profile_path,
            OsStr::new("--ticket"),
            ticket_path,
            device,
        ],
        vec![
            OsStr::new("join"),
            OsStr::new("--ticket"),
            ticket_path,
            OsStr::new("--network"),
            profile_path,
        ],
        vec![
            OsStr::new("join"),
            OsStr::new("--ticket"),
            ticket_path,
            OsStr::new("--network"),
            profile_path,
            device,
            device,
        ],
        vec![
            OsStr::new("join"),
            OsStr::new("--ticket"),
            ticket_path,
            OsStr::new("--network"),
            profile_path,
            OsStr::new("--unknown"),
            OsStr::new("value"),
            device,
        ],
    ] {
        let error = rejected(cli(&args));
        assert_eq!(error, "BAD_ONBOARDING_ARGUMENTS");
    }
    assert!(!lab.device.join("member.json").exists());
}
