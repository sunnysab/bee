//! 固定入口 `init` / `join` / `discovery`：真实一次性子进程，自建 0700 目录，不联网也不需要 root。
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
    os::unix::fs::symlink,
    path::{Path, PathBuf},
    process::Output,
};

const NETWORK: bee_core::NetworkId = [7; 6];
const BIND: &str = "127.0.0.1:47817";
const BOOTSTRAP: &str = "127.0.0.1:47818";
const PROFILE_BOOTSTRAP: &str = "127.0.0.1:47819";
/// 私有 DHT 的唯一受信 bootstrap 地址；所有用例都落在 loopback scope 内。
const DHT_BOOTSTRAP: &str = "127.0.0.1:47820";

/// 一套隔离的 Authority、bootstrap 节点和设备身份；票据都用真实的 Authority 私钥签发。
struct Lab {
    /// 持有临时根目录，测试结束才删除。
    owned: OwnedDir,
    authority: Identity,
    home: Identity,
    /// 只出现在 profile 的私有 DHT bootstrap 位置，票据单独签发。
    bootstrap: Identity,
    device: PathBuf,
    device_ticket: PathBuf,
}

impl Lab {
    fn new(label: &str) -> Self {
        let owned = OwnedDir::new(&format!("bee-onboarding-{label}"));
        let root = owned.path();
        let authority = bee_local_config::identity::create(&root.join("authority")).unwrap();
        let home =
            bee_local_config::identity::create(&directory(root, "home").join("identity")).unwrap();
        write(
            &root.join("home/home.ticket"),
            &ticket(&authority, home.public(), false),
        );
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
        Self {
            owned,
            authority,
            home,
            bootstrap,
            device,
            device_ticket,
        }
    }

    fn root(&self) -> &Path {
        self.owned.path()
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
        let path = self.root().join("network.toml");
        if path.exists() {
            fs::remove_file(&path).unwrap();
        }
        write(&path, toml_edit::ser::to_string(&value).unwrap().as_bytes());
        path
    }

    /// 私有 DHT 使用自己签发的 bootstrap 票据，不与成员引导用的票据混用；地址固定落在
    /// loopback 内，测试因此不需要命令行 `--bootstrap-endpoint`。
    fn discovery_profile(&self, dht: Value) -> PathBuf {
        let mut value: Value =
            bee_local_config::toml_config::value_tree(&fs::read(self.profile(None)).unwrap())
                .unwrap();
        value["bootstrap"] = json!({
            "public": hex(&self.bootstrap.public()),
            "ticket_file": self.root().join("bootstrap.ticket"),
        });
        value["bootstrap_endpoints"] = json!([BOOTSTRAP]);
        value["dht_bootstrap"] = dht;
        let path = self.root().join("discovery.toml");
        if path.exists() {
            fs::remove_file(&path).unwrap();
        }
        write(&path, toml_edit::ser::to_string(&value).unwrap().as_bytes());
        path
    }

    fn discovery(&self, profile: &Path) -> Output {
        cli(&[
            OsStr::new("member"),
            OsStr::new("discovery"),
            OsStr::new("--json"),
            profile.as_os_str(),
            self.device.as_os_str(),
        ])
    }

    fn join(&self, profile: &Path, extra: &[&OsStr]) -> Output {
        let mut args = vec![
            OsStr::new("member"),
            OsStr::new("join"),
            OsStr::new("--json"),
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
    common::onboarding::ticket(authority, NETWORK, subject, revoked)
}

#[test]
fn profile_rejects_json_duplicates_unknowns_and_invalid_types() {
    let lab = Lab::new("strict-profile");
    let profile = lab.profile(None);
    let valid = fs::read(&profile).unwrap();
    let text = std::str::from_utf8(&valid).unwrap();
    let unknown = format!("unexpected = true\n{text}");
    let duplicate = format!("alias = \"other\"\n{text}");
    let wrong_type = text.replace("alias = \"lab-home\"", "alias = true");
    assert_ne!(wrong_type, text);
    // 每个用例写明自己该被哪一类错误拒绝：未知字段与其余解析失败不是同一种失败。
    for (bytes, expected) in [
        (
            &br#"{"alias":"lab-home"}"#[..],
            "The network profile cannot be parsed",
        ),
        (
            unknown.as_bytes(),
            "The network profile has an unknown field",
        ),
        (duplicate.as_bytes(), "The network profile cannot be parsed"),
        (
            wrong_type.as_bytes(),
            "The network profile cannot be parsed",
        ),
        (&[0xff][..], "The network profile cannot be parsed"),
    ] {
        rewrite(&profile, bytes);
        let error = rejected(lab.join(&profile, &[]));
        assert!(error.contains(expected), "{error}");
        assert!(!lab.device.join("member.toml").exists());
    }
}

#[test]
fn init_creates_one_identity_and_never_replaces_it() {
    let lab = Lab::new("init");
    let profile = lab.profile(None);
    fs::remove_file(lab.device.join("identity")).unwrap();
    let output = cli(&[
        OsStr::new("member"),
        OsStr::new("init"),
        OsStr::new("--json"),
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
        "request a ticket for this public key, then run bee member join"
    );
    assert_eq!(value.as_object().unwrap().len(), 6);
    let identity = bee_local_config::identity::load(&lab.device.join("identity")).unwrap();
    assert_eq!(value["public"], hex(&identity.public()));
    assert_eq!(value["node"], hex(&identity.id()));
    assert_eq!(mode(&lab.device.join("identity")), 0o600);
    assert_eq!(mode(&lab.device), 0o700);

    // 第二次 init 不覆盖、不重新生成密钥，也不改动任何字节。
    let before = fs::read(lab.device.join("identity")).unwrap();
    let error = rejected(cli(&[
        OsStr::new("member"),
        OsStr::new("init"),
        OsStr::new("--json"),
        profile.as_os_str(),
        lab.device.as_os_str(),
    ]));
    assert!(
        error.ends_with("The local identity already exists"),
        "{error}"
    );
    assert_eq!(before, fs::read(lab.device.join("identity")).unwrap());

    // 身份文件位置上的符号链接同样不会被跟随或替换。
    let other = directory(lab.root(), "other");
    let other_identity = bee_local_config::identity::create(&other.join("identity")).unwrap();
    symlink(
        other.join("identity"),
        lab.device.join("identity").with_file_name("link"),
    )
    .unwrap();
    let error = rejected(cli(&[
        OsStr::new("member"),
        OsStr::new("init"),
        OsStr::new("--json"),
        profile.as_os_str(),
        other.as_os_str(),
    ]));
    assert!(
        error.ends_with("The local identity already exists"),
        "{error}"
    );
    assert_eq!(
        other_identity.id(),
        bee_local_config::identity::load(&other.join("identity"))
            .unwrap()
            .id()
    );
}

#[test]
fn join_writes_one_protected_member_configuration() {
    let lab = Lab::new("join");
    let profile = lab.profile(Some([PROFILE_BOOTSTRAP]));
    let value = success(lab.join(
        &profile,
        &[OsStr::new("--bootstrap-endpoint"), OsStr::new(BOOTSTRAP)],
    ));
    assert_eq!(value["event"], "joined");
    assert_eq!(value["network"], hex(&NETWORK));
    assert_eq!(
        value["member_config"],
        json!(lab.device.join("member.toml").to_string_lossy())
    );
    assert_eq!(value["bootstraps"], json!([BOOTSTRAP]));
    assert_eq!(
        value["first_start"],
        "start the member with the reported member_config path; join does not change service configuration"
    );

    let config_path = lab.device.join("member.toml");
    assert_eq!(mode(&config_path), 0o600);
    assert!(
        !fs::symlink_metadata(&config_path)
            .unwrap()
            .file_type()
            .is_symlink()
    );
    let bytes = fs::read(&config_path).unwrap();
    let text = std::str::from_utf8(&bytes).unwrap();
    for comment in [
        "# Bee 成员配置",
        "# 成员私钥文件",
        "# 本成员票据",
        "# 受信任的 Authority",
        "# 成员持久状态",
        "# 本成员监听",
        "# 首次启动",
        "# 同用户管理",
        "# 受信的引导节点",
        "# 引导节点的票据",
        "# 引导节点的候选地址",
    ] {
        assert!(text.contains(comment), "missing {comment}");
    }
    let config: Value = bee_local_config::toml_config::value_tree(&bytes).unwrap();
    assert_eq!(config["alias"], "lab-home");
    assert_eq!(config["initialize"], json!(true));
    assert_eq!(
        config["control_socket"],
        json!(format!("/run/bee/{}/member.sock", hex(&NETWORK)))
    );
    // 成员配置不再携带 `scope`：地址合法性由传输策略判断，不由部署范围标签判断。
    assert!(config.get("scope").is_none());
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

    // 省略 --bootstrap-endpoint 时使用 profile 里钉住的候选地址。
    let second = directory(lab.root(), "device-b");
    let identity = bee_local_config::identity::create(&second.join("identity")).unwrap();
    let second_ticket = lab.root().join("device-b.ticket");
    write(
        &second_ticket,
        &ticket(&lab.authority, identity.public(), false),
    );
    let output = cli(&[
        OsStr::new("member"),
        OsStr::new("join"),
        OsStr::new("--json"),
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
    assert!(
        error.ends_with("The invitation does not match the member or network"),
        "{error}"
    );
    assert!(!lab.device.join("member.toml").exists());

    // 恢复本设备自己的票据，改让 profile 钉住另一个 bootstrap 公钥。
    let identity = bee_local_config::identity::load(&lab.device.join("identity")).unwrap();
    rewrite(
        &lab.device_ticket,
        &ticket(&lab.authority, identity.public(), false),
    );
    let mut value: Value =
        bee_local_config::toml_config::value_tree(&fs::read(&profile).unwrap()).unwrap();
    value["bootstrap"]["public"] = json!(hex(&lab.authority.public()));
    rewrite(
        &profile,
        toml_edit::ser::to_string(&value).unwrap().as_bytes(),
    );
    let error = rejected(lab.join(&profile, &[]));
    assert!(
        error.ends_with("The bootstrap identity does not match the profile"),
        "{error}"
    );
    assert!(!lab.device.join("member.toml").exists());

    // 撤销的自身票据同样不建立成员配置。
    value["bootstrap"]["public"] = json!(hex(&lab.home.public()));
    rewrite(
        &profile,
        toml_edit::ser::to_string(&value).unwrap().as_bytes(),
    );
    rewrite(
        &lab.device_ticket,
        &ticket(&lab.authority, identity.public(), true),
    );
    let error = rejected(lab.join(&profile, &[]));
    assert!(
        error.ends_with("The invitation does not match the member or network"),
        "{error}"
    );
    assert!(!lab.device.join("member.toml").exists());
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
        ("--bootstrap-endpoint", "0.0.0.0:47818"),
        ("--bootstrap-endpoint", "239.1.1.1:47818"),
        ("--bootstrap-endpoint", "127.0.0.1:0"),
        ("--bootstrap-endpoint", "192.0.2.1:47818"),
        ("--bootstrap-endpoint", "not-an-address"),
    ] {
        let error = rejected(lab.join(&profile, &[OsStr::new(flag), OsStr::new(value)]));
        let expected = if flag == "--bind" {
            "The join bind address is invalid"
        } else {
            "The bootstrap address is invalid"
        };
        assert!(error.ends_with(expected), "{value}: {error}");
        assert!(!lab.device.join("member.toml").exists());
    }
}

#[test]
fn missing_extra_or_conflicting_arguments_fail_before_any_file_is_written() {
    let lab = Lab::new("arguments");
    let profile = lab.profile(None);
    let device = lab.device.as_os_str();
    let ticket_path = lab.device_ticket.as_os_str();
    let profile_path = profile.as_os_str();
    for args in [
        vec![OsStr::new("member"), OsStr::new("init")],
        vec![
            OsStr::new("member"),
            OsStr::new("init"),
            OsStr::new("--json"),
            profile_path,
        ],
        vec![
            OsStr::new("member"),
            OsStr::new("init"),
            OsStr::new("--json"),
            profile_path,
            device,
            device,
        ],
        vec![OsStr::new("member"), OsStr::new("join")],
        vec![
            OsStr::new("member"),
            OsStr::new("join"),
            OsStr::new("--json"),
            OsStr::new("--ticket"),
            ticket_path,
        ],
        vec![
            OsStr::new("member"),
            OsStr::new("join"),
            OsStr::new("--json"),
            OsStr::new("--network"),
            profile_path,
            device,
        ],
        vec![
            OsStr::new("member"),
            OsStr::new("join"),
            OsStr::new("--json"),
            OsStr::new("--network"),
            profile_path,
            OsStr::new("--ticket"),
            ticket_path,
            OsStr::new("--package"),
            device,
            device,
        ],
        vec![
            OsStr::new("member"),
            OsStr::new("join"),
            OsStr::new("--json"),
            OsStr::new("--ticket"),
            ticket_path,
            OsStr::new("--network"),
            profile_path,
        ],
        vec![
            OsStr::new("member"),
            OsStr::new("join"),
            OsStr::new("--json"),
            OsStr::new("--ticket"),
            ticket_path,
            OsStr::new("--network"),
            profile_path,
            device,
            device,
        ],
        vec![
            OsStr::new("member"),
            OsStr::new("join"),
            OsStr::new("--json"),
            OsStr::new("--ticket"),
            ticket_path,
            OsStr::new("--network"),
            profile_path,
            OsStr::new("--unknown"),
            OsStr::new("value"),
            device,
        ],
    ] {
        let output = cli(&args);
        assert_eq!(output.status.code(), Some(2), "{args:?}");
        assert!(output.stdout.is_empty());
        assert!(String::from_utf8_lossy(&output.stderr).contains("Usage:"));
    }
    assert!(!lab.device.join("member.toml").exists());
}

#[cfg(feature = "connectivity")]
#[test]
fn discovery_creates_one_private_secret_and_seed_list_and_never_replaces_them() {
    let lab = Lab::new("discovery");
    let profile = lab.discovery_profile(json!([DHT_BOOTSTRAP]));
    let value = success(lab.discovery(&profile));
    let secret_file = lab.device.join("discovery.secret");
    let seeds_file = lab.device.join("discovery.seeds");
    assert_eq!(value["event"], "discovery_ready");
    assert_eq!(value["network"], hex(&NETWORK));
    assert_eq!(value["secret_file"], json!(secret_file.to_string_lossy()));
    assert_eq!(value["seeds_file"], json!(seeds_file.to_string_lossy()));
    assert_eq!(value["bootstrap"], json!([DHT_BOOTSTRAP]));
    assert_eq!(value["announce"], json!(false));
    assert_eq!(value.as_object().unwrap().len(), 6);

    // 两份材料都是 0600 普通文件，不是符号链接；输出里没有任何密钥字节。
    let secret = fs::read(&secret_file).unwrap();
    let seeds = fs::read(&seeds_file).unwrap();
    assert_eq!(mode(&secret_file), 0o600);
    assert_eq!(mode(&seeds_file), 0o600);
    for path in [&secret_file, &seeds_file] {
        assert!(!fs::symlink_metadata(path).unwrap().file_type().is_symlink());
    }
    assert_eq!(secret.len(), 74);
    assert_eq!(&secret[..4], b"SECR");
    assert_eq!(&seeds[..4], b"SEED");
    let encoded = serde_json::to_vec(&value).unwrap();
    assert!(!encoded.windows(4).any(|window| window == b"SECR"));
    assert!(!encoded.windows(4).any(|window| window == b"SEED"));

    // 第二次 discovery 被拒绝，密钥文件一个字节都不改。
    let error = rejected(lab.discovery(&profile));
    assert!(
        error.ends_with("The discovery secret already exists"),
        "{error}"
    );
    assert_eq!(secret, fs::read(&secret_file).unwrap());
    assert_eq!(seeds, fs::read(&seeds_file).unwrap());
}

#[cfg(feature = "connectivity-dht")]
#[test]
fn join_wires_the_private_dht_only_after_the_discovery_material_exists() {
    let lab = Lab::new("dht-join");
    let profile = lab.discovery_profile(json!([DHT_BOOTSTRAP]));
    // 发现材料缺失时拒绝写出成员配置，也不留下半成品。
    let error = rejected(lab.join(&profile, &[]));
    assert!(
        error.ends_with("The discovery materials are required"),
        "{error}"
    );
    assert!(!lab.device.join("member.toml").exists());

    success(lab.discovery(&profile));
    success(lab.join(&profile, &[]));
    let bytes = fs::read(lab.device.join("member.toml")).unwrap();
    let text = std::str::from_utf8(&bytes).unwrap();
    for comment in [
        "# 成员自动发现配置",
        "# 私有 DHT",
        "# 私有发现密钥",
        "# 受信发现种子",
        "# 受信 DHT",
        "# 是否允许公告",
    ] {
        assert!(text.contains(comment), "missing {comment}");
    }
    let config: Value = bee_local_config::toml_config::value_tree(&bytes).unwrap();
    let dht = &config["connectivity"]["dht"];
    assert_eq!(config["alias"], "lab-home");
    assert_eq!(dht["announce"], json!(false));
    // 已退役的 `allow_unverified_announce` 不再写出：公告路径自己比对 DHT 已确认的 WAN。
    assert!(dht.get("allow_unverified_announce").is_none(), "{dht:?}");
    assert_eq!(
        dht["secret_file"],
        json!(lab.device.join("discovery.secret").to_string_lossy())
    );
    // 声明 `seeds_file` 后启动只允许该文件里的票据作种子；缺了它会回落到全部受信成员。
    let seeds_file = lab.device.join("discovery.seeds");
    assert_eq!(dht["seeds_file"], json!(seeds_file.to_string_lossy()));
    assert!(Path::new(dht["seeds_file"].as_str().unwrap()).is_absolute());
    assert_eq!(
        Path::new(dht["seeds_file"].as_str().unwrap()).parent(),
        Some(lab.device.as_path()),
        "seeds_file 指向状态目录下的 discovery.seeds"
    );
    assert!(seeds_file.is_file());
    assert_eq!(dht["bootstrap"], json!([DHT_BOOTSTRAP]));
    assert_eq!(
        config["connectivity"].as_object().unwrap().len(),
        1,
        "私有 DHT 是唯一接线的后端"
    );
}

/// `--announce` 与 profile 的 `"announce": true` 都只影响 `dht.announce`，不改其它字段。
#[cfg(feature = "connectivity-dht")]
#[test]
fn the_announce_opt_in_reaches_the_member_dht_configuration() {
    for (flag, profile_announce, expected) in [
        (false, false, false),
        (true, false, true),
        (false, true, true),
        (true, true, true),
    ] {
        let lab = Lab::new(&format!("announce-{flag}-{profile_announce}"));
        let profile = lab.discovery_profile(json!([DHT_BOOTSTRAP]));
        if profile_announce {
            let mut value: Value =
                bee_local_config::toml_config::value_tree(&fs::read(&profile).unwrap()).unwrap();
            value["announce"] = json!(true);
            rewrite(
                &profile,
                toml_edit::ser::to_string(&value).unwrap().as_bytes(),
            );
        }
        success(lab.discovery(&profile));
        let extra: Vec<&OsStr> = if flag {
            vec![OsStr::new("--announce")]
        } else {
            vec![]
        };
        success(lab.join(&profile, &extra));
        let config: Value = bee_local_config::toml_config::value_tree(
            &fs::read(lab.device.join("member.toml")).unwrap(),
        )
        .unwrap();
        let dht = &config["connectivity"]["dht"];
        assert_eq!(
            dht["announce"],
            json!(expected),
            "{flag}/{profile_announce}"
        );
        // 公告开关只写 `announce`：兼容用的退役键不再出现。
        assert!(
            dht.get("allow_unverified_announce").is_none(),
            "{flag}/{profile_announce}: {dht:?}"
        );
        // 公告开关只碰这一个字段：其它接线原样不变。
        assert_eq!(config["bind"], json!([BIND]), "{flag}/{profile_announce}");
        assert!(config.get("scope").is_none());
        assert_eq!(config["alias"], "lab-home");
    }
}

/// `discovery` 自己的输出也只是报告公告意愿，从不改写任何材料。
#[cfg(feature = "connectivity")]
#[test]
fn discovery_reports_the_announce_opt_in_without_changing_its_material() {
    let lab = Lab::new("discovery-announce");
    let profile = lab.discovery_profile(json!([DHT_BOOTSTRAP]));
    let quiet = success(lab.discovery(&profile));
    assert_eq!(quiet["announce"], json!(false));
    let secret = fs::read(lab.device.join("discovery.secret")).unwrap();
    let seeds = fs::read(lab.device.join("discovery.seeds")).unwrap();
    // 已建立的材料不会被第二次调用改写，无论开关如何。
    let error = rejected(lab.discovery(&profile));
    assert!(
        error.ends_with("The discovery secret already exists"),
        "{error}"
    );
    assert_eq!(
        secret,
        fs::read(lab.device.join("discovery.secret")).unwrap()
    );
    assert_eq!(seeds, fs::read(lab.device.join("discovery.seeds")).unwrap());
    // `--announce` 是合法形状，只是材料已存在所以仍然拒绝。
    let error = rejected(cli(&[
        OsStr::new("member"),
        OsStr::new("discovery"),
        OsStr::new("--json"),
        OsStr::new("--announce"),
        profile.as_os_str(),
        lab.device.as_os_str(),
    ]));
    assert!(
        error.ends_with("The discovery secret already exists"),
        "{error}"
    );
}

#[test]
fn profiles_without_a_trusted_dht_bootstrap_keep_the_previous_member_configuration() {
    let lab = Lab::new("no-dht");
    success(lab.join(&lab.profile(Some([PROFILE_BOOTSTRAP])), &[]));
    let config: Value = bee_local_config::toml_config::value_tree(
        &fs::read(lab.device.join("member.toml")).unwrap(),
    )
    .unwrap();
    assert!(config.get("connectivity").is_none());
    assert_eq!(config["alias"], "lab-home");
}

#[test]
fn dht_bootstrap_must_be_a_literal_ipv4_inside_the_profile_scope() {
    let lab = Lab::new("dht-address");
    // 公开地址落在 loopback scope 之外，域名和 IPv6 都不是字面 IPv4，端口 0 不可用。
    for dht in [
        json!(["1.1.1.1:6881"]),
        json!(["example.invalid:6881"]),
        json!(["[::1]:6881"]),
        json!(["127.0.0.1:0"]),
        json!(["0.0.0.0:6881"]),
        json!([]),
    ] {
        let profile = lab.discovery_profile(dht);
        let error = rejected(lab.join(&profile, &[]));
        assert!(
            error.ends_with("The network profile DHT bootstrap is invalid"),
            "{error}"
        );
        assert!(!lab.device.join("member.toml").exists());
        #[cfg(feature = "connectivity")]
        {
            let error = rejected(lab.discovery(&profile));
            assert!(
                error.ends_with("The network profile DHT bootstrap is invalid"),
                "{error}"
            );
            assert!(!lab.device.join("discovery.secret").exists());
            assert!(!lab.device.join("discovery.seeds").exists());
        }
    }
}

#[cfg(feature = "connectivity")]
#[test]
fn discovery_imports_the_same_secret_and_rolls_back_on_seed_conflict() {
    let lab = Lab::new("discovery-import");
    let profile = lab.discovery_profile(json!([DHT_BOOTSTRAP]));
    success(lab.discovery(&profile));
    let source = lab.device.join("discovery.secret");
    let destination = directory(lab.root(), "second-device");
    bee_local_config::identity::create(&destination.join("identity")).unwrap();
    let run = || {
        cli(&[
            OsStr::new("member"),
            OsStr::new("discovery"),
            OsStr::new("--json"),
            OsStr::new("--secret"),
            source.as_os_str(),
            profile.as_os_str(),
            destination.as_os_str(),
        ])
    };
    success(run());
    assert_eq!(
        fs::read(&source).unwrap(),
        fs::read(destination.join("discovery.secret")).unwrap()
    );
    assert_eq!(mode(&destination.join("discovery.secret")), 0o600);
    fs::remove_file(destination.join("discovery.secret")).unwrap();
    let error = rejected(run());
    assert!(
        error.ends_with("The discovery seeds already exist"),
        "{error}"
    );
    assert!(!destination.join("discovery.secret").exists());
    assert!(source.exists());
    // Creating a fresh random secret also rolls back if the seeds already exist.
    let error = rejected(cli(&[
        OsStr::new("member"),
        OsStr::new("discovery"),
        OsStr::new("--json"),
        profile.as_os_str(),
        destination.as_os_str(),
    ]));
    assert!(
        error.ends_with("The discovery seeds already exist"),
        "{error}"
    );
    assert!(!destination.join("discovery.secret").exists());
    // An already installed secret may explicitly be reused without being overwritten.
    fs::copy(&source, destination.join("discovery.secret")).unwrap();
    fs::remove_file(destination.join("discovery.seeds")).unwrap();
    let installed = destination.join("discovery.secret");
    success(cli(&[
        OsStr::new("member"),
        OsStr::new("discovery"),
        OsStr::new("--json"),
        OsStr::new("--secret"),
        installed.as_os_str(),
        profile.as_os_str(),
        destination.as_os_str(),
    ]));
    assert_eq!(fs::read(&installed).unwrap(), fs::read(&source).unwrap());
}

#[cfg(feature = "connectivity")]
#[test]
fn dht_profile_preserves_dns_names_for_member_discovery() {
    let lab = Lab::new("discovery-dns");
    let profile = lab.discovery_profile(json!(["router.example:6881"]));
    let mut value =
        bee_local_config::toml_config::value_tree(&fs::read(&profile).unwrap()).unwrap();
    value.as_object_mut().unwrap().remove("scope");
    rewrite(
        &profile,
        toml_edit::ser::to_string(&value).unwrap().as_bytes(),
    );
    success(lab.discovery(&profile));
    success(lab.join(&profile, &[]));
    let config = bee_local_config::toml_config::value_tree(
        &fs::read(lab.device.join("member.toml")).unwrap(),
    )
    .unwrap();
    assert_eq!(
        config["connectivity"]["dht"]["bootstrap"],
        json!(["router.example:6881"])
    );
}

#[cfg(not(feature = "connectivity"))]
#[test]
fn discovery_is_rejected_when_the_connectivity_feature_is_off() {
    let lab = Lab::new("no-connectivity");
    let profile = lab.discovery_profile(json!([DHT_BOOTSTRAP]));
    let error = rejected(lab.discovery(&profile));
    assert!(
        error.ends_with("Connectivity support is not enabled"),
        "{error}"
    );
    assert!(!lab.device.join("discovery.secret").exists());
    assert!(!lab.device.join("discovery.seeds").exists());
}
