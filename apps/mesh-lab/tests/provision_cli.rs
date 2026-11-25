//! Offline device provisioning through real one-shot CLI processes and the original verifier.
#![cfg(target_os = "linux")]
use mesh_core::membership::{TICKET_LEN, Ticket};
use serde_json::{Value, json};
use std::{
    ffi::OsStr,
    fs,
    io::Write,
    os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt, symlink},
    path::{Path, PathBuf},
    process::{Command, Output},
    time::{SystemTime, UNIX_EPOCH},
};

/// 参数错误与已存在都只走这一个前缀；调用方再核对具体错误码。
fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr)
        .trim_end()
        .to_owned()
}

struct Owned(PathBuf);
impl Owned {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "bee-provision-{}-{:x}",
            std::process::id(),
            u64::from_be_bytes(mesh_core::random().unwrap())
        ));
        fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
        Self(path)
    }
}
impl Drop for Owned {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}
fn cli(mode: &str, path: &Path) -> Output {
    Command::new("timeout")
        .args([
            "--kill-after=1s",
            "10s",
            env!("CARGO_BIN_EXE_mesh-lab"),
            mode,
        ])
        .arg(path)
        .output()
        .unwrap()
}

/// 同一个可执行文件，参数由调用方给全：形式 B 与 `network-profile` 都用它。
fn argv(arguments: &[&OsStr]) -> Output {
    Command::new("timeout")
        .args(["--kill-after=1s", "10s", env!("CARGO_BIN_EXE_mesh-lab")])
        .args(arguments)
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
fn rejected(output: Output) {
    assert_eq!(output.status.code(), Some(1));
    assert!(output.stdout.is_empty());
    assert!(String::from_utf8_lossy(&output.stderr).starts_with("PROVISION_FAILED: "));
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
fn config(dir: &Path, public: &Value) -> Value {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    json!({"authority_file":dir.join("authority"),"output_file":dir.join("member.ticket"),
        "network":"07".repeat(32),"subject_public":public["public"],"revision":1,
        "not_before":now.saturating_sub(1),"expires":u64::MAX,"relay":false,"data":true,"revoked":false})
}
fn array32(text: &str) -> [u8; 32] {
    std::array::from_fn(|index| u8::from_str_radix(&text[index * 2..index * 2 + 2], 16).unwrap())
}

#[test]
fn devices_keep_their_own_identities_and_original_verification_accepts_the_issued_ticket() {
    let owned = Owned::new();
    let dir = &owned.0;
    for name in ["device-a", "device-b"] {
        fs::DirBuilder::new()
            .mode(0o700)
            .create(dir.join(name))
            .unwrap();
    }
    let authority = success(cli("identity-create", &dir.join("authority")));
    let a = success(cli("identity-create", &dir.join("device-a/identity")));
    let b = success(cli("identity-create", &dir.join("device-b/identity")));
    assert_ne!(a["public"], b["public"]);
    for (path, created) in [
        (dir.join("authority"), &authority),
        (dir.join("device-a/identity"), &a),
        (dir.join("device-b/identity"), &b),
    ] {
        let before = fs::read(&path).unwrap();
        let shown = success(cli("identity-show", &path));
        assert_eq!(shown["event"], "identity_info");
        assert_eq!(shown.as_object().unwrap().len(), 4);
        for key in ["public", "node", "network"] {
            assert_eq!(shown[key], created[key]);
        }
        assert_eq!(before, fs::read(&path).unwrap());
        assert_eq!(fs::metadata(&path).unwrap().permissions().mode() & 0o077, 0);
    }
    let cfg = config(dir, &a);
    write(&dir.join("issue.json"), &serde_json::to_vec(&cfg).unwrap());
    let issued = success(cli("ticket-issue", &dir.join("issue.json")));
    assert_eq!(issued["event"], "ticket_issued");
    assert_eq!(issued["node"], a["node"]);
    assert_eq!(issued["public"], a["public"]);
    assert_eq!(issued.as_object().unwrap().len(), 9);
    let bytes = fs::read(dir.join("member.ticket")).unwrap();
    assert_eq!(bytes.len(), TICKET_LEN);
    let ticket = Ticket::decode(&bytes).unwrap();
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let root = array32(authority["public"].as_str().unwrap());
    ticket.verify([7; 32], &[root], now).unwrap();
    assert!(ticket.verify([8; 32], &[root], now).is_err());
    assert!(
        ticket
            .verify([7; 32], &[array32(b["public"].as_str().unwrap())], now)
            .is_err()
    );
    assert_eq!(
        ticket.claims.subject,
        array32(a["public"].as_str().unwrap())
    );
    assert_ne!(
        ticket.claims.subject,
        array32(b["public"].as_str().unwrap())
    );
    let wrong_sequence = dir.join("device-b/wrong-member.sequence");
    assert!(matches!(
        mesh_lab::Node::bind_member(
            mesh_lab::identity::load(&dir.join("device-b/identity")).unwrap(),
            mesh_lab::enrollment::Config {
                ticket: ticket.clone(),
                authorities: vec![root],
                sequence_file: wrong_sequence.clone(),
                legacy_mode: None,
            },
            &["127.0.0.1:0".parse().unwrap()],
            mesh_lab::NetScope::LoopbackLab,
            mesh_lab::Limits::default(),
            now,
            0,
        ),
        Err(mesh_core::Error::Invalid("SELF_TICKET_MISMATCH"))
    ));
    assert!(!wrong_sequence.exists());
    assert!(!wrong_sequence.with_extension("sequence.auth").exists());
    let member = mesh_lab::Node::bind_member(
        mesh_lab::identity::load(&dir.join("device-a/identity")).unwrap(),
        mesh_lab::enrollment::Config {
            ticket: ticket.clone(),
            authorities: vec![root],
            sequence_file: dir.join("device-a/member.sequence"),
            legacy_mode: None,
        },
        &["127.0.0.1:0".parse().unwrap()],
        mesh_lab::NetScope::LoopbackLab,
        mesh_lab::Limits::default(),
        now,
        0,
    )
    .unwrap();
    assert_eq!(member.id(), array32(a["node"].as_str().unwrap()));
    drop(member);
    assert_eq!(ticket.claims.expires, u64::MAX);
    assert!(!ticket.claims.relay);
    assert_eq!(
        fs::metadata(dir.join("member.ticket"))
            .unwrap()
            .permissions()
            .mode()
            & 0o077,
        0
    );
    rejected(cli("ticket-issue", &dir.join("issue.json")));
    assert_eq!(bytes, fs::read(dir.join("member.ticket")).unwrap());
}

#[test]
fn invalid_issuance_does_not_publish_a_ticket_or_modify_the_authority() {
    let owned = Owned::new();
    let dir = &owned.0;
    let public = success(cli("identity-create", &dir.join("authority")));
    let original = fs::read(dir.join("authority")).unwrap();
    let base = config(dir, &public);
    let mut cases = Vec::new();
    for (key, value) in [
        ("unknown", json!(true)),
        ("revision", json!(0)),
        ("relay", json!("true")),
        ("network", json!("00".repeat(32))),
        ("subject_public", json!("ff".repeat(31))),
        ("subject_public", json!("AA".repeat(32))),
        ("authority_file", json!("relative")),
        ("output_file", json!("relative")),
        ("expires", json!(1)),
        (
            "expires",
            json!(base["not_before"].as_u64().unwrap() + 3601),
        ),
        ("not_before", json!(u64::MAX - 1)),
        ("revoked", json!(true)),
    ] {
        let mut candidate = base.clone();
        candidate[key] = value;
        cases.push(serde_json::to_vec(&candidate).unwrap());
    }
    let mut missing = base.clone();
    missing.as_object_mut().unwrap().remove("relay");
    cases.push(serde_json::to_vec(&missing).unwrap());
    let encoded = serde_json::to_string(&base).unwrap();
    cases.push(format!("{{\"relay\":true,{}", &encoded[1..]).into_bytes());
    for (index, bytes) in cases.into_iter().enumerate() {
        let path = dir.join(format!("invalid-{index}.json"));
        write(&path, &bytes);
        rejected(cli("ticket-issue", &path));
        assert!(!dir.join("member.ticket").exists());
        assert_eq!(original, fs::read(dir.join("authority")).unwrap());
    }
    assert!(!fs::read_dir(dir).unwrap().any(|entry| {
        entry
            .unwrap()
            .file_name()
            .as_encoded_bytes()
            .starts_with(b".bee-ticket-")
    }));
}

#[test]
fn provisioning_rejects_unsafe_files_and_never_overwrites_existing_paths() {
    let owned = Owned::new();
    let dir = &owned.0;
    let public = success(cli("identity-create", &dir.join("authority")));
    let original = fs::read(dir.join("authority")).unwrap();
    rejected(cli("identity-create", &dir.join("authority")));
    symlink(dir.join("authority"), dir.join("identity-link")).unwrap();
    rejected(cli("identity-show", &dir.join("identity-link")));
    rejected(cli("identity-create", &dir.join("identity-link")));
    fs::set_permissions(dir.join("authority"), fs::Permissions::from_mode(0o644)).unwrap();
    rejected(cli("identity-show", &dir.join("authority")));
    fs::set_permissions(dir.join("authority"), fs::Permissions::from_mode(0o600)).unwrap();
    let cfg = config(dir, &public);
    write(&dir.join("issue.json"), &serde_json::to_vec(&cfg).unwrap());
    symlink(dir.join("issue.json"), dir.join("config-link")).unwrap();
    rejected(cli("ticket-issue", &dir.join("config-link")));
    fs::set_permissions(dir.join("issue.json"), fs::Permissions::from_mode(0o644)).unwrap();
    rejected(cli("ticket-issue", &dir.join("issue.json")));
    fs::set_permissions(dir.join("issue.json"), fs::Permissions::from_mode(0o600)).unwrap();
    symlink(dir.join("authority"), dir.join("member.ticket")).unwrap();
    rejected(cli("ticket-issue", &dir.join("issue.json")));
    assert_eq!(original, fs::read(dir.join("authority")).unwrap());
    assert!(
        fs::symlink_metadata(dir.join("member.ticket"))
            .unwrap()
            .file_type()
            .is_symlink()
    );
    fs::remove_file(dir.join("member.ticket")).unwrap();
    fs::create_dir(dir.join("member.ticket")).unwrap();
    rejected(cli("ticket-issue", &dir.join("issue.json")));
    assert!(dir.join("member.ticket").is_dir());
}

#[test]
fn finite_and_revoked_tickets_keep_the_original_membership_rules() {
    let owned = Owned::new();
    let dir = &owned.0;
    let public = success(cli("identity-create", &dir.join("authority")));
    for revoked in [false, true] {
        let mut cfg = config(dir, &public);
        cfg["expires"] = json!(cfg["not_before"].as_u64().unwrap() + 3600);
        cfg["revision"] = json!(if revoked { 2 } else { 1 });
        cfg["data"] = json!(!revoked);
        cfg["revoked"] = json!(revoked);
        let target = dir.join(format!("ticket-{revoked}"));
        cfg["output_file"] = json!(target);
        let path = dir.join(format!("config-{revoked}.json"));
        write(&path, &serde_json::to_vec(&cfg).unwrap());
        success(cli("ticket-issue", &path));
        let ticket = Ticket::decode(&fs::read(target).unwrap()).unwrap();
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let mut members = mesh_core::membership::Members::new(
            [7; 32],
            vec![array32(public["public"].as_str().unwrap())],
        )
        .unwrap();
        members.apply(ticket.clone(), now, 0).unwrap();
        assert_eq!(
            members
                .get(
                    &mesh_core::identity::node_id(&ticket.claims.subject),
                    now,
                    0
                )
                .is_ok(),
            !revoked
        );
    }
}

/// 参数化形式的固定选项前缀，后面再接可选项与 `--out`。
fn issue_options(authority: &Path, network: &str, subject: &Value) -> Vec<String> {
    vec![
        "--authority".into(),
        authority.to_string_lossy().into_owned(),
        "--network".into(),
        network.into(),
        "--subject".into(),
        subject["public"].as_str().unwrap().into(),
    ]
}

fn argument_list(values: &[String]) -> Vec<&OsStr> {
    let mut arguments = vec![OsStr::new("ticket-issue")];
    arguments.extend(values.iter().map(OsStr::new));
    arguments
}

fn wall() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn network_id(public: &Value) -> [u8; 32] {
    mesh_core::identity::network_id(&array32(public.as_str().unwrap()))
}

#[test]
fn the_option_form_signs_a_ticket_the_original_verifier_accepts() {
    let owned = Owned::new();
    let dir = &owned.0;
    let authority = success(cli("identity-create", &dir.join("authority")));
    let device = success(cli("identity-create", &dir.join("device")));
    let network = "07".repeat(32);
    let target = dir.join("member.ticket");
    let mut options = issue_options(&dir.join("authority"), &network, &device);
    options.extend(["--out".into(), target.to_string_lossy().into_owned()]);
    let issued = success(argv(&argument_list(&options)));
    // 与 JSON 形式同名的九项字段和同样的取值含义。
    assert_eq!(issued["event"], "ticket_issued");
    assert_eq!(issued["node"], device["node"]);
    assert_eq!(issued["public"], device["public"]);
    assert_eq!(issued["network"], json!(network));
    assert_eq!(issued["revision"], json!(1));
    assert_eq!(issued["expires"], json!(u64::MAX));
    assert_eq!(issued["relay"], json!(false));
    assert_eq!(issued["data"], json!(true));
    assert_eq!(issued["revoked"], json!(false));
    assert_eq!(issued.as_object().unwrap().len(), 9);
    let bytes = fs::read(&target).unwrap();
    assert_eq!(bytes.len(), TICKET_LEN);
    assert_eq!(
        fs::metadata(&target).unwrap().permissions().mode() & 0o077,
        0
    );
    let now = wall();
    let root = array32(authority["public"].as_str().unwrap());
    let ticket = Ticket::decode(&bytes).unwrap();
    ticket.verify([7; 32], &[root], now).unwrap();
    assert!(ticket.verify([8; 32], &[root], now).is_err());
    assert_eq!(
        ticket.claims.subject,
        array32(device["public"].as_str().unwrap())
    );
    assert_eq!(ticket.claims.revision, 1);
    assert_eq!(ticket.claims.expires, u64::MAX);
    assert!(ticket.claims.not_before <= now);
    assert!(!ticket.claims.relay);
    assert!(ticket.claims.data);
    assert!(!ticket.claims.revoked);
    // 输出已存在时拒绝，既有票据一个字节都不改。
    let output = argv(&argument_list(&options));
    assert_eq!(output.status.code(), Some(1));
    assert!(output.stdout.is_empty());
    assert!(stderr(&output).starts_with("PROVISION_FAILED: "));
    assert_eq!(bytes, fs::read(&target).unwrap());
}

#[test]
fn the_option_form_honours_every_default_and_switch() {
    let owned = Owned::new();
    let dir = &owned.0;
    success(cli("identity-create", &dir.join("authority")));
    let device = success(cli("identity-create", &dir.join("device")));
    let authority = dir.join("authority");
    let network = "07".repeat(32);
    let now = wall();
    // 一个用例要同时携带开关、期望值与有效期，用局部结构体命名，避免复合元组把签名撑成一团。
    struct Shape {
        extra: &'static [&'static str],
        revision: u64,
        valid: Option<u64>,
        relay: bool,
        data: bool,
        revoked: bool,
    }
    let cases = [
        Shape {
            extra: &["--relay"],
            revision: 1,
            valid: None,
            relay: true,
            data: true,
            revoked: false,
        },
        Shape {
            extra: &["--no-data"],
            revision: 1,
            valid: None,
            relay: false,
            data: false,
            revoked: false,
        },
        // 撤销票据不得携带权限：撤销必然同时不给 data。
        Shape {
            extra: &["--revoked", "--no-data"],
            revision: 1,
            valid: None,
            relay: false,
            data: false,
            revoked: true,
        },
        Shape {
            extra: &["--revision", "3"],
            revision: 3,
            valid: None,
            relay: false,
            data: true,
            revoked: false,
        },
        Shape {
            extra: &["--valid-seconds", "60"],
            revision: 1,
            valid: Some(60),
            relay: false,
            data: true,
            revoked: false,
        },
    ];
    for (index, case) in cases.into_iter().enumerate() {
        let (extra, revision, valid) = (case.extra, case.revision, case.valid);
        let (relay, data, revoked) = (case.relay, case.data, case.revoked);
        let target = dir.join(format!("ticket-{index}"));
        let mut options = issue_options(&authority, &network, &device);
        options.extend(["--out".into(), target.to_string_lossy().into_owned()]);
        options.extend(extra.iter().map(|value| (*value).to_owned()));
        let issued = success(argv(&argument_list(&options)));
        assert_eq!(issued["revision"], json!(revision), "{extra:?}");
        assert_eq!(issued["relay"], json!(relay), "{extra:?}");
        assert_eq!(issued["data"], json!(data), "{extra:?}");
        assert_eq!(issued["revoked"], json!(revoked), "{extra:?}");
        let ticket = Ticket::decode(&fs::read(&target).unwrap()).unwrap();
        assert_eq!(ticket.claims.revision, revision, "{extra:?}");
        assert_eq!(ticket.claims.relay, relay, "{extra:?}");
        assert_eq!(ticket.claims.data, data, "{extra:?}");
        assert_eq!(ticket.claims.revoked, revoked, "{extra:?}");
        match valid {
            None => {
                assert_eq!(ticket.claims.expires, u64::MAX, "{extra:?}");
                assert_eq!(issued["expires"], json!(u64::MAX), "{extra:?}");
            }
            Some(seconds) => {
                // `--valid-seconds` 是相对当前时刻的长度，不沿用任何文档里的绝对值。
                assert_eq!(ticket.claims.expires, ticket.claims.not_before + seconds);
                assert!(ticket.claims.not_before <= now + 1, "{extra:?}");
                assert!(issued["expires"].as_u64().unwrap() <= now + seconds + 1);
            }
        }
    }
    // 只给 `--revoked` 而不给 `--no-data` 仍是 core 拒绝的组合：撤销票据不得携带权利。
    let target = dir.join("revoked-with-rights");
    let mut options = issue_options(&authority, &network, &device);
    options.extend(["--out".into(), target.to_string_lossy().into_owned()]);
    options.extend(["--revoked".into()]);
    let output = argv(&argument_list(&options));
    assert_eq!(output.status.code(), Some(1));
    assert!(output.stdout.is_empty());
    assert_eq!(stderr(&output), "PROVISION_FAILED: REVOKED_WITH_RIGHTS");
    assert!(!target.exists());
}

#[test]
fn the_option_form_refuses_bad_shapes_and_bounds() {
    let owned = Owned::new();
    let dir = &owned.0;
    success(cli("identity-create", &dir.join("authority")));
    let device = success(cli("identity-create", &dir.join("device")));
    let authority = dir.join("authority");
    let network = "07".repeat(32);
    let target = dir.join("member.ticket").to_string_lossy().into_owned();
    let base = issue_options(&authority, &network, &device);
    let mut cases: Vec<Vec<String>> = Vec::new();
    // 缺一个必填项。
    cases.push(base.clone());
    // 输出之后还有多余的位置参数。
    let mut extra = base.clone();
    extra.extend(["--out".into(), target.clone(), "extra".into()]);
    cases.push(extra);
    // 同一个选项重复。
    let mut repeated = base.clone();
    repeated.extend([
        "--out".into(),
        target.clone(),
        "--out".into(),
        dir.join("second.ticket").to_string_lossy().into_owned(),
    ]);
    cases.push(repeated);
    // 未知选项。
    let mut unknown = base.clone();
    unknown.extend([
        "--out".into(),
        target.clone(),
        "--unknown".into(),
        "value".into(),
    ]);
    cases.push(unknown);
    // 选项顺序错：`--authority` 必须在最前。
    cases.push(vec![
        "--network".into(),
        network.clone(),
        "--authority".into(),
        authority.to_string_lossy().into_owned(),
        "--subject".into(),
        device["public"].as_str().unwrap().into(),
        "--out".into(),
        target.clone(),
    ]);
    // `--valid-seconds` 只接受 1 到 3600。
    for value in ["0", "3601", "-1", "abc"] {
        let mut case = base.clone();
        case.extend(["--out".into(), target.clone()]);
        case.extend(["--valid-seconds".into(), value.into()]);
        cases.push(case);
    }
    // 裸开关重复不会静默合并成一次。
    let mut twice = base.clone();
    twice.extend([
        "--out".into(),
        target.clone(),
        "--relay".into(),
        "--relay".into(),
    ]);
    cases.push(twice);
    // 开关与可选值出现在 `--out` 之前也算顺序错：四个必填项必须在前。
    let mut early = base.clone();
    early.extend(["--relay".into(), "--out".into(), target.clone()]);
    cases.push(early);
    // 缺少值的可选选项属于参数错误，不会被当下一个选项的值。
    for flag in ["--revision", "--valid-seconds"] {
        let mut case = base.clone();
        case.extend(["--out".into(), target.clone(), flag.into()]);
        cases.push(case);
    }
    // `--alias` 不属于这个命令，同样是未知选项。
    let mut alias = base.clone();
    alias.extend([
        "--out".into(),
        target.clone(),
        "--alias".into(),
        "name".into(),
    ]);
    cases.push(alias);
    for (index, case) in cases.into_iter().enumerate() {
        let output = argv(&argument_list(&case));
        assert_eq!(output.status.code(), Some(1), "case {index}: {case:?}");
        assert!(output.stdout.is_empty(), "case {index}");
        assert_eq!(
            stderr(&output),
            "PROVISION_FAILED: BAD_PROVISION_ARGUMENTS",
            "case {index}: {case:?}"
        );
        assert!(!dir.join("member.ticket").exists(), "case {index}");
        assert!(!dir.join("second.ticket").exists(), "case {index}");
    }
    // 非绝对路径沿用既有错误码。
    for (flag, value) in [("--authority", "authority"), ("--out", "relative.ticket")] {
        let mut relative = base.clone();
        relative.extend(["--out".into(), target.clone()]);
        let index = relative.iter().position(|item| item == flag).unwrap();
        relative[index + 1] = value.into();
        assert_eq!(
            stderr(&argv(&argument_list(&relative))),
            "PROVISION_FAILED: BAD_PROVISION_CONFIG",
            "{flag}"
        );
    }
    assert!(!dir.join("relative.ticket").exists());
}

/// `network-profile` 的固定选项：签名身份、钉住的 bootstrap 与自己的监听地址。
/// `--endpoint` 是对端 bootstrap 的地址，与 `--bind` 不是同一个值。
fn profile_options(
    authority: &Path,
    bootstrap: &Value,
    ticket: &Path,
    bind: &str,
    endpoint: Option<&str>,
) -> Vec<String> {
    let mut options = vec![
        "--authority".into(),
        authority.to_string_lossy().into_owned(),
        "--bootstrap-public".into(),
        bootstrap["public"].as_str().unwrap().into(),
        "--bootstrap-ticket".into(),
        ticket.to_string_lossy().into_owned(),
        "--bind".into(),
        bind.into(),
    ];
    if let Some(endpoint) = endpoint {
        options.extend(["--endpoint".into(), endpoint.into()]);
    }
    options
}

fn profile_arguments<'a>(options: &'a [String], output: &'a Path) -> Vec<&'a OsStr> {
    let mut arguments = vec![OsStr::new("network-profile")];
    arguments.extend(options.iter().map(OsStr::new));
    arguments.push(output.as_os_str());
    arguments
}

const PROFILE_BIND: &str = "172.29.0.1:47817";
const PROFILE_ENDPOINT: &str = "172.29.0.2:47818";

#[test]
fn a_generated_network_profile_is_accepted_by_join_and_never_replaced() {
    let owned = Owned::new();
    let dir = &owned.0;
    let authority = success(cli("identity-create", &dir.join("authority")));
    let bootstrap = success(cli("identity-create", &dir.join("bootstrap")));
    let bootstrap_ticket = dir.join("bootstrap.ticket");
    let network = network_id(&authority["public"]);
    let signer = mesh_lab::identity::load(&dir.join("authority")).unwrap();
    let seed = dir.join("device");
    fs::DirBuilder::new().mode(0o700).create(&seed).unwrap();
    let device = success(cli("identity-create", &seed.join("identity")));
    // bootstrap 票据必须真实可验：`join` 会用它证明钉住的身份仍由 Authority 授权。
    write(
        &bootstrap_ticket,
        &Ticket::sign(
            mesh_core::membership::TicketClaims {
                network,
                subject: array32(bootstrap["public"].as_str().unwrap()),
                revision: 1,
                not_before: wall().saturating_sub(1),
                expires: u64::MAX,
                relay: true,
                data: true,
                revoked: false,
            },
            &signer,
        )
        .unwrap()
        .encode()
        .unwrap(),
    );
    let profile = dir.join("network.json");
    let options = profile_options(
        &dir.join("authority"),
        &bootstrap,
        &bootstrap_ticket,
        PROFILE_BIND,
        Some(PROFILE_ENDPOINT),
    );
    let created = success(argv(&profile_arguments(&options, &profile)));
    assert_eq!(created["event"], "network_profile_created");
    assert_eq!(created["alias"], json!("bee"));
    assert_eq!(created["scope"], json!("isolated"));
    assert_eq!(created["network"], json!(hex(&network)));
    assert_eq!(
        created["authorities"],
        json!([authority["public"].as_str().unwrap()])
    );
    assert_eq!(created["bootstrap_endpoints"], json!([PROFILE_ENDPOINT]));
    assert_eq!(created["path"], json!(profile.to_string_lossy()));
    assert!(created["next"].as_str().unwrap().contains("join"));
    // 输出里没有任何私钥材料：只是标识、地址与路径。键集合固定为这九项。
    let mut keys: Vec<_> = created.as_object().unwrap().keys().cloned().collect();
    keys.sort();
    assert_eq!(
        keys,
        [
            "alias",
            "authorities",
            "bootstrap",
            "bootstrap_endpoints",
            "event",
            "network",
            "next",
            "path",
            "scope"
        ]
    );
    let bytes = fs::read(&profile).unwrap();
    assert_eq!(
        fs::metadata(&profile).unwrap().permissions().mode() & 0o077,
        0
    );
    assert!(
        !fs::symlink_metadata(&profile)
            .unwrap()
            .file_type()
            .is_symlink()
    );
    let document: Value = serde_json::from_slice(&bytes).unwrap();
    // 字段名与既有的管理员文档一字不差，没有多余或改名的键。
    let mut keys: Vec<_> = document.as_object().unwrap().keys().cloned().collect();
    keys.sort();
    assert_eq!(
        keys,
        [
            "alias",
            "authorities",
            "bind",
            "bootstrap",
            "bootstrap_endpoints",
            "network",
            "scope"
        ]
    );
    assert_eq!(document["network"], json!(hex(&network)));
    assert_eq!(document["bind"], json!([PROFILE_BIND]));
    // `--bind` 是本机地址，`bootstrap_endpoints` 是对端地址：两者不会被互相复制。
    assert_eq!(document["bootstrap_endpoints"], json!([PROFILE_ENDPOINT]));
    assert_eq!(
        document["bootstrap"],
        json!({
            "public": bootstrap["public"],
            "ticket_file": bootstrap_ticket.to_string_lossy(),
        })
    );
    // 同一路径再生成一次被拒，已有文件一个字节都不改。
    let again = argv(&profile_arguments(&options, &profile));
    assert_eq!(again.status.code(), Some(1));
    assert!(again.stdout.is_empty());
    assert_eq!(stderr(&again), "PROVISION_FAILED: NETWORK_PROFILE_EXISTS");
    assert_eq!(bytes, fs::read(&profile).unwrap());
    // 生成的 profile 能被既有加载器接受：同一份 NetworkID 派生出的票据让 `join` 接受它。
    let member_ticket = dir.join("device.ticket");
    let mut issue = issue_options(&dir.join("authority"), &hex(&network), &device);
    issue.extend(["--out".into(), member_ticket.to_string_lossy().into_owned()]);
    success(argv(&argument_list(&issue)));
    let joined = success(argv(&[
        OsStr::new("join"),
        OsStr::new("--ticket"),
        member_ticket.as_os_str(),
        OsStr::new("--network"),
        profile.as_os_str(),
        seed.as_os_str(),
    ]));
    assert_eq!(joined["event"], "joined");
    assert_eq!(joined["network"], json!(hex(&network)));
    assert_eq!(joined["bootstraps"], json!([PROFILE_ENDPOINT]));
    let member: Value =
        serde_json::from_slice(&fs::read(seed.join("member.json")).unwrap()).unwrap();
    assert_eq!(member["bind"], json!([PROFILE_BIND]));
    assert_eq!(member["scope"], "isolated");
    assert_eq!(
        member["bootstraps"],
        json!([{
            "ticket_file": bootstrap_ticket.to_string_lossy(),
            "endpoints": [PROFILE_ENDPOINT],
        }])
    );
    assert_eq!(
        member["roots"],
        json!([authority["public"].as_str().unwrap()])
    );
    // `state/` 是刚刚由 `join` 建立的那一个，路径来自同一个状态目录。
    assert_eq!(
        member["state_dir"],
        json!(seed.join("state").to_string_lossy())
    );
    assert_eq!(member["initialize"], true);
    assert_eq!(member.as_object().unwrap().len(), 9);
}

#[test]
fn a_generated_network_profile_refuses_public_addresses_and_missing_options() {
    let owned = Owned::new();
    let dir = &owned.0;
    success(cli("identity-create", &dir.join("authority")));
    let bootstrap = success(cli("identity-create", &dir.join("bootstrap")));
    let bootstrap_ticket = dir.join("bootstrap.ticket");
    let profile = dir.join("network.json");
    for bind in ["8.8.8.8:47817", "0.0.0.0:47817", "172.29.0.1:0"] {
        let options = profile_options(
            &dir.join("authority"),
            &bootstrap,
            &bootstrap_ticket,
            bind,
            Some(PROFILE_ENDPOINT),
        );
        let output = argv(&profile_arguments(&options, &profile));
        assert_eq!(output.status.code(), Some(1), "{bind}");
        assert_eq!(
            stderr(&output),
            "PROVISION_FAILED: NETWORK_PROFILE_INVALID",
            "{bind}"
        );
        assert!(!profile.exists(), "{bind}");
    }
    // 钉住了 bootstrap 就必须给它的地址：缺 `--endpoint` 只报参数错误。
    let options = profile_options(
        &dir.join("authority"),
        &bootstrap,
        &bootstrap_ticket,
        PROFILE_BIND,
        None,
    );
    let output = argv(&profile_arguments(&options, &profile));
    assert_eq!(output.status.code(), Some(1));
    assert!(output.stdout.is_empty());
    assert_eq!(stderr(&output), "PROVISION_FAILED: BAD_PROVISION_ARGUMENTS");
    assert!(!profile.exists());
    // 缺任一必填项、多一个位置参数、未知选项都只报参数错误。
    for options in [
        vec![
            "--authority".to_owned(),
            dir.join("authority").to_string_lossy().into_owned(),
        ],
        vec![
            "--authority".to_owned(),
            dir.join("authority").to_string_lossy().into_owned(),
            "--bootstrap-public".to_owned(),
            bootstrap["public"].as_str().unwrap().into(),
            "--bind".to_owned(),
            PROFILE_BIND.into(),
            "--endpoint".to_owned(),
            PROFILE_ENDPOINT.into(),
        ],
        vec![
            "--unknown".to_owned(),
            "value".to_owned(),
            "--authority".to_owned(),
            dir.join("authority").to_string_lossy().into_owned(),
        ],
    ] {
        let output = argv(&profile_arguments(&options, &profile));
        assert_eq!(output.status.code(), Some(1), "{options:?}");
        assert_eq!(
            stderr(&output),
            "PROVISION_FAILED: BAD_PROVISION_ARGUMENTS",
            "{options:?}"
        );
        assert!(!profile.exists());
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}
