//! Offline device provisioning through real one-shot CLI processes and the original verifier.
#![cfg(target_os = "linux")]

mod common;

use bee_core::membership::{TICKET_LEN, Ticket};
use common::{OwnedDir, bee_command, cli as argv, directory, hex, mode, set_mode, wall, write};
use serde_json::{Value, json};
use std::{ffi::OsStr, fs, os::unix::fs::symlink, path::Path, process::Output};

/// 参数错误与已存在都只走这一个前缀；调用方再核对具体错误码。
fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr)
        .trim_end()
        .to_owned()
}

fn cli(command: &[&str], path: &Path) -> Output {
    bee_command().args(command).arg(path).output().unwrap()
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
fn config(dir: &Path, public: &Value) -> Value {
    let now = wall();
    json!({"authority_file":dir.join("authority"),"output_file":dir.join("member.ticket"),
        "network":"07".repeat(6),"subject_public":public["public"],"revision":1,
        "not_before":now.saturating_sub(1),"expires":"never","relay":false,"data":true,"revoked":false})
}
fn toml_config(value: &Value) -> Vec<u8> {
    toml_edit::ser::to_string(value).unwrap().into_bytes()
}
fn array32(text: &str) -> [u8; 32] {
    std::array::from_fn(|index| u8::from_str_radix(&text[index * 2..index * 2 + 2], 16).unwrap())
}

#[test]
fn host_config_rejects_bad_coexist_flags_before_writing() {
    let owned = OwnedDir::new("bee-host-config");
    let file = owned.path().join("host.toml");
    for (flags, error) in [
        (
            &["--coexist-fwmark"][..],
            "The provisioning arguments are invalid",
        ),
        (
            &["--coexist-fwmark", "0xg/0xff@10"],
            "The provisioning arguments are invalid",
        ),
        (&["--coexist-fwmark", "1/0@10"], "HOST_COEXIST_MARK"),
        (&["--coexist-fwmark", "1/0xfe@10"], "HOST_COEXIST_MARK"),
        (&["--coexist-fwmark", "0/1@32766"], "HOST_COEXIST_PRIORITY"),
        (
            &[
                "--coexist-fwmark",
                "1/1@5200",
                "--coexist-fwmark",
                "2/2@5200",
            ],
            "HOST_COEXIST_PRIORITY",
        ),
        (
            &["--coexist-fwmark", "1/1@5100", "--coexist-fwmark"],
            "The provisioning arguments are invalid",
        ),
    ] {
        let output = bee_command()
            .args(["member", "host-config"])
            .args(flags)
            .arg(&file)
            .output()
            .unwrap();
        if flags.last() == Some(&"--coexist-fwmark") {
            assert_eq!(output.status.code(), Some(2));
            assert!(output.stdout.is_empty());
            assert!(stderr(&output).starts_with("BAD_ARGUMENTS"));
            assert!(!file.exists());
            continue;
        }
        assert_eq!(output.status.code(), Some(1));
        assert!(output.stdout.is_empty());
        assert!(
            stderr(&output).ends_with(error),
            "{flags:?}: {}",
            stderr(&output)
        );
        assert!(!file.exists());
    }
}

#[test]
#[ignore = "requires root and an installed bee service account"]
fn host_config_writes_coexist_toml_only_when_requested() {
    let owned = OwnedDir::new("bee-host-config");
    let default = owned.path().join("default.toml");
    success(cli(&["member", "host-config", "--json"], &default));
    let text = fs::read_to_string(&default).unwrap();
    let document: toml_edit::DocumentMut = text.parse().unwrap();
    assert!(!document.contains_key("coexist"));

    let file = owned.path().join("host.toml");
    let event = success(
        bee_command()
            .args([
                "member",
                "host-config",
                "--json",
                "--coexist-fwmark",
                "0x80000/0xff0000@5200",
                "--coexist-fwmark",
                "16/255@5100",
            ])
            .arg(&file)
            .output()
            .unwrap(),
    );
    assert_eq!(event["event"], "host_config_created");
    // 先以 0600 创建，避免读到未写完的配置；写完设为 0644，供 host 守护进程读取。
    assert_eq!(mode(&file), 0o644);
    let text = fs::read_to_string(&file).unwrap();
    assert!(text.contains("# 禁止匹配此标记的流量访问上述前缀"));
    let document: toml_edit::DocumentMut = text.parse().unwrap();
    let entries = document["coexist"].as_array_of_tables().unwrap();
    assert_eq!(entries.len(), 2);
    for (entry, (mark, mask, priority)) in entries
        .iter()
        .zip([("0x80000", "0xff0000", 5200), ("0x10", "0xff", 5100)])
    {
        assert_eq!(entry.len(), 3);
        assert_eq!(entry["fwmark"].as_str(), Some(mark));
        assert_eq!(entry["mask"].as_str(), Some(mask));
        assert_eq!(entry["priority"].as_integer(), Some(priority));
    }
}

#[test]
fn devices_keep_their_own_identities_and_original_verification_accepts_the_issued_ticket() {
    let owned = OwnedDir::new("bee-provision");
    let dir = owned.path();
    for name in ["device-a", "device-b"] {
        directory(dir, name);
    }
    let authority = success(cli(
        &["identity", "create", "--json"],
        &dir.join("authority"),
    ));
    let a = success(cli(
        &["identity", "create", "--json"],
        &dir.join("device-a/identity"),
    ));
    let b = success(cli(
        &["identity", "create", "--json"],
        &dir.join("device-b/identity"),
    ));
    assert_ne!(a["public"], b["public"]);
    for (path, created) in [
        (dir.join("authority"), &authority),
        (dir.join("device-a/identity"), &a),
        (dir.join("device-b/identity"), &b),
    ] {
        let before = fs::read(&path).unwrap();
        let shown = success(cli(&["identity", "show", "--json"], &path));
        assert_eq!(shown["event"], "identity_info");
        assert_eq!(shown["network"], hex(&network_id(&shown["public"])));
        assert_eq!(shown["network"].as_str().unwrap().len(), 12);
        assert_eq!(shown.as_object().unwrap().len(), 4);
        for key in ["public", "node", "network"] {
            assert_eq!(shown[key], created[key]);
        }
        assert_eq!(before, fs::read(&path).unwrap());
        assert_eq!(mode(&path) & 0o077, 0);
    }
    let cfg = config(dir, &a);
    write(&dir.join("issue.toml"), &toml_config(&cfg));
    let issued = success(cli(&["ticket", "issue", "--json"], &dir.join("issue.toml")));
    assert_eq!(issued["event"], "ticket_issued");
    assert_eq!(issued["node"], a["node"]);
    assert_eq!(issued["public"], a["public"]);
    assert_eq!(issued.as_object().unwrap().len(), 9);
    let bytes = fs::read(dir.join("member.ticket")).unwrap();
    assert_eq!(bytes.len(), TICKET_LEN);
    let ticket = Ticket::decode(&bytes).unwrap();
    let now = wall();
    let root = array32(authority["public"].as_str().unwrap());
    ticket.verify([7; 6], &[root], now).unwrap();
    assert!(ticket.verify([8; 6], &[root], now).is_err());
    assert!(
        ticket
            .verify([7; 6], &[array32(b["public"].as_str().unwrap())], now)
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
    let management = bee_local_config::management_store::Config {
        state_file: dir.join("device-a/management"),
        governance_public: root,
        epoch: 1,
        realm: [1; 16].try_into().unwrap(),
        initialize: true,
    };
    assert!(matches!(
        bee_node::Node::bind_member(
            bee_local_config::identity::load(&dir.join("device-b/identity")).unwrap(),
            bee_node::enrollment::Config {
                ticket: ticket.clone(),
                authorities: vec![root],
                sequence_file: wrong_sequence.clone(),
                management: management.clone(),
            },
            &["127.0.0.1:0".parse().unwrap()],
            bee_node::Limits::default(),
            now,
            0,
        ),
        Err(bee_core::Error::Rpc(
            bee_core::RpcFailure::SelfTicketMismatch
        ))
    ));
    assert!(!wrong_sequence.exists());
    assert!(!wrong_sequence.with_extension("sequence.auth").exists());
    let member = bee_node::Node::bind_member(
        bee_local_config::identity::load(&dir.join("device-a/identity")).unwrap(),
        bee_node::enrollment::Config {
            ticket: ticket.clone(),
            authorities: vec![root],
            sequence_file: dir.join("device-a/member.sequence"),
            management,
        },
        &["127.0.0.1:0".parse().unwrap()],
        bee_node::Limits::default(),
        now,
        0,
    )
    .unwrap();
    assert_eq!(member.id(), array32(a["node"].as_str().unwrap()));
    drop(member);
    assert_eq!(ticket.claims.expires, u64::MAX);
    assert!(!ticket.claims.relay);
    assert_eq!(mode(&dir.join("member.ticket")) & 0o077, 0);
    rejected(cli(&["ticket", "issue", "--json"], &dir.join("issue.toml")));
    assert_eq!(bytes, fs::read(dir.join("member.ticket")).unwrap());
}

#[test]
fn omitted_expiry_is_a_long_lived_ticket() {
    let owned = OwnedDir::new("bee-provision-expiry");
    let dir = owned.path();
    let public = success(cli(
        &["identity", "create", "--json"],
        &dir.join("authority"),
    ));
    let mut cfg = config(dir, &public);
    cfg.as_object_mut().unwrap().remove("expires");
    let path = dir.join("issue.toml");
    write(&path, &toml_config(&cfg));
    success(cli(&["ticket", "issue", "--json"], &path));
    let ticket = Ticket::decode(&fs::read(dir.join("member.ticket")).unwrap()).unwrap();
    assert_eq!(ticket.claims.expires, u64::MAX);
}

#[test]
fn invalid_issuance_does_not_publish_a_ticket_or_modify_the_authority() {
    let owned = OwnedDir::new("bee-provision");
    let dir = owned.path();
    let public = success(cli(
        &["identity", "create", "--json"],
        &dir.join("authority"),
    ));
    let original = fs::read(dir.join("authority")).unwrap();
    let base = config(dir, &public);
    let mut cases = Vec::new();
    for (key, value) in [
        ("unknown", json!(true)),
        ("revision", json!(0)),
        ("relay", json!("true")),
        ("network", json!("00".repeat(6))),
        ("network", json!("07".repeat(32))),
        ("network", json!("07".repeat(5))),
        ("network", json!("gg".repeat(6))),
        ("subject_public", json!("ff".repeat(31))),
        ("subject_public", json!("AA".repeat(32))),
        ("authority_file", json!("relative")),
        ("output_file", json!("relative")),
        ("expires", json!(1)),
        (
            "expires",
            json!(base["not_before"].as_u64().unwrap() + 3601),
        ),
        ("not_before", json!(i64::MAX)),
        ("revoked", json!(true)),
    ] {
        let mut candidate = base.clone();
        candidate[key] = value;
        cases.push(toml_config(&candidate));
    }
    let mut missing = base.clone();
    missing.as_object_mut().unwrap().remove("relay");
    cases.push(toml_config(&missing));
    let encoded = String::from_utf8(toml_config(&base)).unwrap();
    cases.push(format!("{encoded}\nrelay = true\n").into_bytes());
    cases.push(serde_json::to_vec(&base).unwrap());
    cases.push(vec![0xff, 0xfe]);
    cases.push(
        encoded
            .replace("expires = \"never\"", "expires = \"forever\"")
            .into_bytes(),
    );
    cases.push(
        encoded
            .replace("expires = \"never\"", "expires = 1.0")
            .into_bytes(),
    );
    cases.push(format!("{encoded}\n[relay]\na = 1\n").into_bytes());
    cases.push(
        encoded
            .replace("expires = \"never\"", "expires = 18446744073709551615")
            .into_bytes(),
    );
    for (index, bytes) in cases.into_iter().enumerate() {
        let path = dir.join(format!("invalid-{index}.toml"));
        write(&path, &bytes);
        rejected(cli(&["ticket", "issue", "--json"], &path));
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
    let owned = OwnedDir::new("bee-provision");
    let dir = owned.path();
    let public = success(cli(
        &["identity", "create", "--json"],
        &dir.join("authority"),
    ));
    let original = fs::read(dir.join("authority")).unwrap();
    rejected(cli(
        &["identity", "create", "--json"],
        &dir.join("authority"),
    ));
    symlink(dir.join("authority"), dir.join("identity-link")).unwrap();
    rejected(cli(
        &["identity", "show", "--json"],
        &dir.join("identity-link"),
    ));
    rejected(cli(
        &["identity", "create", "--json"],
        &dir.join("identity-link"),
    ));
    set_mode(dir.join("authority"), 0o644);
    rejected(cli(&["identity", "show", "--json"], &dir.join("authority")));
    set_mode(dir.join("authority"), 0o600);
    let cfg = config(dir, &public);
    write(&dir.join("issue.toml"), &toml_config(&cfg));
    symlink(dir.join("issue.toml"), dir.join("config-link")).unwrap();
    rejected(cli(
        &["ticket", "issue", "--json"],
        &dir.join("config-link"),
    ));
    set_mode(dir.join("issue.toml"), 0o644);
    rejected(cli(&["ticket", "issue", "--json"], &dir.join("issue.toml")));
    set_mode(dir.join("issue.toml"), 0o600);
    symlink(dir.join("authority"), dir.join("member.ticket")).unwrap();
    rejected(cli(&["ticket", "issue", "--json"], &dir.join("issue.toml")));
    assert_eq!(original, fs::read(dir.join("authority")).unwrap());
    assert!(
        fs::symlink_metadata(dir.join("member.ticket"))
            .unwrap()
            .file_type()
            .is_symlink()
    );
    fs::remove_file(dir.join("member.ticket")).unwrap();
    directory(dir, "member.ticket");
    rejected(cli(&["ticket", "issue", "--json"], &dir.join("issue.toml")));
    assert!(dir.join("member.ticket").is_dir());
}

#[test]
fn finite_and_revoked_tickets_keep_the_original_membership_rules() {
    let owned = OwnedDir::new("bee-provision");
    let dir = owned.path();
    let public = success(cli(
        &["identity", "create", "--json"],
        &dir.join("authority"),
    ));
    for revoked in [false, true] {
        let mut cfg = config(dir, &public);
        cfg["expires"] = json!(cfg["not_before"].as_u64().unwrap() + 3600);
        cfg["revision"] = json!(if revoked { 2 } else { 1 });
        cfg["data"] = json!(!revoked);
        cfg["revoked"] = json!(revoked);
        let target = dir.join(format!("ticket-{revoked}"));
        cfg["output_file"] = json!(target);
        let path = dir.join(format!("config-{revoked}.toml"));
        write(&path, &toml_config(&cfg));
        success(cli(&["ticket", "issue", "--json"], &path));
        let ticket = Ticket::decode(&fs::read(target).unwrap()).unwrap();
        let now = wall();
        let mut members = bee_core::membership::Members::new(
            [7; 6],
            vec![array32(public["public"].as_str().unwrap())],
        )
        .unwrap();
        members.apply(ticket.clone(), now, 0).unwrap();
        assert_eq!(
            members
                .get(&bee_core::identity::node_id(&ticket.claims.subject), now, 0)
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
        "--public".into(),
        subject["public"].as_str().unwrap().into(),
    ]
}

fn argument_list(values: &[String]) -> Vec<&OsStr> {
    let mut arguments = vec![
        OsStr::new("ticket"),
        OsStr::new("issue"),
        OsStr::new("--json"),
    ];
    arguments.extend(values.iter().map(OsStr::new));
    arguments
}

fn network_id(public: &Value) -> bee_core::NetworkId {
    bee_core::identity::network_id(&array32(public.as_str().unwrap()))
}

#[test]
fn the_option_form_signs_a_ticket_the_original_verifier_accepts() {
    let owned = OwnedDir::new("bee-provision");
    let dir = owned.path();
    let authority = success(cli(
        &["identity", "create", "--json"],
        &dir.join("authority"),
    ));
    let device = success(cli(&["identity", "create", "--json"], &dir.join("device")));
    let network = "07".repeat(6);
    let target = dir.join("member.ticket");
    let mut options = issue_options(&dir.join("authority"), &network, &device);
    // 允许 --network 出现在 --authority 之前。
    options[..4].rotate_left(2);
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
    assert_eq!(mode(&target) & 0o077, 0);
    let now = wall();
    let root = array32(authority["public"].as_str().unwrap());
    let ticket = Ticket::decode(&bytes).unwrap();
    ticket.verify([7; 6], &[root], now).unwrap();
    assert!(ticket.verify([8; 6], &[root], now).is_err());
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
    let owned = OwnedDir::new("bee-provision");
    let dir = owned.path();
    success(cli(
        &["identity", "create", "--json"],
        &dir.join("authority"),
    ));
    let device = success(cli(&["identity", "create", "--json"], &dir.join("device")));
    let authority = dir.join("authority");
    let network = "07".repeat(6);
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
        options.extend(extra.iter().map(|value| (*value).to_owned()));
        options.extend(["--out".into(), target.to_string_lossy().into_owned()]);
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
    assert_eq!(
        stderr(&output),
        "PROVISION_FAILED: invalid ticket rights: revoked tickets cannot grant rights"
    );
    assert!(!target.exists());
}

#[test]
fn the_option_form_refuses_bad_shapes_and_bounds() {
    let owned = OwnedDir::new("bee-provision");
    let dir = owned.path();
    let authority = dir.join("authority");
    success(cli(&["identity", "create", "--json"], &authority));
    let device = success(cli(&["identity", "create", "--json"], &dir.join("device")));
    let network = "07".repeat(6);
    let target = dir.join("member.ticket");
    let second = dir.join("second.ticket");
    let out = target.to_str().unwrap();
    let base = issue_options(&authority, &network, &device);
    let append = |prefix: &[String], tail: &[&str]| {
        prefix
            .iter()
            .cloned()
            .chain(tail.iter().map(|&arg| arg.to_owned()))
            .collect::<Vec<_>>()
    };
    let complete = append(&base, &["--out", out]);
    let after_out = |tail: &[&str]| append(&complete, tail);
    let malformed = [
        ("missing --out", base.clone()),
        ("extra positional argument", after_out(&["extra"])),
        (
            "duplicate --out",
            after_out(&["--out", second.to_str().unwrap()]),
        ),
        ("unknown option", after_out(&["--unknown", "value"])),
        ("mixed config and flags", after_out(&["issue.toml"])),
        ("validity zero", after_out(&["--valid-seconds", "0"])),
        (
            "validity above 3600",
            after_out(&["--valid-seconds", "3601"]),
        ),
        ("negative validity", after_out(&["--valid-seconds", "-1"])),
        (
            "non-numeric validity",
            after_out(&["--valid-seconds", "abc"]),
        ),
        ("duplicate --relay", after_out(&["--relay", "--relay"])),
        (
            "missing --out value after --relay",
            append(&base, &["--relay", "--out"]),
        ),
        ("missing revision value", after_out(&["--revision"])),
        ("missing validity value", after_out(&["--valid-seconds"])),
        ("--alias is profile-only", after_out(&["--alias", "name"])),
    ];
    let bad_paths = [
        (
            "relative authority path",
            append(
                &issue_options(Path::new("authority"), &network, &device),
                &["--out", out],
            ),
        ),
        (
            "relative output path",
            append(&base, &["--out", "relative.ticket"]),
        ),
    ];
    for ((name, args), code, error) in malformed
        .into_iter()
        .map(|row| (row, 2, "BAD_ARGUMENTS"))
        .chain(bad_paths.into_iter().map(|row| {
            (
                row,
                1,
                "PROVISION_FAILED: The provisioning configuration is invalid",
            )
        }))
    {
        let output = bee_command()
            .current_dir(dir)
            .args(argument_list(&args))
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(code), "{name}: {output:?}");
        assert!(output.stdout.is_empty(), "{name}: {output:?}");
        assert_eq!(
            stderr(&output).lines().next(),
            Some(error),
            "{name}: {args:?}"
        );
        for path in [&target, &second, &dir.join("relative.ticket")] {
            assert!(!path.exists(), "{name}: published {}", path.display());
        }
    }
}

/// `network profile` 的固定选项：签名身份、钉住的 bootstrap 与自己的监听地址。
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
    let mut arguments = vec![
        OsStr::new("network"),
        OsStr::new("profile"),
        OsStr::new("--json"),
    ];
    arguments.extend(options.iter().map(OsStr::new));
    arguments.push(output.as_os_str());
    arguments
}

const PROFILE_BIND: &str = "172.29.0.1:47817";
const PROFILE_ENDPOINT: &str = "172.29.0.2:47818";
/// A public unicast pair: `network profile` and `join` accept it exactly like a private one.
const PUBLIC_BIND: &str = "203.0.113.7:47817";
const PUBLIC_ENDPOINT: &str = "198.51.100.9:6881";

#[test]
fn network_profile_writes_two_through_four_ordered_binds_and_rejects_duplicates() {
    let owned = OwnedDir::new("bee-provision-multi-bind");
    let dir = owned.path();
    let authority = dir.join("authority");
    success(cli(&["identity", "create", "--json"], &authority));
    let bootstrap = success(cli(
        &["identity", "create", "--json"],
        &dir.join("bootstrap"),
    ));
    let ticket = dir.join("bootstrap.ticket");
    let binds = [
        PROFILE_BIND,
        "172.29.0.1:47819",
        "172.29.0.3:47817",
        "192.168.50.5:47817",
    ];
    let options = |binds: &[&str]| {
        let mut options = profile_options(&authority, &bootstrap, &ticket, binds[0], None);
        for bind in &binds[1..] {
            options.extend(["--bind".to_owned(), (*bind).to_owned()]);
        }
        options.extend(["--endpoint".to_owned(), PROFILE_ENDPOINT.to_owned()]);
        options
    };
    for count in 2..=binds.len() {
        let path = dir.join(format!("network-{count}.toml"));
        success(argv(&profile_arguments(&options(&binds[..count]), &path)));
        let profile = bee_local_config::toml_config::value_tree(&fs::read(path).unwrap()).unwrap();
        assert_eq!(profile["bind"], json!(&binds[..count]));
    }
    let reordered: Vec<_> = options(&binds[..2])
        .as_chunks::<2>()
        .0
        .iter()
        .rev()
        .flatten()
        .cloned()
        .collect();
    let path = dir.join("network-reordered.toml");
    success(argv(&profile_arguments(&reordered, &path)));
    let profile = bee_local_config::toml_config::value_tree(&fs::read(path).unwrap()).unwrap();
    assert_eq!(profile["bind"], json!([binds[1], binds[0]]));

    for (flag, maximum, address) in [
        ("--endpoint", 4, "192.168.60.1"),
        ("--dht-bootstrap", 8, "192.168.61.1"),
    ] {
        let mut values = options(&binds[..1]);
        let already_present = usize::from(flag == "--endpoint");
        for index in already_present..maximum {
            values.extend([flag.to_owned(), format!("{address}:{}", 5000 + index)]);
        }
        let path = dir.join(format!("{maximum}-{flag}.toml"));
        success(argv(&profile_arguments(&values, &path)));
        values.extend([flag.to_owned(), format!("{address}:6000")]);
        let output = argv(&profile_arguments(&values, &dir.join("too-many.toml")));
        assert_eq!(output.status.code(), Some(1));
        assert!(stderr(&output).contains("The provisioning arguments are invalid"));
    }

    let path = dir.join("refused.toml");
    for (binds, error) in [
        (
            &[PROFILE_BIND, PROFILE_BIND][..],
            "The network profile is invalid",
        ),
        (
            &["[2001:db8::1]:47817", "[2001:0db8:0:0:0:0:0:1]:47817"][..],
            "The network profile is invalid",
        ),
        (
            &[binds[0], binds[1], binds[2], binds[3], "192.168.50.6:47817"][..],
            "The provisioning arguments are invalid",
        ),
    ] {
        let output = argv(&profile_arguments(&options(binds), &path));
        assert_eq!(output.status.code(), Some(1));
        let message = stderr(&output);
        assert!(
            message.ends_with(&format!("PROVISION_FAILED: {error}")),
            "{message}"
        );
        if error == "The network profile is invalid" {
            assert!(
                message.contains(&format!("{:?}", binds.last().unwrap())),
                "{message}"
            );
        }
        assert!(!path.exists());
    }
}

#[test]
fn a_generated_network_profile_is_accepted_by_join_and_never_replaced() {
    let owned = OwnedDir::new("bee-provision");
    let dir = owned.path();
    let authority = success(cli(
        &["identity", "create", "--json"],
        &dir.join("authority"),
    ));
    let bootstrap = success(cli(
        &["identity", "create", "--json"],
        &dir.join("bootstrap"),
    ));
    let bootstrap_ticket = dir.join("bootstrap.ticket");
    let network = network_id(&authority["public"]);
    let signer = bee_local_config::identity::load(&dir.join("authority")).unwrap();
    let seed = directory(dir, "device");
    let device = success(cli(
        &["identity", "create", "--json"],
        &seed.join("identity"),
    ));
    // bootstrap 票据必须真实可验：`join` 会用它证明钉住的身份仍由 Authority 授权。
    write(
        &bootstrap_ticket,
        &Ticket::sign(
            bee_core::membership::TicketClaims {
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
    let profile = dir.join("network.toml");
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
    assert_eq!(created["network"], json!(hex(&network)));
    assert_eq!(
        created["authorities"],
        json!([authority["public"].as_str().unwrap()])
    );
    assert_eq!(created["bootstrap_endpoints"], json!([PROFILE_ENDPOINT]));
    assert_eq!(created["path"], json!(profile.to_string_lossy()));
    assert!(
        created["next"]
            .as_str()
            .unwrap()
            .contains("bee member join")
    );
    // 输出里没有任何私钥材料：只是标识、地址与路径。键集合固定为这八项。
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
            "path"
        ]
    );
    let bytes = fs::read(&profile).unwrap();
    let text = std::str::from_utf8(&bytes).unwrap();
    for comment in [
        "# 管理员网络配置",
        "# 网络配置别名",
        "# Authority 公钥",
        "# 受信任的 Authority",
        "# 本机监听",
        "# 钉住的引导",
        "# 固定的引导",
        "# 引导节点的公钥",
        "# 引导节点票据",
    ] {
        assert!(text.contains(comment), "missing {comment}");
    }
    assert_eq!(mode(&profile) & 0o077, 0);
    assert!(
        !fs::symlink_metadata(&profile)
            .unwrap()
            .file_type()
            .is_symlink()
    );
    let document: Value = bee_local_config::toml_config::value_tree(&bytes).unwrap();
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
            "network"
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
    assert_eq!(
        stderr(&again),
        "PROVISION_FAILED: The network profile already exists"
    );
    assert_eq!(bytes, fs::read(&profile).unwrap());
    // 生成的 profile 能被既有加载器接受：同一份 NetworkID 派生出的票据让 `join` 接受它。
    let member_ticket = dir.join("device.ticket");
    let mut issue = issue_options(&dir.join("authority"), &hex(&network), &device);
    issue.extend(["--out".into(), member_ticket.to_string_lossy().into_owned()]);
    success(argv(&argument_list(&issue)));
    let joined = success(argv(&[
        OsStr::new("member"),
        OsStr::new("join"),
        OsStr::new("--json"),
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
        bee_local_config::toml_config::value_tree(&fs::read(seed.join("member.toml")).unwrap())
            .unwrap();
    assert_eq!(member["bind"], json!([PROFILE_BIND]));
    // 成员配置不再写 `scope`：部署范围不是成员可以声明的属性。
    assert!(member.get("scope").is_none());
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
    assert_eq!(member["alias"], "bee");
}

/// 公网单播地址与 loopback / 私网地址走同一条路径：`network profile` 只拒绝通配、组播、广播
/// 和端口 0，`join` 随后接受同一份文档。
#[test]
fn a_network_profile_and_join_accept_public_unicast_addresses() {
    let owned = OwnedDir::new("bee-provision");
    let dir = owned.path();
    let authority = success(cli(
        &["identity", "create", "--json"],
        &dir.join("authority"),
    ));
    let bootstrap = success(cli(
        &["identity", "create", "--json"],
        &dir.join("bootstrap"),
    ));
    let bootstrap_ticket = dir.join("bootstrap.ticket");
    let network = network_id(&authority["public"]);
    let signer = bee_local_config::identity::load(&dir.join("authority")).unwrap();
    let seed = directory(dir, "device");
    let device = success(cli(
        &["identity", "create", "--json"],
        &seed.join("identity"),
    ));
    write(
        &bootstrap_ticket,
        &Ticket::sign(
            bee_core::membership::TicketClaims {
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
    let profile = dir.join("network.toml");
    let mut options = profile_options(
        &dir.join("authority"),
        &bootstrap,
        &bootstrap_ticket,
        PUBLIC_BIND,
        Some(PUBLIC_ENDPOINT),
    );
    options.extend(["--dht-bootstrap".into(), PUBLIC_ENDPOINT.into()]);
    let created = success(argv(&profile_arguments(&options, &profile)));
    assert_eq!(created["event"], "network_profile_created");
    assert_eq!(created["bootstrap_endpoints"], json!([PUBLIC_ENDPOINT]));
    assert!(created.get("scope").is_none());
    let document: Value =
        bee_local_config::toml_config::value_tree(&fs::read(&profile).unwrap()).unwrap();
    assert_eq!(document["bind"], json!([PUBLIC_BIND]));
    assert_eq!(document["bootstrap_endpoints"], json!([PUBLIC_ENDPOINT]));
    assert_eq!(document["dht_bootstrap"], json!([PUBLIC_ENDPOINT]));
    assert!(document.get("scope").is_none());

    // 声明了私有 DHT bootstrap 时，`join` 要求发现材料已就位；这里先建立它。
    let ready = success(argv(&[
        OsStr::new("member"),
        OsStr::new("discovery"),
        OsStr::new("--json"),
        profile.as_os_str(),
        seed.as_os_str(),
    ]));
    assert_eq!(ready["event"], "discovery_ready");
    assert_eq!(ready["bootstrap"], json!([PUBLIC_ENDPOINT]));
    assert_eq!(ready["announce"], json!(false));

    let member_ticket = dir.join("device.ticket");
    let mut issue = issue_options(&dir.join("authority"), &hex(&network), &device);
    issue.extend(["--out".into(), member_ticket.to_string_lossy().into_owned()]);
    success(argv(&argument_list(&issue)));
    let joined = success(argv(&[
        OsStr::new("member"),
        OsStr::new("join"),
        OsStr::new("--json"),
        OsStr::new("--ticket"),
        member_ticket.as_os_str(),
        OsStr::new("--network"),
        profile.as_os_str(),
        seed.as_os_str(),
    ]));
    assert_eq!(joined["event"], "joined");
    assert_eq!(joined["bootstraps"], json!([PUBLIC_ENDPOINT]));
    let member: Value =
        bee_local_config::toml_config::value_tree(&fs::read(seed.join("member.toml")).unwrap())
            .unwrap();
    assert_eq!(member["bind"], json!([PUBLIC_BIND]));
    assert!(member.get("scope").is_none());
    assert_eq!(
        member["bootstraps"],
        json!([{
            "ticket_file": bootstrap_ticket.to_string_lossy(),
            "endpoints": [PUBLIC_ENDPOINT],
        }])
    );
}

/// `--endpoint` 与 `join` 读回的 `bootstrap_endpoints` 是同一个字段：字面地址与可解析的
/// `HOST:PORT` 走同一条有界解析规则，解不出来的名字仍然是无效 profile。
#[test]
fn a_network_profile_endpoint_may_name_a_host_the_join_loader_resolves() {
    let owned = OwnedDir::new("bee-provision");
    let dir = owned.path();
    let authority = success(cli(
        &["identity", "create", "--json"],
        &dir.join("authority"),
    ));
    let bootstrap = success(cli(
        &["identity", "create", "--json"],
        &dir.join("bootstrap"),
    ));
    let bootstrap_ticket = dir.join("bootstrap.ticket");
    let signer = bee_local_config::identity::load(&dir.join("authority")).unwrap();
    write(
        &bootstrap_ticket,
        &Ticket::sign(
            bee_core::membership::TicketClaims {
                network: network_id(&authority["public"]),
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
    let hostname = "localhost:47818";
    let profile = dir.join("network.toml");
    let options = profile_options(
        &dir.join("authority"),
        &bootstrap,
        &bootstrap_ticket,
        PROFILE_BIND,
        Some(hostname),
    );
    let created = success(argv(&profile_arguments(&options, &profile)));
    assert_eq!(created["event"], "network_profile_created");
    // 写出的文档保持操作员给出的写法，不替他们改成解析结果。
    assert_eq!(created["bootstrap_endpoints"], json!([hostname]));
    let document: Value =
        bee_local_config::toml_config::value_tree(&fs::read(&profile).unwrap()).unwrap();
    assert_eq!(document["bootstrap_endpoints"], json!([hostname]));

    // 一个解不出来的名字与一个根本不是地址的词都不是可用的 profile，且不留文件。
    for endpoint in ["definitely-not-a-host.invalid:47818", "not-an-address"] {
        let options = profile_options(
            &dir.join("authority"),
            &bootstrap,
            &bootstrap_ticket,
            PROFILE_BIND,
            Some(endpoint),
        );
        let output = argv(&profile_arguments(&options, &dir.join("refused.json")));
        assert_eq!(output.status.code(), Some(1), "{endpoint}");
        assert_eq!(
            stderr(&output),
            "PROVISION_FAILED: The network profile is invalid",
            "{endpoint}"
        );
        assert!(!dir.join("refused.json").exists());
    }
}

#[test]
fn a_generated_network_profile_refuses_non_unicast_or_portless_addresses() {
    let owned = OwnedDir::new("bee-provision");
    let dir = owned.path();
    success(cli(
        &["identity", "create", "--json"],
        &dir.join("authority"),
    ));
    let bootstrap = success(cli(
        &["identity", "create", "--json"],
        &dir.join("bootstrap"),
    ));
    let bootstrap_ticket = dir.join("bootstrap.ticket");
    let profile = dir.join("network.toml");
    // 通配、组播、广播和端口 0 名不到任何一个对端，因此不进入 profile；公网单播不在这个列表里。
    for bind in [
        "0.0.0.0:47817",
        "[::]:47817",
        "239.1.1.1:47817",
        "255.255.255.255:47817",
        "172.29.0.1:0",
        "not-an-address",
    ] {
        let options = profile_options(
            &dir.join("authority"),
            &bootstrap,
            &bootstrap_ticket,
            bind,
            Some(PROFILE_ENDPOINT),
        );
        let output = argv(&profile_arguments(&options, &profile));
        assert_eq!(output.status.code(), Some(1), "{bind}");
        let message = stderr(&output);
        assert!(
            message.ends_with("PROVISION_FAILED: The network profile is invalid"),
            "{bind}: {message}"
        );
        assert!(message.contains(&format!("{bind:?}")), "{bind}: {message}");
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
    assert_eq!(output.status.code(), Some(2));
    assert!(output.stdout.is_empty());
    assert!(stderr(&output).starts_with("BAD_ARGUMENTS"));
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
        assert_eq!(output.status.code(), Some(2), "{options:?}");
        assert!(stderr(&output).starts_with("BAD_ARGUMENTS"), "{options:?}");
        assert!(!profile.exists());
    }
}
