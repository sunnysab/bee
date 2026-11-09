//! Offline device provisioning through real one-shot CLI processes and the original verifier.
#![cfg(target_os = "linux")]
use mesh_core::membership::{TICKET_LEN, Ticket};
use serde_json::{Value, json};
use std::{
    fs,
    io::Write,
    os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt, symlink},
    path::{Path, PathBuf},
    process::{Command, Output},
    time::{SystemTime, UNIX_EPOCH},
};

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
