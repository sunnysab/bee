#![cfg(target_os = "linux")]
mod common;

use bee_core::membership::Ticket;
use common::{OwnedDir, bee_command, directory, hex, rewrite};
use std::{fs, path::PathBuf, process::Output};

struct Fixture {
    root: OwnedDir,
    net: PathBuf,
    package: PathBuf,
    device: PathBuf,
}
impl Fixture {
    fn new() -> Self {
        let root = OwnedDir::new("bee-package-join");
        let net = root.path().join("net");
        let package = root.path().join("package");
        let device = directory(root.path(), "device");
        let identity = bee_node::identity::create(&device.join("identity")).unwrap();
        let output = bee_command()
            .args([
                "network",
                "create",
                "--name",
                "test",
                "--cidr",
                "10.94.0.0/24",
            ])
            .arg(&net)
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
        let output = bee_command()
            .args(["network", "member", "add", "--network"])
            .arg(&net)
            .arg("--public")
            .arg(hex(&identity.public()))
            .arg("--out")
            .arg(&package)
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
        Self {
            root,
            net,
            package,
            device,
        }
    }
    fn join(&self) -> Output {
        bee_command()
            .args(["member", "join", "--package"])
            .arg(&self.package)
            .arg(&self.device)
            .output()
            .unwrap()
    }
    fn rejected(&self, code: &str) {
        let output = self.join();
        assert!(!output.status.success(), "{output:?}");
        assert!(
            String::from_utf8_lossy(&output.stderr).contains(code),
            "{output:?}"
        );
        assert!(!self.device.join("member.tckt").exists());
        assert!(!self.device.join("member.toml").exists());
    }
}
#[test]
fn redeem_writes_permanent_ticket_config_and_owner_bound_governance() {
    let fixture = Fixture::new();
    let output = fixture.join();
    assert!(output.status.success(), "{output:?}");
    assert_eq!(
        fs::read(fixture.device.join("member.tckt")).unwrap(),
        fs::read(fixture.package.join("member.tckt")).unwrap()
    );
    let doc: toml_edit::DocumentMut = fs::read_to_string(fixture.device.join("member.toml"))
        .unwrap()
        .parse()
        .unwrap();
    assert_eq!(
        doc["ticket_file"].as_str().unwrap(),
        fixture.device.join("member.tckt").to_str().unwrap()
    );
    let state = fs::read(fixture.device.join("state/management.state")).unwrap();
    assert_eq!(&state[..4], b"GOVS");
    assert!(fixture.device.join("state/management.state.ipam").is_file());
}
#[test]
fn expired_invite_is_rejected() {
    let fixture = Fixture::new();
    let authority = bee_node::identity::load(&fixture.net.join("authority.identity")).unwrap();
    let path = fixture.package.join("invite.tckt");
    let mut claims = Ticket::decode(&fs::read(&path).unwrap()).unwrap().claims;
    claims.not_before = common::wall() - 7200;
    claims.expires = claims.not_before + 3600;
    rewrite(
        &path,
        &Ticket::sign(claims, &authority).unwrap().encode().unwrap(),
    );
    fixture.rejected("TICKET_NOT_VALID_NOW");
}
#[test]
fn missing_certificate_is_rejected() {
    let fixture = Fixture::new();
    fs::remove_file(fixture.package.join("member.tckt")).unwrap();
    fixture.rejected("JOIN_CERTIFICATE_REQUIRED");
}
#[test]
fn wrong_revision_is_rejected() {
    let fixture = Fixture::new();
    let authority = bee_node::identity::load(&fixture.net.join("authority.identity")).unwrap();
    let path = fixture.package.join("member.tckt");
    let mut claims = Ticket::decode(&fs::read(&path).unwrap()).unwrap().claims;
    claims.revision += 1;
    rewrite(
        &path,
        &Ticket::sign(claims, &authority).unwrap().encode().unwrap(),
    );
    fixture.rejected("JOIN_CERTIFICATE_MISMATCH");
}
#[test]
fn tampered_certificate_is_rejected() {
    let fixture = Fixture::new();
    let path = fixture.package.join("member.tckt");
    let mut bytes = fs::read(&path).unwrap();
    bytes[188] ^= 1;
    rewrite(&path, &bytes);
    fixture.rejected("BAD_SIGNATURE");
}

#[test]
fn substituted_governance_root_is_rejected() {
    let fixture = Fixture::new();
    let path = fixture.package.join("member.toml.template");
    let mut doc: toml_edit::DocumentMut = fs::read_to_string(&path).unwrap().parse().unwrap();
    doc["management"]["root"] = toml_edit::value(hex(&bee_core::identity::Identity::generate()
        .unwrap()
        .public()));
    rewrite(&path, doc.to_string().as_bytes());
    fixture.rejected("JOIN_GOVERNANCE_ROOT_MISMATCH");
}

#[test]
fn failed_config_publication_can_be_retried() {
    // SAFETY: geteuid takes no pointers and only returns the current effective UID.
    if unsafe { libc::geteuid() } == 0 {
        return;
    }
    let fixture = Fixture::new();
    let output_dir = directory(fixture.root.path(), "output");
    let output = output_dir.join("member.toml");
    common::set_mode(&output_dir, 0o500);
    let run = || {
        bee_command()
            .args(["member", "join", "--package"])
            .arg(&fixture.package)
            .arg("--config-output")
            .arg(&output)
            .arg(&fixture.device)
            .output()
            .unwrap()
    };
    let failed = run();
    assert!(!failed.status.success(), "{failed:?}");
    assert!(!fixture.device.join("member.tckt").exists());
    assert!(!fixture.device.join("state").exists());
    common::set_mode(&output_dir, 0o700);
    let retried = run();
    assert!(retried.status.success(), "{retried:?}");
}
