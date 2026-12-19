#![cfg(unix)]

mod common;
use bee_core::{
    identity::Identity,
    peering::{GrantExpectation, GrantPurpose, MemberGrant, verify_for_network},
};
use std::{
    os::unix::fs::PermissionsExt,
    process::Command,
    time::{SystemTime, UNIX_EPOCH},
};

#[test]
fn grant_cli_signs_expected_grant() {
    let dir = std::env::temp_dir().join(format!(
        "bee-peering-grant-{}-{:x}",
        std::process::id(),
        u64::from_be_bytes(bee_core::random().unwrap())
    ));
    std::fs::create_dir(&dir).unwrap();
    let issuer_path = dir.join("issuer");
    let issuer = bee_local_config::identity::create(&issuer_path).unwrap();
    let subject = Identity::generate().unwrap().public();
    let public = subject
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>();
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let address = format!("10.1.2.3:1:{}", now + 3600);
    let output = dir.join("grant");
    let result = Command::new(env!("CARGO_BIN_EXE_bee"))
        .args([
            "peering",
            "grant",
            "--issuer",
            issuer_path.to_str().unwrap(),
            "--local-network",
            &"01".repeat(6),
            "--remote-network",
            &"02".repeat(6),
            "--audience",
            &"03".repeat(32),
            "--declaration",
            &"04".repeat(32),
            "--subject",
            &public,
            "--generation",
            "1",
            "--version",
            "2",
            "--ticket-revision",
            "3",
            "--sequence",
            "4",
            "--valid-seconds",
            "300",
            "--purpose",
            "recipient-to-publisher",
            "--address",
            &address,
            "--out",
            output.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    let grant = MemberGrant::decode(&std::fs::read(&output).unwrap()).unwrap();
    let expected = GrantExpectation {
        publisher: [1; 6],
        recipient: [2; 6],
        audience: [3; 32],
        declaration: [4; 32],
        subject,
        issuer: issuer.public(),
        generation: 1,
        version: 2,
        purpose: GrantPurpose::RecipientToPublisher,
    };
    verify_for_network(&grant, &expected, grant.not_before).unwrap();
    assert_eq!(grant.expires - grant.not_before, 300);
    assert_eq!(grant.ticket_revision, 3);
    assert_eq!(grant.sequence, 4);
    assert_eq!(
        std::fs::metadata(&output).unwrap().permissions().mode() & 0o777,
        0o600
    );
    std::fs::remove_file(output).unwrap();
    std::fs::remove_file(issuer_path).unwrap();
    std::fs::remove_dir(dir).unwrap();
}

#[test]
fn declaration_round_trip_and_rejected_arguments() {
    use bee_core::{management::peering_content_digest, peering::ExportDeclaration};
    let dir = common::OwnedDir::new("ped");
    let signer = bee_local_config::identity::create(&dir.path().join("root")).unwrap();
    let delegate = Identity::generate().unwrap().public();
    let issuer = common::hex(&delegate);
    let root = common::hex(&signer.public());
    let remote_root = Identity::generate().unwrap().public();
    let run = |extra: &[&str]| {
        common::bee_command()
            .current_dir(dir.path())
            .args([
                "peering",
                "declaration",
                "--signer",
                "root",
                "--local-network",
                &"01".repeat(6),
                "--remote-network",
                &"02".repeat(6),
                "--remote-root",
                &common::hex(&remote_root),
                "--generation",
                "2",
                "--version",
                "3",
                "--valid-seconds",
                "3600",
                "--purpose",
                "recipient-to-publisher",
                "--source",
                "10.1.0.0/24",
                "--destination",
                "10.2.0.0/24",
                "--out",
                "declaration",
            ])
            .args(extra)
            .output()
            .unwrap()
    };
    let path = dir.path().join("declaration");
    for extra in [
        &[][..],
        &[
            "--credential-issuer",
            &issuer,
            "--credential-issuer",
            &issuer,
        ],
        &["--credential-issuer", &issuer, "--source", "10.1.0.1/24"],
        &["--credential-issuer", &issuer, "--version", "4"],
        &["--credential-issuer", &issuer, "--unknown", "1"],
    ] {
        assert!(!run(extra).status.success());
        assert!(!path.exists());
    }
    let extra = ["--credential-issuer", &issuer, "--credential-issuer", &root];
    let result = run(&extra);
    assert!(result.status.success(), "{result:?}");
    assert_eq!(common::mode(&path), 0o600);
    let bytes = std::fs::read(&path).unwrap();
    let declaration = ExportDeclaration::decode(&bytes).unwrap();
    declaration
        .verify_for_network([1; 6], [2; 6], common::wall())
        .unwrap();
    assert_eq!(declaration.issuer, signer.public());
    assert_eq!(declaration.publisher_root, signer.public());
    assert_eq!(declaration.recipient_root, remote_root);
    assert_eq!(&bytes[5..11], &declaration.publisher);
    assert_eq!(&bytes[11..43], &declaration.publisher_root);
    assert_eq!(&bytes[43..49], &declaration.recipient);
    assert_eq!(&bytes[49..81], &declaration.recipient_root);
    assert_eq!(declaration.direction, GrantPurpose::RecipientToPublisher);
    assert_eq!((declaration.generation, declaration.version), (2, 3));
    assert_eq!(declaration.expires - declaration.not_before, 3600);
    assert_eq!(declaration.scope.sources[0].to_string(), "10.1.0.0/24");
    assert_eq!(declaration.scope.destinations[0].to_string(), "10.2.0.0/24");
    assert!(declaration.credential_issuers.contains(&delegate));
    assert!(declaration.credential_issuers.contains(&signer.public()));
    assert_eq!(declaration.encode().unwrap(), bytes);
    assert_eq!(
        String::from_utf8(result.stdout).unwrap().trim(),
        common::hex(&peering_content_digest(&bytes))
    );
    assert!(!run(&extra).status.success());

    let observe = |root: &str| {
        common::bee_command()
            .current_dir(dir.path())
            .args([
                "peering",
                "observation",
                "--local-network",
                &"02".repeat(6),
                "--remote-network",
                &"01".repeat(6),
                "--remote-root",
                root,
                "--audience",
                &"03".repeat(32),
                "--purpose",
                "recipient-to-publisher",
                "--declaration-file",
                "declaration",
                "--out",
                "observations",
                "--initialize",
                "--state-file",
                "state",
            ])
            .output()
            .unwrap()
    };
    let reject = |result: std::process::Output, code: &str| {
        assert!(!result.status.success());
        assert!(
            String::from_utf8_lossy(&result.stderr).contains(code),
            "{result:?}"
        );
        assert!(!dir.path().join("observations").exists());
    };
    reject(observe(&issuer), "PEERING_ISSUER_NOT_DELEGATED");
    let mut corrupted = bytes;
    *corrupted.last_mut().unwrap() ^= 1;
    common::rewrite(&path, &corrupted);
    reject(
        observe(&root),
        "Invalid signature or insufficient governance permission",
    );
}
