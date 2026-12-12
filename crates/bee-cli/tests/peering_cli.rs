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
    let issuer = bee_node::identity::create(&issuer_path).unwrap();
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
            &"01".repeat(32),
            "--remote-network",
            &"02".repeat(32),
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
        publisher: [1; 32],
        recipient: [2; 32],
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
