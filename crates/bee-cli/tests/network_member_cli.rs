#![cfg(target_os = "linux")]
mod common;

use bee_core::{
    identity::Identity,
    management::{ClaimKind, State},
    membership::Ticket,
};
use bee_node::network_config::NetworkConfig;
use common::{OwnedDir, bee_command, hex, mode};
use std::{fs, path::Path, process::Output};

fn create(path: &Path, cidr: &str) {
    let out = bee_command()
        .args(["network", "create", "--name", "test", "--cidr", cidr])
        .arg(path)
        .output()
        .unwrap();
    assert!(out.status.success(), "{out:?}");
}
fn add(net: &Path, public: &[u8; 32], out: &Path) -> Output {
    bee_command()
        .args(["network", "member", "add", "--network"])
        .arg(net)
        .arg("--public")
        .arg(hex(public))
        .arg("--out")
        .arg(out)
        .output()
        .unwrap()
}
fn snapshot(net: &Path) -> State {
    let config = NetworkConfig::parse(&fs::read(net.join("network.toml")).unwrap()).unwrap();
    let root = bee_node::identity::load(&net.join("authority.identity")).unwrap();
    let mut state = State::new(config.network, root.public(), config.epoch).unwrap();
    state
        .install_snapshot(&fs::read(net.join("genesis.snap")).unwrap())
        .unwrap();
    state
}
#[test]
fn packages_include_signed_governance_and_preserve_prior_members() {
    let dir = OwnedDir::new("bee-member-package");
    let net = dir.path().join("net");
    create(&net, "10.94.0.0/24");
    let initial_head = snapshot(&net).head().0;
    let first = Identity::generate().unwrap();
    let second = Identity::generate().unwrap();
    let first_out = dir.path().join("first");
    let output = add(&net, &first.public(), &first_out);
    assert!(output.status.success(), "{output:?}");
    assert_eq!(mode(&first_out), 0o700);
    for name in [
        "invite.tckt",
        "member.tckt",
        "governance.snap",
        "network.toml",
        "member.toml.template",
    ] {
        assert_eq!(mode(&first_out.join(name)), 0o600);
    }
    let invite = Ticket::decode(&fs::read(first_out.join("invite.tckt")).unwrap()).unwrap();
    let certificate = Ticket::decode(&fs::read(first_out.join("member.tckt")).unwrap()).unwrap();
    assert_eq!(certificate.claims.revision, invite.claims.revision + 1);
    assert_eq!(certificate.claims.expires, u64::MAX);
    assert_eq!(invite.claims.expires - invite.claims.not_before, 3600);
    assert_eq!(certificate.claims.not_before, invite.claims.not_before);
    assert_eq!(certificate.claims.subject, invite.claims.subject);
    assert_eq!(certificate.issuer, invite.issuer);
    assert_eq!(certificate.claims.relay, invite.claims.relay);
    assert_eq!(certificate.claims.data, invite.claims.data);
    let config = NetworkConfig::parse(&fs::read(net.join("network.toml")).unwrap()).unwrap();
    assert!(config.members.contains_key(&first.id()));
    assert_eq!(
        config
            .ip_reservations
            .values()
            .next()
            .unwrap()
            .address
            .to_string(),
        "10.94.0.1"
    );
    let initial = snapshot(&net);
    assert_eq!(initial.head().0, initial_head + 2);
    let member = initial
        .configured_members()
        .into_iter()
        .find(|m| m.node == first.id())
        .unwrap();
    assert_eq!(member.expires, u64::MAX);
    let claims = initial.claims();
    let claim = claims
        .iter()
        .find(|claim| claim.node == first.id())
        .unwrap();
    assert_eq!(claim.address.to_string(), "10.94.0.1");
    assert_eq!(claim.kind, ClaimKind::Static);
    assert_eq!(claim.valid_until, u64::MAX);
    let output = add(&net, &second.public(), &dir.path().join("second"));
    assert!(output.status.success(), "{output:?}");
    let next = snapshot(&net);
    assert_eq!(next.head().0, initial.head().0 + 2);
    assert!(
        next.configured_members()
            .iter()
            .any(|m| m.node == first.id())
    );
    assert!(
        next.configured_members()
            .iter()
            .any(|m| m.node == second.id())
    );
    assert!(
        next.claims()
            .iter()
            .any(|c| c.address.to_string() == "10.94.0.2")
    );
    let duplicate = add(&net, &first.public(), &dir.path().join("duplicate"));
    assert!(!duplicate.status.success());
    assert!(String::from_utf8_lossy(&duplicate.stderr).contains("NETWORK_MEMBER_EXISTS"));
}
#[test]
fn exhausted_pool_is_refused() {
    let dir = OwnedDir::new("bee-member-exhausted");
    let net = dir.path().join("net");
    create(&net, "10.94.0.0/32");
    let first = Identity::generate().unwrap();
    let second = Identity::generate().unwrap();
    let output = add(&net, &first.public(), &dir.path().join("first"));
    assert!(output.status.success(), "{output:?}");
    let output = add(&net, &second.public(), &dir.path().join("second"));
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("NETWORK_NO_ADDRESS"));
}

#[test]
fn concurrent_additions_share_the_latest_head() {
    let dir = OwnedDir::new("bee-member-concurrent");
    let net = dir.path().join("net");
    create(&net, "10.94.0.0/24");
    let first = Identity::generate().unwrap();
    let second = Identity::generate().unwrap();
    let command = |identity: &Identity, name: &str| {
        let mut child = bee_command();
        child
            .args(["network", "member", "add", "--network"])
            .arg(&net)
            .arg("--public")
            .arg(hex(&identity.public()))
            .arg("--out")
            .arg(dir.path().join(name));
        child.spawn().unwrap()
    };
    let first_child = command(&first, "first");
    let second_child = command(&second, "second");
    assert!(first_child.wait_with_output().unwrap().status.success());
    assert!(second_child.wait_with_output().unwrap().status.success());
    let state = snapshot(&net);
    assert_eq!(state.configured_members().len(), 2);
    assert_eq!(state.claims().len(), 2);
    assert_eq!(state.head().0, 5);
}

#[test]
fn output_can_be_inside_the_network_directory() {
    let dir = OwnedDir::new("bee-member-nested");
    let net = dir.path().join("net");
    create(&net, "10.94.0.0/24");
    let identity = Identity::generate().unwrap();
    let output = add(&net, &identity.public(), &net.join("member"));
    assert!(output.status.success(), "{output:?}");
    assert!(net.join("member/member.tckt").is_file());
    assert!(
        snapshot(&net)
            .configured_members()
            .iter()
            .any(|m| m.node == identity.id())
    );
}
