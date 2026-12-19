#![cfg(target_os = "linux")]
mod common;

use bee_core::{
    identity::Identity,
    management::{
        ALLOCATE_OWN_ADDRESS, Access, AddressClaimKind, Scope, State, node_resource, principal_id,
    },
    membership::Ticket,
};
use bee_local_config::network_config::parse;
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
fn add_at(net: &Path, public: &[u8; 32], out: &Path, address: &str) -> Output {
    bee_command()
        .args(["network", "member", "add", "--network"])
        .arg(net)
        .arg("--public")
        .arg(hex(public))
        .arg("--address")
        .arg(address)
        .arg("--out")
        .arg(out)
        .output()
        .unwrap()
}
fn refresh(net: &Path, public: &[u8; 32], out: &Path) -> Output {
    bee_command()
        .args(["network", "member", "refresh", "--network"])
        .arg(net)
        .arg("--public")
        .arg(hex(public))
        .arg("--out")
        .arg(out)
        .output()
        .unwrap()
}

fn snapshot(net: &Path) -> State {
    let config = parse(&fs::read(net.join("network.toml")).unwrap()).unwrap();
    let root = bee_local_config::identity::load(&net.join("authority.identity")).unwrap();
    let mut state = State::new(config.network, root.public(), config.epoch).unwrap();
    state
        .install_snapshot(&fs::read(net.join("genesis.snap")).unwrap())
        .unwrap();
    state
}

#[test]
fn packaged_snapshot_static_claims_match_network_reservations() {
    let dir = OwnedDir::new("bee-snapshot-addresses");
    let net = dir.path().join("net");
    create(&net, "10.94.0.0/24");
    let first = Identity::generate().unwrap();
    let second = Identity::generate().unwrap();
    let first_output = add_at(
        &net,
        &first.public(),
        &dir.path().join("first"),
        "10.94.0.1",
    );
    assert!(first_output.status.success(), "{first_output:?}");
    let package = dir.path().join("second");
    let second_output = add_at(&net, &second.public(), &package, "10.94.0.2");
    assert!(second_output.status.success(), "{second_output:?}");

    let config = parse(&fs::read(package.join("network.toml")).unwrap()).unwrap();
    let root = bee_local_config::identity::load(&net.join("authority.identity")).unwrap();
    let mut state = State::new(config.network, root.public(), config.epoch).unwrap();
    let snapshot = fs::read(package.join("governance.snap")).unwrap();
    state.install_snapshot(&snapshot).unwrap();
    let mut actual: Vec<_> = state
        .claims()
        .into_iter()
        .filter(|claim| claim.kind == AddressClaimKind::Static)
        .map(|claim| {
            println!(
                "node={} address={} kind={:?} realm={}",
                hex(&claim.node),
                claim.address,
                claim.kind,
                hex(claim.realm.as_bytes())
            );
            (
                claim.claim,
                claim.node,
                claim.address,
                claim.realm,
                claim.kind,
                claim.valid_until,
            )
        })
        .collect();
    let mut expected: Vec<_> = config
        .ip_reservations
        .values()
        .filter(|claim| claim.kind == AddressClaimKind::Static)
        .map(|claim| {
            (
                claim.claim,
                claim.node,
                claim.address,
                claim.realm,
                claim.kind,
                claim.valid_until,
            )
        })
        .collect();
    actual.sort_by_key(|claim| claim.0);
    expected.sort_by_key(|claim| claim.0);
    assert_eq!(actual, expected);
    assert_eq!(actual.len(), 2);
    assert!(
        state
            .configured_members()
            .iter()
            .any(|member| member.node == first.id())
    );
    assert!(
        state
            .configured_members()
            .iter()
            .any(|member| member.node == second.id())
    );
    let context = (
        config.network,
        root.public(),
        config.epoch,
        config.realm.unwrap(),
    );
    let wall = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let first_address = actual.iter().find(|claim| claim.1 == first.id()).unwrap().2;
    let second_address = actual
        .iter()
        .find(|claim| claim.1 == second.id())
        .unwrap()
        .2;
    assert_eq!(
        bee_node::test_snapshot_access(
            context,
            &snapshot,
            first.id(),
            second.id(),
            second_address,
            wall
        )
        .unwrap(),
        second.id()
    );
    assert_eq!(
        bee_node::test_snapshot_access(
            context,
            &snapshot,
            second.id(),
            first.id(),
            first_address,
            wall
        )
        .unwrap(),
        first.id()
    );
    let unknown = Identity::generate().unwrap().id();
    assert!(matches!(
        bee_node::test_snapshot_access(
            context,
            &snapshot,
            first.id(),
            unknown,
            second_address,
            wall
        ),
        Err(bee_core::Error::Governance(
            bee_core::management::GovernanceError::MemberDataDenied
        ))
    ));
    println!("CLI snapshot: A->B allowed, B->A allowed, unknown: MANAGEMENT_MEMBER_DATA_DENIED");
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
    let config = parse(&fs::read(net.join("network.toml")).unwrap()).unwrap();
    assert!(config.members.contains_key(&first.id()));
    assert!(config.ip_reservations.is_empty());
    let initial = snapshot(&net);
    assert_eq!(initial.rules().len(), 0);
    assert_eq!(initial.head().0, initial_head + 2);
    let member = initial
        .configured_members()
        .into_iter()
        .find(|m| m.node == first.id())
        .unwrap();
    assert_eq!(member.expires, u64::MAX);
    assert!(initial.claims().is_empty());
    let grants: Vec<_> = initial
        .configured_capabilities()
        .filter(|(_, grant, revoked)| {
            revoked.is_none() && grant.mask == ALLOCATE_OWN_ADDRESS && grant.scope == Scope::Network
        })
        .collect();
    assert_eq!(grants.len(), 1);
    assert_eq!(grants[0].1.subject, principal_id(&first.public()));
    let output = add(&net, &second.public(), &dir.path().join("second"));
    assert!(output.status.success(), "{output:?}");
    let next = snapshot(&net);
    assert_eq!(next.head().0, initial.head().0 + 2);
    assert!(next.rules().is_empty());
    assert_eq!(
        next.node_acl(&first.id(), &second.id(), 0).unwrap(),
        Access::Allow
    );
    assert_eq!(
        next.node_acl(&second.id(), &first.id(), 0).unwrap(),
        Access::Allow
    );
    let config = parse(&fs::read(net.join("network.toml")).unwrap()).unwrap();
    assert!(config.acl.is_empty());
    assert_eq!(
        config.node_default,
        Some(bee_core::management::Effect::Allow)
    );
    assert!(
        next.configured_members()
            .iter()
            .all(|member| member.group.is_none())
    );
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
    assert!(next.claims().is_empty());
    let grants: Vec<_> = next
        .configured_capabilities()
        .filter(|(_, grant, revoked)| revoked.is_none() && grant.mask == ALLOCATE_OWN_ADDRESS)
        .collect();
    assert_eq!(grants.len(), 2);
    let duplicate = add(&net, &first.public(), &dir.path().join("duplicate"));
    assert!(!duplicate.status.success());
    assert!(
        String::from_utf8_lossy(&duplicate.stderr).contains("The network member already exists")
    );
}
#[test]
fn exhausted_pool_is_refused() {
    let dir = OwnedDir::new("bee-member-exhausted");
    let net = dir.path().join("net");
    create(&net, "10.94.0.0/32");
    let first = Identity::generate().unwrap();
    let second = Identity::generate().unwrap();
    let output = add_at(
        &net,
        &first.public(),
        &dir.path().join("first"),
        "10.94.0.0",
    );
    assert!(output.status.success(), "{output:?}");
    let output = add_at(
        &net,
        &second.public(),
        &dir.path().join("second"),
        "10.94.0.0",
    );
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("No network address is available"));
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
    assert_eq!(state.claims().len(), 0);
    assert_eq!(
        state
            .configured_capabilities()
            .filter(|(_, grant, revoked)| revoked.is_none() && grant.mask == ALLOCATE_OWN_ADDRESS)
            .count(),
        2
    );
    assert_eq!(state.head().0, 6);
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

#[test]
fn refresh_exports_latest_snapshot_without_advancing_governance() {
    let dir = OwnedDir::new("bee-member-refresh");
    let net = dir.path().join("net");
    create(&net, "10.94.0.0/24");
    let first = Identity::generate().unwrap();
    let second = Identity::generate().unwrap();
    let unknown = Identity::generate().unwrap();
    let first_out = dir.path().join("first");
    assert!(add(&net, &first.public(), &first_out).status.success());
    let old = Ticket::decode(&fs::read(first_out.join("member.tckt")).unwrap()).unwrap();
    assert!(
        add(&net, &second.public(), &dir.path().join("second"))
            .status
            .success()
    );
    let before = snapshot(&net);
    let head = before.head();
    assert!(before.claims().is_empty());
    let snapshot_bytes = fs::read(net.join("genesis.snap")).unwrap();
    let config_bytes = fs::read(net.join("network.toml")).unwrap();
    let mut revision = old.claims.revision;
    for name in ["refresh1", "refresh2"] {
        let out = dir.path().join(name);
        let result = refresh(&net, &first.public(), &out);
        assert!(result.status.success(), "{result:?}");
        let certificate = Ticket::decode(&fs::read(out.join("member.tckt")).unwrap()).unwrap();
        let invite = Ticket::decode(&fs::read(out.join("invite.tckt")).unwrap()).unwrap();
        assert_eq!(invite.claims.revision, revision + 1);
        assert_eq!(certificate.claims.revision, invite.claims.revision + 1);
        assert_eq!(invite.claims.expires - invite.claims.not_before, 3600);
        assert_eq!(certificate.claims.expires, u64::MAX);
        revision = certificate.claims.revision;
        assert_eq!(
            fs::read(out.join("governance.snap")).unwrap(),
            snapshot_bytes
        );
        assert_eq!(fs::read(out.join("network.toml")).unwrap(), config_bytes);
        let state = snapshot(&net);
        assert_eq!(state.head(), head);
        assert_eq!(state.configured_members().len(), 2);
        assert!(
            state
                .configured_members()
                .iter()
                .any(|member| member.node == first.id())
        );
        assert!(
            state
                .configured_members()
                .iter()
                .any(|member| member.node == second.id())
        );
        assert!(state.claims().is_empty());
        assert_eq!(fs::read(net.join("genesis.snap")).unwrap(), snapshot_bytes);
        assert_eq!(fs::read(net.join("network.toml")).unwrap(), config_bytes);
    }
    let missing = refresh(&net, &unknown.public(), &dir.path().join("missing"));
    assert!(!missing.status.success());
    assert!(String::from_utf8_lossy(&missing.stderr).contains("The network member does not exist"));
    let duplicate = add(&net, &first.public(), &dir.path().join("duplicate"));
    assert!(!duplicate.status.success());
    assert!(
        String::from_utf8_lossy(&duplicate.stderr).contains("The network member already exists")
    );
}

#[test]
fn default_allowed_members_share_node_access_without_pairwise_rules_or_refresh_changes() {
    let dir = OwnedDir::new("bee-member-acl");
    let net = dir.path().join("net");
    create(&net, "10.94.0.0/24");
    let members = [
        Identity::generate().unwrap(),
        Identity::generate().unwrap(),
        Identity::generate().unwrap(),
    ];
    for (index, member) in members.iter().enumerate() {
        let result = add(
            &net,
            &member.public(),
            &dir.path().join(format!("member-{index}")),
        );
        assert!(result.status.success(), "{result:?}");
        let state = snapshot(&net);
        assert!(state.rules().is_empty());
        assert_eq!(state.head().0, 2 + 2 * (index as u64 + 1));
        for source in &members[..=index] {
            for destination in &members[..=index] {
                let access = state.node_acl(&source.id(), &destination.id(), 0).unwrap();
                assert_eq!(
                    state.acl(&source.id(), &node_resource(&destination.id()), 0),
                    Access::Absent
                );
                assert_eq!(
                    access,
                    if source.id() == destination.id() {
                        Access::Absent
                    } else {
                        Access::Allow
                    }
                );
            }
        }
    }
    let before = snapshot(&net);
    let config = parse(&fs::read(net.join("network.toml")).unwrap()).unwrap();
    assert!(config.acl.is_empty());
    assert_eq!(config.members.len(), members.len());
    let result = refresh(&net, &members[0].public(), &dir.path().join("refreshed"));
    assert!(result.status.success(), "{result:?}");
    let after = snapshot(&net);
    assert_eq!(after.head(), before.head());
    assert_eq!(after.rules(), before.rules());
    assert_eq!(after.configured_members(), before.configured_members());
}
