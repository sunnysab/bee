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
        let identity = bee_local_config::identity::create(&device.join("identity")).unwrap();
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
            .arg("--address")
            .arg("10.94.0.1")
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
            .args(["member", "join", "--json", "--package"])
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
    let peer = fixture.root.path().join("peer.tckt");
    let other = fixture.root.path().join("other.tckt");
    let authority =
        bee_local_config::identity::load(&fixture.net.join("authority.identity")).unwrap();
    let cert = fs::read(fixture.package.join("member.tckt")).unwrap();
    for path in [&peer, &other] {
        let mut claims = Ticket::decode(&cert).unwrap().claims;
        claims.subject = bee_core::identity::Identity::generate().unwrap().public();
        common::write(
            path,
            &Ticket::sign(claims, &authority).unwrap().encode().unwrap(),
        );
    }
    let output = bee_command()
        .args(["member", "join", "--json", "--package"])
        .arg(&fixture.package)
        .args(["--local-socket", "--bootstrap"])
        .arg(&peer)
        .args([
            "127.0.0.1:51821",
            "--bind",
            "127.0.0.1:51820",
            "--bootstrap",
        ])
        .arg(&other)
        .args(["127.0.0.1:51822", "--bootstrap"])
        .arg(&peer)
        .args(["[::1]:51821", "--bind", "[::1]:51820"])
        .arg(&fixture.device)
        .output()
        .unwrap();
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
    assert_eq!(doc["bind"][0].as_str(), Some("127.0.0.1:51820"));
    assert_eq!(
        doc["control_socket"].as_str(),
        fixture.device.join("member.sock").to_str()
    );
    assert_eq!(doc["bind"][1].as_str(), Some("[::1]:51820"));
    assert_eq!(doc["bootstraps"].as_array().unwrap().len(), 2);
    for (i, source) in [&peer, &other].into_iter().enumerate() {
        let installed = PathBuf::from(doc["bootstraps"][i]["ticket_file"].as_str().unwrap());
        assert_eq!(installed.parent().unwrap(), fixture.device.join("state"));
        assert_eq!(fs::read(installed).unwrap(), fs::read(source).unwrap());
    }
    let bootstrap = &doc["bootstraps"][0];
    assert_eq!(bootstrap["endpoints"][0].as_str(), Some("127.0.0.1:51821"));
    assert_eq!(bootstrap["endpoints"][1].as_str(), Some("[::1]:51821"));
    let state = fs::read(fixture.device.join("state/management.state")).unwrap();
    assert_eq!(&state[..4], b"GOVS");
    assert!(fixture.device.join("state/management.state.ipam").is_file());
}

#[test]
fn verified_package_produces_android_config_and_tunnel() {
    let fixture = Fixture::new();
    let network = bee_local_config::network_config::parse(
        &fs::read(fixture.package.join("network.toml")).unwrap(),
    )
    .unwrap();
    let verified = bee_provision::verify_package(&fixture.package, &fixture.device).unwrap();
    let reservation = network
        .ip_reservations
        .values()
        .find(|row| row.node == verified.node_id)
        .unwrap();
    let pool = &network.ip_pools[&reservation.pool];
    assert_eq!(verified.address, Some(reservation.address));
    assert_eq!(
        verified.pool.map(|pool| pool.prefix_len()),
        Some(pool.prefix_len)
    );
    assert_eq!(verified.realm, network.realm.unwrap());
    assert_eq!(verified.epoch, network.epoch);
    let options = bee_provision::AndroidOptions {
        bind: vec!["127.0.0.1:0".parse().unwrap()],
        ..Default::default()
    };
    let joined =
        bee_provision::join_android_package(&fixture.package, &fixture.device, &options).unwrap();
    assert_eq!(joined.node_config_path.file_name().unwrap(), "node.toml");
    let config = fs::read(&joined.node_config_path).unwrap();
    bee_local_config::android::parse(&config).unwrap();
    bee_node::test_android_startup(&joined.node_config_path).unwrap();
    bee_node::test_android_startup(&joined.node_config_path).unwrap();
    let journal = fixture.device.join("state/android.sequence");
    fs::remove_file(&journal).unwrap();
    for _ in 0..2 {
        assert!(matches!(
            bee_node::test_android_startup(&joined.node_config_path),
            Err(bee_core::Error::Store(
                bee_core::StoreError::SequenceJournalRequired
            ))
        ));
        assert!(!journal.exists());
    }
    let doc: toml_edit::DocumentMut = std::str::from_utf8(&config).unwrap().parse().unwrap();
    assert_eq!(
        doc["identity_file"].as_str(),
        fixture.device.join("identity").to_str()
    );
    assert_eq!(doc["ticket_file"].as_str(), joined.ticket_path.to_str());
    assert_eq!(
        doc["state_dir"].as_str(),
        fixture.device.join("state").to_str()
    );
    assert_eq!(doc["roots"][0].as_str(), Some(hex(&verified.root).as_str()));
    assert_eq!(doc["bind"][0].as_str(), Some("127.0.0.1:0"));
    assert_eq!(doc["initialize"].as_bool(), Some(true));
    assert_eq!(
        doc["management"]["snapshot_file"].as_str(),
        joined.snapshot_path.to_str()
    );
    assert_eq!(
        doc["management"]["root"].as_str(),
        Some(hex(&verified.root).as_str())
    );
    assert_eq!(
        doc["management"]["realm"].as_str(),
        Some(hex(verified.realm.as_bytes()).as_str())
    );
    assert_eq!(
        doc["management"]["epoch"].as_integer(),
        Some(verified.epoch as i64)
    );
    let tunnel = fs::read(&joined.tunnel_path).unwrap();
    assert_eq!(
        tunnel,
        format!(
            "address={}/{}\nroute={}/{}\n",
            reservation.address, pool.prefix_len, pool.address, pool.prefix_len
        )
        .as_bytes()
    );
    assert_eq!(
        fs::read(&joined.ticket_path).unwrap(),
        fs::read(fixture.package.join("member.tckt")).unwrap()
    );
    assert_eq!(
        fs::read(&joined.snapshot_path).unwrap(),
        fs::read(fixture.package.join("governance.snap")).unwrap()
    );
    assert!(!fixture.device.join("state/management.state").exists());
    eprintln!(
        "ANDROID CONFIG:\n{}TUNNEL CONFIG:\n{}",
        String::from_utf8_lossy(&config),
        String::from_utf8_lossy(&tunnel)
    );
}

#[test]
fn android_config_keeps_caller_supplied_network_settings() {
    let fixture = Fixture::new();
    let options = bee_provision::AndroidOptions {
        bind: vec!["127.0.0.1:1234".parse().unwrap()],
        bootstraps: vec![bee_provision::AndroidBootstrap {
            ticket_file: fixture.device.join("peer.tckt"),
            endpoints: vec!["192.0.2.1:5555".parse().unwrap()],
        }],
        routes: vec![bee_provision::AndroidRoute {
            node: [1; 32],
            next: [2; 32],
        }],
        dns: vec!["192.0.2.53".parse().unwrap()],
        lan: vec!["192.168.4.0/24".parse().unwrap()],
    };
    let joined =
        bee_provision::join_android_package(&fixture.package, &fixture.device, &options).unwrap();
    let config = fs::read(&joined.node_config_path).unwrap();
    bee_local_config::android::parse(&config).unwrap();
    let doc: toml_edit::DocumentMut = std::str::from_utf8(&config).unwrap().parse().unwrap();
    assert_eq!(
        doc["bootstraps"][0]["endpoints"][0].as_str(),
        Some("192.0.2.1:5555")
    );
    assert_eq!(
        doc["routes"][0]["node"].as_str(),
        Some(hex(&[1; 32]).as_str())
    );
    let tunnel = fs::read_to_string(joined.tunnel_path).unwrap();
    assert!(tunnel.ends_with("dns=192.0.2.53\nlan=192.168.4.0/24\n"));
}

#[test]
fn android_rejects_invalid_runtime_options_before_publishing() {
    let fixture = Fixture::new();
    let valid = "192.0.2.10:51820".parse().unwrap();
    let bad = [
        (bee_provision::AndroidOptions::default(), "bind addresses"),
        (
            bee_provision::AndroidOptions {
                bind: vec!["0.0.0.0:51820".parse().unwrap()],
                ..Default::default()
            },
            "bind addresses",
        ),
        (
            bee_provision::AndroidOptions {
                bind: vec![valid, valid],
                ..Default::default()
            },
            "bind addresses",
        ),
        (
            bee_provision::AndroidOptions {
                bind: (1..=5)
                    .map(|port| format!("192.0.2.10:{port}").parse().unwrap())
                    .collect(),
                ..Default::default()
            },
            "bind addresses",
        ),
        (
            bee_provision::AndroidOptions {
                bind: vec![valid],
                bootstraps: vec![bee_provision::AndroidBootstrap {
                    ticket_file: fixture.device.join("peer"),
                    endpoints: vec!["192.0.2.1:0".parse().unwrap()],
                }],
                ..Default::default()
            },
            "bootstrap endpoints",
        ),
        (
            bee_provision::AndroidOptions {
                bind: vec![valid],
                routes: vec![bee_provision::AndroidRoute {
                    node: [1; 32],
                    next: [1; 32],
                }],
                ..Default::default()
            },
            "routes",
        ),
    ];
    for (options, expected) in bad {
        assert!(matches!(
            bee_provision::join_android_package(&fixture.package, &fixture.device, &options),
            Err(bee_core::Error::Decode(bee_core::DecodeError::InvalidValue { field, .. }))
                if field == expected
        ));
        assert!(!fixture.device.join("node.toml").exists());
        assert!(!fixture.device.join("state").exists());
    }
}

#[test]
fn runtime_config_validation_rejects_invalid_bind_and_route() {
    let fixture = Fixture::new();
    let options = bee_provision::AndroidOptions {
        bind: vec!["192.0.2.10:51820".parse().unwrap()],
        ..Default::default()
    };
    let joined =
        bee_provision::join_android_package(&fixture.package, &fixture.device, &options).unwrap();
    let text = fs::read_to_string(joined.node_config_path).unwrap();
    assert!(bee_local_config::android::parse(text.as_bytes()).is_ok());
    let mut doc: toml_edit::DocumentMut = text.parse().unwrap();
    doc["bind"] = toml_edit::value(toml_edit::Array::new());
    assert!(matches!(
        bee_local_config::android::parse(doc.to_string().as_bytes()),
        Err(bee_core::Error::Decode(
            bee_core::DecodeError::InvalidValue {
                field: "bind addresses",
                ..
            }
        ))
    ));
    let mut doc: toml_edit::DocumentMut = text.parse().unwrap();
    let mut routes = toml_edit::ArrayOfTables::new();
    let mut route = toml_edit::Table::new();
    route["node"] = toml_edit::value(hex(&[1; 32]));
    route["next"] = toml_edit::value(hex(&[1; 32]));
    routes.push(route);
    doc["routes"] = toml_edit::Item::ArrayOfTables(routes);
    assert!(matches!(
        bee_local_config::android::parse(doc.to_string().as_bytes()),
        Err(bee_core::Error::Decode(
            bee_core::DecodeError::InvalidValue {
                field: "routes",
                ..
            }
        ))
    ));
}

#[test]
fn signed_default_route_pool_is_rejected() {
    use bee_core::management::{Action, Op, OperationClaims, PERMANENT, SetIpPool, State};
    let fixture = Fixture::new();
    let authority =
        bee_local_config::identity::load(&fixture.net.join("authority.identity")).unwrap();
    let config = bee_local_config::network_config::parse(
        &fs::read(fixture.package.join("network.toml")).unwrap(),
    )
    .unwrap();
    let path = fixture.package.join("governance.snap");
    let mut state = State::new(config.network, authority.public(), config.epoch).unwrap();
    state.install_snapshot(&fs::read(&path).unwrap()).unwrap();
    let pool = state.pools().into_iter().next().unwrap();
    let now = common::wall();
    let op = Op::signed(
        &authority,
        OperationClaims {
            network: config.network,
            epoch: config.epoch,
            author_seq: state.next_root_sequence().unwrap(),
            issued: now,
            expires: PERMANENT,
            capability_proof: bee_core::management::OpId::NONE,
            parents: Vec::new(),
        },
        Action::SetIpPool(SetIpPool {
            pool: pool.pool,
            realm: pool.realm,
            address: "0.0.0.0".parse().unwrap(),
            prefix_len: 0,
            kind: pool.kind,
            lease_secs: pool.lease_secs,
        }),
    )
    .unwrap();
    let commit = state.prepare(op, &authority, now).unwrap();
    state.accept(commit).unwrap();
    rewrite(&path, &state.compact(&authority).unwrap());
    let verified = bee_provision::verify_package(&fixture.package, &fixture.device).unwrap();
    assert_eq!(verified.pool.map(|pool| pool.prefix_len()), Some(0));
    let options = bee_provision::AndroidOptions {
        bind: vec!["192.0.2.10:51820".parse().unwrap()],
        ..Default::default()
    };
    assert!(matches!(
        bee_provision::join_android_package(&fixture.package, &fixture.device, &options),
        Err(bee_core::Error::Rpc(
            bee_core::RpcFailure::AndroidPoolPrefixTooWide
        ))
    ));
    assert!(!fixture.device.join("node.toml").exists());
}

#[test]
fn certificate_with_different_not_before_is_rejected() {
    let fixture = Fixture::new();
    let authority =
        bee_local_config::identity::load(&fixture.net.join("authority.identity")).unwrap();
    let path = fixture.package.join("member.tckt");
    let mut claims = Ticket::decode(&fs::read(&path).unwrap()).unwrap().claims;
    claims.not_before -= 1;
    rewrite(
        &path,
        &Ticket::sign(claims, &authority).unwrap().encode().unwrap(),
    );
    fixture.rejected("The member certificate does not match the invitation");
}
#[test]
fn expired_invite_is_rejected() {
    let fixture = Fixture::new();
    let authority =
        bee_local_config::identity::load(&fixture.net.join("authority.identity")).unwrap();
    let path = fixture.package.join("invite.tckt");
    let mut claims = Ticket::decode(&fs::read(&path).unwrap()).unwrap().claims;
    claims.not_before = common::wall() - 7200;
    claims.expires = claims.not_before + 3600;
    rewrite(
        &path,
        &Ticket::sign(claims, &authority).unwrap().encode().unwrap(),
    );
    assert!(matches!(
        bee_provision::verify_package(&fixture.package, &fixture.device),
        Err(bee_core::Error::Rpc(
            bee_core::RpcFailure::TicketNotValidNow
        ))
    ));
    fixture.rejected("Invalid signature or insufficient governance permission");
}
#[test]
fn missing_certificate_is_rejected() {
    let fixture = Fixture::new();
    fs::remove_file(fixture.package.join("member.tckt")).unwrap();
    fixture.rejected("The member certificate is required");
}
#[test]
fn wrong_revision_is_rejected() {
    let fixture = Fixture::new();
    let authority =
        bee_local_config::identity::load(&fixture.net.join("authority.identity")).unwrap();
    let path = fixture.package.join("member.tckt");
    let mut claims = Ticket::decode(&fs::read(&path).unwrap()).unwrap().claims;
    claims.revision += 1;
    rewrite(
        &path,
        &Ticket::sign(claims, &authority).unwrap().encode().unwrap(),
    );
    fixture.rejected("The member certificate does not match the invitation");
}
#[test]
fn tampered_certificate_is_rejected() {
    let fixture = Fixture::new();
    let path = fixture.package.join("member.tckt");
    let mut bytes = fs::read(&path).unwrap();
    *bytes.last_mut().unwrap() ^= 1;
    rewrite(&path, &bytes);
    assert!(matches!(
        bee_provision::verify_package(&fixture.package, &fixture.device),
        Err(bee_core::Error::Rpc(bee_core::RpcFailure::BadSignature))
    ));
    fixture.rejected("Invalid signature or insufficient governance permission");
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
    fixture.rejected("The governance root does not match the issuer");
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
            .args(["member", "join", "--json", "--package"])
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
