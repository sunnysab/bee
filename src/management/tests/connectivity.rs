//! The mapping gate against a real management plane: root-signed policies, the real persist worker, real
//! loopback UDP and the backend's own client. No `ManagementView` is built by hand here, so every
//! verdict comes from a root-confirmed commit.
//!
//! The mapping-gate case has no gateway answers on loopback, so its observation is `None` in every
//! state and a suspended publication can only be asserted through the slot refusing a second
//! enable, never through a mapping answer. The DHT case explicitly injects one answer through the
//! existing mapping fixture and makes no real-gateway claim.
use super::*;
#[cfg(feature = "connectivity-dht")]
use crate::{
    connectivity::{DiscoverySecret, dht::DhtBackend, discovery::Config as DiscoveryConfig},
    telemetry::{Counter, LookupSize},
};
use mesh_core::management::{DhtMode, SetConnectivityPolicy};
#[cfg(feature = "connectivity-dht")]
use mesh_core::transport::NetScope;
use portmapper::GatewayBinding;
use std::net::{Ipv4Addr, SocketAddr};
#[cfg(feature = "connectivity-dht")]
use std::{net::SocketAddrV4, os::unix::fs::PermissionsExt};

fn test_runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("a test runtime")
}

fn binding(local: Ipv4Addr) -> GatewayBinding {
    GatewayBinding {
        local_addr: local,
        gateway_addr: Ipv4Addr::LOCALHOST,
        interface: "lo".to_string(),
    }
}

fn policy(node: NodeId, mapping_allow: bool) -> Action {
    Action::SetConnectivityPolicy(SetConnectivityPolicy {
        node,
        mapping_allow,
        dht_allow: DhtMode::Off,
    })
}

/// Root-signed against the signer the real plane holds, exactly as an operator would submit it.
fn signed(lab: &Lab, sequence: u64, action: Action) -> Op {
    op(
        lab.nodes[0]
            .management_plane
            .as_ref()
            .expect("plane")
            .signer
            .as_ref()
            .expect("signer"),
        sequence,
        action,
        vec![],
    )
}

#[test]
fn real_plane_mapping_suspends_for_an_unrelated_commit_and_a_confirmed_deny_is_final() {
    let mut lab = managed_lab(2);
    lab.pump(0, 1500);
    let root = Identity::generate().unwrap();
    let public = root.public();
    let ids: Vec<_> = lab.nodes.iter().map(Node::id).collect();
    let mut operations = vec![
        op(&root, 1, member(ids[0]), vec![]),
        op(&root, 2, member(ids[1]), vec![]),
    ];
    operations.push(op(&root, 3, policy(ids[0], true), vec![]));
    operations.push(op(
        &root,
        4,
        Action::PutAclRule(PutAclRule {
            rule: [31; 16],
            subject: ids[0],
            resource: node_resource(&ids[1]),
            effect: Effect::Allow,
            valid_until: PERMANENT,
        }),
        vec![],
    ));
    let mut signer = Some(root);
    for (i, node) in lab.nodes.iter_mut().enumerate() {
        node.enable_management(
            Config {
                state_file: lab.dir.join(format!("management-mapping-{i}.state")),
                governance_public: public,
                epoch: 1,
                realm: [1; 16],
                initialize: true,
            },
            if i == 0 { signer.take() } else { None },
            WALL + 1,
            1500,
        )
        .unwrap();
    }
    for operation in operations {
        lab.nodes[0]
            .submit_config(operation, WALL + 1, 1500)
            .unwrap();
    }
    let started = Instant::now();
    drive(&mut lab, started, &[0, 1], |lab, _| {
        lab.nodes
            .iter()
            .all(|node| node.management_ready() && node.management_state().unwrap().head().0 == 4)
    });

    // The handle of the runtime that drives this Node, as production would pass it.
    let runtime = test_runtime();
    let handle = runtime.handle().clone();
    let SocketAddr::V4(local) = lab.nodes[0].addresses().unwrap()[0] else {
        panic!("an IPv4 socket was bound");
    };
    lab.nodes[0]
        .enable_port_mapping(binding(*local.ip()), &handle)
        .expect("a confirmed allow enables the mapping");
    assert!(lab.nodes[0].port_mapping.is_some());
    assert!(lab.nodes[0].port_mapping_observation().is_none());
    // A real member without a connectivity policy: the durable state denies, never defaults allow.
    let SocketAddr::V4(other) = lab.nodes[1].addresses().unwrap()[0] else {
        panic!("an IPv4 socket was bound");
    };
    assert!(matches!(
        lab.nodes[1].enable_port_mapping(binding(*other.ip()), &handle),
        Err(Error::Invalid("PORT_MAPPING_POLICY_UNKNOWN"))
    ));
    assert!(lab.nodes[1].port_mapping.is_none());

    // An unrelated, legal governance write: it only opens an ordinary durable commit window.
    let unrelated = signed(
        &lab,
        5,
        Action::PutAclRule(PutAclRule {
            rule: [32; 16],
            subject: ids[1],
            resource: node_resource(&ids[0]),
            effect: Effect::Allow,
            valid_until: PERMANENT,
        }),
    );
    let at = 1500 + started.elapsed().as_millis() as u64;
    lab.nodes[0]
        .submit_config(unrelated, WALL + at / 1000, at)
        .unwrap();
    // One poll hands the proposal to the real disk worker and the plane is busy from then on.
    drive(&mut lab, started, &[0, 1], |lab, _| {
        lab.nodes[0].management_pending()
    });
    assert!(
        !lab.nodes[0].management_ready(),
        "an unconfirmed commit is not projected"
    );
    assert!(lab.nodes[0].port_mapping.is_some());
    assert!(lab.nodes[0].port_mapping_observation().is_none());
    assert!(
        matches!(
            lab.nodes[0].enable_port_mapping(binding(*local.ip()), &handle),
            Err(Error::Invalid("PORT_MAPPING_ALREADY_ACTIVE"))
        ),
        "an ordinary commit in flight suspends the slot, it never stops it"
    );

    drive(&mut lab, started, &[0, 1], |lab, _| {
        lab.nodes
            .iter()
            .all(|node| node.management_ready() && node.management_state().unwrap().head().0 == 5)
    });
    assert!(lab.nodes[0].port_mapping_observation().is_none());
    assert!(
        matches!(
            lab.nodes[0].enable_port_mapping(binding(*local.ip()), &handle),
            Err(Error::Invalid("PORT_MAPPING_ALREADY_ACTIVE"))
        ),
        "the same confirmation must not turn the slot into a cleanup candidate"
    );

    // The real narrow: only the connectivity policy changes, no member is revoked.
    let deny = signed(&lab, 6, policy(ids[0], false));
    let at = 1500 + started.elapsed().as_millis() as u64;
    lab.nodes[0]
        .submit_config(deny, WALL + at / 1000, at)
        .unwrap();
    drive(&mut lab, started, &[0, 1], |lab, _| {
        lab.nodes
            .iter()
            .all(|node| node.management_ready() && node.management_state().unwrap().head().0 == 6)
    });
    // A confirmed deny stops the slot on a later re-read, not on the commit itself.
    drive(&mut lab, started, &[0, 1], |lab, _| {
        matches!(
            lab.nodes[0].enable_port_mapping(binding(*local.ip()), &handle),
            Err(Error::Invalid("PORT_MAPPING_CLEANUP_PENDING"))
        )
    });
    assert!(lab.nodes[0].port_mapping_observation().is_none());
    assert!(
        lab.nodes[0].port_mapping.is_some(),
        "a stopped client stays owned until its own cleanup is confirmed"
    );

    // A later confirmed allow cannot revive the stopped client.
    let allow = signed(&lab, 7, policy(ids[0], true));
    let at = 1500 + started.elapsed().as_millis() as u64;
    lab.nodes[0]
        .submit_config(allow, WALL + at / 1000, at)
        .unwrap();
    drive(&mut lab, started, &[0, 1], |lab, _| {
        lab.nodes
            .iter()
            .all(|node| node.management_ready() && node.management_state().unwrap().head().0 == 7)
    });
    for _ in 0..4 {
        let now = 1500 + started.elapsed().as_millis() as u64;
        for node in &mut lab.nodes {
            node.poll(WALL + now / 1000, now).unwrap();
        }
        std::thread::sleep(Duration::from_millis(2));
    }
    assert!(lab.nodes[0].port_mapping_observation().is_none());
    assert!(
        matches!(
            lab.nodes[0].enable_port_mapping(binding(*local.ip()), &handle),
            Err(Error::Invalid("PORT_MAPPING_CLEANUP_PENDING"))
        ),
        "a later confirmed allow must not revive a stopped client"
    );

    // Only the documented recovery is left: an explicit stop, its confirmation and a reap.
    runtime
        .block_on(lab.nodes[0].disable_port_mapping())
        .expect("the service stops");
    let now = 1500 + started.elapsed().as_millis() as u64;
    lab.nodes[0].poll(WALL + now / 1000, now).unwrap();
    assert!(
        lab.nodes[0].port_mapping.is_none(),
        "a confirmed stop is reaped"
    );

    // Re-read the durable gate after cleanup: a fresh deny must refuse before allocating a slot.
    let deny = signed(&lab, 8, policy(ids[0], false));
    let at = 1500 + started.elapsed().as_millis() as u64;
    lab.nodes[0]
        .submit_config(deny, WALL + at / 1000, at)
        .unwrap();
    drive(&mut lab, started, &[0, 1], |lab, _| {
        lab.nodes
            .iter()
            .all(|node| node.management_ready() && node.management_state().unwrap().head().0 == 8)
    });
    assert!(matches!(
        lab.nodes[0].enable_port_mapping(binding(*local.ip()), &handle),
        Err(Error::Invalid("PORT_MAPPING_POLICY_DENIED"))
    ));
    assert!(
        lab.nodes[0].port_mapping.is_none(),
        "a denied fresh enable creates no slot"
    );
}

#[cfg(feature = "connectivity-dht")]
#[test]
fn managed_lookup_finds_a_real_testnet_candidate_without_announcing_or_disturbing_data() {
    let runtime = test_runtime();
    let mut lab = managed_lab(2);
    std::fs::set_permissions(&lab.dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    lab.pump(0, 1500);

    let root = Identity::generate().unwrap();
    let public = root.public();
    let ids: Vec<_> = lab.nodes.iter().map(Node::id).collect();
    let mut actions = vec![
        member(ids[0]),
        member(ids[1]),
        Action::SetConnectivityPolicy(SetConnectivityPolicy {
            node: ids[0],
            mapping_allow: true,
            dht_allow: DhtMode::Lookup,
        }),
        Action::PutAclRule(PutAclRule {
            rule: [41; 16],
            subject: ids[0],
            resource: node_resource(&ids[1]),
            effect: Effect::Allow,
            valid_until: PERMANENT,
        }),
    ];
    actions.extend(address_actions(&[(ids[0], 1), (ids[1], 2)]));
    assert_eq!(actions.len(), 7);
    let operations: Vec<_> = actions
        .into_iter()
        .enumerate()
        .map(|(index, action)| op(&root, index as u64 + 1, action, vec![]))
        .collect();
    let mut signer = Some(root);
    for (index, node) in lab.nodes.iter_mut().enumerate() {
        node.enable_management(
            Config {
                state_file: lab.dir.join(format!("management-dht-{index}.state")),
                governance_public: public,
                epoch: 1,
                realm: [1; 16],
                initialize: true,
            },
            if index == 0 { signer.take() } else { None },
            WALL + 1,
            1500,
        )
        .unwrap();
    }
    let mut operations = operations.into_iter();
    for operation in operations.by_ref().take(5) {
        lab.nodes[0]
            .submit_config(operation, WALL + 1, 1500)
            .unwrap();
    }
    let started = Instant::now();
    let at = drive(&mut lab, started, &[0, 1], |lab, _| {
        lab.nodes
            .iter()
            .all(|node| node.management_ready() && node.management_state().unwrap().head().0 == 5)
    });
    // Address reservations require the pool to be durably committed, not merely queued.
    for operation in operations {
        lab.nodes[0]
            .submit_config(operation, WALL + at / 1000, at)
            .unwrap();
    }
    let mut now = drive(&mut lab, started, &[0, 1], |lab, _| {
        lab.nodes.iter().all(|node| {
            node.management_ready()
                && node.management_state().unwrap().head().0 == 7
                && node
                    .management_view
                    .as_ref()
                    .unwrap()
                    .addresses
                    .active()
                    .len()
                    == 2
        })
    });
    assert_eq!(
        lab.nodes[0]
            .management_state()
            .unwrap()
            .connectivity_policy(&ids[0], WALL + now / 1000)
            .unwrap()
            .dht_allow,
        DhtMode::Lookup
    );

    // Establish and exercise the ordinary managed DATA path before discovery exists.
    lab.nodes[0].connect_mesh(ids[1]).unwrap();
    now = drive(&mut lab, started, &[0, 1], |lab, now| {
        !lab.nodes[0].mesh_paths(ids[1], now).is_empty()
    });
    let path = lab.nodes[0].mesh_paths(ids[1], now)[0];
    let session = lab.nodes[0].session_epoch(ids[1]).expect("session");
    let hop = lab.nodes[0].neighbor_epoch(ids[1]).expect("hop");
    let bytes = packet();
    lab.nodes[0]
        .send_packet(path, &bytes, 8, Some(false), now)
        .unwrap();
    now = drive(&mut lab, started, &[0, 1], |lab, _| {
        lab.nodes[1]
            .receive_ip()
            .is_some_and(|received| received.peer == ids[0] && received.packet == bytes)
    });

    // This is a real portmapper client and a real kernel binding. Only the gateway answer is
    // injected, using the existing mapping fixture, so this test makes no gateway claim.
    let SocketAddr::V4(a_mesh) = lab.nodes[0].addresses().unwrap()[0] else {
        panic!("an IPv4 socket was bound");
    };
    let SocketAddr::V4(b_mesh) = lab.nodes[1].addresses().unwrap()[0] else {
        panic!("an IPv4 socket was bound");
    };
    lab.nodes[0]
        .enable_port_mapping(binding(*a_mesh.ip()), runtime.handle())
        .unwrap();
    let answer = crate::connectivity::mapping::tests::injected_watch(&mut lab.nodes[0], &runtime);
    crate::connectivity::mapping::tests::announced(
        &answer,
        a_mesh,
        a_mesh,
        Some(Duration::from_secs(120)),
    );
    lab.nodes[0].poll(WALL + now / 1000, now).unwrap();
    assert_eq!(
        lab.nodes[0]
            .port_mapping_observation()
            .expect("injected mapping answer")
            .external,
        a_mesh
    );

    // A private three-node mainline network supplies only literal loopback routers. An independent
    // backend first learns its observed address, then announces B's actual mesh tuple and closes.
    let testnet = mainline::Testnet::builder(3).build().unwrap();
    let bootstrap: Vec<SocketAddrV4> = testnet
        .bootstrap
        .iter()
        .map(|address| address.parse().expect("literal loopback bootstrap"))
        .collect();
    assert!(!bootstrap.is_empty() && bootstrap.iter().all(|address| address.ip().is_loopback()));
    let secret_path = lab.dir.join("managed-lookup.secret");
    let secret = DiscoverySecret::create(&secret_path, [7; 32]).unwrap();
    let key = *secret.current().unwrap().as_bytes();
    drop(secret);
    let publisher = DhtBackend::open(Ipv4Addr::LOCALHOST, &bootstrap, NetScope::LoopbackLab)
        .expect("publisher backend");
    let _ = publisher.lookup(key).expect("publisher learns its WAN");
    assert_ne!(publisher.local_addr().port(), b_mesh.port());
    publisher
        .announce(key, b_mesh)
        .expect("announce B's real mesh tuple");
    publisher.close().expect("publisher closes");

    // Local announcement opt-ins are deliberately on. The committed management Lookup mode is therefore
    // the only announcement restriction, while lookups remain authorized.
    lab.nodes[0]
        .enable_discovery(
            DiscoveryConfig {
                secret: secret_path,
                seeds: vec![ids[1]],
                bootstrap: bootstrap.clone(),
                bootstrap_names: Vec::new(),
                announce: true,
                allow_unverified_announce: true,
            },
            runtime.handle(),
        )
        .unwrap();

    // DATA remains live while the real worker owns and queries its DHT actor.
    lab.nodes[0]
        .send_packet(path, &bytes, 8, Some(false), now)
        .unwrap();
    now = drive(&mut lab, started, &[0, 1], |lab, _| {
        lab.nodes[1]
            .receive_ip()
            .is_some_and(|received| received.peer == ids[0] && received.packet == bytes)
    });
    assert_eq!(lab.nodes[0].session_epoch(ids[1]), Some(session));
    assert_eq!(lab.nodes[0].neighbor_epoch(ids[1]), Some(hop));
    assert!(lab.nodes[0].is_active(path, now));

    now = drive(&mut lab, started, &[0, 1], |lab, now| {
        let snapshot = lab.nodes[0].statistics_snapshot(WALL + now / 1000, now);
        snapshot.counters[Counter::DhtLookupAttempts as usize] > 0
            && snapshot.lookup_results[LookupSize::UpTo8 as usize]
                + snapshot.lookup_results[LookupSize::UpTo32 as usize]
                + snapshot.lookup_results[LookupSize::UpTo64 as usize]
                > 0
    });
    let snapshot = lab.nodes[0].statistics_snapshot(WALL + now / 1000, now);
    assert_eq!(snapshot.counters[Counter::DhtAnnounceAttempts as usize], 0);
    assert_eq!(snapshot.counters[Counter::DhtAnnounceSuccess as usize], 0);

    // A separate lookup verifies the actual record set: B is present and lookup-only A is absent.
    let verifier = DhtBackend::open(Ipv4Addr::LOCALHOST, &bootstrap, NetScope::LoopbackLab)
        .expect("verifier backend");
    let deadline = Instant::now() + Duration::from_secs(15);
    let seen = loop {
        let seen = verifier.lookup(key).expect("independent lookup");
        if seen.contains(&b_mesh) {
            break seen;
        }
        assert!(
            Instant::now() < deadline,
            "B's announced mesh tuple was not returned"
        );
        std::thread::sleep(Duration::from_millis(20));
    };
    assert!(seen.contains(&b_mesh));
    assert!(!seen.contains(&a_mesh), "Lookup policy announced A's tuple");
    verifier.close().expect("verifier closes");

    let cleanup = lab.nodes[0].stop_discovery();
    runtime
        .block_on(cleanup.wait())
        .expect("discovery worker closes");
    assert!(cleanup.is_finished());
    now = drive(&mut lab, started, &[0, 1], |lab, _| {
        !lab.nodes[0].discovery_enabled() && !lab.nodes[0].discovery_cleanup_pending()
    });

    // Confirmed discovery shutdown does not replace the existing Session, hop or Path.
    lab.nodes[0]
        .send_packet(path, &bytes, 8, Some(false), now)
        .unwrap();
    now = drive(&mut lab, started, &[0, 1], |lab, _| {
        lab.nodes[1]
            .receive_ip()
            .is_some_and(|received| received.peer == ids[0] && received.packet == bytes)
    });
    assert_eq!(lab.nodes[0].session_epoch(ids[1]), Some(session));
    assert_eq!(lab.nodes[0].neighbor_epoch(ids[1]), Some(hop));
    assert!(lab.nodes[0].is_active(path, now));
    assert!(lab.nodes[0].mesh_paths(ids[1], now).contains(&path));

    runtime
        .block_on(lab.nodes[0].disable_port_mapping())
        .expect("mapping client stops");
    lab.nodes[0].poll(WALL + now / 1000, now).unwrap();
    assert!(lab.nodes[0].port_mapping.is_none());
}
