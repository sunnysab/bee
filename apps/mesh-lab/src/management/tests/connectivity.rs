//! The mapping gate against a real M8 plane: root-signed policies, the real persist worker, real
//! loopback UDP and the backend's own client. No `ManagementView` is built by hand here, so every
//! verdict comes from a root-confirmed commit.
//!
//! shortcut: no gateway answers on loopback, so an observation is `None` in every state and a
//! suspended publication can only be asserted through the slot refusing a second enable, never
//! through a mapping answer. Upgrade when a real miniupnpd fixture is affordable.
use super::*;
use mesh_core::management::{DhtMode, SetConnectivityPolicy};
use portmapper::GatewayBinding;
use std::net::{Ipv4Addr, SocketAddr};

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
                state_file: lab.dir.join(format!("m8-mapping-{i}.state")),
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
}
