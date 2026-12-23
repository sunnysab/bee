//! 跨平台 Peering 测试辅助：绑定成员、构造治理状态和建立静态测试会话。

use super::*;
use bee_core::{
    identity::Identity,
    management::{PeeringObservationKey, peering_content_digest},
    membership::{Ticket, TicketClaims},
    peering::ExportDeclaration,
    routing::CidrPrefix,
};
use std::path::Path;

pub(crate) const WALL: u64 = 10_000;

pub(crate) fn bind_member(dir: &Path, identity: Identity, ticket: &Ticket, root: [u8; 32], name: &str) -> Node {
    let sequence_file = dir.join(name);
    let initialize = !sequence_file.with_extension("management").exists();
    let mut node = Node::bind_member(
        identity,
        crate::enrollment::Config {
            ticket: ticket.clone(),
            authorities: vec![root],
            management: bee_local_config::management_store::Config {
                state_file: sequence_file.with_extension("management"),
                governance_public: root,
                realm: [1; 16].try_into().unwrap(),
                epoch: 1,
                initialize,
            },
            sequence_file,
        },
        &["127.0.0.1:0".parse().unwrap()],
        crate::Limits::default(),
        WALL,
        0,
    )
    .unwrap();
    if !node.management_state().unwrap().claims().is_empty() {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        loop {
            node.management_tick(WALL, bee_core::ipam::OBSERVE_MS).unwrap();
            if node.address_view().is_some_and(|view| !view.entries.is_empty()) {
                break;
            }
            assert!(std::time::Instant::now() < deadline);
            std::thread::yield_now();
        }
    }
    node
}

pub(crate) fn observation_key(d: &ExportDeclaration) -> PeeringObservationKey {
    PeeringObservationKey {
        publisher: d.publisher,
        recipient: d.recipient,
        direction: d.direction,
        scope: [3; 32],
    }
}

pub(crate) fn approve(
    dir: &Path,
    members: &[(&str, NodeId)],
    root: &Identity,
    declaration: &ExportDeclaration,
    remotes: &[NodeId],
    transit: Option<bee_core::peering::transit::TransitScope>,
) {
    use bee_core::management::{self as gov, Action, Op, OperationClaims, PERMANENT, PeeringApproval, State};
    let network = declaration.recipient;
    let mut state = State::new(network, root.public(), 1).unwrap();
    let mut apply = |action| {
        let op = Op::signed(
            root,
            OperationClaims {
                network,
                epoch: 1,
                author_seq: state.next_root_sequence().unwrap(),
                issued: WALL,
                expires: PERMANENT,
                capability_proof: bee_core::management::OpId::NONE,
                parents: vec![],
            },
            action,
        )
        .unwrap();
        let commit = state.prepare(op, root, WALL).unwrap();
        state.accept(commit).unwrap();
    };
    apply(Action::SetIpPool(gov::SetIpPool {
        pool: [1; 16].try_into().unwrap(),
        realm: [1; 16].try_into().unwrap(),
        address: [10, network[0], 0, 0].into(),
        prefix_len: 24,
        kind: gov::PoolKind::Member,
        lease_secs: 3600,
    }));
    for (i, &(_, node)) in members.iter().enumerate() {
        let octet = i as u8 + 1;
        apply(Action::AddMember(gov::AddMember {
            group: None,
            node,
            expires: PERMANENT,
            relay: i != 0,
            data: true,
        }));
        apply(Action::ReserveAddress(gov::ReserveAddress {
            claim: bee_core::management::AddressClaimId::new([octet; 32]).unwrap(),
            realm: [1; 16].try_into().unwrap(),
            pool: [1; 16].try_into().unwrap(),
            node,
            address: [10, network[0], 0, octet].into(),
            kind: gov::AddressClaimKind::Static,
            generation: 1,
            valid_until: PERMANENT,
        }));
        for &(_, other) in members {
            if node != other {
                apply(Action::PutAclRule(gov::PutAclRule {
                    rule: [octet; 16].try_into().unwrap(),
                    subject: node,
                    resource: gov::node_resource(&other),
                    effect: gov::Effect::Allow,
                    valid_until: PERMANENT,
                }));
            }
        }
    }
    if let Some(scope) = transit {
        apply(Action::PeeringApproval(
            scope.approval(1, bee_core::management::OpId::NONE, true).unwrap(),
        ));
    }
    use bee_core::firewall::{Direction, FirewallRule};
    for &(_, node) in members {
        for &remote in remotes {
            let context = PeerContextId::derive((network, node), (declaration.publisher, remote)).unwrap();
            apply(Action::PutFirewallRule(gov::PutFirewallRule {
                rule: FirewallRule {
                    context: context.bytes(),
                    rule: [8; 16].try_into().unwrap(),
                    priority: 10,
                    init_direction: if network == [1; 6] {
                        Direction::LocalToRemote
                    } else {
                        Direction::RemoteToLocal
                    },
                    src: CidrPrefix::new([10, 1, 0, 1].into(), 32).unwrap(),
                    dst: CidrPrefix::new([10, 2, 0, 1].into(), 32).unwrap(),
                    protocol: 6,
                    src_ports: (0, 0),
                    dst_ports: (8443, 8443),
                    icmp_type: 0,
                    icmp_code: 0,
                    effect: gov::Effect::Allow,
                    valid_until: PERMANENT,
                },
                expected_op: bee_core::management::OpId::NONE,
            }));
        }
    }
    apply(Action::PeeringApproval(PeeringApproval {
        import_key: observation_key(declaration).digest().unwrap(),
        generation: declaration.generation,
        version: declaration.version,
        digest: peering_content_digest(&declaration.encode().unwrap()),
        limits: peering_content_digest(&declaration.encode().unwrap()),
        expected_op: bee_core::management::OpId::NONE,
        enabled: true,
    }));
    for &(name, node) in members {
        bee_local_config::management_store::initialize_rejoin(
            &bee_local_config::management_store::Config {
                state_file: dir.join(name).with_extension("management"),
                governance_public: root.public(),
                realm: [1; 16].try_into().unwrap(),
                epoch: 1,
                initialize: true,
            },
            network,
            node,
            state.clone(),
        )
        .unwrap();
    }
}

pub(crate) fn setup_with_roots(
    dir: &Path,
    a_root: Identity,
    b_root: Identity,
    declarations: Option<[&ExportDeclaration; 2]>,
) -> ([Node; 2], PeerContextId, Identity, Ticket) {
    let (nodes, context, a_root, _b_root, ticket) = setup_with_roots_both(dir, a_root, b_root, declarations);
    (nodes, context, a_root, ticket)
}

pub(crate) fn setup_with_roots_both(
    dir: &Path,
    a_root: Identity,
    b_root: Identity,
    declarations: Option<[&ExportDeclaration; 2]>,
) -> ([Node; 2], PeerContextId, Identity, Identity, Ticket) {
    let a = Identity::generate().unwrap();
    let b = Identity::generate().unwrap();
    let a_id = ([1; 6], a.id());
    let b_id = ([2; 6], b.id());
    let ticket = |issuer: &Identity, network, subject| {
        Ticket::sign(
            TicketClaims {
                network,
                subject,
                revision: 1,
                not_before: WALL,
                expires: u64::MAX,
                relay: false,
                data: true,
                revoked: false,
            },
            issuer,
        )
        .unwrap()
    };
    let a_ticket = ticket(&a_root, a_id.0, a.public());
    let b_ticket = ticket(&b_root, b_id.0, b.public());
    if let Some([local, remote]) = declarations {
        approve(dir, &[("a", a.id())], &a_root, remote, &[b.id()], None);
        approve(dir, &[("b", b.id())], &b_root, local, &[a.id()], None);
    }
    let mut a = bind_member(dir, a, &a_ticket, a_root.public(), "a");
    let mut b = bind_member(dir, b, &b_ticket, b_root.public(), "b");
    let pin_a = PeeringTrust::new(a_id, b_id, b_root.public()).unwrap();
    let context = pin_a.context();
    let pin_b = PeeringTrust::new(b_id, a_id, a_root.public()).unwrap();
    a.configure_peering(
        vec![GatewayConfig {
            trust: pin_a,
            endpoints: b.addresses().unwrap(),
        }],
        a_ticket.clone(),
        &[a_root.public()],
        dir,
        WALL,
        0,
    )
    .unwrap();
    b.configure_peering(
        vec![GatewayConfig {
            trust: pin_b,
            endpoints: a.addresses().unwrap(),
        }],
        b_ticket,
        &[b_root.public()],
        dir,
        WALL,
        0,
    )
    .unwrap();
    ([a, b], context, a_root, b_root, a_ticket)
}

#[cfg(target_os = "linux")]
pub(crate) fn packet(len: usize) -> Vec<u8> {
    let mut packet = vec![0; len];
    packet[0] = 0x45;
    packet[2..4].copy_from_slice(&(len as u16).to_be_bytes());
    packet
}
