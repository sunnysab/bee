//! 统一 peering 治理对象、版本边界和快照回归测试。

use super::{
    test_support::{EPOCH, NET, claims, root, seal},
    *,
};
use crate::routing::CidrPrefix;
use crate::{Error, identity::Identity};
use std::net::{IpAddr, Ipv4Addr};

const NOW: u64 = 1_800_000_000;
const REMOTE_NET: NetworkId = [0x92; 6];
const REMOTE_ROOT: [u8; 32] = [0x93; 32];
const RULE: RuleId = RuleId::new([0x94; 16]).unwrap();
const A1: NodeId = [0xa1; 32];
const A2: NodeId = [0xa2; 32];
const B1: NodeId = [0xb1; 32];

fn fresh() -> State {
    State::new(NET, root().public(), EPOCH).unwrap()
}

fn relation(id: &Identity, remote_network: NetworkId) -> PeeringRelationId {
    PeeringRelationId::derive(NET, &id.public(), remote_network, &REMOTE_ROOT).unwrap()
}

fn relation_action(expected_op: OpId, generation: u64, enabled: bool) -> Action {
    Action::PutPeeringRelation(PeeringRelation {
        remote_network: REMOTE_NET,
        remote_root: REMOTE_ROOT,
        generation,
        not_before: NOW - 10,
        expires: NOW + 3600,
        expected_op,
        enabled,
    })
}

fn access_rule(relation: PeeringRelationId, expected_op: OpId, version: u64, effect: Effect) -> Action {
    Action::PutPeeringAccessRule(PeeringAccessRule {
        rule: RULE,
        relation,
        direction: AccessDirection::LocalToRemote,
        effect,
        subject: PeeringMemberSelector::Fixed(A1),
        target: PeeringMemberSelector::Fixed(B1),
        source: Some(CidrPrefix::new(IpAddr::V4(Ipv4Addr::new(10, 97, 0, 1)), 32).unwrap()),
        destination: Some(CidrPrefix::new(IpAddr::V4(Ipv4Addr::new(10, 99, 0, 1)), 32).unwrap()),
        protocol: 6,
        source_ports: PortRange::ANY,
        destination_ports: PortRange::new(22, 22).unwrap(),
        version,
        valid_until: NOW + 3600,
        expected_op,
    })
}

fn discovery_action(
    relation: PeeringRelationId,
    expected_op: OpId,
    version: u64,
    dht: DhtMode,
    enabled: bool,
) -> Action {
    Action::PutPeeringDiscovery(PeeringDiscoveryPolicy {
        relation,
        version,
        visibility: DiscoveryVisibility::OnDemand,
        audience: PeeringMemberSelector::Dynamic {
            group: None,
            include_future: true,
        },
        targets: PeeringMemberSelector::Dynamic {
            group: None,
            include_future: true,
        },
        fields: DISCOVERY_FIELD_MEMBERS | DISCOVERY_FIELD_SERVICES,
        valid_until: NOW + 3600,
        expected_op,
        enabled,
        dht,
    })
}

fn relay_action(
    relation: PeeringRelationId,
    role: RelayPolicyRole,
    expected_op: OpId,
    version: u64,
    enabled: bool,
) -> Action {
    Action::PutPeeringRelayPolicy(PeeringRelayPolicy {
        relation,
        role,
        version,
        members: PeeringMemberSelector::Dynamic {
            group: None,
            include_future: true,
        },
        providers: PeeringMemberSelector::Dynamic {
            group: None,
            include_future: true,
        },
        max_circuits: 8,
        max_pending: 4,
        max_queued_bytes: 64 * 1024,
        max_bytes_per_sec: 128 * 1024,
        valid_until: NOW + 3600,
        expected_op,
        enabled,
    })
}

fn resources_action(relation: PeeringRelationId, expected_op: OpId, version: u64, enabled: bool) -> Action {
    Action::PutPeeringResources(PeeringResourcesPolicy {
        relation,
        version,
        access_forward: true,
        relay_forward: true,
        max_sessions: 8,
        max_circuits: 8,
        max_pending: 4,
        max_queued_bytes: 64 * 1024,
        max_bytes_per_sec: 128 * 1024,
        valid_until: NOW + 3600,
        expected_op,
        enabled,
    })
}

fn append(state: &mut State, action: Action) -> OpId {
    let expected = match &action {
        Action::PutPeeringRelation(value) => value.expected_op,
        Action::PutPeeringDiscovery(value) => value.expected_op,
        Action::PutPeeringAccessRule(value) => value.expected_op,
        Action::RemovePeeringAccessRule(value) => value.expected_op,
        Action::PutPeeringRelayPolicy(value) => value.expected_op,
        Action::PutPeeringResources(value) => value.expected_op,
        _ => OpId::NONE,
    };
    let parents = if expected == OpId::NONE { vec![] } else { vec![expected] };
    let commit = seal(
        state,
        &root(),
        claims(state.next_root_sequence().unwrap(), NOW, OpId::NONE, parents),
        action,
        NOW,
    )
    .unwrap();
    commit.op.id().unwrap()
}

#[test]
fn peering_action_tags_lengths_and_roundtrips_are_frozen() {
    let id = relation(&root(), REMOTE_NET);
    let actions = [
        (relation_action(OpId::NONE, 1, true), 26u8, 96usize),
        (discovery_action(id, OpId::NONE, 1, DhtMode::Announce, true), 27, 161),
        (access_rule(id, OpId::NONE, 1, Effect::Allow), 28, 222),
        (
            Action::RemovePeeringAccessRule(RemovePeeringAccessRule {
                relation: id,
                rule: RULE,
                expected_op: OpId::from_bytes([7; 32]),
            }),
            29,
            81,
        ),
        (relay_action(id, RelayPolicyRole::Borrow, OpId::NONE, 1, true), 30, 171),
        (resources_action(id, OpId::NONE, 1, true), 31, 97),
    ];
    for (action, tag, length) in actions {
        let bytes = action.encode().unwrap();
        assert_eq!((bytes[0], bytes.len()), (tag, length));
        assert_eq!(Action::decode(&bytes).unwrap(), action);
        let mut trailing = bytes;
        trailing.push(0);
        assert!(Action::decode(&trailing).is_err());
    }
    let rule = access_rule(id, OpId::NONE, 1, Effect::Allow);
    let bytes = rule.encode().unwrap();
    // 改动方向字节必须拒绝未知值，不能静默降级为另一语义。
    let mut invalid = bytes.clone();
    invalid[49] = 0;
    assert!(Action::decode(&invalid).is_err());
    let discovery = discovery_action(id, OpId::NONE, 1, DhtMode::Announce, true);
    let bytes = discovery.encode().unwrap();
    assert_eq!(bytes.len(), 161);
    let mut invalid = bytes.clone();
    invalid[160] = 3;
    assert!(Action::decode(&invalid).is_err());
    let mut legacy = bytes.clone();
    legacy.truncate(160);
    assert!(Action::decode(&legacy).is_err());
}

#[test]
fn peering_relation_policies_share_independent_versions_and_revocations() {
    let mut state = fresh();
    let id = relation(&root(), REMOTE_NET);
    let rel_op = append(&mut state, relation_action(OpId::NONE, 1, true));
    assert!(state.peering_relation(&id.bytes()).unwrap().relation.active_at(NOW));
    let discovery_op = append(&mut state, discovery_action(id, OpId::NONE, 1, DhtMode::Off, true));
    let changed_dht = Op::signed(
        &root(),
        claims(state.next_root_sequence().unwrap(), NOW, OpId::NONE, vec![discovery_op]),
        discovery_action(id, discovery_op, 1, DhtMode::Announce, true),
    )
    .unwrap();
    assert!(matches!(
        state.prepare(changed_dht, &root(), NOW),
        Err(Error::Governance(GovernanceError::PeeringVersionConflict))
    ));
    let borrow_op = append(
        &mut state,
        relay_action(id, RelayPolicyRole::Borrow, OpId::NONE, 1, true),
    );
    let provide_op = append(
        &mut state,
        relay_action(id, RelayPolicyRole::Provide, OpId::NONE, 1, true),
    );
    let resources_op = append(&mut state, resources_action(id, OpId::NONE, 1, true));
    assert_ne!(discovery_op, borrow_op);
    assert_ne!(borrow_op, provide_op);
    assert!(state.peering_discovery(&id.bytes()).is_some());
    assert!(
        state
            .peering_relay_policy(&id.bytes(), RelayPolicyRole::Borrow)
            .is_some()
    );
    assert!(
        state
            .peering_relay_policy(&id.bytes(), RelayPolicyRole::Provide)
            .is_some()
    );
    assert!(state.peering_resources(&id.bytes()).is_some());
    assert_ne!(resources_op, rel_op);

    // 仅撤销借用策略，提供与发现仍保留，且新版需要更高 policy version。
    let revoked_borrow = append(
        &mut state,
        relay_action(id, RelayPolicyRole::Borrow, borrow_op, 1, false),
    );
    assert!(
        !state
            .peering_relay_policy(&id.bytes(), RelayPolicyRole::Borrow)
            .unwrap()
            .policy
            .enabled
    );
    assert!(
        state
            .peering_relay_policy(&id.bytes(), RelayPolicyRole::Provide)
            .unwrap()
            .policy
            .enabled
    );
    assert!(state.peering_discovery(&id.bytes()).unwrap().policy.enabled);
    let bad = relay_action(id, RelayPolicyRole::Borrow, revoked_borrow, 1, true);
    let op = Op::signed(
        &root(),
        claims(
            state.next_root_sequence().unwrap(),
            NOW,
            OpId::NONE,
            vec![revoked_borrow],
        ),
        bad,
    )
    .unwrap();
    assert!(matches!(
        state.prepare(op, &root(), NOW),
        Err(Error::Governance(GovernanceError::PeeringVersionConflict))
    ));

    // 访问规则先允许、再以具体 Deny 版本替换；删除后索引不再包含，且旧删除操作不能重复。
    let allow_op = append(&mut state, access_rule(id, OpId::NONE, 1, Effect::Allow));
    assert_eq!(state.peering_access_rules(&id.bytes()).count(), 1);
    let deny_op = append(&mut state, access_rule(id, allow_op, 2, Effect::Deny));
    assert_eq!(state.peering_access_rule(&RULE).unwrap().rule.effect, Effect::Deny);
    let remove = Action::RemovePeeringAccessRule(RemovePeeringAccessRule {
        relation: id,
        rule: RULE,
        expected_op: deny_op,
    });
    let remove_op = append(&mut state, remove.clone());
    assert_eq!(state.peering_access_rules(&id.bytes()).count(), 0);
    assert_eq!(state.peering_access_rule_version(&RULE), Some(remove_op));
    let duplicate = Op::signed(
        &root(),
        claims(state.next_root_sequence().unwrap(), NOW, OpId::NONE, vec![remove_op]),
        remove,
    )
    .unwrap();
    assert!(matches!(
        state.prepare(duplicate, &root(), NOW),
        Err(Error::Governance(GovernanceError::RuleRemoved))
    ));

    // 整关系禁用不影响独立策略记录，重新启用要求更高代次；压缩恢复保留事实。
    let disabled = append(&mut state, relation_action(rel_op, 1, false));
    assert!(!state.peering_relation(&id.bytes()).unwrap().relation.active_at(NOW));
    assert!(
        state
            .peering_relay_policy(&id.bytes(), RelayPolicyRole::Provide)
            .is_some()
    );
    let reenable = Op::signed(
        &root(),
        claims(state.next_root_sequence().unwrap(), NOW, OpId::NONE, vec![disabled]),
        relation_action(disabled, 1, true),
    )
    .unwrap();
    assert!(matches!(
        state.prepare(reenable, &root(), NOW),
        Err(Error::Governance(GovernanceError::PeeringVersionConflict))
    ));
    let snapshot = state.compact(&root()).unwrap();
    let mut restored = fresh();
    restored.install_snapshot(&snapshot).unwrap();
    assert!(!restored.peering_relation(&id.bytes()).unwrap().relation.active_at(NOW));
    assert_eq!(restored.peering_access_rules(&id.bytes()).count(), 0);
    assert!(
        restored
            .peering_relay_policy(&id.bytes(), RelayPolicyRole::Provide)
            .is_some()
    );
}

#[test]
fn peering_policies_require_existing_relation_and_snapshot_successor_keeps_new_facts() {
    let mut state = fresh();
    let id = relation(&root(), REMOTE_NET);
    let invalid = Op::signed(
        &root(),
        claims(state.next_root_sequence().unwrap(), NOW, OpId::NONE, vec![]),
        discovery_action(id, OpId::NONE, 1, DhtMode::Off, true),
    )
    .unwrap();
    assert!(matches!(
        state.prepare(invalid, &root(), NOW),
        Err(Error::Governance(GovernanceError::UnknownPeeringRelation))
    ));
    let mut old = state.clone();
    append(&mut state, relation_action(OpId::NONE, 1, true));
    let old_snapshot = old.compact(&root()).unwrap();
    assert!(matches!(
        state.install_snapshot(&old_snapshot),
        Err(Error::Governance(GovernanceError::StaleSnapshot))
    ));
    let snapshot = state.compact(&root()).unwrap();
    let mut restored = fresh();
    restored.install_snapshot(&snapshot).unwrap();
    assert!(restored.peering_relation(&id.bytes()).is_some());
    let mut previous = fresh();
    previous.install_snapshot(&snapshot).unwrap();
    assert!(previous.peering_relation(&id.bytes()).is_some());
    let _ = A2;
}
