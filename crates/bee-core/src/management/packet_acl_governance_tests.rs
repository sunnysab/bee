use super::*;
use crate::firewall::Direction;
use crate::identity::Identity;
use crate::routing::CidrPrefix;
use crate::{Error, Result};
use std::net::IpAddr;

const NET: [u8; 6] = [7; 6];
const NOW: u64 = 1000;

fn rule() -> PacketFilterRule {
    PacketFilterRule {
        rule: [1; 16].try_into().unwrap(),
        priority: 12,
        src: PacketAddrMatch::Node([2; 32]),
        dst: PacketAddrMatch::Cidr("2001:db8::".parse::<IpAddr>().unwrap(), 32),
        proto: PacketProto::Tcp,
        src_port_start: 100,
        src_port_end: 200,
        dst_port_start: 443,
        dst_port_end: 443,
        effect: Effect::Deny,
        valid_until: NOW + 10,
    }
}
fn claims(seq: u64, proof: OpId, parents: Vec<OpId>) -> OperationClaims {
    OperationClaims {
        network: NET,
        epoch: 1,
        author_seq: seq,
        issued: NOW,
        expires: PERMANENT,
        capability_proof: proof,
        parents,
    }
}
fn apply(
    state: &mut State,
    root: &Identity,
    author: &Identity,
    c: OperationClaims,
    action: Action,
) -> Result<OpId> {
    let op = Op::signed(author, c, action)?;
    let id = op.id()?;
    let commit = state.prepare(op, root, NOW)?;
    state.accept(commit)?;
    Ok(id)
}

#[test]
fn packet_action_exact_layout_and_rejects_noncanonical_values() {
    let action = Action::PutPacketAclRule(rule());
    let bytes = action.encode().unwrap();
    assert_eq!(bytes.len(), 106);
    assert_eq!(bytes[0], 12);
    assert_eq!(&bytes[1..17], &[1; 16]);
    assert_eq!(&bytes[17..19], &12u16.to_be_bytes());
    assert_eq!(bytes[19], 1);
    assert_eq!(&bytes[20..52], &[2; 32]);
    assert_eq!(bytes[53], 2);
    assert_eq!(bytes[54], 6);
    assert_eq!(bytes[71], 32);
    assert_eq!(&bytes[87..89], &[1, 0]);
    let mut golden = [0u8; 106];
    golden[0] = 12;
    golden[1..17].fill(1);
    golden[17..19].copy_from_slice(&[0, 12]);
    golden[19] = 1;
    golden[20..52].fill(2);
    golden[53] = 2;
    golden[54] = 6;
    golden[55..59].copy_from_slice(&[0x20, 0x01, 0x0d, 0xb8]);
    golden[71] = 32;
    golden[87] = 1;
    golden[89..91].copy_from_slice(&100u16.to_be_bytes());
    golden[91..93].copy_from_slice(&200u16.to_be_bytes());
    golden[93..95].copy_from_slice(&443u16.to_be_bytes());
    golden[95..97].copy_from_slice(&443u16.to_be_bytes());
    golden[97] = 2;
    golden[98..106].copy_from_slice(&(NOW + 10).to_be_bytes());
    assert_eq!(bytes, golden);
    assert_eq!(Action::decode(&bytes).unwrap(), action);
    assert!(bytes.len() <= MAX_ACTION);
    for n in 0..bytes.len() {
        assert!(Action::decode(&bytes[..n]).is_err());
    }
    let mut trailing = bytes.clone();
    trailing.push(0);
    assert!(Action::decode(&trailing).is_err());
    for (offset, value) in [
        (19, 9),
        (52, 1),
        (54, 4),
        (72, 1),
        (87, 6),
        (88, 1),
        (97, 3),
    ] {
        let mut bad = bytes.clone();
        bad[offset] = value;
        assert!(Action::decode(&bad).is_err(), "offset {offset}");
    }
    let mut bad = rule();
    bad.dst = PacketAddrMatch::Cidr("2001:db8::1".parse().unwrap(), 32);
    assert!(Action::PutPacketAclRule(bad).encode().is_err());
    let mut bad = rule();
    bad.proto = PacketProto::Icmp;
    assert!(Action::PutPacketAclRule(bad).encode().is_err());
    let mut bad = rule();
    bad.src_port_start = 0;
    assert!(Action::PutPacketAclRule(bad).encode().is_err());
    let remove = Action::RemovePacketAclRule(RemovePacketAclRule {
        rule: [1; 16].try_into().unwrap(),
        expected: OpId::from_bytes([4; 32]),
    });
    assert_eq!(remove.encode().unwrap().len(), 49);
    assert_eq!(Action::decode(&remove.encode().unwrap()).unwrap(), remove);
}

#[test]
fn authorization_cas_expiry_and_snapshot_preserve_packet_rules() {
    let root = Identity::generate().unwrap();
    let admin = Identity::generate().unwrap();
    let mut state = State::new(NET, root.public(), 1).unwrap();
    let grant = apply(
        &mut state,
        &root,
        &root,
        claims(1, OpId::NONE, vec![]),
        Action::GrantCapability(GrantCapability {
            subject: principal_id(&admin.public()),
            mask: MANAGE_ACL,
            scope: Scope::Network,
            not_before: NOW,
            expires: PERMANENT,
        }),
    )
    .unwrap();
    let id = apply(
        &mut state,
        &root,
        &admin,
        claims(1, grant, vec![grant]),
        Action::PutPacketAclRule(rule()),
    )
    .unwrap();
    assert_eq!(
        state.packet_rule(&[1; 16].try_into().unwrap()).unwrap().1,
        id
    );
    let mut packet = vec![0; 60];
    packet[0] = 0x60;
    packet[4..6].copy_from_slice(&20u16.to_be_bytes());
    packet[6] = 6;
    packet[24..40].copy_from_slice(
        &"2001:db8::1"
            .parse::<std::net::Ipv6Addr>()
            .unwrap()
            .octets(),
    );
    packet[40..42].copy_from_slice(&150u16.to_be_bytes());
    packet[42..44].copy_from_slice(&443u16.to_be_bytes());
    packet[52] = 0x50;
    assert_eq!(
        state.packet_acl([2; 32], [3; 32], &packet, NOW),
        Access::Deny
    );
    assert_eq!(
        state.packet_acl([2; 32], [3; 32], &packet, NOW + 10),
        Access::Absent
    );
    let snapshot = state.compact(&root).unwrap();
    let mut restored = State::new(NET, root.public(), 1).unwrap();
    restored.install_snapshot(&snapshot).unwrap();
    assert_eq!(state.digest().unwrap(), restored.digest().unwrap());
    assert_eq!(
        restored.packet_acl([2; 32], [3; 32], &packet, NOW),
        Access::Deny
    );
    let remove = Action::RemovePacketAclRule(RemovePacketAclRule {
        rule: [1; 16].try_into().unwrap(),
        expected: id,
    });
    assert!(matches!(
        apply(
            &mut restored,
            &root,
            &root,
            claims(2, OpId::NONE, vec![]),
            remove.clone()
        ),
        Err(Error::Governance(GovernanceError::MissingRuleParent))
    ));
    let remove_id = apply(
        &mut restored,
        &root,
        &root,
        claims(2, OpId::NONE, vec![id]),
        remove.clone(),
    )
    .unwrap();
    assert!(restored.packet_rule(&[1; 16].try_into().unwrap()).is_none());
    assert!(matches!(
        apply(
            &mut restored,
            &root,
            &root,
            claims(3, OpId::NONE, vec![id]),
            remove
        ),
        Err(Error::Governance(GovernanceError::RuleRemoved))
    ));
    let snapshot = restored.compact(&root).unwrap();
    state.install_snapshot(&snapshot).unwrap();
    assert!(state.packet_rule(&[1; 16].try_into().unwrap()).is_none());
    assert!(state.has_op(&id) && state.has_op(&remove_id));
}

#[test]
fn packet_rule_removal_requires_latest_version() {
    let root = Identity::generate().unwrap();
    let mut state = State::new(NET, root.public(), 1).unwrap();
    let first = apply(
        &mut state,
        &root,
        &root,
        claims(1, OpId::NONE, vec![]),
        Action::PutPacketAclRule(rule()),
    )
    .unwrap();
    let mut updated = rule();
    updated.priority = 4;
    let current = apply(
        &mut state,
        &root,
        &root,
        claims(2, OpId::NONE, vec![]),
        Action::PutPacketAclRule(updated),
    )
    .unwrap();
    let stale = Action::RemovePacketAclRule(RemovePacketAclRule {
        rule: [1; 16].try_into().unwrap(),
        expected: first,
    });
    assert!(matches!(
        apply(
            &mut state,
            &root,
            &root,
            claims(3, OpId::NONE, vec![first]),
            stale
        ),
        Err(Error::Governance(GovernanceError::StaleRule))
    ));
    let removal = Action::RemovePacketAclRule(RemovePacketAclRule {
        rule: [1; 16].try_into().unwrap(),
        expected: current,
    });
    apply(
        &mut state,
        &root,
        &root,
        claims(3, OpId::NONE, vec![current]),
        removal,
    )
    .unwrap();
    assert!(state.packet_rule(&[1; 16].try_into().unwrap()).is_none());
}

#[test]
fn packet_rule_capacity_reuses_deleted_slots_and_keeps_history() {
    let id_for = |n: u16| {
        let mut bytes = *rule().rule.as_bytes();
        bytes[..2].copy_from_slice(&n.to_be_bytes());
        RuleId::new(bytes).unwrap()
    };
    let root = Identity::generate().unwrap();
    let mut state = State::new(NET, root.public(), 1).unwrap();
    let mut first = OpId::NONE;
    for n in 1..=MAX_PACKET_RULES {
        let mut item = rule();
        item.rule = id_for(n as u16);
        let id = apply(
            &mut state,
            &root,
            &root,
            claims(n as u64, OpId::NONE, vec![]),
            Action::PutPacketAclRule(item),
        )
        .unwrap();
        if n == 1 {
            first = id;
        }
    }
    let key = id_for(1);
    let next = MAX_PACKET_RULES as u64 + 1;
    let mut extra = rule();
    extra.rule = id_for(next as u16);
    assert!(matches!(
        apply(
            &mut state,
            &root,
            &root,
            claims(next, OpId::NONE, vec![]),
            Action::PutPacketAclRule(extra.clone())
        ),
        Err(Error::Capacity(crate::CapacityError::Governance(
            CapacityKind::Table(CapacityTable::PacketRules)
        )))
    ));
    apply(
        &mut state,
        &root,
        &root,
        claims(next, OpId::NONE, vec![first]),
        Action::RemovePacketAclRule(RemovePacketAclRule {
            rule: key,
            expected: first,
        }),
    )
    .unwrap();
    apply(
        &mut state,
        &root,
        &root,
        claims(next + 1, OpId::NONE, vec![]),
        Action::PutPacketAclRule(extra),
    )
    .unwrap();
    let snapshot = state.compact(&root).unwrap();
    let mut restored = State::new(NET, root.public(), 1).unwrap();
    restored.install_snapshot(&snapshot).unwrap();
    assert!(restored.packet_rule(&key).is_none());
    assert_eq!(restored.configured_packet_acls().len(), MAX_PACKET_RULES);
    assert_eq!(state.digest().unwrap(), restored.digest().unwrap());
}

#[test]
fn packet_rules_require_network_scope() {
    let root = Identity::generate().unwrap();
    let admin = Identity::generate().unwrap();
    let mut state = State::new(NET, root.public(), 1).unwrap();
    let proof = apply(
        &mut state,
        &root,
        &root,
        claims(1, OpId::NONE, vec![]),
        Action::GrantCapability(GrantCapability {
            subject: principal_id(&admin.public()),
            mask: MANAGE_ACL,
            scope: Scope::Resource([8; 16].try_into().unwrap()),
            not_before: NOW,
            expires: PERMANENT,
        }),
    )
    .unwrap();
    assert!(matches!(
        apply(
            &mut state,
            &root,
            &admin,
            claims(1, proof, vec![proof]),
            Action::PutPacketAclRule(rule())
        ),
        Err(Error::Governance(GovernanceError::ScopeForbidden))
    ));
    assert!(matches!(
        apply(
            &mut state,
            &root,
            &admin,
            claims(1, proof, vec![proof]),
            firewall_put(OpId::NONE),
        ),
        Err(Error::Governance(GovernanceError::ScopeForbidden))
    ));
}

fn firewall_put(expected_op: OpId) -> Action {
    Action::PutFirewallRule(PutFirewallRule {
        rule: FirewallRule {
            context: [8; 32],
            rule: [3; 16].try_into().unwrap(),
            priority: 25,
            init_direction: Direction::LocalToRemote,
            src: CidrPrefix::new("10.1.0.0".parse().unwrap(), 24).unwrap(),
            dst: CidrPrefix::new("10.2.0.0".parse().unwrap(), 24).unwrap(),
            protocol: 6,
            src_ports: (0, 0),
            dst_ports: (8443, 8443),
            icmp_type: 0,
            icmp_code: 0,
            effect: Effect::Allow,
            valid_until: NOW + 300,
        },
        expected_op,
    })
}

fn firewall_remove(expected_op: OpId) -> Action {
    Action::RemoveFirewallRule(RemoveFirewallRule {
        context: [8; 32],
        rule: [3; 16].try_into().unwrap(),
        expected_op,
    })
}

#[test]
fn firewall_action_layout_is_canonical() {
    for (action, tag, length) in [
        (firewall_put(OpId::from_bytes([4; 32])), 16, 140),
        (firewall_remove(OpId::from_bytes([4; 32])), 17, 81),
    ] {
        let bytes = action.encode().unwrap();
        assert_eq!((bytes[0], bytes.len()), (tag, length));
        assert_eq!(&bytes[1..33], &[8; 32]);
        assert_eq!(&bytes[33..49], &[3; 16]);
        assert_eq!(&bytes[length - 32..], &[4; 32]);
        assert_eq!(Action::decode(&bytes).unwrap(), action);
        for n in 0..bytes.len() {
            assert!(Action::decode(&bytes[..n]).is_err());
        }
        let mut extra = bytes.clone();
        extra.push(0);
        assert!(Action::decode(&extra).is_err());
        let mut zero_context = bytes.clone();
        zero_context[1..33].fill(0);
        assert!(Action::decode(&zero_context).is_err());
        if tag == 16 {
            assert_eq!(&bytes[49..53], &[0, 25, 1, 4]);
            assert_eq!(&bytes[65..71], &[10, 1, 0, 0, 24, 4]);
            assert_eq!(&bytes[83..89], &[10, 2, 0, 0, 24, 6]);
            for (offset, value) in [(51, 0), (68, 1), (88, 1), (97, 8), (98, 1), (99, 0)] {
                let mut bad = bytes.clone();
                bad[offset] = value;
                assert!(Action::decode(&bad).is_err(), "offset {offset}");
            }
        }
    }
    assert!(firewall_remove(OpId::NONE).encode().is_err());
    let Action::PutFirewallRule(mut put) = firewall_put(OpId::NONE) else {
        unreachable!()
    };
    put.rule.protocol = 1;
    put.rule.dst_ports = (0, 0);
    put.rule.icmp_type = 8;
    assert!(Action::PutFirewallRule(put.clone()).encode().is_ok());
    put.rule.icmp_type = 128;
    assert!(Action::PutFirewallRule(put).encode().is_err());
}

#[test]
fn firewall_governance_rejects_echo_reply_rules() {
    let root = Identity::generate().unwrap();
    for (protocol, request, reply) in [(1, 8, 0), (58, 128, 129)] {
        let mut state = State::new(NET, root.public(), 1).unwrap();
        let Action::PutFirewallRule(mut put) = firewall_put(OpId::NONE) else {
            unreachable!()
        };
        if protocol == 58 {
            put.rule.src = CidrPrefix::new("2001:db8:1::".parse().unwrap(), 64).unwrap();
            put.rule.dst = CidrPrefix::new("2001:db8:2::".parse().unwrap(), 64).unwrap();
        }
        put.rule.protocol = protocol;
        put.rule.dst_ports = (0, 0);
        put.rule.icmp_type = reply;
        assert!(matches!(
            apply(
                &mut state,
                &root,
                &root,
                claims(1, OpId::NONE, vec![]),
                Action::PutFirewallRule(put.clone())
            ),
            Err(Error::Invalid("MANAGEMENT_BAD_FIREWALL_RULE"))
        ));
        put.rule.icmp_type = request;
        apply(
            &mut state,
            &root,
            &root,
            claims(1, OpId::NONE, vec![]),
            Action::PutFirewallRule(put),
        )
        .unwrap();
    }
}

#[test]
fn firewall_governance_requires_causal_version_and_recovers_removal() {
    let root = Identity::generate().unwrap();
    let admin = Identity::generate().unwrap();
    let mut state = State::new(NET, root.public(), 1).unwrap();
    let proof = apply(
        &mut state,
        &root,
        &root,
        claims(1, OpId::NONE, vec![]),
        Action::GrantCapability(GrantCapability {
            subject: principal_id(&admin.public()),
            mask: MANAGE_ACL,
            scope: Scope::Network,
            not_before: NOW,
            expires: PERMANENT,
        }),
    )
    .unwrap();
    let put = apply(
        &mut state,
        &root,
        &admin,
        claims(1, proof, vec![proof]),
        firewall_put(OpId::NONE),
    )
    .unwrap();
    assert_eq!(state.configured_firewall_rules(&[8; 32]).len(), 1);
    assert!(state.configured_firewall_rules(&[9; 32]).is_empty());
    assert!(matches!(
        apply(
            &mut state,
            &root,
            &admin,
            claims(2, proof, vec![proof]),
            firewall_remove(put)
        ),
        Err(Error::Governance(GovernanceError::MissingRuleParent))
    ));
    let mut parents = vec![put, proof];
    parents.sort_unstable();
    let removed = apply(
        &mut state,
        &root,
        &admin,
        claims(2, proof, parents),
        firewall_remove(put),
    )
    .unwrap();
    let snapshot = state.compact(&root).unwrap();
    let mut restored = State::new(NET, root.public(), 1).unwrap();
    restored.install_snapshot(&snapshot).unwrap();
    assert_eq!(state.digest().unwrap(), restored.digest().unwrap());
    assert!(restored.configured_firewall_rules(&[8; 32]).is_empty());
    assert_eq!(restored.salvage().firewall_rules().count(), 0);
    assert_eq!(
        restored.firewall_rule_version(&[8; 32], &[3; 16].try_into().unwrap()),
        Some(removed)
    );
    assert!(matches!(
        apply(
            &mut restored,
            &root,
            &root,
            claims(2, OpId::NONE, vec![put]),
            firewall_put(put)
        ),
        Err(Error::Governance(GovernanceError::FirewallVersionConflict))
    ));
    let recreated = apply(
        &mut restored,
        &root,
        &root,
        claims(2, OpId::NONE, vec![removed]),
        firewall_put(removed),
    )
    .unwrap();
    assert_eq!(restored.configured_firewall_rules(&[8; 32])[0].1, recreated);
    assert_eq!(restored.salvage().firewall_rules().count(), 1);
}
