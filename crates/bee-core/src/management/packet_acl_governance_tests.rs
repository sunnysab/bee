use super::*;
use crate::identity::Identity;
use crate::{Error, Result};
use std::net::IpAddr;

const NET: [u8; 32] = [7; 32];
const NOW: u64 = 1000;

fn rule() -> PacketFilterRule {
    PacketFilterRule {
        rule: [1; 16],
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
fn claims(seq: u64, proof: OpId, parents: Vec<OpId>) -> Claims {
    Claims {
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
    c: Claims,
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
        rule: [1; 16],
        expected: [4; 32],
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
        claims(1, [0; 32], vec![]),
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
    assert_eq!(state.packet_rule(&[1; 16]).unwrap().1, id);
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
        rule: [1; 16],
        expected: id,
    });
    assert!(matches!(
        apply(
            &mut restored,
            &root,
            &root,
            claims(2, [0; 32], vec![]),
            remove.clone()
        ),
        Err(Error::Invalid("MANAGEMENT_RULE_EXPECTED_NOT_PARENT"))
    ));
    let remove_id = apply(
        &mut restored,
        &root,
        &root,
        claims(2, [0; 32], vec![id]),
        remove.clone(),
    )
    .unwrap();
    assert!(restored.packet_rule(&[1; 16]).is_none());
    assert!(matches!(
        apply(
            &mut restored,
            &root,
            &root,
            claims(3, [0; 32], vec![id]),
            remove
        ),
        Err(Error::Invalid("MANAGEMENT_RULE_REMOVED"))
    ));
    let snapshot = restored.compact(&root).unwrap();
    state.install_snapshot(&snapshot).unwrap();
    assert!(state.packet_rule(&[1; 16]).is_none());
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
        claims(1, [0; 32], vec![]),
        Action::PutPacketAclRule(rule()),
    )
    .unwrap();
    let mut updated = rule();
    updated.priority = 4;
    let current = apply(
        &mut state,
        &root,
        &root,
        claims(2, [0; 32], vec![]),
        Action::PutPacketAclRule(updated),
    )
    .unwrap();
    let stale = Action::RemovePacketAclRule(RemovePacketAclRule {
        rule: [1; 16],
        expected: first,
    });
    assert!(matches!(
        apply(
            &mut state,
            &root,
            &root,
            claims(3, [0; 32], vec![first]),
            stale
        ),
        Err(Error::Invalid("MANAGEMENT_STALE_RULE_EXPECTED"))
    ));
    let removal = Action::RemovePacketAclRule(RemovePacketAclRule {
        rule: [1; 16],
        expected: current,
    });
    apply(
        &mut state,
        &root,
        &root,
        claims(3, [0; 32], vec![current]),
        removal,
    )
    .unwrap();
    assert!(state.packet_rule(&[1; 16]).is_none());
}

#[test]
fn packet_rule_capacity_includes_deleted_ids() {
    let root = Identity::generate().unwrap();
    let mut state = State::new(NET, root.public(), 1).unwrap();
    let mut first = [0; 32];
    for n in 1..=MAX_PACKET_RULES {
        let mut item = rule();
        item.rule[..2].copy_from_slice(&(n as u16).to_be_bytes());
        let id = apply(
            &mut state,
            &root,
            &root,
            claims(n as u64, [0; 32], vec![]),
            Action::PutPacketAclRule(item),
        )
        .unwrap();
        if n == 1 {
            first = id;
        }
    }
    let mut key = rule().rule;
    key[..2].copy_from_slice(&1u16.to_be_bytes());
    apply(
        &mut state,
        &root,
        &root,
        claims(257, [0; 32], vec![first]),
        Action::RemovePacketAclRule(RemovePacketAclRule {
            rule: key,
            expected: first,
        }),
    )
    .unwrap();
    let mut extra = rule();
    extra.rule[..2].copy_from_slice(&257u16.to_be_bytes());
    assert!(matches!(
        apply(
            &mut state,
            &root,
            &root,
            claims(258, [0; 32], vec![]),
            Action::PutPacketAclRule(extra)
        ),
        Err(Error::Invalid("MANAGEMENT_CAPACITY"))
    ));
    let snapshot = state.compact(&root).unwrap();
    let mut restored = State::new(NET, root.public(), 1).unwrap();
    restored.install_snapshot(&snapshot).unwrap();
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
        claims(1, [0; 32], vec![]),
        Action::GrantCapability(GrantCapability {
            subject: principal_id(&admin.public()),
            mask: MANAGE_ACL,
            scope: Scope::Resource([8; 16]),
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
        Err(Error::Invalid("MANAGEMENT_SCOPE_FORBIDDEN"))
    ));
}
