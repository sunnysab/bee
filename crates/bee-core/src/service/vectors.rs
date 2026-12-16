//! Public-seed regression vectors, not credentials or a live authorization transcript.
use super::{Kind, Record, RecordClaims};
use crate::{identity::Identity, identity::node_id};

const NET: [u8; 6] = [0x5a; 6];
const WALL: u64 = 1_700_000_000;

fn hash(domain: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(domain);
    for part in parts {
        h.update(part);
    }
    *h.finalize().as_bytes()
}
fn sign(identity: &Identity, kind: Kind, seq: u64, body: Vec<u8>) -> Record {
    let expires = match kind {
        Kind::Policy | Kind::Revocation => u64::MAX,
        Kind::ServiceDefinition => WALL + 3600,
        Kind::ServiceInstance => WALL + 30,
        _ => WALL + 900,
    };
    Record::signed(
        identity,
        RecordClaims {
            kind,
            network: NET,
            issuer_revision: if kind == Kind::GuestConsent { 0 } else { 7 },
            sequence: seq,
            issued: WALL,
            not_before: WALL,
            expires,
        },
        body,
    )
    .unwrap()
}
fn policy(
    resource_kind: u8,
    resource: [u8; 16],
    subject_kind: u8,
    subject: [u8; 32],
    action: u8,
    direction: u8,
) -> Vec<u8> {
    let mut b = vec![resource_kind];
    b.extend(resource);
    b.push(subject_kind);
    b.extend(subject);
    b.extend([action, direction, 1, 0]);
    assert_eq!(b.len(), 54);
    b
}
fn cap(
    resource_kind: u8,
    resource: [u8; 16],
    member: [u8; 32],
    port: u16,
    direction: u8,
    policy: &Record,
) -> Vec<u8> {
    let mut b = vec![resource_kind];
    b.extend(resource);
    b.extend(member);
    b.extend(port.to_be_bytes());
    b.extend([1, direction]);
    b.extend(policy.id().unwrap());
    assert_eq!(b.len(), 85);
    b
}
fn fixtures() -> Vec<(&'static str, Record)> {
    let owner = Identity::fixture([0x42; 32], [1; 32], [2; 32]);
    let guest = Identity::fixture([0x43; 32], [3; 32], [4; 32]);
    let member = node_id(&owner.public());
    let gid = hash(b"mesh-guest-id-v1\0", &[&NET, &guest.public()]);
    let namespace = [0x11; 16];
    let local = [0x21; 16];
    let sid: [u8; 16] = hash(
        b"mesh-service-id-v1\0",
        &[&NET, &owner.public(), &namespace],
    )[..16]
        .try_into()
        .unwrap();
    let glocal: [u8; 16] = hash(b"mesh-guest-service-id-v1\0", &[&NET, &gid, &local])[..16]
        .try_into()
        .unwrap();
    let epoch = sign(
        &owner,
        Kind::Policy,
        1,
        policy(4, [0; 16], 4, [0; 32], 4, 0),
    );
    let forward = sign(&owner, Kind::Policy, 2, policy(1, sid, 2, gid, 1, 2));
    let reverse = sign(&owner, Kind::Policy, 3, policy(2, glocal, 1, member, 1, 3));
    let external = sign(&owner, Kind::Policy, 4, policy(1, sid, 5, [0; 32], 1, 4));
    let mut b = sid.to_vec();
    b.extend(namespace);
    b.extend(443u16.to_be_bytes());
    b.push(1);
    b.extend(member);
    b.extend(8080u16.to_be_bytes());
    assert_eq!(b.len(), 69);
    let definition = sign(&owner, Kind::ServiceDefinition, 5, b);
    let mut b = sid.to_vec();
    b.extend([0x31; 16]);
    b.extend(definition.id().unwrap());
    b.extend(member);
    b.extend(8080u16.to_be_bytes());
    b.extend(1u16.to_be_bytes());
    assert_eq!(b.len(), 100);
    let instance = sign(&owner, Kind::ServiceInstance, 6, b);
    let mut b = guest.public().to_vec();
    b.extend(gid);
    b.extend([0x91; 16]);
    b.extend(epoch.id().unwrap());
    b.extend(4u16.to_be_bytes());
    b.extend(1_048_576u32.to_be_bytes());
    b.extend(67_108_864u64.to_be_bytes());
    b.extend([0, 2]);
    b.extend(cap(1, sid, member, 8080, 2, &forward));
    b.extend(cap(2, glocal, member, 2222, 3, &reverse));
    assert_eq!(b.len(), 298);
    let grant = sign(&owner, Kind::GuestGrant, 7, b);
    let mut b = vec![1];
    b.extend(grant.id().unwrap());
    let revocation = sign(&owner, Kind::Revocation, 8, b);
    let mut ipv4 = [0; 16];
    ipv4[12..].copy_from_slice(&[127, 0, 0, 1]);
    let mut b = vec![0x51; 16];
    b.extend(sid);
    b.push(4);
    b.extend(ipv4);
    b.extend(8443u16.to_be_bytes());
    b.push(1);
    b.push(4);
    b.extend(ipv4);
    b.push(32);
    b.extend(4u16.to_be_bytes());
    b.extend(1_048_576u32.to_be_bytes());
    b.extend(external.id().unwrap());
    b.push(2);
    assert_eq!(b.len(), 109);
    let exposure = sign(&owner, Kind::ExposureLease, 9, b);
    let mut b = grant.id().unwrap().to_vec();
    b.extend(local);
    b.extend(member);
    b.extend(2222u16.to_be_bytes());
    b.extend(1u64.to_be_bytes());
    b.extend([0xa1; 16]);
    assert_eq!(b.len(), 106);
    let consent = sign(&guest, Kind::GuestConsent, 1, b);
    vec![
        ("epoch", epoch),
        ("guest_to_member", forward),
        ("member_to_guest", reverse),
        ("external_policy", external),
        ("definition", definition),
        ("instance", instance),
        ("grant", grant),
        ("revocation", revocation),
        ("exposure", exposure),
        ("consent", consent),
    ]
}
fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    let mut value = String::new();
    for b in bytes {
        write!(value, "{b:02x}").unwrap();
    }
    value
}
#[test]
fn signed_object_layout_vectors() {
    let mut actual = String::new();
    for (name, r) in fixtures() {
        r.verify_signature(NET).unwrap();
        r.check_time(WALL).unwrap();
        let bytes = r.encode().unwrap();
        assert_eq!(Record::decode(&bytes).unwrap(), r);
        let carrier = bee_wire::control::Payload::ServiceObject {
            record: bytes.clone(),
            historical_ticket: None,
        };
        let payload = carrier.encode().unwrap();
        assert_eq!(carrier.code(), 0x13);
        assert_eq!(payload.len(), bytes.len() + 4);
        assert_eq!(
            bee_wire::control::Payload::decode(0x13, &payload).unwrap(),
            carrier
        );

        actual.push_str(&format!(
            "{name} {} {}\n",
            hex(&r.id().unwrap()),
            hex(&bytes)
        ));
    }
    assert_eq!(actual, include_str!("../../tests/data/service-objects.txt"));
}
