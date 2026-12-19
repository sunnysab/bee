use super::*;
use crate::identity::Identity;
use crate::membership::TicketClaims;
use crate::service::RecordClaims;

const NET: NetworkId = [0x5a; 6];
const OTHER_NET: NetworkId = [0x5b; 6];
const WALL: u64 = 1_800_000_000;

fn fixture(name: &str) -> Record {
    for line in include_str!("../../../tests/data/service-objects.txt").lines() {
        let mut fields = line.split(' ');
        if fields.next() != Some(name) {
            continue;
        }
        let _id = fields.next().expect("fixture id");
        let hex = fields.next().expect("fixture bytes");
        let bytes: Vec<u8> = (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
            .collect();
        return Record::decode(&bytes).unwrap();
    }
    panic!("missing fixture {name}");
}

/// 一个被拒绝的注册表操作：按类型区分结构校验、既有服务状态和 RPC 分类。
#[derive(Clone, Debug, PartialEq, Eq)]
enum Refusal {
    Service(crate::ServiceError),
    Decode(crate::DecodeError),
    Rpc(RpcFailure),
    Invalid(&'static str),
}

impl From<crate::ServiceError> for Refusal {
    fn from(error: crate::ServiceError) -> Self {
        match error {
            crate::ServiceError::Decode(error) => Self::Decode(error),
            other => Self::Service(other),
        }
    }
}

impl From<crate::DecodeError> for Refusal {
    fn from(error: crate::DecodeError) -> Self {
        Self::Decode(error)
    }
}

impl From<RpcFailure> for Refusal {
    fn from(error: RpcFailure) -> Self {
        Self::Rpc(error)
    }
}

fn assert_invalid<T>(result: Result<T>, expected: impl Into<Refusal>) {
    let actual = match &result {
        Err(Error::Service(crate::ServiceError::Decode(error))) => {
            Some(Refusal::Decode(error.clone()))
        }
        Err(Error::Decode(error)) => Some(Refusal::Decode(error.clone())),
        Err(Error::Service(error)) => Some(Refusal::Service(error.clone())),
        Err(Error::Rpc(failure)) => Some(Refusal::Rpc(*failure)),
        Err(Error::Invalid(code)) => Some(Refusal::Invalid(code)),
        _ => None,
    };
    let expected = expected.into();
    let field_of = |r: &Refusal| -> Option<&'static str> {
        match r {
            Refusal::Decode(error) => {
                let field = match error {
                    crate::DecodeError::InvalidLength { field, .. }
                    | crate::DecodeError::OutOfRange { field, .. }
                    | crate::DecodeError::ZeroField { field }
                    | crate::DecodeError::UnknownBits { field }
                    | crate::DecodeError::Unordered { field }
                    | crate::DecodeError::InvalidValue { field, .. }
                    | crate::DecodeError::InvalidMagic { field } => field,
                    other => panic!("test did not name a field for {other:?}"),
                };
                Some(field)
            }
            _ => None,
        }
    };
    match (actual.as_ref(), &expected) {
        (Some(a), b) if field_of(a).is_some() && field_of(b).is_some() => {
            assert_eq!(field_of(a), field_of(b), "{a:?} vs {b:?}")
        }
        (a, b) => assert_eq!(a, Some(b), "{b:?}: {:?}", result.as_ref().err()),
    }
}

fn signed(who: &Identity, kind: Kind, sequence: u64, expires: u64, body: Vec<u8>) -> Record {
    Record::signed(
        who,
        RecordClaims {
            kind,
            network: NET,
            issuer_revision: 1,
            sequence,
            issued: WALL,
            not_before: WALL,
            expires,
        },
        body,
    )
    .unwrap()
}

fn ticket(root: &Identity, who: &Identity, revision: u64, data: bool) -> Ticket {
    Ticket::sign(
        TicketClaims {
            network: NET,
            subject: who.public(),
            revision,
            not_before: WALL,
            expires: WALL + 3600,
            relay: true,
            data,
            revoked: false,
        },
        root,
    )
    .unwrap()
}

fn revoked_ticket(root: &Identity, who: &Identity, revision: u64) -> Ticket {
    Ticket::sign(
        TicketClaims {
            network: NET,
            subject: who.public(),
            revision,
            not_before: WALL,
            expires: WALL + 3600,
            relay: false,
            data: false,
            revoked: true,
        },
        root,
    )
    .unwrap()
}

fn membership(root: &Identity, entries: &[(&Identity, bool, u64)]) -> Members {
    let mut members = Members::new(NET, vec![root.public()]).unwrap();
    for (who, data, revision) in entries {
        members
            .apply(ticket(root, who, *revision, *data), WALL, 0)
            .unwrap();
    }
    members
}

struct Lab {
    root: Identity,
    owner: Identity,
    a: Identity,
    b: Identity,
    c: Identity,
    members: Members,
}

fn lab() -> Lab {
    let root = Identity::fixture([0x91; 32], [1; 32], [2; 32]);
    let owner = Identity::fixture([0xa1; 32], [1; 32], [2; 32]);
    let a = Identity::fixture([0xa2; 32], [1; 32], [2; 32]);
    let b = Identity::fixture([0xa3; 32], [1; 32], [2; 32]);
    let c = Identity::fixture([0xa4; 32], [1; 32], [2; 32]);
    let members = membership(
        &root,
        &[
            (&owner, false, 1),
            (&a, true, 1),
            (&b, true, 1),
            (&c, true, 1),
        ],
    );
    Lab {
        root,
        owner,
        a,
        b,
        c,
        members,
    }
}

fn delegate(who: &Identity, port: u16) -> Delegate {
    Delegate {
        node: who.id(),
        port,
    }
}

fn make_definition(
    owner: &Identity,
    namespace: [u8; 16],
    virtual_port: u16,
    delegates: &[Delegate],
    sequence: u64,
    expires: u64,
) -> Record {
    let mut delegates = delegates.to_vec();
    delegates.sort();
    let body = Definition {
        service: service_id(NET, &owner.public(), &namespace),
        namespace,
        virtual_port,
        delegates,
    }
    .encode_body()
    .unwrap();
    signed(owner, Kind::ServiceDefinition, sequence, expires, body)
}

fn instance(
    publisher: &Identity,
    service: [u8; 16],
    instance_id: [u8; 16],
    definition: &Record,
    port: u16,
    sequence: u64,
    expires: u64,
) -> Record {
    let body = Instance {
        service,
        id: instance_id,
        definition: definition.id().unwrap(),
        target: publisher.id(),
        target_port: port,
        weight: 1,
    }
    .encode_body()
    .unwrap();
    signed(publisher, Kind::ServiceInstance, sequence, expires, body)
}

fn revocation(who: &Identity, target_kind: u8, target: [u8; 32], sequence: u64) -> Record {
    let body = super::super::grant::Revocation {
        target_kind,
        target,
    }
    .encode_body()
    .unwrap();
    signed(who, Kind::Revocation, sequence, WALL + 60, body)
}

fn service(lab: &Lab) -> ([u8; 16], Record) {
    let record = make_definition(
        &lab.owner,
        [1; 16],
        1,
        &[delegate(&lab.a, 8080), delegate(&lab.b, 8080)],
        1,
        WALL + 100,
    );
    let service = Definition::decode_body(&record.body).unwrap().service;
    (service, record)
}

#[test]
fn pinned_definition_and_instance_vectors_round_trip() {
    let definition_record = fixture("definition");
    assert_eq!(definition_record.claims.kind, Kind::ServiceDefinition);
    let definition = Definition::decode_body(&definition_record.body).unwrap();
    assert_eq!(definition.encode_body().unwrap(), definition_record.body);
    assert_eq!(
        definition_record.body.len(),
        DEFINITION_PREFIX + DELEGATE_LEN
    );
    assert_eq!(&definition_record.body[0..16], &definition.service);
    assert_eq!(&definition_record.body[16..32], &definition.namespace);
    assert_eq!(&definition_record.body[32..34], &443u16.to_be_bytes());
    assert_eq!(definition_record.body[34], 1);
    assert_eq!(definition.delegates.len(), 1);
    // Publisher NodeIDs are derived from the signing public key, not copied raw.
    assert_eq!(
        definition.delegates[0].node,
        node_id(&definition_record.origin)
    );
    assert_eq!(definition.delegates[0].port, 8080);
    // Self-certifying ServiceID under the frozen network and signing owner.
    assert_eq!(
        definition.service,
        service_id(NET, &definition_record.origin, &definition.namespace)
    );

    let instance_record = fixture("instance");
    assert_eq!(instance_record.claims.kind, Kind::ServiceInstance);
    let instance = Instance::decode_body(&instance_record.body).unwrap();
    assert_eq!(instance.encode_body().unwrap(), instance_record.body);
    assert_eq!(instance_record.body.len(), INSTANCE_LEN);
    assert_eq!(&instance_record.body[0..16], &instance.service);
    assert_eq!(&instance_record.body[16..32], &instance.id);
    assert_eq!(&instance_record.body[32..64], &instance.definition);
    assert_eq!(&instance_record.body[64..96], &instance.target);
    assert_eq!(&instance_record.body[96..98], &8080u16.to_be_bytes());
    assert_eq!(&instance_record.body[98..100], &1u16.to_be_bytes());
    assert_eq!(instance.definition, definition_record.id().unwrap());
    assert_eq!(instance.service, definition.service);
    assert_eq!(instance.target, node_id(&instance_record.origin));
    assert_eq!(instance.target, definition.delegates[0].node);
    assert_eq!(instance.target_port, definition.delegates[0].port);
}

fn assert_invalid_body_patches<T>(
    good: &[u8],
    decode: impl Fn(&[u8]) -> Result<T>,
    cases: &[(usize, &[u8], Refusal)],
) {
    for &(offset, bytes, ref expected) in cases {
        let mut bad = good.to_vec();
        bad[offset..offset + bytes.len()].copy_from_slice(bytes);
        assert_invalid(decode(&bad), expected.clone());
    }
}
#[test]
fn definition_body_rejects_length_count_order_ports_and_duplicates() {
    let lab = lab();
    let good = make_definition(
        &lab.owner,
        [2; 16],
        9,
        &[delegate(&lab.a, 8080), delegate(&lab.b, 8081)],
        1,
        WALL + 100,
    )
    .body;
    for len in 0..good.len() {
        assert_invalid(
            Definition::decode_body(&good[..len]),
            Refusal::Decode(crate::DecodeError::InvalidLength {
                field: "definition body",
                expected: 0,
                actual: 0,
            }),
        );
    }
    let mut trailing = good.clone();
    trailing.push(0);
    assert_invalid(
        Definition::decode_body(&trailing),
        Refusal::Decode(crate::DecodeError::InvalidLength {
            field: "definition body",
            expected: 0,
            actual: 0,
        }),
    );
    let first = DEFINITION_PREFIX;
    let second = first + DELEGATE_LEN;
    let left = array::<DELEGATE_LEN>(&good, first);
    let right = array::<DELEGATE_LEN>(&good, second);
    let swapped = [right, left].concat();
    assert_invalid_body_patches(
        &good,
        Definition::decode_body,
        &[
            (
                34,
                &[0],
                Refusal::Decode(crate::DecodeError::InvalidLength {
                    field: "definition body",
                    expected: 0,
                    actual: 0,
                }),
            ),
            (
                34,
                &[9],
                Refusal::Decode(crate::DecodeError::InvalidLength {
                    field: "definition body",
                    expected: 0,
                    actual: 0,
                }),
            ),
            (
                34,
                &[255],
                Refusal::Decode(crate::DecodeError::InvalidLength {
                    field: "definition body",
                    expected: 0,
                    actual: 0,
                }),
            ),
            (
                32,
                &[0; 2],
                Refusal::Decode(crate::DecodeError::ZeroField {
                    field: "virtual port",
                }),
            ),
            (
                first + 32,
                &[0; 2],
                Refusal::Decode(crate::DecodeError::ZeroField {
                    field: "delegate port",
                }),
            ),
            // Tuples must be strictly ordered and unique.
            (
                first,
                &swapped,
                Refusal::Decode(crate::DecodeError::Unordered { field: "delegates" }),
            ),
            (
                second,
                &left,
                Refusal::Decode(crate::DecodeError::Unordered { field: "delegates" }),
            ),
        ],
    );

    let mut encoded = Definition::decode_body(&good).unwrap();
    encoded.delegates.swap(0, 1);
    assert_invalid(
        encoded.encode_body(),
        Refusal::Decode(crate::DecodeError::Unordered { field: "delegates" }),
    );
    encoded.delegates.clear();
    assert_invalid(
        encoded.encode_body(),
        Refusal::Decode(crate::DecodeError::OutOfRange {
            field: "delegate count",
            actual: 0,
        }),
    );
}

#[test]
fn instance_body_rejects_length_zero_ids_and_weight() {
    let lab = lab();
    let (service, definition) = service(&lab);
    let good = instance(&lab.a, service, [3; 16], &definition, 8080, 1, WALL + 30).body;
    for len in 0..good.len() {
        assert_invalid(
            Instance::decode_body(&good[..len]),
            Refusal::Decode(crate::DecodeError::InvalidLength {
                field: "instance body",
                expected: 0,
                actual: 0,
            }),
        );
    }
    let mut trailing = good.clone();
    trailing.push(0);
    assert_invalid(
        Instance::decode_body(&trailing),
        Refusal::Decode(crate::DecodeError::InvalidLength {
            field: "instance body",
            expected: 0,
            actual: 0,
        }),
    );
    assert_invalid_body_patches(
        &good,
        Instance::decode_body,
        &[
            (
                0,
                &[0; 16],
                Refusal::Decode(crate::DecodeError::ZeroField {
                    field: "service id",
                }),
            ),
            (
                16,
                &[0; 16],
                Refusal::Decode(crate::DecodeError::ZeroField {
                    field: "instance id",
                }),
            ),
            (
                32,
                &[0; 32],
                Refusal::Decode(crate::DecodeError::ZeroField {
                    field: "definition id",
                }),
            ),
            (
                64,
                &[0; 32],
                Refusal::Decode(crate::DecodeError::ZeroField {
                    field: "target node",
                }),
            ),
            (
                96,
                &[0; 2],
                Refusal::Decode(crate::DecodeError::ZeroField {
                    field: "target port",
                }),
            ),
            (
                98,
                &0u16.to_be_bytes(),
                Refusal::Decode(crate::DecodeError::InvalidValue {
                    field: "instance weight",
                    reason: "",
                }),
            ),
            (
                98,
                &2u16.to_be_bytes(),
                Refusal::Decode(crate::DecodeError::InvalidValue {
                    field: "instance weight",
                    reason: "",
                }),
            ),
            (
                98,
                &u16::MAX.to_be_bytes(),
                Refusal::Decode(crate::DecodeError::InvalidValue {
                    field: "instance weight",
                    reason: "",
                }),
            ),
        ],
    );
}

#[test]
fn vips_use_only_the_service_id_tail() {
    let service = [0xab; 16];
    assert_eq!(vip4(&service), Ipv4Addr::new(198, 18, 0xab, 0xab));
    assert_eq!(
        vip6(&service).octets(),
        [
            0xfd, 0x6e, 0x6d, 0x36, 0, 0, 0, 0, 0, 0, 0, 0, 0xab, 0xab, 0xab, 0xab
        ]
    );
    let mut other = service;
    other[0] ^= 0xff;
    assert_eq!(vip4(&service), vip4(&other));
    assert_eq!(vip6(&service), vip6(&other));
    other[15] ^= 1;
    assert_ne!(vip4(&service), vip4(&other));
    assert_ne!(vip6(&service), vip6(&other));
}

#[test]
fn two_data_backends_on_one_service_are_candidates() {
    let lab = lab();
    let (service, definition) = service(&lab);
    let mut registry = Registry::new(NET).unwrap();
    registry
        .accept(definition.clone(), &lab.members, WALL, 0)
        .unwrap();
    let first = instance(&lab.a, service, [1; 16], &definition, 8080, 1, WALL + 30);
    let second = instance(&lab.b, service, [2; 16], &definition, 8080, 1, WALL + 30);
    registry
        .accept(first.clone(), &lab.members, WALL, 0)
        .unwrap();
    registry
        .accept(second.clone(), &lab.members, WALL, 0)
        .unwrap();
    let mut candidates: Vec<_> = registry
        .candidates(&service, &lab.members, WALL, 0)
        .into_iter()
        .map(|candidate| (candidate.target, candidate.instance))
        .collect();
    candidates.sort();
    let mut expected = vec![
        (lab.a.id(), first.id().unwrap()),
        (lab.b.id(), second.id().unwrap()),
    ];
    expected.sort();
    assert_eq!(candidates, expected);
    assert!(
        registry
            .candidates(&service, &lab.members, WALL, 0)
            .iter()
            .all(|candidate| candidate.definition == definition.id().unwrap()
                && candidate.port == 8080)
    );
    // Unknown services select nothing rather than falling back elsewhere.
    assert!(
        registry
            .candidates(&[0xee; 16], &lab.members, WALL, 0)
            .is_empty()
    );
}

#[test]
fn forged_wrong_network_and_owner_mismatch_are_rejected() {
    let lab = lab();
    let (_, definition) = service(&lab);
    let mut registry = Registry::new(NET).unwrap();

    let mut forged = definition.clone();
    forged.signature[0] ^= 1;
    assert_invalid(
        registry.accept(forged, &lab.members, WALL, 0),
        Refusal::Rpc(RpcFailure::BadSignature),
    );

    let body = Definition::decode_body(&definition.body).unwrap();
    let wrong_network = Record::signed(
        &lab.owner,
        RecordClaims {
            kind: Kind::ServiceDefinition,
            network: OTHER_NET,
            issuer_revision: 1,
            sequence: 1,
            issued: WALL,
            not_before: WALL,
            expires: WALL + 100,
        },
        body.encode_body().unwrap(),
    )
    .unwrap();
    assert_invalid(
        registry.accept(wrong_network, &lab.members, WALL, 0),
        Refusal::Decode(crate::DecodeError::InvalidValue {
            field: "service network",
            reason: "network does not match expected network",
        }),
    );

    // A different member cannot have its body relabelled into the owner's ServiceID.
    let body = Definition {
        service: body.service,
        namespace: body.namespace,
        virtual_port: body.virtual_port,
        delegates: body.delegates,
    }
    .encode_body()
    .unwrap();
    let non_owner = signed(&lab.c, Kind::ServiceDefinition, 1, WALL + 100, body);
    assert_invalid(
        registry.accept(non_owner, &lab.members, WALL, 0),
        Refusal::Decode(crate::DecodeError::ZeroField {
            field: "service id",
        }),
    );
}

#[test]
fn delegates_targets_ports_data_and_definition_hash_must_match() {
    let lab = lab();
    let definition = make_definition(
        &lab.owner,
        [3; 16],
        1,
        &[delegate(&lab.a, 8080)],
        1,
        WALL + 100,
    );
    let service = Definition::decode_body(&definition.body).unwrap().service;
    let mut registry = Registry::new(NET).unwrap();
    registry
        .accept(definition.clone(), &lab.members, WALL, 0)
        .unwrap();

    // b is a full member but is not a delegate for this service.
    assert_invalid(
        registry.accept(
            instance(&lab.b, service, [1; 16], &definition, 8080, 1, WALL + 30),
            &lab.members,
            WALL,
            0,
        ),
        Refusal::Rpc(RpcFailure::InstanceNotDelegated),
    );
    // a is delegated, but only for port 8080.
    assert_invalid(
        registry.accept(
            instance(&lab.a, service, [1; 16], &definition, 9090, 1, WALL + 30),
            &lab.members,
            WALL,
            0,
        ),
        Refusal::Rpc(RpcFailure::InstanceNotDelegated),
    );
    // A publisher cannot point its rights at another member's backend.
    let body = Instance {
        service,
        id: [1; 16],
        definition: definition.id().unwrap(),
        target: lab.c.id(),
        target_port: 8080,
        weight: 1,
    }
    .encode_body()
    .unwrap();
    let wrong_target = signed(&lab.a, Kind::ServiceInstance, 1, WALL + 30, body);
    assert_invalid(
        registry.accept(wrong_target, &lab.members, WALL, 0),
        Refusal::Service(crate::ServiceError::InstanceTargetMismatch),
    );

    // DATA=false members may own a Definition but may not publish an Instance.
    let muted = membership(&lab.root, &[(&lab.owner, false, 1), (&lab.a, false, 1)]);
    let muted_definition = make_definition(
        &lab.owner,
        [4; 16],
        1,
        &[delegate(&lab.a, 8080)],
        1,
        WALL + 100,
    );
    let muted_service = Definition::decode_body(&muted_definition.body)
        .unwrap()
        .service;
    let mut muted_registry = Registry::new(NET).unwrap();
    muted_registry
        .accept(muted_definition.clone(), &muted, WALL, 0)
        .unwrap();
    assert_invalid(
        muted_registry.accept(
            instance(
                &lab.a,
                muted_service,
                [1; 16],
                &muted_definition,
                8080,
                1,
                WALL + 30,
            ),
            &muted,
            WALL,
            0,
        ),
        Refusal::Rpc(RpcFailure::PublisherNotData),
    );
}

#[test]
fn definition_update_makes_old_instances_unselectable() {
    let lab = lab();
    let (service, first) = service(&lab);
    let mut registry = Registry::new(NET).unwrap();
    registry
        .accept(first.clone(), &lab.members, WALL, 0)
        .unwrap();
    let old_instance = instance(&lab.a, service, [1; 16], &first, 8080, 1, WALL + 30);
    registry
        .accept(old_instance.clone(), &lab.members, WALL, 0)
        .unwrap();
    assert_eq!(
        registry.candidates(&service, &lab.members, WALL, 0).len(),
        1
    );

    // A new owner signature is a new DefinitionObjectID even with identical fields.
    let updated = make_definition(
        &lab.owner,
        [1; 16],
        1,
        &[delegate(&lab.a, 8080), delegate(&lab.b, 8080)],
        2,
        WALL + 100,
    );
    registry
        .accept(updated.clone(), &lab.members, WALL, 0)
        .unwrap();
    assert!(
        registry
            .candidates(&service, &lab.members, WALL, 0)
            .is_empty()
    );
    // A new Instance must explicitly reference the new Definition.
    assert_invalid(
        registry.accept(
            instance(&lab.a, service, [2; 16], &first, 8080, 2, WALL + 30),
            &lab.members,
            WALL,
            0,
        ),
        Refusal::Rpc(RpcFailure::InstanceDefinitionStale),
    );
    let republished = instance(&lab.a, service, [2; 16], &updated, 8080, 2, WALL + 30);
    registry.accept(republished, &lab.members, WALL, 0).unwrap();
    assert_eq!(
        registry.candidates(&service, &lab.members, WALL, 0).len(),
        1
    );
}

#[test]
fn replay_and_wall_rollback_never_extend_or_revive_deadlines() {
    let lab = lab();
    let (service, definition) = service(&lab);
    let mut registry = Registry::new(NET).unwrap();
    registry
        .accept(definition.clone(), &lab.members, WALL, 0)
        .unwrap();
    let record = instance(&lab.a, service, [1; 16], &definition, 8080, 1, WALL + 10);
    assert_eq!(
        registry
            .accept(record.clone(), &lab.members, WALL, 0)
            .unwrap(),
        Apply::Inserted
    );
    // A replay far later does not extend the 10 s monotonic deadline.
    assert_eq!(
        registry
            .accept(record.clone(), &lab.members, WALL, 5_000)
            .unwrap(),
        Apply::Duplicate
    );
    assert_eq!(
        registry
            .candidates(&service, &lab.members, WALL, 9_999)
            .len(),
        1
    );
    assert!(
        registry
            .candidates(&service, &lab.members, WALL, 10_000)
            .is_empty()
    );
    // Expiry keeps the floor, so an expired object stays a non-extending duplicate.
    assert_eq!(
        registry
            .accept(record.clone(), &lab.members, WALL, 10_000)
            .unwrap(),
        Apply::Duplicate
    );

    // Observing the wall-clock expiry marks the fact expired permanently.
    let snapshot = {
        let mut fresh = Registry::new(NET).unwrap();
        fresh
            .accept(definition.clone(), &lab.members, WALL, 0)
            .unwrap();
        fresh.accept(record.clone(), &lab.members, WALL, 0).unwrap();
        assert!(
            fresh
                .candidates(&service, &lab.members, WALL + 10, 0)
                .is_empty()
        );
        fresh.snapshot()
    };
    assert!(snapshot.instances.iter().all(|fact| fact.expired));
    let mut restored = Registry::restore(NET, &lab.members, snapshot, WALL, 0).unwrap();
    assert!(Registry::restore(NET, &lab.members, restored.snapshot(), WALL, 0).is_ok());
    // The expired instance keeps its floor but never rebuilds an endpoint witness.
    assert_eq!(restored.instance_count(), 1);
    assert!(restored.endpoint_services(lab.a.id(), 8080).is_empty());
    assert!(
        restored
            .candidates(&service, &lab.members, WALL, 0)
            .is_empty()
    );
}

#[test]
fn member_revision_revocation_and_expiry_remove_candidates() {
    let lab = lab();
    let (service, definition) = service(&lab);
    let mut registry = Registry::new(NET).unwrap();
    registry
        .accept(definition.clone(), &lab.members, WALL, 0)
        .unwrap();
    registry
        .accept(
            instance(&lab.a, service, [1; 16], &definition, 8080, 1, WALL + 30),
            &lab.members,
            WALL,
            0,
        )
        .unwrap();
    assert_eq!(
        registry.candidates(&service, &lab.members, WALL, 0).len(),
        1
    );

    // A current owner revocation (DATA=false is fine) invalidates the whole service.
    let mut revoked = lab.members.clone();
    revoked
        .apply(revoked_ticket(&lab.root, &lab.owner, 2), WALL, 10)
        .unwrap();
    assert!(registry.candidates(&service, &revoked, WALL, 0).is_empty());

    // The publisher changing revision is also rechecked on selection.
    let mut publisher_revoked = lab.members.clone();
    publisher_revoked
        .apply(revoked_ticket(&lab.root, &lab.a, 2), WALL, 10)
        .unwrap();
    assert!(
        registry
            .candidates(&service, &publisher_revoked, WALL, 0)
            .is_empty()
    );
}

#[test]
fn same_sequence_conflict_survives_restore_and_higher_sequence_recovers() {
    let lab = lab();
    let first = make_definition(
        &lab.owner,
        [5; 16],
        1,
        &[delegate(&lab.a, 8080)],
        5,
        WALL + 100,
    );
    let service = Definition::decode_body(&first.body).unwrap().service;
    let second = make_definition(
        &lab.owner,
        [5; 16],
        2,
        &[delegate(&lab.a, 8080)],
        5,
        WALL + 100,
    );
    let third = make_definition(
        &lab.owner,
        [5; 16],
        3,
        &[delegate(&lab.a, 8080)],
        5,
        WALL + 100,
    );
    let mut registry = Registry::new(NET).unwrap();
    assert_eq!(
        registry.accept(first, &lab.members, WALL, 0).unwrap(),
        Apply::Inserted
    );
    assert_eq!(
        registry.accept(second, &lab.members, WALL, 0).unwrap(),
        Apply::Conflict
    );
    assert_eq!(
        registry.accept(third, &lab.members, WALL, 0).unwrap(),
        Apply::Conflict
    );
    // A lower owner sequence can never move the floor backwards.
    let stale = make_definition(
        &lab.owner,
        [5; 16],
        9,
        &[delegate(&lab.a, 8080)],
        4,
        WALL + 100,
    );
    assert_invalid(
        registry.accept(stale, &lab.members, WALL, 0),
        Refusal::Service(crate::ServiceError::StaleSequence),
    );
    let snapshot = registry.snapshot();
    assert_eq!(snapshot.definitions.len(), 2);
    let mut ids: Vec<[u8; 32]> = snapshot
        .definitions
        .iter()
        .map(|fact| fact.record.id().unwrap())
        .collect();
    ids.sort();
    ids.dedup();
    assert_eq!(ids.len(), 2);
    assert!(
        registry
            .candidates(&service, &lab.members, WALL, 0)
            .is_empty()
    );

    let mut reversed = snapshot.clone();
    reversed.definitions.reverse();
    let mut rebuilt = Registry::restore(NET, &lab.members, reversed, WALL, 0).unwrap();
    assert!(
        rebuilt
            .candidates(&service, &lab.members, WALL, 0)
            .is_empty()
    );
    assert_eq!(rebuilt.snapshot().definitions.len(), 2);

    // A strictly higher owner sequence is the explicit recovery path.
    let recovered = make_definition(
        &lab.owner,
        [5; 16],
        4,
        &[delegate(&lab.a, 8080)],
        6,
        WALL + 100,
    );
    assert_eq!(
        rebuilt
            .accept(recovered.clone(), &lab.members, WALL, 0)
            .unwrap(),
        Apply::Inserted
    );
    assert_eq!(rebuilt.snapshot().definitions.len(), 1);
    rebuilt
        .accept(
            instance(&lab.a, service, [1; 16], &recovered, 8080, 6, WALL + 30),
            &lab.members,
            WALL,
            0,
        )
        .unwrap();
    assert_eq!(rebuilt.candidates(&service, &lab.members, WALL, 0).len(), 1);
}

#[test]
fn instance_conflict_is_local_to_its_key_and_recovers_by_higher_sequence() {
    let lab = lab();
    let definition = make_definition(
        &lab.owner,
        [6; 16],
        1,
        &[delegate(&lab.a, 8080), delegate(&lab.a, 8081)],
        1,
        WALL + 100,
    );
    let service = Definition::decode_body(&definition.body).unwrap().service;
    let mut registry = Registry::new(NET).unwrap();
    registry
        .accept(definition.clone(), &lab.members, WALL, 0)
        .unwrap();
    let first = instance(&lab.a, service, [7; 16], &definition, 8080, 1, WALL + 30);
    let second = instance(&lab.a, service, [7; 16], &definition, 8081, 1, WALL + 30);
    assert_eq!(
        registry.accept(first, &lab.members, WALL, 0).unwrap(),
        Apply::Inserted
    );
    assert_eq!(
        registry.accept(second, &lab.members, WALL, 0).unwrap(),
        Apply::Conflict
    );
    assert!(
        registry
            .candidates(&service, &lab.members, WALL, 0)
            .is_empty()
    );
    let mut restored = Registry::restore(NET, &lab.members, registry.snapshot(), WALL, 0).unwrap();
    assert!(
        restored
            .candidates(&service, &lab.members, WALL, 0)
            .is_empty()
    );

    let mut recovered = registry;
    let third = instance(&lab.a, service, [7; 16], &definition, 8080, 2, WALL + 30);
    assert_eq!(
        recovered.accept(third, &lab.members, WALL, 0).unwrap(),
        Apply::Inserted
    );
    assert_eq!(
        recovered.candidates(&service, &lab.members, WALL, 0).len(),
        1
    );
    // A different logical key has its own sequence floor.
    let other = instance(&lab.a, service, [8; 16], &definition, 8081, 1, WALL + 30);
    assert_eq!(
        recovered.accept(other, &lab.members, WALL, 0).unwrap(),
        Apply::Inserted
    );
    assert_eq!(
        recovered.candidates(&service, &lab.members, WALL, 0).len(),
        2
    );
}

#[test]
fn restore_requires_the_historical_root_and_rechecks_current_membership() {
    let lab = lab();
    let (service, definition) = service(&lab);
    let mut registry = Registry::new(NET).unwrap();
    registry
        .accept(definition.clone(), &lab.members, WALL, 0)
        .unwrap();
    let record = instance(&lab.a, service, [1; 16], &definition, 8080, 1, WALL + 30);
    registry
        .accept(record.clone(), &lab.members, WALL, 0)
        .unwrap();
    let snapshot = registry.snapshot();

    // Tampering with the stored public ticket breaks the historical root proof.
    let mut forged = snapshot.clone();
    forged.definitions[0].ticket.claims.revision = 9;
    assert_invalid(
        Registry::restore(NET, &lab.members, forged, WALL, 0),
        Refusal::Rpc(RpcFailure::BadSignature),
    );

    // Restore only reinstates facts. The old revision is not current, so selection
    // stays closed until the owner re-signs under the new membership revision.
    let rotated = membership(&lab.root, &[(&lab.owner, false, 2), (&lab.a, true, 2)]);
    let restored = Registry::restore(NET, &lab.members, snapshot.clone(), WALL, 0).unwrap();
    assert_eq!(restored.definition_count(), 1);
    assert_eq!(restored.instance_count(), 1);
    let mut restored = restored;
    assert!(restored.candidates(&service, &rotated, WALL, 0).is_empty());
    // The stale record itself is still rejected as current input.
    assert_invalid(
        restored.accept(record, &rotated, WALL, 0),
        Refusal::Rpc(RpcFailure::RegistryIssuerNotCurrent),
    );
}

#[test]
fn capacity_never_evicts_existing_definitions_or_instances() {
    let lab = lab();
    let mut registry = Registry::new(NET).unwrap();
    let mut first = None;
    for index in 1..=MAX_DEFINITIONS {
        let mut namespace = [0u8; 16];
        namespace[0] = index as u8;
        let record = make_definition(
            &lab.owner,
            namespace,
            1,
            &[delegate(&lab.a, 8080)],
            1,
            WALL + 100,
        );
        assert_eq!(
            registry
                .accept(record.clone(), &lab.members, WALL, 0)
                .unwrap(),
            Apply::Inserted
        );
        first.get_or_insert(record);
    }
    assert_eq!(registry.definition_count(), MAX_DEFINITIONS);
    let mut overflow = [0u8; 16];
    overflow[0] = 0xff;
    assert_invalid(
        registry.accept(
            make_definition(
                &lab.owner,
                overflow,
                1,
                &[delegate(&lab.a, 8080)],
                1,
                WALL + 100,
            ),
            &lab.members,
            WALL,
            0,
        ),
        Refusal::Rpc(RpcFailure::DefinitionCapacity),
    );
    // Excess positive items are rejected per item; the Registry never latches closed.
    assert!(!registry.unavailable());
    assert_eq!(
        registry
            .accept(first.unwrap(), &lab.members, WALL, 0)
            .unwrap(),
        Apply::Duplicate
    );

    // Per-service instance slots are capped independently of global capacity.
    let (service, definition) = service(&lab);
    let mut registry = Registry::new(NET).unwrap();
    registry
        .accept(definition.clone(), &lab.members, WALL, 0)
        .unwrap();
    let mut first = None;
    for index in 1..=MAX_SERVICE_INSTANCES {
        let mut id = [0u8; 16];
        id[0] = index as u8;
        let record = instance(&lab.a, service, id, &definition, 8080, 1, WALL + 30);
        registry
            .accept(record.clone(), &lab.members, WALL, 0)
            .unwrap();
        first.get_or_insert(record);
    }
    assert_eq!(registry.instance_count(), MAX_SERVICE_INSTANCES);
    assert_invalid(
        registry.accept(
            instance(&lab.a, service, [0xff; 16], &definition, 8080, 1, WALL + 30),
            &lab.members,
            WALL,
            0,
        ),
        Refusal::Rpc(RpcFailure::ServiceInstanceCapacity),
    );
    assert!(!registry.unavailable());
    assert_eq!(
        registry
            .accept(first.unwrap(), &lab.members, WALL, 0)
            .unwrap(),
        Apply::Duplicate
    );
}

#[test]
fn revocation_requires_target_authority_and_never_resurrects_old_objects() {
    let lab = lab();
    let (service, definition) = service(&lab);
    let mut registry = Registry::new(NET).unwrap();
    registry
        .accept(definition.clone(), &lab.members, WALL, 0)
        .unwrap();
    let record = instance(&lab.a, service, [1; 16], &definition, 8080, 1, WALL + 30);
    registry
        .accept(record.clone(), &lab.members, WALL, 0)
        .unwrap();
    let instance_id = record.id().unwrap();
    assert_eq!(
        registry.candidates(&service, &lab.members, WALL, 0).len(),
        1
    );

    // An unknown target is rejected without a tombstone and without claiming revocation.
    assert_invalid(
        registry.accept(revocation(&lab.a, 5, [0xee; 32], 1), &lab.members, WALL, 0),
        Refusal::Rpc(RpcFailure::UnknownTarget),
    );
    assert!(!registry.is_revoked(5, &[0xee; 32]));

    // Guest/Exposure targets are not Registry objects; kind 4 is reserved.
    assert_invalid(
        registry.accept(revocation(&lab.a, 1, instance_id, 2), &lab.members, WALL, 0),
        Refusal::Service(crate::ServiceError::NotRegistryRevocation),
    );
    let reserved = {
        let mut body = vec![4u8];
        body.extend_from_slice(&instance_id);
        signed(&lab.a, Kind::Revocation, 3, WALL + 60, body)
    };
    assert!(matches!(
        registry.accept(reserved, &lab.members, WALL, 0),
        Err(Error::Grant(crate::GrantError::RevocationKind))
    ));

    // A full member/admin that is neither publisher nor owner cannot revoke.
    assert_invalid(
        registry.accept(revocation(&lab.c, 5, instance_id, 4), &lab.members, WALL, 0),
        Refusal::Rpc(RpcFailure::UnauthorizedRevocation),
    );
    assert_eq!(
        registry.candidates(&service, &lab.members, WALL, 0).len(),
        1
    );

    let by_publisher = revocation(&lab.a, 5, instance_id, 5);
    assert_eq!(
        registry
            .accept(by_publisher.clone(), &lab.members, WALL, 0)
            .unwrap(),
        Apply::Revocation
    );
    assert!(registry.is_revoked(5, &instance_id));
    assert!(
        registry
            .candidates(&service, &lab.members, WALL, 0)
            .is_empty()
    );
    assert_eq!(
        registry
            .accept(by_publisher, &lab.members, WALL, 0)
            .unwrap(),
        Apply::Duplicate
    );
    // Replaying the old positive object cannot revive it.
    assert_invalid(
        registry.accept(record, &lab.members, WALL, 0),
        Refusal::Service(crate::ServiceError::Revoked),
    );
    // A fresh InstanceID is a new explicit publication under the same delegate.
    let fresh = instance(&lab.a, service, [2; 16], &definition, 8080, 2, WALL + 30);
    registry.accept(fresh, &lab.members, WALL, 0).unwrap();
    assert_eq!(
        registry.candidates(&service, &lab.members, WALL, 0).len(),
        1
    );
}

#[test]
fn only_the_owner_can_revoke_a_definition() {
    let lab = lab();
    let first = make_definition(
        &lab.owner,
        [8; 16],
        1,
        &[delegate(&lab.a, 8080)],
        1,
        WALL + 100,
    );
    let first_service = Definition::decode_body(&first.body).unwrap().service;
    let second = make_definition(
        &lab.owner,
        [9; 16],
        1,
        &[delegate(&lab.a, 8080)],
        1,
        WALL + 100,
    );
    let mut registry = Registry::new(NET).unwrap();
    registry
        .accept(first.clone(), &lab.members, WALL, 0)
        .unwrap();
    registry
        .accept(second.clone(), &lab.members, WALL, 0)
        .unwrap();
    registry
        .accept(
            instance(&lab.a, first_service, [1; 16], &first, 8080, 1, WALL + 30),
            &lab.members,
            WALL,
            0,
        )
        .unwrap();
    assert_eq!(
        registry
            .candidates(&first_service, &lab.members, WALL, 0)
            .len(),
        1
    );

    assert_invalid(
        registry.accept(
            revocation(&lab.c, 6, second.id().unwrap(), 1),
            &lab.members,
            WALL,
            0,
        ),
        Refusal::Rpc(RpcFailure::UnauthorizedRevocation),
    );
    assert!(!registry.is_revoked(6, &second.id().unwrap()));

    registry
        .accept(
            revocation(&lab.owner, 6, first.id().unwrap(), 2),
            &lab.members,
            WALL,
            0,
        )
        .unwrap();
    assert!(registry.is_revoked(6, &first.id().unwrap()));
    assert!(
        registry
            .candidates(&first_service, &lab.members, WALL, 0)
            .is_empty()
    );
    // The old Instance now references a revoked Definition.
    assert_invalid(
        registry.accept(
            instance(&lab.a, first_service, [2; 16], &first, 8080, 2, WALL + 30),
            &lab.members,
            WALL,
            0,
        ),
        Refusal::Service(crate::ServiceError::Revoked),
    );
}

#[test]
fn tombstone_capacity_denies_only_the_offered_revocation() {
    let lab = lab();
    let (service, definition) = service(&lab);
    let mut registry = Registry::new(NET).unwrap();
    registry
        .accept(definition.clone(), &lab.members, WALL, 0)
        .unwrap();
    let mut latest = None;
    for n in 1..=MAX_TOMBSTONES {
        let r = instance(
            &lab.a,
            service,
            [1; 16],
            &definition,
            8080,
            (n as u64) * 2,
            WALL + 30,
        );
        let id = r.id().unwrap();
        registry.accept(r, &lab.members, WALL, 0).unwrap();
        assert_eq!(
            registry
                .accept(
                    revocation(&lab.a, 5, id, (n as u64) * 2 + 1),
                    &lab.members,
                    WALL,
                    0,
                )
                .unwrap(),
            Apply::Revocation
        );
        latest = Some(id);
    }
    assert_eq!(registry.tombstone_count(), MAX_TOMBSTONES);
    assert!(!registry.unavailable());
    // A repeated tombstone is still an idempotent duplicate, never a capacity denial.
    assert_eq!(
        registry
            .accept(
                revocation(&lab.a, 5, latest.unwrap(), 5000),
                &lab.members,
                WALL,
                0,
            )
            .unwrap(),
        Apply::Duplicate
    );

    // A higher sequence revives the positive key, and revoking it hits tombstone capacity
    // yet fails closed for this target without touching unrelated entries or the tombstone table.
    let r = instance(&lab.a, service, [1; 16], &definition, 8080, 3000, WALL + 30);
    let id = r.id().unwrap();
    assert_eq!(
        registry.accept(r.clone(), &lab.members, WALL, 0).unwrap(),
        Apply::Inserted
    );
    assert_eq!(
        registry.candidates(&service, &lab.members, WALL, 0).len(),
        1
    );
    let overflow = revocation(&lab.a, 5, id, 3001);
    assert_eq!(
        registry
            .accept(overflow.clone(), &lab.members, WALL, 0)
            .unwrap(),
        Apply::CapacityDenied
    );
    assert!(registry.is_revoked(5, &id));
    assert!(!registry.unavailable());
    assert!(
        registry
            .candidates(&service, &lab.members, WALL, 0)
            .is_empty()
    );

    // The node's Store sorts by ObjectID, so overflow is determined by anchors, not
    // by which revocation happened to be the last row.
    let mut snapshot = registry.snapshot();
    assert!(!snapshot.unavailable);
    assert_eq!(snapshot.revocations.len(), MAX_TOMBSTONES + 1);
    for rows in [&mut snapshot.instances, &mut snapshot.revocations] {
        rows.sort_by_cached_key(|fact| fact.record.id().unwrap());
    }
    let mut restored = Registry::restore(NET, &lab.members, snapshot.clone(), WALL, 0).unwrap();
    assert!(!restored.unavailable());
    assert_eq!(restored.tombstone_count(), MAX_TOMBSTONES);
    assert!(restored.is_revoked(5, &id));
    assert!(restored.denied_targets.contains_key(&(5, id)));
    assert!(restored.instance_frontier_contains(id));
    assert_eq!(restored.endpoint_services(lab.a.id(), 8080), vec![service]);
    assert_eq!(
        restored.endpoint_restrictions(lab.a.id(), 8080),
        vec![service]
    );
    assert!(
        restored
            .candidates(&service, &lab.members, WALL, 0)
            .is_empty()
    );
    assert_eq!(
        restored
            .accept(overflow.clone(), &lab.members, WALL, 0)
            .unwrap(),
        Apply::Duplicate
    );
    assert_invalid(
        restored.accept(r, &lab.members, WALL, 0),
        Refusal::Service(crate::ServiceError::Revoked),
    );
    let stale = instance(&lab.a, service, [1; 16], &definition, 8080, 2999, WALL + 30);
    assert_invalid(
        restored.accept(stale, &lab.members, WALL, 0),
        Refusal::Service(crate::ServiceError::StaleSequence),
    );

    // The Store requires every signed revocation to survive later writes. There is no
    // spare historical slot for this denial if a refresh displaces its only anchor.
    let update = instance(&lab.a, service, [1; 16], &definition, 8080, 3002, WALL + 30);
    let before = restored.snapshot();
    assert_invalid(
        restored.accept(update, &lab.members, WALL, 0),
        Refusal::Rpc(RpcFailure::RevocationAnchorCapacity),
    );
    assert_eq!(restored.snapshot(), before);
    restored.tick(WALL + 31, 31_000);
    assert!(restored.endpoint_services(lab.a.id(), 8080).is_empty());
    assert_eq!(
        restored.endpoint_restrictions(lab.a.id(), 8080),
        vec![service]
    );
    let after = restored.snapshot();
    assert_eq!(after.revocations, before.revocations);
    // Restore under a rolled-back wall clock keeps the expired floor, not a live witness.
    let restored = Registry::restore(NET, &lab.members, after, WALL, 0).unwrap();
    assert!(restored.endpoint_services(lab.a.id(), 8080).is_empty());
    assert!(restored.is_revoked(5, &id));

    // An overflow row needs a real, authorized anchor. Signed but unanchored rows
    // cannot exceed the historical budget and a bystander's signature is not enough.
    let mut unauthorized = snapshot.clone();
    let row = unauthorized
        .revocations
        .iter_mut()
        .find(|fact| fact.record == overflow)
        .unwrap();
    row.record = revocation(&lab.c, 5, id, 3001);
    row.ticket = ticket(&lab.root, &lab.c, 1, true);
    assert_invalid(
        Registry::restore(NET, &lab.members, unauthorized, WALL, 0),
        Refusal::Rpc(RpcFailure::UnauthorizedRevocation),
    );
    snapshot.instances.clear();
    assert_invalid(
        Registry::restore(NET, &lab.members, snapshot, WALL, 0),
        Refusal::Service(crate::ServiceError::RegistryRestoreCapacity),
    );
}

#[test]
fn endpoint_restriction_index_retains_revoked_bindings_until_they_expire() {
    let lab = lab();
    let (service, definition) = service(&lab);
    let mut registry = Registry::new(NET).unwrap();
    registry
        .accept(definition.clone(), &lab.members, WALL, 0)
        .unwrap();
    let record = instance(&lab.a, service, [1; 16], &definition, 8080, 1, WALL + 30);
    registry
        .accept(record.clone(), &lab.members, WALL, 0)
        .unwrap();
    assert_eq!(registry.endpoint_services(lab.a.id(), 8080), vec![service]);
    assert!(registry.endpoint_services(lab.b.id(), 8080).is_empty());
    assert!(registry.endpoint_services(lab.a.id(), 22).is_empty());
    let alias = make_definition(
        &lab.owner,
        [0x7e; 16],
        8443,
        &[delegate(&lab.a, 8080)],
        1,
        WALL + 600,
    );
    let alias_service = Definition::decode_body(&alias.body).unwrap().service;
    registry
        .accept(alias.clone(), &lab.members, WALL, 0)
        .unwrap();
    let alias_instance = instance(&lab.a, alias_service, [2; 16], &alias, 8080, 1, WALL + 30);
    registry
        .accept(alias_instance.clone(), &lab.members, WALL, 0)
        .unwrap();
    let mut bindings = vec![service, alias_service];
    bindings.sort();
    assert_eq!(registry.endpoint_services(lab.a.id(), 8080), bindings);

    // Revocation removes selection but the witness stays a restriction while live.
    registry
        .accept(
            revocation(&lab.owner, 5, record.id().unwrap(), 1),
            &lab.members,
            WALL,
            0,
        )
        .unwrap();
    registry.tick(WALL + 29, 29_000);
    assert!(
        registry
            .candidates(&service, &lab.members, WALL + 29, 29_000)
            .is_empty()
    );
    assert_eq!(registry.endpoint_services(lab.a.id(), 8080), bindings);

    // Crossing the signed expiry prunes both witnesses explicitly; the tombstone and
    // every instance sequence floor stay.
    registry.tick(WALL + 61, 61_000);
    assert!(registry.endpoint_services(lab.a.id(), 8080).is_empty());
    assert!(registry.is_revoked(5, &record.id().unwrap()));
    assert_eq!(registry.tombstone_count(), 1);
    assert_eq!(registry.instance_count(), 2);
    assert!(!registry.unavailable());

    // Restore never resurrects the pruned witnesses.
    let restored =
        Registry::restore(NET, &lab.members, registry.snapshot(), WALL + 61, 61_000).unwrap();
    assert!(restored.endpoint_services(lab.a.id(), 8080).is_empty());
    assert!(restored.is_revoked(5, &record.id().unwrap()));
    assert_eq!(restored.instance_count(), 2);
    assert_eq!(restored.tombstone_count(), 1);
    // An idempotent replay cannot recreate a pruned witness either, even while the signed
    // wall expiry has not passed yet.
    assert_eq!(
        registry
            .accept(alias_instance, &lab.members, WALL + 29, 61_000)
            .unwrap(),
        Apply::Duplicate
    );
    assert!(registry.endpoint_services(lab.a.id(), 8080).is_empty());
}

#[test]
fn monotonic_expiry_prunes_a_witness_that_replay_cannot_revive() {
    let lab = lab();
    let (service, definition) = service(&lab);
    let mut registry = Registry::new(NET).unwrap();
    registry
        .accept(definition.clone(), &lab.members, WALL, 0)
        .unwrap();
    let record = instance(&lab.a, service, [1; 16], &definition, 8080, 1, WALL + 30);
    registry
        .accept(record.clone(), &lab.members, WALL, 0)
        .unwrap();
    assert_eq!(registry.endpoint_services(lab.a.id(), 8080), vec![service]);

    // The 30 s monotonic deadline passes before the signed wall expiry.
    registry.tick(WALL + 10, 31_000);
    assert!(registry.endpoint_services(lab.a.id(), 8080).is_empty());
    assert_eq!(registry.instance_count(), 1);

    // Replaying the identical current fact is idempotent before any witness work: it
    // cannot recreate the pruned witness even though `wall < expires` still holds.
    assert_eq!(
        registry
            .accept(record.clone(), &lab.members, WALL + 10, 31_000)
            .unwrap(),
        Apply::Duplicate
    );
    assert!(registry.endpoint_services(lab.a.id(), 8080).is_empty());
    assert_eq!(registry.instance_count(), 1);

    // Restore of the resulting snapshot does not rebuild it either, and the monotonic
    // expiry stays observed.
    let mut restored =
        Registry::restore(NET, &lab.members, registry.snapshot(), WALL + 10, 31_000).unwrap();
    assert!(restored.endpoint_services(lab.a.id(), 8080).is_empty());
    assert_eq!(restored.instance_count(), 1);
    assert!(
        restored
            .candidates(&service, &lab.members, WALL + 10, 31_000)
            .is_empty()
    );
}

#[test]
fn endpoint_witness_tracks_the_longest_lived_fact_for_a_port() {
    let lab = lab();
    let definition = make_definition(
        &lab.owner,
        [0x7c; 16],
        8443,
        &[delegate(&lab.a, 8080)],
        1,
        WALL + 600,
    );
    let service = Definition::decode_body(&definition.body).unwrap().service;
    let mut registry = Registry::new(NET).unwrap();
    registry
        .accept(definition.clone(), &lab.members, WALL, 0)
        .unwrap();
    // The original advertisement on this endpoint port expires early.
    registry
        .accept(
            instance(&lab.a, service, [1; 16], &definition, 8080, 1, WALL + 30),
            &lab.members,
            WALL,
            0,
        )
        .unwrap();
    // A refresh of the same instance keeps the same endpoint port and lives longer.
    let refreshed = Record::signed(
        &lab.a,
        RecordClaims {
            kind: Kind::ServiceInstance,
            network: NET,
            issuer_revision: 1,
            sequence: 2,
            issued: WALL + 1,
            not_before: WALL + 1,
            expires: WALL + 31,
        },
        Instance {
            service,
            id: [1; 16],
            definition: definition.id().unwrap(),
            target: lab.a.id(),
            target_port: 8080,
            weight: 1,
        }
        .encode_body()
        .unwrap(),
    )
    .unwrap();
    registry
        .accept(refreshed, &lab.members, WALL + 1, 1_000)
        .unwrap();
    // The superseded object's expiry prunes its row without dropping the live port claim.
    registry.tick(WALL + 30, 30_000);
    assert_eq!(registry.endpoint_services(lab.a.id(), 8080), vec![service]);
    assert_eq!(
        registry
            .candidates(&service, &lab.members, WALL + 30, 30_000)
            .len(),
        1
    );
    let mut restored =
        Registry::restore(NET, &lab.members, registry.snapshot(), WALL + 30, 30_000).unwrap();
    assert_eq!(restored.endpoint_services(lab.a.id(), 8080), vec![service]);

    // Past the refreshed expiry the tuple disappears; the instance floor remains.
    registry.tick(WALL + 31, 31_000);
    assert!(registry.endpoint_services(lab.a.id(), 8080).is_empty());
    assert_eq!(registry.instance_count(), 1);
    assert!(
        restored
            .candidates(&service, &lab.members, WALL + 31, 31_000)
            .is_empty()
    );
}

#[test]
fn updated_instance_keeps_old_port_restriction_after_restore() {
    let lab = lab();
    let definition = make_definition(
        &lab.owner,
        [0x7d; 16],
        8443,
        &[delegate(&lab.a, 8080), delegate(&lab.a, 8081)],
        1,
        WALL + 600,
    );
    let service = Definition::decode_body(&definition.body).unwrap().service;
    let mut registry = Registry::new(NET).unwrap();
    registry
        .accept(definition.clone(), &lab.members, WALL, 0)
        .unwrap();
    registry
        .accept(
            instance(&lab.a, service, [1; 16], &definition, 8080, 1, WALL + 30),
            &lab.members,
            WALL,
            0,
        )
        .unwrap();
    registry.tick(WALL + 15, 15_000);
    let updated = Record::signed(
        &lab.a,
        RecordClaims {
            kind: Kind::ServiceInstance,
            network: NET,
            issuer_revision: 1,
            sequence: 2,
            issued: WALL + 15,
            not_before: WALL + 15,
            expires: WALL + 45,
        },
        Instance {
            service,
            id: [1; 16],
            definition: definition.id().unwrap(),
            target: lab.a.id(),
            target_port: 8081,
            weight: 1,
        }
        .encode_body()
        .unwrap(),
    )
    .unwrap();
    registry
        .accept(updated, &lab.members, WALL + 15, 15_000)
        .unwrap();
    assert_eq!(registry.endpoint_services(lab.a.id(), 8080), vec![service]);
    assert_eq!(registry.endpoint_services(lab.a.id(), 8081), vec![service]);
    let snapshot = registry.snapshot();
    let mut restored =
        Registry::restore(NET, &lab.members, snapshot.clone(), WALL + 15, 15_000).unwrap();
    assert_eq!(restored.endpoint_services(lab.a.id(), 8080), vec![service]);
    let candidates = restored.candidates(&service, &lab.members, WALL + 15, 15_000);
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].port, 8081);
    assert_eq!(restored.snapshot(), snapshot);
}

#[test]
fn endpoint_binding_capacity_rejects_the_excess_instance_and_prunes_on_expiry() {
    let lab = lab();
    let mut registry = Registry::new(NET).unwrap();
    let mut first = None;
    let mut last = None;
    for i in 1..=64 {
        let delegates: Vec<_> = (0..8).map(|j| delegate(&lab.a, 10000 + j)).collect();
        let definition = make_definition(&lab.owner, [i; 16], 8443, &delegates, 1, WALL + 600);
        let service = Definition::decode_body(&definition.body).unwrap().service;
        registry
            .accept(definition.clone(), &lab.members, WALL, 0)
            .unwrap();
        for j in 0..8 {
            registry
                .accept(
                    instance(
                        &lab.a,
                        service,
                        [1; 16],
                        &definition,
                        10000 + j,
                        u64::from(j) + 1,
                        WALL + 30,
                    ),
                    &lab.members,
                    WALL,
                    0,
                )
                .unwrap();
        }
        first.get_or_insert((service, definition.clone()));
        last = Some((service, definition));
    }
    assert_eq!(registry.bindings.len(), MAX_ENDPOINT_BINDINGS);
    let (service, definition) = last.unwrap();
    let (first_service, _) = first.unwrap();

    // Refresh an existing definition to delegate one additional endpoint.
    let overflow = make_definition(
        &lab.owner,
        [1; 16],
        8443,
        &[delegate(&lab.a, 20000)],
        2,
        WALL + 600,
    );
    let overflow_service = first_service;
    assert_eq!(
        registry
            .accept(overflow.clone(), &lab.members, WALL, 0)
            .unwrap(),
        Apply::Inserted
    );
    // An Instance that needs a new witness is denied per item, not by closing the plane.
    assert_eq!(
        registry
            .accept(
                instance(
                    &lab.a,
                    overflow_service,
                    [1; 16],
                    &overflow,
                    20000,
                    9,
                    WALL + 30
                ),
                &lab.members,
                WALL,
                0,
            )
            .unwrap(),
        Apply::CapacityDenied
    );
    assert!(!registry.unavailable());
    assert_eq!(registry.bindings.len(), MAX_ENDPOINT_BINDINGS);
    // The rejected instance consumed nothing: no slot, no witness, and the old services
    // still select normally.
    assert_eq!(registry.instance_count(), 64);
    assert!(registry.endpoint_services(lab.a.id(), 20000).is_empty());
    assert_eq!(
        registry.candidates(&service, &lab.members, WALL, 0).len(),
        1
    );
    // A higher sequence on an existing binding key needs no new witness.
    assert_eq!(
        registry
            .accept(
                instance(&lab.a, service, [1; 16], &definition, 10000, 9, WALL + 30),
                &lab.members,
                WALL,
                0,
            )
            .unwrap(),
        Apply::Inserted
    );

    // One tick past the shared WALL+30 expiry prunes all 512 witnesses explicitly while
    // instance slots, sequence floors and tombstones stay.
    let capped = registry.snapshot();
    registry.tick(WALL + 31, 31_000);
    assert!(registry.bindings.is_empty());
    assert!(!registry.unavailable());
    assert_eq!(registry.instance_count(), 64);
    assert_eq!(registry.definition_count(), MAX_DEFINITIONS);

    // Restoring the pre-prune snapshot at the later wall does not rebuild dead witnesses.
    let restored = Registry::restore(NET, &lab.members, capped.clone(), WALL + 31, 31_000).unwrap();
    assert!(restored.bindings.is_empty());
    assert_eq!(restored.instance_count(), 64);
    // The instance floor survives even when none of its endpoint witnesses do.
    assert_eq!(
        restored.instances[&(first_service, lab.a.id(), [1; 16])].floor,
        8
    );

    // With the expired witnesses pruned, a new live endpoint fits again.
    let sample = instance(
        &lab.a,
        overflow_service,
        [1; 16],
        &overflow,
        20000,
        9,
        WALL + 30,
    );
    let fresh = Record::signed(
        &lab.a,
        RecordClaims {
            issued: WALL + 31,
            not_before: WALL + 31,
            expires: WALL + 61,
            ..sample.claims
        },
        sample.body,
    )
    .unwrap();
    let fresh_id = fresh.id().unwrap();
    assert_eq!(
        registry
            .accept(fresh, &lab.members, WALL + 31, 31_000)
            .unwrap(),
        Apply::Inserted
    );
    assert_eq!(registry.bindings.len(), 1);
    assert_eq!(
        registry.endpoint_services(lab.a.id(), 20000),
        vec![overflow_service]
    );
    let after = registry.snapshot();
    let restored = Registry::restore(NET, &lab.members, after, WALL + 31, 31_000).unwrap();
    assert_eq!(
        restored.endpoint_services(lab.a.id(), 20000),
        vec![overflow_service]
    );

    // A snapshot that persisted more live witnesses than one process could retain is
    // corruption: reject it whole instead of dropping restrictions or latching selection.
    let live = registry
        .snapshot()
        .instances
        .into_iter()
        .find(|fact| fact.record.id().unwrap() == fresh_id)
        .unwrap();
    let mut corrupt = capped;
    corrupt.instances.push(live);
    assert_invalid(
        Registry::restore(NET, &lab.members, corrupt, WALL, 0),
        Refusal::Service(crate::ServiceError::RegistryRestoreCapacity),
    );
}

#[test]
fn saturated_tombstones_still_fail_closed_for_revoked_live_target() {
    let lab = lab();
    let mut registry = Registry::new(NET).unwrap();
    let ns_a = [1u8; 16];
    let ns_b = [2u8; 16];
    let ns_fill = [3u8; 16];
    let mut alternatives = [9001, 9004, 9005].map(|port| {
        make_definition(
            &lab.owner,
            ns_a,
            port,
            &[delegate(&lab.a, 8001)],
            1,
            WALL + 60,
        )
    });
    alternatives.sort_by_cached_key(|record| record.id().unwrap());
    let [conflict_a, conflict_b, def_a] = alternatives;
    let def_b = make_definition(
        &lab.owner,
        ns_b,
        9002,
        &[delegate(&lab.b, 8002)],
        2,
        WALL + 60,
    );
    let def_fill = make_definition(
        &lab.owner,
        ns_fill,
        9003,
        &[delegate(&lab.c, 8003)],
        3,
        WALL + 60,
    );
    let service_a = service_id(NET, &lab.owner.public(), &ns_a);
    let service_b = service_id(NET, &lab.owner.public(), &ns_b);
    let fill_service = service_id(NET, &lab.owner.public(), &ns_fill);
    for rec in [&def_a, &def_b, &def_fill] {
        assert_eq!(
            registry.accept(rec.clone(), &lab.members, WALL, 0).unwrap(),
            Apply::Inserted
        );
    }

    let inst_a = instance(&lab.a, service_a, [1; 16], &def_a, 8001, 1, WALL + 30);
    let inst_a_id = inst_a.id().unwrap();
    let inst_b = instance(&lab.b, service_b, [2; 16], &def_b, 8002, 1, WALL + 30);
    assert_eq!(
        registry.accept(inst_a, &lab.members, WALL, 0).unwrap(),
        Apply::Inserted
    );
    assert_eq!(
        registry.accept(inst_b, &lab.members, WALL, 0).unwrap(),
        Apply::Inserted
    );
    assert_eq!(
        registry.candidates(&service_a, &lab.members, WALL, 0).len(),
        1
    );
    assert_eq!(
        registry.candidates(&service_b, &lab.members, WALL, 0).len(),
        1
    );

    // Fill all MAX_TOMBSTONES slots across one instance key by advancing sequence cleanly.
    for idx in 0..MAX_TOMBSTONES {
        let rec = instance(
            &lab.c,
            fill_service,
            [9; 16],
            &def_fill,
            8003,
            1 + idx as u64,
            WALL + 30,
        );
        let target_id = rec.id().unwrap();
        assert_eq!(
            registry.accept(rec, &lab.members, WALL, 0).unwrap(),
            Apply::Inserted
        );
        let rev = revocation(&lab.c, 5, target_id, 1 + idx as u64);
        assert_eq!(
            registry.accept(rev, &lab.members, WALL, 0).unwrap(),
            Apply::Revocation
        );
    }

    // Valid revocation for live instance A hits tombstone capacity yet fails closed for target A
    // without disturbing unrelated service B.
    let revoke_a = revocation(&lab.a, 5, inst_a_id, 9_999);
    assert_eq!(
        registry.accept(revoke_a, &lab.members, WALL, 0).unwrap(),
        Apply::CapacityDenied
    );
    assert!(registry.is_revoked(5, &inst_a_id));
    assert!(
        registry
            .candidates(&service_a, &lab.members, WALL, 0)
            .is_empty()
    );
    assert_eq!(
        registry.candidates(&service_b, &lab.members, WALL, 0).len(),
        1
    );

    let last_fill = instance(
        &lab.c,
        fill_service,
        [9; 16],
        &def_fill,
        8003,
        MAX_TOMBSTONES as u64,
        WALL + 30,
    )
    .id()
    .unwrap();
    assert!(registry.denied_targets.contains_key(&(5, inst_a_id)));
    assert!(registry.anchored_tombstones.contains(&(5, last_fill)));

    let mut reordered = registry.snapshot();
    reordered
        .revocations
        .sort_by_cached_key(|fact| fact.record.id().unwrap());
    let from_store = Registry::restore(NET, &lab.members, reordered.clone(), WALL, 0).unwrap();
    assert_eq!(
        from_store.anchored_tombstones,
        BTreeSet::from([(5, inst_a_id.min(last_fill))])
    );
    reordered.revocations.reverse();
    let reversed = Registry::restore(NET, &lab.members, reordered, WALL, 0).unwrap();
    assert_eq!(from_store.revoked, reversed.revoked);
    assert_eq!(from_store.denied_targets, reversed.denied_targets);

    // Refreshing A promotes its now-historical denial and moves the remaining regular
    // anchor into overflow. The immutable revocation rows stay exactly the same.
    let before = registry.snapshot();
    let refreshed = instance(&lab.a, service_a, [1; 16], &def_a, 8001, 2, WALL + 30);
    assert_eq!(
        registry.accept(refreshed, &lab.members, WALL, 0).unwrap(),
        Apply::Inserted
    );
    assert!(registry.revoked.contains_key(&(5, inst_a_id)));
    assert!(registry.denied_targets.contains_key(&(5, last_fill)));
    assert_eq!(registry.snapshot().revocations, before.revocations);
    assert_eq!(
        registry.candidates(&service_a, &lab.members, WALL, 0).len(),
        1
    );

    // A definition revocation also runs in overflow, without closing other services.
    let def_a_id = def_a.id().unwrap();
    let revoke_def = revocation(&lab.owner, 6, def_a_id, 10_000);
    assert_eq!(
        registry.accept(revoke_def, &lab.members, WALL, 0).unwrap(),
        Apply::CapacityDenied
    );
    let next_def = make_definition(
        &lab.owner,
        ns_a,
        9001,
        &[delegate(&lab.a, 8001)],
        2,
        WALL + 60,
    );
    let mut restored = Registry::restore(NET, &lab.members, registry.snapshot(), WALL, 0).unwrap();
    assert!(restored.denied_targets.contains_key(&(6, def_a_id)));
    assert_eq!(
        restored.accept(conflict_a, &lab.members, WALL, 0).unwrap(),
        Apply::Conflict
    );
    // The third proof would displace the revoked definition (largest ObjectID).
    assert_invalid(
        restored.accept(conflict_b, &lab.members, WALL, 0),
        Refusal::Rpc(RpcFailure::RevocationAnchorCapacity),
    );
    assert_invalid(
        restored.accept(next_def, &lab.members, WALL, 0),
        Refusal::Rpc(RpcFailure::RevocationAnchorCapacity),
    );
    assert!(
        restored
            .definition(&service_a, &lab.members, WALL, 0)
            .is_none()
    );
    assert!(
        restored
            .candidates(&service_a, &lab.members, WALL, 0)
            .is_empty()
    );
    assert_eq!(
        restored.candidates(&service_b, &lab.members, WALL, 0).len(),
        1
    );
}
