use super::*;
use crate::{service::bridge::Bridge, test_support::TempDir};
use bee_core::{
    NodeId,
    identity::{Identity, Trust},
    management::{self as gov, Action, Op, OperationClaims, PERMANENT},
    membership::{Ticket, TicketClaims},
    peering::{
        authorization::{PeeringMemberSelector, PeeringRelationId, PeeringRevocation, RevocationPurpose},
        discovery::{DirectoryCandidate, DirectoryRecord},
        privacy_relay::{RendezvousId, RendezvousKey},
    },
    session::Handshake,
};
use std::{
    net::SocketAddr,
    time::{Duration, Instant},
};

const WALL: u64 = crate::peering::test_support::WALL;

fn duplicate_identity(identity: &Identity) -> Identity {
    let mut bytes = Vec::new();
    identity.write_private(&mut bytes).unwrap();
    let mut cursor = bytes.as_slice();
    Identity::read_private(&mut cursor).unwrap()
}

fn tcp_packet(
    source: [u8; 4],
    destination: [u8; 4],
    source_port: u16,
    destination_port: u16,
    flags: u8,
    seq: u32,
    ack: u32,
) -> Vec<u8> {
    let mut packet = vec![0u8; 40];
    packet[0] = 0x45;
    packet[2..4].copy_from_slice(&40u16.to_be_bytes());
    packet[8] = 64;
    packet[9] = 6;
    packet[12..16].copy_from_slice(&source);
    packet[16..20].copy_from_slice(&destination);
    packet[20..22].copy_from_slice(&source_port.to_be_bytes());
    packet[22..24].copy_from_slice(&destination_port.to_be_bytes());
    packet[24..28].copy_from_slice(&seq.to_be_bytes());
    packet[28..32].copy_from_slice(&ack.to_be_bytes());
    packet[32] = 0x50;
    packet[33] = flags;
    packet[34..36].copy_from_slice(&65535u16.to_be_bytes());
    packet
}

fn ticket(issuer: &Identity, network: NetworkId, subject: &Identity) -> Ticket {
    Ticket::sign(
        TicketClaims {
            network,
            subject: subject.public(),
            revision: 1,
            not_before: WALL,
            expires: u64::MAX,
            relay: true,
            data: true,
            revoked: false,
        },
        issuer,
    )
    .unwrap()
}

fn apply_actions(node: &mut Node, root: &Identity, actions: Vec<Action>) {
    let state = std::sync::Arc::make_mut(&mut node.access_gate.management_view.as_mut().unwrap().state);
    for action in actions {
        let op = Op::signed(
            root,
            OperationClaims {
                network: state.network(),
                epoch: state.epoch(),
                author_seq: state.next_root_sequence().unwrap(),
                issued: WALL,
                expires: PERMANENT,
                capability_proof: gov::OpId::NONE,
                parents: Vec::new(),
            },
            action,
        )
        .unwrap();
        let commit = state.prepare(op, root, WALL).unwrap();
        state.accept(commit).unwrap();
    }
}

fn receive(node: &mut Node) -> (SocketAddr, Vec<u8>) {
    let mut buffer = vec![0u8; 4096];
    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        match node.recv_udp_checked(0, &mut buffer) {
            Ok((length, remote)) => return (remote, buffer[..length].to_vec()),
            Err(Error::Io(error)) if error.kind() == std::io::ErrorKind::WouldBlock => {
                assert!(Instant::now() < deadline, "privacy relay UDP receive timed out");
                std::thread::sleep(Duration::from_millis(1));
            }
            Err(error) => panic!("privacy relay UDP receive failed: {error:?}"),
        }
    }
}

fn deliver(node: &mut Node, remote: SocketAddr, bytes: Vec<u8>) {
    deliver_at(node, remote, bytes, WALL);
}

fn deliver_at(node: &mut Node, remote: SocketAddr, bytes: Vec<u8>, wall: u64) {
    let mut bytes = bytes;
    node.datagram_at(0, remote, &mut bytes, wall, 0, true).unwrap();
}

fn ipv4_packet(payload: &[u8]) -> Vec<u8> {
    let total = 20 + payload.len();
    let mut packet = vec![0u8; total];
    packet[0] = 0x45;
    packet[2..4].copy_from_slice(&(total as u16).to_be_bytes());
    packet[8] = 64;
    packet[9] = 17;
    packet[12..16].copy_from_slice(&[10, 1, 0, 1]);
    packet[16..20].copy_from_slice(&[10, 1, 0, 2]);
    packet[20..].copy_from_slice(payload);
    packet
}

fn relay_round(
    from: &mut Node,
    to: &mut Node,
    provider: &mut Node,
    relay_id: RelayId,
    provider_address: SocketAddr,
    circuit: CircuitId,
    payload: &[u8],
) -> Vec<u8> {
    from.privacy_relay_send(relay_id, provider_address, 0, circuit, payload, WALL, 0)
        .unwrap();
    let (remote, data) = receive(provider);
    if payload.len() >= 32 {
        assert!(!data.windows(32).any(|window| window == &payload[..32]));
    }
    deliver(provider, remote, data);
    let (from_provider, forwarded) = receive(to);
    deliver(to, from_provider, forwarded);
    let mut delivered = to.privacy_relay_delivered();
    assert_eq!(delivered.len(), 1);
    delivered.remove(0).2
}

#[test]
fn privacy_relay_udp_handshake_forwarding_and_revocation() {
    let dir = TempDir::new("bee-privacy-relay-wire");
    let root_a = Identity::generate().unwrap();
    let root_b = Identity::generate().unwrap();
    let x_identity = Identity::generate().unwrap();
    let y_identity = Identity::generate().unwrap();
    let b_identity = Identity::generate().unwrap();
    let a_ticket_x = ticket(&root_a, [1; 6], &x_identity);
    let a_ticket_y = ticket(&root_a, [1; 6], &y_identity);
    let b_ticket = ticket(&root_b, [2; 6], &b_identity);
    let mut x = crate::peering::test_support::bind_member(dir.path(), x_identity, &a_ticket_x, root_a.public(), "x");
    let mut y = crate::peering::test_support::bind_member(dir.path(), y_identity, &a_ticket_y, root_a.public(), "y");
    let mut b = crate::peering::test_support::bind_member(dir.path(), b_identity, &b_ticket, root_b.public(), "b");
    let relation = PeeringRelationId::derive([1; 6], &root_a.public(), [2; 6], &root_b.public()).unwrap();
    let relation_action = |remote_network, remote_root| {
        Action::PutPeeringRelation(gov::PeeringRelation {
            remote_network,
            remote_root,
            generation: 1,
            not_before: WALL - 1,
            expires: WALL + 300,
            expected_op: gov::OpId::NONE,
            enabled: true,
        })
    };
    let borrow = |local: NodeId| {
        Action::PutPeeringRelayPolicy(gov::PeeringRelayPolicy {
            relation,
            role: gov::RelayPolicyRole::Borrow,
            version: 1,
            members: PeeringMemberSelector::Fixed(local),
            providers: PeeringMemberSelector::Fixed(b.id()),
            max_circuits: 4,
            max_pending: 2,
            max_queued_bytes: 4096,
            max_bytes_per_sec: 4096,
            valid_until: WALL + 200,
            expected_op: gov::OpId::NONE,
            enabled: true,
        })
    };
    let provider = Action::PutPeeringRelayPolicy(gov::PeeringRelayPolicy {
        relation,
        role: gov::RelayPolicyRole::Provide,
        version: 1,
        members: PeeringMemberSelector::Dynamic {
            group: None,
            include_future: true,
        },
        providers: PeeringMemberSelector::Fixed(b.id()),
        max_circuits: 4,
        max_pending: 2,
        max_queued_bytes: 4096,
        max_bytes_per_sec: 4096,
        valid_until: WALL + 200,
        expected_op: gov::OpId::NONE,
        enabled: true,
    });
    let resources = Action::PutPeeringResources(gov::PeeringResourcesPolicy {
        relation,
        version: 1,
        access_forward: true,
        relay_forward: true,
        max_sessions: 4,
        max_circuits: 4,
        max_pending: 2,
        max_queued_bytes: 4096,
        max_bytes_per_sec: 4096,
        valid_until: WALL + 200,
        expected_op: gov::OpId::NONE,
        enabled: true,
    });
    let member = |node: NodeId| {
        Action::AddMember(gov::AddMember {
            group: None,
            node,
            expires: PERMANENT,
            relay: true,
            data: true,
        })
    };
    let x_id = x.id();
    let y_id = y.id();
    let b_id = b.id();
    x.attach_management_signer(duplicate_identity(&root_a)).unwrap();
    y.attach_management_signer(duplicate_identity(&root_a)).unwrap();
    let pool: [u8; 16] = [1; 16];
    let realm: [u8; 16] = [1; 16];
    let pool_action = Action::SetIpPool(gov::SetIpPool {
        pool: pool.try_into().unwrap(),
        realm: realm.try_into().unwrap(),
        address: [10, 1, 0, 0].into(),
        prefix_len: 24,
        kind: gov::PoolKind::Member,
        lease_secs: 3600,
    });
    let reserve = |node: NodeId, claim: [u8; 32], last: u8| {
        Action::ReserveAddress(gov::ReserveAddress {
            claim: gov::AddressClaimId::new(claim).unwrap(),
            realm: realm.try_into().unwrap(),
            pool: pool.try_into().unwrap(),
            node,
            address: [10, 1, 0, last].into(),
            kind: gov::AddressClaimKind::Static,
            generation: 1,
            valid_until: PERMANENT,
        })
    };
    apply_actions(
        &mut x,
        &root_a,
        vec![
            pool_action.clone(),
            member(x_id),
            member(y_id),
            reserve(x_id, [1; 32], 1),
            reserve(y_id, [2; 32], 2),
            relation_action([2; 6], root_b.public()),
            Action::SetNodeDefault(gov::Effect::Allow),
            borrow(x_id),
            resources.clone(),
        ],
    );
    apply_actions(
        &mut y,
        &root_a,
        vec![
            pool_action,
            member(y_id),
            member(x_id),
            reserve(y_id, [2; 32], 2),
            reserve(x_id, [1; 32], 1),
            relation_action([2; 6], root_b.public()),
            Action::SetNodeDefault(gov::Effect::Allow),
            borrow(y_id),
            resources.clone(),
        ],
    );
    apply_actions(
        &mut b,
        &root_b,
        vec![
            member(b_id),
            relation_action([1; 6], root_a.public()),
            provider,
            resources,
        ],
    );

    let b_address = b.transports.udp_local(0).unwrap();
    let candidate_record = |requester: NodeId| DirectoryRecord {
        relation,
        publisher_network: [2; 6],
        requester,
        requester_identity: bee_core::peering::authorization::PeeringSubject::Member(requester),
        version: 1,
        fields: bee_core::management::DISCOVERY_FIELD_CANDIDATES,
        members: Vec::new(),
        services: Vec::new(),
        candidates: vec![DirectoryCandidate {
            node: b_id,
            endpoint: b_address,
        }],
        not_before: WALL - 1,
        expires: WALL + 100,
        issuer: [0; 32],
        delegation: None,
        signature: [0; 64],
    };
    x.peering.enforcement.relation_wire.index_directory(
        &candidate_record(x_id),
        Some(0),
        Some(0),
        WALL,
        &std::collections::BTreeSet::new(),
    );
    y.peering.enforcement.relation_wire.index_directory(
        &candidate_record(y_id),
        Some(0),
        Some(0),
        WALL,
        &std::collections::BTreeSet::new(),
    );

    let handshake = |node: &mut Node, provider: &mut Node, wall: u64| {
        let relay_id = node
            .privacy_relay_auto_start(relation, wall, 0)
            .unwrap()
            .expect("automatic privacy relay start");
        let (remote, registration) = receive(provider);
        let (_, first_handshake) = receive(provider);
        assert!(!registration.windows(32).any(|window| window == x_id || window == y_id));
        assert!(
            !first_handshake
                .windows(32)
                .any(|window| window == x_id || window == y_id || window == b_id)
        );
        let mut replay = registration.clone();
        deliver_at(provider, remote, registration, wall);
        deliver_at(provider, remote, first_handshake, wall);
        let (from_b, second) = receive(node);
        deliver_at(node, from_b, second, wall);
        let (remote, third) = receive(provider);
        deliver_at(provider, remote, third, wall);
        let mut replay_source = remote;
        replay_source.set_port(remote.port().wrapping_add(1));
        assert!(
            provider
                .datagram_at(0, replay_source, &mut replay, wall, 0, true)
                .is_err()
        );
        relay_id
    };
    let relay_x = handshake(&mut x, &mut b, WALL);
    let relay_y = handshake(&mut y, &mut b, WALL);
    x.peering_prepare_member_credential(relation, None, true, true, WALL)
        .unwrap();
    y.peering_prepare_member_credential(relation, None, true, true, WALL)
        .unwrap();

    let y_service = y.transports.udp_local(0).unwrap();
    let rendezvous_key = [7; 32];
    x.privacy_relay_set_rendezvous_endpoint(relation, y_service, 0, rendezvous_key, WALL)
        .unwrap();
    y.privacy_relay_set_rendezvous_endpoint(relation, y_service, 0, rendezvous_key, WALL)
        .unwrap();

    y.privacy_relay_tick(relation, WALL).unwrap();
    let (remote, request) = receive(&mut y);
    assert!(request.starts_with(b"RVRQ"));
    deliver(&mut y, remote, request);
    let (remote, response) = receive(&mut y);
    assert!(response.starts_with(b"RVRS"));
    deliver(&mut y, remote, response);

    y.privacy_relay_tick(relation, WALL + 45).unwrap();
    let (remote, request) = receive(&mut y);
    assert!(request.starts_with(b"RVRQ"));
    deliver_at(&mut y, remote, request, WALL + 45);
    let (remote, response) = receive(&mut y);
    assert!(response.starts_with(b"RVRS"));
    deliver_at(&mut y, remote, response, WALL + 45);

    assert!(x.privacy_relay_request_member(y_id, WALL).unwrap());
    let (remote, request) = receive(&mut y);
    assert!(request.starts_with(b"RVRQ"));
    deliver(&mut y, remote, request);
    let (from_y, response) = receive(&mut x);
    assert!(response.starts_with(b"RVRS"));
    deliver(&mut x, from_y, response);

    x.privacy_relay_tick(relation, WALL).unwrap();
    let (remote, request) = receive(&mut y);
    assert!(request.starts_with(b"RVRQ"));
    deliver(&mut y, remote, request);
    let (from_y, response) = receive(&mut x);
    assert!(response.starts_with(b"RVRS"));
    deliver(&mut x, from_y, response);

    let (remote, connect) = receive(&mut b);
    assert!(connect.starts_with(b"PRT1"));
    assert!(
        !connect
            .windows(32)
            .any(|window| window == x_id || window == y_id || window == b_id)
    );
    deliver(&mut b, remote, connect);
    let (from_b, ask) = receive(&mut y);
    deliver(&mut y, from_b, ask);
    let (remote, accept) = receive(&mut b);
    deliver(&mut b, remote, accept);
    let (from_b, result) = receive(&mut x);
    deliver(&mut x, from_b, result);
    let (from_b, ready) = receive(&mut y);
    deliver(&mut y, from_b, ready);

    // ConnectResult 触发自动内层成员握手。
    let (remote, first) = receive(&mut b);
    assert!(first.starts_with(b"PRT1"));
    deliver(&mut b, remote, first);
    let (from_b, first) = receive(&mut y);
    deliver(&mut y, from_b, first);
    let (remote, second) = receive(&mut b);
    deliver(&mut b, remote, second);
    let (from_b, second) = receive(&mut x);
    deliver(&mut x, from_b, second);
    let (remote, third) = receive(&mut b);
    deliver(&mut b, remote, third);
    let (from_b, third) = receive(&mut y);
    deliver(&mut y, from_b, third);
    assert!(x.privacy_relay_member_ready(y_id, WALL));
    assert!(y.privacy_relay_member_ready(x_id, WALL));
    let x_public = x.identity.public();
    let y_public = y.identity.public();
    assert!(!b.peering.enforcement.privacy.forwarded_plaintexts.is_empty());
    for (_, payload) in &b.peering.enforcement.privacy.forwarded_plaintexts {
        assert!(!payload.windows(32).any(|window| {
            window == x_id.as_slice()
                || window == y_id.as_slice()
                || window == x_public.as_slice()
                || window == y_public.as_slice()
        }));
    }

    let x_circuit = x
        .privacy_relay_channel(relay_x, b_address, 0, relay_y)
        .expect("x channel");
    let y_circuit = y
        .privacy_relay_channel(relay_y, b_address, 0, relay_x)
        .expect("y channel");

    let mut member_trust = Trust::new([1; 6]);
    member_trust.add(x.identity.public(), true, true);
    member_trust.add(y.identity.public(), true, true);
    let mut initiator = Handshake::new(&x.identity, &member_trust, y_id, true, [9; 16], WALL).unwrap();
    let mut responder = Handshake::new(&y.identity, &member_trust, x_id, false, [9; 16], WALL).unwrap();
    let handshake_first = initiator.write().unwrap();
    let first = relay_round(&mut x, &mut y, &mut b, relay_x, b_address, x_circuit, &handshake_first);
    responder.read(&first, &member_trust, WALL).unwrap();
    let second = responder.write().unwrap();
    let second = relay_round(&mut y, &mut x, &mut b, relay_y, b_address, y_circuit, &second);
    initiator.read(&second, &member_trust, WALL).unwrap();
    let third = initiator.write().unwrap();
    let third = relay_round(&mut x, &mut y, &mut b, relay_x, b_address, x_circuit, &third);
    responder.read(&third, &member_trust, WALL).unwrap();
    let sender_session = initiator.finish(0).unwrap();
    let mut receiver_session = responder.finish(0).unwrap();
    let payload: Vec<u8> = (0..256).map(|value| (value as u8).wrapping_mul(37)).collect();
    let inner_ciphertext = sender_session.encrypt(&ipv4_packet(&payload), 1, 64, 0).unwrap();
    let received = relay_round(&mut x, &mut y, &mut b, relay_x, b_address, x_circuit, &inner_ciphertext);
    assert_eq!(receiver_session.decrypt(&received).unwrap(), ipv4_packet(&payload));
    assert!(b.privacy_relay_delivered().is_empty());
    let relay_x_record = b
        .peering
        .enforcement
        .privacy
        .providers
        .get(&relay_x)
        .expect("provider session");
    assert!(!relay_x_record.transport.binding().is_empty());
    assert!(b.peering.enforcement.privacy.providers.contains_key(&relay_y));
    assert!(
        !b.peering
            .enforcement
            .privacy
            .providers
            .contains_key(&RelayId::from_bytes(x_id[..16].try_into().unwrap()).unwrap_or(relay_x))
    );
    let key = RendezvousKey::generate().unwrap();
    let index = RendezvousId::random().unwrap();
    let location = b"y-relay-location".to_vec();
    let sealed = key.seal(relation, index, WALL + 50, &location).unwrap();
    y.privacy_relay_rendezvous_insert(relation, sealed.clone(), WALL)
        .unwrap();
    let stored = y
        .privacy_relay_rendezvous_lookup(relation, index, WALL + 1)
        .expect("stored rendezvous");
    assert_eq!(stored, sealed);
    assert!(
        !stored
            .ciphertext
            .windows(location.len())
            .any(|window| window == location)
    );
    assert_eq!(key.open(relation, &stored, WALL + 1).unwrap(), location);
    assert!(x.privacy_relay_rendezvous_lookup(relation, index, WALL + 1).is_none());
    assert!(y.privacy_relay_rendezvous_remove(relation, index));
    assert!(y.privacy_relay_rendezvous_lookup(relation, index, WALL + 1).is_none());
    let _ = third;

    let status = x.peering_relation_status(WALL, 0);
    let relation_status = status
        .iter()
        .find(|entry| {
            entry.relation
                == relation
                    .bytes()
                    .iter()
                    .map(|byte| format!("{byte:02x}"))
                    .collect::<String>()
        })
        .expect("relation status");
    let provider_status = serde_json::to_string(&b.peering_relation_status(WALL, 0)).unwrap();
    assert!(!provider_status.contains(&crate::management_rpc::hex(&x_id)));
    assert!(!provider_status.contains(&crate::management_rpc::hex(&y_id)));
    assert!(relation_status.member_sessions >= 1);
    assert!(relation_status.privacy_member_sessions >= 1);
    assert!(relation_status.local_member_credential);
    assert!(!relation_status.missing.iter().any(|reason| {
        matches!(
            reason.as_str(),
            "member_session" | "privacy_relay_credential" | "relay_registration"
        )
    }));

    let (x_device, x_tun) = bee_platform::tun::Tun::test_pair().unwrap();
    let (y_device, y_tun) = bee_platform::tun::Tun::test_pair().unwrap();
    x_tun.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    y_tun.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    let mut x_bridge = Bridge::host(
        x_device,
        bee_platform::routes::Routes::new(std::process::id(), 1, "test").unwrap(),
    );
    let mut y_bridge = Bridge::host(
        y_device,
        bee_platform::routes::Routes::new(std::process::id(), 2, "test").unwrap(),
    );
    let syn = tcp_packet([10, 1, 0, 1], [10, 1, 0, 2], 30000, 8443, 0x02, 10, 0);
    assert!(x.peering_relation_route(syn_destination(&syn), WALL).is_none());
    assert_eq!(x.privacy_relay_member_route(syn_destination(&syn), WALL), Some(y_id));
    x_bridge.test_privacy_relay_send(&mut x, &syn, (WALL, 0)).unwrap();
    let (remote, frame) = receive(&mut b);
    assert!(frame.starts_with(b"PRT1"));
    assert!(!frame.windows(16).any(|window| window == &syn[..16]));
    deliver(&mut b, remote, frame);
    let (from_b, frame) = receive(&mut y);
    deliver(&mut y, from_b, frame);
    y_bridge.test_privacy_relay_receive(&mut y, (WALL, 0)).unwrap();
    let mut packet_buf = [0u8; 1500];
    let length = y_tun.recv(&mut packet_buf).unwrap();
    assert_eq!(&packet_buf[..length], syn.as_slice());
    let b_status = b.peering_relation_status(WALL, 0);
    let b_relation = b_status
        .iter()
        .find(|entry| {
            entry.relation
                == relation
                    .bytes()
                    .iter()
                    .map(|byte| format!("{byte:02x}"))
                    .collect::<String>()
        })
        .expect("provider relation status");
    assert!(b_relation.forwarded_frames >= 1);
    assert!(b_relation.forwarded_bytes >= syn.len() as u64);
    let syn_ack = tcp_packet([10, 1, 0, 2], [10, 1, 0, 1], 8443, 30000, 0x12, 50, 11);
    y_bridge.test_privacy_relay_send(&mut y, &syn_ack, (WALL, 0)).unwrap();
    let (remote, frame) = receive(&mut b);
    deliver(&mut b, remote, frame);
    let (from_b, frame) = receive(&mut x);
    deliver(&mut x, from_b, frame);
    x_bridge.test_privacy_relay_receive(&mut x, (WALL, 0)).unwrap();
    let length = x_tun.recv(&mut packet_buf).unwrap();
    assert_eq!(&packet_buf[..length], syn_ack.as_slice());

    let access_revocation = PeeringRevocation::unsigned(relation, [1; 6], RevocationPurpose::Access, 2, 1)
        .unwrap()
        .sign(&root_a)
        .unwrap();
    assert!(
        b.install_peering_revocation(&access_revocation.encode(), root_a.public(), [1; 6], relation)
            .unwrap()
    );
    assert!(!b.peering.enforcement.privacy.providers.is_empty());
    assert!(!b.peering.enforcement.privacy.endpoints.is_empty());

    let local_access_revocation = PeeringRevocation::unsigned(relation, [1; 6], RevocationPurpose::Access, 2, 1)
        .unwrap()
        .sign(&root_a)
        .unwrap();
    x.install_peering_revocation(&local_access_revocation.encode(), root_a.public(), [1; 6], relation)
        .unwrap();
    y.install_peering_revocation(&local_access_revocation.encode(), root_a.public(), [1; 6], relation)
        .unwrap();
    // 撤销访问用途只停止跨网业务，独立的同网隐私中继路径继续可用。
    let after_revoke = tcp_packet([10, 1, 0, 1], [10, 1, 0, 2], 30001, 8443, 0x02, 10, 0);
    x_bridge
        .test_privacy_relay_send(&mut x, &after_revoke, (WALL, 0))
        .unwrap();
    let (remote, frame) = receive(&mut b);
    assert!(frame.starts_with(b"PRT1"));
    deliver(&mut b, remote, frame);
    let (from_b, frame) = receive(&mut y);
    deliver(&mut y, from_b, frame);
    y_bridge.test_privacy_relay_receive(&mut y, (WALL, 0)).unwrap();
    let length = y_tun.recv(&mut packet_buf).unwrap();
    assert_eq!(&packet_buf[..length], after_revoke.as_slice());

    let rotated_relay = handshake(&mut x, &mut b, WALL + 95);
    assert_ne!(rotated_relay, relay_x);
    assert!(x.peering.enforcement.privacy.holder_expiry(relation, WALL + 95) > Some(WALL + 125));
    assert!(x.privacy_relay_auto_start(relation, WALL + 95, 0).unwrap().is_none());
    assert!(matches!(
        x.privacy_relay_issue_and_start(relation, b_id, 0, b_address, WALL + 95, 0),
        Err(Error::Rpc(RpcFailure::RateLimited))
    ));

    x.privacy_relay_close(relay_x, b_address, 0, x_circuit, WALL, 0)
        .unwrap();
    let (remote, close) = receive(&mut b);
    deliver(&mut b, remote, close);
    let (from_b, close_peer) = receive(&mut y);
    deliver(&mut y, from_b, close_peer);
    assert!(y.privacy_relay_channel(relay_y, b_address, 0, relay_x).is_none());
    assert!(
        x.privacy_relay_send(relay_x, b_address, 0, x_circuit, &payload, WALL, 0)
            .is_err()
    );

    let revocation = PeeringRevocation::unsigned(relation, [1; 6], RevocationPurpose::Relay, 1, 1)
        .unwrap()
        .sign(&root_a)
        .unwrap();
    assert!(
        b.install_peering_revocation(&revocation.encode(), root_a.public(), [1; 6], relation)
            .unwrap()
    );
    assert!(b.peering.enforcement.privacy.providers.is_empty());
    assert!(b.privacy_relay_delivered().is_empty());
    x.install_peering_revocation(&revocation.encode(), root_a.public(), [1; 6], relation)
        .unwrap();
    y.install_peering_revocation(&revocation.encode(), root_a.public(), [1; 6], relation)
        .unwrap();
    let blocked = tcp_packet([10, 1, 0, 1], [10, 1, 0, 2], 30002, 8443, 0x02, 10, 0);
    assert!(x_bridge.test_privacy_relay_send(&mut x, &blocked, (WALL, 0)).is_err());
    // 关系级字节额度不随 RelayID/通道轮换重置，新时间窗才重新计数。
    b.privacy_relay_charge_relation(relation, 4096, WALL + 150).unwrap();
    assert!(matches!(
        b.privacy_relay_charge_relation(relation, 1, WALL + 150),
        Err(Error::Rpc(RpcFailure::RateLimited))
    ));
    b.privacy_relay_charge_relation(relation, 4096, WALL + 151).unwrap();
}

fn syn_destination(packet: &[u8]) -> std::net::IpAddr {
    std::net::IpAddr::V4(std::net::Ipv4Addr::new(packet[16], packet[17], packet[18], packet[19]))
}
