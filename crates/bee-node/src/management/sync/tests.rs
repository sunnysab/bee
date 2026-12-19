//! Bounded anti-entropy cases; in memory only, with an explicit clock and no sockets.

use super::*;
use bee_core::identity::Identity;
use bee_core::management::{
    Action, AddMember, DiagnosticKind, Effect, OperationClaims, PERMANENT, PacketAddrMatch,
    PacketFilterRule, PacketProto,
};

const NET: NetworkId = [0x7a; 6];
const EPOCH: u64 = 1;
const NOW: u64 = 1_800_000_000;
const PEER_A: NodeId = [0x31; 32];
const PEER_B: NodeId = [0x32; 32];

fn claims(seq: u64) -> OperationClaims {
    OperationClaims {
        network: NET,
        epoch: EPOCH,
        author_seq: seq,
        issued: NOW,
        expires: PERMANENT,
        capability_proof: bee_core::management::OpId::NONE,
        parents: Vec::new(),
    }
}

fn add_member(node: NodeId) -> Action {
    Action::AddMember(AddMember {
        group: None,
        node,
        expires: PERMANENT,
        relay: true,
        data: true,
    })
}

fn history(root: &Identity, count: u64) -> (State, Vec<Commit>) {
    let mut state = State::new(NET, root.public(), EPOCH).unwrap();
    let mut commits = Vec::new();
    for seq in 1..=count {
        let mut node = [0; 32];
        node[..8].copy_from_slice(&seq.to_be_bytes());
        let op = Op::signed(root, claims(seq), add_member(node)).unwrap();
        let commit = state.prepare(op, root, NOW).unwrap();
        state.accept(commit.clone()).unwrap();
        commits.push(commit);
    }
    (state, commits)
}

fn packet(message: Message) -> Vec<u8> {
    Packet {
        network: NET,
        epoch: EPOCH,
        round: 1,
        message,
    }
    .encode()
    .unwrap()
}

fn snapshot_bytes(root: &Identity, count: u64) -> Vec<u8> {
    let (mut state, _) = history(root, count);
    state.compact(root).unwrap()
}

/// One manifest plus one request round; every case here fits in a single chunk.
fn receive_snapshot(
    sync: &mut Sync,
    state: &State,
    peer: NodeId,
    id: [u8; 32],
    snapshot: &[u8],
    now: u64,
) -> Result<Option<State>> {
    let manifest = packet(Message::SnapshotManifest {
        id,
        length: snapshot.len() as u32,
    });
    let effects = sync.receive(peer, &manifest, state, NOW, now, true)?;
    let mut candidate = None;
    for (_, bytes) in effects.outbound {
        let Packet { message, .. } = Packet::decode(&bytes)?;
        let Message::SnapshotFetch { id, index } = message else {
            return Err(Error::Invalid("MANAGEMENT_UNEXPECTED_TEST_PACKET"));
        };
        let start = index as usize * MAX_CHUNK;
        let end = (start + MAX_CHUNK).min(snapshot.len());
        let chunk = packet(Message::SnapshotChunk {
            id,
            index,
            bytes: snapshot[start..end].to_vec(),
        });
        candidate = candidate.or(sync.receive(peer, &chunk, state, NOW, now, true)?.candidate);
    }
    Ok(candidate)
}

#[test]
fn packet_rule_survives_record_and_snapshot_sync() {
    let root = Identity::generate().unwrap();
    let mut source = State::new(NET, root.public(), EPOCH).unwrap();
    let rule = PacketFilterRule {
        rule: [4; 16].try_into().unwrap(),
        priority: 2,
        src: PacketAddrMatch::Any,
        dst: PacketAddrMatch::Any,
        proto: PacketProto::Udp,
        src_port_start: 0,
        src_port_end: 0,
        dst_port_start: 53,
        dst_port_end: 53,
        effect: Effect::Deny,
        valid_until: PERMANENT,
    };
    let op = Op::signed(&root, claims(1), Action::PutPacketAclRule(rule.clone())).unwrap();
    let commit = source.prepare(op, &root, NOW).unwrap();
    source.accept(commit.clone()).unwrap();
    let empty = State::new(NET, root.public(), EPOCH).unwrap();
    let mut sync = Sync::new(NET, EPOCH).unwrap();
    let received = sync
        .receive(
            PEER_A,
            &packet(Message::Record(commit)),
            &empty,
            NOW,
            0,
            true,
        )
        .unwrap()
        .candidate
        .unwrap();
    assert_eq!(received.packet_rule(&rule.rule).unwrap().0, rule);
    let snapshot = source.compact(&root).unwrap();
    let mut sync = Sync::new(NET, EPOCH).unwrap();
    let received = receive_snapshot(
        &mut sync,
        &empty,
        PEER_A,
        snapshot_id(&snapshot),
        &snapshot,
        NOW,
    )
    .unwrap()
    .unwrap();
    assert_eq!(received.packet_rule(&rule.rule).unwrap().0, rule);
    assert_eq!(received.digest().unwrap(), source.digest().unwrap());
}

#[test]
fn verified_root_conflicts_and_author_isolation_reach_the_durable_candidate() {
    let root = Identity::generate().unwrap();
    let (state, _) = history(&root, 1);
    let mut checkpoint = state.signed_checkpoint(&root).unwrap();
    checkpoint[54] ^= 1;
    let end = checkpoint.len() - 64;
    let mut input = b"mesh-config-checkpoint-v1\0".to_vec();
    input.extend(&checkpoint[..end]);
    checkpoint[end..].copy_from_slice(&root.sign(&input));
    let mut sync = Sync::new(NET, EPOCH).unwrap();
    let effects = sync
        .receive(
            PEER_A,
            &packet(Message::Checkpoint(checkpoint)),
            &state,
            NOW,
            0,
            true,
        )
        .unwrap();
    assert!(effects.candidate.unwrap().is_unavailable());

    let conflicting = Op::signed(&root, claims(1), add_member([55; 32])).unwrap();
    let commit = Commit::signed(&root, conflicting, 2, state.head().1, NOW).unwrap();
    let mut sync = Sync::new(NET, EPOCH).unwrap();
    let effects = sync
        .receive(
            PEER_A,
            &packet(Message::Record(commit)),
            &state,
            NOW,
            0,
            true,
        )
        .unwrap();
    let candidate = effects
        .candidate
        .expect("isolation must not be lost on an unchanged head");
    assert_eq!(candidate.head(), state.head());
    assert_eq!(
        candidate.diagnostics().last().unwrap().kind,
        DiagnosticKind::AuthorEquivocation
    );
    let image = candidate.encode_store().unwrap();
    let restored = State::decode_store(&image, NET, root.public(), EPOCH).unwrap();
    let next = Op::signed(&root, claims(2), add_member([56; 32])).unwrap();
    assert!(matches!(
        restored.prepare(next, &root, NOW),
        Err(Error::Governance(
            bee_core::management::GovernanceError::AuthorIsolated
        ))
    ));
}

#[test]
fn a_stalled_snapshot_releases_its_slot_for_another_peer() {
    let root = Identity::generate().unwrap();
    let state = State::new(NET, root.public(), EPOCH).unwrap();
    let snapshot = snapshot_bytes(&root, 1);
    let message = packet(Message::SnapshotManifest {
        id: snapshot_id(&snapshot),
        length: snapshot.len() as u32,
    });
    let mut sync = Sync::new(NET, EPOCH).unwrap();
    sync.receive(PEER_A, &message, &state, NOW, 0, true)
        .unwrap();
    assert!(sync.transfer.is_some());
    sync.tick(&[], &state, 10_001, true).unwrap();
    assert!(sync.transfer.is_none());
    let effects = sync
        .receive(PEER_B, &message, &state, NOW, 10_002, true)
        .unwrap();
    assert!(!effects.outbound.is_empty());
    assert!(effects.outbound.iter().all(|(peer, _)| *peer == PEER_B));
}

#[test]
fn packet_roundtrips_and_rejects_bad_lengths() {
    let root = Identity::generate().unwrap();
    let (_, commits) = history(&root, 1);
    let id = commits[0].id().unwrap();
    let op = Op::signed(&root, claims(9), add_member([0x42; 32])).unwrap();
    let messages = vec![
        Message::Hello {
            base: (0, bee_core::management::CommitId::EMPTY),
            head: (1, id),
            digest: [1; 32],
        },
        Message::Diff {
            base: (0, bee_core::management::CommitId::EMPTY),
            head: (1, id),
            start: 1,
            count: 8,
        },
        Message::Fetch { start: 1, count: 8 },
        Message::Record(commits[0].clone()),
        Message::Ack { head: (1, id) },
        Message::Checkpoint(vec![1; 156]),
        Message::AddressClaim(vec![2; CLAIM_LEN]),
        Message::Proposal(op),
        Message::SnapshotManifest {
            id: [3; 32],
            length: MAX_SNAPSHOT as u32,
        },
        Message::SnapshotFetch {
            id: [3; 32],
            index: 1,
        },
        Message::SnapshotChunk {
            id: [3; 32],
            index: 1,
            bytes: vec![4; MAX_CHUNK],
        },
    ];
    for message in messages {
        let bytes = packet(message.clone());
        assert_eq!(Packet::decode(&bytes).unwrap().message, message);
    }
    assert!(Message::Fetch { start: 1, count: 9 }.encode().is_err());
    assert!(Message::Fetch { start: 0, count: 1 }.encode().is_err());
    assert!(Message::Checkpoint(vec![0; 155]).encode().is_err());
    assert!(
        Message::SnapshotChunk {
            id: [0; 32],
            index: 0,
            bytes: vec![0; MAX_CHUNK + 1],
        }
        .encode()
        .is_err()
    );
    assert!(
        Message::SnapshotManifest {
            id: [0; 32],
            length: 1,
        }
        .encode()
        .is_err()
    );
    let mut truncated = packet(Message::Ack {
        head: (0, bee_core::management::CommitId::EMPTY),
    });
    truncated.pop();
    assert!(Packet::decode(&truncated).is_err());
    let mut trailing = packet(Message::Ack {
        head: (0, bee_core::management::CommitId::EMPTY),
    });
    trailing.push(0);
    assert!(Packet::decode(&trailing).is_err());
    let mut unknown = packet(Message::Ack {
        head: (0, bee_core::management::CommitId::EMPTY),
    });
    unknown[0] = 12;
    assert!(Packet::decode(&unknown).is_err());
    let mut zero_network = packet(Message::Ack {
        head: (0, bee_core::management::CommitId::EMPTY),
    });
    zero_network[3..9].fill(0);
    assert!(Packet::decode(&zero_network).is_err());
    let mut oversize = packet(Message::Fetch { start: 1, count: 1 });
    oversize.resize(986, 0);
    assert!(Packet::decode(&oversize).is_err());
}

#[test]
fn out_of_order_records_fill_gaps_and_duplicates_are_idempotent() {
    let root = Identity::generate().unwrap();
    let (_, commits) = history(&root, 4);
    let mut state = State::new(NET, root.public(), EPOCH).unwrap();
    let mut sync = Sync::new(NET, EPOCH).unwrap();
    for index in [1usize, 2, 3] {
        let record = packet(Message::Record(commits[index].clone()));
        let effects = sync
            .receive(PEER_A, &record, &state, NOW, NOW, true)
            .unwrap();
        assert!(effects.candidate.is_none());
    }
    assert_eq!(sync.resources(), (3, 0));
    let first = packet(Message::Record(commits[0].clone()));
    let effects = sync
        .receive(PEER_A, &first, &state, NOW, NOW, true)
        .unwrap();
    let candidate = effects.candidate.expect("contiguous tail advances");
    assert_eq!(candidate.head().0, 4);
    state = candidate;
    let duplicate = packet(Message::Record(commits[1].clone()));
    let effects = sync
        .receive(PEER_A, &duplicate, &state, NOW, NOW, true)
        .unwrap();
    assert!(effects.candidate.is_none());
    assert_eq!(state.head().0, 4);
}

#[test]
fn fake_progress_only_triggers_a_bounded_fetch() {
    let root = Identity::generate().unwrap();
    let (state, _) = history(&root, 1);
    let mut sync = Sync::new(NET, EPOCH).unwrap();
    let hello = packet(Message::Hello {
        base: (0, bee_core::management::CommitId::EMPTY),
        head: (100, bee_core::management::CommitId::from_bytes([9; 32])),
        digest: [7; 32],
    });
    let effects = sync
        .receive(PEER_A, &hello, &state, NOW, NOW, true)
        .unwrap();
    assert!(effects.candidate.is_none());
    assert_eq!(effects.outbound.len(), 1);
    let Packet {
        message: Message::Fetch { start, count },
        ..
    } = Packet::decode(&effects.outbound[0].1).unwrap()
    else {
        panic!("expected a bounded fetch");
    };
    assert_eq!((start, count), (2, 8));
    let ack = packet(Message::Ack {
        head: (100, bee_core::management::CommitId::from_bytes([9; 32])),
    });
    let effects = sync.receive(PEER_A, &ack, &state, NOW, NOW, true).unwrap();
    assert!(effects.candidate.is_none());
    assert_eq!(effects.outbound.len(), 1);
    assert_eq!(state.head().0, 1);
    // A Peer cannot ask for more than the frozen count gate.
    let mut fetch = packet(Message::Fetch { start: 1, count: 1 });
    *fetch.last_mut().unwrap() = 9;
    assert!(Packet::decode(&fetch).is_err());
}

#[test]
fn pending_store_duplicate_is_retired_against_the_durable_head() {
    let root = Identity::generate().unwrap();
    let (_, commits) = history(&root, 1);
    let state = State::new(NET, root.public(), EPOCH).unwrap();
    let mut sync = Sync::new(NET, EPOCH).unwrap();
    let record = packet(Message::Record(commits[0].clone()));
    let published = sync
        .receive(PEER_A, &record, &state, NOW, 0, true)
        .unwrap()
        .candidate
        .unwrap();
    sync.receive(PEER_B, &record, &state, NOW, 1, false)
        .unwrap();
    assert_eq!(sync.resources().0, 1);
    let effects = sync.tick(&[], &published, 2, true).unwrap();
    assert!(effects.candidate.is_none());
    assert_eq!(sync.resources(), (0, 0));
}

#[test]
fn pending_store_conflicting_seal_is_not_lost_after_publish() {
    let root = Identity::generate().unwrap();
    let (_, commits) = history(&root, 1);
    let state = State::new(NET, root.public(), EPOCH).unwrap();
    let mut sync = Sync::new(NET, EPOCH).unwrap();
    let published = sync
        .receive(
            PEER_A,
            &packet(Message::Record(commits[0].clone())),
            &state,
            NOW,
            0,
            true,
        )
        .unwrap()
        .candidate
        .unwrap();
    let alternate = Op::signed(&root, claims(1), add_member([0xfe; 32])).unwrap();
    let fork = state.prepare(alternate, &root, NOW).unwrap();
    sync.receive(
        PEER_B,
        &packet(Message::Record(fork)),
        &state,
        NOW,
        1,
        false,
    )
    .unwrap();
    // Busy storage must not expire a verified seal before the durable head can classify it.
    sync.tick(&[], &state, 60_001, false).unwrap();
    assert_eq!(sync.resources().0, 1);
    let effects = sync.tick(&[], &published, 60_002, true).unwrap();
    assert!(
        effects
            .candidate
            .expect("buffered root fork must fail closed")
            .is_unavailable()
    );
    assert_eq!(sync.resources(), (0, 0));
}

#[test]
fn busy_host_buffers_without_publishing() {
    let root = Identity::generate().unwrap();
    let (_, commits) = history(&root, 40);
    let mut state = State::new(NET, root.public(), EPOCH).unwrap();
    let mut sync = Sync::new(NET, EPOCH).unwrap();
    for commit in commits.iter().take(3) {
        let record = packet(Message::Record(commit.clone()));
        let effects = sync
            .receive(PEER_A, &record, &state, NOW, NOW, false)
            .unwrap();
        assert!(effects.candidate.is_none());
        assert!(effects.outbound.is_empty());
    }
    assert_eq!(sync.resources().0, 3);
    assert!(
        sync.tick(&[], &state, NOW, false)
            .unwrap()
            .outbound
            .is_empty()
    );
    let effects = sync.tick(&[PEER_A], &state, NOW, true).unwrap();
    assert_eq!(effects.outbound.len(), 1);
    assert_eq!(effects.outbound[0].0, PEER_A);
    assert!(
        matches!(Packet::decode(&effects.outbound[0].1).unwrap().message, Message::Hello { head, .. } if head == state.head())
    );
    let candidate = effects.candidate.expect("tick drains the contiguous tail");
    assert_eq!(candidate.head().0, 3);
    state = candidate;
    // Independent records from one Peer stay inside the per-Peer waiting bound.
    for commit in commits.iter().skip(5).take(30) {
        let record = packet(Message::Record(commit.clone()));
        sync.receive(PEER_A, &record, &state, NOW, NOW, false)
            .unwrap();
    }
    let (records, bytes) = sync.resources();
    assert_eq!(records, MAX_PER_PEER);
    assert!(bytes <= MAX_WAITING_BYTES);
}

#[test]
fn signed_snapshot_completes_and_rejects_tampering_and_old_floors() {
    let root = Identity::generate().unwrap();
    let current = snapshot_bytes(&root, 3);
    let mut state = State::new(NET, root.public(), EPOCH).unwrap();
    let mut sync = Sync::new(NET, EPOCH).unwrap();
    let candidate = receive_snapshot(
        &mut sync,
        &state,
        PEER_A,
        snapshot_id(&current),
        &current,
        NOW,
    )
    .unwrap()
    .expect("a complete signed snapshot installs");
    assert_eq!(candidate.head().0, 3);
    state = candidate;

    // A byte flip breaks the advertised id, so the transfer is dropped, not authorized.
    let mut tampered = current.clone();
    let last = tampered.len() - 1;
    tampered[last] ^= 0x80;
    let mut sync = Sync::new(NET, EPOCH).unwrap();
    assert!(
        receive_snapshot(
            &mut sync,
            &state,
            PEER_A,
            snapshot_id(&current),
            &tampered,
            NOW
        )
        .unwrap()
        .is_none()
    );
    assert_eq!(sync.resources().1, 0);

    // A self-consistent id over unsigned bytes still fails the root signature.
    let mut forged = current.clone();
    forged[100] ^= 1;
    let mut sync = Sync::new(NET, EPOCH).unwrap();
    assert!(
        receive_snapshot(
            &mut sync,
            &state,
            PEER_A,
            snapshot_id(&forged),
            &forged,
            NOW
        )
        .unwrap()
        .is_none()
    );

    // A valid but older snapshot may never erase the local floor.
    let older = snapshot_bytes(&root, 1);
    let mut sync = Sync::new(NET, EPOCH).unwrap();
    assert!(
        receive_snapshot(&mut sync, &state, PEER_A, snapshot_id(&older), &older, NOW)
            .unwrap()
            .is_none()
    );
}

#[test]
fn relayed_seals_verify_and_a_digest_claim_never_disables() {
    let root = Identity::generate().unwrap();
    let (_, commits) = history(&root, 1);
    let mut state = State::new(NET, root.public(), EPOCH).unwrap();
    let mut sync = Sync::new(NET, EPOCH).unwrap();
    let record = packet(Message::Record(commits[0].clone()));
    let first = sync
        .receive(PEER_A, &record, &state, NOW, NOW, true)
        .unwrap()
        .candidate
        .expect("a directly received seal");
    assert_eq!(first.head().1, commits[0].id().unwrap());
    state = first;
    // The same inner seal only changed its outer sender.
    let relayed = sync
        .receive(PEER_B, &record, &state, NOW, NOW, true)
        .unwrap();
    assert!(relayed.candidate.is_none());

    let hello = packet(Message::Hello {
        base: state.base(),
        head: state.head(),
        digest: [0xee; 32],
    });
    let effects = sync
        .receive(PEER_B, &hello, &state, NOW, NOW, true)
        .unwrap();
    assert!(effects.candidate.is_none());
    assert!(!state.is_unavailable());

    let checkpoint = state.signed_checkpoint(&root).unwrap();
    let effects = sync
        .receive(
            PEER_B,
            &packet(Message::Checkpoint(checkpoint)),
            &state,
            NOW,
            NOW,
            true,
        )
        .unwrap();
    assert!(effects.candidate.is_none());

    // IPAM is not enabled in this test, so a claim is refused instead of faked.
    let claim = packet(Message::AddressClaim(vec![3; CLAIM_LEN]));
    assert!(matches!(
        sync.receive(PEER_B, &claim, &state, NOW, NOW, true),
        Err(Error::Invalid("IPAM_NOT_ENABLED"))
    ));
}
