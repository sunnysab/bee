use super::*;
use crate::experiment::{WALL, pump, setup_hop};
use crate::{Bucket, Node, UDP_MAX};
use bee_core::SessionError;
use bee_core::path_policy::Effective;

fn receive(node: &Node, step: u8) -> (SocketAddr, Vec<u8>, Envelope) {
    let mut buffer = [0; UDP_MAX];
    while let Ok((length, source)) = node.transports.sockets[0].recv_from(&mut buffer) {
        let envelope = Envelope::decode(&buffer[..length], &node.trust, WALL).unwrap();
        if matches!(&envelope.payload, Payload::Signal { step: actual, .. } if *actual == step)
            || (step == 4 && matches!(&envelope.payload, Payload::SessionReady { .. }))
        {
            return (source, buffer[..length].to_vec(), envelope);
        }
    }
    panic!("missing handshake step {step}");
}

fn accept(node: &mut Node, envelope: &Envelope) -> std::result::Result<Accepted, Failure> {
    node.session_engine.accept_signal(SignalInput {
        envelope,
        identity: &node.identity,
        trust: &node.trust,
        address: None,
        udp_generation: None,
        wall: WALL,
        now: 0,
        limits: &node.limits,
    })
}

fn prepare(node: &mut Node, envelope: &Envelope) -> Prepared {
    let accepted = accept(node, envelope).unwrap_or_else(|_| panic!("accepting valid Noise"));
    node.session_engine
        .prepare_signal(accepted)
        .unwrap_or_else(|_| panic!("preparing accepted Noise"))
}

fn same_reply(left: &Prepared, right: &Prepared) {
    match (left.reply(), right.reply()) {
        (Some(Payload::Signal { noise: left, .. }), Some(Payload::Signal { noise: right, .. })) => {
            assert_eq!(left, right)
        }
        (
            Some(Payload::SessionReady {
                epoch: left_epoch,
                hash: left_hash,
                ..
            }),
            Some(Payload::SessionReady {
                epoch: right_epoch,
                hash: right_hash,
                ..
            }),
        ) => {
            assert_eq!(left_epoch, right_epoch);
            assert_eq!(left_hash, right_hash);
        }
        _ => panic!("retry changed reply type"),
    }
}

#[test]
fn session_signal1_signing_transmit_and_outer_cleanup_failures_are_distinct() {
    for fault in 0..3 {
        let mut nodes = setup_hop(2, &[(0, 1)], false).unwrap();
        let [a, b] = nodes.as_mut_slice() else {
            unreachable!()
        };
        let id = a.begin_session(b.id(), WALL, 0).unwrap();
        let (source, mut bytes, first) = receive(b, 1);
        let pending = b.pending.len();
        if fault == 2 {
            b.output = Bucket::new(0, 0);
            assert!(matches!(
                b.datagram(source, &mut bytes, WALL, 0, true),
                Err(Error::Transport(bee_core::TransportError::OutputLimited))
            ));
            assert!(!b.session_engine.handshakes.contains_key(&id));
        } else {
            let prepared = prepare(b, &first);
            // Cancellation preserves accepted input, including the cached SIGNAL2 bytes.
            let again = prepare(b, &first);
            same_reply(&prepared, &again);
            drop(again);
            let (error, delivery) = if fault == 0 {
                b.signer = bee_core::control::ControlSender::with_sequence_range(1..2).unwrap();
                b.signer
                    .encode(
                        &b.identity,
                        b.trust.network,
                        a.id(),
                        &Payload::Ack { id, stage: 0 },
                        WALL,
                    )
                    .unwrap();
                let error = b
                    .sign_packet(a.id(), a.id(), prepared.reply().unwrap(), WALL, 0, None)
                    .err()
                    .expect("signing capacity failure");
                (error, None)
            } else {
                let packet = b
                    .sign_packet(a.id(), a.id(), prepared.reply().unwrap(), WALL, 0, None)
                    .unwrap();
                b.output = Bucket::new(0, 0);
                let error = b.transmit(&packet, 0).unwrap_err();
                (error, Some(packet.bytes[9..25].try_into().unwrap()))
            };
            let failure = b.session_engine.send_failed(prepared, error, delivery);
            match &failure {
                Failure::Send {
                    error: Error::Store(bee_core::StoreError::SequenceExhausted),
                    retry: Retry::FreshBegin,
                } if fault == 0 => {}
                Failure::Send {
                    error: Error::Transport(bee_core::TransportError::OutputLimited),
                    retry: Retry::PendingDelivery(message),
                } if fault == 1 => assert_eq!(Some(*message), delivery),
                _ => panic!("incorrect send failure classification"),
            }
            b.session_failure(failure);
            assert!(!b.session_engine.handshakes.contains_key(&id));
        }
        assert_eq!(
            b.pending.len(),
            pending,
            "unsent delivery cannot survive cleanup"
        );
        assert!(b.session_engine.sessions.is_empty());
        assert!(b.session_epoch(a.id()).is_none());
    }
}

#[test]
fn session_signal_retries_do_not_advance_noise_and_reject_changed_request_or_noise() {
    for mode in [Mode::EndToEnd, Mode::NeighborAuth] {
        let mut nodes = setup_hop(2, &[(0, 1)], false).unwrap();
        let [a, b] = nodes.as_mut_slice() else {
            unreachable!()
        };
        let id = match mode {
            Mode::EndToEnd => a.begin_session(b.id(), WALL, 0),
            Mode::Peering => unreachable!("仅覆盖成员会话"),
            Mode::NeighborAuth => a.begin_neighbor(b.id(), WALL, 0),
        }
        .unwrap();
        let (source, mut bytes, first) = receive(b, 1);
        if mode == Mode::NeighborAuth {
            b.datagram(source, &mut bytes, WALL, 0, true).unwrap();
        } else {
            b.signal(&first, WALL, 0).unwrap();
        }
        for (node, step) in [(&mut *a, 2), (&mut *b, 3)] {
            let (_, _, signal) = receive(node, step);
            let original = prepare(node, &signal);
            let retry = prepare(node, &signal);
            same_reply(&original, &retry);
            drop(original);
            drop(retry);
            let mut wrong_request = signal.clone();
            wrong_request.id[0] ^= 1;
            assert!(matches!(
                accept(node, &wrong_request),
                Err(Failure::Protocol(Error::Invalid(
                    "HANDSHAKE_ALREADY_FINISHED"
                )))
            ));
            let mut wrong_noise = signal.clone();
            let Payload::Signal { noise, .. } = &mut wrong_noise.payload else {
                unreachable!()
            };
            noise[0] ^= 1;
            assert!(matches!(
                accept(node, &wrong_noise),
                Err(Failure::Protocol(Error::Invalid(
                    "HANDSHAKE_ALREADY_FINISHED"
                )))
            ));
            assert!(node.session_engine.handshakes[&id].expected_epoch.is_none());
            node.signal(&signal, WALL, 0).unwrap();
            assert!(node.session_engine.handshakes[&id].expected_epoch.is_some());
        }
        pump(&mut nodes, 0).unwrap();
        let a = &nodes[0];
        let b = &nodes[1];
        match mode {
            Mode::EndToEnd => assert_eq!(
                a.session_epoch(b.id()).unwrap(),
                b.session_epoch(a.id()).unwrap()
            ),
            Mode::NeighborAuth => assert_eq!(
                a.neighbor_epoch(b.id()).unwrap(),
                b.neighbor_epoch(a.id()).unwrap()
            ),
            Mode::Peering => unreachable!("仅覆盖成员会话"),
        }
    }
}

#[test]
fn session_authorization_denial_never_publishes_staged_neighbor_keys() {
    for denied_step in 1..=4 {
        let mut nodes = setup_hop(2, &[(0, 1)], false).unwrap();
        let [a, b] = nodes.as_mut_slice() else {
            unreachable!()
        };
        let id = a.begin_neighbor(b.id(), WALL, 0).unwrap();
        for step in 1..=denied_step {
            let node = if step % 2 == 1 { &mut *b } else { &mut *a };
            let (_, _, signal) = receive(node, step);
            if step != denied_step {
                node.signal(&signal, WALL, 0).unwrap();
                continue;
            }
            let peer = signal.origin;
            let previous = node.neighbor_epoch(peer);
            let epochs: BTreeSet<_> = node.session_engine.hop_keys.keys().copied().collect();
            if step == 2 || step == 3 {
                // Authorization is rechecked even when Noise has already completed and is cached.
                drop(prepare(node, &signal));
            }
            node.path_runtime.governed.insert(peer, Effective::Conflict);
            assert!(matches!(
                node.signal(&signal, WALL, 0),
                Err(Error::Path(bee_core::PathError::PolicyConflict))
            ));
            assert_eq!(node.neighbor_epoch(peer), previous);
            assert_eq!(
                node.session_engine
                    .hop_keys
                    .keys()
                    .copied()
                    .collect::<BTreeSet<_>>(),
                epochs
            );
            assert!(node.session_engine.sessions.is_empty());
            assert!(!node.session_engine.handshakes.contains_key(&id));
        }
    }
}

#[test]
fn session_ready_send_failure_freezes_capabilities_only_after_successful_retry() {
    let mut nodes = setup_hop(2, &[(0, 1)], false).unwrap();
    let [a, b] = nodes.as_mut_slice() else {
        unreachable!()
    };
    let id = a.begin_session(b.id(), WALL, 0).unwrap();
    let (_, _, first) = receive(b, 1);
    b.signal(&first, WALL, 0).unwrap();
    let (_, _, second) = receive(a, 2);
    a.signal(&second, WALL, 0).unwrap();
    let (_, _, third) = receive(b, 3);
    b.signal(&third, WALL, 0).unwrap();
    let (_, _, ready) = receive(a, 4);
    let epoch = a.session_engine.handshakes[&id].expected_epoch.unwrap();
    let pending = a.pending.len();
    let output = std::mem::replace(&mut a.output, Bucket::new(0, 0));
    assert!(matches!(
        a.signal(&ready, WALL, 0),
        Err(Error::Transport(bee_core::TransportError::OutputLimited))
    ));
    assert_eq!(a.pending.len(), pending);
    assert!(a.session_epoch(b.id()).is_none());
    assert!(a.session_engine.handshakes.contains_key(&id));
    let session = &a.session_engine.sessions[&(b.id(), epoch)];
    assert!(session.check_capabilities(true, true).is_ok());
    assert!(session.check_capabilities(false, false).is_ok());
    a.output = output;
    a.signal(&ready, WALL, 0).unwrap();
    assert_eq!(a.session_epoch(b.id()), Some(epoch));
    assert!(!a.session_engine.handshakes.contains_key(&id));
    let session = &a.session_engine.sessions[&(b.id(), epoch)];
    assert!(session.check_capabilities(true, false).is_ok());
    assert!(matches!(
        session.check_capabilities(false, false),
        Err(Error::Session(SessionError::ImmutableCapability))
    ));
    assert!(matches!(
        session.check_capabilities(true, true),
        Err(Error::Session(SessionError::ImmutableCapability))
    ));
}

#[test]
fn session_cookie_rotation_failure_preserves_keys_time_and_rotation_count() {
    for now in [60_000, 120_000] {
        let mut nodes = setup_hop(2, &[(0, 1)], false).unwrap();
        let node = &mut nodes[0];
        let source = node.addresses().unwrap()[0];
        let id = [7; 16];
        let cookie = node
            .session_engine
            .cookies()
            .retry(
                bee_core::SessionScope::Member(node.trust.network).bytes(),
                source,
                id,
                WALL,
            )
            .unwrap()
            .cookie;
        let rotations = node.stats.cookie_key_rotations;
        let rotated_at = node.session_engine.cookie_rotated;
        FAIL_COOKIE_ROTATION.set(true);
        assert!(matches!(
            node.rotate_cookies(now),
            Err(Error::Invalid("OS_RANDOM_FAILED"))
        ));
        assert_eq!(node.stats.cookie_key_rotations, rotations);
        assert_eq!(node.session_engine.cookie_rotated, rotated_at);
        assert!(node.session_engine.cookies().verify(
            bee_core::SessionScope::Member(node.trust.network).bytes(),
            source,
            id,
            &cookie,
            WALL
        ));
        node.rotate_cookies(now).unwrap();
        assert_eq!(node.stats.cookie_key_rotations, rotations + 1);
        assert_eq!(node.session_engine.cookie_rotated, now);
        assert_eq!(
            node.session_engine.cookies().verify(
                bee_core::SessionScope::Member(node.trust.network).bytes(),
                source,
                id,
                &cookie,
                WALL
            ),
            now == 60_000
        );
    }
}

#[test]
fn session_invalid_noise_destroys_the_consumed_half_open() {
    for step in [2, 3] {
        let mut nodes = setup_hop(2, &[(0, 1)], false).unwrap();
        let [a, b] = nodes.as_mut_slice() else {
            unreachable!()
        };
        let id = a.begin_session(b.id(), WALL, 0).unwrap();
        let (_, _, first) = receive(b, 1);
        b.signal(&first, WALL, 0).unwrap();
        let (_, _, second) = receive(a, 2);
        let (node, mut signal) = if step == 2 {
            (a, second)
        } else {
            a.signal(&second, WALL, 0).unwrap();
            let (_, _, third) = receive(b, 3);
            (b, third)
        };
        let Payload::Signal { noise, .. } = &mut signal.payload else {
            unreachable!()
        };
        let last = noise.last_mut().unwrap();
        *last ^= 1;
        let failure = accept(node, &signal)
            .err()
            .expect("corrupt Noise is rejected");
        assert!(matches!(&failure, Failure::Protocol(_)));
        assert!(matches!(failure.into_parts().1, Retry::Never));
        assert!(!node.session_engine.handshakes.contains_key(&id));
        assert!(node.session_engine.sessions.is_empty());
        assert!(node.session_epoch(signal.origin).is_none());
    }
}

#[test]
fn session_neighbor_ready_send_failure_cleans_pending_and_preserves_retry_keys() {
    let mut nodes = setup_hop(2, &[(0, 1)], false).unwrap();
    let [a, b] = nodes.as_mut_slice() else {
        unreachable!()
    };
    let previous = a.neighbor_epoch(b.id());
    let id = a.begin_neighbor(b.id(), WALL, 0).unwrap();
    let (_, _, first) = receive(b, 1);
    b.signal(&first, WALL, 0).unwrap();
    let (_, _, second) = receive(a, 2);
    a.signal(&second, WALL, 0).unwrap();
    let (_, _, third) = receive(b, 3);
    b.signal(&third, WALL, 0).unwrap();
    let (_, _, ready) = receive(a, 4);
    let epoch = a.session_engine.handshakes[&id].expected_epoch.unwrap();
    let pending = a.pending.len();
    let output = std::mem::replace(&mut a.output, Bucket::new(0, 0));
    assert!(matches!(
        a.signal(&ready, WALL, 0),
        Err(Error::Transport(bee_core::TransportError::OutputLimited))
    ));
    assert_eq!(a.pending.len(), pending);
    assert_eq!(a.neighbor_epoch(b.id()), previous);
    assert!(!a.session_engine.hop_keys.contains_key(&(b.id(), epoch)));
    assert!(a.session_engine.handshakes[&id].neighbor.is_some());
    a.output = output;
    a.signal(&ready, WALL, 0).unwrap();
    assert_eq!(a.neighbor_epoch(b.id()), Some(epoch));
    assert!(a.session_engine.hop_keys.contains_key(&(b.id(), epoch)));
    assert!(!a.session_engine.handshakes.contains_key(&id));
}

#[test]
fn signal_busy_neighbor_does_not_consume_noise_quota() {
    let mut nodes = setup_hop(2, &[(0, 1)], false).unwrap();
    let [a, b] = nodes.as_mut_slice() else {
        unreachable!()
    };
    let existing = b.begin_neighbor(a.id(), WALL, 0).unwrap();
    let incoming = a.begin_neighbor(b.id(), WALL, 0).unwrap();
    assert_ne!(existing, incoming);
    let (_, _, first) = receive(b, 1);
    b.limits.noise = crate::Rate {
        burst: 1,
        per_second: 1,
    };
    b.admission = crate::Admission::new(&b.limits);
    let started = b.stats.noise_started;
    assert!(matches!(
        b.signal(&first, WALL, 0),
        Err(Error::Invalid("HOP_HANDSHAKE_BUSY"))
    ));
    assert_eq!(b.stats.noise_started, started);
    assert!(b.admission.handshake(0).is_ok());
    assert!(matches!(
        b.admission.handshake(0),
        Err(Error::Invalid("NOISE_RATE_LIMITED"))
    ));
}

#[test]
fn signal_peer_handshake_limit_does_not_consume_noise_quota() {
    let mut nodes = setup_hop(2, &[(0, 1)], false).unwrap();
    let [a, b] = nodes.as_mut_slice() else {
        unreachable!()
    };
    b.begin_session(a.id(), WALL, 0).unwrap();
    a.begin_session(b.id(), WALL, 0).unwrap();
    let (_, _, first) = receive(b, 1);
    b.limits.handshakes_per_peer = 1;
    b.limits.noise = crate::Rate {
        burst: 1,
        per_second: 1,
    };
    b.admission = crate::Admission::new(&b.limits);
    let started = b.stats.noise_started;
    assert!(matches!(
        b.signal(&first, WALL, 0),
        Err(Error::Invalid("PEER_HANDSHAKE_RESOURCE_LIMITED"))
    ));
    assert_eq!(b.stats.noise_started, started);
    assert!(b.admission.handshake(0).is_ok());
    assert!(matches!(
        b.admission.handshake(0),
        Err(Error::Invalid("NOISE_RATE_LIMITED"))
    ));
}

#[test]
fn signal_full_hop_capacity_preserves_crossed_initial_handshake() {
    let mut nodes = setup_hop(2, &[(0, 1)], false).unwrap();
    if nodes[0].id() > nodes[1].id() {
        nodes.swap(0, 1);
    }
    let [peer, local] = nodes.as_mut_slice() else {
        unreachable!()
    };
    let existing = local.begin_neighbor(peer.id(), WALL, 0).unwrap();
    peer.begin_neighbor(local.id(), WALL, 0).unwrap();
    let (_, _, first) = receive(local, 1);
    let neighbor = local.transports.neighbors.get_mut(&peer.id()).unwrap();
    neighbor.configured.clear();
    neighbor.validated.clear();
    local.limits.sessions = local.session_engine.hop_keys.len();
    assert!(matches!(
        local.signal(&first, WALL, 0),
        Err(Error::Invalid("SESSION_RESOURCE_LIMITED"))
    ));
    assert!(local.session_engine.handshakes.contains_key(&existing));
}

#[test]
fn signal_global_handshake_limit_and_id_collision_do_not_consume_noise_quota() {
    for global_limit in [true, false] {
        let mut nodes = setup_hop(2, &[(0, 1)], false).unwrap();
        let [a, b] = nodes.as_mut_slice() else {
            unreachable!()
        };
        let existing = b.begin_session(a.id(), WALL, 0).unwrap();
        a.begin_session(b.id(), WALL, 0).unwrap();
        let (_, _, mut first) = receive(b, 1);
        if global_limit {
            b.limits.handshakes = 1;
        } else if let Payload::Signal { id, .. } = &mut first.payload {
            *id = existing;
        } else {
            unreachable!();
        }
        b.limits.noise = crate::Rate {
            burst: 1,
            per_second: 1,
        };
        b.admission = crate::Admission::new(&b.limits);
        let started = b.stats.noise_started;
        assert!(matches!(
            b.signal(&first, WALL, 0),
            Err(Error::Invalid("HANDSHAKE_RESOURCE_OR_ID_COLLISION"))
        ));
        assert_eq!(b.stats.noise_started, started);
        assert!(b.admission.handshake(0).is_ok());
    }
}

#[test]
fn signal_cached_initial_bypasses_handshake_limits_and_noise_charge() {
    let mut nodes = setup_hop(2, &[(0, 1)], false).unwrap();
    let [a, b] = nodes.as_mut_slice() else {
        unreachable!()
    };
    a.begin_neighbor(b.id(), WALL, 0).unwrap();
    let (_, _, first) = receive(b, 1);
    b.signal(&first, WALL, 0).unwrap();
    b.limits.handshakes = 1;
    b.limits.handshakes_per_peer = 1;
    b.limits.noise = crate::Rate {
        burst: 1,
        per_second: 1,
    };
    b.admission = crate::Admission::new(&b.limits);
    b.admission.handshake(0).unwrap();
    let started = b.stats.noise_started;
    b.signal(&first, WALL, 0).unwrap();
    assert_eq!(b.stats.noise_started, started);
}
