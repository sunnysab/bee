use super::*;
use crate::autonomy::{
    punch_tests::{Sites, pump_until},
    tests::Lab,
};

#[test]
fn peering_relays_prioritize_route_seeds_and_target_without_duplicates() {
    let mut lab = Lab::new(4);
    lab.pump(0, 5000);
    let ids: Vec<_> = lab.nodes.iter().map(Node::id).collect();
    let node = &mut lab.nodes[0];
    let (route, seed, target) = (ids[1], ids[2], ids[3]);
    assert!(
        [route, seed, target]
            .iter()
            .all(|id| node.live(5000).contains(id))
    );
    node.path_runtime.routes.insert(target, route);
    let seeds = &mut node.enrollment.as_mut().unwrap().autonomy.seeds;
    seeds.insert(route, Vec::new());
    seeds.insert(seed, Vec::new());
    seeds.insert(target, Vec::new());
    assert_eq!(node.punch_relays(target, 5000), vec![route, seed, target]);
    assert_eq!(node.punch_relay(target, 5000), Some(route));

    node.path_runtime.routes.remove(&target);
    let mut expected = vec![route, seed];
    expected.sort();
    expected.push(target);
    assert_eq!(node.punch_relays(target, 5000), expected);
    assert_eq!(node.punch_relay(target, 5000), expected.first().copied());
}

#[test]
fn peering_relays_empty_and_direct_fallback() {
    let mut lab = Lab::new(2);
    let target = lab.nodes[0].id();
    let node = &lab.nodes[1];
    assert!(node.punch_relays(target, 0).is_empty());
    assert_eq!(node.punch_relay(target, 0), None);
    lab.pump(0, 5000);
    let node = &mut lab.nodes[1];
    node.path_runtime.routes.remove(&target);
    node.enrollment.as_mut().unwrap().autonomy.seeds.clear();
    assert_eq!(node.punch_relays(target, 5000), vec![target]);
    assert_eq!(node.punch_relay(target, 5000), Some(target));
    node.enrollment = None;
    assert!(node.punch_relays(target, 5000).is_empty());
    assert_eq!(node.punch_relay(target, 5000), None);
}

#[test]
fn peering_relays_limit_preserves_priority() {
    let mut lab = Lab::new(11);
    lab.pump(0, 5000);
    let ids: Vec<_> = lab.nodes.iter().map(Node::id).collect();
    let node = &mut lab.nodes[0];
    let target = ids[10];
    let route = ids[1];
    assert!(ids[1..].iter().all(|id| node.live(5000).contains(id)));
    node.path_runtime.routes.insert(target, route);
    let seeds = &mut node.enrollment.as_mut().unwrap().autonomy.seeds;
    for id in &ids[1..] {
        seeds.insert(*id, Vec::new());
    }
    let mut ordered = ids[2..10].to_vec();
    ordered.sort();
    let mut expected = vec![route];
    expected.extend(ordered.into_iter().take(7));
    assert_eq!(node.punch_relays(target, 5000), expected);
    assert_eq!(node.punch_relay(target, 5000), Some(route));
}

#[test]
fn final_request_needs_the_already_installed_remote_transaction() {
    let mut lab = Lab::new(3);
    lab.pump(0, 5000);
    let [home, sender, receiver] = lab.nodes.as_mut_slice() else {
        unreachable!()
    };
    let (wall, now) = (1005, 5000);
    let (origin, target, relay) = (sender.id(), receiver.id(), home.id());
    let source = home.addresses().unwrap()[0];
    let (announcement, entries) = sender.punch_entries(wall, now).unwrap();
    let raw = |phase, id| {
        ControlSender::default()
            .encode(
                &sender.identity,
                sender.trust.network,
                target,
                &Payload::Punch {
                    id,
                    generation: 1,
                    announcement,
                    expires: wall + 6,
                    phase,
                    entries: entries.clone(),
                    drift_challenge: None,
                },
                wall,
            )
            .unwrap()
    };
    receiver
        .enrollment
        .as_mut()
        .unwrap()
        .autonomy
        .punch
        .rounds
        .remove(&origin);
    for (phase, id, accepted) in [
        (PUNCH_FINAL_REQUEST, [7; 16], false),
        (0, [7; 16], true),
        (PUNCH_FINAL_REQUEST, [8; 16], false),
        (PUNCH_FINAL_REQUEST, [7; 16], true),
    ] {
        let packet = raw(phase, id);
        let envelope = Envelope::decode(&packet, &receiver.trust, wall).unwrap();
        let result = receiver.receive_punch(&envelope, relay, source, &packet, wall, now);
        if accepted {
            result.unwrap();
        } else {
            assert!(matches!(
                result,
                Err(Error::Autonomy(bee_core::AutonomyError::PunchUnsolicited))
            ));
        }
    }
    let round = &receiver.enrollment.as_ref().unwrap().autonomy.punch.rounds[&origin];
    assert_eq!(round.remote, Some(([7; 16], 1)));
    assert!(round.remote_final && round.pending_probe.is_none());
    assert_eq!(round.requests, 0);
}

#[test]
fn verified_relay_request_outlives_one_rate_limited_egress_attempt() {
    use crate::native::socket_test;
    use std::os::fd::AsRawFd;
    use std::time::{Duration, Instant};

    let mut lab = Lab::new(3);
    lab.pump(0, 5000);
    let [home, sender, target] = lab.nodes.as_mut_slice() else {
        unreachable!()
    };
    let (wall, now) = (1005, 5000);
    let (origin, recipient) = (sender.id(), target.id());
    let source = sender.addresses().unwrap()[0];
    let (announcement, entries) = sender.punch_entries(wall, now).unwrap();
    let raw = ControlSender::default()
        .encode(
            &sender.identity,
            sender.trust.network,
            recipient,
            &Payload::Punch {
                phase: 0,
                id: [43; 16],
                generation: 1,
                announcement,
                expires: wall + 6,
                entries,
                drift_challenge: None,
            },
            wall,
        )
        .unwrap();
    let envelope = Envelope::decode(&raw, &home.trust, wall).unwrap();
    home.enrollment.as_mut().unwrap().autonomy.queue.clear();
    crate::permit::tests::with_synthetic_native(
        home,
        &[sender.identity.public(), target.identity.public()],
        |home| {
            let remote = "192.0.2.4:49000".parse().unwrap();
            let neighbor = home.transports.neighbors.get_mut(&recipient).unwrap();
            neighbor.configured = BTreeSet::from([remote]);
            neighbor.endpoints = BTreeSet::from([remote]);
            neighbor.validated = BTreeMap::from([((0, remote), now + 5000)]);
            let local = "192.0.2.1:49001".parse().unwrap();
            let socket = socket_test::identity(home.transports.sockets[0].as_raw_fd());
            socket_test::with(vec![socket], local, |spy| {
                let permit = home.native_io.native.as_ref().unwrap().core();
                let rate = u64::from(permit.control_objects_per_second());
                permit.charge_control(rate as usize).unwrap();
                let refill_at =
                    Instant::now() + Duration::from_nanos(1_000_000_000u64.div_ceil(rate));
                assert!(
                    home.receive_punch(&envelope, origin, source, &raw, wall, now)
                        .is_ok(),
                    "a verified frame must not be discarded on temporary egress rate exhaustion"
                );
                assert_eq!(spy.borrow().io.sendto, 0);
                assert!(home.relay_punch_events().any(|event| {
                    event.message_id == envelope.id && event.outcome == "egress_rate_queued"
                }));
                let state = &mut home.enrollment.as_mut().unwrap().autonomy;
                state.next_publish = 20_000;
                state.next_entropy = 20_000;
                // Native control credit refills on the real monotonic clock. Probing the
                // bucket would consume the credit, and an early tick could consume the retry.
                while let Some(remaining) = refill_at.checked_duration_since(Instant::now()) {
                    std::thread::park_timeout(remaining);
                }
                home.autonomy_tick(wall, now + 150).unwrap();
                assert_eq!(spy.borrow().io.sendto, 1);
                assert!(
                    home.relay_punch_events().any(
                        |event| event.message_id == envelope.id && event.outcome == "submitted"
                    )
                );
                home.autonomy_tick(wall, now + 300).unwrap();
                assert_eq!(
                    spy.borrow().io.sendto,
                    1,
                    "one successful retry, no retransmit"
                );
            });
        },
    );
}

#[test]
fn literal_public_offer_can_reuse_only_the_same_live_socket_and_signed_body() {
    use crate::{native::socket_test, runtime::Io};
    use std::{net::UdpSocket, os::fd::AsRawFd};

    let mut lab = Lab::new(2);
    lab.pump(0, 5000);
    let [node, peer] = lab.nodes.as_mut_slice() else {
        unreachable!()
    };
    let (wall, now) = (1005, 5000);
    let own = node.id();
    let bound: SocketAddr = "219.218.158.30:48101".parse().unwrap();
    let mut body = node
        .enrollment
        .as_ref()
        .unwrap()
        .autonomy
        .topology
        .node_record(&own, wall, now)
        .unwrap()
        .body
        .clone();
    let Body::Node { endpoints, .. } = &mut body else {
        unreachable!()
    };
    *endpoints = vec![EndpointHint {
        address: bound,
        transport: TransportKind::Udp4,
        priority: 1,
    }];
    let spare = UdpSocket::bind("127.0.0.1:0").unwrap();
    spare.set_nonblocking(true).unwrap();
    let fds = vec![
        socket_test::identity(node.transports.sockets[0].as_raw_fd()),
        socket_test::identity(spare.as_raw_fd()),
    ];
    crate::permit::tests::with_synthetic_native_spec(
        node,
        &[peer.identity.public()],
        |spec| {
            spec.discovery_peers = true;
            spec.interfaces[0].addresses = vec![bound.ip()];
            spec.listeners[0].address = bound;
        },
        |node| {
            socket_test::with(fds, bound, |spy| {
                assert!(node.bootstrap_observations(now).is_empty());
                node.publish_record(body.clone(), wall, now).unwrap();
                let first = node.current_local_publication(now).unwrap();
                node.publish_record(body.clone(), wall + 1, now + 1000)
                    .unwrap();
                assert!(node.current_local_publication(now + 1000).unwrap() > first);
                assert_eq!(node.offer_reference(wall + 1, now + 1000), Some(first));
                assert_eq!(
                    node.offer_reference(wall + 30, now + 29_999),
                    None,
                    "old wire expiry remains binding"
                );
                let mut changed = body;
                let Body::Node { endpoints, .. } = &mut changed else {
                    unreachable!()
                };
                endpoints[0].priority = 0;
                node.publish_record(changed, wall + 2, now + 2000).unwrap();
                assert_eq!(
                    node.offer_reference(wall + 2, now + 2000),
                    node.current_local_publication(now + 2000)
                );
                assert_ne!(node.offer_reference(wall + 2, now + 2000), Some(first));
                node.transports.sockets[0] = Io::new(spare);
                assert_eq!(
                    node.offer_reference(wall + 2, now + 2000),
                    None,
                    "same address on a replaced FD is not the original binding"
                );
                assert_eq!(spy.borrow().io.sendto, 0);
            });
        },
    );
}

#[test]
fn multi_socket_offer_matches_public_hints_and_tracks_each_fd() {
    use crate::{native::socket_test, runtime::Io};
    use std::{net::UdpSocket, os::fd::AsRawFd};

    let mut lab = Lab::new(1);
    let node = &mut lab.nodes[0];
    let (wall, now) = (1000, 0);
    node.autonomy_tick(wall, now).unwrap();
    let mut record = node
        .enrollment
        .as_ref()
        .unwrap()
        .autonomy
        .topology
        .node_record(&node.id(), wall, now)
        .unwrap()
        .clone();
    let first: SocketAddr = "8.8.8.8:48101".parse().unwrap();
    let last: SocketAddr = "8.8.4.4:48104".parse().unwrap();
    let unused = "1.1.1.1:48105".parse().unwrap();
    let open = || {
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        socket.set_nonblocking(true).unwrap();
        Io::new(socket)
    };
    node.transports.sockets.extend((1..4).map(|_| open()));
    let spare = open();
    let entries = [
        (&node.transports.sockets[0], first),
        (&node.transports.sockets[3], last),
        (&spare, last),
    ]
    .map(|(socket, address)| (socket_test::identity(socket.as_raw_fd()), address));
    crate::permit::tests::with_synthetic_native_spec(
        node,
        &[],
        |spec| {
            spec.discovery_peers = true;
            spec.interfaces[0].addresses = vec![first.ip(), last.ip()];
            spec.listeners[0].address = first;
            spec.listeners.push(bee_core::native::Listener {
                address: last,
                ..spec.listeners[0].clone()
            });
        },
        |node| {
            socket_test::with_entries(entries, |_| {
                let hint = |address| EndpointHint {
                    address,
                    transport: TransportKind::Udp4,
                    priority: 1,
                };
                let Body::Node { endpoints, .. } = &mut record.body else {
                    unreachable!()
                };
                *endpoints = vec![hint(unused), hint(last), hint(first)];
                let source = node.offer_source(&record, now).unwrap();
                assert!(
                    source
                        == (
                            OfferSource::PublicBind(vec![
                                (last, node.transports.sockets[3].generation()),
                                (first, node.transports.sockets[0].generation()),
                            ]),
                            u64::MAX
                        )
                );
                node.transports.sockets[3] = spare;
                assert!(node.offer_source(&record, now).unwrap() != source);
                let Body::Node { endpoints, .. } = &mut record.body else {
                    unreachable!()
                };
                *endpoints = vec![hint(unused)];
                assert!(node.offer_source(&record, now).is_none());
                assert!(
                    node.native_io.native.as_ref().unwrap().check().is_ok(),
                    "unmatched sockets are not checked as native offers"
                );
            });
        },
    );
}

#[test]
fn still_valid_bootstrap_offer_survives_identical_signed_refresh_only() {
    let mut sites = Sites::new();
    sites.pump(0, 6500);
    let now = pump_until(&mut sites, 6500, "signed reflected offer", |sites, now| {
        sites.lab.nodes[1]
            .offer_reference(1000 + now / 1000, now)
            .is_some()
    });
    let node = &mut sites.lab.nodes[1];
    let wall = 1000 + now / 1000;
    let prior = node
        .offer_reference(wall, now)
        .expect("signed reflected offer");
    let mut body = node
        .enrollment
        .as_ref()
        .unwrap()
        .autonomy
        .topology
        .node_record(&node.id(), wall, now)
        .unwrap()
        .body
        .clone();
    node.publish_record(body.clone(), wall, now).unwrap();
    assert!(node.current_local_publication(now).unwrap() > prior);
    assert_eq!(node.offer_reference(wall, now), Some(prior));
    let Body::Node {
        ref mut endpoints, ..
    } = body
    else {
        unreachable!()
    };
    endpoints[0].priority = 1;
    node.publish_record(body, wall, now).unwrap();
    assert_eq!(
        node.offer_reference(wall, now),
        node.current_local_publication(now)
    );
    node.enrollment
        .as_mut()
        .unwrap()
        .autonomy
        .punch
        .anchor
        .as_mut()
        .unwrap()
        .until = now;
    assert!(node.offer_reference(wall, now).is_none());
}

#[test]
fn announcement_sent_to_one_hop_cannot_release_a_different_hop_or_expired_reference() {
    let mut lab = Lab::new(4);
    lab.pump(0, 5000);
    let [home, author, recipient, other] = lab.nodes.as_mut_slice() else {
        unreachable!()
    };
    let (wall, now) = (1005, 5000);
    let (origin, next) = (author.id(), recipient.id());
    let old = home
        .enrollment
        .as_ref()
        .unwrap()
        .autonomy
        .topology
        .node_record(&origin, wall, now)
        .unwrap()
        .clone();
    home.enrollment
        .as_mut()
        .unwrap()
        .autonomy
        .punch
        .submissions
        .clear();
    home.note_submission(origin, old.sequence, next, (wall, now), now + 500);
    author
        .publish_record(old.body.clone(), wall + 1, now + 25)
        .unwrap();
    let updated = author
        .enrollment
        .as_ref()
        .unwrap()
        .autonomy
        .topology
        .node_record(&origin, wall + 1, now + 25)
        .unwrap();
    assert_ne!(updated.expires, old.expires);
    home.receive_autonomy(origin, &updated.encode().unwrap(), wall + 1, now + 25)
        .unwrap();
    assert!(home.submission_covers(origin, old.sequence, next, wall + 1, now + 25));
    assert!(!home.submission_covers(origin, updated.sequence, next, wall + 1, now + 25));
    assert!(!home.submission_covers(origin, old.sequence, other.id(), wall + 1, now + 25));
    assert!(!home.submission_covers(origin, old.sequence, next, wall + 1, now + 500));
    let sent = home
        .enrollment
        .as_mut()
        .unwrap()
        .autonomy
        .punch
        .submissions
        .front_mut()
        .unwrap();
    sent.epoch[0] ^= 1;
    assert!(!home.submission_covers(origin, old.sequence, next, wall + 1, now + 25));
}

#[test]
fn relayed_punch_waits_for_the_queued_node_announcement_without_extending_expiry() {
    assert_relay_punch_wait(true);
}

#[test]
fn request_cannot_overtake_an_announcement_the_relay_has_not_seen() {
    assert_relay_punch_wait(false);
}

#[test]
fn waiting_punch_target_and_ordinary_recipient_take_turns() {
    let mut lab = Lab::new(5);
    lab.pump(0, 5000);
    let (home, leaves) = lab.nodes.split_first_mut().unwrap();
    let (sender, receivers) = leaves.split_first_mut().unwrap();
    receivers.sort_unstable_by_key(|node| node.id());
    let [ordinary, second, target] = receivers else {
        unreachable!();
    };
    let (wall, now) = (1005, 5000);
    let (relay, origin, ordinary_id) = (home.id(), sender.id(), ordinary.id());
    let (earlier, later) = (second.id(), target.id());
    let state = &mut home.enrollment.as_mut().unwrap().autonomy;
    state.queue.clear();
    state.next_publish = now + 10_000;
    state.next_entropy = now + 10_000;
    state.output = crate::Bucket::new(2, 2);
    assert!(state.output.take(2, now));
    state.prefer_repair = false;
    state.prefer_node = true;
    state.prefer_own_node = false;
    state.prefer_waiting_punch = true;
    let before = state.sent;

    // One record with an ordinary recipient first. The two others have genuine held requests.
    let body = sender
        .enrollment
        .as_ref()
        .unwrap()
        .autonomy
        .topology
        .node_record(&origin, wall, now)
        .unwrap()
        .body
        .clone();
    sender.publish_record(body, wall, now).unwrap();
    let signed = sender
        .enrollment
        .as_ref()
        .unwrap()
        .autonomy
        .topology
        .node_record(&origin, wall, now)
        .unwrap()
        .encode()
        .unwrap();
    home.receive_autonomy(origin, &signed, wall, now).unwrap();
    let (sequence, entries) = sender.punch_entries(wall, now).unwrap();
    let mut messages = Vec::new();
    for peer in [later, earlier] {
        let packet = sender
            .send_new(
                relay,
                peer,
                &Payload::Punch {
                    id: [9; 16],
                    generation: 1,
                    announcement: sequence,
                    expires: wall + 20,
                    phase: 0,
                    entries: entries.clone(),
                    drift_challenge: None,
                },
                wall,
                now,
            )
            .unwrap();
        messages.push(
            Envelope::decode(&packet.bytes, &home.trust, wall)
                .unwrap()
                .id,
        );
    }
    home.poll(wall, now).unwrap();
    assert_eq!(
        home.enrollment
            .as_ref()
            .unwrap()
            .autonomy
            .punch
            .deferred
            .len(),
        2
    );
    let submitted = |node: &Node| {
        node.relay_punch_events()
            .filter(|event| event.outcome == "submitted" && messages.contains(&event.message_id))
            .map(|event| event.message_id)
            .collect::<Vec<_>>()
    };

    home.autonomy_tick(1005, 5500).unwrap();
    assert_eq!(
        submitted(home),
        [messages[0]],
        "the waiting target must get the first forwarded Node turn"
    );
    let mut wire_order = Vec::new();
    let mut bytes = [0; 2048];
    while let Ok((size, _)) = target.transports.sockets[0].recv_from(&mut bytes) {
        let Ok(envelope) = Envelope::decode(&bytes[..size], &target.trust, 1005) else {
            continue;
        };
        match envelope.payload {
            Payload::Autonomy { record }
                if Record::decode(&record)
                    .is_ok_and(|r| r.id() == origin && r.sequence == sequence) =>
            {
                wire_order.push("announcement");
            }
            Payload::Punch { .. } if envelope.id == messages[0] => wire_order.push("punch"),
            _ => {}
        }
    }
    assert_eq!(wire_order, ["announcement", "punch"]);

    home.autonomy_tick(1006, 6000).unwrap();
    assert_eq!(submitted(home), [messages[0]]);
    assert!(home.node_gossip_events().any(|event| event.origin == origin
        && event.neighbor == ordinary_id
        && event.stage == "udp_sent"
        && event.at_ms == 6000));
    home.autonomy_tick(1006, 6500).unwrap();
    assert_eq!(submitted(home), messages);
    assert_eq!(home.enrollment.as_ref().unwrap().autonomy.sent - before, 3);
}

fn assert_relay_punch_wait(record_first: bool) {
    let mut lab = Lab::new(4);
    lab.pump(0, 5000);
    let (home, leaves) = lab.nodes.split_first_mut().unwrap();
    let (sender, receivers) = leaves.split_first_mut().unwrap();
    let receiver = &mut receivers[0];
    let (relay, origin, target) = (home.id(), sender.id(), receiver.id());
    let (wall, now) = (1005, 5000);
    let known = |node: &Node, now| {
        node.enrollment
            .as_ref()
            .unwrap()
            .autonomy
            .directory
            .current(&origin, now)
            .map(|(sequence, _)| sequence)
    };
    let old = known(receiver, now).expect("receiver knows the old signed announcement");
    let state = &mut home.enrollment.as_mut().unwrap().autonomy;
    state.queue.clear();
    state.next_publish = now + 10_000;
    state.next_entropy = now + 10_000;
    state.output = crate::Bucket::new(2, 2);
    assert!(state.output.take(2, now));

    let body = sender
        .enrollment
        .as_ref()
        .unwrap()
        .autonomy
        .topology
        .node_record(&origin, wall, now)
        .unwrap()
        .body
        .clone();
    sender.publish_record(body, wall, now).unwrap();
    let (sequence, entries) = sender.punch_entries(wall, now).unwrap();
    assert!(sequence > old);
    let record = sender
        .enrollment
        .as_ref()
        .unwrap()
        .autonomy
        .topology
        .node_record(&origin, wall, now)
        .unwrap()
        .encode()
        .unwrap();
    let deliver_record = |sender: &mut Node, home: &mut Node| {
        sender
            .send_new(
                relay,
                relay,
                &Payload::Autonomy {
                    record: record.clone(),
                },
                wall,
                now,
            )
            .unwrap();
        home.poll(wall, now).unwrap();
        assert_eq!(known(home, now), Some(sequence));
        let state = &home.enrollment.as_ref().unwrap().autonomy;
        let pending = state
            .queue
            .iter()
            .find(|flood| flood.key == Key::Node(origin) && flood.targets.contains(&target))
            .expect("the exact target is still queued");
        assert_eq!(Record::decode(&pending.bytes).unwrap().sequence, sequence);
    };
    if record_first {
        deliver_record(sender, home);
    } else {
        assert!(known(home, now).is_some_and(|s| s < sequence));
    }

    let transaction = [1; 16];
    let mut message_ids = Vec::new();
    for (phase, expires) in [(0, wall + 20), (1, wall + 1), (0, wall + 25)] {
        let packet = sender
            .send_new(
                relay,
                target,
                &Payload::Punch {
                    id: transaction,
                    generation: 1,
                    announcement: sequence,
                    expires,
                    phase,
                    entries: entries.clone(),
                    drift_challenge: None,
                },
                wall,
                now,
            )
            .unwrap();
        message_ids.push(
            Envelope::decode(&packet.bytes, &home.trust, wall)
                .unwrap()
                .id,
        );
    }
    home.poll(wall, now).unwrap();
    let wait_reason = if record_first {
        "announcement_queued"
    } else {
        "waiting_for_announcement"
    };
    assert_eq!(
        home.relay_punch_events()
            .filter(|event| message_ids.contains(&event.message_id))
            .map(|event| (event.message_id, event.at_ms, event.outcome))
            .collect::<Vec<_>>(),
        [
            (message_ids[0], now, wait_reason),
            (message_ids[1], now, wait_reason),
            (message_ids[2], now, "PUNCH_EXPIRED"),
        ]
    );
    assert_eq!(
        home.enrollment
            .as_ref()
            .unwrap()
            .autonomy
            .punch
            .deferred
            .len(),
        2
    );
    receiver.poll(wall, now).unwrap();
    assert_eq!(known(receiver, now), Some(old));
    assert!(
        !receiver
            .punch_announcement_rejections()
            .iter()
            .any(|event| message_ids.contains(&event.message_id))
    );
    if !record_first {
        deliver_record(sender, home);
    }
    let endpoint = Endpoint {
        tcp: false,
        socket: 0,
        address: sender.transports.sockets[0].local_addr().unwrap(),
    };
    assert!(
        receiver
            .punch_candidate(origin, endpoint.address, wall, now)
            .unwrap()
    );
    let probe = sender
        .sign_packet(
            target,
            target,
            &Payload::Punch {
                id: transaction,
                generation: 1,
                announcement: sequence,
                expires: wall + 20,
                phase: 2,
                entries,
                drift_challenge: None,
            },
            wall,
            now,
            Some(Endpoint {
                tcp: false,
                socket: 0,
                address: receiver.transports.sockets[0].local_addr().unwrap(),
            }),
        )
        .unwrap();
    let checks = receiver.stats.signature_checks;
    let mut other = transaction;
    other[0] ^= 1;
    for (remote, expected) in [
        (Some((other, 1)), "id_mismatch"),
        (Some((transaction, 2)), "generation_mismatch"),
        (None, "remote_absent"),
    ] {
        receiver
            .enrollment
            .as_mut()
            .unwrap()
            .autonomy
            .punch
            .rounds
            .get_mut(&origin)
            .unwrap()
            .remote = remote;
        assert!(matches!(
            receiver.punch_datagram(endpoint, &probe.bytes, wall, now),
            Some(Err(Error::Autonomy(
                bee_core::AutonomyError::PunchUnsolicited
            )))
        ));
        let rejected = receiver.direct_probe_events().last().unwrap();
        assert_eq!(rejected.stage, expected);
        assert!(!rejected.verified);
        assert_eq!(receiver.stats.signature_checks, checks);
    }

    home.autonomy_tick(1006, 6000).unwrap();
    assert!(
        home.enrollment
            .as_ref()
            .unwrap()
            .autonomy
            .punch
            .deferred
            .is_empty()
    );
    // Inspect the original signed messages before letting the receiver process them.
    let mut observed = Vec::new();
    let mut bytes = [0; 2048];
    while let Ok((size, addr)) = receiver.transports.sockets[0].recv_from(&mut bytes) {
        if let Ok(e) = Envelope::decode(&bytes[..size], &receiver.trust, 1006) {
            match e.payload {
                Payload::Autonomy { record }
                    if Record::decode(&record)
                        .is_ok_and(|r| r.id() == origin && r.sequence == sequence) =>
                {
                    observed.push("announcement")
                }
                Payload::Punch { .. } if e.id == message_ids[0] => {
                    assert_eq!(known(receiver, 6000), Some(sequence));
                    assert!(matches!(
                        receiver.punch_datagram(endpoint, &probe.bytes, 1006, 6000),
                        Some(Err(Error::Autonomy(
                            bee_core::AutonomyError::PunchUnsolicited
                        )))
                    ));
                    assert_eq!(
                        receiver.direct_probe_events().last().unwrap().stage,
                        "remote_absent"
                    );
                    observed.push("punch");
                }
                Payload::Punch { .. } if message_ids[1..].contains(&e.id) => {
                    panic!("expired Punch was sent")
                }
                _ => {}
            }
        }
        receiver
            .datagram_at_from(
                0,
                addr,
                &mut bytes[..size],
                1006,
                6000,
                (true, Some(TransportKind::Udp4)),
            )
            .unwrap();
    }
    assert_eq!(observed, ["announcement", "punch"]);
    assert_eq!(
        home.relay_punch_events()
            .filter(|event| event.outcome == "submitted" && message_ids.contains(&event.message_id))
            .map(|event| (event.message_id, event.at_ms))
            .collect::<Vec<_>>(),
        [(message_ids[0], 6000)]
    );
    assert_eq!(known(receiver, 6000), Some(sequence));
    assert_eq!(
        receiver.enrollment.as_ref().unwrap().autonomy.punch.rounds[&origin].remote,
        Some((transaction, 1))
    );
    receiver
        .punch_datagram(endpoint, &probe.bytes, 1006, 6000)
        .unwrap()
        .unwrap();
    let accepted = receiver.direct_probe_events().last().unwrap();
    assert_eq!(accepted.stage, "probe");
    assert!(accepted.verified);
    assert_eq!(accepted.error, None);
}
use bee_core::control::ControlSender;
use bee_core::session::Handshake;

#[test]
fn delayed_same_endpoint_renewals_do_not_starve_a_bounded_punch_round() {
    assert_delayed_punch_renewals(2000);
    assert_delayed_punch_renewals(4000);
}

#[test]
fn announcement_after_the_last_attempt_does_not_admit_an_unaccepted_probe() {
    assert_delayed_punch_renewals(6000);
}

fn assert_delayed_punch_renewals(first_delivery: u64) {
    let mut sites = Sites::new();
    let started = std::time::Instant::now();
    sites.pump(0, 7500);
    let (sender, receiver) = (1, 2);
    let home = sites.lab.nodes[0].id();
    let peer = sites.lab.nodes[receiver].id();
    let origin = sites.lab.nodes[sender].id();
    let mut now = 7500;
    // A round only exists once the peer has a live relay.
    let (old_deadline, attempted) = loop {
        let node = &sites.lab.nodes[sender];
        let state = &node.enrollment.as_ref().unwrap().autonomy;
        assert!(
            started.elapsed() < std::time::Duration::from_secs(30),
            "waiting for a punch round at {now}ms after {:?}; rounds={:?}; relay={:?}; attempted={:?}",
            started.elapsed(),
            state.punch.rounds.keys().collect::<Vec<_>>(),
            node.punch_relay(peer, now),
            state.directory.attempted(&peer),
        );
        if let Some(round) = state.punch.rounds.get(&peer) {
            break (round.deadline, state.directory.attempted(&peer).unwrap());
        }
        now += 25;
        sites.pump(now, now);
    };
    // 中继就绪前目录可能已经用完首轮额度。按实际轮次计算退避，在两种期限前停止轮询。
    let backoff = match attempted.round {
        0 => 2000,
        1 => 4000,
        round => panic!("预热已耗用过多轮次: {round}"),
    };
    let reset = attempted.round_start.unwrap() + WINDOW + backoff;
    let end = old_deadline.min(reset) - 25;
    if now > end {
        let node = &sites.lab.nodes[sender];
        let state = &node.enrollment.as_ref().unwrap().autonomy;
        panic!(
            "punch round appeared too late at {now}ms; end={end}; rounds={:?}; relay={:?}; attempted={:?}",
            state.punch.rounds.keys().collect::<Vec<_>>(),
            node.punch_relay(peer, now),
            state.directory.attempted(&peer),
        );
    }
    sites.pump(now + 25, end);
    // 跳过退避期，避免轮询消耗新额度或提前开启下一次打洞。
    let start = old_deadline.max(reset);
    let [body, receiver_body] = [sender, receiver].map(|index| {
        let node = &sites.lab.nodes[index];
        let state = &node.enrollment.as_ref().unwrap().autonomy;
        state
            .topology
            .node_record(&node.id(), 1000 + end / 1000, end)
            .unwrap()
            .body
            .clone()
    });
    let Body::Node { endpoints, .. } = &body else {
        unreachable!()
    };
    assert_eq!(endpoints.len(), 1, "only the signed gateway is offered");
    let offered = endpoints[0].address;
    let routes = sites.lab.nodes[receiver].path_runtime.routes.clone();
    let excluded = BTreeSet::from([home]);
    let mut publication: Option<Vec<u8>> = None;
    let mut transaction = None;
    let mut target = None;
    let mut announcements = Vec::new();
    let mut accepted = 0;
    let mut last_probe = None;

    // Keep each publication one attempt behind its offer. When the first delivery
    // is at 4000 ms, the referenced version never arrives, only a signed successor.
    for offset in [0, 2000, 4000] {
        let now = start + offset;
        let wall = 1000 + now / 1000;
        // Renew the reverse hint normally; a newer signed record preserves dial history.
        let node = &mut sites.lab.nodes[receiver];
        node.sync_punches(now);
        node.publish_record(receiver_body.clone(), wall, now)
            .unwrap();
        let state = &node.enrollment.as_ref().unwrap().autonomy;
        let bytes = state
            .topology
            .node_record(&peer, wall, now)
            .unwrap()
            .encode()
            .unwrap();
        sites.lab.nodes[sender]
            .receive_autonomy(home, &bytes, wall, now)
            .unwrap();
        if let Some(bytes) = publication.take().filter(|_| offset >= first_delivery) {
            sites.lab.nodes[receiver]
                .receive_autonomy(home, &bytes, wall, now)
                .unwrap();
        }
        let node = &mut sites.lab.nodes[sender];
        node.sync_punches(now);
        // This negative case withholds a sufficient signed version, including any reusable one.
        if offset == 0 {
            node.enrollment.as_mut().unwrap().autonomy.punch.anchor = None;
        }
        node.publish_record(body.clone(), wall, now).unwrap();
        let state = &node.enrollment.as_ref().unwrap().autonomy;
        let record = state.topology.node_record(&origin, wall, now).unwrap();
        assert!(record.expires > wall + 4);
        publication = Some(record.encode().unwrap());
        let current_sequence = record.sequence;
        let directory = &mut node.enrollment.as_mut().unwrap().autonomy.directory;
        let granted = directory
            .next_family_attempt(now, &excluded, &BTreeSet::new())
            .expect("Directory grants each of the original three attempts");
        assert_eq!(granted.0, peer);
        if let Some(address) = target {
            assert_eq!(granted.1, address, "renewal adds no alternative tuple");
        } else {
            target = Some(granted.1);
        }
        assert!(node.punch_candidate(peer, granted.1, wall, now).unwrap());
        let state = &node.enrollment.as_ref().unwrap().autonomy;
        let round = &state.punch.rounds[&peer];
        let current_transaction = (round.id, state.punch.generation, round.deadline);
        if let Some(first) = transaction {
            assert_eq!(current_transaction, first, "no replacement round is opened");
        } else {
            transaction = Some(current_transaction);
            assert_eq!(round.deadline, start + WINDOW);
        }
        assert_eq!(u64::from(round.requests), offset / 2000 + 1);
        assert_eq!(round.sent.len(), 1);
        assert!(round.proved.is_empty());
        let round_id = round.id;
        let offers = [(0, 4), (2, 1)].map(|(phase, max)| {
            node.punch_payload(peer, phase, round_id, None, (wall, now), max)
                .unwrap()
        });
        let sequences = offers.each_ref().map(|payload| {
            let Payload::Punch {
                announcement,
                entries,
                ..
            } = payload
            else {
                unreachable!()
            };
            assert_eq!(entries.len(), 1);
            assert_eq!(
                crate::socket_address(entries[0].family, entries[0].port, entries[0].ip).unwrap(),
                offered
            );
            *announcement
        });
        assert_eq!(sequences[0], sequences[1]);
        announcements.push(sequences[0]);
        // Re-sign the ordinary payload for controlled delivery, without polling Gossip
        // and accidentally delivering the withheld newest NodeRecord first.
        let frames = offers.map(|payload| {
            ControlSender::default()
                .encode(&node.identity, node.trust.network, peer, &payload, wall)
                .unwrap()
        });
        let node = &mut sites.lab.nodes[receiver];
        let state = &node.enrollment.as_ref().unwrap().autonomy;
        let (seen, hints) = state.directory.current(&origin, now).unwrap();
        assert!(
            seen < current_sequence,
            "the latest renewal is still in flight"
        );
        assert_eq!(hints.len(), 1);
        assert_eq!(hints[0].address, offered);
        let raw = state.topology.node_record(&origin, wall, now).unwrap();
        assert_eq!(
            raw.sequence, seen,
            "both sequence boundaries remain in force"
        );
        assert!(raw.expires > wall);
        assert_eq!(announcements[0] <= seen, offset >= first_delivery);
        if first_delivery == 4000 && offset == first_delivery {
            assert!(
                announcements[0] < seen,
                "the referenced version was skipped"
            );
        }
        let envelope = Envelope::decode(&frames[0], &node.trust, wall).unwrap();
        let source = node.endpoint(home, now, None).unwrap();
        let result = node.receive_punch(&envelope, home, source, &frames[0], wall, now);
        if offset < first_delivery {
            assert!(matches!(
                result,
                Err(Error::Autonomy(
                    bee_core::AutonomyError::PunchNoAnnouncement
                ))
            ));
        } else {
            result.unwrap();
            accepted += 1;
        }
        last_probe = Some((frames[1].clone(), wall, now));
        assert_eq!(node.path_runtime.routes, routes);
        assert!(!node.session_engine.hop_preferred.contains_key(&origin));
        assert!(
            !node
                .session_engine
                .handshakes
                .values()
                .any(|handshake| handshake.peer == origin)
        );
    }

    let (id, generation, deadline) = transaction.unwrap();
    let node = &mut sites.lab.nodes[sender];
    let ready_at = start + 5000;
    for (ack, remote) in [(false, None), (true, None), (false, Some((id, generation)))] {
        let round = node
            .enrollment
            .as_mut()
            .unwrap()
            .autonomy
            .punch
            .rounds
            .get_mut(&peer)
            .unwrap();
        round.acknowledged = ack;
        round.remote = remote;
        node.flush_last_probes(1000 + ready_at / 1000, ready_at);
        let round = &node.enrollment.as_ref().unwrap().autonomy.punch.rounds[&peer];
        assert!(
            round.pending_probe.is_some(),
            "one-sided readiness must not send"
        );
        assert_eq!(round.tx, 5);
    }
    let round = &node.enrollment.as_ref().unwrap().autonomy.punch.rounds[&peer];
    assert_eq!(
        (round.id, round.deadline, round.requests),
        (id, deadline, 3)
    );
    assert_eq!(round.announcement, announcements.first().copied());
    assert_eq!((round.tx, round.rx), (5, 0));
    assert!(!node.session_engine.hop_preferred.contains_key(&peer));
    assert!(
        !node
            .session_engine
            .handshakes
            .values()
            .any(|handshake| handshake.peer == peer)
    );
    let directory = &mut node.enrollment.as_mut().unwrap().autonomy.directory;
    assert!(
        directory
            .next_family_attempt(start + 6000, &excluded, &BTreeSet::new())
            .is_none(),
        "same-tuple renewals do not grant a fourth attempt"
    );
    node.flush_last_probes(1000 + deadline / 1000, deadline);
    let round = &node.enrollment.as_ref().unwrap().autonomy.punch.rounds[&peer];
    assert_eq!(round.tx, 5);
    assert!(
        round.pending_probe.is_none(),
        "expiry discards the reserved probe"
    );
    assert_eq!(accepted, 3 - first_delivery / 2000);
    let node = &mut sites.lab.nodes[receiver];
    if accepted == 0 {
        let now = start + first_delivery;
        let wall = 1000 + now / 1000;
        let bytes = publication.expect("the final signed publication is still in flight");
        let sequence = Record::decode(&bytes).unwrap().sequence;
        node.receive_autonomy(home, &bytes, wall, now).unwrap();
        assert_eq!(
            node.enrollment
                .as_ref()
                .unwrap()
                .autonomy
                .directory
                .current(&origin, now)
                .map(|(seq, _)| seq),
            Some(sequence)
        );
        let (probe, _, _) = last_probe.unwrap();
        let id = bee_wire::envelope::SignedFrame::decode(&probe, bee_core::control::UDP_MAX)
            .unwrap()
            .header
            .message_id;
        let checks = node.stats.signature_checks;
        assert!(matches!(
            node.punch_datagram(
                Endpoint {
                    tcp: false,
                    socket: 0,
                    address: "127.0.0.2:9".parse().unwrap(),
                },
                &probe,
                wall,
                now,
            ),
            Some(Err(Error::Autonomy(
                bee_core::AutonomyError::PunchUnsolicited
            )))
        ));
        assert_eq!(node.direct_probe_events().count(), 0);
        let endpoint = Endpoint {
            tcp: false,
            socket: 0,
            address: offered,
        };
        assert!(matches!(
            node.punch_datagram(endpoint, &probe, wall, now),
            Some(Err(Error::Autonomy(
                bee_core::AutonomyError::PunchUnsolicited
            )))
        ));
        let event = node.direct_probe_events().next().unwrap();
        assert_eq!(event.message_id, id);
        assert_eq!(event.stage, "deadline");
        assert!(!event.verified);
        node.enrollment
            .as_mut()
            .unwrap()
            .autonomy
            .punch
            .rounds
            .remove(&origin)
            .unwrap();
        for _ in 0..=DIRECT_PROBE_EVENT_LIMIT {
            assert!(matches!(
                node.punch_datagram(endpoint, &probe, wall, now),
                Some(Err(Error::Autonomy(
                    bee_core::AutonomyError::PunchUnsolicited
                )))
            ));
        }
        assert_eq!(node.stats.signature_checks, checks);
        assert_eq!(node.direct_probe_events().count(), DIRECT_PROBE_EVENT_LIMIT);
        assert!(node.direct_probe_events().all(|event| event.peer == origin
            && event.message_id == id
            && event.stage == "round"
            && !event.verified
            && event.error == Some("PUNCH_UNSOLICITED")));
        assert!(!node.session_engine.hop_preferred.contains_key(&origin));
        return;
    }
    let round = &node.enrollment.as_ref().unwrap().autonomy.punch.rounds[&origin];
    assert_eq!(round.remote, Some((id, generation)));
    assert_eq!(u64::from(round.rx), accepted);
    assert!(
        round.sent.is_empty(),
        "control reception grants no dial credit"
    );
    assert!(round.proved.is_empty());
    assert!(round.responses.is_empty());
    let (bytes, wall, now) = last_probe.unwrap();
    let envelope = Envelope::decode(&bytes, &node.trust, wall).unwrap();
    let checks = node.stats.signature_checks;
    assert!(matches!(
        node.punch_direct(
            Endpoint {
                tcp: false,
                socket: 0,
                address: "127.0.0.2:9".parse().unwrap(),
            },
            &bytes,
            &envelope.payload,
            wall,
            now,
            &mut "round",
        ),
        Err(Error::Autonomy(
            bee_core::AutonomyError::PunchUnannouncedEndpoint
        ))
    ));
    assert_eq!(node.stats.signature_checks, checks);
    assert_eq!(node.path_runtime.routes, routes);
    assert!(!node.session_engine.hop_preferred.contains_key(&origin));
    assert!(
        !node
            .session_engine
            .handshakes
            .values()
            .any(|handshake| handshake.peer == origin)
    );
    let node = &mut sites.lab.nodes[sender];
    assert!(matches!(
        node.punch_payload(peer, 2, id, None, (wall + 30, now + 30_000), 1),
        Err(Error::Autonomy(bee_core::AutonomyError::PunchNoPublication))
    ));
    let (current, _) = node.punch_entries(wall, now).unwrap();
    // Exercise rollback rejection against a real current record, not a forged publication.
    node.enrollment
        .as_mut()
        .unwrap()
        .autonomy
        .punch
        .rounds
        .get_mut(&peer)
        .unwrap()
        .announcement = Some(current + 1);
    assert!(matches!(
        node.punch_payload(peer, 0, id, None, (wall, now), 4),
        Err(Error::Autonomy(bee_core::AutonomyError::PunchNoPublication))
    ));
}

#[test]
fn signed_filtered_candidate_does_not_block_remote_rendezvous_or_grant_dial_credit() {
    let mut sites = Sites::new();
    sites.pump(0, 7500);
    let victim = if sites.lab.nodes[1].id() < sites.lab.nodes[2].id() {
        1
    } else {
        2
    };
    let sender = 3 - victim;
    let home = sites.lab.nodes[0].id();
    let peer = sites.lab.nodes[sender].id();
    let now = pump_until(
        &mut sites,
        7500,
        "signed gateway candidate and home endpoint",
        |sites, now| {
            let publisher = &sites.lab.nodes[sender];
            let observations = publisher.bootstrap_observations(now);
            let signed_gateway = publisher
                .enrollment
                .as_ref()
                .unwrap()
                .autonomy
                .topology
                .node_record(&peer, 1000 + now / 1000, now)
                .is_some_and(|record| match &record.body {
                    Body::Node { endpoints, .. } => endpoints.iter().any(|hint| {
                        observations.iter().any(|fact| {
                            fact.bootstrap == home && fact.external_addr == hint.address
                        })
                    }),
                    _ => false,
                });
            signed_gateway && sites.lab.nodes[victim].endpoint(home, now, None).is_ok()
        },
    );
    let wall = 1000 + now / 1000;
    // Wildcard fixture bindings normally hide this case. Keep a real local alias visible
    // to receive_autonomy without changing the translator or omitting the offered entry.
    let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    socket.set_nonblocking(true).unwrap();
    let excluded = socket.local_addr().unwrap();
    sites.lab.nodes[victim]
        .transports
        .sockets
        .push(crate::runtime::Io::new(socket));
    sites.lab.nodes[victim].sync_punches(now);
    // Adding a local binding now preserves unrelated rounds. This test starts from a clean
    // rendezvous so its signed-candidate rejection is the only thing under test.
    sites.lab.nodes[victim]
        .enrollment
        .as_mut()
        .unwrap()
        .autonomy
        .punch
        .rounds
        .remove(&peer);
    sites.lab.nodes[victim]
        .enrollment
        .as_mut()
        .unwrap()
        .autonomy
        .directory
        .remove(&peer);

    let publisher = &mut sites.lab.nodes[sender];
    let mut body = publisher
        .enrollment
        .as_ref()
        .unwrap()
        .autonomy
        .topology
        .node_record(&peer, wall, now)
        .unwrap()
        .body
        .clone();
    let Body::Node { endpoints, .. } = &mut body else {
        unreachable!()
    };
    assert_eq!(endpoints.len(), 1, "the fixture announces its gateway");
    let usable = endpoints[0].address;
    assert_ne!(usable, excluded);
    endpoints.push(EndpointHint {
        address: excluded,
        transport: TransportKind::Udp4,
        priority: 1,
    });
    // Use the ordinary signed local publication and candidate projection, not a Directory edit.
    publisher.publish_record(body, wall, now).unwrap();
    let (announcement, entries) = publisher.punch_entries(wall, now).unwrap();
    assert_eq!(entries.len(), 2);
    let publication = publisher
        .enrollment
        .as_ref()
        .unwrap()
        .autonomy
        .topology
        .node_record(&peer, wall, now)
        .unwrap()
        .encode()
        .unwrap();
    let id = [0x6d; 16];
    let generation = 7;
    let request = Payload::Punch {
        id,
        generation,
        announcement,
        expires: wall + 20,
        phase: 0,
        entries,
        drift_challenge: None,
    };
    let mut future = request.clone();
    if let Payload::Punch { announcement, .. } = &mut future {
        *announcement += 1;
    }
    let mut unannounced = request.clone();
    if let Payload::Punch { entries, .. } = &mut unannounced {
        let (family, port, ip) = crate::address_fields("127.0.0.2:9".parse().unwrap());
        entries.truncate(1);
        entries[0].family = family;
        entries[0].port = port;
        entries[0].ip = ip;
    }
    let mut filtered_probe = request.clone();
    if let Payload::Punch { phase, entries, .. } = &mut filtered_probe {
        *phase = 2;
        entries.remove(0);
    }
    let frames = [request, future, unannounced, filtered_probe].map(|payload| {
        ControlSender::default()
            .encode(
                &sites.lab.nodes[sender].identity,
                sites.lab.nodes[victim].trust.network,
                sites.lab.nodes[victim].id(),
                &payload,
                wall,
            )
            .unwrap()
    });
    let node = &mut sites.lab.nodes[victim];
    let envelopes = frames
        .each_ref()
        .map(|raw| Envelope::decode(raw, &node.trust, wall).unwrap());
    let arrival = Endpoint {
        tcp: false,
        socket: 0,
        address: node.endpoint(home, now, None).unwrap(),
    };
    let receive = |node: &mut Node, index: usize, ingress| {
        node.control_at(
            &envelopes[index],
            ingress,
            (arrival, true),
            &frames[index],
            wall,
            now,
        )
    };
    let sends = (node.stats.udp_sent_frames, node.stats.tcp_sent_frames);
    assert!(matches!(
        receive(node, 0, peer),
        Err(Error::Autonomy(
            bee_core::AutonomyError::PunchRequiresAuthenticatedIngress
        ))
    ));
    assert!(
        node.punch_announcement_rejections()
            .iter()
            .all(|event| event.message_id != envelopes[0].id)
    );
    assert!(matches!(
        receive(node, 0, home),
        Err(Error::Autonomy(
            bee_core::AutonomyError::PunchNoAnnouncement
        ))
    ));
    let snapshot = node.punch_announcement_rejections();
    let unavailable = snapshot.last().unwrap();
    assert_eq!((unavailable.peer, unavailable.ingress), (peer, home));
    assert_eq!(unavailable.message_id, envelopes[0].id);
    assert_eq!(unavailable.source, arrival.address);
    assert_eq!((unavailable.at_ms, unavailable.phase), (now, 0));
    assert_eq!(unavailable.referenced_sequence, announcement);
    assert_eq!(unavailable.directory_sequence, None);
    assert_eq!(unavailable.directory_candidates, None);
    node.receive_autonomy(home, &publication, wall, now)
        .unwrap();
    let state = &node.enrollment.as_ref().unwrap().autonomy;
    let raw = state.topology.node_record(&peer, wall, now).unwrap();
    let Body::Node { endpoints, .. } = &raw.body else {
        unreachable!()
    };
    assert_eq!(endpoints.len(), 2);
    assert!(endpoints.iter().any(|hint| hint.address == excluded));
    let (sequence, hints) = state.directory.current(&peer, now).unwrap();
    assert_eq!(sequence, announcement);
    assert_eq!(hints.len(), 1);
    assert_eq!(hints[0].address, usable);
    assert!(node.autonomy_udp_permitted(peer, usable));
    for (index, reason) in [
        (1, "PUNCH_NO_ANNOUNCEMENT"),
        (2, "PUNCH_UNANNOUNCED_ENDPOINT"),
    ] {
        assert!(matches!(
            receive(node, index, home),
            Err(error) if error.code() == reason
        ));
    }
    // Unrelated errors must not overwrite the signed sequence rejection.
    let snapshot = serde_json::to_value(node.punch_announcement_rejections()).unwrap();
    let lagging = snapshot.as_array().unwrap().last().unwrap();
    assert_eq!(lagging["message_id"], serde_json::json!(envelopes[1].id));
    assert_eq!(lagging["referenced_sequence"], announcement + 1);
    assert_eq!(lagging["directory_sequence"], announcement);
    assert_eq!(lagging["directory_candidates"], 1);
    assert_eq!(lagging["node_sequence"], announcement);
    for _ in 1..ANNOUNCEMENT_REJECTION_LIMIT {
        assert!(matches!(
            receive(node, 1, home),
            Err(Error::Autonomy(
                bee_core::AutonomyError::PunchNoAnnouncement
            ))
        ));
    }
    let snapshot = node.punch_announcement_rejections();
    assert_eq!(snapshot.len(), ANNOUNCEMENT_REJECTION_LIMIT);
    assert!(
        snapshot
            .iter()
            .all(|event| event.message_id == envelopes[1].id)
    );
    assert_eq!(
        (node.stats.udp_sent_frames, node.stats.tcp_sent_frames),
        sends
    );
    assert!(
        !node
            .enrollment
            .as_ref()
            .unwrap()
            .autonomy
            .punch
            .contains(&peer)
    );
    assert!(!node.session_engine.hop_preferred.contains_key(&peer));
    assert!(
        !node
            .session_engine
            .handshakes
            .values()
            .any(|handshake| handshake.peer == peer)
    );
    let routes = node.path_runtime.routes.clone();
    receive(node, 0, home)
        .expect("a signed but locally filtered extra candidate must not veto rendezvous");
    // Signed offer membership must not authorize a probe whose actual source was filtered.
    let before = (
        node.stats.signature_checks,
        node.stats.udp_sent_frames,
        node.stats.tcp_sent_frames,
        node.signer.remaining(),
    );
    assert!(matches!(
        node.punch_direct(
            Endpoint {
                tcp: false,
                socket: 0,
                address: excluded,
            },
            &frames[3],
            &envelopes[3].payload,
            wall,
            now,
            &mut "round",
        ),
        Err(Error::Autonomy(
            bee_core::AutonomyError::PunchUnannouncedEndpoint
        ))
    ));
    assert_eq!(
        (
            node.stats.signature_checks,
            node.stats.udp_sent_frames,
            node.stats.tcp_sent_frames,
            node.signer.remaining(),
        ),
        before
    );
    assert!(
        node.punch_announcement_rejections()
            .iter()
            .all(|event| event.message_id == envelopes[1].id)
    );
    let state = &node.enrollment.as_ref().unwrap().autonomy;
    let round = &state.punch.rounds[&peer];
    assert_eq!(round.remote, Some((id, generation)));
    assert!(
        round.sent.is_empty(),
        "a remote proposal grants no tuple credit"
    );
    assert!(round.proved.is_empty());
    assert!(round.responses.is_empty());
    let (_, hints) = state.directory.current(&peer, now).unwrap();
    assert_eq!(hints.len(), 1);
    assert_eq!(hints[0].address, usable);
    assert_eq!(node.path_runtime.routes, routes);
    assert!(!node.session_engine.hop_preferred.contains_key(&peer));
    assert!(
        !node
            .session_engine
            .handshakes
            .values()
            .any(|handshake| handshake.peer == peer)
    );
    assert!(node.transports.neighbors.get(&peer).is_none_or(|neighbor| {
        !neighbor.endpoints.contains(&excluded)
            && !neighbor
                .validated
                .keys()
                .any(|(_, address)| *address == excluded)
    }));
}

fn probe_ack_frame(
    sites: &Sites,
    victim: usize,
    socket: usize,
    now: u64,
) -> (Endpoint, CandidatePairKey, Vec<u8>, Payload) {
    let sender = 3 - victim;
    let peer = sites.lab.nodes[sender].id();
    let node = &sites.lab.nodes[victim];
    let round = &node.enrollment.as_ref().unwrap().autonomy.punch.rounds[&peer];
    let endpoint = Endpoint {
        tcp: false,
        socket,
        address: round
            .sent
            .iter()
            .find(|pair| pair.local_socket == socket)
            .unwrap_or_else(|| panic!("socket {socket} has a sent pair for this round"))
            .remote_address,
    };
    let pair = node.punch_pair(endpoint).expect("local socket");
    assert!(
        round.sent.contains(&pair),
        "only an actually probed pair can be proved"
    );
    let (announcement, _) = node
        .enrollment
        .as_ref()
        .unwrap()
        .autonomy
        .directory
        .current(&peer, now)
        .unwrap();
    let wall = 1000 + now / 1000;
    let (_, entries) = sites.lab.nodes[sender].punch_entries(wall, now).unwrap();
    let payload = Payload::Punch {
        id: round.id,
        generation: round.remote.unwrap().1,
        announcement,
        expires: wall + 13,
        phase: 3,
        entries,
        drift_challenge: None,
    };
    let bytes = ControlSender::default()
        .encode(
            &sites.lab.nodes[sender].identity,
            node.trust.network,
            node.id(),
            &payload,
            wall,
        )
        .unwrap();
    (endpoint, pair, bytes, payload)
}

fn deliver_probe_ack(sites: &mut Sites, victim: usize, socket: usize, now: u64) -> Endpoint {
    let peer = sites.lab.nodes[3 - victim].id();
    let (endpoint, pair, bytes, payload) = probe_ack_frame(sites, victim, socket, now);
    let node = &mut sites.lab.nodes[victim];
    node.punch_direct(
        endpoint,
        &bytes,
        &payload,
        1000 + now / 1000,
        now,
        &mut "round",
    )
    .unwrap();
    let round = &node.enrollment.as_ref().unwrap().autonomy.punch.rounds[&peer];
    assert!(round.proved.contains(&pair));
    assert_eq!(node.neighbor_epoch(peer), None);
    endpoint
}

fn probe_ready(sites: &Sites, victim: usize) -> bool {
    let peer = sites.lab.nodes[3 - victim].id();
    let node = &sites.lab.nodes[victim];
    node.enrollment
        .as_ref()
        .unwrap()
        .autonomy
        .punch
        .rounds
        .get(&peer)
        .is_some_and(|round| {
            round.remote.is_some() && round.sent.iter().any(|pair| pair.local_socket == 0)
        })
}

enum DriftReplyCase {
    Cleared,
    WrongChallenge,
    OtherPair,
}

fn assert_drift_reply_rejected(case: DriftReplyCase) {
    let mut sites = Sites::new();
    sites.pump(0, 7500);
    let home = sites.lab.nodes[1].id();
    let work = sites.lab.nodes[2].id();
    let now = pump_until(
        &mut sites,
        7500,
        "双方已协商轮次且普通探测已发送",
        |sites, _| {
            let punch = &sites.lab.nodes[1]
                .enrollment
                .as_ref()
                .unwrap()
                .autonomy
                .punch;
            punch
                .rounds
                .get(&work)
                .is_some_and(|round| round.both_ready() && !round.sent.is_empty())
        },
    );
    let wall = 1000 + now / 1000;
    let sender = &mut sites.lab.nodes[2];
    let tx = sender.enrollment.as_ref().unwrap().autonomy.punch.rounds[&home].id;
    let request = sender
        .punch_payload(home, 2, tx, None, (wall, now), 1)
        .unwrap();
    let bytes = ControlSender::default()
        .encode(&sender.identity, sender.trust.network, home, &request, wall)
        .unwrap();

    // 专用回环端口代替 NAT 的映射；保留 socket，避免与夹具中的其他端口重合。
    let translated = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let endpoint = Endpoint {
        tcp: false,
        socket: 0,
        address: translated.local_addr().unwrap(),
    };
    let receiver = &mut sites.lab.nodes[1];
    let pair = receiver.punch_pair(endpoint).unwrap();
    let punch = &receiver.enrollment.as_ref().unwrap().autonomy.punch;
    let ordinary = *punch.rounds[&work].sent.first().unwrap();
    assert_ne!(ordinary, pair);
    receiver
        .punch_datagram(endpoint, &bytes, wall, now)
        .unwrap()
        .unwrap();
    let punch = &receiver.enrollment.as_ref().unwrap().autonomy.punch;
    let obs = punch.drift(work, now).unwrap();
    let (round_id, challenge) = (obs.round, obs.challenge);
    assert_eq!(
        (obs.remote, obs.socket, obs.generation),
        (pair.remote_address, pair.local_socket, pair.generation)
    );
    assert!(
        punch
            .reverse_checks
            .iter()
            .any(|c| c.peer == work && c.pair == pair && c.drift)
    );
    receiver.flush_reverse_checks(wall, now);
    translated
        .set_read_timeout(Some(std::time::Duration::from_secs(1)))
        .unwrap();
    let mut frame = [0u8; bee_core::control::UDP_MAX];
    // 该端口只收到对入站 phase 2 的应答，以及本方独立发出的反向挑战。
    for phase in [3, 2] {
        let len = translated.recv(&mut frame).unwrap();
        let message = Envelope::decode(&frame[..len], &receiver.trust, wall).unwrap();
        assert_eq!((message.origin, message.recipient), (home, work));
        let Payload::Punch {
            id,
            phase: actual,
            drift_challenge,
            ..
        } = message.payload
        else {
            panic!("预期收到 Punch");
        };
        assert_eq!(actual, phase);
        if phase == 2 {
            assert_eq!((id, drift_challenge), (round_id, Some(challenge)));
        }
    }

    let punch = &mut receiver.enrollment.as_mut().unwrap().autonomy.punch;
    let round = &punch.rounds[&work];
    assert!(round.deadline > now + 1 && round.id == round_id);
    assert!(round.sent.contains(&pair) && round.drift_sent.contains(&pair));
    assert!(round.sent.contains(&ordinary) && !round.drift_sent.contains(&ordinary));
    let (target, echo, error) = match case {
        DriftReplyCase::Cleared => {
            // 只让观察到期，保持轮次和已发送记录有效，避免因整轮到期而误通过。
            punch.drift.get_mut(&work).unwrap().expires_at_ms = now + 1;
            punch.expire_drift(now + 1);
            assert!(!punch.drift.contains_key(&work));
            assert!(punch.rounds[&work].drift_sent.contains(&pair));
            (pair, None, "PUNCH_DRIFT_CHALLENGE_UNVERIFIABLE")
        }
        DriftReplyCase::WrongChallenge => {
            let mut wrong = challenge;
            wrong[0] ^= 1;
            (pair, Some(wrong), "PUNCH_DRIFT_CHALLENGE_MISMATCH")
        }
        DriftReplyCase::OtherPair => (
            ordinary,
            Some(challenge),
            "PUNCH_DRIFT_CHALLENGE_UNEXPECTED",
        ),
    };
    let clean = |node: &Node| {
        let round = &node.enrollment.as_ref().unwrap().autonomy.punch.rounds[&work];
        assert!(!round.proved.contains(&target));
        assert!(
            !node
                .session_engine
                .handshakes
                .values()
                .any(|h| h.peer == work)
        );
    };
    clean(receiver);
    let result = receiver.accept_punch_response(work, target, round_id, echo, wall, now + 1);
    assert!(
        matches!(&result, Err(actual) if actual.code() == error),
        "{result:?}"
    );
    clean(receiver);
}

#[test]
fn a_cleared_drift_observation_never_accepts_an_unchallenged_answer() {
    assert_drift_reply_rejected(DriftReplyCase::Cleared);
}

#[test]
fn a_wrong_drift_challenge_is_rejected() {
    assert_drift_reply_rejected(DriftReplyCase::WrongChallenge);
}

#[test]
fn a_challenge_without_a_drift_probe_is_rejected() {
    assert_drift_reply_rejected(DriftReplyCase::OtherPair);
}

fn assert_proved_second_socket_starts_neighbor_authentication(lower_id: bool) {
    let mut sites = Sites::new();
    let victim = if (sites.lab.nodes[1].id() < sites.lab.nodes[2].id()) == lower_id {
        1
    } else {
        2
    };
    sites.bind_direct_socket(victim - 1);
    let started = std::time::Instant::now();
    sites.pump(0, 7500);
    let peer = sites.lab.nodes[3 - victim].id();
    let mut now = 7500;
    loop {
        let node = &sites.lab.nodes[victim];
        let punch = &node.enrollment.as_ref().unwrap().autonomy.punch;
        let round = punch.rounds.get(&peer);
        assert!(
            now < 80_000 && started.elapsed() < std::time::Duration::from_secs(30),
            "waiting for socket 1 probe at {now}ms after {:?}; bindings={:?}; \
             round={:?}; status={:?}; stats={:?}",
            started.elapsed(),
            punch.bindings,
            round.map(|round| (
                round.deadline,
                round.requests,
                round.acknowledged,
                round.remote,
                &round.attempted,
                &round.sent,
                round
                    .pending_probe
                    .map(|pending| (pending.pair, pending.repeat_until)),
            )),
            node.punch_status(now),
            node.stats,
        );
        if round.is_some_and(|round| {
            round.remote.is_some() && round.sent.iter().any(|pair| pair.local_socket == 1)
        }) {
            break;
        }
        now += 25;
        sites.pump(now, now);
    }
    let endpoint = deliver_probe_ack(&mut sites, victim, 1, now);
    let node = &sites.lab.nodes[victim];
    let handshake = node
        .session_engine
        .handshakes
        .values()
        .find(|h| h.peer == peer && h.mode == Mode::NeighborAuth)
        .expect("one-sided signed proof should start NeighborAuth");
    assert_eq!(handshake.socket, 1);
    assert_eq!(handshake.address, Some(endpoint.address));
    assert!(!node.session_engine.hop_preferred.contains_key(&peer));
}

#[test]
fn proved_second_socket_is_preserved_by_neighbor_authentication() {
    assert_proved_second_socket_starts_neighbor_authentication(true);
}

#[test]
fn higher_id_with_the_only_proof_starts_neighbor_authentication() {
    assert_proved_second_socket_starts_neighbor_authentication(false);
}

#[test]
fn crossed_proofs_converge_on_one_neighbor_epoch() {
    let mut sites = Sites::new();
    sites.pump(0, 7500);
    let now = pump_until(
        &mut sites,
        7500,
        "crossed proofs on both peers",
        |sites, _| probe_ready(sites, 1) && probe_ready(sites, 2),
    );
    // Both endpoints have started the real handshake before either receives the other's INIT.
    for (local, remote) in [(1, 2), (2, 1)] {
        deliver_probe_ack(&mut sites, local, 0, now);
        let peer = sites.lab.nodes[remote].id();
        assert!(
            sites.lab.nodes[local]
                .session_engine
                .handshakes
                .values()
                .any(|h| h.peer == peer && h.initiator && h.mode == Mode::NeighborAuth)
        );
    }
    sites.direct = true;
    sites.pump(now + 25, now + 7500);
    let [a, b] = [sites.lab.nodes[1].id(), sites.lab.nodes[2].id()];
    let epoch = sites.lab.nodes[1]
        .neighbor_epoch(b)
        .expect("crossed NeighborAuth completes");
    assert_eq!(sites.lab.nodes[2].neighbor_epoch(a), Some(epoch));
    for (node, peer) in [(&sites.lab.nodes[1], b), (&sites.lab.nodes[2], a)] {
        assert_eq!(
            node.session_engine
                .hop_keys
                .keys()
                .filter(|(id, _)| *id == peer)
                .count(),
            1
        );
    }
}

/// A phase-3 probe ACK on the exact tuple this Node already authenticated must not open a second
/// NeighborAuth: a new Hop epoch retires the labels and INSTALL in flight on the current one.
/// Reachability is not enough, so an expired tuple or a missing HopAuth still needs the chain.
#[test]
fn acknowledged_probe_on_authenticated_validation_does_not_restart_neighbor_authentication() {
    let mut sites = Sites::new();
    sites.pump(0, 7500);
    let victim = if sites.lab.nodes[1].id() < sites.lab.nodes[2].id() {
        1
    } else {
        2
    };
    let sender = 3 - victim;
    let peer = sites.lab.nodes[sender].id();
    let local = sites.lab.nodes[victim].id();
    let now = pump_until(
        &mut sites,
        7500,
        "authenticated validation probe",
        |sites, _| probe_ready(sites, victim),
    );
    let wall = 1000 + now / 1000;
    let later = now + 25;
    let (id, remote_generation, round_sent) = {
        let round = &sites.lab.nodes[victim]
            .enrollment
            .as_ref()
            .expect("the fixture is a member")
            .autonomy
            .punch
            .rounds[&peer];
        assert!(
            round.deadline > later,
            "the round outlives every call in this test"
        );
        let remote = round
            .remote
            .expect("the rendezvous completed on both sides");
        (round.id, remote.1, round.sent.clone())
    };
    let (announcement, hints) = sites.lab.nodes[victim]
        .enrollment
        .as_ref()
        .unwrap()
        .autonomy
        .directory
        .current(&peer, now)
        .expect("current signed announcement");
    // Copy the announced UDP candidates out so the mutable borrow below is the only one left.
    let announced: Vec<(std::net::SocketAddr, u16)> = hints
        .iter()
        .filter(|hint| matches!(hint.transport, TransportKind::Udp4 | TransportKind::Udp6))
        .map(|hint| (hint.address, hint.priority))
        .collect();
    // Only a tuple this round charged and the peer still announces passes the phase-3 guards.
    let pair = round_sent
        .iter()
        .copied()
        .find(|sent| {
            announced
                .iter()
                .any(|(address, _)| *address == sent.remote_address)
        })
        .expect("the probed tuple is announced");
    let endpoint = pair.endpoint();
    let priority = announced
        .iter()
        .find(|(address, _)| *address == endpoint.address)
        .expect("selected from the announced hints")
        .1;
    let (family, port, ip) = crate::address_fields(endpoint.address);
    let entry = Candidate {
        id: 1,
        family,
        transport: 1,
        kind: 1,
        priority,
        port,
        ip,
    };
    let payload = Payload::Punch {
        id,
        generation: remote_generation,
        announcement,
        expires: wall + 20,
        phase: 3,
        entries: vec![entry],
        drift_challenge: None,
    };
    // Three independently signed frames carrying that identical ACK, one per call below.
    let frames: [Vec<u8>; 3] = std::array::from_fn(|_| {
        ControlSender::default()
            .encode(
                &sites.lab.nodes[sender].identity,
                sites.lab.nodes[victim].trust.network,
                local,
                &payload,
                wall,
            )
            .unwrap()
    });
    // A real completed NeighborAuth for this peer; only its live tuple and the probe are arranged.
    let trust = sites.lab.nodes[victim].trust.clone();
    let remote = &sites.lab.nodes[sender].identity;
    let handshake = [0x5a; 16];
    let mut initiator = Handshake::new_neighbor(
        &sites.lab.nodes[victim].identity,
        &trust,
        peer,
        true,
        handshake,
        wall,
    )
    .unwrap();
    let mut responder =
        Handshake::new_neighbor(remote, &trust, local, false, handshake, wall).unwrap();
    responder
        .read(&initiator.write().unwrap(), &trust, wall)
        .unwrap();
    initiator
        .read(&responder.write().unwrap(), &trust, wall)
        .unwrap();
    responder
        .read(&initiator.write().unwrap(), &trust, wall)
        .unwrap();
    let session = initiator.finish_neighbor().unwrap();
    let epoch = session.send.epoch();
    let node = &mut sites.lab.nodes[victim];
    // Steady state for the property under test: a half-open attempt would hide the branch.
    assert!(
        !node
            .session_engine
            .handshakes
            .values()
            .any(|h| h.peer == peer && h.mode == Mode::NeighborAuth),
        "a half-open attempt would hide the branch under test"
    );
    assert!(
        !node.session_engine.hop_preferred.contains_key(&peer),
        "the fixture has not authenticated this peer directly yet"
    );
    node.session_engine.hop_preferred.insert(peer, epoch);
    node.session_engine.hop_keys.insert((peer, epoch), session);
    let neighbor = node
        .transports
        .neighbors
        .get_mut(&peer)
        .expect("direct peer of this round");
    neighbor
        .validated
        .insert((endpoint.socket, endpoint.address), now + 30_000);
    neighbor.endpoints.insert(endpoint.address);
    node.enrollment
        .as_mut()
        .unwrap()
        .autonomy
        .punch
        .rounds
        .get_mut(&peer)
        .expect("captured round")
        .sent
        .insert(pair);
    let sent = (
        node.stats.udp_sent_frames,
        node.stats.tcp_sent_frames,
        node.session_engine.handshakes.len(),
        node.signer.remaining(),
        node.pending.len(),
    );
    let checks = node.stats.signature_checks;
    let received = node.enrollment.as_ref().unwrap().autonomy.punch.rounds[&peer].rx;
    node.punch_direct(endpoint, &frames[0], &payload, wall, now, &mut "round")
        .unwrap();
    let round = &node.enrollment.as_ref().unwrap().autonomy.punch.rounds[&peer];
    assert!(round.proved.contains(&pair), "the ACK is still recorded");
    assert_eq!(round.rx, received + 1);
    let restarted = node
        .session_engine
        .handshakes
        .values()
        .any(|h| h.peer == peer && h.mode == Mode::NeighborAuth);
    assert!(!restarted, "a validated probe ACK restarted NeighborAuth");
    assert_eq!(node.stats.signature_checks, checks + 1);
    assert_eq!(
        (
            node.stats.udp_sent_frames,
            node.stats.tcp_sent_frames,
            node.session_engine.handshakes.len(),
            node.signer.remaining(),
            node.pending.len(),
        ),
        sent,
        "a healthy probe ACK starts no NeighborAuth and sends nothing"
    );
    assert_eq!(node.session_engine.hop_preferred.get(&peer), Some(&epoch));
    assert!(node.session_engine.hop_keys.contains_key(&(peer, epoch)));
    // The same ACK on a tuple whose validation has just run out still starts the original chain.
    node.transports
        .neighbors
        .get_mut(&peer)
        .unwrap()
        .validated
        .insert((endpoint.socket, endpoint.address), now);
    node.punch_direct(endpoint, &frames[1], &payload, wall, later, &mut "round")
        .unwrap();
    assert!(
        node.session_engine
            .handshakes
            .values()
            .any(|h| h.peer == peer && h.mode == Mode::NeighborAuth),
        "an expired tuple still needs the original chain"
    );
    // Reachability alone cannot suppress the required Noise: drop only this artificial attempt,
    // then keep the exact tuple live while removing the completed HopAuth.
    let started: BTreeSet<_> = node
        .session_engine
        .handshakes
        .iter()
        .filter(|(_, h)| h.peer == peer && h.mode == Mode::NeighborAuth)
        .map(|(id, _)| *id)
        .collect();
    assert_eq!(started.len(), 1, "one original chain was started");
    node.discard_initial_handshakes(&started);
    assert!(
        !node
            .session_engine
            .handshakes
            .values()
            .any(|h| h.peer == peer && h.mode == Mode::NeighborAuth)
    );
    node.session_engine.hop_preferred.remove(&peer);
    node.session_engine
        .hop_keys
        .retain(|(owner, _), _| *owner != peer);
    node.transports
        .neighbors
        .get_mut(&peer)
        .unwrap()
        .validated
        .insert((endpoint.socket, endpoint.address), later + 30_000);
    node.punch_direct(endpoint, &frames[2], &payload, wall, later, &mut "round")
        .unwrap();
    let opened = node
        .session_engine
        .handshakes
        .values()
        .find(|h| h.peer == peer && h.mode == Mode::NeighborAuth)
        .expect("a live tuple without a completed HopAuth still needs Noise");
    assert_eq!(opened.socket, endpoint.socket);
    assert_eq!(opened.address, Some(endpoint.address));
    assert!(node.neighbor_epoch(peer).is_none());
}

#[test]
fn fresh_remote_request_during_backoff_does_not_revive_old_ids_or_grant_credit() {
    let mut sites = Sites::new();
    let started = std::time::Instant::now();
    sites.pump(0, 7500);
    let peer = sites.lab.nodes[2].id();
    let home = sites.lab.nodes[0].id();
    let mut now = 7500;
    // A round and its remote transaction require a live relay; fixed simulated time is not enough.
    loop {
        let node = &sites.lab.nodes[1];
        let state = &node.enrollment.as_ref().unwrap().autonomy;
        let round = state.punch.rounds.get(&peer);
        if round.is_some_and(|round| {
            round.deadline > now && round.announcement.is_some() && round.remote.is_some()
        }) {
            break;
        }
        assert!(
            started.elapsed() < std::time::Duration::from_secs(30),
            "waiting for a completed punch round at {now}ms after {:?}; rounds={:?}; relay={:?}; attempted={:?}",
            started.elapsed(),
            state.punch.rounds.keys().collect::<Vec<_>>(),
            node.punch_relay(peer, now),
            state.directory.attempted(&peer),
        );
        now += 25;
        sites.pump(now, now);
    }
    let wall = 1000 + now / 1000;
    let node = &sites.lab.nodes[1];
    let round = node
        .enrollment
        .as_ref()
        .unwrap()
        .autonomy
        .punch
        .rounds
        .get(&peer)
        .expect("the punch round is ready");
    let old_local = round.id;
    let old_announcement = round.announcement.unwrap();
    let (old_remote, generation) = round.remote.unwrap();
    let (announcement, _) = node
        .enrollment
        .as_ref()
        .unwrap()
        .autonomy
        .directory
        .current(&peer, now)
        .unwrap();
    let (_, entries) = sites.lab.nodes[2].punch_entries(wall, now).unwrap();
    let request = Payload::Punch {
        id: old_remote,
        generation,
        announcement,
        expires: wall + 13,
        phase: 0,
        entries,
        drift_challenge: None,
    };
    let mut fresh = request.clone();
    if let Payload::Punch { id, .. } = &mut fresh {
        id[0] ^= 1;
    }
    let mut late_ack = request.clone();
    if let Payload::Punch { id, phase, .. } = &mut late_ack {
        *id = old_local;
        *phase = 1;
    }
    let packets = [request, fresh, late_ack].map(|payload| {
        ControlSender::default()
            .encode(
                &sites.lab.nodes[2].identity,
                node.trust.network,
                node.id(),
                &payload,
                wall,
            )
            .unwrap()
    });
    let node = &mut sites.lab.nodes[1];
    let state = &node.enrollment.as_ref().unwrap().autonomy;
    let body = state
        .topology
        .node_record(&node.id(), wall, now)
        .unwrap()
        .body
        .clone();
    // Keep the fresh request test on the path where the prior publication cannot be cited.
    node.enrollment.as_mut().unwrap().autonomy.punch.anchor = None;
    node.publish_record(body, wall, now).unwrap();
    let (renewed, _) = node.punch_entries(wall, now).unwrap();
    assert!(renewed > old_announcement);
    node.enrollment
        .as_mut()
        .unwrap()
        .autonomy
        .punch
        .rounds
        .get_mut(&peer)
        .unwrap()
        .deadline = now;
    node.sync_punches(now);
    let excluded = BTreeSet::from([home]);
    assert!(
        node.enrollment
            .as_mut()
            .unwrap()
            .autonomy
            .directory
            .next_family_attempt(now, &excluded, &BTreeSet::new())
            .is_none()
    );
    let source = node.endpoint(home, now, None).unwrap();
    let old = Envelope::decode(&packets[0], &node.trust, wall).unwrap();
    assert!(matches!(
        node.receive_punch(&old, home, source, &packets[0], wall, now),
        Err(Error::Autonomy(bee_core::AutonomyError::PunchExpired))
    ));
    let fresh = Envelope::decode(&packets[1], &node.trust, wall).unwrap();
    node.receive_punch(&fresh, home, source, &packets[1], wall, now)
        .unwrap();
    let round = &node.enrollment.as_ref().unwrap().autonomy.punch.rounds[&peer];
    let (id, deadline) = (round.id, round.deadline);
    assert_ne!(id, old_local);
    assert_eq!(round.announcement, Some(renewed));
    assert!(round.sent.is_empty());
    assert!(deadline <= now + WINDOW);
    // Exercise idempotence even before the outer CONTROL replay cache filters duplicates.
    for _ in 0..5 {
        node.receive_punch(&fresh, home, source, &packets[1], wall, now)
            .unwrap();
    }
    assert!(
        node.receive_punch(&old, home, source, &packets[0], wall, now)
            .is_err()
    );
    let late = Envelope::decode(&packets[2], &node.trust, wall).unwrap();
    assert!(
        node.receive_punch(&late, home, source, &packets[2], wall, now)
            .is_err()
    );
    let round = &node.enrollment.as_ref().unwrap().autonomy.punch.rounds[&peer];
    assert_eq!((round.id, round.deadline), (id, deadline));
    assert!(round.sent.is_empty());
    assert!(round.replies <= 3);
    assert!(
        node.enrollment
            .as_mut()
            .unwrap()
            .autonomy
            .directory
            .next_family_attempt(now, &excluded, &BTreeSet::new())
            .is_none()
    );
    assert!(!node.session_engine.hop_preferred.contains_key(&peer));
}

#[test]
fn candidate_set_diff_retains_unaffected_round_and_generation() {
    let mut sites = Sites::new();
    sites.pump(0, 7500);
    let victim = if sites.lab.nodes[1].id() < sites.lab.nodes[2].id() {
        1
    } else {
        2
    };
    let peer = sites.lab.nodes[3 - victim].id();
    let now = pump_until(
        &mut sites,
        7500,
        "candidate diff charged round",
        |sites, _| {
            let node = &sites.lab.nodes[victim];
            node.enrollment
                .as_ref()
                .unwrap()
                .autonomy
                .punch
                .rounds
                .get(&peer)
                .is_some_and(|round| !round.sent.is_empty())
        },
    );
    let node = &mut sites.lab.nodes[victim];
    node.sync_punches(now);
    let (generation, id, deadline, tx, rx, pair) = {
        let p = &node.enrollment.as_ref().unwrap().autonomy.punch;
        let round = &p.rounds[&peer];
        (
            p.generation,
            round.id,
            round.deadline,
            round.tx,
            round.rx,
            *round
                .sent
                .iter()
                .next()
                .expect("the fixture charged one candidate"),
        )
    };
    let unchanged = |node: &crate::Node| {
        let p = &node.enrollment.as_ref().unwrap().autonomy.punch;
        let round = &p.rounds[&peer];
        assert_eq!(p.generation, generation);
        assert_eq!(
            (round.id, round.deadline, round.tx, round.rx),
            (id, deadline, tx, rx)
        );
    };

    // A candidate on a newly added binding is independent of the existing pair.
    let socket = std::net::UdpSocket::bind("0.0.0.0:0").unwrap();
    socket.set_nonblocking(true).unwrap();
    node.transports
        .sockets
        .push(crate::runtime::Io::new(socket));
    let extra_endpoint = Endpoint {
        tcp: false,
        socket: 1,
        address: pair.remote_address,
    };
    let extra = node.punch_pair(extra_endpoint).unwrap();
    {
        let round = node
            .enrollment
            .as_mut()
            .unwrap()
            .autonomy
            .punch
            .rounds
            .get_mut(&peer)
            .unwrap();
        round.sent.insert(extra);
        round.proved.insert(extra);
        round.responses.insert(extra, 1);
    }
    node.sync_punches(now + 2);
    unchanged(node);
    {
        let round = &node.enrollment.as_ref().unwrap().autonomy.punch.rounds[&peer];
        assert!(round.sent.contains(&pair));
        assert!(round.sent.contains(&extra));
        assert!(round.proved.contains(&extra));
        assert!(round.responses.contains_key(&extra));
    }

    // Withdrawing that binding retires only its candidate, never the round or its counters.
    node.transports.sockets.pop();
    node.sync_punches(now + 3);
    unchanged(node);
    {
        let round = &node.enrollment.as_ref().unwrap().autonomy.punch.rounds[&peer];
        assert!(round.sent.contains(&pair));
        assert!(!round.sent.contains(&extra));
        assert!(!round.proved.contains(&extra));
        assert!(!round.responses.contains_key(&extra));
    }
    node.enrollment
        .as_mut()
        .unwrap()
        .autonomy
        .directory
        .remove(&peer);
    node.sync_punches(now + 4);
    unchanged(node);
    assert!(
        node.enrollment.as_ref().unwrap().autonomy.punch.rounds[&peer]
            .sent
            .is_empty()
    );
}

#[test]
fn authenticated_phase_two_enqueues_one_deduplicated_reverse_check() {
    let mut sites = Sites::new();
    sites.pump(0, 7500);
    let victim = if sites.lab.nodes[1].id() < sites.lab.nodes[2].id() {
        1
    } else {
        2
    };
    let sender = 3 - victim;
    let peer = sites.lab.nodes[sender].id();
    let local = sites.lab.nodes[victim].id();
    let now = pump_until(
        &mut sites,
        7500,
        "phase two sender and victim rounds",
        |sites, _| {
            [(victim, peer), (sender, local)]
                .into_iter()
                .all(|(index, other)| {
                    sites.lab.nodes[index]
                        .enrollment
                        .as_ref()
                        .unwrap()
                        .autonomy
                        .punch
                        .rounds
                        .contains_key(&other)
                })
        },
    );
    let wall = 1000 + now / 1000;
    let (id, generation, announcement, entries, endpoint) = {
        let node = &sites.lab.nodes[sender];
        let state = &node.enrollment.as_ref().unwrap().autonomy;
        let transaction = state.punch.rounds[&local].id;
        let (announcement, entries) = node.punch_entries(wall, now).unwrap();
        let Candidate {
            family, port, ip, ..
        } = entries[0];
        let address = crate::socket_address(family, port, ip).unwrap();
        (
            transaction,
            state.punch.generation,
            announcement,
            entries,
            Endpoint {
                tcp: false,
                socket: 0,
                address,
            },
        )
    };
    let payload = Payload::Punch {
        id,
        generation,
        announcement,
        expires: wall + 20,
        phase: 2,
        entries,
        drift_challenge: None,
    };
    // Two independently signed frames with the same semantic payload simulate retransmission
    // past replay de-duplication; only the first may enqueue the reverse check.
    let frames: [Vec<u8>; 2] = std::array::from_fn(|_| {
        ControlSender::default()
            .encode(
                &sites.lab.nodes[sender].identity,
                sites.lab.nodes[victim].trust.network,
                local,
                &payload,
                wall,
            )
            .unwrap()
    });
    let node = &mut sites.lab.nodes[victim];
    let pair = node.punch_pair(endpoint).unwrap();
    {
        let round = node
            .enrollment
            .as_mut()
            .unwrap()
            .autonomy
            .punch
            .rounds
            .get_mut(&peer)
            .unwrap();
        round.sent.clear();
        round.proved.clear();
        round.responses.clear();
        round.pending_probe = None;
        round.remote = Some((id, generation));
        round.acknowledged = true;
    }
    assert!(matches!(
        node.punch_datagram(endpoint, &frames[0], wall, now),
        Some(Ok(()))
    ));
    {
        let p = &node.enrollment.as_ref().unwrap().autonomy.punch;
        assert_eq!(p.reverse_checks.len(), 1);
        let check = p.reverse_checks.front().unwrap();
        assert_eq!(
            (check.peer, check.pair, check.transaction),
            (peer, pair, p.rounds[&peer].id)
        );
        assert!(p.rounds[&peer].sent.is_empty());
    }
    assert!(matches!(
        node.punch_datagram(endpoint, &frames[1], wall, now),
        Some(Ok(()))
    ));
    assert_eq!(
        node.enrollment
            .as_ref()
            .unwrap()
            .autonomy
            .punch
            .reverse_checks
            .len(),
        1
    );
    let before = {
        let round = &node.enrollment.as_ref().unwrap().autonomy.punch.rounds[&peer];
        round.tx
    };
    // Reverse checks are flushed before ordinary last probes and stay inside the round budget.
    node.flush_last_probes(wall, now + 1);
    {
        let p = &node.enrollment.as_ref().unwrap().autonomy.punch;
        assert!(p.reverse_checks.is_empty());
        let round = &p.rounds[&peer];
        assert_eq!(round.sent.len(), 1);
        assert!(round.sent.contains(&pair));
        assert_eq!(round.tx, before + 1);
    }
    node.flush_last_probes(wall, now + 2);
    assert_eq!(
        node.enrollment.as_ref().unwrap().autonomy.punch.rounds[&peer].tx,
        before + 1,
        "one reverse check is never replenished"
    );
}

#[test]
fn phase_three_proof_survives_retryable_neighbor_auth_setup() {
    let mut sites = Sites::new();
    sites.pump(0, 7500);
    let victim = if sites.lab.nodes[1].id() < sites.lab.nodes[2].id() {
        1
    } else {
        2
    };
    let peer = sites.lab.nodes[3 - victim].id();
    let now = pump_until(
        &mut sites,
        7500,
        "retryable phase three probe",
        |sites, _| probe_ready(sites, victim),
    );
    let wall = 1000 + now / 1000;
    let (endpoint, pair, bytes, payload) = probe_ack_frame(&sites, victim, 0, now);
    let node = &mut sites.lab.nodes[victim];
    node.enrollment
        .as_mut()
        .unwrap()
        .autonomy
        .punch
        .rounds
        .get_mut(&peer)
        .unwrap()
        .pending_probe = None;
    let limit = node.limits.handshakes;
    node.limits.handshakes = 0;
    let tx = node.enrollment.as_ref().unwrap().autonomy.punch.rounds[&peer].tx;
    node.punch_direct(endpoint, &bytes, &payload, wall, now, &mut "round")
        .expect("proof must commit even when NeighborAuth setup is temporarily refused");
    {
        let p = &node.enrollment.as_ref().unwrap().autonomy.punch;
        let round = &p.rounds[&peer];
        assert!(round.proved.contains(&pair));
        assert_eq!(round.tx, tx);
        assert_eq!(p.auth_retries.len(), 1);
        assert_eq!(p.auth_retries.front().unwrap().pair, pair);
    }
    assert!(node.session_engine.handshakes.is_empty());
    node.limits.handshakes = limit;
    node.flush_last_probes(wall, now + EGRESS_RETRY_MS);
    assert!(
        node.session_engine
            .handshakes
            .values()
            .any(|handshake| handshake.peer == peer && handshake.mode == Mode::NeighborAuth),
        "the separated setup is retried on a later tick"
    );
    assert!(
        node.enrollment
            .as_ref()
            .unwrap()
            .autonomy
            .punch
            .auth_retries
            .is_empty()
    );
}
