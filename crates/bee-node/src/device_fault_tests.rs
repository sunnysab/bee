//! Gate A: real loopback protocol state followed by explicitly synthetic OS/device facts.
//! The memory syscall boundary is not physical I/O or a kernel device-unbind experiment.
use super::*;
use crate::native::socket_test::{self, Fault, Io, State};
use bee_local_config::journal;
use serde_json::{Value, json};
use std::{cell::RefCell, os::fd::AsRawFd, rc::Rc, time::Instant};

struct Fixture {
    nodes: Vec<Node>,
    paths: [PathId; 3],
    request: Vec<u8>,
    ready: Vec<u8>,
}
impl Fixture {
    fn new() -> Self {
        Self::with_source(|_| {})
    }

    fn with_source(initialize: impl FnOnce(&mut Node)) -> Self {
        let mut nodes = experiment::setup_hop(4, &[(0, 1), (1, 3), (0, 2), (2, 3)], false).unwrap();
        initialize(&mut nodes[0]);
        experiment::session(&mut nodes, 0, 3, 0).unwrap();
        let hops = [0, 1, 3].map(|i| nodes[i].id()).to_vec();
        let first = nodes[0].install(hops, 60, experiment::WALL, 0).unwrap();
        assert!(!nodes[0].is_active(first, 0));
        let request = nodes[0]
            .pending
            .values()
            .find_map(|p| {
                let e =
                    Envelope::decode(&p.packet.bytes, &nodes[0].trust, experiment::WALL).ok()?;
                matches!(e.payload, Payload::Request(ref r) if r.path == first)
                    .then(|| p.packet.bytes.clone())
            })
            .expect("real signed PATH_REQUEST");
        experiment::pump(&mut nodes, 0).unwrap();
        assert!(nodes[0].is_active(first, 0));
        let ready = nodes[3]
            .responses
            .values()
            .flat_map(|cached| &cached.output)
            .find_map(|p| {
                let e = Envelope::decode(&p.bytes, &nodes[0].trust, experiment::WALL).ok()?;
                matches!(e.payload, Payload::Ready { path, .. } if path == first)
                    .then(|| p.bytes.clone())
            })
            .expect("real signed PATH_READY");
        let second = experiment::path(&mut nodes, &[0, 2, 3], 0).unwrap();
        let reverse = experiment::path(&mut nodes, &[3, 1, 0], 0).unwrap();
        let packet = experiment::ipv4(b"real authenticated inbox before synthetic OS attachment");
        nodes[3].send_ip(reverse, &packet, 2, None, 0).unwrap();
        experiment::pump(&mut nodes, 0).unwrap();
        assert_eq!(nodes[0].inbox.front().unwrap().packet, packet);
        for node in &nodes {
            assert!(node.path_runtime.paths.active_count() > 0);
            assert!(
                node.path_runtime
                    .paths
                    .labels
                    .bindings()
                    .any(|(_, b)| b.state == LabelState::Active)
            );
            assert!(!node.session_engine.hop_keys.is_empty());
            assert!(node.session_engine.handshakes.is_empty());
        }
        assert!(
            !nodes[0].session_engine.sessions.is_empty()
                && !nodes[3].session_engine.sessions.is_empty()
        );
        assert!(
            nodes[1].session_engine.sessions.is_empty(),
            "transit must not own E2E keys"
        );
        Self {
            nodes,
            paths: [first, second, reverse],
            request,
            ready,
        }
    }
}

fn snapshot(node: &Node) -> Value {
    let r = node.resources();
    json!({
        "native_some": node.native_io.native.is_some(), "sockets": node.transports.sockets.len(),
        "neighbors": r.neighbors, "ready_neighbors": node.session_engine.hop_preferred.len(),
        "active_paths": node.path_runtime.paths.active_count(), "path_tombstones_and_live": r.paths,
        "live_labels": node.path_runtime.paths.labels.bindings().filter(|(_, b)|
            b.state == LabelState::Active && b.lease_until > 0).count(),
        "retained_label_slots": r.labels, "sessions": r.sessions, "hop_epochs": r.hop_epochs,
        "pending": r.pending, "responses": r.responses, "inbox": r.inbox,
        "retained_packet_bytes": r.retained_packet_bytes,
        "reassembly_groups": r.reassembly_groups, "reassembly_reserved_bytes": r.reassembly_reserved_bytes,
        "label_limiters": r.label_limiters,
        "controller": node.mesh_controller_resources().map(|c| json!({
            "targets": c.targets, "managed_paths": c.managed_paths, "ready_paths": c.ready_paths,
        })),
    })
}

// Only the synthetic tuple observations change here. Noise keys, paths, Labels and replay stay real.
fn synthetic<T>(
    node: &mut Node,
    publics: &[[u8; 32]],
    operation: impl FnOnce(&mut Node, Rc<RefCell<State>>) -> T,
) -> T {
    let hop_keys: Vec<_> = node
        .session_engine
        .hop_keys
        .values()
        .flat_map(|session| [&session.send, &session.receive])
        .map(std::sync::Arc::downgrade)
        .collect();
    assert!(!hop_keys.is_empty());
    permit::tests::with_synthetic_native(node, publics, |node| {
        for (index, public) in publics.iter().enumerate() {
            let peer = bee_core::identity::node_id(public);
            let remote: SocketAddr = format!("192.0.2.{}:49000", index + 3).parse().unwrap();
            if let Some(neighbor) = node.transports.neighbors.get_mut(&peer) {
                let until = *neighbor.validated.values().max().expect("real READY tuple");
                neighbor.configured = BTreeSet::from([remote]);
                neighbor.endpoints = BTreeSet::from([remote]);
                neighbor.validated = BTreeMap::from([((0, remote), until)]);
                neighbor.mtus.clear();
            }
            for pending in node.pending.values_mut().filter(|p| p.packet.next == peer) {
                pending.packet.address = remote;
            }
        }
        let identities = node
            .transports
            .sockets
            .iter()
            .map(|s| socket_test::identity(s.as_raw_fd()))
            .collect();
        let mut observer = std::rc::Weak::new();
        let result = socket_test::with(identities, "192.0.2.1:49001".parse().unwrap(), |state| {
            observer = Rc::downgrade(&state);
            assert!(node.native_io.native.as_ref().unwrap().check().is_ok());
            for socket in &node.transports.sockets {
                assert!(
                    native::check_udp_socket(node.native_io.native.as_ref().unwrap(), socket)
                        .is_ok()
                );
            }
            operation(node, state)
        });
        assert!(
            observer.upgrade().is_none(),
            "observer, memory syscall queue and spy must be dropped"
        );
        assert!(
            hop_keys.iter().all(|key| key.upgrade().is_none()),
            "no retired Label may retain a Neighbor HopKey"
        );
        result
    })
}

fn pending_refresh(node: &mut Node, path: PathId, wall: u64, now: u64) {
    let route = node.path_runtime.paths.route(path, now / 1000).unwrap();
    node.sign_packet(
        route.next,
        route.peer,
        &Payload::Refresh {
            path,
            generation: route.generation,
            lease: 60,
        },
        wall,
        now,
        None,
    )
    .unwrap();
    assert!(!node.pending.is_empty());
}

fn positive(
    node: &mut Node,
    state: &Rc<RefCell<State>>,
    path: PathId,
    now: u64,
    packet: &[u8],
) -> Vec<u8> {
    let route = node.path_runtime.paths.route(path, now / 1000).unwrap();
    let frame = node.send_ip(path, packet, 2, None, now).unwrap();
    let remote = node.endpoint(route.next, now, None).unwrap();
    state.borrow_mut().queue.push_back((frame.clone(), remote));
    let mut buffer = [0; 2048];
    let result = native::recv_udp(
        node.native_io.native.as_ref().unwrap(),
        &node.transports.sockets[0],
        &mut buffer,
    )
    .unwrap();
    assert_eq!(result, (frame.len(), remote));
    assert_eq!(&buffer[..result.0], frame.as_slice());
    assert!(state.borrow().io.sendto > 0 && state.borrow().io.recvfrom > 0);
    assert_eq!(state.borrow().consumed, 0);
    // An unbounded declaration returns no remaining lease; a bounded one must still have time.
    assert!(
        node.native_io
            .native
            .as_ref()
            .unwrap()
            .core()
            .remaining()
            .unwrap()
            .is_none_or(|remaining| remaining.as_secs() > 0)
    );
    frame
}

fn retired(node: &mut Node, fds: &[(i32, (u64, u64))], paths: &[PathId], now: u64) {
    assert!(node.native_io.native.is_some(), "never fall back to Lab");
    assert!(matches!(
        node.native_io.native.as_ref().unwrap().check(),
        Err(Error::Transport(bee_core::TransportError::PolicyClosed))
    ));
    assert_eq!(node.native_depth, 0);
    assert!(node.transports.sockets.is_empty() && node.transports.tcp.is_empty());
    assert!(node.enrollment.is_none() && node.service_plane.is_none());
    assert!(node.pending.is_empty() && node.responses.is_empty());
    assert!(node.session_engine.sessions.is_empty() && node.session_engine.hop_keys.is_empty());
    assert!(
        node.session_engine.preferred.is_empty() && node.session_engine.hop_preferred.is_empty()
    );
    assert!(node.transports.neighbors.is_empty() && node.path_runtime.routes.is_empty());
    assert!(node.session_engine.handshakes.is_empty() && node.challenges.is_empty());
    assert!(node.inbox.is_empty() && node.path_runtime.source_paths.is_empty());
    assert_eq!(node.resources().retained_packet_bytes, 0);
    assert_eq!(node.resources().reassembly_groups, 0);
    assert_eq!(node.resources().reassembly_reserved_bytes, 0);
    assert!(node.label_rates.is_empty());
    assert_eq!(node.path_runtime.paths.active_count(), 0);
    assert!(
        node.path_runtime.paths.path_count() > 0,
        "bounded anti-replay tombstones must remain"
    );
    for path in paths {
        if node.path_runtime.paths.contains_path(*path) {
            assert_eq!(
                node.path_runtime.paths.phase(*path),
                Some(bee_path::Phase::Dead)
            );
            assert!(node.path_runtime.paths.route(*path, now / 1000).is_err());
        }
        assert!(!node.is_active(*path, now));
        assert!(node.path_transport(*path, false, now).is_err());
    }
    let labels: Vec<_> = node
        .path_runtime
        .paths
        .labels
        .bindings()
        .map(|(label, binding)| (label, binding.clone()))
        .collect();
    for (label, binding) in labels {
        assert_ne!(binding.state, LabelState::Active);
        assert!(binding.lease_until <= now / 1000);
        assert!(label != 0);
        assert!(
            node.path_runtime
                .paths
                .labels
                .refresh(label, u64::MAX, now / 1000)
                .is_err()
        );
        assert!(
            node.path_runtime
                .paths
                .labels
                .activate(label, binding.path, binding.generation, now / 1000)
                .is_err()
        );
    }
    for (fd, identity) in fds {
        assert_retired_descriptor(*fd, *identity);
    }
    assert!(node.poll(experiment::WALL, now).is_err());
}
// A descriptor number may be reused or closed by another test at any instant. One fstat
// observes either a different object or EBADF without a /proc check followed by a second lookup.
fn assert_retired_descriptor(fd: i32, retired: (u64, u64)) {
    let mut stat = std::mem::MaybeUninit::<libc::stat>::uninit();
    // SAFETY: stat points to writable storage; fstat neither retains it nor changes the FD.
    if unsafe { libc::fstat(fd, stat.as_mut_ptr()) } == 0 {
        // SAFETY: fstat initialized the entire stat after reporting success.
        let stat = unsafe { stat.assume_init() };
        assert_ne!(
            (stat.st_dev, stat.st_ino),
            retired,
            "a reused FD must not own the retired socket inode"
        );
    } else {
        assert_eq!(
            std::io::Error::last_os_error().raw_os_error(),
            Some(libc::EBADF)
        );
    }
}

#[test]
fn a_retired_descriptor_is_checked_with_one_kernel_observation() {
    let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let fd = socket.as_raw_fd();
    let identity = socket_test::identity(fd);
    let target = std::fs::read_link(format!("/proc/self/fd/{fd}")).unwrap();
    assert_eq!(
        target,
        std::path::PathBuf::from(format!("socket:[{}]", identity.1))
    );
    drop(socket);
    // The exact object was present at read_link and is now closed. Other threads may already
    // have reused the number; either a different identity or EBADF is a valid retired state.
    assert_retired_descriptor(fd, identity);
    // A live owned replacement is the other branch; its identity cannot be the retired socket.
    let replacement = std::fs::File::open("/dev/null").unwrap();
    assert_retired_descriptor(replacement.as_raw_fd(), identity);
    assert_retired_descriptor(-1, identity);
}

fn fds(node: &Node) -> Vec<(i32, (u64, u64))> {
    node.transports
        .sockets
        .iter()
        .map(|s| (s.as_raw_fd(), socket_test::identity(s.as_raw_fd())))
        .collect()
}
fn evidence(
    case: &str,
    before: Value,
    control: Io,
    state: &State,
    after: Value,
    decision: &str,
) -> Value {
    assert!(
        state.consumed > 0,
        "fault must be consumed, not an unrelated rejection"
    );
    assert_eq!(state.io, Io::default(), "no syscall boundary after fault");
    json!({
        "case_id": case, "before": before,
        "injection": {"source": "private_owned_socket_synthetic_device_observation", "fault": format!("{:?}", state.fault), "consumed": state.consumed,
            "attempts": state.injection_attempts,
            "observations": state.observations, "permit_tuple_member_deadline_budget_valid": true},
        "decision": decision, "rejection_code": "NATIVE_CLOSED",
        "io": {"boundary": "memory_syscall_spy_not_physical_io", "control_sendto": control.sendto,
            "control_recvfrom": control.recvfrom, "fault_sendto": state.io.sendto, "fault_recvfrom": state.io.recvfrom,
            "fault_tcp_flush": 0, "tcp_present": false},
        "after": after,
        "cleanup": {"owned_fd_inode_gone": true, "sdk_packet_queues_reclaimed": true,
            "synchronous_poll_no_async_tasks": true, "label_quarantine_and_path_tombstones_retained": true},
    })
}
fn emit(mut evidence: Value, start: Instant) {
    assert!(
        start.elapsed().as_secs_f64() < 5.0,
        "case exceeded five-second budget: elapsed_ms={} phases={}",
        start.elapsed().as_millis(),
        evidence.get("timing_ms").unwrap_or(&Value::Null)
    );
    evidence["cleanup"]["observer_and_spy_dropped"] = json!(true);
    evidence["cleanup"]["hop_keys_reclaimed"] = json!(true);
    evidence["cleanup"]["elapsed_ms"] = json!(start.elapsed().as_millis());
    println!("DEVICE_FAULT_EVIDENCE{}", evidence);
}

#[test]
fn ready_device_loss_retires_ready_paths() {
    let start = Instant::now();
    let mut f = Fixture::new();
    let publics = [
        f.nodes[1].identity.public(),
        f.nodes[2].identity.public(),
        f.nodes[3].identity.public(),
    ];
    let paths = f.paths;
    let node = &mut f.nodes[0];
    pending_refresh(node, paths[0], experiment::WALL, 0);
    let before = snapshot(node);
    let fds = fds(node);
    let record = synthetic(node, &publics, |node, state| {
        assert!(before["active_paths"].as_u64().unwrap() > 0);
        assert!(node.path_transport(paths[0], false, 0).is_ok());
        assert!(node.path_transport(paths[1], false, 0).is_ok());
        positive(
            node,
            &state,
            paths[0],
            0,
            &experiment::ipv4(b"memory syscall positive control"),
        );
        let control = state.borrow().io;
        let before = snapshot(node);
        let shared = node.native_io.native.as_ref().unwrap().clone();
        state.borrow_mut().inject(Fault::EmptyReadback);
        assert!(node.poll(experiment::WALL, 0).is_err());
        assert!(shared.check().is_err());
        retired(node, &fds, &paths, 0);
        evidence(
            "ready_device_loss_retires_ready_paths",
            before,
            control,
            &state.borrow(),
            snapshot(node),
            "poll_rejected_ready_device_loss",
        )
    });
    emit(record, start);
}

#[test]
fn send_fails_before_sendto_and_closes_shared_permit() {
    let start = Instant::now();
    let mut f = Fixture::new();
    let publics = [
        f.nodes[1].identity.public(),
        f.nodes[2].identity.public(),
        f.nodes[3].identity.public(),
    ];
    let paths = f.paths;
    let node = &mut f.nodes[0];
    pending_refresh(node, paths[0], experiment::WALL, 0);
    let before = snapshot(node);
    let fds = fds(node);
    let record = synthetic(node, &publics, |node, state| {
        assert!(before["active_paths"].as_u64().unwrap() > 0);
        positive(
            node,
            &state,
            paths[0],
            0,
            &experiment::ipv4(b"memory syscall positive control"),
        );
        let control = state.borrow().io;
        let before = snapshot(node);
        let shared = node.native_io.native.as_ref().unwrap().clone();
        state.borrow_mut().inject(Fault::Name);
        let error = node
            .send_ip(paths[0], &experiment::ipv4(b"denied"), 2, None, 0)
            .unwrap_err();
        assert!(matches!(
            error,
            Error::Transport(bee_core::TransportError::PolicyClosed)
        ));
        assert!(shared.check().is_err());
        retired(node, &fds, &paths, 0);
        evidence(
            "send_fails_before_sendto_and_closes_shared_permit",
            before,
            control,
            &state.borrow(),
            snapshot(node),
            "send_rejected_before_sendto",
        )
    });
    emit(record, start);
}

#[test]
fn cached_inbox_and_kernel_queue_do_not_bypass_device_check() {
    let start = Instant::now();
    let mut f = Fixture::new();
    let paths = f.paths;
    let publics = [
        f.nodes[1].identity.public(),
        f.nodes[2].identity.public(),
        f.nodes[3].identity.public(),
    ];
    // Keep a genuine partial reassembly and a second encrypted fragment in the kernel queue.
    let fragments = f.nodes[3]
        .send_packet(paths[2], &experiment::ipv4(&[7; 1500]), 2, None, 0)
        .unwrap();
    assert!(fragments.len() > 1);
    f.nodes[1].poll(experiment::WALL, 0).unwrap();
    let node = &mut f.nodes[0];
    let mut peek = [0; 2048];
    let (first_len, remote) = node.recv_udp_checked(0, &mut peek).unwrap();
    node.datagram_at(0, remote, &mut peek[..first_len], experiment::WALL, 0, true)
        .unwrap();
    assert!(node.resources().reassembly_groups > 0);
    assert!(node.resources().reassembly_reserved_bytes > 0);
    let (queued, _) = node.transports.sockets[0].peek_from(&mut peek).unwrap();
    assert!(queued > 0);
    assert_eq!(classify(&peek[..queued]), FrameKind::Data);
    assert!(!node.inbox.is_empty());
    pending_refresh(node, paths[0], experiment::WALL, 0);
    let before = snapshot(node);
    let bound = node.addresses().unwrap()[0];
    let fds = fds(node);
    let record = synthetic(node, &publics, |node, state| {
        assert!(before["inbox"].as_u64().unwrap() > 0);
        assert!(before["reassembly_groups"].as_u64().unwrap() > 0);
        let frame = positive(
            node,
            &state,
            paths[0],
            0,
            &experiment::ipv4(b"memory syscall positive control"),
        );
        let remote = node
            .endpoint(
                node.path_runtime.paths.route(paths[0], 0).unwrap().next,
                0,
                None,
            )
            .unwrap();
        state.borrow_mut().queue.push_back((frame, remote));
        let control = state.borrow().io;
        let before = snapshot(node);
        state.borrow_mut().inject(Fault::Index);
        assert!(
            node.receive_ip().is_none(),
            "cached receive must check device before pop"
        );
        assert!(
            !state.borrow().queue.is_empty(),
            "recvfrom must not consume the spy queue"
        );
        retired(node, &fds, &paths, 0);
        evidence(
            "cached_inbox_and_kernel_queue_do_not_bypass_device_check",
            before,
            control,
            &state.borrow(),
            snapshot(node),
            "cached_receive_denied_before_pop_or_recvfrom",
        )
    });
    let replacement = UdpSocket::bind(bound).unwrap();
    replacement.set_nonblocking(true).unwrap();
    assert_eq!(
        replacement.recv_from(&mut peek).unwrap_err().kind(),
        ErrorKind::WouldBlock
    );
    drop(replacement);
    emit(record, start);
}

#[test]
fn transit_installer_and_inbound_labels_retire_without_network_abort() {
    let start = Instant::now();
    let mut f = Fixture::new();
    let paths = f.paths;
    let publics = [f.nodes[0].identity.public(), f.nodes[3].identity.public()];
    let node = &mut f.nodes[1];
    assert!(node.session_engine.sessions.is_empty());
    assert!(node.path_runtime.paths.labels.bindings().count() >= 2);
    // A real signed probe with an ACK/retry obligation, not an invented empty transaction.
    let peer = fds(node);
    let next = bee_core::identity::node_id(&publics[0]);
    node.sign_packet(
        next,
        next,
        &Payload::Probe {
            id: [41; 16],
            path: [0; 16],
            challenge: [42; 16],
            candidate: 0,
            mtu_blocked: false,
        },
        experiment::WALL,
        0,
        None,
    )
    .unwrap();
    assert!(!node.pending.is_empty());
    let before = snapshot(node);
    let record = synthetic(node, &publics, |node, state| {
        assert!(before["live_labels"].as_u64().unwrap() >= 2);
        let permit = node.native_io.native.as_ref().unwrap();
        let remote = node.endpoint(next, 0, None).unwrap();
        // Reuse a real signed frame only as bytes at the syscall boundary; no physical send.
        let bytes = node.pending.values().next().unwrap().packet.bytes.clone();
        native::send_udp(
            permit,
            &node.transports.sockets[0],
            Some(next),
            remote,
            crate::native_io::UdpPayload::Metered(&bytes),
        )
        .unwrap();
        state.borrow_mut().queue.push_back((bytes, remote));
        native::recv_udp(permit, &node.transports.sockets[0], &mut [0; 2048]).unwrap();
        let control = state.borrow().io;
        let before = snapshot(node);
        state.borrow_mut().inject(Fault::EmptyReadback);
        assert!(node.poll(experiment::WALL, 0).is_err());
        retired(node, &peer, &paths, 0);
        assert!(
            node.path_runtime.paths.labels.bindings().count() >= 2,
            "quarantine slots must remain bounded and occupied"
        );
        evidence(
            "transit_installer_and_inbound_labels_retire_without_network_abort",
            before,
            control,
            &state.borrow(),
            snapshot(node),
            "transit_all_paths_and_labels_revoked_without_abort_io",
        )
    });
    emit(record, start);
}

#[test]
fn late_ready_request_generation_and_reopened_journal_cannot_revive() {
    use sha2::{Digest, Sha256};
    use std::os::unix::fs::MetadataExt;

    let start = Instant::now();
    let dir = std::env::temp_dir().join(format!("mesh-gate-a05-{}", std::process::id()));
    std::fs::create_dir(&dir).unwrap();
    struct Cleanup(std::path::PathBuf);
    impl Drop for Cleanup {
        fn drop(&mut self) {
            std::fs::remove_dir_all(&self.0).unwrap();
        }
    }
    let cleanup = Cleanup(dir.clone());
    let file = dir.join("sequence");
    let mut old_journal = None;
    let mut reserved = 0..0;
    let mut f = Fixture::with_source(|node| {
        let mut journal = journal::Journal::open(&file, node.trust.network, node.id()).unwrap();
        assert!(journal.was_created() && journal.is_pristine());
        // Burn the earlier ephemeral Neighbor setup prefix, never reuse its control sequences.
        let next = u64::MAX - node.signer.remaining();
        if next > 1 {
            assert_eq!(journal.reserve(next - 1).unwrap(), 1..next);
        }
        reserved = journal.reserve(1024).unwrap();
        assert_eq!(reserved.start, next);
        node.signer = ControlSender::with_sequence_range(reserved.clone()).unwrap();
        old_journal = Some(journal);
    });
    let paths = f.paths;
    let old_ready = Envelope::decode(&f.ready, &f.nodes[0].trust, experiment::WALL).unwrap();
    let old_request = Envelope::decode(&f.request, &f.nodes[0].trust, experiment::WALL).unwrap();
    assert!(reserved.contains(&old_request.sequence));
    let source = f.nodes[0].id();
    let target_id = f.nodes[3].id();
    let epoch = f.nodes[0].session_epoch(target_id).unwrap();
    let ready_confirmation = f
        .nodes
        .iter()
        .flat_map(|node| node.responses.values())
        .flat_map(|cached| &cached.output)
        .find_map(|packet| {
            let envelope =
                Envelope::decode(&packet.bytes, &f.nodes[0].trust, experiment::WALL).ok()?;
            (envelope.origin == source
                && matches!(envelope.payload,
                Payload::SessionReady { epoch: ready_epoch, .. } if ready_epoch == epoch))
            .then_some(envelope)
        })
        .expect("actual E2E SESSION_READY confirmation sent from the Journal reservation");
    assert!(reserved.contains(&ready_confirmation.sequence));
    assert!(f.nodes[0].stats.udp_sent_frames > 0);
    let mut changed_generation = old_ready.payload.clone();
    if let Payload::Ready { generation, .. } = &mut changed_generation {
        *generation += 1;
    }
    let target = &mut f.nodes[3];
    let newer_ready_bytes = target
        .signer
        .encode(
            &target.identity,
            target.trust.network,
            old_ready.recipient,
            &changed_generation,
            experiment::WALL,
        )
        .unwrap();
    let newer_ready =
        Envelope::decode(&newer_ready_bytes, &target.trust, experiment::WALL).unwrap();
    let publics = [
        f.nodes[1].identity.public(),
        f.nodes[2].identity.public(),
        f.nodes[3].identity.public(),
    ];
    let node = &mut f.nodes[0];
    pending_refresh(node, paths[0], experiment::WALL, 0);
    let next_used = reserved.end - node.signer.remaining();
    assert!(next_used > old_request.sequence && next_used > ready_confirmation.sequence);
    let old_bytes = std::fs::read(&file).unwrap();
    let old_hash: String = Sha256::digest(&old_bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let metadata = std::fs::metadata(&file).unwrap();
    let old_identity = (metadata.dev(), metadata.ino());
    let before = snapshot(node);
    let descriptors = fds(node);
    let links = node.links(0);
    let epochs = node.epochs();
    let trust = node.trust.clone();
    let mut record = synthetic(node, &publics, |node, state| {
        assert!(before["active_paths"].as_u64().unwrap() > 0);
        positive(
            node,
            &state,
            paths[0],
            0,
            &experiment::ipv4(b"memory syscall positive control"),
        );
        let control = state.borrow().io;
        let mut before = snapshot(node);
        before["journal"] = json!({"reserved_start": reserved.start, "reserved_end": reserved.end,
            "path_request_sequence": old_request.sequence,
            "session_ready_sequence": ready_confirmation.sequence,
            "next_control_sequence": next_used, "file_sha256": old_hash,
            "file_device": old_identity.0, "file_inode": old_identity.1,
            "used_by_real_protocol_before_fault": true});
        state.borrow_mut().inject(Fault::Name);
        assert!(node.poll(experiment::WALL, 0).is_err());
        retired(node, &descriptors, &paths, 0);
        assert_eq!(std::fs::read(&file).unwrap(), old_bytes);
        let after_fault = std::fs::metadata(&file).unwrap();
        assert_eq!((after_fault.dev(), after_fault.ino()), old_identity);
        assert!(matches!(
            journal::Journal::open(&file, node.trust.network, node.id()),
            Err(Error::Store(bee_core::StoreError::SequenceJournalLocked))
        ));
        drop(old_journal.take().unwrap());
        let mut journal = journal::Journal::open(&file, node.trust.network, node.id()).unwrap();
        assert!(!journal.was_created() && !journal.is_pristine());
        let reopened = std::fs::metadata(&file).unwrap();
        assert_eq!((reopened.dev(), reopened.ino()), old_identity);
        assert_eq!(std::fs::read(&file).unwrap(), old_bytes);
        let fresh = journal.reserve(32).unwrap();
        assert_eq!(fresh.start, reserved.end);
        assert!(fresh.start > next_used);
        // Neither the genuinely used old sender lease nor a new durable lease reopens Native.
        for range in [reserved.clone(), fresh.clone()] {
            node.signer = ControlSender::with_sequence_range(range).unwrap();
            let remaining = node.signer.remaining();
            assert!(matches!(
                node.send_ip(paths[0], &experiment::ipv4(b"late"), 2, None, 0),
                Err(Error::Transport(bee_core::TransportError::PolicyClosed))
            ));
            assert!(matches!(
                node.install(vec![node.id(), old_ready.origin], 60, experiment::WALL, 0),
                Err(Error::Transport(bee_core::TransportError::PolicyClosed))
            ));
            let mut late = f.ready.clone();
            assert!(matches!(
                node.datagram_at(
                    0,
                    "192.0.2.3:49000".parse().unwrap(),
                    &mut late,
                    experiment::WALL,
                    0,
                    true
                ),
                Err(Error::Transport(bee_core::TransportError::PolicyClosed))
            ));
            assert_eq!(
                node.signer.remaining(),
                remaining,
                "rejected operations cannot consume restored control state"
            );
        }
        let access = Access {
            trust: &trust,
            neighbors: &links,
            epochs: &epochs,
        };
        let first_hop = bee_core::identity::node_id(&publics[0]);
        assert!(
            node.path_runtime
                .paths
                .handle(&old_ready, first_hop, 0, &access)
                .is_err()
        );
        assert!(
            !node
                .replay
                .check(&old_ready, &f.ready, experiment::WALL)
                .unwrap(),
            "device retirement must retain control replay"
        );
        assert!(
            node.path_runtime
                .paths
                .handle(&newer_ready, first_hop, 0, &access)
                .is_err()
        );
        if let Payload::Request(request) = old_request.payload.clone() {
            let count = node.path_runtime.paths.path_count();
            assert!(
                node.path_runtime
                    .paths
                    .start(request.clone(), 0, &access)
                    .unwrap()
                    .is_empty()
            );
            let mut newer = request;
            newer.generation += 1;
            assert!(node.path_runtime.paths.start(newer, 0, &access).is_err());
            assert_eq!(node.path_runtime.paths.path_count(), count);
        } else {
            panic!("expected captured PATH_REQUEST");
        }
        retired(node, &descriptors, &paths, 0);
        drop(journal);
        let mut result = evidence(
            "late_ready_request_generation_and_reopened_journal_cannot_revive",
            before,
            control,
            &state.borrow(),
            snapshot(node),
            "pre_fault_used_journal_reopen_and_late_control_cannot_restore_capability",
        );
        result["journal"] = json!({"same_file_reopened": true,
            "pre_fault_bytes_unchanged_across_fault": true,
            "file_sha256_before_fault": old_hash,
            "old_range": [reserved.start, reserved.end], "next_used_before_fault": next_used,
            "fresh_range_after_reopen": [fresh.start, fresh.end],
            "old_and_fresh_sender_leases_rejected": true, "late_ready_rejected_after_reopen": true,
            "no_new_control_sequence_consumed": true, "journal_handles_closed": true});
        result
    });
    assert!(old_journal.is_none());
    drop(cleanup);
    assert!(!dir.exists());
    record["cleanup"]["old_journal_directory_removed"] = json!(true);
    emit(record, start);
}

#[test]
fn device_name_fault_after_request_signing_retires_the_failed_install() {
    use crate::install_fault::{self, Stage};

    let start = Instant::now();
    let mut f =
        Fixture::with_source(|node| node.path_runtime.paths.enable_churn_policy(32).unwrap());
    let publics = [
        f.nodes[1].identity.public(),
        f.nodes[2].identity.public(),
        f.nodes[3].identity.public(),
    ];
    let hops = [0, 1, 3].map(|index| f.nodes[index].id()).to_vec();
    let paths = f.paths;
    let node = &mut f.nodes[0];
    let descriptors = fds(node);
    let record = synthetic(node, &publics, |node, state| {
        positive(
            node,
            &state,
            paths[0],
            0,
            &experiment::ipv4(b"memory syscall positive control"),
        );
        let control = state.borrow().io;
        let before = snapshot(node);
        let remaining = node.signer.remaining();
        let sent = (node.stats.udp_sent_frames, node.stats.tcp_sent_frames);
        let captured = Rc::new(RefCell::new(None));
        let observed = captured.clone();
        let fault_state = state.clone();
        let result = install_fault::with(
            Stage::RequestSigned,
            move |node, path| {
                let path = path.expect("real Installer path");
                assert_eq!(
                    node.path_runtime.paths.phase(path),
                    Some(bee_path::Phase::Pending)
                );
                assert!(
                    node.signer.remaining() < remaining,
                    "REQUEST consumed its sequence"
                );
                // sign_packet already called observe_sent and queued the signed REQUEST.
                let requests: Vec<_> = node
                    .pending
                    .values()
                    .filter_map(|pending| {
                        let e =
                            Envelope::decode(&pending.packet.bytes, &node.trust, experiment::WALL)
                                .unwrap();
                        matches!(&e.payload, Payload::Request(request) if request.path == path)
                            .then_some(e)
                    })
                    .collect();
                assert_eq!(requests.len(), 1);
                assert_eq!(requests[0].origin, node.id());
                assert_eq!(requests[0].issued, experiment::WALL);
                assert!(requests[0].expires > requests[0].issued);
                assert!(observed.borrow().is_none());
                *observed.borrow_mut() = Some((path, requests[0].sequence, requests[0].expires));
                assert_eq!(fault_state.borrow().consumed, 0);
                fault_state.borrow_mut().inject(Fault::Name);
                // Continue into the real Native check; the checkpoint does not return the error.
                Ok(())
            },
            || {
                node.native_operation(|node| {
                    let result = node.install(hops, 60, experiment::WALL, 0);
                    assert!(
                        matches!(
                            &result,
                            Err(Error::Transport(bee_core::TransportError::PolicyClosed))
                        ),
                        "{result:?}"
                    );
                    assert_eq!(node.native_depth, 1);
                    assert!(node.transports.sockets.is_empty());
                    assert!(
                        !node.session_engine.sessions.is_empty(),
                        "outer operation still owns cleanup"
                    );
                    let path = captured
                        .borrow()
                        .expect("REQUEST signed checkpoint reached")
                        .0;
                    assert_eq!(
                        node.path_runtime.paths.phase(path),
                        Some(bee_path::Phase::Draining)
                    );
                    assert!(node.pending.values().all(|pending| {
                        let e =
                            Envelope::decode(&pending.packet.bytes, &node.trust, experiment::WALL)
                                .unwrap();
                        !matches!(e.payload, Payload::Request(request) if request.path == path)
                    }));
                    result
                })
            },
        );
        assert!(
            matches!(
                result,
                Err(Error::Transport(bee_core::TransportError::PolicyClosed))
            ),
            "{result:?}"
        );
        let (failed, sequence, expires) = captured.borrow().expect("real signed REQUEST captured");
        assert!(
            node.signer.remaining() < remaining,
            "retirement cannot refund the signed sequence"
        );
        assert_eq!(
            (node.stats.udp_sent_frames, node.stats.tcp_sent_frames),
            sent
        );
        assert_eq!(state.borrow().injection_attempts, 1);
        assert!(state.borrow().consumed > 0);
        assert_eq!(state.borrow().io, Io::default());
        let all_paths = [paths[0], paths[1], paths[2], failed];
        retired(node, &descriptors, &all_paths, 0);
        assert_eq!(
            node.path_runtime.paths.phase(failed),
            Some(bee_path::Phase::Dead)
        );
        assert!(
            node.path_runtime
                .paths
                .reap_retired(expires, 0, &BTreeSet::new())
                .is_empty()
        );
        assert!(
            node.path_runtime.paths.contains_path(failed),
            "signed retirement tombstone retained"
        );
        let mut record = evidence(
            "device_name_fault_after_request_signing_retires_the_failed_install",
            before,
            control,
            &state.borrow(),
            snapshot(node),
            "request_signed_then_native_device_check_rejected_before_memory_sendto",
        );
        record["installation"] = json!({
            "checkpoint": "request_signed_after_observe_sent_before_transmit",
            "signed_request_sequence": sequence, "signed_request_expires": expires,
            "checkpoint_returned_ok": true, "original_permission_error": "NATIVE_CLOSED",
            "failed_request_not_retryable": true, "signed_tombstone_retained": true,
        });
        record
    });
    emit(record, start);
}

#[test]
fn repeated_fault_concurrent_io_standby_disconnect_and_unwind_cleanup() {
    let start = Instant::now();
    let mut lab = autonomy::tests::Lab::with_relay_data(3, false);
    let lab_ms = start.elapsed().as_millis();
    let a = lab.nodes[1].id();
    let b = lab.nodes[2].id();
    lab.nodes[1].connect_mesh(b).unwrap();
    lab.nodes[2].connect_mesh(a).unwrap();
    let connect_ms = start.elapsed().as_millis();
    // Stop protocol setup at the required READY state, not after unrelated gossip churn.
    let mut poll_calls = 0;
    let mut ready_at = None;
    // Installer READY precedes the controller's next 200 ms reconcile, so stopping on the
    // installed path alone can observe one managed path not yet handed to the Manager.
    let managed_ready = |node: &Node| {
        node.mesh_controller_resources()
            .is_some_and(|c| c.managed_paths == 2 && c.ready_paths == 2)
    };
    let mut last_now = 0;
    'ticks: for now in (0..=10_000).step_by(200) {
        last_now = now;
        let tick_started = Instant::now();
        loop {
            for node in &mut lab.nodes {
                node.poll(1000 + now / 1000, now).unwrap();
                poll_calls += 1;
            }
            if lab.nodes[1].mesh_paths(b, now).len() == 2
                && lab.nodes[2].mesh_paths(a, now).len() == 2
                && managed_ready(&lab.nodes[1])
                && lab.nodes[1]
                    .path_runtime
                    .paths
                    .labels
                    .bindings()
                    .any(|(_, binding)| binding.state == LabelState::Active)
            {
                ready_at = Some(now);
                break 'ticks;
            }
            if tick_started.elapsed() >= std::time::Duration::from_millis(10) {
                break;
            }
            std::thread::yield_now();
        }
    }
    assert!(
        ready_at.is_some(),
        "real managed primary/standby setup must converge: simulated={last_now}ms, \
         elapsed={:?}, poll_calls={poll_calls}, paths=({:?}, {:?}), controllers={:?}, \
         sessions={:?}, handshakes={:?}, active_labels={:?}, stats={:?}",
        start.elapsed(),
        lab.nodes[1].mesh_paths(b, last_now),
        lab.nodes[2].mesh_paths(a, last_now),
        lab.nodes
            .iter()
            .map(Node::mesh_controller_resources)
            .collect::<Vec<_>>(),
        lab.nodes
            .iter()
            .map(|node| node.session_engine.sessions.len())
            .collect::<Vec<_>>(),
        lab.nodes
            .iter()
            .map(|node| node.session_engine.handshakes.len())
            .collect::<Vec<_>>(),
        lab.nodes
            .iter()
            .map(|node| node
                .path_runtime
                .paths
                .labels
                .bindings()
                .filter(|(_, binding)| binding.state == LabelState::Active)
                .count())
            .collect::<Vec<_>>(),
        lab.nodes.iter().map(|node| &node.stats).collect::<Vec<_>>(),
    );
    let ready_ms = start.elapsed().as_millis();
    let publics = [
        lab.nodes[0].identity.public(),
        lab.nodes[2].identity.public(),
    ];
    let node = &mut lab.nodes[1];
    let paths = node.mesh_paths(b, 10_000);
    assert_eq!(paths.len(), 2, "real managed primary and standby READY");
    let controller = node.mesh_controller_resources().unwrap();
    assert_eq!(controller.managed_paths, 2);
    assert_eq!(controller.ready_paths, 2);
    assert!(controller.targets > 0);
    assert!(!node.session_engine.sessions.is_empty() && !node.session_engine.hop_keys.is_empty());
    assert!(
        node.path_runtime
            .paths
            .labels
            .bindings()
            .any(|(_, binding)| binding.state == LabelState::Active)
    );
    pending_refresh(node, paths[0], 1010, 10_000);
    let before = snapshot(node);
    let descriptors = fds(node);
    let before_fault_ms = start.elapsed().as_millis();
    let mut record = synthetic(node, &publics, |node, state| {
        assert!(before["controller"]["managed_paths"].as_u64().unwrap() >= 2);
        let first_route = node.path_runtime.paths.route(paths[0], 10).unwrap();
        let second_route = node.path_runtime.paths.route(paths[1], 10).unwrap();
        assert_eq!(first_route.epoch, second_route.epoch);
        assert_ne!(
            first_route.next, second_route.next,
            "primary and standby must use different next hops"
        );
        let primary_frame = positive(
            node,
            &state,
            paths[0],
            10_000,
            &autonomy::tests::Lab::ipv4(1, 2, b"memory syscall positive control"),
        );
        let standby_frame = node
            .send_ip(
                paths[1],
                &autonomy::tests::Lab::ipv4(1, 2, b"standby memory syscall positive control"),
                2,
                None,
                10_000,
            )
            .unwrap();
        let primary_counter = bee_wire::DataHeader::decode(&primary_frame)
            .unwrap()
            .counter;
        let standby_counter = bee_wire::DataHeader::decode(&standby_frame)
            .unwrap()
            .counter;
        assert_eq!(
            primary_counter.checked_add(1),
            Some(standby_counter),
            "paths must share one monotonic E2E counter"
        );
        assert_eq!(node.session_epoch(b), Some(first_route.epoch));
        let control = state.borrow().io;
        let before = snapshot(node);
        let shared = node.native_io.native.as_ref().unwrap().clone();
        state.borrow_mut().inject(Fault::Index);
        let unwind = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _: Result<()> = node.native_operation(|node| {
                assert!(node.disconnect_mesh(b, 1010, 10_000).is_err());
                assert_eq!(node.native_depth, 1);
                assert!(
                    node.enrollment.is_some(),
                    "nested metadata cleanup is deferred"
                );
                assert!(node.transports.sockets.is_empty());
                panic!("device fault outer unwind");
            });
        }));
        assert_eq!(
            unwind.unwrap_err().downcast_ref::<&str>(),
            Some(&"device fault outer unwind")
        );
        retired(node, &descriptors, &paths, 10_000);
        let consumed = state.borrow().consumed;
        state.borrow_mut().inject(Fault::Index);
        assert_eq!(state.borrow().io, Io::default());
        assert_eq!(state.borrow().consumed, consumed);
        // Node is synchronous: concurrent callers serialize ownership rather than inventing tasks.
        let locked = std::sync::Mutex::new(&mut *node);
        let barrier = std::sync::Barrier::new(2);
        let paths_ref = &paths;
        std::thread::scope(|scope| {
            let barrier_ref = &barrier;
            let locked_ref = &locked;
            let shared_ref = &shared;
            let first = scope.spawn(move || {
                barrier_ref.wait();
                assert!(shared_ref.check().is_err());
                let mut node = locked_ref.lock().unwrap();
                assert!(
                    node.send_ip(
                        paths_ref[0],
                        &experiment::ipv4(b"concurrent send"),
                        2,
                        None,
                        10_000
                    )
                    .is_err()
                );
            });
            barrier.wait();
            assert!(shared.check().is_err());
            assert!(locked.lock().unwrap().poll(1010, 10_000).is_err());
            first.join().unwrap();
        });
        assert!(
            node.send_ip(
                paths[1],
                &experiment::ipv4(b"no standby escape"),
                2,
                None,
                10_000
            )
            .is_err()
        );
        assert!(shared.check().is_err());
        state.borrow_mut().inject(Fault::Index);
        assert_eq!(state.borrow().injection_attempts, 3);
        assert_eq!(
            state.borrow().consumed,
            consumed,
            "closed capability must reject before any new device observation"
        );
        assert_eq!(state.borrow().io, Io::default());
        retired(node, &descriptors, &paths, 10_000);
        let mut record = evidence(
            "repeated_fault_concurrent_io_standby_disconnect_and_unwind_cleanup",
            before,
            control,
            &state.borrow(),
            snapshot(node),
            "repeated_injection_disconnect_unwind_and_concurrent_retry_fail_closed",
        );
        record["io"]["primary_e2e_counter"] = json!(primary_counter);
        record["io"]["standby_e2e_counter"] = json!(standby_counter);
        record["io"]["shared_e2e_epoch"] = json!(true);
        record["before"]["ready_at_ms"] = json!(ready_at.unwrap());
        record
    });
    let fault_done_ms = start.elapsed().as_millis();
    drop(lab);
    record["timing_ms"] = json!({"lab": lab_ms, "connect": connect_ms, "ready": ready_ms,
        "before_fault": before_fault_ms, "fault_done": fault_done_ms,
        "cleanup_done": start.elapsed().as_millis(), "poll_calls": poll_calls});
    emit(record, start);
}
