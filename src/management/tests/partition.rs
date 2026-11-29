//! Fixed ten-round kernel UDP partition evidence for governance sync.
//!
//! Each round installs a classic-BPF `RET K 0` program on every Node's own UDP socket, so the
//! kernel drops every newly arrived datagram. No test-only filter function, stopped poll loop,
//! host firewall, routing table or network namespace is involved: the Nodes keep polling and
//! keep transmitting real loopback datagrams while all ingress is discarded.
//!
//! shortcut: one process with three loopback sockets; a real multi-host partition still needs
//! an external gate. Upgrade only when physical-network evidence is required.
use super::*;
use mesh_core::management::{GrantCapability, MANAGE_ACL, Scope, principal_id};
use std::{
    net::UdpSocket,
    os::{fd::AsRawFd, unix::fs::OpenOptionsExt},
    time::{Duration, Instant},
};

// linux/filter.h: classic BPF return instruction and immediate (K) operand mode.
const BPF_RET: u16 = 0x06;
const BPF_K: u16 = 0x00;
// linux/socket.h: SOL_SOCKET classic-BPF attach/detach options, stable kernel ABI numbers.
const SO_ATTACH_FILTER: libc::c_int = 26;
const SO_DETACH_FILTER: libc::c_int = 27;
/// `RET K 0` accepts zero bytes, so the socket receives nothing new after the attach.
const DROP_ALL: libc::sock_filter = libc::sock_filter {
    code: BPF_RET | BPF_K,
    jt: 0,
    jf: 0,
    k: 0,
};
/// Distinct from every protocol frame; it only proves kernel ingress, it is never fed to a Node.
const MARKER: &[u8] = b"M8PART";
const PARTITION_MS: u64 = 300;

/// Owns a duplicate of one Node socket that carries a "drop everything" ingress filter.
/// Detaching happens in `Drop`, so a panic on one Node never leaves another Node filtered.
struct KernelBlackhole {
    socket: UdpSocket,
}

impl KernelBlackhole {
    fn attach(socket: &UdpSocket) -> Result<Self> {
        let clone = socket.try_clone()?;
        let program = libc::sock_fprog {
            len: 1,
            filter: &DROP_ALL as *const libc::sock_filter as *mut libc::sock_filter,
        };
        // SAFETY: the clone owns a live UDP socket, `program` points at a single initialized
        // instruction that outlives the call, and the kernel copies the program into the socket.
        let result = unsafe {
            libc::setsockopt(
                clone.as_raw_fd(),
                libc::SOL_SOCKET,
                SO_ATTACH_FILTER,
                (&program as *const libc::sock_fprog).cast::<libc::c_void>(),
                std::mem::size_of::<libc::sock_fprog>() as libc::socklen_t,
            )
        };
        if result != 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        Ok(Self { socket: clone })
    }
}

impl Drop for KernelBlackhole {
    fn drop(&mut self) {
        let unused: libc::c_int = 0;
        // SAFETY: the file descriptor still refers to the socket this guard filtered;
        // the socket option ABI requires an initialized integer-sized argument.
        unsafe {
            libc::setsockopt(
                self.socket.as_raw_fd(),
                libc::SOL_SOCKET,
                SO_DETACH_FILTER,
                (&unused as *const libc::c_int).cast::<libc::c_void>(),
                std::mem::size_of_val(&unused) as libc::socklen_t,
            );
        }
    }
}

/// One clock source for the whole test; `drive` derives the same monotonic milliseconds.
fn clock(started: Instant) -> (u64, u64) {
    let now = 1500 + started.elapsed().as_millis() as u64;
    (WALL + now / 1000, now)
}

fn heads(lab: &Lab) -> Vec<u64> {
    lab.nodes
        .iter()
        .map(|node| node.management_state().expect("management state").head().0)
        .collect()
}

fn digest(node: &Node) -> [u8; 32] {
    node.management_state()
        .expect("management state")
        .digest()
        .expect("configuration digest")
}

fn commit_id(node: &Node, sequence: u64) -> Option<[u8; 32]> {
    node.management_state()
        .expect("management state")
        .commit_id(sequence)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// Drops datagrams that were already queued before a filter existed: a BPF program never
/// retroactively discards the receive queue.
fn flush_udp(node: &Node) {
    let mut buffer = [0u8; 65_536];
    for socket in &node.sockets {
        for _ in 0..1024 {
            match socket.recv_from(&mut buffer) {
                Ok(_) => {}
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => break,
                Err(error) => panic!("udp drain failed: {error}"),
            }
        }
    }
}

fn send_marker(witness: &UdpSocket, address: std::net::SocketAddr, tag: u8) -> Vec<u8> {
    let mut marker = MARKER.to_vec();
    marker.push(tag);
    witness.send_to(&marker, address).unwrap();
    marker
}

/// Bounded read: only the exact marker counts, every other datagram is discarded.
fn receive_marker(node: &Node, marker: &[u8], attempts: usize) -> bool {
    let mut buffer = [0u8; 65_536];
    for _ in 0..attempts {
        match node.sockets[0].recv_from(&mut buffer) {
            Ok((length, _)) if &buffer[..length] == marker => return true,
            Ok(_) => {}
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(1));
            }
            Err(error) => panic!("udp witness read failed: {error}"),
        }
    }
    false
}

/// Attaches the kernel filter to every socket of every Node after proving each one could still
/// receive, and proves each one stopped receiving right after its own attach.
fn blackhole_all(lab: &Lab, witness: &UdpSocket, round: u8) -> Vec<KernelBlackhole> {
    let mut guards = Vec::new();
    for (index, node) in lab.nodes.iter().enumerate() {
        assert_eq!(node.sockets.len(), 1, "the lab binds one socket per Node");
        let address = node.sockets[0].local_addr().unwrap();
        assert!(address.is_ipv4(), "the lab binds IPv4 loopback only");
        let marker = send_marker(witness, address, round);
        assert!(
            receive_marker(node, &marker, 200),
            "node {index}: the pre-partition marker never arrived"
        );
        for socket in &node.sockets {
            guards.push(KernelBlackhole::attach(socket).unwrap_or_else(|error| {
                panic!("node {index}: a kernel UDP socket filter is unavailable: {error:?}")
            }));
        }
        let marker = send_marker(witness, address, round + 32);
        assert!(
            !receive_marker(node, &marker, 50),
            "node {index}: the attached kernel filter did not drop the marker"
        );
    }
    guards
}

fn poll_window(lab: &mut Lab, started: Instant, duration: Duration) {
    let deadline = Instant::now() + duration;
    loop {
        let (wall, now) = clock(started);
        for node in &mut lab.nodes {
            node.poll(wall, now).unwrap();
        }
        if Instant::now() >= deadline {
            return;
        }
        std::thread::sleep(Duration::from_millis(2));
    }
}

fn poll_until(
    lab: &mut Lab,
    started: Instant,
    limit: Duration,
    mut done: impl FnMut(&Lab) -> bool,
) {
    let deadline = Instant::now() + limit;
    loop {
        let (wall, now) = clock(started);
        for node in &mut lab.nodes {
            node.poll(wall, now).unwrap();
        }
        if done(lab) {
            return;
        }
        assert!(Instant::now() < deadline, "bounded wait expired");
        std::thread::sleep(Duration::from_millis(2));
    }
}

/// One local administrator proposal: its committed grant is both parent and capability proof.
fn acl_op(admin: &Identity, sequence: u64, grant: OpId, rule: u8, subject: NodeId) -> Op {
    Op::signed(
        admin,
        Claims {
            network: [7; 32],
            epoch: 1,
            author_seq: sequence,
            issued: WALL,
            expires: PERMANENT,
            capability_proof: grant,
            parents: vec![grant],
        },
        Action::PutAclRule(PutAclRule {
            rule: [rule; 16],
            subject,
            resource: node_resource(&subject),
            effect: Effect::Allow,
            valid_until: PERMANENT,
        }),
    )
    .expect("signed administrator proposal")
}

#[test]
#[ignore = "explicit fixed ten-round kernel UDP partition evidence"]
fn ten_kernel_udp_partitions_converge_and_restart_without_revival() {
    let mut lab = managed_lab(3);
    // Real authenticated UDP neighbors first: management control traffic only uses validated direct tuples.
    lab.pump(0, 1500);
    let started = Instant::now();
    let nodes: Vec<_> = lab.nodes.iter().map(Node::id).collect();
    let governance_root = Identity::generate().unwrap();
    let governance = governance_root.public();
    let admins: Vec<_> = (0..3).map(|_| Identity::generate().unwrap()).collect();
    let mut initial: Vec<_> = nodes
        .iter()
        .enumerate()
        .map(|(index, node)| op(&governance_root, index as u64 + 1, member(*node), vec![]))
        .collect();
    for (index, admin) in admins.iter().enumerate() {
        initial.push(op(
            &governance_root,
            index as u64 + 4,
            Action::GrantCapability(GrantCapability {
                subject: principal_id(&admin.public()),
                mask: MANAGE_ACL,
                scope: Scope::Network,
                not_before: WALL,
                expires: PERMANENT,
            }),
            vec![],
        ));
    }
    let grants: Vec<OpId> = initial[3..]
        .iter()
        .map(|grant| grant.id().unwrap())
        .collect();
    let mut signer = Some(governance_root);
    for index in 0..lab.nodes.len() {
        lab.nodes[index]
            .enable_management(
                Config {
                    state_file: lab.dir.join(format!("partition-{index}.state")),
                    governance_public: governance,
                    epoch: 1,
                    realm: [1; 16],
                    initialize: true,
                },
                if index == 0 { signer.take() } else { None },
                WALL + 1,
                1500,
            )
            .unwrap();
    }
    for operation in initial {
        lab.nodes[0]
            .submit_config(operation, WALL + 1, 1500)
            .unwrap();
    }
    drive(&mut lab, started, &[0, 1, 2], |lab, _| {
        lab.nodes
            .iter()
            .all(|node| node.management_ready() && node.management_state().unwrap().head().0 == 6)
    });
    let mut head = 6;
    let mut first: Option<Op> = None;
    for round in 0..10usize {
        let before = heads(&lab);
        assert!(
            before.iter().all(|value| *value == head),
            "round {}: unexpected head {before:?}",
            round + 1
        );
        for node in &lab.nodes {
            flush_udp(node);
        }
        let witness = UdpSocket::bind("127.0.0.1:0").unwrap();
        witness.set_nonblocking(true).unwrap();
        let guards = blackhole_all(&lab, &witness, round as u8);
        let sent: Vec<u64> = lab
            .nodes
            .iter()
            .map(|node| node.stats.udp_sent_frames)
            .collect();
        let operations: Vec<Op> = (0..3)
            .map(|index| {
                acl_op(
                    &admins[index],
                    round as u64 + 1,
                    grants[index],
                    1 + index as u8 * 64 + round as u8,
                    nodes[(index + 1) % 3],
                )
            })
            .collect();
        let proposals: Vec<OpId> = operations
            .iter()
            .map(|operation| operation.id().unwrap())
            .collect();
        if round == 0 {
            first = Some(operations[0].clone());
        }
        let (wall, now) = clock(started);
        for (index, operation) in operations.iter().enumerate() {
            lab.nodes[index]
                .submit_config(operation.clone(), wall, now)
                .unwrap();
        }
        poll_window(&mut lab, started, Duration::from_millis(PARTITION_MS));
        // The root still holds the signer; it must confirm while every peer is unreachable.
        poll_until(&mut lab, started, Duration::from_secs(5), |lab| {
            lab.nodes[0].management_state().unwrap().head().0 == head + 1
        });
        let partitioned = heads(&lab);
        let mut sent_delta = Vec::new();
        for (index, node) in lab.nodes.iter().enumerate() {
            let delta = node.stats.udp_sent_frames - sent[index];
            sent_delta.push(delta);
            let address = node.sockets[0].local_addr().unwrap();
            let marker = send_marker(&witness, address, round as u8 + 100);
            assert!(
                !receive_marker(node, &marker, 50),
                "round {}: node {index} ingress was not dropped for the whole window",
                round + 1
            );
            if index > 0 {
                // The isolated administrators really put their proposals on the wire.
                assert!(
                    delta > 0,
                    "round {}: node {index} transmitted nothing while ingress was dropped",
                    round + 1
                );
            }
        }
        assert_eq!(
            partitioned[0],
            head + 1,
            "round {}: the signer did not confirm its own local proposal",
            round + 1
        );
        for index in 1..3 {
            assert_eq!(
                partitioned[index],
                head,
                "round {}: isolated node {index} reported a committed proposal",
                round + 1
            );
            let node = &lab.nodes[index];
            assert!(
                node.management_state()
                    .unwrap()
                    .op_sequence(&proposals[index])
                    .is_none(),
                "round {}: isolated proposal {index} was applied",
                round + 1
            );
            assert!(
                node.management_plane
                    .as_ref()
                    .unwrap()
                    .proposals
                    .iter()
                    .any(|queued| queued.id().ok() == Some(proposals[index])),
                "round {}: node {index} dropped its queued proposal",
                round + 1
            );
        }
        drop(guards);
        for node in &lab.nodes {
            let marker = send_marker(
                &witness,
                node.sockets[0].local_addr().unwrap(),
                round as u8 + 64,
            );
            assert!(
                receive_marker(node, &marker, 200),
                "kernel filter was not detached"
            );
        }
        drive(&mut lab, started, &[0, 1, 2], |lab, _| {
            lab.nodes.iter().all(|node| {
                // Quiescent, not merely equal: no queued proposal may outlive its own retry gate
                // and no staged record may be waiting for a missing predecessor.
                let plane = node.management_plane.as_ref().unwrap();
                node.management_ready()
                    && node.management_state().unwrap().head().0 == head + 3
                    && plane.proposals.is_empty()
                    && plane.sync.resources().0 == 0
            })
        });
        let after = heads(&lab);
        assert_eq!(
            after,
            vec![head + 3; 3],
            "round {}: heads did not converge",
            round + 1
        );
        let materialized = digest(&lab.nodes[0]);
        let mut positions = Vec::new();
        for (index, proposal) in proposals.iter().enumerate() {
            let position = lab.nodes[0]
                .management_state()
                .unwrap()
                .op_sequence(proposal)
                .unwrap_or_else(|| {
                    panic!("round {}: proposal {index} is not committed", round + 1)
                });
            assert!(
                (head + 1..=head + 3).contains(&position),
                "round {}: proposal {index} landed outside its round window",
                round + 1
            );
            for node in &lab.nodes {
                let state = node.management_state().unwrap();
                assert_eq!(
                    state.digest().unwrap(),
                    materialized,
                    "round {}: materialized facts differ",
                    round + 1
                );
                assert_eq!(
                    state.op_sequence(proposal),
                    Some(position),
                    "round {}: nodes disagree on proposal {index}",
                    round + 1
                );
            }
            positions.push(position);
        }
        positions.sort_unstable();
        assert_eq!(
            positions,
            vec![head + 1, head + 2, head + 3],
            "round {}: a confirmation was duplicated or lost",
            round + 1
        );
        for sequence in head + 1..=head + 3 {
            let fingerprint = commit_id(&lab.nodes[0], sequence).unwrap();
            for node in &lab.nodes {
                assert_eq!(
                    commit_id(node, sequence),
                    Some(fingerprint),
                    "round {}: commit {sequence} fingerprint differs",
                    round + 1
                );
            }
        }
        let (wall, _) = clock(started);
        let mut pending_max = 0usize;
        let mut proposals_max = 0usize;
        let mut waiting_max = 0usize;
        let mut claims_max = 0u64;
        let mut gossip_max = 0usize;
        for (index, node) in lab.nodes.iter().enumerate() {
            let (pending, _, claims, committed) = node.management_statistics(wall);
            let claims_total: u64 = claims.iter().sum();
            let plane = node.management_plane.as_ref().unwrap();
            assert_eq!(
                pending,
                0,
                "round {}: node {index} left management work pending",
                round + 1
            );
            assert!(
                plane.proposals.is_empty(),
                "round {}: node {index} kept a confirmed proposal queued",
                round + 1
            );
            assert_eq!(
                plane.sync.resources().0,
                0,
                "round {}: node {index} still waits for records",
                round + 1
            );
            assert!(
                plane.claims.len() <= 8,
                "round {}: node {index} inbound claim queue grew",
                round + 1
            );
            assert_eq!(
                committed,
                head + 3,
                "round {}: node {index} durable head disagrees with its view",
                round + 1
            );
            let resources = node.resources();
            assert!(
                resources.retained_packet_bytes <= resources.memory_bound,
                "round {}: node {index} exceeded its retained-byte bound",
                round + 1
            );
            let autonomy = node.autonomy_resources().unwrap();
            assert!(
                autonomy.queued_objects <= 64,
                "round {}: node {index} gossip queue grew unbounded",
                round + 1
            );
            pending_max = pending_max.max(pending);
            proposals_max = proposals_max.max(plane.proposals.len());
            waiting_max = waiting_max.max(plane.sync.resources().0);
            claims_max = claims_max.max(claims_total);
            gossip_max = gossip_max.max(autonomy.queued_objects);
        }
        println!(
            "MANAGEMENT_PARTITION_ROUND {{\"round\":{},\"kernel_filter_verified\":true,\"before_heads\":{:?},\"partition_heads\":{:?},\"after_heads\":{:?},\"digest_consistent\":true,\"sent_delta\":{:?},\"pending_max\":{},\"proposals_max\":{},\"sync_waiting_max\":{},\"claims_max\":{},\"gossip_queued_max\":{},\"result\":\"committed_3\"}}",
            round + 1,
            before,
            partitioned,
            after,
            sent_delta,
            pending_max,
            proposals_max,
            waiting_max,
            claims_max,
            gossip_max
        );
        head += 3;
    }

    // A host may repeat one confirmed request arbitrarily; nothing may be applied twice.
    let replayed = first.expect("round one operation");
    let replay_id = replayed.id().unwrap();
    let (wall, now) = clock(started);
    let before = heads(&lab);
    let materialized = digest(&lab.nodes[0]);
    let rules = lab.nodes[0].management_state().unwrap().rules().len();
    let position = lab.nodes[0]
        .management_state()
        .unwrap()
        .op_sequence(&replay_id)
        .expect("durable position");
    for replay in 0..100usize {
        let index = replay % lab.nodes.len();
        let result = lab.nodes[index].submit_config(replayed.clone(), wall, now);
        assert!(
            matches!(result, Err(Error::Invalid("MANAGEMENT_OP_RESUBMITTED"))),
            "replay {replay} on node {index} was accepted again: {result:?}"
        );
    }
    assert_eq!(heads(&lab), before, "a replay advanced a head");
    for (index, node) in lab.nodes.iter().enumerate() {
        let state = node.management_state().unwrap();
        assert_eq!(
            digest(node),
            materialized,
            "replay changed node {index} facts"
        );
        assert_eq!(state.op_sequence(&replay_id), Some(position));
        assert_eq!(
            state.rules().len(),
            rules,
            "replay duplicated a rule on node {index}"
        );
        assert!(node.management_plane.as_ref().unwrap().proposals.is_empty());
    }

    // A revoked administrator cannot propose new work, but its previously confirmed ACL stays.
    let root = lab.nodes[0]
        .management_plane
        .as_ref()
        .unwrap()
        .signer
        .as_ref()
        .unwrap();
    let revoke = op(
        root,
        7,
        Action::RevokeCapability(mesh_core::management::RevokeCapability { grant: grants[0] }),
        vec![grants[0]],
    );
    let (wall, now) = clock(started);
    lab.nodes[0].submit_config(revoke, wall, now).unwrap();
    drive(&mut lab, started, &[0, 1, 2], |lab, _| {
        lab.nodes.iter().all(|node| {
            node.management_ready() && node.management_state().unwrap().head().0 == head + 1
        })
    });
    head += 1;
    let (wall, now) = clock(started);
    let forbidden = acl_op(&admins[0], 11, grants[0], 60, nodes[1]);
    assert!(lab.nodes[1].submit_config(forbidden, wall, now).is_err());
    for node in &lab.nodes {
        let state = node.management_state().unwrap();
        assert!(
            state
                .capability_for(
                    principal_id(&admins[0].public()),
                    MANAGE_ACL,
                    Scope::Network,
                    wall
                )
                .is_none()
        );
        assert!(state.rules().iter().any(|rule| rule.op == replay_id));
    }

    // One restart after the ten rounds, on the real durable files and the saved mode binding.
    let expected = heads(&lab);
    let digests: Vec<_> = lab.nodes.iter().map(digest).collect();
    let fingerprints: Vec<_> = (1..=head)
        .map(|sequence| commit_id(&lab.nodes[0], sequence).expect("committed seal"))
        .collect();
    let mut keys = Vec::new();
    let mut tickets = Vec::new();
    for (index, node) in lab.nodes.iter().enumerate() {
        let key = lab.dir.join(format!("restart-{index}.key"));
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&key)
            .unwrap();
        node.identity.write_private(&mut file).unwrap();
        file.sync_all().unwrap();
        drop(file);
        keys.push(key);
        tickets.push(node.enrollment.as_ref().unwrap().own.clone());
    }
    let sequence_files: Vec<_> = (0..3)
        .map(|index| lab.dir.join(index.to_string()))
        .collect();
    let authorities = vec![lab.root.public()];
    let limits = crate::Limits {
        memory_bytes: crate::Limits::default().memory_bytes + MEMORY_BOUND,
        ..Default::default()
    };
    // Drop every Node first so the persist worker and the durable file locks are released.
    lab.nodes.clear();
    let (wall, now) = clock(started);
    for index in 0..3 {
        lab.nodes.push(
            Node::bind_member(
                crate::identity::load(&keys[index]).unwrap(),
                crate::enrollment::Config {
                    ticket: tickets[index].clone(),
                    authorities: authorities.clone(),
                    sequence_file: sequence_files[index].clone(),
                    legacy_mode: None,
                },
                &["127.0.0.1:0".parse().unwrap()],
                mesh_core::transport::NetScope::LoopbackLab,
                limits.clone(),
                wall,
                now,
            )
            .unwrap(),
        );
    }
    let (wall, now) = clock(started);
    for index in 0..3 {
        let node = &lab.nodes[index];
        // bind_member reopens the saved binding and enables management again; no second enable.
        assert!(
            node.management_ready(),
            "node {index} lost its durable management mode binding"
        );
        let state = node.management_state().expect("restored state");
        assert_eq!(state.head().0, expected[index], "node {index} rolled back");
        assert_eq!(
            state.digest().unwrap(),
            digests[index],
            "node {index} changed its materialized facts"
        );
        assert_eq!(state.root(), governance);
        assert!(!state.is_unavailable());
        for (offset, fingerprint) in fingerprints.iter().enumerate() {
            assert_eq!(
                state.commit_id(offset as u64 + 1),
                Some(*fingerprint),
                "node {index} dropped commit {}",
                offset + 1
            );
        }
        assert_eq!(state.op_sequence(&replay_id), Some(position));
        assert!(state.member(&nodes[index], wall).is_some());
        for (admin_index, admin) in admins.iter().enumerate() {
            // The root is offline; durable revocation blocks future work, not committed ACL.
            assert_eq!(
                state
                    .capability_for(
                        principal_id(&admin.public()),
                        MANAGE_ACL,
                        Scope::Network,
                        wall
                    )
                    .is_some(),
                admin_index != 0,
                "node {index} restored the wrong administrator authority"
            );
        }
        assert!(state.rules().iter().any(|rule| rule.op == replay_id));
    }
    let topology = lab.nodes[0].enrollment.as_ref().unwrap().own.clone();
    let addresses = lab.nodes[0].addresses().unwrap();
    for node in &mut lab.nodes[1..3] {
        node.add_bootstrap(topology.clone(), addresses.clone(), wall, now)
            .unwrap();
    }
    let origin = nodes[0];
    poll_until(&mut lab, started, Duration::from_secs(15), |lab| {
        lab.nodes[1..]
            .iter()
            .all(|node| node.neighbor_epoch(origin).is_some())
    });
    for (index, node) in lab.nodes.iter().enumerate() {
        assert!(
            node.management_ready(),
            "node {index} is not managed after the restart"
        );
        assert_eq!(
            node.management_state().unwrap().head().0,
            head,
            "node {index} changed its head after rejoining"
        );
    }
    println!(
        "MANAGEMENT_PARTITION_RESULT {{\"rounds\":10,\"restart_verified\":true,\"revocation_floor_verified\":true,\"replay_count\":100,\"bounded\":true,\"scope\":\"single_process_three_nodes_real_loopback_udp_kernel_drop\",\"public_deployment_allowed\":false,\"head\":{},\"commit\":\"{}\",\"digest\":\"{}\"}}",
        head,
        hex(&fingerprints[head as usize - 1]),
        hex(&digests[0])
    );
}
