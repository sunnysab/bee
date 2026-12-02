use super::*;
#[cfg(feature = "connectivity-mapping")]
mod connectivity;
mod ipam_auto;
mod partition;
use crate::autonomy::tests::Lab;
use bee_core::management::{
    Action, AddMember, Claims, Effect, OpId, PERMANENT, PutAclRule, RemoveAclRule, node_resource,
};
use std::time::Duration;

// Keep the existing name in the partition/connectivity submodules.
use pump_until as drive;

const WALL: u64 = 1000;

fn managed_lab(count: usize) -> Lab {
    let limits = crate::Limits {
        memory_bytes: crate::Limits::default().memory_bytes + MEMORY_BOUND,
        ..Default::default()
    };
    Lab::with_limits(count, true, limits)
}

#[test]
fn daemon_shutdown_waits_for_an_accepted_management_commit_and_releases_the_store() {
    let mut lab = managed_lab(1);
    let root = Identity::generate().unwrap();
    let public = root.public();
    let owner = lab.nodes[0].id();
    let path = lab.dir.join("daemon-management.state");
    lab.nodes[0]
        .enable_management(
            Config {
                state_file: path.clone(),
                governance_public: public,
                epoch: 1,
                realm: [1; 16],
                initialize: true,
            },
            None,
            WALL,
            0,
        )
        .unwrap();
    let operation = op(&root, 1, member(owner), vec![]);
    let id = operation.id().unwrap();
    let plane = lab.nodes[0].management_plane.as_mut().unwrap();
    let commit = plane.state.prepare(operation, &root, WALL).unwrap();
    let mut candidate = (*plane.state).clone();
    candidate.accept(commit).unwrap();
    // Real signed state is already handed to the existing disk worker; no poll consumes
    // its completion before shutdown. This covers the accepted-commit boundary exactly.
    plane.persist(candidate).unwrap();
    assert!(plane.busy);
    crate::runtime::handle()
        .block_on(lab.nodes[0].shutdown_management())
        .unwrap();
    assert!(lab.nodes[0].management_plane.is_none());
    let reopened = store::Store::open(&path, [7; 32], owner, public, 1, false).unwrap();
    assert!(reopened.state().unwrap().has_op(&id));
}

#[test]
fn reopen_reauthorizes_durable_ipam_when_only_governance_advanced() {
    use bee_core::management::{
        ALLOCATE_ADDRESSES, GrantCapability, RevokeCapability, Scope, principal_id,
    };

    let lab = managed_lab(1);
    let root = Identity::generate().unwrap();
    let identity = &lab.nodes[0].identity;
    let owner = identity.id();
    let network = [7; 32];
    let realm = [1; 16];
    let state_file = lab.dir.join("recovery.state");
    let address_file = lab.dir.join("recovery.state.ipam");
    let config = Config {
        state_file: state_file.clone(),
        governance_public: root.public(),
        epoch: 1,
        realm,
        initialize: false,
    };
    let mut store =
        store::Store::open(&state_file, network, owner, root.public(), 1, true).unwrap();
    let mut state = store.state().unwrap().clone();
    let grant = op(
        &root,
        3,
        Action::GrantCapability(GrantCapability {
            subject: principal_id(&identity.public()),
            mask: ALLOCATE_ADDRESSES,
            scope: Scope::Resource([41; 16]),
            not_before: WALL,
            expires: PERMANENT,
        }),
        vec![],
    );
    let proof = grant.id().unwrap();
    for operation in [
        op(&root, 1, member(owner), vec![]),
        op(&root, 2, address_actions(&[]).remove(0), vec![]),
        grant,
    ] {
        let commit = state.prepare(operation, &root, WALL).unwrap();
        state.accept(commit).unwrap();
    }
    store.commit(state.clone()).unwrap();

    let mut addresses = ipam::State::new(network, owner, realm).unwrap();
    let mut address_store = ipam_store::Store::open(
        &address_file,
        ipam_store::Context {
            network,
            owner,
            root: root.public(),
            epoch: 1,
            realm,
        },
        true,
        &addresses.encode_store().unwrap(),
    )
    .unwrap();
    let claim = addresses
        .propose(
            identity,
            &state,
            ipam::Allocation {
                pool: [41; 16],
                authority_proof: proof,
            },
            None,
            WALL,
            0,
        )
        .unwrap();
    addresses.tick(&state, WALL, ipam::OBSERVE_MS).unwrap();
    assert_eq!(addresses.entries()[0].phase, ipam::Phase::Active);
    address_store
        .commit(&addresses.encode_store().unwrap())
        .unwrap();
    drop(address_store);

    // Model interruption after the governance sync but before IPAM writes a successor.
    let operation = op(
        &root,
        4,
        Action::RevokeCapability(RevokeCapability { grant: proof }),
        vec![],
    );
    let commit = state.prepare(operation, &root, WALL).unwrap();
    state.accept(commit).unwrap();
    store.commit(state.clone()).unwrap();
    drop(store);

    let plane = Plane::open(
        config,
        network,
        owner,
        None,
        WALL,
        0,
        Arc::new(crate::telemetry::Registry::new(false)),
    )
    .unwrap();
    assert_eq!(plane.state.head(), state.head());
    let restored = plane.addresses.entries();
    assert_eq!(restored.len(), 1);
    assert_eq!(restored[0].id, claim.id().unwrap());
    assert_eq!(restored[0].phase, ipam::Phase::Released);
    assert!(plane.ready.load(Ordering::Acquire));
}

#[test]
fn large_snapshot_catchup_requires_recent_progress() {
    let root = Identity::generate().unwrap();
    let network = [7; 32];
    let local = State::new(network, root.public(), 1).unwrap();
    let mut advanced = local.clone();
    for seq in 1..=12 {
        let operation = op(&root, seq, member([seq as u8; 32]), vec![]);
        let commit = advanced.prepare(operation, &root, WALL).unwrap();
        advanced.accept(commit).unwrap();
    }
    let snapshot = advanced.compact(&root).unwrap();
    let mut receiver = sync::Sync::new(network, 1).unwrap();
    let mut sender = sync::Sync::new(network, 1).unwrap();
    let source = [81; 32];
    let target = [82; 32];
    let other = [83; 32];
    let hello = receiver.hello(&local).unwrap();
    let offer = sender
        .receive(target, &hello, &advanced, WALL, 0, true)
        .unwrap();
    let [(hint_target, hint), (offer_target, manifest)] = offer.outbound.as_slice() else {
        panic!("catch-up offer must include a preceding progress hint");
    };
    assert_eq!((*hint_target, *offer_target), (target, target));
    assert!(matches!(
        Packet::decode(hint).unwrap().message,
        Message::Hello { base, digest, .. } if base == advanced.base() && digest == [0; 32]
    ));
    let manifest_message = Packet::decode(manifest).unwrap().message;
    assert_eq!(
        manifest_message,
        Message::SnapshotManifest {
            id: bee_core::management::snapshot_id(&snapshot),
            length: snapshot.len() as u32,
        }
    );
    assert!(snapshot.len() > 2 * bee_wire::control::MANAGEMENT_MESSAGE_MAX);

    let mut receive = |peer, bytes: &[u8], now| {
        receiver
            .receive(peer, bytes, &local, WALL, now, true)
            .unwrap()
    };
    assert!(receive(source, manifest, 0).outbound.is_empty());
    assert!(receive(source, hint, 0).outbound.is_empty());
    assert!(receive(other, manifest, 0).outbound.is_empty());
    assert!(receive(source, manifest, 20_000).outbound.is_empty());

    // A small unsolicited probe cannot block a qualified peer's transfer.
    let probe = Packet {
        network,
        epoch: 1,
        round: 1,
        message: Message::SnapshotManifest {
            id: [11; 32],
            length: 154,
        },
    }
    .encode()
    .unwrap();
    assert_eq!(receive(other, &probe, 20_000).outbound.len(), 1);
    assert!(receive(source, hint, 20_001).outbound.is_empty());
    let requests = receive(source, manifest, 20_001).outbound;
    assert!(requests.len() > 1);
    let mut candidate = None;
    for (peer, fetch) in requests {
        assert_eq!(peer, source);
        let reply = sender
            .receive(target, &fetch, &advanced, WALL, 20_002, true)
            .unwrap();
        for (peer, chunk) in reply.outbound {
            assert_eq!(peer, target);
            candidate = candidate.or(receive(source, &chunk, 20_002).candidate);
        }
    }
    assert_eq!(candidate.expect("signed catch-up").head(), advanced.head());
    assert_eq!(receiver.resources(), (0, 0));
}

#[test]
fn snapshot_fetch_uses_the_replacement_checkpoint_at_the_same_base() {
    let root = Identity::generate().unwrap();
    let network = [7; 32];
    let initial = State::new(network, root.public(), 1).unwrap();
    let mut state = initial.clone();
    let operation = op(&root, 1, member([42; 32]), vec![]);
    let commit = state.prepare(operation, &root, WALL).unwrap();
    state.accept(commit).unwrap();
    let first = state.compact(&root).unwrap();

    // Build another valid signed fixture with the same base and length but different
    // material (head wall time). Caching by base and length would reuse the first ID.
    let mut second = first.clone();
    second[90..98].copy_from_slice(&(WALL + 1).to_be_bytes());
    let signature_at = second.len() - 64;
    let mut input = b"mesh-config-snapshot-v1\0".to_vec();
    input.extend_from_slice(&second[..signature_at]);
    second[signature_at..].copy_from_slice(&root.sign(&input));
    let mut replacement = initial;
    replacement.install_snapshot(&second).unwrap();
    assert_eq!(state.base(), replacement.base());
    assert_eq!(state.head(), replacement.head());

    let mut sync = sync::Sync::new(network, 1).unwrap();
    let mut fetch = |snapshot: &[u8], state: &State| {
        let request = Packet {
            network,
            epoch: 1,
            round: 1,
            message: Message::SnapshotFetch {
                id: bee_core::management::snapshot_id(snapshot),
                index: 0,
            },
        }
        .encode()
        .unwrap();
        sync.receive([1; 32], &request, state, WALL, 0, true)
            .unwrap()
            .outbound
    };
    assert_eq!(fetch(&first, &state).len(), 1);
    assert!(fetch(&first, &replacement).is_empty());
    assert_eq!(fetch(&second, &replacement).len(), 1);
}

#[test]
fn service_first_management_is_rejected_before_persisting_the_mode() {
    let limits = crate::Limits {
        memory_bytes: crate::Limits::default().memory_bytes
            + MEMORY_BOUND
            + crate::service::MEMORY_BOUND,
        ..Default::default()
    };
    let mut lab = Lab::with_limits(1, true, limits);
    lab.nodes[0]
        .enable_service_plane(&lab.dir.join("service-first"), true, WALL, 0)
        .unwrap();
    let sequence = lab.dir.join("0");
    let before = std::fs::read(&sequence).unwrap();
    let root = Identity::generate().unwrap();
    let result = lab.nodes[0].enable_management(
        Config {
            state_file: lab.dir.join("must-not-create"),
            governance_public: root.public(),
            epoch: 1,
            realm: [1; 16],
            initialize: true,
        },
        None,
        WALL,
        0,
    );
    assert!(matches!(
        result,
        Err(Error::Invalid("MANAGEMENT_ENABLE_REQUIRES_SERVICE_STOPPED"))
    ));
    assert_eq!(std::fs::read(sequence).unwrap(), before);
    assert!(!lab.dir.join("must-not-create").exists());
    assert!(!lab.nodes[0].management_failed);
    lab.nodes[0].poll(WALL, 0).unwrap();
}

#[test]
fn failed_management_open_or_binding_save_permanently_blocks_live_business() {
    for fail_binding in [false, true] {
        let mut lab = managed_lab(2);
        let receiver = lab.nodes[0].id();
        lab.nodes[1].connect_mesh(receiver).unwrap();
        lab.pump(0, 5000);
        let flow = bee_path::manager::FlowKey {
            source: "10.0.0.1".parse().unwrap(),
            destination: "10.0.0.2".parse().unwrap(),
            source_port: 42,
            destination_port: 80,
            protocol: 17,
        };
        let mut packet = vec![0; 24];
        packet[0] = 0x45;
        packet[2..4].copy_from_slice(&24u16.to_be_bytes());
        lab.nodes[1]
            .send_mesh(receiver, flow, &packet, 64, 5000)
            .unwrap();
        lab.nodes[0].poll(WALL + 5, 5000).unwrap();
        assert_eq!(lab.nodes[0].inbox.len(), 1);
        let delivered = lab.nodes[0].stats.delivered;
        let peer = lab.nodes[1].id();
        let peer_public = lab.nodes[1].identity.public();
        let root = Identity::generate().unwrap();
        let binding = lab.nodes[0]
            .enrollment
            .as_ref()
            .unwrap()
            .management_binding
            .clone();
        let state_file = if fail_binding {
            // A directory at the exact binding path forces a real save failure.
            std::fs::create_dir(&binding).unwrap();
            lab.dir.join("state")
        } else {
            lab.dir.join("missing-parent/state")
        };
        let config = Config {
            state_file,
            governance_public: root.public(),
            epoch: 1,
            realm: [1; 16],
            initialize: true,
        };
        let node = &mut lab.nodes[0];
        assert!(
            node.enable_management(config.clone(), None, WALL + 5, 5000)
                .is_err()
        );
        assert!(node.management_failed);
        let before = (
            node.stats.udp_sent_frames,
            node.stats.tcp_sent_frames,
            node.pending.len(),
        );
        assert!(matches!(
            node.enable_management(config, None, WALL + 5, 5000),
            Err(Error::Invalid("MANAGEMENT_VIEW_UNAVAILABLE"))
        ));
        assert!(matches!(
            node.install(vec![peer], 60, WALL + 5, 5000),
            Err(Error::Invalid("MANAGEMENT_VIEW_UNAVAILABLE"))
        ));
        assert!(matches!(
            node.send_ip([0; 16], &[0; 24], 64, None, 5000),
            Err(Error::Invalid("MANAGEMENT_VIEW_UNAVAILABLE"))
        ));
        let flow = bee_path::manager::FlowKey {
            source: "10.0.0.1".parse().unwrap(),
            destination: "10.0.0.2".parse().unwrap(),
            source_port: 42,
            destination_port: 80,
            protocol: 17,
        };
        assert!(matches!(
            node.send_mesh(peer, flow, &[0; 24], 64, 5000),
            Err(Error::Invalid("MANAGEMENT_VIEW_UNAVAILABLE"))
        ));
        assert!(matches!(
            node.poll(WALL + 5, 5000),
            Err(Error::Invalid("MANAGEMENT_VIEW_UNAVAILABLE"))
        ));
        assert!(node.receive_ip().is_none());
        assert_eq!(node.inbox.len(), 1);
        assert_eq!(node.stats.delivered, delivered);
        let own_ticket = node.enrollment.as_ref().unwrap().own.clone();
        let auth_path = lab.dir.join("0.auth");
        let auth_before = std::fs::read(&auth_path).unwrap();
        assert!(matches!(
            node.admit_member_ticket(own_ticket.clone(), WALL + 5, 5000),
            Err(Error::Invalid("MANAGEMENT_VIEW_UNAVAILABLE"))
        ));
        assert!(matches!(
            node.add_bootstrap(own_ticket, vec![], WALL + 5, 5000),
            Err(Error::Invalid("MANAGEMENT_VIEW_UNAVAILABLE"))
        ));
        assert_eq!(std::fs::read(auth_path).unwrap(), auth_before);
        assert!(matches!(
            node.next_record_sequence(),
            Err(Error::Invalid("MANAGEMENT_VIEW_UNAVAILABLE"))
        ));
        assert!(matches!(
            node.enable_service_plane(&lab.dir.join("service"), true, WALL, 0),
            Err(Error::Invalid("MANAGEMENT_VIEW_UNAVAILABLE"))
        ));
        assert!(matches!(
            crate::runtime::handle().block_on(node.flush_service()),
            Err(Error::Invalid("MANAGEMENT_VIEW_UNAVAILABLE"))
        ));
        assert_eq!(
            (
                node.stats.udp_sent_frames,
                node.stats.tcp_sent_frames,
                node.pending.len()
            ),
            before
        );
        assert!(!lab.dir.join("service").exists());
        crate::permit::tests::with_synthetic_native(node, &[peer_public], |node| {
            node.native.as_ref().unwrap().close();
            assert!(matches!(
                node.poll(WALL + 5, 5000),
                Err(Error::Invalid("NATIVE_CLOSED"))
            ));
        });
        let own = node.id();
        lab.nodes.clear();
        let journal =
            crate::journal::Journal::open_member(&lab.dir.join("0"), [7; 32], own, false).unwrap();
        assert_eq!(journal.management_mode(), Some(true));
        drop(journal);
    }
}

fn op(root: &Identity, seq: u64, action: Action, parents: Vec<OpId>) -> Op {
    Op::signed(
        root,
        Claims {
            network: [7; 32],
            epoch: 1,
            author_seq: seq,
            issued: WALL,
            expires: PERMANENT,
            capability_proof: [0; 32],
            parents,
        },
        action,
    )
    .unwrap()
}
fn member(node: NodeId) -> Action {
    Action::AddMember(AddMember {
        node,
        expires: PERMANENT,
        relay: true,
        data: true,
    })
}
fn address_actions(assignments: &[(NodeId, u8)]) -> Vec<Action> {
    use bee_core::management::{ClaimKind, PoolKind, ReserveAddress, SetIpPool};
    let mut actions = vec![Action::SetIpPool(SetIpPool {
        pool: [41; 16],
        realm: [1; 16],
        address: "10.0.0.0".parse().unwrap(),
        prefix_len: 24,
        kind: PoolKind::Member,
        lease_secs: 3600,
    })];
    for (node, last) in assignments {
        actions.push(Action::ReserveAddress(ReserveAddress {
            claim: [*last; 32],
            realm: [1; 16],
            pool: [41; 16],
            node: *node,
            address: std::net::Ipv4Addr::new(10, 0, 0, *last).into(),
            kind: ClaimKind::Static,
            generation: 1,
            valid_until: PERMANENT,
        }));
    }
    actions
}

fn packet() -> Vec<u8> {
    let mut bytes = vec![0; 28];
    bytes[0] = 0x45;
    bytes[2..4].copy_from_slice(&28u16.to_be_bytes());
    bytes[8] = 64;
    bytes[9] = 17;
    bytes[12..16].copy_from_slice(&[10, 0, 0, 1]);
    bytes[16..20].copy_from_slice(&[10, 0, 0, 2]);
    bytes[20..22].copy_from_slice(&10_000u16.to_be_bytes());
    bytes[22..24].copy_from_slice(&10_001u16.to_be_bytes());
    bytes[24..26].copy_from_slice(&8u16.to_be_bytes());
    bytes
}
#[track_caller]
fn pump_until(
    lab: &mut Lab,
    started: Instant,
    indices: &[usize],
    mut done: impl FnMut(&mut Lab, u64) -> bool,
) -> u64 {
    let deadline = Instant::now() + Duration::from_secs(25);
    loop {
        let now = 1500 + started.elapsed().as_millis() as u64;
        for &index in indices {
            lab.nodes[index].poll(WALL + now / 1000, now).unwrap();
        }
        if done(lab, now) {
            return now;
        }
        assert!(
            Instant::now() < deadline,
            "heads={:?}, errors={:?}, {}, drops={:?}",
            lab.nodes
                .iter()
                .map(|n| n.management_state().map(State::head))
                .collect::<Vec<_>>(),
            lab.nodes
                .iter()
                .map(|n| &n.stats.last_drop)
                .collect::<Vec<_>>(),
            // Built only on failure, so the passing path pays nothing.
            {
                let ids: Vec<_> = lab.nodes.iter().map(Node::id).collect();
                lab.nodes
                    .iter()
                    .enumerate()
                    .map(|(index, node)| {
                        let own = ids[index];
                        let links: Vec<_> = ids
                            .iter()
                            .filter(|id| **id != own)
                            .map(|id| {
                                let direct: Vec<_> = node
                                    .mesh_paths(*id, now)
                                    .into_iter()
                                    .filter(|path| {
                                        node.paths
                                            .route(*path, now / 1000)
                                            .is_ok_and(|route| route.next == *id)
                                    })
                                    .map(|path| hex(&path[..4]))
                                    .collect();
                                let status = node
                                    .punch_status(now)
                                    .into_iter()
                                    .find(|status| status.peer == *id);
                                let mut routes = Vec::new();
                                for path in node.mesh_paths(*id, now) {
                                    if let Ok(route) = node.paths.route(path, now / 1000) {
                                        routes.push((
                                            hex(&path[..4]),
                                            hex(&route.next[..4]),
                                            hex(&route.peer[..4]),
                                        ));
                                    }
                                }
                                let autonomy = node
                                    .resources()
                                    .autonomy
                                    .map(|a| (a.candidate_peers, a.hints, a.dials, a.sent));
                                let announce = node.enrollment.as_ref().and_then(|e| {
                                    // The local announcement PUNCH_NO_ANNOUNCEMENT compares against
                                    // the cached hints of that same peer.
                                    e.autonomy
                                        .topology
                                        .node_record(&own, WALL + now / 1000, now)
                                        .and_then(|record| match &record.body {
                                            bee_core::topology::Body::Node {
                                                endpoints, ..
                                            } => Some(endpoints.len()),
                                            _ => None,
                                        })
                                });
                                format!(
                                    "peer={} live={} hop={:?} paths={} direct={:?} route={:?} punch={:?} autonomy={:?} announce={:?}",
                                    hex(&id[..4]),
                                    node.live(now).contains(id),
                                    node.hop_preferred.get(id).map(|e| hex(&e[..4])),
                                    node.mesh_paths(*id, now).len(),
                                    direct,
                                    routes,
                                    status.map(|status| (
                                        status.state,
                                        status.reason,
                                        status.sent,
                                        status.received,
                                        status.deadline_ms,
                                        status
                                            .candidates
                                            .iter()
                                            .map(|c| (c.address, c.proved))
                                            .collect::<Vec<_>>(),
                                    )),
                                    autonomy,
                                    announce,
                                )
                            })
                            .collect::<Vec<_>>();
                        format!("node{index}[{}]", links.join(" | "))
                    })
                    .collect::<Vec<_>>()
                    .join("\n")
            },
            lab.nodes
                .iter()
                .map(|n| n.stats.drop_reasons.clone())
                .collect::<Vec<_>>()
        );
        std::thread::sleep(Duration::from_millis(2));
    }
}
#[track_caller]
fn submit_propagate_observe(
    lab: &mut Lab,
    started: Instant,
    indices: &[usize],
    now: u64,
    operations: impl IntoIterator<Item = Op>,
    head: u64,
    mut observed: impl FnMut(&Lab) -> bool,
) -> u64 {
    for operation in operations {
        lab.nodes[0]
            .submit_config(operation, WALL + now / 1000, now)
            .unwrap();
    }
    pump_until(lab, started, indices, |lab, _| {
        indices.iter().all(|&i| {
            let node = &lab.nodes[i];
            node.management_ready() && node.management_state().unwrap().head().0 == head
        }) && observed(lab)
    })
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[test]
fn real_udp_config_sync_and_issuer_offline_data_use_the_last_confirmed_state() {
    let mut lab = managed_lab(3);
    lab.pump(0, 1500);
    let root = Identity::generate().unwrap();
    let public = root.public();
    let ids: Vec<_> = lab.nodes.iter().map(Node::id).collect();
    let mut operations: Vec<_> = ids
        .iter()
        .enumerate()
        .map(|(i, id)| op(&root, i as u64 + 1, member(*id), vec![]))
        .collect();
    operations.push(op(
        &root,
        4,
        Action::PutAclRule(PutAclRule {
            rule: [21; 16],
            subject: ids[1],
            resource: node_resource(&ids[2]),
            effect: Effect::Allow,
            valid_until: PERMANENT,
        }),
        vec![],
    ));
    operations.push(op(
        &root,
        5,
        Action::PutAclRule(PutAclRule {
            rule: [22; 16],
            subject: ids[2],
            resource: node_resource(&ids[1]),
            effect: Effect::Allow,
            valid_until: PERMANENT,
        }),
        vec![],
    ));
    let allowed = operations[3].id().unwrap();
    let mut addresses = address_actions(&[(ids[1], 1), (ids[2], 2)]).into_iter();
    operations.push(op(&root, 6, addresses.next().unwrap(), vec![]));
    let leases: Vec<_> = addresses
        .enumerate()
        .map(|(i, action)| op(&root, i as u64 + 7, action, vec![]))
        .collect();
    let revoke = op(
        &root,
        9,
        Action::RemoveAclRule(RemoveAclRule {
            rule: [21; 16],
            expected: allowed,
        }),
        vec![allowed],
    );
    let mut signer = Some(root);
    for (i, node) in lab.nodes.iter_mut().enumerate() {
        node.enable_management(
            Config {
                state_file: lab.dir.join(format!("management-{i}.state")),
                governance_public: public,
                epoch: 1,
                realm: [1; 16],
                initialize: true,
            },
            if i == 0 { signer.take() } else { None },
            WALL + 1,
            1500,
        )
        .unwrap();
    }
    let started = Instant::now();
    let now =
        submit_propagate_observe(&mut lab, started, &[0, 1, 2], 1500, operations, 6, |_| true);
    let statistics = lab.nodes[0].statistics_snapshot(WALL + now / 1000, now);
    assert_eq!(
        statistics.counters[crate::telemetry::Counter::ConfigSubmitAccepted as usize],
        6
    );
    assert_eq!(
        statistics.counters[crate::telemetry::Counter::ConfigCommitted as usize],
        6
    );
    assert!(
        statistics.histograms[crate::telemetry::HistogramKind::ManagementPersistMicros as usize]
            .count
            > 0
    );
    submit_propagate_observe(&mut lab, started, &[0, 1, 2], now, leases, 8, |lab| {
        lab.nodes.iter().all(|node| {
            node.management_view
                .as_ref()
                .unwrap()
                .addresses
                .active()
                .len()
                == 2
        })
    });
    let digest = lab.nodes[0].management_state().unwrap().digest().unwrap();
    assert!(
        lab.nodes
            .iter()
            .all(|node| node.management_state().unwrap().digest().unwrap() == digest)
    );
    lab.nodes[1].connect_mesh(ids[2]).unwrap();
    // Punching can install a relayed path first and promote a direct one later. The pinned path
    // must already egress to the receiver itself, because the issuer stops polling below.
    let direct = |lab: &Lab, now: u64| {
        lab.nodes[1]
            .mesh_paths(ids[2], now)
            .into_iter()
            .find(|path| {
                lab.nodes[1]
                    .paths
                    .route(*path, now / 1000)
                    .is_ok_and(|route| route.next == ids[2] && route.peer == ids[2])
            })
    };
    let mut now = pump_until(&mut lab, started, &[0, 1, 2], |lab, now| {
        direct(lab, now).is_some()
    });
    let path = direct(&lab, now).expect("a current direct managed path");
    let mut bytes = packet();
    let epoch = lab.nodes[1].session_epoch(ids[2]).unwrap();
    let first_frames = lab.nodes[1]
        .send_packet(path, &bytes, 8, Some(false), now)
        .unwrap();
    let first_counter = bee_wire::DataHeader::decode(&first_frames[0])
        .unwrap()
        .counter;
    pump_until(&mut lab, started, &[0, 1, 2], |lab, _| {
        lab.nodes[2]
            .receive_ip()
            .is_some_and(|received| received.peer == ids[1] && received.packet == bytes)
    });

    // Both protocols use the real authenticated path and the same management node/address ACLs.
    let mut icmp = packet();
    icmp[9] = 1;
    icmp[20..].fill(0);
    icmp[20] = 8;
    for payload in [&bytes, &icmp] {
        lab.nodes[1]
            .send_packet(path, payload, 8, Some(false), now)
            .unwrap();
        now = pump_until(&mut lab, started, &[0, 1, 2], |lab, _| {
            lab.nodes[2]
                .receive_ip()
                .is_some_and(|received| received.peer == ids[1] && received.packet == *payload)
        });
        for index in [15, 19] {
            let mut wrong = payload.clone();
            wrong[index] = 99;
            let sent = lab.nodes[1].stats.sent_data;
            assert!(matches!(
                lab.nodes[1].send_packet(path, &wrong, 8, Some(false), now),
                Err(Error::Invalid("MANAGEMENT_ADDRESS_DENIED"))
            ));
            assert_eq!(lab.nodes[1].stats.sent_data, sent);
        }
    }

    // The sender remains on its previous view while the receiver installs the new policy.
    lab.nodes[1].set_statistics_enabled(true);
    lab.nodes[2].set_statistics_enabled(true);
    let deny = {
        use bee_core::management::{PacketAddrMatch, PacketFilterRule, PacketProto};
        let root = lab.nodes[0]
            .management_plane
            .as_ref()
            .unwrap()
            .signer
            .as_ref()
            .unwrap();
        op(
            root,
            12,
            Action::PutPacketAclRule(PacketFilterRule {
                rule: [99; 16],
                priority: 1,
                src: PacketAddrMatch::Node(ids[1]),
                dst: PacketAddrMatch::Node(ids[2]),
                proto: PacketProto::Udp,
                src_port_start: 0,
                src_port_end: 0,
                dst_port_start: 10001,
                dst_port_end: 10001,
                effect: Effect::Deny,
                valid_until: PERMANENT,
            }),
            vec![],
        )
    };
    let deny_id = deny.id().unwrap();
    now = submit_propagate_observe(&mut lab, started, &[0, 2], now, [deny], 9, |_| true);
    lab.nodes[1]
        .send_packet(path, &bytes, 8, Some(false), now)
        .unwrap();
    now = pump_until(&mut lab, started, &[0, 2], |lab, _| {
        !lab.nodes[2].inbox.is_empty()
    });
    let bucket = crate::telemetry::DropReason::PacketAclDenied as usize;
    let before = lab.nodes[2].statistics_snapshot(WALL, now).drops[bucket];
    assert!(lab.nodes[2].receive_ip().is_none());
    assert_eq!(
        lab.nodes[2].statistics_snapshot(WALL, now).drops[bucket],
        before + 1
    );
    now = pump_until(&mut lab, started, &[0, 1, 2], |lab, _| {
        lab.nodes[1].management_ready() && lab.nodes[1].management_state().unwrap().head().0 == 9
    });
    let before = lab.nodes[1].statistics_snapshot(WALL, now).drops[bucket];
    assert!(matches!(
        lab.nodes[1].send_packet(path, &bytes, 8, Some(false), now),
        Err(Error::Invalid("PACKET_ACL_DENIED"))
    ));
    assert_eq!(
        lab.nodes[1].statistics_snapshot(WALL, now).drops[bucket],
        before + 1
    );
    let remove = {
        let root = lab.nodes[0]
            .management_plane
            .as_ref()
            .unwrap()
            .signer
            .as_ref()
            .unwrap();
        op(
            root,
            13,
            Action::RemovePacketAclRule(bee_core::management::RemovePacketAclRule {
                rule: [99; 16],
                expected: deny_id,
            }),
            vec![deny_id],
        )
    };
    submit_propagate_observe(&mut lab, started, &[0, 1, 2], now, [remove], 10, |_| true);

    let old_packet = bytes.clone();
    let renumber = {
        let root = lab.nodes[0]
            .management_plane
            .as_ref()
            .unwrap()
            .signer
            .as_ref()
            .unwrap();
        op(
            root,
            10,
            Action::ReserveAddress(bee_core::management::ReserveAddress {
                claim: [2; 32],
                realm: [1; 16],
                pool: [41; 16],
                node: ids[2],
                address: "10.0.0.3".parse().unwrap(),
                kind: bee_core::management::ClaimKind::Static,
                generation: 2,
                valid_until: PERMANENT,
            }),
            vec![],
        )
    };
    let at = 1500 + started.elapsed().as_millis() as u64;
    now = submit_propagate_observe(&mut lab, started, &[0, 1, 2], at, [renumber], 11, |lab| {
        lab.nodes.iter().all(|node| {
            node.management_view
                .as_ref()
                .unwrap()
                .addresses
                .owner("10.0.0.3".parse().unwrap())
                == Some(ids[2])
        })
    });
    assert_eq!(lab.nodes[1].session_epoch(ids[2]), Some(epoch));
    let sent = lab.nodes[1].stats.sent_data;
    assert!(matches!(
        lab.nodes[1].send_packet(path, &old_packet, 8, Some(false), now),
        Err(Error::Invalid("MANAGEMENT_ADDRESS_DENIED"))
    ));
    assert_eq!(lab.nodes[1].stats.sent_data, sent);
    bytes[19] = 3;
    let frames = lab.nodes[1]
        .send_packet(path, &bytes, 8, Some(false), now)
        .unwrap();
    assert_eq!(
        bee_wire::DataHeader::decode(&frames[0]).unwrap().counter,
        first_counter + 4
    );
    pump_until(&mut lab, started, &[0, 1, 2], |lab, _| {
        lab.nodes[2]
            .receive_ip()
            .is_some_and(|received| received.packet == bytes)
    });

    // The issuer stops polling; this is a UDP component test, not the final physical partition gate.
    assert!(
        lab.nodes[1]
            .check_management_access(ids[2], true, Some(now + 365 * 24 * 3600 * 1000))
            .is_ok()
    );
    assert!(
        lab.nodes[1]
            .paths
            .route(path, now / 1000)
            .is_ok_and(|route| route.next == ids[2] && route.peer == ids[2]),
        "the pinned path must egress to the receiver once the issuer stops polling"
    );
    lab.nodes[1]
        .send_packet(path, &bytes, 8, Some(false), now)
        .unwrap();
    now = pump_until(&mut lab, started, &[1, 2], |lab, _| {
        lab.nodes[2]
            .receive_ip()
            .is_some_and(|received| received.packet == bytes)
    });
    now = submit_propagate_observe(&mut lab, started, &[0, 1, 2], now, [revoke], 12, |_| true);
    let sent = lab.nodes[1].stats.sent_data;
    assert!(matches!(
        lab.nodes[1].send_packet(path, &bytes, 8, Some(false), now),
        Err(Error::Invalid("MANAGEMENT_ACL_DENIED"))
    ));
    assert_eq!(lab.nodes[1].stats.sent_data, sent);
    icmp[19] = 3;
    assert!(matches!(
        lab.nodes[1].send_packet(path, &icmp, 8, Some(false), now),
        Err(Error::Invalid("MANAGEMENT_ACL_DENIED"))
    ));
    assert_eq!(lab.nodes[1].stats.sent_data, sent);

    // Persist and gossip a real finite member term, then advance only the call clock.
    // No forged view, session, path, or credentials are installed for these negatives.
    let expires = WALL + now / 1000 + 10;
    let term = {
        let root = lab.nodes[0]
            .management_plane
            .as_ref()
            .unwrap()
            .signer
            .as_ref()
            .unwrap();
        op(
            root,
            11,
            Action::AddMember(AddMember {
                node: ids[1],
                expires,
                relay: true,
                data: true,
            }),
            vec![],
        )
    };
    now = submit_propagate_observe(&mut lab, started, &[0, 1, 2], now, [term], 13, |_| true);
    for payload in [&bytes, &icmp] {
        assert!(matches!(
            lab.nodes[1].send_packet(path, payload, 8, Some(false), now + 11_000),
            Err(Error::Invalid("MANAGEMENT_MEMBER_DATA_DENIED"))
        ));
    }
    crate::runtime::handle()
        .block_on(lab.nodes[1].shutdown_management())
        .unwrap();
    for payload in [&bytes, &icmp] {
        assert!(matches!(
            lab.nodes[1].send_packet(path, payload, 8, Some(false), now),
            Err(Error::Invalid("MANAGEMENT_VIEW_UNAVAILABLE"))
        ));
    }
    assert_eq!(lab.nodes[1].stats.sent_data, sent);
}

#[test]
fn managed_guest_bundle_requests_are_per_cap_and_revoke_independently() {
    use bee_core::management::{
        GrantCapability, PoolKind, Scope, SetGuestPolicy, SetIpPool, principal_id,
    };
    use bee_core::service::{
        grant::{Capability, Grant, guest_id},
        policy::{Effect as LegacyEffect, Event, Key},
    };
    let limits = crate::Limits {
        memory_bytes: crate::Limits::default().memory_bytes
            + MEMORY_BOUND
            + crate::service::MEMORY_BOUND,
        ..Default::default()
    };
    let mut lab = Lab::with_limits(1, true, limits);
    lab.pump(0, 1500);
    let root = Identity::generate().unwrap();
    let guest = Identity::generate().unwrap();
    let own = lab.nodes[0].id();
    let resources = [[51; 16], [52; 16]];
    let mut actions = vec![
        member(own),
        Action::GrantCapability(GrantCapability {
            subject: principal_id(&lab.nodes[0].identity.public()),
            mask: bee_core::management::PERMISSIONS,
            scope: Scope::Network,
            not_before: WALL,
            expires: PERMANENT,
        }),
        Action::SetGuestPolicy(SetGuestPolicy {
            resource: resources[0],
            enabled: true,
            max_lease_secs: 300,
        }),
        Action::SetGuestPolicy(SetGuestPolicy {
            resource: resources[1],
            enabled: true,
            max_lease_secs: 300,
        }),
        Action::SetIpPool(SetIpPool {
            pool: [91; 16],
            realm: [1; 16],
            address: "10.90.0.0".parse().unwrap(),
            prefix_len: 24,
            kind: PoolKind::Guest,
            lease_secs: 300,
        }),
        Action::SetIpPool(SetIpPool {
            pool: [92; 16],
            realm: [1; 16],
            address: "fd90::".parse().unwrap(),
            prefix_len: 64,
            kind: PoolKind::Guest,
            lease_secs: 300,
        }),
    ];
    actions.push(Action::SetIpPool(SetIpPool {
        pool: [93; 16],
        realm: [1; 16],
        address: "10.91.0.0".parse().unwrap(),
        prefix_len: 24,
        kind: PoolKind::Guest,
        lease_secs: 300,
    }));
    let operations: Vec<_> = actions
        .into_iter()
        .enumerate()
        .map(|(i, action)| op(&root, i as u64 + 1, action, vec![]))
        .collect();
    let disable = op(
        &root,
        8,
        Action::SetGuestPolicy(SetGuestPolicy {
            resource: resources[0],
            enabled: false,
            max_lease_secs: 0,
        }),
        vec![],
    );
    lab.nodes[0]
        .enable_management(
            Config {
                state_file: lab.dir.join("cap-bundle.state"),
                governance_public: root.public(),
                epoch: 1,
                realm: [1; 16],
                initialize: true,
            },
            Some(root),
            WALL + 1,
            1500,
        )
        .unwrap();
    let started = Instant::now();
    let now = submit_propagate_observe(&mut lab, started, &[0], 1500, operations, 7, |_| true);
    lab.nodes[0]
        .enable_service_plane(&lab.dir.join("guest-service"), true, WALL + now / 1000, now)
        .unwrap();
    let wall = WALL + now / 1000;
    let epoch = crate::runtime::handle()
        .block_on(lab.nodes[0].publish_policy(
            Event {
                key: Key::guest_epoch(),
                effect: LegacyEffect::Allow,
                parents: vec![],
            },
            PERMANENT,
            wall,
            now,
        ))
        .unwrap();
    let guest_id = guest_id([7; 32], &guest.public());
    let mut capabilities = Vec::new();
    for resource in resources {
        let head = crate::runtime::handle()
            .block_on(lab.nodes[0].publish_policy(
                Event {
                    key: Key {
                        resource_kind: 1,
                        resource,
                        subject_kind: 2,
                        subject: guest_id,
                        action: 1,
                        direction: 2,
                    },
                    effect: LegacyEffect::Allow,
                    parents: vec![],
                },
                PERMANENT,
                wall,
                now,
            ))
            .unwrap();
        capabilities.push(Capability {
            resource_kind: 1,
            resource,
            member: own,
            port: 8080,
            action: 1,
            direction: 2,
            policy_head: head,
        });
    }
    let grant = crate::runtime::handle()
        .block_on(lab.nodes[0].publish_guest_grant(
            Grant {
                guest_public: guest.public(),
                guest_id,
                nonce: [9; 16],
                guest_epoch: epoch,
                connection_limit: 4,
                rate: 64000,
                byte_budget: 1 << 20,
                capabilities,
            },
            wall + 120,
            wall,
            now,
        ))
        .unwrap();
    for index in 0..2 {
        assert!(matches!(
            lab.nodes[0].guest_bundle(grant, index, wall, now),
            Err(Error::Invalid("MANAGEMENT_GUEST_ADDRESS_PENDING"))
        ));
    }
    let now = pump_until(&mut lab, started, &[0], |lab, _| {
        lab.nodes[0].management_ready()
            && lab.nodes[0]
                .management_plane
                .as_ref()
                .unwrap()
                .addresses
                .active()
                .iter()
                .filter(|entry| entry.kind == bee_core::management::ClaimKind::Guest)
                .count()
                == 4
    });
    let wall = WALL + now / 1000;
    let first = lab.nodes[0].guest_bundle(grant, 0, wall, now).unwrap();
    let second = lab.nodes[0].guest_bundle(grant, 1, wall, now).unwrap();
    assert_ne!(first["guest_addresses"], second["guest_addresses"]);
    assert!(
        lab.nodes[0]
            .address_view()
            .unwrap()
            .entries
            .iter()
            .all(|entry| entry.kind != bee_core::management::ClaimKind::Guest)
    );
    lab.nodes[0].management_plane.as_mut().unwrap().guest_cache = None;
    for _ in 0..8 {
        let own = lab.nodes[0].id();
        assert!(
            lab.nodes[0]
                .receive_management(own, &[0], wall, now)
                .is_err()
        );
    }
    assert!(
        lab.nodes[0]
            .management_plane
            .as_ref()
            .unwrap()
            .guest_cache
            .is_none()
    );
    let _ = lab.nodes[0].collect_guest_leases(wall, now).unwrap();
    assert!(
        lab.nodes[0]
            .collect_guest_leases(wall, now)
            .unwrap()
            .is_none()
    );
    assert!(
        lab.nodes[0]
            .management_state()
            .unwrap()
            .member(&guest.id(), wall)
            .is_none()
    );
    assert!(!lab.nodes[0].trust.members.contains_key(&guest.id()));
    let proof = ipam::guest_proof([7; 32], grant, 0).unwrap();
    let stale = lab.nodes[0]
        .management_plane
        .as_ref()
        .unwrap()
        .addresses
        .signed_claims()
        .into_iter()
        .find(|claim| claim.authority_proof == proof)
        .unwrap();
    let now = submit_propagate_observe(&mut lab, started, &[0], now, [disable], 8, |lab| {
        lab.nodes[0]
            .management_plane
            .as_ref()
            .unwrap()
            .addresses
            .active()
            .iter()
            .filter(|entry| entry.kind == bee_core::management::ClaimKind::Guest)
            .count()
            == 2
    });
    let wall = WALL + now / 1000;
    assert!(lab.nodes[0].guest_bundle(grant, 0, wall, now).is_err());
    assert_eq!(
        lab.nodes[0].guest_bundle(grant, 1, wall, now).unwrap()["guest_addresses"],
        second["guest_addresses"]
    );
    let plane = lab.nodes[0].management_plane.as_ref().unwrap();
    let mut address_state = (*plane.addresses).clone();
    assert!(
        address_state
            .accept(stale, &plane.state, wall, now)
            .is_err()
    );
}

#[test]
fn managed_binding_survives_restart_and_missing_state_never_downgrades() {
    use std::os::unix::fs::OpenOptionsExt;
    let mut lab = managed_lab(1);
    let root = Identity::generate().unwrap();
    let key = lab.dir.join("member.key");
    let state_file = lab.dir.join("restart.state");
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&key)
        .unwrap();
    lab.nodes[0].identity.write_private(&mut file).unwrap();
    drop(file);
    let ticket = lab.nodes[0].enrollment.as_ref().unwrap().own.clone();
    lab.nodes[0]
        .enable_management(
            Config {
                state_file: state_file.clone(),
                governance_public: root.public(),
                epoch: 1,
                realm: [1; 16],
                initialize: true,
            },
            None,
            WALL,
            0,
        )
        .unwrap();
    let binding = lab.nodes[0]
        .enrollment
        .as_ref()
        .unwrap()
        .management_binding
        .clone();
    for node in &mut lab.nodes {
        crate::runtime::handle()
            .block_on(node.shutdown_service())
            .unwrap();
    }
    lab.nodes.clear();
    let restore = |limits| {
        Node::bind_member(
            crate::identity::load(&key).unwrap(),
            crate::enrollment::Config {
                ticket: ticket.clone(),
                authorities: vec![lab.root.public()],
                sequence_file: lab.dir.join("0"),
                legacy_mode: None,
            },
            &["127.0.0.1:0".parse().unwrap()],
            limits,
            WALL,
            0,
        )
    };
    assert!(matches!(
        restore(crate::Limits::default()),
        Err(Error::Invalid("MEMORY_RESOURCE_LIMITED"))
    ));
    let limits = crate::Limits {
        memory_bytes: crate::Limits::default().memory_bytes + MEMORY_BOUND,
        ..Default::default()
    };
    let node = restore(limits.clone()).unwrap();
    assert!(node.management_ready());
    assert_eq!(node.management_state().unwrap().root(), root.public());
    drop(node);
    let original = std::fs::read(&binding).unwrap();
    let binding_permissions = std::fs::metadata(&binding).unwrap().permissions();
    let mut bad = original.clone();
    let last = bad.len() - 1;
    bad[last] ^= 1;
    std::fs::write(&binding, bad).unwrap();
    assert!(matches!(
        restore(limits.clone()),
        Err(Error::Invalid("MANAGEMENT_BINDING_INVALID"))
    ));
    std::fs::write(&binding, &original).unwrap();
    std::fs::remove_file(&binding).unwrap();
    assert!(matches!(
        restore(limits.clone()),
        Err(Error::Invalid("MANAGEMENT_BINDING_REQUIRED"))
    ));
    std::fs::write(&binding, &original).unwrap();
    std::fs::set_permissions(&binding, binding_permissions.clone()).unwrap();
    let mut unmanaged = restore(limits.clone()).unwrap();
    // Remove only the live management attachment to exercise explicit restore preflight.
    // The durable managed journal and original binding are preserved.
    unmanaged.management_view = None;
    unmanaged.management_plane = None;
    unmanaged.memory_bound -= MEMORY_BOUND;
    std::fs::remove_file(&binding).unwrap();
    let before = std::fs::read(&state_file).unwrap();
    assert!(matches!(
        unmanaged.enable_management(
            Config {
                state_file: state_file.clone(),
                governance_public: root.public(),
                epoch: 1,
                realm: [1; 16],
                initialize: false,
            },
            None,
            WALL,
            0,
        ),
        Err(Error::Invalid("MANAGEMENT_BINDING_REQUIRED"))
    ));
    assert!(unmanaged.management_state().is_none());
    assert!(!binding.exists());
    assert_eq!(std::fs::read(&state_file).unwrap(), before);
    std::fs::write(&binding, &original).unwrap();
    std::fs::set_permissions(&binding, binding_permissions).unwrap();
    let mut config = Config {
        state_file: state_file.clone(),
        governance_public: root.public(),
        epoch: 2,
        realm: [1; 16],
        initialize: false,
    };
    let mismatch = unmanaged.enable_management(config.clone(), None, WALL, 0);
    assert!(
        matches!(mismatch, Err(Error::Invalid("MANAGEMENT_BINDING_CONFLICT"))),
        "{mismatch:?}"
    );
    assert!(unmanaged.management_state().is_none());
    assert_eq!(std::fs::read(&state_file).unwrap(), before);
    config.epoch = 1;
    unmanaged.enable_management(config, None, WALL, 0).unwrap();
    assert!(unmanaged.management_ready());
    assert_eq!(unmanaged.management_state().unwrap().root(), root.public());
    drop(unmanaged);
    std::fs::write(&binding, original).unwrap();
    std::fs::remove_file(state_file).unwrap();
    assert!(matches!(
        restore(limits),
        Err(Error::Invalid("MANAGEMENT_STATE_REQUIRED"))
    ));
}

#[test]
fn managed_binding_requires_the_original_member_state_pair() {
    use std::{io::Write, os::unix::fs::OpenOptionsExt};
    let mut lab = managed_lab(1);
    let key = lab.dir.join("pair-member.key");
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&key)
        .unwrap();
    lab.nodes[0].identity.write_private(&mut file).unwrap();
    drop(file);
    let ticket = lab.nodes[0].enrollment.as_ref().unwrap().own.clone();
    let state_file = lab.dir.join("pair.state");
    lab.nodes[0]
        .enable_management(
            Config {
                state_file: state_file.clone(),
                governance_public: lab.root.public(),
                epoch: 1,
                realm: [1; 16],
                initialize: true,
            },
            None,
            WALL,
            0,
        )
        .unwrap();
    lab.nodes.clear();
    let sequence = lab.dir.join("0");
    let authorization = lab.dir.join("0.auth");
    let snapshots: Vec<_> = [
        sequence.clone(),
        authorization.clone(),
        lab.dir.join("0.management-mode"),
        state_file,
        lab.dir.join("pair.state.ipam"),
    ]
    .into_iter()
    .map(|path| {
        let bytes = std::fs::read(&path).unwrap();
        (path, bytes)
    })
    .collect();
    let restore = || {
        Node::bind_member(
            crate::identity::load(&key).unwrap(),
            crate::enrollment::Config {
                ticket: ticket.clone(),
                authorities: vec![lab.root.public()],
                sequence_file: sequence.clone(),
                legacy_mode: None,
            },
            &["127.0.0.1:0".parse().unwrap()],
            crate::Limits {
                memory_bytes: crate::Limits::default().memory_bytes + MEMORY_BOUND,
                ..Default::default()
            },
            WALL,
            0,
        )
    };
    for (missing_sequence, missing_authorization) in [(true, true), (true, false), (false, true)] {
        if missing_sequence {
            std::fs::remove_file(&sequence).unwrap();
        }
        if missing_authorization {
            std::fs::remove_file(&authorization).unwrap();
        }
        let expected = if missing_sequence {
            "SEQUENCE_JOURNAL_REQUIRED"
        } else {
            "AUTHORIZATION_STORE_REQUIRED"
        };
        match restore() {
            Err(Error::Invalid(code)) => assert_eq!(code, expected),
            Err(error) => panic!("unexpected recovery error: {error}"),
            Ok(node) => {
                drop(node);
                panic!("managed recovery recreated missing member persistence");
            }
        }
        for (path, bytes) in &snapshots {
            let missing = (*path == sequence && missing_sequence)
                || (*path == authorization && missing_authorization);
            if missing {
                assert!(
                    !path.exists(),
                    "managed recovery created {}",
                    path.display()
                );
                let mut file = std::fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(0o600)
                    .open(path)
                    .unwrap();
                file.write_all(bytes).unwrap();
            } else {
                assert!(
                    std::fs::read(path).unwrap() == *bytes,
                    "rejected recovery changed {}",
                    path.display()
                );
            }
        }
    }
    let node = restore().unwrap();
    assert!(node.management_ready());
    assert_eq!(node.management_state().unwrap().root(), lab.root.public());
}

#[test]
fn restoring_a_binding_never_creates_a_missing_file() {
    let lab = managed_lab(1);
    let state_file = lab.dir.join("binding-state");
    std::fs::write(&state_file, b"test-owned canonical path").unwrap();
    let binding = lab.dir.join("missing.management-mode");
    let mut config = Config {
        state_file,
        governance_public: [1; 32],
        epoch: 1,
        realm: [1; 16],
        initialize: false,
    };
    assert!(matches!(
        mode::save(&binding, &config, [7; 32], lab.nodes[0].id()),
        Err(Error::Invalid("MANAGEMENT_BINDING_REQUIRED"))
    ));
    assert!(!binding.exists());
    config.initialize = true;
    mode::save(&binding, &config, [7; 32], lab.nodes[0].id()).unwrap();
    config.initialize = false;
    mode::save(&binding, &config, [7; 32], lab.nodes[0].id()).unwrap();
    let stored = mode::load(&binding, [7; 32], lab.nodes[0].id())
        .unwrap()
        .unwrap();
    mode::check_config(&config, Some(&stored)).unwrap();
    config.initialize = true;
    mode::check_config(&config, None).unwrap();
    config.initialize = false;
    assert!(matches!(
        mode::check_config(&config, None),
        Err(Error::Invalid("MANAGEMENT_BINDING_REQUIRED"))
    ));
    let other_path = lab.dir.join("other-binding-state");
    std::fs::write(&other_path, b"different canonical path").unwrap();
    for field in 0..4 {
        let mut other = config.clone();
        match field {
            0 => other.governance_public = [2; 32],
            1 => other.epoch += 1,
            2 => other.realm = [2; 16],
            _ => other.state_file = other_path.clone(),
        }
        assert!(matches!(
            mode::check_config(&other, Some(&stored)),
            Err(Error::Invalid("MANAGEMENT_BINDING_CONFLICT"))
        ));
    }
    std::fs::rename(&config.state_file, &other_path).unwrap();
    std::os::unix::fs::symlink(&other_path, &config.state_file).unwrap();
    assert!(matches!(
        mode::check_config(&config, Some(&stored)),
        Err(Error::Invalid("MANAGEMENT_BINDING_CONFLICT"))
    ));
}

#[test]
fn runtime_failures_do_not_swallow_retries_or_reopen_a_dead_worker() {
    let mut lab = managed_lab(1);
    let root = Identity::generate().unwrap();
    lab.nodes[0]
        .enable_management(
            Config {
                state_file: lab.dir.join("failure.state"),
                governance_public: root.public(),
                epoch: 1,
                realm: [1; 16],
                initialize: true,
            },
            None,
            WALL,
            0,
        )
        .unwrap();
    let mut plane = lab.nodes[0].management_plane.take().unwrap();
    let operation = op(&root, 1, member(lab.nodes[0].id()), vec![]);
    plane.submit(operation.clone(), &[], WALL).unwrap();
    assert!(plane.tick(&[], WALL - 10, 1000).is_err());
    assert!(plane.proposals.is_empty());
    plane.submit(operation, &[], WALL).unwrap();
    assert_eq!(
        plane.proposals.len(),
        1,
        "transient failure must not cache a false success"
    );
    drop(plane.sender.take());
    assert!(plane.persist((*plane.state).clone()).is_err());
    lab.nodes[0].publish_management_view(&plane, WALL, 1000);
    assert!(!lab.nodes[0].management_ready());
    assert!(plane.disabled);
    lab.nodes[0].management_plane = Some(plane);
}

#[test]
fn pending_proposals_survive_missing_peers_and_are_retried_without_a_signer() {
    let lab = Lab::new(1);
    let root = Identity::generate().unwrap();
    let mut plane = Plane::open(
        Config {
            state_file: lab.dir.join("pending.state"),
            governance_public: root.public(),
            epoch: 1,
            realm: [1; 16],
            initialize: true,
        },
        [7; 32],
        lab.nodes[0].id(),
        None,
        WALL,
        0,
        Arc::new(crate::telemetry::Registry::default()),
    )
    .unwrap();
    let operation = op(&root, 1, member(lab.nodes[0].id()), vec![]);
    plane.submit(operation.clone(), &[], WALL).unwrap();
    assert_eq!(plane.proposals.len(), 1);
    plane.tick(&[[8; 32]], WALL + 1, 1000).unwrap();
    assert_eq!(plane.state.head().0, 0);
    assert!(plane.outgoing.iter().any(|(_, bytes)| matches!(Packet::decode(bytes).unwrap().message, Message::Proposal(ref received) if received.id().unwrap() == operation.id().unwrap())));
    assert!(plane.ready.load(Ordering::Acquire));
}

#[test]
fn managed_service_coexistence_never_restores_all_member_administration() {
    let root = Identity::generate().unwrap();
    let mut default = Lab::new(1);
    assert!(matches!(
        default.nodes[0].enable_management(
            Config {
                state_file: default.dir.join("insufficient.state"),
                governance_public: root.public(),
                epoch: 1,
                realm: [1; 16],
                initialize: true,
            },
            None,
            WALL,
            0
        ),
        Err(Error::Invalid("MEMORY_RESOURCE_LIMITED"))
    ));
    assert!(!default.dir.join("insufficient.state").exists());
    drop(default);
    let limits = crate::Limits {
        memory_bytes: crate::Limits::default().memory_bytes
            + MEMORY_BOUND
            + crate::service::MEMORY_BOUND,
        ..Default::default()
    };
    let mut lab = Lab::with_limits(2, true, limits);
    lab.nodes[0]
        .enable_management(
            Config {
                state_file: lab.dir.join("managed.state"),
                governance_public: root.public(),
                epoch: 1,
                realm: [1; 16],
                initialize: true,
            },
            None,
            WALL,
            0,
        )
        .unwrap();
    lab.nodes[0]
        .enable_service_plane(&lab.dir.join("legacy-a"), true, WALL, 0)
        .unwrap();
    lab.nodes[1]
        .enable_management(
            Config {
                state_file: lab.dir.join("managed-b.state"),
                governance_public: root.public(),
                epoch: 1,
                realm: [1; 16],
                initialize: true,
            },
            None,
            WALL,
            0,
        )
        .unwrap();
    lab.nodes[1]
        .enable_service_plane(&lab.dir.join("legacy-b"), true, WALL, 0)
        .unwrap();
    for node in &mut lab.nodes {
        let key = bee_core::service::policy::Key {
            resource_kind: 1,
            resource: [9; 16],
            subject_kind: 1,
            subject: node.id(),
            action: 1,
            direction: 1,
        };
        assert!(matches!(
            crate::runtime::handle().block_on(node.publish_policy(
                bee_core::service::policy::Event {
                    key,
                    effect: bee_core::service::policy::Effect::Allow,
                    parents: vec![]
                },
                PERMANENT,
                WALL,
                0
            )),
            Err(Error::Invalid("MANAGEMENT_SERVICE_UNAUTHORIZED"))
        ));
    }
}

#[test]
fn queued_delivery_rechecks_the_current_view_without_another_poll() {
    let mut lab = Lab::new(2);
    // The queued source must already have passed the ordinary membership admission.
    lab.pump(0, 1500);
    let root = Identity::generate().unwrap();
    let own = lab.nodes[0].id();
    let peer = lab.nodes[1].id();
    let mut state = State::new([7; 32], root.public(), 1).unwrap();
    for (i, action) in [
        member(own),
        member(peer),
        Action::PutAclRule(PutAclRule {
            rule: [5; 16],
            subject: peer,
            resource: node_resource(&own),
            effect: Effect::Allow,
            valid_until: PERMANENT,
        }),
    ]
    .into_iter()
    .enumerate()
    {
        let commit = state
            .prepare(op(&root, i as u64 + 1, action, vec![]), &root, WALL)
            .unwrap();
        state.accept(commit).unwrap();
    }
    for action in address_actions(&[(peer, 1), (own, 2)]) {
        let sequence = state.head().0 + 1;
        let commit = state
            .prepare(op(&root, sequence, action, vec![]), &root, WALL)
            .unwrap();
        state.accept(commit).unwrap();
    }
    let mut addresses = bee_core::ipam::State::new([7; 32], own, [1; 16]).unwrap();
    addresses.tick(&state, WALL, 0).unwrap();
    addresses.tick(&state, WALL, 2000).unwrap();
    let ready = Arc::new(AtomicBool::new(true));
    lab.nodes[0].management_view = Some(ManagementView {
        state: Arc::new(state.clone()),
        ready: ready.clone(),
        version: Arc::new(std::sync::atomic::AtomicU64::new(1)),
        addresses: Arc::new(addresses),
        routes_required: false,
        routes_version: 0,
        transport_version: 1,
        wall: WALL,
        now: 0,
        observed: Instant::now(),
        simulated_clock: false,
    });
    let received = || crate::Received {
        socket: 0,
        ingress: peer,
        peer,
        epoch: [1; 16],
        packet: packet(),
    };
    lab.nodes[0].inbox.push_back(received());
    assert!(lab.nodes[0].receive_ip().is_some());
    lab.nodes[0].inbox.push_back(received());
    ready.store(false, Ordering::Release);
    assert!(lab.nodes[0].receive_ip().is_none());
    ready.store(true, Ordering::Release);
    let deny = op(
        &root,
        state.head().0 + 1,
        Action::PutAclRule(PutAclRule {
            rule: [6; 16],
            subject: peer,
            resource: node_resource(&own),
            effect: Effect::Deny,
            valid_until: PERMANENT,
        }),
        vec![],
    );
    let commit = state.prepare(deny, &root, WALL).unwrap();
    state.accept(commit).unwrap();
    lab.nodes[0].management_view.as_mut().unwrap().state = Arc::new(state);
    lab.nodes[0].inbox.push_back(received());
    assert!(lab.nodes[0].receive_ip().is_none());
}
