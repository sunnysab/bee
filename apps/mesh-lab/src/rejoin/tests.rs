use super::*;
use crate::{Limits, NetScope, Node, enrollment, management};
use mesh_core::{
    management::{Action, AddMember, Claims, Op},
    membership::TicketClaims,
};
use std::{
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
};

const WALL: u64 = 1000;
struct Fixture {
    dir: PathBuf,
    root: Identity,
    context: Context,
}
impl Fixture {
    fn new() -> Self {
        let dir = std::env::temp_dir().join(format!(
            "bee-rejoin-{}-{:x}",
            std::process::id(),
            u64::from_be_bytes(mesh_core::random().unwrap())
        ));
        std::fs::create_dir(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        let root = Identity::generate().unwrap();
        let context = Context {
            network: [7; 32],
            governance_public: root.public(),
            epoch: 1,
            realm: [1; 16],
            old_node: [3; 32],
            authorities: vec![root.public()],
        };
        let mut store = management::store::Store::open(
            &dir.join("root.state"),
            context.network,
            root.id(),
            root.public(),
            1,
            true,
        )
        .unwrap();
        let mut state = store.state().unwrap().clone();
        let op = Op::signed(
            &root,
            Claims {
                network: context.network,
                epoch: 1,
                author_seq: 900,
                issued: WALL,
                expires: u64::MAX,
                capability_proof: [0; 32],
                parents: vec![],
            },
            Action::AddMember(AddMember {
                node: context.old_node,
                expires: u64::MAX,
                relay: true,
                data: true,
            }),
        )
        .unwrap();
        state
            .accept(state.prepare(op, &root, WALL).unwrap())
            .unwrap();
        store.commit(state).unwrap();
        Self { dir, root, context }
    }
    fn config(&self) -> IssueConfig {
        IssueConfig {
            state_file: self.dir.join("root.state"),
            owner: self.root.id(),
            context: self.context.clone(),
        }
    }
    fn ticket(&self, session: &Session) -> Ticket {
        Ticket::sign(
            TicketClaims {
                network: self.context.network,
                subject: session.identity.public(),
                revision: 1,
                not_before: WALL,
                expires: WALL + 3600,
                relay: true,
                data: true,
                revoked: false,
            },
            &self.root,
        )
        .unwrap()
    }
    fn attempt(&self) -> (Session, Vec<u8>) {
        let session = Session::begin(self.context.clone()).unwrap();
        let bundle = issue(
            session.request(),
            self.ticket(&session),
            self.config(),
            &self.root,
            WALL,
        )
        .unwrap();
        (session, bundle)
    }
    fn state(&self) -> State {
        management::store::Store::open(
            &self.dir.join("root.state"),
            self.context.network,
            self.root.id(),
            self.root.public(),
            1,
            false,
        )
        .unwrap()
        .state()
        .unwrap()
        .clone()
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        std::fs::remove_dir_all(&self.dir).unwrap();
    }
}

fn existing_published(f: &Fixture, target: &Path, owner: mesh_core::NodeId) -> Published {
    Published {
        identity_file: target.join("identity"),
        ticket_file: target.join("ticket"),
        state_dir: target.to_path_buf(),
        network: f.context.network,
        owner,
        authorities: f.context.authorities.clone(),
        management: management::Config {
            state_file: target.join("m8.state"),
            governance_public: f.context.governance_public,
            epoch: f.context.epoch,
            realm: f.context.realm,
            initialize: false,
        },
    }
}

fn load(p: Published) -> Result<Node> {
    let mut node = Node::bind_member(
        crate::identity::load(&p.identity_file)?,
        enrollment::Config {
            ticket: Ticket::decode(&std::fs::read(p.ticket_file)?)?,
            authorities: p.authorities,
            sequence_file: p.state_dir.join("member.sequence"),
            legacy_mode: None,
        },
        &["127.0.0.1:0".parse().unwrap()],
        NetScope::LoopbackLab,
        Limits {
            memory_bytes: Limits::default().memory_bytes
                + management::MEMORY_BOUND
                + crate::service::MEMORY_BOUND,
            ..Limits::default()
        },
        WALL,
        0,
    )?;
    if let Err(error) = node.enable_service_plane(&p.state_dir.join("service"), false, WALL, 0) {
        // Failing loads in the synchronous negative cases still retire the management writer.
        crate::runtime::handle()
            .block_on(node.shutdown_management())
            .unwrap();
        drop(node);
        return Err(error);
    }
    Ok(node)
}

fn open(p: Published) -> Node {
    let node = load(p).unwrap();
    assert!(node.management_state().is_some());
    node
}

#[test]
fn naturally_expired_member_history_prevents_reissuing_the_same_request() {
    let f = Fixture::new();
    let session = Session::begin(f.context.clone()).unwrap();
    let owner = session.identity.id();
    let mut store = management::store::Store::open(
        &f.dir.join("root.state"),
        f.context.network,
        f.root.id(),
        f.root.public(),
        1,
        false,
    )
    .unwrap();
    let mut state = store.state().unwrap().clone();
    let op = Op::signed(
        &f.root,
        Claims {
            network: f.context.network,
            epoch: 1,
            author_seq: state.next_root_sequence().unwrap(),
            issued: WALL,
            expires: WALL + 60,
            capability_proof: [0; 32],
            parents: vec![],
        },
        Action::AddMember(AddMember {
            node: owner,
            expires: WALL + 1,
            relay: true,
            data: true,
        }),
    )
    .unwrap();
    state
        .accept(state.prepare(op, &f.root, WALL).unwrap())
        .unwrap();
    store.commit(state).unwrap();
    drop(store);

    // No RemoveMember is issued: only the member's natural expiry changes its current view.
    let state = f.state();
    assert!(state.member(&owner, WALL).is_some());
    assert!(state.member(&owner, WALL + 2).is_none());
    assert!(state.has_member_history(&owner));
    let before = std::fs::read(f.dir.join("root.state")).unwrap();
    let mut claims = f.ticket(&session).claims;
    claims.revision = 2;
    claims.not_before = WALL + 2;
    claims.expires = WALL + 3602;
    let ticket = Ticket::sign(claims, &f.root).unwrap();
    ticket
        .verify(f.context.network, &f.context.authorities, WALL + 2)
        .unwrap();
    assert!(matches!(
        issue(session.request(), ticket, f.config(), &f.root, WALL + 2),
        Err(Error::Invalid("REJOIN_IDENTITY_REUSED"))
    ));
    assert_eq!(std::fs::read(f.dir.join("root.state")).unwrap(), before);
}

#[tokio::test]
async fn published_bundle_reopens_management_and_service_without_governance_updates() {
    let f = Fixture::new();
    let (session, bundle) = f.attempt();
    let proof = Proof::decode(&bundle[6..6 + PROOF_LEN], f.root.public()).unwrap();
    let published = session
        .complete(&bundle, WALL, &f.dir.join("published"))
        .unwrap();
    assert!(!published.management.initialize);
    let root_bytes = std::fs::read(f.dir.join("root.state")).unwrap();
    let management_file = published.management.state_file.clone();
    let management_bytes = std::fs::read(&management_file).unwrap();
    let owner = published.owner;
    let state = f.state();
    assert_eq!(state.head(), proof.head);
    assert_eq!(state.digest().unwrap(), proof.digest);

    // Open exactly what complete published, without installing any later governance image.
    let mut node = open(published);
    assert_eq!(node.id(), owner);
    assert_eq!(node.management_state().unwrap().head(), proof.head);
    assert_eq!(
        node.management_state().unwrap().digest().unwrap(),
        proof.digest
    );
    assert!(node.management_ready());
    let resources = node.service_resources().unwrap();
    assert!(resources.healthy);
    assert!(!resources.unavailable);
    assert_eq!(resources.policy_events, 0);
    assert_eq!(std::fs::read(&management_file).unwrap(), management_bytes);
    assert_eq!(std::fs::read(f.dir.join("root.state")).unwrap(), root_bytes);
    node.shutdown_service().await.unwrap();
    node.shutdown_management().await.unwrap();
    drop(node);
}

#[tokio::test]
async fn uncertain_publication_can_reopen_complete_existing_only_state() {
    let f = Fixture::new();
    let (session, bundle) = f.attempt();
    let owner = session.identity.id();
    let proof = Proof::decode(&bundle[6..6 + PROOF_LEN], f.root.public()).unwrap();
    let target = f.dir.join("uncertain");
    let root_bytes = std::fs::read(f.dir.join("root.state")).unwrap();
    assert!(matches!(
        session.complete_with(&bundle, WALL, &target, |at, _| {
            if at == "published_sync" {
                return Err(Error::Io(std::io::Error::from(
                    std::io::ErrorKind::PermissionDenied,
                )));
            }
            Ok(())
        }),
        Err(Error::Invalid("REJOIN_PUBLISH_UNCERTAIN"))
    ));
    assert_eq!(
        crate::identity::load(&target.join("identity"))
            .unwrap()
            .id(),
        owner
    );
    let published = existing_published(&f, &target, owner);
    assert!(!published.management.initialize);
    let mut node = open(published);
    assert_eq!(node.id(), owner);
    assert_eq!(node.management_state().unwrap().head(), proof.head);
    assert_eq!(
        node.management_state().unwrap().digest().unwrap(),
        proof.digest
    );
    assert!(node.management_ready());
    assert!(node.service_resources().unwrap().healthy);
    assert_eq!(std::fs::read(f.dir.join("root.state")).unwrap(), root_bytes);
    node.shutdown_service().await.unwrap();
    node.shutdown_management().await.unwrap();
    drop(node);
}

#[test]
fn existing_only_rejoin_rejects_missing_companions_and_cross_owner_authorization() {
    for publication in ["complete", "published_sync"] {
        for defect in [
            "ipam",
            "service_sequence",
            "service_state",
            "authorization_owner",
        ] {
            let f = Fixture::new();
            let (session, bundle) = f.attempt();
            let owner = session.identity.id();
            let target = f.dir.join("published");
            let published = if publication == "complete" {
                session.complete(&bundle, WALL, &target).unwrap()
            } else {
                assert!(matches!(
                    session.complete_with(&bundle, WALL, &target, |at, _| {
                        if at == "published_sync" {
                            return Err(Error::Io(std::io::Error::from(
                                std::io::ErrorKind::PermissionDenied,
                            )));
                        }
                        Ok(())
                    }),
                    Err(Error::Invalid("REJOIN_PUBLISH_UNCERTAIN"))
                ));
                existing_published(&f, &target, owner)
            };
            assert!(!published.management.initialize);
            assert_eq!(
                crate::identity::load(&published.identity_file)
                    .unwrap()
                    .id(),
                owner
            );
            let root_bytes = std::fs::read(f.dir.join("root.state")).unwrap();
            let (path, expected) = match defect {
                "ipam" => (target.join("m8.state.ipam"), "M8_IPAM_STATE_REQUIRED"),
                "service_sequence" => (target.join("service/m6.sequence"), "M6_STATE_REQUIRED"),
                "service_state" => (target.join("service/m6.state"), "M6_STATE_REQUIRED"),
                "authorization_owner" => (
                    target.join("member.sequence.auth"),
                    "AUTHORIZATION_STORE_CONTEXT",
                ),
                _ => unreachable!(),
            };
            let replacement = if defect == "authorization_owner" {
                // This is a valid store for a different fresh owner, not a repaired checksum.
                let donor = Identity::generate().unwrap();
                let donor_path = f.dir.join("donor.auth");
                let donor_store = crate::authorization::Store::open(
                    &donor_path,
                    f.context.network,
                    donor.id(),
                    true,
                    true,
                )
                .unwrap();
                drop(donor_store);
                let bytes = std::fs::read(donor_path).unwrap();
                std::fs::write(&path, &bytes).unwrap();
                Some(bytes)
            } else {
                std::fs::remove_file(&path).unwrap();
                None
            };
            match load(published) {
                Err(Error::Invalid(error)) => {
                    assert_eq!(error, expected, "{publication}/{defect}");
                }
                Err(error) => panic!("unexpected error for {publication}/{defect}: {error:?}"),
                Ok(mut node) => {
                    crate::runtime::handle().block_on(async {
                        node.shutdown_service().await.unwrap();
                        node.shutdown_management().await.unwrap();
                    });
                    drop(node);
                    panic!("existing-only startup accepted {publication}/{defect}");
                }
            }
            if let Some(bytes) = replacement {
                assert_eq!(std::fs::read(&path).unwrap(), bytes);
            } else {
                assert!(!path.exists(), "startup recreated {publication}/{defect}");
            }
            assert_eq!(std::fs::read(f.dir.join("root.state")).unwrap(), root_bytes);
        }
    }
}

#[test]
fn durable_rejoin_reopens_existing_only_and_delivers_authenticated_data() {
    let f = Fixture::new();
    let (peer, bundle) = f.attempt();
    let peer = peer.complete(&bundle, WALL, &f.dir.join("peer")).unwrap();
    let new = Session::begin(f.context.clone()).unwrap();
    // New identities receive no inherited ACL. The administrator explicitly grants this test's
    // two DATA directions as separate governance operations before signing the response.
    let mut store = management::store::Store::open(
        &f.dir.join("root.state"),
        f.context.network,
        f.root.id(),
        f.root.public(),
        1,
        false,
    )
    .unwrap();
    let mut state = store.state().unwrap().clone();
    for (index, subject, destination) in [
        (1, new.identity.id(), peer.owner),
        (2, peer.owner, new.identity.id()),
    ] {
        let action = Action::PutAclRule(mesh_core::management::PutAclRule {
            rule: [index; 16],
            subject,
            resource: mesh_core::management::node_resource(&destination),
            effect: mesh_core::management::Effect::Allow,
            valid_until: WALL + 3600,
        });
        let op = Op::signed(
            &f.root,
            Claims {
                network: f.context.network,
                epoch: 1,
                author_seq: state.next_root_sequence().unwrap(),
                issued: WALL,
                expires: WALL + 60,
                capability_proof: [0; 32],
                parents: vec![],
            },
            action,
        )
        .unwrap();
        state
            .accept(state.prepare(op, &f.root, WALL).unwrap())
            .unwrap();
    }
    store.commit(state).unwrap();
    drop(store);
    let bundle = issue(new.request(), f.ticket(&new), f.config(), &f.root, WALL).unwrap();
    let new_id = new.identity.id();
    let request = *new.request();
    let new_ticket = f.ticket(&new);
    let new = new.complete(&bundle, WALL, &f.dir.join("new")).unwrap();
    // Address grants are separate administrator operations after enrollment, never inherited.
    let mut store = management::store::Store::open(
        &f.dir.join("root.state"),
        f.context.network,
        f.root.id(),
        f.root.public(),
        1,
        false,
    )
    .unwrap();
    let mut state = store.state().unwrap().clone();
    use mesh_core::management::{ClaimKind, PoolKind, ReserveAddress, SetIpPool};
    let mut resources = vec![Action::SetIpPool(SetIpPool {
        pool: [41; 16],
        realm: f.context.realm,
        address: "10.0.0.0".parse().unwrap(),
        prefix_len: 24,
        kind: PoolKind::Member,
        lease_secs: 3600,
    })];
    for (node, last) in [(new.owner, 1), (peer.owner, 2)] {
        resources.push(Action::ReserveAddress(ReserveAddress {
            claim: [last; 32],
            realm: f.context.realm,
            pool: [41; 16],
            node,
            address: std::net::Ipv4Addr::new(10, 0, 0, last).into(),
            kind: ClaimKind::Static,
            generation: 1,
            valid_until: WALL + 3600,
        }));
    }
    for action in resources {
        let op = Op::signed(
            &f.root,
            Claims {
                network: f.context.network,
                epoch: 1,
                author_seq: state.next_root_sequence().unwrap(),
                issued: WALL,
                expires: WALL + 60,
                capability_proof: [0; 32],
                parents: vec![],
            },
            action,
        )
        .unwrap();
        state
            .accept(state.prepare(op, &f.root, WALL).unwrap())
            .unwrap();
    }
    store.commit(state).unwrap();
    drop(store);
    let state = f.state();
    assert!(state.member(&f.context.old_node, WALL).is_none());
    assert!(state.has_member_history(&f.context.old_node));
    assert!(state.member(&new_id, WALL).is_some());
    assert_eq!(state.next_root_sequence().unwrap(), 909);
    assert!(matches!(
        issue(&request, new_ticket, f.config(), &f.root, WALL),
        Err(Error::Invalid("REJOIN_IDENTITY_REUSED"))
    ));
    // Deliver the verified current governance image to the other fixture before startup.
    let mut store = management::store::Store::open(
        &peer.management.state_file,
        f.context.network,
        peer.owner,
        f.root.public(),
        1,
        false,
    )
    .unwrap();
    store.commit(state).unwrap();
    drop(store);
    let mut store = management::store::Store::open(
        &new.management.state_file,
        f.context.network,
        new.owner,
        f.root.public(),
        1,
        false,
    )
    .unwrap();
    store.commit(f.state()).unwrap();
    drop(store);
    let mut a = open(peer);
    let mut b = open(new);
    assert!(
        a.management_state()
            .unwrap()
            .member(&new_id, WALL)
            .is_some()
    );
    assert!(
        b.management_state()
            .unwrap()
            .member(&f.context.old_node, WALL)
            .is_none()
    );
    let own_ticket = a.enrollment.as_ref().unwrap().own.clone();
    b.add_bootstrap(own_ticket, a.addresses().unwrap(), WALL, 0)
        .unwrap();
    for now in (0..=5000).step_by(25) {
        for _ in 0..4 {
            a.poll(WALL + now / 1000, now).unwrap();
            b.poll(WALL + now / 1000, now).unwrap();
        }
    }
    b.connect_mesh(a.id()).unwrap();
    for now in (5025..=10000).step_by(25) {
        for _ in 0..4 {
            a.poll(WALL + now / 1000, now).unwrap();
            b.poll(WALL + now / 1000, now).unwrap();
        }
    }
    let flow = mesh_path::manager::FlowKey {
        source: "10.0.0.1".parse().unwrap(),
        destination: "10.0.0.2".parse().unwrap(),
        source_port: 42,
        destination_port: 80,
        protocol: 17,
    };
    let mut packet = vec![0; 24];
    packet[0] = 0x45;
    packet[2..4].copy_from_slice(&24u16.to_be_bytes());
    packet[8] = 64;
    packet[9] = 17;
    packet[12..16].copy_from_slice(&[10, 0, 0, 1]);
    packet[16..20].copy_from_slice(&[10, 0, 0, 2]);
    b.send_mesh(a.id(), flow, &packet, 64, 10000)
        .unwrap_or_else(|error| {
            panic!(
                "send_mesh failed: {error:?}; session_epoch={:?}; controller={:?}; paths={:?}; path_views={:?}; b_management_pending={:?}; a_management_pending={:?}; a_stats={:?}; b_stats={:?}",
                b.session_epoch(a.id()),
                b.mesh_controller_resources(),
                b.mesh_paths(a.id(), 10000),
                b.mesh_path_views(10000),
                b.management_pending(),
                a.management_pending(),
                a.stats,
                b.stats,
            )
        });
    for now in (10000..=11000).step_by(25) {
        a.poll(WALL + now / 1000, now).unwrap();
        b.poll(WALL + now / 1000, now).unwrap();
    }
    assert_eq!(a.inbox.len(), 1);
    assert_eq!(a.inbox.pop_front().unwrap().packet, packet);
    assert!(a.stats.delivered > 0);
}

#[test]
fn stale_context_mutations_and_expiry_never_create_a_target() {
    let f = Fixture::new();
    let (_, cached) = f.attempt();
    let target = f.dir.join("reject");
    assert!(matches!(
        Session::begin(f.context.clone())
            .unwrap()
            .complete(&cached, WALL, &target),
        Err(Error::Invalid("REJOIN_CONTEXT_MISMATCH"))
    ));
    assert!(!target.exists());
    for offset in [
        6,
        6 + 158,
        6 + 222,
        6 + 262,
        6 + 294,
        6 + PROOF_LEN,
        BUNDLE_PREFIX,
    ] {
        let (session, mut bundle) = f.attempt();
        bundle[offset] ^= 1;
        assert!(session.complete(&bundle, WALL, &target).is_err());
        assert!(!target.exists());
    }
    for expiry in [WALL - 1, WALL + 60] {
        let (session, bundle) = f.attempt();
        assert!(session.complete(&bundle, expiry, &target).is_err());
        assert!(!target.exists());
    }
    let (mut session, bundle) = f.attempt();
    session.started = Instant::now() - SESSION_LIMIT;
    assert!(matches!(
        session.complete(&bundle, WALL, &target),
        Err(Error::Invalid("REJOIN_SESSION_EXPIRED"))
    ));
    assert!(!target.exists());
    let (session, mut bundle) = f.attempt();
    bundle.push(0);
    assert!(session.complete(&bundle, WALL, &target).is_err());
    let (session, _) = f.attempt();
    assert!(
        session
            .complete(&vec![0; MAX_BUNDLE + 1], WALL, &target)
            .is_err()
    );
    assert!(!target.exists());
}

#[test]
fn every_persistence_cutoff_prevents_startup_and_disallows_directory_reuse() {
    let f = Fixture::new();
    let old = f.dir.join("old");
    std::fs::create_dir(&old).unwrap();
    let old_bytes = b"old state left untouched";
    std::fs::write(old.join("sentinel"), old_bytes).unwrap();
    for stage in [
        "journal",
        "managed",
        "authorization",
        "authorization_remember",
        "management",
        "binding",
        "service",
        "ticket",
        "directory_sync",
        "private_write",
        "private_sync",
        "publish",
        "published_sync",
    ] {
        let (session, bundle) = f.attempt();
        let target = f.dir.join(stage);
        let result = session.complete_with(&bundle, WALL, &target, |at, path| {
            if at == stage {
                return Err(Error::Io(std::io::Error::from(
                    std::io::ErrorKind::PermissionDenied,
                )));
            }
            if at == "private_write" {
                assert!(!path.join("identity").exists());
                assert!(
                    crate::journal::Journal::open_existing(
                        &path.join("member.sequence"),
                        f.context.network,
                        node_id(
                            &Ticket::decode(&std::fs::read(path.join("ticket")).unwrap())
                                .unwrap()
                                .claims
                                .subject
                        )
                    )
                    .is_err()
                );
            }
            Ok(())
        });
        if stage == "published_sync" {
            assert!(matches!(
                result,
                Err(Error::Invalid("REJOIN_PUBLISH_UNCERTAIN"))
            ));
            assert!(crate::identity::load(&target.join("identity")).is_ok());
        } else {
            assert!(matches!(result, Err(Error::Io(_))), "{stage}");
            assert!(
                crate::identity::load(&target.join("identity")).is_err(),
                "{stage}"
            );
            assert!(!target.join(".identity.pending").exists());
        }
        let (retry, response) = f.attempt();
        assert!(matches!(
            retry.complete(&response, WALL, &target),
            Err(Error::Invalid("REJOIN_TARGET_EXISTS"))
        ));
    }
    assert_eq!(std::fs::read(old.join("sentinel")).unwrap(), old_bytes);
}

#[test]
fn failed_validation_leaves_governance_unchanged_and_removed_identity_cannot_be_reissued() {
    let f = Fixture::new();
    let before = std::fs::read(f.dir.join("root.state")).unwrap();
    let session = Session::begin(f.context.clone()).unwrap();
    let mut ticket = f.ticket(&session);
    ticket.claims.expires = u64::MAX;
    ticket = Ticket::sign(ticket.claims, &f.root).unwrap();
    assert!(issue(session.request(), ticket, f.config(), &f.root, WALL).is_err());
    assert_eq!(std::fs::read(f.dir.join("root.state")).unwrap(), before);
    let mut request = Request::decode(session.request()).unwrap();
    request.old_node = [9; 32];
    let bad_request = request.encode(&session.identity).unwrap();
    assert!(issue(&bad_request, f.ticket(&session), f.config(), &f.root, WALL).is_err());
    assert_eq!(std::fs::read(f.dir.join("root.state")).unwrap(), before);
    let bundle = issue(
        session.request(),
        f.ticket(&session),
        f.config(),
        &f.root,
        WALL,
    )
    .unwrap();
    let mut store = management::store::Store::open(
        &f.dir.join("root.state"),
        f.context.network,
        f.root.id(),
        f.root.public(),
        1,
        false,
    )
    .unwrap();
    let mut state = store.state().unwrap().clone();
    let op = Op::signed(
        &f.root,
        Claims {
            network: f.context.network,
            epoch: 1,
            author_seq: state.next_root_sequence().unwrap(),
            issued: WALL,
            expires: WALL + 60,
            capability_proof: [0; 32],
            parents: vec![],
        },
        Action::RemoveMember(mesh_core::management::RemoveMember {
            node: session.identity.id(),
        }),
    )
    .unwrap();
    state
        .accept(state.prepare(op, &f.root, WALL).unwrap())
        .unwrap();
    store.commit(state).unwrap();
    drop(store);
    assert!(matches!(
        issue(
            session.request(),
            f.ticket(&session),
            f.config(),
            &f.root,
            WALL
        ),
        Err(Error::Invalid("REJOIN_IDENTITY_REUSED"))
    ));
    drop(bundle);
}

#[test]
fn root_signed_wrong_head_digest_or_membership_is_still_rejected() {
    let f = Fixture::new();
    for field in ["head", "digest", "nonce", "roles", "old_allowed"] {
        let session = Session::begin(f.context.clone()).unwrap();
        let ticket = f.ticket(&session);
        let request = Request::decode(session.request()).unwrap();
        let mut state = f.state();
        let op = Op::signed(
            &f.root,
            Claims {
                network: f.context.network,
                epoch: 1,
                author_seq: state.next_root_sequence().unwrap(),
                issued: WALL,
                expires: WALL + 60,
                capability_proof: [0; 32],
                parents: vec![],
            },
            Action::AddMember(AddMember {
                node: session.identity.id(),
                expires: WALL + 3600,
                relay: field != "roles",
                data: true,
            }),
        )
        .unwrap();
        state
            .accept(state.prepare(op, &f.root, WALL).unwrap())
            .unwrap();
        if field != "old_allowed" {
            let op = Op::signed(
                &f.root,
                Claims {
                    network: f.context.network,
                    epoch: 1,
                    author_seq: state.next_root_sequence().unwrap(),
                    issued: WALL,
                    expires: WALL + 60,
                    capability_proof: [0; 32],
                    parents: vec![],
                },
                Action::RemoveMember(mesh_core::management::RemoveMember {
                    node: f.context.old_node,
                }),
            )
            .unwrap();
            state
                .accept(state.prepare(op, &f.root, WALL).unwrap())
                .unwrap();
        }
        let snapshot = state.compact(&f.root).unwrap();
        let mut proof = Proof {
            request,
            ticket_hash: hash(&ticket.encode().unwrap()),
            snapshot_hash: hash(&snapshot),
            head: state.head(),
            digest: state.digest().unwrap(),
            issued: WALL,
            expires: WALL + 60,
        };
        match field {
            "head" => proof.head.0 += 1,
            "digest" => proof.digest[0] ^= 1,
            "nonce" => proof.request.nonce[0] ^= 1,
            _ => {}
        }
        let bundle = encode_bundle(&proof, &f.root, &ticket, &snapshot).unwrap();
        let target = f.dir.join(field);
        assert!(session.complete(&bundle, WALL, &target).is_err(), "{field}");
        assert!(!target.exists());
    }
}
