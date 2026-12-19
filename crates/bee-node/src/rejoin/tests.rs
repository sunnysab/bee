use crate::{Limits, Node, enrollment};
use bee_core::RpcFailure;
use bee_core::{
    Error, NodeId, Result,
    identity::{Identity, node_id},
    management::{Action, AddMember, Op, OpId, OperationClaims, State},
    membership::{Ticket, TicketClaims},
};
use bee_local_config::management_store as management;
use bee_provision::rejoin::*;
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt},
    path::{Path, PathBuf},
    time::Instant,
};

fn hash(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

const WALL: u64 = 1000;
#[path = "tests/owned_recovery.rs"]
mod owned_recovery;

struct Fixture {
    dir: PathBuf,
    root: Identity,
    context: Context,
    retain: bool,
}
impl Fixture {
    fn new() -> Self {
        Self::with_old_node([3; 32])
    }
    fn with_old_node(old_node: NodeId) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "bee-rejoin-{}-{:x}",
            std::process::id(),
            u64::from_be_bytes(bee_core::random().unwrap())
        ));
        Self::create_at(dir, old_node, WALL, false)
    }
    fn retained_at(dir: PathBuf, old_node: NodeId, wall: u64) -> Self {
        owned_recovery::retained_destination(&dir).unwrap();
        Self::create_at(dir, old_node, wall, true)
    }
    fn create_at(dir: PathBuf, old_node: NodeId, wall: u64, retain: bool) -> Self {
        // Retained construction never installs a removal guard, including during initialization.
        std::fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        let root = Identity::generate().unwrap();
        let context = Context {
            network: [7; 6],
            governance_public: root.public(),
            epoch: 1,
            realm: [1; 16].try_into().unwrap(),
            old_node,
            authorities: vec![root.public()],
        };
        let mut store = management::Store::open(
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
            OperationClaims {
                network: context.network,
                epoch: 1,
                author_seq: 900,
                issued: wall,
                expires: u64::MAX,
                capability_proof: OpId::NONE,
                parents: vec![],
            },
            Action::AddMember(AddMember {
                group: None,
                node: context.old_node,
                expires: u64::MAX,
                relay: true,
                data: true,
            }),
        )
        .unwrap();
        state
            .accept(state.prepare(op, &root, wall).unwrap())
            .unwrap();
        store.commit(state).unwrap();
        Self {
            dir,
            root,
            context,
            retain,
        }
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
                subject: session.public_for_test(),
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
    fn commit(&self, action: Action) -> OpId {
        self.commit_at(action, WALL)
    }
    fn commit_at(&self, action: Action, wall: u64) -> OpId {
        let mut store = management::Store::open(
            &self.dir.join("root.state"),
            self.context.network,
            self.root.id(),
            self.root.public(),
            self.context.epoch,
            false,
        )
        .unwrap();
        let mut state = store.state().unwrap().clone();
        let op = Op::signed(
            &self.root,
            OperationClaims {
                network: self.context.network,
                epoch: self.context.epoch,
                author_seq: state.next_root_sequence().unwrap(),
                issued: wall,
                expires: wall + 60,
                capability_proof: OpId::NONE,
                parents: vec![],
            },
            action,
        )
        .unwrap();
        let id = op.id().unwrap();
        state
            .accept(state.prepare(op, &self.root, wall).unwrap())
            .unwrap();
        store.commit(state).unwrap();
        id
    }
    fn state(&self) -> State {
        management::Store::open(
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
        if !self.retain {
            std::fs::remove_dir_all(&self.dir).unwrap();
        }
    }
}

fn existing_published(f: &Fixture, target: &Path, owner: bee_core::NodeId) -> Published {
    existing_context_published(&f.context, target, owner)
}

fn existing_context_published(context: &Context, target: &Path, owner: NodeId) -> Published {
    Published {
        identity_file: target.join("identity"),
        ticket_file: target.join("ticket"),
        state_dir: target.to_path_buf(),
        network: context.network,
        owner,
        authorities: context.authorities.clone(),
        management: management::Config {
            state_file: target.join("management.state"),
            governance_public: context.governance_public,
            epoch: context.epoch,
            realm: context.realm,
            initialize: false,
        },
    }
}

fn load(p: Published) -> Result<Node> {
    load_at(p, WALL, 0)
}

fn load_at(p: Published, wall: u64, now: u64) -> Result<Node> {
    let mut node = Node::bind_member_policy(
        bee_local_config::identity::load(&p.identity_file)?,
        enrollment::Config {
            ticket: Ticket::decode(&std::fs::read(p.ticket_file)?)?,
            authorities: p.authorities,
            sequence_file: p.state_dir.join("member.sequence"),
            management: p.management,
        },
        &["127.0.0.1:0".parse().unwrap()],
        Limits::default(),
        (wall, now),
        enrollment::Access {
            policy: std::sync::Arc::new(bee_core::policy::DirectPolicy::default()),
            adoption: None,
        },
        enrollment::Startup {
            initialize: false,
            check: None,
        },
    )?;
    if let Err(error) = node.enable_service_plane(&p.state_dir.join("service"), false, wall, now) {
        // Attempt both writer shutdowns before inspecting either outcome.
        let (service_closed, management_closed) = crate::runtime::handle().block_on(async {
            let service_closed = node.shutdown_service().await;
            let management_closed = node.shutdown_management().await;
            (service_closed, management_closed)
        });
        drop(node);
        service_closed.unwrap();
        management_closed.unwrap();
        return Err(error);
    }
    Ok(node)
}

fn open(p: Published) -> Node {
    let node = load(p).unwrap();
    assert!(node.management_state().is_some());
    node
}

fn initialize_old(f: &Fixture, identity: &Identity) -> Published {
    initialize_old_at(f, identity, WALL)
}

fn initialize_old_at(f: &Fixture, identity: &Identity, wall: u64) -> Published {
    use std::{
        fs::{DirBuilder, File, OpenOptions},
        io::Write,
        os::unix::fs::{DirBuilderExt, OpenOptionsExt},
    };

    assert_eq!(identity.id(), f.context.old_node);
    let target = std::fs::canonicalize(&f.dir).unwrap().join("old");
    DirBuilder::new().mode(0o700).create(&target).unwrap();
    assert_eq!(std::fs::canonicalize(&target).unwrap(), target);
    let mut published = existing_published(f, &target, identity.id());
    let ticket = Ticket::sign(
        TicketClaims {
            network: f.context.network,
            subject: identity.public(),
            revision: 1,
            not_before: wall,
            expires: u64::MAX,
            relay: true,
            data: true,
            revoked: false,
        },
        &f.root,
    )
    .unwrap();
    ticket
        .verify(f.context.network, &f.context.authorities, wall)
        .unwrap();

    // First construction at the final canonical path, using the same initializers as persist.
    // The signed governance state comes from the independent current root, not an old backup.
    let _journal = bee_local_config::journal::Journal::open_member(
        &target.join("member.sequence"),
        f.context.network,
        identity.id(),
        true,
        &published.management,
    )
    .unwrap();
    let mut authorization = bee_local_config::authorization::Store::open(
        &target.join("member.sequence.auth"),
        f.context.network,
        identity.id(),
        true,
        true,
    )
    .unwrap();
    authorization
        .remember(ticket.clone(), true, true, false)
        .unwrap();
    published.management.initialize = true;
    management::initialize_rejoin(
        &published.management,
        f.context.network,
        identity.id(),
        f.state(),
    )
    .unwrap();
    bee_local_config::service_store::initialize_rejoin(
        &target.join("service"),
        f.context.network,
        identity.id(),
        &f.context.authorities,
    )
    .unwrap();
    let mut ticket_file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&published.ticket_file)
        .unwrap();
    ticket_file.write_all(&ticket.encode().unwrap()).unwrap();
    ticket_file.sync_all().unwrap();
    let mut key = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&published.identity_file)
        .unwrap();
    identity.write_private(&mut key).unwrap();
    key.sync_all().unwrap();
    File::open(&target).unwrap().sync_all().unwrap();
    File::open(target.parent().unwrap())
        .unwrap()
        .sync_all()
        .unwrap();
    published.management.initialize = false;
    published
}

#[derive(Debug, PartialEq, Eq)]
struct OldEntry {
    digest: [u8; 32],
    device: u64,
    inode: u64,
    modified: (i64, i64),
    changed: (i64, i64),
    mode: u32,
    length: u64,
}
impl OldEntry {
    fn read(path: &Path, bytes: &[u8]) -> Self {
        let metadata = std::fs::symlink_metadata(path).unwrap();
        Self {
            digest: hash(bytes),
            device: metadata.dev(),
            inode: metadata.ino(),
            modified: (metadata.mtime(), metadata.mtime_nsec()),
            changed: (metadata.ctime(), metadata.ctime_nsec()),
            mode: metadata.mode(),
            length: metadata.len(),
        }
    }
}

fn old_fingerprint(directory: &Path) -> BTreeMap<PathBuf, OldEntry> {
    let mut entries = BTreeMap::new();
    let mut files = Vec::new();
    // This fixed layout is deliberately not a recursive or general-purpose backup walker.
    for (relative, expected) in [
        (
            "",
            &[
                "identity",
                "member.sequence",
                "member.sequence.auth",
                "management.state",
                "management.state.ipam",
                "service",
                "ticket",
            ][..],
        ),
        ("service", &["service.sequence", "service.state"][..]),
    ] {
        let path = directory.join(relative);
        let metadata = std::fs::symlink_metadata(&path).unwrap();
        assert!(metadata.is_dir());
        assert_eq!(metadata.mode() & 0o7777, 0o700);
        let names: BTreeSet<_> = std::fs::read_dir(&path)
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect();
        assert_eq!(
            names,
            expected
                .iter()
                .map(|name| std::ffi::OsString::from(*name))
                .collect::<BTreeSet<_>>()
        );
        let mut listing = Vec::new();
        for name in &names {
            listing.extend_from_slice(name.as_encoded_bytes());
            listing.push(0);
        }
        entries.insert(PathBuf::from(relative), OldEntry::read(&path, &listing));
        for name in names {
            // The only subdirectory is fingerprinted by its own fixed listing.
            if relative.is_empty() && name == "service" {
                continue;
            }
            files.push(Path::new(relative).join(name));
        }
    }
    for relative in files {
        let path = directory.join(&relative);
        let metadata = std::fs::symlink_metadata(&path).unwrap();
        assert!(metadata.is_file());
        assert_eq!(metadata.nlink(), 1);
        // SAFETY: geteuid has no arguments and only reads the effective uid.
        assert_eq!(metadata.uid(), unsafe { libc::geteuid() });
        assert_eq!(metadata.mode() & 0o7777, 0o600);
        entries.insert(
            relative,
            OldEntry::read(&path, &std::fs::read(&path).unwrap()),
        );
    }
    entries
}

#[tokio::test]
async fn fresh_rejoin_leaves_a_complete_stale_old_directory_and_inherits_no_resources() {
    use bee_core::{
        management::{
            ALLOCATE_ADDRESSES, Access, AddressClaimKind, DhtMode, Effect, GrantCapability,
            PUBLISH_SERVICES, PoolKind, PutAclRule, ReserveAddress, Scope, SetConnectivityPolicy,
            SetIpPool, principal_id,
        },
        service::registry::{Definition, Delegate, Instance, service_id},
    };

    let old_identity = Identity::generate().unwrap();
    let old_id = old_identity.id();
    let old_principal = principal_id(&old_identity.public());
    let f = Fixture::with_old_node(old_id);
    assert_ne!(f.root.id(), old_id);
    assert_eq!(f.context.governance_public, f.root.public());
    assert_eq!(f.context.authorities, vec![f.root.public()]);
    let namespace = [0x51; 16];
    let service = service_id(f.context.network, &old_identity.public(), &namespace);
    let pool = bee_core::management::PoolId::new([0x52; 16]).unwrap();
    let rule = [0x53; 16].try_into().unwrap();
    let publish_grant = GrantCapability {
        subject: old_principal,
        mask: PUBLISH_SERVICES,
        scope: Scope::Resource(service.try_into().unwrap()),
        not_before: WALL,
        expires: u64::MAX,
    };
    let publish_op = f.commit(Action::GrantCapability(publish_grant.clone()));
    let allocate_grant = GrantCapability {
        subject: old_principal,
        mask: ALLOCATE_ADDRESSES,
        scope: Scope::Resource(pool.resource()),
        not_before: WALL,
        expires: u64::MAX,
    };
    let allocate_op = f.commit(Action::GrantCapability(allocate_grant.clone()));
    f.commit(Action::PutAclRule(PutAclRule {
        rule,
        subject: old_id,
        resource: service.try_into().unwrap(),
        effect: Effect::Allow,
        valid_until: u64::MAX,
    }));
    f.commit(Action::SetIpPool(SetIpPool {
        pool,
        realm: f.context.realm,
        address: "10.42.0.0".parse().unwrap(),
        prefix_len: 24,
        kind: PoolKind::Member,
        lease_secs: 3600,
    }));
    f.commit(Action::ReserveAddress(ReserveAddress {
        claim: bee_core::management::AddressClaimId::new([0x54; 32]).unwrap(),
        realm: f.context.realm,
        pool,
        node: old_id,
        address: "10.42.0.7".parse().unwrap(),
        kind: AddressClaimKind::Static,
        generation: 1,
        valid_until: u64::MAX,
    }));

    let old = initialize_old(&f, &old_identity);
    let old_directory = old.state_dir.clone();
    let definition = Definition {
        service,
        namespace,
        virtual_port: 443,
        delegates: vec![Delegate {
            node: old_id,
            port: 8080,
        }],
    };
    let mut old_node = open(old);
    let loaded_old_id = old_node.id();
    let old_observed = async {
        let definition_id = old_node
            .publish_service_definition(definition.clone(), WALL + 600, WALL, 0)
            .await?;
        let instance_id = old_node
            .publish_service_instance(
                Instance {
                    service,
                    id: [0x55; 16],
                    definition: definition_id,
                    target: old_id,
                    target_port: 8080,
                    weight: 1,
                },
                WALL,
                0,
            )
            .await?;
        let candidates = old_node.service_candidates(service, WALL, 0)?;
        let count = old_node.service_record_count()?;
        let ready = old_node.management_ready();
        let state = old_node.authorized_config()?.clone();
        Ok::<_, Error>((definition_id, instance_id, candidates, count, ready, state))
    }
    .await;
    // Close both writers even if a publication or observation returned an error.
    let service_closed = old_node.shutdown_service().await;
    let management_closed = old_node.shutdown_management().await;
    drop(old_node);
    service_closed.unwrap();
    management_closed.unwrap();
    let (definition_id, instance_id, candidates, count, ready, old_state) = old_observed.unwrap();
    assert_eq!(loaded_old_id, old_id);
    assert!(ready);
    assert!(count > 0);
    assert_eq!(count, 2);
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].definition, definition_id);
    assert_eq!(candidates[0].instance, instance_id);
    assert_eq!(candidates[0].target, old_id);
    assert_eq!(candidates[0].port, 8080);
    assert!(old_state.member(&old_id, WALL).is_some());
    assert_eq!(
        old_state.acl(&old_id, &service.try_into().unwrap(), WALL),
        Access::Allow
    );
    assert_eq!(old_state.claims().len(), 1);
    assert_eq!(old_state.claims()[0].node, old_id);
    drop(old_identity);

    // Freeze the whole owned tree only after explicit writer shutdown. It is never started again.
    // Ordinary Fixture cleanup at the end is not evidence of retained-backup protection.
    assert_eq!(
        &std::fs::read(old_directory.join("member.sequence")).unwrap()[..6],
        b"SEQJ\0\x03"
    );
    let frozen = old_fingerprint(&old_directory);
    let root_path = f.dir.join("root.state");
    let root_metadata = std::fs::symlink_metadata(&root_path).unwrap();
    let old_management = &frozen[Path::new("management.state")];
    assert_ne!(
        (root_metadata.dev(), root_metadata.ino()),
        (old_management.device, old_management.inode)
    );
    let root_before = std::fs::read(&root_path).unwrap();
    assert_eq!(f.state().head(), old_state.head());
    assert_eq!(f.state().digest().unwrap(), old_state.digest().unwrap());

    // Ready at creation plus this later head comparison makes the recorded old head stale.
    // No S0 copy is restored, and no old state is used to establish the independent current root.
    let advance = f.commit(Action::SetConnectivityPolicy(SetConnectivityPolicy {
        node: old_id,
        mapping_allow: false,
        dht_allow: DhtMode::Off,
    }));
    let current = f.state();
    assert!(current.has_op(&advance));
    assert_eq!(current.head().0, old_state.head().0 + 1);
    assert_ne!(current.head().1, old_state.head().1);
    assert_ne!(current.digest().unwrap(), old_state.digest().unwrap());
    assert_ne!(
        hash(&std::fs::read(&root_path).unwrap()),
        hash(&root_before)
    );

    // Only independently supplied context, including the public old NodeID, enters this session.
    let session = Session::begin(f.context.clone()).unwrap();
    let new_id = session.node_id_for_test();
    let new_principal = principal_id(&session.public_for_test());
    assert_ne!(new_id, old_id);
    assert_ne!(new_id, f.root.id());
    let bundle = issue(
        session.request(),
        f.ticket(&session),
        f.config(),
        &f.root,
        WALL,
    )
    .unwrap();
    let proof = Proof::decode(&bundle[6..6 + PROOF_LEN], f.root.public()).unwrap();
    let durable = f.state();
    assert_eq!(durable.head().0, current.head().0 + 2);
    assert_eq!(durable.head(), proof.head);
    assert_eq!(durable.digest().unwrap(), proof.digest);
    let root_issued = std::fs::read(&root_path).unwrap();
    let target = std::fs::canonicalize(&f.dir).unwrap().join("fresh");
    assert!(!target.exists());
    let published = session.complete(&bundle, WALL, &target).unwrap();
    assert_eq!(published.state_dir, target);
    assert_eq!(published.owner, new_id);
    assert!(!published.management.initialize);

    // Use the unchanged existing-only helper, without replacing any governance image.
    let mut new_node = open(published);
    let loaded_new_id = new_node.id();
    let new_observed = async {
        let state = new_node.authorized_config()?.clone();
        let initial_count = new_node.service_record_count()?;
        let publication = new_node
            .publish_service_definition(definition, WALL + 600, WALL, 0)
            .await;
        let count = new_node.service_record_count()?;
        let candidates = new_node.service_candidates(service, WALL, 0)?;
        let addresses = new_node.address_view();
        let own_addresses = [
            new_node.business_ip(new_id, false, WALL),
            new_node.business_ip(new_id, true, WALL),
        ];
        let resources = new_node.service_resources();
        Ok::<_, Error>((
            state,
            initial_count,
            publication,
            count,
            candidates,
            addresses,
            own_addresses,
            resources,
        ))
    }
    .await;
    let service_closed = new_node.shutdown_service().await;
    let management_closed = new_node.shutdown_management().await;
    drop(new_node);
    service_closed.unwrap();
    management_closed.unwrap();
    let (state, initial_count, publication, count, candidates, addresses, own_addresses, resources) =
        new_observed.unwrap();
    assert_eq!(loaded_new_id, new_id);
    assert_eq!(state.head(), proof.head);
    assert_eq!(state.digest().unwrap(), proof.digest);
    assert!(state.member(&old_id, WALL).is_none());
    assert!(state.has_member_history(&old_id));
    assert!(state.member(&new_id, WALL).is_some());
    assert_eq!(state.rules(), current.rules());
    assert_eq!(state.rule(&rule).unwrap().subject, old_id);
    assert_eq!(
        state.acl(&old_id, &service.try_into().unwrap(), WALL),
        Access::Allow
    );
    assert_eq!(
        state.acl(&new_id, &service.try_into().unwrap(), WALL),
        Access::Absent
    );
    for (op, grant) in [(publish_op, publish_grant), (allocate_op, allocate_grant)] {
        assert_eq!(state.capability(&op, WALL), Some(&grant));
        assert!(state.permits(old_principal, grant.mask, grant.scope, WALL));
        assert!(!state.permits(new_principal, grant.mask, grant.scope, WALL));
        assert_eq!(
            state.capability_for(new_principal, grant.mask, grant.scope, WALL),
            None
        );
    }
    assert_eq!(state.pools(), current.pools());
    assert_eq!(state.claims(), current.claims());
    assert!(state.claims().iter().all(|claim| claim.node == old_id));
    assert!(state.claims().iter().all(|claim| claim.node != new_id));
    assert!(addresses.unwrap().entries.is_empty());
    assert!(own_addresses.iter().all(Option::is_none));
    assert_eq!(initial_count, 0);
    assert_eq!(count, 0);
    assert!(matches!(
        publication,
        Err(Error::Rpc(RpcFailure::ManagementServiceUnauthorized))
    ));
    assert!(candidates.is_empty());
    let resources = resources.unwrap();
    assert!(resources.healthy);
    assert!(!resources.unavailable);
    assert!(!resources.pending);
    assert_eq!(
        hash(&std::fs::read(&root_path).unwrap()),
        hash(&root_issued)
    );
    assert_eq!(f.state().head(), proof.head);
    assert_eq!(f.state().digest().unwrap(), proof.digest);
    assert_eq!(old_fingerprint(&old_directory), frozen);
}

#[test]
fn naturally_expired_member_history_prevents_reissuing_the_same_request() {
    let f = Fixture::new();
    let session = Session::begin(f.context.clone()).unwrap();
    let owner = session.node_id_for_test();
    let mut store = management::Store::open(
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
        OperationClaims {
            network: f.context.network,
            epoch: 1,
            author_seq: state.next_root_sequence().unwrap(),
            issued: WALL,
            expires: WALL + 60,
            capability_proof: OpId::NONE,
            parents: vec![],
        },
        Action::AddMember(AddMember {
            group: None,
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
        Err(Error::Rpc(RpcFailure::RejoinIdentityReused))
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

fn publish_with_failed_final_sync(session: Session, bundle: &[u8], target: &Path) {
    assert!(matches!(
        session.complete_with_checkpoint(bundle, WALL, target, |at, _| {
            if at == "published_sync" {
                return Err(Error::Io(std::io::Error::from(
                    std::io::ErrorKind::PermissionDenied,
                )));
            }
            Ok(())
        }),
        Err(Error::OutcomeUnknown {
            operation: bee_core::UncertainOperation::RejoinPublish,
            ..
        })
    ));
}

#[tokio::test]
async fn uncertain_publication_can_reopen_complete_existing_only_state() {
    let f = Fixture::new();
    let (session, bundle) = f.attempt();
    let owner = session.node_id_for_test();
    let proof = Proof::decode(&bundle[6..6 + PROOF_LEN], f.root.public()).unwrap();
    let target = f.dir.join("uncertain");
    let root_bytes = std::fs::read(f.dir.join("root.state")).unwrap();
    publish_with_failed_final_sync(session, &bundle, &target);
    assert_eq!(
        bee_local_config::identity::load(&target.join("identity"))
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
            let owner = session.node_id_for_test();
            let target = f.dir.join("published");
            let published = if publication == "complete" {
                session.complete(&bundle, WALL, &target).unwrap()
            } else {
                publish_with_failed_final_sync(session, &bundle, &target);
                existing_published(&f, &target, owner)
            };
            assert!(!published.management.initialize);
            assert_eq!(
                bee_local_config::identity::load(&published.identity_file)
                    .unwrap()
                    .id(),
                owner
            );
            let root_bytes = std::fs::read(f.dir.join("root.state")).unwrap();
            let (path, expected) = match defect {
                "ipam" => (target.join("management.state.ipam"), "IPAM_STATE_REQUIRED"),
                "service_sequence" => (
                    target.join("service/service.sequence"),
                    "SERVICE_STATE_REQUIRED",
                ),
                "service_state" => (
                    target.join("service/service.state"),
                    "SERVICE_STATE_REQUIRED",
                ),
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
                let donor_store = bee_local_config::authorization::Store::open(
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
                Err(Error::Store(bee_core::StoreError::IpamStateRequired)) if defect == "ipam" => {}
                Err(Error::Store(bee_core::StoreError::AuthorizationStoreContext))
                    if defect == "authorization_owner" => {}
                Err(Error::Invalid(error))
                    if matches!(defect, "service_sequence" | "service_state") =>
                {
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
    let mut store = management::Store::open(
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
        (1, new.node_id_for_test(), peer.owner),
        (2, peer.owner, new.node_id_for_test()),
    ] {
        let action = Action::PutAclRule(bee_core::management::PutAclRule {
            rule: [index; 16].try_into().unwrap(),
            subject,
            resource: bee_core::management::node_resource(&destination),
            effect: bee_core::management::Effect::Allow,
            valid_until: WALL + 3600,
        });
        let op = Op::signed(
            &f.root,
            OperationClaims {
                network: f.context.network,
                epoch: 1,
                author_seq: state.next_root_sequence().unwrap(),
                issued: WALL,
                expires: WALL + 60,
                capability_proof: OpId::NONE,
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
    let new_id = new.node_id_for_test();
    let request = *new.request();
    let new_ticket = f.ticket(&new);
    let new = new.complete(&bundle, WALL, &f.dir.join("new")).unwrap();
    // Address grants are separate administrator operations after enrollment, never inherited.
    let mut store = management::Store::open(
        &f.dir.join("root.state"),
        f.context.network,
        f.root.id(),
        f.root.public(),
        1,
        false,
    )
    .unwrap();
    let mut state = store.state().unwrap().clone();
    use bee_core::management::{AddressClaimKind, PoolKind, ReserveAddress, SetIpPool};
    let mut resources = vec![Action::SetIpPool(SetIpPool {
        pool: [41; 16].try_into().unwrap(),
        realm: f.context.realm,
        address: "10.0.0.0".parse().unwrap(),
        prefix_len: 24,
        kind: PoolKind::Member,
        lease_secs: 3600,
    })];
    for (node, last) in [(new.owner, 1), (peer.owner, 2)] {
        resources.push(Action::ReserveAddress(ReserveAddress {
            claim: bee_core::management::AddressClaimId::new([last; 32]).unwrap(),
            realm: f.context.realm,
            pool: [41; 16].try_into().unwrap(),
            node,
            address: std::net::Ipv4Addr::new(10, 0, 0, last).into(),
            kind: AddressClaimKind::Static,
            generation: 1,
            valid_until: WALL + 3600,
        }));
    }
    for action in resources {
        let op = Op::signed(
            &f.root,
            OperationClaims {
                network: f.context.network,
                epoch: 1,
                author_seq: state.next_root_sequence().unwrap(),
                issued: WALL,
                expires: WALL + 60,
                capability_proof: OpId::NONE,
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
        Err(Error::Rpc(RpcFailure::RejoinIdentityReused))
    ));
    // Deliver the verified current governance image to the other fixture before startup.
    let mut store = management::Store::open(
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
    let mut store = management::Store::open(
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
    fn socket_pending(node: &Node) -> bool {
        !node.transports.tcp_only
            && node.transports.sockets.iter().any(|socket| {
                loop {
                    match socket.peek_from(&mut [0; 1]) {
                        Ok(_) => break true,
                        Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                            break false;
                        }
                        // Peeking clears the ICMP error; data can still be queued behind it.
                        Err(error) if error.kind() == std::io::ErrorKind::ConnectionRefused => {}
                        Err(error) => panic!("rejoin socket peek: {error}"),
                    }
                }
            })
    }

    fn pump(a: &mut Node, b: &mut Node, start: u64, end: u64, started: std::time::Instant) {
        let pump_started = std::time::Instant::now();
        // This is a fixture wall-clock safeguard, not a protocol timing bound.
        let deadline = started + std::time::Duration::from_secs(30);
        let mut ticks = 0usize;
        let mut rounds = 0usize;
        for now in (start..=end).step_by(25) {
            ticks += 1;
            loop {
                rounds += 1;
                let mut worked = false;
                for node in [&mut *a, &mut *b] {
                    let pending = socket_pending(node);
                    let before = (
                        node.stats.udp_sent_frames,
                        node.stats.tcp_sent_frames,
                        node.stats.tcp_received_frames,
                        node.stats.stun_requests,
                    );
                    node.poll(WALL + now / 1000, now).unwrap();
                    worked |= pending
                        || before
                            != (
                                node.stats.udp_sent_frames,
                                node.stats.tcp_sent_frames,
                                node.stats.tcp_received_frames,
                                node.stats.stun_requests,
                            );
                    if node.service_pending() {
                        worked = true;
                        let result = crate::runtime::handle().block_on(async {
                            tokio::time::timeout_at(
                                tokio::time::Instant::from_std(deadline),
                                node.flush_service(),
                            )
                            .await
                        });
                        if let Ok(result) = result {
                            result.unwrap();
                        }
                    }
                    while node.management_pending() && std::time::Instant::now() < deadline {
                        worked = true;
                        std::thread::sleep(std::time::Duration::from_millis(1));
                        node.management_tick(WALL + now / 1000, now).unwrap();
                    }
                    if std::time::Instant::now() >= deadline {
                        break;
                    }
                }
                assert!(
                    std::time::Instant::now() < deadline,
                    "rejoin pump stalled in {start}..={end} at simulated {now}ms after {:?}; \
                     nodes (service_pending, management_pending, socket_pending, stats): {:?}",
                    started.elapsed(),
                    [&*a, &*b].map(|node| (
                        node.service_pending(),
                        node.management_pending(),
                        socket_pending(node),
                        &node.stats,
                    )),
                );
                if !worked
                    && [&*a, &*b].iter().all(|node| {
                        !node.service_pending()
                            && !node.management_pending()
                            && !socket_pending(node)
                    })
                {
                    break;
                }
            }
        }
        let finished = std::time::Instant::now();
        let budget_elapsed = finished.duration_since(started);
        if budget_elapsed > std::time::Duration::from_secs(15) {
            let elapsed = finished.duration_since(pump_started);
            eprintln!(
                "rejoin pump {start}..={end}: elapsed {elapsed:?}, budget elapsed {budget_elapsed:?}, ticks {ticks}, rounds {rounds}, wall limit 30s"
            );
        }
    }

    let started = std::time::Instant::now();
    pump(&mut a, &mut b, 0, 5000, started);
    b.connect_mesh(a.id()).unwrap();
    pump(&mut a, &mut b, 5025, 10000, started);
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
    pump(&mut a, &mut b, 10000, 11000, started);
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
        Err(Error::Rpc(RpcFailure::RejoinContextMismatch))
    ));
    assert!(!target.exists());
    for offset in [
        6,
        6 + REQUEST_PREFIX,
        6 + 196,
        6 + 236,
        6 + 268,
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
    session.force_expired_for_test();
    assert!(matches!(
        session.complete(&bundle, WALL, &target),
        Err(Error::Rpc(RpcFailure::RejoinSessionExpired))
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
        "authorization",
        "authorization_remember",
        "management",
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
        let result = session.complete_with_checkpoint(&bundle, WALL, &target, |at, path| {
            if at == stage {
                return Err(Error::Io(std::io::Error::from(
                    std::io::ErrorKind::PermissionDenied,
                )));
            }
            if at == "private_write" {
                assert!(!path.join("identity").exists());
                assert!(
                    bee_local_config::journal::Journal::open_existing(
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
                Err(Error::OutcomeUnknown {
                    operation: bee_core::UncertainOperation::RejoinPublish,
                    ..
                })
            ));
            assert!(bee_local_config::identity::load(&target.join("identity")).is_ok());
        } else {
            assert!(matches!(result, Err(Error::Io(_))), "{stage}");
            assert!(
                bee_local_config::identity::load(&target.join("identity")).is_err(),
                "{stage}"
            );
            assert!(!target.join(".identity.pending").exists());
        }
        let (retry, response) = f.attempt();
        assert!(matches!(
            retry.complete(&response, WALL, &target),
            Err(Error::Rpc(RpcFailure::RejoinTargetExists))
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
    let bad_request = request.encode(session.identity_for_test()).unwrap();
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
    let mut store = management::Store::open(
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
        OperationClaims {
            network: f.context.network,
            epoch: 1,
            author_seq: state.next_root_sequence().unwrap(),
            issued: WALL,
            expires: WALL + 60,
            capability_proof: OpId::NONE,
            parents: vec![],
        },
        Action::RemoveMember(bee_core::management::RemoveMember {
            node: session.node_id_for_test(),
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
        Err(Error::Rpc(RpcFailure::RejoinIdentityReused))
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
            OperationClaims {
                network: f.context.network,
                epoch: 1,
                author_seq: state.next_root_sequence().unwrap(),
                issued: WALL,
                expires: WALL + 60,
                capability_proof: OpId::NONE,
                parents: vec![],
            },
            Action::AddMember(AddMember {
                group: None,
                node: session.node_id_for_test(),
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
                OperationClaims {
                    network: f.context.network,
                    epoch: 1,
                    author_seq: state.next_root_sequence().unwrap(),
                    issued: WALL,
                    expires: WALL + 60,
                    capability_proof: OpId::NONE,
                    parents: vec![],
                },
                Action::RemoveMember(bee_core::management::RemoveMember {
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
