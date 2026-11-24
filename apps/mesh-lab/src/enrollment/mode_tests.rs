//! Real member restores with fresh, test-owned identity and durable state only.
use super::{Config, LegacyMemberMode};
use crate::{Limits, NetScope, Node, journal::Journal};
use mesh_core::{
    Error, NodeId,
    identity::Identity,
    membership::{Ticket, TicketClaims},
};
use std::{fs, os::unix::fs::DirBuilderExt, path::PathBuf};

const WALL: u64 = 1000;

struct Fixture {
    directory: PathBuf,
    root: Identity,
    ticket: Ticket,
    owner: NodeId,
}

impl Fixture {
    fn new() -> Self {
        let nonce = u64::from_be_bytes(mesh_core::random().unwrap());
        let directory =
            std::env::temp_dir().join(format!("bee-member-mode-{}-{nonce:x}", std::process::id()));
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&directory)
            .unwrap();
        let root = Identity::generate().unwrap();
        let identity = crate::identity::create(&directory.join("identity")).unwrap();
        let owner = identity.id();
        let ticket = Ticket::sign(
            TicketClaims {
                network: [7; 32],
                subject: identity.public(),
                revision: 1,
                not_before: WALL,
                expires: WALL + 3600,
                relay: true,
                data: true,
                revoked: false,
            },
            &root,
        )
        .unwrap();
        Self {
            directory,
            root,
            ticket,
            owner,
        }
    }

    fn sequence(&self) -> PathBuf {
        self.directory.join("sequence")
    }

    fn authorization(&self) -> PathBuf {
        self.directory.join("sequence.auth")
    }

    fn bind(&self, legacy_mode: Option<LegacyMemberMode>) -> mesh_core::Result<Node> {
        Node::bind_member(
            crate::identity::load(&self.directory.join("identity")).unwrap(),
            Config {
                ticket: self.ticket.clone(),
                authorities: vec![self.root.public()],
                sequence_file: self.sequence(),
                legacy_mode,
            },
            &["127.0.0.1:0".parse().unwrap()],
            NetScope::LoopbackLab,
            Limits::default(),
            WALL,
            0,
        )
    }

    fn reject(&self, legacy_mode: Option<LegacyMemberMode>, expected: &'static str) {
        match self.bind(legacy_mode) {
            Err(Error::Invalid(code)) => assert_eq!(code, expected),
            Err(error) => panic!("expected {expected}, got {error}"),
            Ok(_) => panic!("member restore unexpectedly accepted instead of {expected}"),
        }
    }

    fn assert_no_binding(&self) {
        assert_eq!(
            fs::symlink_metadata(self.directory.join("sequence.m8-mode"))
                .unwrap_err()
                .kind(),
            std::io::ErrorKind::NotFound
        );
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.directory).unwrap();
    }
}

#[test]
fn an_unmanaged_v2_member_restarts_without_a_legacy_declaration() {
    let fixture = Fixture::new();
    let mut node = fixture.bind(None).unwrap();
    assert_eq!(node.id(), fixture.owner);
    assert_eq!(
        node.enrollment.as_ref().unwrap().journal.management_mode(),
        Some(false)
    );
    let used = node.next_record_sequence().unwrap();
    drop(node);
    let before = fs::read(fixture.sequence()).unwrap();
    assert_eq!(&before[..4], b"MSQ2");
    assert_eq!(before.len(), 166);
    let mut restored = fixture.bind(None).unwrap();
    assert_eq!(restored.id(), fixture.owner);
    assert!(restored.management_state().is_none());
    assert_eq!(
        restored
            .enrollment
            .as_ref()
            .unwrap()
            .journal
            .management_mode(),
        Some(false)
    );
    assert!(restored.next_record_sequence().unwrap() > used);
    drop(restored);
    let after = fs::read(fixture.sequence()).unwrap();
    assert_eq!(&after[..4], b"MSQ2");
    assert_eq!(after.len(), before.len());
    fixture.assert_no_binding();
}

#[test]
fn an_unknown_legacy_mode_refuses_before_creating_or_updating_authorization() {
    let fixture = Fixture::new();
    drop(Journal::open(&fixture.sequence(), [7; 32], fixture.owner).unwrap());
    let pristine = fs::read(fixture.sequence()).unwrap();
    for (mode, error) in [
        (None, "MEMBER_MODE_REQUIRED"),
        (
            Some(LegacyMemberMode::Managed),
            "MANAGEMENT_BINDING_REQUIRED",
        ),
    ] {
        fixture.reject(mode, error);
        assert_eq!(fs::read(fixture.sequence()).unwrap(), pristine);
        assert_eq!(
            fs::symlink_metadata(fixture.authorization())
                .unwrap_err()
                .kind(),
            std::io::ErrorKind::NotFound
        );
        fixture.assert_no_binding();
    }

    // Explicitly establish a real legacy unmanaged member, then repeat both refusals with its
    // non-pristine journal and existing authorization floors. Neither may be touched on refusal.
    drop(fixture.bind(Some(LegacyMemberMode::Unmanaged)).unwrap());
    let sequence = fs::read(fixture.sequence()).unwrap();
    let authorization = fs::read(fixture.authorization()).unwrap();
    assert_ne!(sequence, pristine);
    for (mode, error) in [
        (None, "MEMBER_MODE_REQUIRED"),
        (
            Some(LegacyMemberMode::Managed),
            "MANAGEMENT_BINDING_REQUIRED",
        ),
    ] {
        fixture.reject(mode, error);
        assert_eq!(fs::read(fixture.sequence()).unwrap(), sequence);
        assert_eq!(fs::read(fixture.authorization()).unwrap(), authorization);
        fixture.assert_no_binding();
    }
}

#[test]
fn an_explicit_legacy_unmanaged_restore_keeps_its_format_and_burns_old_ranges() {
    let fixture = Fixture::new();
    drop(Journal::open(&fixture.sequence(), [7; 32], fixture.owner).unwrap());
    let mut node = fixture.bind(Some(LegacyMemberMode::Unmanaged)).unwrap();
    assert_eq!(
        node.enrollment.as_ref().unwrap().journal.management_mode(),
        None
    );
    let used = node.next_record_sequence().unwrap();
    drop(node);
    let before = fs::read(fixture.sequence()).unwrap();
    assert_eq!(&before[..4], b"MSQ1");
    assert_eq!(before.len(), 164);

    let mut restored = fixture.bind(Some(LegacyMemberMode::Unmanaged)).unwrap();
    assert_eq!(restored.id(), fixture.owner);
    assert!(restored.management_state().is_none());
    assert_eq!(
        restored
            .enrollment
            .as_ref()
            .unwrap()
            .journal
            .management_mode(),
        None
    );
    assert!(restored.next_record_sequence().unwrap() > used);
    drop(restored);
    let after = fs::read(fixture.sequence()).unwrap();
    // Successful restore must persist fresh reservations; it must not convert MSQ1 to MSQ2.
    assert_ne!(after, before);
    assert_eq!(&after[..4], b"MSQ1");
    assert_eq!(after.len(), before.len());
    fixture.assert_no_binding();
}

#[test]
fn a_legacy_managed_declaration_cannot_override_an_unmanaged_v2_member() {
    let fixture = Fixture::new();
    drop(fixture.bind(None).unwrap());
    let sequence = fs::read(fixture.sequence()).unwrap();
    let authorization = fs::read(fixture.authorization()).unwrap();
    fixture.reject(Some(LegacyMemberMode::Managed), "MEMBER_MODE_CONFLICT");
    assert_eq!(fs::read(fixture.sequence()).unwrap(), sequence);
    assert_eq!(fs::read(fixture.authorization()).unwrap(), authorization);
    fixture.assert_no_binding();
    drop(fixture.bind(None).unwrap());
}

#[test]
fn a_failed_live_promotion_blocks_business_even_when_disk_remains_unmanaged() {
    let fixture = Fixture::new();
    let mut node = Node::bind_member(
        crate::identity::load(&fixture.directory.join("identity")).unwrap(),
        Config {
            ticket: fixture.ticket.clone(),
            authorities: vec![fixture.root.public()],
            sequence_file: fixture.sequence(),
            legacy_mode: None,
        },
        &["127.0.0.1:0".parse().unwrap()],
        NetScope::LoopbackLab,
        Limits {
            memory_bytes: Limits::default().memory_bytes + crate::management::MEMORY_BOUND,
            ..Default::default()
        },
        WALL,
        0,
    )
    .unwrap();
    let before = fs::read(fixture.sequence()).unwrap();
    node.enrollment
        .as_mut()
        .unwrap()
        .journal
        .use_read_only_descriptor_for_test(&fixture.sequence());
    let root = Identity::generate().unwrap();
    let config = crate::management::Config {
        state_file: fixture.directory.join("state"),
        governance_public: root.public(),
        epoch: 1,
        realm: [1; 16],
        initialize: true,
    };
    assert!(matches!(
        node.enable_management(config.clone(), None, WALL, 0),
        Err(Error::Io(_))
    ));
    assert!(matches!(
        node.poll(WALL, 0),
        Err(Error::Invalid("MANAGEMENT_VIEW_UNAVAILABLE"))
    ));
    assert!(matches!(
        node.next_record_sequence(),
        Err(Error::Invalid("MANAGEMENT_VIEW_UNAVAILABLE"))
    ));
    assert!(matches!(
        node.enable_management(config, None, WALL, 0),
        Err(Error::Invalid("MANAGEMENT_VIEW_UNAVAILABLE"))
    ));
    assert_eq!(fs::read(fixture.sequence()).unwrap(), before);
    assert!(!fixture.directory.join("state").exists());
    drop(node);
    // No byte was written: the next process legitimately observes an unmanaged journal.
    let node = fixture.bind(None).unwrap();
    assert_eq!(
        node.enrollment.as_ref().unwrap().journal.management_mode(),
        Some(false)
    );
}

#[test]
fn a_legacy_unmanaged_member_cannot_enable_management_without_migration() {
    let fixture = Fixture::new();
    drop(Journal::open(&fixture.sequence(), [7; 32], fixture.owner).unwrap());
    let mut node = Node::bind_member(
        crate::identity::load(&fixture.directory.join("identity")).unwrap(),
        Config {
            ticket: fixture.ticket.clone(),
            authorities: vec![fixture.root.public()],
            sequence_file: fixture.sequence(),
            legacy_mode: Some(LegacyMemberMode::Unmanaged),
        },
        &["127.0.0.1:0".parse().unwrap()],
        NetScope::LoopbackLab,
        Limits {
            memory_bytes: Limits::default().memory_bytes + crate::management::MEMORY_BOUND,
            ..Default::default()
        },
        WALL,
        0,
    )
    .unwrap();
    let before = fs::read(fixture.sequence()).unwrap();
    let root = Identity::generate().unwrap();
    assert!(matches!(
        node.enable_management(
            crate::management::Config {
                state_file: fixture.directory.join("state"),
                governance_public: root.public(),
                epoch: 1,
                realm: [1; 16],
                initialize: true,
            },
            None,
            WALL,
            0
        ),
        Err(Error::Invalid("MEMBER_MODE_MIGRATION_REQUIRED"))
    ));
    assert_eq!(fs::read(fixture.sequence()).unwrap(), before);
    assert!(!fixture.directory.join("state").exists());
    assert!(matches!(
        node.poll(WALL, 0),
        Err(Error::Invalid("MANAGEMENT_VIEW_UNAVAILABLE"))
    ));
}

#[test]
fn an_existing_legacy_managed_binding_restores_but_never_overrides_a_conflicting_declaration() {
    let fixture = Fixture::new();
    let bind = |legacy_mode| {
        Node::bind_member(
            crate::identity::load(&fixture.directory.join("identity")).unwrap(),
            Config {
                ticket: fixture.ticket.clone(),
                authorities: vec![fixture.root.public()],
                sequence_file: fixture.sequence(),
                legacy_mode,
            },
            &["127.0.0.1:0".parse().unwrap()],
            NetScope::LoopbackLab,
            Limits {
                memory_bytes: Limits::default().memory_bytes + crate::management::MEMORY_BOUND,
                ..Default::default()
            },
            WALL,
            0,
        )
    };
    let mut node = bind(None).unwrap();
    let root = Identity::generate().unwrap();
    node.enable_management(
        crate::management::Config {
            state_file: fixture.directory.join("state"),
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
    drop(node);
    // Construct a test-owned legacy fixture with the same already-burned upper bound.
    // This is not a production downgrade/migration path.
    let bytes = fs::read(fixture.sequence()).unwrap();
    let next = [68 + 8, 68 + 49 + 8]
        .map(|offset| u64::from_be_bytes(bytes[offset..offset + 8].try_into().unwrap()))
        .into_iter()
        .max()
        .unwrap();
    fs::remove_file(fixture.sequence()).unwrap();
    let mut journal = Journal::open(&fixture.sequence(), [7; 32], fixture.owner).unwrap();
    let mut remaining = next - 1;
    while remaining > 0 {
        let count = remaining.min(65_536);
        journal.reserve(count).unwrap();
        remaining -= count;
    }
    drop(journal);
    for declaration in [None, Some(LegacyMemberMode::Managed)] {
        let node = bind(declaration).unwrap();
        assert!(node.management_ready());
        assert_eq!(
            node.enrollment.as_ref().unwrap().journal.management_mode(),
            None
        );
        drop(node);
    }
    let before = fs::read(fixture.sequence()).unwrap();
    let auth = fs::read(fixture.authorization()).unwrap();
    assert!(matches!(
        bind(Some(LegacyMemberMode::Unmanaged)),
        Err(Error::Invalid("MEMBER_MODE_CONFLICT"))
    ));
    assert_eq!(fs::read(fixture.sequence()).unwrap(), before);
    assert_eq!(fs::read(fixture.authorization()).unwrap(), auth);
    fs::remove_file(fixture.directory.join("sequence.m8-mode")).unwrap();
    fixture.reject(None, "MEMBER_MODE_REQUIRED");
    fixture.reject(
        Some(LegacyMemberMode::Managed),
        "MANAGEMENT_BINDING_REQUIRED",
    );
    assert_eq!(fs::read(fixture.sequence()).unwrap(), before);
    assert_eq!(fs::read(fixture.authorization()).unwrap(), auth);
}
