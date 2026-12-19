//! Managed Guest policy: the governance ceiling only narrows the service Guest facts.

use super::*;
use crate::RpcFailure;
use crate::management::{
    self, Action, AddMember, Effect as AclEffect, GrantCapability, MANAGE_ACL, Op, OpId,
    OperationClaims as GovernanceClaims, PERMANENT, PrincipalId, PutAclRule, RevokeCapability,
    Scope, SetGuestPolicy, principal_id,
};
use crate::service::channel::{GuestVerifier, VerifiedGuestContext};
use crate::{NodeId, identity::Identity, membership::TicketClaims};
use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::{
    Arc,
    atomic::{AtomicBool, AtomicU64, Ordering},
};

const NET: NetworkId = [0x5a; 6];
const EPOCH: u64 = 1;
const WALL: u64 = 1_700_000_000;
const LONG_LEASE: u32 = 86_400;

fn fixture(name: &str) -> Record {
    let line = include_str!("../../../tests/data/service-objects.txt")
        .lines()
        .find(|line| line.starts_with(&format!("{name} ")))
        .unwrap();
    let hex = line.split_whitespace().nth(2).unwrap();
    let bytes = (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect::<Vec<_>>();
    Record::decode(&bytes).unwrap()
}

fn root() -> Identity {
    Identity::fixture([0x61; 32], [0x62; 32], [0x63; 32])
}

struct Lab {
    members: Members,
    policy: Policy,
    state: State,
    record: Record,
    grant: Grant,
    id: Id,
}

fn lab() -> Lab {
    let member_root = Identity::fixture([0x71; 32], [0x72; 32], [0x73; 32]);
    let owner = Identity::fixture([0x42; 32], [1; 32], [2; 32]);
    let mut members = Members::new(NET, vec![member_root.public()]).unwrap();
    members
        .apply(
            Ticket::sign(
                TicketClaims {
                    network: NET,
                    subject: owner.public(),
                    revision: 7,
                    not_before: WALL - 1,
                    expires: WALL + 3599,
                    relay: true,
                    data: true,
                    revoked: false,
                },
                &member_root,
            )
            .unwrap(),
            WALL,
            0,
        )
        .unwrap();
    let mut policy = Policy::new(NET).unwrap();
    for name in ["epoch", "guest_to_member", "member_to_guest"] {
        policy.accept(fixture(name), &members, WALL, 0).unwrap();
    }
    let mut state = State::new(NET).unwrap();
    let record = fixture("grant");
    let id = record.id().unwrap();
    state.accept(record.clone(), &members, WALL, 0).unwrap();
    let grant = Grant::decode_body(&record.body, NET).unwrap();
    Lab {
        members,
        policy,
        state,
        record,
        grant,
        id,
    }
}

/// Root-sealed governance facts only; every op is verified by `prepare` then `accept`.
struct Governance {
    state: management::State,
    next: u64,
}

impl Governance {
    fn new() -> Self {
        Self {
            state: management::State::new(NET, root().public(), EPOCH).unwrap(),
            next: 0,
        }
    }
    fn seal(&mut self, action: Action) -> OpId {
        self.next += 1;
        let op = Op::signed(
            &root(),
            GovernanceClaims {
                network: NET,
                epoch: EPOCH,
                author_seq: self.next,
                issued: WALL,
                expires: PERMANENT,
                capability_proof: crate::management::OpId::NONE,
                parents: Vec::new(),
            },
            action,
        )
        .unwrap();
        let commit = self.state.prepare(op, &root(), WALL).unwrap();
        let id = commit.op.id().unwrap();
        self.state.accept(commit).unwrap();
        id
    }
    fn member(&mut self, node: NodeId) {
        self.seal(Action::AddMember(AddMember {
            group: None,
            node,
            expires: PERMANENT,
            relay: true,
            data: true,
        }));
    }
    fn allow(&mut self, subject: PrincipalId, scope: Scope, expires: u64) -> OpId {
        self.seal(Action::GrantCapability(GrantCapability {
            subject,
            mask: MANAGE_ACL,
            scope,
            not_before: WALL,
            expires,
        }))
    }
    fn guest(&mut self, resource: [u8; 16], enabled: bool, max_lease_secs: u32) {
        self.seal(Action::SetGuestPolicy(SetGuestPolicy {
            resource: resource.try_into().unwrap(),
            enabled,
            max_lease_secs,
        }));
    }
    fn acl(&mut self, subject: NodeId, resource: [u8; 16], effect: AclEffect) {
        self.seal(Action::PutAclRule(PutAclRule {
            rule: [0x91; 16].try_into().unwrap(),
            subject,
            resource: resource.try_into().unwrap(),
            effect,
            valid_until: PERMANENT,
        }));
    }
}

/// The published read-only boundary an opaque Guest context remembers.
struct Ceiling {
    state: Arc<management::State>,
    ready: Arc<AtomicBool>,
    version: Arc<AtomicU64>,
}

impl Ceiling {
    fn bind(state: &management::State) -> Self {
        Self {
            state: Arc::new(state.clone()),
            ready: Arc::new(AtomicBool::new(true)),
            version: Arc::new(AtomicU64::new(1)),
        }
    }
    fn apply(&self, target: &mut State) {
        target.set_management_limit(self.state.clone(), self.ready.clone(), self.version.clone());
    }
    /// One republication: a new durable head and one new configuration version.
    fn publish(&mut self, governance: &Governance, target: &mut State) {
        self.state = Arc::new(governance.state.clone());
        self.version.fetch_add(1, Ordering::AcqRel);
        self.apply(target);
    }
}

fn authorize(
    lab: &mut Lab,
    governance: &mut Governance,
    cap_expires: u64,
    max_lease_secs: u32,
) -> Ceiling {
    let issuer = principal_id(&lab.record.origin);
    for cap in &lab.grant.capabilities {
        governance.member(cap.member);
        governance.allow(
            issuer,
            Scope::Resource(cap.resource.try_into().unwrap()),
            cap_expires,
        );
        governance.guest(cap.resource, true, max_lease_secs);
    }
    let ceiling = Ceiling::bind(&governance.state);
    ceiling.apply(&mut lab.state);
    ceiling
}

fn capability(lab: &mut Lab, index: usize) -> Result<Capability> {
    lab.state
        .capability(lab.id, index, &lab.members, &mut lab.policy, WALL, 0)
}

fn context(lab: &mut Lab) -> VerifiedGuestContext {
    GuestVerifier::new(&mut lab.state, &lab.members, &mut lab.policy)
        .authorize(lab.id, 0, None, WALL, 0)
        .unwrap()
}

#[test]
fn a_managed_address_context_rejects_an_older_head_under_the_same_root() {
    let mut lab = lab();
    let mut governance = Governance::new();
    let mut ceiling = authorize(&mut lab, &mut governance, PERMANENT, LONG_LEASE);
    let old = governance.state.clone();
    governance.guest(lab.grant.capabilities[0].resource, true, LONG_LEASE);
    ceiling.publish(&governance, &mut lab.state);
    let mut ctx = context(&mut lab);
    let addresses =
        crate::ipam::State::new(NET, ctx.member_id(), [1; 16].try_into().unwrap()).unwrap();
    assert!(matches!(
        ctx.bind_ipam(&addresses, &old, WALL, 0),
        Err(Error::Service(crate::ServiceError::GuestAddressContext))
    ));
    assert!(matches!(
        crate::service::leaf::Mapping::new(&ctx),
        Err(Error::Service(crate::ServiceError::GuestLeafAddressPending))
    ));
}

#[test]
fn unmanaged_guest_keeps_the_unmanaged_service_behaviour() {
    let mut lab = lab();
    assert!(lab.state.management().is_none());
    assert!(capability(&mut lab, 0).is_ok());
}

#[test]
fn a_full_member_without_root_scope_cannot_issue_or_use_guest() {
    let mut lab = lab();
    let empty = Ceiling::bind(&management::State::new(NET, root().public(), EPOCH).unwrap());
    empty.apply(&mut lab.state);
    assert!(matches!(
        capability(&mut lab, 0),
        Err(Error::Rpc(RpcFailure::GuestManagementIssuerNotPermitted))
    ));
    empty.ready.store(false, Ordering::Release);
    assert!(matches!(
        capability(&mut lab, 0),
        Err(Error::Rpc(RpcFailure::GuestManagementUnavailable))
    ));
}

#[test]
fn a_resource_scope_cannot_cover_another_service() {
    let mut lab = lab();
    let mut governance = Governance::new();
    let first = lab.grant.capabilities[0];
    let issuer = principal_id(&lab.record.origin);
    governance.member(first.member);
    governance.allow(
        issuer,
        Scope::Resource(first.resource.try_into().unwrap()),
        PERMANENT,
    );
    governance.guest(first.resource, true, LONG_LEASE);
    let ceiling = Ceiling::bind(&governance.state);
    ceiling.apply(&mut lab.state);
    assert!(capability(&mut lab, 0).is_ok());
    assert!(matches!(
        capability(&mut lab, 1),
        Err(Error::Rpc(RpcFailure::GuestManagementIssuerNotPermitted))
    ));
}

#[test]
fn a_limited_root_authorization_admits_the_guest_without_a_member_role() {
    let mut lab = lab();
    let mut governance = Governance::new();
    authorize(&mut lab, &mut governance, PERMANENT, LONG_LEASE);
    let cap = capability(&mut lab, 0).unwrap();
    assert_eq!(cap, lab.grant.capabilities[0]);
    let guest = node_id(&lab.grant.guest_public);
    assert!(lab.members.ticket(&guest).is_none());
    assert!(lab.members.get(&guest, WALL, 0).is_err());

    let ctx = context(&mut lab);
    let (network, node, principal, resource, expires) = ctx.allocation_lease(WALL, 0).unwrap();
    assert_eq!(network, NET);
    assert_eq!(node, guest);
    assert_eq!(resource, cap.resource);
    let host = lab.members.get(&cap.member, WALL, 0).unwrap();
    assert_eq!(principal, principal_id(&host.subject));
    assert!(expires <= lab.record.claims.expires);
    assert!(
        expires
            <= lab
                .record
                .claims
                .issued
                .saturating_add(u64::from(LONG_LEASE))
    );
}

#[test]
fn ready_version_change_and_root_disable_invalidate_an_old_opaque_context() {
    let mut lab = lab();
    let mut governance = Governance::new();
    let ceiling = authorize(&mut lab, &mut governance, PERMANENT, LONG_LEASE);
    let ctx = context(&mut lab);
    ctx.allocation_lease(WALL, 0).unwrap();

    ceiling.ready.store(false, Ordering::Release);
    assert!(matches!(
        ctx.allocation_lease(WALL, 0),
        Err(Error::Rpc(RpcFailure::GuestManagementUnavailable))
    ));
    ceiling.ready.store(true, Ordering::Release);
    ctx.allocation_lease(WALL, 0).unwrap();

    ceiling.version.fetch_add(1, Ordering::AcqRel);
    assert!(matches!(
        ctx.allocation_lease(WALL, 0),
        Err(Error::Service(
            crate::ServiceError::GuestContextManagementStale
        ))
    ));
    // A new context is minted against the new version, the old one stays dead.
    context(&mut lab).allocation_lease(WALL, 0).unwrap();
    assert!(matches!(
        ctx.allocation_lease(WALL, 0),
        Err(Error::Service(
            crate::ServiceError::GuestContextManagementStale
        ))
    ));
}

#[test]
fn a_disabled_root_state_withdraws_the_ceiling() {
    let mut lab = lab();
    let mut governance = Governance::new();
    let mut ceiling = authorize(&mut lab, &mut governance, PERMANENT, LONG_LEASE);
    assert!(capability(&mut lab, 0).is_ok());
    let mut disabled = (*ceiling.state).clone();
    disabled.disable();
    ceiling.state = Arc::new(disabled);
    ceiling.apply(&mut lab.state);
    assert!(matches!(
        capability(&mut lab, 0),
        Err(Error::Rpc(RpcFailure::GuestManagementUnavailable))
    ));
}

#[test]
fn a_revoked_delegation_or_explicit_guest_deny_withdraws_the_capability() {
    let mut lab = lab();
    let mut governance = Governance::new();
    let mut ceiling = authorize(&mut lab, &mut governance, PERMANENT, LONG_LEASE);
    assert!(capability(&mut lab, 0).is_ok());

    governance.acl(
        node_id(&lab.grant.guest_public),
        lab.grant.capabilities[0].resource,
        AclEffect::Deny,
    );
    ceiling.publish(&governance, &mut lab.state);
    assert!(matches!(
        capability(&mut lab, 0),
        Err(Error::Rpc(RpcFailure::GuestManagementAclDeny))
    ));

    // Revoking the delegation itself withdraws the same capability.
    let mut lab = self::lab();
    let mut governance = Governance::new();
    let issuer = principal_id(&lab.record.origin);
    let mut grants = Vec::new();
    for cap in &lab.grant.capabilities {
        governance.member(cap.member);
        grants.push(governance.allow(
            issuer,
            Scope::Resource(cap.resource.try_into().unwrap()),
            PERMANENT,
        ));
        governance.guest(cap.resource, true, LONG_LEASE);
    }
    let mut ceiling = Ceiling::bind(&governance.state);
    ceiling.apply(&mut lab.state);
    assert!(capability(&mut lab, 0).is_ok());
    governance.seal(Action::RevokeCapability(RevokeCapability {
        grant: grants[0],
    }));
    ceiling.publish(&governance, &mut lab.state);
    assert!(matches!(
        capability(&mut lab, 0),
        Err(Error::Rpc(RpcFailure::GuestManagementIssuerNotPermitted))
    ));
    assert!(capability(&mut lab, 1).is_ok());
}

#[test]
fn an_address_lease_reserves_only_verified_capability_facts() {
    let mut lab = lab();
    // An unmanaged service Guest never mints management lease facts.
    assert!(matches!(
        lab.state
            .allocation_lease(lab.id, 0, &lab.members, &mut lab.policy, WALL, 0),
        Err(Error::Service(crate::ServiceError::GuestManagementRequired))
    ));
    let mut governance = Governance::new();
    authorize(&mut lab, &mut governance, PERMANENT, LONG_LEASE);
    let cap = lab.grant.capabilities[0];
    let host = lab.members.get(&cap.member, WALL, 0).unwrap();
    let allocator = principal_id(&host.subject);
    let host_expires = host.expires;
    let lease = lab
        .state
        .allocation_lease(lab.id, 0, &lab.members, &mut lab.policy, WALL, 0)
        .unwrap();
    assert_eq!(lease.node(), node_id(&lab.grant.guest_public));
    assert_eq!(lease.allocator(), allocator);
    assert_eq!(lease.resource().as_bytes(), &cap.resource);
    assert_eq!(lease.proof(), ipam::guest_proof(NET, lab.id, 0).unwrap());
    assert!(lease.expires() <= lab.record.claims.expires);
    assert!(lease.expires() <= host_expires);
    // Two caps of one Guest never share a reservation.
    let second = lab
        .state
        .allocation_lease(lab.id, 1, &lab.members, &mut lab.policy, WALL, 0)
        .unwrap();
    assert_ne!(second.proof(), lease.proof());
}

#[test]
fn only_a_managed_member_binds_ipam_addresses_and_a_hint_never_does() {
    let mut lab = lab();
    let mut governance = Governance::new();
    authorize(&mut lab, &mut governance, PERMANENT, LONG_LEASE);
    let mut ctx = context(&mut lab);
    let (ipv4, ipv6) = (
        Ipv4Addr::new(10, 7, 0, 7),
        Ipv6Addr::from((0xfd00u128 << 112) | 7),
    );
    assert!(matches!(
        ctx.set_remote_guest_addresses(ipv4, ipv6),
        Err(Error::Service(crate::ServiceError::GuestManagedAddressHint))
    ));
    assert!(ctx.guest_addresses().is_none());
    // No ACTIVE verified pair for this cap yet: binding fails closed instead of guessing.
    let addresses = ipam::State::new(NET, ctx.member_id(), [5; 16].try_into().unwrap()).unwrap();
    assert!(
        ctx.bind_ipam(&addresses, &governance.state, WALL, 0)
            .is_err()
    );
    assert!(ctx.guest_addresses().is_none());

    let mut unmanaged = self::lab();
    let mut ctx = GuestVerifier::new(
        &mut unmanaged.state,
        &unmanaged.members,
        &mut unmanaged.policy,
    )
    .authorize(unmanaged.id, 0, None, WALL, 0)
    .unwrap();
    assert!(matches!(
        ctx.allocation_lease(WALL, 0),
        Err(Error::Service(crate::ServiceError::GuestManagementRequired))
    ));
    ctx.set_remote_guest_addresses(ipv4, ipv6).unwrap();
    assert_eq!(ctx.guest_addresses(), Some((ipv4, ipv6)));
}

#[test]
fn guest_lease_expiry_and_delegation_expiry_never_exceed_their_bounds() {
    // An enabled policy with a shorter maximum lease withdraws the longer Grant record.
    let mut lab = lab();
    let mut governance = Governance::new();
    authorize(&mut lab, &mut governance, PERMANENT, 60);
    assert!(matches!(
        capability(&mut lab, 0),
        Err(Error::Rpc(RpcFailure::GuestManagementLeaseExceeded))
    ));

    // A delegation that ends before the Grant record withdraws it, and its expiry is final.
    let mut lab = self::lab();
    let mut governance = Governance::new();
    authorize(&mut lab, &mut governance, WALL + 60, LONG_LEASE);
    assert!(matches!(
        capability(&mut lab, 0),
        Err(Error::Rpc(RpcFailure::GuestManagementLeaseExceeded))
    ));
    lab.state.tick(WALL + 61, 61_000);
    assert!(matches!(
        capability(&mut lab, 0),
        Err(Error::Rpc(RpcFailure::GuestManagementIssuerNotPermitted))
    ));

    // A disabled GuestPolicy can never be bypassed by the service Grant alone.
    let mut lab = self::lab();
    let mut governance = Governance::new();
    let issuer = principal_id(&lab.record.origin);
    for cap in &lab.grant.capabilities {
        governance.member(cap.member);
        governance.allow(
            issuer,
            Scope::Resource(cap.resource.try_into().unwrap()),
            PERMANENT,
        );
        governance.guest(cap.resource, false, 0);
    }
    Ceiling::bind(&governance.state).apply(&mut lab.state);
    assert!(matches!(
        capability(&mut lab, 0),
        Err(Error::Rpc(RpcFailure::GuestManagementPolicyDisabled))
    ));
}
