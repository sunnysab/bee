//! Guest capability facts, not a session or a FullMember admission path.
//! Positive checks still require the session layer's held-key proof and Guest-local mapping.
use super::{
    Kind, Record,
    grant::{Capability, Consent, Grant, Revocation, guest_service_id},
    policy::{Apply, Decision, Key, State as Policy},
};
use crate::RpcFailure;
use crate::{
    Error, NetworkId, Result,
    identity::node_id,
    ipam,
    management::{self, Access, MANAGE_ACL, Scope, principal_id},
    membership::{Members, Ticket},
};
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
};
pub const MAX_GRANTS: usize = 256;
const MAX_REVOKES: usize = 1024;
const MAX_CONSENTS: usize = 1024;
pub type Id = [u8; 32];

/// Member Authority revision first, then the issuer's durable service sequence.
pub fn credential_version(record: &Record) -> [u64; 2] {
    [record.claims.issuer_revision, record.claims.sequence]
}

/// A version can be replaced by another signed Grant; an identity revocation cannot.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CredentialRevocation {
    Grant,
    Guest,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Snapshot {
    pub record: Record,
    pub ticket: Option<Ticket>,
    pub expired: bool,
}
#[derive(Clone)]
struct Entry {
    fact: Snapshot,
    deadline: u64,
}
/// Read-only management limit, shared by reference so republication is visible immediately.
#[derive(Clone)]
pub(crate) struct Management {
    state: Arc<management::State>,
    ready: Arc<AtomicBool>,
    version: Arc<AtomicU64>,
}
impl Management {
    /// Any pending persist or verified safety failure withdraws the whole limit.
    pub(crate) fn current(&self) -> Result<&management::State> {
        if !self.ready.load(Ordering::Acquire) || self.state.is_unavailable() {
            return Err(Error::Rpc(RpcFailure::GuestManagementUnavailable));
        }
        Ok(self.state.as_ref())
    }
    pub(crate) fn version(&self) -> u64 {
        self.version.load(Ordering::Acquire)
    }
}
#[derive(Clone)]
pub struct State {
    network: NetworkId,
    facts: BTreeMap<Id, Entry>,
    clock: u64,
    wall: u64,
    unavailable: bool,
    management: Option<Management>,
}
impl State {
    pub fn new(network: NetworkId) -> Result<Self> {
        if network == [0; 6] {
            return Err(Error::Invalid("ZERO_NETWORK"));
        }
        Ok(Self {
            network,
            facts: BTreeMap::new(),
            clock: 0,
            wall: 0,
            unavailable: false,
            management: None,
        })
    }
    /// Never serialized: the service store keeps the legacy facts and this stays an in-memory ceiling.
    pub fn set_management_limit(
        &mut self,
        state: Arc<management::State>,
        ready: Arc<AtomicBool>,
        version: Arc<AtomicU64>,
    ) {
        self.management = Some(Management {
            state,
            ready,
            version,
        });
    }
    pub(crate) fn management(&self) -> Option<Management> {
        self.management.clone()
    }
    pub fn snapshot(&self) -> Vec<Snapshot> {
        self.facts.values().map(|e| e.fact.clone()).collect()
    }
    /// Managed ledgers keep the same account across expiry, Grant revocation and reissue.
    /// Only a GuestID revocation makes all versions in its billing lineage permanently unusable.
    pub fn retired_budget_accounts(&self) -> Result<BTreeSet<Id>> {
        if self.management.is_none() {
            return Ok(self.retired_grants());
        }
        let mut retired = BTreeSet::new();
        for entry in self
            .facts
            .values()
            .filter(|entry| entry.fact.record.claims.kind == Kind::GuestGrant)
        {
            let record = &entry.fact.record;
            let grant = Grant::decode_body(&record.body, self.network)?;
            if self.revoked(2, grant.guest_id) {
                retired.insert(grant.lineage(self.network, &record.origin));
            }
        }
        Ok(retired)
    }

    /// Grants whose persisted expiry or revoke rows are irreversible. Admission denials that
    /// depend on current policy, membership or Consent are deliberately not retirement proofs.
    pub fn retired_grants(&self) -> BTreeSet<Id> {
        let mut revoked_grants = BTreeSet::new();
        let mut revoked_guests = BTreeSet::new();
        for e in self
            .facts
            .values()
            .filter(|e| e.fact.record.claims.kind == Kind::Revocation)
        {
            if let Ok(revoke) = Revocation::decode_body(&e.fact.record.body) {
                match revoke.target_kind {
                    1 => {
                        revoked_grants.insert(revoke.target);
                    }
                    2 => {
                        revoked_guests.insert(revoke.target);
                    }
                    _ => {}
                }
            }
        }
        for (id, e) in self
            .facts
            .iter()
            .filter(|(_, e)| e.fact.record.claims.kind == Kind::GuestGrant)
        {
            if e.fact.expired
                || (!revoked_guests.is_empty()
                    && Grant::decode_body(&e.fact.record.body, self.network)
                        .is_ok_and(|g| revoked_guests.contains(&g.guest_id)))
            {
                revoked_grants.insert(*id);
            }
        }
        revoked_grants
    }

    pub fn unavailable(&self) -> bool {
        self.unavailable
    }
    pub fn tick(&mut self, wall: u64, now: u64) {
        self.wall = self.wall.max(wall);
        self.clock = self.clock.max(now);
        for e in self.facts.values_mut() {
            if self.wall >= e.fact.record.claims.expires || self.clock >= e.deadline {
                e.fact.expired = true;
            }
        }
    }
    fn current(r: &Record, m: &Members, wall: u64, now: u64) -> bool {
        m.get(&node_id(&r.origin), wall, now).is_ok_and(|c| {
            c.network == r.claims.network
                && c.subject == r.origin
                && c.revision == r.claims.issuer_revision
                && r.claims.issued >= c.not_before
                && r.claims.issued < c.expires
        })
    }
    fn revoked(&self, kind: u8, target: Id) -> bool {
        self.facts
            .values()
            .filter(|e| e.fact.record.claims.kind == Kind::Revocation)
            .any(|e| {
                Revocation::decode_body(&e.fact.record.body)
                    .is_ok_and(|r| r.target_kind == kind && r.target == target)
            })
    }
    pub fn exposure_retired(&self, id: [u8; 16]) -> bool {
        let mut target = [0; 32];
        target[..16].copy_from_slice(&id);
        self.unavailable || self.revoked(3, target)
    }
    fn grant(&self, id: Id) -> Result<(&Entry, Grant)> {
        let e = self
            .facts
            .get(&id)
            .ok_or(Error::Rpc(RpcFailure::GrantUnknown))?;
        if e.fact.record.claims.kind != Kind::GuestGrant {
            return Err(Error::Rpc(RpcFailure::NotGuestGrant));
        }
        Ok((e, Grant::decode_body(&e.fact.record.body, self.network)?))
    }
    pub(super) fn channel_descriptor(&self, id: Id) -> Result<(Record, Grant, u64)> {
        let (entry, grant) = self.grant(id)?;
        Ok((entry.fact.record.clone(), grant, entry.deadline))
    }

    /// Reads a signed Grant without changing expiry, policy, or admission state.
    pub fn grant_record(&self, id: Id) -> Result<(&Record, Grant)> {
        let (entry, grant) = self.grant(id)?;
        Ok((&entry.fact.record, grant))
    }

    /// Verifies lookup scope before finding the most recent compatible credential or tombstone.
    pub fn credential_head(
        &self,
        id: Id,
        index: usize,
        public: [u8; 32],
        member: Id,
    ) -> Result<(Id, Option<CredentialRevocation>)> {
        if self.unavailable {
            return Err(Error::Rpc(RpcFailure::GuestStateUnavailable));
        }
        let (anchor, grant) = self
            .grant(id)
            .map_err(|_| Error::Service(crate::ServiceError::GuestCredentialScope))?;
        if grant.guest_public != public
            || grant
                .capabilities
                .get(index)
                .is_none_or(|cap| cap.member != member)
        {
            return Err(Error::Service(crate::ServiceError::GuestCredentialScope));
        }
        self.lineage_head(id, &anchor.fact.record, &grant)
    }

    fn lineage_head(
        &self,
        id: Id,
        anchor: &Record,
        grant: &Grant,
    ) -> Result<(Id, Option<CredentialRevocation>)> {
        let key = grant.lineage(self.network, &anchor.origin);
        let mut found = (id, credential_version(anchor));
        let mut conflict = false;
        for result in self.lineage_records(key, &grant.guest_public) {
            let (other, record) = result?;
            let version = credential_version(record);
            if version > found.1 {
                found = (other, version);
                conflict = false;
            } else if version == found.1 && other != found.0 {
                conflict = true;
            }
        }
        let guest_revoked = self.revoked(2, grant.guest_id);
        if conflict && !guest_revoked {
            return Err(Error::Rpc(RpcFailure::GuestGrantConflict));
        }
        let revoked = if guest_revoked {
            Some(CredentialRevocation::Guest)
        } else if self.revoked(1, found.0) {
            Some(CredentialRevocation::Grant)
        } else {
            None
        };
        Ok((found.0, revoked))
    }

    /// Gives the stable billing ID and legacy Grant IDs for a managed lineage.
    pub fn billing_scope(&self, id: Id) -> Result<(Id, Vec<Id>)> {
        let (entry, grant) = self.grant(id)?;
        if self.management.is_none() {
            return Ok((id, Vec::new()));
        }
        let key = grant.lineage(self.network, &entry.fact.record.origin);
        let versions = self
            .lineage_records(key, &grant.guest_public)
            .map(|record| record.map(|(id, _)| id))
            .collect::<Result<Vec<_>>>()?;
        Ok((key, versions))
    }

    fn lineage_records<'a>(
        &'a self,
        key: Id,
        guest: &'a [u8; 32],
    ) -> impl Iterator<Item = Result<(Id, &'a Record)>> + 'a {
        self.facts.iter().filter_map(move |(&id, entry)| {
            let record = &entry.fact.record;
            if record.claims.kind != Kind::GuestGrant || !record.body.starts_with(guest) {
                return None;
            }
            match Grant::decode_body(&record.body, self.network) {
                Ok(grant) if grant.lineage(self.network, &record.origin) == key => {
                    Some(Ok((id, record)))
                }
                Ok(_) => None,
                Err(error) => Some(Err(error)),
            }
        })
    }
    pub(super) fn channel_consent_record(&self, consent: &Consent) -> Result<(Record, u64)> {
        self.facts
            .values()
            .find(|entry| {
                entry.fact.record.claims.kind == Kind::GuestConsent
                    && !entry.fact.expired
                    && Consent::decode_body(&entry.fact.record.body)
                        .is_ok_and(|body| body == *consent)
            })
            .map(|entry| (entry.fact.record.clone(), entry.deadline))
            .ok_or(Error::Service(
                crate::ServiceError::GuestLocalConsentRequired,
            ))
    }

    fn member_base(
        &self,
        id: Id,
        e: &Entry,
        g: &Grant,
        m: &Members,
        (wall, now): (u64, u64),
    ) -> Result<()> {
        if self.unavailable {
            return Err(Error::Rpc(RpcFailure::GuestStateUnavailable));
        }
        if e.fact.expired || now >= e.deadline || e.fact.record.check_time(wall).is_err() {
            return Err(Error::Rpc(RpcFailure::GrantExpired));
        }
        if !Self::current(&e.fact.record, m, wall, now) {
            return Err(Error::Rpc(RpcFailure::GrantIssuerNotCurrent));
        }
        if m.has_history(&node_id(&g.guest_public)) {
            return Err(Error::Rpc(RpcFailure::GuestKeyHasMemberHistory));
        }
        if self.revoked(1, id) || self.revoked(2, g.guest_id) {
            return Err(Error::Rpc(RpcFailure::GrantRevoked));
        }
        Ok(())
    }
    /// Admits signed facts only. A stored Grant does not prove the guest holds its private key.
    pub fn accept(&mut self, r: Record, m: &Members, wall: u64, now: u64) -> Result<Apply> {
        self.accept_if(r, m, wall, now, || Ok(()))
    }

    /// Account for one signature check immediately before the cryptographic work.
    pub fn accept_if(
        &mut self,
        r: Record,
        m: &Members,
        wall: u64,
        now: u64,
        before_verify: impl FnOnce() -> Result<()>,
    ) -> Result<Apply> {
        self.tick(wall, now);
        r.verify_signature_if(self.network, before_verify)?;
        r.check_time(self.wall)?;
        let ticket = if r.claims.kind == Kind::GuestConsent {
            None
        } else {
            if !Self::current(&r, m, self.wall, self.clock) {
                return Err(Error::Service(
                    crate::ServiceError::GuestIssuerNotCurrentMember,
                ));
            }
            Some(
                m.ticket(&node_id(&r.origin))
                    .ok_or(Error::Service(
                        crate::ServiceError::GuestMemberProofRequired,
                    ))?
                    .clone(),
            )
        };
        match r.claims.kind {
            Kind::GuestGrant => {
                let g = Grant::decode_body(&r.body, self.network)?;
                if m.has_history(&node_id(&g.guest_public)) {
                    return Err(Error::Rpc(RpcFailure::GuestKeyHasMemberHistory));
                }
            }
            Kind::Revocation => {
                let revoke = Revocation::decode_body(&r.body)?;
                if !matches!(revoke.target_kind, 1..=3) {
                    return Err(Error::Invalid("NOT_GUEST_REVOCATION"));
                }
            }
            Kind::GuestConsent => {
                let c = Consent::decode_body(&r.body)?;
                let (e, g) = self.grant(c.grant)?;
                self.member_base(c.grant, e, &g, m, (self.wall, self.clock))?;
                Self::consent_scope(&r, &c, e, &g, self.network)?;
            }
            _ => return Err(Error::Invalid("NOT_GUEST_OBJECT")),
        }
        self.insert(Snapshot {
            record: r,
            ticket,
            expired: false,
        })
    }
    fn consent_scope(
        r: &Record,
        c: &Consent,
        grant: &Entry,
        g: &Grant,
        network: NetworkId,
    ) -> Result<()> {
        if r.origin != g.guest_public
            || r.claims.expires > grant.fact.record.claims.expires
            || r.claims.not_before < grant.fact.record.claims.not_before
        {
            return Err(Error::Service(crate::ServiceError::ConsentBindingMismatch));
        }
        let resource = guest_service_id(network, &g.guest_id, &c.local_service);
        if !g.capabilities.iter().any(|cap| {
            cap.direction == 3
                && cap.resource == resource
                && cap.member == c.member
                && cap.port == c.port
        }) {
            return Err(Error::Service(crate::ServiceError::ConsentScopeMismatch));
        }
        Ok(())
    }
    fn same_consent(left: &Consent, right: &Consent) -> bool {
        left.grant == right.grant
            && left.local_service == right.local_service
            && left.member == right.member
    }
    fn insert(&mut self, mut fact: Snapshot) -> Result<Apply> {
        if self.unavailable {
            return Err(Error::Rpc(RpcFailure::GuestStateUnavailable));
        }
        let id = fact.record.id()?;
        if self.facts.contains_key(&id) {
            return Ok(Apply::Duplicate);
        }
        let kind = fact.record.claims.kind;
        let mut replaced = None;
        if kind == Kind::GuestConsent {
            let c = Consent::decode_body(&fact.record.body)?;
            for (old_id, entry) in self
                .facts
                .iter()
                .filter(|(_, e)| e.fact.record.claims.kind == kind)
            {
                let old = Consent::decode_body(&entry.fact.record.body)?;
                if Self::same_consent(&c, &old) {
                    if c.revision <= old.revision {
                        return Err(Error::Service(
                            crate::ServiceError::ConsentRevisionConflictOrStale,
                        ));
                    }
                    if fact.record.claims.sequence <= entry.fact.record.claims.sequence {
                        return Err(Error::Service(
                            crate::ServiceError::ConsentSequenceRegression,
                        ));
                    }
                    replaced = Some(*old_id);
                    break;
                }
            }
        }
        let count = self
            .facts
            .values()
            .filter(|e| e.fact.record.claims.kind == kind)
            .count();
        let cap = match kind {
            Kind::GuestGrant => MAX_GRANTS,
            Kind::Revocation => MAX_REVOKES,
            Kind::GuestConsent => MAX_CONSENTS,
            _ => return Err(Error::Invalid("NOT_GUEST_OBJECT")),
        };
        if replaced.is_none() && count >= cap {
            // Each fact class owns its capacity; positive pressure cannot consume
            // revocation slots or withdraw existing unrelated authorization.
            return Ok(Apply::CapacityDenied);
        }
        let deadline = self.clock.saturating_add(
            fact.record
                .claims
                .expires
                .saturating_sub(self.wall)
                .saturating_mul(1000),
        );
        fact.expired |= self.wall >= fact.record.claims.expires || self.clock >= deadline;
        if let Some(old) = replaced {
            self.facts.remove(&old);
        }
        self.facts.insert(id, Entry { fact, deadline });
        Ok(Apply::Inserted)
    }
    /// ACL/capability check only; caller must bind its verified peer and actual TCP tuple to the result.
    pub fn capability(
        &mut self,
        id: Id,
        index: usize,
        m: &Members,
        p: &mut Policy,
        wall: u64,
        now: u64,
    ) -> Result<Capability> {
        self.tick(wall, now);
        let (wall, now) = (self.wall, self.clock);
        self.capability_at(id, index, m, (wall, now), |key| {
            p.authorize(key, m, wall, now)
        })
    }

    /// Evaluates the same capability against supplied clocks without advancing either store.
    pub fn capability_read(
        &self,
        id: Id,
        index: usize,
        m: &Members,
        p: &Policy,
        wall: u64,
        now: u64,
    ) -> Result<Capability> {
        let clocks = (wall.max(self.wall), now.max(self.clock));
        self.capability_at(id, index, m, clocks, |key| {
            p.authorize_at(key, m, clocks.0, clocks.1)
        })
    }

    fn capability_at(
        &self,
        id: Id,
        index: usize,
        m: &Members,
        clocks: (u64, u64),
        mut authorize: impl FnMut(Key) -> Decision,
    ) -> Result<Capability> {
        let (e, g) = self.grant(id)?;
        self.member_base(id, e, &g, m, clocks)?;
        let epoch = authorize(Key::guest_epoch());
        if epoch != Decision::Allow(g.guest_epoch) {
            return Err(Error::Rpc(RpcFailure::GuestEpochNotCurrent));
        }
        let lineage = self
            .management
            .as_ref()
            .map(|_| g.lineage(self.network, &e.fact.record.origin));
        let mut live = 0;
        for (other_id, entry) in self
            .facts
            .iter()
            .filter(|(_, e)| e.fact.record.claims.kind == Kind::GuestGrant)
        {
            if !entry.fact.record.body.starts_with(&g.guest_public) {
                continue;
            }
            let other = Grant::decode_body(&entry.fact.record.body, self.network)?;
            if *other_id != id
                && lineage.is_some_and(|lineage| {
                    other.lineage(self.network, &entry.fact.record.origin) == lineage
                })
            {
                if credential_version(&entry.fact.record) >= credential_version(&e.fact.record) {
                    return Err(Error::Rpc(RpcFailure::GuestGrantSuperseded));
                }
                continue;
            }
            if other.guest_id == g.guest_id
                && self
                    .member_base(*other_id, entry, &other, m, clocks)
                    .is_ok()
                && epoch == Decision::Allow(other.guest_epoch)
            {
                if lineage.is_some() && *other_id != id {
                    let (head, revoked) =
                        self.lineage_head(*other_id, &entry.fact.record, &other)?;
                    if revoked.is_some() || head != *other_id {
                        continue;
                    }
                }
                live += 1;
            }
        }
        if live != 1 {
            return Err(Error::Rpc(RpcFailure::GuestGrantConflict));
        }
        let cap = *g
            .capabilities
            .get(index)
            .ok_or(Error::Invalid("BAD_CAP_INDEX"))?;
        if !m.get(&cap.member, clocks.0, clocks.1).is_ok_and(|c| c.data) {
            return Err(Error::Rpc(RpcFailure::GuestCapMemberNotData));
        }
        let key = Key {
            resource_kind: cap.resource_kind,
            resource: cap.resource,
            subject_kind: if cap.direction == 2 { 2 } else { 1 },
            subject: if cap.direction == 2 {
                g.guest_id
            } else {
                cap.member
            },
            action: cap.action,
            direction: cap.direction,
        };
        if authorize(key) != Decision::Allow(cap.policy_head) {
            return Err(Error::Rpc(RpcFailure::GuestCapPolicyNotCurrent));
        }
        self.managed(&e.fact.record, &g, &cap, clocks.0)?;
        Ok(cap)
    }
    /// Mints the address-only management lease facts for one capability that already passed every service
    /// and management check. This reserves an address: it is not a PoP, a session or service access,
    /// so it never needs a local-service Consent. That Consent stays a later admission step.
    pub fn allocation_lease(
        &mut self,
        id: Id,
        index: usize,
        m: &Members,
        p: &mut Policy,
        wall: u64,
        now: u64,
    ) -> Result<ipam::GuestLease> {
        self.management
            .as_ref()
            .ok_or(Error::Service(crate::ServiceError::GuestManagementRequired))?
            .current()?;
        let cap = self.capability(id, index, m, p, wall, now)?;
        let (record, descriptor, _) = self.channel_descriptor(id)?;
        let member = m.get(&cap.member, self.wall, self.clock)?;
        let issuer = m.get(&node_id(&record.origin), self.wall, self.clock)?;
        let mut expires = record
            .claims
            .expires
            .min(member.expires)
            .min(issuer.expires);
        for head in [descriptor.guest_epoch, cap.policy_head] {
            let policy = p.channel_record(head).ok_or(Error::Service(
                crate::ServiceError::GuestPolicyRecordMissing,
            ))?;
            expires = expires.min(policy.claims.expires);
        }
        ipam::GuestLease::from_verified(
            self.network,
            node_id(&descriptor.guest_public),
            principal_id(&member.subject),
            cap.resource.try_into()?,
            (expires, record.claims.expires),
            ipam::guest_proof(self.network, id, index)?,
        )
    }
    /// Management only narrows the service facts: an enabled GuestPolicy, the issuer's delegated
    /// MANAGE_ACL on this exact resource, a data-eligible allocator member and no explicit
    /// Guest deny. Root GuestPolicy already authorizes the Guest class, so the Guest never
    /// needs a FullMember or administrative role of its own.
    fn managed(&self, record: &Record, grant: &Grant, cap: &Capability, wall: u64) -> Result<()> {
        let Some(limit) = &self.management else {
            return Ok(());
        };
        let state = limit.current()?;
        let resource = cap.resource.try_into()?;
        let scope = Scope::Resource(resource);
        let issuer = principal_id(&record.origin);
        if !state.permits(issuer, MANAGE_ACL, scope, wall) {
            return Err(Error::Rpc(RpcFailure::GuestManagementIssuerNotPermitted));
        }
        let expiry = state
            .permission_expiry(issuer, MANAGE_ACL, scope, wall)
            .ok_or(Error::Rpc(RpcFailure::GuestManagementIssuerNotPermitted))?;
        let policy = state
            .guest_policy(&resource)
            .filter(|policy| policy.enabled)
            .ok_or(Error::Rpc(RpcFailure::GuestManagementPolicyDisabled))?;
        let ceiling = record
            .claims
            .issued
            .saturating_add(u64::from(policy.max_lease_secs));
        if record.claims.expires > expiry || record.claims.expires > ceiling {
            return Err(Error::Rpc(RpcFailure::GuestManagementLeaseExceeded));
        }
        if !state
            .member(&cap.member, wall)
            .is_some_and(|member| member.data)
        {
            return Err(Error::Rpc(RpcFailure::GuestManagementMemberNotData));
        }
        if state.acl(&node_id(&grant.guest_public), &resource, wall) == Access::Deny {
            return Err(Error::Rpc(RpcFailure::GuestManagementAclDeny));
        }
        Ok(())
    }
    /// Also requires a genuine Guest-signed consent. Local mapping and transport PoP remain mandatory.
    pub fn consent(
        &mut self,
        (id, index): (Id, usize),
        local: [u8; 16],
        m: &Members,
        p: &mut Policy,
        wall: u64,
        now: u64,
    ) -> Result<Consent> {
        let cap = self.capability(id, index, m, p, wall, now)?;
        if cap.direction != 3 {
            return Err(Error::Invalid("CONSENT_DIRECTION"));
        }
        let grant = self.grant(id)?.1;
        if guest_service_id(self.network, &grant.guest_id, &local) != cap.resource {
            return Err(Error::Service(crate::ServiceError::ConsentScopeMismatch));
        }

        for e in self
            .facts
            .values()
            .filter(|e| e.fact.record.claims.kind == Kind::GuestConsent && !e.fact.expired)
        {
            let c = Consent::decode_body(&e.fact.record.body)?;
            if c.grant == id
                && c.local_service == local
                && c.member == cap.member
                && c.port == cap.port
                && e.fact.record.check_time(self.wall).is_ok()
            {
                return Ok(c);
            }
        }
        Err(Error::Service(
            crate::ServiceError::GuestLocalConsentRequired,
        ))
    }
    /// Trusted local snapshots only; rebuilds denial floors, not active guest sessions.
    pub fn restore(
        network: NetworkId,
        rows: Vec<Snapshot>,
        unavailable: bool,
        m: &Members,
        wall: u64,
        now: u64,
    ) -> Result<Self> {
        let mut s = Self::new(network)?;
        s.tick(wall, now);
        for pass in [false, true] {
            for row in rows
                .iter()
                .filter(|r| (r.record.claims.kind == Kind::GuestConsent) == pass)
            {
                let r = &row.record;
                r.verify_signature(network)?;
                if pass {
                    if row.ticket.is_some() {
                        return Err(Error::Service(crate::ServiceError::ConsentHasMemberTicket));
                    }
                    let c = Consent::decode_body(&r.body)?;
                    let (e, g) = s.grant(c.grant)?;
                    Self::consent_scope(r, &c, e, &g, network)?;
                } else {
                    let ticket = row.ticket.as_ref().ok_or(Error::Service(
                        crate::ServiceError::GuestMemberProofRequired,
                    ))?;
                    m.verify_historical_ticket(ticket, r.claims.issued)?;
                    if ticket.claims.network != network
                        || ticket.claims.subject != r.origin
                        || ticket.claims.revision != r.claims.issuer_revision
                        || ticket.claims.revoked
                    {
                        return Err(Error::Invalid("BAD_GUEST_MEMBER_PROOF"));
                    }
                    match r.claims.kind {
                        Kind::GuestGrant => {
                            Grant::decode_body(&r.body, network)?;
                        }
                        Kind::Revocation => {
                            let v = Revocation::decode_body(&r.body)?;
                            if !matches!(v.target_kind, 1..=3) {
                                return Err(Error::Invalid("NOT_GUEST_REVOCATION"));
                            }
                        }
                        _ => return Err(Error::Invalid("NOT_GUEST_OBJECT")),
                    }
                }
                if matches!(
                    s.insert(row.clone())?,
                    Apply::Duplicate | Apply::CapacityDenied
                ) {
                    return Err(Error::Invalid("BAD_GUEST_RESTORE"));
                }
            }
        }
        s.unavailable = unavailable;
        Ok(s)
    }
}

#[cfg(test)]
mod management_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        identity::Identity,
        membership::TicketClaims,
        service::{
            RecordClaims,
            policy::{Effect, Event},
        },
    };
    const NET: NetworkId = [0x5a; 6];
    const WALL: u64 = 1_700_000_000;
    fn fixture(name: &str) -> Record {
        let line = include_str!("../../tests/data/service-objects.txt")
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
    fn lab() -> (Identity, Identity, Members, Policy, State, Id) {
        let root = Identity::generate().unwrap();
        let owner = Identity::fixture([0x42; 32], [1; 32], [2; 32]);
        let guest = Identity::fixture([0x43; 32], [3; 32], [4; 32]);
        let mut m = Members::new(NET, vec![root.public()]).unwrap();
        m.apply(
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
                &root,
            )
            .unwrap(),
            WALL,
            0,
        )
        .unwrap();
        let mut p = Policy::new(NET).unwrap();
        for name in ["epoch", "guest_to_member", "member_to_guest"] {
            p.accept(fixture(name), &m, WALL, 0).unwrap();
        }
        let mut s = State::new(NET).unwrap();
        let grant = fixture("grant");
        let id = grant.id().unwrap();
        s.accept(grant, &m, WALL, 0).unwrap();
        (owner, guest, m, p, s, id)
    }
    fn revoke(owner: &Identity, seq: u64, kind: u8, id: Id) -> Record {
        Record::signed(
            owner,
            RecordClaims {
                kind: Kind::Revocation,
                network: NET,
                issuer_revision: 7,
                sequence: seq,
                issued: WALL,
                not_before: WALL,
                expires: u64::MAX,
            },
            Revocation {
                target_kind: kind,
                target: id,
            }
            .encode_body()
            .unwrap(),
        )
        .unwrap()
    }
    #[test]
    fn both_directions_require_independent_policy_and_guest_signature() {
        let (owner, guest, m, mut p, mut s, id) = lab();
        assert!(s.capability(id, 0, &m, &mut p, WALL, 0).is_ok());
        assert!(s.consent((id, 1), [0x21; 16], &m, &mut p, WALL, 0).is_err());
        let consent = fixture("consent");
        let bad = Record::signed(&owner, consent.claims.clone(), consent.body.clone()).unwrap();
        assert!(s.accept(bad, &m, WALL, 0).is_err());
        s.accept(consent, &m, WALL, 0).unwrap();
        assert!(s.consent((id, 1), [0x21; 16], &m, &mut p, WALL, 0).is_ok());
        let old = fixture("guest_to_member");
        let mut event = Event::decode_body(&old.body).unwrap();
        event.effect = Effect::Revoke;
        event.parents = vec![old.id().unwrap()];
        let r = Record::signed(
            &owner,
            RecordClaims {
                sequence: 30,
                ..old.claims
            },
            event.encode_body().unwrap(),
        )
        .unwrap();
        p.accept(r, &m, WALL, 0).unwrap();
        assert!(s.capability(id, 0, &m, &mut p, WALL, 0).is_err());
        assert!(s.consent((id, 1), [0x21; 16], &m, &mut p, WALL, 0).is_ok());
        assert_ne!(owner.public(), guest.public());
    }
    #[test]
    fn grant_revocation_expiry_and_snapshot_do_not_resurrect() {
        let (owner, _, m, mut p, mut s, id) = lab();
        s.accept(revoke(&owner, 31, 1, id), &m, WALL, 0).unwrap();
        assert!(s.capability(id, 0, &m, &mut p, WALL, 0).is_err());
        let mut restored = State::restore(NET, s.snapshot(), false, &m, WALL, 0).unwrap();
        assert!(restored.capability(id, 0, &m, &mut p, WALL, 0).is_err());
        let (_, _, m, mut p, mut s, id) = lab();
        s.tick(WALL + 900, 900_000);
        assert!(s.capability(id, 0, &m, &mut p, WALL, 0).is_err());
        let mut restored = State::restore(NET, s.snapshot(), false, &m, WALL, 0).unwrap();
        assert!(restored.capability(id, 0, &m, &mut p, WALL, 0).is_err());
    }
    #[test]
    fn emergency_epoch_and_guest_retirement_require_new_credentials() {
        let (owner, _, m, mut p, mut s, id) = lab();
        let epoch = fixture("epoch");
        let mut e = Event::decode_body(&epoch.body).unwrap();
        e.effect = Effect::Revoke;
        e.parents = vec![epoch.id().unwrap()];
        p.accept(
            Record::signed(
                &owner,
                RecordClaims {
                    sequence: 32,
                    ..epoch.claims
                },
                e.encode_body().unwrap(),
            )
            .unwrap(),
            &m,
            WALL,
            0,
        )
        .unwrap();
        assert!(s.capability(id, 0, &m, &mut p, WALL, 0).is_err());
        let (owner, _, m, mut p, mut s, id) = lab();
        let (_, g) = s.grant(id).unwrap();
        s.accept(revoke(&owner, 33, 2, g.guest_id), &m, WALL, 0)
            .unwrap();
        assert!(s.capability(id, 0, &m, &mut p, WALL, 0).is_err());
    }
    #[test]
    fn unknown_guest_cannot_issue_grants_and_consent_revision_cannot_replay() {
        let (_, guest, m, _, mut s, _) = lab();
        let r = fixture("grant");
        let fake = Record::signed(&guest, r.claims, r.body).unwrap();
        assert!(s.accept(fake, &m, WALL, 0).is_err());
        let first = fixture("consent");
        s.accept(first.clone(), &m, WALL, 0).unwrap();
        let mut c = Consent::decode_body(&first.body).unwrap();
        c.revision = 2;
        c.mapping_nonce = [0xbb; 16];
        let next = Record::signed(
            &guest,
            RecordClaims {
                sequence: 2,
                ..first.claims.clone()
            },
            c.encode_body().unwrap(),
        )
        .unwrap();
        s.accept(next, &m, WALL, 0).unwrap();
        assert!(s.accept(first, &m, WALL, 0).is_err());
    }
    #[test]
    fn changing_allow_epoch_does_not_accept_an_ancestor_binding() {
        let (owner, _, m, mut p, mut s, id) = lab();
        let old = fixture("epoch");
        let mut body = Event::decode_body(&old.body).unwrap();
        body.parents = vec![old.id().unwrap()];
        p.accept(
            Record::signed(
                &owner,
                RecordClaims {
                    sequence: 36,
                    ..old.claims
                },
                body.encode_body().unwrap(),
            )
            .unwrap(),
            &m,
            WALL,
            0,
        )
        .unwrap();
        assert!(matches!(
            s.capability(id, 0, &m, &mut p, WALL, 0),
            Err(Error::Rpc(RpcFailure::GuestEpochNotCurrent))
        ));
    }
    #[test]
    fn concurrent_grants_for_one_key_fail_closed_until_explicit_retirement() {
        let (owner, _, m, mut p, mut s, id) = lab();
        let old = fixture("grant");
        let mut body = Grant::decode_body(&old.body, NET).unwrap();
        body.nonce = [0xdd; 16];
        let fresh = Record::signed(
            &owner,
            RecordClaims {
                sequence: 37,
                ..old.claims
            },
            body.encode_body(NET).unwrap(),
        )
        .unwrap();
        let new = fresh.id().unwrap();
        s.accept(fresh, &m, WALL, 0).unwrap();
        assert!(matches!(
            s.capability(id, 0, &m, &mut p, WALL, 0),
            Err(Error::Rpc(RpcFailure::GuestGrantConflict))
        ));
        s.accept(revoke(&owner, 38, 1, id), &m, WALL, 0).unwrap();
        assert!(s.capability(new, 0, &m, &mut p, WALL, 0).is_ok());
    }
    #[test]
    fn member_key_reuse_and_unlisted_consent_ports_are_rejected() {
        let (owner, guest, m, _, mut s, _) = lab();
        let old = fixture("grant");
        let mut body = Grant::decode_body(&old.body, NET).unwrap();
        body.guest_public = owner.public();
        body.guest_id = super::super::grant::guest_id(NET, &body.guest_public);
        let bad = Record::signed(
            &owner,
            RecordClaims {
                sequence: 39,
                ..old.claims
            },
            body.encode_body(NET).unwrap(),
        )
        .unwrap();
        assert!(matches!(
            s.accept(bad, &m, WALL, 0),
            Err(Error::Rpc(RpcFailure::GuestKeyHasMemberHistory))
        ));
        let c = fixture("consent");
        let mut body = Consent::decode_body(&c.body).unwrap();
        body.port = 22;
        let bad = Record::signed(&guest, c.claims, body.encode_body().unwrap()).unwrap();
        assert!(matches!(
            s.accept(bad, &m, WALL, 0),
            Err(Error::Service(crate::ServiceError::ConsentScopeMismatch))
        ));
    }
    #[test]
    fn consent_expiry_does_not_disable_the_independent_forward_direction() {
        let (_, guest, m, mut p, mut s, id) = lab();
        let c = fixture("consent");
        let r = Record::signed(
            &guest,
            RecordClaims {
                expires: WALL + 100,
                ..c.claims
            },
            c.body,
        )
        .unwrap();
        s.accept(r, &m, WALL, 0).unwrap();
        assert!(s.consent((id, 1), [0x21; 16], &m, &mut p, WALL, 0).is_ok());
        s.tick(WALL + 100, 100_000);
        assert!(
            s.consent((id, 1), [0x21; 16], &m, &mut p, WALL + 100, 100_000)
                .is_err()
        );
        assert!(s.capability(id, 0, &m, &mut p, WALL + 100, 100_000).is_ok());
    }
    #[test]
    fn consent_cannot_mix_an_allowed_cap_with_another_local_resource() {
        let (owner, guest, m, mut p, mut s, old_id) = lab();
        s.accept(revoke(&owner, 50, 1, old_id), &m, WALL, 0)
            .unwrap();
        let mut g = Grant::decode_body(&fixture("grant").body, NET).unwrap();
        let first = g.capabilities[1];
        let local2 = [0x22; 16];
        let resource2 = guest_service_id(NET, &g.guest_id, &local2);
        let policy1 = fixture("member_to_guest");
        let mut event = Event::decode_body(&policy1.body).unwrap();
        event.key.resource = resource2;
        event.parents.clear();
        let policy2 = Record::signed(
            &owner,
            RecordClaims {
                sequence: 51,
                ..policy1.claims.clone()
            },
            event.encode_body().unwrap(),
        )
        .unwrap();
        let second = Capability {
            resource: resource2,
            policy_head: policy2.id().unwrap(),
            ..first
        };
        p.accept(policy2, &m, WALL, 0).unwrap();
        g.capabilities = vec![first, second];
        g.capabilities.sort();
        let original = fixture("grant");
        let grant = Record::signed(
            &owner,
            RecordClaims {
                sequence: 52,
                ..original.claims
            },
            g.encode_body(NET).unwrap(),
        )
        .unwrap();
        let id = grant.id().unwrap();
        s.accept(grant, &m, WALL, 0).unwrap();
        let c = fixture("consent");
        let mut body = Consent::decode_body(&c.body).unwrap();
        body.grant = id;
        s.accept(
            Record::signed(&guest, c.claims, body.encode_body().unwrap()).unwrap(),
            &m,
            WALL,
            0,
        )
        .unwrap();
        let mut event = Event::decode_body(&policy1.body).unwrap();
        event.effect = Effect::Revoke;
        event.parents = vec![policy1.id().unwrap()];
        p.accept(
            Record::signed(
                &owner,
                RecordClaims {
                    sequence: 53,
                    ..policy1.claims
                },
                event.encode_body().unwrap(),
            )
            .unwrap(),
            &m,
            WALL,
            0,
        )
        .unwrap();
        let index = g
            .capabilities
            .iter()
            .position(|cap| cap.resource == resource2)
            .unwrap();
        assert!(s.capability(id, index, &m, &mut p, WALL, 0).is_ok());
        assert!(matches!(
            s.consent((id, index), [0x21; 16], &m, &mut p, WALL, 0),
            Err(Error::Service(crate::ServiceError::ConsentScopeMismatch))
        ));
    }
    #[test]
    fn reaped_member_ticket_still_blocks_guest_key_history() {
        let root = Identity::fixture([0x71; 32], [0x72; 32], [0x73; 32]);
        let owner = Identity::fixture([0x42; 32], [1; 32], [2; 32]);
        let guest = Identity::fixture([0x43; 32], [3; 32], [4; 32]);
        let mut m = Members::new(NET, vec![root.public()]).unwrap();
        let owner_ticket = Ticket::sign(
            TicketClaims {
                network: NET,
                subject: owner.public(),
                revision: 7,
                not_before: WALL - 1,
                expires: u64::MAX,
                relay: true,
                data: true,
                revoked: false,
            },
            &root,
        )
        .unwrap();
        m.apply(owner_ticket, WALL, 0).unwrap();
        let guest_ticket = Ticket::sign(
            TicketClaims {
                network: NET,
                subject: guest.public(),
                revision: 1,
                not_before: WALL - 1,
                expires: WALL + 3599,
                relay: true,
                data: true,
                revoked: false,
            },
            &root,
        )
        .unwrap();
        m.apply(guest_ticket, WALL, 0).unwrap();
        let guest_id = node_id(&guest.public());
        let revoked = Ticket::sign(
            TicketClaims {
                network: NET,
                subject: guest.public(),
                revision: 2,
                not_before: WALL - 1,
                expires: WALL + 3599,
                relay: false,
                data: false,
                revoked: true,
            },
            &root,
        )
        .unwrap();
        m.apply(revoked, WALL, 0).unwrap();
        assert_eq!(m.expire(WALL, 0), vec![guest_id]);
        assert_eq!(
            m.reap_retired(WALL + 3600, 3600 * 1000, |_| true),
            vec![guest_id]
        );
        assert!(m.ticket(&guest_id).is_none());
        assert!(m.has_history(&guest_id));

        let mut state = State::new(NET).unwrap();
        assert!(matches!(
            state.accept(fixture("grant"), &m, WALL, 3_600_000),
            Err(Error::Rpc(RpcFailure::GuestKeyHasMemberHistory))
        ));
    }

    #[test]
    fn revocation_capacity_preserves_committed_denials_without_bricking_unrelated_grants() {
        let (owner, _, m, mut p, mut s, id) = lab();
        for n in 1..=MAX_REVOKES {
            let mut target = [0; 32];
            target[..8].copy_from_slice(&(n as u64).to_be_bytes());
            s.accept(revoke(&owner, 100 + n as u64, 3, target), &m, WALL, 0)
                .unwrap();
        }
        let exposure = [0xee; 16];
        let mut target = [0; 32];
        target[..16].copy_from_slice(&exposure);
        assert_eq!(
            s.accept(revoke(&owner, 2000, 3, target), &m, WALL, 0)
                .unwrap(),
            Apply::CapacityDenied
        );
        assert!(s.exposure_retired({
            let mut known = [0; 16];
            known[..8].copy_from_slice(&1u64.to_be_bytes());
            known
        }));
        assert!(!s.exposure_retired(exposure));
        assert!(!s.unavailable());
        assert!(s.capability(id, 0, &m, &mut p, WALL, 0).is_ok());
        let mut restored = State::restore(NET, s.snapshot(), true, &m, WALL, 0).unwrap();
        assert!(restored.unavailable());
        assert!(restored.exposure_retired(exposure));
        assert!(restored.capability(id, 0, &m, &mut p, WALL, 0).is_err());
    }

    #[test]
    fn positive_grant_capacity_preserves_a_separate_revocation_budget() {
        let (owner, _, m, mut p, mut s, id) = lab();
        let record = fixture("grant");
        let mut grant = Grant::decode_body(&record.body, NET).unwrap();
        for n in 1..=MAX_GRANTS {
            grant.guest_public[..8].copy_from_slice(&(n as u64).to_be_bytes());
            grant.guest_id = super::super::grant::guest_id(NET, &grant.guest_public);
            let r = Record::signed(
                &owner,
                RecordClaims {
                    sequence: 100 + n as u64,
                    ..record.claims.clone()
                },
                grant.encode_body(NET).unwrap(),
            )
            .unwrap();
            let expected = if n == MAX_GRANTS {
                Apply::CapacityDenied
            } else {
                Apply::Inserted
            };
            assert_eq!(s.accept(r, &m, WALL, 0).unwrap(), expected);
        }
        assert!(!s.unavailable());
        assert!(s.capability(id, 0, &m, &mut p, WALL, 0).is_ok());
        assert_eq!(
            s.accept(revoke(&owner, 1_000, 1, id), &m, WALL, 0).unwrap(),
            Apply::Inserted
        );
        assert!(matches!(
            s.capability(id, 0, &m, &mut p, WALL, 0),
            Err(Error::Rpc(RpcFailure::GrantRevoked))
        ));
    }
}
