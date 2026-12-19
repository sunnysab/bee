//! Offline Authority membership tickets and the bounded per-network member table.
//!
//! A ticket says an Authority authorizes a subject for this NetworkID with the given
//! rights; it is not a live adjacency, a DATA key, or a Path grant. Gossip alone never
//! grants membership. See `docs/adr/0009-autonomous-control-plane.md`.
use crate::RpcFailure;
use crate::identity::{Identity, Trust, node_id};
use crate::{Error, NetworkId, NodeId, Result};
use ed25519_dalek::{Signature, VerifyingKey};
use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};

pub const TICKET_LEN: usize = bee_wire::control::MEMBERSHIP_TICKET_LEN;
pub const MAX_MEMBERS: usize = 256;
pub const MAX_MEMBER_SLOTS: usize = 2 * MAX_MEMBERS;
/// Bytes covered by the signature: magic..flags, signature excluded.
const PREFIX_LEN: usize = TICKET_LEN - 64;
const MAGIC: &[u8; 4] = b"TCKT";
const DOMAIN: &[u8] = b"mesh-membership-v1\0";
const MAX_AUTHORITIES: usize = 4;
const TICKET_TTL_MAX: u64 = 3600;
const FLAG_RELAY: u8 = 1;
const FLAG_DATA: u8 = 2;
const FLAG_REVOKED: u8 = 4;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TicketClaims {
    pub network: NetworkId,
    pub subject: [u8; 32],
    pub revision: u64,
    pub not_before: u64,
    /// `u64::MAX` is an explicit, non-expiring membership; finite tickets retain the TTL bound.
    pub expires: u64,
    pub relay: bool,
    pub data: bool,
    pub revoked: bool,
}

impl TicketClaims {
    fn flags(&self) -> u8 {
        u8::from(self.relay) | (u8::from(self.data) << 1) | (u8::from(self.revoked) << 2)
    }

    /// Structural checks shared by sign, encode, decode and verify.
    fn validate(&self) -> Result<()> {
        if self.network == [0; 6] {
            return Err(Error::Decode(crate::DecodeError::ZeroField {
                field: "network",
            }));
        }
        if self.subject == [0; 32] {
            return Err(Error::Decode(crate::DecodeError::ZeroField {
                field: "subject",
            }));
        }
        if self.revision == 0 {
            return Err(Error::Decode(crate::DecodeError::ZeroField {
                field: "revision",
            }));
        }
        if self.expires <= self.not_before {
            return Err(Error::Decode(crate::DecodeError::InvalidValue {
                field: "ticket validity",
                reason: "expiration must follow not-before",
            }));
        }
        if self.expires != u64::MAX && self.expires - self.not_before > TICKET_TTL_MAX {
            return Err(Error::Decode(crate::DecodeError::InvalidValue {
                field: "ticket validity",
                reason: "lifetime exceeds maximum",
            }));
        }
        // A revoked ticket must not carry rights; the ambiguity is rejected, not resolved.
        if self.revoked && (self.relay || self.data) {
            return Err(Error::Decode(crate::DecodeError::InvalidValue {
                field: "ticket rights",
                reason: "revoked tickets cannot grant rights",
            }));
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ticket {
    pub claims: TicketClaims,
    pub issuer: [u8; 32],
    pub signature: [u8; 64],
}

impl Ticket {
    pub fn sign(claims: TicketClaims, issuer: &Identity) -> Result<Self> {
        claims.validate()?;
        let mut ticket = Self {
            claims,
            issuer: issuer.public(),
            signature: [0; 64],
        };
        ticket.signature = issuer.sign(&ticket.input());
        Ok(ticket)
    }

    fn prefix(&self) -> [u8; PREFIX_LEN] {
        let mut out = [0; PREFIX_LEN];
        out[..4].copy_from_slice(MAGIC);
        out[4..10].copy_from_slice(&self.claims.network);
        out[10..42].copy_from_slice(&self.issuer);
        out[42..74].copy_from_slice(&self.claims.subject);
        out[74..82].copy_from_slice(&self.claims.revision.to_be_bytes());
        out[82..90].copy_from_slice(&self.claims.not_before.to_be_bytes());
        out[90..98].copy_from_slice(&self.claims.expires.to_be_bytes());
        out[98] = self.claims.flags();
        out
    }

    fn input(&self) -> Vec<u8> {
        let mut input = Vec::with_capacity(DOMAIN.len() + PREFIX_LEN);
        input.extend_from_slice(DOMAIN);
        input.extend_from_slice(&self.prefix());
        input
    }

    pub fn encode(&self) -> Result<Vec<u8>> {
        self.claims.validate()?;
        let mut out = self.prefix().to_vec();
        out.extend_from_slice(&self.signature);
        Ok(out)
    }

    /// Structural decode only; signature and Authority root are checked by `verify`.
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != TICKET_LEN {
            return Err(Error::Rpc(crate::RpcFailure::BadTicketLength));
        }
        if &bytes[..4] != MAGIC {
            return Err(Error::Decode(crate::DecodeError::InvalidMagic {
                field: "membership ticket",
            }));
        }
        let flags = bytes[98];
        if flags & !(FLAG_RELAY | FLAG_DATA | FLAG_REVOKED) != 0 {
            return Err(Error::Decode(crate::DecodeError::UnknownBits {
                field: "membership ticket flags",
            }));
        }
        let claims = TicketClaims {
            network: bytes[4..10].try_into().expect("length checked"),
            subject: bytes[42..74].try_into().expect("length checked"),
            revision: u64::from_be_bytes(bytes[74..82].try_into().expect("length checked")),
            not_before: u64::from_be_bytes(bytes[82..90].try_into().expect("length checked")),
            expires: u64::from_be_bytes(bytes[90..98].try_into().expect("length checked")),
            relay: flags & FLAG_RELAY != 0,
            data: flags & FLAG_DATA != 0,
            revoked: flags & FLAG_REVOKED != 0,
        };
        claims.validate()?;
        Ok(Self {
            claims,
            issuer: bytes[10..42].try_into().expect("length checked"),
            signature: bytes[99..].try_into().expect("length checked"),
        })
    }

    /// `wall` is UNIX seconds; the table itself counts down on a monotonic clock.
    pub fn verify(&self, network: NetworkId, authorities: &[[u8; 32]], wall: u64) -> Result<()> {
        self.claims.validate()?;
        if self.claims.network != network {
            return Err(Error::Rpc(RpcFailure::BadTicketNetwork));
        }
        if authorities.is_empty() || authorities.len() > MAX_AUTHORITIES {
            return Err(Error::Decode(crate::DecodeError::InvalidValue {
                field: "authorities",
                reason: "invalid authority set",
            }));
        }
        if !authorities.contains(&self.issuer) {
            return Err(Error::Rpc(RpcFailure::UnknownAuthority));
        }
        if wall < self.claims.not_before || wall >= self.claims.expires {
            return Err(Error::Rpc(RpcFailure::TicketNotValidNow));
        }
        let key = VerifyingKey::from_bytes(&self.issuer)
            .map_err(|_| Error::Rpc(RpcFailure::BadPublicKey))?;
        let signature = Signature::from_slice(&self.signature)
            .map_err(|_| Error::Rpc(RpcFailure::BadSignature))?;
        key.verify_strict(&self.input(), &signature)
            .map_err(|_| Error::Rpc(RpcFailure::BadSignature))
    }
}

#[derive(Clone)]
struct Entry {
    ticket: Ticket,
    /// Monotonic milliseconds at which the wall-clock validity runs out (exclusive).
    deadline: u64,
    /// Set once `expire` reported this entry, so callers see each loss exactly once.
    reported: bool,
    /// Restored authority facts cannot grant membership before fresh subject proof.
    pending: bool,
    /// Wall and monotonic time at which this entry was first observed invalid.
    observed: Option<(u64, u64)>,
}

impl Entry {
    fn new(ticket: Ticket, deadline: u64, pending: bool, wall: u64, now: u64) -> Self {
        Self {
            observed: ticket.claims.revoked.then_some((wall, now)),
            ticket,
            deadline,
            reported: false,
            pending,
        }
    }
    fn within_lease(&self, wall: u64, now: u64) -> bool {
        let claims = &self.ticket.claims;
        !claims.revoked && now < self.deadline && wall >= claims.not_before && wall < claims.expires
    }
    fn live(&self, wall: u64, now: u64) -> bool {
        !self.reported && !self.pending && self.within_lease(wall, now)
    }
    fn retention_start(&self, wall: u64, now: u64) -> (u64, u64) {
        self.observed
            .unwrap_or_else(|| (self.ticket.claims.expires.min(wall), self.deadline.min(now)))
    }
}

/// Compact anti-replay history kept after a full retained ticket is reaped.
/// It still proves stale revisions, equal-revision conflicts, revocation/denial and member history.
#[derive(Clone)]
struct Retired {
    revision: u64,
    digest: [u8; 32],
    expires: u64,
    seq: u64,
}

fn ticket_digest(ticket: &Ticket) -> [u8; 32] {
    let mut hash = blake3::Hasher::new();
    hash.update(b"mesh-membership-retired-ticket-v1\0");
    hash.update(&ticket.prefix());
    hash.update(&ticket.signature);
    *hash.finalize().as_bytes()
}

/// Bounded member table: at most `MAX_MEMBERS` live members plus at most
/// `MAX_MEMBER_SLOTS` retained (revoked/expired) slots. Nothing is evicted to make room
/// for a new subject; an exhausted table fails closed. Once a retained slot has been
/// invalid for a full maximum ticket lifetime it may be compacted into bounded
/// `retired` history, which still rejects stale/conflicting/revoked replays.
#[derive(Clone)]
pub struct Members {
    network: NetworkId,
    authorities: Vec<[u8; 32]>,
    entries: BTreeMap<NodeId, Entry>,
    /// Compact tickets reaped from `entries`; still bound every historical authority decision.
    retired: BTreeMap<NodeId, Retired>,
    retired_seq: u64,
    /// Monotonic clock floor: a clock rollback cannot extend any deadline. In ms.
    clock: u64,
}

impl Members {
    pub fn new(network: NetworkId, authorities: Vec<[u8; 32]>) -> Result<Self> {
        if network == [0; 6] {
            return Err(Error::Decode(crate::DecodeError::ZeroField {
                field: "network",
            }));
        }
        if authorities.is_empty() || authorities.len() > MAX_AUTHORITIES {
            return Err(Error::Decode(crate::DecodeError::InvalidValue {
                field: "authorities",
                reason: "invalid authority set",
            }));
        }
        let mut unique = BTreeSet::new();
        for authority in &authorities {
            if *authority == [0; 32] {
                return Err(Error::Decode(crate::DecodeError::InvalidValue {
                    field: "authorities",
                    reason: "invalid authority set",
                }));
            }
            if !unique.insert(*authority) {
                return Err(Error::Decode(crate::DecodeError::InvalidValue {
                    field: "authorities",
                    reason: "duplicate authority",
                }));
            }
        }
        Ok(Self {
            network,
            authorities,
            entries: BTreeMap::new(),
            retired: BTreeMap::new(),
            retired_seq: 0,
            clock: 0,
        })
    }

    /// `wall` is UNIX seconds, `now` a local monotonic clock in **milliseconds**.
    /// Returns `true` when the ticket changes or a restored pending floor obtains subject proof.
    pub fn apply(&mut self, ticket: Ticket, wall: u64, now: u64) -> Result<bool> {
        ticket.verify(self.network, &self.authorities, wall)?;
        let now = now.max(self.clock);
        let deadline = now.saturating_add((ticket.claims.expires - wall).saturating_mul(1000));
        let id = node_id(&ticket.claims.subject);
        let digest = ticket_digest(&ticket);
        let existing = self
            .entries
            .get(&id)
            .map(|entry| (entry.ticket.claims.revision, entry.ticket == ticket));
        if let Some((revision, identical)) = existing {
            return match ticket.claims.revision.cmp(&revision) {
                Ordering::Less => Err(Error::Rpc(RpcFailure::StaleRevision)),
                Ordering::Equal => {
                    if !identical {
                        return Err(Error::Rpc(RpcFailure::RevisionConflict));
                    }
                    let activate = self.entries.get(&id).is_some_and(|entry| {
                        entry.pending && !entry.reported && entry.within_lease(wall, now)
                    });
                    if activate
                        && self.entries.values().filter(|e| e.live(wall, now)).count()
                            >= MAX_MEMBERS
                    {
                        return Err(Error::Membership(crate::MembershipError::Full));
                    }
                    if activate {
                        self.entries.get_mut(&id).expect("existing").pending = false;
                    }
                    // Idempotent replay or restored proof: never extend the original deadline.
                    self.clock = now;
                    Ok(activate)
                }
                Ordering::Greater => {
                    if !ticket.claims.revoked
                        && !self.entries[&id].live(wall, now)
                        && self.entries.values().filter(|e| e.live(wall, now)).count()
                            >= MAX_MEMBERS
                    {
                        return Err(Error::Membership(crate::MembershipError::Full));
                    }
                    // Only a strictly newer Authority-signed state may supersede revocation.
                    self.clock = now;
                    self.retired.remove(&id);
                    self.entries
                        .insert(id, Entry::new(ticket, deadline, false, wall, now));
                    Ok(true)
                }
            };
        }
        if let Some(retired) = self.retired.get(&id) {
            let revision = retired.revision;
            let retired_digest = retired.digest;
            return match ticket.claims.revision.cmp(&revision) {
                Ordering::Less => Err(Error::Rpc(RpcFailure::StaleRevision)),
                Ordering::Equal => {
                    if digest != retired_digest {
                        return Err(Error::Rpc(RpcFailure::RevisionConflict));
                    }
                    // A reaped ticket is already known invalid; replay never revives it.
                    self.clock = now;
                    Ok(false)
                }
                Ordering::Greater => {
                    if !ticket.claims.revoked
                        && self.entries.values().filter(|e| e.live(wall, now)).count()
                            >= MAX_MEMBERS
                    {
                        return Err(Error::Membership(crate::MembershipError::Full));
                    }
                    if self.entries.len() >= MAX_MEMBER_SLOTS {
                        return Err(Error::Membership(crate::MembershipError::Full));
                    }
                    self.clock = now;
                    self.retired.remove(&id);
                    self.entries
                        .insert(id, Entry::new(ticket, deadline, false, wall, now));
                    Ok(true)
                }
            };
        }
        // Two bounded budgets: live members, and all slots including retained
        // revocation/expiry high-water marks. Compact retired history is separate and bounded.
        if self.entries.len() >= MAX_MEMBER_SLOTS {
            return Err(Error::Membership(crate::MembershipError::Full));
        }
        if !ticket.claims.revoked
            && self
                .entries
                .values()
                .filter(|entry| entry.live(wall, now))
                .count()
                >= MAX_MEMBERS
        {
            return Err(Error::Membership(crate::MembershipError::Full));
        }
        self.clock = now;
        self.entries
            .insert(id, Entry::new(ticket, deadline, false, wall, now));
        Ok(true)
    }

    /// Restore trusted durable facts, never from network input. Pending rows require a later
    /// `apply` after subject proof; denied/observed-expired rows need a strictly newer grant.
    pub fn restore_floor(
        &mut self,
        ticket: Ticket,
        proven: bool,
        denied: bool,
        wall: u64,
        now: u64,
    ) -> Result<()> {
        ticket.verify(self.network, &self.authorities, ticket.claims.not_before)?;
        let id = node_id(&ticket.claims.subject);
        // Clamp the monotonic clock before every count and the restored deadline anchor.
        let now = now.max(self.clock);
        if self.entries.contains_key(&id) || self.retired.contains_key(&id) {
            return Err(Error::Membership(crate::MembershipError::DuplicateFloor));
        }
        if self.entries.len() >= MAX_MEMBER_SLOTS {
            return Err(Error::Membership(crate::MembershipError::Full));
        }
        let blocked = denied
            || ticket.claims.revoked
            || wall < ticket.claims.not_before
            || wall >= ticket.claims.expires;
        if proven
            && !blocked
            && self.entries.values().filter(|e| e.live(wall, now)).count() >= MAX_MEMBERS
        {
            return Err(Error::Membership(crate::MembershipError::Full));
        }
        self.clock = now;
        let deadline = if blocked {
            now
        } else {
            now.saturating_add((ticket.claims.expires - wall).saturating_mul(1000))
        };
        let mut entry = Entry::new(ticket, deadline, !proven && !blocked, wall, now);
        entry.reported = blocked;
        if blocked {
            entry.observed = Some((wall, now));
        }
        self.entries.insert(id, entry);
        Ok(())
    }

    /// Stored monotonic ceiling only; callers must first verify current eligibility with `get`.
    pub(crate) fn channel_deadline(&self, id: &NodeId) -> Option<u64> {
        self.entries.get(id).map(|entry| entry.deadline)
    }

    /// Claims of a member currently valid for this network and wall clock.
    /// `now` is local monotonic milliseconds.
    pub fn get(&self, id: &NodeId, wall: u64, now: u64) -> Result<&TicketClaims> {
        let now = now.max(self.clock);
        let entry = self
            .entries
            .get(id)
            .ok_or(Error::Rpc(RpcFailure::NotAuthorized))?;
        if !entry.live(wall, now) {
            return Err(Error::Rpc(RpcFailure::NotAuthorized));
        }
        Ok(&entry.ticket.claims)
    }

    /// Remaining lease in milliseconds, bounded by wall time and the table's monotonic ceiling.
    pub fn remaining(&self, id: &NodeId, wall: u64, now: u64) -> Result<u64> {
        let claims = self.get(id, wall, now)?;
        let entry = self.entries.get(id).expect("get checked entry");
        Ok(claims
            .expires
            .saturating_sub(wall)
            .saturating_mul(1000)
            .min(entry.deadline.saturating_sub(now.max(self.clock))))
    }

    /// Verifies public historical evidence against this registry's fixed roots, without admission.
    pub fn verify_historical_ticket(&self, ticket: &Ticket, issued: u64) -> Result<()> {
        ticket.verify(self.network, &self.authorities, issued)
    }

    /// Stored ticket including expired or revoked ones, for revision floors.
    pub fn ticket(&self, id: &NodeId) -> Option<&Ticket> {
        self.entries.get(id).map(|entry| &entry.ticket)
    }

    /// True while this members table still proves any authority history for `id`, including
    /// reaped tickets. Positive admission must still use `get`.
    pub fn has_history(&self, id: &NodeId) -> bool {
        self.entries.contains_key(id) || self.retired.contains_key(id)
    }

    /// Local Trust view of currently valid members only; `now` is monotonic ms.
    pub fn trust(&self, wall: u64, now: u64) -> Trust {
        let now = now.max(self.clock);
        let mut trust = Trust::new(self.network);
        for entry in self.entries.values() {
            if entry.live(wall, now) {
                let claims = &entry.ticket.claims;
                trust.add(claims.subject, claims.relay, claims.data);
            }
        }
        trust
    }

    /// IDs that became invalid since the previous call; each loss is reported once.
    /// `now` is local monotonic milliseconds; no replay floor is ever cleared.
    pub fn expire(&mut self, wall: u64, now: u64) -> Vec<NodeId> {
        let now = now.max(self.clock);
        self.clock = now;
        let mut lost = Vec::new();
        for (id, entry) in &mut self.entries {
            if entry.within_lease(wall, now) || entry.reported {
                continue;
            }
            entry.reported = true;
            if entry.observed.is_none() {
                entry.observed = Some((
                    entry.ticket.claims.expires.min(wall),
                    entry.deadline.min(now),
                ));
            }
            lost.push(*id);
        }
        lost
    }

    /// Replaces retained full tickets with compact anti-replay history after one maximum ticket
    /// lifetime on both clocks. `committed` must prove that the durable, committed authority
    /// history already represents this ticket's stale revision, equal-revision conflict,
    /// denial/revocation and member history; returning false leaves the full ticket retained.
    /// The compact local proof keeps direct `apply` and Guest lookups fail-closed after GC.
    pub fn reap_retired(
        &mut self,
        wall: u64,
        now: u64,
        mut committed: impl FnMut(&Ticket) -> bool,
    ) -> Vec<NodeId> {
        let now = now.max(self.clock);
        self.clock = now;
        let mut reaped = Vec::new();
        let mut spare = MAX_MEMBER_SLOTS
            .saturating_sub(self.retired.len())
            .saturating_add(
                self.retired
                    .values()
                    .filter(|retired| retired.expires != u64::MAX)
                    .count(),
            );
        for (id, entry) in &self.entries {
            // Pending/restored floors are never collected while still inside their lease.
            if entry.within_lease(wall, now) {
                continue;
            }
            let (observed_wall, observed_now) = entry.retention_start(wall, now);
            if wall < observed_wall.saturating_add(TICKET_TTL_MAX)
                || now < observed_now.saturating_add(TICKET_TTL_MAX.saturating_mul(1000))
            {
                continue;
            }
            if !committed(&entry.ticket) {
                continue;
            }
            if !self.retired.contains_key(id) {
                if spare == 0 {
                    continue;
                }
                spare -= 1;
            }
            reaped.push(*id);
        }
        for id in &reaped {
            let entry = self.entries.remove(id).expect("candidate entry");
            if !self.retired.contains_key(id) && self.retired.len() >= MAX_MEMBER_SLOTS {
                let victim = self
                    .retired
                    .iter()
                    .filter(|(_, retired)| retired.expires != u64::MAX)
                    .min_by_key(|(_, retired)| retired.seq)
                    .map(|(victim, _)| *victim)
                    .expect("finite retired victim reserved");
                self.retired.remove(&victim);
            }
            self.retired_seq = self.retired_seq.saturating_add(1);
            let retired = Retired {
                revision: entry.ticket.claims.revision,
                digest: ticket_digest(&entry.ticket),
                expires: entry.ticket.claims.expires,
                seq: self.retired_seq,
            };
            self.retired.insert(*id, retired);
        }
        reaped
    }

    /// Occupied slots, live plus retained anti-replay ones (at most `MAX_MEMBER_SLOTS`).
    pub fn resources(&self) -> usize {
        self.entries.len()
    }

    /// Compact retired history count, outside the slot budget but independently bounded.
    pub fn retired_resources(&self) -> usize {
        self.retired.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NET: NetworkId = [3; 6];

    fn authority(seed: u8) -> Identity {
        Identity::fixture([seed; 32], [1; 32], [2; 32])
    }

    fn claims(subject: [u8; 32], revision: u64) -> TicketClaims {
        TicketClaims {
            network: NET,
            subject,
            revision,
            not_before: 1000,
            expires: 1060,
            relay: true,
            data: true,
            revoked: false,
        }
    }

    fn subject(index: usize, generation: u8) -> [u8; 32] {
        let mut subject = [0u8; 32];
        subject[..8].copy_from_slice(&(index as u64).to_be_bytes());
        subject[8] = generation;
        subject[31] = 0xa5;
        subject
    }

    fn table() -> Members {
        let root = authority(1);
        Members::new(NET, vec![root.public()]).unwrap()
    }

    #[test]
    fn reauthorizing_a_retained_subject_cannot_exceed_the_live_member_cap() {
        let root = authority(1);
        let mut m = table();
        let retained = subject(usize::MAX - 1, 1);
        let mut t = claims(retained, 1);
        t.revoked = true;
        t.relay = false;
        t.data = false;
        m.apply(Ticket::sign(t, &root).unwrap(), 1000, 0).unwrap();
        for index in 0..MAX_MEMBERS {
            m.apply(
                Ticket::sign(claims(subject(index, 1), 1), &root).unwrap(),
                1000,
                0,
            )
            .unwrap();
        }
        assert!(matches!(
            m.apply(Ticket::sign(claims(retained, 2), &root).unwrap(), 1000, 0),
            Err(Error::Membership(crate::MembershipError::Full))
        ));
        assert!(m.ticket(&node_id(&retained)).unwrap().claims.revoked);
    }
    #[test]
    fn restored_pending_floors_need_proof_without_extending_the_restored_deadline() {
        let root = authority(1);
        let t = Ticket::sign(claims([9; 32], 3), &root).unwrap();
        let id = node_id(&[9; 32]);
        let mut m = table();
        m.restore_floor(t.clone(), false, false, 1000, 0).unwrap();
        assert!(m.get(&id, 1000, 0).is_err());
        assert!(m.expire(1000, 1).is_empty());
        assert!(m.apply(t.clone(), 1000, 20_000).unwrap());
        assert!(m.get(&id, 1000, 59_999).is_ok());
        assert!(m.get(&id, 1000, 60_000).is_err());
        let mut denied = table();
        denied
            .restore_floor(t.clone(), true, true, 1000, 0)
            .unwrap();
        assert!(!denied.apply(t, 1000, 1).unwrap());
        assert!(denied.get(&id, 1000, 1).is_err());
    }
    #[test]
    fn expired_durable_floors_are_kept_without_requiring_a_current_ticket_window() {
        let root = authority(1);
        let t = Ticket::sign(claims([9; 32], 3), &root).unwrap();
        let id = node_id(&[9; 32]);
        let mut m = table();
        m.restore_floor(t.clone(), true, false, 2000, 0).unwrap();
        assert_eq!(m.ticket(&id), Some(&t));
        assert!(m.get(&id, 1000, 1).is_err());
        assert!(matches!(
            m.apply(Ticket::sign(claims([9; 32], 2), &root).unwrap(), 1000, 1),
            Err(Error::Rpc(RpcFailure::StaleRevision))
        ));
    }
    #[test]
    fn ticket_encoding_is_fixed_163_bytes_at_frozen_offsets() {
        let root = authority(1);
        let ticket = Ticket::sign(claims([9; 32], 7), &root).unwrap();
        let bytes = ticket.encode().unwrap();
        assert_eq!(bytes.len(), TICKET_LEN);
        assert_eq!(&bytes[..4], b"TCKT");
        assert_eq!(&bytes[4..10], &NET);
        assert_eq!(&bytes[10..42], &root.public());
        assert_eq!(&bytes[42..74], &[9u8; 32]);
        assert_eq!(&bytes[74..82], &7u64.to_be_bytes());
        assert_eq!(&bytes[82..90], &1000u64.to_be_bytes());
        assert_eq!(&bytes[90..98], &1060u64.to_be_bytes());
        assert_eq!(bytes[98], 0b011);
        assert_eq!(&bytes[99..], &ticket.signature[..]);
        assert_eq!(Ticket::decode(&bytes).unwrap(), ticket);
        ticket.verify(NET, &[root.public()], 1000).unwrap();
    }

    #[test]
    fn ticket_rejects_every_tampered_region_length_and_flag_set() {
        let root = authority(1);
        let good = Ticket::sign(claims([9; 32], 7), &root)
            .unwrap()
            .encode()
            .unwrap();
        let authorities = [root.public()];
        // Every signed prefix byte, the magic, and both signature ends are covered.
        let offsets = [
            0, 4, 9, 10, 34, 42, 64, 74, 81, 82, 89, 90, 97, 98, 99, 124, 162,
        ];
        for offset in offsets {
            let mut bad = good.clone();
            bad[offset] ^= 1;
            // A structural rejection is also a rejection.
            let tampered = match Ticket::decode(&bad) {
                Ok(tampered) => tampered,
                Err(_) => continue,
            };
            assert!(
                tampered.verify(NET, &authorities, 1000).is_err(),
                "offset {offset} accepted"
            );
        }
        let mut magic = good.clone();
        magic[0] = b'X';
        assert!(matches!(
            Ticket::decode(&magic),
            Err(Error::Decode(crate::DecodeError::InvalidMagic {
                field: "membership ticket"
            }))
        ));
        let mut unknown_flags = good.clone();
        unknown_flags[98] = 0b1000;
        assert!(matches!(
            Ticket::decode(&unknown_flags),
            Err(Error::Decode(crate::DecodeError::UnknownBits {
                field: "membership ticket flags"
            }))
        ));
        let mut revoked_with_rights = good.clone();
        revoked_with_rights[98] = 0b101;
        assert!(matches!(
            Ticket::decode(&revoked_with_rights),
            Err(Error::Decode(crate::DecodeError::InvalidValue {
                field: "ticket rights",
                reason: "revoked tickets cannot grant rights"
            }))
        ));
        let mut zero_subject = good.clone();
        zero_subject[42..74].fill(0);
        assert!(matches!(
            Ticket::decode(&zero_subject),
            Err(Error::Decode(crate::DecodeError::ZeroField {
                field: "subject"
            }))
        ));
        assert!(matches!(
            Ticket::decode(&good[..TICKET_LEN - 1]),
            Err(Error::Rpc(crate::RpcFailure::BadTicketLength))
        ));
        let mut long = good.clone();
        long.push(0);
        assert!(matches!(
            Ticket::decode(&long),
            Err(Error::Rpc(crate::RpcFailure::BadTicketLength))
        ));
    }

    #[test]
    fn non_expiring_members_survive_elapsed_time_and_restore_but_not_revocation() {
        let root = authority(1);
        let mut permanent = claims([9; 32], 1);
        permanent.expires = u64::MAX;
        let ticket = Ticket::sign(permanent, &root).unwrap();
        let decoded = Ticket::decode(&ticket.encode().unwrap()).unwrap();
        assert_eq!(decoded, ticket);
        let id = node_id(&ticket.claims.subject);
        let mut members = table();
        members.apply(ticket.clone(), 1000, 0).unwrap();
        let later = 1000 + 365 * 24 * 3600;
        let monotonic = (later - 1000) * 1000;
        assert!(members.expire(later, monotonic).is_empty());
        assert!(members.get(&id, later, monotonic).is_ok());

        let mut restored = table();
        restored
            .restore_floor(decoded, true, false, later, monotonic)
            .unwrap();
        assert!(restored.get(&id, later, monotonic).is_ok());
        assert_eq!(restored.channel_deadline(&id), Some(u64::MAX));

        let mut revoked = ticket.claims.clone();
        revoked.revision += 1;
        revoked.revoked = true;
        revoked.relay = false;
        revoked.data = false;
        let revoked = Ticket::sign(revoked, &root).unwrap();
        restored.apply(revoked.clone(), later, monotonic).unwrap();
        assert!(restored.get(&id, later, monotonic).is_err());
        assert!(matches!(
            restored.apply(ticket.clone(), later, monotonic),
            Err(Error::Rpc(RpcFailure::StaleRevision))
        ));
        let mut after_restart = table();
        after_restart
            .restore_floor(revoked, true, true, later, 0)
            .unwrap();
        assert!(after_restart.get(&id, later, 0).is_err());
        assert!(after_restart.apply(ticket, later, 0).is_err());
    }

    #[test]
    fn ticket_verify_rejects_roots_networks_time_and_ambiguous_claims() {
        let root = authority(1);
        let other = authority(2);
        let ticket = Ticket::sign(claims([9; 32], 7), &root).unwrap();
        assert!(matches!(
            ticket.verify([4; 6], &[root.public()], 1000),
            Err(Error::Rpc(RpcFailure::BadTicketNetwork))
        ));
        assert!(matches!(
            ticket.verify(NET, &[other.public()], 1000),
            Err(Error::Rpc(RpcFailure::UnknownAuthority))
        ));
        assert!(matches!(
            ticket.verify(NET, &[], 1000),
            Err(Error::Decode(crate::DecodeError::InvalidValue {
                field: "authorities",
                reason: "invalid authority set"
            }))
        ));
        assert!(matches!(
            ticket.verify(NET, &[root.public()], 999),
            Err(Error::Rpc(RpcFailure::TicketNotValidNow))
        ));
        assert!(matches!(
            ticket.verify(NET, &[root.public()], 1060),
            Err(Error::Rpc(RpcFailure::TicketNotValidNow))
        ));

        let zero_revision = claims([9; 32], 0);
        assert!(matches!(
            Ticket::sign(zero_revision, &root),
            Err(Error::Decode(crate::DecodeError::ZeroField {
                field: "revision"
            }))
        ));
        let mut empty_window = claims([9; 32], 1);
        empty_window.expires = empty_window.not_before;
        assert!(matches!(
            Ticket::sign(empty_window, &root),
            Err(Error::Decode(crate::DecodeError::InvalidValue {
                field: "ticket validity",
                reason: "expiration must follow not-before"
            }))
        ));
        let mut long_ttl = claims([9; 32], 1);
        long_ttl.expires = long_ttl.not_before + TICKET_TTL_MAX + 1;
        assert!(matches!(
            Ticket::sign(long_ttl, &root),
            Err(Error::Decode(crate::DecodeError::InvalidValue {
                field: "ticket validity",
                reason: "lifetime exceeds maximum"
            }))
        ));
        let mut rights = claims([9; 32], 1);
        rights.revoked = true;
        assert!(matches!(
            Ticket::sign(rights, &root),
            Err(Error::Decode(crate::DecodeError::InvalidValue {
                field: "ticket rights",
                reason: "revoked tickets cannot grant rights"
            }))
        ));
        // A zero subject cannot be claimed, encoded, or decoded.
        assert!(matches!(
            Ticket::sign(claims([0; 32], 1), &root),
            Err(Error::Decode(crate::DecodeError::ZeroField {
                field: "subject"
            }))
        ));
        let mut zero_network = claims([9; 32], 1);
        zero_network.network = [0; 6];
        assert!(matches!(
            Ticket::sign(zero_network, &root),
            Err(Error::Decode(crate::DecodeError::ZeroField {
                field: "network"
            }))
        ));
    }

    #[test]
    fn members_validate_the_authority_set_and_network() {
        assert!(matches!(
            Members::new(NET, Vec::new()),
            Err(Error::Decode(crate::DecodeError::InvalidValue {
                field: "authorities",
                reason: "invalid authority set"
            }))
        ));
        assert!(matches!(
            Members::new(NET, vec![[1; 32], [1; 32]]),
            Err(Error::Decode(crate::DecodeError::InvalidValue {
                field: "authorities",
                reason: "duplicate authority"
            }))
        ));
        assert!(matches!(
            Members::new(NET, vec![[0; 32]]),
            Err(Error::Decode(crate::DecodeError::InvalidValue {
                field: "authorities",
                reason: "invalid authority set"
            }))
        ));
        let roots: Vec<[u8; 32]> = (1..=5u8).map(|seed| authority(seed).public()).collect();
        assert!(matches!(
            Members::new(NET, roots),
            Err(Error::Decode(crate::DecodeError::InvalidValue {
                field: "authorities",
                reason: "invalid authority set"
            }))
        ));
        assert!(matches!(
            Members::new([0; 6], vec![authority(1).public()]),
            Err(Error::Decode(crate::DecodeError::ZeroField {
                field: "network"
            }))
        ));
    }

    #[test]
    fn members_are_idempotent_per_revision_and_never_extend_the_deadline() {
        let root = authority(1);
        let mut members = table();
        let ticket = Ticket::sign(claims([9; 32], 1), &root).unwrap();
        let id = node_id(&[9; 32]);
        assert!(members.apply(ticket.clone(), 1000, 0).unwrap());
        // Same revision at a later monotonic clock: deadline stays 0 + 60_000 ms.
        assert!(!members.apply(ticket.clone(), 1000, 50_000).unwrap());
        assert!(members.get(&id, 1000, 59_999).is_ok());
        assert!(matches!(
            members.get(&id, 1000, 60_000),
            Err(Error::Rpc(RpcFailure::NotAuthorized))
        ));
        assert!(members.trust(1000, 59_999).member(&id).is_ok());
        assert!(members.trust(1000, 60_000).member(&id).is_err());
        assert_eq!(members.expire(1000, 60_000), vec![id]);
        // A rollback of the monotonic clock does not revive the entry.
        assert!(members.get(&id, 1000, 0).is_err());
        assert!(members.expire(1000, 0).is_empty());
        assert_eq!(members.resources(), 1);
        assert!(members.ticket(&id).is_some());
    }

    #[test]
    fn members_reject_stale_and_conflicting_revisions() {
        let root = authority(1);
        let mut members = table();
        let id = node_id(&[9; 32]);
        assert!(
            members
                .apply(Ticket::sign(claims([9; 32], 2), &root).unwrap(), 1000, 0)
                .unwrap()
        );
        let stale = Ticket::sign(claims([9; 32], 1), &root).unwrap();
        assert!(matches!(
            members.apply(stale, 1000, 1),
            Err(Error::Rpc(RpcFailure::StaleRevision))
        ));
        let mut conflicting = claims([9; 32], 2);
        conflicting.expires = 1070;
        let conflicting = Ticket::sign(conflicting, &root).unwrap();
        assert!(matches!(
            members.apply(conflicting, 1000, 1),
            Err(Error::Rpc(RpcFailure::RevisionConflict))
        ));
        assert!(members.get(&id, 1000, 1).is_ok());
        assert_eq!(members.resources(), 1);
        // A ticket from a foreign NetworkID never enters this table.
        let mut foreign = claims([8; 32], 1);
        foreign.network = [4; 6];
        let foreign = Ticket::sign(foreign, &root).unwrap();
        assert!(matches!(
            members.apply(foreign, 1000, 1),
            Err(Error::Rpc(RpcFailure::BadTicketNetwork))
        ));
        assert_eq!(members.resources(), 1);
    }

    #[test]
    fn revocation_is_a_high_water_mark_that_outlives_expiry() {
        let root = authority(1);
        let mut members = table();
        let id = node_id(&[9; 32]);
        assert!(
            members
                .apply(Ticket::sign(claims([9; 32], 1), &root).unwrap(), 1000, 0)
                .unwrap()
        );
        assert!(members.trust(1000, 0).member(&id).is_ok());

        let mut revoked = claims([9; 32], 2);
        revoked.revoked = true;
        revoked.relay = false;
        revoked.data = false;
        let revoked = Ticket::sign(revoked, &root).unwrap();
        assert!(members.apply(revoked.clone(), 1000, 10_000).unwrap());
        assert!(members.get(&id, 1000, 10_000).is_err());
        assert!(members.trust(1000, 10_000).member(&id).is_err());
        assert_eq!(members.expire(1000, 10_000), vec![id]);
        assert!(members.expire(1000, 11_000).is_empty());
        assert!(members.ticket(&id).unwrap().claims.revoked);

        // Expiry never clears the floor; an old grant cannot undo the revocation.
        assert!(members.expire(1000, 1_000_000).is_empty());
        assert!(!members.apply(revoked.clone(), 1050, 1_000_000).unwrap());
        let stale = Ticket::sign(claims([9; 32], 1), &root).unwrap();
        assert!(matches!(
            members.apply(stale, 1050, 1_000_000),
            Err(Error::Rpc(RpcFailure::StaleRevision))
        ));
        assert!(members.ticket(&id).unwrap().claims.revoked);
        // A new explicit Authority grant is a new authorization, not replay resurrection.
        let restored = Ticket::sign(claims([9; 32], 3), &root).unwrap();
        assert!(members.apply(restored, 1000, 1_000_000).unwrap());
        assert!(members.get(&id, 1000, 1_000_000).is_ok());
        assert!(matches!(
            members.apply(revoked, 1050, 1_000_000),
            Err(Error::Rpc(RpcFailure::StaleRevision))
        ));
        assert_eq!(members.resources(), 1);
    }

    #[test]
    fn remaining_is_checked_and_bounded_by_both_clocks() {
        let root = authority(1);
        let mut members = table();
        let ticket = Ticket::sign(claims([9; 32], 1), &root).unwrap();
        let id = node_id(&[9; 32]);
        members.apply(ticket, 1000, 0).unwrap();
        assert_eq!(members.remaining(&id, 1059, 10_000).unwrap(), 1000);
        assert_eq!(members.remaining(&id, 1000, 59_000).unwrap(), 1000);
        members.expire(1000, 59_500);
        assert_eq!(members.remaining(&id, 1000, 0).unwrap(), 500);
        assert!(members.remaining(&id, 1000, 60_000).is_err());
        assert!(members.remaining(&id, 1060, 0).is_err());
    }

    #[test]
    fn a_20_second_ticket_lasts_exactly_20000_monotonic_milliseconds() {
        let root = authority(1);
        let mut members = table();
        let mut window = claims([9; 32], 1);
        window.expires = window.not_before + 20;
        let id = node_id(&[9; 32]);
        assert!(
            members
                .apply(Ticket::sign(window, &root).unwrap(), 1000, 0)
                .unwrap()
        );
        // 20 s of remaining wall clock is 20_000 ms of monotonic deadline.
        assert!(members.get(&id, 1000, 19_999).is_ok());
        assert!(matches!(
            members.get(&id, 1000, 20_000),
            Err(Error::Rpc(RpcFailure::NotAuthorized))
        ));
        assert!(members.expire(1000, 19_999).is_empty());
        assert_eq!(members.expire(1000, 20_000), vec![id]);
    }

    #[test]
    fn members_are_capped_at_256_live_and_512_retained_slots() {
        let root = authority(1);
        let mut members = table();
        for index in 0..MAX_MEMBERS {
            let ticket = Ticket::sign(claims(subject(index, 1), 1), &root).unwrap();
            assert!(members.apply(ticket, 1000, 0).unwrap());
        }
        assert_eq!(members.resources(), MAX_MEMBERS);
        let extra = Ticket::sign(claims(subject(MAX_MEMBERS, 1), 1), &root).unwrap();
        assert!(matches!(
            members.apply(extra, 1000, 0),
            Err(Error::Membership(crate::MembershipError::Full))
        ));
        assert_eq!(members.resources(), MAX_MEMBERS);

        // Replacing an existing member needs no free slot.
        let updated = Ticket::sign(claims(subject(0, 1), 2), &root).unwrap();
        assert!(members.apply(updated, 1000, 0).unwrap());

        // All live members expire (60_000 ms), so retained slots bound the next
        // generation.
        assert_eq!(members.expire(1000, 60_000).len(), MAX_MEMBERS);
        for index in 0..MAX_MEMBERS {
            let ticket = Ticket::sign(claims(subject(index, 2), 1), &root).unwrap();
            assert!(members.apply(ticket, 1000, 60_000).unwrap());
        }
        assert_eq!(members.resources(), MAX_MEMBER_SLOTS);
        let overflow = Ticket::sign(claims(subject(MAX_MEMBERS, 2), 1), &root).unwrap();
        assert!(matches!(
            members.apply(overflow, 1000, 60_000),
            Err(Error::Membership(crate::MembershipError::Full))
        ));
    }

    #[test]
    fn membership_and_management_share_the_member_budget() {
        assert_eq!(MAX_MEMBERS, 256);
        assert_eq!(MAX_MEMBER_SLOTS, 512);
        assert_eq!(MAX_MEMBERS, crate::management::MAX_MEMBERS);
        assert_eq!(MAX_MEMBER_SLOTS, crate::management::MAX_MEMBER_SLOTS);
    }

    #[test]
    fn reaped_tickets_keep_stale_conflict_denial_and_member_history_without_their_slot() {
        let root = authority(1);
        let mut members = table();
        let id = node_id(&[9; 32]);
        let ticket = Ticket::sign(claims([9; 32], 1), &root).unwrap();
        members.apply(ticket.clone(), 1000, 0).unwrap();
        assert_eq!(members.expire(1000, 60_000), vec![id]);
        let wall = 1000 + TICKET_TTL_MAX;
        let now = 60_000 + TICKET_TTL_MAX * 1000;
        assert!(members.reap_retired(wall - 1, now, |_| true).is_empty());
        assert!(members.reap_retired(wall, now, |_| false).is_empty());
        assert_eq!(members.resources(), 1);
        assert_eq!(members.reap_retired(wall, now, |_| true), vec![id]);
        assert_eq!(members.resources(), 0);
        assert_eq!(members.retired_resources(), 1);
        assert!(members.ticket(&id).is_none());
        assert!(members.has_history(&id));

        // A wall-clock rollback and same bytes still cannot revive the reaped grant.
        assert!(!members.apply(ticket.clone(), 1000, now).unwrap());
        assert!(members.get(&id, 1000, now).is_err());
        let mut conflicting = claims([9; 32], 1);
        conflicting.expires = 1070;
        assert!(matches!(
            members.apply(Ticket::sign(conflicting, &root).unwrap(), 1000, now),
            Err(Error::Rpc(RpcFailure::RevisionConflict))
        ));
        // A strictly newer grant remains an explicit reauthorization.
        let next = Ticket::sign(claims([9; 32], 2), &root).unwrap();
        assert!(members.apply(next, 1000, now).unwrap());
        assert_eq!(members.resources(), 1);
        assert_eq!(members.retired_resources(), 0);
        assert!(members.ticket(&id).is_some());
    }

    #[test]
    fn revoked_permanent_and_finite_tickets_reap_after_one_full_ticket_lifetime() {
        let root = authority(1);
        let mut members = table();
        let id = node_id(&[9; 32]);
        let mut revoked = claims([9; 32], 2);
        revoked.revoked = true;
        revoked.relay = false;
        revoked.data = false;
        let revoked = Ticket::sign(revoked, &root).unwrap();
        members.apply(revoked.clone(), 1000, 0).unwrap();
        assert_eq!(members.expire(1000, 0), vec![id]);
        let wall = 1000 + TICKET_TTL_MAX;
        let now = TICKET_TTL_MAX * 1000;
        assert_eq!(members.reap_retired(wall, now, |_| true), vec![id]);
        assert!(!members.apply(revoked.clone(), 1000, now).unwrap());
        assert!(members.has_history(&id));
        let stale = Ticket::sign(claims([9; 32], 1), &root).unwrap();
        assert!(matches!(
            members.apply(stale, 1000, now),
            Err(Error::Rpc(RpcFailure::StaleRevision))
        ));

        let mut permanent = claims([10; 32], 1);
        permanent.expires = u64::MAX;
        let permanent = Ticket::sign(permanent, &root).unwrap();
        let permanent_id = node_id(&[10; 32]);
        members.apply(permanent, 1000, 10_000).unwrap();
        members.expire(1000, 10_001);
        assert!(members.reap_retired(wall, now, |_| true).is_empty());
        assert!(
            members
                .reap_retired(
                    u64::MAX - TICKET_TTL_MAX,
                    now + TICKET_TTL_MAX * 1000,
                    |_| true,
                )
                .is_empty()
        );
        assert!(members.has_history(&permanent_id));
    }

    #[test]
    fn restore_floor_clamps_the_clock_before_live_count_and_deadline_anchor() {
        let root = authority(1);
        let mut members = table();
        for index in 0..MAX_MEMBERS {
            let ticket = Ticket::sign(claims(subject(index, 1), 1), &root).unwrap();
            members.apply(ticket, 1000, 0).unwrap();
        }
        assert_eq!(members.expire(1000, 60_000).len(), MAX_MEMBERS);
        // The raw now is behind the table clock; the clamped clock has already expired
        // every old member, so the restored proven floor fits.
        let fresh = Ticket::sign(claims(subject(MAX_MEMBERS, 3), 1), &root).unwrap();
        members
            .restore_floor(fresh.clone(), true, false, 1000, 0)
            .unwrap();
        let id = node_id(&subject(MAX_MEMBERS, 3));
        assert!(members.get(&id, 1000, 60_000).is_ok());
        assert!(matches!(
            members.restore_floor(fresh, true, false, 1000, 0),
            Err(Error::Membership(crate::MembershipError::DuplicateFloor))
        ));
    }

    #[test]
    fn equal_ticket_promotes_a_pending_floor_only_inside_its_lease() {
        let root = authority(1);
        let ticket = Ticket::sign(claims([9; 32], 3), &root).unwrap();
        let id = node_id(&[9; 32]);
        let mut expired = table();
        expired
            .restore_floor(ticket.clone(), false, false, 1000, 0)
            .unwrap();
        // Wall time is still valid, but the monotonic lease is over.
        assert!(!expired.apply(ticket.clone(), 1000, 60_000).unwrap());
        assert!(expired.get(&id, 1000, 60_000).is_err());
        assert!(expired.ticket(&id).is_some());
        // A pending floor is never collected while still inside its lease, even after a
        // long wall-clock jump.
        assert!(
            expired
                .reap_retired(1000 + 2 * TICKET_TTL_MAX, 59_999, |_| true)
                .is_empty()
        );
        let wall = 1060 + TICKET_TTL_MAX;
        let now = 60_000 + TICKET_TTL_MAX * 1000;
        assert!(expired.reap_retired(wall, now - 1, |_| true).is_empty());
        assert_eq!(expired.reap_retired(wall, now, |_| true), vec![id]);
        assert!(expired.has_history(&id));

        let mut live = table();
        live.restore_floor(ticket.clone(), false, false, 1000, 0)
            .unwrap();
        assert!(live.apply(ticket, 1000, 59_999).unwrap());
        assert!(live.get(&id, 1000, 59_999).is_ok());
    }
}

#[cfg(test)]
mod expiry_regression_tests {
    use super::*;
    #[test]
    fn an_observed_expiry_cannot_be_undone_by_a_wall_clock_rollback_and_same_ticket() {
        let root = Identity::generate().unwrap();
        let subject = Identity::generate().unwrap();
        let claims = TicketClaims {
            network: [6; 6],
            subject: subject.public(),
            revision: 1,
            not_before: 1000,
            expires: 1060,
            relay: true,
            data: true,
            revoked: false,
        };
        let ticket = Ticket::sign(claims, &root).unwrap();
        let mut members = Members::new([6; 6], vec![root.public()]).unwrap();
        members.apply(ticket.clone(), 1000, 0).unwrap();
        assert_eq!(members.expire(1060, 1), vec![subject.id()]);
        assert!(members.get(&subject.id(), 1000, 2).is_err());
        assert!(!members.apply(ticket, 1000, 2).unwrap());
        assert!(members.trust(1000, 2).member(&subject.id()).is_err());
    }

    #[test]
    fn finite_membership_churn_past_both_tables_keeps_admitting_fresh_subjects() {
        let root = Identity::generate().unwrap();
        let mut members = Members::new([7; 6], vec![root.public()]).unwrap();
        let wall0 = 1_000_000u64;
        let mut wall = wall0;
        let mut now = 0u64;
        // Cycle more than entries (MAX_MEMBER_SLOTS) + retired (MAX_MEMBER_SLOTS) subjects.
        for i in 0..(2 * MAX_MEMBER_SLOTS + 32) {
            let mut subject = [0u8; 32];
            subject[..8].copy_from_slice(&(i as u64 + 1).to_be_bytes());
            let ticket = Ticket::sign(
                TicketClaims {
                    network: [7; 6],
                    subject,
                    revision: 1,
                    not_before: wall,
                    expires: wall + 60,
                    relay: true,
                    data: true,
                    revoked: false,
                },
                &root,
            )
            .unwrap();
            assert!(members.apply(ticket, wall, now).unwrap());
            wall += 60;
            now += 60_000;
            members.expire(wall, now);
            members.reap_retired(wall + 3600, now + 3_600_000, |_| true);
            wall += 3600;
            now += 3_600_000;
        }
        assert_eq!(members.resources(), 0);
        assert!(members.retired_resources() <= MAX_MEMBER_SLOTS);
    }
}
