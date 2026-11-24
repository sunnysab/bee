//! Bounded causal ACL state. Callers persist a candidate before publishing its decisions.
//! Neither accepting an event nor restoring its bytes installs a member, session or path.
use super::{Kind, Record};
use crate::{
    Error, NetworkId, Result,
    identity::node_id,
    membership::{Members, Ticket},
};
use std::collections::{BTreeMap, BTreeSet};

pub const MAX_EVENTS: usize = 1024;
pub const MAX_KEY_EVENTS: usize = 128;
pub const MAX_PARENTS: usize = 16;
pub type Id = [u8; 32];

/// The exact 52-byte service PolicyKey, not an IP address or an authentication credential.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Key {
    pub resource_kind: u8,
    pub resource: [u8; 16],
    pub subject_kind: u8,
    pub subject: Id,
    pub action: u8,
    pub direction: u8,
}
impl Key {
    pub fn guest_epoch() -> Self {
        Self {
            resource_kind: 4,
            resource: [0; 16],
            subject_kind: 4,
            subject: [0; 32],
            action: 4,
            direction: 0,
        }
    }
    pub fn validate(&self) -> Result<()> {
        let grouped = matches!(self.subject_kind, 3..=5);
        if !(1..=5).contains(&self.subject_kind) || grouped != (self.subject == [0; 32]) {
            return Err(Error::Invalid("BAD_POLICY_SUBJECT"));
        }
        if self.resource_kind == 4 {
            return if *self == Self::guest_epoch() {
                Ok(())
            } else {
                Err(Error::Invalid("BAD_POLICY_SCOPE"))
            };
        }
        if self.resource == [0; 16] {
            return Err(Error::Invalid("BAD_POLICY_RESOURCE"));
        }
        let allowed = match (self.resource_kind, self.action, self.direction) {
            (1, 1, 1) => matches!(self.subject_kind, 1 | 3),
            (1, 1, 2) => matches!(self.subject_kind, 2 | 4),
            (1, 1, 4) => self.subject_kind == 5,
            (2, 1, 3) | (3, 2, 4) => matches!(self.subject_kind, 1 | 3),
            (1, 3, 1 | 2 | 4) => matches!(self.subject_kind, 1 | 3),
            (2, 3, 3) => matches!(self.subject_kind, 2 | 4),
            _ => false,
        };
        if !allowed {
            return Err(Error::Invalid("BAD_POLICY_SCOPE"));
        }
        Ok(())
    }
    fn bytes(self) -> Vec<u8> {
        let mut out = vec![self.resource_kind];
        out.extend(self.resource);
        out.push(self.subject_kind);
        out.extend(self.subject);
        out.extend([self.action, self.direction]);
        out
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Effect {
    Allow = 1,
    Deny = 2,
    Revoke = 3,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Event {
    pub key: Key,
    pub effect: Effect,
    pub parents: Vec<Id>,
}
impl Event {
    pub fn encode_body(&self) -> Result<Vec<u8>> {
        self.key.validate()?;
        if self.parents.len() > MAX_PARENTS
            || self.parents.contains(&[0; 32])
            || self.parents.windows(2).any(|p| p[0] >= p[1])
        {
            return Err(Error::Invalid("BAD_POLICY_PARENTS"));
        }
        let mut out = self.key.bytes();
        out.extend([self.effect as u8, self.parents.len() as u8]);
        for p in &self.parents {
            out.extend(p);
        }
        Ok(out)
    }
    pub fn decode_body(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < 54 {
            return Err(Error::Invalid("BAD_POLICY_LENGTH"));
        }
        let count = bytes[53] as usize;
        if count > MAX_PARENTS || bytes.len() != 54 + 32 * count {
            return Err(Error::Invalid("BAD_POLICY_LENGTH"));
        }
        let event = Self {
            key: Key {
                resource_kind: bytes[0],
                resource: bytes[1..17].try_into().expect("checked length"),
                subject_kind: bytes[17],
                subject: bytes[18..50].try_into().expect("checked length"),
                action: bytes[50],
                direction: bytes[51],
            },
            effect: match bytes[52] {
                1 => Effect::Allow,
                2 => Effect::Deny,
                3 => Effect::Revoke,
                _ => return Err(Error::Invalid("BAD_POLICY_EFFECT")),
            },
            parents: bytes[54..].as_chunks::<32>().0.to_vec(),
        };
        event.encode_body()?;
        Ok(event)
    }
}
/// Persist this public fact, including whether expiry or historical-only status was observed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Snapshot {
    pub record: Record,
    pub ticket: Ticket,
    pub expired: bool,
    pub historical: bool,
}
#[derive(Clone)]
struct Entry {
    fact: Snapshot,
    event: Event,
    deadline: u64,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Apply {
    Inserted,
    Duplicate,
    Conflict,
    CapacityDenied,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Decision {
    Absent,
    Allow(Id),
    Denied,
    Conflict,
    Unresolved,
    Expired,
    IssuerInvalid,
    Unavailable,
}

/// Finite no-GC policy DAG. CapacityDenied mutates only the fail-closed unavailable flag.
#[derive(Clone)]
pub struct State {
    network: NetworkId,
    entries: BTreeMap<Id, Entry>,
    clock: u64,
    wall: u64,
    unavailable: bool,
}
impl State {
    pub fn new(network: NetworkId) -> Result<Self> {
        if network == [0; 32] {
            return Err(Error::Invalid("ZERO_NETWORK"));
        }
        Ok(Self {
            network,
            entries: BTreeMap::new(),
            clock: 0,
            wall: 0,
            unavailable: false,
        })
    }
    pub fn len(&self) -> usize {
        self.entries.len()
    }
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
    pub fn unavailable(&self) -> bool {
        self.unavailable
    }
    pub(super) fn channel_record(&self, id: Id) -> Option<&Record> {
        self.entries.get(&id).map(|entry| &entry.fact.record)
    }
    pub(super) fn channel_deadline(&self, id: &Id) -> Option<u64> {
        self.entries.get(id).map(|entry| entry.deadline)
    }

    pub fn snapshot(&self) -> Vec<Snapshot> {
        self.entries.values().map(|e| e.fact.clone()).collect()
    }
    fn parse(&self, r: &Record) -> Result<Event> {
        if r.claims.kind != Kind::Policy {
            return Err(Error::Invalid("NOT_POLICY"));
        }
        let event = Event::decode_body(&r.body)?;
        r.verify_signature(self.network)?;
        Ok(event)
    }
    fn current(r: &Record, members: &Members, wall: u64, now: u64) -> bool {
        members.get(&node_id(&r.origin), wall, now).is_ok_and(|m| {
            m.network == r.claims.network
                && m.subject == r.origin
                && m.revision == r.claims.issuer_revision
                && r.claims.issued >= m.not_before
                && r.claims.issued < m.expires
        })
    }
    fn deadline(r: &Record, wall: u64, now: u64) -> u64 {
        if r.claims.expires == u64::MAX {
            u64::MAX
        } else {
            now.saturating_add(r.claims.expires.saturating_sub(wall).saturating_mul(1000))
        }
    }
    pub fn tick(&mut self, wall: u64, now: u64) {
        self.clock = self.clock.max(now);
        self.wall = self.wall.max(wall);
        let wall = self.wall;
        for entry in self.entries.values_mut() {
            if wall >= entry.fact.record.claims.expires || self.clock >= entry.deadline {
                entry.fact.expired = true;
            }
        }
    }
    /// Signature plus currently active member authorization; a Guest signing identical fields fails here.
    pub fn accept(&mut self, r: Record, members: &Members, wall: u64, now: u64) -> Result<Apply> {
        self.tick(wall, now);
        let wall = self.wall;
        let event = self.parse(&r)?;
        r.check_time(wall)?;
        let ticket = members
            .ticket(&node_id(&r.origin))
            .ok_or(Error::Invalid("POLICY_ISSUER_NOT_CURRENT_MEMBER"))?
            .clone();
        if r.claims.issued < ticket.claims.not_before || r.claims.issued >= ticket.claims.expires {
            return Err(Error::Invalid("POLICY_ISSUED_OUTSIDE_MEMBERSHIP"));
        }
        if !Self::current(&r, members, wall, now.max(self.clock)) {
            return Err(Error::Invalid("POLICY_ISSUER_NOT_CURRENT_MEMBER"));
        }
        self.insert(
            Snapshot {
                record: r,
                ticket,
                expired: false,
                historical: false,
            },
            event,
            wall,
            now,
        )
    }
    /// A former member's record is usable only as an exact requested ancestor, never as a new head.
    pub fn accept_historical(
        &mut self,
        r: Record,
        ticket: Ticket,
        members: &Members,
        wall: u64,
        now: u64,
    ) -> Result<Apply> {
        let event = self.parse(&r)?;
        self.tick(wall, now);
        let wall = self.wall;
        Self::proof(&r, &ticket, members)?;
        let id = r.id()?;
        if !self.entries.contains_key(&id) && !self.wanted(id, members, wall, now.max(self.clock)) {
            return Err(Error::Invalid("HISTORICAL_PARENT_NOT_REQUESTED"));
        }
        if Self::current(&r, members, wall, self.clock) && r.check_time(wall).is_ok() {
            return self.accept(r, members, wall, self.clock);
        }
        self.insert(
            Snapshot {
                record: r,
                ticket,
                expired: false,
                historical: true,
            },
            event,
            wall,
            now,
        )
    }
    fn proof(r: &Record, ticket: &Ticket, members: &Members) -> Result<()> {
        members.verify_historical_ticket(ticket, r.claims.issued)?;
        if ticket.claims.network != r.claims.network
            || ticket.claims.subject != r.origin
            || ticket.claims.revision != r.claims.issuer_revision
            || ticket.claims.revoked
        {
            return Err(Error::Invalid("BAD_HISTORICAL_MEMBER_PROOF"));
        }
        Ok(())
    }
    fn insert(&mut self, mut fact: Snapshot, event: Event, wall: u64, now: u64) -> Result<Apply> {
        if self.unavailable {
            return Err(Error::Invalid("POLICY_UNAVAILABLE"));
        }
        let id = fact.record.id()?;
        if let Some(old) = self.entries.get(&id) {
            return if old.fact.record == fact.record {
                Ok(Apply::Duplicate)
            } else {
                Err(Error::Invalid("POLICY_ID_CONFLICT"))
            };
        }
        if self.entries.len() >= MAX_EVENTS
            || self
                .entries
                .values()
                .filter(|e| e.event.key == event.key)
                .count()
                >= MAX_KEY_EVENTS
        {
            self.unavailable = true;
            return Ok(Apply::CapacityDenied);
        }
        let conflict = self.entries.values().any(|e| {
            e.event.key == event.key
                && e.fact.record.origin == fact.record.origin
                && e.fact.record.claims.sequence == fact.record.claims.sequence
        });
        self.clock = self.clock.max(now);
        let deadline = Self::deadline(&fact.record, wall, self.clock);
        fact.expired |= wall >= fact.record.claims.expires || self.clock >= deadline;
        self.entries.insert(
            id,
            Entry {
                fact,
                event,
                deadline,
            },
        );
        Ok(if conflict {
            Apply::Conflict
        } else {
            Apply::Inserted
        })
    }
    fn wanted(&self, id: Id, members: &Members, wall: u64, now: u64) -> bool {
        let mut pending = Vec::new();
        let mut visited = BTreeSet::new();
        for entry in self.entries.values().filter(|e| {
            !e.fact.historical
                && !e.fact.expired
                && Self::current(&e.fact.record, members, wall, now)
        }) {
            pending.extend(entry.event.parents.iter().copied());
        }
        while let Some(next) = pending.pop() {
            if next == id {
                return true;
            }
            if visited.insert(next)
                && let Some(e) = self.entries.get(&next)
            {
                pending.extend(e.event.parents.iter().copied());
            }
        }
        false
    }
    pub fn frontier(&self, key: Key, members: &Members, wall: u64, now: u64) -> Vec<Id> {
        let wall = wall.max(self.wall);
        let now = now.max(self.clock);
        let referenced: BTreeSet<_> = self
            .entries
            .values()
            .filter(|e| {
                e.event.key == key
                    && (e.event.effect != Effect::Allow
                        || (!e.fact.expired
                            && now < e.deadline
                            && e.fact.record.check_time(wall).is_ok()
                            && Self::current(&e.fact.record, members, wall, now)))
            })
            .flat_map(|e| e.event.parents.iter().copied())
            .collect();
        self.entries
            .iter()
            .filter(|(id, e)| e.event.key == key && !referenced.contains(*id))
            .map(|(id, _)| *id)
            .collect()
    }
    fn complete(&self, root: Id, key: Key) -> Decision {
        let mut stack = vec![(root, false)];
        let mut visiting = BTreeSet::new();
        let mut done = BTreeSet::new();
        while let Some((id, exit)) = stack.pop() {
            if exit {
                visiting.remove(&id);
                done.insert(id);
                continue;
            }
            if done.contains(&id) {
                continue;
            }
            let Some(entry) = self.entries.get(&id) else {
                return Decision::Unresolved;
            };
            if entry.event.key != key || !visiting.insert(id) {
                return Decision::Conflict;
            }
            stack.push((id, true));
            for parent in entry.event.parents.iter().rev() {
                stack.push((*parent, false));
            }
        }
        Decision::Allow(root)
    }
    /// Evaluates one exact key only; caller combines the specific/group keys as frozen in ADR §3a.
    pub fn decision(&mut self, key: Key, members: &Members, wall: u64, now: u64) -> Decision {
        self.tick(wall, now);
        if self.unavailable {
            return Decision::Unavailable;
        }
        if key.validate().is_err() {
            return Decision::Denied;
        }

        let heads = self.frontier(key, members, self.wall, self.clock);
        if heads.is_empty() {
            return if self.entries.values().any(|e| e.event.key == key) {
                Decision::Unresolved
            } else {
                Decision::Absent
            };
        }
        if heads
            .iter()
            .any(|id| self.entries[id].event.effect != Effect::Allow)
        {
            return Decision::Denied;
        }
        if heads.iter().all(|id| self.entries[id].fact.expired) {
            return Decision::Expired;
        }
        if heads.len() != 1 {
            return Decision::Conflict;
        }
        let id = heads[0];
        let head = &self.entries[&id];
        let r = &head.fact.record;
        if self.entries.values().any(|e| {
            e.event.key == key
                && e.fact.record.origin == r.origin
                && (e.fact.record.claims.sequence > r.claims.sequence
                    || (e.fact.record.claims.sequence == r.claims.sequence && e.fact.record != *r))
        }) {
            return Decision::Conflict;
        }
        if head.fact.expired {
            return Decision::Expired;
        }
        if !Self::current(r, members, self.wall, self.clock) {
            return Decision::IssuerInvalid;
        }
        if r.check_time(self.wall).is_err() {
            return Decision::Unresolved;
        }
        self.complete(id, key)
    }
    /// ACL-only specific/group lookup. An Allow is not a Grant, member role or Path permission.
    pub fn authorize(&mut self, key: Key, members: &Members, wall: u64, now: u64) -> Decision {
        let specific = self.decision(key, members, wall, now);
        let group_kind = match key.subject_kind {
            1 => 3,
            2 => 4,
            _ => return specific,
        };
        let group = self.decision(
            Key {
                subject_kind: group_kind,
                subject: [0; 32],
                ..key
            },
            members,
            wall,
            now,
        );
        for decision in [specific, group] {
            if !matches!(decision, Decision::Absent | Decision::Allow(_)) {
                return decision;
            }
        }
        if matches!(specific, Decision::Allow(_)) {
            specific
        } else {
            group
        }
    }

    /// Restores accepted public facts, never active sessions or an authorization without re-evaluation.
    pub fn restore(
        network: NetworkId,
        rows: Vec<Snapshot>,
        unavailable: bool,
        members: &Members,
        wall: u64,
        now: u64,
    ) -> Result<Self> {
        let mut state = Self::new(network)?;
        if rows.len() > MAX_EVENTS {
            return Err(Error::Invalid("POLICY_RESTORE_CAPACITY"));
        }
        for row in rows {
            let event = state.parse(&row.record)?;
            Self::proof(&row.record, &row.ticket, members)?;
            if matches!(
                state.insert(row, event, wall, now)?,
                Apply::Duplicate | Apply::CapacityDenied
            ) {
                return Err(Error::Invalid("BAD_POLICY_RESTORE"));
            }
        }
        // Unknown/cross-key dependencies stay fail-closed at evaluation, independent of arrival order.
        state.unavailable = unavailable;
        state.tick(wall, now);
        Ok(state)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{identity::Identity, membership::TicketClaims};
    const NET: NetworkId = [0x6a; 32];
    const WALL: u64 = 1_800_000_000;
    fn lab() -> (Identity, Vec<Identity>, Members) {
        let root = Identity::generate().unwrap();
        let actors = (0..3)
            .map(|_| Identity::generate().unwrap())
            .collect::<Vec<_>>();
        let mut members = Members::new(NET, vec![root.public()]).unwrap();
        for actor in &actors[..2] {
            members
                .apply(ticket(&root, actor, 1, false), WALL, 0)
                .unwrap();
        }
        (root, actors, members)
    }
    fn ticket(root: &Identity, actor: &Identity, revision: u64, revoked: bool) -> Ticket {
        Ticket::sign(
            TicketClaims {
                network: NET,
                subject: actor.public(),
                revision,
                not_before: WALL,
                expires: WALL + 3600,
                relay: !revoked,
                data: false,
                revoked,
            },
            root,
        )
        .unwrap()
    }
    fn key() -> Key {
        Key {
            resource_kind: 1,
            resource: [1; 16],
            subject_kind: 4,
            subject: [0; 32],
            action: 1,
            direction: 2,
        }
    }
    fn event(who: &Identity, sequence: u64, effect: Effect, mut parents: Vec<Id>) -> Record {
        parents.sort();
        Record::signed(
            who,
            super::super::Claims {
                kind: Kind::Policy,
                network: NET,
                issuer_revision: 1,
                sequence,
                issued: WALL,
                not_before: WALL,
                expires: WALL + 60,
            },
            Event {
                key: key(),
                effect,
                parents,
            }
            .encode_body()
            .unwrap(),
        )
        .unwrap()
    }
    #[test]
    fn two_members_can_administer_but_guest_cannot() {
        let (_, a, m) = lab();
        let mut s = State::new(NET).unwrap();
        let first = event(&a[0], 1, Effect::Allow, vec![]);
        s.accept(first.clone(), &m, WALL, 0).unwrap();
        assert_eq!(
            s.decision(key(), &m, WALL, 0),
            Decision::Allow(first.id().unwrap())
        );
        let second = event(&a[1], 1, Effect::Deny, vec![first.id().unwrap()]);
        s.accept(second, &m, WALL, 0).unwrap();
        assert_eq!(s.decision(key(), &m, WALL, 0), Decision::Denied);
        let before = s.len();
        assert!(
            s.accept(event(&a[2], 1, Effect::Allow, vec![]), &m, WALL, 0)
                .is_err()
        );
        assert_eq!(s.len(), before);
    }
    #[test]
    fn concurrent_allow_deny_and_replay_converge_in_either_order() {
        let (_, a, m) = lab();
        let base = event(&a[0], 1, Effect::Allow, vec![]);
        let allow = event(&a[0], 2, Effect::Allow, vec![base.id().unwrap()]);
        let deny = event(&a[1], 1, Effect::Revoke, vec![base.id().unwrap()]);
        let mut left = State::new(NET).unwrap();
        let mut right = left.clone();
        for r in [&base, &allow, &deny] {
            left.accept(r.clone(), &m, WALL, 0).unwrap();
        }
        for r in [&deny, &allow, &base] {
            right.accept(r.clone(), &m, WALL, 0).unwrap();
        }
        assert_eq!(
            left.frontier(key(), &m, WALL, 1),
            right.frontier(key(), &m, WALL, 1)
        );
        assert_eq!(left.decision(key(), &m, WALL, 0), Decision::Denied);
        assert_eq!(right.decision(key(), &m, WALL, 0), Decision::Denied);
        left.accept(base.clone(), &m, WALL + 1, 1000).unwrap();
        assert_eq!(left.decision(key(), &m, WALL + 1, 1000), Decision::Denied);
        let merged = event(&a[0], 3, Effect::Allow, left.frontier(key(), &m, WALL, 1));
        left.accept(merged.clone(), &m, WALL, 0).unwrap();
        right.accept(merged.clone(), &m, WALL, 0).unwrap();
        assert_eq!(
            left.decision(key(), &m, WALL, 0),
            Decision::Allow(merged.id().unwrap())
        );
        assert_eq!(
            right.decision(key(), &m, WALL, 0),
            Decision::Allow(merged.id().unwrap())
        );
    }
    #[test]
    fn missing_parents_never_allow_and_expiry_cannot_fall_back() {
        let (_, a, m) = lab();
        let root = event(&a[0], 1, Effect::Allow, vec![]);
        let next = event(&a[1], 1, Effect::Allow, vec![root.id().unwrap()]);
        let mut s = State::new(NET).unwrap();
        s.accept(next.clone(), &m, WALL, 0).unwrap();
        assert_eq!(s.decision(key(), &m, WALL, 0), Decision::Unresolved);
        s.accept(root, &m, WALL, 0).unwrap();
        assert_eq!(
            s.decision(key(), &m, WALL, 0),
            Decision::Allow(next.id().unwrap())
        );
        assert_eq!(s.decision(key(), &m, WALL + 60, 60_000), Decision::Expired);
        assert_eq!(s.decision(key(), &m, WALL, 60_001), Decision::Expired);
    }
    #[test]
    fn revocation_renewal_and_historical_parent_are_not_membership() {
        let (root, a, mut m) = lab();
        let old = event(&a[0], 1, Effect::Allow, vec![]);
        let old_ticket = m.ticket(&a[0].id()).unwrap().clone();
        let mut s = State::new(NET).unwrap();
        s.accept(old.clone(), &m, WALL, 0).unwrap();
        m.apply(ticket(&root, &a[0], 2, true), WALL, 1).unwrap();
        assert_eq!(s.decision(key(), &m, WALL, 1), Decision::IssuerInvalid);
        assert!(
            s.accept(event(&a[0], 2, Effect::Allow, vec![]), &m, WALL, 1)
                .is_err()
        );
        let child = event(&a[1], 1, Effect::Allow, vec![old.id().unwrap()]);
        let mut remote = State::new(NET).unwrap();
        assert!(
            remote
                .accept_historical(old.clone(), old_ticket.clone(), &m, WALL, 1)
                .is_err()
        );
        remote.accept(child.clone(), &m, WALL, 1).unwrap();
        assert_eq!(remote.decision(key(), &m, WALL, 1), Decision::Unresolved);
        remote
            .accept_historical(old, old_ticket, &m, WALL, 1)
            .unwrap();
        assert_eq!(
            remote.decision(key(), &m, WALL, 1),
            Decision::Allow(child.id().unwrap())
        );
        assert!(m.get(&a[0].id(), WALL, 1).is_err());
    }
    #[test]
    fn restart_keeps_denied_and_expired_heads_and_duplicate_does_not_renew() {
        let (_root, a, m) = lab();
        let mut s = State::new(NET).unwrap();
        let r = event(&a[0], 1, Effect::Allow, vec![]);
        s.accept(r.clone(), &m, WALL, 0).unwrap();
        assert_eq!(
            s.accept(r.clone(), &m, WALL + 59, 59_000).unwrap(),
            Apply::Duplicate
        );
        s.tick(WALL + 60, 60_000);
        let mut restored = State::restore(NET, s.snapshot(), false, &m, WALL, 0).unwrap();
        assert_eq!(restored.decision(key(), &m, WALL, 0), Decision::Expired);
        let deny = event(&a[1], 1, Effect::Deny, vec![r.id().unwrap()]);
        let mut s = State::new(NET).unwrap();
        s.accept(r, &m, WALL, 0).unwrap();
        s.accept(deny, &m, WALL, 0).unwrap();
        let mut restored = State::restore(NET, s.snapshot(), false, &m, WALL, 0).unwrap();
        assert_eq!(restored.decision(key(), &m, WALL, 0), Decision::Denied);
    }
    #[test]
    fn same_sequence_equivocation_requires_a_fresh_merge() {
        let (_, a, m) = lab();
        let mut s = State::new(NET).unwrap();
        let first = event(&a[0], 1, Effect::Allow, vec![]);
        let equivocation = event(&a[0], 1, Effect::Allow, vec![first.id().unwrap()]);
        s.accept(first, &m, WALL, 0).unwrap();
        assert_eq!(
            s.accept(equivocation, &m, WALL, 0).unwrap(),
            Apply::Conflict
        );
        assert_eq!(s.decision(key(), &m, WALL, 0), Decision::Conflict);
        let merge = event(&a[1], 1, Effect::Allow, s.frontier(key(), &m, WALL, 1));
        s.accept(merge.clone(), &m, WALL, 0).unwrap();
        assert_eq!(
            s.decision(key(), &m, WALL, 0),
            Decision::Allow(merge.id().unwrap())
        );
    }
    #[test]
    fn capacity_is_fail_closed_and_invalid_inputs_do_not_consume_it() {
        let (_, a, m) = lab();
        let mut s = State::new(NET).unwrap();
        let mut parents = vec![];
        for i in 1..=MAX_KEY_EVENTS {
            let r = event(&a[0], i as u64, Effect::Allow, parents);
            parents = vec![r.id().unwrap()];
            s.accept(r, &m, WALL, 0).unwrap();
        }
        assert!(
            s.accept(
                event(&a[2], 999, Effect::Deny, parents.clone()),
                &m,
                WALL,
                0
            )
            .is_err()
        );
        assert!(!s.unavailable());
        assert_eq!(
            s.accept(event(&a[1], 1, Effect::Deny, parents), &m, WALL, 0)
                .unwrap(),
            Apply::CapacityDenied
        );
        assert_eq!(s.len(), MAX_KEY_EVENTS);
        assert_eq!(s.decision(key(), &m, WALL, 0), Decision::Unavailable);
    }
    #[test]
    fn body_codec_rejects_wrong_scope_counts_sorting_and_trailing() {
        let e = Event {
            key: key(),
            effect: Effect::Allow,
            parents: vec![[1; 32], [2; 32]],
        };
        let bytes = e.encode_body().unwrap();
        assert_eq!(Event::decode_body(&bytes).unwrap(), e);
        for n in 0..bytes.len() {
            assert!(Event::decode_body(&bytes[..n]).is_err());
        }
        let mut b = bytes.clone();
        b.push(0);
        assert!(Event::decode_body(&b).is_err());
        let mut b = bytes.clone();
        b[53] = 17;
        assert!(Event::decode_body(&b).is_err());
        let mut b = bytes.clone();
        b[86..118].fill(1);
        assert!(Event::decode_body(&b).is_err());
        let mut b = bytes;
        b[51] = 0;
        assert!(Event::decode_body(&b).is_err());
        assert!(Key::guest_epoch().validate().is_ok());
    }
    #[test]
    fn wrong_network_signature_and_historical_proof_do_not_allocate_events() {
        let (root, a, m) = lab();
        let mut s = State::new(NET).unwrap();
        let mut r = event(&a[0], 1, Effect::Allow, vec![]);
        r.signature[0] ^= 1;
        assert!(s.accept(r, &m, WALL, 0).is_err());
        let mut r = event(&a[0], 1, Effect::Allow, vec![]);
        r.claims.network = [9; 32];
        assert!(s.accept(r, &m, WALL, 0).is_err());
        assert_eq!(s.len(), 0);
        let parent = event(&a[0], 1, Effect::Allow, vec![]);
        let child = event(&a[1], 1, Effect::Allow, vec![parent.id().unwrap()]);
        s.accept(child, &m, WALL, 0).unwrap();
        let count = s.len();
        assert!(
            s.accept_historical(parent.clone(), ticket(&root, &a[1], 1, false), &m, WALL, 0)
                .is_err()
        );
        assert!(
            s.accept_historical(parent, ticket(&root, &a[0], 2, false), &m, WALL, 0)
                .is_err()
        );
        assert_eq!(s.len(), count);
        let mut invalid = key();
        invalid.direction = 0;
        assert_eq!(s.decision(invalid, &m, WALL, 0), Decision::Denied);
    }
    #[test]
    fn rejected_expired_duplicate_still_observes_trusted_time() {
        let (_, a, m) = lab();
        let mut s = State::new(NET).unwrap();
        let r = event(&a[0], 1, Effect::Allow, vec![]);
        s.accept(r.clone(), &m, WALL, 0).unwrap();
        assert!(s.accept(r, &m, WALL + 60, 60_000).is_err());
        assert_eq!(s.decision(key(), &m, WALL, 0), Decision::Expired);
    }
    #[test]
    fn total_capacity_is_bounded_across_independent_keys() {
        let (_, a, m) = lab();
        let mut s = State::new(NET).unwrap();
        for bucket in 0..8u8 {
            let mut parents = vec![];
            for number in 1..=MAX_KEY_EVENTS {
                let mut r = event(
                    &a[0],
                    (bucket as u64) * 128 + number as u64,
                    Effect::Allow,
                    vec![],
                );
                let mut e = Event::decode_body(&r.body).unwrap();
                e.key.resource[0] = bucket + 1;
                e.parents = parents;
                r = Record::signed(&a[0], r.claims, e.encode_body().unwrap()).unwrap();
                parents = vec![r.id().unwrap()];
                s.accept(r, &m, WALL, 0).unwrap();
            }
        }
        assert_eq!(s.len(), MAX_EVENTS);
        let mut r = event(&a[1], 1, Effect::Deny, vec![]);
        let mut e = Event::decode_body(&r.body).unwrap();
        e.key.resource[0] = 99;
        r = Record::signed(&a[1], r.claims, e.encode_body().unwrap()).unwrap();
        assert_eq!(s.accept(r, &m, WALL, 0).unwrap(), Apply::CapacityDenied);
        assert_eq!(s.len(), MAX_EVENTS);
        assert!(s.unavailable());
    }
    #[test]
    fn group_lookup_is_deterministic_and_never_overrides_specific_deny() {
        let (_, a, m) = lab();
        let mut s = State::new(NET).unwrap();
        let group = event(&a[0], 1, Effect::Allow, vec![]);
        s.accept(group.clone(), &m, WALL, 0).unwrap();
        let specific = Key {
            subject_kind: 2,
            subject: [0x33; 32],
            ..key()
        };
        assert_eq!(
            s.authorize(specific, &m, WALL, 0),
            Decision::Allow(group.id().unwrap())
        );
        let mut e = Event::decode_body(&group.body).unwrap();
        e.key = specific;
        e.effect = Effect::Deny;
        let deny = Record::signed(&a[1], group.claims.clone(), e.encode_body().unwrap()).unwrap();
        s.accept(deny, &m, WALL, 0).unwrap();
        assert_eq!(s.authorize(specific, &m, WALL, 0), Decision::Denied);
    }
    #[test]
    fn issuance_must_fall_inside_the_current_membership_ticket() {
        let (_, a, m) = lab();
        let mut r = event(&a[0], 1, Effect::Allow, vec![]);
        r.claims.issued = WALL - 1;
        r = Record::signed(&a[0], r.claims, r.body).unwrap();
        let mut s = State::new(NET).unwrap();
        assert!(matches!(
            s.accept(r, &m, WALL, 0),
            Err(Error::Invalid("POLICY_ISSUED_OUTSIDE_MEMBERSHIP"))
        ));
        assert!(s.is_empty());
    }
    #[test]
    fn historical_allow_dependency_must_not_hide_an_active_deny() {
        let (root, a, mut m) = lab();
        m.apply(ticket(&root, &a[2], 1, false), WALL, 0).unwrap();
        let proof = m.ticket(&a[0].id()).unwrap().clone();
        let deny = event(&a[1], 1, Effect::Deny, vec![]);
        let hidden = event(&a[0], 2, Effect::Allow, vec![deny.id().unwrap()]);
        let waiting = event(&a[2], 1, Effect::Allow, vec![hidden.id().unwrap()]);
        let mut s = State::new(NET).unwrap();
        s.accept(deny.clone(), &m, WALL, 0).unwrap();
        s.accept(waiting, &m, WALL, 0).unwrap();
        assert_eq!(s.decision(key(), &m, WALL, 0), Decision::Denied);
        m.apply(ticket(&root, &a[0], 2, true), WALL, 1).unwrap();
        s.accept_historical(hidden, proof, &m, WALL, 1).unwrap();
        assert_eq!(s.decision(key(), &m, WALL, 1), Decision::Denied);
        assert!(s.frontier(key(), &m, WALL, 1).contains(&deny.id().unwrap()));
    }
    #[test]
    fn historical_arrival_order_converges_and_only_a_fresh_merge_clears_deny() {
        let (root, a, mut m) = lab();
        m.apply(ticket(&root, &a[2], 1, false), WALL, 0).unwrap();
        let proof = m.ticket(&a[0].id()).unwrap().clone();
        let deny = event(&a[1], 1, Effect::Deny, vec![]);
        let old = event(&a[0], 2, Effect::Allow, vec![deny.id().unwrap()]);
        let waiting = event(&a[2], 1, Effect::Allow, vec![old.id().unwrap()]);
        let mut early = State::new(NET).unwrap();
        let mut late = early.clone();
        for r in [&deny, &waiting] {
            early.accept(r.clone(), &m, WALL, 0).unwrap();
            late.accept(r.clone(), &m, WALL, 0).unwrap();
        }
        early.accept(old.clone(), &m, WALL, 0).unwrap();
        m.apply(ticket(&root, &a[0], 2, true), WALL, 1).unwrap();
        late.accept_historical(old.clone(), proof, &m, WALL, 1)
            .unwrap();
        assert_eq!(
            early.frontier(key(), &m, WALL, 1),
            late.frontier(key(), &m, WALL, 1)
        );
        assert_eq!(early.decision(key(), &m, WALL, 1), Decision::Denied);
        assert_eq!(late.decision(key(), &m, WALL, 1), Decision::Denied);
        let merged = event(&a[2], 2, Effect::Allow, early.frontier(key(), &m, WALL, 1));
        for s in [&mut early, &mut late] {
            s.accept(merged.clone(), &m, WALL, 1).unwrap();
            assert_eq!(
                s.decision(key(), &m, WALL, 1),
                Decision::Allow(merged.id().unwrap())
            );
            assert!(s.accept(old.clone(), &m, WALL, 1).is_err());
        }
    }
    #[test]
    fn historical_proof_uses_membership_roots_not_a_second_authority_set() {
        let (_, a, m) = lab();
        let forged_root = Identity::generate().unwrap();
        let parent = event(&a[0], 1, Effect::Allow, vec![]);
        let child = event(&a[1], 1, Effect::Allow, vec![parent.id().unwrap()]);
        let mut s = State::new(NET).unwrap();
        s.accept(child, &m, WALL, 0).unwrap();
        let forged = ticket(&forged_root, &a[0], 1, false);
        let before = s.len();
        assert!(s.accept_historical(parent, forged, &m, WALL, 0).is_err());
        assert_eq!(s.len(), before);
        assert_eq!(s.decision(key(), &m, WALL, 0), Decision::Unresolved);
    }
    #[test]
    fn later_member_admission_reclassifies_history_without_clearing_provenance() {
        let (root, a, mut early_members) = lab();
        early_members
            .apply(ticket(&root, &a[2], 1, false), WALL, 0)
            .unwrap();
        let mut late_members = Members::new(NET, vec![root.public()]).unwrap();
        for who in [&a[1], &a[2]] {
            late_members
                .apply(ticket(&root, who, 1, false), WALL, 0)
                .unwrap();
        }
        let deny = event(&a[1], 1, Effect::Deny, vec![]);
        let x = event(&a[0], 2, Effect::Allow, vec![deny.id().unwrap()]);
        let v = event(&a[2], 1, Effect::Allow, vec![x.id().unwrap()]);
        let mut early = State::new(NET).unwrap();
        let mut late = early.clone();
        for r in [&deny, &v] {
            early.accept(r.clone(), &early_members, WALL, 0).unwrap();
            late.accept(r.clone(), &late_members, WALL, 0).unwrap();
        }
        early.accept(x.clone(), &early_members, WALL, 0).unwrap();
        late.accept_historical(
            x.clone(),
            ticket(&root, &a[0], 1, false),
            &late_members,
            WALL,
            0,
        )
        .unwrap();
        assert_eq!(
            late.decision(key(), &late_members, WALL, 0),
            Decision::Denied
        );
        late_members
            .apply(ticket(&root, &a[0], 1, false), WALL, 0)
            .unwrap();
        assert_eq!(
            early.frontier(key(), &early_members, WALL, 0),
            late.frontier(key(), &late_members, WALL, 0)
        );
        assert_eq!(
            early.decision(key(), &early_members, WALL, 0),
            late.decision(key(), &late_members, WALL, 0)
        );
        assert_eq!(
            late.decision(key(), &late_members, WALL, 0),
            Decision::Allow(v.id().unwrap())
        );
        assert_eq!(
            late.accept(x.clone(), &late_members, WALL, 0).unwrap(),
            Apply::Duplicate
        );
        assert!(
            late.snapshot()
                .iter()
                .find(|r| r.record.id().unwrap() == x.id().unwrap())
                .unwrap()
                .historical
        );
        let mut restored =
            State::restore(NET, late.snapshot(), false, &late_members, WALL, 0).unwrap();
        assert_eq!(
            restored.decision(key(), &late_members, WALL, 0),
            Decision::Allow(v.id().unwrap())
        );
    }
    #[test]
    fn cross_key_dependency_is_local_conflict_not_arrival_order_or_restart_poison() {
        let (_, a, m) = lab();
        let x = event(&a[0], 1, Effect::Allow, vec![]);
        let mut e = event(&a[1], 1, Effect::Allow, vec![x.id().unwrap()]);
        let mut body = Event::decode_body(&e.body).unwrap();
        body.key.resource = [2; 16];
        let other = body.key;
        e = Record::signed(&a[1], e.claims, body.encode_body().unwrap()).unwrap();
        for order in [[&e, &x], [&x, &e]] {
            let mut s = State::new(NET).unwrap();
            for r in order {
                s.accept(r.clone(), &m, WALL, 0).unwrap();
            }
            assert_eq!(
                s.decision(key(), &m, WALL, 0),
                Decision::Allow(x.id().unwrap())
            );
            assert_eq!(s.decision(other, &m, WALL, 0), Decision::Conflict);
            let mut restored = State::restore(NET, s.snapshot(), false, &m, WALL, 0).unwrap();
            assert_eq!(
                restored.decision(key(), &m, WALL, 0),
                Decision::Allow(x.id().unwrap())
            );
            assert_eq!(restored.decision(other, &m, WALL, 0), Decision::Conflict);
        }
    }
}
