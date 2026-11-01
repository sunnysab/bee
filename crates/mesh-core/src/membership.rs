//! Offline Authority membership tickets and the bounded per-network member table.
//!
//! A ticket says an Authority authorizes a subject for this NetworkID with the given
//! rights; it is not a live adjacency, a DATA key, or a Path grant. Gossip alone never
//! grants membership. See `docs/adr/0009-autonomous-control-plane.md`.
use crate::identity::{Identity, Trust, node_id};
use crate::{Error, NetworkId, NodeId, Result};
use ed25519_dalek::{Signature, VerifyingKey};
use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};

pub const TICKET_LEN: usize = 189;
pub const MAX_MEMBERS: usize = 128;
/// Bytes covered by the signature: magic..flags, signature excluded.
const PREFIX_LEN: usize = 125;
const MAGIC: &[u8; 4] = b"MTK1";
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
        if self.network == [0; 32] {
            return Err(Error::Invalid("ZERO_NETWORK"));
        }
        if self.subject == [0; 32] {
            return Err(Error::Invalid("ZERO_SUBJECT"));
        }
        if self.revision == 0 {
            return Err(Error::Invalid("ZERO_REVISION"));
        }
        if self.expires <= self.not_before {
            return Err(Error::Invalid("BAD_TICKET_VALIDITY"));
        }
        if self.expires != u64::MAX && self.expires - self.not_before > TICKET_TTL_MAX {
            return Err(Error::Invalid("TICKET_TTL_TOO_LONG"));
        }
        // A revoked ticket must not carry rights; the ambiguity is rejected, not resolved.
        if self.revoked && (self.relay || self.data) {
            return Err(Error::Invalid("REVOKED_WITH_RIGHTS"));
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
        out[4..36].copy_from_slice(&self.claims.network);
        out[36..68].copy_from_slice(&self.issuer);
        out[68..100].copy_from_slice(&self.claims.subject);
        out[100..108].copy_from_slice(&self.claims.revision.to_be_bytes());
        out[108..116].copy_from_slice(&self.claims.not_before.to_be_bytes());
        out[116..124].copy_from_slice(&self.claims.expires.to_be_bytes());
        out[124] = self.claims.flags();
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
            return Err(Error::Invalid("BAD_TICKET_LENGTH"));
        }
        if &bytes[..4] != MAGIC {
            return Err(Error::Invalid("BAD_TICKET_MAGIC"));
        }
        let flags = bytes[124];
        if flags & !(FLAG_RELAY | FLAG_DATA | FLAG_REVOKED) != 0 {
            return Err(Error::Invalid("BAD_TICKET_FLAGS"));
        }
        let claims = TicketClaims {
            network: bytes[4..36].try_into().expect("length checked"),
            subject: bytes[68..100].try_into().expect("length checked"),
            revision: u64::from_be_bytes(bytes[100..108].try_into().expect("length checked")),
            not_before: u64::from_be_bytes(bytes[108..116].try_into().expect("length checked")),
            expires: u64::from_be_bytes(bytes[116..124].try_into().expect("length checked")),
            relay: flags & FLAG_RELAY != 0,
            data: flags & FLAG_DATA != 0,
            revoked: flags & FLAG_REVOKED != 0,
        };
        claims.validate()?;
        Ok(Self {
            claims,
            issuer: bytes[36..68].try_into().expect("length checked"),
            signature: bytes[125..].try_into().expect("length checked"),
        })
    }

    /// `wall` is UNIX seconds; the table itself counts down on a monotonic clock.
    pub fn verify(&self, network: NetworkId, authorities: &[[u8; 32]], wall: u64) -> Result<()> {
        self.claims.validate()?;
        if self.claims.network != network {
            return Err(Error::Invalid("BAD_TICKET_NETWORK"));
        }
        if authorities.is_empty() || authorities.len() > MAX_AUTHORITIES {
            return Err(Error::Invalid("BAD_AUTHORITY_SET"));
        }
        if !authorities.contains(&self.issuer) {
            return Err(Error::Invalid("UNKNOWN_AUTHORITY"));
        }
        if wall < self.claims.not_before || wall >= self.claims.expires {
            return Err(Error::Invalid("TICKET_NOT_VALID_NOW"));
        }
        let key =
            VerifyingKey::from_bytes(&self.issuer).map_err(|_| Error::Invalid("BAD_PUBLIC_KEY"))?;
        let signature =
            Signature::from_slice(&self.signature).map_err(|_| Error::Invalid("BAD_SIGNATURE"))?;
        key.verify_strict(&self.input(), &signature)
            .map_err(|_| Error::Invalid("BAD_SIGNATURE"))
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
}

impl Entry {
    fn within_lease(&self, wall: u64, now: u64) -> bool {
        let claims = &self.ticket.claims;
        !claims.revoked && now < self.deadline && wall >= claims.not_before && wall < claims.expires
    }
    fn live(&self, wall: u64, now: u64) -> bool {
        !self.reported && !self.pending && self.within_lease(wall, now)
    }
}

/// Bounded member table: at most `MAX_MEMBERS` live members plus at most
/// `MAX_MEMBERS` retained (revoked/expired) anti-replay slots. Nothing is ever evicted
/// to make room, so an old ticket cannot be replayed into a freed slot; an exhausted
/// table fails closed.
#[derive(Clone)]
pub struct Members {
    network: NetworkId,
    authorities: Vec<[u8; 32]>,
    entries: BTreeMap<NodeId, Entry>,
    /// Monotonic clock floor: a clock rollback cannot extend any deadline. In ms.
    clock: u64,
}

impl Members {
    pub fn new(network: NetworkId, authorities: Vec<[u8; 32]>) -> Result<Self> {
        if network == [0; 32] {
            return Err(Error::Invalid("ZERO_NETWORK"));
        }
        if authorities.is_empty() || authorities.len() > MAX_AUTHORITIES {
            return Err(Error::Invalid("BAD_AUTHORITY_SET"));
        }
        let mut unique = BTreeSet::new();
        for authority in &authorities {
            if *authority == [0; 32] {
                return Err(Error::Invalid("BAD_AUTHORITY_SET"));
            }
            if !unique.insert(*authority) {
                return Err(Error::Invalid("DUPLICATE_AUTHORITY"));
            }
        }
        Ok(Self {
            network,
            authorities,
            entries: BTreeMap::new(),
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
        let existing = self
            .entries
            .get(&id)
            .map(|entry| (entry.ticket.claims.revision, entry.ticket == ticket));
        if let Some((revision, identical)) = existing {
            return match ticket.claims.revision.cmp(&revision) {
                Ordering::Less => Err(Error::Invalid("STALE_REVISION")),
                Ordering::Equal => {
                    if !identical {
                        return Err(Error::Invalid("REVISION_CONFLICT"));
                    }
                    let activate = self
                        .entries
                        .get(&id)
                        .is_some_and(|entry| entry.pending && !entry.reported);
                    if activate
                        && self.entries.values().filter(|e| e.live(wall, now)).count()
                            >= MAX_MEMBERS
                    {
                        return Err(Error::Invalid("MEMBERSHIP_FULL"));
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
                        return Err(Error::Invalid("MEMBERSHIP_FULL"));
                    }
                    // Only a strictly newer Authority-signed state may supersede revocation.
                    self.clock = now;
                    self.entries.insert(
                        id,
                        Entry {
                            ticket,
                            deadline,
                            reported: false,
                            pending: false,
                        },
                    );
                    Ok(true)
                }
            };
        }
        // Two bounded budgets: live members, and all slots including retained
        // revocation/expiry high-water marks.
        if self.entries.len() >= 2 * MAX_MEMBERS {
            return Err(Error::Invalid("MEMBERSHIP_FULL"));
        }
        if !ticket.claims.revoked
            && self
                .entries
                .values()
                .filter(|entry| entry.live(wall, now))
                .count()
                >= MAX_MEMBERS
        {
            return Err(Error::Invalid("MEMBERSHIP_FULL"));
        }
        self.clock = now;
        self.entries.insert(
            id,
            Entry {
                ticket,
                deadline,
                reported: false,
                pending: false,
            },
        );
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
        if self.entries.contains_key(&id) {
            return Err(Error::Invalid("DUPLICATE_AUTHORIZATION_FLOOR"));
        }
        if self.entries.len() >= 2 * MAX_MEMBERS {
            return Err(Error::Invalid("MEMBERSHIP_FULL"));
        }
        let blocked = denied
            || ticket.claims.revoked
            || wall < ticket.claims.not_before
            || wall >= ticket.claims.expires;
        if proven
            && !blocked
            && self.entries.values().filter(|e| e.live(wall, now)).count() >= MAX_MEMBERS
        {
            return Err(Error::Invalid("MEMBERSHIP_FULL"));
        }
        let now = now.max(self.clock);
        self.clock = now;
        let deadline = if blocked {
            now
        } else {
            now.saturating_add((ticket.claims.expires - wall).saturating_mul(1000))
        };
        self.entries.insert(
            id,
            Entry {
                ticket,
                deadline,
                reported: blocked,
                pending: !proven && !blocked,
            },
        );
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
            .ok_or(Error::Invalid("NOT_AUTHORIZED"))?;
        if !entry.live(wall, now) {
            return Err(Error::Invalid("NOT_AUTHORIZED"));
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
            lost.push(*id);
        }
        lost
    }

    /// Occupied slots, live plus retained anti-replay ones (at most `2 * MAX_MEMBERS`).
    pub fn resources(&self) -> usize {
        self.entries.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NET: NetworkId = [3; 32];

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

    fn table() -> Members {
        let root = authority(1);
        Members::new(NET, vec![root.public()]).unwrap()
    }

    #[test]
    fn reauthorizing_a_retained_subject_cannot_exceed_the_live_member_cap() {
        let root = authority(1);
        let mut m = table();
        let mut t = claims([250; 32], 1);
        t.revoked = true;
        t.relay = false;
        t.data = false;
        m.apply(Ticket::sign(t, &root).unwrap(), 1000, 0).unwrap();
        for id in 1..=128u8 {
            m.apply(Ticket::sign(claims([id; 32], 1), &root).unwrap(), 1000, 0)
                .unwrap();
        }
        assert!(matches!(
            m.apply(Ticket::sign(claims([250; 32], 2), &root).unwrap(), 1000, 0),
            Err(Error::Invalid("MEMBERSHIP_FULL"))
        ));
        assert!(m.ticket(&node_id(&[250; 32])).unwrap().claims.revoked);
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
            Err(Error::Invalid("STALE_REVISION"))
        ));
    }
    #[test]
    fn ticket_encoding_is_fixed_189_bytes_at_frozen_offsets() {
        let root = authority(1);
        let ticket = Ticket::sign(claims([9; 32], 7), &root).unwrap();
        let bytes = ticket.encode().unwrap();
        assert_eq!(bytes.len(), TICKET_LEN);
        assert_eq!(&bytes[..4], b"MTK1");
        assert_eq!(&bytes[4..36], &NET);
        assert_eq!(&bytes[36..68], &root.public());
        assert_eq!(&bytes[68..100], &[9u8; 32]);
        assert_eq!(&bytes[100..108], &7u64.to_be_bytes());
        assert_eq!(&bytes[108..116], &1000u64.to_be_bytes());
        assert_eq!(&bytes[116..124], &1060u64.to_be_bytes());
        assert_eq!(bytes[124], 0b011);
        assert_eq!(&bytes[125..], &ticket.signature[..]);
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
            0, 4, 20, 36, 60, 68, 90, 100, 107, 108, 115, 116, 123, 124, 125, 150, 188,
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
            Err(Error::Invalid("BAD_TICKET_MAGIC"))
        ));
        let mut unknown_flags = good.clone();
        unknown_flags[124] = 0b1000;
        assert!(matches!(
            Ticket::decode(&unknown_flags),
            Err(Error::Invalid("BAD_TICKET_FLAGS"))
        ));
        let mut revoked_with_rights = good.clone();
        revoked_with_rights[124] = 0b101;
        assert!(matches!(
            Ticket::decode(&revoked_with_rights),
            Err(Error::Invalid("REVOKED_WITH_RIGHTS"))
        ));
        let mut zero_subject = good.clone();
        zero_subject[68..100].fill(0);
        assert!(matches!(
            Ticket::decode(&zero_subject),
            Err(Error::Invalid("ZERO_SUBJECT"))
        ));
        assert!(matches!(
            Ticket::decode(&good[..TICKET_LEN - 1]),
            Err(Error::Invalid("BAD_TICKET_LENGTH"))
        ));
        let mut long = good.clone();
        long.push(0);
        assert!(matches!(
            Ticket::decode(&long),
            Err(Error::Invalid("BAD_TICKET_LENGTH"))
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
            Err(Error::Invalid("STALE_REVISION"))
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
            ticket.verify([4; 32], &[root.public()], 1000),
            Err(Error::Invalid("BAD_TICKET_NETWORK"))
        ));
        assert!(matches!(
            ticket.verify(NET, &[other.public()], 1000),
            Err(Error::Invalid("UNKNOWN_AUTHORITY"))
        ));
        assert!(matches!(
            ticket.verify(NET, &[], 1000),
            Err(Error::Invalid("BAD_AUTHORITY_SET"))
        ));
        assert!(matches!(
            ticket.verify(NET, &[root.public()], 999),
            Err(Error::Invalid("TICKET_NOT_VALID_NOW"))
        ));
        assert!(matches!(
            ticket.verify(NET, &[root.public()], 1060),
            Err(Error::Invalid("TICKET_NOT_VALID_NOW"))
        ));

        let zero_revision = claims([9; 32], 0);
        assert!(matches!(
            Ticket::sign(zero_revision, &root),
            Err(Error::Invalid("ZERO_REVISION"))
        ));
        let mut empty_window = claims([9; 32], 1);
        empty_window.expires = empty_window.not_before;
        assert!(matches!(
            Ticket::sign(empty_window, &root),
            Err(Error::Invalid("BAD_TICKET_VALIDITY"))
        ));
        let mut long_ttl = claims([9; 32], 1);
        long_ttl.expires = long_ttl.not_before + TICKET_TTL_MAX + 1;
        assert!(matches!(
            Ticket::sign(long_ttl, &root),
            Err(Error::Invalid("TICKET_TTL_TOO_LONG"))
        ));
        let mut rights = claims([9; 32], 1);
        rights.revoked = true;
        assert!(matches!(
            Ticket::sign(rights, &root),
            Err(Error::Invalid("REVOKED_WITH_RIGHTS"))
        ));
        // A zero subject cannot be claimed, encoded, or decoded.
        assert!(matches!(
            Ticket::sign(claims([0; 32], 1), &root),
            Err(Error::Invalid("ZERO_SUBJECT"))
        ));
        let mut zero_network = claims([9; 32], 1);
        zero_network.network = [0; 32];
        assert!(matches!(
            Ticket::sign(zero_network, &root),
            Err(Error::Invalid("ZERO_NETWORK"))
        ));
    }

    #[test]
    fn members_validate_the_authority_set_and_network() {
        assert!(matches!(
            Members::new(NET, Vec::new()),
            Err(Error::Invalid("BAD_AUTHORITY_SET"))
        ));
        assert!(matches!(
            Members::new(NET, vec![[1; 32], [1; 32]]),
            Err(Error::Invalid("DUPLICATE_AUTHORITY"))
        ));
        assert!(matches!(
            Members::new(NET, vec![[0; 32]]),
            Err(Error::Invalid("BAD_AUTHORITY_SET"))
        ));
        let roots: Vec<[u8; 32]> = (1..=5u8).map(|seed| authority(seed).public()).collect();
        assert!(matches!(
            Members::new(NET, roots),
            Err(Error::Invalid("BAD_AUTHORITY_SET"))
        ));
        assert!(matches!(
            Members::new([0; 32], vec![authority(1).public()]),
            Err(Error::Invalid("ZERO_NETWORK"))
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
            Err(Error::Invalid("NOT_AUTHORIZED"))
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
            Err(Error::Invalid("STALE_REVISION"))
        ));
        let mut conflicting = claims([9; 32], 2);
        conflicting.expires = 1070;
        let conflicting = Ticket::sign(conflicting, &root).unwrap();
        assert!(matches!(
            members.apply(conflicting, 1000, 1),
            Err(Error::Invalid("REVISION_CONFLICT"))
        ));
        assert!(members.get(&id, 1000, 1).is_ok());
        assert_eq!(members.resources(), 1);
        // A ticket from a foreign NetworkID never enters this table.
        let mut foreign = claims([8; 32], 1);
        foreign.network = [4; 32];
        let foreign = Ticket::sign(foreign, &root).unwrap();
        assert!(matches!(
            members.apply(foreign, 1000, 1),
            Err(Error::Invalid("BAD_TICKET_NETWORK"))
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
            Err(Error::Invalid("STALE_REVISION"))
        ));
        assert!(members.ticket(&id).unwrap().claims.revoked);
        // A new explicit Authority grant is a new authorization, not replay resurrection.
        let restored = Ticket::sign(claims([9; 32], 3), &root).unwrap();
        assert!(members.apply(restored, 1000, 1_000_000).unwrap());
        assert!(members.get(&id, 1000, 1_000_000).is_ok());
        assert!(matches!(
            members.apply(revoked, 1050, 1_000_000),
            Err(Error::Invalid("STALE_REVISION"))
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
            Err(Error::Invalid("NOT_AUTHORIZED"))
        ));
        assert!(members.expire(1000, 19_999).is_empty());
        assert_eq!(members.expire(1000, 20_000), vec![id]);
    }

    #[test]
    fn members_are_capped_at_128_live_and_128_retained_slots() {
        let root = authority(1);
        let mut members = table();
        let subject = |index: u8, generation: u8| {
            let mut subject = [0u8; 32];
            subject[0] = index;
            subject[1] = generation;
            subject
        };
        for index in 0..MAX_MEMBERS as u8 {
            let ticket = Ticket::sign(claims(subject(index, 1), 1), &root).unwrap();
            assert!(members.apply(ticket, 1000, 0).unwrap());
        }
        assert_eq!(members.resources(), MAX_MEMBERS);
        let extra = Ticket::sign(claims(subject(200, 1), 1), &root).unwrap();
        assert!(matches!(
            members.apply(extra, 1000, 0),
            Err(Error::Invalid("MEMBERSHIP_FULL"))
        ));
        assert_eq!(members.resources(), MAX_MEMBERS);

        // Replacing an existing member needs no free slot.
        let updated = Ticket::sign(claims(subject(0, 1), 2), &root).unwrap();
        assert!(members.apply(updated, 1000, 0).unwrap());

        // All live members expire (60_000 ms), so retained slots bound the next
        // generation.
        assert_eq!(members.expire(1000, 60_000).len(), MAX_MEMBERS);
        for index in 0..MAX_MEMBERS as u8 {
            let ticket = Ticket::sign(claims(subject(index, 2), 1), &root).unwrap();
            assert!(members.apply(ticket, 1000, 60_000).unwrap());
        }
        assert_eq!(members.resources(), 2 * MAX_MEMBERS);
        let overflow = Ticket::sign(claims(subject(250, 2), 1), &root).unwrap();
        assert!(matches!(
            members.apply(overflow, 1000, 60_000),
            Err(Error::Invalid("MEMBERSHIP_FULL"))
        ));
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
            network: [6; 32],
            subject: subject.public(),
            revision: 1,
            not_before: 1000,
            expires: 1060,
            relay: true,
            data: true,
            revoked: false,
        };
        let ticket = Ticket::sign(claims, &root).unwrap();
        let mut members = Members::new([6; 32], vec![root.public()]).unwrap();
        members.apply(ticket.clone(), 1000, 0).unwrap();
        assert_eq!(members.expire(1060, 1), vec![subject.id()]);
        assert!(members.get(&subject.id(), 1000, 2).is_err());
        assert!(!members.apply(ticket, 1000, 2).unwrap());
        assert!(members.trust(1000, 2).member(&subject.id()).is_err());
    }
}
