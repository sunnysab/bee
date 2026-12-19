//! Local arbitration of active and pending plan charges across full session keys.
use super::{Charge, MAX_SESSIONS, SessionKey};
use bee_core::{NetworkId, NodeId};
use std::cell::Cell;
use std::collections::HashMap;
const RETIRED_SESSION_RETENTION_MS: u64 = 60_000;

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum ReservationError {
    #[error("stale version, expired lease, or backwards time")]
    Stale,
    #[error("unknown pending plan")]
    UnknownPlan,
    #[error("insufficient local egress or relay capacity")]
    Capacity,
    #[error("reservation state limit reached")]
    Limit,
}

#[derive(Clone, Copy)]
struct Reservation {
    version: u64,
    charge: Charge,
    expires: u64,
}

#[derive(Default)]
struct SessionReservations {
    highest: u64,
    active: Option<Reservation>,
    pending: Option<Reservation>,
    retain_until: u64,
}

impl SessionReservations {
    fn charge(&self, now: u64) -> Charge {
        let active = self
            .active
            .filter(|p| p.expires > now)
            .map_or(Charge::default(), |p| p.charge);
        let pending = self
            .pending
            .filter(|p| p.expires > now)
            .map_or(Charge::default(), |p| p.charge);
        active.max(pending)
    }

    fn reclaimable(&self, now: u64) -> bool {
        !self.active.is_some_and(|p| p.expires > now)
            && !self.pending.is_some_and(|p| p.expires > now)
            && now >= self.retain_until
    }
}

/// Reservations account for all local trees of a version, not individual trees.
/// The old active and new pending version share capacity componentwise by maximum;
/// different sessions add. Retired instances must be rejected by the authenticated
/// instance owner before their high-water marks are discarded.
pub struct Reservations {
    egress: u64,
    relay: u64,
    last_time: Cell<u64>,
    sessions: HashMap<SessionKey, SessionReservations>,
}

impl Reservations {
    pub fn new(egress: u64, relay: u64) -> Self {
        Self {
            egress,
            relay,
            last_time: Cell::new(0),
            sessions: HashMap::new(),
        }
    }

    fn prune(&mut self, now: u64) {
        self.sessions.retain(|_, session| !session.reclaimable(now));
    }

    /// Install or update the complete pending charge. Repeating an active version
    /// is accepted only when it is identical; it never changes the active plan.
    /// 空闲会话在最后一个计划租期到期后再保留 60 秒，随后释放高水位槽位；控制
    /// 报文的最长有效期和计划租期都短于该窗口，上层仍保留实例级版本检查。
    pub fn reserve(
        &mut self,
        key: SessionKey,
        version: u64,
        egress: u64,
        relay: u64,
        expires: u64,
        now: u64,
    ) -> Result<(), ReservationError> {
        if now < self.last_time.get() || version == 0 || expires <= now || relay > egress {
            return Err(ReservationError::Stale);
        }
        self.last_time.set(now);
        self.prune(now);
        let old = self.sessions.get(&key);
        if let Some(session) = old {
            if let Some(active) = session.active.filter(|p| p.version == version) {
                return if active.expires > now
                    && active.expires == expires
                    && active.charge.egress == egress
                    && active.charge.relay == relay
                {
                    Ok(())
                } else {
                    Err(ReservationError::Stale)
                };
            }
            if version <= session.highest
                && !session
                    .pending
                    .is_some_and(|p| p.version == version && p.expires > now)
            {
                return Err(ReservationError::Stale);
            }
        } else if self.sessions.len() >= MAX_SESSIONS {
            return Err(ReservationError::Limit);
        }
        let active = old
            .and_then(|s| s.active)
            .filter(|p| p.expires > now)
            .map_or(Charge::default(), |p| p.charge);
        let mut total = active.max(Charge { egress, relay });
        for (other_key, session) in &self.sessions {
            if *other_key != key {
                let charge = session.charge(now);
                total.egress = total
                    .egress
                    .checked_add(charge.egress)
                    .ok_or(ReservationError::Capacity)?;
                total.relay = total
                    .relay
                    .checked_add(charge.relay)
                    .ok_or(ReservationError::Capacity)?;
            }
        }
        if total.egress > self.egress || total.relay > self.relay {
            return Err(ReservationError::Capacity);
        }
        let session = self.sessions.entry(key).or_default();
        session.highest = session.highest.max(version);
        session.retain_until = session
            .retain_until
            .max(expires.saturating_add(RETIRED_SESSION_RETENTION_MS));
        session.pending = Some(Reservation {
            version,
            charge: Charge { egress, relay },
            expires,
        });
        Ok(())
    }

    /// Atomically replace the active version by its still-live pending version.
    pub fn activate(
        &mut self,
        key: SessionKey,
        version: u64,
        now: u64,
    ) -> Result<(), ReservationError> {
        if now < self.last_time.get() {
            return Err(ReservationError::Stale);
        }
        self.last_time.set(now);
        self.prune(now);
        let session = self
            .sessions
            .get_mut(&key)
            .ok_or(ReservationError::UnknownPlan)?;
        if session
            .active
            .is_some_and(|p| p.version == version && p.expires > now)
        {
            return Ok(());
        }
        if !session
            .pending
            .is_some_and(|p| p.version == version && p.expires > now)
        {
            return Err(ReservationError::UnknownPlan);
        }
        session.active = session.pending.take();
        Ok(())
    }

    /// Release this version while retaining its anti-replay high-water mark.
    pub fn release(&mut self, key: SessionKey, version: u64) {
        if let Some(session) = self.sessions.get_mut(&key) {
            if session.active.is_some_and(|p| p.version == version) {
                session.active = None;
            }
            if session.pending.is_some_and(|p| p.version == version) {
                session.pending = None;
            }
        }
    }

    pub fn reserved(&self, now: u64) -> (u64, u64) {
        let now = now.max(self.last_time.get());
        self.last_time.set(now);
        self.sessions
            .values()
            .fold((0u64, 0u64), |(egress, relay), session| {
                let charge = session.charge(now);
                (
                    egress.saturating_add(charge.egress),
                    relay.saturating_add(charge.relay),
                )
            })
    }

    /// Only call after authenticating instance retirement and rejecting its future messages.
    pub fn retire_instance(&mut self, network: NetworkId, publisher: NodeId, instance: [u8; 16]) {
        self.sessions.retain(|key, _| {
            key.network != network || key.publisher != publisher || key.instance != instance
        });
    }
}
