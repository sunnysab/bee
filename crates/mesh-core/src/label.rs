//! A node-wide label space, shared across all networks and neighbors.
use crate::{EpochId, Error, NetworkId, NodeId, PathId, Result};
use mesh_wire::hop_fields;
use std::collections::BTreeSet;

pub const DRAIN_SECS: u64 = 120;
pub const QUARANTINE_SECS: u64 = 120;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    Pending,
    Active,
    Draining,
    Quarantine,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action {
    Forward { next: NodeId, label: u16 },
    Deliver { peer: NodeId, epoch: EpochId },
}

#[derive(Clone, Debug)]
pub struct Binding {
    pub network: NetworkId,
    pub path: PathId,
    pub generation: u32,
    pub ingress: NodeId,
    pub action: Action,
    pub state: State,
    /// Monotonic seconds supplied by the node, never remote wall clock.
    pub lease_until: u64,
    transition_at: u64,
}

impl Binding {
    pub fn pending(
        network: NetworkId,
        path: PathId,
        generation: u32,
        ingress: NodeId,
        action: Action,
        lease_until: u64,
    ) -> Self {
        Self {
            network,
            path,
            generation,
            ingress,
            action,
            state: State::Pending,
            lease_until,
            transition_at: lease_until,
        }
    }
}

pub struct Labels {
    slots: Vec<Option<Binding>>,
    cursor: u16,
}

impl Default for Labels {
    fn default() -> Self {
        Self {
            slots: (0..=u16::MAX).map(|_| None).collect(),
            cursor: 1,
        }
    }
}

impl Labels {
    /// Production callers seed the rotation with OS randomness; Default is deterministic for tests.
    pub fn with_start(seed: u16) -> Self {
        Self {
            cursor: seed.max(1),
            ..Self::default()
        }
    }
    /// Rotation prevents immediate reuse; even quarantined slots stay occupied.
    pub fn allocate(&mut self, binding: Binding) -> Result<u16> {
        for _ in 1..=u16::MAX {
            let label = self.cursor;
            self.cursor = self.cursor.checked_add(1).unwrap_or(1);
            if self.slots[label as usize].is_none() {
                self.slots[label as usize] = Some(binding);
                return Ok(label);
            }
        }
        Err(Error::Invalid("NO_LABEL"))
    }
    pub fn get(&self, label: u16) -> Result<&Binding> {
        self.slots
            .get(label as usize)
            .and_then(Option::as_ref)
            .ok_or(Error::Invalid("INVALID_LABEL"))
    }
    pub fn activate(&mut self, label: u16, path: PathId, generation: u32, now: u64) -> Result<()> {
        let b = self
            .slots
            .get_mut(label as usize)
            .and_then(Option::as_mut)
            .ok_or(Error::Invalid("INVALID_LABEL"))?;
        if b.path != path || b.generation != generation || b.lease_until <= now {
            return Err(Error::Invalid("STALE_OR_EXPIRED"));
        }
        if !matches!(b.state, State::Pending | State::Active) {
            return Err(Error::Invalid("BAD_STATE"));
        }
        b.state = State::Active;
        Ok(())
    }
    pub fn refresh(&mut self, label: u16, until: u64, now: u64) -> Result<()> {
        let b = self
            .slots
            .get_mut(label as usize)
            .and_then(Option::as_mut)
            .ok_or(Error::Invalid("INVALID_LABEL"))?;
        if b.state != State::Active || b.lease_until <= now || until <= now {
            return Err(Error::Invalid("EXPIRED"));
        }
        b.lease_until = until;
        Ok(())
    }
    pub fn release(&mut self, label: u16, now: u64) -> Result<()> {
        let b = self
            .slots
            .get_mut(label as usize)
            .and_then(Option::as_mut)
            .ok_or(Error::Invalid("INVALID_LABEL"))?;
        if matches!(b.state, State::Pending | State::Active) {
            b.state = State::Draining;
            b.transition_at = now.saturating_add(DRAIN_SECS);
        }
        Ok(())
    }
    /// Invalidating authorization stops DATA immediately, without freeing its slot.
    pub fn revoke(&mut self, label: u16, now: u64) -> Result<()> {
        self.release(label, now)?;
        self.slots[label as usize]
            .as_mut()
            .expect("checked")
            .lease_until = now;
        Ok(())
    }
    pub fn reap(&mut self, now: u64) {
        for slot in &mut self.slots[1..] {
            if let Some(b) = slot {
                if matches!(b.state, State::Pending | State::Active) && now >= b.lease_until {
                    b.state = State::Draining;
                    b.transition_at = b.lease_until.saturating_add(DRAIN_SECS);
                }
                if b.state == State::Draining && now >= b.transition_at {
                    b.state = State::Quarantine;
                    b.transition_at = b.transition_at.saturating_add(QUARANTINE_SECS);
                }
                if b.state == State::Quarantine && now >= b.transition_at {
                    *slot = None;
                }
            }
        }
    }
    /// Diagnostic snapshot iterator, not a DATA hot-path lookup.
    pub fn bindings(&self) -> impl Iterator<Item = (u16, &Binding)> {
        self.slots
            .iter()
            .enumerate()
            .skip(1)
            .filter_map(|(label, slot)| slot.as_ref().map(|binding| (label as u16, binding)))
    }

    pub fn occupied(&self) -> usize {
        self.slots.iter().filter(|b| b.is_some()).count()
    }

    /// No Session or AEAD state is accessible to this function. A failed check never edits bytes.
    pub fn receive(
        &self,
        ingress: Ingress,
        frame: &mut [u8],
        now: u64,
        policy: &RelayPolicy,
    ) -> Result<Action> {
        let (ttl, label) = hop_fields(frame)?;
        let b = self.get(label)?;
        if b.network != ingress.network || b.ingress != ingress.peer {
            return Err(Error::Invalid("INGRESS_FORBIDDEN"));
        }
        if !matches!(b.state, State::Active | State::Draining) {
            return Err(Error::Invalid("LABEL_NOT_ACTIVE"));
        }
        if b.lease_until <= now {
            return Err(Error::Invalid("LEASE_EXPIRED"));
        }
        if let Action::Forward { next, label } = b.action {
            if !policy.allow_relay {
                return Err(Error::Invalid("NETWORK_DENIED"));
            }
            if !policy.live_neighbors.contains(&next) {
                return Err(Error::Invalid("NEXT_HOP_DOWN"));
            }
            if ttl <= 1 {
                return Err(Error::Invalid("TTL_EXPIRED"));
            }
            frame[1] -= 1;
            frame[2..4].copy_from_slice(&label.to_be_bytes());
        }
        Ok(b.action)
    }
}

#[derive(Clone, Copy)]
pub struct Ingress {
    pub network: NetworkId,
    pub peer: NodeId,
}
pub struct RelayPolicy {
    pub allow_relay: bool,
    pub live_neighbors: BTreeSet<NodeId>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use mesh_wire::DataHeader;
    fn binding() -> Binding {
        Binding::pending(
            [1; 32],
            [3; 16],
            1,
            [2; 32],
            Action::Forward {
                next: [4; 32],
                label: 42,
            },
            60,
        )
    }
    #[test]
    fn diagnostics_preserve_label_identity_and_lifecycle() {
        let mut labels = Labels::with_start(100);
        let label = labels.allocate(binding()).unwrap();
        assert_eq!(label, 100);
        assert_eq!(labels.bindings().next().unwrap().1.state, State::Pending);
        labels.activate(label, [3; 16], 1, 0).unwrap();
        labels.release(label, 0).unwrap();
        assert_eq!(labels.bindings().next().unwrap().1.state, State::Draining);
        labels.reap(120);
        let (stored, binding) = labels.bindings().next().unwrap();
        assert_eq!(stored, label);
        assert_eq!(binding.generation, 1);
        assert_eq!(binding.state, State::Quarantine);
        labels.reap(240);
        assert!(labels.bindings().next().is_none());
    }
    #[test]
    fn relay_and_boundaries() {
        let mut t = Labels {
            cursor: 100,
            ..Default::default()
        };
        let label = t.allocate(binding()).unwrap();
        assert_eq!(label, 100);
        let mut frame = DataHeader {
            ttl: 8,
            label,
            counter: 1,
        }
        .encode_prefix()
        .unwrap()
        .to_vec();
        frame.extend([0xa5; 32]);
        let ingress = Ingress {
            network: [1; 32],
            peer: [2; 32],
        };
        let mut policy = RelayPolicy {
            allow_relay: true,
            live_neighbors: [[4; 32]].into(),
        };
        assert!(t.receive(ingress, &mut frame, 0, &policy).is_err());
        t.activate(label, [3; 16], 1, 0).unwrap();
        let original = frame.clone();
        assert!(
            t.receive(
                Ingress {
                    peer: [9; 32],
                    ..ingress
                },
                &mut frame,
                0,
                &policy
            )
            .is_err()
        );
        assert_eq!(frame, original);
        policy.allow_relay = false;
        assert!(t.receive(ingress, &mut frame, 0, &policy).is_err());
        policy.allow_relay = true;
        t.receive(ingress, &mut frame, 0, &policy).unwrap();
        assert_eq!(&frame[..4], &[0x11, 7, 0, 42]);
        assert_eq!(&frame[4..], &original[4..]);
        frame = original.clone();
        frame[1] = 1;
        assert!(t.receive(ingress, &mut frame, 0, &policy).is_err());
        frame[1] = 2;
        t.receive(ingress, &mut frame, 0, &policy).unwrap();
        assert_eq!(frame[1], 1);
        frame = original;
        assert!(t.receive(ingress, &mut frame, 60, &policy).is_err());
        t.release(label, 10).unwrap();
        t.reap(130);
        assert_eq!(t.get(label).unwrap().state, State::Quarantine);
        t.reap(250);
        assert!(t.get(label).is_err());
    }
    #[test]
    fn full_space_and_local_scope() {
        let mut a = Labels::default();
        let mut b = Labels::default();
        assert_eq!(
            a.allocate(binding()).unwrap(),
            b.allocate(binding()).unwrap()
        );
        for _ in 1..65535 {
            a.allocate(binding()).unwrap();
        }
        assert!(a.allocate(binding()).is_err());
        assert_eq!(a.occupied(), 65535);
        a.reap(300);
        assert_eq!(a.occupied(), 0);
        assert_eq!(a.allocate(binding()).unwrap(), 1);
    }
}
