//! A node-wide label space, shared across all networks and neighbors.
use crate::{
    EpochId, Error, NetworkId, NodeId, PathId, PeerContextId, Result, SessionScope,
    hop::{HopKey, IngressAuth},
    peering::VerifiedGateway,
};
use bee_wire::control::IngressMode;
use bee_wire::hop_fields;
use std::collections::BTreeSet;
use std::sync::Arc;

#[cfg(target_os = "linux")]
pub mod dco;

pub const DRAIN_SECS: u64 = 120;
pub const QUARANTINE_SECS: u64 = 120;
const MS_PER_SEC: u64 = 1_000;
const DRAIN_MS: u64 = DRAIN_SECS * MS_PER_SEC;
const QUARANTINE_MS: u64 = QUARANTINE_SECS * MS_PER_SEC;

fn millis(seconds: u64) -> u64 {
    seconds.saturating_mul(MS_PER_SEC)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    Pending,
    Active,
    Draining,
    Quarantine,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action {
    Forward {
        next: NodeId,
        label: u16,
        mode: IngressMode,
    },
    Deliver {
        peer: NodeId,
        epoch: EpochId,
    },
}

#[derive(Clone, Debug)]
pub struct Binding {
    pub scope: SessionScope,
    pub path: PathId,
    pub generation: u32,
    pub ingress: NodeId,
    pub mode: IngressMode,
    pub action: Action,
    pub state: State,
    /// Seconds-view compatibility projection, rounded up for whole-second callers.
    pub lease_until: u64,
    lease_until_ms: u64,
    transition_at_ms: u64,
}

impl Binding {
    pub fn pending(
        network: NetworkId,
        path: PathId,
        generation: u32,
        ingress: NodeId,
        action: Action,
        mode: IngressMode,
        lease_until: u64,
    ) -> Self {
        let mut binding = Self::pending_ms(
            network,
            path,
            generation,
            ingress,
            action,
            mode,
            millis(lease_until),
        );
        binding.lease_until = lease_until;
        binding
    }

    /// Use the node's monotonic milliseconds, never remote wall clock.
    pub fn pending_ms(
        network: NetworkId,
        path: PathId,
        generation: u32,
        ingress: NodeId,
        action: Action,
        mode: IngressMode,
        lease_until_ms: u64,
    ) -> Self {
        Self::pending_scoped(
            SessionScope::Member(network),
            path,
            generation,
            ingress,
            action,
            mode,
            lease_until_ms,
        )
    }

    pub fn pending_peering(
        context: PeerContextId,
        path: PathId,
        peer: NodeId,
        epoch: EpochId,
        hop_epoch: EpochId,
        lease_until_ms: u64,
    ) -> Self {
        Self::pending_scoped(
            SessionScope::Peering(context),
            path,
            1,
            peer,
            Action::Deliver { peer, epoch },
            IngressMode::HopAuth { epoch: hop_epoch },
            lease_until_ms,
        )
    }

    pub fn pending_scoped(
        scope: SessionScope,
        path: PathId,
        generation: u32,
        ingress: NodeId,
        action: Action,
        mode: IngressMode,
        lease_until_ms: u64,
    ) -> Self {
        Self {
            scope,
            path,
            generation,
            ingress,
            mode,
            action,
            state: State::Pending,
            lease_until: lease_until_ms.div_ceil(MS_PER_SEC),
            lease_until_ms,
            transition_at_ms: lease_until_ms,
        }
    }

    pub fn lease_until_ms(&self) -> u64 {
        self.lease_until_ms
    }

    fn set_lease_ms(&mut self, until: u64) {
        self.lease_until = until.div_ceil(MS_PER_SEC);
        self.lease_until_ms = until;
    }
}

struct Slot {
    binding: Binding,
    auth: Option<IngressAuth>,
}

pub struct Labels {
    // 标签空间固定为 16 位，只有占用中的标签才分配绑定和认证状态。
    slots: Box<[Option<Box<Slot>>]>,
    cursor: u16,
    // 收包仍按 Label 直接索引，维护与枚举只访问实际占用的槽位。
    occupied: BTreeSet<u16>,
}

impl Default for Labels {
    fn default() -> Self {
        Self {
            slots: (0..=u16::MAX).map(|_| None).collect(),
            cursor: 1,
            occupied: BTreeSet::new(),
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

    fn insert(&mut self, label: u16, binding: Binding) {
        self.slots[usize::from(label)] = Some(Box::new(Slot {
            binding,
            auth: None,
        }));
        self.occupied.insert(label);
    }

    /// Rotation prevents immediate reuse; even quarantined slots stay occupied.
    pub fn allocate(&mut self, binding: Binding) -> Result<u16> {
        for _ in 1..=u16::MAX {
            let label = self.cursor;
            self.cursor = self.cursor.checked_add(1).unwrap_or(1);
            if self.slots[label as usize].is_none() {
                self.insert(label, binding);
                return Ok(label);
            }
        }
        Err(Error::Path(crate::PathError::NoLabel))
    }
    /// 从指定范围选择未占用的 Label，包含隔离期内的槽位。
    pub fn allocate_from(&mut self, start: u16, binding: Binding) -> Result<u16> {
        for label in start.max(1)..=u16::MAX {
            if self.slots[label as usize].is_none() {
                self.insert(label, binding);
                return Ok(label);
            }
        }
        Err(Error::Path(crate::PathError::NoLabel))
    }

    pub fn get(&self, label: u16) -> Result<&Binding> {
        self.slots
            .get(label as usize)
            .and_then(Option::as_ref)
            .map(|slot| &slot.binding)
            .ok_or(Error::Label(crate::LabelError::StaleOrExpired))
    }
    pub fn activate(&mut self, label: u16, path: PathId, generation: u32, now: u64) -> Result<()> {
        self.activate_ms(label, path, generation, millis(now))
    }

    pub fn activate_ms(
        &mut self,
        label: u16,
        path: PathId,
        generation: u32,
        now: u64,
    ) -> Result<()> {
        let b = self
            .slots
            .get_mut(label as usize)
            .and_then(Option::as_mut)
            .ok_or(Error::Label(crate::LabelError::StaleOrExpired))?;
        if matches!(b.binding.mode, IngressMode::HopAuth { .. }) && b.auth.is_none() {
            return Err(Error::Label(crate::LabelError::HopAuthNotInstalled));
        }
        let b = &mut b.binding;
        if b.path != path || b.generation != generation || b.lease_until_ms <= now {
            return Err(Error::Label(crate::LabelError::StaleOrExpired));
        }
        if !matches!(b.state, State::Pending | State::Active) {
            return Err(Error::Label(crate::LabelError::BadState));
        }
        b.state = State::Active;
        Ok(())
    }
    pub fn refresh(&mut self, label: u16, until: u64, now: u64) -> Result<()> {
        self.refresh_ms(label, millis(until), millis(now))
    }

    pub fn refresh_ms(&mut self, label: u16, until: u64, now: u64) -> Result<()> {
        let b = self
            .slots
            .get_mut(label as usize)
            .and_then(Option::as_mut)
            .map(|slot| &mut slot.binding)
            .ok_or(Error::Label(crate::LabelError::StaleOrExpired))?;
        if b.state != State::Active || b.lease_until_ms <= now || until <= now {
            return Err(Error::Path(crate::PathError::Expired));
        }
        b.set_lease_ms(until);
        Ok(())
    }
    pub fn release(&mut self, label: u16, now: u64) -> Result<()> {
        self.release_ms(label, millis(now))
    }

    pub fn release_ms(&mut self, label: u16, now: u64) -> Result<()> {
        let b = self
            .slots
            .get_mut(label as usize)
            .and_then(Option::as_mut)
            .map(|slot| &mut slot.binding)
            .ok_or(Error::Label(crate::LabelError::StaleOrExpired))?;
        if matches!(b.state, State::Pending | State::Active) {
            b.state = State::Draining;
            b.transition_at_ms = now.saturating_add(DRAIN_MS);
        }
        Ok(())
    }
    /// Invalidating authorization stops DATA immediately, without freeing its slot.
    pub fn revoke(&mut self, label: u16, now: u64) -> Result<()> {
        self.revoke_ms(label, millis(now))
    }

    pub fn revoke_ms(&mut self, label: u16, now: u64) -> Result<()> {
        self.release_ms(label, now)?;
        let slot = self.slots[label as usize].as_mut().expect("checked");
        slot.binding.set_lease_ms(now);
        slot.auth = None;
        Ok(())
    }
    pub fn reap(&mut self, now: u64) {
        self.reap_ms(millis(now));
    }

    pub fn reap_ms(&mut self, now: u64) {
        self.occupied.retain(|&label| {
            let slot = &mut self.slots[usize::from(label)];
            let b = &mut slot.as_mut().expect("occupied label").binding;
            if matches!(b.state, State::Pending | State::Active) && now >= b.lease_until_ms {
                b.state = State::Draining;
                b.transition_at_ms = b.lease_until_ms.saturating_add(DRAIN_MS);
            }
            if b.state == State::Draining && now >= b.transition_at_ms {
                b.state = State::Quarantine;
                b.transition_at_ms = b.transition_at_ms.saturating_add(QUARANTINE_MS);
            }
            if b.state == State::Quarantine && now >= b.transition_at_ms {
                *slot = None;
                return false;
            }
            true
        });
    }
    /// 按 Label 顺序遍历仍占槽的绑定，包括隔离期内的绑定。
    pub fn bindings(&self) -> impl Iterator<Item = (u16, &Binding)> {
        self.occupied.iter().map(|&label| {
            let slot = self.slots[usize::from(label)]
                .as_ref()
                .expect("occupied label");
            (label, &slot.binding)
        })
    }

    /// 隔离期结束并清空槽位后，绑定才从占用数中移除。
    pub fn occupied(&self) -> usize {
        self.occupied.len()
    }

    /// Installs exactly one replay owner while the label is still PENDING.
    pub fn authenticate(&mut self, label: u16, key: Arc<HopKey>) -> Result<()> {
        let slot = self
            .slots
            .get_mut(label as usize)
            .and_then(Option::as_mut)
            .ok_or(Error::Label(crate::LabelError::StaleOrExpired))?;
        let b = &slot.binding;
        if b.mode != (IngressMode::HopAuth { epoch: key.epoch() }) || b.scope != key.scope() {
            return Err(Error::Label(crate::LabelError::HopKeyMismatch));
        }
        if slot.auth.is_some() {
            return Ok(());
        }
        if b.state != State::Pending {
            return Err(Error::Label(crate::LabelError::BadState));
        }
        slot.auth = Some(IngressAuth::new(
            label,
            b.path,
            b.generation,
            key,
            bee_dataplane::replay::HOP_WINDOW_BITS,
        )?);
        Ok(())
    }

    /// Checks one fixed Hop key and local binding, without replay commit or frame mutation.
    /// Runtime still checks current membership/Epoch and budgets before creating a candidate.
    pub fn preview_candidate(
        &self,
        network: NetworkId,
        frame: &[u8],
        now: u64,
        policy: &RelayPolicy,
    ) -> Result<CandidateIngress> {
        self.preview_candidate_ms(network, frame, millis(now), policy)
    }

    pub fn preview_candidate_ms(
        &self,
        network: NetworkId,
        frame: &[u8],
        now: u64,
        policy: &RelayPolicy,
    ) -> Result<CandidateIngress> {
        let (ttl, label) = hop_fields(frame)?;
        let slot = self
            .slots
            .get(label as usize)
            .and_then(Option::as_ref)
            .ok_or(Error::Label(crate::LabelError::StaleOrExpired))?;
        let b = &slot.binding;
        let IngressMode::HopAuth { epoch } = b.mode else {
            return Err(Error::Label(crate::LabelError::TrustedIngressForbidden));
        };
        b.check(
            Ingress {
                network,
                peer: b.ingress,
                require_hop_auth: true,
            },
            ttl,
            now,
            policy,
        )?;
        let len = slot
            .auth
            .as_ref()
            .ok_or(Error::Label(crate::LabelError::HopAuthNotInstalled))?
            .preview(frame)?;
        let header = bee_wire::DataHeader::decode(&frame[..len])?;
        Ok(CandidateIngress {
            label,
            peer: b.ingress,
            path: b.path,
            generation: b.generation,
            hop_epoch: epoch,
            counter: header.counter,
        })
    }

    pub fn receive_peering(
        &mut self,
        gateway: &VerifiedGateway,
        expected_label: u16,
        frame: &[u8],
        now: u64,
    ) -> Result<(NodeId, EpochId, usize)> {
        if gateway.deadline() <= now {
            let (_, label) = hop_fields(frame)?;
            if label != expected_label {
                return Err(Error::Label(crate::LabelError::IngressForbidden));
            }
            let b = self.get(label)?;
            if b.scope != SessionScope::Peering(gateway.context()) || b.ingress != gateway.peer() {
                return Err(Error::Label(crate::LabelError::IngressForbidden));
            }
            return Err(Error::Label(crate::LabelError::PeeringLabelInactive));
        }
        self.receive_scoped(
            SessionScope::Peering(gateway.context()),
            gateway.peer(),
            expected_label,
            frame,
            now,
        )
    }

    /// 根据会话范围和入站节点验证接收 Label 与 Hop 认证。
    pub fn receive_scoped(
        &mut self,
        scope: SessionScope,
        ingress: NodeId,
        expected_label: u16,
        frame: &[u8],
        now: u64,
    ) -> Result<(NodeId, EpochId, usize)> {
        let (_, label) = hop_fields(frame)?;
        if label != expected_label {
            return Err(Error::Label(crate::LabelError::IngressForbidden));
        }
        let slot = self
            .slots
            .get_mut(label as usize)
            .and_then(Option::as_mut)
            .ok_or(Error::Label(crate::LabelError::StaleOrExpired))?;
        let b = &slot.binding;
        if b.scope != scope || b.ingress != ingress {
            return Err(Error::Label(crate::LabelError::IngressForbidden));
        }
        if b.state != State::Active || b.lease_until_ms <= now {
            return Err(Error::Label(crate::LabelError::PeeringLabelInactive));
        }
        let Action::Deliver { peer, epoch } = b.action else {
            return Err(Error::Rpc(crate::RpcFailure::PeeringForwardForbidden));
        };
        if peer != ingress {
            return Err(Error::Label(crate::LabelError::IngressForbidden));
        }
        let len = slot
            .auth
            .as_mut()
            .ok_or(Error::Label(crate::LabelError::HopAuthNotInstalled))?
            .verify(frame)?;
        Ok((peer, epoch, len))
    }

    /// No Session or AEAD state is accessible to this function. A failed check never edits bytes.
    pub fn receive(
        &mut self,
        ingress: Ingress,
        frame: &mut [u8],
        now: u64,
        policy: &RelayPolicy,
    ) -> Result<Action> {
        self.receive_ms(ingress, frame, millis(now), policy)
    }

    pub fn receive_ms(
        &mut self,
        ingress: Ingress,
        frame: &mut [u8],
        now: u64,
        policy: &RelayPolicy,
    ) -> Result<Action> {
        self.receive_checked(ingress, frame, now, policy, None)
    }

    pub fn receive_checked(
        &mut self,
        ingress: Ingress,
        frame: &mut [u8],
        now: u64,
        policy: &RelayPolicy,
        checked: Option<&crate::session::CheckedFrame>,
    ) -> Result<Action> {
        let (ttl, label) = hop_fields(frame)?;
        let slot = self
            .slots
            .get_mut(label as usize)
            .and_then(Option::as_mut)
            .ok_or(Error::Label(crate::LabelError::StaleOrExpired))?;
        let b = &slot.binding;
        b.check(ingress, ttl, now, policy)?;
        if matches!(b.mode, IngressMode::HopAuth { .. }) {
            slot.auth
                .as_mut()
                .ok_or(Error::Label(crate::LabelError::HopAuthNotInstalled))?
                .verify_checked(frame, checked)?;
        }
        if let Action::Forward { label, .. } = b.action {
            frame[1] -= 1;
            frame[2..4].copy_from_slice(&label.to_be_bytes());
        }
        Ok(b.action)
    }
}

impl Binding {
    fn check(&self, ingress: Ingress, ttl: u8, now: u64, policy: &RelayPolicy) -> Result<()> {
        if ingress.require_hop_auth && self.mode == IngressMode::TrustedLab {
            return Err(Error::Label(crate::LabelError::TrustedIngressForbidden));
        }
        if self.scope != SessionScope::Member(ingress.network) || self.ingress != ingress.peer {
            return Err(Error::Label(crate::LabelError::IngressForbidden));
        }
        if !matches!(self.state, State::Active | State::Draining) {
            return Err(Error::Label(crate::LabelError::LabelNotActive));
        }
        if self.lease_until_ms <= now {
            return Err(Error::Label(crate::LabelError::LeaseExpired));
        }
        if let Action::Forward { next, .. } = self.action {
            if !policy.allow_relay {
                return Err(Error::Path(crate::PathError::NetworkDenied));
            }
            if !policy.live_neighbors.contains(&next) {
                return Err(Error::Label(crate::LabelError::NextHopDown));
            }
            if ttl <= 1 {
                return Err(Error::Label(crate::LabelError::TtlExpired));
            }
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CandidateIngress {
    pub label: u16,
    pub peer: NodeId,
    pub path: PathId,
    pub generation: u32,
    pub hop_epoch: EpochId,
    pub counter: u64,
}

#[derive(Clone, Copy)]
pub struct Ingress {
    pub network: NetworkId,
    pub peer: NodeId,
    pub require_hop_auth: bool,
}
pub struct RelayPolicy {
    pub allow_relay: bool,
    pub live_neighbors: BTreeSet<NodeId>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use bee_wire::DataHeader;
    fn binding() -> Binding {
        Binding::pending(
            [1; 6],
            [3; 16],
            1,
            [2; 32],
            Action::Forward {
                next: [4; 32],
                label: 42,
                mode: IngressMode::TrustedLab,
            },
            IngressMode::TrustedLab,
            60,
        )
    }
    #[test]
    fn peering_receive_scoped_dynamic_authenticates_scope() {
        use crate::peering::{NetworkPairId, PeerLinkId, Role};
        let link = PeerLinkId {
            pair: NetworkPairId::derive([1; 6], &[1; 32], [2; 6], &[2; 32]).unwrap(),
            local_network: [1; 6],
            remote_network: [2; 6],
            local_root: [1; 32],
            remote_root: [2; 32],
            local_node: [3; 32],
            remote_node: [4; 32],
            local_role: Role::Member,
            remote_role: Role::Gateway,
        };
        let scope = SessionScope::Dynamic(link);
        let (send, _) =
            crate::hop::derive_scoped(scope, [4; 32], [3; 32], &[5; 32], &[6; 32], &[7; 32])
                .unwrap();
        let key = Arc::new(send);
        let mut labels = Labels::default();
        let label = labels
            .allocate_from(
                0x8000,
                Binding::pending_scoped(
                    scope,
                    [9; 16],
                    1,
                    link.remote_node,
                    Action::Deliver {
                        peer: link.remote_node,
                        epoch: [8; 16],
                    },
                    IngressMode::HopAuth { epoch: key.epoch() },
                    1000,
                ),
            )
            .unwrap();
        labels.authenticate(label, Arc::clone(&key)).unwrap();
        labels.activate_ms(label, [9; 16], 1, 0).unwrap();
        let mut frame = DataHeader {
            ttl: 1,
            label,
            counter: 1,
        }
        .encode_prefix()
        .unwrap()
        .to_vec();
        frame.extend([0; 16]);
        frame.extend(key.tag([9; 16], 1, &frame).unwrap());
        assert!(
            labels
                .receive_scoped(
                    SessionScope::Member([1; 6]),
                    link.remote_node,
                    label,
                    &frame,
                    1
                )
                .is_err()
        );
        assert!(
            labels
                .receive_scoped(scope, [7; 32], label, &frame, 1)
                .is_err()
        );
        assert_eq!(
            labels
                .receive_scoped(scope, link.remote_node, label, &frame, 1)
                .unwrap(),
            (
                link.remote_node,
                [8; 16],
                frame.len() - bee_wire::HOP_TAG_LEN
            )
        );
        assert!(
            labels
                .receive_scoped(scope, link.remote_node, label, &frame, 1)
                .is_err()
        );
    }

    #[test]
    fn millisecond_lease_and_transitions_keep_the_fractional_second() {
        let mut labels = Labels::default();
        let b = binding();
        let label = labels
            .allocate(Binding::pending_ms(
                [1; 6],
                b.path,
                b.generation,
                b.ingress,
                b.action,
                b.mode,
                5_999,
            ))
            .unwrap();
        assert_eq!(labels.get(label).unwrap().lease_until_ms(), 5_999);
        assert_eq!(labels.get(label).unwrap().lease_until, 6);
        labels
            .activate_ms(label, b.path, b.generation, 5_500)
            .unwrap();
        labels.refresh_ms(label, 8_999, 5_998).unwrap();
        assert!(labels.refresh_ms(label, 9_999, 8_999).is_err());
        labels.reap_ms(8_998);
        assert_eq!(labels.get(label).unwrap().state, State::Active);
        labels.reap_ms(8_999);
        assert_eq!(labels.get(label).unwrap().state, State::Draining);
        labels.reap_ms(DRAIN_MS + 8_998);
        assert_eq!(labels.get(label).unwrap().state, State::Draining);
        labels.reap_ms(DRAIN_MS + 8_999);
        assert_eq!(labels.get(label).unwrap().state, State::Quarantine);
        labels.reap_ms(DRAIN_MS + QUARANTINE_MS + 8_998);
        assert!(labels.get(label).is_ok());
        assert_eq!(labels.occupied(), 1);
        labels.reap_ms(DRAIN_MS + QUARANTINE_MS + 8_999);
        assert!(labels.get(label).is_err());
        assert_eq!(labels.occupied(), 0);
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
            network: [1; 6],
            peer: [2; 32],
            require_hop_auth: false,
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
    fn hop_label() -> (Labels, Arc<HopKey>, Vec<u8>) {
        let (key, _) =
            crate::hop::derive([1; 6], [2; 32], [3; 32], &[9; 32], &[10; 32], &[11; 32]).unwrap();
        let key = Arc::new(key);
        let mut labels = Labels::with_start(100);
        let mut b = binding();
        b.mode = IngressMode::HopAuth { epoch: key.epoch() };
        let label = labels.allocate(b).unwrap();
        assert!(matches!(
            labels.activate(label, [3; 16], 1, 0),
            Err(Error::Label(crate::LabelError::HopAuthNotInstalled))
        ));
        labels.authenticate(label, Arc::clone(&key)).unwrap();
        labels.activate(label, [3; 16], 1, 0).unwrap();
        let mut frame = DataHeader {
            ttl: 8,
            label,
            counter: 1,
        }
        .encode_prefix()
        .unwrap()
        .to_vec();
        frame.extend([0x55; 16]);
        frame.extend(key.tag([3; 16], 1, &frame).unwrap());
        (labels, key, frame)
    }

    #[test]
    fn revoked_label_drops_auth_without_reusing_its_slot_or_replay_owner() {
        let (mut labels, key, frame) = hop_label();
        let weak = Arc::downgrade(&key);
        let policy = RelayPolicy {
            allow_relay: true,
            live_neighbors: [[4; 32]].into(),
        };
        let ingress = Ingress {
            network: [1; 6],
            peer: [2; 32],
            require_hop_auth: true,
        };
        labels.release(100, 0).unwrap();
        labels
            .receive(ingress, &mut frame.clone(), 0, &policy)
            .unwrap();
        assert!(
            labels.slots[100].as_ref().unwrap().auth.is_some(),
            "graceful drain retains its replay owner"
        );
        labels.revoke(100, 1).unwrap();
        assert!(
            labels.slots[100].as_ref().unwrap().auth.is_none(),
            "revocation must drop key and replay allocations"
        );
        let retired = labels.get(100).unwrap();
        assert_eq!(
            (
                retired.path,
                retired.generation,
                retired.state,
                retired.lease_until
            ),
            ([3; 16], 1, State::Draining, 1)
        );
        assert_eq!(labels.occupied(), 1);
        assert!(labels.activate(100, [3; 16], 1, 1).is_err());
        assert!(labels.refresh(100, 60, 1).is_err());
        assert!(labels.authenticate(100, Arc::clone(&key)).is_err());
        assert!(
            labels
                .receive(ingress, &mut frame.clone(), 1, &policy)
                .is_err()
        );
        labels.revoke(100, 1).unwrap();
        drop(key);
        assert!(
            weak.upgrade().is_none(),
            "retired label must not retain a HopKey"
        );
        assert_ne!(labels.allocate(binding()).unwrap(), 100);
    }

    #[test]
    fn candidate_preview_never_tries_trusted_lab_as_hop_auth() {
        let mut labels = Labels::with_start(100);
        let label = labels.allocate(binding()).unwrap();
        labels.activate(label, [3; 16], 1, 0).unwrap();
        let mut frame = DataHeader {
            ttl: 8,
            label,
            counter: 0,
        }
        .encode_prefix()
        .unwrap()
        .to_vec();
        frame.extend([0; 32]);
        let policy = RelayPolicy {
            allow_relay: true,
            live_neighbors: [[4; 32]].into(),
        };
        assert!(matches!(
            labels.preview_candidate([1; 6], &frame, 0, &policy),
            Err(Error::Label(crate::LabelError::TrustedIngressForbidden))
        ));
    }

    #[test]
    fn candidate_preview_checks_policy_and_cannot_consume_a_label_window() {
        let (mut labels, key, wire) = hop_label();
        let mut policy = RelayPolicy {
            allow_relay: true,
            live_neighbors: [[4; 32]].into(),
        };
        let context = labels.preview_candidate([1; 6], &wire, 0, &policy).unwrap();
        assert_eq!(
            (
                context.label,
                context.peer,
                context.path,
                context.generation,
                context.hop_epoch,
                context.counter
            ),
            (100, [2; 32], [3; 16], 1, key.epoch(), 1)
        );
        assert_eq!(
            labels.preview_candidate([1; 6], &wire, 0, &policy).unwrap(),
            context
        );
        policy.allow_relay = false;
        assert!(labels.preview_candidate([1; 6], &wire, 0, &policy).is_err());
        policy.allow_relay = true;
        assert!(labels.preview_candidate([9; 6], &wire, 0, &policy).is_err());
        let mut incoming = wire.clone();
        labels
            .receive(
                Ingress {
                    network: [1; 6],
                    peer: [2; 32],
                    require_hop_auth: true,
                },
                &mut incoming,
                0,
                &policy,
            )
            .unwrap();
        assert!(matches!(
            labels.preview_candidate([1; 6], &wire, 0, &policy),
            Err(Error::Session(crate::SessionError::ReplayOrTooOld))
        ));
        assert!(
            labels
                .preview_candidate([1; 6], &wire, 60, &policy)
                .is_err()
        );
        assert_eq!(&wire[..4], &[0x11, 8, 0, 100]);
    }

    #[test]
    fn hop_label_authentication_is_immutable_and_does_not_reset_replay() {
        let (mut labels, key, frame) = hop_label();
        let ingress = Ingress {
            network: [1; 6],
            peer: [2; 32],
            require_hop_auth: true,
        };
        let policy = RelayPolicy {
            allow_relay: true,
            live_neighbors: [[4; 32]].into(),
        };
        let mut packet = frame.clone();
        labels.receive(ingress, &mut packet, 0, &policy).unwrap();
        assert_eq!(&packet[..4], &[0x11, 7, 0, 42]);
        assert_eq!(&packet[4..28], &frame[4..28]);
        labels.authenticate(100, Arc::clone(&key)).unwrap();
        assert!(matches!(
            labels.receive(ingress, &mut frame.clone(), 0, &policy),
            Err(Error::Session(crate::SessionError::ReplayOrTooOld))
        ));
        let (wrong, _) =
            crate::hop::derive([1; 6], [2; 32], [3; 32], &[8; 32], &[10; 32], &[11; 32]).unwrap();
        assert!(matches!(
            labels.authenticate(100, Arc::new(wrong)),
            Err(Error::Label(crate::LabelError::HopKeyMismatch))
        ));
        assert_eq!(
            labels.get(100).unwrap().mode,
            IngressMode::HopAuth { epoch: key.epoch() }
        );
    }

    #[test]
    fn label_table_workers_share_one_replay_owner() {
        let (labels, _, frame) = hop_label();
        let labels = Arc::new(std::sync::Mutex::new(labels));
        let accepted = std::thread::scope(|scope| {
            let workers: Vec<_> = (0..32)
                .map(|_| {
                    let labels = Arc::clone(&labels);
                    let mut frame = frame.clone();
                    scope.spawn(move || {
                        labels
                            .lock()
                            .unwrap()
                            .receive(
                                Ingress {
                                    network: [1; 6],
                                    peer: [2; 32],
                                    require_hop_auth: true,
                                },
                                &mut frame,
                                0,
                                &RelayPolicy {
                                    allow_relay: true,
                                    live_neighbors: [[4; 32]].into(),
                                },
                            )
                            .is_ok()
                    })
                })
                .collect();
            workers
                .into_iter()
                .map(|worker| worker.join().unwrap())
                .filter(|accepted| *accepted)
                .count()
        });
        assert_eq!(accepted, 1);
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
