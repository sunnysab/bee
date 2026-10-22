//! Signed multi-hop PATH installation (`REQUEST/OFFER/COMMIT/READY`) and local label leases.
//!
//! This crate is pure state: it consumes CONTROL envelopes that the runtime has
//! already cryptographically verified and returns [`Effect`]s for it to sign
//! (`New`) or forward (`Forward`). It never touches keys, sockets or DATA crypto;
//! [`Labels`] stays the only gate between a path transaction and the DATA plane.
//! `start`/`handle`/`tick`/`release` are idempotent per `path + generation` and
//! never reallocate a live label.
use mesh_core::control::{Envelope, IngressMode, Payload, Request};
use mesh_core::identity::Trust;
use mesh_core::label::{Action, Binding, Labels};
use mesh_core::{EpochId, Error, NetworkId, NodeId, PathId, Result};
use std::collections::{BTreeMap, BTreeSet};

/// Install and wait-for-READY budget in local monotonic seconds.
pub const INSTALL_TIMEOUT: u64 = 10;
pub mod routing;
/// Refresh interval cap; short leases refresh every `lease / 3`.
pub const REFRESH_CAP: u16 = 20;
/// Bound on live-plus-tombstone path entries per node.
/// shortcut: tombstones last until restart; add replay-aware generation GC before sustained path churn.
pub const MAX_PATHS: usize = 1024;
/// Bound on outstanding source requests awaiting a correlated READY.
pub const MAX_PENDING: usize = 32;

pub const REASON_TIMEOUT: u16 = 4;
pub const REASON_EXPIRED: u16 = 4;
pub const REASON_REVOKED: u16 = 3;

/// What the runtime must do with one control action.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Effect {
    /// Sign with the local identity addressed to `recipient` and send to `next`.
    New {
        next: NodeId,
        recipient: NodeId,
        payload: Payload,
    },
    /// Decrement the incoming frame's hop_limit and send the unchanged signed frame to `next`.
    Forward { next: NodeId },
}

/// Local view the runtime must supply on every state transition.
pub struct Access<'a> {
    pub trust: &'a Trust,
    pub neighbors: &'a BTreeMap<NodeId, IngressMode>,
    pub epochs: &'a BTreeSet<(NodeId, EpochId)>,
}

/// A source's usable outbound binding: label belongs to the first hop.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Outbound {
    pub next: NodeId,
    pub label: u16,
    pub peer: NodeId,
    pub epoch: EpochId,
    pub mode: IngressMode,
    pub generation: u32,
    pub frame_budget: u16,
    /// Actual source lease deadline in the Installer's monotonic second domain.
    pub lease_deadline_secs: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Phase {
    Pending,
    Active,
    Draining,
    Dead,
}

struct Path {
    generation: u32,
    hops: Vec<NodeId>,
    index: usize,
    epoch: EpochId,
    lease: u16,
    policy_hint: u16,
    frame_budget: u16,
    /// Source: label the first hop asked for. Otherwise: this node's inbound label.
    label: Option<u16>,
    /// Intermediate: label the next hop asked for.
    next_label: u16,
    input_mode: Option<IngressMode>,
    next_mode: Option<IngressMode>,
    phase: Phase,
    install_at: u64,
    /// Source only: monotonic instant the active outbound lease ends.
    deadline: u64,
    /// Source only: next periodic REFRESH instant.
    refresh_at: u64,
    /// Source only: signed request id -> (sent instant, requested lease).
    pending: BTreeMap<PathId, (u64, u16)>,
}

pub struct Installer {
    local: NodeId,
    network: NetworkId,
    pub labels: Labels,
    paths: BTreeMap<PathId, Path>,
}

impl Installer {
    pub fn new(local: NodeId, network: NetworkId) -> Self {
        Self {
            local,
            network,
            labels: Labels::default(),
            paths: BTreeMap::new(),
        }
    }

    /// Source-side request. Installs the transaction and returns the REQUEST to sign.
    pub fn start(&mut self, r: Request, now: u64, access: &Access) -> Result<Vec<Effect>> {
        r.validate()?;
        self.access_ok(access)?;
        if r.source != self.local {
            return Err(Error::Invalid("NOT_SOURCE"));
        }
        let index = self.index_of(&r.hops)?;
        if index != 0 {
            return Err(Error::Invalid("NOT_SOURCE"));
        }
        self.validate_chain(&r, 0, access)?;
        if let Some(p) = self.paths.get(&r.path) {
            if p.generation == r.generation
                && p.hops == r.hops
                && p.epoch == r.epoch
                && p.lease == r.lease
                && p.policy_hint == r.policy_hint
                && p.frame_budget == r.frame_budget
            {
                return Ok(Vec::new());
            }
            return Err(Error::Invalid("IMMUTABLE_PATH"));
        }
        self.reserve_slot()?;
        self.paths.insert(
            r.path,
            Path {
                generation: r.generation,
                hops: r.hops.clone(),
                index: 0,
                epoch: r.epoch,
                lease: r.lease,
                policy_hint: r.policy_hint,
                frame_budget: r.frame_budget,
                label: None,
                next_label: 0,
                input_mode: None,
                next_mode: None,
                phase: Phase::Pending,
                install_at: now,
                deadline: 0,
                refresh_at: 0,
                pending: BTreeMap::new(),
            },
        );
        Ok(vec![Effect::New {
            next: r.hops[1],
            recipient: r.target,
            payload: Payload::Request(r),
        }])
    }

    /// Process one already-verified CONTROL envelope received from `ingress`.
    pub fn handle(
        &mut self,
        e: &Envelope,
        ingress: NodeId,
        now: u64,
        access: &Access,
    ) -> Result<Vec<Effect>> {
        self.access_ok(access)?;
        match &e.payload {
            Payload::Request(r) => self.on_request(r, e, ingress, now, access),
            Payload::Offer { .. } => self.on_offer(e, ingress, now, access),
            Payload::Commit { .. } => self.on_commit(e, ingress, now, access),
            Payload::Ready { .. } => self.on_ready(e, ingress, now, access),
            Payload::Refresh { .. } => self.on_refresh(e, ingress, now, access),
            // Teardown keeps its own origin/ingress checks; it must work after ACL loss.
            Payload::Release { .. } => self.on_release(e, ingress, now),
            Payload::Abort { .. } => self.on_abort(e, ingress, now),
            _ => Err(Error::Invalid("UNSUPPORTED_PATH_MESSAGE")),
        }
    }

    /// Record the id the runtime assigned to a source-signed COMMIT/REFRESH so a
    /// READY can be correlated. `deadline` is later derived from this sent instant,
    /// never from READY receipt.
    pub fn sent(&mut self, payload: &Payload, id: PathId, now: u64) -> Result<()> {
        let (path, generation, lease) = match payload {
            Payload::Commit { path, generation } => (*path, *generation, None),
            Payload::Refresh {
                path,
                generation,
                lease,
            } => (*path, *generation, Some(*lease)),
            _ => return Err(Error::Invalid("NOT_SOURCE_REQUEST")),
        };
        let p = self.paths.get_mut(&path).ok_or(Error::Invalid("NO_PATH"))?;
        if p.index != 0
            || p.generation != generation
            || matches!(p.phase, Phase::Dead | Phase::Draining)
        {
            return Err(Error::Invalid("NOT_SOURCE_REQUEST"));
        }
        let lease = lease.unwrap_or(p.lease);
        // First call wins: a repeat of the same id must not move the sent instant,
        // which READY turns into the lease deadline.
        if !p.pending.contains_key(&id) && p.pending.len() >= MAX_PENDING {
            return Err(Error::Invalid("RESOURCE_LIMITED"));
        }
        p.pending.entry(id).or_insert((now, lease));
        Ok(())
    }

    /// Outbound binding for DATA. Only an active, unexpired source path is usable.
    pub fn route(&self, path: PathId, now: u64) -> Result<Outbound> {
        let p = self.paths.get(&path).ok_or(Error::Invalid("NO_PATH"))?;
        if p.index != 0 {
            return Err(Error::Invalid("NOT_SOURCE"));
        }
        if p.phase != Phase::Active || p.deadline <= now {
            return Err(Error::Invalid("PATH_NOT_ACTIVE"));
        }
        let label = p.label.ok_or(Error::Invalid("NO_LABEL"))?;
        Ok(Outbound {
            next: p.hops[1],
            label,
            peer: p.hops[p.hops.len() - 1],
            epoch: p.epoch,
            mode: p.next_mode.ok_or(Error::Invalid("NO_EGRESS_MODE"))?,
            generation: p.generation,
            lease_deadline_secs: p.deadline,
            frame_budget: p.frame_budget,
        })
    }

    /// Source-initiated graceful teardown; downstream labels drain, never revoke.
    /// `_now` is part of the runtime contract but a source owns no inbound label.
    pub fn release(&mut self, path: PathId, _now: u64) -> Result<Vec<Effect>> {
        let p = self.paths.get(&path).ok_or(Error::Invalid("NO_PATH"))?;
        if p.index != 0 {
            return Err(Error::Invalid("NOT_SOURCE"));
        }
        match p.phase {
            Phase::Dead => return Err(Error::Invalid("PATH_DEAD")),
            Phase::Draining => return Ok(Vec::new()),
            _ => {}
        }
        let hops = p.hops.clone();
        let generation = p.generation;
        let p = self.paths.get_mut(&path).expect("checked");
        p.phase = Phase::Draining;
        p.deadline = 0;
        p.refresh_at = 0;
        p.pending.clear();
        Ok(vec![Effect::New {
            next: hops[1],
            recipient: hops[hops.len() - 1],
            payload: Payload::Release { path, generation },
        }])
    }

    /// Periodic driver: lease/install timeouts, authorization and neighbor loss,
    /// and source REFRESH generation. Returns ABORT effects for revoked paths.
    pub fn tick(&mut self, now: u64, access: &Access) -> Vec<Effect> {
        self.labels.reap(now);
        if access.trust.network != self.network {
            return Vec::new();
        }
        let mut effects = Vec::new();
        let ids: Vec<PathId> = self.paths.keys().copied().collect();
        for id in ids {
            let Some(p) = self.paths.get(&id) else {
                continue;
            };
            if p.phase == Phase::Dead {
                continue;
            }
            let (index, n, hops, generation, phase, label, lease, epoch) = (
                p.index,
                p.hops.len(),
                p.hops.clone(),
                p.generation,
                p.phase,
                p.label,
                p.lease,
                p.epoch,
            );
            if !self.authorized(&hops, index, epoch, access) {
                effects.extend(self.abort_path(id, now, REASON_REVOKED));
                continue;
            }
            match phase {
                Phase::Pending => {
                    let install_at = self.paths[&id].install_at;
                    if now >= install_at + INSTALL_TIMEOUT {
                        effects.extend(self.abort_path(id, now, REASON_TIMEOUT));
                    }
                }
                Phase::Active if index > 0 => {
                    let expired = match label {
                        Some(l) => self
                            .labels
                            .get(l)
                            .map(|b| b.lease_until <= now)
                            .unwrap_or(true),
                        None => true,
                    };
                    if expired {
                        effects.extend(self.abort_path(id, now, REASON_EXPIRED));
                    }
                }
                Phase::Active => {
                    let (deadline, refresh_at, stale) = {
                        let p = &self.paths[&id];
                        (
                            p.deadline,
                            p.refresh_at,
                            p.pending
                                .values()
                                .any(|(at, _)| now >= at + INSTALL_TIMEOUT),
                        )
                    };
                    if deadline <= now || stale {
                        effects.extend(self.abort_path(id, now, REASON_EXPIRED));
                    } else if now >= refresh_at {
                        effects.push(Effect::New {
                            next: hops[1],
                            recipient: hops[n - 1],
                            payload: Payload::Refresh {
                                path: id,
                                generation,
                                lease,
                            },
                        });
                        let p = self.paths.get_mut(&id).expect("checked");
                        p.refresh_at = now + interval(lease);
                    }
                }
                Phase::Draining | Phase::Dead => {}
            }
        }
        effects
    }

    /// Event-driven invalidation must precede the next queued DATA batch.
    pub fn invalidate(&mut self, peer: NodeId, now: u64) -> Vec<Effect> {
        let affected: Vec<_> = self
            .paths
            .iter()
            .filter(|(_, p)| p.hops.contains(&peer) && p.phase != Phase::Dead)
            .map(|(id, _)| *id)
            .collect();
        let mut effects = Vec::new();
        for path in affected {
            effects.extend(self.abort_path(path, now, REASON_REVOKED));
        }
        effects
    }

    /// Paths in the ACTIVE phase; pending and draining paths do not count.
    pub fn active_count(&self) -> usize {
        self.paths
            .values()
            .filter(|p| p.phase == Phase::Active)
            .count()
    }

    fn on_request(
        &mut self,
        r: &Request,
        e: &Envelope,
        ingress: NodeId,
        now: u64,
        access: &Access,
    ) -> Result<Vec<Effect>> {
        // Cheap public-API defense: envelopes may arrive fabricated in tests.
        r.validate()?;
        if e.origin != r.source || e.recipient != r.target {
            return Err(Error::Invalid("BAD_REQUEST_ORIGIN"));
        }
        let index = self.index_of(&r.hops)?;
        if index == 0 {
            return Err(Error::Invalid("SOURCE_REFLECTED"));
        }
        self.validate_chain(r, index, access)?;
        if ingress != r.hops[index - 1] {
            return Err(Error::Invalid("BAD_INGRESS"));
        }
        if let Some(p) = self.paths.get(&r.path) {
            if p.generation != r.generation
                || p.hops != r.hops
                || p.epoch != r.epoch
                || p.lease != r.lease
                || p.policy_hint != r.policy_hint
                || p.frame_budget != r.frame_budget
            {
                return Err(Error::Invalid("IMMUTABLE_PATH"));
            }
            return match p.phase {
                Phase::Dead | Phase::Draining => Err(Error::Invalid("PATH_DEAD")),
                _ if index + 1 == r.hops.len() => Ok(vec![self.offer(r.path)?]),
                _ => Ok(vec![Effect::Forward {
                    next: r.hops[index + 1],
                }]),
            };
        }
        self.reserve_slot()?;
        let label = if index + 1 == r.hops.len() {
            let action = Action::Deliver {
                peer: r.source,
                epoch: r.epoch,
            };
            Some(self.allocate(
                r.path,
                r.generation,
                (ingress, access.neighbors[&ingress]),
                action,
                r.lease,
                now,
            )?)
        } else {
            None
        };
        self.paths.insert(
            r.path,
            Path {
                generation: r.generation,
                hops: r.hops.clone(),
                index,
                epoch: r.epoch,
                lease: r.lease,
                policy_hint: r.policy_hint,
                frame_budget: r.frame_budget,
                label,
                next_label: 0,
                input_mode: Some(access.neighbors[&ingress]),
                next_mode: None,
                phase: Phase::Pending,
                install_at: now,
                deadline: 0,
                refresh_at: 0,
                pending: BTreeMap::new(),
            },
        );
        match label {
            Some(_) => Ok(vec![self.offer(r.path)?]),
            None => Ok(vec![Effect::Forward {
                next: r.hops[index + 1],
            }]),
        }
    }

    fn on_offer(
        &mut self,
        e: &Envelope,
        ingress: NodeId,
        now: u64,
        access: &Access,
    ) -> Result<Vec<Effect>> {
        let Payload::Offer {
            path,
            index,
            label,
            downstream,
            downstream_label,
            generation,
            action,
            lease: granted,
            ingress: offered_ingress,
        } = &e.payload
        else {
            return Err(Error::Invalid("UNSUPPORTED_PATH_MESSAGE"));
        };
        let (pindex, n, hops, epoch, phase, stored, stored_down, lease, stored_gen) = {
            let p = self.paths.get(path).ok_or(Error::Invalid("NO_PATH"))?;
            (
                p.index,
                p.hops.len(),
                p.hops.clone(),
                p.epoch,
                p.phase,
                p.label,
                p.next_label,
                p.lease,
                p.generation,
            )
        };
        if *generation != stored_gen {
            return Err(Error::Invalid("STALE_GENERATION"));
        }
        match phase {
            Phase::Dead | Phase::Draining => return Err(Error::Invalid("PATH_DEAD")),
            _ => {}
        }
        if pindex + 1 != usize::from(*index) || pindex + 1 >= n {
            return Err(Error::Invalid("BAD_OFFER_INDEX"));
        }
        let up = hops[pindex + 1];
        if e.origin != up || ingress != up || e.recipient != self.local {
            return Err(Error::Invalid("BAD_INGRESS"));
        }
        // ACL, adjacency and Session can be revoked between ticks; re-check per message.
        if !self.authorized(&hops, pindex, epoch, access) {
            return Err(Error::Invalid("NOT_AUTHORIZED"));
        }
        if *label == 0 {
            return Err(Error::Invalid("INVALID_LABEL"));
        }
        if *granted != lease {
            return Err(Error::Invalid("LEASE_MISMATCH"));
        }
        let expected_action = if pindex + 1 == n - 1 { 1 } else { 2 };
        if *action != expected_action {
            return Err(Error::Invalid("BAD_OFFER_ACTION"));
        }
        if pindex + 1 == n - 1 {
            if *downstream != [0; 32] || *downstream_label != 0 {
                return Err(Error::Invalid("BAD_OFFER_DOWNSTREAM"));
            }
        } else if *downstream != hops[pindex + 2] || *downstream_label == 0 {
            return Err(Error::Invalid("BAD_OFFER_DOWNSTREAM"));
        }
        let p = &self.paths[path];
        if let Some(mode) = p.next_mode
            && mode != *offered_ingress
        {
            return Err(Error::Invalid("OFFER_MODE_CHANGED"));
        }
        if phase == Phase::Pending
            && (access.neighbors.get(&up) != Some(offered_ingress)
                || p.input_mode
                    .is_some_and(|mode| access.neighbors.get(&hops[pindex - 1]) != Some(&mode)))
        {
            return Err(Error::Invalid("STALE_HOP_EPOCH"));
        }
        if let Some(existing) = stored {
            if pindex == 0 {
                if existing != *label {
                    return Err(Error::Invalid("OFFER_CHANGED"));
                }
                if phase == Phase::Active || !self.paths[path].pending.is_empty() {
                    // An outstanding COMMIT/REFRESH keeps its original id and sent
                    // instant; the transport retransmits it instead of a new one.
                    return Ok(Vec::new());
                }
                let target = hops[n - 1];
                return Ok(vec![Effect::New {
                    next: up,
                    recipient: target,
                    payload: Payload::Commit {
                        path: *path,
                        generation: *generation,
                    },
                }]);
            }
            if stored_down != *label {
                return Err(Error::Invalid("OFFER_CHANGED"));
            }
            return Ok(vec![self.offer(*path)?]);
        }
        if pindex == 0 {
            let p = self.paths.get_mut(path).expect("checked");
            p.label = Some(*label);
            p.next_mode = Some(*offered_ingress);
            p.install_at = now;
            let target = hops[n - 1];
            Ok(vec![Effect::New {
                next: up,
                recipient: target,
                payload: Payload::Commit {
                    path: *path,
                    generation: *generation,
                },
            }])
        } else {
            let next = hops[pindex + 1];
            // DATA arrives from the upstream hop, not from the OFFER's downstream sender.
            let own = self.allocate(
                *path,
                *generation,
                (
                    hops[pindex - 1],
                    self.paths[path].input_mode.expect("inbound path mode"),
                ),
                Action::Forward {
                    next,
                    label: *label,
                    mode: *offered_ingress,
                },
                lease,
                now,
            )?;
            let p = self.paths.get_mut(path).expect("checked");
            p.label = Some(own);
            p.next_label = *label;
            p.next_mode = Some(*offered_ingress);
            Ok(vec![self.offer(*path)?])
        }
    }

    fn on_commit(
        &mut self,
        e: &Envelope,
        ingress: NodeId,
        now: u64,
        access: &Access,
    ) -> Result<Vec<Effect>> {
        let Payload::Commit { path, generation } = &e.payload else {
            return Err(Error::Invalid("UNSUPPORTED_PATH_MESSAGE"));
        };
        let (pindex, n, hops, epoch, phase, label, lease, stored_gen) = {
            let p = self.paths.get(path).ok_or(Error::Invalid("NO_PATH"))?;
            (
                p.index,
                p.hops.len(),
                p.hops.clone(),
                p.epoch,
                p.phase,
                p.label,
                p.lease,
                p.generation,
            )
        };
        if *generation != stored_gen {
            return Err(Error::Invalid("STALE_GENERATION"));
        }
        if pindex == 0 {
            return Err(Error::Invalid("SOURCE_REFLECTED"));
        }
        if e.origin != hops[0] {
            return Err(Error::Invalid("BAD_COMMIT_ORIGIN"));
        }
        if e.recipient != hops[n - 1] {
            return Err(Error::Invalid("BAD_COMMIT_RECIPIENT"));
        }
        if ingress != hops[pindex - 1] {
            return Err(Error::Invalid("BAD_INGRESS"));
        }
        // Activation is state-changing: re-check ACL, adjacency and Session now.
        if !self.authorized(&hops, pindex, epoch, access) {
            return Err(Error::Invalid("NOT_AUTHORIZED"));
        }
        match phase {
            Phase::Dead | Phase::Draining => return Err(Error::Invalid("PATH_DEAD")),
            _ => {}
        }
        let label = label.ok_or(Error::Invalid("NO_LABEL"))?;
        if self.labels.get(label)?.lease_until <= now {
            return Err(Error::Invalid("EXPIRED"));
        }
        if phase == Phase::Pending {
            if !self.current_modes(*path, access) {
                return Err(Error::Invalid("STALE_HOP_EPOCH"));
            }
            self.labels.activate(label, *path, stored_gen, now)?;
            self.labels.refresh(label, now + u64::from(lease), now)?;
            self.paths.get_mut(path).expect("checked").phase = Phase::Active;
        }
        if pindex + 1 == n {
            Ok(vec![Effect::New {
                next: hops[pindex - 1],
                recipient: hops[0],
                payload: Payload::Ready {
                    path: *path,
                    generation: stored_gen,
                    lease,
                    request_id: e.id,
                },
            }])
        } else {
            Ok(vec![Effect::Forward {
                next: hops[pindex + 1],
            }])
        }
    }

    fn on_ready(
        &mut self,
        e: &Envelope,
        ingress: NodeId,
        now: u64,
        access: &Access,
    ) -> Result<Vec<Effect>> {
        let Payload::Ready {
            path,
            generation,
            lease,
            request_id,
        } = &e.payload
        else {
            return Err(Error::Invalid("UNSUPPORTED_PATH_MESSAGE"));
        };
        let (pindex, n, hops, epoch, phase, stored_gen, requested) = {
            let p = self.paths.get(path).ok_or(Error::Invalid("NO_PATH"))?;
            (
                p.index,
                p.hops.len(),
                p.hops.clone(),
                p.epoch,
                p.phase,
                p.generation,
                p.lease,
            )
        };
        if *generation != stored_gen {
            return Err(Error::Invalid("STALE_GENERATION"));
        }
        if pindex + 1 == n {
            return Err(Error::Invalid("DESTINATION_READY"));
        }
        if e.origin != hops[n - 1] {
            return Err(Error::Invalid("BAD_READY_SIGNER"));
        }
        if e.recipient != hops[0] {
            return Err(Error::Invalid("BAD_READY_RECIPIENT"));
        }
        if ingress != hops[pindex + 1] {
            return Err(Error::Invalid("BAD_INGRESS"));
        }
        if !self.authorized(&hops, pindex, epoch, access) {
            return Err(Error::Invalid("NOT_AUTHORIZED"));
        }
        match phase {
            Phase::Dead | Phase::Draining => return Err(Error::Invalid("PATH_DEAD")),
            _ => {}
        }
        if pindex != 0 {
            if phase != Phase::Active {
                return Err(Error::Invalid("PATH_NOT_ACTIVE"));
            }
            return Ok(vec![Effect::Forward {
                next: hops[pindex - 1],
            }]);
        }
        if phase == Phase::Pending && !self.current_modes(*path, access) {
            return Err(Error::Invalid("STALE_HOP_EPOCH"));
        }
        let Some((sent_at, _)) = self.paths[path].pending.get(request_id).copied() else {
            // Stale or duplicate READY: it must never extend a newer refresh.
            return Ok(Vec::new());
        };
        if *lease != requested {
            return Err(Error::Invalid("LEASE_MISMATCH"));
        }
        let p = self.paths.get_mut(path).expect("checked");
        p.pending.remove(request_id);
        p.phase = Phase::Active;
        p.deadline = sent_at + u64::from(*lease);
        p.refresh_at = now + interval(*lease);
        Ok(Vec::new())
    }

    fn on_refresh(
        &mut self,
        e: &Envelope,
        ingress: NodeId,
        now: u64,
        access: &Access,
    ) -> Result<Vec<Effect>> {
        let Payload::Refresh {
            path,
            generation,
            lease,
        } = &e.payload
        else {
            return Err(Error::Invalid("UNSUPPORTED_PATH_MESSAGE"));
        };
        let (pindex, n, hops, epoch, phase, label, stored_gen, requested) = {
            let p = self.paths.get(path).ok_or(Error::Invalid("NO_PATH"))?;
            (
                p.index,
                p.hops.len(),
                p.hops.clone(),
                p.epoch,
                p.phase,
                p.label,
                p.generation,
                p.lease,
            )
        };
        if *generation != stored_gen {
            return Err(Error::Invalid("STALE_GENERATION"));
        }
        if pindex == 0 {
            return Err(Error::Invalid("SOURCE_REFLECTED"));
        }
        if e.origin != hops[0] {
            return Err(Error::Invalid("BAD_REFRESH_ORIGIN"));
        }
        if e.recipient != hops[n - 1] {
            return Err(Error::Invalid("BAD_REFRESH_RECIPIENT"));
        }
        if ingress != hops[pindex - 1] {
            return Err(Error::Invalid("BAD_INGRESS"));
        }
        // Extending a lease is state-changing; revoked ACL/adjacency/Session must fail.
        if !self.authorized(&hops, pindex, epoch, access) {
            return Err(Error::Invalid("NOT_AUTHORIZED"));
        }
        if phase != Phase::Active {
            return Err(Error::Invalid("PATH_NOT_ACTIVE"));
        }
        if *lease != requested {
            return Err(Error::Invalid("LEASE_MISMATCH"));
        }
        if !self.current_modes(*path, access) {
            return Err(Error::Invalid("STALE_HOP_EPOCH"));
        }
        let label = label.ok_or(Error::Invalid("NO_LABEL"))?;
        self.labels.refresh(label, now + u64::from(*lease), now)?;
        if pindex + 1 == n {
            Ok(vec![Effect::New {
                next: hops[pindex - 1],
                recipient: hops[0],
                payload: Payload::Ready {
                    path: *path,
                    generation: stored_gen,
                    lease: *lease,
                    request_id: e.id,
                },
            }])
        } else {
            Ok(vec![Effect::Forward {
                next: hops[pindex + 1],
            }])
        }
    }

    fn on_release(&mut self, e: &Envelope, ingress: NodeId, now: u64) -> Result<Vec<Effect>> {
        let Payload::Release { path, generation } = &e.payload else {
            return Err(Error::Invalid("UNSUPPORTED_PATH_MESSAGE"));
        };
        let (pindex, n, hops, phase, label) = {
            let p = self.paths.get(path).ok_or(Error::Invalid("NO_PATH"))?;
            (p.index, p.hops.len(), p.hops.clone(), p.phase, p.label)
        };
        if *generation != self.paths[path].generation {
            return Err(Error::Invalid("STALE_GENERATION"));
        }
        if pindex == 0 {
            return Err(Error::Invalid("SOURCE_REFLECTED"));
        }
        if e.origin != hops[0] {
            return Err(Error::Invalid("BAD_RELEASE_ORIGIN"));
        }
        if e.recipient != hops[n - 1] {
            return Err(Error::Invalid("BAD_RELEASE_RECIPIENT"));
        }
        if ingress != hops[pindex - 1] {
            return Err(Error::Invalid("BAD_INGRESS"));
        }
        if phase == Phase::Dead {
            return Err(Error::Invalid("PATH_DEAD"));
        }
        let label = label.ok_or(Error::Invalid("NO_LABEL"))?;
        self.labels.release(label, now)?;
        self.paths.get_mut(path).expect("checked").phase = Phase::Draining;
        if pindex + 1 == n {
            Ok(Vec::new())
        } else {
            Ok(vec![Effect::Forward {
                next: hops[pindex + 1],
            }])
        }
    }

    fn on_abort(&mut self, e: &Envelope, ingress: NodeId, now: u64) -> Result<Vec<Effect>> {
        let Payload::Abort {
            path,
            generation,
            reason,
        } = &e.payload
        else {
            return Err(Error::Invalid("UNSUPPORTED_PATH_MESSAGE"));
        };
        let (pindex, n, hops, phase) = {
            let p = self.paths.get(path).ok_or(Error::Invalid("NO_PATH"))?;
            (p.index, p.hops.len(), p.hops.clone(), p.phase)
        };
        if *generation != self.paths[path].generation {
            return Err(Error::Invalid("STALE_GENERATION"));
        }
        if !hops.contains(&e.origin) || e.recipient != self.local {
            return Err(Error::Invalid("BAD_ABORT_ORIGIN"));
        }
        let prev = if pindex > 0 {
            Some(hops[pindex - 1])
        } else {
            None
        };
        let next = if pindex + 1 < n {
            Some(hops[pindex + 1])
        } else {
            None
        };
        if Some(ingress) != prev && Some(ingress) != next {
            return Err(Error::Invalid("BAD_INGRESS"));
        }
        if phase == Phase::Dead {
            return Ok(Vec::new());
        }
        self.kill(*path, now);
        let onward = if Some(ingress) == prev { next } else { prev };
        Ok(onward
            .map(|t| {
                vec![Effect::New {
                    next: t,
                    recipient: t,
                    payload: Payload::Abort {
                        path: *path,
                        generation: *generation,
                        reason: *reason,
                    },
                }]
            })
            .unwrap_or_default())
    }

    fn kill(&mut self, path: PathId, now: u64) {
        let Some(p) = self.paths.get_mut(&path) else {
            return;
        };
        p.phase = Phase::Dead;
        p.deadline = 0;
        p.refresh_at = 0;
        p.pending.clear();
        // Only index > 0 owns an inbound label; a source's `label` belongs to the first hop.
        if p.index > 0
            && let Some(label) = p.label
        {
            let _ = self.labels.revoke(label, now);
        }
    }

    /// Revoke locally and ABORT every adjacent hop on the path.
    fn abort_path(&mut self, path: PathId, now: u64, reason: u16) -> Vec<Effect> {
        let Some(p) = self.paths.get(&path) else {
            return Vec::new();
        };
        if p.phase == Phase::Dead {
            return Vec::new();
        }
        let (index, n, hops, generation) = (p.index, p.hops.len(), p.hops.clone(), p.generation);
        self.kill(path, now);
        let mut out = Vec::new();
        if index > 0 {
            out.push(abort_effect(&hops, index - 1, path, generation, reason));
        }
        if index + 1 < n {
            out.push(abort_effect(&hops, index + 1, path, generation, reason));
        }
        out
    }

    fn allocate(
        &mut self,
        path: PathId,
        generation: u32,
        ingress: (NodeId, IngressMode),
        action: Action,
        lease: u16,
        now: u64,
    ) -> Result<u16> {
        self.labels.allocate(Binding::pending(
            self.network,
            path,
            generation,
            ingress.0,
            action,
            ingress.1,
            now.saturating_add(u64::from(lease)),
        ))
    }

    fn offer(&self, path: PathId) -> Result<Effect> {
        let p = self.paths.get(&path).ok_or(Error::Invalid("NO_PATH"))?;
        let label = p.label.ok_or(Error::Invalid("NO_LABEL"))?;
        let binding = self.labels.get(label)?;
        let prev = p.hops[p.index - 1];
        let terminal = p.index + 1 == p.hops.len();
        Ok(Effect::New {
            next: prev,
            recipient: prev,
            payload: Payload::Offer {
                ingress: binding.mode,
                path,
                index: p.index as u8,
                label,
                downstream: if terminal {
                    [0; 32]
                } else {
                    p.hops[p.index + 1]
                },
                downstream_label: p.next_label,
                generation: p.generation,
                action: if terminal { 1 } else { 2 },
                lease: p.lease,
            },
        })
    }

    fn current_modes(&self, path: PathId, access: &Access) -> bool {
        let p = &self.paths[&path];
        if p.input_mode
            .is_some_and(|mode| access.neighbors.get(&p.hops[p.index - 1]) != Some(&mode))
        {
            return false;
        }
        if p.index + 1 < p.hops.len()
            && p.next_mode
                .is_some_and(|mode| access.neighbors.get(&p.hops[p.index + 1]) != Some(&mode))
        {
            return false;
        }
        true
    }

    /// Includes draining/quarantined labels so retired keys cannot be freed too early.
    pub fn hop_references(&self) -> BTreeSet<(NodeId, EpochId)> {
        let mut needed = BTreeSet::new();
        for p in self.paths.values() {
            if p.index == 0
                && matches!(p.phase, Phase::Pending | Phase::Active)
                && let Some(IngressMode::HopAuth { epoch }) = p.next_mode
            {
                needed.insert((p.hops[1], epoch));
            }
        }
        for (_, b) in self.labels.bindings() {
            if let IngressMode::HopAuth { epoch } = b.mode {
                needed.insert((b.ingress, epoch));
            }
            if let Action::Forward {
                next,
                mode: IngressMode::HopAuth { epoch },
                ..
            } = b.action
            {
                needed.insert((next, epoch));
            }
        }
        needed
    }

    /// Includes tombstones; runtime admission must not recycle protocol state to evade a budget.
    pub fn path_count(&self) -> usize {
        self.paths.len()
    }

    pub fn contains_path(&self, path: PathId) -> bool {
        self.paths.contains_key(&path)
    }

    /// Used by runtime revocation to discard queued controls for affected paths.
    pub fn contains_hop(&self, path: PathId, peer: NodeId) -> bool {
        self.paths
            .get(&path)
            .is_some_and(|p| p.hops.contains(&peer))
    }

    /// True only for a prepared outgoing leg of a locally usable directed overlay path.
    pub fn sends_to(&self, path: PathId, peer: NodeId) -> bool {
        self.paths.get(&path).is_some_and(|p| {
            matches!(p.phase, Phase::Active | Phase::Draining)
                && p.hops.get(p.index + 1) == Some(&peer)
        })
    }

    /// Bounded table: tombstones are never recycled, so a full table fails closed.
    fn reserve_slot(&mut self) -> Result<()> {
        if self.paths.len() >= MAX_PATHS {
            return Err(Error::Invalid("RESOURCE_LIMITED"));
        }
        Ok(())
    }

    fn access_ok(&self, access: &Access) -> Result<()> {
        if access.trust.network != self.network {
            return Err(Error::Invalid("NETWORK_DENIED"));
        }
        access.trust.member(&self.local)?;
        Ok(())
    }

    fn index_of(&self, hops: &[NodeId]) -> Result<usize> {
        hops.iter()
            .position(|h| *h == self.local)
            .ok_or(Error::Invalid("NOT_ON_PATH"))
    }

    fn validate_chain(&self, r: &Request, index: usize, access: &Access) -> Result<()> {
        let n = r.hops.len();
        if index >= n {
            return Err(Error::Invalid("NOT_ON_PATH"));
        }
        for (i, hop) in r.hops.iter().enumerate() {
            let m = access.trust.member(hop)?;
            if i == 0 || i == n - 1 {
                if !m.data {
                    return Err(Error::Invalid("DATA_DENIED"));
                }
            } else if !m.relay {
                return Err(Error::Invalid("RELAY_DENIED"));
            }
        }
        if index > 0 && !access.neighbors.contains_key(&r.hops[index - 1]) {
            return Err(Error::Invalid("NO_NEIGHBOR"));
        }
        if index + 1 < n && !access.neighbors.contains_key(&r.hops[index + 1]) {
            return Err(Error::Invalid("NO_NEIGHBOR"));
        }
        if index == 0 && !access.epochs.contains(&(r.target, r.epoch)) {
            return Err(Error::Invalid("NO_SESSION_EPOCH"));
        }
        if index + 1 == n && !access.epochs.contains(&(r.source, r.epoch)) {
            return Err(Error::Invalid("NO_SESSION_EPOCH"));
        }
        Ok(())
    }

    fn authorized(&self, hops: &[NodeId], index: usize, epoch: EpochId, access: &Access) -> bool {
        if access.trust.member(&self.local).is_err() {
            return false;
        }
        let n = hops.len();
        for (i, hop) in hops.iter().enumerate() {
            match access.trust.member(hop) {
                Ok(m) if i == 0 || i == n - 1 => {
                    if !m.data {
                        return false;
                    }
                }
                Ok(m) => {
                    if !m.relay {
                        return false;
                    }
                }
                Err(_) => return false,
            }
        }
        if index > 0 && !access.neighbors.contains_key(&hops[index - 1]) {
            return false;
        }
        if index + 1 < n && !access.neighbors.contains_key(&hops[index + 1]) {
            return false;
        }
        if index == 0 && !access.epochs.contains(&(hops[n - 1], epoch)) {
            return false;
        }
        if index + 1 == n && !access.epochs.contains(&(hops[0], epoch)) {
            return false;
        }
        true
    }
}

fn abort_effect(hops: &[NodeId], at: usize, path: PathId, generation: u32, reason: u16) -> Effect {
    let hop = hops[at];
    Effect::New {
        next: hop,
        recipient: hop,
        payload: Payload::Abort {
            path,
            generation,
            reason,
        },
    }
}

fn interval(lease: u16) -> u64 {
    u64::from(lease / 3).clamp(1, u64::from(REFRESH_CAP))
}

pub mod manager;
