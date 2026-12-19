//! End-to-end PATH transaction tests over fabricated (already-verified) envelopes.
//!
//! The harness plays the runtime: it signs nothing, but it sets `origin` as if the
//! signature had been checked, forwards `Forward` frames unchanged and rebuilds a
//! fresh envelope (new message id) for every `New` effect.
use bee_core::control::{Envelope, IngressMode, Payload, Request};
use bee_core::identity::{Identity, Trust};
use bee_core::label::{Action, Ingress, RelayPolicy, State};
use bee_core::{EpochId, NodeId, PathId, Result};
use bee_path::{Access, Effect, Installer};
use std::collections::{BTreeMap, BTreeSet};

const EPOCH: EpochId = [9; 16];

fn pid(n: u8) -> PathId {
    [n; 16]
}

struct Sim {
    trust: Trust,
    ids: Vec<NodeId>,
    publics: Vec<[u8; 32]>,
    inst: Vec<Installer>,
    neighbors: Vec<BTreeMap<NodeId, IngressMode>>,
    epochs: Vec<BTreeSet<(NodeId, EpochId)>>,
    frames: Vec<(usize, NodeId, Envelope)>,
    seq: u64,
}

impl Sim {
    fn new(count: usize) -> Self {
        let mut trust = Trust::new([1; 6]);
        let mut ids = Vec::new();
        let mut publics = Vec::new();
        for _ in 0..count {
            let id = Identity::generate().unwrap();
            trust.add(id.public(), true, true);
            ids.push(id.id());
            publics.push(id.public());
        }
        let inst = ids
            .iter()
            .map(|n| Installer::new(*n, trust.network))
            .collect();
        Sim {
            trust,
            ids,
            publics,
            inst,
            neighbors: vec![BTreeMap::new(); count],
            epochs: vec![BTreeSet::new(); count],
            frames: Vec::new(),
            seq: 0,
        }
    }

    fn set_member(&mut self, i: usize, relay: bool, data: bool) {
        self.trust.add(self.publics[i], relay, data);
    }

    fn revoke_member(&mut self, i: usize) {
        self.trust.members.remove(&self.ids[i]);
    }

    fn idx(&self, n: &NodeId) -> usize {
        self.ids.iter().position(|x| x == n).unwrap()
    }

    fn chain_neighbors(&mut self, chain: &[usize]) {
        for w in chain.windows(2) {
            self.neighbors[w[0]].insert(self.ids[w[1]], IngressMode::TrustedLab);
            self.neighbors[w[1]].insert(self.ids[w[0]], IngressMode::TrustedLab);
        }
    }

    fn chain(&mut self, chain: &[usize]) {
        self.chain_neighbors(chain);
        let (a, b) = (chain[0], chain[chain.len() - 1]);
        self.epochs[a].insert((self.ids[b], EPOCH));
        self.epochs[b].insert((self.ids[a], EPOCH));
    }

    fn request(&self, chain: &[usize], path: PathId, generation: u32, lease: u16) -> Request {
        Request {
            path,
            generation,
            epoch: EPOCH,
            source: self.ids[chain[0]],
            target: self.ids[chain[chain.len() - 1]],
            hops: chain.iter().map(|i| self.ids[*i]).collect(),
            policy_hint: 0,
            frame_budget: 1200,
            family: 0,
            lease,
        }
    }

    fn next_id(&mut self) -> PathId {
        self.seq += 1;
        let mut id = [0u8; 16];
        id[8..].copy_from_slice(&self.seq.to_be_bytes());
        id
    }

    fn send(&mut self, at: usize, env: Envelope, ingress: NodeId, now: u64) -> Vec<Effect> {
        self.frames.push((at, ingress, env.clone()));
        let access = Access {
            trust: &self.trust,
            neighbors: &self.neighbors[at],
            epochs: &self.epochs[at],
        };
        self.inst[at].handle(&env, ingress, now, &access).unwrap()
    }

    fn try_handle(
        &mut self,
        at: usize,
        env: &Envelope,
        ingress: NodeId,
        now: u64,
    ) -> Result<Vec<Effect>> {
        let access = Access {
            trust: &self.trust,
            neighbors: &self.neighbors[at],
            epochs: &self.epochs[at],
        };
        self.inst[at].handle(env, ingress, now, &access)
    }

    fn try_start(&mut self, at: usize, r: Request, now: u64) -> Result<Vec<Effect>> {
        let access = Access {
            trust: &self.trust,
            neighbors: &self.neighbors[at],
            epochs: &self.epochs[at],
        };
        self.inst[at].start(r, now, &access)
    }

    fn tick_at(&mut self, at: usize, now: u64) -> Vec<Effect> {
        let access = Access {
            trust: &self.trust,
            neighbors: &self.neighbors[at],
            epochs: &self.epochs[at],
        };
        self.inst[at].tick(now, &access)
    }

    /// Deliver one effect and return `(destination, its effects, delivered frame)`.
    fn apply(
        &mut self,
        from: usize,
        effect: Effect,
        incoming: Option<Envelope>,
        now: u64,
    ) -> (usize, Vec<Effect>, Envelope) {
        let (next, recipient, payload, forwarded) = match effect {
            Effect::Forward { next } => (next, [0; 32], None, true),
            Effect::New {
                next,
                recipient,
                payload,
            } => (next, recipient, Some(payload), false),
        };
        let env = if forwarded {
            incoming.expect("forward needs an incoming frame")
        } else {
            let payload = payload.expect("new effect carries a payload");
            let id = self.next_id();
            let env = Envelope {
                issued: 0,
                id,
                origin: self.ids[from],
                recipient,
                sequence: self.seq,
                expires: now + 60,
                hop_limit: 8,
                payload: payload.clone(),
            };
            if matches!(payload, Payload::Commit { .. } | Payload::Refresh { .. }) {
                self.inst[from].sent(&payload, id, now).unwrap();
            }
            env
        };
        let to = self.idx(&next);
        let ingress = self.ids[from];
        let out = self.send(to, env.clone(), ingress, now);
        (to, out, env)
    }

    fn deliver(&mut self, from: usize, effects: Vec<Effect>, incoming: Option<Envelope>, now: u64) {
        for effect in effects {
            let (to, out, env) = self.apply(from, effect, incoming.clone(), now);
            self.deliver(to, out, Some(env), now);
        }
    }

    fn start(&mut self, at: usize, r: Request, now: u64) {
        let effects = self.try_start(at, r, now).unwrap();
        self.deliver(at, effects, None, now);
    }

    fn tick(&mut self, at: usize, now: u64) {
        let effects = self.tick_at(at, now);
        self.deliver(at, effects, None, now);
    }

    /// Re-deliver every frame seen so far; every duplicate must be accepted idempotently.
    fn replay(&mut self, now: u64) {
        for (at, ingress, env) in self.frames.clone() {
            let access = Access {
                trust: &self.trust,
                neighbors: &self.neighbors[at],
                epochs: &self.epochs[at],
            };
            self.inst[at].handle(&env, ingress, now, &access).unwrap();
        }
    }

    fn run(&mut self, chain: &[usize], path: PathId, lease: u16, now: u64) {
        let r = self.request(chain, path, 1, lease);
        self.start(0, r, now);
    }
}

fn offer_label(effects: &[Effect]) -> u16 {
    match effects.first().unwrap() {
        Effect::New {
            payload: Payload::Offer { label, .. },
            ..
        } => *label,
        other => panic!("expected OFFER, got {other:?}"),
    }
}

fn new_payload(effects: Vec<Effect>) -> Payload {
    effects
        .into_iter()
        .find_map(|effect| match effect {
            Effect::New { payload, .. } => Some(payload),
            Effect::Forward { .. } => None,
        })
        .expect("expected a signed payload")
}

fn assert_install(sim: &Sim, path: PathId) {
    for (i, inst) in sim.inst.iter().enumerate() {
        assert_eq!(inst.active_count(), 1, "hop {i} not active");
    }
    let out = sim.inst[0].route(path, 0).unwrap();
    assert_eq!(out.next, sim.ids[1]);
    assert_eq!(out.peer, *sim.ids.last().unwrap());
    assert_eq!(out.epoch, EPOCH);
    for (i, inst) in sim.inst.iter().enumerate().skip(1) {
        assert_eq!(inst.labels.occupied(), 1, "hop {i} label count");
    }
}

#[test]
fn retire_all_keeps_tombstones_and_rejects_late_activation_at_every_hop() {
    let mut sim = Sim::new(3);
    sim.chain(&[0, 1, 2]);
    for installer in &mut sim.inst {
        installer.enable_churn_policy(4).unwrap();
        installer.observe_time(1000, 0);
    }
    sim.run(&[0, 1, 2], pid(81), 60, 0);
    sim.run(&[0, 1, 2], pid(82), 60, 0);
    let frames = sim.frames.clone();
    for (index, installer) in sim.inst.iter_mut().enumerate() {
        assert_eq!(installer.active_count(), 2);
        assert_eq!(installer.labels.occupied(), if index == 0 { 0 } else { 2 });
        installer.retire_all(1);
        installer.retire_all(1);
        assert_eq!(installer.active_count(), 0);
        assert_eq!(installer.path_count(), 2);
        for path in [pid(81), pid(82)] {
            assert_eq!(installer.phase(path), Some(bee_path::Phase::Dead));
            assert!(installer.route(path, 1).is_err());
        }
        for (label, binding) in installer.labels.bindings() {
            assert_eq!(binding.state, State::Draining);
            assert_eq!(binding.lease_until, 1);
            assert!(label > 0);
        }
    }
    for (at, ingress, envelope) in frames {
        assert!(sim.try_handle(at, &envelope, ingress, 1).is_err());
        assert_eq!(sim.inst[at].active_count(), 0);
    }
    let request = sim.request(&[0, 1, 2], pid(81), 2, 60);
    assert!(sim.try_start(0, request, 1).is_err());
    for installer in &mut sim.inst {
        assert!(
            installer
                .reap_retired(1001, 1, &std::collections::BTreeSet::new())
                .is_empty()
        );
        assert_eq!(installer.path_count(), 2);
    }
}

#[test]
fn retiring_one_path_revokes_immediately_at_every_role_without_retiring_other_paths() {
    for at in 0..3 {
        let mut sim = Sim::new(3);
        sim.chain(&[0, 1, 2]);
        let retired = pid(83);
        let kept = pid(84);
        sim.run(&[0, 1, 2], retired, 60, 0);
        sim.run(&[0, 1, 2], kept, 60, 0);

        let effects = sim.inst[at].retire_path(retired, 1);
        assert_eq!(sim.inst[at].phase(retired), Some(bee_path::Phase::Dead));
        assert_eq!(sim.inst[at].active_count(), 1);
        for (_, binding) in sim.inst[at].labels.bindings() {
            if binding.path == retired {
                assert_eq!(binding.state, State::Draining);
                assert_eq!(
                    binding.lease_until, 1,
                    "revocation must not preserve the old lease"
                );
            } else {
                assert_eq!(binding.path, kept);
                assert_eq!(binding.state, State::Active);
                assert_eq!(binding.lease_until, 60);
            }
        }
        assert!(sim.inst[at].retire_path(retired, 1).is_empty());
        sim.deliver(at, effects, None, 1);
        for installer in &sim.inst {
            assert_eq!(installer.phase(retired), Some(bee_path::Phase::Dead));
            assert_eq!(installer.active_count(), 1);
            for (_, binding) in installer.labels.bindings() {
                if binding.path == retired {
                    assert_eq!(binding.lease_until, 1);
                }
            }
        }
        assert!(sim.inst[0].route(retired, 1).is_err());
        assert!(sim.inst[0].route(kept, 1).is_ok());
    }
}

#[test]
fn multi_hop_install() {
    for (chain, path, lease) in [(&[0, 1][..], pid(1), 60), (&[0, 1, 2, 3], pid(3), 120)] {
        let mut sim = Sim::new(chain.len());
        sim.chain(chain);
        sim.run(chain, path, lease, 0);
        assert_install(&sim, path);

        let mut label = sim.inst[0].route(path, 0).unwrap().label;
        for (i, inst) in sim.inst.iter().enumerate().skip(1) {
            let binding = inst.labels.get(label).unwrap();
            assert_eq!(binding.state, State::Active, "hop {i}");
            assert_eq!(binding.path, path, "hop {i}");
            assert_eq!(binding.ingress, sim.ids[i - 1], "hop {i}");
            match (sim.ids.get(i + 1), binding.action) {
                (
                    Some(expected),
                    Action::Forward {
                        next,
                        label: downstream,
                        mode,
                    },
                ) => {
                    assert_eq!(next, *expected, "hop {i}");
                    assert_eq!(mode, IngressMode::TrustedLab, "hop {i}");
                    label = downstream;
                }
                (None, Action::Deliver { peer, epoch }) => {
                    assert_eq!((peer, epoch), (sim.ids[0], EPOCH), "hop {i}");
                }
                (_, action) => panic!("unexpected action at hop {i}: {action:?}"),
            }
        }
    }
}

#[test]
fn three_hop_install_reaches_every_hop() {
    let mut sim = Sim::new(3);
    sim.chain(&[0, 1, 2]);
    sim.run(&[0, 1, 2], pid(2), 60, 0);
    assert_install(&sim, pid(2));
    let out = sim.inst[0].route(pid(2), 0).unwrap();
    assert_eq!(out.next, sim.ids[1]);
    let first = sim.inst[1].labels.get(out.label).unwrap();
    assert_eq!(first.ingress, sim.ids[0]);
    match first.action {
        bee_core::label::Action::Forward { next, label, .. } => {
            assert_eq!(next, sim.ids[2]);
            assert!(sim.inst[2].labels.get(label).is_ok());
        }
        other => panic!("relay must forward, got {other:?}"),
    }
}

#[test]
fn duplicates_are_idempotent_and_do_not_reallocate() {
    let mut sim = Sim::new(3);
    sim.chain(&[0, 1, 2]);
    sim.run(&[0, 1, 2], pid(4), 60, 0);
    let label = sim.inst[0].route(pid(4), 0).unwrap().label;
    sim.replay(0);
    assert_eq!(sim.inst[0].active_count(), 1);
    assert_eq!(sim.inst[1].active_count(), 1);
    assert_eq!(sim.inst[2].active_count(), 1);
    assert_eq!(sim.inst[0].route(pid(4), 0).unwrap().label, label);
    for inst in sim.inst.iter().skip(1) {
        assert_eq!(inst.labels.occupied(), 1);
    }
}

#[test]
fn source_retry_of_request_reuses_state() {
    let mut sim = Sim::new(3);
    sim.chain(&[0, 1, 2]);
    let r = sim.request(&[0, 1, 2], pid(5), 1, 60);
    sim.start(0, r.clone(), 0);
    assert!(sim.try_start(0, r, 0).unwrap().is_empty());
    let changed = sim.request(&[0, 1, 2], pid(5), 2, 60);
    assert!(sim.try_start(0, changed, 0).is_err());
}

#[test]
fn wrong_ingress_is_rejected() {
    let mut sim = Sim::new(3);
    sim.chain(&[0, 1, 2]);
    let original = sim.request(&[0, 1, 2], pid(6), 1, 60);
    let env = Envelope {
        issued: 0,
        id: pid(0xaa),
        origin: sim.ids[0],
        recipient: sim.ids[2],
        sequence: 1,
        expires: 100,
        hop_limit: 8,
        payload: Payload::Request(original),
    };
    let bad = sim.ids[2];
    let err = sim.try_handle(1, &env, bad, 0).unwrap_err();
    assert!(matches!(
        err,
        bee_core::Error::Path(bee_core::PathError::BadIngress)
    ));
    let good = sim.ids[0];
    assert!(sim.try_handle(1, &env, good, 0).is_ok());
}

#[test]
fn stale_generation_never_replaces_a_live_transaction() {
    let mut sim = Sim::new(3);
    sim.chain(&[0, 1, 2]);
    sim.run(&[0, 1, 2], pid(7), 60, 0);
    let r = sim.request(&[0, 1, 2], pid(7), 2, 60);
    let env = Envelope {
        issued: 0,
        id: pid(0xbb),
        origin: sim.ids[0],
        recipient: sim.ids[2],
        sequence: 2,
        expires: 100,
        hop_limit: 8,
        payload: Payload::Request(r),
    };
    let ingress = sim.ids[0];
    let err = sim.try_handle(1, &env, ingress, 0).unwrap_err();
    assert!(matches!(
        err,
        bee_core::Error::Path(bee_core::PathError::ImmutablePath)
    ));
    let commit = Envelope {
        issued: 0,
        id: pid(0xbc),
        origin: sim.ids[0],
        recipient: sim.ids[2],
        sequence: 3,
        expires: 100,
        hop_limit: 8,
        payload: Payload::Commit {
            path: pid(7),
            generation: 2,
        },
    };
    let err = sim.try_handle(1, &commit, ingress, 0).unwrap_err();
    assert!(matches!(
        err,
        bee_core::Error::Path(bee_core::PathError::StaleGeneration)
    ));
}

#[test]
fn relay_acl_and_endpoint_data_permission_are_enforced() {
    let mut sim = Sim::new(3);
    sim.chain(&[0, 1, 2]);
    sim.set_member(1, false, true);
    let r = sim.request(&[0, 1, 2], pid(8), 1, 60);
    let err = sim.try_start(0, r, 0).unwrap_err();
    assert!(matches!(
        err,
        bee_core::Error::Path(bee_core::PathError::RelayDenied)
    ));

    let mut sim = Sim::new(3);
    sim.chain(&[0, 1, 2]);
    sim.set_member(2, true, false);
    let r = sim.request(&[0, 1, 2], pid(9), 1, 60);
    let err = sim.try_start(0, r, 0).unwrap_err();
    assert!(matches!(
        err,
        bee_core::Error::Rpc(bee_core::RpcFailure::DataDenied)
    ));
}

#[test]
fn missing_endpoint_session_epoch_is_rejected() {
    let mut sim = Sim::new(3);
    sim.chain_neighbors(&[0, 1, 2]);
    sim.epochs[0].insert((sim.ids[2], EPOCH));
    let r = sim.request(&[0, 1, 2], pid(10), 1, 60);
    let env = Envelope {
        issued: 0,
        id: pid(0xcc),
        origin: sim.ids[0],
        recipient: sim.ids[2],
        sequence: 4,
        expires: 100,
        hop_limit: 8,
        payload: Payload::Request(r),
    };
    let ingress = sim.ids[1];
    let err = sim.try_handle(2, &env, ingress, 0).unwrap_err();
    assert!(matches!(
        err,
        bee_core::Error::Path(bee_core::PathError::NoSessionEpoch)
    ));

    let ok = sim.request(&[0, 1, 2], pid(11), 1, 60);
    assert!(sim.try_start(0, ok, 0).is_ok());

    let mut wrong_epoch = sim.request(&[0, 1, 2], pid(12), 1, 60);
    wrong_epoch.epoch = [8; 16];
    let err = sim.try_start(0, wrong_epoch, 0).unwrap_err();
    assert!(matches!(
        err,
        bee_core::Error::Path(bee_core::PathError::NoSessionEpoch)
    ));
}

#[test]
fn foreign_network_access_is_rejected() {
    let a = Identity::generate().unwrap();
    let mut local = Trust::new([1; 6]);
    local.add(a.public(), true, true);
    let mut inst = Installer::new(a.id(), [1; 6]);
    let other = Trust::new([2; 6]);
    let epochs: BTreeSet<(NodeId, EpochId)> = BTreeSet::new();
    let access = Access {
        trust: &other,
        neighbors: &BTreeMap::new(),
        epochs: &epochs,
    };
    let r = Request {
        path: pid(13),
        generation: 1,
        epoch: EPOCH,
        source: a.id(),
        target: [7; 32],
        hops: vec![a.id(), [7; 32]],
        lease: 60,
        policy_hint: 0,
        frame_budget: 1200,
        family: 0,
    };
    let err = inst.start(r, 0, &access).unwrap_err();
    assert!(matches!(
        err,
        bee_core::Error::Path(bee_core::PathError::NetworkDenied)
    ));
}

#[test]
fn pending_labels_do_not_accept_data() {
    let mut sim = Sim::new(3);
    sim.chain(&[0, 1, 2]);
    let r = sim.request(&[0, 1, 2], pid(14), 1, 60);
    let env = Envelope {
        issued: 0,
        id: pid(0xdd),
        origin: sim.ids[0],
        recipient: sim.ids[2],
        sequence: 5,
        expires: 100,
        hop_limit: 8,
        payload: Payload::Request(r),
    };
    let ingress = sim.ids[1];
    let effects = sim.try_handle(2, &env, ingress, 0).unwrap();
    let label = offer_label(&effects);
    assert_eq!(sim.inst[2].labels.get(label).unwrap().state, State::Pending);
    let network = sim.trust.network;
    let peer = sim.ids[1];
    let mut frame = vec![0u8; 28];
    frame[0] = 0x11;
    frame[1] = 8;
    frame[2..4].copy_from_slice(&label.to_be_bytes());
    let policy = RelayPolicy {
        allow_relay: true,
        live_neighbors: [peer].into(),
    };
    let ingress = Ingress {
        network,
        peer,
        require_hop_auth: false,
    };
    assert!(
        sim.inst[2]
            .labels
            .receive(ingress, &mut frame, 0, &policy)
            .is_err()
    );
}

#[test]
fn lease_expiry_revokes_and_aborts_the_path() {
    let mut sim = Sim::new(3);
    sim.chain(&[0, 1, 2]);
    sim.run(&[0, 1, 2], pid(15), 10, 0);
    let label = sim.inst[0].route(pid(15), 0).unwrap().label;
    sim.tick(0, 10);
    sim.tick(1, 10);
    sim.tick(2, 10);
    for inst in &sim.inst {
        assert_eq!(inst.active_count(), 0);
    }
    assert!(sim.inst[0].route(pid(15), 10).is_err());
    assert_ne!(sim.inst[1].labels.get(label).unwrap().state, State::Active);
}

#[test]
fn refresh_correlates_ready_and_extends_then_times_out() {
    let mut sim = Sim::new(3);
    sim.chain(&[0, 1, 2]);
    sim.run(&[0, 1, 2], pid(16), 30, 0);
    assert!(sim.inst[0].route(pid(16), 29).is_ok());
    sim.tick(0, 10);
    assert_eq!(sim.inst[0].active_count(), 1);
    assert!(sim.inst[0].route(pid(16), 39).is_ok());
    assert!(sim.inst[0].route(pid(16), 40).is_err());

    // A refresh the runtime signs but that is lost: the READY never returns.
    let effects = sim.tick_at(0, 20);
    let signed = effects
        .into_iter()
        .find_map(|e| match e {
            Effect::New { payload, .. } => Some(payload),
            Effect::Forward { .. } => None,
        })
        .unwrap();
    assert!(matches!(signed, Payload::Refresh { .. }));
    sim.inst[0].sent(&signed, pid(0x99), 20).unwrap();
    // Losing the READY only drops the uncorrelated pending entry at 20+INSTALL_TIMEOUT;
    // it never aborts a path whose active deadline (40) is still in the future.
    assert!(!sim.tick_at(0, 30).iter().any(|e| matches!(
        e,
        Effect::New {
            payload: Payload::Abort { .. },
            ..
        }
    )));
    assert_eq!(sim.inst[0].active_count(), 1);
    assert!(sim.inst[0].route(pid(16), 39).is_ok());
    assert!(sim.tick_at(0, 40).iter().any(|e| matches!(
        e,
        Effect::New {
            payload: Payload::Abort { .. },
            ..
        }
    )));
    assert_eq!(sim.inst[0].active_count(), 0);
    assert!(sim.inst[0].route(pid(16), 41).is_err());
}

#[test]
fn stale_ready_does_not_extend_a_refresh() {
    let mut sim = Sim::new(2);
    sim.chain(&[0, 1]);
    sim.run(&[0, 1], pid(17), 30, 0);
    let stale = Envelope {
        issued: 0,
        id: pid(0xee),
        origin: sim.ids[1],
        recipient: sim.ids[0],
        sequence: 6,
        expires: 100,
        hop_limit: 8,
        payload: Payload::Ready {
            path: pid(17),
            generation: 1,
            lease: 30,
            request_id: pid(0xef),
        },
    };
    let ingress = sim.ids[1];
    assert!(sim.try_handle(0, &stale, ingress, 0).unwrap().is_empty());
    assert!(sim.inst[0].route(pid(17), 29).is_ok());
    assert!(sim.inst[0].route(pid(17), 30).is_err());
}

#[test]
fn graceful_release_drains_then_quarantines_then_frees() {
    let mut sim = Sim::new(3);
    sim.chain(&[0, 1, 2]);
    sim.run(&[0, 1, 2], pid(18), 60, 0);
    let label = sim.inst[0].route(pid(18), 0).unwrap().label;
    let effects = sim.inst[0].release(pid(18), 0).unwrap();
    sim.deliver(0, effects, None, 0);
    assert_eq!(sim.inst[0].active_count(), 0);
    assert!(sim.inst[0].route(pid(18), 0).is_err());
    assert_eq!(
        sim.inst[1].labels.get(label).unwrap().state,
        State::Draining
    );
    assert_eq!(sim.inst[1].labels.get(label).unwrap().lease_until, 60);
    sim.inst[1].labels.reap(121);
    assert_eq!(
        sim.inst[1].labels.get(label).unwrap().state,
        State::Quarantine
    );
    sim.inst[1].labels.reap(241);
    assert!(sim.inst[1].labels.get(label).is_err());
}

#[test]
fn late_commit_after_release_does_not_resurrect() {
    let mut sim = Sim::new(3);
    sim.chain(&[0, 1, 2]);
    sim.run(&[0, 1, 2], pid(19), 60, 0);
    let effects = sim.inst[0].release(pid(19), 0).unwrap();
    sim.deliver(0, effects, None, 0);
    let commit = Envelope {
        issued: 0,
        id: pid(0xf0),
        origin: sim.ids[0],
        recipient: sim.ids[2],
        sequence: 7,
        expires: 100,
        hop_limit: 8,
        payload: Payload::Commit {
            path: pid(19),
            generation: 1,
        },
    };
    let ingress = sim.ids[0];
    let err = sim.try_handle(1, &commit, ingress, 0).unwrap_err();
    assert!(matches!(
        err,
        bee_core::Error::Path(bee_core::PathError::PathDead)
    ));
}

#[test]
fn neighbor_loss_tick_revokes_and_stops_the_route() {
    let mut sim = Sim::new(3);
    sim.chain(&[0, 1, 2]);
    sim.run(&[0, 1, 2], pid(20), 60, 0);
    let out = sim.inst[0].route(pid(20), 0).unwrap();
    let peer = sim.ids[1];
    sim.neighbors[0].remove(&peer);
    sim.tick(0, 0);
    assert_eq!(sim.inst[0].active_count(), 0);
    assert!(sim.inst[0].route(pid(20), 0).is_err());
    assert_ne!(
        sim.inst[1].labels.get(out.label).unwrap().state,
        State::Active
    );
}

#[test]
fn member_revocation_tick_revokes_every_hop() {
    let mut sim = Sim::new(3);
    sim.chain(&[0, 1, 2]);
    sim.run(&[0, 1, 2], pid(21), 60, 0);
    sim.revoke_member(1);
    sim.tick_at(0, 0);
    sim.tick_at(2, 0);
    assert_eq!(sim.inst[0].active_count(), 0);
    assert_eq!(sim.inst[2].active_count(), 0);
}

#[test]
fn install_timeout_aborts_to_adjacent_hops() {
    let mut sim = Sim::new(3);
    sim.chain(&[0, 1, 2]);
    let r = sim.request(&[0, 1, 2], pid(22), 1, 60);
    let request = sim.try_start(0, r, 0).unwrap();
    let (at, out, env) = sim.apply(0, request.into_iter().next().unwrap(), None, 0);
    let (at, out, _env) = sim.apply(at, out.into_iter().next().unwrap(), Some(env), 0);
    let (at, out, _env) = sim.apply(at, out.into_iter().next().unwrap(), None, 0);
    assert_eq!(at, 1);
    let label = offer_label(&out);
    assert_eq!(sim.inst[1].active_count(), 0);
    assert_eq!(sim.inst[1].labels.get(label).unwrap().state, State::Pending);
    let effects = sim.tick_at(1, 10);
    assert!(matches!(
        effects.first(),
        Some(Effect::New {
            payload: Payload::Abort { .. },
            ..
        })
    ));
    sim.deliver(1, effects, None, 10);
    assert!(sim.inst[0].route(pid(22), 10).is_err());
    assert_ne!(sim.inst[1].labels.get(label).unwrap().state, State::Pending);
}

#[test]
fn path_table_is_bounded() {
    let mut sim = Sim::new(2);
    sim.chain(&[0, 1]);
    for n in 1..=bee_path::MAX_PATHS {
        let mut path = [0u8; 16];
        path[..8].copy_from_slice(&(n as u64).to_be_bytes());
        let r = sim.request(&[0, 1], path, 1, 60);
        assert!(sim.try_start(0, r, 0).is_ok(), "start {n}");
    }
    let r = sim.request(&[0, 1], [0xff; 16], 1, 60);
    let err = sim.try_start(0, r, 0).unwrap_err();
    assert!(matches!(
        err,
        bee_core::Error::Path(bee_core::PathError::ResourceLimited)
    ));
}

#[test]
fn same_path_id_is_immutable_across_epoch_and_lease() {
    let mut sim = Sim::new(3);
    sim.chain(&[0, 1, 2]);
    let base = sim.request(&[0, 1, 2], pid(23), 1, 60);
    sim.start(0, base.clone(), 0);

    let mut other_lease = base.clone();
    other_lease.lease = 30;
    let err = sim.try_start(0, other_lease, 0).unwrap_err();
    assert!(matches!(
        err,
        bee_core::Error::Path(bee_core::PathError::ImmutablePath)
    ));

    sim.epochs[0].insert((sim.ids[2], [8; 16]));
    let mut other_epoch = base.clone();
    other_epoch.epoch = [8; 16];
    let err = sim.try_start(0, other_epoch, 0).unwrap_err();
    assert!(matches!(
        err,
        bee_core::Error::Path(bee_core::PathError::ImmutablePath)
    ));

    let mut changed = base.clone();
    changed.lease = 30;
    let env = Envelope {
        issued: 0,
        id: pid(0xf1),
        origin: sim.ids[0],
        recipient: sim.ids[2],
        sequence: 8,
        expires: 100,
        hop_limit: 8,
        payload: Payload::Request(changed),
    };
    let ingress = sim.ids[1];
    let err = sim.try_handle(2, &env, ingress, 0).unwrap_err();
    assert!(matches!(
        err,
        bee_core::Error::Path(bee_core::PathError::ImmutablePath)
    ));
}

#[test]
fn revoked_acl_between_ticks_blocks_commit_and_offer() {
    let mut sim = Sim::new(3);
    sim.chain(&[0, 1, 2]);
    sim.run(&[0, 1, 2], pid(24), 60, 0);
    let label = sim.inst[0].route(pid(24), 0).unwrap().label;
    sim.set_member(1, false, true);

    let commit = Envelope {
        issued: 0,
        id: pid(0xf2),
        origin: sim.ids[0],
        recipient: sim.ids[2],
        sequence: 9,
        expires: 100,
        hop_limit: 8,
        payload: Payload::Commit {
            path: pid(24),
            generation: 1,
        },
    };
    let ingress = sim.ids[0];
    let err = sim.try_handle(1, &commit, ingress, 0).unwrap_err();
    assert!(matches!(
        err,
        bee_core::Error::Rpc(bee_core::RpcFailure::NotAuthorized)
    ));

    let offer = Envelope {
        issued: 0,
        id: pid(0xf3),
        origin: sim.ids[2],
        recipient: sim.ids[1],
        sequence: 10,
        expires: 100,
        hop_limit: 8,
        payload: Payload::Offer {
            ingress: bee_core::control::IngressMode::TrustedLab,
            path: pid(24),
            index: 2,
            label: 1,
            downstream: [0; 32],
            downstream_label: 0,
            generation: 1,
            action: 1,
            lease: 60,
            capacity: None,
        },
    };
    let err = sim.try_handle(1, &offer, sim.ids[2], 0).unwrap_err();
    assert!(matches!(
        err,
        bee_core::Error::Rpc(bee_core::RpcFailure::NotAuthorized)
    ));

    // Teardown still works: a source RELEASE drains despite the revoked ACL.
    let release = Envelope {
        issued: 0,
        id: pid(0xf4),
        origin: sim.ids[0],
        recipient: sim.ids[2],
        sequence: 11,
        expires: 100,
        hop_limit: 8,
        payload: Payload::Release {
            path: pid(24),
            generation: 1,
        },
    };
    let ingress = sim.ids[0];
    assert!(sim.try_handle(1, &release, ingress, 0).is_ok());
    assert_eq!(
        sim.inst[1].labels.get(label).unwrap().state,
        State::Draining
    );
}

#[test]
fn revoked_session_epoch_between_ticks_blocks_commit() {
    let mut sim = Sim::new(2);
    sim.chain(&[0, 1]);
    sim.run(&[0, 1], pid(25), 60, 0);
    sim.epochs[1].clear();
    let commit = Envelope {
        issued: 0,
        id: pid(0xf6),
        origin: sim.ids[0],
        recipient: sim.ids[1],
        sequence: 12,
        expires: 100,
        hop_limit: 8,
        payload: Payload::Commit {
            path: pid(25),
            generation: 1,
        },
    };
    let ingress = sim.ids[0];
    let err = sim.try_handle(1, &commit, ingress, 0).unwrap_err();
    assert!(matches!(
        err,
        bee_core::Error::Rpc(bee_core::RpcFailure::NotAuthorized)
    ));
}

#[test]
fn neighbor_loss_between_ticks_blocks_refresh() {
    let mut sim = Sim::new(3);
    sim.chain(&[0, 1, 2]);
    sim.run(&[0, 1, 2], pid(26), 60, 0);
    let b = sim.ids[2];
    sim.neighbors[1].remove(&b);
    let refresh = Envelope {
        issued: 0,
        id: pid(0xf7),
        origin: sim.ids[0],
        recipient: sim.ids[2],
        sequence: 13,
        expires: 100,
        hop_limit: 8,
        payload: Payload::Refresh {
            path: pid(26),
            generation: 1,
            lease: 60,
        },
    };
    let ingress = sim.ids[0];
    let err = sim.try_handle(1, &refresh, ingress, 0).unwrap_err();
    assert!(matches!(
        err,
        bee_core::Error::Rpc(bee_core::RpcFailure::NotAuthorized)
    ));
}

#[test]
fn unrelated_actor_cannot_abort_a_path() {
    let mut sim = Sim::new(4);
    sim.chain(&[0, 1, 2, 3]);
    sim.run(&[0, 1, 2, 3], pid(27), 60, 0);

    let foreign = Envelope {
        issued: 0,
        id: pid(0xf8),
        origin: [0x55; 32],
        recipient: sim.ids[2],
        sequence: 14,
        expires: 100,
        hop_limit: 8,
        payload: Payload::Abort {
            path: pid(27),
            generation: 1,
            reason: 1,
        },
    };
    let ingress = sim.ids[1];
    let err = sim.try_handle(2, &foreign, ingress, 0).unwrap_err();
    assert!(matches!(
        err,
        bee_core::Error::Path(bee_core::PathError::BadAbortOrigin)
    ));

    let mut wrong_ingress = foreign.clone();
    wrong_ingress.origin = sim.ids[0];
    let err = sim
        .try_handle(2, &wrong_ingress, sim.ids[0], 0)
        .unwrap_err();
    assert!(matches!(
        err,
        bee_core::Error::Path(bee_core::PathError::BadIngress)
    ));
    assert_eq!(sim.inst[2].active_count(), 1);

    // A genuine hop ABORT is teardown and is still honoured.
    let mut real = foreign;
    real.origin = sim.ids[1];
    let ingress = sim.ids[1];
    assert!(sim.try_handle(2, &real, ingress, 0).is_ok());
    assert_eq!(sim.inst[2].active_count(), 0);
}

#[test]
fn dead_tombstones_are_not_recycled() {
    let mut sim = Sim::new(2);
    sim.chain(&[0, 1]);
    for n in 1..=bee_path::MAX_PATHS {
        let mut path = [0u8; 16];
        path[..8].copy_from_slice(&(n as u64).to_be_bytes());
        let r = sim.request(&[0, 1], path, 1, 60);
        sim.try_start(0, r, 0).unwrap();
    }
    // Every entry becomes a Dead tombstone; none may be evicted to admit a new path.
    sim.tick_at(0, 10);
    let r = sim.request(&[0, 1], [0xfe; 16], 1, 60);
    let err = sim.try_start(0, r, 0).unwrap_err();
    assert!(matches!(
        err,
        bee_core::Error::Path(bee_core::PathError::ResourceLimited)
    ));
}

#[test]
fn duplicate_offer_with_outstanding_commit_keeps_the_original_window() {
    let mut sim = Sim::new(3);
    sim.chain(&[0, 1, 2]);
    let r = sim.request(&[0, 1, 2], pid(28), 1, 60);
    let request = sim.try_start(0, r, 0).unwrap();
    let (_, out, env) = sim.apply(0, request.into_iter().next().unwrap(), None, 0);
    let (_, out, _env) = sim.apply(1, out.into_iter().next().unwrap(), Some(env), 0);
    let (_, out, _) = sim.apply(2, out.into_iter().next().unwrap(), None, 0);
    let (at, out, offer) = sim.apply(1, out.into_iter().next().unwrap(), None, 0);
    assert_eq!(at, 0);
    let Effect::New { payload, .. } = out.into_iter().next().unwrap() else {
        panic!("A must emit a COMMIT");
    };
    let Payload::Offer {
        label: r_label,
        downstream_label: b_label,
        ..
    } = offer.payload
    else {
        panic!("R must offer a label to A");
    };
    let commit_id = pid(0xd0);
    sim.inst[0].sent(&payload, commit_id, 0).unwrap();

    // A repeated OFFER at t=5 must not create a second COMMIT with a fresh id.
    let duplicate = Envelope {
        issued: 0,
        id: pid(0xd1),
        origin: sim.ids[1],
        recipient: sim.ids[0],
        sequence: 30,
        expires: 100,
        hop_limit: 8,
        payload: Payload::Offer {
            ingress: bee_core::control::IngressMode::TrustedLab,
            path: pid(28),
            index: 1,
            label: r_label,
            downstream: sim.ids[2],
            downstream_label: b_label,
            generation: 1,
            action: 2,
            lease: 60,
            capacity: None,
        },
    };
    let ingress = sim.ids[1];
    assert!(
        sim.try_handle(0, &duplicate, ingress, 5)
            .unwrap()
            .is_empty()
    );

    // Re-signing the same id keeps its original sent instant, so the deadline is
    // 0 + 60 rather than 5 + 60.
    sim.inst[0].sent(&payload, commit_id, 5).unwrap();
    let ready = Envelope {
        issued: 0,
        id: pid(0xd2),
        origin: sim.ids[2],
        recipient: sim.ids[0],
        sequence: 31,
        expires: 100,
        hop_limit: 8,
        payload: Payload::Ready {
            path: pid(28),
            generation: 1,
            lease: 60,
            request_id: commit_id,
        },
    };
    let ingress = sim.ids[1];
    assert!(sim.try_handle(0, &ready, ingress, 5).unwrap().is_empty());
    assert!(sim.inst[0].route(pid(28), 59).is_ok());
    assert!(sim.inst[0].route(pid(28), 60).is_err());

    // A graceful release must reject any later signed request (no resurrection).
    sim.inst[0].release(pid(28), 6).unwrap();
    assert!(sim.inst[0].sent(&payload, pid(0xd3), 6).is_err());
}

#[test]
fn lost_refresh_does_not_abort_a_path_that_is_still_within_its_lease() {
    let mut sim = Sim::new(2);
    sim.chain(&[0, 1]);
    sim.run(&[0, 1], pid(50), 60, 0);
    // The refresh signed at t=20 is lost: its pending entry never correlates.
    let refresh = new_payload(sim.tick_at(0, 20));
    assert!(matches!(refresh, Payload::Refresh { .. }));
    sim.inst[0].sent(&refresh, pid(0x70), 20).unwrap();
    sim.tick_at(0, 40);
    assert_eq!(sim.inst[0].active_count(), 1);
    assert!(sim.tick_at(0, 59).iter().all(|e| !matches!(
        e,
        Effect::New {
            payload: Payload::Abort { .. },
            ..
        }
    )));
    assert!(sim.inst[0].route(pid(50), 59).is_ok());
    assert!(sim.inst[0].route(pid(50), 60).is_err());
    // Only the active lease itself retires the path.
    assert!(matches!(
        sim.tick_at(0, 60).first(),
        Some(Effect::New {
            payload: Payload::Abort { .. },
            ..
        })
    ));
}

#[test]
fn reordered_ready_never_regresses_a_newer_deadline() {
    let mut sim = Sim::new(2);
    sim.chain(&[0, 1]);
    sim.run(&[0, 1], pid(51), 60, 0);
    let first = new_payload(sim.tick_at(0, 20));
    let second = new_payload(sim.tick_at(0, 40));
    assert!(matches!(first, Payload::Refresh { .. }));
    assert!(matches!(second, Payload::Refresh { .. }));
    sim.inst[0].sent(&first, pid(0x71), 20).unwrap();
    sim.inst[0].sent(&second, pid(0x72), 40).unwrap();
    for (id, at) in [(pid(0x72), 45), (pid(0x71), 46)] {
        let ready = Envelope {
            issued: 0,
            id: pid(0x80 + at as u8),
            origin: sim.ids[1],
            recipient: sim.ids[0],
            sequence: at,
            expires: 200,
            hop_limit: 8,
            payload: Payload::Ready {
                path: pid(51),
                generation: 1,
                lease: 60,
                request_id: id,
            },
        };
        let ingress = sim.ids[1];
        assert!(sim.try_handle(0, &ready, ingress, at).unwrap().is_empty());
    }
    // The newer READY (sent 40 + lease 60) wins; the older one cannot shorten it.
    assert!(sim.inst[0].route(pid(51), 99).is_ok());
    assert!(sim.inst[0].route(pid(51), 100).is_err());
    assert!(sim.tick_at(0, 59).is_empty());
}

#[test]
fn pending_relay_releases_an_unlabeled_path_and_forwards_teardown() {
    let mut sim = Sim::new(3);
    sim.chain(&[0, 1, 2]);
    let request = sim.request(&[0, 1, 2], pid(52), 1, 60);
    let start = sim.try_start(0, request, 0).unwrap();
    let (_, hop1, incoming) = sim.apply(0, start.into_iter().next().unwrap(), None, 0);
    // The relay is pending and owns no inbound label before the terminal OFFER.
    assert_eq!(sim.inst[1].phase(pid(52)), Some(bee_path::Phase::Pending));
    assert_eq!(sim.inst[1].labels.occupied(), 0);
    assert!(matches!(hop1.as_slice(), [Effect::Forward { .. }]));
    // 尚未收到 OFFER 时下游换钥，旧请求不能继续转发，但仍允许显式释放。
    sim.neighbors[1].insert(sim.ids[2], IngressMode::HopAuth { epoch: [9; 16] });
    assert!(matches!(
        sim.try_handle(1, &incoming, sim.ids[0], 0),
        Err(bee_core::Error::Path(bee_core::PathError::StaleHopEpoch))
    ));
    let release = Envelope {
        issued: 0,
        id: pid(0x73),
        origin: sim.ids[0],
        recipient: sim.ids[2],
        sequence: 9,
        expires: 100,
        hop_limit: 8,
        payload: Payload::Release {
            path: pid(52),
            generation: 1,
        },
    };
    let ingress = sim.ids[0];
    let effects = sim.try_handle(1, &release, ingress, 0).unwrap();
    assert!(matches!(
        effects.as_slice(),
        [Effect::Forward { next }] if *next == sim.ids[2]
    ));
    assert_eq!(sim.inst[1].phase(pid(52)), Some(bee_path::Phase::Draining));
}

#[test]
fn a_short_lease_still_has_the_full_install_window() {
    let mut sim = Sim::new(2);
    sim.chain(&[0, 1]);
    let request = sim.request(&[0, 1], pid(53), 1, 5);
    let start = sim.try_start(0, request, 0).unwrap();
    let (_, hop1, _) = sim.apply(0, start.into_iter().next().unwrap(), None, 0);
    let binding = sim.inst[1].labels.bindings().next().unwrap().1;
    assert_eq!(binding.state, State::Pending);
    // Pending labels live for `install_at + INSTALL_TIMEOUT`, not for the lease.
    assert_eq!(binding.lease_until, bee_path::INSTALL_TIMEOUT);
    // The install completes at t=7, well past the 5s lease, and still succeeds.
    let (to, source, _) = sim.apply(1, hop1.into_iter().next().unwrap(), None, 7);
    assert_eq!(to, 0);
    let (to, hop1, ready) = sim.apply(0, source.into_iter().next().unwrap(), None, 7);
    assert_eq!(to, 1);
    assert!(matches!(ready.payload, Payload::Commit { .. }));
    let (to, source, ready) = sim.apply(1, hop1.into_iter().next().unwrap(), None, 7);
    assert_eq!(to, 0);
    assert!(matches!(ready.payload, Payload::Ready { .. }));
    assert!(source.is_empty());
    assert_install(&sim, pid(53));
    // READY is anchored to the COMMIT-sent instant, never to READY receipt.
    assert!(sim.inst[0].route(pid(53), 11).is_ok());
    assert!(sim.inst[0].route(pid(53), 12).is_err());
}

#[test]
fn a_delayed_offer_does_not_extend_the_source_install_window() {
    let mut sim = Sim::new(2);
    sim.chain(&[0, 1]);
    let request = sim.request(&[0, 1], pid(54), 1, 60);
    let start = sim.try_start(0, request, 0).unwrap();
    let (_, hop1, _) = sim.apply(0, start.into_iter().next().unwrap(), None, 0);
    let (to, source, _) = sim.apply(1, hop1.into_iter().next().unwrap(), None, 5);
    assert_eq!(to, 0);
    assert!(matches!(
        source.as_slice(),
        [Effect::New {
            payload: Payload::Commit { .. },
            ..
        }]
    ));
    // No READY follows; the window still started when `start` ran, not at t=5.
    assert!(matches!(
        sim.tick_at(0, 10).first(),
        Some(Effect::New {
            payload: Payload::Abort { .. },
            ..
        })
    ));
    assert_eq!(sim.inst[0].phase(pid(54)), Some(bee_path::Phase::Dead));
}

#[test]
fn offer_commit_and_ready_after_the_install_window_are_refused() {
    let mut sim = Sim::new(2);
    sim.chain(&[0, 1]);
    let request = sim.request(&[0, 1], pid(55), 1, 60);
    let start = sim.try_start(0, request, 0).unwrap();
    let (_, hop1, _) = sim.apply(0, start.into_iter().next().unwrap(), None, 0);
    let Effect::New {
        payload:
            Payload::Offer {
                label,
                downstream,
                downstream_label,
                ..
            },
        ..
    } = hop1.into_iter().next().unwrap()
    else {
        panic!("expected an OFFER");
    };
    let offer = Envelope {
        issued: 0,
        id: pid(0x74),
        origin: sim.ids[1],
        recipient: sim.ids[0],
        sequence: 20,
        expires: 200,
        hop_limit: 8,
        payload: Payload::Offer {
            ingress: IngressMode::TrustedLab,
            path: pid(55),
            index: 1,
            label,
            downstream,
            downstream_label,
            generation: 1,
            action: 1,
            lease: 60,
            capacity: None,
        },
    };
    let peer = sim.ids[1];
    assert!(matches!(
        sim.try_handle(0, &offer, peer, bee_path::INSTALL_TIMEOUT),
        Err(bee_core::Error::Path(bee_core::PathError::Expired))
    ));
    let commit = Envelope {
        issued: 0,
        id: pid(0x75),
        origin: sim.ids[0],
        recipient: sim.ids[1],
        sequence: 21,
        expires: 200,
        hop_limit: 8,
        payload: Payload::Commit {
            path: pid(55),
            generation: 1,
        },
    };
    let ingress = sim.ids[0];
    assert!(matches!(
        sim.try_handle(1, &commit, ingress, bee_path::INSTALL_TIMEOUT),
        Err(bee_core::Error::Path(bee_core::PathError::Expired))
    ));
    let ready = Envelope {
        issued: 0,
        id: pid(0x76),
        origin: sim.ids[1],
        recipient: sim.ids[0],
        sequence: 22,
        expires: 200,
        hop_limit: 8,
        payload: Payload::Ready {
            path: pid(55),
            generation: 1,
            lease: 60,
            request_id: pid(0x75),
        },
    };
    assert!(matches!(
        sim.try_handle(0, &ready, peer, bee_path::INSTALL_TIMEOUT),
        Err(bee_core::Error::Path(bee_core::PathError::Expired))
    ));
    assert_eq!(sim.inst[0].active_count(), 0);
    assert_eq!(sim.inst[1].active_count(), 0);
}

#[test]
fn retired_sources_do_not_consume_the_live_source_quota() {
    let mut sim = Sim::new(2);
    sim.chain(&[0, 1]);
    sim.inst[0].enable_churn_policy(2).unwrap();
    sim.inst[0].observe_time(1000, 0);
    for id in [61, 62] {
        let request = sim.request(&[0, 1], pid(id), 1, 60);
        sim.try_start(0, request, 0).unwrap();
    }
    let over = sim.request(&[0, 1], pid(63), 1, 60);
    assert!(matches!(
        sim.try_start(0, over, 0),
        Err(bee_core::Error::Path(bee_core::PathError::SourcePathLimit))
    ));
    // Dead tombstones stay counted in `MAX_PATHS` but free their live slot.
    sim.tick_at(0, bee_path::INSTALL_TIMEOUT);
    for id in [64, 65] {
        let request = sim.request(&[0, 1], pid(id), 1, 60);
        sim.try_start(0, request, bee_path::INSTALL_TIMEOUT)
            .unwrap();
    }
    let over = sim.request(&[0, 1], pid(66), 1, 60);
    assert!(matches!(
        sim.try_start(0, over, bee_path::INSTALL_TIMEOUT),
        Err(bee_core::Error::Path(bee_core::PathError::SourcePathLimit))
    ));
    // Releasing a pending path retires it for admission purposes too.
    sim.inst[0]
        .release(pid(64), bee_path::INSTALL_TIMEOUT)
        .unwrap();
    sim.inst[0]
        .release(pid(65), bee_path::INSTALL_TIMEOUT)
        .unwrap();
    for id in [67, 68] {
        let request = sim.request(&[0, 1], pid(id), 1, 60);
        sim.try_start(0, request, bee_path::INSTALL_TIMEOUT)
            .unwrap();
    }
    assert_eq!(sim.inst[0].path_count(), 6);
}

#[test]
fn a_repeated_release_cannot_free_a_reused_numeric_label() {
    let mut sim = Sim::new(3);
    sim.chain(&[0, 1, 2]);
    sim.run(&[0, 1, 2], pid(69), 60, 0);
    let effects = sim.inst[0].release(pid(69), 0).unwrap();
    sim.deliver(0, effects, None, 0);
    let label = sim.inst[1].labels.bindings().next().unwrap().0;
    assert_eq!(
        sim.inst[1].labels.get(label).unwrap().state,
        State::Draining
    );
    // Let the old binding drain and quarantine out, then reuse its exact label.
    sim.inst[1].labels.reap(1000);
    sim.inst[1].labels.reap(1000);
    assert!(sim.inst[1].labels.get(label).is_err());
    sim.inst[1].labels = bee_core::label::Labels::with_start(label);
    let reused = sim.inst[1]
        .labels
        .allocate(bee_core::label::Binding::pending(
            sim.trust.network,
            pid(70),
            1,
            sim.ids[0],
            bee_core::label::Action::Deliver {
                peer: sim.ids[2],
                epoch: EPOCH,
            },
            IngressMode::TrustedLab,
            2000,
        ))
        .unwrap();
    assert_eq!(reused, label);
    sim.inst[1].labels.activate(reused, pid(70), 1, 0).unwrap();
    let duplicate = Envelope {
        issued: 0,
        id: pid(0x77),
        origin: sim.ids[0],
        recipient: sim.ids[2],
        sequence: 30,
        expires: 300,
        hop_limit: 8,
        payload: Payload::Release {
            path: pid(69),
            generation: 1,
        },
    };
    let ingress = sim.ids[0];
    sim.try_handle(1, &duplicate, ingress, 0).unwrap();
    let binding = sim.inst[1].labels.get(reused).unwrap();
    assert_eq!(binding.path, pid(70));
    assert_eq!(binding.state, State::Active);
}

#[test]
fn offer_action_and_granted_lease_cannot_change_an_installed_path() {
    let mut sim = Sim::new(3);
    sim.chain(&[0, 1, 2]);
    sim.run(&[0, 1, 2], pid(29), 60, 0);
    let (at, ingress, original) = sim
        .frames
        .iter()
        .find(|(at, _, env)| *at == 0 && matches!(env.payload, Payload::Offer { .. }))
        .unwrap()
        .clone();
    let original_route = sim.inst[0].route(pid(29), 0).unwrap();
    for change_lease in [false, true] {
        let mut bad = original.clone();
        let Payload::Offer { action, lease, .. } = &mut bad.payload else {
            panic!("offer");
        };
        if change_lease {
            *lease = 61;
        } else {
            *action = 1;
        }
        let error = sim.try_handle(at, &bad, ingress, 0).unwrap_err();
        assert!(matches!(
            error,
            bee_core::Error::Path(
                bee_core::PathError::LeaseMismatch | bee_core::PathError::BadOfferAction
            )
        ));
        assert_eq!(
            sim.inst[0].route(pid(29), 0).unwrap().label,
            original_route.label
        );
        assert_eq!(sim.inst[1].labels.occupied(), 1);
    }
}

#[test]
fn policy_hint_is_opaque_and_immutable_not_a_relay_permission() {
    let mut sim = Sim::new(3);
    sim.chain(&[0, 1, 2]);
    let mut request = sim.request(&[0, 1, 2], pid(30), 1, 60);
    request.policy_hint = u16::MAX;
    sim.start(0, request.clone(), 0);
    assert_install(&sim, pid(30));
    let mut changed = request.clone();
    changed.policy_hint = 0;
    assert!(matches!(
        sim.try_start(0, changed, 0),
        Err(bee_core::Error::Path(bee_core::PathError::ImmutablePath))
    ));
    let mut denied = Sim::new(3);
    denied.chain(&[0, 1, 2]);
    denied.set_member(1, false, true);
    let mut request = denied.request(&[0, 1, 2], pid(31), 1, 60);
    request.policy_hint = u16::MAX;
    assert!(matches!(
        denied.try_start(0, request, 0),
        Err(bee_core::Error::Path(bee_core::PathError::RelayDenied))
    ));
}

#[test]
fn offered_epoch_and_pending_commit_mode_cannot_drift() {
    let mut sim = Sim::new(2);
    sim.chain(&[0, 1]);
    let peer = sim.ids[1];
    let expected = IngressMode::HopAuth { epoch: [7; 16] };
    sim.neighbors[0].insert(peer, expected);
    let request = sim.request(&[0, 1], pid(40), 1, 60);
    sim.try_start(0, request, 0).unwrap();
    let mut offer = Envelope {
        issued: 0,
        id: pid(0xc0),
        origin: peer,
        recipient: sim.ids[0],
        sequence: 1,
        expires: 100,
        hop_limit: 8,
        payload: Payload::Offer {
            ingress: IngressMode::HopAuth { epoch: [8; 16] },
            path: pid(40),
            index: 1,
            label: 42,
            downstream: [0; 32],
            downstream_label: 0,
            generation: 1,
            action: 1,
            lease: 60,
            capacity: None,
        },
    };
    assert!(matches!(
        sim.try_handle(0, &offer, peer, 0),
        Err(bee_core::Error::Path(bee_core::PathError::StaleHopEpoch))
    ));
    assert_eq!(sim.inst[0].active_count(), 0);
    let Payload::Offer { ingress, .. } = &mut offer.payload else {
        panic!("offer");
    };
    *ingress = expected;
    let effects = sim.try_handle(0, &offer, peer, 0).unwrap();
    let Effect::New { payload, .. } = &effects[0] else {
        panic!("commit");
    };
    sim.inst[0].sent(payload, pid(0xc1), 0).unwrap();
    let Payload::Offer { ingress, .. } = &mut offer.payload else {
        panic!("offer");
    };
    *ingress = IngressMode::TrustedLab;
    assert!(matches!(
        sim.try_handle(0, &offer, peer, 0),
        Err(bee_core::Error::Path(bee_core::PathError::OfferModeChanged))
    ));
    // 另一路径已发出 REQUEST，换钥发生在首份 OFFER 到达之前。
    let waiting = sim.request(&[0, 1], pid(41), 1, 60);
    sim.try_start(0, waiting, 0).unwrap();
    let mut late = offer.clone();
    if let Payload::Offer { ingress, path, .. } = &mut late.payload {
        *ingress = expected;
        *path = pid(41);
    }
    sim.neighbors[0].insert(peer, IngressMode::HopAuth { epoch: [8; 16] });
    assert!(matches!(
        sim.try_handle(0, &late, peer, 1),
        Err(bee_core::Error::Path(bee_core::PathError::StaleHopEpoch))
    ));
    let ready = Envelope {
        issued: 0,
        id: pid(0xc2),
        origin: peer,
        recipient: sim.ids[0],
        sequence: 2,
        expires: 100,
        hop_limit: 8,
        payload: Payload::Ready {
            path: pid(40),
            generation: 1,
            lease: 60,
            request_id: pid(0xc1),
        },
    };
    assert!(matches!(
        sim.try_handle(0, &ready, peer, 0),
        Err(bee_core::Error::Path(bee_core::PathError::StaleHopEpoch))
    ));
    assert_eq!(sim.inst[0].active_count(), 0);
    // 已固定的逐跳密钥代次不能再完成安装，维护时应通知对端并释放待安装名额。
    let effects = sim.tick_at(0, 1);
    assert_eq!(effects.len(), 2);
    for id in [pid(40), pid(41)] {
        assert!(effects.iter().any(|effect| matches!(
            effect,
            Effect::New {
                next,
                payload: Payload::Abort { path, reason: bee_path::REASON_REVOKED, .. },
                ..
            } if *next == peer && *path == id
        )));
        assert_eq!(sim.inst[0].phase(id), Some(bee_path::Phase::Dead));
    }
}
