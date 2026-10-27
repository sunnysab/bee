//! M8 host plane. Only durable, complete states reach the data-path view.
pub(crate) mod mode;
pub mod store;
pub mod sync;
#[cfg(test)]
mod tests;

use crate::{Bucket, ManagementView, Node};
use mesh_core::{
    Error, NodeId, Result,
    identity::Identity,
    management::{Op, State},
};
use std::{
    collections::VecDeque,
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
        mpsc::{self, Receiver, SyncSender, TryRecvError},
    },
    thread::{self, JoinHandle},
    time::Instant,
};
use sync::{Effects, Message, Packet};

pub(crate) const FEATURE: u64 = 1 << 17;
const MEMORY_BOUND: usize = 32 << 20;
const QUEUE: usize = 64;

#[derive(Clone)]
pub struct Config {
    pub state_file: PathBuf,
    pub governance_public: [u8; 32],
    pub epoch: u64,
    pub initialize: bool,
}

pub(crate) struct Plane {
    state: Arc<State>,
    ready: Arc<AtomicBool>,
    signer: Option<Identity>,
    sync: sync::Sync,
    sender: Option<SyncSender<State>>,
    completed: Receiver<Result<Arc<State>>>,
    worker: Option<JoinHandle<()>>,
    busy: bool,
    disabled: bool,
    round: u64,
    proposal_at: u64,
    output: Bucket,
    input: Bucket,
    outgoing: VecDeque<(NodeId, Vec<u8>)>,
    proposals: VecDeque<Op>,
}
impl Plane {
    fn open(
        config: Config,
        network: [u8; 32],
        owner: NodeId,
        signer: Option<Identity>,
    ) -> Result<Self> {
        if signer
            .as_ref()
            .is_some_and(|key| key.public() != config.governance_public)
        {
            return Err(Error::Invalid("M8_SIGNER_CONTEXT"));
        }
        let mut store = store::Store::open(
            &config.state_file,
            network,
            owner,
            config.governance_public,
            config.epoch,
            config.initialize,
        )?;
        let state = Arc::new(store.state()?.clone());
        let ready = Arc::new(AtomicBool::new(!state.is_unavailable()));
        let shared = ready.clone();
        let (sender, receiver) = mpsc::sync_channel::<State>(1);
        let (finished, completed) = mpsc::sync_channel(1);
        let worker = thread::Builder::new()
            .name("mesh-config-store".into())
            .spawn(move || {
                while let Ok(candidate) = receiver.recv() {
                    let result = store
                        .commit(candidate)
                        .and_then(|()| store.state().map(|state| Arc::new(state.clone())));
                    if result.is_err() {
                        shared.store(false, Ordering::Release);
                    }
                    if finished.send(result).is_err() {
                        break;
                    }
                }
            })?;
        Ok(Self {
            state,
            ready,
            signer,
            sync: sync::Sync::new(network, config.epoch)?,
            sender: Some(sender),
            completed,
            worker: Some(worker),
            busy: false,
            disabled: false,
            round: 1,
            proposal_at: 0,
            output: Bucket::new(8, 8),
            input: Bucket::new(16, 16),
            outgoing: VecDeque::new(),
            proposals: VecDeque::new(),
        })
    }
    fn packet(&mut self, message: Message) -> Result<Vec<u8>> {
        let round = self.round;
        self.round = self
            .round
            .checked_add(1)
            .ok_or(Error::Invalid("M8_SYNC_ROUND_EXHAUSTED"))?;
        Packet {
            network: self.state.network(),
            epoch: self.state.epoch(),
            round,
            message,
        }
        .encode()
    }
    fn queue(&mut self, peer: NodeId, packet: Vec<u8>) {
        if matches!(packet.first(), Some(1 | 2 | 5))
            && let Some((_, queued)) = self
                .outgoing
                .iter_mut()
                .find(|(target, bytes)| *target == peer && bytes.first() == packet.first())
        {
            *queued = packet;
            return;
        }
        if self.outgoing.len() < QUEUE {
            self.outgoing.push_back((peer, packet));
        }
    }
    fn flood(&mut self, peers: &[NodeId], packet: Vec<u8>) {
        for peer in peers.iter().take(QUEUE) {
            self.queue(*peer, packet.clone());
        }
    }
    fn persist(&mut self, candidate: State) -> Result<()> {
        if self.busy {
            return Err(Error::Invalid("M8_COMMIT_BUSY"));
        }
        self.ready.store(false, Ordering::Release);
        let result = match self.sender.as_ref() {
            Some(sender) => sender
                .try_send(candidate)
                .map_err(|_| Error::Invalid("M8_WORKER_BUSY_OR_STOPPED")),
            None => Err(Error::Invalid("M8_WORKER_STOPPED")),
        };
        if let Err(error) = result {
            self.disabled = true;
            return Err(error);
        }
        self.busy = true;
        Ok(())
    }
    fn effects(&mut self, effects: Effects, peers: &[NodeId], wall: u64) -> Result<()> {
        for (peer, bytes) in effects.outbound {
            self.queue(peer, bytes);
        }
        if let Some(candidate) = effects.candidate {
            if self.busy {
                if candidate.is_unavailable() {
                    self.disabled = true;
                    self.ready.store(false, Ordering::Release);
                }
            } else {
                self.persist(candidate)?;
            }
        }
        if let Some(op) = effects.proposal {
            self.submit(op, peers, wall)?;
        }
        Ok(())
    }
    fn submit(&mut self, op: Op, peers: &[NodeId], wall: u64) -> Result<()> {
        self.state.validate_proposal(&op, wall)?;
        let id = op.id()?;
        if self
            .proposals
            .iter()
            .any(|queued| queued.id().is_ok_and(|known| known == id))
        {
            return Ok(());
        }
        if self.proposals.len() == QUEUE {
            return Err(Error::Invalid("M8_PROPOSAL_QUEUE_FULL"));
        }
        self.proposals.push_back(op.clone());
        if self.signer.is_none() {
            let packet = self.packet(Message::Proposal(op))?;
            self.flood(peers, packet);
        }
        Ok(())
    }
    fn receive(
        &mut self,
        peer: NodeId,
        bytes: &[u8],
        peers: &[NodeId],
        wall: u64,
        now: u64,
    ) -> Result<()> {
        if !self.input.take(1, now) {
            return Err(Error::Invalid("M8_INPUT_RATE_LIMITED"));
        }
        let effects = self
            .sync
            .receive(peer, bytes, &self.state, wall, now, !self.busy)?;
        self.effects(effects, peers, wall)
    }
    fn tick(&mut self, peers: &[NodeId], wall: u64, now: u64) -> Result<()> {
        match self.completed.try_recv() {
            Ok(Ok(state)) => {
                let previous = self.state.head().0;
                self.state = state;
                self.busy = false;
                if self.disabled && !self.state.is_unavailable() {
                    let mut failed = (*self.state).clone();
                    failed.disable();
                    self.persist(failed)?;
                }
                let records: Vec<_> = self
                    .state
                    .commits_from(previous + 1, 8)
                    .into_iter()
                    .collect();
                for record in records {
                    let bytes = self.packet(Message::Record(record))?;
                    self.flood(peers, bytes);
                }
                let ack = self.packet(Message::Ack {
                    head: self.state.head(),
                })?;
                self.flood(peers, ack);
                self.sync.committed();
            }
            Ok(Err(error)) => {
                self.disabled = true;
                self.ready.store(false, Ordering::Release);
                return Err(error);
            }
            Err(TryRecvError::Disconnected) => {
                self.disabled = true;
                self.ready.store(false, Ordering::Release);
                return Err(Error::Invalid("M8_WORKER_STOPPED"));
            }
            Err(TryRecvError::Empty) => {}
        }
        if self.disabled {
            return Err(Error::Invalid("M8_UNAVAILABLE"));
        }
        if !self.busy
            && now >= self.proposal_at
            && let Some(op) = self.proposals.pop_front()
        {
            let id = op.id()?;
            if !self.state.has_op(&id) {
                if let Some(root) = self.signer.as_ref() {
                    let commit = self.state.prepare(op, root, wall)?;
                    let mut candidate = (*self.state).clone();
                    candidate.accept(commit)?;
                    self.persist(candidate)?;
                } else {
                    self.state.validate_proposal(&op, wall)?;
                    let packet = self.packet(Message::Proposal(op.clone()))?;
                    self.flood(peers, packet);
                    self.proposals.push_back(op);
                    self.proposal_at = now.saturating_add(1000);
                }
            }
        }
        let effects = self.sync.tick(peers, &self.state, now, !self.busy)?;
        self.effects(effects, peers, wall)
    }
}
impl Drop for Plane {
    fn drop(&mut self) {
        self.ready.store(false, Ordering::Release);
        drop(self.sender.take());
        // Disconnect replies before joining: the bounded response channel must not pin shutdown.
        let (_, replacement) = mpsc::channel();
        drop(std::mem::replace(&mut self.completed, replacement));
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

impl Node {
    pub fn enable_management(
        &mut self,
        config: Config,
        signer: Option<Identity>,
        wall: u64,
        now: u64,
    ) -> Result<()> {
        if self.management_plane.is_some() || self.management_view.is_some() {
            return Err(Error::Invalid("M8_ALREADY_ENABLED"));
        }
        self.check_member_lease(self.id(), now, false)?;
        if self.enrollment.is_none() {
            return Err(Error::Invalid("M8_REQUIRES_ENROLLMENT"));
        }
        // shortcut: service-plane coexistence waits for its M8 capability adapter in M8-03.
        if self.service_plane.is_some() {
            return Err(Error::Invalid("M8_SERVICE_ADAPTER_REQUIRED"));
        }
        let bound = self
            .memory_bound
            .checked_add(MEMORY_BOUND)
            .ok_or(Error::Invalid("MEMORY_RESOURCE_LIMITED"))?;
        if bound > self.limits.memory_bytes {
            return Err(Error::Invalid("MEMORY_RESOURCE_LIMITED"));
        }
        let plane = Plane::open(config.clone(), self.trust.network, self.id(), signer)?;
        mode::save(
            &self
                .enrollment
                .as_ref()
                .expect("checked")
                .management_binding,
            &config,
            self.trust.network,
            self.id(),
        )?;
        self.management_view = Some(ManagementView {
            state: plane.state.clone(),
            ready: plane.ready.clone(),
            wall,
            now,
            observed: Instant::now(),
        });
        self.management_plane = Some(plane);
        self.memory_bound = bound;
        self.inbox.clear();
        self.enrollment
            .as_mut()
            .expect("checked")
            .autonomy
            .request_refresh();
        Ok(())
    }
    pub fn attach_management_signer(&mut self, signer: Identity) -> Result<()> {
        let plane = self
            .management_plane
            .as_mut()
            .ok_or(Error::Invalid("M8_NOT_ENABLED"))?;
        if signer.public() != plane.state.root() {
            return Err(Error::Invalid("M8_SIGNER_CONTEXT"));
        }
        if plane.signer.is_some() {
            return Err(Error::Invalid("M8_SIGNER_ALREADY_ATTACHED"));
        }
        plane.signer = Some(signer);
        Ok(())
    }

    /// Last durable facts for diagnostics; use authorized_config for enforcing current access.
    pub fn management_state(&self) -> Option<&State> {
        self.management_view
            .as_ref()
            .map(|view| view.state.as_ref())
    }
    pub fn submit_config(&mut self, op: Op, wall: u64, now: u64) -> Result<()> {
        let peers = self.management_peers(wall, now);
        self.management_plane
            .as_mut()
            .ok_or(Error::Invalid("M8_NOT_ENABLED"))?
            .submit(op, &peers, wall)
    }
    pub fn authorized_config(&self) -> Result<&State> {
        let view = self
            .management_view
            .as_ref()
            .ok_or(Error::Invalid("M8_NOT_ENABLED"))?;
        if !view.ready.load(Ordering::Acquire) || view.state.is_unavailable() {
            return Err(Error::Invalid("M8_VIEW_UNAVAILABLE"));
        }
        Ok(view.state.as_ref())
    }

    pub fn management_ready(&self) -> bool {
        self.management_view
            .as_ref()
            .is_some_and(|view| view.ready.load(Ordering::Acquire) && !view.state.is_unavailable())
    }
    fn management_peers(&self, wall: u64, now: u64) -> Vec<NodeId> {
        let Some(enrollment) = self.enrollment.as_ref() else {
            return Vec::new();
        };
        self.hop_preferred
            .keys()
            .filter(|peer| {
                self.check_member_lease(**peer, now, false).is_ok()
                    && enrollment
                        .autonomy
                        .topology
                        .node_features(peer, wall, now)
                        .is_some_and(|flags| flags & FEATURE != 0)
            })
            .copied()
            .take(QUEUE)
            .collect()
    }
    fn publish_management_view(&mut self, plane: &Plane, wall: u64, now: u64) {
        if let Some(view) = &mut self.management_view {
            let previous = view.state.head();
            let effective_wall = view.wall_at(Some(now)).max(wall);
            view.state = plane.state.clone();
            view.wall = effective_wall;
            view.now = now;
            view.observed = Instant::now();
            if previous != view.state.head() || !view.ready.load(Ordering::Acquire) {
                self.inbox.clear();
            }
            view.ready.store(
                !plane.busy && !plane.disabled && !view.state.is_unavailable(),
                Ordering::Release,
            );
        }
    }
    pub(crate) fn receive_management(
        &mut self,
        peer: NodeId,
        bytes: &[u8],
        wall: u64,
        now: u64,
    ) -> Result<()> {
        let peers = self.management_peers(wall, now);
        let mut plane = self
            .management_plane
            .take()
            .ok_or(Error::Invalid("M8_NOT_ENABLED"))?;
        let result = plane.receive(peer, bytes, &peers, wall, now);
        self.publish_management_view(&plane, wall, now);
        self.management_plane = Some(plane);
        result
    }
    pub(crate) fn management_tick(&mut self, wall: u64, now: u64) -> Result<()> {
        if self.management_plane.is_none() {
            return Ok(());
        }
        let peers = self.management_peers(wall, now);
        let mut plane = self.management_plane.take().expect("checked");
        let result = plane.tick(&peers, wall, now);
        self.publish_management_view(&plane, wall, now);
        for _ in 0..4 {
            if !plane.output.take(1, now) {
                break;
            }
            let Some((peer, message)) = plane.outgoing.pop_front() else {
                break;
            };
            if self.check_member_lease(peer, now, false).is_ok()
                && let Err(error) = self.send_new(
                    peer,
                    peer,
                    &mesh_core::control::Payload::Management { message },
                    wall,
                    now,
                )
            {
                self.stats.control_errors += 1;
                self.record_drop(error);
            }
        }
        self.management_plane = Some(plane);
        result
    }
}
