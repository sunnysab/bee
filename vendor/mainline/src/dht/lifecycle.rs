//! Actor thread lifecycle: bounded queues, priority control, cancellation and shutdown.

use std::{
    collections::HashMap,
    sync::{
        atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering},
        Arc, Mutex,
    },
    thread::{self, JoinHandle, ThreadId},
    time::{Duration, Instant},
};

use flume::{Receiver, Sender};
use tracing::{debug, info};

use super::{ActorMessage, RequestError, ResponseSender};
use crate::{
    common::{Id, PutRequestSpecific},
    rpc::{
        client_limits, config::Config, DatagramIo, GetAdmission, GetMutableOutcome,
        GetRequestSpecific, Info, PutError, PutOutcome, PutQueryError, Response, Rpc,
    },
    Node,
};

/// How long a failed start waits for the constructor's probe before giving up on reporting it.
const STARTUP_PROBE_WAIT: Duration = Duration::from_secs(1);

/// Bound on the shutdown wait performed by `Drop`, before it joins unconditionally.
const DROP_JOIN_WAIT: Duration = Duration::from_secs(1);

/// Fixed, low-cardinality actor counters.
///
/// No keys, addresses or other high-cardinality labels: every field is a plain number.
#[derive(Debug)]
pub(crate) struct CounterSet {
    active: AtomicU32,
    waiters: AtomicU32,
    rejected: AtomicU64,
    cancelled: AtomicU64,
    closed: AtomicBool,
}

impl Default for CounterSet {
    fn default() -> Self {
        Self {
            active: AtomicU32::new(0),
            waiters: AtomicU32::new(0),
            rejected: AtomicU64::new(0),
            cancelled: AtomicU64::new(0),
            closed: AtomicBool::new(false),
        }
    }
}

impl CounterSet {
    pub(crate) fn set_gauges(&self, active: usize, waiters: usize) {
        self.active.store(clamp_u32(active), Ordering::Relaxed);
        self.waiters.store(clamp_u32(waiters), Ordering::Relaxed);
    }

    pub(crate) fn reject(&self) {
        self.rejected.fetch_add(1, Ordering::Relaxed);
    }

    /// Count refusals that happened without a caller, e.g. a refused internal lookup.
    pub(crate) fn add_rejected(&self, count: u64) {
        self.rejected.fetch_add(count, Ordering::Relaxed);
    }

    pub(crate) fn cancel(&self) {
        self.cancelled.fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn close(&self) {
        self.closed.store(true, Ordering::Release);
    }

    pub(crate) fn snapshot(&self) -> ActorCounters {
        ActorCounters {
            active: self.active.load(Ordering::Relaxed),
            waiters: self.waiters.load(Ordering::Relaxed),
            rejected: self.rejected.load(Ordering::Relaxed),
            cancelled: self.cancelled.load(Ordering::Relaxed),
            closed: self.closed.load(Ordering::Acquire),
        }
    }
}

fn clamp_u32(value: usize) -> u32 {
    u32::try_from(value).unwrap_or(u32::MAX)
}

/// A point-in-time view of one actor's fixed counters.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ActorCounters {
    active: u32,
    waiters: u32,
    rejected: u64,
    cancelled: u64,
    closed: bool,
}

impl ActorCounters {
    /// Number of active GET and PUT queries, dependent queries included.
    pub fn active_queries(&self) -> u32 {
        self.active
    }

    /// Number of registered GET and PUT waiters.
    pub fn waiters(&self) -> u32 {
        self.waiters
    }

    /// Number of requests the actor refused: full queue, full waiter slot, full query budget.
    pub fn rejected(&self) -> u64 {
        self.rejected
    }

    /// Number of queries cancelled by a dropped receiver, an explicit cancel or shutdown.
    pub fn cancelled(&self) -> u64 {
        self.cancelled
    }

    /// Whether the actor thread has finished.
    pub fn closed(&self) -> bool {
        self.closed
    }
}

/// Publish completion only after the actor's owned I/O has unwound or returned.
pub(crate) struct Completion {
    pub(crate) counters: Arc<CounterSet>,
    pub(crate) finished: Arc<AtomicBool>,
}
impl Drop for Completion {
    fn drop(&mut self) {
        self.counters.set_gauges(0, 0);
        self.counters.close();
        self.finished.store(true, Ordering::Release);
    }
}

/// Actor thread handle shared by every clone of a [super::Dht].
///
/// It deliberately holds only the stop and finished flags, never the whole control handle, so the
/// actor cannot keep itself alive and no reference cycle is created.
#[derive(Debug)]
pub(crate) struct Shutdown {
    stop: Arc<AtomicBool>,
    finished: Arc<AtomicBool>,
    thread: ThreadId,
    join: Mutex<JoinState>,
    owners: AtomicUsize,
}

#[derive(Debug)]
struct JoinState {
    handle: Option<JoinHandle<()>>,
    clean: Option<bool>,
}

impl Shutdown {
    pub(crate) fn new(
        join: JoinHandle<()>,
        stop: Arc<AtomicBool>,
        finished: Arc<AtomicBool>,
    ) -> Self {
        Self {
            stop,
            finished,
            thread: join.thread().id(),
            join: Mutex::new(JoinState {
                handle: Some(join),
                clean: None,
            }),
            owners: AtomicUsize::new(1),
        }
    }

    /// Register one more owner of this actor.
    pub(crate) fn add_owner(&self) {
        self.owners.fetch_add(1, Ordering::Relaxed);
    }

    /// Release one owner; true when this was the last one and the actor must be stopped.
    pub(crate) fn release_owner(&self) -> bool {
        self.owners.fetch_sub(1, Ordering::AcqRel) == 1
    }

    /// Ask the actor thread to stop. It bypasses both queues.
    pub(crate) fn request_stop(&self) {
        self.stop.store(true, Ordering::SeqCst);
    }

    /// Whether a stop was already requested; work queued after it would never be handled.
    pub(crate) fn is_stopping(&self) -> bool {
        self.stop.load(Ordering::SeqCst)
    }

    /// The id of the thread running this actor.
    #[cfg(test)]
    pub(crate) fn thread_id(&self) -> ThreadId {
        self.thread
    }

    /// Wait for the actor thread to finish, at most `timeout`.
    pub(crate) fn wait_finished(&self, timeout: Duration) -> bool {
        let deadline = Instant::now() + timeout;

        while !self.finished.load(Ordering::Acquire) {
            if Instant::now() >= deadline {
                return false;
            }

            thread::sleep(client_limits::ACTOR_STOP_POLL);
        }

        true
    }

    /// Join exactly once and retain the actual result for every concurrent or later caller.
    pub(crate) fn join(&self) -> bool {
        if thread::current().id() == self.thread {
            return false;
        }

        let mut state = self
            .join
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(handle) = state.handle.take() {
            state.clean = Some(handle.join().is_ok());
        }
        state.clean == Some(true)
    }

    /// Stop the actor and release its thread.
    pub(crate) fn stop_and_join(&self) {
        self.request_stop();
        self.wait_finished(DROP_JOIN_WAIT);
        let _ = self.join();
    }
}

/// Priority message, handled before queued work and kept small on client-only nodes.
#[derive(Debug)]
pub(crate) enum ControlMessage {
    /// Constructor probe: the actor reports whether it started.
    Check(Sender<Result<(), std::io::Error>>),
    /// Node information.
    Info(Sender<Info>),
    /// Bootstrapping view of the routing table.
    ToBootstrap(Sender<Vec<String>>),
    /// Cancel every query for one target, then acknowledge.
    Cancel { target: Id, ack: Sender<()> },
    /// Test hook: stop draining the work queue, then acknowledge.
    #[cfg(test)]
    Stall(bool, Sender<()>),
}

/// Run the actor thread until it is asked to stop or nobody can reach it any more.
pub(crate) fn run(
    config: Config,
    io: Option<Box<dyn DatagramIo>>,
    work: Receiver<ActorMessage>,
    control: Receiver<ControlMessage>,
    stop: &AtomicBool,
    counters: &Arc<CounterSet>,
) {
    if config.client_only {
        // A client-only node handles 20-byte discovery keys: keep its original KRPC messages,
        // targets and addresses out of whatever collector the process installed globally. This
        // only replaces the dispatcher of this thread for the duration of the actor, and default
        // nodes keep their upstream logging.
        tracing::subscriber::with_default(SilentSubscriber, move || {
            run_actor(config, io, work, control, stop, counters)
        });

        return;
    }

    run_actor(config, io, work, control, stop, counters);
}

fn run_actor(
    config: Config,
    io: Option<Box<dyn DatagramIo>>,
    work: Receiver<ActorMessage>,
    control: Receiver<ControlMessage>,
    stop: &AtomicBool,
    counters: &Arc<CounterSet>,
) {
    let strict = config.client_only;

    let rpc = match io {
        Some(io) => Rpc::new_inner(config, Some(io)),
        None => Rpc::new(config),
    };
    let rpc = match rpc {
        Ok(rpc) => rpc,
        Err(error) => {
            // Report the real start error instead of leaving the constructor waiting.
            if let Ok(ControlMessage::Check(sender)) = control.recv_timeout(STARTUP_PROBE_WAIT) {
                let _ = sender.send(Err(error));
            }

            return;
        }
    };

    info!(address = ?rpc.local_addr(), "Mainline DHT listening");

    let mut actor = Actor {
        rpc,
        counters: Arc::clone(counters),
        get_senders: HashMap::new(),
        put_senders: HashMap::new(),
        stalled: false,
        strict,
    };

    while !stop.load(Ordering::Relaxed) {
        let started = Instant::now();

        if actor.round(&work, &control) {
            break;
        }

        // Only the fixed client profile pays for a minimum round; the default profile keeps the
        // upstream inbound throughput (one socket read already blocks for up to 50ms when idle).
        if strict {
            pace(started, stop);
        }
    }

    actor.shutdown();

    // A request that never reached a round still owns the response channel its caller blocks on.
    // Left to the last `Dht` handle, a stopped actor would keep that caller blocked for good.
    while let Ok(message) = work.try_recv() {
        reject(message, false);
    }

    while let Ok(message) = control.try_recv() {
        // Every control message answers on its own channel; dropping it reports `Closed`.
        drop(message);
    }
}

/// Silences the events of one actor thread without touching the process-wide collector.
///
/// Written out instead of using [`tracing::subscriber::NoSubscriber`] on purpose: that reports
/// every callsite as `Interest::never`, and the verdict is cached for the whole process, so a
/// strict actor that logged first would silence the same event on default nodes and for any
/// collector installed later. Reporting interest as `sometimes` keeps that cached verdict
/// neutral, and `enabled` drops the event before it is built.
#[derive(Debug, Default)]
struct SilentSubscriber;

impl tracing::Subscriber for SilentSubscriber {
    fn register_callsite(
        &self,
        _: &'static tracing::Metadata<'static>,
    ) -> tracing::subscriber::Interest {
        tracing::subscriber::Interest::sometimes()
    }

    fn enabled(&self, _: &tracing::Metadata<'_>) -> bool {
        false
    }

    fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        tracing::span::Id::from_u64(1)
    }

    fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}

    fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}

    fn event(&self, _: &tracing::Event<'_>) {}

    fn enter(&self, _: &tracing::span::Id) {}

    fn exit(&self, _: &tracing::span::Id) {}
}

/// Keep one round at least [client_limits::ACTOR_MIN_ROUND] long, waking early for stop.
fn pace(started: Instant, stop: &AtomicBool) {
    let mut left = client_limits::ACTOR_MIN_ROUND.saturating_sub(started.elapsed());

    while !left.is_zero() {
        if stop.load(Ordering::Relaxed) {
            return;
        }

        let slice = left.min(client_limits::ACTOR_STOP_POLL);
        thread::sleep(slice);
        left = left.saturating_sub(slice);
    }
}

struct Actor {
    rpc: Rpc,
    counters: Arc<CounterSet>,
    get_senders: HashMap<Id, Vec<ResponseSender>>,
    put_senders: HashMap<Id, Vec<Sender<Result<PutOutcome, PutError>>>>,
    /// Test hook: keep intake closed so tests can fill the bounded queues.
    stalled: bool,
    strict: bool,
}

impl Actor {
    /// Handle one bounded round. Returns true when the actor can stop.
    fn round(&mut self, work: &Receiver<ActorMessage>, control: &Receiver<ControlMessage>) -> bool {
        for _ in 0..client_limits::ACTOR_CONTROL_PER_ROUND {
            match control.try_recv() {
                Ok(message) => self.handle_control(message),
                Err(_) => break,
            }
        }

        if !self.stalled {
            for _ in 0..client_limits::ACTOR_WORK_PER_ROUND {
                match work.try_recv() {
                    Ok(message) => self.handle_work(message),
                    Err(_) => break,
                }
            }
        }

        self.prune();
        self.tick();

        // Refusals of this node's own lookups (bootstrap, rebootstrap, token queries) never reach
        // a caller, so fold them into the fixed counters here.
        let internal = self.rpc.take_rejected_internal_admissions();
        if internal > 0 {
            self.counters.add_rejected(internal);
        }

        self.counters
            .set_gauges(self.rpc.active_queries(), self.waiters());

        work.is_disconnected() && control.is_disconnected() && work.is_empty() && control.is_empty()
    }

    fn waiters(&self) -> usize {
        self.get_senders.values().map(Vec::len).sum::<usize>()
            + self.put_senders.values().map(Vec::len).sum::<usize>()
    }

    fn handle_control(&mut self, message: ControlMessage) {
        match message {
            ControlMessage::Check(sender) => {
                let _ = sender.try_send(Ok(()));
            }
            ControlMessage::Info(sender) => {
                let _ = sender.try_send(self.rpc.info());
            }
            ControlMessage::ToBootstrap(sender) => {
                let _ = sender.try_send(self.rpc.routing_table().to_bootstrap());
            }
            ControlMessage::Cancel { target, ack } => {
                self.cancel_target(target);
                // The acknowledgement is sent after the cleanup, never before it.
                let _ = ack.try_send(());
            }
            #[cfg(test)]
            ControlMessage::Stall(stalled, ack) => {
                self.stalled = stalled;
                let _ = ack.try_send(());
            }
        }
    }

    fn handle_work(&mut self, message: ActorMessage) {
        match message {
            ActorMessage::Get(request, sender) => self.handle_get(request, sender),
            ActorMessage::Put(request, sender, extra_nodes) => {
                self.handle_put(request, sender, extra_nodes, None)
            }
            ActorMessage::GuardedPut(request, sender, guard) => {
                self.handle_put(request, sender, None, guard.map(|guard| guard.0))
            }
            ActorMessage::SeedRouting(nodes, sender) => {
                for node in nodes {
                    self.rpc.routing_table_mut().add(node);
                }

                let _ = sender.try_send(());
            }
        }
    }

    fn handle_get(&mut self, request: GetRequestSpecific, sender: ResponseSender) {
        let target = *request.target();

        if self.strict
            && self.get_senders.get(&target).map_or(0, Vec::len) >= client_limits::MAX_WAITERS
        {
            self.counters.reject();
            return finish_with(sender, Err(RequestError::Busy));
        }

        match self.rpc.admit_get(request, None) {
            GetAdmission::Existing(responses) => {
                for response in responses {
                    send_response(&sender, response);
                }
            }
            GetAdmission::Started => {}
            GetAdmission::Rejected => {
                self.counters.reject();
                return finish_with(sender, Err(RequestError::Busy));
            }
        }

        self.get_senders.entry(target).or_default().push(sender);
    }

    fn handle_put(
        &mut self,
        request: PutRequestSpecific,
        sender: Sender<Result<PutOutcome, PutError>>,
        extra_nodes: Option<Box<[Node]>>,
        guard: Option<Arc<dyn Fn() -> bool + Send + Sync>>,
    ) {
        let target = *request.target();

        if self.strict
            && self.put_senders.get(&target).map_or(0, Vec::len) >= client_limits::MAX_WAITERS
        {
            self.counters.reject();
            let _ = sender.try_send(Err(PutError::Query(PutQueryError::Busy)));
            return;
        }

        match self.rpc.put_guarded(request, extra_nodes, guard) {
            Ok(()) => {
                self.put_senders.entry(target).or_default().push(sender);
            }
            Err(error) => {
                if matches!(error, PutError::Query(PutQueryError::Busy)) {
                    self.counters.reject();
                }

                let _ = sender.try_send(Err(error));
            }
        }
    }

    /// Release queries whose last waiter is gone, keeping the ones still needed internally.
    ///
    /// Only a client-only node does this. The default profile keeps the upstream behaviour, where
    /// a dropped receiver never shortens a query, so its results still reach the cache and the
    /// size estimates.
    fn prune(&mut self) {
        for target in self.rpc.revoked_puts() {
            self.cancel_put(target);
        }
        if !self.strict {
            return;
        }

        for senders in self.get_senders.values_mut() {
            senders.retain(|sender| !sender.is_disconnected());
        }

        let orphaned_gets = self
            .get_senders
            .iter()
            .filter(|(_, senders)| senders.is_empty())
            .map(|(target, _)| *target)
            .collect::<Vec<_>>();

        for target in orphaned_gets {
            // A PUT may still be waiting for this lookup's tokens, and the lookup a node makes
            // for its own id has no waiter at all: neither may be cancelled here.
            if self.rpc.put_awaits_get(target) || self.rpc.is_self_bootstrap_query(target) {
                continue;
            }

            self.cancel_get(target);
        }

        for senders in self.put_senders.values_mut() {
            senders.retain(|sender| !sender.is_disconnected());
        }

        let orphaned_puts = self
            .put_senders
            .iter()
            .filter(|(_, senders)| senders.is_empty())
            .map(|(target, _)| *target)
            .collect::<Vec<_>>();

        for target in orphaned_puts {
            self.cancel_put(target);
        }
    }

    fn tick(&mut self) {
        let report = self.rpc.tick();

        // Response for an ongoing GET query
        if let Some((target, response)) = report.new_query_response {
            if let Some(senders) = self.get_senders.get(&target) {
                for sender in senders {
                    send_response(sender, response.clone());
                }
            }
        }

        // Cleanup done GET queries
        for done in report.done_get_queries {
            if let Some(senders) = self.get_senders.remove(&done.id) {
                for sender in senders {
                    match sender {
                        ResponseSender::ClosestNodes(sender) => {
                            let _ = sender.try_send(done.closest_nodes.clone());
                        }
                        ResponseSender::MutableDetailed { outcome, .. } => {
                            let _ =
                                outcome.try_send(done.mutable_outcome.clone().unwrap_or_default());
                        }
                        ResponseSender::PeersWithStatus { status, .. } => {
                            // The query ran to completion on its own, possibly without peers.
                            let _ = status.try_send(Ok(()));
                        }
                        ResponseSender::Peers(_)
                        | ResponseSender::Mutable(_)
                        | ResponseSender::Immutable(_) => {}
                    }
                }
            }
        }

        // Cleanup done PUT query and send its final result.
        for (id, result) in report.done_put_queries {
            if matches!(&result, Err(PutError::Query(PutQueryError::Cancelled))) {
                self.counters.cancel();
                if !self.get_senders.contains_key(&id) && !self.rpc.is_self_bootstrap_query(id) {
                    self.rpc.cancel_get(id);
                }
            }
            if let Some(senders) = self.put_senders.remove(&id) {
                for sender in senders {
                    let _ = sender.try_send(result.clone());
                }
            }
        }
    }

    /// Cancel one target: its GET, its PUT and both waiter lists, ending every waiter.
    fn cancel_target(&mut self, target: Id) {
        let mut cancelled = self.rpc.cancel_get(target);
        cancelled |= self.rpc.cancel_put(target);

        if let Some(senders) = self.get_senders.remove(&target) {
            for sender in senders {
                finish_with(sender, Err(RequestError::Cancelled));
            }
        }

        if let Some(senders) = self.put_senders.remove(&target) {
            for sender in senders {
                let _ = sender.try_send(Err(PutError::Query(PutQueryError::Cancelled)));
            }
        }

        if cancelled {
            self.counters.cancel();
        }
    }

    fn cancel_get(&mut self, target: Id) {
        if let Some(senders) = self.get_senders.remove(&target) {
            for sender in senders {
                finish_with(sender, Err(RequestError::Cancelled));
            }
        }

        if self.rpc.cancel_get(target) {
            self.counters.cancel();
        }
    }

    fn cancel_put(&mut self, target: Id) {
        if let Some(senders) = self.put_senders.remove(&target) {
            for sender in senders {
                let _ = sender.try_send(Err(PutQueryError::Cancelled.into()));
            }
        }

        let mut cancelled = self.rpc.cancel_put(target);

        // The token lookup a PUT depends on has no waiter of its own, so the orphaned-GET pass
        // never sees it. Here it is an orphan: nobody else asked for this target.
        if !self.get_senders.contains_key(&target)
            && !self.rpc.is_self_bootstrap_query(target)
            && self.rpc.cancel_get(target)
        {
            cancelled = true;
        }

        if cancelled {
            self.counters.cancel();
        }
    }

    /// End every outstanding waiter, so nobody is left waiting on a dead actor.
    fn shutdown(&mut self) {
        let gets = self.get_senders.drain().collect::<Vec<_>>();
        for (target, senders) in gets {
            for sender in senders {
                finish_with(sender, Err(RequestError::Cancelled));
            }

            if self.rpc.cancel_get(target) {
                self.counters.cancel();
            }
        }

        let puts = self.put_senders.drain().collect::<Vec<_>>();
        for (target, senders) in puts {
            for sender in senders {
                let _ = sender.try_send(Err(PutError::Query(PutQueryError::Cancelled)));
            }

            if self.rpc.cancel_put(target) {
                self.counters.cancel();
            }
        }

        debug!("mainline::Dht actor thread stopped");
    }
}

/// Deliver one query response without ever blocking the actor.
pub(crate) fn send_response(sender: &ResponseSender, response: Response) {
    match (sender, response) {
        (ResponseSender::Peers(sender), Response::Peers(response)) => {
            let _ = sender.try_send(response);
        }
        (ResponseSender::PeersWithStatus { peers, .. }, Response::Peers(response)) => {
            let _ = peers.try_send(response);
        }
        (ResponseSender::Mutable(sender), Response::Mutable(response)) => {
            let _ = sender.try_send(response);
        }
        (ResponseSender::MutableDetailed { values, .. }, Response::Mutable(response)) => {
            let _ = values.try_send(response);
        }
        (ResponseSender::Immutable(sender), Response::Immutable(response)) => {
            let _ = sender.try_send(response);
        }
        _ => {}
    }
}

/// End a query without a result, telling a fallible caller why it ended.
///
/// A closest-node request, a mutable outcome and the terminal status of the fallible peer stream
/// are one-shot replies the caller would otherwise block on, so they receive an explicit end
/// instead of a dropped channel.
fn finish_with(sender: ResponseSender, end: Result<(), RequestError>) {
    match sender {
        ResponseSender::ClosestNodes(sender) => {
            let _ = sender.try_send(Vec::new().into_boxed_slice());
        }
        ResponseSender::MutableDetailed { outcome, .. } => {
            let _ = outcome.try_send(GetMutableOutcome::default());
        }
        ResponseSender::PeersWithStatus { status, .. } => {
            let _ = status.try_send(end);
        }
        ResponseSender::Peers(_) | ResponseSender::Mutable(_) | ResponseSender::Immutable(_) => {}
    }
}

/// End a work message that never reached the actor.
pub(crate) fn reject(message: ActorMessage, busy: bool) {
    // Busy when the queue is full, Closed when the actor is already gone.
    let end = if busy {
        RequestError::Busy
    } else {
        RequestError::Closed
    };

    match message {
        ActorMessage::Get(_, sender) => finish_with(sender, Err(end)),
        ActorMessage::Put(_, sender, _) | ActorMessage::GuardedPut(_, sender, _) => {
            // The PUT error type has no "actor closed" variant; a cancelled query is the closest
            // honest answer and never a fake success.
            let _ = sender.try_send(Err(PutError::Query(if busy {
                PutQueryError::Busy
            } else {
                PutQueryError::Cancelled
            })));
        }
        ActorMessage::SeedRouting(_, sender) => drop(sender),
    }
}
