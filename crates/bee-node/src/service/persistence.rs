//! Bounded durable service persistence.
//!
//! One dedicated OS thread owns the [`Store`] and the [`Journal`]. Callers submit at most
//! one request at a time and only see the new mirror after the worker reported a durable
//! result; a busy worker rejects new candidates instead of queueing them. No Tokio runtime
//! is created here: the request side is a `std` sync channel, the reply side a bounded
//! Tokio channel the worker fills with `blocking_send`.
use bee_core::RpcFailure;
use bee_core::{Error, Result};
use bee_local_config::journal::Journal;
use bee_local_config::service_store::{Row, Store};
use std::{
    io,
    ops::Range,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
        mpsc::{self, SyncSender, TrySendError},
    },
    task::{Context, Poll},
    thread::{self, JoinHandle},
};

/// Exactly one in-flight request means at most one outstanding reply.
const CAPACITY: usize = 1;

enum Request {
    Commit {
        rows: Vec<Row>,
        unavailable: bool,
    },
    Reserve(u64),
    #[cfg(test)]
    FailWrites(std::path::PathBuf, SyncSender<Result<()>>),
}

#[derive(Debug)]
pub(super) enum Completion {
    Committed,
    Reserved(Range<u64>),
}

struct Reply {
    outcome: Result<Completion>,
    mirror: Mirror,
}

/// Mirror update a reply carries; the accepted candidate moves back without a copy.
enum Mirror {
    Keep,
    Replace {
        rows: Vec<Row>,
        unavailable: bool,
        generation: u64,
    },
}

/// Clears the shared health flag when the worker exits, including on panic.
struct Healthy(Arc<AtomicBool>);
impl Healthy {
    fn fail(&self) {
        self.0.store(false, Ordering::Release);
    }
}
impl Drop for Healthy {
    fn drop(&mut self) {
        self.fail();
    }
}

pub(super) struct Persistence {
    rows: Vec<Row>,
    unavailable: bool,
    generation: u64,
    healthy: Arc<AtomicBool>,
    poisoned: bool,
    busy: bool,
    requests: Option<SyncSender<Request>>,
    completions: bee_platform::worker::WorkerReplies<Reply>,
    worker: Option<JoinHandle<()>>,
    #[cfg(test)]
    gate: Arc<Gate>,
}
impl Persistence {
    /// Reads the initial committed mirror, then hands both files to the worker thread.
    pub(super) fn new(store: Store, journal: Journal) -> Result<Self> {
        let rows = store.rows()?.to_vec();
        let unavailable = store.unavailable()?;
        let generation = store.generation()?;
        let healthy = Arc::new(AtomicBool::new(true));
        let flag = Healthy(healthy.clone());
        #[cfg(test)]
        let gate = Arc::new(Gate::default());
        #[cfg(test)]
        let worker_gate = gate.clone();
        let (requests, receiver) = mpsc::sync_channel::<Request>(CAPACITY);
        let (finished, completions) = bee_platform::worker::WorkerReplies::channel();
        let worker = thread::Builder::new()
            .name("mesh-service-store".into())
            .spawn(move || {
                let health = flag;
                #[cfg(test)]
                let gate = worker_gate;
                let mut store = store;
                let mut journal = journal;
                while let Ok(request) = receiver.recv() {
                    #[cfg(test)]
                    gate.hold();
                    let reply = match request {
                        Request::Commit { rows, unavailable } => {
                            let committed = store.commit(&rows, unavailable);
                            match committed.and_then(|()| store.generation()) {
                                Ok(generation) => Reply {
                                    outcome: Ok(Completion::Committed),
                                    mirror: Mirror::Replace {
                                        rows,
                                        unavailable,
                                        generation,
                                    },
                                },
                                Err(error) => Reply {
                                    outcome: Err(error),
                                    mirror: Mirror::Keep,
                                },
                            }
                        }
                        #[cfg(test)]
                        Request::FailWrites(path, reply) => {
                            let _ = reply.send(store.fail_writes_for_test(&path));
                            continue;
                        }
                        Request::Reserve(count) => Reply {
                            outcome: journal.reserve(count).map(Completion::Reserved),
                            mirror: Mirror::Keep,
                        },
                    };
                    if reply.outcome.is_err() {
                        // Fail closed for every reader of the shared flag, not just for poll.
                        health.fail();
                    }
                    if finished.blocking_send(reply).is_err() {
                        break;
                    }
                }
                // Release both file locks before closing the reply channel so `shutdown`
                // observes unlocked files as soon as it stops awaiting.
                drop((store, journal));
                drop(finished);
            })
            .map_err(Error::from)?;
        Ok(Self {
            rows,
            unavailable,
            generation,
            healthy,
            poisoned: false,
            busy: false,
            requests: Some(requests),
            completions,
            worker: Some(worker),
            #[cfg(test)]
            gate,
        })
    }

    pub(super) fn submit(&mut self, rows: Vec<Row>, unavailable: bool) -> Result<()> {
        self.enqueue(Request::Commit { rows, unavailable })
    }

    pub(super) fn reserve(&mut self, count: u64) -> Result<()> {
        self.enqueue(Request::Reserve(count))
    }

    /// Never waits: the fixed request channel holds one candidate and nothing else.
    fn enqueue(&mut self, request: Request) -> Result<()> {
        self.ensure_healthy()?;
        let Some(sender) = self.requests.as_ref() else {
            return Err(Error::Rpc(RpcFailure::ServiceCommitStopped));
        };
        match sender.try_send(request) {
            Ok(()) => {
                self.busy = true;
                Ok(())
            }
            Err(TrySendError::Full(_)) => Err(Error::Rpc(RpcFailure::ServiceCommitBusy)),
            Err(TrySendError::Disconnected(_)) => Err(Error::Rpc(RpcFailure::ServiceCommitStopped)),
        }
    }

    /// A busy worker hides the mirror too: an old generation must not authorize anything.
    pub(super) fn ensure_healthy(&self) -> Result<()> {
        if self.busy {
            return Err(Error::Rpc(RpcFailure::ServiceCommitBusy));
        }
        if self.poisoned {
            return Err(Error::Rpc(RpcFailure::ServiceStatePoisoned));
        }
        if !self.healthy.load(Ordering::Acquire) {
            return Err(Error::Rpc(RpcFailure::ServiceCommitStopped));
        }
        Ok(())
    }

    pub(super) fn rows(&self) -> Result<&[Row]> {
        self.ensure_healthy()?;
        Ok(&self.rows)
    }

    pub(super) fn unavailable(&self) -> Result<bool> {
        self.ensure_healthy()?;
        Ok(self.unavailable)
    }

    pub(super) fn generation(&self) -> Result<u64> {
        self.ensure_healthy()?;
        Ok(self.generation)
    }

    pub(super) fn busy(&self) -> bool {
        self.busy
    }

    /// 只有取出完成结果后才更新镜像。
    pub(super) fn poll(&mut self) -> Result<Option<Completion>> {
        let reply = match self.completions.try_recv() {
            Ok(reply) => reply,
            Err(tokio::sync::mpsc::error::TryRecvError::Empty) => return Ok(None),
            Err(_) => {
                self.busy = false;
                return Err(Error::Rpc(RpcFailure::ServiceCommitStopped));
            }
        };
        self.busy = false;
        match reply.outcome {
            Ok(completion) => {
                if let Mirror::Replace {
                    rows,
                    unavailable,
                    generation,
                } = reply.mirror
                {
                    self.rows = rows;
                    self.unavailable = unavailable;
                    self.generation = generation;
                }
                Ok(Some(completion))
            }
            Err(error) => {
                self.poisoned = true;
                Err(error)
            }
        }
    }

    /// Wakes the parent loop when a reply is ready. The reply itself is stashed for `poll`.
    pub(super) fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.completions.poll_ready(cx)
    }

    #[cfg(test)]
    pub(super) fn pause_for_test(&self) {
        self.gate.arm();
    }

    #[cfg(test)]
    pub(super) fn release_for_test(&self) {
        self.gate.release();
    }

    #[cfg(test)]
    pub(super) fn fail_writes_for_test(&mut self, path: &std::path::Path) -> Result<()> {
        self.ensure_healthy()?;
        let (reply, result) = mpsc::sync_channel(1);
        self.requests
            .as_ref()
            .ok_or(Error::Rpc(RpcFailure::ServiceCommitStopped))?
            .try_send(Request::FailWrites(path.to_path_buf(), reply))
            .map_err(|_| Error::Rpc(RpcFailure::ServiceCommitStopped))?;
        result
            .recv_timeout(std::time::Duration::from_secs(2))
            .map_err(|_| Error::Rpc(RpcFailure::ServiceCommitStopped))?
    }

    /// Drains the single in-flight reply so the bounded reply channel can never pin the
    /// worker, then joins the thread that owns the file handles. A poisoned or stopped
    /// worker still releases its locks before the error is reported.
    pub(super) async fn shutdown(&mut self) -> Result<()> {
        drop(self.requests.take());
        while let Some(reply) = self.completions.recv().await {
            self.poisoned |= reply.outcome.is_err();
        }
        self.busy = false;
        if let Some(worker) = self.worker.take() {
            crate::runtime::handle()
                .spawn_blocking(move || worker.join())
                .await
                .map_err(|source| {
                    Error::ServiceRuntime(bee_core::ServiceRuntimeError::CommitWorkerPanic {
                        source: Box::new(source),
                    })
                })?
                .map_err(|payload| {
                    let message = payload
                        .downcast_ref::<&str>()
                        .copied()
                        .or_else(|| payload.downcast_ref::<String>().map(String::as_str))
                        .unwrap_or("unknown panic");
                    Error::ServiceRuntime(bee_core::ServiceRuntimeError::CommitWorkerPanic {
                        source: Box::new(std::io::Error::other(message.to_owned())),
                    })
                })?;
        }
        if self.poisoned {
            return Err(Error::Rpc(RpcFailure::ServiceStatePoisoned));
        }
        Ok(())
    }
}

impl Drop for Persistence {
    fn drop(&mut self) {
        self.healthy.store(false, Ordering::Release);
        #[cfg(test)]
        self.gate.release();
        // Disconnect both bounded channels; never join or block on the runtime thread.
        drop(self.requests.take());
        self.completions.close();
    }
}

/// Test-only latch that parks the worker before it touches the files.
#[cfg(test)]
#[derive(Default)]
struct Gate {
    state: std::sync::Mutex<(bool, bool)>,
    signal: std::sync::Condvar,
}
#[cfg(test)]
impl Gate {
    fn arm(&self) {
        self.state.lock().expect("gate").0 = true;
    }
    fn release(&self) {
        self.state.lock().expect("gate").1 = true;
        self.signal.notify_all();
    }
    fn hold(&self) {
        let mut state = self.state.lock().expect("gate");
        while state.0 && !state.1 {
            state = self.signal.wait(state).expect("gate");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bee_core::{
        NetworkId, NodeId,
        identity::Identity,
        membership::{Ticket, TicketClaims},
        service::{Kind, Record, RecordClaims},
    };
    use std::{path::PathBuf, time::Duration};

    const NET: NetworkId = [7; 6];
    const OWNER: NodeId = [3; 32];
    const WALL: u64 = 1_000;

    struct Temp(PathBuf);
    impl Temp {
        fn new() -> Self {
            let id = u64::from_be_bytes(bee_core::random().unwrap());
            let path =
                std::env::temp_dir().join(format!("bee-persist-{}-{id:x}", std::process::id()));
            std::fs::create_dir(&path).unwrap();
            Self(path)
        }
        fn state(&self) -> PathBuf {
            self.0.join("service.state")
        }
        fn sequence(&self) -> PathBuf {
            self.0.join("service.sequence")
        }
    }
    impl Drop for Temp {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn open(temp: &Temp, root: &Identity, initialize: bool) -> Result<Persistence> {
        let store = Store::open(&temp.state(), NET, OWNER, vec![root.public()], initialize)?;
        let journal = Journal::open(&temp.sequence(), NET, OWNER)?;
        Persistence::new(store, journal)
    }

    fn row(root: &Identity, subject: &Identity) -> Row {
        let record = Record::signed(
            subject,
            RecordClaims {
                kind: Kind::Policy,
                network: NET,
                issuer_revision: 1,
                sequence: 1,
                issued: WALL,
                not_before: WALL,
                expires: u64::MAX,
            },
            vec![1],
        )
        .unwrap();
        let ticket = Ticket::sign(
            TicketClaims {
                network: NET,
                subject: subject.public(),
                revision: 1,
                not_before: WALL,
                expires: WALL + 3600,
                relay: false,
                data: false,
                revoked: false,
            },
            root,
        )
        .unwrap();
        Row {
            record,
            ticket: Some(ticket),
            expired: false,
            historical: false,
        }
    }

    async fn wait(persistence: &mut Persistence) -> Completion {
        loop {
            if let Some(completion) = persistence.poll().unwrap() {
                return completion;
            }
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    }

    #[tokio::test]
    async fn submit_is_nonblocking_exclusive_and_publishes_only_after_poll() {
        let temp = Temp::new();
        let root = Identity::generate().unwrap();
        let mut persistence = open(&temp, &root, true).unwrap();
        persistence.gate.arm();
        let fact = row(&root, &Identity::generate().unwrap());
        persistence.submit(vec![fact.clone()], false).unwrap();
        // The worker is parked before its commit, yet submit returned: nothing is
        // published, and a second candidate cannot queue behind the first.
        assert!(persistence.busy());
        assert!(matches!(
            persistence.rows(),
            Err(Error::Rpc(RpcFailure::ServiceCommitBusy))
        ));
        assert!(matches!(
            persistence.unavailable(),
            Err(Error::Rpc(RpcFailure::ServiceCommitBusy))
        ));
        assert!(matches!(
            persistence.ensure_healthy(),
            Err(Error::Rpc(RpcFailure::ServiceCommitBusy))
        ));
        assert!(matches!(
            persistence.generation(),
            Err(Error::Rpc(RpcFailure::ServiceCommitBusy))
        ));
        assert!(matches!(
            persistence.submit(vec![fact.clone()], false),
            Err(Error::Rpc(RpcFailure::ServiceCommitBusy))
        ));
        assert!(matches!(
            persistence.reserve(8),
            Err(Error::Rpc(RpcFailure::ServiceCommitBusy))
        ));
        persistence.gate.release();
        assert!(matches!(
            wait(&mut persistence).await,
            Completion::Committed
        ));
        assert!(!persistence.busy());
        assert_eq!(persistence.rows().unwrap(), std::slice::from_ref(&fact));
        assert!(!persistence.unavailable().unwrap());
        assert_eq!(persistence.generation().unwrap(), 2);
        persistence.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn commit_advances_generation_and_unavailable_for_an_empty_candidate() {
        let temp = Temp::new();
        let root = Identity::generate().unwrap();
        let mut persistence = open(&temp, &root, true).unwrap();
        assert_eq!(persistence.generation().unwrap(), 1);
        persistence.submit(Vec::new(), true).unwrap();
        assert!(matches!(
            wait(&mut persistence).await,
            Completion::Committed
        ));
        assert!(persistence.rows().unwrap().is_empty());
        assert!(persistence.unavailable().unwrap());
        assert_eq!(persistence.generation().unwrap(), 2);
        persistence.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn failed_commit_poisons_and_never_exposes_the_previous_rows() {
        let temp = Temp::new();
        let root = Identity::generate().unwrap();
        let fact = row(&root, &Identity::generate().unwrap());
        let mut store = Store::open(&temp.state(), NET, OWNER, vec![root.public()], true).unwrap();
        store.commit(std::slice::from_ref(&fact), false).unwrap();
        // A read-only descriptor makes the next real write fail.
        store.fail_writes_for_test(&temp.state()).unwrap();
        let journal = Journal::open(&temp.sequence(), NET, OWNER).unwrap();
        let mut persistence = Persistence::new(store, journal).unwrap();
        let extra = row(&root, &Identity::generate().unwrap());
        persistence
            .submit(vec![fact.clone(), extra], false)
            .unwrap();
        loop {
            match persistence.poll() {
                Ok(Some(completion)) => {
                    panic!("a failed commit must not complete: {completion:?}")
                }
                Ok(None) => {}
                Err(_) => break,
            }
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        assert!(!persistence.busy());
        assert!(matches!(
            persistence.ensure_healthy(),
            Err(Error::Rpc(RpcFailure::ServiceStatePoisoned))
        ));
        assert!(matches!(
            persistence.rows(),
            Err(Error::Rpc(RpcFailure::ServiceStatePoisoned))
        ));
        assert!(matches!(
            persistence.generation(),
            Err(Error::Rpc(RpcFailure::ServiceStatePoisoned))
        ));
        assert!(matches!(
            persistence.submit(vec![fact.clone()], false),
            Err(Error::Rpc(RpcFailure::ServiceStatePoisoned))
        ));
        // A poisoned worker still closes the files and only then reports the failure.
        assert!(persistence.shutdown().await.is_err());
        // The worker released the lock and the previous generation is intact.
        let reopened = Store::open(&temp.state(), NET, OWNER, vec![root.public()], false).unwrap();
        assert_eq!(reopened.rows().unwrap(), std::slice::from_ref(&fact));
    }

    #[tokio::test]
    async fn shutdown_finishes_the_accepted_request_and_releases_both_files() {
        let temp = Temp::new();
        let root = Identity::generate().unwrap();
        let mut persistence = open(&temp, &root, true).unwrap();
        persistence.gate.arm();
        persistence.reserve(16).unwrap();
        persistence.gate.release();
        persistence.shutdown().await.unwrap();
        assert!(!persistence.busy());
        assert!(persistence.ensure_healthy().is_err());
        drop(persistence);
        // The accepted lease is durable and both file locks are gone.
        let mut journal = Journal::open(&temp.sequence(), NET, OWNER).unwrap();
        assert_eq!(journal.reserve(1).unwrap(), 17..18);
        drop(journal);
        let store = Store::open(&temp.state(), NET, OWNER, vec![root.public()], false).unwrap();
        assert!(store.rows().unwrap().is_empty());
    }
}
