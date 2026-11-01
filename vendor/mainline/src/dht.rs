//! Dht node.

use std::{
    net::{Ipv4Addr, SocketAddrV4, ToSocketAddrs},
    sync::Arc,
    thread,
    time::Duration,
};

#[cfg(test)]
use std::sync::atomic::Ordering;

use flume::{Receiver, Sender};

use crate::{
    common::{
        hash_immutable, most_recent_mutable_item, AnnouncePeerRequestArguments,
        FindNodeRequestArguments, GetPeersRequestArguments, GetValueRequestArguments, Id,
        MutableItem, PutImmutableRequestArguments, PutMutableRequestArguments, PutRequestSpecific,
    },
    rpc::{
        client_limits, config::Config, to_socket_address, ConcurrencyError, GetMutableOutcome,
        GetRequestSpecific, Info, PutError, PutOutcome, PutQueryError,
    },
    DatagramIo, Node, ServerSettings,
};

mod lifecycle;

#[cfg(test)]
mod client_tests;
#[cfg(test)]
mod controlled_io_tests;
#[cfg(test)]
mod put_permit_tests;

pub use lifecycle::ActorCounters;
pub(crate) use lifecycle::{ControlMessage, CounterSet, Shutdown};

/// A fallible request to the [Dht] actor.
///
/// The deprecated, non-`Result` accessors keep their upstream signatures and can therefore only
/// end a request early (an empty stream, an empty closest-node list or a `Cancelled` query error)
/// or panic when the actor is already gone. Backends must use the `try_*` methods below instead.
#[derive(thiserror::Error, Debug, Clone)]
pub enum RequestError {
    /// A bounded queue or the fixed client query budget is full; retry later.
    #[error("dht actor or client query budget is at capacity")]
    Busy,

    /// The actor has shut down, or its joined thread terminated abnormally.
    #[error("dht actor is shut down")]
    Closed,

    /// The request was cancelled before normal completion.
    #[error("dht request was cancelled")]
    Cancelled,

    /// The PUT query itself failed.
    #[error(transparent)]
    Query(#[from] PutError),
}

#[derive(Debug)]
/// Mainline Dht node.
pub struct Dht {
    /// Bounded work queue on client-only nodes, unbounded on default ones.
    work: Sender<ActorMessage>,
    /// Priority control queue: info, bootstrap listing, cancellation and the start probe.
    control: Sender<ControlMessage>,
    /// Fixed, low-cardinality actor counters shared with the actor thread.
    counters: Arc<CounterSet>,
    shutdown: Arc<Shutdown>,
    /// Fixed profile of an explicit client-only node.
    strict: bool,
}

#[derive(Debug, Default, Clone)]
/// A builder for the [Dht] node.
pub struct DhtBuilder(Config);

impl DhtBuilder {
    /// Set this node's server_mode.
    pub fn server_mode(&mut self) -> &mut Self {
        self.0.server_mode = true;

        self
    }

    /// Restrict this node to client mode.
    ///
    /// It keeps querying the network, but never answers unsolicited requests and never
    /// switches to server mode on its own. Takes precedence over [Self::server_mode],
    /// whatever the order they are called in.
    ///
    /// A client-only node also runs the fixed resource profile (bounded queues, query budget and
    /// query deadlines) and therefore needs an explicit bootstrap list: [Self::build] refuses a
    /// node that would otherwise fall back to the default DNS bootstrap nodes. Use
    /// [Self::no_bootstrap] for an isolated node.
    ///
    /// Defaults to false.
    pub fn client_only(&mut self) -> &mut Self {
        self.0.client_only = true;

        self
    }

    /// Set a custom settings for the node to use at server mode.
    ///
    /// Defaults to [ServerSettings::default]
    pub fn server_settings(&mut self, server_settings: ServerSettings) -> &mut Self {
        self.0.server_settings = server_settings;

        self
    }

    /// Set bootstrapping nodes.
    ///
    /// Addresses are resolved on the calling thread, through [ToSocketAddrs]. Resolution can
    /// block on a slow or unreachable resolver, and this crate does no validation of the hosts
    /// it is given, so a caller that needs bounded construction time must pass literals such as
    /// `"1.2.3.4:6881"` that are already resolved.
    ///
    /// A [client-only][Self::client_only] node must set an explicit list: [Self::build] rejects a
    /// node that would otherwise fall back to the default [(DNS backed) bootstrap
    /// nodes][crate::DEFAULT_BOOTSTRAP_NODES]. Use [Self::no_bootstrap] for an isolated node.
    pub fn bootstrap<T: ToSocketAddrs>(&mut self, bootstrap: &[T]) -> &mut Self {
        self.0.bootstrap = Some(to_socket_address(bootstrap));

        self
    }

    /// Add more bootstrap nodes to default bootstrapping nodes.
    ///
    /// Useful when you want to augment the default bootstrapping nodes with
    /// dynamic list of nodes you have seen in previous sessions.
    pub fn extra_bootstrap<T: ToSocketAddrs>(&mut self, extra_bootstrap: &[T]) -> &mut Self {
        let mut bootstrap = self.0.bootstrap.clone().unwrap_or_default();
        for address in to_socket_address(extra_bootstrap) {
            bootstrap.push(address);
        }
        self.0.bootstrap = Some(bootstrap);

        self
    }

    /// Remove the existing bootstrapping nodes, usually to create the first node in a new network.
    pub fn no_bootstrap(&mut self) -> &mut Self {
        self.0.bootstrap = Some(vec![]);

        self
    }

    /// Set an explicit port to listen on.
    pub fn port(&mut self, port: u16) -> &mut Self {
        self.0.port = Some(port);

        self
    }

    /// A known public IPv4 address for this node to generate
    /// a secure node Id from according to [BEP_0042](https://www.bittorrent.org/beps/bep_0042.html)
    ///
    /// Defaults to depending on suggestions from responding nodes.
    pub fn public_ip(&mut self, public_ip: Ipv4Addr) -> &mut Self {
        self.0.public_ip = Some(public_ip);

        self
    }

    /// UDP socket request timeout duration.
    ///
    /// The longer this duration is, the longer queries take until they are deemeed "done".
    /// The shortet this duration is, the more responses from busy nodes we miss out on,
    /// which affects the accuracy of queries trying to find closest nodes to a target.
    ///
    /// Defaults to [crate::DEFAULT_REQUEST_TIMEOUT]
    pub fn request_timeout(&mut self, request_timeout: Duration) -> &mut Self {
        self.0.request_timeout = request_timeout;

        self
    }

    /// Set the address to bind to.
    ///
    /// Defaults to 0.0.0.0 (all interfaces).
    pub fn bind_address(&mut self, bind_address: Ipv4Addr) -> &mut Self {
        self.0.bind_address = Some(bind_address);

        self
    }

    /// Refuse outbound requests to targets the filter rejects.
    ///
    /// The filter runs before a request is sent or registered inflight, so a refused target
    /// receives no packet and is not counted as a queried node. It covers every outbound request
    /// (ping, GET and PUT). Defaults to None, which sends to every target.
    pub fn request_filter(&mut self, filter: fn(SocketAddrV4) -> bool) -> &mut Self {
        self.0.request_filter = Some(filter);

        self
    }

    /// Set a nonblocking fence for every outbound request, including bootstrap and maintenance.
    ///
    /// A false result refuses that attempt before budget or inflight registration. The callback
    /// must not block, panic, perform I/O or re-enter the actor. Responses are not guarded.
    pub fn request_guard(&mut self, guard: Arc<dyn Fn() -> bool + Send + Sync>) -> &mut Self {
        self.0.request_guard = Some(crate::rpc::RequestGuard(guard));
        self
    }

    /// Build a client-only actor using the uniquely owned, already bound datagram transport.
    ///
    /// Requires an explicit bootstrap list and a concrete IPv4 address matching any explicit bind
    /// settings. The provider owns bounded I/O and authorization; this API grants no permissions.
    /// A panic in the initial `local_addr` call propagates on the caller thread before spawning;
    /// the supplied I/O owner is dropped during unwinding.
    pub fn build_with_io(&self, io: Box<dyn DatagramIo>) -> Result<Dht, std::io::Error> {
        Dht::new_inner(self.0.clone(), Some(io))
    }

    /// Create a Dht node.
    pub fn build(&self) -> Result<Dht, std::io::Error> {
        Dht::new(self.0.clone())
    }
}

impl Dht {
    /// Create a new Dht node.
    ///
    /// Could return an error if it failed to bind to the specified
    /// port or other io errors while binding the udp socket.
    ///
    /// A [client-only][DhtBuilder::client_only] config must carry an explicit bootstrap list and
    /// is rejected, before any thread is spawned, when it does not. `Some(vec![])` is a valid
    /// explicit list and builds an isolated node that never resolves the default DNS names.
    pub fn new(config: Config) -> Result<Self, std::io::Error> {
        Self::new_inner(config, None)
    }

    fn new_inner(config: Config, io: Option<Box<dyn DatagramIo>>) -> Result<Self, std::io::Error> {
        if let Some(io) = io.as_ref() {
            crate::rpc::socket::KrpcSocket::validate_io(&config, io.as_ref())?;
        }
        let strict = config.client_only;

        if strict && config.bootstrap.is_none() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "client_only needs an explicit bootstrap list; call no_bootstrap() for an isolated node",
            ));
        }

        let (work, work_receiver) = if strict {
            flume::bounded(client_limits::ACTOR_WORK_QUEUE)
        } else {
            flume::unbounded()
        };

        let (control, control_receiver) = if strict {
            flume::bounded(client_limits::ACTOR_CONTROL_QUEUE)
        } else {
            flume::unbounded()
        };

        let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let finished = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let counters = Arc::new(CounterSet::default());

        let handle = thread::Builder::new()
            .name("Mainline Dht actor thread".to_string())
            .spawn({
                let stop = Arc::clone(&stop);
                let finished = Arc::clone(&finished);
                let counters = Arc::clone(&counters);

                move || {
                    let _completion = lifecycle::Completion {
                        counters: Arc::clone(&counters),
                        finished,
                    };
                    lifecycle::run(
                        config,
                        io,
                        work_receiver,
                        control_receiver,
                        &stop,
                        &counters,
                    );
                }
            })?;

        let dht = Dht {
            work,
            control,
            counters,
            shutdown: Arc::new(Shutdown::new(handle, stop, finished)),
            strict,
        };

        let (sender, receiver) = flume::bounded(1);

        dht.send_control(ControlMessage::Check(sender))
            .map_err(|_| {
                std::io::Error::new(
                    std::io::ErrorKind::BrokenPipe,
                    "dht actor thread unexpectedly shutdown",
                )
            })?;

        receiver.recv().map_err(|_| {
            std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "dht actor thread unexpectedly shutdown",
            )
        })??;

        Ok(dht)
    }

    /// Stop the actor thread and wait up to `timeout` for it to finish.
    ///
    /// Returns `Ok` only after the thread has ended, so its socket is already closed and the port
    /// can be bound again. When the timeout expires the handle is kept, so a later call - or the
    /// final [Drop] - continues reaping the same thread. Nothing is detached and no early success
    /// is reported. An actor panic returns sticky [`RequestError::Closed`] after the real join;
    /// process aborts and a second panic during unwinding cannot be recovered.
    pub fn shutdown_timeout(&self, timeout: Duration) -> Result<(), RequestError> {
        self.shutdown.request_stop();

        if !self.shutdown.wait_finished(timeout) {
            return Err(RequestError::Busy);
        }

        if self.shutdown.join() {
            Ok(())
        } else {
            Err(RequestError::Closed)
        }
    }

    /// Ask the actor thread to stop, without waiting for it.
    ///
    /// Sets the stop flag and wakes nothing else: the actor ends its current round, cancels every
    /// in-flight query (so a blocked caller in this or another thread returns at once) and exits.
    /// No thread is joined here, so this cannot block a reactor; a later [Self::shutdown_timeout]
    /// or the final [Drop] still reaps the same thread.
    pub fn request_shutdown(&self) {
        self.shutdown.request_stop();
    }

    /// Cancel every in-flight GET and PUT query for `target` and end their waiters.
    ///
    /// Uses the priority control channel, so a full work queue cannot defer it. Returns after the
    /// actor dropped the queries, released their socket requests and answered them.
    pub fn cancel(&self, target: Id) -> Result<(), RequestError> {
        let (ack, receiver) = flume::bounded(1);

        self.send_control(ControlMessage::Cancel { target, ack })?;

        receiver.recv().map_err(|_| RequestError::Closed)
    }

    /// A fixed, low-cardinality snapshot of this actor's counters.
    ///
    /// Counters only: no keys, addresses or other high-cardinality labels.
    pub fn counters(&self) -> ActorCounters {
        self.counters.snapshot()
    }

    // === Fallible requests ===

    /// Fallible [Self::info].
    ///
    /// Returns [RequestError::Closed] once the actor is gone, and [RequestError::Busy] when the
    /// priority channel is full, instead of panicking or inventing an [Info].
    pub fn try_info(&self) -> Result<Info, RequestError> {
        let (sender, receiver) = flume::bounded(1);

        self.send_control(ControlMessage::Info(sender))?;

        receiver.recv().map_err(|_| RequestError::Closed)
    }

    /// Fallible [Self::get_peers].
    ///
    /// Returns [RequestError::Busy] when the bounded work queue is full, so a caller is never
    /// blocked by a slow actor. Unlike the legacy stream, the returned [PeersStatus] also reports
    /// a refusal for the query budget or a cancellation, so an empty stream is never ambiguous.
    #[allow(deprecated)]
    pub fn try_get_peers(
        &self,
        info_hash: Id,
    ) -> Result<(GetIterator<Vec<SocketAddrV4>>, PeersStatus), RequestError> {
        let (peers, receiver) = self.result_channel::<Vec<SocketAddrV4>>();
        let (status, status_receiver) = flume::bounded(1);

        self.try_send_work(ActorMessage::Get(
            GetRequestSpecific::GetPeers(GetPeersRequestArguments { info_hash }),
            ResponseSender::PeersWithStatus { peers, status },
        ))?;

        Ok((
            GetIterator(receiver.into_iter()),
            PeersStatus(status_receiver),
        ))
    }

    /// Fallible [Self::announce_peer].
    ///
    /// Returns [RequestError::Busy] for a full work queue or a full client query budget, and
    /// [RequestError::Closed] once the actor is gone, instead of panicking.
    pub fn try_announce_peer(&self, info_hash: Id, port: Option<u16>) -> Result<Id, RequestError> {
        self.try_announce_peer_guarded(info_hash, port, None)
    }

    /// Announce with an optional nonblocking fence, checked at registration and before every
    /// individual PUT send attempt. Callbacks must not block, panic or re-enter this actor.
    /// A false result cancels the query and releases its transactions; `None` is unchanged.
    pub fn try_announce_peer_guarded(
        &self,
        info_hash: Id,
        port: Option<u16>,
        guard: Option<Arc<dyn Fn() -> bool + Send + Sync>>,
    ) -> Result<Id, RequestError> {
        if guard.as_ref().is_some_and(|guard| !guard()) {
            return Err(RequestError::Cancelled);
        }
        let (port, implied_port) = match port {
            Some(port) => (port, None),
            None => (0, Some(true)),
        };

        let (sender, receiver) = flume::bounded(1);
        let guarded = guard.is_some();

        self.try_send_work(ActorMessage::GuardedPut(
            PutRequestSpecific::AnnouncePeer(AnnouncePeerRequestArguments {
                info_hash,
                port,
                implied_port,
            }),
            sender,
            guard.map(crate::rpc::PutGuard),
        ))?;

        match receiver.recv().map_err(|_| RequestError::Closed)? {
            Ok(outcome) => Ok(outcome.target),
            Err(PutError::Query(PutQueryError::Cancelled)) if guarded => {
                Err(RequestError::Cancelled)
            }
            Err(error) => Err(put_error(error)),
        }
    }

    /// Returns a builder to edit settings before creating a Dht node.
    pub fn builder() -> DhtBuilder {
        DhtBuilder::default()
    }

    /// Create a new DHT client with default bootstrap nodes.
    pub fn client() -> Result<Self, std::io::Error> {
        Dht::builder().build()
    }

    /// Create a new DHT node that is running in [Server mode][DhtBuilder::server_mode] as
    /// soon as possible.
    ///
    /// You shouldn't use this option unless you are sure your
    /// DHT node is publicly accessible (not firewalled) _AND_ will be long running,
    /// and/or you are running your own local network for testing.
    ///
    /// If you are not sure, use [Self::client] and it will switch
    /// to server mode when/if these two conditions are met.
    pub fn server() -> Result<Self, std::io::Error> {
        Dht::builder().server_mode().build()
    }

    // === Getters ===

    /// Information and statistics about this [Dht] node.
    ///
    /// Panics when the actor is already gone: this deprecated accessor has no way to report a
    /// failure. Use [Self::try_info] where that matters.
    #[deprecated(note = "use the async API via Dht::as_async() instead")]
    pub fn info(&self) -> Info {
        let (tx, rx) = flume::bounded::<Info>(1);
        self.send_control(ControlMessage::Info(tx))
            .expect("actor thread unexpectedly shutdown");

        rx.recv().expect("actor thread unexpectedly shutdown")
    }

    /// Turn this node's routing table to a list of bootstrapping nodes.   
    ///
    /// Panics when the actor is already gone, like [Self::info].
    #[deprecated(note = "use the async API via Dht::as_async() instead")]
    pub fn to_bootstrap(&self) -> Vec<String> {
        let (tx, rx) = flume::bounded::<Vec<String>>(1);
        self.send_control(ControlMessage::ToBootstrap(tx))
            .expect("actor thread unexpectedly shutdown");

        rx.recv().expect("actor thread unexpectedly shutdown")
    }

    // === Public Methods ===

    /// Block until the bootstrapping query is done.
    ///
    /// Returns true if the bootstrapping was successful.
    #[allow(deprecated)]
    #[deprecated(note = "use the async API via Dht::as_async() instead")]
    pub fn bootstrapped(&self) -> bool {
        let info = self.info();
        let nodes = self.find_node(*info.id());

        !nodes.is_empty()
    }

    // === Find nodes ===

    /// Returns the closest 20 [secure](Node::is_secure) nodes to a target [Id].
    ///
    /// Mostly useful to crawl the DHT.
    ///
    /// The returned nodes are claims by other nodes, they may be lies, or may have churned
    /// since they were last seen, but haven't been pinged yet.
    ///
    /// You might need to ping them to confirm they exist, and responsive, or if you want to
    /// learn more about them like the client they are using, or if they support a given BEP.
    ///
    /// If you are trying to find the closest nodes to a target with intent to [Self::put],
    /// a request directly to these nodes (using `extra_nodes` parameter), then you should
    /// use [Self::get_closest_nodes] instead.
    #[deprecated(note = "use the async API via Dht::as_async() instead")]
    pub fn find_node(&self, target: Id) -> Box<[Node]> {
        let (tx, rx) = flume::bounded::<Box<[Node]>>(1);
        self.send(ActorMessage::Get(
            GetRequestSpecific::FindNode(FindNodeRequestArguments { target }),
            ResponseSender::ClosestNodes(tx),
        ));

        rx.recv()
            .expect("Query was dropped before sending a response, please open an issue.")
    }

    // === Peers ===

    /// Get peers for a given infohash.
    ///
    /// Note: each node of the network will only return a _random_ subset (usually 20)
    /// of the total peers it has for a given infohash, so if you are getting responses
    /// from 20 nodes, you can expect up to 400 peers in total, but if there are more
    /// announced peers on that infohash, you are likely to miss some, the logic here
    /// for Bittorrent is that any peer will introduce you to more peers through "peer exchange"
    /// so if you are implementing something different from Bittorrent, you might want
    /// to implement your own logic for gossipping more peers after you discover the first ones.
    #[allow(deprecated)]
    #[deprecated(note = "use the async API via Dht::as_async() instead")]
    pub fn get_peers(&self, info_hash: Id) -> GetIterator<Vec<SocketAddrV4>> {
        let (tx, rx) = self.result_channel::<Vec<SocketAddrV4>>();
        self.send(ActorMessage::Get(
            GetRequestSpecific::GetPeers(GetPeersRequestArguments { info_hash }),
            ResponseSender::Peers(tx),
        ));

        GetIterator(rx.into_iter())
    }

    /// Announce a peer for a given infohash.
    ///
    /// The peer will be announced on this process IP.
    /// If explicit port is passed, it will be used, otherwise the port will be implicitly
    /// assumed by remote nodes to be the same ase port they received the request from.
    #[allow(deprecated)]
    #[deprecated(note = "use the async API via Dht::as_async() instead")]
    pub fn announce_peer(&self, info_hash: Id, port: Option<u16>) -> Result<Id, PutQueryError> {
        let (port, implied_port) = match port {
            Some(port) => (port, None),
            None => (0, Some(true)),
        };

        self.put(
            PutRequestSpecific::AnnouncePeer(AnnouncePeerRequestArguments {
                info_hash,
                port,
                implied_port,
            }),
            None,
        )
        .map_err(|error| match error {
            PutError::Query(error) => error,
            PutError::Concurrency(_) => {
                unreachable!("should not receive a concurrency error from announce peer query")
            }
        })
    }

    // === Immutable data ===

    /// Get an Immutable data by its sha1 hash.
    #[deprecated(note = "use the async API via Dht::as_async() instead")]
    pub fn get_immutable(&self, target: Id) -> Option<Box<[u8]>> {
        let (tx, rx) = self.result_channel::<Box<[u8]>>();
        self.send(ActorMessage::Get(
            GetRequestSpecific::GetValue(GetValueRequestArguments {
                target,
                seq: None,
                salt: None,
            }),
            ResponseSender::Immutable(tx),
        ));

        rx.recv().map(Some).unwrap_or(None)
    }

    /// Put an immutable data to the DHT.
    #[allow(deprecated)]
    #[deprecated(note = "use the async API via Dht::as_async() instead")]
    pub fn put_immutable(&self, value: &[u8]) -> Result<Id, PutQueryError> {
        let target: Id = hash_immutable(value).into();

        self.put(
            PutRequestSpecific::PutImmutable(PutImmutableRequestArguments {
                target,
                v: value.into(),
            }),
            None,
        )
        .map_err(|error| match error {
            PutError::Query(error) => error,
            PutError::Concurrency(_) => {
                unreachable!("should not receive a concurrency error from put immutable query")
            }
        })
    }

    // === Mutable data ===

    /// Get a mutable data by its `public_key` and optional `salt`.
    ///
    /// You can ask for items `more_recent_than` than a certain `seq`,
    /// usually one that you already have seen before, similar to `If-Modified-Since` header in HTTP.
    ///
    /// # Order
    ///
    /// The order of [MutableItem]s returned by this iterator is not guaranteed to
    /// reflect their `seq` value. You should not assume that the later items are
    /// more recent than earlier ones.
    ///
    /// Consider using [Self::get_mutable_most_recent] if that is what you need.
    #[allow(deprecated)]
    #[deprecated(note = "use the async API via Dht::as_async() instead")]
    pub fn get_mutable(
        &self,
        public_key: &[u8; 32],
        salt: Option<&[u8]>,
        more_recent_than: Option<i64>,
    ) -> GetIterator<MutableItem> {
        let salt = salt.map(|s| s.into());
        let target = MutableItem::target_from_key(public_key, salt.as_deref());
        let (tx, rx) = self.result_channel::<MutableItem>();
        self.send(ActorMessage::Get(
            GetRequestSpecific::GetValue(GetValueRequestArguments {
                target,
                seq: more_recent_than,
                salt,
            }),
            ResponseSender::Mutable(tx),
        ));

        GetIterator(rx.into_iter())
    }

    /// Get the most recent [MutableItem] from the network.
    #[allow(deprecated)]
    #[deprecated(note = "use the async API via Dht::as_async() instead")]
    pub fn get_mutable_most_recent(
        &self,
        public_key: &[u8; 32],
        salt: Option<&[u8]>,
    ) -> Option<MutableItem> {
        self.get_mutable(public_key, salt, None)
            .fold(None::<MutableItem>, most_recent_mutable_item)
    }

    /// Put a mutable data to the DHT.
    ///
    /// # Lost Update Problem
    ///
    /// As mainline DHT is a distributed system, it is vulnerable to [Write–write conflict](https://en.wikipedia.org/wiki/Write-write_conflict).
    ///
    /// ## Read first
    ///
    /// To mitigate the risk of lost updates, you should call the [Self::get_mutable_most_recent] method
    /// then start authoring the new [MutableItem] based on the most recent as in the following example:
    ///
    ///```rust
    /// use mainline::{Dht, MutableItem, SigningKey, Testnet};
    /// use std::net::Ipv4Addr;
    ///
    /// let testnet = Testnet::builder(3).build().unwrap();
    /// let dht = Dht::builder()
    ///     .bootstrap(&testnet.bootstrap)
    ///     .bind_address(Ipv4Addr::LOCALHOST)
    ///     .build()
    ///     .unwrap();
    ///
    /// let signing_key = SigningKey::from_bytes(&[0; 32]);
    /// let key = signing_key.verifying_key().to_bytes();
    /// let salt = Some(b"salt".as_ref());
    ///
    /// let (item, cas) = if let Some(most_recent) = dht .get_mutable_most_recent(&key, salt) {
    ///     // 1. Optionally Create a new value to take the most recent's value in consideration.
    ///     let mut new_value = most_recent.value().to_vec();
    ///     new_value.extend_from_slice(b" more data");
    ///
    ///     // 2. Increment the sequence number to be higher than the most recent's.
    ///     let most_recent_seq = most_recent.seq();
    ///     let new_seq = most_recent_seq + 1;
    ///
    ///     (
    ///         MutableItem::new(signing_key, &new_value, new_seq, salt),
    ///         // 3. Use the most recent [MutableItem::seq] as a `CAS`.
    ///         Some(most_recent_seq)
    ///     )
    /// } else {
    ///     (MutableItem::new(signing_key, b"first value", 1, salt), None)
    /// };
    ///
    /// dht.put_mutable(item, cas).unwrap();
    /// ```
    ///
    /// ## Errors
    ///
    /// In addition to the [PutQueryError] common with all PUT queries, PUT mutable item
    /// query has other [Concurrency errors][ConcurrencyError], that try to detect write conflict
    /// risks or obvious conflicts.
    ///
    /// If you are lucky to get one of these errors (which is not guaranteed), then you should
    /// read the most recent item again, and repeat the steps in the previous example.
    #[allow(deprecated)]
    #[deprecated(note = "use the async API via Dht::as_async() instead")]
    pub fn put_mutable(&self, item: MutableItem, cas: Option<i64>) -> Result<Id, PutMutableError> {
        let request = PutRequestSpecific::PutMutable(PutMutableRequestArguments::from(item, cas));

        self.put(request, None).map_err(|error| match error {
            PutError::Query(err) => PutMutableError::Query(err),
            PutError::Concurrency(err) => PutMutableError::Concurrency(err),
        })
    }

    // === Raw ===

    /// Get closet nodes to a specific target, that support [BEP_0044](https://www.bittorrent.org/beps/bep_0044.html).
    ///
    /// Useful to [Self::put] a request to nodes further from the 20 closest nodes to the
    /// [PutRequestSpecific::target]. Which itself is useful to circumvent [extreme vertical sybil attacks](https://github.com/pubky/mainline/blob/main/docs/censorship-resistance.md#extreme-vertical-sybil-attacks).
    #[deprecated(note = "use the async API via Dht::as_async() instead")]
    pub fn get_closest_nodes(&self, target: Id) -> Box<[Node]> {
        let (tx, rx) = flume::unbounded::<Box<[Node]>>();
        self.send(ActorMessage::Get(
            GetRequestSpecific::GetValue(GetValueRequestArguments {
                target,
                salt: None,
                seq: None,
            }),
            ResponseSender::ClosestNodes(tx),
        ));

        rx.recv()
            .expect("Query was dropped before sending a response, please open an issue.")
    }

    /// Send a PUT request to the closest nodes, and optionally some extra nodes.
    ///
    /// This is useful to put data to regions of the DHT other than the closest nodes
    /// to this request's [target][PutRequestSpecific::target].
    ///
    /// You can find nodes close to other regions of the network by calling
    /// [Self::get_closest_nodes] with the target that you want to find the closest nodes to.
    ///
    /// Note: extra nodes need to have [Node::valid_token].
    #[deprecated(note = "use the async API via Dht::as_async() instead")]
    pub fn put(
        &self,
        request: PutRequestSpecific,
        extra_nodes: Option<Box<[Node]>>,
    ) -> Result<Id, PutError> {
        self.put_inner(request, extra_nodes)
            .recv()
            .expect("Query was dropped before sending a response, please open an issue.")
            .map(|outcome| outcome.target)
    }

    // === Private Methods ===

    pub(crate) fn put_inner(
        &self,
        request: PutRequestSpecific,
        extra_nodes: Option<Box<[Node]>>,
    ) -> flume::Receiver<Result<PutOutcome, PutError>> {
        // Bound what enters the actor before it is queued.
        let extra_nodes = match (self.strict, extra_nodes) {
            (true, Some(nodes)) => Some(
                nodes
                    .into_vec()
                    .into_iter()
                    .take(client_limits::MAX_PUT_NODES)
                    .collect::<Vec<_>>()
                    .into_boxed_slice(),
            ),
            (_, nodes) => nodes,
        };

        let (tx, rx) = flume::bounded::<Result<PutOutcome, PutError>>(1);
        self.send(ActorMessage::Put(request, tx, extra_nodes));

        rx
    }

    /// Queue a work message.
    ///
    /// Never blocks the caller and never panics: a full queue or a closed actor ends the request
    /// with an honest negative result (an empty result set, or a cancelled PUT query).
    pub(crate) fn send(&self, message: ActorMessage) {
        match self.work.try_send(message) {
            Ok(()) => {}
            Err(flume::TrySendError::Full(message)) => lifecycle::reject(message, true),
            Err(flume::TrySendError::Disconnected(message)) => lifecycle::reject(message, false),
        }
    }

    /// Queue a work message, reporting the refusal to the caller.
    pub(crate) fn try_send_work(&self, message: ActorMessage) -> Result<(), RequestError> {
        // Work accepted after the stop would never be handled: its caller would block on a response
        // channel the actor no longer owns, so it is refused instead of queued.
        if self.shutdown.is_stopping() {
            drop(message);
            return Err(RequestError::Closed);
        }
        match self.work.try_send(message) {
            Ok(()) => Ok(()),
            Err(flume::TrySendError::Full(_)) => Err(RequestError::Busy),
            Err(flume::TrySendError::Disconnected(_)) => Err(RequestError::Closed),
        }
    }

    /// Queue a priority control message.
    pub(crate) fn send_control(&self, message: ControlMessage) -> Result<(), RequestError> {
        match self.control.try_send(message) {
            Ok(()) => Ok(()),
            Err(flume::TrySendError::Full(_)) => Err(RequestError::Busy),
            Err(flume::TrySendError::Disconnected(_)) => Err(RequestError::Closed),
        }
    }

    /// Result channel for one query.
    ///
    /// Bounded on a client-only node, so a slow or dropped consumer cannot grow the actor's
    /// buffers; unbounded (upstream behaviour) everywhere else.
    pub(crate) fn result_channel<T>(&self) -> (Sender<T>, Receiver<T>) {
        if self.strict {
            flume::bounded(client_limits::RESULT_STREAM)
        } else {
            flume::unbounded()
        }
    }

    /// Seed the routing table from a fixed peer list, bounded before it is queued.
    pub(crate) fn seed_routing(&self, nodes: Vec<Node>) -> flume::Receiver<()> {
        let nodes = if self.strict {
            nodes
                .into_iter()
                .take(client_limits::MAX_SEED_NODES)
                .collect()
        } else {
            nodes
        };

        let (sender, receiver) = flume::bounded(1);
        self.send(ActorMessage::SeedRouting(nodes, sender));

        receiver
    }

    /// Test hook: the id of the thread running this actor.
    #[cfg(test)]
    pub(crate) fn actor_thread_id(&self) -> std::thread::ThreadId {
        self.shutdown.thread_id()
    }
}

impl Clone for Dht {
    fn clone(&self) -> Self {
        self.shutdown.add_owner();

        Self {
            work: self.work.clone(),
            control: self.control.clone(),
            counters: Arc::clone(&self.counters),
            shutdown: Arc::clone(&self.shutdown),
            strict: self.strict,
        }
    }
}

impl Drop for Dht {
    fn drop(&mut self) {
        // Only the last clone owns the thread; the owner counter makes that race free.
        if !self.shutdown.release_owner() {
            return;
        }

        self.shutdown.stop_and_join();
    }
}

/// Map a PUT failure onto the fallible request error.
fn put_error(error: PutError) -> RequestError {
    match error {
        PutError::Query(PutQueryError::Busy) => RequestError::Busy,
        error => RequestError::Query(error),
    }
}

#[deprecated(note = "use the async stream returned by AsyncDht instead")]
pub struct GetIterator<T>(flume::IntoIter<T>);

#[allow(deprecated)]
impl<T> Iterator for GetIterator<T> {
    type Item = T;

    fn next(&mut self) -> Option<Self::Item> {
        self.0.next()
    }
}

#[derive(Debug)]
pub(crate) enum ActorMessage {
    Put(
        PutRequestSpecific,
        Sender<Result<PutOutcome, PutError>>,
        Option<Box<[Node]>>,
    ),
    GuardedPut(
        PutRequestSpecific,
        Sender<Result<PutOutcome, PutError>>,
        Option<crate::rpc::PutGuard>,
    ),
    Get(GetRequestSpecific, ResponseSender),
    SeedRouting(Vec<Node>, Sender<()>),
}

#[derive(Debug, Clone)]
pub enum ResponseSender {
    ClosestNodes(Sender<Box<[Node]>>),
    Peers(Sender<Vec<SocketAddrV4>>),
    /// Peers plus the terminal status of the query, used by the fallible API only.
    PeersWithStatus {
        peers: Sender<Vec<SocketAddrV4>>,
        status: Sender<Result<(), RequestError>>,
    },
    Mutable(Sender<MutableItem>),
    #[cfg_attr(
        not(feature = "async"),
        allow(
            dead_code,
            reason = "Only the async API constructs detailed response channels"
        )
    )]
    MutableDetailed {
        values: Sender<MutableItem>,
        outcome: Sender<GetMutableOutcome>,
    },
    Immutable(Sender<Box<[u8]>>),
}

impl ResponseSender {
    /// Whether every receiver of this response was dropped.
    pub(crate) fn is_disconnected(&self) -> bool {
        match self {
            ResponseSender::ClosestNodes(sender) => sender.is_disconnected(),
            ResponseSender::Peers(sender) => sender.is_disconnected(),
            ResponseSender::PeersWithStatus { peers, status } => {
                peers.is_disconnected() && status.is_disconnected()
            }
            ResponseSender::Mutable(sender) => sender.is_disconnected(),
            ResponseSender::MutableDetailed { values, outcome } => {
                values.is_disconnected() && outcome.is_disconnected()
            }
            ResponseSender::Immutable(sender) => sender.is_disconnected(),
        }
    }
}

/// Terminal status of one [Dht::try_get_peers] query.
///
/// Tells a normal end (the query finished on its own, possibly without peers) apart from a refusal
/// or a cancellation, which the legacy stream API cannot express.
#[derive(Debug)]
pub struct PeersStatus(pub(crate) flume::Receiver<Result<(), RequestError>>);

impl PeersStatus {
    /// Block until the query ends and report how it ended.
    ///
    /// `Ok(())` means the query ran to completion, which may well have produced no peers;
    /// [RequestError::Busy] that the actor refused it for its fixed query budget, and
    /// [RequestError::Cancelled] that it was cancelled explicitly, by a dropped receiver or by
    /// shutdown. [RequestError::Closed] means the actor was gone before it answered.
    ///
    /// A query that reaches its 15s deadline ends like a normal one, so an expired deadline is
    /// not distinguished from a complete traversal here.
    pub fn recv(self) -> Result<(), RequestError> {
        self.0.recv().map_err(|_| RequestError::Closed)?
    }

    /// Async variant of [Self::recv].
    #[cfg(feature = "async")]
    pub async fn recv_async(self) -> Result<(), RequestError> {
        self.0
            .recv_async()
            .await
            .map_err(|_| RequestError::Closed)?
    }
}

/// Builder for creating a [Testnet] with custom configuration.
///
/// # Defaults
///
/// - `bind_address`: `127.0.0.1` (localhost)
/// - `seeded`: `true` - nodes start with fully populated routing tables
///
/// # Example
///
/// ```ignore
/// use std::net::Ipv4Addr;
/// use mainline::Testnet;
///
/// // Use localhost (default)
/// let testnet = Testnet::builder(3).build().unwrap();
///
/// // Use all interfaces (0.0.0.0)
/// let testnet = Testnet::builder(3)
///     .bind_address(Ipv4Addr::UNSPECIFIED)
///     .build()
///     .unwrap();
/// ```
#[derive(Debug, Clone)]
pub struct TestnetBuilder {
    count: usize,
    bind_address: Ipv4Addr,
    seeded: bool,
}

impl TestnetBuilder {
    /// Create a new builder with the specified number of nodes.
    ///
    /// # Defaults
    ///
    /// - `bind_address`: `127.0.0.1` (localhost)
    /// - `seeded`: `true`
    pub fn new(count: usize) -> Self {
        Self {
            count,
            bind_address: Ipv4Addr::LOCALHOST,
            seeded: true,
        }
    }

    /// Set the address to bind all nodes to.
    ///
    /// Defaults to `127.0.0.1` (localhost).
    /// Use `Ipv4Addr::UNSPECIFIED` (`0.0.0.0`) to bind to all interfaces.
    pub fn bind_address(&mut self, bind_address: Ipv4Addr) -> &mut Self {
        self.bind_address = bind_address;
        self
    }

    /// Whether to pre-seed routing tables with all nodes.
    ///
    /// Defaults to `true`.
    ///
    /// When `true`, all nodes start with fully populated routing tables.
    /// When `false`, nodes bootstrap from each other which is faster at startup
    /// but may not have immediate full connectivity.
    pub fn seeded(&mut self, seeded: bool) -> &mut Self {
        self.seeded = seeded;
        self
    }

    /// Build the testnet.
    ///
    /// Nodes will be bound to the configured `bind_address` (default: `127.0.0.1`).
    ///
    /// This will block until all nodes are created (and seeded if `seeded` is true).
    pub fn build(&self) -> Result<Testnet, std::io::Error> {
        if self.seeded {
            Testnet::build_seeded(self.count, self.bind_address)
        } else {
            Testnet::build_unseeded(self.count, self.bind_address)
        }
    }
}

/// Create a testnet of Dht nodes to run tests against instead of the real mainline network.
///
/// # Bind Address
///
/// The convenience methods ([`Self::new`], [`Self::new_unseeded`], etc.) bind to `0.0.0.0`
/// for backwards compatibility. Use [`Self::builder`] to bind to a different address.
// TODO(breaking): In the next major version, change the default bind address from
// `0.0.0.0` to `127.0.0.1` for better cross-platform compatibility (especially macOS).
#[derive(Debug)]
pub struct Testnet {
    /// bootstrapping nodes for this testnet.
    pub bootstrap: Vec<String>,
    /// all nodes in this testnet
    pub nodes: Vec<Dht>,
}

// TODO(breaking): In the next major version, change `new()` and related methods to bind
// to `127.0.0.1` instead of `0.0.0.0` for better macOS compatibility. The builder already
// defaults to `127.0.0.1`.

impl Testnet {
    /// Returns a builder to configure and create a [Testnet].
    ///
    /// The builder defaults to binding to `127.0.0.1` (localhost).
    ///
    /// # Example
    ///
    /// ```ignore
    /// let testnet = Testnet::builder(3).build().unwrap();
    /// ```
    pub fn builder(count: usize) -> TestnetBuilder {
        TestnetBuilder::new(count)
    }

    /// Create a new testnet with a certain size.
    ///
    /// Note: this network will be shutdown as soon as this struct
    /// gets dropped, if you want the network to be `'static`, then
    /// you should call [Self::leak].
    ///
    /// This will block until all nodes are seeded with local peers.
    /// If you are using an async runtime, consider using [Self::new_async].
    ///
    /// # Bind Address
    ///
    /// Nodes are bound to `0.0.0.0` (all interfaces). Use [`Self::builder`] to bind to
    /// a different address.
    pub fn new(count: usize) -> Result<Testnet, std::io::Error> {
        Testnet::build_seeded(count, Ipv4Addr::UNSPECIFIED)
    }

    /// Create a new testnet without pre-seeding routing tables.
    ///
    /// This is faster at startup, but nodes will not start with fully populated routing tables.
    /// Use this when your tests do not require immediate full connectivity.
    ///
    /// # Bind Address
    ///
    /// Nodes are bound to `0.0.0.0` (all interfaces). Use [`Self::builder`] with `.seeded(false)`
    /// to bind to a different address.
    pub fn new_unseeded(count: usize) -> Result<Testnet, std::io::Error> {
        Testnet::build_unseeded(count, Ipv4Addr::UNSPECIFIED)
    }

    #[cfg(feature = "async")]
    /// Similar to [Self::new], but available for async contexts.
    ///
    /// # Bind Address
    ///
    /// Nodes are bound to `0.0.0.0` (all interfaces). Use [`Self::builder`] to bind to
    /// a different address.
    pub async fn new_async(count: usize) -> Result<Testnet, std::io::Error> {
        Testnet::build_seeded(count, Ipv4Addr::UNSPECIFIED)
    }

    #[cfg(feature = "async")]
    /// Similar to [Self::new_unseeded], but available for async contexts.
    ///
    /// # Bind Address
    ///
    /// Nodes are bound to `0.0.0.0` (all interfaces). Use [`Self::builder`] with `.seeded(false)`
    /// to bind to a different address.
    pub async fn new_unseeded_async(count: usize) -> Result<Testnet, std::io::Error> {
        Testnet::build_unseeded(count, Ipv4Addr::UNSPECIFIED)
    }

    #[allow(deprecated)]
    fn build_seeded(count: usize, bind_address: Ipv4Addr) -> Result<Testnet, std::io::Error> {
        let mut nodes = Vec::with_capacity(count);

        for _ in 0..count {
            let node = Dht::builder()
                .server_mode()
                .no_bootstrap()
                .bind_address(bind_address)
                .build()?;
            nodes.push(node);
        }

        let infos: Vec<_> = nodes.iter().map(|node| node.info()).collect();
        let bootstrap = infos
            .iter()
            .map(|info| info.local_addr().to_string())
            .collect::<Vec<_>>();
        let seeded_nodes: Vec<_> = infos
            .iter()
            .map(|info| Node::new(*info.id(), info.local_addr()))
            .collect();

        for (node, info) in nodes.iter().zip(infos.iter()) {
            let peers = seeded_nodes
                .iter()
                .filter(|peer| peer.id() != info.id())
                .cloned()
                .collect::<Vec<_>>();
            let _ = node.seed_routing(peers).recv();
        }

        Ok(Self { bootstrap, nodes })
    }

    #[allow(deprecated)]
    fn build_unseeded(count: usize, bind_address: Ipv4Addr) -> Result<Testnet, std::io::Error> {
        let mut nodes = Vec::with_capacity(count);
        let mut bootstrap = Vec::new();

        for i in 0..count {
            if i == 0 {
                let node = Dht::builder()
                    .server_mode()
                    .no_bootstrap()
                    .bind_address(bind_address)
                    .build()?;

                let info = node.info();

                bootstrap.push(info.local_addr().to_string());

                nodes.push(node);
            } else {
                let node = Dht::builder()
                    .server_mode()
                    .bootstrap(&bootstrap)
                    .bind_address(bind_address)
                    .build()?;
                nodes.push(node);
            }
        }

        Ok(Self { bootstrap, nodes })
    }

    /// By default as soon as this testnet gets dropped,
    /// all the nodes get dropped and the entire network is shutdown.
    ///
    /// This method uses [Box::leak] to keep nodes running, which is
    /// useful if you need to keep running the testnet in the process
    /// even if this struct gets dropped.
    pub fn leak(&self) {
        for node in self.nodes.clone() {
            Box::leak(Box::new(node));
        }
    }
}

#[derive(thiserror::Error, Debug)]
/// Put MutableItem errors.
pub enum PutMutableError {
    #[error(transparent)]
    /// Common PutQuery errors
    Query(#[from] PutQueryError),

    #[error(transparent)]
    /// PutQuery for [crate::MutableItem] errors
    Concurrency(#[from] ConcurrencyError),
}

#[cfg(test)]
mod test {
    #![allow(deprecated)]

    use std::net::Ipv4Addr;
    use std::str::FromStr;

    use ed25519_dalek::SigningKey;

    use crate::rpc::ConcurrencyError;

    use super::*;

    #[test]
    fn bind_twice() {
        let a = Dht::client().unwrap();
        let result = Dht::builder()
            .port(a.info().local_addr().port())
            .server_mode()
            .build();

        assert!(result.is_err());
    }

    #[test]
    fn announce_get_peer() {
        let testnet = Testnet::builder(10).build().unwrap();

        let a = Dht::builder()
            .bootstrap(&testnet.bootstrap)
            .bind_address(Ipv4Addr::LOCALHOST)
            .build()
            .unwrap();
        let b = Dht::builder()
            .bootstrap(&testnet.bootstrap)
            .bind_address(Ipv4Addr::LOCALHOST)
            .build()
            .unwrap();

        let info_hash = Id::random();

        a.announce_peer(info_hash, Some(45555))
            .expect("failed to announce");

        let peers = b.get_peers(info_hash).next().expect("No peers");

        assert_eq!(peers.first().unwrap().port(), 45555);
    }

    #[test]
    fn put_get_immutable() {
        let testnet = Testnet::builder(10).build().unwrap();

        let a = Dht::builder()
            .bootstrap(&testnet.bootstrap)
            .bind_address(Ipv4Addr::LOCALHOST)
            .build()
            .unwrap();
        let b = Dht::builder()
            .bootstrap(&testnet.bootstrap)
            .bind_address(Ipv4Addr::LOCALHOST)
            .build()
            .unwrap();

        let value = b"Hello World!";
        let expected_target = Id::from_str("e5f96f6f38320f0f33959cb4d3d656452117aadb").unwrap();

        let target = a.put_immutable(value).unwrap();
        assert_eq!(target, expected_target);

        let response = b.get_immutable(target).unwrap();

        assert_eq!(response, value.to_vec().into_boxed_slice());
    }

    #[test]
    fn find_node_no_values() {
        let client = Dht::builder().no_bootstrap().build().unwrap();

        client.find_node(Id::random());
    }

    #[test]
    fn put_get_immutable_no_values() {
        let client = Dht::builder().no_bootstrap().build().unwrap();

        assert_eq!(client.get_immutable(Id::random()), None);
    }

    #[test]
    fn put_get_mutable() {
        let testnet = Testnet::builder(10).build().unwrap();

        let a = Dht::builder()
            .bootstrap(&testnet.bootstrap)
            .bind_address(Ipv4Addr::LOCALHOST)
            .build()
            .unwrap();
        let b = Dht::builder()
            .bootstrap(&testnet.bootstrap)
            .bind_address(Ipv4Addr::LOCALHOST)
            .build()
            .unwrap();

        let signer = SigningKey::from_bytes(&[
            56, 171, 62, 85, 105, 58, 155, 209, 189, 8, 59, 109, 137, 84, 84, 201, 221, 115, 7,
            228, 127, 70, 4, 204, 182, 64, 77, 98, 92, 215, 27, 103,
        ]);

        let seq = 1000;
        let value = b"Hello World!";

        let item = MutableItem::new(signer.clone(), value, seq, None);

        a.put_mutable(item.clone(), None).unwrap();

        let response = b
            .get_mutable(signer.verifying_key().as_bytes(), None, None)
            .next()
            .expect("No mutable values");

        assert_eq!(&response, &item);
    }

    #[test]
    fn put_get_mutable_no_more_recent_value() {
        let testnet = Testnet::builder(10).build().unwrap();

        let a = Dht::builder()
            .bootstrap(&testnet.bootstrap)
            .bind_address(Ipv4Addr::LOCALHOST)
            .build()
            .unwrap();
        let b = Dht::builder()
            .bootstrap(&testnet.bootstrap)
            .bind_address(Ipv4Addr::LOCALHOST)
            .build()
            .unwrap();

        let signer = SigningKey::from_bytes(&[
            56, 171, 62, 85, 105, 58, 155, 209, 189, 8, 59, 109, 137, 84, 84, 201, 221, 115, 7,
            228, 127, 70, 4, 204, 182, 64, 77, 98, 92, 215, 27, 103,
        ]);

        let seq = 1000;
        let value = b"Hello World!";

        let item = MutableItem::new(signer.clone(), value, seq, None);

        a.put_mutable(item.clone(), None).unwrap();

        let response = b
            .get_mutable(signer.verifying_key().as_bytes(), None, Some(seq))
            .next();

        assert!(&response.is_none());
    }

    #[test]
    fn get_mutable_most_recent_prefers_highest_seq() {
        let testnet = Testnet::builder(10).build().unwrap();

        let client = Dht::builder()
            .bootstrap(&testnet.bootstrap)
            .bind_address(Ipv4Addr::LOCALHOST)
            .build()
            .unwrap();

        let signer = SigningKey::from_bytes(&[
            56, 171, 62, 85, 105, 58, 155, 209, 189, 8, 59, 109, 137, 84, 84, 201, 221, 115, 7,
            228, 127, 70, 4, 204, 182, 64, 77, 98, 92, 215, 27, 103,
        ]);

        let newer = MutableItem::new(signer.clone(), b"newer", 1001, None);
        client.put_mutable(newer.clone(), None).unwrap();

        let older = MutableItem::new(signer, b"older", 1000, None);
        let (sender, _) = flume::bounded::<Result<PutOutcome, PutError>>(1);
        let request = PutRequestSpecific::PutMutable(PutMutableRequestArguments::from(older, None));
        client.send(ActorMessage::Put(request, sender, None));

        let most_recent = client
            .get_mutable_most_recent(newer.key(), None)
            .expect("No mutable values");

        assert_eq!(most_recent.seq(), newer.seq());
        assert_eq!(most_recent.value(), newer.value());
    }

    #[test]
    fn repeated_put_query() {
        let testnet = Testnet::builder(10).build().unwrap();

        let a = Dht::builder()
            .bootstrap(&testnet.bootstrap)
            .bind_address(Ipv4Addr::LOCALHOST)
            .build()
            .unwrap();

        let id = a.put_immutable(&[1, 2, 3]).unwrap();

        assert_eq!(a.put_immutable(&[1, 2, 3]).unwrap(), id);
    }

    #[test]
    fn concurrent_get_mutable() {
        let testnet = Testnet::builder(10).build().unwrap();

        let a = Dht::builder()
            .bootstrap(&testnet.bootstrap)
            .bind_address(Ipv4Addr::LOCALHOST)
            .build()
            .unwrap();
        let b = Dht::builder()
            .bootstrap(&testnet.bootstrap)
            .bind_address(Ipv4Addr::LOCALHOST)
            .build()
            .unwrap();

        let signer = SigningKey::from_bytes(&[
            56, 171, 62, 85, 105, 58, 155, 209, 189, 8, 59, 109, 137, 84, 84, 201, 221, 115, 7,
            228, 127, 70, 4, 204, 182, 64, 77, 98, 92, 215, 27, 103,
        ]);

        let key = signer.verifying_key().to_bytes();
        let seq = 1000;
        let value = b"Hello World!";

        let item = MutableItem::new(signer.clone(), value, seq, None);

        a.put_mutable(item.clone(), None).unwrap();

        let _response_first = b
            .get_mutable(&key, None, None)
            .next()
            .expect("No mutable values");

        let response_second = b
            .get_mutable(&key, None, None)
            .next()
            .expect("No mutable values");

        assert_eq!(&response_second, &item);
    }

    #[test]
    fn concurrent_put_mutable_same() {
        let testnet = Testnet::builder(10).build().unwrap();

        let client = Dht::builder()
            .bootstrap(&testnet.bootstrap)
            .bind_address(Ipv4Addr::LOCALHOST)
            .build()
            .unwrap();

        let signer = SigningKey::from_bytes(&[
            56, 171, 62, 85, 105, 58, 155, 209, 189, 8, 59, 109, 137, 84, 84, 201, 221, 115, 7,
            228, 127, 70, 4, 204, 182, 64, 77, 98, 92, 215, 27, 103,
        ]);

        let seq = 1000;
        let value = b"Hello World!";

        let item = MutableItem::new(signer.clone(), value, seq, None);

        let mut handles = vec![];

        for _ in 0..2 {
            let client = client.clone();
            let item = item.clone();

            let handle = std::thread::spawn(move || client.put_mutable(item, None).unwrap());

            handles.push(handle);
        }

        for handle in handles {
            handle.join().unwrap();
        }
    }

    #[test]
    fn concurrent_put_mutable_different() {
        let testnet = Testnet::builder(10).build().unwrap();

        let client = Dht::builder()
            .bootstrap(&testnet.bootstrap)
            .bind_address(Ipv4Addr::LOCALHOST)
            .build()
            .unwrap();

        let mut handles = vec![];

        for i in 0..2 {
            let client = client.clone();

            let signer = SigningKey::from_bytes(&[
                56, 171, 62, 85, 105, 58, 155, 209, 189, 8, 59, 109, 137, 84, 84, 201, 221, 115, 7,
                228, 127, 70, 4, 204, 182, 64, 77, 98, 92, 215, 27, 103,
            ]);

            let seq = 1000;

            let mut value = b"Hello World!".to_vec();
            value.push(i);

            let item = MutableItem::new(signer.clone(), &value, seq, None);

            let handle = std::thread::spawn(move || {
                let result = client.put_mutable(item, None);
                if i == 0 {
                    assert!(result.is_ok())
                } else {
                    assert!(matches!(
                        result,
                        Err(PutMutableError::Concurrency(ConcurrencyError::ConflictRisk))
                    ))
                }
            });

            handles.push(handle);
        }

        for handle in handles {
            handle.join().unwrap();
        }
    }

    #[test]
    fn concurrent_put_mutable_different_with_cas() {
        let testnet = Testnet::builder(10).build().unwrap();

        let client = Dht::builder()
            .bootstrap(&testnet.bootstrap)
            .bind_address(Ipv4Addr::LOCALHOST)
            .build()
            .unwrap();

        let signer = SigningKey::from_bytes(&[
            56, 171, 62, 85, 105, 58, 155, 209, 189, 8, 59, 109, 137, 84, 84, 201, 221, 115, 7,
            228, 127, 70, 4, 204, 182, 64, 77, 98, 92, 215, 27, 103,
        ]);

        // First
        {
            let item = MutableItem::new(signer.clone(), &[], 1000, None);

            let (sender, _) = flume::bounded::<Result<PutOutcome, PutError>>(1);
            let request =
                PutRequestSpecific::PutMutable(PutMutableRequestArguments::from(item, None));
            client.send(ActorMessage::Put(request, sender, None));
        }

        std::thread::sleep(Duration::from_millis(100));

        // Second
        {
            let item = MutableItem::new(signer, &[], 1001, None);

            client.put_mutable(item, Some(1000)).unwrap();
        }
    }

    #[test]
    fn conflict_302_seq_less_than_current() {
        let testnet = Testnet::builder(10).build().unwrap();

        let client = Dht::builder()
            .bootstrap(&testnet.bootstrap)
            .bind_address(Ipv4Addr::LOCALHOST)
            .build()
            .unwrap();

        let signer = SigningKey::from_bytes(&[
            56, 171, 62, 85, 105, 58, 155, 209, 189, 8, 59, 109, 137, 84, 84, 201, 221, 115, 7,
            228, 127, 70, 4, 204, 182, 64, 77, 98, 92, 215, 27, 103,
        ]);

        client
            .put_mutable(MutableItem::new(signer.clone(), &[], 1001, None), None)
            .unwrap();

        assert!(matches!(
            client.put_mutable(MutableItem::new(signer, &[], 1000, None), None),
            Err(PutMutableError::Concurrency(
                ConcurrencyError::NotMostRecent
            ))
        ));
    }

    #[test]
    fn conflict_301_cas() {
        let testnet = Testnet::builder(10).build().unwrap();

        let client = Dht::builder()
            .bootstrap(&testnet.bootstrap)
            .bind_address(Ipv4Addr::LOCALHOST)
            .build()
            .unwrap();

        let signer = SigningKey::from_bytes(&[
            56, 171, 62, 85, 105, 58, 155, 209, 189, 8, 59, 109, 137, 84, 84, 201, 221, 115, 7,
            228, 127, 70, 4, 204, 182, 64, 77, 98, 92, 215, 27, 103,
        ]);

        client
            .put_mutable(MutableItem::new(signer.clone(), &[], 1001, None), None)
            .unwrap();

        assert!(matches!(
            client.put_mutable(MutableItem::new(signer, &[], 1002, None), Some(1000)),
            Err(PutMutableError::Concurrency(ConcurrencyError::CasFailed))
        ));
    }

    #[test]
    fn client_only_wins_over_server_mode_in_both_orders() {
        let mut client_first = Dht::builder();
        client_first.client_only();
        client_first.server_mode();
        assert!(client_first.0.client_only);
        assert!(
            !client_first.0.effective_server_mode(),
            "client_only called before server_mode should still win"
        );

        let mut server_first = Dht::builder();
        server_first.server_mode();
        server_first.client_only();
        assert!(
            !server_first.0.effective_server_mode(),
            "client_only called after server_mode should still win"
        );

        assert!(
            !Dht::builder().0.effective_server_mode(),
            "default stays in adaptive client mode"
        );
        assert!(
            Dht::builder().server_mode().0.effective_server_mode(),
            "server_mode without client_only is honored"
        );

        // The flag has to survive the trip to the socket without panicking.
        let dht = Dht::builder()
            .no_bootstrap()
            .bind_address(Ipv4Addr::LOCALHOST)
            .client_only()
            .server_mode()
            .build()
            .unwrap();

        drop(dht);
    }

    #[test]
    fn populate_bootstrapping_node_routing_table() {
        let size = 3;

        let testnet = Testnet::builder(size).build().unwrap();

        assert!(testnet
            .nodes
            .iter()
            .all(|n| n.to_bootstrap().len() == size - 1));
    }
}
