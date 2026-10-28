//! Manage iterative queries and their corresponding request/response.

use std::collections::HashMap;
use std::collections::HashSet;
use std::net::SocketAddrV4;
use std::time::Instant;

use tracing::{debug, trace};

use super::{client_limits, socket::KrpcSocket, ClosestNodes};
use crate::common::{FindNodeRequestArguments, GetPeersRequestArguments, GetValueRequestArguments};
use crate::{
    common::{Id, Node, RequestSpecific, RequestTypeSpecific, MAX_BUCKET_SIZE_K},
    rpc::Response,
};

/// Aggregate diagnostics for a mutable GET query.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct GetMutableOutcome {
    /// Number of unique DHT nodes queried.
    pub queried: u32,
    /// Number of valid mutable values returned.
    pub values: u32,
    /// Number of `NoValues` responses returned.
    pub no_values: u32,
    /// Number of `NoMoreRecentValue` responses returned.
    pub no_more_recent: u32,
    /// Number of mutable value responses that failed validation.
    pub invalid_values: u32,
    /// Number of invalid response shapes returned.
    pub invalid_responses: u32,
    /// Number of KRPC error responses returned.
    pub krpc_errors: u32,
}

impl GetMutableOutcome {
    /// Return the number of nodes that returned a GET response before timing out.
    pub fn responded(&self) -> u32 {
        self.valid_responses() + self.invalid_values + self.invalid_responses + self.krpc_errors
    }

    /// Return the number of nodes that returned a valid GET response.
    pub fn valid_responses(&self) -> u32 {
        self.values + self.no_values + self.no_more_recent
    }

    /// Return the number of queried nodes that did not return a GET response before timeout.
    pub fn timed_out(&self) -> u32 {
        self.queried.saturating_sub(self.responded())
    }

    fn record_value(&mut self) {
        self.values += 1;
    }

    fn record_no_values(&mut self) {
        self.no_values += 1;
    }

    fn record_no_more_recent(&mut self) {
        self.no_more_recent += 1;
    }

    fn record_invalid_value(&mut self) {
        self.invalid_values += 1;
    }

    fn record_invalid_response(&mut self) {
        self.invalid_responses += 1;
    }

    fn record_krpc_error(&mut self) {
        self.krpc_errors += 1;
    }

    fn finish(mut self, queried: u32) -> Self {
        self.queried = queried;
        self
    }
}

/// An iterative process of concurrently sending a request to the closest known nodes to
/// the target, updating the routing table with closer nodes discovered in the responses, and
/// repeating this process until no closer nodes (that aren't already queried) are found.
#[derive(Debug)]
pub(crate) struct IterativeQuery {
    pub request: RequestSpecific,
    closest: ClosestNodes,
    responders: ClosestNodes,
    inflight_requests: Vec<u32>,
    query_requests: Vec<u32>,
    visited: HashSet<SocketAddrV4>,
    /// Addresses whose request the strict transport refused, retried on later ticks.
    deferred: Vec<SocketAddrV4>,
    responses: Vec<Response>,
    mutable_outcome: GetMutableOutcome,
    public_address_votes: HashMap<SocketAddrV4, u16>,
    /// Explicit client-only profile: hard caps, a query deadline, bounded transport use.
    strict: bool,
    /// When this query must complete; only set for the strict profile.
    deadline: Option<Instant>,
}

#[derive(Debug)]
pub enum GetRequestSpecific {
    FindNode(FindNodeRequestArguments),
    GetPeers(GetPeersRequestArguments),
    GetValue(GetValueRequestArguments),
}

impl GetRequestSpecific {
    pub fn target(&self) -> &Id {
        match self {
            GetRequestSpecific::FindNode(args) => &args.target,
            GetRequestSpecific::GetPeers(args) => &args.info_hash,
            GetRequestSpecific::GetValue(args) => &args.target,
        }
    }
}

impl IterativeQuery {
    pub fn new(requester_id: Id, target: Id, request: GetRequestSpecific, strict: bool) -> Self {
        let request_type = match request {
            GetRequestSpecific::FindNode(s) => RequestTypeSpecific::FindNode(s),
            GetRequestSpecific::GetPeers(s) => RequestTypeSpecific::GetPeers(s),
            GetRequestSpecific::GetValue(s) => RequestTypeSpecific::GetValue(s),
        };

        trace!(?target, ?request_type, "New Query");

        let (closest, responders) = if strict {
            (
                ClosestNodes::with_limit(target, client_limits::MAX_CLOSEST_NODES),
                ClosestNodes::with_limit(target, client_limits::MAX_RESPONDERS),
            )
        } else {
            (ClosestNodes::new(target), ClosestNodes::new(target))
        };

        Self {
            request: RequestSpecific {
                requester_id,
                request_type,
            },

            closest,
            responders,

            inflight_requests: Vec::new(),
            query_requests: Vec::new(),
            visited: HashSet::new(),
            deferred: Vec::new(),

            responses: Vec::new(),
            mutable_outcome: GetMutableOutcome::default(),

            public_address_votes: HashMap::new(),

            strict,
            deadline: strict.then(|| Instant::now() + client_limits::QUERY_DEADLINE),
        }
    }

    // === Getters ===

    pub fn target(&self) -> Id {
        self.responders.target()
    }

    /// Closest nodes according to other nodes.
    pub fn closest(&self) -> &ClosestNodes {
        &self.closest
    }

    /// Return the closest responding nodes after the query is done.
    pub fn responders(&self) -> &ClosestNodes {
        &self.responders
    }

    pub fn responses(&self) -> &[Response] {
        &self.responses
    }

    pub fn mutable_outcome(&self) -> GetMutableOutcome {
        self.mutable_outcome
            .clone()
            .finish(self.visited.len() as u32)
    }

    pub fn best_address(&self) -> Option<SocketAddrV4> {
        let mut max = 0_u16;
        let mut best_addr = None;

        for (addr, count) in self.public_address_votes.iter() {
            if *count > max {
                max = *count;
                best_addr = Some(*addr);
            };
        }

        best_addr
    }

    // === Public Methods ===

    /// Force start query traversal by visiting closest nodes.
    pub fn start(&mut self, socket: &mut KrpcSocket) {
        self.visit_closest(socket);
    }

    /// Add a candidate node to query on next tick if it is among the closest nodes.
    pub fn add_candidate(&mut self, node: Node) {
        // ready for a ipv6 routing table?
        self.closest.add(node);
    }

    /// Add a vote for this node's address.
    pub fn add_address_vote(&mut self, address: SocketAddrV4) {
        if let Some(counter) = self.public_address_votes.get_mut(&address) {
            *counter += 1;
            return;
        }

        if self.strict && self.public_address_votes.len() >= client_limits::MAX_PUBLIC_ADDRESS_VOTES
        {
            return;
        }

        self.public_address_votes.insert(address, 1);
    }

    /// Visit explicitly given addresses, and add them to the visited set.
    /// only used from the Rpc when calling bootstrapping nodes.
    ///
    /// Returns whether the query may keep visiting: a strict query stops as soon as the
    /// transport refuses a request, and retries that address on a later tick.
    pub fn visit(&mut self, socket: &mut KrpcSocket, address: SocketAddrV4) -> bool {
        if self.strict {
            return self.visit_strict(socket, address);
        }

        let tid = socket.request(address, self.request.clone());
        self.inflight_requests.push(tid);
        self.query_requests.push(tid);

        let tid = socket.request(
            address,
            RequestSpecific {
                requester_id: Id::random(),
                request_type: RequestTypeSpecific::Ping,
            },
        );
        self.inflight_requests.push(tid);

        self.visited.insert(address);

        true
    }

    /// Strict visit: only a request the transport actually accepted counts as visited.
    fn visit_strict(&mut self, socket: &mut KrpcSocket, address: SocketAddrV4) -> bool {
        if self.deadline_reached() {
            return false;
        }
        if self.visited.contains(&address) {
            // Repeated visits must not spend new request ids.
            return true;
        }

        if self.visited.len() >= client_limits::MAX_VISITED
            || self.inflight_requests.len() >= client_limits::MAX_INFLIGHT_REQUEST_IDS
            || self.query_requests.len() >= client_limits::MAX_QUERY_REQUEST_IDS
        {
            return false;
        }

        let Some(tid) = socket.try_request(address, self.request.clone()) else {
            self.defer(address);
            return false;
        };

        self.inflight_requests.push(tid);
        self.query_requests.push(tid);
        self.visited.insert(address);

        if self.deadline_reached()
            || self.inflight_requests.len() >= client_limits::MAX_INFLIGHT_REQUEST_IDS
        {
            return false;
        }
        // The liveness ping is best effort; a refusal means the budget is spent for this tick.
        let ping = RequestSpecific {
            requester_id: Id::random(),
            request_type: RequestTypeSpecific::Ping,
        };

        let Some(tid) = socket.try_request(address, ping) else {
            return false;
        };

        self.inflight_requests.push(tid);

        true
    }

    /// Remember a throttled address for a later tick, within the query's visit budget.
    fn defer(&mut self, address: SocketAddrV4) {
        if self.visited.contains(&address) || self.deferred.contains(&address) {
            return;
        }

        if self.visited.len() + self.deferred.len() >= client_limits::MAX_VISITED {
            return;
        }

        self.deferred.push(address);
    }

    /// Return true if a response (by transaction_id) is expected by this query.
    pub fn is_inflight(&self, tid: u32) -> bool {
        self.inflight_requests.contains(&tid)
    }

    /// Return true if the transaction belongs to the primary query request, not the liveness ping.
    pub fn is_inflight_query_request(&self, tid: u32) -> bool {
        self.query_requests.contains(&tid)
    }

    /// Add a node that responded with a token as a probable storage node.
    pub fn add_responding_node(&mut self, node: Node) {
        self.responders.add(node)
    }

    /// Store received response.
    pub fn response(&mut self, from: SocketAddrV4, response: Response) {
        if self.strict && self.responses.len() >= client_limits::MAX_RESPONSES {
            return;
        }

        let response = match response {
            // Only the stored copy is bounded; the wire message and the response handed
            // back to the caller keep the parsed peer list.
            Response::Peers(mut peers) if self.strict => {
                peers.truncate(client_limits::MAX_PEERS_PER_RESPONSE);
                Response::Peers(peers)
            }
            response => response,
        };

        let target = self.target();

        debug!(?target, ?response, ?from, "Query got response");

        self.responses.push(response.to_owned());
    }

    pub fn record_mutable_value(&mut self) {
        self.mutable_outcome.record_value();
    }

    pub fn record_no_values(&mut self) {
        self.mutable_outcome.record_no_values();
    }

    pub fn record_no_more_recent(&mut self) {
        self.mutable_outcome.record_no_more_recent();
    }

    pub fn record_invalid_response(&mut self) {
        self.mutable_outcome.record_invalid_response();
    }

    pub fn record_krpc_error(&mut self) {
        self.mutable_outcome.record_krpc_error();
    }

    pub fn record_invalid_mutable_value(&mut self) {
        self.mutable_outcome.record_invalid_value();
    }

    /// Query closest nodes for this query's target and message.
    ///
    /// Returns true if it is done.
    pub fn tick(&mut self, socket: &mut KrpcSocket) -> bool {
        if self.deadline_reached() {
            debug!(id=?self.target(), closest = ?self.closest.len(), visited = ?self.visited.len(), responders = ?self.responders.len(), "Query deadline reached");

            // Complete without touching the network; the socket expires what is still inflight.
            return true;
        }

        // Visit closest nodes
        self.visit_closest(socket);

        // A strict query with deferred candidates was throttled: budget can still arrive before
        // the deadline, so empty inflight alone must not finish it.
        let done = self.deferred.is_empty()
            && !self
                .inflight_requests
                .iter()
                .any(|&tid| socket.inflight(tid));

        if done {
            debug!(id=?self.target(), closest = ?self.closest.len(), visited = ?self.visited.len(), responders = ?self.responders.len(), "Done query");
        };

        done
    }

    // === Private Methods ===

    /// Whether the strict profile's deadline has passed.
    fn deadline_reached(&self) -> bool {
        self.deadline
            .is_some_and(|deadline| Instant::now() >= deadline)
    }

    /// Visit the closest candidates and remove them as candidates.
    fn visit_closest(&mut self, socket: &mut KrpcSocket) {
        // Deferred candidates are retried first, then the closest unvisited ones.
        let mut candidates = std::mem::take(&mut self.deferred);
        // Drop entries a direct (bootstrap/extra) visit already reached in the meantime.
        candidates.retain(|address| !self.visited.contains(address));
        candidates.extend(
            self.closest
                .nodes()
                .iter()
                .take(MAX_BUCKET_SIZE_K)
                .map(|node| node.address())
                .filter(|address| !self.visited.contains(address)),
        );

        let mut completed = 0;

        for address in candidates.iter() {
            // A refusal (throttled transport or exhausted budget) stops the round, so the
            // remaining budget is not burned on candidates that cannot be sent either.
            if !self.visit(socket, *address) {
                break;
            }

            completed += 1;
        }

        // Refused candidates, and the ones this round did not reach, stay pending.
        for address in candidates.into_iter().skip(completed) {
            self.defer(address);
        }
    }
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, SocketAddr, UdpSocket};
    use std::time::Duration;

    use crate::rpc::client_limits;
    use crate::rpc::config::Config;

    use super::*;

    fn loopback(port: u16) -> SocketAddrV4 {
        SocketAddrV4::new(Ipv4Addr::LOCALHOST, port)
    }

    fn query(strict: bool) -> IterativeQuery {
        let target = Id::random();

        IterativeQuery::new(
            Id::random(),
            target,
            GetRequestSpecific::FindNode(FindNodeRequestArguments { target }),
            strict,
        )
    }

    fn strict_socket() -> KrpcSocket {
        KrpcSocket::new(&Config {
            client_only: true,
            bind_address: Some(Ipv4Addr::LOCALHOST),
            ..Default::default()
        })
        .unwrap()
    }

    fn loopback_listener() -> (UdpSocket, SocketAddrV4) {
        let listener = UdpSocket::bind(loopback(0)).unwrap();
        listener
            .set_read_timeout(Some(Duration::from_millis(200)))
            .unwrap();
        let address = match listener.local_addr().unwrap() {
            SocketAddr::V4(address) => address,
            SocketAddr::V6(_) => unreachable!("loopback is ipv4"),
        };

        (listener, address)
    }

    #[test]
    fn client_bound_query_caps_candidates() {
        let mut strict = query(true);
        let mut default = query(false);

        for i in 0..(client_limits::MAX_CLOSEST_NODES + 40) {
            let node = Node::unique(i);
            strict.add_candidate(node.clone());
            default.add_candidate(node);
        }

        assert_eq!(strict.closest().len(), client_limits::MAX_CLOSEST_NODES);
        assert!(
            default.closest().len() > client_limits::MAX_CLOSEST_NODES,
            "a default query must stay unbounded"
        );
    }

    #[test]
    fn client_bound_query_caps_responders() {
        let mut strict = query(true);

        for i in 0..(client_limits::MAX_RESPONDERS + 40) {
            strict.add_responding_node(Node::unique(i));
        }

        assert_eq!(strict.responders().len(), client_limits::MAX_RESPONDERS);
    }

    #[test]
    fn client_bound_query_caps_visited_and_request_ids() {
        let mut socket = KrpcSocket::client().unwrap();
        let mut query = query(true);

        for port in 1..=(client_limits::MAX_VISITED as u16) {
            query.visit(&mut socket, loopback(port));
        }

        assert_eq!(query.visited.len(), client_limits::MAX_VISITED);
        assert_eq!(
            query.query_requests.len(),
            client_limits::MAX_QUERY_REQUEST_IDS
        );
        assert_eq!(
            query.inflight_requests.len(),
            client_limits::MAX_INFLIGHT_REQUEST_IDS
        );

        // An unknown address at capacity and a repeated visit must not grow anything.
        assert!(!query.visit(&mut socket, loopback(client_limits::MAX_VISITED as u16 + 1)));
        assert!(query.visit(&mut socket, loopback(1)));

        assert_eq!(query.visited.len(), client_limits::MAX_VISITED);
        assert!(
            query.deferred.is_empty(),
            "an exhausted visit budget must not pile up pending addresses"
        );
        assert_eq!(
            query.query_requests.len(),
            client_limits::MAX_QUERY_REQUEST_IDS
        );
        assert_eq!(
            query.inflight_requests.len(),
            client_limits::MAX_INFLIGHT_REQUEST_IDS
        );
    }

    #[test]
    fn client_bound_query_throttled_candidate_stays_pending() {
        let (listener, listener_addr) = loopback_listener();
        let mut socket = strict_socket();
        let mut query = query(true);
        query.add_candidate(Node::new(Id::random(), listener_addr));

        socket.drain_request_budget();

        assert!(
            !query.tick(&mut socket),
            "a throttled query with a pending candidate must not complete"
        );
        assert!(query.visited.is_empty(), "a refused send is not a visit");
        assert_eq!(query.deferred.len(), 1);
        assert!(query.inflight_requests.is_empty());
        assert!(query.query_requests.is_empty());
        assert_eq!(query.mutable_outcome().queried, 0);

        let mut buf = [0u8; 2048];
        assert!(
            listener.recv_from(&mut buf).is_err(),
            "a throttled query must not send anything"
        );

        // Credit arrives: the pending candidate is queried for real and leaves the pending set.
        socket.grant_request_credit(2);

        assert!(!query.tick(&mut socket));
        assert!(query.visited.contains(&listener_addr));
        assert!(
            query.deferred.is_empty(),
            "a retried candidate must leave pending"
        );
        assert_eq!(query.query_requests.len(), 1);
        assert_eq!(query.mutable_outcome().queried, 1);
        assert!(
            listener.recv_from(&mut buf).is_ok(),
            "the retried candidate must be queried"
        );
    }

    #[test]
    fn client_bound_query_defers_bootstrap_addresses_once() {
        let mut socket = strict_socket();
        let mut query = query(true);
        let address = loopback(4);

        socket.drain_request_budget();

        // Bootstrap and extra nodes may name the same address more than once.
        for _ in 0..3 {
            assert!(!query.visit(&mut socket, address));
        }

        assert_eq!(
            query.deferred.len(),
            1,
            "a refused address must be pending exactly once"
        );
        assert!(query.visited.is_empty());

        socket.grant_request_credit(2);

        assert!(!query.tick(&mut socket));
        assert!(query.visited.contains(&address));
        assert!(
            query.deferred.is_empty(),
            "a retried bootstrap address must leave pending"
        );
        assert_eq!(query.query_requests.len(), 1);
    }

    #[test]
    fn client_bound_query_retries_stay_within_caps() {
        let mut socket = strict_socket();
        let mut query = query(true);

        socket.drain_request_budget();

        // Fill the pending set with more addresses than the visit budget allows.
        for port in 1..=(client_limits::MAX_VISITED as u16 + 20) {
            query.visit(&mut socket, loopback(port));
        }

        assert_eq!(query.deferred.len(), client_limits::MAX_VISITED);
        assert!(query.visited.is_empty());

        // A large credit grant must not push any tracking array past its cap.
        socket.grant_request_credit(client_limits::REQUEST_BURST * 4);

        assert!(!query.tick(&mut socket));

        assert!(query.visited.len() <= client_limits::MAX_VISITED);
        assert!(
            query.visited.len() + query.deferred.len() <= client_limits::MAX_VISITED,
            "retried and pending candidates share the visit budget"
        );
        assert!(query.inflight_requests.len() <= client_limits::MAX_INFLIGHT_REQUEST_IDS);
        assert!(query.query_requests.len() <= client_limits::MAX_QUERY_REQUEST_IDS);
        assert!(!query.deferred.is_empty());
    }

    #[test]
    fn client_bound_query_deadline_completes_with_pending_candidates() {
        let mut socket = strict_socket();
        let mut query = query(true);
        query.add_candidate(Node::new(Id::random(), loopback(5)));

        socket.drain_request_budget();

        assert!(!query.tick(&mut socket));
        assert_eq!(query.deferred.len(), 1);

        query.deadline = Some(
            Instant::now()
                .checked_sub(client_limits::QUERY_DEADLINE)
                .expect("monotonic clock must allow backdating the deadline"),
        );

        assert!(
            query.tick(&mut socket),
            "the deadline must end a throttled query"
        );
    }

    #[test]
    fn client_bound_query_caps_stored_responses() {
        let from = loopback(1);
        let mut capped = query(true);
        let mut strict = query(true);
        let mut default = query(false);

        for _ in 0..(client_limits::MAX_RESPONSES + 5) {
            capped.response(from, Response::Immutable(vec![0u8].into()));
        }

        assert_eq!(capped.responses().len(), client_limits::MAX_RESPONSES);

        let peers = (1..=(client_limits::MAX_PEERS_PER_RESPONSE as u16 + 5))
            .map(loopback)
            .collect::<Vec<_>>();

        strict.response(from, Response::Peers(peers.clone()));

        match strict.responses() {
            [Response::Peers(stored)] => {
                assert_eq!(stored.len(), client_limits::MAX_PEERS_PER_RESPONSE)
            }
            other => panic!("unexpected stored responses: {other:?}"),
        }

        default.response(from, Response::Peers(peers));

        match default.responses() {
            [Response::Peers(stored)] => assert!(
                stored.len() > client_limits::MAX_PEERS_PER_RESPONSE,
                "a default query must store the parsed peer list as is"
            ),
            other => panic!("unexpected stored responses: {other:?}"),
        }
    }

    #[test]
    fn client_bound_query_caps_address_votes() {
        let mut query = query(true);

        for port in 1..=(client_limits::MAX_PUBLIC_ADDRESS_VOTES as u16 + 5) {
            query.add_address_vote(loopback(port));
        }

        assert_eq!(
            query.public_address_votes.len(),
            client_limits::MAX_PUBLIC_ADDRESS_VOTES
        );
    }

    #[test]
    fn client_bound_query_deadline_stops_traffic_and_completes() {
        let listener = UdpSocket::bind(loopback(0)).unwrap();
        listener
            .set_read_timeout(Some(Duration::from_millis(200)))
            .unwrap();
        let listener_addr = match listener.local_addr().unwrap() {
            SocketAddr::V4(address) => address,
            SocketAddr::V6(_) => unreachable!("loopback is ipv4"),
        };

        let mut socket = KrpcSocket::client().unwrap();
        let mut query = query(true);
        query.add_candidate(Node::new(Id::random(), listener_addr));

        // Control: a live query does send to its candidates.
        assert!(!query.tick(&mut socket), "a fresh query is not done yet");
        let mut buf = [0u8; 2048];
        assert!(
            listener.recv_from(&mut buf).is_ok(),
            "an active query should send its requests"
        );

        query.add_candidate(Node::new(Id::random(), loopback(2)));

        // Expired query: completes on the next tick without visiting anything new.
        query.deadline = Some(
            Instant::now()
                .checked_sub(client_limits::QUERY_DEADLINE)
                .expect("monotonic clock must allow backdating the deadline"),
        );
        let visited = query.visited.clone();

        assert!(query.tick(&mut socket), "an expired query must be done");
        assert_eq!(
            query.visited, visited,
            "an expired query must not visit new nodes"
        );
        assert!(
            !query.visit(&mut socket, loopback(3)),
            "direct bootstrap/extra visits must also respect the deadline"
        );
        assert_eq!(query.visited, visited);
    }
}
