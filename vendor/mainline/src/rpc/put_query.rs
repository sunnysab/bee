#[cfg(test)]
#[path = "put_permit_tests.rs"]
mod put_permit_tests;

use std::{sync::Arc, time::Instant};

use tracing::{debug, trace};

use crate::{
    common::{
        ErrorSpecific, Id, PutRequest, PutRequestSpecific, RequestSpecific, RequestTypeSpecific,
    },
    Node,
};

use super::{client_limits, socket::KrpcSocket};

/// Stores data at the closest nodes after an [super::IterativeQuery] is done,
/// or when a previous cached query is available.
///
/// Tracks successful acknowledgements and errors for the PUT query.
#[derive(Debug)]
pub struct PutQuery {
    pub target: Id,
    /// Nodes that confirmed success
    stored_at: u32,
    inflight_requests: Vec<u32>,
    pub request: PutRequestSpecific,
    errors: Vec<(u8, ErrorSpecific)>,
    extra_nodes: Box<[Node]>,
    /// Candidates the strict transport refused, retried on later polls.
    pending: Vec<Node>,
    /// Set once [Self::start] ran, even when every first attempt was refused.
    started: bool,
    /// Whole-query deadline; only set for the strict profile.
    deadline: Option<Instant>,
    strict: bool,
    guard: Option<super::PutGuard>,
    cancelled: bool,
}

impl PutQuery {
    pub fn new(
        target: Id,
        request: PutRequestSpecific,
        extra_nodes: Option<Box<[Node]>>,
        strict: bool,
    ) -> Self {
        Self {
            target,
            stored_at: 0,
            inflight_requests: Vec::new(),
            request,
            errors: Vec::new(),
            extra_nodes: extra_nodes.unwrap_or_default(),
            pending: Vec::new(),
            started: false,
            // The deadline covers the token lookup this query may have to wait for.
            deadline: strict.then(|| Instant::now() + client_limits::PUT_DEADLINE),
            strict,
            guard: None,
            cancelled: false,
        }
    }

    pub(crate) fn set_guard(&mut self, guard: Option<Arc<dyn Fn() -> bool + Send + Sync>>) {
        self.guard = guard.map(super::PutGuard);
    }

    pub(crate) fn guard_is_set(&self) -> bool {
        self.guard.is_some()
    }

    pub(crate) fn permitted(&self) -> bool {
        !self.cancelled && self.guard.as_ref().is_none_or(|guard| (guard.0)())
    }

    pub fn start(
        &mut self,
        socket: &mut KrpcSocket,
        closest_nodes: &[Node],
    ) -> Result<(), PutError> {
        if !self.permitted() {
            self.cancelled = true;
            return Err(PutQueryError::Cancelled.into());
        }
        assert!(!self.started, "should not call PutQuery::start() twice");

        let target = self.target;
        trace!(?target, "PutQuery start");

        if closest_nodes.is_empty() {
            Err(PutQueryError::NoClosestNodes)?;
        }

        if self.strict {
            // Closest and extra nodes share one fixed budget.
            let nodes = closest_nodes
                .iter()
                .chain(self.extra_nodes.iter())
                .take(client_limits::MAX_PUT_NODES)
                .cloned()
                .collect::<Vec<_>>();

            self.started = true;
            self.dispatch(socket, nodes);

            return Ok(());
        }

        assert!(
            closest_nodes.len() <= u8::MAX as usize,
            "should not send PUT query to more than 256 nodes"
        );

        self.started = true;
        self.dispatch(
            socket,
            closest_nodes
                .iter()
                .chain(self.extra_nodes.iter())
                .cloned()
                .collect(),
        );

        Ok(())
    }

    /// Send the PUT request to every node that carries a valid token.
    ///
    /// A refusal (throttled transport) is kept as a pending candidate instead of being dropped,
    /// so no candidate is lost and nothing is counted as sent when it was not.
    fn dispatch(&mut self, socket: &mut KrpcSocket, nodes: Vec<Node>) {
        for node in nodes {
            let Some(token) = node.token() else {
                continue;
            };

            let request = RequestSpecific {
                requester_id: Id::random(),
                request_type: RequestTypeSpecific::Put(PutRequest {
                    token,
                    put_request_type: self.request.clone(),
                }),
            };

            // The last guard decision commits this one nonblocking send attempt. Revocation
            // cannot retract a committed datagram, but every later candidate checks again.
            if !self.permitted() {
                self.cancelled = true;
                self.pending.clear();
                break;
            }
            match socket.try_request(node.address(), request) {
                Some(tid) => self.inflight_requests.push(tid),
                None => {
                    if self.pending.len() < client_limits::MAX_PUT_NODES {
                        self.pending.push(node);
                    }
                }
            }
        }
    }

    /// Take the transaction ids this query still holds on the socket.
    pub fn take_inflight(&mut self) -> Vec<u32> {
        std::mem::take(&mut self.inflight_requests)
    }

    pub fn started(&self) -> bool {
        self.started
    }

    pub fn inflight(&self, tid: u32) -> bool {
        self.inflight_requests.contains(&tid)
    }

    pub fn success(&mut self) {
        debug!(target = ?self.target, "PutQuery got success response");
        self.stored_at += 1
    }

    pub fn error(&mut self, error: ErrorSpecific) {
        debug!(target = ?self.target, ?error, "PutQuery got error");

        if let Some(pos) = self
            .errors
            .iter()
            .position(|(_, err)| error.code == err.code)
        {
            // Increment the count of the existing error
            self.errors[pos].0 = self.errors[pos].0.saturating_add(1);

            // Move the updated element to maintain the order (highest count first)
            let mut i = pos;
            while i > 0 && self.errors[i].0 > self.errors[i - 1].0 {
                self.errors.swap(i, i - 1);
                i -= 1;
            }
        } else if !self.strict || self.errors.len() < client_limits::MAX_PUT_ERROR_KINDS {
            // Add the new error with a count of 1. A strict query keeps a fixed number of
            // distinct codes so a hostile peer set cannot grow this array.
            self.errors.push((1, error));
        }
    }

    /// Check if the query has completed, returning the PUT outcome when complete.
    pub fn poll_completion(
        &mut self,
        socket: &mut KrpcSocket,
    ) -> Result<Option<PutOutcome>, PutError> {
        if !self.permitted() {
            self.cancelled = true;
            for transaction_id in self.take_inflight() {
                socket.forget(transaction_id);
            }
            self.pending.clear();
            return Err(PutQueryError::Cancelled.into());
        }
        if self.deadline_reached() {
            // Release the inflight slots only: the outbound token credit for these requests was
            // already spent when they were sent and is not refunded. A late acknowledgement is
            // worthless now.
            for transaction_id in self.take_inflight() {
                socket.forget(transaction_id);
            }
            self.pending.clear();

            debug!(
                target = ?self.target,
                stored_at = self.stored_at,
                "PutQuery deadline reached"
            );

            return self.finish();
        }

        if !self.started() {
            return Ok(None);
        }

        if let Some(most_common_error) = self.majority_nodes_rejected_put_mutable() {
            debug!(
                target = ?self.target,
                ?most_common_error,
                nodes_count = self.inflight_requests.len(),
                "PutQuery for MutableItem was rejected by most nodes with 3xx code."
            );

            return Err(PutError::from(most_common_error));
        }

        if !self.pending.is_empty() {
            // Retry candidates the outbound budget refused, as far as it allows now.
            let pending = std::mem::take(&mut self.pending);
            self.dispatch(socket, pending);
        }

        // And all queries got responses or timed out.
        if self.is_done(socket) && self.pending.is_empty() {
            return self.finish();
        }

        Ok(None)
    }

    /// Whether the whole-query deadline of the strict profile has passed.
    fn deadline_reached(&self) -> bool {
        self.deadline
            .is_some_and(|deadline| Instant::now() >= deadline)
    }

    /// Turn a finished query into its outcome, without inventing a success.
    fn finish(&self) -> Result<Option<PutOutcome>, PutError> {
        let target = self.target;

        if self.stored_at == 0 {
            let most_common_error = self.most_common_error();

            debug!(
                ?target,
                ?most_common_error,
                nodes_count = self.inflight_requests.len(),
                "Put Query: failed"
            );

            return Err(most_common_error
                .map(|(_, error)| error)
                .unwrap_or(PutQueryError::Timeout.into()));
        }

        debug!(?target, stored_at = ?self.stored_at, "PutQuery Done successfully");

        Ok(Some(PutOutcome {
            target: self.target,
            stored_at: self.stored_at,
        }))
    }

    fn is_done(&self, socket: &KrpcSocket) -> bool {
        self.inflight_requests
            .iter()
            .copied()
            .all(|transaction_id| !socket.inflight(transaction_id))
    }

    fn majority_nodes_rejected_put_mutable(&self) -> Option<ConcurrencyError> {
        if !matches!(self.request, PutRequestSpecific::PutMutable(_)) {
            return None;
        }

        let (count, error) = self.most_common_error()?;
        let half = ((self.inflight_requests.len() / 2) + 1) as u8;
        if count < half {
            return None;
        }

        match error {
            PutError::Concurrency(error) => Some(error),
            PutError::Query(_) => None,
        }
    }

    fn most_common_error(&self) -> Option<(u8, PutError)> {
        self.errors
            .first()
            .and_then(|(count, error)| match error.code {
                301 => Some((*count, PutError::from(ConcurrencyError::CasFailed))),
                302 => Some((*count, PutError::from(ConcurrencyError::NotMostRecent))),
                _ => None,
            })
    }
}

/// Result details for a successful PUT query.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PutOutcome {
    /// DHT target the request was published under.
    pub target: Id,

    /// Number of DHT nodes that acknowledged storing the item.
    pub stored_at: u32,
}

/// PutQuery errors
#[derive(thiserror::Error, Debug, Clone)]
pub enum PutError {
    /// Common PutQuery errors
    #[error(transparent)]
    Query(#[from] PutQueryError),

    #[error(transparent)]
    /// PutQuery for [crate::MutableItem] errors
    Concurrency(#[from] ConcurrencyError),
}

/// Common PutQuery errors
#[derive(thiserror::Error, Debug, Clone)]
pub enum PutQueryError {
    /// Failed to find any nodes close, usually means dht node failed to bootstrap,
    /// so the routing table is empty. Check the machine's access to UDP socket,
    /// or find better bootstrapping nodes.
    #[error("Failed to find any nodes close to store value at")]
    NoClosestNodes,

    /// Either Put Query failed to store at any nodes, and most nodes responded
    /// with a non `301` nor `302` errors.
    ///
    /// Either way; contains the most common error response.
    #[error("Query Error Response")]
    ErrorResponse(ErrorSpecific),

    /// PutQuery timed out with no responses neither success or errors
    #[error("PutQuery timed out with no responses neither success or errors")]
    Timeout,

    /// The bounded client query budget is full; nothing was sent. Retry later.
    #[error("Client query budget is exhausted")]
    Busy,

    /// The query was cancelled before it finished.
    #[error("Query was cancelled")]
    Cancelled,
}

/// PutQuery for [crate::MutableItem] errors
#[derive(thiserror::Error, Debug, Clone)]
pub enum ConcurrencyError {
    /// Trying to PUT mutable items with the same `key`, and `salt` but different `seq`.
    ///
    /// Moreover, the more recent item does _NOT_ mention the the earlier
    /// item's `seq` in its `cas` field.
    ///
    /// This risks a [Lost Update Problem](https://en.wikipedia.org/wiki/Write-write_conflict).
    ///
    /// Try reading most recent mutable item before writing again,
    /// and make sure to set the `cas` field.
    #[error("Conflict risk, try reading most recent item before writing again.")]
    ConflictRisk,

    /// The [crate::MutableItem::seq] is less than or equal the sequence from another signed item.
    ///
    /// Try reading most recent mutable item before writing again.
    #[error("MutableItem::seq is not the most recent, try reading most recent item before writing again.")]
    NotMostRecent,

    /// The `CAS` condition does not match the `seq` of the most recent known signed item.
    #[error("CAS check failed, try reading most recent item before writing again.")]
    CasFailed,
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, SocketAddrV4};
    use std::time::Instant;

    use crate::{
        common::{
            AnnouncePeerRequestArguments, Id, PutMutableRequestArguments, PutRequestSpecific,
        },
        MutableItem, Node, SigningKey,
    };

    use super::{ConcurrencyError, PutError, PutQuery, PutQueryError};
    use crate::common::ErrorSpecific;
    use crate::rpc::client_limits;
    use crate::rpc::config::Config;
    use crate::rpc::socket::KrpcSocket;

    fn strict_socket() -> KrpcSocket {
        KrpcSocket::new(&Config {
            client_only: true,
            bind_address: Some(Ipv4Addr::LOCALHOST),
            ..Default::default()
        })
        .unwrap()
    }

    #[test]
    fn mutable_majority_cas_failure_wins_over_completed_success() {
        let signer = SigningKey::from_bytes(&[
            56, 171, 62, 85, 105, 58, 155, 209, 189, 8, 59, 109, 137, 84, 84, 201, 221, 115, 7,
            228, 127, 70, 4, 204, 182, 64, 77, 98, 92, 215, 27, 103,
        ]);
        let item = MutableItem::new(signer, b"value", 1002, None);
        let request = PutRequestSpecific::PutMutable(PutMutableRequestArguments::from(
            item.clone(),
            Some(1000),
        ));
        let mut query = PutQuery::new(*item.target(), request, None, false);

        query.started = true;
        query.inflight_requests = vec![1, 2, 3];
        query.success();
        query.error(cas_failed());
        query.error(cas_failed());

        let mut socket = KrpcSocket::client().unwrap();

        assert!(matches!(
            query.poll_completion(&mut socket),
            Err(PutError::Concurrency(ConcurrencyError::CasFailed))
        ));
    }

    fn announce_request(info_hash: Id) -> PutRequestSpecific {
        PutRequestSpecific::AnnouncePeer(AnnouncePeerRequestArguments {
            info_hash,
            port: 45_555,
            implied_port: None,
        })
    }

    fn token_node() -> Node {
        Node::new_with_token(
            Id::random(),
            SocketAddrV4::new(Ipv4Addr::LOCALHOST, 45_555),
            b"token".as_ref().into(),
        )
    }

    #[test]
    fn actor_bound_put_throttled_candidates_retry_after_refill() {
        let request = announce_request(Id::random());
        let mut query = PutQuery::new(*request.target(), request, None, true);
        let mut socket = strict_socket();

        socket.drain_request_budget();
        query
            .start(&mut socket, std::slice::from_ref(&token_node()))
            .unwrap();

        assert!(
            query.inflight_requests.is_empty(),
            "a refused send must not be counted as inflight"
        );
        assert_eq!(query.pending.len(), 1, "the refused candidate is kept");
        assert!(
            query.started(),
            "start() ran, so it must not be started again"
        );

        assert!(query.poll_completion(&mut socket).unwrap().is_none());
        assert_eq!(query.pending.len(), 1, "no budget means no send");

        socket.grant_request_credit(1);

        assert!(query.poll_completion(&mut socket).unwrap().is_none());
        assert!(
            query.pending.is_empty(),
            "a retried candidate leaves the pending set"
        );
        assert_eq!(query.inflight_requests.len(), 1);
    }

    #[test]
    fn actor_bound_put_deadline_fails_instead_of_hanging() {
        let request = announce_request(Id::random());
        let target = *request.target();
        let mut socket = strict_socket();

        // The token lookup this PUT waits for must not extend its deadline.
        let mut waiting = PutQuery::new(target, request.clone(), None, true);
        waiting.deadline = Some(
            Instant::now()
                .checked_sub(client_limits::PUT_DEADLINE)
                .expect("monotonic clock must allow backdating the deadline"),
        );

        assert!(matches!(
            waiting.poll_completion(&mut socket),
            Err(PutError::Query(PutQueryError::Timeout))
        ));

        // A started query with a spent budget also ends at the deadline.
        let mut query = PutQuery::new(target, request, None, true);
        socket.drain_request_budget();
        query
            .start(&mut socket, std::slice::from_ref(&token_node()))
            .unwrap();
        assert_eq!(query.pending.len(), 1);

        query.deadline = Some(
            Instant::now()
                .checked_sub(client_limits::PUT_DEADLINE)
                .expect("monotonic clock must allow backdating the deadline"),
        );

        assert!(matches!(
            query.poll_completion(&mut socket),
            Err(PutError::Query(PutQueryError::Timeout))
        ));
        assert!(
            query.pending.is_empty(),
            "a finished query keeps no pending work"
        );
    }

    #[test]
    fn actor_bound_put_error_kinds_are_capped() {
        let request = announce_request(Id::random());
        let mut query = PutQuery::new(*request.target(), request, None, true);
        query.inflight_requests = vec![1];

        for code in 0..(client_limits::MAX_PUT_ERROR_KINDS as i32 + 20) {
            query.error(ErrorSpecific {
                code,
                description: "error".to_string(),
            });
        }

        assert_eq!(query.errors.len(), client_limits::MAX_PUT_ERROR_KINDS);
    }

    fn cas_failed() -> ErrorSpecific {
        ErrorSpecific {
            code: 301,
            description: "cas failed".to_string(),
        }
    }
}
