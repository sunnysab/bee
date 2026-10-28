//! Fixed hard limits for explicit client-only (`client_only = true`) operation.
//!
//! A client-only node runs one fixed profile: there is deliberately nothing to configure
//! here and no `Limits` type. Default (Adaptive) operation never reads this module and
//! keeps upstream behavior.

use std::time::Duration;

/// Deadline for one iterative query, counted from its creation.
pub(crate) const QUERY_DEADLINE: Duration = Duration::from_secs(15);

/// Maximum unique addresses one iterative query may visit.
pub(crate) const MAX_VISITED: usize = 256;

/// Maximum transaction ids tracked per query (one query request plus one ping per visit).
pub(crate) const MAX_INFLIGHT_REQUEST_IDS: usize = 512;

/// Maximum transaction ids of primary (non-ping) query requests tracked per query.
pub(crate) const MAX_QUERY_REQUEST_IDS: usize = 256;

/// Maximum candidates kept in a query's closest node set.
pub(crate) const MAX_CLOSEST_NODES: usize = 128;

/// Maximum responding (token-bearing) nodes kept per query.
pub(crate) const MAX_RESPONDERS: usize = 128;

/// Maximum value responses stored per query.
pub(crate) const MAX_RESPONSES: usize = 64;

/// Maximum peer addresses kept when storing one `GetPeers` response.
pub(crate) const MAX_PEERS_PER_RESPONSE: usize = 64;

/// Maximum distinct public address votes kept per query.
pub(crate) const MAX_PUBLIC_ADDRESS_VOTES: usize = 256;

/// Maximum cached iterative query results kept by a strict `Rpc`.
pub(crate) const MAX_CACHED_ITERATIVE_QUERIES: usize = 64;

/// Maximum concurrently inflight socket requests.
pub(crate) const MAX_INFLIGHT_REQUESTS: usize = 512;

/// Outbound request tokens available as a burst.
pub(crate) const REQUEST_BURST: u32 = 32;

/// Outbound request tokens refilled per second.
pub(crate) const REQUEST_REFILL_PER_SECOND: u32 = 16;

/// Interval between two refilled request tokens.
pub(crate) const REQUEST_REFILL_INTERVAL: Duration =
    Duration::from_nanos(1_000_000_000 / REQUEST_REFILL_PER_SECOND as u64);

/// Bounded UDP write timeout, so a blocked send cannot stall the tick loop.
pub(crate) const WRITE_TIMEOUT: Duration = Duration::from_millis(50);

/// Capacity of an actor's work queue.
pub(crate) const ACTOR_WORK_QUEUE: usize = 8;

/// Capacity of an actor's priority control queue.
pub(crate) const ACTOR_CONTROL_QUEUE: usize = 4;

/// Work messages handled per actor round.
pub(crate) const ACTOR_WORK_PER_ROUND: usize = 16;

/// Control messages handled per actor round.
pub(crate) const ACTOR_CONTROL_PER_ROUND: usize = 4;

/// Minimum wall-clock duration of one actor round.
pub(crate) const ACTOR_MIN_ROUND: Duration = Duration::from_millis(10);

/// Stop-flag polling slice inside one actor round.
pub(crate) const ACTOR_STOP_POLL: Duration = Duration::from_millis(5);

/// Waiters kept per target and per query class (GET / PUT).
pub(crate) const MAX_WAITERS: usize = 4;

/// Capacity of one result stream channel.
pub(crate) const RESULT_STREAM: usize = 64;

/// Active GET + PUT entries, dependent queries included.
pub(crate) const MAX_ACTIVE_QUERIES: usize = 4;

/// Explicit bootstrap addresses.
pub(crate) const MAX_BOOTSTRAP: usize = 8;

/// Nodes accepted from one explicit seeding message.
pub(crate) const MAX_SEED_NODES: usize = 8;

/// Nodes one strict PUT may address, closest and extra together.
pub(crate) const MAX_PUT_NODES: usize = 128;

/// Whole strict PUT lifetime, including the token lookup it may wait for.
pub(crate) const PUT_DEADLINE: Duration = Duration::from_secs(15);

/// Distinct KRPC error codes tracked by one strict PUT.
pub(crate) const MAX_PUT_ERROR_KINDS: usize = 8;
