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
