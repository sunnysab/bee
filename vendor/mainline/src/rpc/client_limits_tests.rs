//! Bounds that a strict `Rpc` enforces on its cached iterative query results.

use std::net::{Ipv4Addr, SocketAddrV4};

use crate::common::{FindNodeRequestArguments, Id, Node};

use super::{
    client_limits, config, GetRequestSpecific, IterativeQuery, Rpc, MAX_CACHED_ITERATIVE_QUERIES,
};

fn rpc(client_only: bool) -> Rpc {
    Rpc::new(config::Config {
        client_only,
        bootstrap: Some(vec![]),
        bind_address: Some(Ipv4Addr::LOCALHOST),
        ..Default::default()
    })
    .unwrap()
}

/// A query that is cacheable: the cache skips queries without any closest node.
fn query(strict: bool) -> IterativeQuery {
    let target = Id::random();

    let mut query = IterativeQuery::new(
        Id::random(),
        target,
        GetRequestSpecific::FindNode(FindNodeRequestArguments { target }),
        strict,
    );

    query.add_candidate(Node::new(
        Id::random(),
        SocketAddrV4::new(Ipv4Addr::LOCALHOST, 1),
    ));

    query
}

#[test]
fn client_bound_rpc_cache_uses_actual_lru_cap() {
    let mut strict = rpc(true);
    let mut default = rpc(false);

    for _ in 0..(client_limits::MAX_CACHED_ITERATIVE_QUERIES + 10) {
        strict.cache_iterative_query(&query(true), &[]);
        default.cache_iterative_query(&query(false), &[]);
    }

    assert_eq!(
        strict.cached_iterative_queries.cap().get(),
        client_limits::MAX_CACHED_ITERATIVE_QUERIES
    );
    assert_eq!(
        default.cached_iterative_queries.cap().get(),
        MAX_CACHED_ITERATIVE_QUERIES
    );

    assert_eq!(
        strict.cached_iterative_queries.len(),
        client_limits::MAX_CACHED_ITERATIVE_QUERIES
    );
    assert!(
        default.cached_iterative_queries.len() > client_limits::MAX_CACHED_ITERATIVE_QUERIES,
        "the default profile must keep more cached queries than the strict cap"
    );
}
