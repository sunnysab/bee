//! The discovered entry must buy an attempt, never an authorization: real loopback Nodes, and the
//! only address used is the one the responder actually bound.
use crate::{
    Node,
    experiment::{WALL, ipv4, path, pump, session},
};
use bee_core::RpcFailure;
use bee_core::{
    Error, Result,
    identity::{Identity, Trust, network_id},
};
use std::net::SocketAddr;

fn bound(hop_auth: bool, count: usize) -> Result<Vec<Node>> {
    let identities: Vec<Identity> = (0..count)
        .map(|_| Identity::generate())
        .collect::<Result<_>>()?;
    let mut trust = Trust::new(network_id(&identities[0].public()));
    for identity in &identities {
        trust.add(identity.public(), true, true);
    }
    identities
        .into_iter()
        .map(|identity| {
            let addresses = [SocketAddr::from(([127, 0, 0, 1], 0))];
            if hop_auth {
                Node::bind(identity, trust.clone(), &addresses)
            } else {
                Node::bind_trusted_lab(identity, trust.clone(), &addresses)
            }
        })
        .collect()
}

#[test]
fn discovered_address_authenticates_a_trusted_identity_and_carries_data() -> Result<()> {
    let mut nodes = bound(true, 2)?;
    let target = nodes[1].id();
    let address = nodes[1].addresses()?[0];
    // A trusts B's identity only: the configured dial entry refuses the very same tuple.
    assert!(!nodes[0].transports.neighbors.contains_key(&target));
    assert!(matches!(
        nodes[0].begin_neighbor_at(target, address, WALL, 0),
        Err(Error::Invalid("UNCONFIGURED_ENDPOINT"))
    ));

    let attempt = nodes[0].begin_discovered_neighbor(target, address, WALL, 0)?;
    let neighbor = &nodes[0].transports.neighbors[&target];
    assert!(neighbor.configured.is_empty());
    assert!(neighbor.validated.is_empty());
    // The untrusted tuple is not a send target, not a live link and not a path.
    assert!(nodes[0].endpoint(target, 0, None).is_err());
    assert!(!nodes[0].path_runtime.routes.contains_key(&target));
    assert!(nodes[0].neighbor_epoch(target).is_none());
    assert!(!nodes[0].is_active(attempt, 0));
    assert_eq!(nodes[0].path_runtime.paths.path_count(), 0);

    pump(&mut nodes, 0)?;
    let epoch = nodes[0]
        .neighbor_epoch(target)
        .ok_or(Error::Invalid("DISCOVERED_NEIGHBOR_NOT_AUTHENTICATED"))?;
    assert_eq!(nodes[1].neighbor_epoch(nodes[0].id()), Some(epoch));
    // A direct discovered-entry call has no DHT admission provenance, even after real Hop READY.
    let counters = nodes[0].statistics_snapshot(WALL, 0);
    assert_eq!(
        counters.counters[crate::telemetry::Counter::DiscoveryCandidatesAuthenticated as usize],
        0
    );
    assert_eq!(
        counters.counters[crate::telemetry::Counter::CandidateToPathSuccess as usize],
        0
    );
    assert!(nodes[0].transports.neighbors[&target].configured.is_empty());
    assert_eq!(nodes[0].endpoint(target, 0, None)?, address);
    // The authenticated install path publishes the control route, not the discovered entry.
    assert!(nodes[0].path_runtime.routes.contains_key(&target));
    session(&mut nodes, 0, 1, 0)?;
    let route = path(&mut nodes, &[0, 1], 0)?;
    let packet = ipv4(b"discovered neighbor carries authenticated data");
    nodes[0].send_ip(route, &packet, 8, None, 0)?;
    pump(&mut nodes, 0)?;
    assert_eq!(
        nodes[1].receive_ip().map(|received| received.packet),
        Some(packet)
    );
    let counters = nodes[0].statistics_snapshot(WALL, 0);
    assert_eq!(
        counters.counters[crate::telemetry::Counter::DiscoveryCandidatesAuthenticated as usize],
        0
    );
    assert_eq!(
        counters.counters[crate::telemetry::Counter::CandidateToPathSuccess as usize],
        0
    );
    Ok(())
}

#[test]
fn unknown_self_unusable_or_foreign_addresses_grant_nothing() -> Result<()> {
    let mut nodes = bound(true, 3)?;
    let (a, b, c) = (nodes[0].id(), nodes[1].id(), nodes[2].id());
    let b_address = nodes[1].addresses()?[0];
    let c_address = nodes[2].addresses()?[0];
    assert!(matches!(
        nodes[0].begin_discovered_neighbor(a, b_address, WALL, 0),
        Err(Error::Connectivity(
            bee_core::ConnectivityError::DiscoveredNeighborSelf
        ))
    ));
    // A node with its own key pair but no membership in Trust.
    let stranger = Identity::generate()?;
    assert!(matches!(
        nodes[0].begin_discovered_neighbor(stranger.id(), b_address, WALL, 0),
        Err(Error::Rpc(RpcFailure::NotAuthorized))
    ));
    // A wildcard, a group and a port-0 tuple are never dialable, so no lookup result can name
    // one; a concrete unicast address is an ordinary candidate the policy admits.
    for text in ["0.0.0.0:7", "224.0.0.1:7", "255.255.255.255:7"] {
        let result = nodes[0].begin_discovered_neighbor(b, text.parse().unwrap(), WALL, 0);
        assert!(
            matches!(
                result,
                Err(Error::Connectivity(
                    bee_core::ConnectivityError::DiscoveredNeighborBadAddress
                ))
            ),
            "{text}: {result:?}"
        );
    }
    // A port-0 tuple is refused by the same address gate, before it can occupy a table.
    assert!(matches!(
        nodes[0].begin_discovered_neighbor(b, "127.0.0.1:0".parse().unwrap(), WALL, 0),
        Err(Error::Connectivity(
            bee_core::ConnectivityError::DiscoveredNeighborBadAddress
        ))
    ));
    // Our own bound socket is never a remote transport, even for another trusted identity.
    let own = nodes[0].addresses()?[0];
    assert!(matches!(
        nodes[0].begin_discovered_neighbor(b, own, WALL, 0),
        Err(Error::Connectivity(
            bee_core::ConnectivityError::DiscoveredNeighborBadAddress
        ))
    ));
    // A tuple that already belongs to another Peer is never re-claimed.
    nodes[0].add_peer(c, vec![c_address])?;
    assert!(matches!(
        nodes[0].begin_discovered_neighbor(b, c_address, WALL, 0),
        Err(Error::Connectivity(
            bee_core::ConnectivityError::DiscoveredNeighborCrossPeer
        ))
    ));
    assert_eq!(
        nodes[0].transports.neighbors.len(),
        1,
        "no placeholder left behind"
    );
    assert!(!nodes[0].path_runtime.routes.contains_key(&b));
    assert!(
        !nodes[0]
            .session_engine
            .handshakes
            .values()
            .any(|h| h.peer == b)
    );

    // A healthy Neighbor keeps its configured tuple and its Hop epoch while another Peer is still
    // only being attempted through the discovered entry.
    nodes[0].begin_neighbor(c, WALL, 0)?;
    pump(&mut nodes, 0)?;
    let hop = nodes[0]
        .neighbor_epoch(c)
        .ok_or(Error::Invalid("NEIGHBOR_SETUP_FAILED"))?;
    let validated = nodes[0].transports.neighbors[&c].validated.clone();
    nodes[0].begin_discovered_neighbor(b, b_address, WALL, 0)?;
    assert_eq!(nodes[0].neighbor_epoch(c), Some(hop));
    assert_eq!(nodes[0].transports.neighbors[&c].validated, validated);
    assert!(
        nodes[0].transports.neighbors[&c]
            .configured
            .contains(&c_address)
    );
    assert_eq!(nodes[0].transports.neighbors.len(), 2);

    // The trusted-lab policy has no per-hop authentication to attach an attempt to.
    let mut lab = bound(false, 2)?;
    let peer = lab[1].id();
    let address = lab[1].addresses()?[0];
    assert!(matches!(
        lab[0].begin_discovered_neighbor(peer, address, WALL, 0),
        Err(Error::Connectivity(
            bee_core::ConnectivityError::DiscoveredNeighborUnsupported
        ))
    ));
    assert!(lab[0].transports.neighbors.is_empty());
    Ok(())
}

#[test]
fn crossed_discovery_converges_on_one_neighbor_epoch() -> Result<()> {
    let mut nodes = bound(true, 2)?;
    let (a, b) = (nodes[0].id(), nodes[1].id());
    let (a_address, b_address) = (nodes[0].addresses()?[0], nodes[1].addresses()?[0]);
    // Both sides look each other up before either attempt is answered.
    nodes[0].begin_discovered_neighbor(b, b_address, WALL, 0)?;
    nodes[1].begin_discovered_neighbor(a, a_address, WALL, 0)?;
    pump(&mut nodes, 0)?;
    let epoch = nodes[0]
        .neighbor_epoch(b)
        .ok_or(Error::Invalid("CROSSED_DISCOVERY_NOT_AUTHENTICATED"))?;
    assert_eq!(nodes[1].neighbor_epoch(a), Some(epoch));
    assert_eq!(nodes[0].endpoint(b, 0, None)?, b_address);
    assert_eq!(nodes[1].endpoint(a, 0, None)?, a_address);
    // The crossed half is dropped instead of installing a second Hop epoch for the pair.
    assert_eq!(nodes[0].session_engine.hop_keys.len(), 1);
    assert_eq!(nodes[1].session_engine.hop_keys.len(), 1);
    session(&mut nodes, 0, 1, 0)?;
    let route = path(&mut nodes, &[0, 1], 0)?;
    let packet = ipv4(b"crossed discovery converges on one hop epoch");
    nodes[0].send_ip(route, &packet, 8, None, 0)?;
    pump(&mut nodes, 0)?;
    assert_eq!(
        nodes[1].receive_ip().map(|received| received.packet),
        Some(packet)
    );
    Ok(())
}

#[test]
fn an_active_hop_refuses_lookup_results_without_touching_its_state() -> Result<()> {
    let mut nodes = bound(true, 2)?;
    let target = nodes[1].id();
    let address = nodes[1].addresses()?[0];
    nodes[0].begin_discovered_neighbor(target, address, WALL, 0)?;
    pump(&mut nodes, 0)?;
    session(&mut nodes, 0, 1, 0)?;
    let route = path(&mut nodes, &[0, 1], 0)?;
    let hop = nodes[0]
        .neighbor_epoch(target)
        .ok_or(Error::Invalid("NEIGHBOR_SETUP_FAILED"))?;
    let epoch = nodes[0]
        .session_epoch(target)
        .ok_or(Error::Invalid("SESSION_SETUP_FAILED"))?;
    let before = nodes[0].send_ip(route, &ipv4(b"before"), 8, None, 0)?;
    let before = bee_wire::DataHeader::decode(&before)?.counter;
    pump(&mut nodes, 0)?;
    assert!(nodes[1].receive_ip().is_some());

    // Repeating the same lookup result, with the true address or with a bad one, must neither
    // re-key the Hop nor replace the Session, the tuple table or the Counter.
    for repeat in [address, "192.0.2.1:7".parse().unwrap()] {
        assert!(matches!(
            nodes[0].begin_discovered_neighbor(target, repeat, WALL, 0),
            Err(Error::Connectivity(
                bee_core::ConnectivityError::DiscoveredNeighborAlreadyActive
            ))
        ));
    }
    assert_eq!(nodes[0].neighbor_epoch(target), Some(hop));
    assert_eq!(nodes[0].session_epoch(target), Some(epoch));
    assert_eq!(nodes[0].transports.neighbors[&target].endpoints.len(), 1);
    assert!(
        !nodes[0]
            .session_engine
            .handshakes
            .values()
            .any(|h| h.peer == target)
    );
    let after = nodes[0].send_ip(route, &ipv4(b"after"), 8, None, 0)?;
    assert_eq!(bee_wire::DataHeader::decode(&after)?.counter, before + 1);
    pump(&mut nodes, 0)?;
    assert!(nodes[1].receive_ip().is_some());
    Ok(())
}

#[test]
fn failed_initial_send_rolls_back_only_its_discovered_attempt() -> Result<()> {
    let mut nodes = bound(true, 3)?;
    let (first, second) = (nodes[1].id(), nodes[2].id());
    let (first_address, second_address) = (nodes[1].addresses()?[0], nodes[2].addresses()?[0]);

    let first_handshake = nodes[0].begin_discovered_neighbor(first, first_address, WALL, 0)?;
    assert_eq!(nodes[0].pending.len(), 1);
    let (&first_message, pending) = nodes[0].pending.iter().next().unwrap();
    let first_packet = pending.packet.bytes.clone();
    let sent = nodes[0].stats.udp_sent_frames;

    // Exhaust the shared node budget after the first attempt, before the second transmit.
    nodes[0].output.tokens = 0;
    assert!(matches!(
        nodes[0].begin_discovered_neighbor(second, second_address, WALL, 0),
        Err(Error::Transport(bee_core::TransportError::OutputLimited))
    ));
    assert_eq!(nodes[0].stats.udp_sent_frames, sent);
    assert_eq!(nodes[0].pending.len(), 1);
    assert_eq!(nodes[0].pending[&first_message].packet.bytes, first_packet);
    assert_eq!(nodes[0].pending[&first_message].packet.next, first);
    assert!(
        nodes[0]
            .session_engine
            .handshakes
            .contains_key(&first_handshake)
    );
    assert!(
        !nodes[0]
            .session_engine
            .handshakes
            .values()
            .any(|h| h.peer == second)
    );
    assert!(!nodes[0].transports.neighbors.contains_key(&second));
    assert!(!nodes[0].path_runtime.routes.contains_key(&second));
    assert_eq!(nodes[0].tuple_owner(second_address), None);
    Ok(())
}

#[test]
fn refused_and_expired_attempts_keep_no_transport_hop_or_live_attempt() -> Result<()> {
    let mut nodes = bound(true, 2)?;
    let target = nodes[1].id();
    let address = nodes[1].addresses()?[0];
    let live = nodes[0].begin_discovered_neighbor(target, address, WALL, 0)?;
    // The existing per-peer budget refuses a second attempt and never replaces the live one.
    assert!(matches!(
        nodes[0].begin_discovered_neighbor(target, address, WALL, 0),
        Err(Error::Invalid("HOP_HANDSHAKE_BUSY"))
    ));
    assert!(nodes[0].session_engine.handshakes.contains_key(&live));
    assert!(!nodes[0].path_runtime.routes.contains_key(&target));
    assert!(nodes[0].neighbor_epoch(target).is_none());
    assert!(nodes[0].endpoint(target, 0, None).is_err());

    // Past the half-open deadline with no answer: attempt, tuple and placeholder are all gone.
    pump(&mut nodes, 11_000)?;
    assert!(!nodes[0].session_engine.handshakes.contains_key(&live));
    assert!(nodes[0].neighbor_epoch(target).is_none());
    assert!(!nodes[0].path_runtime.routes.contains_key(&target));
    assert!(nodes[0].endpoint(target, 11_000, None).is_err());
    assert!(!nodes[0].transports.neighbors.contains_key(&target));
    assert_eq!(nodes[0].path_runtime.paths.path_count(), 0);
    Ok(())
}
