//! Regression tests for the PATH budget precheck ordering in `Node::check_path_budget`.
//!
//! Missing adjacency and an undersized carrier are two different local faults. Every relevant
//! Neighbor is resolved first, so an unknown Neighbor can never be reported as an MTU violation,
//! and the budget comparison happens only on Neighbors that really exist.
use crate::experiment::{WALL, session, setup_hop};
use mesh_core::{Error, NodeId, control::Request};

fn request(hops: Vec<NodeId>, frame_budget: u16) -> Request {
    Request {
        path: [1; 16],
        generation: 1,
        epoch: [2; 16],
        source: hops[0],
        target: *hops.last().expect("path has a target"),
        hops,
        lease: 60,
        policy_hint: 0,
        frame_budget,
    }
}

/// A ready end-to-end Session through the Relay is not a direct Neighbor, so a direct install
/// must keep the existing NO_NEIGHBOR answer instead of becoming an MTU error.
#[test]
fn session_ready_through_the_relay_does_not_create_a_direct_neighbor() {
    let mut nodes = setup_hop(3, &[(0, 1), (1, 2)], false).unwrap();
    session(&mut nodes, 0, 2, 0).unwrap();
    let hops = vec![nodes[0].id(), nodes[2].id()];
    let before = nodes[0].stats.udp_sent_frames;
    let result = nodes[0].install(hops, 60, WALL, 0);
    assert!(
        matches!(result, Err(Error::Invalid("NO_NEIGHBOR"))),
        "actual: {result:?}"
    );
    assert_eq!(nodes[0].resources().paths, 0);
    assert_eq!(nodes[0].resources().labels, 0);
    assert_eq!(nodes[0].stats.udp_sent_frames, before);
}

/// A configured, validated Neighbor keeps its 1200B local budget: only an oversized request is
/// refused, and the refusal allocates no Path, no Label, no pending control and no wire output.
#[test]
fn configured_neighbor_budget_rejects_1201_and_1452_without_allocating() {
    for frame_budget in [1201u16, 1452] {
        let mut nodes = setup_hop(2, &[(0, 1)], false).unwrap();
        session(&mut nodes, 0, 1, 0).unwrap();
        let hops = vec![nodes[0].id(), nodes[1].id()];
        let before = nodes[0].stats.udp_sent_frames;
        let result = nodes[0].install_with_budget(hops, 60, frame_budget, WALL, 0);
        assert!(
            matches!(result, Err(Error::Invalid("PATH_MTU_EXCEEDED"))),
            "{frame_budget}: {result:?}"
        );
        assert_eq!(nodes[0].resources().paths, 0, "{frame_budget}");
        assert_eq!(nodes[0].resources().labels, 0, "{frame_budget}");
        assert!(nodes[0].pending.is_empty(), "{frame_budget}");
        assert_eq!(nodes[0].stats.udp_sent_frames, before, "{frame_budget}");
    }
    // The same configured, validated Neighbor accepts the 1200B default.
    let mut nodes = setup_hop(2, &[(0, 1)], false).unwrap();
    session(&mut nodes, 0, 1, 0).unwrap();
    let hops = vec![nodes[0].id(), nodes[1].id()];
    assert!(
        nodes[0]
            .install_with_budget(hops, 60, 1200, WALL, 0)
            .is_ok()
    );
}

/// A satisfied budget check is not an authorization: an unauthorized path stays uninstalled.
#[test]
fn satisfied_budget_never_activates_an_unauthorized_path() {
    let mut nodes = setup_hop(3, &[(0, 1), (1, 2)], false).unwrap();
    session(&mut nodes, 0, 2, 0).unwrap();
    let target = nodes[2].id();
    nodes[0].trust.members.get_mut(&target).unwrap().data = false;
    let hops = vec![nodes[0].id(), nodes[1].id(), target];
    let result = nodes[0].install(hops, 60, WALL, 0);
    assert!(
        matches!(result, Err(Error::Invalid("DATA_DENIED"))),
        "actual: {result:?}"
    );
    assert_eq!(nodes[0].resources().paths, 0);
    assert_eq!(nodes[0].resources().labels, 0);
    assert!(nodes[0].pending.is_empty());
}

/// Both faults at a middle hop: the previous Neighbor exists with a 1200B budget, the next one is
/// unknown. NO_NEIGHBOR wins, and only two real Neighbors can decide an MTU fault.
#[test]
fn missing_next_neighbor_outranks_an_undersized_previous_one() {
    let nodes = setup_hop(3, &[(0, 1)], false).unwrap();
    let hops = vec![nodes[0].id(), nodes[1].id(), nodes[2].id()];
    // 1472 exceeds the 1200B budget of the configured previous hop.
    let result = nodes[1].check_path_budget(&request(hops.clone(), 1472), 0);
    assert!(
        matches!(result, Err(Error::Invalid("NO_NEIGHBOR"))),
        "actual: {result:?}"
    );
    // A missing Neighbor alone stays NO_NEIGHBOR even when no budget is exceeded.
    let result = nodes[1].check_path_budget(&request(hops, 1200), 0);
    assert!(
        matches!(result, Err(Error::Invalid("NO_NEIGHBOR"))),
        "actual: {result:?}"
    );

    let nodes = setup_hop(3, &[(0, 1), (1, 2)], false).unwrap();
    let hops = vec![nodes[0].id(), nodes[1].id(), nodes[2].id()];
    // Both Neighbors exist, so the undersized carrier is the only remaining fault.
    let result = nodes[1].check_path_budget(&request(hops.clone(), 1452), 0);
    assert!(
        matches!(result, Err(Error::Invalid("PATH_MTU_EXCEEDED"))),
        "actual: {result:?}"
    );
    let result = nodes[1].check_path_budget(&request(hops, 1200), 0);
    assert!(result.is_ok(), "actual: {result:?}");
}
