//! 跨平台 Peering 测试辅助：绑定成员与初始化独立治理状态。

use super::*;
use bee_core::{
    PeerContextId,
    identity::Identity,
    membership::{Ticket, TicketClaims},
};
use std::path::Path;

pub(crate) const WALL: u64 = 10_000;

pub(crate) fn bind_member(dir: &Path, identity: Identity, ticket: &Ticket, root: [u8; 32], name: &str) -> Node {
    let sequence_file = dir.join(name);
    let initialize = !sequence_file.with_extension("management").exists();
    let mut node = Node::bind_member(
        identity,
        crate::enrollment::Config {
            ticket: ticket.clone(),
            authorities: vec![root],
            management: bee_local_config::management_store::Config {
                state_file: sequence_file.with_extension("management"),
                governance_public: root,
                realm: [1; 16].try_into().unwrap(),
                epoch: 1,
                initialize,
            },
            sequence_file,
        },
        &["127.0.0.1:0".parse().unwrap()],
        crate::Limits::default(),
        WALL,
        0,
    )
    .unwrap();
    if !node.management_state().unwrap().claims().is_empty() {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        loop {
            node.management_tick(WALL, bee_core::ipam::OBSERVE_MS).unwrap();
            if node.address_view().is_some_and(|view| !view.entries.is_empty()) {
                break;
            }
            assert!(std::time::Instant::now() < deadline);
            std::thread::yield_now();
        }
    }
    node
}

pub(crate) fn setup_with_roots(
    dir: &Path,
    a_root: Identity,
    b_root: Identity,
    _declarations: Option<()>,
) -> ([Node; 2], PeerContextId, Identity, Ticket) {
    let a = Identity::generate().unwrap();
    let b = Identity::generate().unwrap();
    let a_id = ([1; 6], a.id());
    let b_id = ([2; 6], b.id());
    let ticket = |issuer: &Identity, network, subject| {
        Ticket::sign(
            TicketClaims {
                network,
                subject,
                revision: 1,
                not_before: WALL,
                expires: u64::MAX,
                relay: false,
                data: true,
                revoked: false,
            },
            issuer,
        )
        .unwrap()
    };
    let a_ticket = ticket(&a_root, a_id.0, a.public());
    let b_ticket = ticket(&b_root, b_id.0, b.public());
    let a = bind_member(dir, a, &a_ticket, a_root.public(), "a");
    let b = bind_member(dir, b, &b_ticket, b_root.public(), "b");
    let context = PeerContextId::derive(a_id, b_id).unwrap();
    ([a, b], context, a_root, a_ticket)
}
