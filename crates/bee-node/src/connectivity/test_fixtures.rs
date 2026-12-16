//! 供回环和隔离网络测试共享的成员票据与治理状态。
use bee_core::{
    NetworkId, NodeId, Result,
    identity::Identity,
    management::{self as gov, Action, Op, OperationClaims, PERMANENT, State},
    membership::{Ticket, TicketClaims},
};
use std::{net::Ipv4Addr, path::PathBuf};

pub(super) fn member_ticket(
    network: NetworkId,
    subject: [u8; 32],
    authority: &Identity,
    not_before: u64,
    expires: u64,
) -> Result<Ticket> {
    Ticket::sign(
        TicketClaims {
            network,
            subject,
            revision: 1,
            not_before,
            expires,
            relay: true,
            data: true,
            revoked: false,
        },
        authority,
    )
}

/// Grant only the listed members, with explicit packet addresses and connectivity permissions.
pub(super) fn management_state(
    root: &Identity,
    network: NetworkId,
    members: &[(NodeId, Ipv4Addr)],
    publish: bool,
) -> Result<State> {
    let mut state = State::new(network, root.public(), 1)?;
    let mut apply = |action| -> Result<()> {
        let op = Op::signed(
            root,
            OperationClaims {
                network,
                epoch: 1,
                author_seq: state.next_root_sequence()?,
                issued: crate::experiment::WALL,
                expires: PERMANENT,
                capability_proof: bee_core::management::OpId::NONE,
                parents: vec![],
            },
            action,
        )?;
        let commit = state.prepare(op, root, crate::experiment::WALL)?;
        state.accept(commit)?;
        Ok(())
    };
    apply(Action::SetIpPool(gov::SetIpPool {
        pool: [1; 16].try_into().unwrap(),
        realm: [1; 16].try_into().unwrap(),
        address: Ipv4Addr::new(10, 0, 0, 0).into(),
        prefix_len: 24,
        kind: gov::PoolKind::Member,
        lease_secs: 3600,
    }))?;
    for (i, &(node, address)) in members.iter().enumerate() {
        apply(Action::AddMember(gov::AddMember {
            group: None,
            node,
            expires: PERMANENT,
            relay: true,
            data: true,
        }))?;
        apply(Action::SetConnectivityPolicy(gov::SetConnectivityPolicy {
            node,
            mapping_allow: publish,
            dht_allow: if publish {
                gov::DhtMode::Announce
            } else {
                gov::DhtMode::Lookup
            },
        }))?;
        apply(Action::ReserveAddress(gov::ReserveAddress {
            claim: gov::AddressClaimId::try_from(node)?,
            realm: [1; 16].try_into().unwrap(),
            pool: [1; 16].try_into().unwrap(),
            node,
            address: address.into(),
            kind: gov::AddressClaimKind::Static,
            generation: 1,
            valid_until: PERMANENT,
        }))?;
        for (j, &(peer, _)) in members.iter().enumerate() {
            let mut rule = [0; 16];
            rule[..8].copy_from_slice(&(i as u64 + 1).to_be_bytes());
            rule[8..].copy_from_slice(&(j as u64 + 1).to_be_bytes());
            apply(Action::PutAclRule(gov::PutAclRule {
                rule: rule.try_into()?,
                subject: node,
                resource: gov::node_resource(&peer),
                effect: gov::Effect::Allow,
                valid_until: PERMANENT,
            }))?;
        }
    }
    Ok(state)
}

/// Persist through the production store before enrollment opens the management plane.
pub(super) fn management_config(
    state: &State,
    owner: NodeId,
    state_file: PathBuf,
) -> Result<bee_local_config::management_store::Config> {
    let mut config = bee_local_config::management_store::Config {
        state_file,
        governance_public: state.root(),
        epoch: state.epoch(),
        realm: [1; 16].try_into().unwrap(),
        initialize: true,
    };
    bee_local_config::management_store::initialize_rejoin(
        &config,
        state.network(),
        owner,
        state.clone(),
    )?;
    config.initialize = false;
    Ok(config)
}

/// Advance the real IPAM observation window and wait for its durable view, without sleeping.
pub(super) fn activate_addresses(nodes: &mut [crate::Node]) -> Result<u64> {
    let expected = nodes
        .iter()
        .map(|node| Ok(node.authorized_config()?.claims().len()))
        .collect::<Result<Vec<_>>>()?;
    let now = bee_core::ipam::OBSERVE_MS;
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
    loop {
        for node in nodes.iter_mut() {
            node.poll(crate::experiment::WALL, now)?;
        }
        if nodes.iter().zip(&expected).all(|(node, &count)| {
            node.access_gate
                .management_view
                .as_ref()
                .is_some_and(|view| view.active() && view.addresses.active().len() == count)
        }) {
            return Ok(now);
        }
        if std::time::Instant::now() >= deadline {
            return Err(bee_core::Error::Invalid(
                "FIXTURE_ADDRESS_ACTIVATION_TIMEOUT",
            ));
        }
        std::thread::yield_now();
    }
}
