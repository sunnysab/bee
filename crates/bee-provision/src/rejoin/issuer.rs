use super::{Context, Proof, Request, encode_bundle, hash};
use bee_core::RpcFailure;
use bee_core::{
    Error, NodeId, Result,
    identity::{Identity, node_id},
    management::{Action, AddMember, Op, OperationClaims, RemoveMember, State},
    membership::Ticket,
};
use bee_local_config::management_store::Store;
use std::{path::PathBuf, time::Instant};

/// The administrator selects the current, independently trusted management store.
pub struct IssueConfig {
    pub state_file: PathBuf,
    pub owner: NodeId,
    pub context: Context,
}

/// Revoke the old member and durably enroll a previously unused identity.
///
/// A successful commit consumes that identity even if subsequent proof output fails.
/// Retrying the same request must therefore fail with `REJOIN_IDENTITY_REUSED`.
pub fn issue(
    request: &[u8],
    ticket: Ticket,
    config: IssueConfig,
    governance: &Identity,
    wall: u64,
) -> Result<Vec<u8>> {
    let started = Instant::now();
    config.context.validate()?;
    let request = Request::decode(request)?;
    let context = &config.context;
    if governance.public() != context.governance_public
        || request.network != context.network
        || request.epoch != context.epoch
        || request.realm != context.realm
        || request.old_node != context.old_node
    {
        return Err(Error::Rpc(RpcFailure::RejoinContextMismatch));
    }
    ticket.verify(context.network, &context.authorities, wall)?;
    if ticket.claims.subject != request.new_public
        || ticket.claims.revoked
        || ticket.claims.expires == u64::MAX
    {
        return Err(Error::Rpc(RpcFailure::RejoinContextMismatch));
    }
    let expires = wall
        .checked_add(60)
        .filter(|expires| *expires != u64::MAX)
        .ok_or(Error::Rpc(RpcFailure::RejoinSessionExpired))?;
    let mut store = Store::open(
        &config.state_file,
        context.network,
        config.owner,
        context.governance_public,
        context.epoch,
        false,
    )?;
    let current = store.state()?;
    if current.is_unavailable()
        || current.network() != context.network
        || current.root() != context.governance_public
        || current.epoch() != context.epoch
    {
        return Err(Error::Rpc(RpcFailure::RejoinContextMismatch));
    }
    let new_node = node_id(&request.new_public);
    if current.has_member_history(&new_node) {
        return Err(Error::Rpc(RpcFailure::RejoinIdentityReused));
    }

    // Check both operations on a private candidate before making either durable.
    let mut candidate = current.clone();
    if candidate.member(&context.old_node, wall).is_some() {
        apply(
            &mut candidate,
            governance,
            wall,
            expires,
            Action::RemoveMember(RemoveMember {
                node: context.old_node,
            }),
        )?;
    }
    apply(
        &mut candidate,
        governance,
        wall,
        expires,
        Action::AddMember(AddMember {
            group: None,
            node: new_node,
            expires: ticket.claims.expires,
            relay: ticket.claims.relay,
            data: ticket.claims.data,
        }),
    )?;
    ensure_live(started, wall, expires, &ticket, context)?;
    store.commit(candidate)?;

    // Snapshot only the actual durable state, never a caller-provided checkpoint.
    let mut durable = store.state()?.clone();
    let snapshot = durable.compact(governance)?;
    let proof = Proof {
        request,
        ticket_hash: hash(&ticket.encode()?),
        snapshot_hash: hash(&snapshot),
        head: durable.head(),
        digest: durable.digest()?,
        issued: wall,
        expires,
    };
    let bundle = encode_bundle(&proof, governance, &ticket, &snapshot)?;
    ensure_live(started, wall, expires, &ticket, context)?;
    Ok(bundle)
}

fn ensure_live(
    started: Instant,
    wall: u64,
    expires: u64,
    ticket: &Ticket,
    context: &Context,
) -> Result<()> {
    let elapsed = started.elapsed();
    let now = wall
        .checked_add(elapsed.as_secs())
        .ok_or(Error::Rpc(RpcFailure::RejoinSessionExpired))?;
    if elapsed >= super::SESSION_LIMIT || now >= expires {
        return Err(Error::Rpc(RpcFailure::RejoinSessionExpired));
    }
    ticket.verify(context.network, &context.authorities, now)
}

fn apply(
    state: &mut State,
    governance: &Identity,
    wall: u64,
    expires: u64,
    action: Action,
) -> Result<()> {
    state
        .head()
        .0
        .checked_add(1)
        .ok_or(Error::Rpc(RpcFailure::ManagementHeadSequenceExhausted))?;
    let claims = OperationClaims {
        network: state.network(),
        epoch: state.epoch(),
        author_seq: state.next_root_sequence()?,
        issued: wall,
        expires,
        capability_proof: bee_core::management::OpId::NONE,
        parents: Vec::new(),
    };
    let op = Op::signed(governance, claims, action)?;
    let commit = state.prepare(op, governance, wall)?;
    state.accept(commit)?;
    Ok(())
}
