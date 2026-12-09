use super::{Action, AddMember, Claims, Commit, Op, OpId, PERMANENT, State};
use crate::{NetworkId, NodeId, Result, identity::Identity};

pub(super) const NET: NetworkId = [0x7a; 32];
pub(super) const EPOCH: u64 = 1;

pub(super) fn root() -> Identity {
    Identity::fixture([0x11; 32], [0x22; 32], [0x33; 32])
}

pub(super) fn claims(seq: u64, at: u64, proof: OpId, mut parents: Vec<OpId>) -> Claims {
    parents.sort_unstable();
    Claims {
        network: NET,
        epoch: EPOCH,
        author_seq: seq,
        issued: at,
        expires: PERMANENT,
        capability_proof: proof,
        parents,
    }
}

pub(super) fn add_member(node: NodeId, expires: u64) -> Action {
    Action::AddMember(AddMember {
        node,
        expires,
        relay: true,
        data: true,
    })
}

/// 先校验提案，再用 root 签名并接纳提交。
pub(super) fn seal(
    state: &mut State,
    author: &Identity,
    claims: Claims,
    action: Action,
    at: u64,
) -> Result<Commit> {
    let op = Op::signed(author, claims, action)?;
    let commit = state.prepare(op, &root(), at)?;
    state.accept(commit.clone())?;
    Ok(commit)
}
