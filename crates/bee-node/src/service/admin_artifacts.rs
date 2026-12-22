//! Admin-only adapters for Authority tickets and the fresh-identity rejoin owner.
use super::{
    control::MAX_INPUT,
    mgmt_api::{BAD, DENIED, UNAVAILABLE},
};
use crate::control_types::wire;
use crate::{
    Node,
    management_rpc::{
        OperationCommit, RejoinImported, RejoinInputFormat, RejoinPrepareState, RejoinPublishState, TicketAdmission,
        TicketAdmissionState, TicketInspection, TicketIssueState, hex,
    },
};
use bee_control_protocol::proto::{self, request::Operation, response::Outcome as Reply};
use bee_core::RpcFailure;
use bee_core::{
    Error, Result,
    identity::{Identity, node_id, verify_signature},
    management::{CommitId, State},
    membership::{TICKET_LEN, Ticket, TicketClaims},
};
use bee_local_config::authorization::Store;
use bee_provision::rejoin;
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};

const SIGNER_UNAVAILABLE: Error = Error::Rpc(RpcFailure::SignerUnavailable);
const TICKET_POP_DOMAIN: &[u8] = b"bee-admin-ticket-admit-v1\0";
// Keep space for the largest request ID, replay key and fixed import envelope.
const MAX_REJOIN_BYTES: usize = (MAX_INPUT - 768) / 4 * 3;

fn read_ticket(bytes: &[u8]) -> Result<Ticket> {
    if bytes.len() != TICKET_LEN {
        return Err(BAD);
    }
    Ticket::decode(bytes).map_err(|_| BAD)
}

pub(super) fn inspect(params: Operation, node: &Node, wall: u64) -> Result<Reply> {
    let Operation::TicketsInspect(params) = params else {
        return Err(BAD);
    };
    let ticket = read_ticket(&params.ticket.ok_or(BAD)?)?;
    let enrollment = node.enrollment.as_ref().ok_or(UNAVAILABLE)?;
    let verified = ticket.verify(node.trust.network, &enrollment.roots, wall).is_ok();
    let c = ticket.claims;
    Ok(Reply::TicketsInspect(wire(TicketInspection {
        subject: c.subject,
        network: c.network,
        revision: c.revision,
        valid_from: c.not_before,
        expires: c.expires,
        revoked: c.revoked,
        verified,
    })?))
}

fn admit_input(owner: &[u8; 32], ticket: &[u8]) -> Vec<u8> {
    let mut input = Vec::with_capacity(TICKET_POP_DOMAIN.len() + 64);
    input.extend_from_slice(TICKET_POP_DOMAIN);
    input.extend_from_slice(owner);
    input.extend_from_slice(&Sha256::digest(ticket));
    input
}

pub(super) fn admit(params: Operation, node: &mut Node, wall: u64, now: u64) -> Result<Reply> {
    let Operation::TicketsAdmit(params) = params else {
        return Err(BAD);
    };
    let encoded = params.ticket.ok_or(BAD)?;
    let subject_proof: [u8; 64] = wire(params.subject_proof.ok_or(BAD)?)?;
    let ticket = read_ticket(&encoded)?;
    let enrollment = node.enrollment.as_ref().ok_or(UNAVAILABLE)?;
    enrollment.authorization.ensure_healthy()?;
    ticket.verify(node.trust.network, &enrollment.roots, wall)?;
    if ticket.claims.revoked {
        return Err(BAD);
    }
    verify_signature(
        &ticket.claims.subject,
        &admit_input(&node.id(), &encoded),
        &subject_proof,
    )
    .map_err(|_| DENIED)?;
    let id = node_id(&ticket.claims.subject);
    if node.authorized_config()?.member(&id, wall).is_none() {
        return Err(DENIED);
    }
    let revision = ticket.claims.revision;
    if let Err(err) = node.admit_member_ticket(ticket, wall, now) {
        if node
            .enrollment
            .as_ref()
            .is_some_and(|e| e.authorization.ensure_healthy().is_err())
        {
            return Err(bee_core::UncertainOperation::Management.caused_by(err));
        }
        return Err(err);
    }
    Ok(Reply::TicketsAdmit(wire(TicketAdmission {
        node: id,
        revision,
        state: TicketAdmissionState::AdmittedLocal,
    })?))
}

pub(super) fn issuance(params: Operation, revoke: bool, network: [u8; 6]) -> Result<([u8; 32], TicketClaims)> {
    let (authority_ref, c) = match params {
        Operation::TicketsIssue(p) if !revoke => (p.authority_ref, p.claims),
        Operation::TicketsRevoke(p) if revoke => (p.authority_ref, p.claims),
        _ => return Err(BAD),
    };
    let authority_ref: [u8; 32] = wire(authority_ref.ok_or(BAD)?)?;
    let c = c.ok_or(BAD)?;
    if revoke && (c.relay.is_some() || c.data.is_some()) {
        return Err(BAD);
    }
    let claim_network: [u8; 6] = wire(c.network.ok_or(BAD)?)?;
    let subject: [u8; 32] = wire(c.subject.ok_or(BAD)?)?;
    let revision = c.revision.ok_or(BAD)?;
    let valid_from = c.valid_from.ok_or(BAD)?;
    let expires = c.expires.ok_or(BAD)?;
    if authority_ref == [0; 32]
        || claim_network != network
        || subject == [0; 32]
        || revision == 0
        // Online issuance stays time-limited; permanent certificates are issued offline.
        || expires == u64::MAX
        || expires <= valid_from
        || expires - valid_from > 3600
    {
        return Err(BAD);
    }
    Ok((
        authority_ref,
        TicketClaims {
            network,
            subject,
            revision,
            not_before: valid_from,
            expires,
            relay: if revoke { false } else { c.relay.ok_or(BAD)? },
            data: if revoke { false } else { c.data.ok_or(BAD)? },
            revoked: revoke,
        },
    ))
}

pub(super) struct Authority {
    signer: Identity,
    ledger: Store,
}

impl Authority {
    pub fn open(directory: &Path, network: [u8; 6], signer: Identity, initialize: bool) -> Result<Self> {
        let ledger = Store::open_authority(&directory.join("authority-issuance"), network, signer.id(), initialize)?;
        Ok(Self { signer, ledger })
    }

    pub fn recover(&self, authority_ref: [u8; 32], claims: &TicketClaims, digest: &[u8], wall: u64) -> Option<Vec<u8>> {
        if self.signer.public() != authority_ref || claims.not_before > wall || wall >= claims.expires {
            return None;
        }
        let entry = self.ledger.entry(&node_id(&claims.subject)).ok()??;
        if &entry.ticket.claims != claims || entry.ticket.issuer != authority_ref {
            return None;
        }
        let encoded = entry.ticket.encode().ok()?;
        (Sha256::digest(&encoded).as_slice() == digest).then(|| encoded.to_vec())
    }

    pub fn sign(&mut self, authority_ref: [u8; 32], claims: TicketClaims, wall: u64) -> Result<proto::TicketIssuance> {
        if self.signer.public() != authority_ref {
            return Err(SIGNER_UNAVAILABLE);
        }
        self.ledger.ensure_healthy().map_err(|_| SIGNER_UNAVAILABLE)?;
        if claims.not_before > wall || wall >= claims.expires {
            return Err(BAD);
        }
        let revision = claims.revision;
        let revoked = claims.revoked;
        let ticket = Ticket::sign(claims, &self.signer)?;
        let encoded = ticket.encode()?;
        if let Err(error) = self.ledger.remember(ticket, false, false, false) {
            if self.ledger.ensure_healthy().is_err() {
                return Err(bee_core::UncertainOperation::Management.caused_by(error));
            }
            return Err(error);
        }
        let ticket_sha256 = Sha256::digest(&encoded).to_vec();
        Ok(proto::TicketIssuance {
            ticket: Some(encoded),
            ticket_sha256: Some(ticket_sha256),
            revision: Some(revision),
            state: Some(wire(if revoked {
                TicketIssueState::Revoked
            } else {
                TicketIssueState::Issued
            })?),
        })
    }
}

pub(super) struct Rejoin {
    target_parent: PathBuf,
    attempt: Option<Attempt>,
}

struct Attempt {
    id: [u8; 16],
    admin: [u8; 32],
    session: rejoin::Session,
    checkpoint: (u64, CommitId),
    root: [u8; 32],
    epoch: u64,
}

impl Rejoin {
    pub fn new(target_parent: PathBuf) -> Self {
        Self {
            target_parent,
            attempt: None,
        }
    }

    pub fn request(&self, id: [u8; 16], admin: [u8; 32]) -> Option<Vec<u8>> {
        let attempt = self.attempt.as_ref()?;
        (attempt.id == id && attempt.admin == admin && !attempt.session.expired())
            .then(|| attempt.session.request().to_vec())
    }

    pub fn expire(&mut self) {
        if self.attempt.as_ref().is_some_and(|a| a.session.expired()) {
            self.attempt = None;
        }
    }

    pub fn prepare(&mut self, params: Operation, node: &Node, state: &State, admin: [u8; 32]) -> Result<Reply> {
        let Operation::RejoinPrepare(p) = params else {
            return Err(BAD);
        };
        let checkpoint_id: Option<CommitId> = wire(p.checkpoint_id)?;
        let checkpoint = state.head();
        if checkpoint_id.is_some_and(|id| id != checkpoint.1) {
            return Err(Error::Rpc(RpcFailure::StaleVersion));
        }
        self.expire();
        if self.attempt.is_some() {
            return Err(Error::Rpc(RpcFailure::RejoinBusy));
        }
        let realm = node.config_realm().ok_or(UNAVAILABLE)?;
        let enrollment = node.enrollment.as_ref().ok_or(UNAVAILABLE)?;
        let id = bee_core::random()?;
        let session = rejoin::Session::begin(rejoin::Context {
            network: state.network(),
            governance_public: state.root(),
            epoch: state.epoch(),
            realm,
            old_node: node.id(),
            authorities: enrollment.roots.clone(),
        })?;
        let request = session.request().to_vec();
        self.attempt = Some(Attempt {
            id,
            admin,
            session,
            checkpoint,
            root: state.root(),
            epoch: state.epoch(),
        });
        Ok(Reply::RejoinPrepare(proto::RejoinPrepared {
            rejoin_id: Some(id.to_vec()),
            request: Some(request),
            state: Some(wire(RejoinPrepareState::Prepared)?),
            requirements: Some(proto::RejoinRequirements {
                input_format: Some(wire(RejoinInputFormat::Rjnb)?),
                max_package_bytes: Some(MAX_REJOIN_BYTES as u64),
                live_seconds: Some(60),
                checkpoint_id: Some(wire(checkpoint.1)?),
            }),
        }))
    }

    pub fn import(
        &mut self,
        params: Operation,
        state: &State,
        admin: [u8; 32],
        wall: u64,
    ) -> Result<impl FnOnce() -> Result<Reply> + use<>> {
        let Operation::RejoinImport(params) = params else {
            return Err(BAD);
        };
        let rejoin_id: [u8; 16] = wire(params.rejoin_id.ok_or(BAD)?)?;
        let bytes = params.package.ok_or(BAD)?;
        if bytes.len().div_ceil(3) > MAX_REJOIN_BYTES.div_ceil(3) {
            return Err(Error::Rpc(RpcFailure::RequestTooLarge));
        }
        if bytes.len() > MAX_REJOIN_BYTES {
            return Err(BAD);
        }
        self.expire();
        let Some(attempt) = self.attempt.as_ref().filter(|a| a.id == rejoin_id && a.admin == admin) else {
            return Err(Error::Rpc(RpcFailure::NotFound));
        };
        if attempt.root != state.root() || attempt.epoch != state.epoch() {
            return Err(Error::Rpc(RpcFailure::StaleVersion));
        }
        let attempt = self.attempt.take().expect("checked attempt");
        let directory = format!("rejoin-{}", hex(&attempt.id));
        let target = self.target_parent.join(&directory);
        Ok(move || {
            let (published, head) = attempt
                .session
                .complete_after(&bytes, wall, &target, attempt.checkpoint)?;
            Ok(Reply::RejoinImport(wire(RejoinImported {
                state: RejoinPublishState::Published,
                owner: published.owner,
                head: OperationCommit {
                    seq: head.0,
                    commit_id: head.1,
                },
                directory,
            })?))
        })
    }
}
