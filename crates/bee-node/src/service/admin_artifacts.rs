//! Admin-only adapters for Authority tickets and the fresh-identity rejoin owner.
use super::{
    control::MAX_INPUT,
    mgmt_api::{BAD, DENIED, UNAVAILABLE, typed},
};
use crate::{
    Node,
    management_rpc::{
        Decimal, Hex, OperationCommit, RejoinImported, RejoinInputFormat, RejoinPrepareState,
        RejoinPrepared, RejoinPublishState, RejoinRequirements, TicketAdmission,
        TicketAdmissionState, TicketInspection, TicketIssuance, TicketIssueState, decode_base64,
        hex, signing_input_base64,
    },
};
use bee_core::RpcFailure;
use bee_core::{
    Error, Result,
    identity::{Identity, node_id, verify_signature},
    management::{CommitId, State},
    membership::{TICKET_LEN, Ticket, TicketClaims},
};
use bee_local_config::authorization::Store;
use bee_provision::rejoin;
use serde::Deserialize;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};

const SIGNER_UNAVAILABLE: Error = Error::Rpc(RpcFailure::SignerUnavailable);
const TICKET_POP_DOMAIN: &[u8] = b"bee-admin-ticket-admit-v1\0";
// Keep space for the largest request ID, replay key and fixed import envelope.
const MAX_REJOIN_BYTES: usize = (MAX_INPUT - 768) / 4 * 3;

fn encode(value: impl serde::Serialize) -> Result<Value> {
    serde_json::to_value(value).map_err(|_| Error::Rpc(RpcFailure::Internal))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Inspect {
    ticket: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Admit {
    ticket: String,
    subject_proof: Hex<64>,
}

fn read_ticket(text: &str) -> Result<(Vec<u8>, Ticket)> {
    let bytes = decode_base64(text, TICKET_LEN)?;
    let ticket = Ticket::decode(&bytes).map_err(|_| BAD)?;
    Ok((bytes, ticket))
}

pub(super) fn inspect(params: Value, node: &Node, wall: u64) -> Result<Value> {
    let Inspect { ticket } = typed(params)?;
    let (_, ticket) = read_ticket(&ticket)?;
    let enrollment = node.enrollment.as_ref().ok_or(UNAVAILABLE)?;
    let verified = ticket
        .verify(node.trust.network, &enrollment.roots, wall)
        .is_ok();
    let c = ticket.claims;
    encode(TicketInspection {
        subject: c.subject,
        network: c.network,
        revision: c.revision,
        valid_from: c.not_before,
        expires: c.expires,
        revoked: c.revoked,
        verified,
    })
}

fn admit_input(owner: &[u8; 32], ticket: &[u8]) -> Vec<u8> {
    let mut input = Vec::with_capacity(TICKET_POP_DOMAIN.len() + 64);
    input.extend_from_slice(TICKET_POP_DOMAIN);
    input.extend_from_slice(owner);
    input.extend_from_slice(&Sha256::digest(ticket));
    input
}

pub(super) fn admit(params: Value, node: &mut Node, wall: u64, now: u64) -> Result<Value> {
    let Admit {
        ticket,
        subject_proof,
    } = typed(params)?;
    let (encoded, ticket) = read_ticket(&ticket)?;
    let enrollment = node.enrollment.as_ref().ok_or(UNAVAILABLE)?;
    enrollment.authorization.ensure_healthy()?;
    ticket.verify(node.trust.network, &enrollment.roots, wall)?;
    if ticket.claims.revoked {
        return Err(BAD);
    }
    verify_signature(
        &ticket.claims.subject,
        &admit_input(&node.id(), &encoded),
        &subject_proof.0,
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
    encode(TicketAdmission {
        node: id,
        revision,
        state: TicketAdmissionState::AdmittedLocal,
    })
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AuthorityInput {
    authority_ref: Hex<32>,
    claims: TicketParameters,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TicketParameters {
    network: Hex<6>,
    subject: Hex<32>,
    revision: Decimal,
    valid_from: Decimal,
    expires: Decimal,
    relay: Option<bool>,
    data: Option<bool>,
}

pub(super) fn issuance(
    params: Value,
    revoke: bool,
    network: [u8; 6],
) -> Result<([u8; 32], TicketClaims)> {
    if revoke && (params["claims"].get("relay").is_some() || params["claims"].get("data").is_some())
    {
        return Err(BAD);
    }
    let AuthorityInput {
        authority_ref,
        claims: c,
    } = typed(params)?;
    if authority_ref.0 == [0; 32]
        || c.network.0 != network
        || c.subject.0 == [0; 32]
        || c.revision.0 == 0
        // Online issuance stays time-limited; permanent certificates are issued offline.
        || c.expires.0 == u64::MAX
        || c.expires.0 <= c.valid_from.0
        || c.expires.0 - c.valid_from.0 > 3600
    {
        return Err(BAD);
    }
    Ok((
        authority_ref.0,
        TicketClaims {
            network,
            subject: c.subject.0,
            revision: c.revision.0,
            not_before: c.valid_from.0,
            expires: c.expires.0,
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
    pub fn open(
        directory: &Path,
        network: [u8; 6],
        signer: Identity,
        initialize: bool,
    ) -> Result<Self> {
        let ledger = Store::open_authority(
            &directory.join("authority-issuance"),
            network,
            signer.id(),
            initialize,
        )?;
        Ok(Self { signer, ledger })
    }

    pub fn recover(
        &self,
        authority_ref: [u8; 32],
        claims: &TicketClaims,
        digest: &str,
        wall: u64,
    ) -> Option<String> {
        if self.signer.public() != authority_ref
            || claims.not_before > wall
            || wall >= claims.expires
        {
            return None;
        }
        let entry = self.ledger.entry(&node_id(&claims.subject)).ok()??;
        if &entry.ticket.claims != claims || entry.ticket.issuer != authority_ref {
            return None;
        }
        let encoded = entry.ticket.encode().ok()?;
        (hex(&Sha256::digest(&encoded)) == digest).then(|| signing_input_base64(&encoded))
    }

    pub fn sign(
        &mut self,
        authority_ref: [u8; 32],
        claims: TicketClaims,
        wall: u64,
    ) -> Result<Value> {
        if self.signer.public() != authority_ref {
            return Err(SIGNER_UNAVAILABLE);
        }
        self.ledger
            .ensure_healthy()
            .map_err(|_| SIGNER_UNAVAILABLE)?;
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
        encode(TicketIssuance {
            ticket: Some(signing_input_base64(&encoded)),
            ticket_sha256: Sha256::digest(&encoded).into(),
            revision,
            state: if revoked {
                TicketIssueState::Revoked
            } else {
                TicketIssueState::Issued
            },
        })
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Prepare {
    checkpoint_id: Option<crate::management_rpc::Identifier<CommitId>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Import {
    rejoin_id: Hex<16>,
    package: String,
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

    pub fn request(&self, id: [u8; 16], admin: [u8; 32]) -> Option<String> {
        let attempt = self.attempt.as_ref()?;
        (attempt.id == id && attempt.admin == admin && !attempt.session.expired())
            .then(|| signing_input_base64(attempt.session.request()))
    }

    pub fn expire(&mut self) {
        if self.attempt.as_ref().is_some_and(|a| a.session.expired()) {
            self.attempt = None;
        }
    }

    pub fn prepare(
        &mut self,
        params: Value,
        node: &Node,
        state: &State,
        admin: [u8; 32],
    ) -> Result<Value> {
        let p: Prepare = typed(params)?;
        let checkpoint = state.head();
        if p.checkpoint_id.is_some_and(|id| id.0 != checkpoint.1) {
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
        let request = signing_input_base64(session.request());
        self.attempt = Some(Attempt {
            id,
            admin,
            session,
            checkpoint,
            root: state.root(),
            epoch: state.epoch(),
        });
        encode(RejoinPrepared {
            rejoin_id: id,
            request: Some(request),
            state: RejoinPrepareState::Prepared,
            requirements: RejoinRequirements {
                input_format: RejoinInputFormat::Rjnb,
                max_package_bytes: MAX_REJOIN_BYTES,
                live_seconds: 60,
                checkpoint_id: checkpoint.1,
            },
        })
    }

    pub fn import(
        &mut self,
        params: Value,
        state: &State,
        admin: [u8; 32],
        wall: u64,
    ) -> Result<impl FnOnce() -> Result<Value> + use<>> {
        let Import { rejoin_id, package } = typed(params)?;
        if package.len() > MAX_REJOIN_BYTES.div_ceil(3) * 4 {
            return Err(Error::Rpc(RpcFailure::RequestTooLarge));
        }
        let bytes = decode_base64(&package, MAX_REJOIN_BYTES)?;
        self.expire();
        let Some(attempt) = self
            .attempt
            .as_ref()
            .filter(|a| a.id == rejoin_id.0 && a.admin == admin)
        else {
            return Err(Error::Rpc(RpcFailure::NotFound));
        };
        if attempt.root != state.root() || attempt.epoch != state.epoch() {
            return Err(Error::Rpc(RpcFailure::StaleVersion));
        }
        let attempt = self.attempt.take().expect("checked attempt");
        let directory = format!("rejoin-{}", hex(&attempt.id));
        let target = self.target_parent.join(&directory);
        Ok(move || {
            let (published, head) =
                attempt
                    .session
                    .complete_after(&bytes, wall, &target, attempt.checkpoint)?;
            encode(RejoinImported {
                state: RejoinPublishState::Published,
                owner: published.owner,
                head: OperationCommit {
                    seq: head.0,
                    commit_id: head.1,
                },
                directory,
            })
        })
    }
}
