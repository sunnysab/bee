use crate::RpcFailure;
mod declaration;
mod grant;
mod link;
pub mod relay;
mod scope;
pub mod transit;

pub use link::{
    PEER_LINK_ID_BYTES, PEERING_PROLOGUE_BYTES, PeerLinkId, Role, SESSION_INSTANCE_BYTES,
    SessionInstance,
};

pub use scope::{AddressScope, PEERING_MAX_CIDRS, PeeringScope, effective_scope};

pub use grant::{
    GRANT_EXPECTATION_BYTES, GrantAddress, GrantExpectation, GrantPurpose, MEMBER_GRANT_MAX_BYTES,
    MEMBER_GRANT_MAX_TTL_SECS, MEMBER_GRANT_MIN_BYTES, MemberGrant, verify_for_network,
};

pub use declaration::{
    EXPORT_DECLARATION_MAX_BYTES, ExportDeclaration, GatewayEntry, NetworkPairId, Withdrawal,
    WithdrawalTarget,
};

use crate::{
    Error, NetworkId, NodeId, Result,
    control::{Envelope, Payload},
    identity,
    membership::Ticket,
};
use bee_wire::envelope::{SignedFrame, UDP_MAX};

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PeerContextId([u8; 32]);

impl PeerContextId {
    pub fn derive(local: (NetworkId, NodeId), remote: (NetworkId, NodeId)) -> Result<Self> {
        if local.0 == remote.0
            || local.1 == remote.1
            || [local.0, remote.0].contains(&[0; 6])
            || [local.1, remote.1].contains(&[0; 32])
        {
            return Err(crate::DecodeError::InvalidValue {
                field: "peering identities",
                reason: "network and node identities must be nonzero and distinct",
            }
            .into());
        }
        let (low, high) = if local < remote {
            (local, remote)
        } else {
            (remote, local)
        };
        let mut h = blake3::Hasher::new();
        h.update(b"bee-peering-context-v1\0");
        h.update(&low.0);
        h.update(&low.1);
        h.update(&high.0);
        h.update(&high.1);
        let context = *h.finalize().as_bytes();
        if context == [0; 32]
            || context == crate::control::network_scope(local.0)
            || context == crate::control::network_scope(remote.0)
        {
            return Err(Error::Rpc(RpcFailure::PeeringContextCollision));
        }
        Ok(Self(context))
    }

    pub fn bytes(self) -> [u8; 32] {
        self.0
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SessionScope {
    Member(NetworkId),
    Peering(PeerContextId),
    Dynamic(PeerLinkId),
}

impl SessionScope {
    /// 32 字节的作用域分隔符；短网络编号占用前 6 字节，其余补零。
    pub fn bytes(self) -> [u8; 32] {
        match self {
            Self::Member(network) => {
                let mut out = [0; 32];
                out[..6].copy_from_slice(&network);
                out
            }
            Self::Peering(context) => context.bytes(),
            Self::Dynamic(link) => link.context().map_or([0; 32], PeerContextId::bytes),
        }
    }
}

#[derive(Clone)]
pub struct PeeringTrust {
    context: PeerContextId,
    local: (NetworkId, NodeId),
    remote: (NetworkId, NodeId),
    authority: [u8; 32],
    known: Option<KnownTicket>,
}

#[derive(Clone)]
struct KnownTicket {
    ticket: Ticket,
    deadline: Option<u64>,
}

pub struct VerifiedPeeringControl {
    context: PeerContextId,
    envelope: Envelope,
    ticket: Ticket,
}

impl VerifiedPeeringControl {
    pub fn payload(&self) -> &Payload {
        &self.envelope.payload
    }

    pub fn ticket(&self) -> &Ticket {
        &self.ticket
    }

    pub(crate) fn into_parts(self, trust: &PeeringTrust, wall: u64) -> Result<(Payload, Ticket)> {
        if self.context != trust.context
            || self.envelope.recipient != trust.local.1
            || self.envelope.origin != trust.remote.1
            || self.envelope.expires <= wall
            || self.envelope.issued > wall.saturating_add(crate::control::FUTURE_ISSUE_SKEW_SECS)
        {
            return Err(Error::Invalid("BAD_PEERING_CONTROL"));
        }
        Ok((self.envelope.payload, self.ticket))
    }
}

impl PeeringTrust {
    pub fn new(
        local: (NetworkId, NodeId),
        remote: (NetworkId, NodeId),
        authority: [u8; 32],
    ) -> Result<Self> {
        let key = ed25519_dalek::VerifyingKey::from_bytes(&authority)
            .map_err(|_| Error::Rpc(RpcFailure::BadPublicKey))?;
        if key.is_weak() {
            return Err(Error::Rpc(RpcFailure::BadPublicKey));
        }
        Ok(Self {
            context: PeerContextId::derive(local, remote)?,
            local,
            remote,
            authority,
            known: None,
        })
    }

    pub fn context(&self) -> PeerContextId {
        self.context
    }
    pub fn local(&self) -> (NetworkId, NodeId) {
        self.local
    }
    pub fn remote(&self) -> (NetworkId, NodeId) {
        self.remote
    }
    /// 双方同时发起时，较小的网络与节点标识保留自己的尝试。
    pub fn prefers_initiation(&self) -> bool {
        self.local < self.remote
    }

    pub fn authority(&self) -> [u8; 32] {
        self.authority
    }

    pub fn known_ticket(&self) -> Option<&Ticket> {
        self.known.as_ref().map(|known| &known.ticket)
    }

    pub fn decode_control(
        &self,
        bytes: &[u8],
        pending_ticket: Option<&Ticket>,
        wall: u64,
    ) -> Result<VerifiedPeeringControl> {
        let parsed = SignedFrame::decode(bytes, UDP_MAX)?;
        if *parsed.network != self.context.bytes() || *parsed.recipient != self.local.1 {
            return Err(Error::Invalid("BAD_PEERING_CONTROL"));
        }
        if parsed.header.hop_limit != 1 || parsed.header.message_id == [0; 16] {
            return Err(crate::DecodeError::InvalidValue {
                field: "peering control header",
                reason: "hop limit must be one and message ID must be nonzero",
            }
            .into());
        }
        crate::control::check_freshness(&parsed, wall)?;
        let payload = Payload::decode_peering(parsed.header.message_type, parsed.payload)?;
        let ticket = match &payload {
            Payload::Signal {
                ticket: Some(raw), ..
            } => Ticket::decode(raw)?,
            _ => pending_ticket
                .cloned()
                .ok_or(Error::Rpc(RpcFailure::PeeringTicketDenied))?,
        };
        self.eligible(&ticket, wall)?;
        if parsed.origin_public != &ticket.claims.subject {
            return Err(Error::Rpc(RpcFailure::PeeringWrongOrigin));
        }
        identity::verify_signature(
            parsed.origin_public,
            &parsed.signature_input(),
            parsed.signature,
        )?;
        Ok(VerifiedPeeringControl {
            context: self.context,
            envelope: Envelope::from_signed(&parsed, self.remote.1, payload),
            ticket,
        })
    }

    /// 受保护的本机输入可提供历史签名票据，包括已知撤销。
    pub fn observe_ticket(&mut self, ticket: Ticket) -> Result<()> {
        self.check_ticket(&ticket, ticket.claims.not_before)?;
        if self.known_ticket() != Some(&ticket) {
            self.known = Some(KnownTicket {
                ticket,
                deadline: None,
            });
        }
        Ok(())
    }

    fn check_ticket(&self, ticket: &Ticket, wall: u64) -> Result<()> {
        ticket.verify(self.remote.0, &[self.authority], wall)?;
        if identity::node_id(&ticket.claims.subject) != self.remote.1 {
            return Err(Error::Rpc(RpcFailure::PeeringWrongOrigin));
        }
        if let Some(known) = self.known_ticket() {
            if ticket.claims.revision < known.claims.revision {
                return Err(Error::Rpc(RpcFailure::PeeringStaleRevision));
            }
            if ticket.claims.revision == known.claims.revision && ticket != known {
                return Err(Error::Rpc(RpcFailure::PeeringRevisionConflict));
            }
        }
        Ok(())
    }

    pub(crate) fn eligible(&self, ticket: &Ticket, wall: u64) -> Result<()> {
        self.check_ticket(ticket, wall)?;
        if !self.keeps_ticket(ticket, wall) {
            return Err(Error::Rpc(RpcFailure::PeeringTicketDenied));
        }
        Ok(())
    }

    /// Rechecks an already authenticated ticket without repeating signature validation.
    pub fn keeps_ticket(&self, ticket: &Ticket, wall: u64) -> bool {
        let claims = &ticket.claims;
        !claims.revoked
            && claims.data
            && (claims.not_before..claims.expires).contains(&wall)
            && self
                .known_ticket()
                .is_none_or(|known| claims.revision > known.claims.revision || ticket == known)
    }

    pub fn allows(&self, gateway: &VerifiedGateway, wall: u64, now: u64) -> bool {
        gateway.context == self.context
            && gateway.network == self.remote.0
            && gateway.peer == self.remote.1
            && gateway.authority == self.authority
            && (gateway.not_before..gateway.expires).contains(&wall)
            && now < gateway.deadline
            && self.known_ticket().is_some_and(|known| {
                known.claims.revision == gateway.revision
                    && !known.claims.revoked
                    && known.claims.data
            })
    }

    pub(crate) fn verified(
        &mut self,
        ticket: Ticket,
        cert_expires: u64,
        wall: u64,
        now: u64,
    ) -> Result<VerifiedGateway> {
        self.eligible(&ticket, wall)?;
        let claims = &ticket.claims;
        let expires = cert_expires.min(claims.expires);
        if expires <= wall {
            return Err(Error::Rpc(RpcFailure::PeeringCertExpired));
        }
        let monotonic = |expires: u64| now.saturating_add((expires - wall).saturating_mul(1000));
        let ticket_deadline = self
            .known
            .as_ref()
            .filter(|known| known.ticket == ticket)
            .and_then(|known| known.deadline)
            .unwrap_or_else(|| monotonic(claims.expires));
        let deadline = ticket_deadline.min(monotonic(cert_expires));
        if now >= deadline {
            return Err(Error::Rpc(RpcFailure::PeeringTicketDenied));
        }
        let gateway = VerifiedGateway {
            context: self.context,
            network: self.remote.0,
            peer: self.remote.1,
            authority: self.authority,
            revision: claims.revision,
            not_before: claims.not_before,
            expires,
            deadline,
        };
        self.known = Some(KnownTicket {
            ticket,
            deadline: Some(ticket_deadline),
        });
        Ok(gateway)
    }
}

#[derive(Clone, Debug)]
pub struct VerifiedGateway {
    context: PeerContextId,
    network: NetworkId,
    peer: NodeId,
    authority: [u8; 32],
    revision: u64,
    not_before: u64,
    expires: u64,
    deadline: u64,
}

impl VerifiedGateway {
    pub fn context(&self) -> PeerContextId {
        self.context
    }
    pub fn network(&self) -> NetworkId {
        self.network
    }
    pub fn peer(&self) -> NodeId {
        self.peer
    }
    pub fn revision(&self) -> u64 {
        self.revision
    }
    pub fn expires(&self) -> u64 {
        self.expires
    }
    pub fn deadline(&self) -> u64 {
        self.deadline
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        control::{ControlSender, SessionMode},
        identity::Identity,
        membership::TicketClaims,
    };

    #[test]
    fn context_matches_fixed_tuple_order_vector() {
        let low = ([1; 6], [4; 32]);
        let high = ([3; 6], [2; 32]);
        let context = PeerContextId::derive(low, high).unwrap();
        assert_eq!(context, PeerContextId::derive(high, low).unwrap());
        assert_eq!(
            blake3::Hash::from_bytes(context.bytes()).to_hex().as_str(),
            "cfa5ee8891185e4f48d8c39b3fef3e329a64354d8756511fc1a244ead08dd18f"
        );
        let mut changed = high;
        changed.1[31] = 5;
        let changed_context = PeerContextId::derive(low, changed).unwrap();
        assert_eq!(
            blake3::Hash::from_bytes(changed_context.bytes())
                .to_hex()
                .as_str(),
            "6fa2977285e12210dcda718c1906c546b9645356a6f192d2af576a2ad94a997d"
        );
        for bad in [
            (low.0, high.1),
            (high.0, low.1),
            ([0; 6], high.1),
            (high.0, [0; 32]),
        ] {
            assert!(PeerContextId::derive(low, bad).is_err());
        }
    }

    #[test]
    fn signed_control_requires_pinned_eligible_gateway_ticket() {
        let root = Identity::generate().unwrap();
        let wrong_root = Identity::generate().unwrap();
        let local = Identity::generate().unwrap();
        let remote = Identity::generate().unwrap();
        let local_pair = ([1; 6], local.id());
        let remote_pair = ([2; 6], remote.id());
        let mut pin = PeeringTrust::new(local_pair, remote_pair, root.public()).unwrap();
        let peer = PeeringTrust::new(remote_pair, local_pair, wrong_root.public()).unwrap();
        let mut sender = ControlSender::default();
        let claims = TicketClaims {
            network: remote_pair.0,
            subject: remote.public(),
            revision: 1,
            not_before: 10,
            expires: 90,
            relay: false,
            data: true,
            revoked: false,
        };
        let ticket = Ticket::sign(claims.clone(), &root).unwrap();
        let send = |sender: &mut ControlSender, ticket: &Ticket| {
            sender
                .encode_peering(
                    &remote,
                    &peer,
                    &Payload::Signal {
                        mode: SessionMode::Peering,
                        id: [7; 16],
                        step: 2,
                        cookie: [0; 16],
                        noise: vec![1; 32],
                        ticket: Some(ticket.encode().unwrap()),
                    },
                    50,
                )
                .unwrap()
        };
        let valid = send(&mut sender, &ticket);
        let verify = |pin: &PeeringTrust, frame: &[u8], now| pin.decode_control(frame, None, now);
        assert_eq!(verify(&pin, &valid, 50).unwrap().ticket(), &ticket);
        assert!(verify(&pin, &valid, 90).is_err());
        for wrong in [
            Ticket::sign(claims.clone(), &wrong_root).unwrap(),
            Ticket::sign(
                TicketClaims {
                    subject: local.public(),
                    ..claims.clone()
                },
                &root,
            )
            .unwrap(),
            Ticket::sign(
                TicketClaims {
                    network: [3; 6],
                    ..claims.clone()
                },
                &root,
            )
            .unwrap(),
            Ticket::sign(
                TicketClaims {
                    data: false,
                    ..claims.clone()
                },
                &root,
            )
            .unwrap(),
        ] {
            assert!(verify(&pin, &send(&mut sender, &wrong), 50).is_err());
        }
        let mut corrupted = valid.clone();
        *corrupted.last_mut().unwrap() ^= 1;
        assert!(verify(&pin, &corrupted, 50).is_err());
        corrupted = valid.clone();
        corrupted[bee_wire::envelope::HEADER_LEN] ^= 1;
        assert!(verify(&pin, &corrupted, 50).is_err());
        pin.observe_ticket(
            Ticket::sign(
                TicketClaims {
                    revision: 2,
                    data: false,
                    revoked: true,
                    ..claims
                },
                &root,
            )
            .unwrap(),
        )
        .unwrap();
        assert!(verify(&pin, &valid, 50).is_err());
    }
}
