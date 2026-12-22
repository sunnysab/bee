use super::*;

impl Client {
    pub fn tickets(&self) -> Tickets<'_> {
        Tickets { client: self }
    }
}

pub struct Tickets<'a> {
    client: &'a Client,
}

impl Tickets<'_> {
    pub fn inspect(&self, ticket: &str) -> Result<TicketInspection, ClientError> {
        let params = p::TicketsInspectRequest {
            ticket: Some(Client::decode_base64(ticket)?),
        };
        self.client
            .typed_call(Operation::TicketsInspect(params), |outcome| match outcome {
                Outcome::TicketsInspect(value) => Some(value),
                _ => None,
            })
    }

    pub fn admit(
        &self,
        ticket: &str,
        subject_proof: &[u8; 64],
        key: Option<&str>,
    ) -> Result<TicketAdmission, ClientError> {
        let params = p::TicketsAdmitRequest {
            ticket: Some(Client::decode_base64(ticket)?),
            subject_proof: Some(subject_proof.to_vec()),
        };
        self.client
            .typed_write(Operation::TicketsAdmit(params), key, |outcome| match outcome {
                Outcome::TicketsAdmit(value) => Some(value),
                _ => None,
            })
    }

    pub fn issue(
        &self,
        authority_ref: &[u8; 32],
        claims: &TicketClaims,
        key: Option<&str>,
    ) -> Result<TicketIssuance, ClientError> {
        let params = p::TicketsIssueRequest {
            authority_ref: Some(authority_ref.to_vec()),
            claims: Some(Self::claims_value(claims, true)),
        };
        self.client
            .typed_write(Operation::TicketsIssue(params), key, |outcome| match outcome {
                Outcome::TicketsIssue(value) => Some(value),
                _ => None,
            })
    }

    pub fn revoke(
        &self,
        authority_ref: &[u8; 32],
        claims: &TicketClaims,
        key: Option<&str>,
    ) -> Result<TicketIssuance, ClientError> {
        let params = p::TicketsRevokeRequest {
            authority_ref: Some(authority_ref.to_vec()),
            claims: Some(Self::claims_value(claims, false)),
        };
        self.client
            .typed_write(Operation::TicketsRevoke(params), key, |outcome| match outcome {
                Outcome::TicketsRevoke(value) => Some(value),
                _ => None,
            })
    }

    fn claims_value(claims: &TicketClaims, include_flags: bool) -> p::TicketParameters {
        p::TicketParameters {
            network: Some(claims.network.to_vec()),
            subject: Some(claims.subject.to_vec()),
            revision: Some(claims.revision),
            valid_from: Some(claims.not_before),
            expires: Some(claims.expires),
            relay: include_flags.then_some(claims.relay),
            data: include_flags.then_some(claims.data),
        }
    }
}
