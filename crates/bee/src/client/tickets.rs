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
        self.client
            .call_as(Method::TicketsInspect, json!({"ticket": ticket}))
    }

    pub fn admit(
        &self,
        ticket: &str,
        subject_proof: &[u8; 64],
        key: Option<&str>,
    ) -> Result<TicketAdmission, ClientError> {
        self.client.write_as(
            Method::TicketsAdmit,
            json!({"ticket": ticket, "subject_proof": hex(subject_proof)}),
            key,
        )
    }

    pub fn issue(
        &self,
        authority_ref: &[u8; 32],
        claims: &TicketClaims,
        key: Option<&str>,
    ) -> Result<TicketIssuance, ClientError> {
        self.client.write_as(
            Method::TicketsIssue,
            json!({
                "authority_ref": hex(authority_ref),
                "claims": Self::claims_value(claims, true),
            }),
            key,
        )
    }

    pub fn revoke(
        &self,
        authority_ref: &[u8; 32],
        claims: &TicketClaims,
        key: Option<&str>,
    ) -> Result<TicketIssuance, ClientError> {
        self.client.write_as(
            Method::TicketsRevoke,
            json!({
                "authority_ref": hex(authority_ref),
                "claims": Self::claims_value(claims, false),
            }),
            key,
        )
    }

    fn claims_value(claims: &TicketClaims, include_flags: bool) -> Value {
        let mut value = json!({
            "network": hex(&claims.network),
            "subject": hex(&claims.subject),
            "revision": claims.revision.to_string(),
            "valid_from": claims.not_before.to_string(),
            "expires": claims.expires.to_string(),
        });
        if include_flags {
            value["relay"] = json!(claims.relay);
            value["data"] = json!(claims.data);
        }
        value
    }
}
