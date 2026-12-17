use super::*;

impl Client {
    pub fn peering(&self) -> Peering<'_> {
        Peering { client: self }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TransitIssueRequest {
    pub holder: NodeId,
    pub audience: [u8; 32],
    pub declaration: [u8; 32],
    pub source: CidrPrefix,
    pub destination: CidrPrefix,
    pub revision: u64,
}

#[derive(Clone, Copy)]
pub struct Peering<'a> {
    client: &'a Client,
}

impl Peering<'_> {
    pub fn transit_issue(
        &self,
        request: &TransitIssueRequest,
        key: Option<&str>,
    ) -> Result<TransitGrantIssued, ClientError> {
        self.client.write_as(
            Method::PeeringTransitIssue,
            json!({
                "holder": hex(&request.holder),
                "audience": hex(&request.audience),
                "declaration": hex(&request.declaration),
                "source": request.source.to_string(),
                "destination": request.destination.to_string(),
                "revision": request.revision.to_string(),
            }),
            key,
        )
    }
}
