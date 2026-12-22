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
        let params = p::PeeringTransitIssueRequest {
            holder: Some(request.holder.to_vec()),
            audience: Some(request.audience.to_vec()),
            declaration: Some(request.declaration.to_vec()),
            source: Some(request.source.to_string()),
            destination: Some(request.destination.to_string()),
            revision: Some(request.revision),
        };
        self.client
            .typed_write(Operation::PeeringTransitIssue(params), key, |outcome| match outcome {
                Outcome::PeeringTransitIssue(value) => Some(value),
                _ => None,
            })
    }
}
