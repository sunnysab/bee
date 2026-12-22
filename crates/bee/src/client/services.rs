use super::*;

impl Client {
    /// 本机服务定义与候选查询接口。
    pub fn services(&self) -> Services<'_> {
        Services { client: self }
    }
}

/// 本机服务查询。
#[derive(Clone, Copy)]
pub struct Services<'a> {
    client: &'a Client,
}

impl Services<'_> {
    pub fn template(&self) -> Result<ServiceDefinitionTemplate, ClientError> {
        self.client.typed_call(
            Operation::ServicesDefinitionTemplate(p::Empty {}),
            |outcome| match outcome {
                Outcome::ServicesDefinitionTemplate(value) => Some(value),
                _ => None,
            },
        )
    }

    pub fn list(&self) -> Result<Listing<ServiceDefinitionRecord, GovernanceView>, ClientError> {
        self.client
            .collect_typed(bee_core::service::registry::MAX_DEFINITIONS, |cursor| {
                let params = p::PageRequest {
                    cursor: cursor.map(str::to_owned),
                    limit: Some(PAGE_LIMIT as u32),
                };
                let outcome = self.client.exchange_typed(Operation::ServicesList(params), None)?;
                decode_page!(outcome, ServicesList, required)
            })
    }

    pub fn candidates(
        &self,
        service: &[u8; 16],
    ) -> Result<Listing<ServiceCandidateRecord, GovernanceView>, ClientError> {
        self.client
            .collect_typed(bee_core::service::registry::MAX_ENDPOINT_BINDINGS, |cursor| {
                let params = p::ServicesCandidatesRequest {
                    service: Some(service.to_vec()),
                    cursor: cursor.map(str::to_owned),
                    limit: Some(PAGE_LIMIT as u32),
                };
                let outcome = self
                    .client
                    .exchange_typed(Operation::ServicesCandidates(params), None)?;
                decode_page!(outcome, ServicesCandidates, required)
            })
    }
}
