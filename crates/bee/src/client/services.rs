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
        self.client
            .call_as(Method::ServicesDefinitionTemplate, json!({}))
    }

    pub fn list(&self) -> Result<Listing<ServiceDefinitionRecord, GovernanceView>, ClientError> {
        self.client.paged_typed(
            Method::ServicesList,
            json!({}),
            bee_core::service::registry::MAX_DEFINITIONS,
        )
    }

    pub fn candidates(
        &self,
        service: &[u8; 16],
    ) -> Result<Listing<ServiceCandidateRecord, GovernanceView>, ClientError> {
        self.client.paged_typed(
            Method::ServicesCandidates,
            json!({"service": hex(service)}),
            bee_core::service::registry::MAX_ENDPOINT_BINDINGS,
        )
    }
}
