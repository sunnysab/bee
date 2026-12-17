use super::*;

impl Client {
    pub fn observability(&self) -> Observability<'_> {
        Observability { client: self }
    }
}

pub struct Observability<'a> {
    client: &'a Client,
}

impl Observability<'_> {
    pub fn nodes(&self) -> Result<Listing<ObservabilityNodeRecord, GovernanceView>, ClientError> {
        self.client.paged_typed(
            Method::ObservabilityNodes,
            json!({}),
            Collection::Members.max_items().saturating_add(1),
        )
    }

    pub fn statistics(&self) -> Result<ObservabilityStatistics, ClientError> {
        self.client
            .call_as(Method::ObservabilityStatistics, json!({}))
    }

    pub fn nodes_page(
        &self,
        cursor: Option<&str>,
        limit: Option<u8>,
    ) -> Result<Page<ObservabilityNodeRecord, GovernanceView>, ClientError> {
        let mut params = json!({});
        if let Some(limit) = limit {
            params["limit"] = json!(limit);
        }
        if let Some(cursor) = cursor {
            params["cursor"] = json!(cursor);
        }
        self.client.call_as(Method::ObservabilityNodes, params)
    }

    pub fn paths(
        &self,
    ) -> Result<Listing<ObservabilityPathRecord, Option<GovernanceView>>, ClientError> {
        self.client.paged_typed_view(
            Method::ObservabilityPaths,
            json!({}),
            Collection::Paths.max_items(),
            true,
        )
    }

    pub fn neighbors(
        &self,
    ) -> Result<Listing<ObservabilityNeighborRecord, Option<GovernanceView>>, ClientError> {
        self.client.paged_typed_view(
            Method::ObservabilityNeighbors,
            json!({}),
            Collection::Neighbors.max_items(),
            true,
        )
    }

    pub fn topology(
        &self,
    ) -> Result<Listing<ObservabilityTopologyRecord, Option<GovernanceView>>, ClientError> {
        self.client
            .paged_typed_view(Method::ObservabilityTopology, json!({}), 8192, true)
    }

    pub fn routing(&self) -> Result<Option<RoutingObservation>, ClientError> {
        let listing: Listing<ObservabilityRoutingRecord, Option<GovernanceView>> = self
            .client
            .paged_typed_view(Method::ObservabilityRouting, json!({}), 1, true)?;
        let item = listing
            .items
            .into_iter()
            .next()
            .ok_or(ClientError::InvalidResponse)?;
        Ok(item.routing)
    }
}
