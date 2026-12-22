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
        self.client
            .collect_typed(Collection::Members.max_items().saturating_add(1), |cursor| {
                self.nodes_page(cursor, Some(PAGE_LIMIT as u8))
            })
    }

    pub fn statistics(&self) -> Result<ObservabilityStatistics, ClientError> {
        self.client.typed_call(
            Operation::ObservabilityStatistics(p::Empty {}),
            |outcome| match outcome {
                Outcome::ObservabilityStatistics(value) => Some(value),
                _ => None,
            },
        )
    }

    pub fn nodes_page(
        &self,
        cursor: Option<&str>,
        limit: Option<u8>,
    ) -> Result<Page<ObservabilityNodeRecord, GovernanceView>, ClientError> {
        let params = p::PageRequest {
            cursor: cursor.map(str::to_owned),
            limit: limit.map(u32::from),
        };
        let outcome = self
            .client
            .exchange_typed(Operation::ObservabilityNodes(params), None)?;
        decode_page!(outcome, ObservabilityNodes, required)
    }

    pub fn paths(&self) -> Result<Listing<ObservabilityPathRecord, Option<GovernanceView>>, ClientError> {
        self.client.collect_typed(Collection::Paths.max_items(), |cursor| {
            let params = p::PageRequest {
                cursor: cursor.map(str::to_owned),
                limit: Some(PAGE_LIMIT as u32),
            };
            let outcome = self
                .client
                .exchange_typed(Operation::ObservabilityPaths(params), None)?;
            decode_page!(outcome, ObservabilityPaths, optional)
        })
    }

    pub fn neighbors(&self) -> Result<Listing<ObservabilityNeighborRecord, Option<GovernanceView>>, ClientError> {
        self.client.collect_typed(Collection::Neighbors.max_items(), |cursor| {
            let params = p::PageRequest {
                cursor: cursor.map(str::to_owned),
                limit: Some(PAGE_LIMIT as u32),
            };
            let outcome = self
                .client
                .exchange_typed(Operation::ObservabilityNeighbors(params), None)?;
            decode_page!(outcome, ObservabilityNeighbors, optional)
        })
    }

    pub fn topology(&self) -> Result<Listing<ObservabilityTopologyRecord, Option<GovernanceView>>, ClientError> {
        self.client.collect_typed(8192, |cursor| {
            let params = p::PageRequest {
                cursor: cursor.map(str::to_owned),
                limit: Some(PAGE_LIMIT as u32),
            };
            let outcome = self
                .client
                .exchange_typed(Operation::ObservabilityTopology(params), None)?;
            decode_page!(outcome, ObservabilityTopology, optional)
        })
    }

    pub fn routing(&self) -> Result<Option<RoutingObservation>, ClientError> {
        let listing: Listing<ObservabilityRoutingRecord, Option<GovernanceView>> =
            self.client.collect_typed(1, |cursor| {
                let params = p::PageRequest {
                    cursor: cursor.map(str::to_owned),
                    limit: Some(PAGE_LIMIT as u32),
                };
                let outcome = self
                    .client
                    .exchange_typed(Operation::ObservabilityRouting(params), None)?;
                decode_page!(outcome, ObservabilityRouting, optional)
            })?;
        let item = listing.items.into_iter().next().ok_or(ClientError::InvalidResponse)?;
        Ok(item.routing)
    }
}
