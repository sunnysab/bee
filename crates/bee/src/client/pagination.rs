use super::*;

/// Records merged in server order from one consistent view.
#[derive(Clone, Debug, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct Listing<T, V> {
    pub items: Vec<T>,
    pub view: V,
}

/// A single server page and its continuation cursor.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Page<T, V> {
    pub items: Vec<T>,
    pub view: V,
    pub next_cursor: Option<String>,
}

pub(super) trait ListRecord: Sized {
    fn request(page: p::PageRequest) -> Operation;
    fn decode(outcome: Outcome) -> Result<Page<Self, GovernanceView>, ClientError>;
}

macro_rules! list_record {
    ($domain:ty, $variant:ident) => {
        impl ListRecord for $domain {
            fn request(page: p::PageRequest) -> Operation {
                Operation::$variant(page)
            }
            fn decode(outcome: Outcome) -> Result<Page<Self, GovernanceView>, ClientError> {
                let Outcome::$variant(page) = outcome else {
                    return Err(ClientError::InvalidResponse);
                };
                Ok(Page {
                    items: wire(page.items).map_err(|_| ClientError::InvalidResponse)?,
                    view: wire(page.view.ok_or(ClientError::InvalidResponse)?)
                        .map_err(|_| ClientError::InvalidResponse)?,
                    next_cursor: page.next_cursor,
                })
            }
        }
    };
}
list_record!(CommitRecord, ManagementCommits);
list_record!(FirewallRuleRecord, ManagementFirewallRules);
list_record!(CapabilityRecord, ManagementCapabilities);
list_record!(ConnectivityPolicyRecord, ManagementConnectivityPolicies);
list_record!(MemberRecord, MembersList);
list_record!(AclRuleRecord, AclRules);
list_record!(PoolRecord, IpamPools);
list_record!(AddressClaimRecord, IpamClaims);
list_record!(AddressRecord, IpamAddresses);
list_record!(NetworkExportChunk, NetworkExport);

impl Client {
    fn collect_pages<T, V: PartialEq>(
        &self,
        max_items: usize,
        mut fetch: impl FnMut(Option<&str>) -> Result<Page<T, V>, ClientError>,
    ) -> Result<Listing<T, V>, ClientError> {
        let mut items = Vec::new();
        let mut view = None;
        let mut cursor: Option<String> = None;
        let mut seen = std::collections::BTreeSet::new();
        loop {
            let mut page = fetch(cursor.as_deref()).map_err(|error| match error {
                ClientError::Rejected { code, .. } if code == "CURSOR_EXPIRED" => ClientError::ViewChanged,
                other => other,
            })?;
            if view.as_ref().is_some_and(|previous| previous != &page.view) {
                return Err(ClientError::ViewChanged);
            }
            if page.items.len() > PAGE_LIMIT || items.len().saturating_add(page.items.len()) > max_items {
                return Err(ClientError::InvalidResponse);
            }
            let progressed = !page.items.is_empty();
            items.append(&mut page.items);
            view = Some(page.view);
            match page.next_cursor {
                None => {
                    return Ok(Listing {
                        items,
                        view: view.ok_or(ClientError::InvalidResponse)?,
                    });
                }
                Some(next) if progressed && !next.is_empty() && seen.insert(next.clone()) => cursor = Some(next),
                _ => return Err(ClientError::InvalidResponse),
            }
        }
    }

    pub(super) fn list_typed<T: ListRecord>(
        &self,
        collection: Collection,
    ) -> Result<Listing<T, GovernanceView>, ClientError> {
        self.collect_pages(collection.max_items(), |cursor| {
            let request = p::PageRequest {
                cursor: cursor.map(str::to_owned),
                limit: Some(PAGE_LIMIT as u32),
            };
            T::decode(self.exchange_typed(T::request(request), None)?)
        })
    }

    pub(super) fn collect_typed<T, V: PartialEq>(
        &self,
        max_items: usize,
        fetch: impl FnMut(Option<&str>) -> Result<Page<T, V>, ClientError>,
    ) -> Result<Listing<T, V>, ClientError> {
        self.collect_pages(max_items, fetch)
    }
}
