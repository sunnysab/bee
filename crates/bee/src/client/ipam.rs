use super::*;

impl Client {
    /// IPAM 地址池、声明与当前地址视图查询接口。
    pub fn ipam(&self) -> Ipam<'_> {
        Ipam { client: self }
    }
}

/// IPAM 查询接口。
#[derive(Clone, Copy)]
pub struct Ipam<'a> {
    client: &'a Client,
}

impl Ipam<'_> {
    pub fn pools(&self) -> Result<Listing<PoolRecord, GovernanceView>, ClientError> {
        self.client.list_typed(Collection::Pools)
    }

    pub fn claims(&self) -> Result<Listing<AddressClaimRecord, GovernanceView>, ClientError> {
        self.client.list_typed(Collection::Claims)
    }

    pub fn addresses(&self) -> Result<Listing<AddressRecord, GovernanceView>, ClientError> {
        self.client.list_typed(Collection::Addresses)
    }
}
