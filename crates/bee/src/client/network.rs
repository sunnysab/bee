use super::*;

impl Client {
    /// 网络导出查询接口。
    pub fn network(&self) -> Network<'_> {
        Network { client: self }
    }
}

/// 网络声明导出。
#[derive(Clone, Copy)]
pub struct Network<'a> {
    client: &'a Client,
}

/// 完整网络导出文档及其治理视图。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NetworkExport {
    pub toml: String,
    pub view: GovernanceView,
}

impl Network<'_> {
    pub fn export(&self) -> Result<NetworkExport, ClientError> {
        let listing: Listing<NetworkExportChunk, GovernanceView> =
            self.client.list_typed(Collection::NetworkExport)?;
        let mut toml = String::new();
        for chunk in listing.items {
            if toml.len().saturating_add(chunk.toml.len()) > NetworkConfig::MAX_BYTES {
                return Err(ClientError::InvalidResponse);
            }
            toml.push_str(&chunk.toml);
        }
        Ok(NetworkExport {
            toml,
            view: listing.view,
        })
    }
}
