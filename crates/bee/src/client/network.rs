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

impl NetworkExport {
    /// 导出页与规则并发条件来自同一治理头，不进行第二次列表查询。
    pub fn plan(&self, desired: &NetworkConfig) -> bee_core::Result<bee_core::network_config::NetworkPlan> {
        let current = bee_local_config::network_config::parse(self.toml.as_bytes())?;
        if current.policies.root.is_none() || !current.policies.declaration_versions {
            return Err(Error::Invalid("NETWORK_CONFIG_INCOMPLETE_EXPORT"));
        }
        let versions =
            |section: &str| -> bee_core::Result<std::collections::BTreeMap<bee_core::management::RuleId, OpId>> {
                let prefix = format!("{section}:");
                current
                    .policies
                    .versions
                    .iter()
                    .filter_map(|(key, op)| key.strip_prefix(&prefix).map(|id| (id, op)))
                    .map(|(id, op)| {
                        Ok((
                            id.parse()
                                .map_err(|_| Error::Invalid("NETWORK_CONFIG_RULE_VERSION_INVALID"))?,
                            *op,
                        ))
                    })
                    .collect()
            };
        bee_core::network_config::plan_network_declarations(
            desired,
            &current,
            &versions("acl")?,
            &versions("packet_acl")?,
        )
    }
}

impl Network<'_> {
    pub fn export(&self) -> Result<NetworkExport, ClientError> {
        let listing: Listing<NetworkExportChunk, GovernanceView> = self.client.list_typed(Collection::NetworkExport)?;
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
