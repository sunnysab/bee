use super::*;

impl Client {
    /// 连通性策略查询接口。
    pub fn connectivity(&self) -> Connectivity<'_> {
        Connectivity { client: self }
    }
}

/// 连通性策略查询接口。
#[derive(Clone, Copy)]
pub struct Connectivity<'a> {
    client: &'a Client,
}

impl Connectivity<'_> {
    pub fn policies(
        &self,
    ) -> Result<Listing<ConnectivityPolicyRecord, GovernanceView>, ClientError> {
        self.client.list_typed(Collection::ConnectivityPolicies)
    }

    pub fn set_mapping(
        &self,
        config: MappingConfig,
        base_generation: Option<u64>,
        key: Option<&str>,
    ) -> Result<ConfigReloadStatus, ClientError> {
        let mut params = match config {
            MappingConfig::Disable => json!({"enabled": false}),
            MappingConfig::Enable {
                local_addr,
                gateway_addr,
                interface,
            } => json!({
                "enabled": true,
                "local_addr": local_addr,
                "gateway_addr": gateway_addr,
                "interface": interface,
            }),
        };
        if let Some(generation) = base_generation {
            params["base_generation"] = json!(generation.to_string());
        }
        self.client
            .write_as(Method::ConnectivityMappingSet, params, key)
    }

    pub fn set_dht(
        &self,
        mode: DhtMode,
        bootstrap: &[String],
        base_generation: Option<u64>,
        key: Option<&str>,
    ) -> Result<ConfigReloadStatus, ClientError> {
        let mut params = json!({"mode": DhtModeName::from(mode), "bootstrap": bootstrap});
        if let Some(generation) = base_generation {
            params["base_generation"] = json!(generation.to_string());
        }
        self.client
            .write_as(Method::ConnectivityDhtSet, params, key)
    }

    pub fn replace_seeds(
        &self,
        seeds: &[[u8; 32]],
        base_generation: u64,
        key: Option<&str>,
    ) -> Result<ConfigReloadStatus, ClientError> {
        let seeds: Vec<_> = seeds.iter().map(|seed| hex(seed)).collect();
        self.client.write_as(
            Method::ConnectivitySeedsReplace,
            json!({
                "seeds": seeds,
                "base_generation": base_generation.to_string(),
            }),
            key,
        )
    }

    pub fn rotate_dht_secret(&self, overlap_ms: u64) -> Result<SecretRotation, ClientError> {
        self.client.write_as(
            Method::ConnectivityDhtSecretRotate,
            json!({"overlap_ms": overlap_ms}),
            None,
        )
    }

    pub fn status(&self) -> Result<ConnectivitySummary, ClientError> {
        self.client.call_as(Method::ConnectivityStatus, json!({}))
    }

    pub fn stun(
        &self,
        socket: usize,
        server: std::net::SocketAddr,
    ) -> Result<StunStarted, ClientError> {
        self.client.write_as(
            Method::ConnectivityStun,
            json!({"socket": socket, "server": server.to_string()}),
            None,
        )
    }
}

/// 端口映射本机配置。启用时必须同时提供完整的三元组。
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MappingConfig {
    Disable,
    Enable {
        local_addr: std::net::IpAddr,
        gateway_addr: std::net::IpAddr,
        interface: String,
    },
}
