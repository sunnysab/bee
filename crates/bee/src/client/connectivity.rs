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
    pub fn policies(&self) -> Result<Listing<ConnectivityPolicyRecord, GovernanceView>, ClientError> {
        self.client.list_typed(Collection::ConnectivityPolicies)
    }

    pub fn set_mapping(
        &self,
        config: MappingConfig,
        base_generation: Option<u64>,
        key: Option<&str>,
    ) -> Result<ConfigReloadStatus, ClientError> {
        let (enabled, local_addr, gateway_addr, interface) = match config {
            MappingConfig::Disable => (false, None, None, None),
            MappingConfig::Enable {
                local_addr,
                gateway_addr,
                interface,
            } => (
                true,
                Some(local_addr.to_string()),
                Some(gateway_addr.to_string()),
                Some(interface),
            ),
        };
        let params = p::ConnectivityMappingSetRequest {
            enabled: Some(enabled),
            base_generation,
            local_addr,
            gateway_addr,
            interface,
        };
        self.client.typed_write(
            Operation::ConnectivityMappingSet(params),
            key,
            |outcome| match outcome {
                Outcome::ConnectivityMappingSet(value) => Some(value),
                _ => None,
            },
        )
    }

    pub fn set_dht(
        &self,
        mode: DhtMode,
        bootstrap: &[String],
        base_generation: Option<u64>,
        key: Option<&str>,
    ) -> Result<ConfigReloadStatus, ClientError> {
        let params = p::ConnectivityDhtSetRequest {
            mode: Some(wire(DhtModeName::from(mode)).map_err(ClientError::Transport)?),
            bootstrap: Some(p::StringList {
                items: bootstrap.to_vec(),
            }),
            base_generation,
        };
        self.client
            .typed_write(Operation::ConnectivityDhtSet(params), key, |outcome| match outcome {
                Outcome::ConnectivityDhtSet(value) => Some(value),
                _ => None,
            })
    }

    pub fn replace_seeds(
        &self,
        seeds: &[[u8; 32]],
        base_generation: u64,
        key: Option<&str>,
    ) -> Result<ConfigReloadStatus, ClientError> {
        let params = p::ConnectivitySeedsReplaceRequest {
            seeds: Some(p::Hex32List {
                items: seeds.iter().map(|seed| seed.to_vec()).collect(),
            }),
            base_generation: Some(base_generation),
        };
        self.client.typed_write(
            Operation::ConnectivitySeedsReplace(params),
            key,
            |outcome| match outcome {
                Outcome::ConnectivitySeedsReplace(value) => Some(value),
                _ => None,
            },
        )
    }

    pub fn rotate_dht_secret(&self, overlap_ms: u64) -> Result<SecretRotation, ClientError> {
        self.client.typed_write(
            Operation::ConnectivityDhtSecretRotate(p::ConnectivityDhtSecretRotateRequest {
                overlap_ms: Some(overlap_ms),
            }),
            None,
            |outcome| match outcome {
                Outcome::ConnectivityDhtSecretRotate(value) => Some(value),
                _ => None,
            },
        )
    }

    pub fn status(&self) -> Result<ConnectivitySummary, ClientError> {
        self.client.typed_call(
            Operation::ConnectivityStatus(p::ConnectivityStatusRequest {}),
            |outcome| match outcome {
                Outcome::ConnectivityStatus(value) => Some(value),
                _ => None,
            },
        )
    }

    pub fn stun(&self, socket: usize, server: std::net::SocketAddr) -> Result<StunStarted, ClientError> {
        let socket = u64::try_from(socket).map_err(|_| ClientError::InvalidResponse)?;
        self.client.typed_write(
            Operation::ConnectivityStun(p::ConnectivityStunRequest {
                socket: Some(socket),
                server: Some(server.to_string()),
            }),
            None,
            |outcome| match outcome {
                Outcome::ConnectivityStun(value) => Some(value),
                _ => None,
            },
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
