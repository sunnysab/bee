use super::*;

/// Result of `services.definition_template`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceDefinitionTemplate {
    #[serde(with = "hex_bytes")]
    pub network: NetworkId,
    #[serde(with = "hex_bytes")]
    pub member_public: [u8; 32],
    pub usage: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceDelegateRecord {
    #[serde(with = "hex_bytes")]
    pub node: NodeId,
    pub port: u16,
}

/// One current service definition.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceDefinitionRecord {
    #[serde(with = "hex_bytes")]
    pub object_id: [u8; 32],
    #[serde(with = "hex_bytes")]
    pub service: [u8; 16],
    #[serde(with = "hex_bytes")]
    pub namespace: [u8; 16],
    pub virtual_port: u16,
    pub delegates: Vec<ServiceDelegateRecord>,
}

/// One candidate target for a service.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceCandidateRecord {
    #[serde(with = "hex_bytes")]
    pub node: NodeId,
    pub port: u16,
    #[serde(with = "hex_bytes")]
    pub definition: [u8; 32],
    #[serde(with = "hex_bytes")]
    pub instance: [u8; 32],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ServiceLifecycle {
    Started,
    Stopped,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProxyBackendStatus {
    pub addr: SocketAddr,
    pub healthy: bool,
    pub selected: u64,
}

/// Current local proxy status. Runtime counters are present only while running.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProxyStatus {
    #[serde(with = "hex_bytes")]
    pub service: [u8; 16],
    pub running: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub listen: Option<SocketAddr>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub accepted: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rejected: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub selections: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub healthy: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backends: Option<Vec<ProxyBackendStatus>>,
}

/// Result of `proxy.start` and `proxy.stop`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProxyStateChange {
    #[serde(with = "hex_bytes")]
    pub service: [u8; 16],
    pub state: ServiceLifecycle,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub listen: Option<SocketAddr>,
}

/// Current local exposure status. Runtime counters are present only while running.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExposureStatus {
    #[serde(with = "hex_bytes")]
    pub exposure: [u8; 16],
    #[serde(with = "hex_bytes")]
    pub service: [u8; 16],
    pub running: bool,
    pub listening: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub listen: Option<SocketAddr>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub accepted: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rejected: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub selections: Option<u64>,
}

/// Result of `exposure.start` and `exposure.stop`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExposureStateChange {
    #[serde(with = "hex_bytes")]
    pub exposure: [u8; 16],
    pub state: ServiceLifecycle,
}
