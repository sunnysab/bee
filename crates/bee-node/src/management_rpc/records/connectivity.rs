use super::*;

/// One committed connectivity policy.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConnectivityPolicyRecord {
    #[serde(with = "hex_bytes")]
    pub node: NodeId,
    pub mapping_allow: bool,
    #[serde(with = "dht_mode_text")]
    pub dht_allow: DhtMode,
    #[serde(with = "identifier_text")]
    pub op: OpId,
}

impl From<ConnectivityPolicyView> for ConnectivityPolicyRecord {
    fn from(view: ConnectivityPolicyView) -> Self {
        Self {
            node: view.node,
            mapping_allow: view.mapping_allow,
            dht_allow: view.dht_allow,
            op: view.op,
        }
    }
}

/// One network-wide capability grant.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapabilityRecord {
    #[serde(with = "identifier_text")]
    pub grant: OpId,
    #[serde(with = "principal_text")]
    pub subject: PrincipalId,
    pub mask: u16,
    #[serde(with = "scope_text")]
    pub scope: Scope,
    #[serde(with = "decimal_text")]
    pub not_before: u64,
    #[serde(with = "decimal_text")]
    pub expires: u64,
    #[serde(with = "optional_identifier_text")]
    pub revoked_by: Option<OpId>,
    pub active: bool,
}

/// One chunk of the network export TOML document.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkExportChunk {
    pub toml: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StunStartState {
    Started,
}

/// Result of `connectivity.stun`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StunStarted {
    pub state: StunStartState,
    pub socket: usize,
    pub server: SocketAddr,
}
