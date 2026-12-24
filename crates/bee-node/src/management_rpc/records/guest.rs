use super::*;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GuestBindingStatus {
    #[serde(with = "hex_bytes")]
    pub object_id: [u8; 32],
    pub index: usize,
}

/// Current local guest bindings for one service resource.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GuestStatus {
    #[serde(with = "hex_bytes")]
    pub resource: [u8; 16],
    pub bindings: Vec<GuestBindingStatus>,
}

/// Result of `guest.resource`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GuestResourceStatus {
    #[serde(with = "hex_bytes")]
    pub resource_id: [u8; 16],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GuestRevocationTarget {
    Grant,
    Guest,
}

/// 节点级 Guest 地址声明与本机 IPAM 阶段的诊断记录。仅由管理员地址权限读取。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GuestAddressStatusRecord {
    #[serde(with = "identifier_text")]
    pub claim: AddressClaimId,
    #[serde(with = "identifier_text")]
    pub realm: RealmId,
    #[serde(with = "identifier_text")]
    pub pool: PoolId,
    #[serde(with = "hex_bytes")]
    pub guest_public: [u8; 32],
    pub guest_address: Option<IpAddr>,
    #[serde(with = "decimal_text")]
    pub generation: u64,
    #[serde(with = "decimal_text")]
    pub valid_until: u64,
    #[serde(with = "identifier_text")]
    pub op: OpId,
    pub phase: Option<AddressPhase>,
    pub effective_address: Option<IpAddr>,
    pub expired: bool,
}

/// One guest grant affecting an exact service resource.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GuestGrantStatusRecord {
    #[serde(with = "hex_bytes")]
    pub object_id: [u8; 32],
    #[serde(with = "hex_bytes")]
    pub resource: [u8; 16],
    #[serde(with = "decimal_text")]
    pub expires: u64,
    pub expired: bool,
    pub revocation: Option<GuestRevocationTarget>,
    #[serde(with = "optional_hex_bytes")]
    pub revoked_by: Option<[u8; 32]>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PreparationState {
    Active,
    Pending,
}

/// Result of `guest.prepare_addresses`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GuestAddressPreparation {
    pub state: PreparationState,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GuestBundlePolicy {
    #[serde(with = "hex_bytes_vec")]
    pub record: Vec<u8>,
    #[serde(with = "hex_bytes_vec")]
    pub ticket: Vec<u8>,
    pub expired: bool,
    pub historical: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GuestBundleAddresses {
    pub ipv4: Ipv4Addr,
    pub ipv6: Ipv6Addr,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GuestBundle {
    pub format: String,
    #[serde(with = "hex_bytes")]
    pub network: NetworkId,
    #[serde(with = "hex_bytes_vec")]
    pub grant: Vec<u8>,
    pub cap_index: usize,
    #[serde(with = "hex_bytes_sequence")]
    pub tickets: Vec<Vec<u8>>,
    pub policies: Vec<GuestBundlePolicy>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub guest_addresses: Option<GuestBundleAddresses>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GuestBundleResult {
    pub bundle: GuestBundle,
}
