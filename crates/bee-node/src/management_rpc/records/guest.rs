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
