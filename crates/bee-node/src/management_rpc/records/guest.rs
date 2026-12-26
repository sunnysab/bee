use super::*;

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

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PreparationState {
    Active,
    Pending,
}

/// `guest.allocate_address` 的结果。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GuestAddressPreparation {
    pub state: PreparationState,
}
