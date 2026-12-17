use super::*;

/// One configured IP address pool.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PoolRecord {
    #[serde(with = "identifier_text")]
    pub pool: PoolId,
    #[serde(with = "identifier_text")]
    pub realm: RealmId,
    pub address: IpAddr,
    pub prefix_len: u8,
    #[serde(with = "pool_kind_text")]
    pub kind: PoolKind,
    pub lease_secs: u32,
    #[serde(with = "identifier_text")]
    pub op: OpId,
}

impl From<PoolView> for PoolRecord {
    fn from(view: PoolView) -> Self {
        Self {
            pool: view.pool,
            realm: view.realm,
            address: view.address,
            prefix_len: view.prefix_len,
            kind: view.kind,
            lease_secs: view.lease_secs,
            op: view.op,
        }
    }
}

/// One committed address claim.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AddressClaimRecord {
    #[serde(with = "identifier_text")]
    pub claim: AddressClaimId,
    #[serde(with = "identifier_text")]
    pub realm: RealmId,
    #[serde(with = "identifier_text")]
    pub pool: PoolId,
    #[serde(with = "hex_bytes")]
    pub node: NodeId,
    pub address: IpAddr,
    #[serde(with = "claim_kind_text")]
    pub kind: AddressClaimKind,
    #[serde(with = "decimal_text")]
    pub generation: u64,
    #[serde(with = "decimal_text")]
    pub valid_until: u64,
    #[serde(with = "identifier_text")]
    pub op: OpId,
}

impl From<AddressClaimView> for AddressClaimRecord {
    fn from(view: AddressClaimView) -> Self {
        Self {
            claim: view.claim,
            realm: view.realm,
            pool: view.pool,
            node: view.node,
            address: view.address,
            kind: view.kind,
            generation: view.generation,
            valid_until: view.valid_until,
            op: view.op,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AddressPhase {
    Unassigned,
    Proposed,
    Tentative,
    Active,
    Conflict,
    Renumbering,
    Released,
    Expired,
}

impl From<bee_core::ipam::Phase> for AddressPhase {
    fn from(phase: bee_core::ipam::Phase) -> Self {
        match phase {
            bee_core::ipam::Phase::Unassigned => Self::Unassigned,
            bee_core::ipam::Phase::Proposed => Self::Proposed,
            bee_core::ipam::Phase::Tentative => Self::Tentative,
            bee_core::ipam::Phase::Active => Self::Active,
            bee_core::ipam::Phase::Conflict => Self::Conflict,
            bee_core::ipam::Phase::Renumbering => Self::Renumbering,
            bee_core::ipam::Phase::Released => Self::Released,
            bee_core::ipam::Phase::Expired => Self::Expired,
        }
    }
}

/// One current IPAM address entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AddressRecord {
    #[serde(with = "identifier_text")]
    pub claim: AddressClaimId,
    #[serde(with = "hex_bytes")]
    pub node: NodeId,
    #[serde(with = "identifier_text")]
    pub pool: PoolId,
    pub address: IpAddr,
    #[serde(with = "claim_kind_text")]
    pub kind: AddressClaimKind,
    pub phase: AddressPhase,
    #[serde(with = "decimal_text")]
    pub valid_until: u64,
    #[serde(with = "hex_bytes")]
    pub proof: [u8; 32],
}

impl From<bee_core::ipam::Entry> for AddressRecord {
    fn from(entry: bee_core::ipam::Entry) -> Self {
        Self {
            claim: entry.id,
            node: entry.node,
            pool: entry.pool,
            address: entry.address,
            kind: entry.kind,
            phase: entry.phase.into(),
            valid_until: entry.valid_until,
            proof: *entry.authority_proof.as_bytes(),
        }
    }
}
