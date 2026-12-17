use super::*;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RejoinPrepareState {
    Prepared,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum RejoinInputFormat {
    #[serde(rename = "RJNB")]
    Rjnb,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RejoinRequirements {
    pub input_format: RejoinInputFormat,
    pub max_package_bytes: usize,
    pub live_seconds: u64,
    #[serde(with = "identifier_text")]
    pub checkpoint_id: CommitId,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RejoinPrepared {
    #[serde(with = "hex_bytes")]
    pub rejoin_id: [u8; 16],
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request: Option<String>,
    pub state: RejoinPrepareState,
    pub requirements: RejoinRequirements,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RejoinPublishState {
    Published,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RejoinImported {
    pub state: RejoinPublishState,
    #[serde(with = "hex_bytes")]
    pub owner: NodeId,
    pub head: OperationCommit,
    pub directory: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransitGrantIssued {
    #[serde(with = "hex_bytes")]
    pub holder: NodeId,
    #[serde(with = "decimal_text")]
    pub revision: u64,
    #[serde(with = "decimal_text")]
    pub ticket_revision: u64,
    #[serde(with = "decimal_text")]
    pub not_before: u64,
    #[serde(with = "decimal_text")]
    pub expires: u64,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "optional_hex_bytes"
    )]
    pub grant: Option<[u8; TRANSIT_GRANT_BYTES]>,
}
