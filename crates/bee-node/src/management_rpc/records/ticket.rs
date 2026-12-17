use super::*;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TicketInspection {
    #[serde(with = "hex_bytes")]
    pub subject: [u8; 32],
    #[serde(with = "hex_bytes")]
    pub network: NetworkId,
    #[serde(with = "decimal_text")]
    pub revision: u64,
    #[serde(with = "decimal_text")]
    pub valid_from: u64,
    #[serde(with = "decimal_text")]
    pub expires: u64,
    pub revoked: bool,
    pub verified: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TicketAdmissionState {
    AdmittedLocal,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TicketAdmission {
    #[serde(with = "hex_bytes")]
    pub node: NodeId,
    #[serde(with = "decimal_text")]
    pub revision: u64,
    pub state: TicketAdmissionState,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TicketIssueState {
    Issued,
    Revoked,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TicketIssuance {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ticket: Option<String>,
    #[serde(with = "hex_bytes")]
    pub ticket_sha256: [u8; 32],
    #[serde(with = "decimal_text")]
    pub revision: u64,
    pub state: TicketIssueState,
}
