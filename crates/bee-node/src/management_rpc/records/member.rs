use super::*;

/// One configured member as returned by `members.list` and `members.get`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemberRecord {
    #[serde(with = "hex_bytes")]
    pub node: NodeId,
    #[serde(with = "identifier_text")]
    pub resource: ResourceId,
    #[serde(with = "optional_hex_bytes")]
    pub principal: Option<[u8; 32]>,
    #[serde(with = "decimal_text")]
    pub expires: u64,
    pub relay: bool,
    pub data: bool,
    pub group: Option<NonZeroU32>,
    #[serde(with = "identifier_text")]
    pub op: OpId,
}

impl From<MemberView> for MemberRecord {
    fn from(member: MemberView) -> Self {
        Self {
            node: member.node,
            resource: bee_core::management::node_resource(&member.node),
            principal: None,
            expires: member.expires,
            relay: member.relay,
            data: member.data,
            group: member.group,
            op: member.op,
        }
    }
}

/// `members.get` result, including the governance head it was read at.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemberDetail {
    pub head: HeadRef,
    pub member: MemberRecord,
}
