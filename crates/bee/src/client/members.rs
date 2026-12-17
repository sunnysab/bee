use super::*;

impl Client {
    /// 成员查询接口。读取和写入成员均要求管理员身份。
    pub fn members(&self) -> Members<'_> {
        Members { client: self }
    }
}

/// 成员查询。`members.get` 额外返回读取时的治理头。
#[derive(Clone, Copy)]
pub struct Members<'a> {
    client: &'a Client,
}

impl Members<'_> {
    pub fn list(&self) -> Result<Listing<MemberRecord, GovernanceView>, ClientError> {
        self.client.list_typed(Collection::Members)
    }

    pub fn get(&self, node: &NodeId) -> Result<MemberDetail, ClientError> {
        serde_json::from_value(
            self.client
                .call(Method::MembersGet, json!({"node": hex(node)}))?,
        )
        .map_err(|_| ClientError::InvalidResponse)
    }

    /// 提交已签名的新增成员操作；操作动作必须是 `AddMember`。
    pub fn add(&self, op: &Op, key: Option<&str>) -> Result<Submission, ClientError> {
        let expected = op.id().map_err(ClientError::Transport)?;
        self.client.write_submission(
            Method::MembersAdd,
            json!({"signed_op": OpDto::from(op.clone())}),
            key,
            expected,
        )
    }

    /// 提交已签名的移除成员操作；操作动作必须是 `RemoveMember`。
    pub fn remove(&self, op: &Op, key: Option<&str>) -> Result<Submission, ClientError> {
        let expected = op.id().map_err(ClientError::Transport)?;
        self.client.write_submission(
            Method::MembersRemove,
            json!({"signed_op": OpDto::from(op.clone())}),
            key,
            expected,
        )
    }
}
