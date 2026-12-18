use super::*;

impl Client {
    /// 治理头、提交历史和操作状态查询接口。
    pub fn governance(&self) -> Governance<'_> {
        Governance { client: self }
    }
}

/// 治理查询。写入仍需构造并签署治理操作。
#[derive(Clone, Copy)]
pub struct Governance<'a> {
    client: &'a Client,
}

impl Governance<'_> {
    pub fn commits(&self) -> Result<Listing<CommitRecord, GovernanceView>, ClientError> {
        self.client.list_typed(Collection::Commits)
    }

    pub fn head(&self) -> Result<GovernanceHead, ClientError> {
        self.client.call_as(Method::ManagementHead, json!({}))
    }

    pub fn author_head(
        &self,
        author_public: &[u8; 32],
        capability_proof: Option<OpId>,
    ) -> Result<GovernanceHead, ClientError> {
        let mut params = json!({"author_public": hex(author_public)});
        if let Some(proof) = capability_proof.filter(|proof| *proof != OpId::NONE) {
            params["capability_proof"] = json!(proof.to_string());
        }
        self.client.call_as(Method::ManagementHead, params)
    }

    pub fn self_status(&self) -> Result<ManagementSelf, ClientError> {
        self.client.call_as(Method::ManagementSelf, json!({}))
    }

    pub fn capabilities(&self) -> Result<Listing<CapabilityRecord, GovernanceView>, ClientError> {
        self.client.list_typed(Collection::Capabilities)
    }

    pub fn op_status(&self, op_id: &OpId) -> Result<OperationStatus, ClientError> {
        let status: OperationStatus = self.client.call_as(
            Method::ManagementOpStatus,
            json!({"op_id": op_id.to_string()}),
        )?;
        if status.op_id != *op_id {
            return Err(ClientError::InvalidResponse);
        }
        Ok(status)
    }

    pub fn wait_commit(
        &self,
        op_id: &OpId,
        timeout_ms: u32,
        require_materialized: bool,
    ) -> Result<OperationStatus, ClientError> {
        let status: OperationStatus = self.client.call_as(
            Method::ManagementWaitCommit,
            json!({
                "op_id": op_id.to_string(),
                "timeout_ms": timeout_ms,
                "require_materialized": require_materialized,
            }),
        )?;
        if status.op_id != *op_id
            || status.state != OperationState::Committed
            || !status.committed
            || (require_materialized && !status.materialized)
        {
            return Err(ClientError::InvalidResponse);
        }
        Ok(status)
    }

    /// 请求服务端准备治理提案签名输入和一次性 token。
    pub fn prepare(&self, op: &Op) -> Result<PreparedOperation, ClientError> {
        let dto = OpDto::from(op.clone());
        let prepare = PrepareOp {
            claims: dto.claims,
            author_public: dto.author_public,
            action: dto.action,
        };
        self.client
            .call_as(Method::ManagementPrepareOp, json!(prepare))
    }

    /// 提交已签名的治理操作。`prepare_token` 来自 `prepare`。
    pub fn submit(
        &self,
        op: &Op,
        prepare_token: Option<&str>,
        key: Option<&str>,
    ) -> Result<Submission, ClientError> {
        let expected = op.id().map_err(ClientError::Transport)?;
        self.client.write_submission(
            Method::ManagementSubmitOp,
            json!({"op": OpDto::from(op.clone()), "prepare_token": prepare_token}),
            key,
            expected,
        )
    }
}
