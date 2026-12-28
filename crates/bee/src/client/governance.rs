use super::*;

impl ClientError {
    pub(super) fn wait_timeout(wait: p::ManagementWaitCommitRequest, details: Option<p::RpcErrorDetails>) -> Self {
        use p::rpc_error_details::Detail;
        let Some(op_id) = wait.op_id.and_then(|id| wire(id).ok()) else {
            return Self::InvalidResponse;
        };
        let status = match details.and_then(|details| details.detail) {
            Some(Detail::OperationStatus(value)) => {
                let Ok(status): Result<OperationStatus, _> = wire(value) else {
                    return Self::InvalidResponse;
                };
                if status.op_id != op_id {
                    return Self::InvalidResponse;
                }
                Some(Box::new(status))
            }
            Some(Detail::NullValue(_)) | None => None,
        };
        Self::WaitTimeout { op_id, status }
    }
}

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
        self.client.typed_call(
            Operation::ManagementHead(p::ManagementHeadRequest {
                author_public: None,
                capability_proof: None,
            }),
            |outcome| match outcome {
                Outcome::ManagementHead(value) => Some(value),
                _ => None,
            },
        )
    }

    pub fn author_head(
        &self,
        author_public: &[u8; 32],
        capability_proof: Option<OpId>,
    ) -> Result<GovernanceHead, ClientError> {
        let params = p::ManagementHeadRequest {
            author_public: Some(author_public.to_vec()),
            capability_proof: capability_proof
                .filter(|proof| *proof != OpId::NONE)
                .map(|proof| proof.as_bytes().to_vec()),
        };
        self.client
            .typed_call(Operation::ManagementHead(params), |outcome| match outcome {
                Outcome::ManagementHead(value) => Some(value),
                _ => None,
            })
    }

    pub fn self_status(&self) -> Result<ManagementSelf, ClientError> {
        self.client.typed_call(
            Operation::ManagementSelf(p::ManagementSelfRequest {}),
            |outcome| match outcome {
                Outcome::ManagementSelf(value) => Some(value),
                _ => None,
            },
        )
    }

    pub fn capabilities(&self) -> Result<Listing<CapabilityRecord, GovernanceView>, ClientError> {
        self.client.list_typed(Collection::Capabilities)
    }

    pub fn op_status(&self, op_id: &OpId) -> Result<OperationStatus, ClientError> {
        let status: OperationStatus = self.client.typed_call(
            Operation::ManagementOpStatus(p::ManagementOpStatusRequest {
                op_id: Some(op_id.as_bytes().to_vec()),
            }),
            |outcome| match outcome {
                Outcome::ManagementOpStatus(value) => Some(value),
                _ => None,
            },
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
        let params = p::ManagementWaitCommitRequest {
            op_id: Some(op_id.as_bytes().to_vec()),
            timeout_ms: Some(timeout_ms),
            require_materialized: Some(require_materialized),
        };
        let status: OperationStatus = self
            .client
            .typed_call(Operation::ManagementWaitCommit(params), |outcome| match outcome {
                Outcome::ManagementWaitCommit(value) => Some(value),
                _ => None,
            })?;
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
        let prepare = wire(prepare).map_err(ClientError::Transport)?;
        self.client
            .typed_call(Operation::ManagementPrepareOp(prepare), |outcome| match outcome {
                Outcome::ManagementPrepareOp(value) => Some(value),
                _ => None,
            })
    }

    /// 提交已签名的治理操作。`prepare_token` 来自 `prepare`。
    pub fn submit(&self, op: &Op, prepare_token: Option<&str>, key: Option<&str>) -> Result<Submission, ClientError> {
        let expected = op.id().map_err(ClientError::Transport)?;
        let params = p::ManagementSubmitOpRequest {
            op: Some(wire(OpDto::from(op.clone())).map_err(ClientError::Transport)?),
            prepare_token: prepare_token.map(str::to_owned),
        };
        self.client.typed_write_checked(
            Operation::ManagementSubmitOp(params),
            key,
            |outcome| match outcome {
                Outcome::ManagementSubmitOp(value) => Some(value),
                _ => None,
            },
            |value: &Submission| value.op_id() == expected,
        )
    }
}
