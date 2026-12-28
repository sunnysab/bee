use super::*;
use bee_control_protocol::{DecodedOutcome, codec::valid_idempotency_key};

#[derive(Debug, thiserror::Error)]
pub enum ClientError {
    #[error("MANAGEMENT_REQUEST_TOO_LARGE")]
    TooLarge,
    #[error("MANAGEMENT_BAD_ARGUMENTS")]
    InvalidKey,
    #[error("MANAGEMENT_CONTROL_FAILED: {0}")]
    Transport(#[source] Error),
    #[error("CURSOR_EXPIRED")]
    ViewChanged,
    #[error("MANAGEMENT_BAD_RESPONSE")]
    InvalidResponse,
    /// 等待期限已到，不代表操作被拒绝。可用原 ID 调用 `Governance::op_status`。
    #[error("WAIT_TIMEOUT: op_id={op_id}, query=management.op_status")]
    WaitTimeout {
        op_id: OpId,
        status: Option<Box<OperationStatus>>,
    },
    #[error("MANAGEMENT_REJECTED: {code} {message}")]
    Rejected {
        code: String,
        reason: String,
        message: String,
        details: Option<Box<p::RpcErrorDetails>>,
    },
    #[error("{operation}")]
    Unknown {
        operation: UncertainOperation,
        #[source]
        source: Option<Error>,
    },
    #[error("MANAGEMENT_RESULT_UNKNOWN: method={method}, key={key:?}, cause={source}")]
    WriteUnknown {
        method: String,
        key: String,
        #[source]
        source: Box<ClientError>,
    },
}

impl ClientError {
    /// 写入已发出但响应无效时，同样无法确认是否执行。
    pub fn uncertain_operation(&self) -> Option<UncertainOperation> {
        match self {
            Self::Unknown { operation, .. } => Some(*operation),
            Self::WriteUnknown { source, .. } => {
                Some(source.uncertain_operation().unwrap_or(UncertainOperation::Management))
            }
            _ => None,
        }
    }
}

impl Client {
    pub(super) fn decode_base64(value: &str) -> Result<Vec<u8>, ClientError> {
        BASE64.decode(value).map_err(|_| ClientError::Rejected {
            code: "INVALID_ARGUMENT".to_owned(),
            reason: "INVALID_ARGUMENT".to_owned(),
            message: "Invalid request".to_owned(),
            details: None,
        })
    }

    /// 发送类型化操作并校验对应的响应分支。
    pub fn exchange_typed(&self, operation: Operation, key: Option<&str>) -> Result<Outcome, ClientError> {
        if key.is_some_and(|key| !valid_idempotency_key(key)) {
            return Err(ClientError::InvalidKey);
        }
        let request = p::Request {
            id: "bee-cli".to_owned(),
            idempotency_key: key.map(str::to_owned),
            operation: Some(operation),
        };
        let response = bee_control_client::exchange_blocking(&self.socket, &request, self.admin.as_ref(), self.network)
            .map_err(|error| match error {
                Error::OutcomeUnknown { operation, .. } => ClientError::Unknown {
                    operation,
                    source: Some(error),
                },
                Error::Rpc(bee_core::RpcFailure::RequestTooLarge) => ClientError::TooLarge,
                other => ClientError::Transport(other),
            })?;
        match response.outcome {
            DecodedOutcome::Result(outcome) => Ok(*outcome),
            DecodedOutcome::Error(error) => {
                let code = error.code.as_str().to_owned();
                if code == "WAIT_TIMEOUT"
                    && let Some(Operation::ManagementWaitCommit(wait)) = request.operation
                {
                    return Err(ClientError::wait_timeout(wait, error.details));
                }
                let operation = match code.as_str() {
                    "RESULT_UNKNOWN" => Some(UncertainOperation::Management),
                    "REJOIN_PUBLISH_UNCERTAIN" => Some(UncertainOperation::RejoinPublish),
                    _ => None,
                };
                if let Some(operation) = operation {
                    Err(ClientError::Unknown {
                        operation,
                        source: None,
                    })
                } else {
                    Err(ClientError::Rejected {
                        code,
                        reason: error.reason,
                        message: error.message,
                        details: error.details.map(Box::new),
                    })
                }
            }
        }
    }

    /// 读取一页 DNS 记录。
    pub fn dns_page(&self, params: p::PageRequest) -> Result<p::ManagementDnsResult, ClientError> {
        match self.exchange_typed(Operation::ManagementDns(params), None)? {
            Outcome::ManagementDns(page) => Ok(page),
            _ => Err(ClientError::InvalidResponse),
        }
    }

    pub(super) fn typed_call<T, P>(
        &self,
        operation: Operation,
        select: impl FnOnce(Outcome) -> Option<P>,
    ) -> Result<T, ClientError>
    where
        P: bee_node::control_types::Wire<T>,
    {
        let value = select(self.exchange_typed(operation, None)?).ok_or(ClientError::InvalidResponse)?;
        wire(value).map_err(|_| ClientError::InvalidResponse)
    }

    pub(super) fn typed_write<T, P>(
        &self,
        operation: Operation,
        key: Option<&str>,
        select: impl FnOnce(Outcome) -> Option<P>,
    ) -> Result<T, ClientError>
    where
        P: bee_node::control_types::Wire<T>,
    {
        self.typed_write_checked(operation, key, select, |_| true)
    }

    pub(super) fn typed_write_checked<T, P>(
        &self,
        operation: Operation,
        key: Option<&str>,
        select: impl FnOnce(Outcome) -> Option<P>,
        valid: impl FnOnce(&T) -> bool,
    ) -> Result<T, ClientError>
    where
        P: bee_node::control_types::Wire<T>,
    {
        let method = operation.method().name;
        let key = match key {
            Some(key) => Self::request_key(key)?.to_owned(),
            None => hex(&bee_core::random::<16>().map_err(ClientError::Transport)?),
        };
        let result = self
            .exchange_typed(operation, Some(&key))
            .and_then(|outcome| select(outcome).ok_or(ClientError::InvalidResponse))
            .and_then(|value| wire(value).map_err(|_| ClientError::InvalidResponse))
            .and_then(|value| {
                if valid(&value) {
                    Ok(value)
                } else {
                    Err(ClientError::InvalidResponse)
                }
            });
        result.map_err(|error| Self::write_error(method, &key, error))
    }

    fn write_error(method: &str, key: &str, error: ClientError) -> ClientError {
        match error {
            ClientError::Unknown { .. } | ClientError::InvalidResponse => ClientError::WriteUnknown {
                method: method.to_owned(),
                key: key.to_owned(),
                source: Box::new(error),
            },
            other => other,
        }
    }

    /// 校验幂等请求键；无效时返回 `ClientError::InvalidKey`。
    pub fn request_key(key: &str) -> Result<&str, ClientError> {
        if valid_idempotency_key(key) {
            Ok(key)
        } else {
            Err(ClientError::InvalidKey)
        }
    }
}
