use super::*;
use bee_apiary_core::{
    error::ErrorCode,
    rpc::{Id, IdempotencyKey, Method as RpcMethod, Request, Response, ResponseBody},
};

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
    #[error("MANAGEMENT_REJECTED: {code} {message}")]
    Rejected {
        code: String,
        reason: String,
        message: String,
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
            Self::WriteUnknown { source, .. } => Some(
                source
                    .uncertain_operation()
                    .unwrap_or(UncertainOperation::Management),
            ),
            _ => None,
        }
    }
}

impl Client {
    /// 调用不需要幂等键的管理方法。
    pub fn call(&self, method: Method, params: Value) -> Result<Value, ClientError> {
        self.exchange(method, params, None)
    }

    pub(super) fn call_as<T: DeserializeOwned>(
        &self,
        method: Method,
        params: Value,
    ) -> Result<T, ClientError> {
        serde_json::from_value(self.call(method, params)?).map_err(|_| ClientError::InvalidResponse)
    }
    /// 写入操作可指定幂等键。提交后结果无法确认时，错误保留方法名和实际使用的键。
    pub fn write(
        &self,
        method: Method,
        params: Value,
        key: Option<&str>,
    ) -> Result<Value, ClientError> {
        self.write_value(method, params, key)
            .map(|(value, _)| value)
    }

    fn write_value(
        &self,
        method: Method,
        params: Value,
        key: Option<&str>,
    ) -> Result<(Value, String), ClientError> {
        let generated;
        let key = match key {
            Some(key) => Self::request_key(key)?.to_owned(),
            None => {
                generated = hex(&bee_core::random::<16>().map_err(ClientError::Transport)?);
                generated
            }
        };
        let value = self
            .exchange(method, params, Some(&key))
            .map_err(|error| match error {
                ClientError::Unknown { .. } | ClientError::InvalidResponse => {
                    ClientError::WriteUnknown {
                        method: method.as_str().to_owned(),
                        key: key.clone(),
                        source: Box::new(error),
                    }
                }
                other => other,
            })?;
        Ok((value, key))
    }

    pub(super) fn write_as<T: DeserializeOwned>(
        &self,
        method: Method,
        params: Value,
        key: Option<&str>,
    ) -> Result<T, ClientError> {
        let (value, key) = self.write_value(method, params, key)?;
        serde_json::from_value(value).map_err(|_| ClientError::WriteUnknown {
            method: method.as_str().to_owned(),
            key,
            source: Box::new(ClientError::InvalidResponse),
        })
    }

    pub(super) fn write_submission(
        &self,
        method: Method,
        params: Value,
        key: Option<&str>,
        expected: OpId,
    ) -> Result<Submission, ClientError> {
        let (value, key) = self.write_value(method, params, key)?;
        let submission: Submission =
            serde_json::from_value(value).map_err(|_| ClientError::WriteUnknown {
                method: method.as_str().to_owned(),
                key: key.clone(),
                source: Box::new(ClientError::InvalidResponse),
            })?;
        if submission.op_id() != expected {
            return Err(ClientError::WriteUnknown {
                method: method.as_str().to_owned(),
                key,
                source: Box::new(ClientError::InvalidResponse),
            });
        }
        Ok(submission)
    }

    /// 校验幂等请求键；无效时返回 `ClientError::InvalidKey`。
    pub fn request_key(key: &str) -> Result<&str, ClientError> {
        if IdempotencyKey::new(key).is_ok() {
            Ok(key)
        } else {
            Err(ClientError::InvalidKey)
        }
    }

    fn exchange(
        &self,
        method: Method,
        params: Value,
        key: Option<&str>,
    ) -> Result<Value, ClientError> {
        self.exchange_named(method.as_str(), params, key)
    }

    pub(super) fn local_call<T: DeserializeOwned>(
        &self,
        method: &str,
        params: Value,
    ) -> Result<T, ClientError> {
        let value = self.exchange_named(method, params, None)?;
        serde_json::from_value(value).map_err(|_| ClientError::InvalidResponse)
    }

    fn exchange_named(
        &self,
        method: &str,
        params: Value,
        key: Option<&str>,
    ) -> Result<Value, ClientError> {
        // 每个连接只提交一次请求，响应必须回显同一 ID。
        const ID: &str = "bee-cli";
        let id = Id::new(ID).map_err(|_| ClientError::InvalidResponse)?;
        let method = RpcMethod::new(method).map_err(|_| ClientError::InvalidResponse)?;
        let mut request =
            Request::new(id, method, params).map_err(|_| ClientError::InvalidResponse)?;
        if let Some(key) = key {
            request = request.with_idempotency_key(
                IdempotencyKey::new(key).map_err(|_| ClientError::InvalidKey)?,
            );
        }
        let frame = request.encode().map_err(|error| match error.code() {
            ErrorCode::RequestTooLarge => ClientError::TooLarge,
            _ => ClientError::InvalidResponse,
        })?;
        if frame.len() >= bee_apiary_client::MAX_REQUEST_BYTES {
            return Err(ClientError::TooLarge);
        }
        let request = std::str::from_utf8(&frame).map_err(|_| ClientError::InvalidResponse)?;
        let response = match &self.admin {
            Some(admin) => bee_apiary_client::control_admin_frame(&self.socket, request, admin),
            None => bee_apiary_client::control_frame(&self.socket, request),
        }
        .map_err(|error| match error {
            Error::OutcomeUnknown { operation, .. } => ClientError::Unknown {
                operation,
                source: Some(error),
            },
            other => ClientError::Transport(other),
        })?;
        let response = Response::decode(&response).map_err(|_| ClientError::InvalidResponse)?;
        // 管理认证在读取请求前完成，因此认证失败时尚无请求 ID。
        let unauthenticated = response.id().is_none()
            && response
                .error_body()
                .is_some_and(|error| error.code == ErrorCode::Unauthenticated);
        if response.id().map(Id::as_str) != Some(ID) && !unauthenticated {
            return Err(ClientError::InvalidResponse);
        }
        match response.body() {
            ResponseBody::Result(result @ Value::Object(_)) => Ok(result.clone()),
            ResponseBody::Error(error) => {
                let code = error.code.as_str().to_owned();
                let reason = error.reason().to_owned();
                let message = error.message.clone();
                let operation = match code.as_str() {
                    "RESULT_UNKNOWN" => UncertainOperation::Management,
                    "REJOIN_PUBLISH_UNCERTAIN" => UncertainOperation::RejoinPublish,
                    _ => {
                        return Err(ClientError::Rejected {
                            code,
                            reason,
                            message,
                        });
                    }
                };
                Err(ClientError::Unknown {
                    operation,
                    source: None,
                })
            }
            _ => Err(ClientError::InvalidResponse),
        }
    }
}
