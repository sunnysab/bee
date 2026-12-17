use super::*;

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
    #[error("MANAGEMENT_RESULT_UNKNOWN: {}", operation.code())]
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

    pub fn request_key(key: &str) -> Result<&str, ClientError> {
        if (16..=128).contains(&key.len()) && key.bytes().all(|byte| (0x20..=0x7e).contains(&byte))
        {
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
        // 每个连接只提交一个请求，响应必须回显同一 ID。
        const ID: &str = "bee-cli";
        let mut request = json!({"v":1,"id":ID,"method":method.as_str(),"params":params});
        if let Some(key) = key {
            request["idempotency_key"] = key.into();
        }
        let request = request.to_string();
        if request.len() >= bee_node::CONTROL_REQUEST_LIMIT {
            return Err(ClientError::TooLarge);
        }
        let mut response = match &self.admin {
            Some(admin) => bee_node::control_admin(&self.socket, &request, admin),
            None => bee_node::control(&self.socket, &request),
        }
        .map_err(|error| match error {
            Error::OutcomeUnknown { operation, .. } => ClientError::Unknown {
                operation,
                source: Some(error),
            },
            other => ClientError::Transport(other),
        })?;
        if response["v"] != 1 {
            return Err(ClientError::InvalidResponse);
        }
        // 管理认证在读取请求前完成，因此认证失败时尚无请求 ID。
        let unauthenticated = response.get("id") == Some(&Value::Null)
            && response.get("result").is_none()
            && response["error"]["code"] == "UNAUTHENTICATED";
        if response["id"] != ID && !unauthenticated {
            return Err(ClientError::InvalidResponse);
        }
        let response = response
            .as_object_mut()
            .ok_or(ClientError::InvalidResponse)?;
        match (response.remove("result"), response.remove("error")) {
            (Some(result @ Value::Object(_)), None) => Ok(result),
            (None, Some(error)) => {
                let code = error["code"].as_str().ok_or(ClientError::InvalidResponse)?;
                let reason = error["reason"].as_str().unwrap_or(code).to_owned();
                let message = error["message"].as_str().unwrap_or_default().to_owned();
                let operation = match code {
                    "RESULT_UNKNOWN" => UncertainOperation::Management,
                    "REJOIN_PUBLISH_UNCERTAIN" => UncertainOperation::RejoinPublish,
                    _ => {
                        return Err(ClientError::Rejected {
                            code: code.to_owned(),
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
