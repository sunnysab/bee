use super::*;

impl Client {
    /// 成员配置快照、校验与重载接口。
    pub fn config(&self) -> Config<'_> {
        Config { client: self }
    }
}

/// 成员配置读取、校验与热重载。重载使用幂等写路径。
#[derive(Clone, Copy)]
pub struct Config<'a> {
    client: &'a Client,
}

impl Config<'_> {
    pub fn get(&self) -> Result<ConfigSnapshot, ClientError> {
        self.client
            .typed_call(Operation::ConfigGet(p::ConfigGetRequest {}), |outcome| match outcome {
                Outcome::ConfigGet(value) => Some(value),
                _ => None,
            })
    }

    pub fn validate(&self, base_generation: u64, patch: ConfigPatch) -> Result<ConfigValidation, ClientError> {
        let patch = wire(patch).map_err(ClientError::Transport)?;
        self.client.typed_call(
            Operation::ConfigValidate(p::ConfigValidateRequest {
                base_generation: Some(base_generation),
                patch: Some(patch),
            }),
            |outcome| match outcome {
                Outcome::ConfigValidate(value) => Some(value),
                _ => None,
            },
        )
    }

    pub fn reload(
        &self,
        base_generation: u64,
        patch: ConfigPatch,
        durable: bool,
    ) -> Result<ConfigReloadStatus, ClientError> {
        let patch = wire(patch).map_err(ClientError::Transport)?;
        self.client.typed_write(
            Operation::ConfigReload(p::ConfigReloadRequest {
                base_generation: Some(base_generation),
                patch: Some(patch),
                durable: Some(durable),
            }),
            None,
            |outcome| match outcome {
                Outcome::ConfigReload(value) => Some(value),
                _ => None,
            },
        )
    }

    pub fn reload_status(&self, reload_id: &str) -> Result<ConfigReloadStatus, ClientError> {
        self.client.typed_call(
            Operation::ConfigReloadStatus(p::ConfigReloadStatusRequest {
                reload_id: Some(reload_id.to_owned()),
            }),
            |outcome| match outcome {
                Outcome::ConfigReloadStatus(value) => Some(value),
                _ => None,
            },
        )
    }
}
