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
        self.client.call_as(Method::ConfigGet, json!({}))
    }

    pub fn validate(
        &self,
        base_generation: u64,
        patch: ConfigPatch,
    ) -> Result<ConfigValidation, ClientError> {
        self.client.call_as(
            Method::ConfigValidate,
            json!({"base_generation": base_generation.to_string(), "patch": patch}),
        )
    }

    pub fn reload(
        &self,
        base_generation: u64,
        patch: ConfigPatch,
        durable: bool,
    ) -> Result<ConfigReloadStatus, ClientError> {
        self.client.write_as(
            Method::ConfigReload,
            json!({
                "base_generation": base_generation.to_string(),
                "patch": patch,
                "durable": durable,
            }),
            None,
        )
    }

    pub fn reload_status(&self, reload_id: &str) -> Result<ConfigReloadStatus, ClientError> {
        self.client
            .call_as(Method::ConfigReloadStatus, json!({"reload_id": reload_id}))
    }
}
