use super::*;
use bee_local_config::toml_config::{ConfigValue, InvalidConfig};
use std::collections::BTreeMap;

/// 成员配置补丁：顶层字段到类型化配置值的映射，线上仍编码为 JSON 对象。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct ConfigPatch(BTreeMap<String, ConfigValue>);

impl ConfigPatch {
    pub fn new(fields: BTreeMap<String, ConfigValue>) -> Self {
        Self(fields)
    }

    pub fn from_value(value: ConfigValue) -> Option<Self> {
        match value {
            ConfigValue::Table(fields) => Some(Self(fields)),
            _ => None,
        }
    }

    pub fn from_toml(bytes: &[u8]) -> std::result::Result<Self, InvalidConfig> {
        let document = bee_local_config::toml_config::document(bytes)?;
        let value: ConfigValue = bee_local_config::toml_config::from_document(&document)?;
        Self::from_value(value).ok_or(InvalidConfig)
    }

    pub fn fields(&self) -> &BTreeMap<String, ConfigValue> {
        &self.0
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConfigSourceFormat {
    Toml,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConfigEffectiveState {
    Active,
    Degraded,
    Applying,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfigEffective {
    pub durable: bool,
    pub source_changed: bool,
    pub state: ConfigEffectiveState,
}

/// Result of `config.get`. Secret paths are redacted in `config`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfigSnapshot {
    #[serde(with = "decimal_text")]
    pub generation: u64,
    pub source_format: ConfigSourceFormat,
    pub config: ConfigValue,
    pub effective: ConfigEffective,
    #[serde(default)]
    pub head: Option<HeadRef>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConfigChangeClassification {
    Live,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfigChange {
    pub field: String,
    pub classification: ConfigChangeClassification,
}

/// Result of `config.validate`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfigValidation {
    pub valid: bool,
    pub changes: Vec<ConfigChange>,
    pub warnings: Vec<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConfigReloadState {
    Active,
    Applying,
    Degraded,
    Blocked,
}

/// Result of `config.reload` and `config.reload_status`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfigReloadStatus {
    pub reload_id: String,
    #[serde(with = "decimal_text")]
    pub generation: u64,
    pub changes: Vec<ConfigChange>,
    pub durable: bool,
    pub state: ConfigReloadState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    pub effective: ConfigEffective,
}
