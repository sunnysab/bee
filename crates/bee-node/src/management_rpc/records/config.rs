use super::*;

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
    pub config: serde_json::Value,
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
