//! 成员配置中的统计模式解析；Linux 与 Windows 前台共用。

use bee_core::{Error, Result};
use bee_local_config::toml_config::ConfigValue;
use std::io;

const LOCATION: &str = "$.statistics";
const BAD: &str = "BAD_SERVICE_CONFIG_OR_COMMAND";

fn diagnostic(code: &str, location: &str) -> Error {
    io::Error::new(io::ErrorKind::InvalidData, format!("{code}: {location}")).into()
}

fn key_path(parent: &str, key: &str) -> String {
    if !key.is_empty() && key.len() <= 64 && key.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
        format!("{parent}.{key}")
    } else {
        let name: String = key.chars().take(64).flat_map(char::escape_default).collect();
        format!("{parent}[\"{name}\"]")
    }
}

fn invalid(path: &str) -> Error {
    diagnostic(BAD, path)
}

#[derive(Debug)]
pub(crate) struct Config {
    mode: &'static str,
    endpoint: Option<String>,
}

impl Config {
    pub(crate) fn mode(&self) -> &'static str {
        self.mode
    }

    pub(crate) fn endpoint(&self) -> Option<&str> {
        self.endpoint.as_deref()
    }
}

pub(crate) fn parse(value: Option<&ConfigValue>) -> Result<Config> {
    let Some(value) = value else {
        return Ok(Config {
            mode: "builtin",
            endpoint: None,
        });
    };
    let object = value.as_object().ok_or_else(|| invalid(LOCATION))?;
    if let Some(key) = object.keys().find(|key| !matches!(key.as_str(), "mode" | "endpoint")) {
        return Err(diagnostic("UNKNOWN_MEMBER_CONFIG_FIELD", &key_path(LOCATION, key)));
    }
    let mode = object
        .get("mode")
        .and_then(ConfigValue::as_str)
        .ok_or_else(|| invalid("$.statistics.mode"))?;
    match mode {
        "off" | "builtin" => {
            if object.contains_key("endpoint") {
                return Err(invalid("$.statistics.endpoint"));
            }
            Ok(Config {
                mode: if mode == "off" { "off" } else { "builtin" },
                endpoint: None,
            })
        }
        "otel" => {
            #[cfg(not(feature = "otel"))]
            {
                Err(Error::Invalid("OTEL_FEATURE_DISABLED"))
            }
            #[cfg(feature = "otel")]
            {
                let endpoint = object
                    .get("endpoint")
                    .and_then(ConfigValue::as_str)
                    .ok_or_else(|| invalid("$.statistics.endpoint"))?;
                crate::telemetry::otel::endpoint_url(endpoint)
                    .map_err(|_| diagnostic("OTEL_BAD_ENDPOINT", "$.statistics.endpoint"))?;
                Ok(Config {
                    mode: "otel",
                    endpoint: Some(endpoint.to_owned()),
                })
            }
        }
        _ => Err(invalid("$.statistics.mode")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn json_value(value: serde_json::Value) -> ConfigValue {
        match value {
            serde_json::Value::Null => ConfigValue::Null,
            serde_json::Value::Bool(value) => ConfigValue::Bool(value),
            serde_json::Value::Number(value) => {
                if let Some(value) = value.as_i64() {
                    ConfigValue::Integer(value)
                } else if let Some(value) = value.as_u64() {
                    ConfigValue::Unsigned(value)
                } else {
                    ConfigValue::String(value.to_string())
                }
            }
            serde_json::Value::String(value) => ConfigValue::String(value),
            serde_json::Value::Array(values) => ConfigValue::Array(values.into_iter().map(json_value).collect()),
            serde_json::Value::Object(values) => ConfigValue::Table(
                values
                    .into_iter()
                    .map(|(key, value)| (key, json_value(value)))
                    .collect(),
            ),
        }
    }

    macro_rules! json {
        ($($tokens:tt)*) => {
            json_value(::serde_json::json!($($tokens)*))
        };
    }

    #[test]
    fn statistics_modes_are_explicit_and_feature_gated() {
        assert_eq!(parse(None).unwrap().mode(), "builtin");
        assert_eq!(parse(None).unwrap().endpoint(), None);
        for mode in ["off", "builtin"] {
            let value = json!({"mode":mode});
            let parsed = parse(Some(&value)).unwrap();
            assert_eq!(parsed.mode(), mode);
            assert_eq!(parsed.endpoint(), None);
            assert!(parse(Some(&json!({"mode":mode,"endpoint":"http://127.0.0.1:4318"}))).is_err());
        }
        for value in [
            json!(null),
            json!({"mode":"unknown"}),
            json!({"mode":"builtin","label":"secret"}),
        ] {
            assert!(parse(Some(&value)).is_err());
        }
        let value = json!({"mode":"otel","endpoint":"http://127.0.0.1:4318"});
        #[cfg(feature = "otel")]
        {
            let parsed = parse(Some(&value)).unwrap();
            assert_eq!(parsed.mode(), "otel");
            assert_eq!(parsed.endpoint(), Some("http://127.0.0.1:4318"));
        }
        #[cfg(not(feature = "otel"))]
        assert!(matches!(
            parse(Some(&value)),
            Err(Error::Invalid("OTEL_FEATURE_DISABLED"))
        ));
    }

    #[cfg(feature = "otel")]
    #[test]
    fn otel_config_reuses_exporter_endpoint_validation_without_exposing_values() {
        for endpoint in [
            "https://127.0.0.1:4318",
            "http://name:private-value@127.0.0.1:4318",
            "http://127.0.0.1:4318?token=private-value",
            "http://:4318",
        ] {
            let config = json!({"mode":"otel", "endpoint":endpoint});
            let error = parse(Some(&config)).unwrap_err().to_string();
            assert!(error.ends_with("OTEL_BAD_ENDPOINT: $.statistics.endpoint"));
            assert!(!error.contains(endpoint) && !error.contains("private-value"));
        }
    }
}
