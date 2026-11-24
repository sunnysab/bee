//! 成员配置的 JSON 解析。控制命令继续使用自己的解析入口。
use mesh_core::{Error, Result};
use serde::de::{self, DeserializeSeed, MapAccess, SeqAccess, Visitor};
use serde_json::{Map, Value};
use std::{fmt, io};

// 核心错误类型只接受静态错误码；带字段位置的错误沿用 I/O InvalidData。
fn diagnostic(code: &str, location: &str) -> Error {
    io::Error::new(io::ErrorKind::InvalidData, format!("{code}: {location}")).into()
}

fn key_path(parent: &str, key: &str) -> String {
    if !key.is_empty()
        && key.len() <= 64
        && key.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
    {
        format!("{parent}.{key}")
    } else {
        // 限制长度并转义控制字符。路径只包含键名，永远不包含字段值。
        let name: String = key
            .chars()
            .take(64)
            .flat_map(char::escape_default)
            .collect();
        format!("{parent}[\"{name}\"]")
    }
}

struct Json<'a> {
    path: String,
    duplicate: &'a mut Option<String>,
}
impl<'de> DeserializeSeed<'de> for Json<'_> {
    type Value = Value;
    fn deserialize<D: de::Deserializer<'de>>(
        self,
        deserializer: D,
    ) -> std::result::Result<Value, D::Error> {
        deserializer.deserialize_any(self)
    }
}
impl<'de> Visitor<'de> for Json<'_> {
    type Value = Value;
    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("JSON")
    }
    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> std::result::Result<Value, A::Error> {
        let mut object = Map::new();
        while let Some(key) = map.next_key::<String>()? {
            let path = key_path(&self.path, &key);
            if object.contains_key(&key) {
                *self.duplicate = Some(path);
                return Err(de::Error::custom("duplicate member config key"));
            }
            let value = map.next_value_seed(Json {
                path,
                duplicate: &mut *self.duplicate,
            })?;
            object.insert(key, value);
        }
        Ok(Value::Object(object))
    }
    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> std::result::Result<Value, A::Error> {
        let mut array = Vec::new();
        while let Some(value) = seq.next_element_seed(Json {
            path: format!("{}[{}]", self.path, array.len()),
            duplicate: &mut *self.duplicate,
        })? {
            array.push(value);
        }
        Ok(Value::Array(array))
    }
    fn visit_bool<E: de::Error>(self, value: bool) -> std::result::Result<Value, E> {
        Ok(Value::from(value))
    }
    fn visit_i64<E: de::Error>(self, value: i64) -> std::result::Result<Value, E> {
        Ok(Value::from(value))
    }
    fn visit_u64<E: de::Error>(self, value: u64) -> std::result::Result<Value, E> {
        Ok(Value::from(value))
    }
    fn visit_f64<E: de::Error>(self, value: f64) -> std::result::Result<Value, E> {
        Ok(Value::from(value))
    }
    fn visit_str<E: de::Error>(self, value: &str) -> std::result::Result<Value, E> {
        Ok(Value::from(value))
    }
    fn visit_unit<E: de::Error>(self) -> std::result::Result<Value, E> {
        Ok(Value::Null)
    }
}

pub(super) fn parse_json(bytes: &[u8]) -> Result<Value> {
    let mut deserializer = serde_json::Deserializer::from_slice(bytes);
    let mut duplicate = None;
    let result = Json {
        path: "$".into(),
        duplicate: &mut duplicate,
    }
    .deserialize(&mut deserializer)
    .and_then(|value| {
        deserializer.end()?;
        Ok(value)
    });
    result.map_err(|error| match duplicate {
        Some(path) => diagnostic("DUPLICATE_MEMBER_CONFIG_KEY", &path),
        None => diagnostic(
            "BAD_MEMBER_CONFIG_JSON",
            &format!("line {}, column {}", error.line(), error.column()),
        ),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn duplicate_keys_name_the_member_config_location() {
        for (bytes, path) in [
            (
                &br#"{"scope":"hidden scope","scop\u0065":"another value"}"#[..],
                "$.scope",
            ),
            (
                &br#"{"bootstraps":[{"ticket_file":"hidden file","ticket_file":"another value"}]}"#
                    [..],
                "$.bootstraps[0].ticket_file",
            ),
            (
                &br#"{"unknown":[[{"nested":false,"nested":true}]]}"#[..],
                "$.unknown[0][0].nested",
            ),
        ] {
            let error = parse_json(bytes).unwrap_err().to_string();
            assert!(
                error.ends_with(&format!("DUPLICATE_MEMBER_CONFIG_KEY: {path}")),
                "{error}"
            );
            assert!(!error.contains("hidden") && !error.contains("another value"));
        }
        assert!(parse_json(br#"{"nested":[{"key":true},{"key":false}]}"#).is_ok());
    }
}
