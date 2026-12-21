//! Strict TOML input shared by the node and its CLI. This module is for configuration files,
//! not JSON control protocols, events, fixtures or other machine-readable data.
use serde::de::DeserializeOwned;
use serde::{Deserialize, Deserializer, Serialize, Serializer, de, ser::SerializeMap};
use std::{
    collections::BTreeMap,
    ops::{Index, IndexMut},
};
use toml_edit::{DocumentMut, Item, Table, Value};

/// 严格的 TOML 配置值模型；只包含字符串、整数、布尔、数组与表。
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ConfigValue {
    Null,
    Bool(bool),
    Integer(i64),
    Unsigned(u64),
    String(String),
    Array(Vec<ConfigValue>),
    Table(BTreeMap<String, ConfigValue>),
}

impl ConfigValue {
    pub fn is_null(&self) -> bool {
        matches!(self, Self::Null)
    }

    pub fn as_str(&self) -> Option<&str> {
        match self {
            Self::String(value) => Some(value),
            _ => None,
        }
    }

    pub fn as_bool(&self) -> Option<bool> {
        match self {
            Self::Bool(value) => Some(*value),
            _ => None,
        }
    }

    pub fn as_i64(&self) -> Option<i64> {
        match self {
            Self::Integer(value) => Some(*value),
            Self::Unsigned(value) => i64::try_from(*value).ok(),
            _ => None,
        }
    }

    pub fn as_u64(&self) -> Option<u64> {
        match self {
            Self::Integer(value) => u64::try_from(*value).ok(),
            Self::Unsigned(value) => Some(*value),
            _ => None,
        }
    }

    pub fn as_array(&self) -> Option<&[ConfigValue]> {
        match self {
            Self::Array(values) => Some(values),
            _ => None,
        }
    }

    pub fn as_array_mut(&mut self) -> Option<&mut Vec<ConfigValue>> {
        match self {
            Self::Array(values) => Some(values),
            _ => None,
        }
    }

    pub fn as_object(&self) -> Option<&BTreeMap<String, ConfigValue>> {
        match self {
            Self::Table(values) => Some(values),
            _ => None,
        }
    }

    pub fn as_object_mut(&mut self) -> Option<&mut BTreeMap<String, ConfigValue>> {
        match self {
            Self::Table(values) => Some(values),
            _ => None,
        }
    }

    pub fn is_object(&self) -> bool {
        matches!(self, Self::Table(_))
    }

    pub fn get(&self, key: &str) -> Option<&ConfigValue> {
        self.as_object()?.get(key)
    }

    pub fn get_mut(&mut self, key: &str) -> Option<&mut ConfigValue> {
        self.as_object_mut()?.get_mut(key)
    }

    pub fn insert(&mut self, key: impl Into<String>, value: ConfigValue) -> Option<ConfigValue> {
        self.as_object_mut()?.insert(key.into(), value)
    }

    pub fn remove(&mut self, key: &str) -> Option<ConfigValue> {
        self.as_object_mut()?.remove(key)
    }

    /// 从严格解析的 TOML 文档构造类型化值。
    pub fn from_document(document: &DocumentMut) -> Result<Self, InvalidConfig> {
        from_document(document)
    }
}

impl Index<&str> for ConfigValue {
    type Output = ConfigValue;

    fn index(&self, key: &str) -> &Self::Output {
        self.get(key).unwrap_or(&ConfigValue::Null)
    }
}

impl IndexMut<&str> for ConfigValue {
    fn index_mut(&mut self, key: &str) -> &mut Self::Output {
        self.as_object_mut()
            .expect("config value is not a table")
            .entry(key.to_owned())
            .or_insert(ConfigValue::Null)
    }
}

impl Index<usize> for ConfigValue {
    type Output = ConfigValue;

    fn index(&self, index: usize) -> &Self::Output {
        self.as_array()
            .and_then(|values| values.get(index))
            .unwrap_or(&ConfigValue::Null)
    }
}

impl IndexMut<usize> for ConfigValue {
    fn index_mut(&mut self, index: usize) -> &mut Self::Output {
        &mut self.as_array_mut().expect("config value is not an array")[index]
    }
}

impl From<bool> for ConfigValue {
    fn from(value: bool) -> Self {
        Self::Bool(value)
    }
}

impl From<i64> for ConfigValue {
    fn from(value: i64) -> Self {
        Self::Integer(value)
    }
}

impl From<u64> for ConfigValue {
    fn from(value: u64) -> Self {
        Self::Unsigned(value)
    }
}

impl From<&str> for ConfigValue {
    fn from(value: &str) -> Self {
        Self::String(value.to_owned())
    }
}

impl From<String> for ConfigValue {
    fn from(value: String) -> Self {
        Self::String(value)
    }
}

impl PartialEq<bool> for ConfigValue {
    fn eq(&self, other: &bool) -> bool {
        self.as_bool() == Some(*other)
    }
}

impl PartialEq<&str> for ConfigValue {
    fn eq(&self, other: &&str) -> bool {
        self.as_str() == Some(*other)
    }
}

impl PartialEq<str> for ConfigValue {
    fn eq(&self, other: &str) -> bool {
        self.as_str() == Some(other)
    }
}

impl std::fmt::Display for ConfigValue {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "{self:?}")
    }
}

#[cfg(feature = "test-support")]
impl From<serde_json::Value> for ConfigValue {
    fn from(value: serde_json::Value) -> Self {
        match value {
            serde_json::Value::Null => Self::Null,
            serde_json::Value::Bool(value) => Self::Bool(value),
            serde_json::Value::Number(value) => {
                if let Some(value) = value.as_i64() {
                    Self::Integer(value)
                } else if let Some(value) = value.as_u64() {
                    Self::Unsigned(value)
                } else {
                    Self::String(value.to_string())
                }
            }
            serde_json::Value::String(value) => Self::String(value),
            serde_json::Value::Array(values) => {
                Self::Array(values.into_iter().map(Into::into).collect())
            }
            serde_json::Value::Object(values) => Self::Table(
                values
                    .into_iter()
                    .map(|(key, value)| (key, value.into()))
                    .collect(),
            ),
        }
    }
}

#[cfg(feature = "test-support")]
impl PartialEq<serde_json::Value> for ConfigValue {
    fn eq(&self, other: &serde_json::Value) -> bool {
        match (self, other) {
            (Self::Null, serde_json::Value::Null) => true,
            (Self::Bool(a), serde_json::Value::Bool(b)) => a == b,
            (Self::String(a), serde_json::Value::String(b)) => a == b,
            (Self::Integer(_) | Self::Unsigned(_), serde_json::Value::Number(value)) => {
                value.as_u64() == self.as_u64() && value.as_i64() == self.as_i64()
            }
            (Self::Array(a), serde_json::Value::Array(b)) => {
                a.len() == b.len() && a.iter().zip(b).all(|(a, b)| a == b)
            }
            (Self::Table(a), serde_json::Value::Object(b)) => {
                a.len() == b.len()
                    && a.iter()
                        .all(|(key, value)| b.get(key).is_some_and(|other| value == other))
            }
            _ => false,
        }
    }
}

impl Serialize for ConfigValue {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::Null => serializer.serialize_unit(),
            Self::Bool(value) => serializer.serialize_bool(*value),
            Self::Integer(value) => serializer.serialize_i64(*value),
            Self::Unsigned(value) => serializer.serialize_u64(*value),
            Self::String(value) => serializer.serialize_str(value),
            Self::Array(values) => values.serialize(serializer),
            Self::Table(values) => {
                let mut map = serializer.serialize_map(Some(values.len()))?;
                for (key, value) in values {
                    map.serialize_entry(key, value)?;
                }
                map.end()
            }
        }
    }
}

impl<'de> Deserialize<'de> for ConfigValue {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Visitor;
        impl<'de> de::Visitor<'de> for Visitor {
            type Value = ConfigValue;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("a TOML configuration value")
            }

            fn visit_unit<E: de::Error>(self) -> Result<ConfigValue, E> {
                Ok(ConfigValue::Null)
            }

            fn visit_none<E: de::Error>(self) -> Result<ConfigValue, E> {
                Ok(ConfigValue::Null)
            }

            fn visit_some<D: Deserializer<'de>>(
                self,
                deserializer: D,
            ) -> Result<ConfigValue, D::Error> {
                ConfigValue::deserialize(deserializer)
            }

            fn visit_bool<E: de::Error>(self, value: bool) -> Result<ConfigValue, E> {
                Ok(ConfigValue::Bool(value))
            }

            fn visit_i64<E: de::Error>(self, value: i64) -> Result<ConfigValue, E> {
                Ok(ConfigValue::Integer(value))
            }

            fn visit_u64<E: de::Error>(self, value: u64) -> Result<ConfigValue, E> {
                match i64::try_from(value) {
                    Ok(value) => Ok(ConfigValue::Integer(value)),
                    Err(_) => Ok(ConfigValue::Unsigned(value)),
                }
            }

            fn visit_f64<E: de::Error>(self, _value: f64) -> Result<ConfigValue, E> {
                Err(E::custom("floating-point values are not supported"))
            }

            fn visit_str<E: de::Error>(self, value: &str) -> Result<ConfigValue, E> {
                Ok(ConfigValue::String(value.to_owned()))
            }

            fn visit_string<E: de::Error>(self, value: String) -> Result<ConfigValue, E> {
                Ok(ConfigValue::String(value))
            }

            fn visit_seq<A: de::SeqAccess<'de>>(self, mut seq: A) -> Result<ConfigValue, A::Error> {
                let mut values = Vec::new();
                while let Some(value) = seq.next_element()? {
                    values.push(value);
                }
                Ok(ConfigValue::Array(values))
            }

            fn visit_map<A: de::MapAccess<'de>>(self, mut map: A) -> Result<ConfigValue, A::Error> {
                let mut values = BTreeMap::new();
                while let Some((key, value)) = map.next_entry()? {
                    if values.insert(key, value).is_some() {
                        return Err(de::Error::custom("duplicate key"));
                    }
                }
                Ok(ConfigValue::Table(values))
            }
        }
        deserializer.deserialize_any(Visitor)
    }
}

/// The document is malformed, is not UTF-8, or contains an unsupported TOML value.
#[derive(Debug, Clone, Copy)]
pub struct InvalidConfig;

fn allowed_value(value: &Value) -> bool {
    match value {
        Value::String(_) | Value::Integer(_) | Value::Boolean(_) => true,
        Value::Array(array) => array.iter().all(allowed_value),
        Value::InlineTable(table) => table.iter().all(|(_, value)| allowed_value(value)),
        Value::Float(_) | Value::Datetime(_) => false,
    }
}

fn allowed_item(item: &Item) -> bool {
    match item {
        Item::None => false,
        Item::Value(value) => allowed_value(value),
        Item::Table(table) => table.iter().all(|(_, item)| allowed_item(item)),
        Item::ArrayOfTables(tables) => tables
            .iter()
            .all(|table| table.iter().all(|(_, item)| allowed_item(item))),
    }
}

/// Parse a whole UTF-8 TOML document, rejecting duplicate/conflicting keys and floats/datetimes.
pub fn document(bytes: &[u8]) -> Result<DocumentMut, InvalidConfig> {
    let text = std::str::from_utf8(bytes).map_err(|_| InvalidConfig)?;
    let document = text.parse::<DocumentMut>().map_err(|_| InvalidConfig)?;
    validate_values(&document)?;
    Ok(document)
}

fn validate_values(document: &DocumentMut) -> Result<(), InvalidConfig> {
    if !document.iter().all(|(_, item)| allowed_item(item)) {
        return Err(InvalidConfig);
    }
    Ok(())
}

/// Deserialize after strict syntax and value checks; schema-specific unknown fields are rejected
/// by the caller's `#[serde(deny_unknown_fields)]` types.
pub fn deserialize<T: DeserializeOwned>(bytes: &[u8]) -> Result<T, InvalidConfig> {
    toml_edit::de::from_document(document(bytes)?).map_err(|_| InvalidConfig)
}

/// 从已解析的文档反序列化类型化配置，保留原文档中的注释。
pub fn from_document<T: DeserializeOwned>(document: &DocumentMut) -> Result<T, InvalidConfig> {
    validate_values(document)?;
    toml_edit::de::from_document(document.clone()).map_err(|_| InvalidConfig)
}

/// 测试夹具边界：仅在 `test-support` 构建下把严格 TOML 转成供断言使用的 JSON 形状。
///
/// 生产路径不调用此函数；配置模型由 `ConfigValue`、`DocumentMut` 和类型化记录承载。
#[cfg(feature = "test-support")]
pub fn value_tree(bytes: &[u8]) -> Result<serde_json::Value, InvalidConfig> {
    deserialize(bytes)
}

/// 将单个类型化配置值按 schema 反序列化；不经过 JSON 值树。
pub fn deserialize_value<T: DeserializeOwned>(value: &ConfigValue) -> Result<T, InvalidConfig> {
    deserialize_value_text(value).map_err(|_| InvalidConfig)
}

/// 与 [`deserialize_value`] 相同，但保留供调用方分类的 schema 错误文本。
pub fn deserialize_value_text<T: DeserializeOwned>(value: &ConfigValue) -> Result<T, String> {
    #[derive(Serialize)]
    struct Root<'a> {
        value: &'a ConfigValue,
    }
    #[derive(Deserialize)]
    struct Field<T> {
        value: T,
    }
    let document =
        toml_edit::ser::to_document(&Root { value }).map_err(|error| error.to_string())?;
    toml_edit::de::from_document::<Field<T>>(document)
        .map(|field| field.value)
        .map_err(|error| error.to_string())
}

fn comment_prefix(comment: &str) -> String {
    comment.lines().map(|line| format!("# {line}\n")).collect()
}

/// Attach a comment immediately before a field. Returns an error if the field is absent.
/// Each line is prefixed independently so comment text cannot inject TOML keys.
pub fn comment_field(table: &mut Table, name: &str, comment: &str) -> Result<(), InvalidConfig> {
    table
        .key_mut(name)
        .ok_or(InvalidConfig)?
        .leaf_decor_mut()
        .set_prefix(comment_prefix(comment));
    Ok(())
}

/// Attach a comment immediately before a table header, including an array-of-tables element.
pub fn comment_section(table: &mut Table, comment: &str) {
    table.decor_mut().set_prefix(comment_prefix(comment));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn typed_tree_preserves_nested_arrays_and_rejects_json() {
        let value: ConfigValue = deserialize(
            b"bind = ['a', 'b']\n[[bootstraps]]\nname = 'peer'\n[connectivity.dht]\nannounce = true\n",
        )
        .unwrap();
        assert_eq!(value["bind"][1], "b");
        assert_eq!(value["bootstraps"][0]["name"], "peer");
        assert_eq!(value["connectivity"]["dht"]["announce"], true);
        assert!(deserialize::<ConfigValue>(br#"{"bind":["a"]}"#).is_err());
    }

    #[test]
    fn decorations_are_utf8_comments_and_round_trip() {
        let mut doc = DocumentMut::new();
        doc["name"] = toml_edit::value("测试");
        doc["nested"] = toml_edit::table();
        doc["nested"]["enabled"] = toml_edit::value(true);
        comment_field(doc.as_table_mut(), "name", "文件用途与权限：0600\n名字").unwrap();
        let section = doc["nested"].as_table_mut().unwrap();
        comment_section(section, "设置");
        comment_field(section, "enabled", "是否启用").unwrap();
        let output = doc.to_string();
        assert!(output.contains("# 文件用途与权限：0600\n# 名字\n"));
        assert!(output.contains("# 设置\n[nested]"));
        assert!(output.contains("# 是否启用\n"));
        assert_eq!(
            deserialize::<ConfigValue>(output.as_bytes()).unwrap()["nested"]["enabled"],
            true
        );
        assert!(comment_field(doc.as_table_mut(), "missing", "无").is_err());
    }

    #[test]
    fn typed_deserialization_enforces_schema_at_each_depth() {
        #[derive(serde::Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Outer {
            nested: Inner,
        }
        #[derive(serde::Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Inner {
            enabled: bool,
        }
        let valid = b"[nested]\nenabled = true\n";
        assert!(deserialize::<Outer>(valid).unwrap().nested.enabled);
        for invalid in [
            &b"[nested]\nenabled = true\nunknown = 1\n"[..],
            &b"unknown = 1\n[nested]\nenabled = true\n"[..],
            &b"[nested]\nenabled = 1\n"[..],
            &b"[nested]\nenabled = true\nenabled = false\n"[..],
            &b"{\"nested\":{\"enabled\":true}}"[..],
        ] {
            assert!(deserialize::<Outer>(invalid).is_err());
        }
    }

    #[test]
    fn strict_syntax_and_supported_values() {
        assert!(document(b"a = 1\n[b]\nc = [true, false]\n").is_ok());
        for input in [
            &b"{\"a\": 1}"[..],
            &b"a = 1\na = 2"[..],
            &b"a.b = 1\n[a]\nb = 2"[..],
            &b"[a]\nb = 1\n[a]\nc = 2"[..],
            &b"a = [1, nan]"[..],
            &b"a = {b = inf}"[..],
            &b"a = 1979-05-27"[..],
            &[0xff][..],
        ] {
            assert!(document(input).is_err(), "accepted {input:?}");
        }
    }
}
