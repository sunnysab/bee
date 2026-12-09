//! Strict TOML input shared by the node and its CLI. This module is for configuration files,
//! not JSON control protocols, events, fixtures or other machine-readable data.
use serde::de::DeserializeOwned;
use toml_edit::{DocumentMut, Item, Table, Value};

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

/// 从已解析的文档生成字段校验用的值树，保留原文档中的注释。
pub fn value_tree_from_document(
    document: &DocumentMut,
) -> Result<serde_json::Value, InvalidConfig> {
    validate_values(document)?;
    toml_edit::de::from_document(document.clone()).map_err(|_| InvalidConfig)
}

/// Convert strictly parsed TOML into the existing JSON-shaped in-memory tree used by field
/// validators. This does not accept JSON input, and does not affect any JSON wire formats.
pub fn value_tree(bytes: &[u8]) -> Result<serde_json::Value, InvalidConfig> {
    deserialize(bytes)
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
    fn tree_preserves_nested_arrays_and_rejects_json() {
        let value = value_tree(b"bind = ['a', 'b']\n[[bootstraps]]\nname = 'peer'\n[connectivity.dht]\nannounce = true\n").unwrap();
        assert_eq!(value["bind"][1], "b");
        assert_eq!(value["bootstraps"][0]["name"], "peer");
        assert_eq!(value["connectivity"]["dht"]["announce"], true);
        assert!(value_tree(br#"{"bind":["a"]}"#).is_err());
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
            value_tree(output.as_bytes()).unwrap()["nested"]["enabled"],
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
