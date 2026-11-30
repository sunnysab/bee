//! Strict TOML input shared by the node and its CLI. This module is for configuration files,
//! not JSON control protocols, events, fixtures or other machine-readable data.
use serde::de::DeserializeOwned;
use toml_edit::{DocumentMut, Item, Value};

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
    if !document.iter().all(|(_, item)| allowed_item(item)) {
        return Err(InvalidConfig);
    }
    Ok(document)
}

/// Deserialize after strict syntax and value checks; schema-specific unknown fields are rejected
/// by the caller's `#[serde(deny_unknown_fields)]` types.
pub fn deserialize<T: DeserializeOwned>(bytes: &[u8]) -> Result<T, InvalidConfig> {
    document(bytes)?;
    let text = std::str::from_utf8(bytes).map_err(|_| InvalidConfig)?;
    toml_edit::de::from_str(text).map_err(|_| InvalidConfig)
}

#[cfg(test)]
mod tests {
    use super::*;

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
