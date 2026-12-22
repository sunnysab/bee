//! 根据共享描述符与展示标注转换 CLI 和旧日志的字段。
use base64::{Engine as _, engine::general_purpose::STANDARD};
use bee_control_protocol::{
    Error,
    schema::{
        Field, FieldKind, JsonKind, MAX_ITEMS, Message, MessageStyle, OneofStyle, ParsedMessage, ParsedValue, Schema,
        schema,
    },
};
use std::collections::HashSet;
fn invalid(message: impl Into<String>) -> Error {
    Error::invalid(message)
}

pub fn parsed_to_value(parsed: &ParsedMessage) -> Result<serde_json::Value, Error> {
    message_to_value(schema(), parsed)
}

fn message_to_value(schema: &Schema, parsed: &ParsedMessage) -> Result<serde_json::Value, Error> {
    let message = schema.message(&parsed.message)?;
    if message.style == MessageStyle::TransparentMap {
        return transparent_map_to_value(schema, message, parsed);
    }
    match message.full_name.as_str() {
        "bee.control.ConfigValue" => return config_value_to_value(schema, message, parsed),
        "bee.control.PacketProtocol" => return packet_protocol_to_value(schema, message, parsed),
        "bee.control.RpcErrorDetails" => {
            return rpc_error_details_to_value(schema, message, parsed);
        }
        "bee.control.Request" | "bee.control.Response" => {
            return Err(Error::Codec("Envelope is converted by codec".to_owned()));
        }
        _ => {}
    }
    let mut map = serde_json::Map::new();
    for field in &message.fields {
        if field.oneof.is_some() {
            continue;
        }
        let values = parsed.fields.get(&field.number);
        if field.repeated {
            match values {
                None => {
                    if field.meta.optional {
                        if field.meta.null_when_absent {
                            map.insert(field.name.clone(), serde_json::Value::Null);
                        }
                    } else if field.meta.json == JsonKind::Map {
                        map.insert(field.name.clone(), serde_json::Value::Object(serde_json::Map::new()));
                    } else {
                        map.insert(field.name.clone(), serde_json::Value::Array(Vec::new()));
                    }
                }
                Some(values) => {
                    if field.meta.json == JsonKind::Map {
                        let entry_type = match &field.kind {
                            FieldKind::Message(name) => name,
                            _ => return Err(Error::Codec("Map field is not a message".to_owned())),
                        };
                        let entry_message = schema.message(entry_type)?;
                        let key_field = entry_message
                            .by_name
                            .get("key")
                            .map(|index| &entry_message.fields[*index])
                            .ok_or_else(|| Error::Codec("Map entry lacks key".to_owned()))?;
                        let value_field = entry_message
                            .by_name
                            .get("value")
                            .map(|index| &entry_message.fields[*index])
                            .ok_or_else(|| Error::Codec("Map entry lacks value".to_owned()))?;
                        let mut object = serde_json::Map::new();
                        for value in values {
                            let ParsedValue::Message(entry) = value else {
                                return Err(invalid("Map entry is not a message"));
                            };
                            let (key, val) = entry_parts(schema, entry, key_field, value_field)?;
                            if object.insert(key, val).is_some() {
                                return Err(invalid("Duplicate map key"));
                            }
                        }
                        map.insert(field.name.clone(), serde_json::Value::Object(object));
                    } else {
                        let mut items = Vec::with_capacity(values.len());
                        for value in values {
                            items.push(convert_value(schema, field, value)?);
                        }
                        map.insert(field.name.clone(), serde_json::Value::Array(items));
                    }
                }
            }
            continue;
        }
        let value = values.and_then(|items| items.first());
        match value {
            None => {
                if field.meta.optional {
                    if field.meta.null_when_absent {
                        map.insert(field.name.clone(), serde_json::Value::Null);
                    }
                } else {
                    return Err(invalid(format!("Missing value for {}", field.name)));
                }
            }
            Some(value) => {
                let converted = if field.meta.wrapper {
                    convert_wrapper(schema, field, value)?
                } else if field.meta.json == JsonKind::List {
                    convert_list_wrapper(schema, field, value)?
                } else {
                    convert_value(schema, field, value)?
                };
                map.insert(field.name.clone(), converted);
            }
        }
    }
    for oneof in &message.oneofs {
        let mut present = None;
        for &index in &oneof.fields {
            let field = &message.fields[index];
            if let Some(values) = parsed.fields.get(&field.number)
                && let Some(value) = values.first()
            {
                if present.is_some() {
                    return Err(invalid("Conflicting oneof fields"));
                }
                present = Some((field, value));
            }
        }
        let Some((field, value)) = present else {
            return Err(invalid("Missing oneof fields"));
        };
        match oneof.style {
            OneofStyle::Tagged(tag) => {
                let converted = convert_value(schema, field, value)?;
                let serde_json::Value::Object(fields) = converted else {
                    return Err(invalid("Tagged oneof variant must be an object"));
                };
                map.insert(tag.to_owned(), serde_json::Value::String(field.name.clone()));
                for (key, value) in fields {
                    map.insert(key, value);
                }
            }
            OneofStyle::Untagged => {
                let converted = convert_value(schema, field, value)?;
                let serde_json::Value::Object(fields) = converted else {
                    return Err(invalid("Untagged oneof variant must be an object"));
                };
                for (key, value) in fields {
                    map.insert(key, value);
                }
            }
            OneofStyle::Keyed => {
                let converted = convert_value(schema, field, value)?;
                map.insert(field.name.clone(), converted);
            }
            OneofStyle::Special => {
                return Err(Error::Codec("Unhandled special oneof".to_owned()));
            }
        }
    }
    Ok(serde_json::Value::Object(map))
}

fn convert_value(schema: &Schema, field: &Field, value: &ParsedValue) -> Result<serde_json::Value, Error> {
    use serde_json::Value;
    match (&field.kind, value) {
        (FieldKind::Message(_), ParsedValue::Message(message)) => message_to_value(schema, message),
        (FieldKind::Enum(name), ParsedValue::I32(number)) => {
            let enumeration = schema.enumeration(name)?;
            let value = enumeration
                .values
                .iter()
                .find(|value| value.number == *number)
                .map(|value| value.json.clone())
                .ok_or_else(|| invalid("Unknown enum value"))?;
            Ok(Value::String(value))
        }
        (FieldKind::String, ParsedValue::Bytes(bytes)) => {
            let text = std::str::from_utf8(bytes).map_err(|_| invalid("Invalid UTF-8"))?;
            Ok(Value::String(text.to_owned()))
        }
        (FieldKind::Bytes, ParsedValue::Bytes(bytes)) => {
            if field.meta.json == JsonKind::Array {
                return Ok(Value::Array(bytes.iter().map(|byte| Value::from(*byte)).collect()));
            }
            let text = if field.meta.json == JsonKind::Base64 {
                STANDARD.encode(bytes)
            } else {
                hex_encode(bytes)
            };
            Ok(Value::String(text))
        }
        (FieldKind::Bool, ParsedValue::Bool(value)) => Ok(Value::Bool(*value)),
        (FieldKind::Uint64, ParsedValue::U64(value)) => Ok(if field.meta.json == JsonKind::Decimal {
            Value::String(value.to_string())
        } else {
            Value::from(*value)
        }),
        (FieldKind::Uint32, ParsedValue::U32(value)) => Ok(Value::from(*value)),
        (FieldKind::Int64 | FieldKind::Sint64, ParsedValue::I64(value)) => Ok(Value::from(*value)),
        (FieldKind::Int32 | FieldKind::Sint32, ParsedValue::I32(value)) => Ok(Value::from(*value)),
        (FieldKind::Double, ParsedValue::F64(value)) => serde_json::Number::from_f64(*value)
            .map(Value::Number)
            .ok_or_else(|| invalid("Non-finite double")),
        (FieldKind::Float, ParsedValue::F32(value)) => serde_json::Number::from_f64(f64::from(*value))
            .map(Value::Number)
            .ok_or_else(|| invalid("Non-finite float")),
        _ => Err(invalid("Parsed value type does not match field")),
    }
}

fn convert_wrapper(schema: &Schema, field: &Field, value: &ParsedValue) -> Result<serde_json::Value, Error> {
    let ParsedValue::Message(inner) = value else {
        return Err(invalid("Wrapper field is not a message"));
    };
    let FieldKind::Message(wrapper_type) = &field.kind else {
        return Err(Error::Codec("Wrapper field is not a message type".to_owned()));
    };
    let wrapper = schema.message(wrapper_type)?;
    let Some(index) = wrapper.by_name.get("value").copied() else {
        return Ok(serde_json::Value::Null);
    };
    let inner_field = &wrapper.fields[index];
    match inner.fields.get(&inner_field.number).and_then(|values| values.first()) {
        Some(value) => convert_value(schema, inner_field, value),
        None => Ok(serde_json::Value::Null),
    }
}

fn convert_list_wrapper(schema: &Schema, field: &Field, value: &ParsedValue) -> Result<serde_json::Value, Error> {
    let ParsedValue::Message(inner) = value else {
        return Err(invalid("List wrapper field is not a message"));
    };
    let FieldKind::Message(wrapper_type) = &field.kind else {
        return Err(Error::Codec("List field is not a message type".to_owned()));
    };
    let wrapper = schema.message(wrapper_type)?;
    let item_field = wrapper
        .fields
        .iter()
        .find(|field| field.repeated)
        .ok_or_else(|| Error::Codec("List wrapper lacks repeated items".to_owned()))?;
    let mut items = Vec::new();
    if let Some(values) = inner.fields.get(&item_field.number) {
        for value in values {
            items.push(convert_value(schema, item_field, value)?);
        }
    }
    Ok(serde_json::Value::Array(items))
}

fn transparent_map_to_value(
    schema: &Schema,
    message: &Message,
    parsed: &ParsedMessage,
) -> Result<serde_json::Value, Error> {
    let field = message
        .fields
        .iter()
        .find(|field| field.repeated)
        .ok_or_else(|| Error::Codec("Transparent map message lacks entries".to_owned()))?;
    let FieldKind::Message(entry_type) = &field.kind else {
        return Err(Error::Codec("Transparent map entries are not messages".to_owned()));
    };
    let entry_message = schema.message(entry_type)?;
    let key_field = entry_message
        .by_name
        .get("key")
        .map(|index| &entry_message.fields[*index])
        .ok_or_else(|| Error::Codec("Map entry lacks key".to_owned()))?;
    let value_field = entry_message
        .by_name
        .get("value")
        .map(|index| &entry_message.fields[*index])
        .ok_or_else(|| Error::Codec("Map entry lacks value".to_owned()))?;
    let mut object = serde_json::Map::new();
    if let Some(values) = parsed.fields.get(&field.number) {
        for value in values {
            let ParsedValue::Message(entry) = value else {
                return Err(invalid("Config patch entry is not a message"));
            };
            let (key, value) = entry_parts(schema, entry, key_field, value_field)?;
            if object.insert(key, value).is_some() {
                return Err(invalid("Duplicate config patch key"));
            }
        }
    }
    Ok(serde_json::Value::Object(object))
}

fn entry_parts(
    schema: &Schema,
    entry: &ParsedMessage,
    key_field: &Field,
    value_field: &Field,
) -> Result<(String, serde_json::Value), Error> {
    let key_raw = entry
        .fields
        .get(&key_field.number)
        .and_then(|values| values.first())
        .ok_or_else(|| invalid("Map entry missing key"))?;
    let ParsedValue::Bytes(key_bytes) = key_raw else {
        return Err(invalid("Map key is not a string"));
    };
    let key = String::from_utf8(key_bytes.clone()).map_err(|_| invalid("Map key is not UTF-8"))?;
    let value_raw = entry
        .fields
        .get(&value_field.number)
        .and_then(|values| values.first())
        .ok_or_else(|| invalid("Map entry missing value"))?;
    Ok((key, convert_value(schema, value_field, value_raw)?))
}

fn config_value_to_value(
    schema: &Schema,
    message: &Message,
    parsed: &ParsedMessage,
) -> Result<serde_json::Value, Error> {
    let oneof = message
        .oneofs
        .first()
        .ok_or_else(|| Error::Codec("ConfigValue lacks oneof".to_owned()))?;
    for &index in &oneof.fields {
        let field = &message.fields[index];
        let Some(value) = parsed.fields.get(&field.number).and_then(|values| values.first()) else {
            continue;
        };
        return match field.name.as_str() {
            "null_value" => Ok(serde_json::Value::Null),
            "bool_value" => convert_value(schema, field, value),
            "integer_value" | "unsigned_value" => convert_value(schema, field, value),
            "string_value" => convert_value(schema, field, value),
            "array_value" => {
                let ParsedValue::Message(list) = value else {
                    return Err(invalid("Config array is not a message"));
                };
                let list_message = schema.message("bee.control.ConfigValueList")?;
                let items_field = list_message
                    .fields
                    .iter()
                    .find(|field| field.name == "items")
                    .ok_or_else(|| Error::Codec("ConfigValueList lacks items".to_owned()))?;
                let mut items = Vec::new();
                if let Some(values) = list.fields.get(&items_field.number) {
                    for value in values {
                        let ParsedValue::Message(value) = value else {
                            return Err(invalid("Config array item is not a message"));
                        };
                        items.push(message_to_value(schema, value)?);
                    }
                }
                Ok(serde_json::Value::Array(items))
            }
            "table_value" => {
                let ParsedValue::Message(table) = value else {
                    return Err(invalid("Config table is not a message"));
                };
                let table_message = schema.message("bee.control.ConfigValueTable")?;
                let entries_field = table_message
                    .fields
                    .iter()
                    .find(|field| field.name == "entries")
                    .ok_or_else(|| Error::Codec("ConfigValueTable lacks entries".to_owned()))?;
                let FieldKind::Message(entry_type) = &entries_field.kind else {
                    return Err(Error::Codec("Config table entries type".to_owned()));
                };
                let entry_message = schema.message(entry_type)?;
                let key_field = entry_message
                    .by_name
                    .get("key")
                    .map(|index| &entry_message.fields[*index])
                    .ok_or_else(|| Error::Codec("Map entry lacks key".to_owned()))?;
                let value_field = entry_message
                    .by_name
                    .get("value")
                    .map(|index| &entry_message.fields[*index])
                    .ok_or_else(|| Error::Codec("Map entry lacks value".to_owned()))?;
                let mut object = serde_json::Map::new();
                if let Some(values) = table.fields.get(&entries_field.number) {
                    for value in values {
                        let ParsedValue::Message(entry) = value else {
                            return Err(invalid("Config table entry is not a message"));
                        };
                        let (key, value) = entry_parts(schema, entry, key_field, value_field)?;
                        if object.insert(key, value).is_some() {
                            return Err(invalid("Duplicate config table key"));
                        }
                    }
                }
                Ok(serde_json::Value::Object(object))
            }
            _ => Err(Error::Codec("Unknown ConfigValue variant".to_owned())),
        };
    }
    Err(invalid("ConfigValue has no value"))
}

fn packet_protocol_to_value(
    schema: &Schema,
    message: &Message,
    parsed: &ParsedMessage,
) -> Result<serde_json::Value, Error> {
    let oneof = message
        .oneofs
        .first()
        .ok_or_else(|| Error::Codec("PacketProtocol lacks oneof".to_owned()))?;
    for &index in &oneof.fields {
        let field = &message.fields[index];
        let Some(value) = parsed.fields.get(&field.number).and_then(|values| values.first()) else {
            continue;
        };
        return convert_value(schema, field, value);
    }
    Err(invalid("PacketProtocol has no value"))
}

fn rpc_error_details_to_value(
    schema: &Schema,
    message: &Message,
    parsed: &ParsedMessage,
) -> Result<serde_json::Value, Error> {
    let oneof = message
        .oneofs
        .first()
        .ok_or_else(|| Error::Codec("RpcErrorDetails lacks oneof".to_owned()))?;
    for &index in &oneof.fields {
        let field = &message.fields[index];
        let Some(value) = parsed.fields.get(&field.number).and_then(|values| values.first()) else {
            continue;
        };
        return match field.name.as_str() {
            "null_value" => Ok(serde_json::Value::Null),
            _ => convert_value(schema, field, value),
        };
    }
    Err(invalid("RpcErrorDetails has no value"))
}

fn hex_encode(bytes: &[u8]) -> String {
    base16ct::lower::encode_string(bytes)
}

fn hex_decode(value: &str) -> Result<Vec<u8>, Error> {
    if !value.len().is_multiple_of(2) {
        return Err(invalid("Hex value has odd length"));
    }
    base16ct::lower::decode_vec(value.as_bytes()).map_err(|_| invalid("Invalid lowercase hex"))
}

fn decode_decimal(value: &serde_json::Value) -> Result<u64, Error> {
    let serde_json::Value::String(text) = value else {
        return Err(invalid("Expected canonical decimal string"));
    };
    let parsed: u64 = text.parse().map_err(|_| invalid("Invalid decimal string"))?;
    if parsed.to_string() != *text {
        return Err(invalid("Non-canonical decimal string"));
    }
    Ok(parsed)
}

/// Encode a logical JSON value into protobuf wire bytes for the named message.
pub fn value_to_wire(schema: &Schema, message_name: &str, value: &serde_json::Value) -> Result<Vec<u8>, Error> {
    message_to_wire(schema, message_name, value)
}

fn message_to_wire(schema: &Schema, message_name: &str, value: &serde_json::Value) -> Result<Vec<u8>, Error> {
    let message = schema.message(message_name)?;
    if message.style == MessageStyle::TransparentMap {
        return transparent_map_to_wire(schema, message, value);
    }
    match message.full_name.as_str() {
        "bee.control.ConfigValue" => return config_value_to_wire(schema, message, value),
        "bee.control.PacketProtocol" => return packet_protocol_to_wire(schema, message, value),
        "bee.control.RpcErrorDetails" => return rpc_error_details_to_wire(schema, message, value),
        "bee.control.Request" | "bee.control.Response" => {
            return Err(Error::Codec("Envelope is encoded by codec".to_owned()));
        }
        _ => {}
    }
    let object = value
        .as_object()
        .ok_or_else(|| invalid(format!("Message {message_name} must be an object")))?;
    let mut consumed: HashSet<String> = HashSet::new();
    let mut out = Vec::new();
    for field in &message.fields {
        if field.oneof.is_some() {
            continue;
        }
        if let Some(item) = object.get(&field.name) {
            consumed.insert(field.name.clone());
            encode_field_to_wire(schema, field, item, &mut out).map_err(|error| match error {
                Error::Rejected { code, message } => {
                    Error::rejected(code, format!("{message_name}.{}: {message}", field.name))
                }
                other => other,
            })?;
        } else if !field.repeated && !field.meta.optional {
            return Err(invalid(format!("Missing required field {message_name}.{}", field.name)));
        }
    }
    for oneof in &message.oneofs {
        match oneof.style {
            OneofStyle::Tagged(tag) => {
                let Some(serde_json::Value::String(variant)) = object.get(tag) else {
                    return Err(invalid(format!("Missing or invalid tag {tag}")));
                };
                let variant_field = oneof
                    .fields
                    .iter()
                    .map(|&index| &message.fields[index])
                    .find(|field| field.name == *variant)
                    .ok_or_else(|| invalid(format!("Unknown variant for {message_name}.{tag}")))?;
                consumed.insert(tag.to_owned());
                let mut variant_object = object.clone();
                variant_object.remove(tag);
                let FieldKind::Message(type_name) = &variant_field.kind else {
                    return Err(Error::Codec("Tagged variant is not a message".to_owned()));
                };
                let payload = message_to_wire(schema, type_name, &serde_json::Value::Object(variant_object))?;
                append_len_field(&mut out, variant_field.number, &payload);
                for key in object.keys() {
                    consumed.insert(key.clone());
                }
            }
            OneofStyle::Keyed => {
                let present: Vec<&Field> = oneof
                    .fields
                    .iter()
                    .map(|&index| &message.fields[index])
                    .filter(|field| object.contains_key(&field.name))
                    .collect();
                if present.len() != 1 {
                    return Err(invalid("Keyed oneof requires exactly one variant"));
                }
                let field = present[0];
                consumed.insert(field.name.clone());
                encode_field_to_wire(schema, field, &object[&field.name], &mut out)?;
            }
            OneofStyle::Untagged => {
                let mut chosen = None;
                for &index in &oneof.fields {
                    let field = &message.fields[index];
                    if let FieldKind::Message(type_name) = &field.kind
                        && let Ok(payload) = message_to_wire(schema, type_name, value)
                    {
                        chosen = Some((field, payload));
                        break;
                    }
                }
                let Some((field, payload)) = chosen else {
                    return Err(invalid("No untagged variant matches"));
                };
                append_len_field(&mut out, field.number, &payload);
                for key in object.keys() {
                    consumed.insert(key.clone());
                }
            }
            OneofStyle::Special => {
                return Err(Error::Codec("Unhandled special oneof".to_owned()));
            }
        }
    }
    for key in object.keys() {
        if !consumed.contains(key) {
            return Err(invalid(format!("Unknown field in {message_name}")));
        }
    }
    Ok(out)
}

fn append_len_field(out: &mut Vec<u8>, number: i32, payload: &[u8]) {
    put_varint(out, ((number as u64) << 3) | 2);
    put_varint(out, payload.len() as u64);
    out.extend_from_slice(payload);
}

fn append_varint_field(out: &mut Vec<u8>, number: i32, value: u64) {
    put_varint(out, (number as u64) << 3);
    put_varint(out, value);
}

fn put_varint(out: &mut Vec<u8>, mut value: u64) {
    while value >= 0x80 {
        out.push((value as u8) | 0x80);
        value >>= 7;
    }
    out.push(value as u8);
}

fn encode_field_to_wire(
    schema: &Schema,
    field: &Field,
    value: &serde_json::Value,
    out: &mut Vec<u8>,
) -> Result<(), Error> {
    if field.repeated {
        if field.meta.json == JsonKind::Map {
            let serde_json::Value::Object(object) = value else {
                return Err(invalid("Map field must be an object"));
            };
            let FieldKind::Message(entry_type) = &field.kind else {
                return Err(Error::Codec("Map field is not a message".to_owned()));
            };
            let mut entries: Vec<(&String, &serde_json::Value)> = object.iter().collect();
            entries.sort_by(|a, b| a.0.cmp(b.0));
            for (key, value) in entries {
                let payload = encode_map_entry(schema, entry_type, key, value)?;
                append_len_field(out, field.number, &payload);
            }
        } else {
            let serde_json::Value::Array(items) = value else {
                return Err(invalid("Repeated field must be an array"));
            };
            if items.len() > MAX_ITEMS {
                return Err(invalid("Repeated field exceeds limit"));
            }
            for item in items {
                encode_single_field(schema, field, item, out)?;
            }
        }
        return Ok(());
    }
    if field.meta.wrapper {
        let FieldKind::Message(wrapper_type) = &field.kind else {
            return Err(Error::Codec("Wrapper field is not a message".to_owned()));
        };
        let payload = match value {
            serde_json::Value::Null => Vec::new(),
            _ => encode_wrapper_message(schema, wrapper_type, value)?,
        };
        append_len_field(out, field.number, &payload);
        return Ok(());
    }
    if field.meta.json == JsonKind::List {
        let serde_json::Value::Array(items) = value else {
            return Err(invalid("List field must be an array"));
        };
        let FieldKind::Message(wrapper_type) = &field.kind else {
            return Err(Error::Codec("List field is not a message".to_owned()));
        };
        let wrapper = schema.message(wrapper_type)?;
        let item_field = wrapper
            .fields
            .iter()
            .find(|field| field.repeated)
            .ok_or_else(|| Error::Codec("List wrapper lacks repeated items".to_owned()))?;
        let mut payload = Vec::new();
        for item in items {
            encode_single_field(schema, item_field, item, &mut payload)?;
        }
        append_len_field(out, field.number, &payload);
        return Ok(());
    }
    if value.is_null() {
        if let FieldKind::Message(type_name) = &field.kind
            && (type_name == "bee.control.ConfigValue" || type_name == "bee.control.RpcErrorDetails")
        {
            let payload = message_to_wire(schema, type_name, value)?;
            append_len_field(out, field.number, &payload);
            return Ok(());
        }
        if field.meta.optional {
            return Ok(());
        }
        return Err(invalid("Required field is null"));
    }
    encode_single_field(schema, field, value, out)
}

fn encode_wrapper_message(schema: &Schema, wrapper_type: &str, value: &serde_json::Value) -> Result<Vec<u8>, Error> {
    let wrapper = schema.message(wrapper_type)?;
    let field = wrapper
        .by_name
        .get("value")
        .map(|index| &wrapper.fields[*index])
        .ok_or_else(|| Error::Codec("Wrapper lacks value field".to_owned()))?;
    let mut out = Vec::new();
    encode_field_to_wire(schema, field, value, &mut out)?;
    Ok(out)
}

fn encode_map_entry(schema: &Schema, entry_type: &str, key: &str, value: &serde_json::Value) -> Result<Vec<u8>, Error> {
    let entry = schema.message(entry_type)?;
    let key_field = entry
        .by_name
        .get("key")
        .map(|index| &entry.fields[*index])
        .ok_or_else(|| Error::Codec("Map entry lacks key".to_owned()))?;
    let value_field = entry
        .by_name
        .get("value")
        .map(|index| &entry.fields[*index])
        .ok_or_else(|| Error::Codec("Map entry lacks value".to_owned()))?;
    let mut out = Vec::new();
    encode_single_field(schema, key_field, &serde_json::Value::String(key.to_owned()), &mut out)?;
    if value.is_null() {
        if let FieldKind::Message(type_name) = &value_field.kind
            && (type_name == "bee.control.ConfigValue" || type_name == "bee.control.RpcErrorDetails")
        {
            let payload = message_to_wire(schema, type_name, value)?;
            append_len_field(&mut out, value_field.number, &payload);
        } else if value_field.meta.optional {
            // Omitted value.
        } else {
            return Err(invalid("Map entry value is null"));
        }
    } else {
        encode_single_field(schema, value_field, value, &mut out)?;
    }
    Ok(out)
}

fn encode_single_field(
    schema: &Schema,
    field: &Field,
    value: &serde_json::Value,
    out: &mut Vec<u8>,
) -> Result<(), Error> {
    use serde_json::Value;
    match &field.kind {
        FieldKind::Message(type_name) => {
            let payload = message_to_wire(schema, type_name, value)?;
            append_len_field(out, field.number, &payload);
        }
        FieldKind::String => {
            let Value::String(text) = value else {
                return Err(invalid("Expected string"));
            };
            if let Some(max) = field.meta.max_len
                && text.len() > max as usize
            {
                return Err(invalid("String exceeds length limit"));
            }
            append_len_field(out, field.number, text.as_bytes());
        }
        FieldKind::Bytes => {
            let bytes = if field.meta.json == JsonKind::Array {
                let Value::Array(items) = value else {
                    return Err(invalid("Expected byte array"));
                };
                let mut bytes = Vec::with_capacity(items.len());
                for item in items {
                    let Some(byte) = item.as_u64().and_then(|value| u8::try_from(value).ok()) else {
                        return Err(invalid("Byte array item out of range"));
                    };
                    bytes.push(byte);
                }
                bytes
            } else {
                let Value::String(text) = value else {
                    return Err(invalid("Expected byte string"));
                };
                if field.meta.json == JsonKind::Base64 {
                    let decoded = STANDARD.decode(text).map_err(|_| invalid("Invalid base64"))?;
                    if STANDARD.encode(&decoded) != *text {
                        return Err(invalid("Non-canonical base64"));
                    }
                    decoded
                } else {
                    hex_decode(text)?
                }
            };
            if let Some(len) = field.meta.fixed_len
                && bytes.len() != len as usize
            {
                return Err(invalid("Fixed-length byte field has wrong length"));
            }
            if let Some(max) = field.meta.max_len
                && bytes.len() > max as usize
            {
                return Err(invalid("Byte field exceeds length limit"));
            }
            append_len_field(out, field.number, &bytes);
        }
        FieldKind::Enum(name) => {
            let Value::String(text) = value else {
                return Err(invalid("Expected enum string"));
            };
            let enumeration = schema.enumeration(name)?;
            let number = enumeration
                .by_json
                .get(text)
                .copied()
                .ok_or_else(|| invalid("Unknown enum value"))?;
            append_varint_field(out, field.number, number as u64);
        }
        FieldKind::Bool => {
            let Value::Bool(value) = value else {
                return Err(invalid("Expected bool"));
            };
            append_varint_field(out, field.number, u64::from(*value));
        }
        FieldKind::Uint64 => {
            let value = if field.meta.json == JsonKind::Decimal {
                decode_decimal(value)?
            } else {
                value.as_u64().ok_or_else(|| invalid("Expected unsigned integer"))?
            };
            append_varint_field(out, field.number, value);
        }
        FieldKind::Uint32 => {
            let value = value
                .as_u64()
                .and_then(|value| u32::try_from(value).ok())
                .ok_or_else(|| invalid("Expected uint32"))?;
            append_varint_field(out, field.number, u64::from(value));
        }
        FieldKind::Int64 => {
            let value = value.as_i64().ok_or_else(|| invalid("Expected int64"))?;
            append_varint_field(out, field.number, value as u64);
        }
        FieldKind::Sint64 => {
            let value = value.as_i64().ok_or_else(|| invalid("Expected sint64"))?;
            append_varint_field(out, field.number, zigzag_encode(value));
        }
        FieldKind::Int32 => {
            let value = value
                .as_i64()
                .and_then(|value| i32::try_from(value).ok())
                .ok_or_else(|| invalid("Expected int32"))?;
            append_varint_field(out, field.number, i64::from(value) as u64);
        }
        FieldKind::Sint32 => {
            let value = value
                .as_i64()
                .and_then(|value| i32::try_from(value).ok())
                .ok_or_else(|| invalid("Expected sint32"))?;
            let encoded = ((value << 1) ^ (value >> 31)) as u32;
            append_varint_field(out, field.number, u64::from(encoded));
        }
        FieldKind::Double => {
            let value = value.as_f64().ok_or_else(|| invalid("Expected double"))?;
            put_varint(out, ((field.number as u64) << 3) | 1);
            out.extend_from_slice(&value.to_le_bytes());
        }
        FieldKind::Float => {
            let value = value.as_f64().ok_or_else(|| invalid("Expected float"))? as f32;
            put_varint(out, ((field.number as u64) << 3) | 5);
            out.extend_from_slice(&value.to_le_bytes());
        }
    }
    Ok(())
}

fn zigzag_encode(value: i64) -> u64 {
    ((value << 1) ^ (value >> 63)) as u64
}

fn transpar_map_error() -> Error {
    Error::Codec("invalid transparent map".to_owned())
}

fn transparent_map_to_wire(schema: &Schema, message: &Message, value: &serde_json::Value) -> Result<Vec<u8>, Error> {
    let serde_json::Value::Object(object) = value else {
        return Err(transpar_map_error());
    };
    let field = message
        .fields
        .iter()
        .find(|field| field.repeated)
        .ok_or_else(|| Error::Codec("Transparent map lacks entries".to_owned()))?;
    let FieldKind::Message(entry_type) = &field.kind else {
        return Err(Error::Codec("Transparent map entries type".to_owned()));
    };
    let mut entries: Vec<(&String, &serde_json::Value)> = object.iter().collect();
    entries.sort_by(|a, b| a.0.cmp(b.0));
    let mut out = Vec::new();
    for (key, value) in entries {
        let payload = encode_map_entry(schema, entry_type, key, value)?;
        append_len_field(&mut out, field.number, &payload);
    }
    Ok(out)
}

fn config_value_to_wire(schema: &Schema, message: &Message, value: &serde_json::Value) -> Result<Vec<u8>, Error> {
    use serde_json::Value;
    let field = |name: &str| {
        message
            .fields
            .iter()
            .find(|field| field.name == name)
            .ok_or_else(|| Error::Codec(format!("ConfigValue lacks {name}")))
    };
    let mut out = Vec::new();
    match value {
        Value::Null => {
            let field = field("null_value")?;
            let payload = message_to_wire(schema, "bee.control.Empty", &Value::Object(Default::default()))?;
            append_len_field(&mut out, field.number, &payload);
        }
        Value::Bool(value) => {
            let field = field("bool_value")?;
            encode_single_field(schema, field, &Value::Bool(*value), &mut out)?;
        }
        Value::Number(number) => {
            if let Some(value) = number.as_i64() {
                let field = field("integer_value")?;
                encode_single_field(schema, field, &Value::from(value), &mut out)?;
            } else if let Some(value) = number.as_u64() {
                let field = field("unsigned_value")?;
                encode_single_field(schema, field, &Value::from(value), &mut out)?;
            } else {
                return Err(invalid("Config numbers must be integers"));
            }
        }
        Value::String(text) => {
            let field = field("string_value")?;
            encode_single_field(schema, field, &Value::String(text.clone()), &mut out)?;
        }
        Value::Array(items) => {
            let field = field("array_value")?;
            let list = schema.message("bee.control.ConfigValueList")?;
            let item_field = list
                .fields
                .iter()
                .find(|field| field.name == "items")
                .ok_or_else(|| Error::Codec("ConfigValueList lacks items".to_owned()))?;
            let mut payload = Vec::new();
            for item in items {
                let bytes = config_value_to_wire(schema, message, item)?;
                append_len_field(&mut payload, item_field.number, &bytes);
            }
            append_len_field(&mut out, field.number, &payload);
        }
        Value::Object(object) => {
            let field = field("table_value")?;
            let table = schema.message("bee.control.ConfigValueTable")?;
            let entries_field = table
                .fields
                .iter()
                .find(|field| field.name == "entries")
                .ok_or_else(|| Error::Codec("ConfigValueTable lacks entries".to_owned()))?;
            let mut entries: Vec<(&String, &Value)> = object.iter().collect();
            entries.sort_by(|a, b| a.0.cmp(b.0));
            let mut payload = Vec::new();
            for (key, value) in entries {
                let entry = schema.message("bee.control.ConfigEntry")?;
                let key_field = entry
                    .by_name
                    .get("key")
                    .map(|index| &entry.fields[*index])
                    .ok_or_else(|| Error::Codec("ConfigEntry lacks key".to_owned()))?;
                let value_field = entry
                    .by_name
                    .get("value")
                    .map(|index| &entry.fields[*index])
                    .ok_or_else(|| Error::Codec("ConfigEntry lacks value".to_owned()))?;
                let mut entry_bytes = Vec::new();
                encode_single_field(schema, key_field, &Value::String(key.clone()), &mut entry_bytes)?;
                let value_bytes = config_value_to_wire(schema, message, value)?;
                append_len_field(&mut entry_bytes, value_field.number, &value_bytes);
                append_len_field(&mut payload, entries_field.number, &entry_bytes);
            }
            append_len_field(&mut out, field.number, &payload);
        }
    }
    Ok(out)
}

fn packet_protocol_to_wire(schema: &Schema, message: &Message, value: &serde_json::Value) -> Result<Vec<u8>, Error> {
    use serde_json::Value;
    let field = |name: &str| {
        message
            .fields
            .iter()
            .find(|field| field.name == name)
            .ok_or_else(|| Error::Codec(format!("PacketProtocol lacks {name}")))
    };
    let mut out = Vec::new();
    match value {
        Value::String(text) => {
            let named = field("named")?;
            encode_single_field(schema, named, &Value::String(text.clone()), &mut out)?;
        }
        Value::Number(_) => {
            let other = field("other")?;
            encode_single_field(schema, other, value, &mut out)?;
        }
        _ => return Err(invalid("Packet protocol must be a string or number")),
    }
    Ok(out)
}

fn rpc_error_details_to_wire(schema: &Schema, message: &Message, value: &serde_json::Value) -> Result<Vec<u8>, Error> {
    let field = |name: &str| {
        message
            .fields
            .iter()
            .find(|field| field.name == name)
            .ok_or_else(|| Error::Codec(format!("RpcErrorDetails lacks {name}")))
    };
    let mut out = Vec::new();
    match value {
        serde_json::Value::Null => {
            let field = field("null_value")?;
            let payload = message_to_wire(
                schema,
                "bee.control.Empty",
                &serde_json::Value::Object(Default::default()),
            )?;
            append_len_field(&mut out, field.number, &payload);
        }
        serde_json::Value::Object(_) => {
            let field = field("operation_status")?;
            encode_single_field(schema, field, value, &mut out)?;
        }
        _ => return Err(invalid("Error details must be null or an operation status")),
    }
    Ok(out)
}
