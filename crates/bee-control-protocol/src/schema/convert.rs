//! 严格解析 Protobuf 字段，拒绝未知、重复、冲突、缺失或超限的输入。
use super::{Field, FieldKind, JsonKind, MessageStyle, Schema, invalid};
use crate::Error;

use std::collections::{BTreeMap, HashMap, HashSet};

const MAX_DEPTH: usize = 32;
pub const MAX_ITEMS: usize = 4096;
const MAX_TOTAL_FIELDS: usize = 65_536;
const MAX_FIELD_BYTES: usize = 256 * 1024;

/// 解析后的 protobuf 值。
#[derive(Clone, Debug)]
pub enum ParsedValue {
    U64(u64),
    I64(i64),
    U32(u32),
    I32(i32),
    Bool(bool),
    F64(f64),
    F32(f32),
    Bytes(Vec<u8>),
    Message(ParsedMessage),
}

/// 解析后的消息；按字段编号保存出现过的值。
#[derive(Clone, Debug)]
pub struct ParsedMessage {
    /// 完整消息名。
    pub message: String,
    /// 已出现的字段值。
    pub fields: BTreeMap<i32, Vec<ParsedValue>>,
}

struct Parser<'a> {
    schema: &'a Schema,
    total_fields: usize,
}

impl<'a> Parser<'a> {
    fn parse_message(&mut self, message_name: &str, bytes: &[u8], depth: usize) -> Result<ParsedMessage, Error> {
        if depth > MAX_DEPTH {
            return Err(invalid("Protobuf recursion limit exceeded"));
        }
        let message = self.schema.message(message_name)?;
        let mut fields: BTreeMap<i32, Vec<ParsedValue>> = BTreeMap::new();
        let mut oneof_present: HashMap<usize, i32> = HashMap::new();
        let mut pos = 0usize;
        while pos < bytes.len() {
            self.total_fields += 1;
            if self.total_fields > MAX_TOTAL_FIELDS {
                return Err(invalid("Protobuf field count limit exceeded"));
            }
            let (tag, next) = read_varint(&bytes[pos..])?;
            pos += next;
            if tag == 0 || tag > u32::MAX as u64 {
                return Err(invalid("Invalid protobuf tag"));
            }
            let tag = tag as u32;
            let number = (tag >> 3) as i32;
            let wire_type = (tag & 7) as u8;
            if number <= 0 || number > 536_870_911 {
                return Err(invalid("Invalid protobuf field number"));
            }
            let Some(field_index) = message.by_number.get(&number).copied() else {
                return Err(invalid(format!("Unknown protobuf field {number}")));
            };
            let field = &message.fields[field_index];
            if let Some(oneof_index) = field.oneof {
                if let Some(previous) = oneof_present.get(&oneof_index) {
                    if *previous != number {
                        return Err(invalid("Conflicting protobuf oneof fields"));
                    }
                } else {
                    oneof_present.insert(oneof_index, number);
                }
            }
            let mut values = Vec::new();
            let expected = field.kind.wire_type();
            if field.repeated && field.kind.packable() && wire_type == 2 {
                let (len, consumed) = read_varint(&bytes[pos..])?;
                pos += consumed;
                let len = usize::try_from(len).map_err(|_| invalid("Invalid field length"))?;
                if len > MAX_FIELD_BYTES || len > bytes.len() - pos {
                    return Err(invalid("Invalid packed field length"));
                }
                let mut packed = &bytes[pos..pos + len];
                pos += len;
                while !packed.is_empty() {
                    if values.len() >= MAX_ITEMS {
                        return Err(invalid("Protobuf repeated field limit exceeded"));
                    }
                    let (value, used) = parse_scalar_value(&field.kind, packed, true, None, depth)?;
                    values.push(value);
                    packed = &packed[used..];
                }
            } else {
                if wire_type != expected {
                    return Err(invalid("Wrong protobuf wire type"));
                }
                if field.repeated {
                    if values.len() >= MAX_ITEMS {
                        return Err(invalid("Protobuf repeated field limit exceeded"));
                    }
                    let (value, used) = parse_scalar_value(&field.kind, &bytes[pos..], false, Some(&mut *self), depth)?;
                    pos += used;
                    values.push(value);
                } else {
                    if fields.contains_key(&number) {
                        return Err(invalid("Duplicate singular protobuf field"));
                    }
                    let (value, used) = parse_scalar_value(&field.kind, &bytes[pos..], false, Some(&mut *self), depth)?;
                    pos += used;
                    values.push(value);
                }
            }
            validate_parsed_value(self.schema, field, &values)?;
            if field.repeated {
                fields.entry(number).or_default().extend(values);
                let count = fields.get(&number).map(Vec::len).unwrap_or(0);
                if count > MAX_ITEMS {
                    return Err(invalid("Protobuf repeated field limit exceeded"));
                }
            } else {
                fields.insert(number, values);
            }
        }
        for field in &message.fields {
            if field.oneof.is_some() {
                continue;
            }
            let present = fields.contains_key(&field.number);
            if !field.repeated && !present && !field.meta.optional {
                return Err(invalid(format!("Missing required field {}", field.name)));
            }
        }
        for oneof in &message.oneofs {
            let present = oneof
                .fields
                .iter()
                .filter(|&&index| fields.contains_key(&message.fields[index].number))
                .count();
            if present == 0 {
                return Err(invalid(format!("Missing oneof {}", oneof.name)));
            }
            if present > 1 {
                return Err(invalid(format!("Conflicting oneof {}", oneof.name)));
            }
        }
        for field in &message.fields {
            if !field.repeated
                || !(field.meta.json == JsonKind::Map
                    || message.style == MessageStyle::TransparentMap
                    || message.full_name == "bee.control.ConfigValueTable")
            {
                continue;
            }
            let FieldKind::Message(entry_type) = &field.kind else {
                return Err(invalid("Map entry is not a message"));
            };
            let entry = self.schema.message(entry_type)?;
            let key = entry
                .by_name
                .get("key")
                .map(|index| entry.fields[*index].number)
                .ok_or_else(|| invalid("Map entry missing key"))?;
            let value = entry
                .by_name
                .get("value")
                .map(|index| entry.fields[*index].number)
                .ok_or_else(|| invalid("Map entry missing value"))?;
            let mut keys = HashSet::new();
            for item in fields.get(&field.number).into_iter().flatten() {
                let ParsedValue::Message(item) = item else {
                    return Err(invalid("Map entry is not a message"));
                };
                let Some(ParsedValue::Bytes(key)) = item.fields.get(&key).and_then(|items| items.first()) else {
                    return Err(invalid("Map entry missing key"));
                };
                if !item.fields.contains_key(&value) {
                    return Err(invalid("Map entry missing value"));
                }
                if !keys.insert(key) {
                    return Err(invalid("Duplicate map key"));
                }
            }
        }
        Ok(ParsedMessage {
            message: message.full_name.clone(),
            fields,
        })
    }
}

fn validate_parsed_value(schema: &Schema, field: &Field, values: &[ParsedValue]) -> Result<(), Error> {
    for value in values {
        match (&field.kind, value) {
            (FieldKind::Double, ParsedValue::F64(value)) if !value.is_finite() => {
                return Err(invalid("Invalid floating point value"));
            }
            (FieldKind::Float, ParsedValue::F32(value)) if !value.is_finite() => {
                return Err(invalid("Invalid floating point value"));
            }
            (FieldKind::String, ParsedValue::Bytes(bytes)) => {
                if std::str::from_utf8(bytes).is_err() {
                    return Err(invalid("String field is not UTF-8"));
                }
                if let Some(max) = field.meta.max_len
                    && bytes.len() > max as usize
                {
                    return Err(invalid("String field exceeds length limit"));
                }
            }
            (FieldKind::Bytes, ParsedValue::Bytes(bytes)) => {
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
            }
            (FieldKind::Enum(name), ParsedValue::I32(number)) => {
                let enumeration = schema.enumeration(name)?;
                if *number == 0 || !enumeration.known.contains(number) {
                    return Err(invalid("Invalid enum value"));
                }
            }
            (FieldKind::Message(name), ParsedValue::Message(message)) if message.message != *name => {
                return Err(invalid("Nested message type mismatch"));
            }
            _ => {}
        }
    }
    Ok(())
}

fn read_varint(bytes: &[u8]) -> Result<(u64, usize), Error> {
    let mut value = 0u64;
    for (index, byte) in bytes.iter().enumerate().take(10) {
        if index == 9 && (byte & 0x7e) != 0 {
            return Err(invalid("Oversized varint"));
        }
        value |= u64::from(byte & 0x7f) << (index * 7);
        if byte & 0x80 == 0 {
            return Ok((value, index + 1));
        }
    }
    Err(invalid("Truncated or oversized varint"))
}

fn zigzag_decode(value: u64) -> i64 {
    ((value >> 1) as i64) ^ -((value & 1) as i64)
}

fn parse_scalar_value(
    kind: &FieldKind,
    bytes: &[u8],
    packed: bool,
    parser: Option<&mut Parser<'_>>,
    depth: usize,
) -> Result<(ParsedValue, usize), Error> {
    let need_len = |want: usize| -> Result<(), Error> {
        if bytes.len() < want {
            Err(invalid("Truncated protobuf value"))
        } else {
            Ok(())
        }
    };
    match kind {
        FieldKind::Double => {
            need_len(8)?;
            Ok((
                ParsedValue::F64(f64::from_le_bytes(bytes[..8].try_into().expect("8 bytes"))),
                8,
            ))
        }
        FieldKind::Float => {
            need_len(4)?;
            Ok((
                ParsedValue::F32(f32::from_le_bytes(bytes[..4].try_into().expect("4 bytes"))),
                4,
            ))
        }
        FieldKind::Int64 => {
            let (raw, used) = read_varint(bytes)?;
            Ok((ParsedValue::I64(raw as i64), used))
        }
        FieldKind::Uint64 => {
            let (raw, used) = read_varint(bytes)?;
            Ok((ParsedValue::U64(raw), used))
        }
        FieldKind::Int32 => {
            let (raw, used) = read_varint(bytes)?;
            let value = i64::try_from(raw)
                .ok()
                .and_then(|v| i32::try_from(v).ok())
                .or_else(|| {
                    // Sign-extended negative int32 encodes as 64-bit two's complement.
                    let signed = raw as i64;
                    i32::try_from(signed).ok()
                })
                .ok_or_else(|| invalid("int32 out of range"))?;
            Ok((ParsedValue::I32(value), used))
        }
        FieldKind::Uint32 => {
            let (raw, used) = read_varint(bytes)?;
            let value = u32::try_from(raw).map_err(|_| invalid("uint32 out of range"))?;
            Ok((ParsedValue::U32(value), used))
        }
        FieldKind::Sint32 => {
            let (raw, used) = read_varint(bytes)?;
            let value = i32::try_from(zigzag_decode(raw)).map_err(|_| invalid("sint32 out of range"))?;
            Ok((ParsedValue::I32(value), used))
        }
        FieldKind::Sint64 => {
            let (raw, used) = read_varint(bytes)?;
            Ok((ParsedValue::I64(zigzag_decode(raw)), used))
        }
        FieldKind::Bool => {
            let (raw, used) = read_varint(bytes)?;
            if raw > 1 {
                return Err(invalid("Invalid bool value"));
            }
            Ok((ParsedValue::Bool(raw == 1), used))
        }
        FieldKind::Enum(_) => {
            let (raw, used) = read_varint(bytes)?;
            let value = i64::try_from(raw)
                .ok()
                .and_then(|v| i32::try_from(v).ok())
                .or_else(|| {
                    let signed = raw as i64;
                    i32::try_from(signed).ok()
                })
                .ok_or_else(|| invalid("enum out of range"))?;
            Ok((ParsedValue::I32(value), used))
        }
        FieldKind::String | FieldKind::Bytes | FieldKind::Message(_) => {
            if packed {
                return Err(invalid("Length-delimited field cannot be packed"));
            }
            let (len, used) = read_varint(bytes)?;
            if used > bytes.len() {
                return Err(invalid("Truncated length prefix"));
            }
            let len = usize::try_from(len).map_err(|_| invalid("Invalid field length"))?;
            if len > MAX_FIELD_BYTES || len > bytes.len() - used {
                return Err(invalid("Invalid length-delimited field"));
            }
            let total = used + len;
            if let FieldKind::Message(name) = kind {
                let parser = parser.ok_or_else(|| invalid("Nested message requires parser"))?;
                let nested = parser.parse_message(name, &bytes[used..total], depth + 1)?;
                Ok((ParsedValue::Message(nested), total))
            } else {
                Ok((ParsedValue::Bytes(bytes[used..total].to_vec()), total))
            }
        }
    }
}

/// Parse one message wire payload with all strict checks.
pub fn parse_wire_message(schema: &Schema, message_name: &str, bytes: &[u8]) -> Result<ParsedMessage, Error> {
    let mut parser = Parser {
        schema,
        total_fields: 0,
    };
    parser.parse_message(message_name, bytes, 0)
}
