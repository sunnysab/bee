//! 生成描述符驱动的消息校验与字段元数据。
//!
//! 字段元数据来自 `.proto` 的注释标注，由构建脚本生成；这里只从生成描述符构造运行时
//! 视图，不维护第二份字段表。

mod convert;

use crate::Error;
use prost::Message as _;
use std::{
    collections::{HashMap, HashSet},
    sync::LazyLock,
};

pub use convert::{MAX_ITEMS, ParsedMessage, ParsedValue, parse_wire_message};

/// 字段在逻辑 JSON 中的编码方式。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum JsonKind {
    /// 默认：u64 为数字，bytes 为小写十六进制。
    Default,
    /// u64 编码为规范十进制字符串。
    Decimal,
    /// bytes 编码为标准 Base64 字符串。
    Base64,
    /// bytes 编码为 0..=255 的数字数组。
    Array,
    /// 重复 entry message 编码为 JSON 对象。
    Map,
    /// 可选列表包装消息编码为 JSON 数组。
    List,
}

/// 字段标注元数据。
#[derive(Clone, Copy, Debug)]
pub struct FieldMeta {
    /// 完整消息名。
    pub message: &'static str,
    /// 字段名。
    pub name: &'static str,
    /// 字段编号。
    pub number: i32,
    /// 逻辑 JSON 编码。
    pub json: JsonKind,
    /// 逻辑值允许缺失。
    pub optional: bool,
    /// `Option<Option<T>>` 包装消息。
    pub wrapper: bool,
    /// 缺省时输出 `null`。
    pub null_when_absent: bool,
    /// 固定字节长度。
    pub fixed_len: Option<u32>,
    /// 最大字节长度。
    pub max_len: Option<u32>,
    /// 稳定方法名（仅 envelope 字段）。
    pub method: Option<&'static str>,
}

/// oneof 的逻辑 JSON 形态。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OneofStyle {
    /// 带判别键的 tagged enum。
    Tagged(&'static str),
    /// 无判别键，按字段集合选择。
    Untagged,
    /// JSON 键就是变体字段名。
    Keyed,
    /// 特殊结构（envelope、ConfigValue、PacketProtocol、RpcErrorDetails）。
    Special,
}

/// oneof 标注元数据。
#[derive(Clone, Copy, Debug)]
pub struct OneofMeta {
    /// 完整消息名。
    pub message: &'static str,
    /// oneof 名。
    pub name: &'static str,
    /// JSON 形态。
    pub style: OneofStyle,
}

/// 枚举 JSON 文本风格。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EnumStyle {
    /// 小写下划线。
    Snake,
    /// 大写原文。
    Upper,
    /// 小写去下划线。
    Lower,
}

/// 枚举标注元数据。
#[derive(Clone, Copy, Debug)]
pub struct EnumMeta {
    /// 完整枚举名。
    pub name: &'static str,
    /// JSON 文本风格。
    pub style: EnumStyle,
}

/// 枚举值 JSON 文本风格。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MessageStyle {
    /// 普通对象。
    Default,
    /// 顶层透明映射（ConfigPatch）。
    TransparentMap,
}

/// 消息标注元数据。
#[derive(Clone, Copy, Debug)]
pub struct MessageMeta {
    /// 完整消息名。
    pub name: &'static str,
    /// JSON 形态。
    pub style: MessageStyle,
}

/// envelope 方法的请求与结果字段。
#[derive(Clone, Copy, Debug)]
pub struct MethodMeta {
    /// 稳定方法名。
    pub name: &'static str,
    /// 请求参数消息名。
    pub request_message: &'static str,
    /// Request.operation 字段编号。
    pub request_field: u32,
    /// 响应结果消息名。
    pub result_message: &'static str,
    /// Response.outcome 字段编号。
    pub result_field: u32,
}

include!(concat!(env!("OUT_DIR"), "/meta.rs"));

/// 字段类型。
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FieldKind {
    Double,
    Float,
    Int32,
    Int64,
    Uint32,
    Uint64,
    Sint32,
    Sint64,
    Bool,
    String,
    Bytes,
    Enum(String),
    Message(String),
}

impl FieldKind {
    pub fn wire_type(&self) -> u8 {
        match self {
            Self::Double => 1,
            Self::Float => 5,
            Self::Int64
            | Self::Uint64
            | Self::Sint64
            | Self::Bool
            | Self::Int32
            | Self::Uint32
            | Self::Sint32
            | Self::Enum(_) => 0,
            Self::String | Self::Bytes | Self::Message(_) => 2,
        }
    }

    pub fn packable(&self) -> bool {
        !matches!(self, Self::String | Self::Bytes | Self::Message(_))
    }
}

/// 规范化后的字段定义。
#[derive(Clone, Debug)]
pub struct Field {
    pub name: String,
    pub number: i32,
    pub kind: FieldKind,
    pub repeated: bool,
    pub oneof: Option<usize>,
    pub meta: FieldMeta,
}

/// 规范化后的 oneof。
#[derive(Clone, Debug)]
pub struct Oneof {
    pub name: String,
    pub fields: Vec<usize>,
    pub style: OneofStyle,
}

/// 规范化后的消息。
#[derive(Clone, Debug)]
pub struct Message {
    pub full_name: String,
    pub fields: Vec<Field>,
    pub by_number: HashMap<i32, usize>,
    pub by_name: HashMap<String, usize>,
    pub oneofs: Vec<Oneof>,
    pub style: MessageStyle,
}

/// 枚举值。
#[derive(Clone, Debug)]
pub struct EnumValue {
    pub name: String,
    pub number: i32,
    pub json: String,
}

/// 规范化后的枚举。
#[derive(Clone, Debug)]
pub struct Enum {
    pub full_name: String,
    pub values: Vec<EnumValue>,
    pub by_json: HashMap<String, i32>,
    pub known: HashSet<i32>,
}

/// 全部消息描述符。
#[derive(Debug)]
pub struct Schema {
    pub messages: HashMap<String, Message>,
    pub enums: HashMap<String, Enum>,
    pub methods: HashMap<&'static str, &'static MethodMeta>,
    pub methods_by_request_field: HashMap<u32, &'static MethodMeta>,
    pub methods_by_result_field: HashMap<u32, &'static MethodMeta>,
    pub challenge: Message,
}

static SCHEMA: LazyLock<Schema> = LazyLock::new(Schema::build);

/// 取得进程内共享的 schema。
pub fn schema() -> &'static Schema {
    &SCHEMA
}

/// 方法元数据查询。
pub fn method_meta(name: &str) -> Option<&'static MethodMeta> {
    schema().methods.get(name).copied()
}

/// 按请求字段编号取得方法元数据。
pub fn method_for_request_field(field: u32) -> Option<&'static MethodMeta> {
    schema().methods_by_request_field.get(&field).copied()
}

/// 按响应字段编号取得方法元数据。
pub fn method_for_result_field(field: u32) -> Option<&'static MethodMeta> {
    schema().methods_by_result_field.get(&field).copied()
}

pub(crate) fn invalid(message: impl Into<String>) -> Error {
    Error::invalid(message)
}

fn camel_to_upper_snake(name: &str) -> String {
    let mut out = String::new();
    let mut previous_lower = false;
    for ch in name.chars() {
        if ch.is_ascii_uppercase() && previous_lower {
            out.push('_');
        }
        out.push(ch.to_ascii_uppercase());
        previous_lower = ch.is_ascii_lowercase() || ch.is_ascii_digit();
    }
    out
}

impl Schema {
    fn build() -> Self {
        let bytes: &'static [u8] = include_bytes!(concat!(env!("OUT_DIR"), "/descriptor.bin"));
        let set = prost_types::FileDescriptorSet::decode(bytes).expect("decode embedded descriptor set");
        let field_meta: HashMap<(String, i32), FieldMeta> = FIELD_META
            .iter()
            .map(|meta| ((meta.message.to_owned(), meta.number), *meta))
            .collect();
        let oneof_meta: HashMap<(String, String), OneofStyle> = ONEOF_META
            .iter()
            .map(|meta| ((meta.message.to_owned(), meta.name.to_owned()), meta.style))
            .collect();
        let enum_meta: HashMap<String, EnumStyle> = ENUM_META
            .iter()
            .map(|meta| (meta.name.to_owned(), meta.style))
            .collect();
        let message_meta: HashMap<String, MessageStyle> = MESSAGE_META
            .iter()
            .map(|meta| (meta.name.to_owned(), meta.style))
            .collect();

        let mut messages = HashMap::new();
        let mut enums = HashMap::new();
        for file in &set.file {
            let package = file.package.clone().unwrap_or_default();
            for enum_proto in &file.enum_type {
                let name = enum_proto.name.clone().unwrap_or_default();
                let full = format!("{package}.{name}");
                let style = enum_meta.get(&full).copied().unwrap_or(EnumStyle::Snake);
                let prefix = format!("{}_", camel_to_upper_snake(&name));
                let mut values = Vec::new();
                let mut by_json = HashMap::new();
                let mut known = HashSet::new();
                for value in &enum_proto.value {
                    let raw_name = value.name.clone().unwrap_or_default();
                    let number = value.number.unwrap_or_default();
                    let suffix = raw_name.strip_prefix(&prefix).unwrap_or(&raw_name);
                    let json = match style {
                        EnumStyle::Snake => suffix.to_ascii_lowercase(),
                        EnumStyle::Upper => suffix.to_ascii_uppercase(),
                        EnumStyle::Lower => suffix.to_ascii_lowercase().replace('_', ""),
                    };
                    known.insert(number);
                    if number != 0 {
                        by_json.insert(json.clone(), number);
                    }
                    values.push(EnumValue {
                        name: raw_name,
                        number,
                        json,
                    });
                }
                enums.insert(
                    full.clone(),
                    Enum {
                        full_name: full,
                        values,
                        by_json,
                        known,
                    },
                );
            }
            for message_proto in &file.message_type {
                let name = message_proto.name.clone().unwrap_or_default();
                let full = format!("{package}.{name}");
                // Map descriptor oneof indexes to normalized oneofs; synthetic proto3_optional
                // oneofs are not real JSON oneofs.
                let mut oneof_map: HashMap<i32, usize> = HashMap::new();
                let mut oneofs: Vec<Oneof> = Vec::new();
                let mut fields = Vec::new();
                for field_proto in &message_proto.field {
                    let number = field_proto.number.unwrap_or_default();
                    let field_name = field_proto.name.clone().unwrap_or_default();
                    let label = field_proto.label.unwrap_or_default();
                    let repeated = label == 3;
                    let type_code = field_proto.r#type.unwrap_or_default();
                    let type_name = field_proto
                        .type_name
                        .clone()
                        .unwrap_or_default()
                        .trim_start_matches('.')
                        .to_owned();
                    let kind = match type_code {
                        1 => FieldKind::Double,
                        2 => FieldKind::Float,
                        3 => FieldKind::Int64,
                        4 => FieldKind::Uint64,
                        5 => FieldKind::Int32,
                        8 => FieldKind::Bool,
                        9 => FieldKind::String,
                        11 => FieldKind::Message(type_name.clone()),
                        12 => FieldKind::Bytes,
                        13 => FieldKind::Uint32,
                        14 => FieldKind::Enum(type_name.clone()),
                        17 => FieldKind::Sint32,
                        18 => FieldKind::Sint64,
                        other => panic!("unsupported protobuf field type {other}"),
                    };
                    let real_oneof = if field_proto.proto3_optional == Some(true) {
                        None
                    } else if let Some(index) = field_proto.oneof_index {
                        let oneof_name = message_proto
                            .oneof_decl
                            .get(index as usize)
                            .and_then(|oneof| oneof.name.clone())
                            .unwrap_or_default();
                        if oneof_name.starts_with('_') {
                            None
                        } else {
                            let normalized = *oneof_map.entry(index).or_insert_with(|| {
                                let style = oneof_meta
                                    .get(&(full.clone(), oneof_name.clone()))
                                    .copied()
                                    .unwrap_or(OneofStyle::Special);
                                let idx = oneofs.len();
                                oneofs.push(Oneof {
                                    name: oneof_name,
                                    fields: Vec::new(),
                                    style,
                                });
                                idx
                            });
                            Some(normalized)
                        }
                    } else {
                        None
                    };
                    let meta = field_meta.get(&(full.clone(), number)).copied().unwrap_or(FieldMeta {
                        message: "",
                        name: "",
                        number,
                        json: JsonKind::Default,
                        optional: false,
                        wrapper: false,
                        null_when_absent: false,
                        fixed_len: None,
                        max_len: None,
                        method: None,
                    });
                    let field_index = fields.len();
                    if let Some(oneof_index) = real_oneof {
                        oneofs[oneof_index].fields.push(field_index);
                    }
                    fields.push(Field {
                        name: field_name,
                        number,
                        kind,
                        repeated,
                        oneof: real_oneof,
                        meta,
                    });
                }
                let mut by_number = HashMap::new();
                let mut by_name = HashMap::new();
                for (index, field) in fields.iter().enumerate() {
                    by_number.insert(field.number, index);
                    by_name.insert(field.name.clone(), index);
                }
                let style = message_meta.get(&full).copied().unwrap_or(MessageStyle::Default);
                messages.insert(
                    full.clone(),
                    Message {
                        full_name: full,
                        fields,
                        by_number,
                        by_name,
                        oneofs,
                        style,
                    },
                );
            }
        }
        let methods: HashMap<&'static str, &'static MethodMeta> =
            METHOD_META.iter().map(|meta| (meta.name, meta)).collect();
        let methods_by_request_field = METHOD_META.iter().map(|meta| (meta.request_field, meta)).collect();
        let methods_by_result_field = METHOD_META.iter().map(|meta| (meta.result_field, meta)).collect();
        let challenge = messages
            .get("bee.control.Challenge")
            .cloned()
            .expect("Challenge message");
        Self {
            messages,
            enums,
            methods,
            methods_by_request_field,
            methods_by_result_field,
            challenge,
        }
    }

    pub fn message(&self, full_name: &str) -> Result<&Message, Error> {
        self.messages
            .get(full_name)
            .ok_or_else(|| invalid(format!("Unknown message {full_name}")))
    }

    pub fn enumeration(&self, full_name: &str) -> Result<&Enum, Error> {
        self.enums
            .get(full_name)
            .ok_or_else(|| invalid(format!("Unknown enum {full_name}")))
    }
}
