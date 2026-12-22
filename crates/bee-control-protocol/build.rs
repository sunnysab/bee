use std::{
    env, fs,
    path::{Path, PathBuf},
};

#[derive(Default)]
struct Annotations {
    optional: bool,
    wrapper: bool,
    json: Option<String>,
    null_when_absent: bool,
    fixed_len: Option<u32>,
    max_len: Option<u32>,
    method: Option<String>,
    oneof: Option<(String, Option<String>)>,
    message_json: Option<String>,
    enum_json: Option<String>,
}

impl Annotations {
    fn parse(lines: &[String]) -> Self {
        let mut out = Self::default();
        for line in lines {
            let mut tokens = line.split_whitespace();
            let Some(tag) = tokens.next() else {
                continue;
            };
            match tag {
                "@optional" => out.optional = true,
                "@wrapper" => out.wrapper = true,
                "@json" => {
                    if let Some(value) = tokens.next() {
                        match value {
                            "null" => out.null_when_absent = true,
                            "lower" | "upper" | "snake" => {
                                out.enum_json = Some(value.to_owned());
                                out.json = Some(value.to_owned());
                            }
                            _ => out.json = Some(value.to_owned()),
                        }
                    }
                }
                "@len" => {
                    out.fixed_len = tokens.next().and_then(|value| value.parse().ok());
                }
                "@max" => {
                    out.max_len = tokens.next().and_then(|value| value.parse().ok());
                }
                "@method" => {
                    out.method = tokens.next().map(str::to_owned);
                }
                "@oneof" => {
                    if let Some(style) = tokens.next() {
                        out.oneof = Some((style.to_owned(), tokens.next().map(str::to_owned)));
                    }
                }
                "@transparent_map" => out.message_json = Some("transparent_map".to_owned()),
                "@snake" => out.enum_json = Some("snake".to_owned()),
                "@upper" => out.enum_json = Some("upper".to_owned()),
                "@lower" => out.enum_json = Some("lower".to_owned()),
                _ => {}
            }
        }
        out
    }
}

#[derive(Clone)]
struct FieldAnnotation {
    message: String,
    name: String,
    number: i32,
    json: String,
    optional: bool,
    wrapper: bool,
    null_when_absent: bool,
    fixed_len: Option<u32>,
    max_len: Option<u32>,
    method: Option<String>,
}

struct OneofAnnotation {
    message: String,
    name: String,
    style: String,
    tag: Option<String>,
}

struct EnumAnnotation {
    name: String,
    style: String,
}

struct MessageAnnotation {
    name: String,
    json: String,
}

#[derive(Clone, Copy, PartialEq)]
enum Container {
    Message,
    Enum,
    Oneof,
}

fn parse_proto(
    path: &Path,
    package: &mut String,
) -> (
    Vec<FieldAnnotation>,
    Vec<OneofAnnotation>,
    Vec<EnumAnnotation>,
    Vec<MessageAnnotation>,
) {
    let text = fs::read_to_string(path).expect("read proto");
    let mut fields = Vec::new();
    let mut oneofs = Vec::new();
    let mut enums = Vec::new();
    let mut messages = Vec::new();
    let mut stack: Vec<(Container, String)> = Vec::new();
    let mut pending: Vec<String> = Vec::new();
    let pkg = if path.ends_with("common.proto") {
        "bee.control".to_owned()
    } else {
        package.clone()
    };
    // The package line is shared by all files; determine it once.
    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() {
            continue;
        }
        if let Some(rest) = line.strip_prefix("//") {
            let rest = rest.trim();
            if let Some(annotation) = rest.strip_prefix('@') {
                pending.push(format!("@{annotation}"));
            }
            continue;
        }
        if line.starts_with("syntax ") || line.starts_with("import ") {
            pending.clear();
            continue;
        }
        if let Some(rest) = line.strip_prefix("package ") {
            *package = rest.trim_end_matches(';').trim().to_owned();
            pending.clear();
            continue;
        }
        let msg_prefix = if line.starts_with("message ") {
            Some("message ")
        } else {
            None
        };
        let enum_prefix = if line.starts_with("enum ") { Some("enum ") } else { None };
        let oneof_prefix = if line.starts_with("oneof ") {
            Some("oneof ")
        } else {
            None
        };
        if let Some(prefix) = msg_prefix {
            let name = line[prefix.len()..].split('{').next().unwrap().trim().to_owned();
            let full = format!("{pkg}.{name}");
            let annotations = Annotations::parse(&pending);
            if let Some(json) = annotations.message_json {
                messages.push(MessageAnnotation {
                    name: full.clone(),
                    json,
                });
            }
            stack.push((Container::Message, full));
            if line.contains('}') {
                stack.pop();
            }
            pending.clear();
            continue;
        }
        if let Some(prefix) = enum_prefix {
            let name = line[prefix.len()..].split('{').next().unwrap().trim().to_owned();
            let full = format!("{pkg}.{name}");
            let annotations = Annotations::parse(&pending);
            if let Some(style) = annotations.enum_json {
                enums.push(EnumAnnotation {
                    name: full.clone(),
                    style,
                });
            }
            stack.push((Container::Enum, full));
            pending.clear();
            continue;
        }
        if let Some(prefix) = oneof_prefix {
            let name = line[prefix.len()..].split('{').next().unwrap().trim().to_owned();
            let message = stack
                .iter()
                .rev()
                .find(|(kind, _)| *kind == Container::Message)
                .map(|(_, name)| name.clone())
                .expect("oneof inside message");
            let annotations = Annotations::parse(&pending);
            let (style, tag) = annotations
                .oneof
                .unwrap_or_else(|| ("tagged".to_owned(), Some("kind".to_owned())));
            oneofs.push(OneofAnnotation {
                message: message.clone(),
                name,
                style,
                tag,
            });
            stack.push((Container::Oneof, message));
            pending.clear();
            continue;
        }
        if line == "}" {
            stack.pop();
            pending.clear();
            continue;
        }
        // Field or enum-value declaration.
        let in_enum = stack.iter().any(|(kind, _)| *kind == Container::Enum);
        if in_enum {
            pending.clear();
            continue;
        }
        let message = stack
            .iter()
            .rev()
            .find(|(kind, _)| *kind == Container::Message)
            .map(|(_, name)| name.clone());
        let Some(message) = message else {
            pending.clear();
            continue;
        };
        if line.starts_with("reserved ") {
            pending.clear();
            continue;
        }
        let cleaned = line.trim_end_matches(';').trim();
        let (mut tokens, number_text) = match cleaned.split_once('=') {
            Some(parts) => (parts.0.split_whitespace().collect::<Vec<_>>(), parts.1.trim()),
            None => {
                pending.clear();
                continue;
            }
        };
        let Some(number) = number_text.split_whitespace().next().and_then(|v| v.parse().ok()) else {
            pending.clear();
            continue;
        };
        if tokens.is_empty() {
            pending.clear();
            continue;
        }
        if matches!(tokens[0], "optional" | "repeated") {
            tokens.remove(0);
        }
        if tokens.len() < 2 {
            pending.clear();
            continue;
        }
        let name = tokens[1].to_owned();
        let annotations = Annotations::parse(&pending);
        fields.push(FieldAnnotation {
            message,
            name,
            number,
            json: annotations.json.unwrap_or_default(),
            optional: annotations.optional,
            wrapper: annotations.wrapper,
            null_when_absent: annotations.null_when_absent,
            fixed_len: annotations.fixed_len,
            max_len: annotations.max_len,
            method: annotations.method,
        });
        pending.clear();
    }
    (fields, oneofs, enums, messages)
}

fn quote(value: &str) -> String {
    format!("{value:?}")
}

fn main() {
    let manifest = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap());
    let proto_root = manifest.join("proto");
    let files = [
        "bee/control/common.proto",
        "bee/control/auth.proto",
        "bee/control/error.proto",
        "bee/control/status.proto",
        "bee/control/records.proto",
        "bee/control/management.proto",
        "bee/control/local.proto",
        "bee/control/envelope.proto",
        "bee/control/desktop.proto",
    ];
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=proto");
    let out_dir = PathBuf::from(env::var("OUT_DIR").unwrap());
    let descriptor_path = out_dir.join("descriptor.bin");
    let mut config = prost_build::Config::new();
    config.file_descriptor_set_path(&descriptor_path);
    let inputs: Vec<PathBuf> = files.iter().map(|file| proto_root.join(file)).collect();
    config
        .compile_protos(&inputs, std::slice::from_ref(&proto_root))
        .expect("compile bee control protos");

    let mut package = "bee.control".to_owned();
    let mut fields = Vec::new();
    let mut oneofs = Vec::new();
    let mut enums = Vec::new();
    let mut messages = Vec::new();
    for file in files {
        let (mut f, mut o, mut e, mut m) = parse_proto(&proto_root.join(file), &mut package);
        fields.append(&mut f);
        oneofs.append(&mut o);
        enums.append(&mut e);
        messages.append(&mut m);
    }

    let mut generated = String::new();
    generated.push_str("pub const FIELD_META: &[FieldMeta] = &[\n");
    for field in &fields {
        let json = match field.json.as_str() {
            "decimal" => "JsonKind::Decimal",
            "base64" => "JsonKind::Base64",
            "array" => "JsonKind::Array",
            "map" => "JsonKind::Map",
            "list" => "JsonKind::List",
            _ => "JsonKind::Default",
        };
        let fixed_len = field.fixed_len.map_or("None".to_owned(), |v| format!("Some({v})"));
        let max_len = field.max_len.map_or("None".to_owned(), |v| format!("Some({v})"));
        let method = field
            .method
            .as_ref()
            .map_or("None".to_owned(), |v| format!("Some({})", quote(v)));
        generated.push_str(&format!(
            "    FieldMeta {{ message: {}, name: {}, number: {}, json: {json}, optional: {}, wrapper: {}, null_when_absent: {}, fixed_len: {fixed_len}, max_len: {max_len}, method: {method} }},\n",
            quote(&field.message),
            quote(&field.name),
            field.number,
            field.optional,
            field.wrapper,
            field.null_when_absent,
        ));
    }
    generated.push_str("];\n");

    generated.push_str("pub const ONEOF_META: &[OneofMeta] = &[\n");
    for oneof in &oneofs {
        let style = match oneof.style.as_str() {
            "tagged" => format!("OneofStyle::Tagged({})", quote(oneof.tag.as_deref().unwrap_or("kind"))),
            "untagged" => "OneofStyle::Untagged".to_owned(),
            "keyed" => "OneofStyle::Keyed".to_owned(),
            other => panic!("unknown oneof style {other}"),
        };
        generated.push_str(&format!(
            "    OneofMeta {{ message: {}, name: {}, style: {style} }},\n",
            quote(&oneof.message),
            quote(&oneof.name),
        ));
    }
    generated.push_str("];\n");

    generated.push_str("pub const ENUM_META: &[EnumMeta] = &[\n");
    for item in &enums {
        let style = match item.style.as_str() {
            "upper" => "EnumStyle::Upper",
            "lower" => "EnumStyle::Lower",
            _ => "EnumStyle::Snake",
        };
        generated.push_str(&format!(
            "    EnumMeta {{ name: {}, style: {style} }},\n",
            quote(&item.name)
        ));
    }
    generated.push_str("];\n");

    generated.push_str("pub const MESSAGE_META: &[MessageMeta] = &[\n");
    for item in &messages {
        let style = match item.json.as_str() {
            "transparent_map" => "MessageStyle::TransparentMap",
            _ => "MessageStyle::Default",
        };
        generated.push_str(&format!(
            "    MessageMeta {{ name: {}, style: {style} }},\n",
            quote(&item.name)
        ));
    }
    generated.push_str("];\n");

    // Build method table from Request and Response fields carrying @method.
    let mut methods: Vec<(String, String, i32, String, i32)> = Vec::new();
    for field in &fields {
        let Some(method) = &field.method else {
            continue;
        };
        if field.message == "bee.control.Request" {
            methods.push((method.clone(), field.message.clone(), field.number, String::new(), 0));
        }
    }
    for entry in &mut methods {
        let result = fields
            .iter()
            .find(|field| field.message == "bee.control.Response" && field.method.as_deref() == Some(entry.0.as_str()))
            .expect("matching response field");
        entry.3 = result
            .message // overwritten below; placeholder
            .clone();
        entry.4 = result.number;
    }
    // Derive request/result type names from the normalized descriptor instead of source text.
    use prost::Message as _;
    let descriptor_bytes = fs::read(&descriptor_path).expect("descriptor");
    let descriptor = prost_types::FileDescriptorSet::decode(&descriptor_bytes[..]).expect("decode descriptor set");
    let mut message_fields: std::collections::HashMap<(String, i32), String> = std::collections::HashMap::new();
    for file in &descriptor.file {
        let pkg = file.package.clone().unwrap_or_default();
        for message in &file.message_type {
            let name = message.name.clone().unwrap_or_default();
            let full = format!("{pkg}.{name}");
            for field in &message.field {
                let number = field.number.unwrap_or_default();
                let type_name = field.type_name.clone().unwrap_or_default();
                message_fields.insert((full.clone(), number), type_name.trim_start_matches('.').to_owned());
            }
        }
    }
    generated.push_str("pub const METHOD_META: &[MethodMeta] = &[\n");
    for (name, _, request_field, _, result_field) in &methods {
        let request_message = message_fields
            .get(&("bee.control.Request".to_owned(), *request_field))
            .expect("request field type");
        let result_message = message_fields
            .get(&("bee.control.Response".to_owned(), *result_field))
            .expect("response field type");
        generated.push_str(&format!(
            "    MethodMeta {{ name: {}, request_message: {}, request_field: {}, result_message: {}, result_field: {} }},\n",
            quote(name),
            quote(request_message),
            request_field,
            quote(result_message),
            result_field,
        ));
    }
    generated.push_str("];\n");

    // 直接由生成的操作分支定位元数据，调用方不再另传方法名。
    generated.push_str(
        "impl crate::proto::request::Operation { pub fn method(&self) -> &'static MethodMeta { match self {\n",
    );
    for (index, (name, ..)) in methods.iter().enumerate() {
        let field = fields
            .iter()
            .find(|f| f.message == "bee.control.Request" && f.method.as_ref() == Some(name))
            .expect("请求字段");
        let variant: String = field
            .name
            .split('_')
            .map(|word| {
                let mut chars = word.chars();
                chars.next().expect("非空字段").to_ascii_uppercase().to_string() + chars.as_str()
            })
            .collect();
        generated.push_str(&format!("Self::{variant}(_) => &METHOD_META[{index}],\n"));
    }
    generated.push_str("} } }\n");
    fs::write(out_dir.join("meta.rs"), generated).expect("write meta.rs");
}
