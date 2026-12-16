//! 本地控制和管理 RPC 的通用结果展示。对端可扩展的字段按原名保留。
use serde_json::Value;
use std::io::{self, Write};

pub(super) fn write(value: &Value, json: bool) -> io::Result<()> {
    let mut out = io::stdout().lock();
    if json {
        return writeln!(out, "{value}");
    }
    text(&mut out, value, 0)
}

fn text(out: &mut impl Write, value: &Value, indent: usize) -> io::Result<()> {
    match value {
        Value::Object(fields) if !fields.is_empty() => {
            for (name, value) in fields {
                write!(out, "{:indent$}{}", "", name.escape_debug())?;
                item(out, value, indent)?;
            }
            Ok(())
        }
        Value::Array(items) if !items.is_empty() => {
            for (index, value) in items.iter().enumerate() {
                write!(out, "{:indent$}[{}]", "", index + 1)?;
                item(out, value, indent)?;
            }
            Ok(())
        }
        Value::Array(_) => writeln!(out, "空列表"),
        Value::Object(_) => writeln!(out, "无字段"),
        Value::Null => writeln!(out, "未提供"),
        Value::Bool(true) => writeln!(out, "是"),
        Value::Bool(false) => writeln!(out, "否"),
        Value::String(s) if s.is_empty() => writeln!(out, "空字符串"),
        Value::String(s) => writeln!(out, "{}", s.escape_debug()),
        Value::Number(number) => writeln!(out, "{number}"),
    }
}

fn item(out: &mut impl Write, value: &Value, indent: usize) -> io::Result<()> {
    if matches!(value, Value::Object(map) if !map.is_empty())
        || matches!(value, Value::Array(list) if !list.is_empty())
    {
        writeln!(out)?;
    } else {
        write!(out, "  ")?;
    }
    text(out, value, indent + 2)
}
