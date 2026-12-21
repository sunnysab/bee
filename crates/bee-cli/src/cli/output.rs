//! 本地控制和管理 RPC 的通用结果展示。对端可扩展的字段按原名保留。
use super::diagnostic::Exit;
use serde_json::Value;
use std::io::{self, Write};

pub(super) fn write(value: &Value, json: bool) -> io::Result<()> {
    let mut out = io::stdout().lock();
    if json {
        return writeln!(out, "{value}");
    }
    text(&mut out, value, 0)
}

/// 前台成员和访客持续输出事件。一次性命令不改变进程事件出口。
pub(super) fn events(json: bool) -> bee_core::Result<()> {
    if json {
        return Ok(());
    }
    bee_node::service::set_event_writer(|published| {
        let value = published.to_value();
        let mut out = io::stdout().lock();
        let Some(fields) = value.as_object() else {
            return text(&mut out, &value, 0);
        };
        let event = fields
            .get("event")
            .and_then(Value::as_str)
            .unwrap_or("事件");
        let title = match published.event() {
            bee_node::service::NodeEvent::Ready { .. }
            | bee_node::service::NodeEvent::WindowsReady { .. } => "成员已就绪",
            bee_node::service::NodeEvent::Stopped
            | bee_node::service::NodeEvent::StoppedDetailed { .. } => "成员已停止",
            bee_node::service::NodeEvent::GuestReady { .. } => "访客已就绪",
            bee_node::service::NodeEvent::GuestStopped { .. } => "访客已停止",
            bee_node::service::NodeEvent::MemberStartup { .. } => "成员启动",
            bee_node::service::NodeEvent::CommandError { .. } => "命令执行失败",
            _ => event,
        };
        writeln!(out, "{}", title.escape_debug())?;
        for (key, value) in fields {
            if key != "event" {
                write!(out, "  {}", key.escape_debug())?;
                item(&mut out, value, 2)?;
            }
        }
        out.flush()
    })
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

/// 文件已发布后输出失败不能按操作未发生处理。
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(super) fn report(
    error_prefix: &str,
    json: bool,
    result: bee_core::Result<Value>,
) -> std::process::ExitCode {
    report_with(error_prefix, json, result, None)
}

pub(super) fn report_with(
    error_prefix: &str,
    json: bool,
    result: bee_core::Result<Value>,
    context: Option<super::diagnostic::Context>,
) -> std::process::ExitCode {
    use std::process::ExitCode;
    let mut value = match result {
        Ok(value) => value,
        Err(error) => return super::diagnostic::fail_with(error_prefix, &error, context),
    };
    if !json && let Some(fields) = value.as_object_mut() {
        let hint = match fields.get("event").and_then(Value::as_str) {
            Some("initialized") => Some(("next", "请用此公钥申请票据，再运行 bee member join。")),
            Some("joined") => Some(("first_start", "配置已安装。请核对配置路径，按需启动成员。")),
            Some("network_profile_created") => Some((
                "next",
                "请将配置与引导票据交给设备，再运行 bee member join。",
            )),
            _ => None,
        };
        if let Some((key, message)) = hint {
            fields.insert(key.to_owned(), Value::String(message.to_owned()));
        }
    }
    match write(&value, json) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("文件已写入，无法输出结果。请核对目标文件。{error}");
            Exit::Failure.process()
        }
    }
}
