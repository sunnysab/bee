//! 有界事件交付；读者停止读不能阻塞 Mesh executor。
//! 默认交付到 stdout；写入输出失败只丢弃该事件。
use bee_core::{Error, Result};
use serde_json::Value;
use std::{
    io::Write,
    sync::{
        LazyLock, OnceLock,
        atomic::{AtomicU8, Ordering},
    },
};
use tokio::sync::{mpsc, oneshot};

/// 事件输出格式由调用方选择。工作线程与主循环共享同一输出格式。
type EventWriter = fn(&Value) -> std::io::Result<()>;
static WRITER: OnceLock<EventWriter> = OnceLock::new();

/// 在进程开始交付事件前调用一次。未指定时直接交付原始 JSON 行。
pub fn set_event_writer(writer: EventWriter) -> Result<()> {
    WRITER
        .set(writer)
        .map_err(|_| Error::Invalid("EVENT_WRITER_ALREADY_SET"))
}

pub(super) fn write_event(value: &Value) -> std::io::Result<()> {
    if let Some(writer) = WRITER.get() {
        return writer(value);
    }
    let mut out = std::io::stdout().lock();
    writeln!(out, "{value}")?;
    out.flush()
}

enum Event {
    Value(Value),
    Flush(oneshot::Sender<std::io::Result<()>>),
}

fn sender() -> &'static mpsc::Sender<Event> {
    static SENDER: LazyLock<mpsc::Sender<Event>> = LazyLock::new(|| {
        let (sender, mut receiver) = mpsc::channel(64);
        std::thread::Builder::new()
            .name("mesh-output".into())
            .spawn(move || {
                while let Some(event) = receiver.blocking_recv() {
                    match event {
                        Event::Value(value) => {
                            if write_event(&value).is_err() {
                                break;
                            }
                        }
                        Event::Flush(done) => {
                            let _ = done.send(std::io::stdout().lock().flush());
                        }
                    }
                }
            })
            .expect("failed to start Mesh output writer");
        sender
    });
    &SENDER
}

static LOG_LEVEL: AtomicU8 = AtomicU8::new(1);

pub(crate) fn log_level(value: &str) -> Option<u8> {
    match value {
        "debug" => Some(0),
        "info" => Some(1),
        "warn" => Some(2),
        "error" => Some(3),
        _ => None,
    }
}

pub(super) fn set_log_level(level: u8) {
    LOG_LEVEL.store(level, Ordering::Relaxed);
}

fn enabled(level: &str, threshold: u8) -> bool {
    log_level(level).is_some_and(|level| level >= threshold)
}

pub(crate) fn emit_level(level: &str, make_value: impl FnOnce() -> Value) {
    if enabled(level, LOG_LEVEL.load(Ordering::Relaxed)) {
        let mut value = make_value();
        value["level"] = Value::String(level.to_owned());
        emit_best_effort(value);
    }
}

pub(super) fn emit(value: Value) -> Result<()> {
    sender()
        .try_send(Event::Value(value))
        .map_err(|error| match error {
            mpsc::error::TrySendError::Full(_) => {
                Error::ServiceRuntime(bee_core::ServiceRuntimeError::OutputBackpressure)
            }
            mpsc::error::TrySendError::Closed(_) => {
                Error::ServiceRuntime(bee_core::ServiceRuntimeError::OutputClosed)
            }
        })
}

/// 仅作为观测：读者关闭或通道满时只丢掉这一行，不改变业务与清理结果。
/// 交付仍是有界的，这里不重试。
pub(super) fn emit_best_effort(value: Value) {
    let _ = emit(value);
}

pub(super) async fn flush() -> Result<()> {
    let (done, completed) = oneshot::channel();
    tokio::time::timeout(std::time::Duration::from_secs(1), async {
        sender()
            .send(Event::Flush(done))
            .await
            .map_err(|_| Error::ServiceRuntime(bee_core::ServiceRuntimeError::OutputClosed))?;
        completed
            .await
            .map_err(|_| Error::ServiceRuntime(bee_core::ServiceRuntimeError::OutputClosed))??;
        Ok(())
    })
    .await
    .map_err(|_| Error::ServiceRuntime(bee_core::ServiceRuntimeError::OutputFlushTimeout))?
}

#[cfg(test)]
mod tests {
    use super::{enabled, log_level};

    #[test]
    fn log_level_thresholds() {
        assert_eq!(log_level("invalid"), None);
        assert!(!enabled("debug", 1));
        assert!(enabled("info", 1));
        assert!(enabled("warn", 1));
        assert!(enabled("error", 1));
        assert!(enabled("debug", 0));
        assert!(!enabled("info", 2));
        assert!(!enabled("warn", 3));
        assert!(enabled("error", 3));
    }
}
