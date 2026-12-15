//! 有界事件交付；读者停止读不能阻塞 Mesh executor。
//! 默认交付到 stdout；结构化本机场景的观测事件交付到 stderr，失败只丢弃该事件。
use bee_core::{Error, Result};
use serde_json::Value;
use std::{
    io::Write,
    sync::{
        LazyLock,
        atomic::{AtomicU8, Ordering},
    },
};
use tokio::sync::{mpsc, oneshot};

enum Event {
    Value(Value),
    #[cfg(feature = "test-harness")]
    Stderr(Value),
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
                            let stdout = std::io::stdout();
                            let mut stdout = stdout.lock();
                            if writeln!(stdout, "{value}")
                                .and_then(|_| stdout.flush())
                                .is_err()
                            {
                                break;
                            }
                        }
                        #[cfg(feature = "test-harness")]
                        Event::Stderr(value) => {
                            let stderr = std::io::stderr();
                            let mut stderr = stderr.lock();
                            // 场景观测是 best-effort，stderr 失败不能关闭共享输出队列。
                            let _ = writeln!(stderr, "{value}").and_then(|_| stderr.flush());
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

#[cfg(feature = "test-harness")]
thread_local! {
    static SCENARIO_STDERR: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// 场景报告占用 stdout；仅在当前线程的场景执行期间将观测事件交给 stderr。
#[cfg(feature = "test-harness")]
pub(crate) fn with_scenario_stderr<T>(run: impl FnOnce() -> T) -> T {
    struct Restore(bool);
    impl Drop for Restore {
        fn drop(&mut self) {
            SCENARIO_STDERR.with(|enabled| enabled.set(self.0));
        }
    }
    let previous = SCENARIO_STDERR.with(|enabled| enabled.replace(true));
    let _restore = Restore(previous);
    run()
}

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
        #[cfg(feature = "test-harness")]
        if SCENARIO_STDERR.with(std::cell::Cell::get) {
            let _ = sender().try_send(Event::Stderr(value));
            return;
        }
        emit_best_effort(value);
    }
}

pub(super) fn emit(value: Value) -> Result<()> {
    sender()
        .try_send(Event::Value(value))
        .map_err(|error| match error {
            mpsc::error::TrySendError::Full(_) => Error::Invalid("OUTPUT_BACKPRESSURE"),
            mpsc::error::TrySendError::Closed(_) => Error::Invalid("OUTPUT_CLOSED"),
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
            .map_err(|_| Error::Invalid("OUTPUT_CLOSED"))?;
        completed
            .await
            .map_err(|_| Error::Invalid("OUTPUT_CLOSED"))??;
        Ok(())
    })
    .await
    .map_err(|_| Error::Invalid("OUTPUT_FLUSH_TIMEOUT"))?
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
