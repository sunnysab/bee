//! 有界 stdout 交付；读者停止读不能阻塞 Mesh executor。
//! 这里的失败只是一种观测结果，是否参与返回值由调用方（常驻或一次性）决定。
use mesh_core::{Error, Result};
use serde_json::Value;
use std::{io::Write, sync::LazyLock};
use tokio::sync::{mpsc, oneshot};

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
                    let stdout = std::io::stdout();
                    let mut stdout = stdout.lock();
                    match event {
                        Event::Value(value) => {
                            if writeln!(stdout, "{value}")
                                .and_then(|_| stdout.flush())
                                .is_err()
                            {
                                break;
                            }
                        }
                        Event::Flush(done) => {
                            let _ = done.send(stdout.flush());
                        }
                    }
                }
            })
            .expect("failed to start Mesh output writer");
        sender
    });
    &SENDER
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
