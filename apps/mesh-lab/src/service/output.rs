//! Bounded stdout delivery; a stalled reader must not stall the Mesh executor.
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

pub(super) fn check() -> Result<()> {
    if sender().is_closed() {
        Err(Error::Invalid("OUTPUT_CLOSED"))
    } else if sender().capacity() == 0 {
        Err(Error::Invalid("OUTPUT_BACKPRESSURE"))
    } else {
        Ok(())
    }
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
