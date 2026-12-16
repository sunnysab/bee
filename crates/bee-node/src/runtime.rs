//! 节点共享的单线程 Tokio 任务执行器和就绪状态。描述符封装位于 `bee-platform`。
use std::io;

#[cfg(any(test, target_os = "linux", windows))]
pub(crate) use bee_platform::socket::handle;
#[cfg(any(unix, windows))]
pub(crate) use bee_platform::socket::Io;

/// 单个在途任务的完成通知。就绪检查只暂存结果，状态发布仍在原来的处理点完成。
#[cfg(any(target_os = "linux", windows))]
pub(crate) struct WorkerReplies<T> {
    receiver: tokio::sync::mpsc::Receiver<T>,
    pending: Option<T>,
}

#[cfg(any(target_os = "linux", windows))]
impl<T> WorkerReplies<T> {
    pub(crate) fn channel() -> (tokio::sync::mpsc::Sender<T>, Self) {
        let (sender, receiver) = tokio::sync::mpsc::channel(1);
        (
            sender,
            Self {
                receiver,
                pending: None,
            },
        )
    }

    pub(crate) fn poll_ready(
        &mut self,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        use std::task::Poll;
        if self.pending.is_none() {
            let Some(reply) = std::task::ready!(self.receiver.poll_recv(cx)) else {
                return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
            };
            self.pending = Some(reply);
        }
        Poll::Ready(Ok(()))
    }

    pub(crate) fn try_recv(&mut self) -> Result<T, tokio::sync::mpsc::error::TryRecvError> {
        self.pending
            .take()
            .map_or_else(|| self.receiver.try_recv(), Ok)
    }

    pub(crate) fn blocking_recv(&mut self) -> Option<T> {
        self.pending
            .take()
            .or_else(|| self.receiver.blocking_recv())
    }

    #[cfg(target_os = "linux")]
    pub(crate) async fn recv(&mut self) -> Option<T> {
        if let Some(value) = self.pending.take() {
            return Some(value);
        }
        self.receiver.recv().await
    }

    pub(crate) fn close(&mut self) {
        self.receiver.close();
    }
}

#[derive(Default)]
pub(crate) struct Readiness {
    ready: bool,
    error: Option<io::Error>,
}
impl Readiness {
    pub(crate) fn add(&mut self, result: std::task::Poll<io::Result<()>>) {
        if let std::task::Poll::Ready(result) = result {
            self.ready = true;
            if let Err(error) = result {
                self.error.get_or_insert(error);
            }
        }
    }
    pub(crate) fn finish(self) -> std::task::Poll<io::Result<()>> {
        match self.error {
            Some(error) => std::task::Poll::Ready(Err(error)),
            None if self.ready => std::task::Poll::Ready(Ok(())),
            None => std::task::Poll::Pending,
        }
    }
}
