//! 单个在途后台任务的完成通知；就绪检查只暂存结果，状态发布由调用方负责。

use std::io;

pub struct WorkerReplies<T> {
    receiver: tokio::sync::mpsc::Receiver<T>,
    pending: Option<T>,
}

impl<T> WorkerReplies<T> {
    pub fn channel() -> (tokio::sync::mpsc::Sender<T>, Self) {
        let (sender, receiver) = tokio::sync::mpsc::channel(1);
        (
            sender,
            Self {
                receiver,
                pending: None,
            },
        )
    }

    pub fn poll_ready(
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

    pub fn try_recv(&mut self) -> Result<T, tokio::sync::mpsc::error::TryRecvError> {
        self.pending
            .take()
            .map_or_else(|| self.receiver.try_recv(), Ok)
    }

    pub fn blocking_recv(&mut self) -> Option<T> {
        self.pending
            .take()
            .or_else(|| self.receiver.blocking_recv())
    }

    pub async fn recv(&mut self) -> Option<T> {
        if let Some(value) = self.pending.take() {
            return Some(value);
        }
        self.receiver.recv().await
    }

    pub fn close(&mut self) {
        self.receiver.close();
    }
}
