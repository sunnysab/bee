//! 节点共享的单线程 Tokio 任务执行器和就绪状态。描述符封装位于 `bee-platform`。
use std::io;

#[cfg(any(unix, windows))]
pub(crate) use bee_platform::socket::Io;
#[cfg(any(test, target_os = "linux", windows))]
pub(crate) use bee_platform::socket::handle;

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
