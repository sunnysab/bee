//! 后台核对已安装宿主路由与地址的事实，不阻塞包循环。

use super::resource::MaterializedCheck;
use crate::worker::WorkerReplies;
use bee_core::{Error, HostError, Result};
use std::{
    sync::mpsc::{self, SyncSender},
    task::Poll,
    thread::{self, JoinHandle},
    time::Instant,
};

pub struct HostCheck {
    sender: Option<SyncSender<(u64, MaterializedCheck, Instant)>>,
    receiver: WorkerReplies<(u64, Result<bool>)>,
    thread: Option<JoinHandle<()>>,
}

pub enum HostCheckEvent {
    Ready {
        generation: u64,
        verified: Result<bool>,
    },
    Pending,
    Stopped,
}

impl HostCheck {
    pub fn new() -> Result<Self> {
        let (sender, requests) = mpsc::sync_channel::<(u64, MaterializedCheck, Instant)>(1);
        let (results, receiver) = WorkerReplies::channel();
        let thread = thread::Builder::new()
            .name("bee-host-check".to_owned())
            .spawn(move || {
                while let Ok((generation, request, deadline)) = requests.recv() {
                    let result = request.run(deadline).and_then(|verified| {
                        if Instant::now() >= deadline {
                            Err(Error::Host(HostError::CheckDeadline))
                        } else {
                            Ok(verified)
                        }
                    });
                    if results.blocking_send((generation, result)).is_err() {
                        break;
                    }
                }
            })?;
        Ok(Self {
            sender: Some(sender),
            receiver,
            thread: Some(thread),
        })
    }

    pub fn submit(
        &self,
        generation: u64,
        request: MaterializedCheck,
        deadline: Instant,
    ) -> Result<()> {
        self.sender
            .as_ref()
            .ok_or(Error::Host(HostError::CheckStopped))?
            .try_send((generation, request, deadline))
            .map_err(|error| match error {
                mpsc::TrySendError::Full(_) => Error::Host(HostError::CheckBusy),
                mpsc::TrySendError::Disconnected(_) => Error::Host(HostError::CheckStopped),
            })
    }

    pub fn poll_ready(&mut self, cx: &mut std::task::Context<'_>) -> Poll<std::io::Result<()>> {
        self.receiver.poll_ready(cx)
    }

    pub fn try_recv(&mut self) -> HostCheckEvent {
        match self.receiver.try_recv() {
            Ok((generation, verified)) => HostCheckEvent::Ready {
                generation,
                verified,
            },
            Err(tokio::sync::mpsc::error::TryRecvError::Empty) => HostCheckEvent::Pending,
            Err(tokio::sync::mpsc::error::TryRecvError::Disconnected) => HostCheckEvent::Stopped,
        }
    }
}

impl Drop for HostCheck {
    fn drop(&mut self) {
        self.sender.take();
        // 退出时丢弃待处理结果，避免工作线程等待接收方消费。
        self.receiver.close();
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}
