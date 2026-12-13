//! 成员 DATA 密码计算。节点线程发出一批、自己处理末段，再按原顺序取回其余各段。
use bee_core::{Error, Result};
use std::{sync::mpsc, thread};

type Work = Box<dyn FnOnce() + Send>;

struct Lane {
    sender: mpsc::SyncSender<Work>,
    thread: thread::JoinHandle<()>,
}

#[derive(Default)]
pub(crate) struct Workers(Vec<Lane>);

impl Workers {
    #[cfg(target_os = "linux")]
    pub(crate) fn new() -> Result<Self> {
        let count = thread::available_parallelism()
            .map_or(1, usize::from)
            .min(4);
        let mut pool = Self::default();
        for index in 1..count {
            let (sender, receiver) = mpsc::sync_channel::<Work>(1);
            let thread = thread::Builder::new()
                .name(format!("bee-crypto-{index}"))
                .spawn(move || {
                    while let Ok(work) = receiver.recv() {
                        work();
                    }
                })?;
            pool.0.push(Lane { sender, thread });
        }
        Ok(pool)
    }

    pub(crate) fn parallel(&self, len: usize) -> bool {
        !self.0.is_empty() && len >= 4
    }

    pub(crate) fn map<T: Send + 'static, U: Send + 'static>(
        &mut self,
        jobs: Vec<T>,
        run: fn(T) -> U,
    ) -> Result<Vec<U>> {
        let count = jobs.len();
        if !self.parallel(count) {
            return Ok(jobs.into_iter().map(run).collect());
        }
        let parts = (count / 2).min(self.0.len() + 1);
        let mut pending = Vec::with_capacity(parts - 1);
        let mut jobs = jobs.into_iter();
        for (i, lane) in self.0.iter().take(parts - 1).enumerate() {
            let size = count / parts + usize::from(i < count % parts);
            let chunk: Vec<_> = jobs.by_ref().take(size).collect();
            // 一个工作段对应一个完成槽，提前退出时工作线程也能释放本批密钥和缓冲区。
            let (tx, rx) = mpsc::sync_channel(1);
            lane.sender
                .send(Box::new(move || {
                    let _ = tx.send(chunk.into_iter().map(run).collect::<Vec<_>>());
                }))
                .map_err(|_| Error::Invalid("CRYPTO_WORKER_STOPPED"))?;
            pending.push(rx);
        }
        let tail: Vec<_> = jobs.map(run).collect();
        let mut ordered = Vec::with_capacity(count);
        for rx in pending {
            ordered.extend(
                rx.recv()
                    .map_err(|_| Error::Invalid("CRYPTO_WORKER_STOPPED"))?,
            );
        }
        ordered.extend(tail);
        Ok(ordered)
    }
}

impl Drop for Workers {
    fn drop(&mut self) {
        for lane in self.0.drain(..) {
            drop(lane.sender);
            let _ = lane.thread.join();
        }
    }
}
