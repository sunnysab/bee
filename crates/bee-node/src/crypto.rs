//! 成员 DATA 密码计算。节点线程提交首段时，其余各段已在并行计算。
use bee_core::{Error, Result};
use std::{sync::mpsc, thread};

// 小批 ACK 的密码计算比唤醒多个线程更短，留在提交线程。
pub(crate) const MIN_BATCH_BYTES: usize = 4096;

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
            .min(9);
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

    pub(crate) fn enabled(&self) -> bool {
        !self.0.is_empty()
    }

    pub(crate) fn parallel(&self, len: usize) -> bool {
        self.enabled() && len >= 4
    }

    /// 按输入顺序预留计数，分段派发。先在本线程处理开头几包，后续结果只在轮到它们时等候。
    pub(crate) fn map<T: Send + 'static, U: Send + 'static>(
        &self,
        jobs: &mut dyn ExactSizeIterator<Item = T>,
        run: fn(T) -> U,
    ) -> Result<impl Iterator<Item = Result<U>> + use<T, U>> {
        let count = jobs.len();
        // 满批时提交线程计算前八帧，其余每段三帧，缩短有序提交等待最慢一段的时间。
        let lanes = self.0.len().min(count.div_ceil(4));
        // 提交线程连续运行，先处理约四分之一批；让刚被唤醒的线程承担较短的段。
        let local = count / (lanes + 1).min(4);
        let first: Vec<_> = jobs.take(local).collect();
        let mut pending = Vec::with_capacity(lanes);
        for (index, lane) in self.0.iter().take(lanes).enumerate() {
            let size = jobs.len() / (lanes - index);
            let chunk: Vec<_> = jobs.take(size).collect();
            // 一个工作段对应一个完成槽，提前退出时工作线程也能释放本批密钥和缓冲区。
            let (tx, rx) = mpsc::sync_channel(1);
            lane.sender
                .send(Box::new(move || {
                    let _ = tx.send(chunk.into_iter().map(run).collect::<Vec<_>>());
                }))
                .map_err(|_| Error::Invalid("CRYPTO_WORKER_STOPPED"))?;
            pending.push(rx);
        }
        let mut pending = pending.into_iter();
        let mut current = Vec::new().into_iter();
        let remaining = std::iter::from_fn(move || {
            loop {
                if let Some(result) = current.next() {
                    return Some(Ok(result));
                }
                match pending.next()?.recv() {
                    Ok(chunk) => current = chunk.into_iter(),
                    Err(_) => return Some(Err(Error::Invalid("CRYPTO_WORKER_STOPPED"))),
                }
            }
        });
        Ok(first.into_iter().map(run).map(Ok).chain(remaining))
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
