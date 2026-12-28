use bee_core::{Error, Result};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

#[derive(Default)]
pub(crate) struct IoStatus {
    pub(super) fatal: AtomicBool,
    pub(super) failures: AtomicU64,
}
impl IoStatus {
    pub(crate) fn fatal(&self) -> bool {
        self.fatal.load(Ordering::Acquire) || self.failures.load(Ordering::Acquire) == u64::MAX
    }
    #[cfg(target_os = "linux")]
    pub(super) fn retry(&self) {
        let _ = self.failures.try_update(Ordering::AcqRel, Ordering::Acquire, |value| {
            Some(value.saturating_add(1))
        });
    }
    pub(crate) fn sample(&self) -> Result<u64> {
        if self.fatal() {
            return Err(Error::Dht(bee_core::DhtError::NativeIoFailed));
        }
        let epoch = self.failures.load(Ordering::Acquire);
        if epoch == u64::MAX {
            return Err(Error::Dht(bee_core::DhtError::NativeIoFailed));
        }
        Ok(epoch)
    }
    #[cfg(test)]
    pub(crate) fn test_mark_fatal(&self) {
        self.fatal.store(true, Ordering::Release);
    }
    pub(crate) fn finish(&self, start: u64) -> Result<()> {
        let end = self.sample()?;
        if start != end {
            return Err(Error::Dht(bee_core::DhtError::NativeIoRetry));
        }
        Ok(())
    }
}
