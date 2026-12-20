//! Unix 标准描述符的有界、限时读写。
use rustix::{
    event::{PollFd, PollFlags, poll},
    fs::{OFlags, fcntl_getfl, fcntl_setfl},
    io::Errno,
};
use std::{
    io,
    os::fd::{AsFd, BorrowedFd},
    time::{Duration, Instant},
};

/// 以非阻塞模式向描述符写入，遵守绝对截止时间，并在返回或失败后恢复原状态标志。
pub fn write_until(descriptor: impl AsFd, mut bytes: &[u8], deadline: Instant) -> io::Result<()> {
    let descriptor = descriptor.as_fd();
    let original = fcntl_getfl(descriptor)?;
    let _restore = DescriptorFlags {
        descriptor,
        original,
    };
    fcntl_setfl(descriptor, original | OFlags::NONBLOCK)?;
    while !bytes.is_empty() {
        let remaining = deadline
            .checked_duration_since(Instant::now())
            .ok_or_else(expired)?;
        match rustix::io::write(descriptor, bytes) {
            Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
            Ok(written) => {
                bytes = &bytes[written..];
                continue;
            }
            Err(Errno::INTR) => continue,
            Err(Errno::AGAIN) => {}
            Err(error) => return Err(error.into()),
        }
        let mut events = [PollFd::from_borrowed_fd(descriptor, PollFlags::OUT)];
        let millis = remaining.as_millis().clamp(1, i32::MAX as u128) as u64;
        let timeout = Duration::from_millis(millis)
            .try_into()
            .expect("bounded timeout");
        match poll(&mut events, Some(&timeout)) {
            Ok(_) | Err(Errno::INTR) => {}
            Err(error) => return Err(error.into()),
        }
    }
    Ok(())
}

struct DescriptorFlags<'a> {
    descriptor: BorrowedFd<'a>,
    original: OFlags,
}

impl Drop for DescriptorFlags<'_> {
    fn drop(&mut self) {
        let _ = fcntl_setfl(self.descriptor, self.original);
    }
}

/// 在截止时间内读取一行原始字节，达到上限或过期即失败。
pub fn read_until_line(
    descriptor: impl AsFd,
    limit: usize,
    deadline: Instant,
) -> io::Result<Vec<u8>> {
    let descriptor = descriptor.as_fd();
    let mut bytes = Vec::new();
    loop {
        let remaining = deadline
            .checked_duration_since(Instant::now())
            .ok_or_else(expired)?;
        let mut events = [PollFd::from_borrowed_fd(descriptor, PollFlags::IN)];
        let millis = remaining.as_millis().min(i32::MAX as u128) as u64;
        let timeout = Duration::from_millis(millis)
            .try_into()
            .expect("bounded timeout");
        match poll(&mut events, Some(&timeout)) {
            Ok(0) => return Err(expired()),
            Ok(_) => {}
            Err(Errno::INTR) => continue,
            Err(error) => return Err(error.into()),
        }
        let mut chunk = [0u8; 4096];
        let count = match rustix::io::read(descriptor, &mut chunk[..]) {
            Ok(count) => count,
            Err(Errno::INTR) => continue,
            Err(error) => return Err(error.into()),
        };
        if count == 0 {
            return Err(invalid());
        }
        let chunk = &chunk[..count];
        if bytes.len() + chunk.len() > limit {
            return Err(invalid());
        }
        if let Some(end) = chunk.iter().position(|byte| *byte == b'\n') {
            if end + 1 != chunk.len() {
                return Err(invalid());
            }
            bytes.extend(&chunk[..end]);
            return Ok(bytes);
        }
        bytes.extend_from_slice(chunk);
    }
}

fn expired() -> io::Error {
    io::Error::new(io::ErrorKind::TimedOut, "descriptor deadline expired")
}

fn invalid() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "malformed descriptor line")
}
