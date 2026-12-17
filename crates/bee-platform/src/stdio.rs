//! Unix 标准描述符的有界、限时读写。
use std::{io, os::fd::RawFd, time::Instant};

/// 以非阻塞模式向描述符写入，遵守绝对截止时间，并在返回或失败后恢复原状态标志。
pub fn write_until(descriptor: RawFd, mut bytes: &[u8], deadline: Instant) -> io::Result<()> {
    // SAFETY: fcntl 只读取调用方提供的描述符状态标志，不保留指针。
    let original = unsafe { libc::fcntl(descriptor, libc::F_GETFL) };
    if original < 0 {
        return Err(io::Error::last_os_error());
    }
    let _restore = DescriptorFlags {
        descriptor,
        original,
    };
    // SAFETY: 描述符由调用方持有，非阻塞写入避免越过截止时间。
    if unsafe { libc::fcntl(descriptor, libc::F_SETFL, original | libc::O_NONBLOCK) } < 0 {
        return Err(io::Error::last_os_error());
    }
    while !bytes.is_empty() {
        let remaining = deadline
            .checked_duration_since(Instant::now())
            .ok_or_else(expired)?;
        // SAFETY: bytes 在调用期间可读，长度与传入值一致。
        let written = unsafe { libc::write(descriptor, bytes.as_ptr().cast(), bytes.len()) };
        if written > 0 {
            bytes = &bytes[written as usize..];
            continue;
        }
        if written == 0 {
            return Err(io::Error::from(io::ErrorKind::WriteZero));
        }
        let error = io::Error::last_os_error();
        if error.kind() == io::ErrorKind::Interrupted {
            continue;
        }
        if error.kind() != io::ErrorKind::WouldBlock {
            return Err(error);
        }
        let mut poll = libc::pollfd {
            fd: descriptor,
            events: libc::POLLOUT,
            revents: 0,
        };
        let timeout = remaining.as_millis().clamp(1, i32::MAX as u128) as i32;
        // SAFETY: poll 只读取这一项已初始化的 pollfd。
        if unsafe { libc::poll(&mut poll, 1, timeout) } < 0 {
            let error = io::Error::last_os_error();
            if error.kind() != io::ErrorKind::Interrupted {
                return Err(error);
            }
        }
    }
    Ok(())
}

struct DescriptorFlags {
    descriptor: RawFd,
    original: i32,
}

impl Drop for DescriptorFlags {
    fn drop(&mut self) {
        // SAFETY: 只恢复调用方描述符原有的状态标志，不关闭描述符。
        unsafe {
            libc::fcntl(self.descriptor, libc::F_SETFL, self.original);
        }
    }
}

/// 在截止时间内读取一行原始字节，达到上限或过期即失败。
pub fn read_until_line(descriptor: RawFd, limit: usize, deadline: Instant) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    loop {
        let remaining = deadline
            .checked_duration_since(Instant::now())
            .ok_or_else(expired)?;
        let mut poll = libc::pollfd {
            fd: descriptor,
            events: libc::POLLIN,
            revents: 0,
        };
        let timeout = remaining.as_millis().min(i32::MAX as u128) as i32;
        // SAFETY: poll 只读取这一项已初始化的 pollfd。
        if unsafe { libc::poll(&mut poll, 1, timeout) } < 0 {
            let error = io::Error::last_os_error();
            if error.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(error);
        }
        if poll.revents == 0 {
            return Err(expired());
        }
        let mut chunk = [0u8; 4096];
        // SAFETY: chunk 在调用期间可写，长度与传入值一致。
        let count = unsafe { libc::read(descriptor, chunk.as_mut_ptr().cast(), chunk.len()) };
        if count < 0 {
            let error = io::Error::last_os_error();
            if error.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(error);
        }
        if count == 0 {
            return Err(invalid());
        }
        let chunk = &chunk[..count as usize];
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
