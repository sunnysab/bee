//! 本地控制协议的字节分帧。连接由各平台负责认证与建立。
use std::{future::Future, io};

pub(super) trait Stream: Sync {
    fn readable(&self) -> impl Future<Output = io::Result<()>> + Send;
    fn writable(&self) -> impl Future<Output = io::Result<()>> + Send;
    fn try_read(&self, buffer: &mut [u8]) -> io::Result<usize>;
    fn try_write(&self, buffer: &[u8]) -> io::Result<usize>;
}

impl<T: Stream> Stream for &T {
    fn readable(&self) -> impl Future<Output = io::Result<()>> + Send {
        (*self).readable()
    }
    fn writable(&self) -> impl Future<Output = io::Result<()>> + Send {
        (*self).writable()
    }
    fn try_read(&self, buffer: &mut [u8]) -> io::Result<usize> {
        (*self).try_read(buffer)
    }
    fn try_write(&self, buffer: &[u8]) -> io::Result<usize> {
        (*self).try_write(buffer)
    }
}

macro_rules! stream {
    ($ty:ty) => {
        impl Stream for $ty {
            async fn readable(&self) -> io::Result<()> {
                <$ty>::readable(self).await
            }
            async fn writable(&self) -> io::Result<()> {
                <$ty>::writable(self).await
            }
            fn try_read(&self, buffer: &mut [u8]) -> io::Result<usize> {
                <$ty>::try_read(self, buffer)
            }
            fn try_write(&self, buffer: &[u8]) -> io::Result<usize> {
                <$ty>::try_write(self, buffer)
            }
        }
    };
}

#[cfg(unix)]
stream!(tokio::net::UnixStream);
#[cfg(windows)]
stream!(tokio::net::windows::named_pipe::NamedPipeServer);
#[cfg(windows)]
stream!(tokio::net::windows::named_pipe::NamedPipeClient);

pub(super) async fn read_line(stream: &impl Stream, limit: usize) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    let mut buffer = [0u8; 4096];
    loop {
        stream.readable().await?;
        match stream.try_read(&mut buffer) {
            Ok(0) => return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "CONTROL_EOF")),
            Ok(length) => {
                if bytes.len().saturating_add(length) > limit {
                    return Err(io::Error::new(
                        io::ErrorKind::FileTooLarge,
                        "CONTROL_TOO_LARGE",
                    ));
                }
                if let Some(end) = buffer[..length].iter().position(|byte| *byte == b'\n') {
                    if end + 1 != length {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "CONTROL_PIPELINE",
                        ));
                    }
                    bytes.extend_from_slice(&buffer[..length]);
                    return Ok(bytes);
                }
                bytes.extend_from_slice(&buffer[..length]);
            }
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
            Err(error) => return Err(error),
        }
    }
}

pub(super) async fn write_all(stream: &impl Stream, bytes: &[u8]) -> io::Result<()> {
    let mut written = 0;
    while written < bytes.len() {
        stream.writable().await?;
        match stream.try_write(&bytes[written..]) {
            Ok(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "CONTROL_WRITE_ZERO",
                ));
            }
            Ok(length) => written += length,
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

/// 订阅要求连接双向保持打开：读到 EOF（含写侧半关闭）、读错误或任意额外字节即终止。
/// 不缓冲也不等换行：单字节循环，仅 WouldBlock 时继续，零额外分配。
///
/// 只说明已观察到关闭或额外输入；已经写入内核的字节不因此撤回。
pub(super) async fn hangup(stream: &impl Stream) {
    let mut byte = [0u8; 1];
    loop {
        if stream.readable().await.is_err() {
            return;
        }
        match stream.try_read(&mut byte) {
            Ok(_) => return,
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
            Err(_) => return,
        }
    }
}
