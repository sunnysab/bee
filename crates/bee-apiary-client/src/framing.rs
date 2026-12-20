//! 本地控制的字节分帧与客户端连接。连接只发送一行请求并读取一行响应。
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
