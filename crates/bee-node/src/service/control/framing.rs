//! 本地控制协议的字节分帧。连接由各平台负责认证与建立。
use bee_control_protocol::{
    Error as ProtocolError, ErrorCode,
    frame::{self, Frame, HEADER_LEN},
};
use std::{future::Future, io};
use tokio::time::{Instant, timeout_at};

pub(super) trait Stream: Sync {
    #[cfg(unix)]
    fn reply_closed(&self) -> bool;
    fn readable(&self) -> impl Future<Output = io::Result<()>> + Send;
    fn writable(&self) -> impl Future<Output = io::Result<()>> + Send;
    fn try_read(&self, buffer: &mut [u8]) -> io::Result<usize>;
    fn try_write(&self, buffer: &[u8]) -> io::Result<usize>;
}

impl<T: Stream> Stream for &T {
    #[cfg(unix)]
    fn reply_closed(&self) -> bool {
        T::reply_closed(*self)
    }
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
            #[cfg(unix)]
            fn reply_closed(&self) -> bool {
                use rustix::event::{PollFd, PollFlags, Timespec, poll};
                let mut fds = [PollFd::new(self, PollFlags::empty())];
                let timeout = Timespec {
                    tv_sec: 0,
                    tv_nsec: 0,
                };
                poll(&mut fds, Some(&timeout)) == Ok(1) && fds[0].revents().contains(PollFlags::HUP)
            }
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

async fn read_exact(stream: &impl Stream, buffer: &mut [u8]) -> io::Result<()> {
    let mut offset = 0;
    while offset < buffer.len() {
        stream.readable().await?;
        match stream.try_read(&mut buffer[offset..]) {
            Ok(0) => return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "CONTROL_EOF")),
            Ok(length) => offset += length,
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

fn protocol_error(error: ProtocolError) -> io::Error {
    let kind = match error.code() {
        ErrorCode::RequestTooLarge | ErrorCode::ResourceExhausted => io::ErrorKind::FileTooLarge,
        _ => io::ErrorKind::InvalidData,
    };
    io::Error::new(kind, error.message().to_owned())
}

/// 读取一整帧：先校验长度与种类上限，再按对应上限分配正文。
pub(super) async fn read_frame(stream: &impl Stream, deadline: Instant) -> io::Result<Frame> {
    timeout_at(deadline, async {
        let mut header = [0u8; HEADER_LEN];
        read_exact(stream, &mut header[..4]).await?;
        let length = u32::from_be_bytes(header[..4].try_into().expect("four bytes"));
        if !frame::valid_length_field(length) {
            return Err(io::Error::new(
                if length as usize > frame::MAX_LENGTH {
                    io::ErrorKind::FileTooLarge
                } else {
                    io::ErrorKind::InvalidData
                },
                "CONTROL_BAD_FRAME",
            ));
        }
        read_exact(stream, &mut header[4..]).await?;
        let version = header[4];
        let kind = header[5];
        let payload_len = frame::validate_header(length, version, kind).map_err(protocol_error)?;
        let mut payload = vec![0u8; payload_len];
        read_exact(stream, &mut payload).await?;
        Ok(Frame { kind, payload })
    })
    .await
    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "CONTROL_READ_TIMEOUT"))?
}

pub(super) async fn write_frame(stream: &impl Stream, kind: u8, payload: &[u8]) -> io::Result<()> {
    let encoded = frame::encode(kind, payload).map_err(protocol_error)?;
    write_all(stream, &encoded).await
}

pub(super) async fn write_all(stream: &impl Stream, bytes: &[u8]) -> io::Result<()> {
    let mut written = 0;
    while written < bytes.len() {
        stream.writable().await?;
        match stream.try_write(&bytes[written..]) {
            Ok(0) => {
                return Err(io::Error::new(io::ErrorKind::WriteZero, "CONTROL_WRITE_ZERO"));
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
