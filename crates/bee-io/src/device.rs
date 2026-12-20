//! 接管已经配置好的非阻塞帧设备，不修改调用方的设备配置。
use std::{
    fs::File,
    io::{self, Read, Write},
    os::fd::OwnedFd,
};

/// 每次读写对应一帧。调用方负责检查设备类型并提供足够大的接收缓冲区。
pub struct FrameDevice(File);

impl FrameDevice {
    /// 接管描述符。拒绝阻塞设备，失败时也会关闭传入的描述符。
    pub fn adopt(fd: OwnedFd) -> io::Result<Self> {
        use rustix::fs::{OFlags, fcntl_getfl};
        if !fcntl_getfl(&fd)?.contains(OFlags::NONBLOCK) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "must be nonblocking",
            ));
        }
        Ok(Self(fd.into()))
    }

    /// 无数据或设备已到达 EOF 时返回 `None`。
    pub fn read_frame(&mut self, buffer: &mut [u8]) -> io::Result<Option<usize>> {
        match self.0.read(buffer) {
            Ok(0) => Ok(None),
            Ok(read) => Ok(Some(read)),
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => Ok(None),
            Err(error) => Err(error),
        }
    }

    /// 短写时不能把剩余字节作为下一帧发送。
    pub fn write_frame(&mut self, frame: &[u8]) -> io::Result<()> {
        let written = self.0.write(frame)?;
        if written != frame.len() {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                format!("PLATFORM_DEVICE_SHORT_WRITE:{written}"),
            ));
        }
        Ok(())
    }
}
