//! 同一活会话内交换两行公开签名材料。输入、输出和诊断共享截止时间。
use bee_core::RpcFailure;
use bee::member::rejoin::{self, MAX_BUNDLE, SESSION_LIMIT};
use bee_core::{Error, Result};
use bee_node::management_rpc::hex;
use std::{path::PathBuf, process::ExitCode, time::Instant};

#[derive(clap::Subcommand)]
pub(crate) enum Command {
    /// 生成公开申请，等待原始十六进制证明
    Begin(Options),
    /// 使用当前治理状态签发证明
    Issue(Options),
}

#[derive(clap::Args)]
pub(crate) struct Options {
    #[arg(value_name = "config")]
    config: PathBuf,
    /// 将输出包装为单行 JSON，不改变 stdin 和请求文件格式
    #[arg(long)]
    json: bool,
}

fn bad() -> Error {
    Error::Rpc(RpcFailure::RejoinBadProof)
}

fn unhex(bytes: &[u8], max: usize) -> Result<Vec<u8>> {
    if bytes.len() > max * 2 || !bytes.len().is_multiple_of(2) {
        return Err(bad());
    }
    bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|b| {
            let digit = |c: u8| match c {
                b'0'..=b'9' => Ok(c - b'0'),
                b'a'..=b'f' => Ok(c - b'a' + 10),
                _ => Err(bad()),
            };
            Ok(digit(b[0])? * 16 + digit(b[1])?)
        })
        .collect()
}
struct DescriptorFlags {
    fd: i32,
    original: i32,
}
impl Drop for DescriptorFlags {
    fn drop(&mut self) {
        // SAFETY: 仅恢复调用方描述符的状态标志，不关闭描述符。
        unsafe {
            libc::fcntl(self.fd, libc::F_SETFL, self.original);
        }
    }
}
fn write_until(fd: i32, mut bytes: &[u8], deadline: Instant) -> Result<()> {
    // SAFETY: fcntl 只读取或修改状态标志，不保留指针。
    let original = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if original < 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    let _restore = DescriptorFlags { fd, original };
    // SAFETY: 描述符由调用方持有，非阻塞写入避免管道满时越过截止时间。
    if unsafe { libc::fcntl(fd, libc::F_SETFL, original | libc::O_NONBLOCK) } < 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    while !bytes.is_empty() {
        let remaining = deadline
            .checked_duration_since(Instant::now())
            .ok_or(Error::Rpc(RpcFailure::RejoinSessionExpired))?;
        // SAFETY: bytes 在调用期间可读，长度与传入值一致。
        let count = unsafe { libc::write(fd, bytes.as_ptr().cast(), bytes.len()) };
        if count > 0 {
            bytes = &bytes[count as usize..];
            continue;
        }
        if count == 0 {
            return Err(std::io::Error::from(std::io::ErrorKind::WriteZero).into());
        }
        let error = std::io::Error::last_os_error();
        if error.kind() == std::io::ErrorKind::Interrupted {
            continue;
        }
        if error.kind() != std::io::ErrorKind::WouldBlock {
            return Err(error.into());
        }
        let mut poll = libc::pollfd {
            fd,
            events: libc::POLLOUT,
            revents: 0,
        };
        // SAFETY: 传入一个已初始化的 pollfd。
        let result = unsafe {
            libc::poll(
                &mut poll,
                1,
                remaining.as_millis().clamp(1, i32::MAX as u128) as i32,
            )
        };
        if result < 0 {
            let error = std::io::Error::last_os_error();
            if error.kind() != std::io::ErrorKind::Interrupted {
                return Err(error.into());
            }
        }
    }
    Ok(())
}
impl Options {
    fn output(&self, field: &str, bytes: &[u8], deadline: Instant) -> Result<()> {
        let text = hex(bytes);
        let mut line = if self.json {
            serde_json::json!({(field): text}).to_string().into_bytes()
        } else {
            text.into_bytes()
        };
        line.push(b'\n');
        write_until(libc::STDOUT_FILENO, &line, deadline)
    }
}

/// 严格读取一行有界的十六进制证明。
fn receive(deadline: Instant) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    loop {
        let remaining = deadline
            .checked_duration_since(Instant::now())
            .ok_or(Error::Rpc(RpcFailure::RejoinSessionExpired))?;
        let mut fd = libc::pollfd {
            fd: libc::STDIN_FILENO,
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: 调用期间传入的 pollfd 已初始化且有效。
        let ready = unsafe {
            libc::poll(
                &mut fd,
                1,
                remaining.as_millis().min(i32::MAX as u128) as i32,
            )
        };
        if ready < 0 {
            let error = std::io::Error::last_os_error();
            if error.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return Err(error.into());
        }
        if ready == 0 {
            return Err(Error::Rpc(RpcFailure::RejoinSessionExpired));
        }
        let mut chunk = [0u8; 4096];
        // SAFETY: chunk 在调用期间可写且长度与传入值一致。
        let count =
            unsafe { libc::read(libc::STDIN_FILENO, chunk.as_mut_ptr().cast(), chunk.len()) };
        if count < 0 {
            let error = std::io::Error::last_os_error();
            if error.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return Err(error.into());
        }
        if count == 0 {
            return Err(bad());
        }
        let chunk = &chunk[..count as usize];
        if bytes.len() + chunk.len() > MAX_BUNDLE * 2 + 1 {
            return Err(bad());
        }
        if let Some(end) = chunk.iter().position(|b| *b == b'\n') {
            if end + 1 != chunk.len() {
                return Err(bad());
            }
            bytes.extend(&chunk[..end]);
            return unhex(&bytes, MAX_BUNDLE);
        }
        bytes.extend(chunk);
    }
}

impl Command {
    pub(super) fn execute(self) -> ExitCode {
        let deadline = Instant::now() + SESSION_LIMIT;
        match self.exchange(deadline) {
            Ok(()) => ExitCode::SUCCESS,
            Err(error) => {
                let uncertain = matches!(error, Error::OutcomeUnknown { .. });
                let mut line = format!("REJOIN_FAILED: {error}\n");
                if uncertain {
                    line.push_str("身份文件可能已发布。请核对原目录，不要重新初始化。\n");
                }
                let _ = write_until(libc::STDERR_FILENO, line.as_bytes(), deadline);
                if !uncertain {
                    crate::cli::diagnostic::print_hint(error.code());
                }
                ExitCode::from(if uncertain { 4 } else { 1 })
            }
        }
    }

    fn exchange(self, deadline: Instant) -> Result<()> {
        match self {
            Self::Begin(options) => {
                let (session, target) = rejoin::begin_from_file(&options.config)?;
                options.output("request", session.request(), deadline)?;
                let bundle = receive(deadline)?;
                session.complete(&bundle, bee_provision::unix_seconds()?, &target)?;
                Ok(())
            }
            Self::Issue(options) => {
                let bundle = rejoin::issue_from_file(&options.config)?;
                options.output("bundle", &bundle, deadline)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        io::Write,
        os::fd::{AsRawFd, FromRawFd},
        time::Duration,
    };

    #[test]
    fn production_session_limit_is_sixty_seconds() {
        assert_eq!(SESSION_LIMIT, Duration::from_secs(60));
    }

    #[test]
    fn a_full_owned_output_pipe_expires_at_the_supplied_deadline() {
        assert_full_pipe_expires_after(Duration::from_millis(25));
    }

    fn assert_full_pipe_expires_after(wait: Duration) {
        let mut fds = [-1; 2];
        // SAFETY: fds 提供两个可写的描述符槽。
        assert_eq!(
            unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC | libc::O_NONBLOCK) },
            0
        );
        // SAFETY: pipe2 成功返回两个不同的有效描述符，所有权交给 File。
        let (_reader, mut writer) = unsafe {
            (
                std::fs::File::from_raw_fd(fds[0]),
                std::fs::File::from_raw_fd(fds[1]),
            )
        };
        loop {
            match writer.write(&[0; 4096]) {
                Ok(count) => assert!(count > 0),
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                Err(e) => panic!("fill owned pipe: {e}"),
            }
        }
        let started = Instant::now();
        let result = write_until(writer.as_raw_fd(), b"public request\n", started + wait);
        assert!(matches!(
            result,
            Err(Error::Rpc(RpcFailure::RejoinSessionExpired))
        ));
        assert!(started.elapsed() >= wait);
    }
}
