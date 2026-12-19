//! 同一活会话内交换两行公开签名材料。输入、输出和诊断共享截止时间。
use crate::cli::diagnostic::Exit;
use bee::member::rejoin::{self, MAX_BUNDLE, SESSION_LIMIT};
use bee_core::RpcFailure;
use bee_core::{Error, Result};
use bee_node::management_rpc::hex;
#[cfg(any(target_os = "linux", target_os = "android"))]
use std::os::fd::RawFd;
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
fn write_until(fd: RawFd, bytes: &[u8], deadline: Instant) -> Result<()> {
    bee_platform::stdio::write_until(fd, bytes, deadline).map_err(stdio_error)
}

fn stdio_error(error: std::io::Error) -> Error {
    match error.kind() {
        std::io::ErrorKind::TimedOut => Error::Rpc(RpcFailure::RejoinSessionExpired),
        std::io::ErrorKind::InvalidData => bad(),
        _ => error.into(),
    }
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
        write_until(1, &line, deadline)
    }
}

/// 严格读取一行有界的十六进制证明。
fn receive(deadline: Instant) -> Result<Vec<u8>> {
    let bytes = bee_platform::stdio::read_until_line(0, MAX_BUNDLE * 2 + 1, deadline)
        .map_err(stdio_error)?;
    unhex(&bytes, MAX_BUNDLE)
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
                let _ = write_until(2, line.as_bytes(), deadline);
                if !uncertain && let Some(key) = crate::cli::diagnostic::hint_key(&error) {
                    crate::cli::diagnostic::print_hint(key);
                }
                if uncertain {
                    Exit::Unknown
                } else {
                    Exit::Failure
                }
                .process()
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
