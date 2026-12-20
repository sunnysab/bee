//! 本地控制入口客户端：按目录与 socket/管道权限建立连接，处理管理员认证帧并交付请求结果。
//!
//! 协议信封和错误体由 `bee-apiary-core` 编解码；这里只负责本地传输和一次请求的结果未知语义。
#![cfg(any(target_os = "linux", windows))]

mod framing;

use bee_apiary_core::{
    auth::{Challenge, admin_input},
    rpc::{DEADLINE, Hex, MAX_INPUT, MAX_OUTPUT, WAIT_DEADLINE, WAIT_METHOD},
};
use bee_core::{Error, Result, RpcFailure, UncertainOperation::Control, identity::Identity};
use framing::{Stream, read_line, write_all};
use serde_json::Value;
#[cfg(unix)]
use std::{
    ffi::CString,
    fs::{File, OpenOptions},
    os::{
        fd::AsRawFd,
        unix::{
            ffi::OsStrExt,
            fs::{MetadataExt, OpenOptionsExt},
        },
    },
    path::PathBuf,
};
use std::{io, path::Path};
#[cfg(unix)]
use tokio::net::UnixStream;
use tokio::time::{Instant, timeout_at};

/// 单条控制请求的最大字节数。
pub const MAX_REQUEST_BYTES: usize = MAX_INPUT;

const MAX_CHALLENGE: usize = 512;
#[cfg(windows)]
const CONNECTIONS: usize = 8;

#[cfg(unix)]
fn uid() -> u32 {
    rustix::process::geteuid().as_raw()
}

fn is_wait(value: &Value) -> bool {
    value.get("v").and_then(Value::as_u64) == Some(1)
        && value.get("method").and_then(Value::as_str) == Some(WAIT_METHOD)
}

fn result_timeout(elapsed: tokio::time::error::Elapsed) -> Error {
    Control.caused_by(elapsed)
}

fn invalid(reason: &'static str) -> Error {
    Error::Invalid(reason)
}

/// 在同步调用方中提交一条本地命令。
pub fn control(path: &Path, command: &str) -> Result<Value> {
    bee_io::handle().block_on(client(path, command))
}

/// 在同步调用方中以指定身份提交一条管理命令。
pub fn control_admin(path: &Path, command: &str, identity: &Identity) -> Result<Value> {
    bee_io::handle().block_on(admin_client(path, command, identity))
}

/// 在同步调用方中提交并返回原始响应帧（不含末尾换行）。
pub fn control_frame(path: &Path, command: &str) -> Result<Vec<u8>> {
    bee_io::handle().block_on(client_frame(path, command))
}

/// 在同步调用方中以指定身份提交并返回原始响应帧（不含末尾换行）。
pub fn control_admin_frame(path: &Path, command: &str, identity: &Identity) -> Result<Vec<u8>> {
    bee_io::handle().block_on(admin_client_frame(path, command, identity))
}

/// 提交一条本地命令并解析响应 JSON。
pub async fn client(path: &Path, command: &str) -> Result<Value> {
    let frame = client_frame(path, command).await?;
    serde_json::from_slice(&frame).map_err(|_| invalid("BAD_CONTROL_RESPONSE"))
}

/// 以指定身份提交一条管理命令并解析响应 JSON。
pub async fn admin_client(path: &Path, command: &str, identity: &Identity) -> Result<Value> {
    let frame = admin_client_frame(path, command, identity).await?;
    serde_json::from_slice(&frame).map_err(|_| invalid("BAD_CONTROL_RESPONSE"))
}

/// 提交一条本地命令，返回不含末尾换行的响应帧。
pub async fn client_frame(path: &Path, command: &str) -> Result<Vec<u8>> {
    client_inner(path, command, None).await
}

/// 以指定身份提交一条管理命令，返回不含末尾换行的响应帧。
pub async fn admin_client_frame(
    path: &Path,
    command: &str,
    identity: &Identity,
) -> Result<Vec<u8>> {
    client_inner(path, command, Some(identity)).await
}

async fn client_inner(path: &Path, command: &str, identity: Option<&Identity>) -> Result<Vec<u8>> {
    if identity.is_some() && command.len() >= MAX_INPUT {
        return Err(RpcFailure::RequestTooLarge.into());
    }
    if command.len() >= MAX_INPUT || command.contains('\n') || command.contains('\r') {
        return Err(invalid("BAD_CONTROL_COMMAND"));
    }
    let request: Value =
        serde_json::from_str(command).map_err(|_| invalid("BAD_CONTROL_COMMAND"))?;
    let wait = identity.is_some() && is_wait(&request);
    let deadline = Instant::now() + DEADLINE;
    #[cfg(unix)]
    let stream = connect_unix(path, deadline).await?;
    #[cfg(windows)]
    let stream = bee_platform::pipe::connect_slots(path, CONNECTIONS).map_err(Error::from)?;
    client_exchange(stream, command, identity, deadline, wait).await
}

#[cfg(unix)]
struct SocketPath {
    directory: File,
    name: CString,
    anchored: PathBuf,
}

#[cfg(unix)]
impl SocketPath {
    fn open(path: &Path) -> Result<Self> {
        if !path.is_absolute() {
            return Err(invalid("UNSAFE_CONTROL_SOCKET"));
        }
        let parent = path.parent().ok_or(invalid("UNSAFE_CONTROL_SOCKET"))?;
        let name = path.file_name().ok_or(invalid("UNSAFE_CONTROL_SOCKET"))?;
        if parent.canonicalize()? != parent {
            return Err(invalid("UNSAFE_CONTROL_SOCKET"));
        }
        let directory = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(parent)?;
        let metadata = directory.metadata()?;
        if !metadata.is_dir() || metadata.mode() & 0o7022 != 0 {
            return Err(invalid("UNSAFE_CONTROL_DIRECTORY"));
        }
        // Compare the checked path with the pinned directory before using it. A later rename
        // cannot redirect operations, which use the open descriptor instead of this path.
        let current = std::fs::symlink_metadata(parent)?;
        if current.dev() != metadata.dev() || current.ino() != metadata.ino() {
            return Err(invalid("CONTROL_DIRECTORY_CHANGED"));
        }
        let anchored = PathBuf::from(format!("/proc/self/fd/{}", directory.as_raw_fd())).join(name);
        Ok(Self {
            directory,
            name: CString::new(name.as_bytes()).map_err(|_| invalid("UNSAFE_CONTROL_SOCKET"))?,
            anchored,
        })
    }

    fn metadata(&self) -> io::Result<rustix::fs::Stat> {
        rustix::fs::statat(
            &self.directory,
            self.name.as_c_str(),
            rustix::fs::AtFlags::SYMLINK_NOFOLLOW,
        )
        .map_err(Into::into)
    }
}

#[cfg(unix)]
async fn connect_unix(path: &Path, deadline: Instant) -> Result<UnixStream> {
    let path = SocketPath::open(path)?;
    let stat = path.metadata()?;
    let directory = path.directory.metadata()?;
    let mode = stat.st_mode & 0o7777;
    let shared = matches!(mode, 0o660 | 0o666)
        && stat.st_uid == directory.uid()
        && stat.st_gid == directory.gid();
    let private = mode == 0o600 && stat.st_uid == uid() && stat.st_uid == directory.uid();
    if stat.st_mode & libc::S_IFMT != libc::S_IFSOCK || !(shared || private) {
        return Err(invalid("UNSAFE_CONTROL_SOCKET"));
    }
    timeout_at(deadline, UnixStream::connect(&path.anchored))
        .await
        .map_err(|_| invalid("CONTROL_CONNECT_TIMEOUT"))?
        .map_err(Error::from)
}

async fn client_exchange(
    stream: impl Stream,
    command: &str,
    identity: Option<&Identity>,
    deadline: Instant,
    wait: bool,
) -> Result<Vec<u8>> {
    let mut request = if let Some(identity) = identity {
        let challenge = timeout_at(deadline, read_line(&stream, MAX_CHALLENGE))
            .await
            .map_err(|_| invalid("CONTROL_AUTH_HANDSHAKE_FAILED"))?
            .map_err(|_| invalid("CONTROL_AUTH_HANDSHAKE_FAILED"))?;
        let challenge = Challenge::decode_line(&challenge)
            .map_err(|_| invalid("CONTROL_AUTH_HANDSHAKE_FAILED"))?;
        let input = admin_input(
            challenge.network.bytes(),
            challenge.nonce.bytes(),
            command.as_bytes(),
        );
        let signature = identity.sign(&input);
        let mut request = Hex::<64>::new(signature).to_hex().into_bytes();
        request.push(b' ');
        request.extend_from_slice(command.as_bytes());
        request
    } else {
        command.as_bytes().to_vec()
    };
    request.push(b'\n');
    // 写入报错时内核仍可能已收到完整请求。开始提交后，不能仅凭连接错误决定重试。
    let deadline = if wait {
        Instant::now() + WAIT_DEADLINE
    } else {
        deadline
    };
    timeout_at(deadline, async {
        write_all(&stream, &request).await?;
        let mut response = read_line(&stream, MAX_OUTPUT).await?;
        if response.pop() != Some(b'\n') {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "CONTROL_EOF"));
        }
        serde_json::from_slice::<Value>(&response)
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
        Ok(response)
    })
    .await
    .map_err(result_timeout)?
    .map_err(|error| Control.caused_by(error))
}
