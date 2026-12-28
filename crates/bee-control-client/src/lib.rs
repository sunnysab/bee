//! 本地控制入口客户端：连接权限、v2 有界帧、认证挑战与请求结果交付。
//!
//! 帧与认证规则来自 `bee-control-protocol`；这里只负责本地传输和一次请求的结果未知语义。
#![cfg(any(target_os = "linux", windows))]

use bee_control_protocol::{
    Error as ProtocolError, ErrorCode,
    auth::{self, Challenge},
    codec::{self, DecodedResponse, WAIT_DEADLINE, WAIT_METHOD},
    frame::{self, Frame},
    proto,
};
use bee_core::{Error, Result, RpcFailure, UncertainOperation::Control, identity::Identity};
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
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    time::{Instant, timeout_at},
};

/// 单条控制请求的最大字节数。
pub const MAX_REQUEST_BYTES: usize = frame::MAX_REQUEST;

#[cfg(unix)]
use tokio::net::UnixStream;
#[cfg(windows)]
use tokio::net::windows::named_pipe::NamedPipeClient;
#[cfg(windows)]
type PlatformStream = NamedPipeClient;
#[cfg(unix)]
type PlatformStream = UnixStream;

/// 管理挑战签名器。
pub trait AdminSigner: Send + Sync {
    /// 对挑战和原始 Request 字节计算 64 字节签名。
    fn sign_request(&self, challenge: &Challenge, request: &[u8]) -> std::result::Result<[u8; 64], ProtocolError>;
}

struct IdentitySigner<'a>(&'a Identity);

impl AdminSigner for IdentitySigner<'_> {
    fn sign_request(&self, challenge: &Challenge, request: &[u8]) -> std::result::Result<[u8; 64], ProtocolError> {
        let input = auth::admin_input(&challenge.network, &challenge.nonce, request);
        Ok(self.0.sign(&input))
    }
}

impl AdminSigner for Identity {
    fn sign_request(&self, challenge: &Challenge, request: &[u8]) -> std::result::Result<[u8; 64], ProtocolError> {
        IdentitySigner(self).sign_request(challenge, request)
    }
}

#[cfg(unix)]
fn uid() -> u32 {
    rustix::process::geteuid().as_raw()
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
            return Err(Error::Invalid("UNSAFE_CONTROL_SOCKET"));
        }
        let parent = path.parent().ok_or(Error::Invalid("UNSAFE_CONTROL_SOCKET"))?;
        let name = path.file_name().ok_or(Error::Invalid("UNSAFE_CONTROL_SOCKET"))?;
        if parent.canonicalize()? != parent {
            return Err(Error::Invalid("UNSAFE_CONTROL_SOCKET"));
        }
        let directory = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(parent)?;
        let metadata = directory.metadata()?;
        if !metadata.is_dir() || metadata.mode() & 0o7022 != 0 {
            return Err(Error::Invalid("UNSAFE_CONTROL_DIRECTORY"));
        }
        let current = std::fs::symlink_metadata(parent)?;
        if current.dev() != metadata.dev() || current.ino() != metadata.ino() {
            return Err(Error::Invalid("CONTROL_DIRECTORY_CHANGED"));
        }
        let anchored = PathBuf::from(format!("/proc/self/fd/{}", directory.as_raw_fd())).join(name);
        Ok(Self {
            directory,
            name: CString::new(name.as_bytes()).map_err(|_| Error::Invalid("UNSAFE_CONTROL_SOCKET"))?,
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
async fn connect(path: &Path, deadline: Instant, _admin: bool) -> Result<PlatformStream> {
    let path = SocketPath::open(path)?;
    let stat = path.metadata()?;
    let directory = path.directory.metadata()?;
    let mode = stat.st_mode & 0o7777;
    let shared = matches!(mode, 0o660 | 0o666) && stat.st_uid == directory.uid() && stat.st_gid == directory.gid();
    let private = mode == 0o600 && stat.st_uid == uid() && stat.st_uid == directory.uid();
    if stat.st_mode & libc::S_IFMT != libc::S_IFSOCK || !(shared || private) {
        return Err(Error::Invalid("UNSAFE_CONTROL_SOCKET"));
    }
    timeout_at(deadline, UnixStream::connect(&path.anchored))
        .await
        .map_err(|_| Error::Invalid("CONTROL_CONNECT_TIMEOUT"))?
        .map_err(Error::from)
}

#[cfg(windows)]
async fn connect(path: &Path, _deadline: Instant, admin: bool) -> Result<PlatformStream> {
    let count = if admin {
        bee_control_protocol::ADMIN_PIPE_SLOTS
    } else {
        bee_control_protocol::ORDINARY_CONNECTIONS
    };
    bee_platform::pipe::connect_slots(path, count).map_err(Error::from)
}

async fn read_exact_until<S: AsyncRead + Unpin>(
    stream: &mut S,
    buffer: &mut [u8],
    deadline: Instant,
) -> std::result::Result<(), ProtocolError> {
    timeout_at(deadline, stream.read_exact(buffer))
        .await
        .map_err(|_| ProtocolError::rejected(ErrorCode::ResultUnknown, "The request deadline passed"))?
        .map_err(|error| {
            ProtocolError::rejected(
                ErrorCode::ManagementUnavailable,
                if error.kind() == io::ErrorKind::UnexpectedEof {
                    "bee closed the connection before replying".to_owned()
                } else {
                    format!("bee socket read failed: {:?}", error.kind())
                },
            )
        })?;
    Ok(())
}

async fn read_frame_until<S: AsyncRead + Unpin>(
    stream: &mut S,
    deadline: Instant,
) -> std::result::Result<Frame, ProtocolError> {
    let mut header = [0u8; frame::HEADER_LEN];
    read_exact_until(stream, &mut header[..4], deadline).await?;
    let length = u32::from_be_bytes(header[..4].try_into().expect("four bytes"));
    if !frame::valid_length_field(length) {
        return Err(ProtocolError::rejected(
            ErrorCode::ResultUnknown,
            if length as usize > frame::MAX_LENGTH {
                "bee sent an oversized frame"
            } else {
                "bee sent an invalid frame"
            },
        ));
    }
    read_exact_until(stream, &mut header[4..], deadline).await?;
    let version = header[4];
    let kind = header[5];
    let payload_len = frame::validate_header(length, version, kind)
        .map_err(|_| ProtocolError::rejected(ErrorCode::ResultUnknown, "bee sent an invalid frame"))?;
    let mut payload = vec![0u8; payload_len];
    read_exact_until(stream, &mut payload, deadline).await?;
    Ok(Frame { kind, payload })
}

async fn write_frame_until<S: AsyncWrite + Unpin>(
    stream: &mut S,
    kind: u8,
    payload: &[u8],
    deadline: Instant,
) -> std::result::Result<(), ProtocolError> {
    let encoded = frame::encode(kind, payload)?;
    timeout_at(deadline, stream.write_all(&encoded))
        .await
        .map_err(|_| ProtocolError::rejected(ErrorCode::ResultUnknown, "The request deadline passed"))?
        .map_err(|error| {
            ProtocolError::rejected(
                ErrorCode::ManagementUnavailable,
                format!("bee socket write failed: {:?}", error.kind()),
            )
        })
}

/// 通过已连接的流发送普通请求并读取响应正文。
pub async fn exchange_member_stream<S>(
    stream: &mut S,
    request_payload: &[u8],
    deadline: Instant,
) -> std::result::Result<Vec<u8>, ProtocolError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
{
    write_frame_until(stream, frame::KIND_REQUEST, request_payload, deadline).await?;
    let response = read_frame_until(stream, deadline).await?;
    if response.kind != frame::KIND_RESPONSE {
        return Err(ProtocolError::rejected(
            ErrorCode::ResultUnknown,
            "bee sent an unexpected frame",
        ));
    }
    Ok(response.payload)
}

/// 通过已连接的流完成管理挑战认证、签名请求与响应读取。
pub async fn exchange_admin_stream<S>(
    stream: &mut S,
    request_payload: &[u8],
    signer: &dyn AdminSigner,
    expected_network: Option<[u8; 6]>,
    handshake_deadline: Instant,
    response_deadline: Instant,
) -> std::result::Result<Vec<u8>, ProtocolError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
{
    let challenge_frame = read_frame_until(stream, handshake_deadline).await?;
    if challenge_frame.kind != frame::KIND_CHALLENGE {
        return Err(ProtocolError::rejected(
            ErrorCode::Unauthenticated,
            "Admin authentication failed",
        ));
    }
    let challenge = codec::decode_challenge(&challenge_frame.payload)
        .map_err(|_| ProtocolError::rejected(ErrorCode::Unauthenticated, "Admin authentication failed"))?;
    if let Some(expected) = expected_network
        && expected != challenge.network
    {
        return Err(ProtocolError::rejected(
            ErrorCode::Unauthenticated,
            "Admin socket belongs to a different network",
        ));
    }
    let signature = signer.sign_request(&challenge, request_payload)?;
    let signed = auth::signed_payload(&signature, request_payload);
    write_frame_until(stream, frame::KIND_SIGNED_REQUEST, &signed, response_deadline).await?;
    let response = read_frame_until(stream, response_deadline).await?;
    if response.kind != frame::KIND_RESPONSE {
        return Err(ProtocolError::rejected(
            ErrorCode::ResultUnknown,
            "bee sent an unexpected frame",
        ));
    }
    Ok(response.payload)
}

fn map_encode_error(error: ProtocolError) -> Error {
    match error.code() {
        ErrorCode::RequestTooLarge => Error::Rpc(RpcFailure::RequestTooLarge),
        _ => Error::Invalid("BAD_CONTROL_COMMAND"),
    }
}

/// 在同步调用方中交换一次已类型化请求。
pub fn exchange_blocking(
    path: &Path,
    request: &proto::Request,
    identity: Option<&Identity>,
    expected_network: Option<[u8; 6]>,
) -> Result<DecodedResponse> {
    bee_io::handle().block_on(exchange(path, request, identity, expected_network))
}

/// 交换一次已类型化请求并返回解码响应（包含 ID 与结果分支检查）。
pub async fn exchange(
    path: &std::path::Path,
    request: &proto::Request,
    identity: Option<&Identity>,
    expected_network: Option<[u8; 6]>,
) -> Result<DecodedResponse> {
    let request_id = &request.id;
    let request_payload = codec::encode_request(request).map_err(map_encode_error)?;
    let meta = request
        .operation
        .as_ref()
        .ok_or(Error::Invalid("BAD_CONTROL_COMMAND"))?
        .method();
    let method = meta.name;
    let start = Instant::now();
    let handshake_deadline = start + bee_control_protocol::DEADLINE;
    let wait = identity.is_some() && method == WAIT_METHOD;
    let mut stream = connect(path, handshake_deadline, identity.is_some()).await?;
    let response_payload = if let Some(identity) = identity {
        let challenge_frame = read_frame_until(&mut stream, handshake_deadline)
            .await
            .map_err(|_| Error::Invalid("CONTROL_AUTH_HANDSHAKE_FAILED"))?;
        if challenge_frame.kind != frame::KIND_CHALLENGE {
            return Err(Error::Invalid("CONTROL_AUTH_HANDSHAKE_FAILED"));
        }
        let challenge = codec::decode_challenge(&challenge_frame.payload)
            .map_err(|_| Error::Invalid("CONTROL_AUTH_HANDSHAKE_FAILED"))?;
        if let Some(expected) = expected_network
            && expected != challenge.network
        {
            return Err(Error::Invalid("CONTROL_AUTH_HANDSHAKE_FAILED"));
        }
        let signer = IdentitySigner(identity);
        let signature = signer
            .sign_request(&challenge, &request_payload)
            .map_err(|_| Error::Invalid("CONTROL_AUTH_HANDSHAKE_FAILED"))?;
        let signed = auth::signed_payload(&signature, &request_payload);
        let deadline = if wait {
            Instant::now() + WAIT_DEADLINE
        } else {
            handshake_deadline
        };
        write_frame_until(&mut stream, frame::KIND_SIGNED_REQUEST, &signed, deadline)
            .await
            .map_err(|error| Control.caused_by(error))?;
        let response = read_frame_until(&mut stream, deadline)
            .await
            .map_err(|error| Control.caused_by(error))?;
        if response.kind != frame::KIND_RESPONSE {
            return Err(Control.caused_by(ProtocolError::rejected(
                ErrorCode::ResultUnknown,
                "bee sent an unexpected frame",
            )));
        }
        response.payload
    } else {
        write_frame_until(&mut stream, frame::KIND_REQUEST, &request_payload, handshake_deadline)
            .await
            .map_err(|error| Control.caused_by(error))?;
        #[cfg(windows)]
        let response_deadline = start + codec::local_response_deadline(method);
        #[cfg(not(windows))]
        let response_deadline = handshake_deadline;
        let response = read_frame_until(&mut stream, response_deadline)
            .await
            .map_err(|error| Control.caused_by(error))?;
        if response.kind != frame::KIND_RESPONSE {
            return Err(Control.caused_by(ProtocolError::rejected(
                ErrorCode::ResultUnknown,
                "bee sent an unexpected frame",
            )));
        }
        response.payload
    };
    let response = codec::decode_response(&response_payload, Some(meta)).map_err(|error| Control.caused_by(error))?;
    let authenticated_failure = response.id.is_none()
        && matches!(
            &response.outcome,
            codec::DecodedOutcome::Error(body) if body.code == ErrorCode::Unauthenticated
        );
    if response.id.as_deref() != Some(request_id.as_str()) && !authenticated_failure {
        return Err(Control.caused_by(ProtocolError::invalid("Response id does not match request id")));
    }
    Ok(response)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn frame_reader_rejects_oversized_and_invalid_versions_without_allocation() {
        let (mut read, mut write) = tokio::io::duplex(256);
        let deadline = Instant::now() + std::time::Duration::from_secs(1);
        tokio::spawn(async move {
            write.write_all(&0u32.to_be_bytes()).await.unwrap();
        });
        assert!(read_frame_until(&mut read, deadline).await.is_err());
    }
}
