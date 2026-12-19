//! 到 bee 成员/admin socket 的传输。
//!
//! 每条转发都是一次新的连接：成员 socket 一次请求一次响应；admin socket 先收挑战、
//! 再写签名帧、再读响应。Apiary 以登录用户身份直接连接，成员与 admin socket 已允许
//! 本机用户访问；成员请求仍核对运行进程的网络身份。
//!
//! 传输层抽成 [`Bee`] trait，测试用假实现代替真实 socket；[`SocketBee`] 是生产实现。

use super::key::Signer;
use bee_apiary_core::{
    Error, ErrorCode,
    auth::Challenge,
    rpc::{self, MAX_INPUT, MAX_OUTPUT, Response},
};
use std::{
    collections::HashMap,
    os::fd::{AsRawFd, FromRawFd, OwnedFd},
    path::{Path, PathBuf},
    sync::Mutex,
    time::Duration,
};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::UnixStream,
};

/// 健康探测连接单个 socket 的期限。
const PROBE_TIMEOUT: Duration = Duration::from_millis(500);

/// 可连接、明确不可连接与探测期限内无法判断。
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ProbeState {
    /// 连接成功且对端身份符合要求。
    Reachable,
    /// 连接或身份检查明确失败。
    Unreachable,
    /// 探测未在期限内完成。
    #[default]
    Unknown,
}

impl ProbeState {
    /// 枚举 API 的状态值。
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Reachable => "reachable",
            Self::Unreachable => "unreachable",
            Self::Unknown => "unknown",
        }
    }
}

/// bee 两个 socket 的可达性。
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Reachability {
    /// 成员 socket 可连接且网络身份匹配。
    pub member: ProbeState,
    /// admin socket 可连接。
    pub admin: ProbeState,
    /// 成员 socket 不可达或网络不匹配的原因。
    pub member_error: Option<String>,
}

/// 上游 bee 的传输抽象。
pub trait Bee: Send + Sync {
    /// 在成员 socket 上发一行请求，返回响应原文（不含 LF）。
    fn member(&self, request: &[u8]) -> impl Future<Output = Result<Vec<u8>, Error>> + Send;

    /// 在 admin socket 上完成挑战签名，返回响应原文（不含 LF）。
    fn admin(
        &self,
        request: &[u8],
        signer: &dyn Signer,
    ) -> impl Future<Output = Result<Vec<u8>, Error>> + Send;

    /// 探测两个 socket 是否可达。
    fn reachable(&self) -> impl Future<Output = Reachability> + Send;
}

/// Cache shared by Apiary requests, bound to a live Linux process and never to a mutable current network.
#[derive(Debug, Default)]
pub struct MemberCache {
    peers: Mutex<HashMap<PathBuf, VerifiedPeer>>,
}

#[derive(Debug)]
struct VerifiedPeer {
    network: String,
    pid: i32,
    pidfd: OwnedFd,
}

fn pidfd_alive(pidfd: &OwnedFd) -> bool {
    let mut descriptor = libc::pollfd {
        fd: pidfd.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    // SAFETY: descriptor is initialized, live for the call, and timeout zero never blocks.
    unsafe { libc::poll(&mut descriptor, 1, 0) == 0 }
}

fn pidfd(pid: i32) -> Option<OwnedFd> {
    // SAFETY: pidfd_open takes a numeric PID and zero flags; successful descriptors are newly owned.
    let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0) };
    if fd < 0 {
        return None;
    }
    // SAFETY: successful pidfd_open returns a fresh file descriptor.
    Some(unsafe { OwnedFd::from_raw_fd(fd as i32) })
}

fn peer_pid(stream: &UnixStream) -> Result<i32, Error> {
    stream
        .peer_cred()
        .ok()
        .and_then(|credentials| credentials.pid())
        .ok_or_else(|| {
            Error::rejected(
                ErrorCode::ManagementUnavailable,
                "Member process identity is unavailable",
            )
        })
}

/// 真实的 Unix socket 传输；成员请求先核对运行进程的网络身份。
pub struct SocketBee<'a> {
    member: Option<&'a Path>,
    admin: Option<&'a Path>,
    network: &'a str,
    cache: &'a MemberCache,
}

impl<'a> SocketBee<'a> {
    /// 用已注册的路径与预期网络构造。
    pub fn new(
        member: Option<&'a Path>,
        admin: Option<&'a Path>,
        network: &'a str,
        cache: &'a MemberCache,
    ) -> Self {
        Self {
            member,
            admin,
            network,
            cache,
        }
    }

    async fn checked_member(&self) -> Result<UnixStream, Error> {
        const STATUS: &[u8] =
            br#"{"v":1,"id":"apiary-network-check","method":"node.status","params":{}}"#;
        let member = self.member.ok_or_else(|| {
            Error::rejected(
                ErrorCode::ManagementUnavailable,
                "Member socket is not configured in registry",
            )
        })?;
        let stream = connect(member).await?;
        let pid = peer_pid(&stream)?;
        let cached = self
            .cache
            .peers
            .lock()
            .expect("member cache lock")
            .get(member)
            .is_some_and(|entry| {
                entry.pid == pid && entry.network == self.network && pidfd_alive(&entry.pidfd)
            });
        if cached {
            return Ok(stream);
        }

        // Pin the process before probing so a recycled PID cannot inherit a prior identity.
        let handle = pidfd(pid);
        let mut probe = connect(member).await?;
        if peer_pid(&probe)? != pid {
            return Err(Error::rejected(
                ErrorCode::ManagementUnavailable,
                "Member process changed during network verification",
            ));
        }
        send_line(&mut probe, STATUS).await?;
        let reply = response_line(&mut probe).await?;
        let response = Response::decode(&reply).map_err(|_| {
            Error::rejected(
                ErrorCode::UpstreamProtocolMismatch,
                "Member network status response is invalid",
            )
        })?;
        if response.id().map(|id| id.as_str()) != Some("apiary-network-check") {
            return Err(Error::rejected(
                ErrorCode::UpstreamProtocolMismatch,
                "Member network status response has a different id",
            ));
        }
        let actual = response
            .result_value()
            .and_then(|value| value.get("network_id"))
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| {
                Error::rejected(
                    ErrorCode::UpstreamProtocolMismatch,
                    "Member network status is missing network_id",
                )
            })?;
        if actual != self.network {
            return Err(Error::rejected(
                ErrorCode::Unauthenticated,
                "Member network identity does not match the registry",
            ));
        }
        if let Some(handle) = handle {
            if !pidfd_alive(&handle) {
                return Err(Error::rejected(
                    ErrorCode::ManagementUnavailable,
                    "Member process stopped during network verification",
                ));
            }
            self.cache.peers.lock().expect("member cache lock").insert(
                member.to_path_buf(),
                VerifiedPeer {
                    network: self.network.to_owned(),
                    pid,
                    pidfd: handle,
                },
            );
        }
        Ok(stream)
    }
}

impl Bee for SocketBee<'_> {
    async fn member(&self, request: &[u8]) -> Result<Vec<u8>, Error> {
        let mut stream = self.checked_member().await?;
        send_line(&mut stream, request).await?;
        response_line(&mut stream).await
    }

    async fn admin(&self, request: &[u8], signer: &dyn Signer) -> Result<Vec<u8>, Error> {
        let admin = self.admin.ok_or_else(|| {
            Error::rejected(
                ErrorCode::ManagementUnavailable,
                "Admin socket is not configured",
            )
        })?;
        let mut stream = connect(admin).await?;
        let line = read_line(&mut stream, MAX_INPUT + 1).await?;
        let challenge = Challenge::decode_line(&line)?;
        let frame = signer.sign(&challenge, request)?;
        stream.write_all(&frame).await.map_err(|error| {
            unreadable(format!("bee admin socket write failed: {:?}", error.kind()))
        })?;
        response_line(&mut stream).await
    }

    async fn reachable(&self) -> Reachability {
        let (member, member_error) =
            match tokio::time::timeout(PROBE_TIMEOUT, self.checked_member()).await {
                Ok(Ok(_)) => (ProbeState::Reachable, None),
                Ok(Err(error)) => (ProbeState::Unreachable, Some(error.message().to_owned())),
                Err(_) => (
                    ProbeState::Unknown,
                    Some("Member network verification timed out".to_owned()),
                ),
            };
        let admin = match self.admin {
            Some(path) => probe(path).await,
            None => ProbeState::Unreachable,
        };
        Reachability {
            member,
            admin,
            member_error,
        }
    }
}

/// 连接 bee 的 socket；权限与路径错误保留可读原因。
async fn connect(path: &Path) -> Result<UnixStream, Error> {
    UnixStream::connect(path)
        .await
        .map_err(|error| match error.kind() {
            std::io::ErrorKind::PermissionDenied => Error::rejected(
                ErrorCode::PermissionDenied,
                format!(
                    "Cannot connect to bee socket {}: permission denied",
                    path.display()
                ),
            ),
            std::io::ErrorKind::NotFound => Error::rejected(
                ErrorCode::ManagementUnavailable,
                format!("Bee socket {} does not exist", path.display()),
            ),
            kind => Error::rejected(
                ErrorCode::ManagementUnavailable,
                format!("Cannot connect to bee socket {}: {kind:?}", path.display()),
            ),
        })
}

/// 写入请求原文与换行。
async fn send_line(stream: &mut UnixStream, request: &[u8]) -> Result<(), Error> {
    stream.write_all(request).await.map_err(|error| {
        Error::rejected(
            ErrorCode::ManagementUnavailable,
            format!("bee socket write failed: {:?}", error.kind()),
        )
    })?;
    stream.write_all(b"\n").await.map_err(|error| {
        Error::rejected(
            ErrorCode::ManagementUnavailable,
            format!("bee socket write failed: {:?}", error.kind()),
        )
    })
}

/// 读一整行响应并去掉末尾 LF。
async fn response_line(stream: &mut UnixStream) -> Result<Vec<u8>, Error> {
    let mut line = read_line(stream, MAX_OUTPUT + 1).await?;
    line.pop();
    Ok(line)
}

/// 读取一行（含末尾 LF），超过 `limit` 字节视为对端异常。
///
/// 桥自己从不流水线发送；读到的这一行就是本次连接的唯一响应。EOF 说明 bee 在应答
/// 前关闭了连接，按上游不可用处理。
async fn read_line(stream: &mut UnixStream, limit: usize) -> Result<Vec<u8>, Error> {
    let mut line = Vec::new();
    let read = BufReader::new(stream)
        .take(limit as u64)
        .read_until(b'\n', &mut line)
        .await
        .map_err(|error| {
            Error::rejected(
                ErrorCode::ManagementUnavailable,
                format!("bee socket read failed: {:?}", error.kind()),
            )
        })?;
    if line.last() == Some(&b'\n') {
        Ok(line)
    } else if read == limit {
        Err(unreadable("bee sent an oversized frame"))
    } else {
        Err(Error::rejected(
            ErrorCode::ManagementUnavailable,
            "bee closed the connection before replying",
        ))
    }
}

/// 探测单个 socket：在期限内能连上就算可达。
async fn probe(path: &Path) -> ProbeState {
    match rpc::with_timeout(PROBE_TIMEOUT, UnixStream::connect(path)).await {
        Ok(Ok(_)) => ProbeState::Reachable,
        Ok(_) => ProbeState::Unreachable,
        Err(_) => ProbeState::Unknown,
    }
}

/// bee 回了无法解析或超限的内容。
fn unreadable(message: impl Into<String>) -> Error {
    Error::rejected(ErrorCode::ResultUnknown, message)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        },
        time::SystemTime,
    };
    use tokio::{
        io::{AsyncBufReadExt, BufReader},
        net::UnixListener,
    };

    #[tokio::test]
    async fn read_line_keeps_lf_in_limit_and_distinguishes_eof() {
        for (input, expected) in [
            (&b"abc\n"[..], Ok(&b"abc\n"[..])),
            (&b"abcd\n"[..], Err("bee sent an oversized frame")),
            (
                &b"abc"[..],
                Err("bee closed the connection before replying"),
            ),
            (&b"abcd"[..], Err("bee sent an oversized frame")),
        ] {
            let (mut reader, mut writer) = UnixStream::pair().unwrap();
            writer.write_all(input).await.unwrap();
            drop(writer);
            match expected {
                Ok(line) => assert_eq!(read_line(&mut reader, 4).await.unwrap(), line),
                Err(message) => assert_eq!(
                    read_line(&mut reader, 4).await.unwrap_err().message(),
                    message
                ),
            }
        }
    }

    #[tokio::test]
    async fn member_network_is_verified_cached_and_mismatches_are_rejected() {
        let directory = std::env::temp_dir().join(format!(
            "bee-peer-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(SystemTime::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir(&directory).unwrap();
        let path = directory.join("member.sock");
        let listener = UnixListener::bind(&path).unwrap();
        let probes = Arc::new(AtomicUsize::new(0));
        let expected = "ab".repeat(32);
        let count = Arc::clone(&probes);
        let network = expected.clone();
        let server = tokio::spawn(async move {
            loop {
                let (stream, _) = listener.accept().await.unwrap();
                let count = Arc::clone(&count);
                let network = network.clone();
                tokio::spawn(async move {
                    let (read, mut write) = stream.into_split();
                    let mut read = BufReader::new(read);
                    let mut line = String::new();
                    if read.read_line(&mut line).await.unwrap() == 0 {
                        return;
                    }
                    let request: serde_json::Value = serde_json::from_str(&line).unwrap();
                    let id = request["id"].as_str().unwrap();
                    if id == "apiary-network-check" {
                        count.fetch_add(1, Ordering::SeqCst);
                    }
                    let response =
                        serde_json::json!({"v":1,"id":id,"result":{"network_id":network}})
                            .to_string();
                    write.write_all(response.as_bytes()).await.unwrap();
                    write.write_all(b"\n").await.unwrap();
                });
            }
        });
        let cache = MemberCache::default();
        let bee = SocketBee::new(Some(&path), None, &expected, &cache);
        let request = br#"{"v":1,"id":"caller","method":"node.status","params":{}}"#;
        bee.member(request).await.unwrap();
        bee.member(request).await.unwrap();
        if pidfd(std::process::id() as i32).is_some() {
            assert_eq!(
                probes.load(Ordering::SeqCst),
                1,
                "live peer is checked once"
            );
        }
        let wrong = "cd".repeat(32);
        let wrong_bee = SocketBee::new(Some(&path), None, &wrong, &cache);
        assert!(
            wrong_bee
                .member(request)
                .await
                .unwrap_err()
                .message()
                .contains("does not match")
        );
        let state = wrong_bee.reachable().await;
        assert_eq!(state.member, ProbeState::Unreachable);
        assert!(state.member_error.unwrap().contains("does not match"));
        server.abort();
        std::fs::remove_file(path).unwrap();
        std::fs::remove_dir(directory).unwrap();
    }
}
