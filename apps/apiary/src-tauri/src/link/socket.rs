//! 到 bee 成员/admin socket 的传输。
//!
//! 每条转发都是一次新的连接：成员 socket 一次请求一次响应；admin socket 先收挑战、
//! 再写签名帧、再读响应。Apiary 以登录用户身份直接连接，成员与 admin socket 已允许
//! 本机用户访问；成员请求仍核对运行进程的网络身份。
//!
//! 传输层抽成 [`Bee`] trait，测试用假实现代替真实 socket；[`SocketBee`] 是生产实现。

use super::key::Signer;
use bee_control_client::{exchange_admin_stream, exchange_member_stream};
#[cfg(test)]
use bee_control_json::request_from_json;
use bee_control_protocol::{
    Error, ErrorCode,
    codec::{DecodedOutcome, decode_response, encode_request},
    method_meta,
    proto::{self, request::Operation, response::Outcome},
};
use std::{
    collections::HashMap,
    os::fd::{AsRawFd, FromRawFd, OwnedFd},
    path::{Path, PathBuf},
    sync::Mutex,
    time::Duration,
};
use tokio::{
    net::UnixStream,
    time::{Instant, timeout},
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
    /// 在成员 socket 上发送一帧协议请求，返回响应正文。
    fn member(
        &self,
        request: &[u8],
        deadline: Instant,
    ) -> impl Future<Output = Result<Vec<u8>, Error>> + Send;

    /// 在 admin socket 上完成挑战签名并返回响应正文。
    fn admin(
        &self,
        request: &[u8],
        signer: &dyn Signer,
        deadline: Instant,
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

fn network_bytes(text: &str) -> Option<[u8; 6]> {
    bee_core::encoding::decode::<6>(text)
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

    async fn checked_member(&self, deadline: Instant) -> Result<UnixStream, Error> {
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
        let request = proto::Request {
            id: "apiary-network-check".into(),
            idempotency_key: None,
            operation: Some(Operation::NodeStatus(proto::NodeStatusRequest::default())),
        };
        let payload = encode_request(&request)?;
        let reply = exchange_member_stream(&mut probe, &payload, deadline).await?;
        let meta = method_meta("node.status").expect("node.status metadata");
        let response = decode_response(&reply, Some(meta)).map_err(|_| {
            Error::rejected(
                ErrorCode::UpstreamProtocolMismatch,
                "Member network status response is invalid",
            )
        })?;
        if response.id.as_deref() != Some("apiary-network-check") {
            return Err(Error::rejected(
                ErrorCode::UpstreamProtocolMismatch,
                "Member network status response has a different id",
            ));
        }
        let actual = match &response.outcome {
            DecodedOutcome::Result(outcome) => match outcome.as_ref() {
                Outcome::NodeStatus(status) => status.network_id.as_deref(),
                _ => None,
            },
            _ => None,
        }
        .ok_or_else(|| {
            Error::rejected(
                ErrorCode::UpstreamProtocolMismatch,
                "Member network status is missing network_id",
            )
        })?;
        if Some(actual)
            != network_bytes(self.network)
                .as_ref()
                .map(|bytes| bytes.as_slice())
        {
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
    async fn member(&self, request: &[u8], deadline: Instant) -> Result<Vec<u8>, Error> {
        let mut stream = self.checked_member(deadline).await?;
        exchange_member_stream(&mut stream, request, deadline).await
    }

    async fn admin(
        &self,
        request: &[u8],
        signer: &dyn Signer,
        deadline: Instant,
    ) -> Result<Vec<u8>, Error> {
        let admin = self.admin.ok_or_else(|| {
            Error::rejected(
                ErrorCode::ManagementUnavailable,
                "Admin socket is not configured",
            )
        })?;
        let mut stream = connect(admin).await?;
        let expected = network_bytes(self.network);
        exchange_admin_stream(&mut stream, request, signer, expected, deadline, deadline).await
    }

    async fn reachable(&self) -> Reachability {
        let deadline = Instant::now() + PROBE_TIMEOUT;
        let (member, member_error) =
            match timeout(PROBE_TIMEOUT, self.checked_member(deadline)).await {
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

/// 探测单个 socket：在期限内能连上就算可达。
async fn probe(path: &Path) -> ProbeState {
    match timeout(PROBE_TIMEOUT, UnixStream::connect(path)).await {
        Ok(Ok(_)) => ProbeState::Reachable,
        Ok(_) => ProbeState::Unreachable,
        Err(_) => ProbeState::Unknown,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bee_control_json::response_from_value;
    use bee_control_protocol::{frame, method_meta};
    use std::{
        sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        },
        time::SystemTime,
    };
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::UnixListener,
    };

    async fn read_client_frame(stream: &mut UnixStream) -> (u8, Vec<u8>) {
        let mut header = [0u8; 6];
        stream.read_exact(&mut header).await.unwrap();
        let length = u32::from_be_bytes(header[..4].try_into().unwrap()) as usize;
        assert_eq!(header[4], 2);
        let mut payload = vec![0u8; length - 2];
        stream.read_exact(&mut payload).await.unwrap();
        (header[5], payload)
    }

    #[tokio::test]
    async fn member_network_is_verified_cached_and_mismatches_are_rejected() {
        let directory = std::env::temp_dir().join(format!(
            "bee-peer-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir(&directory).unwrap();
        let path = directory.join("member.sock");
        let listener = UnixListener::bind(&path).unwrap();
        let probes = Arc::new(AtomicUsize::new(0));
        let expected = "ab".repeat(6);
        let count = Arc::clone(&probes);
        let network = expected.clone();
        let server = tokio::spawn(async move {
            loop {
                let (mut stream, _) = listener.accept().await.unwrap();
                let count = Arc::clone(&count);
                let network = network.clone();
                tokio::spawn(async move {
                    let (kind, payload) = read_client_frame(&mut stream).await;
                    assert_eq!(kind, frame::KIND_REQUEST);
                    let request = bee_control_protocol::decode_request(&payload).unwrap();
                    if request.id == "apiary-network-check" {
                        count.fetch_add(1, Ordering::SeqCst);
                    }
                    let meta = method_meta("node.status").unwrap();
                    let response = response_from_value(
                        Some(meta),
                        &serde_json::json!({
                            "id": request.id,
                            "result": {
                                "node_id": "00".repeat(32),
                                "network_id": network,
                                "management_ready": true,
                                "address_forwarding_ready": false,
                                "resources": {
                                    "handshakes": 0, "sessions": 0, "hop_epochs": 0,
                                    "paths": 0, "labels": 0, "pending": 0,
                                    "reassembly_groups": 0, "reassembly_reserved_bytes": 0,
                                    "retained_packet_bytes": 0, "path_metrics": 0
                                }
                            }
                        }),
                    )
                    .unwrap();
                    let response = bee_control_protocol::encode_response_frame(&response).unwrap();
                    stream.write_all(&response).await.unwrap();
                });
            }
        });
        let cache = MemberCache::default();
        let bee = SocketBee::new(Some(&path), None, &expected, &cache);
        let request =
            request_from_json("caller", "node.status", &serde_json::json!({}), None).unwrap();
        let payload = encode_request(&request).unwrap();
        let deadline = Instant::now() + Duration::from_secs(1);
        bee.member(&payload, deadline).await.unwrap();
        bee.member(&payload, deadline).await.unwrap();
        if pidfd(std::process::id() as i32).is_some() {
            assert_eq!(
                probes.load(Ordering::SeqCst),
                1,
                "live peer is checked once"
            );
        }
        let wrong = "cd".repeat(6);
        let wrong_bee = SocketBee::new(Some(&path), None, &wrong, &cache);
        assert!(
            wrong_bee
                .member(&payload, deadline)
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
