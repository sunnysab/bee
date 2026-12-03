//! 到 bee 成员/admin socket 的传输。
//!
//! 每条转发都是一次新的连接：成员 socket 一次请求一次响应；admin socket 先收挑战、
//! 再写签名帧、再读响应。桥以 `bee` 身份运行，连接后仍然比对对端 UID，防止有人用
//! 同名 socket 顶替。
//!
//! 传输层抽成 [`Bee`] trait，测试用假实现代替真实 socket；[`SocketBee`] 是生产实现。

use crate::key::Signer;
use bee_apiary_core::{
    Error, ErrorCode,
    auth::Challenge,
    rpc::{self, MAX_INPUT, MAX_OUTPUT},
};
use std::{
    path::{Path, PathBuf},
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::UnixStream,
};

/// 健康探测连接单个 socket 的期限。
const PROBE_TIMEOUT: Duration = Duration::from_millis(500);

/// bee 两个 socket 的可达性。
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Reachability {
    /// 成员 socket 可连接且属于当前 UID。
    pub member: bool,
    /// admin socket 可连接且属于当前 UID。
    pub admin: bool,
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

/// 真实的 Unix socket 传输。
pub struct SocketBee {
    member: PathBuf,
    admin: PathBuf,
}

impl SocketBee {
    /// 用两个 socket 路径构造。
    pub fn new(member: PathBuf, admin: PathBuf) -> Self {
        Self { member, admin }
    }
}

impl Bee for SocketBee {
    async fn member(&self, request: &[u8]) -> Result<Vec<u8>, Error> {
        let mut stream = connect(&self.member).await?;
        send_line(&mut stream, request).await?;
        response_line(&mut stream).await
    }

    async fn admin(&self, request: &[u8], signer: &dyn Signer) -> Result<Vec<u8>, Error> {
        let mut stream = connect(&self.admin).await?;
        let line = read_line(&mut stream, MAX_INPUT + 1).await?;
        let challenge = Challenge::decode_line(&line)?;
        let frame = signer.sign(&challenge, request)?;
        stream.write_all(&frame).await.map_err(|error| {
            unreadable(format!("bee admin socket write failed: {:?}", error.kind()))
        })?;
        response_line(&mut stream).await
    }

    async fn reachable(&self) -> Reachability {
        let member = probe(&self.member).await;
        let admin = probe(&self.admin).await;
        Reachability { member, admin }
    }
}

/// 连接 bee 的 socket 并确认对端就是同一 UID 的 bee 进程。
async fn connect(path: &Path) -> Result<UnixStream, Error> {
    let stream = UnixStream::connect(path).await.map_err(|_| {
        Error::rejected(
            ErrorCode::ManagementUnavailable,
            "bee socket is unreachable",
        )
    })?;
    // SAFETY: geteuid 只返回本进程的有效 UID，没有指针参数。
    let same_user = stream
        .peer_cred()
        .is_ok_and(|cred| cred.uid() == unsafe { libc::geteuid() });
    if !same_user {
        return Err(Error::rejected(
            ErrorCode::ManagementUnavailable,
            "bee socket belongs to another user",
        ));
    }
    Ok(stream)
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
    let mut buffer = [0u8; 4096];
    loop {
        let read = stream.read(&mut buffer).await.map_err(|error| {
            Error::rejected(
                ErrorCode::ManagementUnavailable,
                format!("bee socket read failed: {:?}", error.kind()),
            )
        })?;
        if read == 0 {
            return Err(Error::rejected(
                ErrorCode::ManagementUnavailable,
                "bee closed the connection before replying",
            ));
        }
        if let Some(end) = buffer[..read].iter().position(|byte| *byte == b'\n') {
            line.extend_from_slice(&buffer[..=end]);
            if line.len() > limit {
                return Err(unreadable("bee sent an oversized frame"));
            }
            return Ok(line);
        }
        line.extend_from_slice(&buffer[..read]);
        if line.len() >= limit {
            return Err(unreadable("bee sent an oversized frame"));
        }
    }
}

/// 探测单个 socket：能连上且对端 UID 与当前进程一致才算可达。
async fn probe(path: &Path) -> bool {
    match rpc::with_timeout(PROBE_TIMEOUT, UnixStream::connect(path)).await {
        // SAFETY: geteuid 只返回本进程的有效 UID，没有指针参数。
        Ok(Ok(stream)) => stream
            .peer_cred()
            .is_ok_and(|cred| cred.uid() == unsafe { libc::geteuid() }),
        Ok(Err(_)) | Err(_) => false,
    }
}

/// bee 回了无法解析或超限的内容。
fn unreadable(message: impl Into<String>) -> Error {
    Error::rejected(ErrorCode::ResultUnknown, message)
}
