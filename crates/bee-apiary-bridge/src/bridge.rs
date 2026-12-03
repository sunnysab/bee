//! 连接循环、空闲退出与请求分派。
//!
//! 协议与 bee 一致：逐行 JSON-RPC v1，方法名原样沿用。桥只做三件事：分级、本地方法、
//! 转发。转发出去的请求仍是客户端那一帧的规范化编码，因此 bee 端的错误码可以原样
//! 传回；响应帧的 `id` 一定回到客户端自己的 `id`，包括 bee 在认证失败时回的 `null`。
//!
//! 客户端断开或连续 30 秒没有新请求，桥就正常退出：systemd 的 socket 单元会为下一次
//! 连接拉起新实例。

use crate::{
    bee::Bee,
    key::KeyState,
    policy::{self, Route},
    systemd::{self, Lifecycle},
};
use bee_apiary_core::{
    Error, ErrorCode,
    rpc::{self, Id, MAX_INPUT, Request, Response},
};
use serde_json::json;
use std::{
    io,
    path::PathBuf,
    time::Duration,
};
use tokio::io::{
    AsyncBufRead, AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader,
};

/// 桥的运行时配置。
pub struct BridgeConfig {
    /// 桥自己的监听路径；只用于健康报告，socket 由 systemd 单元创建并传递。
    pub socket: PathBuf,
    /// bee 成员 socket。
    pub member_socket: PathBuf,
    /// bee admin socket。
    pub admin_socket: PathBuf,
    /// admin 签名密钥文件。
    pub admin_key: PathBuf,
    /// 无请求多久后退出。
    pub idle: Duration,
}

impl Default for BridgeConfig {
    fn default() -> Self {
        Self {
            socket: PathBuf::from("/run/apiary/apiary.sock"),
            member_socket: PathBuf::from("/run/bee/member.sock"),
            admin_socket: PathBuf::from("/run/bee/admin.sock"),
            admin_key: PathBuf::from("/var/lib/bee/apiary/admin.key"),
            idle: Duration::from_secs(30),
        }
    }
}

/// 一个已接受连接的桥。
pub struct Bridge<B, L> {
    bee: B,
    lifecycle: L,
    key: KeyState,
    config: BridgeConfig,
}

impl<B: Bee, L: Lifecycle> Bridge<B, L> {
    /// 组合传输、systemd 后端、密钥状态与配置。
    pub fn new(bee: B, lifecycle: L, key: KeyState, config: BridgeConfig) -> Self {
        Self {
            bee,
            lifecycle,
            key,
            config,
        }
    }

    /// 服务一个已接受的连接，直到客户端断开或空闲超时。
    pub async fn serve<S>(&self, stream: S) -> io::Result<()>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let (read, mut write) = tokio::io::split(stream);
        let mut reader = BufReader::new(read);
        loop {
            let incoming = match tokio::time::timeout(
                self.config.idle,
                read_frame(&mut reader, MAX_INPUT),
            )
            .await
            {
                Ok(result) => result?,
                // 空闲超时：正常退出，让 systemd 回收本实例。
                Err(_) => return Ok(()),
            };
            let (response, close) = match incoming {
                Incoming::Closed => return Ok(()),
                Incoming::TooLarge => (
                    Response::error(
                        None,
                        ErrorCode::RequestTooLarge,
                        "The request exceeds the input limit",
                    ),
                    true,
                ),
                Incoming::Frame(body) => (self.handle(&body).await, false),
            };
            write.write_all(&response.encode_bounded()).await?;
            write.write_all(b"\n").await?;
            write.flush().await?;
            if close {
                return Ok(());
            }
        }
    }

    /// 处理一帧请求原文（不含 LF），返回响应。
    pub async fn handle(&self, body: &[u8]) -> Response {
        let request = match rpc::decode_request(body) {
            Ok(request) => request,
            Err(rejected) => return Response::from(rejected),
        };
        match policy::route(request.method()) {
            Route::Local => self.local(&request).await,
            Route::Member => self.forward_member(&request).await,
            Route::AdminRead | Route::AdminWrite => self.forward_admin(&request).await,
            Route::Unsupported => Response::error(
                Some(request.id().clone()),
                ErrorCode::Unsupported,
                "The apiary bridge does not expose this method",
            ),
        }
    }

    /// 桥自己的方法。
    async fn local(&self, request: &Request) -> Response {
        let id = request.id().clone();
        match request.method() {
            policy::HEALTH => Response::result(id, self.health().await),
            policy::NODE_START => match self.lifecycle.start().await {
                Ok(job) => Response::result(id, json!({ "unit": systemd::UNIT, "job": job })),
                Err(error) => failure(id, &error),
            },
            policy::NODE_LIFECYCLE => match self.lifecycle.lifecycle().await {
                Ok(state) => Response::result(id, state.to_json()),
                Err(error) => failure(id, &error),
            },
            _ => Response::error(
                Some(id),
                ErrorCode::Unsupported,
                "The apiary bridge does not expose this method",
            ),
        }
    }

    /// 健康快照：桥自身、两个 bee socket 的可达性与密钥就绪情况。
    async fn health(&self) -> serde_json::Value {
        let reachable = self.bee.reachable().await;
        json!({
            "bridge": {
                "version": env!("CARGO_PKG_VERSION"),
                "pid": std::process::id(),
                "socket": self.config.socket.display().to_string(),
                "idle_seconds": self.config.idle.as_secs(),
            },
            "bee": {
                "member_socket": self.config.member_socket.display().to_string(),
                "member_reachable": reachable.member,
                "admin_socket": self.config.admin_socket.display().to_string(),
                "admin_reachable": reachable.admin,
            },
            "signer_ready": self.key.ready(),
            "signer_path": self.config.admin_key.display().to_string(),
            "signer_state": self.key.state(),
        })
    }

    /// 成员 socket 直通；先本地拒绝成员 socket 不接受的参数。
    async fn forward_member(&self, request: &Request) -> Response {
        let id = request.id().clone();
        if let Some(message) = policy::member_param_error(request.method(), request.params()) {
            return Response::error(Some(id), ErrorCode::InvalidArgument, message);
        }
        let encoded = match request.encode() {
            Ok(bytes) => bytes,
            Err(error) => return failure(id, &error),
        };
        let outcome = rpc::within_deadline(request.method(), self.bee.member(&encoded)).await;
        relay(outcome, id)
    }

    /// admin socket 签名转发；密钥未就绪时直接返回 `SIGNER_UNAVAILABLE`。
    async fn forward_admin(&self, request: &Request) -> Response {
        let id = request.id().clone();
        let key = match self.key.require() {
            Ok(key) => key,
            Err(error) => return failure(id, &error),
        };
        let encoded = match request.encode() {
            Ok(bytes) => bytes,
            Err(error) => return failure(id, &error),
        };
        let outcome = rpc::within_deadline(request.method(), self.bee.admin(&encoded, key)).await;
        relay(outcome, id)
    }
}

/// 一次读取的结果。
enum Incoming {
    /// 完整一行请求原文（已去掉 LF）。
    Frame(Vec<u8>),
    /// 一行超过输入上限。
    TooLarge,
    /// 客户端在行结束前断开。
    Closed,
}

/// 读取一行请求；`limit` 是不含 LF 的字节上限。
async fn read_frame<R: AsyncBufRead + Unpin>(reader: &mut R, limit: usize) -> io::Result<Incoming> {
    let mut line = Vec::new();
    let read = (&mut *reader)
        .take((limit + 1) as u64)
        .read_until(b'\n', &mut line)
        .await?;
    if read == 0 {
        return Ok(Incoming::Closed);
    }
    if line.last() != Some(&b'\n') {
        // 没有换行:要么客户端没写完就断开,要么这一行超过上限。
        return Ok(if line.len() > limit {
            Incoming::TooLarge
        } else {
            Incoming::Closed
        });
    }
    line.pop();
    Ok(if line.len() > limit {
        Incoming::TooLarge
    } else {
        Incoming::Frame(line)
    })
}

/// 把转发结果变成响应。
fn relay(outcome: Result<Result<Vec<u8>, Error>, Error>, id: Id) -> Response {
    match outcome {
        Ok(Ok(reply)) => match Response::decode(&reply) {
            Ok(response) if response.id() == Some(&id) => response,
            Ok(response) => match response.error_body() {
                // bee 认证失败时回 `id: null`;把错误体挂回客户端自己的 id 上。
                Some(error) => Response::error(
                    Some(id),
                    error.code.clone(),
                    error.message.clone(),
                ),
                None => Response::error(
                    Some(id),
                    ErrorCode::Internal,
                    "bee replied with a different request id",
                ),
            },
            Err(_) => Response::error(
                Some(id),
                ErrorCode::ResultUnknown,
                "bee replied with an unreadable frame",
            ),
        },
        Ok(Err(error)) | Err(error) => failure(id, &error),
    }
}

/// 把内部失败变成错误响应。
fn failure(id: Id, error: &Error) -> Response {
    Response::error(Some(id), error.code(), error.message().to_owned())
}
