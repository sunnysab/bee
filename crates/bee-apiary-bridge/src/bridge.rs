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
    rpc::{self, Hex, Id, MAX_INPUT, Request, Response},
};
use serde_json::json;
use std::{io, path::PathBuf, time::Duration};
use tokio::io::{
    AsyncBufRead, AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader,
};

/// 治理 op 签名输入的上界：`OP_SIGN_DOMAIN`（20 字节）加 `MAX_OP`（800）。
///
/// 与 `bee-core` 的 `management::MAX_OP` 同源；桥不依赖 `bee-core`，所以常数在这里
/// 重复一份，但只在本地做形状门控，真正的结构校验仍由 bee 完成。
const SIGNING_INPUT_LIMIT: usize = 20 + 800;

/// 诊断上游协议不匹配时回显的应答前缀字节数。
///
/// 足以覆盖 `{"v":1,...}` 与旧构建的 `{"event":"command_error",...}` 两种开头，
/// 又不会把一条长响应整段塞进错误消息。
const FRAME_PREFIX: usize = 24;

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
            let incoming =
                match tokio::time::timeout(self.config.idle, read_frame(&mut reader, MAX_INPUT))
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
            policy::SIGN_OP => match self.sign_op(request.params()) {
                Ok(value) => Response::result(id, value),
                Err(error) => failure(id, &error),
            },
            _ => Response::error(
                Some(id),
                ErrorCode::Unsupported,
                "The apiary bridge does not expose this method",
            ),
        }
    }

    /// 用 admin 私钥签治理 op 的签名输入。
    ///
    /// `signing_input_base64` 由 bee 的 `management.prepare_op` 产出，内容是
    /// `OP_SIGN_DOMAIN ‖ Op::body()`，域已由服务端拼好。桥只做两件事：校验输入形状，
    /// 用与 admin 帧同一把密钥做裸 Ed25519 签名。它不组装 op、不碰 `prepare_token`，
    /// 也不返回任何私钥材料。
    ///
    /// 输入上界取 `OP_SIGN_DOMAIN`（20 字节）+ `MAX_OP`（800）——`bee-core` 对 op 的
    /// 冻结上限；更长的输入必然不是合法签名输入，本地拒绝，避免桥成为任意字节的签名器。
    fn sign_op(&self, params: &serde_json::Value) -> Result<serde_json::Value, Error> {
        let field = params
            .get("signing_input_base64")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| Error::invalid("`signing_input_base64` is required"))?;
        let input = base64_decode(field)
            .ok_or_else(|| Error::invalid("`signing_input_base64` is not valid base64"))?;
        if input.is_empty() || input.len() > SIGNING_INPUT_LIMIT {
            return Err(Error::invalid(
                "`signing_input_base64` is not a governance op signing input",
            ));
        }
        let key = self.key.require()?;
        let signature = key.sign_bytes(&input);
        Ok(json!({
            "signature": Hex::<64>::new(signature).to_hex(),
            "public": Hex::<32>::new(key.public()).to_hex(),
        }))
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
                Some(error) => Response::error(Some(id), error.code.clone(), error.message.clone()),
                None => Response::error(
                    Some(id),
                    ErrorCode::Internal,
                    "bee replied with a different request id",
                ),
            },
            // 解码失败只说明一件事：这一行不是本版本的管理协议帧。桥不猜原因——`ResultUnknown`
            // 会让界面把「版本不匹配」读成「结果未知」，于是用户重试而不是去看二进制版本。
            Err(_) => Response::error(
                Some(id),
                ErrorCode::UpstreamProtocolMismatch,
                format!(
                    "bee replied with a frame that is not management RPC v1: {} bytes, prefix {}",
                    reply.len(),
                    frame_prefix(&reply)
                ),
            ),
        },
        Ok(Err(error)) | Err(error) => failure(id, &error),
    }
}

/// 应答帧前 [`FRAME_PREFIX`] 字节的十六进制，供运维对照上游实际发出的内容。
///
/// 只取前缀：应答可能很大，而首字节已经足够区分 `{"event":"command_error"...}`
/// 与合法响应；不在这里做任何解码或转义，避免对不可信字节做额外处理。
fn frame_prefix(reply: &[u8]) -> String {
    let take = reply.len().min(FRAME_PREFIX);
    let mut text = String::with_capacity(take * 2 + 3);
    for byte in &reply[..take] {
        text.push(char::from_digit(u32::from(byte >> 4), 16).unwrap_or('0'));
        text.push(char::from_digit(u32::from(byte & 0x0f), 16).unwrap_or('0'));
    }
    if reply.len() > take {
        text.push_str("...");
    }
    text
}

/// 把内部失败变成错误响应。
fn failure(id: Id, error: &Error) -> Response {
    Response::error(Some(id), error.code(), error.message().to_owned())
}

/// 标准 alphabet 的 base64 解码，含 `=` 填充。
///
/// 桥只需要解 `management.prepare_op` 产出的标准 base64；这里手写实现是为了不引入
/// 新依赖，也不接受 URL-safe alphabet 或缺失填充的变体——只接受一种写法，与
/// `management_rpc::signing_input_base64` 的输出一一对应。
fn base64_decode(text: &str) -> Option<Vec<u8>> {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let bytes = text.as_bytes();
    if !bytes.len().is_multiple_of(4) || bytes.is_empty() {
        return None;
    }
    let mut out = Vec::with_capacity(bytes.len() / 4 * 3);
    for (index, group) in bytes.as_chunks::<4>().0.iter().enumerate() {
        let last = index == bytes.len() / 4 - 1;
        let mut values = [0u8; 4];
        let mut padding = 0usize;
        for (slot, byte) in values.iter_mut().zip(group) {
            match byte {
                b'=' if padding == 0 || padding == 1 => {
                    // `=` 只允许出现在最后一组的末尾，且最多两个。
                    if !last {
                        return None;
                    }
                    padding += 1;
                    *slot = 0;
                }
                b'=' => return None,
                byte if padding > 0 => {
                    let _ = byte;
                    // 填充之后不能再有数据字符。
                    return None;
                }
                byte => {
                    *slot = ALPHABET.iter().position(|candidate| candidate == byte)? as u8;
                }
            }
        }
        let triple = (u32::from(values[0]) << 18)
            | (u32::from(values[1]) << 12)
            | (u32::from(values[2]) << 6)
            | u32::from(values[3]);
        out.push((triple >> 16) as u8);
        if padding < 2 {
            out.push((triple >> 8) as u8);
        }
        if padding < 1 {
            out.push(triple as u8);
        }
        // 填充后的低位必须为零，拒绝非规范编码。
        if padding == 2 && triple & 0xffff != 0 {
            return None;
        }
        if padding == 1 && triple & 0xff != 0 {
            return None;
        }
    }
    Some(out)
}
