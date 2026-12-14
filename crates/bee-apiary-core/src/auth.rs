//! admin socket 的挑战与签名帧。
//!
//! 服务端发一行挑战 `{"v":1,"network":"…","nonce":"…"}`，网络 6 字节、nonce 32 字节
//! 十六进制。客户端对
//! `"bee-admin-request-v1\0" || network[6] || nonce[32] || SHA-256(request_bytes)[32]`
//! 签名（摘要不含末尾换行），再发
//! `hex(signature[64]) + " " + 原始 JSON + "\n"`。
//!
//! 本模块不含随机数生成：nonce 只由服务端给出，客户端不自己造。

use crate::{
    error::{Error, ErrorCode},
    rpc::{Hex, MAX_INPUT},
};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// 签名域分隔前缀。
pub const DOMAIN: &[u8] = b"bee-admin-request-v1\0";
/// 签名帧里签名的十六进制长度。
pub const SIGNATURE_HEX: usize = 128;
/// 帧前缀：128 个十六进制字符加一个空格。
pub const FRAME_PREFIX: usize = SIGNATURE_HEX + 1;

/// 签名输入的固定长度：21 字节域 + 6 字节 network + 32 字节 nonce + 32 字节摘要。
pub const INPUT_LEN: usize = DOMAIN.len() + 6 + 32 + 32;

/// 服务端挑战。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Challenge {
    /// 挑战版本。
    pub v: u8,
    /// 网络标识，6 字节小写十六进制。
    pub network: Hex<6>,
    /// 本次连接的 CSPRNG nonce，32 字节小写十六进制。
    pub nonce: Hex<32>,
}

/// 挑战版本。
pub const CHALLENGE_VERSION: u8 = 1;

impl Challenge {
    /// 构造版本 1 挑战。
    pub fn new(network: [u8; 6], nonce: [u8; 32]) -> Self {
        Self {
            v: CHALLENGE_VERSION,
            network: Hex::new(network),
            nonce: Hex::new(nonce),
        }
    }

    /// 序列化成一整行（含末尾 LF），作为服务端发出的挑战。
    pub fn encode_line(&self) -> Result<Vec<u8>, Error> {
        let mut bytes = serde_json::to_vec(self)?;
        if bytes.len() > MAX_INPUT {
            return Err(Error::rejected(
                ErrorCode::ResourceExhausted,
                "The challenge exceeds the output limit",
            ));
        }
        bytes.push(b'\n');
        Ok(bytes)
    }

    /// 严格解析挑战帧：必须是一行完整 JSON 加 LF，不接受 CR、前后多余内容或未知字段。
    pub fn decode_line(line: &[u8]) -> Result<Self, Error> {
        let body = line
            .strip_suffix(b"\n")
            .ok_or_else(|| Error::invalid("Challenge frame must end with LF"))?;
        if body.contains(&b'\r') || body.contains(&b'\n') || body.len() > MAX_INPUT {
            return Err(Error::invalid("Malformed challenge frame"));
        }
        let challenge: Self =
            serde_json::from_slice(body).map_err(|_| Error::invalid("Malformed challenge"))?;
        if challenge.v != CHALLENGE_VERSION {
            return Err(Error::invalid("Unsupported challenge version"));
        }
        Ok(challenge)
    }

    /// 计算签名输入。
    pub fn signing_input(&self, request: &[u8]) -> [u8; INPUT_LEN] {
        admin_input(self.network.bytes(), self.nonce.bytes(), request)
    }
}

/// 签名输入：域前缀、network、nonce 与 `SHA-256(request)`，逐字节按协议拼接。
pub fn admin_input(network: &[u8; 6], nonce: &[u8; 32], request: &[u8]) -> [u8; INPUT_LEN] {
    let mut input = [0u8; INPUT_LEN];
    let mut cursor = 0;
    for part in [
        DOMAIN,
        network.as_slice(),
        nonce.as_slice(),
        Sha256::digest(request).as_slice(),
    ] {
        let end = cursor + part.len();
        input[cursor..end].copy_from_slice(part);
        cursor = end;
    }
    input
}

/// 已解析的签名帧：签名与原始请求字节。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Frame<'a> {
    signature: [u8; 64],
    request: &'a [u8],
}

impl<'a> Frame<'a> {
    /// 解析 `hex(signature) + " " + JSON + "\n"`。
    ///
    /// 只接受恰好 128 个小写十六进制字符、一个空格、再一段不含 CR/LF 的请求原文与一个 LF。
    pub fn parse(line: &'a [u8]) -> Result<Self, Error> {
        let body = line
            .strip_suffix(b"\n")
            .ok_or_else(|| Error::invalid("Admin frame must end with LF"))?;
        if body.len() <= FRAME_PREFIX || body[FRAME_PREFIX - 1..FRAME_PREFIX] != *b" " {
            return Err(Error::invalid(
                "Admin frame must be signature, space, request",
            ));
        }
        let signature = Hex::<64>::from_hex(
            std::str::from_utf8(&body[..SIGNATURE_HEX])
                .map_err(|_| Error::invalid("Signature must be lowercase hexadecimal"))?,
        )
        .ok_or_else(|| Error::invalid("Signature must be 64 bytes of lowercase hexadecimal"))?;
        let request = &body[FRAME_PREFIX..];
        if request.len() > MAX_INPUT {
            return Err(Error::rejected(
                ErrorCode::RequestTooLarge,
                "The request exceeds the admin frame limit",
            ));
        }
        if request.contains(&b'\r') || request.contains(&b'\n') {
            return Err(Error::invalid("Request must not contain CR or LF"));
        }
        Ok(Self {
            signature: *signature.bytes(),
            request,
        })
    }

    /// 原始请求字节（不含签名、空格与 LF）。
    pub fn request(&self) -> &'a [u8] {
        self.request
    }

    /// 签名原始字节。
    pub fn signature(&self) -> &[u8; 64] {
        &self.signature
    }

    /// 校验签名。失败统一报 `UNAUTHENTICATED`，不区分原因。
    ///
    /// 用 `verify_strict` 与服务端 `bee_core::identity` 的判定一致：拒绝弱公钥与
    /// 非规范签名，避免两端对同一帧给出不同结论。
    pub fn verify(&self, challenge: &Challenge, public: &[u8; 32]) -> Result<(), Error> {
        let denied = || Error::rejected(ErrorCode::Unauthenticated, "Admin authentication failed");
        let key = VerifyingKey::from_bytes(public).map_err(|_| denied())?;
        let signature = Signature::from_bytes(&self.signature);
        key.verify_strict(&challenge.signing_input(self.request), &signature)
            .map_err(|_| denied())
    }
}

/// 解析并校验一整帧，返回其中的原始请求字节。
///
/// 这是读连接时的推荐入口：先拿到挑战，再一次性完成帧解析与签名校验。任何失败都
/// 归为 `UNAUTHENTICATED`/`INVALID_ARGUMENT`，不泄露是哪一步不通过。
pub fn authenticate<'a>(
    line: &'a [u8],
    challenge: &Challenge,
    public: &[u8; 32],
) -> Result<&'a [u8], Error> {
    let frame = Frame::parse(line)?;
    frame.verify(challenge, public)?;
    Ok(frame.request())
}

/// 用本地私钥签一帧（`hex(signature) + " " + request + "\n"`）。
///
/// 私钥只留在调用方；这里不生成 nonce。返回的字节可直接写进 admin socket。
pub fn sign_frame(
    signing: &SigningKey,
    challenge: &Challenge,
    request: &[u8],
) -> Result<Vec<u8>, Error> {
    if request.len() > MAX_INPUT {
        return Err(Error::rejected(
            ErrorCode::RequestTooLarge,
            "The request exceeds the admin frame limit",
        ));
    }
    if request.contains(&b'\r') || request.contains(&b'\n') {
        return Err(Error::invalid("Request must not contain CR or LF"));
    }
    let signature = signing.sign(&challenge.signing_input(request));
    let mut frame = Vec::with_capacity(FRAME_PREFIX + request.len() + 1);
    let signature_hex = Hex::<64>::new(signature.to_bytes()).to_hex();
    frame.extend_from_slice(signature_hex.as_bytes());
    frame.push(b' ');
    frame.extend_from_slice(request);
    frame.push(b'\n');
    Ok(frame)
}
