//! v2 管理认证：挑战消息、签名输入与签名请求帧正文。
//!
//! 签名输入为 `"bee-admin-request-v2\0" || network[6] || nonce[32] || SHA-256(raw Request)`。
//! 私钥不经过 socket；服务端先验证原文签名，再解码同一段字节。

use crate::{Error, ErrorCode};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use sha2::{Digest, Sha256};

/// v2 签名域分隔前缀。
pub const DOMAIN: &[u8] = b"bee-admin-request-v2\0";
/// 签名输入的固定长度：21 字节域 + 6 字节 network + 32 字节 nonce + 32 字节摘要。
pub const INPUT_LEN: usize = DOMAIN.len() + 6 + 32 + 32;

/// 服务端挑战的网络标识与 nonce。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Challenge {
    /// 网络标识，6 字节。
    pub network: [u8; 6],
    /// 本次连接的 CSPRNG nonce，32 字节。
    pub nonce: [u8; 32],
}

impl Challenge {
    /// 构造挑战。
    pub fn new(network: [u8; 6], nonce: [u8; 32]) -> Self {
        Self { network, nonce }
    }

    /// 计算签名输入。
    pub fn signing_input(&self, request: &[u8]) -> [u8; INPUT_LEN] {
        admin_input(&self.network, &self.nonce, request)
    }
}

/// 签名输入：域前缀、network、nonce 与 `SHA-256(request)` 逐字节拼接。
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

/// 组合签名请求正文：`signature[64] || raw Request bytes`。
pub fn signed_payload(signature: &[u8; 64], request: &[u8]) -> Vec<u8> {
    let mut payload = Vec::with_capacity(64 + request.len());
    payload.extend_from_slice(signature);
    payload.extend_from_slice(request);
    payload
}

/// 拆分签名请求正文。
pub fn parse_signed_payload(payload: &[u8]) -> Result<(&[u8; 64], &[u8]), Error> {
    if payload.len() < 64 {
        return Err(Error::invalid("Signed request is truncated"));
    }
    let signature: &[u8; 64] = payload[..64].try_into().expect("64 bytes");
    Ok((signature, &payload[64..]))
}

/// 用本地私钥签署签名输入。
pub fn sign_request(signing: &SigningKey, challenge: &Challenge, request: &[u8]) -> [u8; 64] {
    signing.sign(&challenge.signing_input(request)).to_bytes()
}

/// 校验原始请求字节的签名。失败统一报 `UNAUTHENTICATED`。
pub fn verify_request(
    public: &[u8; 32],
    challenge: &Challenge,
    request: &[u8],
    signature: &[u8; 64],
) -> Result<(), Error> {
    let denied = || Error::rejected(ErrorCode::Unauthenticated, "Admin authentication failed");
    let key = VerifyingKey::from_bytes(public).map_err(|_| denied())?;
    let signature = Signature::from_bytes(signature);
    key.verify_strict(&challenge.signing_input(request), &signature)
        .map_err(|_| denied())
}

/// Challenge 的固定长度字段校验。
pub fn validate_challenge(challenge: &Challenge) -> Result<(), Error> {
    if challenge.network == [0; 6] && challenge.nonce == [0; 32] {
        return Err(Error::invalid("Invalid challenge"));
    }
    Ok(())
}
