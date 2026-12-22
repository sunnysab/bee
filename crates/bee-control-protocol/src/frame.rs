//! 有界长度帧：`length:u32_be || version:u8 || kind:u8 || payload`。
//!
//! `length` 包含版本与种类，不含四字节长度自身。编码方和读取方共用这里的常量与
//! 校验规则。

use crate::{Error, ErrorCode};

/// 本地控制帧版本。
pub const VERSION: u8 = 2;
/// 服务端挑战帧。
pub const KIND_CHALLENGE: u8 = 1;
/// 成员入口普通请求帧。
pub const KIND_REQUEST: u8 = 2;
/// 管理入口签名请求帧。
pub const KIND_SIGNED_REQUEST: u8 = 3;
/// 响应帧。
pub const KIND_RESPONSE: u8 = 4;
/// 订阅事件帧。
pub const KIND_EVENT: u8 = 5;

/// 普通请求正文上限。
pub const MAX_REQUEST: usize = 64 * 1024;
/// 响应与单个事件正文上限。
pub const MAX_RESPONSE: usize = 256 * 1024;
/// 挑战正文上限。
pub const MAX_CHALLENGE: usize = 128;
/// 签名长度。
pub const SIGNATURE_LEN: usize = 64;
/// 签名请求正文上限：签名字段加原始 Request 字节。
pub const MAX_SIGNED_PAYLOAD: usize = MAX_REQUEST + SIGNATURE_LEN;

/// 长度字段（含版本与种类）的最大值。
pub const MAX_LENGTH: usize = 2 + MAX_RESPONSE;
/// 帧最大字节数（含四字节长度）。
pub const MAX_FRAME: usize = 4 + MAX_LENGTH;

/// 帧头：四字节长度加版本、种类。
pub const HEADER_LEN: usize = 6;

/// 某一种类允许的正文最大长度。
pub const fn payload_limit(kind: u8) -> Option<usize> {
    match kind {
        KIND_CHALLENGE => Some(MAX_CHALLENGE),
        KIND_REQUEST => Some(MAX_REQUEST),
        KIND_SIGNED_REQUEST => Some(MAX_SIGNED_PAYLOAD),
        KIND_RESPONSE | KIND_EVENT => Some(MAX_RESPONSE),
        _ => None,
    }
}

/// 已校验的帧。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Frame {
    /// 帧种类。
    pub kind: u8,
    /// 帧正文。
    pub payload: Vec<u8>,
}

/// 编码一帧并校验种类与正文上限。
pub fn encode(kind: u8, payload: &[u8]) -> Result<Vec<u8>, Error> {
    let limit = payload_limit(kind).ok_or_else(|| Error::invalid("Unknown frame kind"))?;
    if payload.len() > limit {
        return Err(Error::rejected(
            ErrorCode::RequestTooLarge,
            "The frame exceeds the limit",
        ));
    }
    let length = 2usize
        .checked_add(payload.len())
        .ok_or_else(|| Error::invalid("Frame length overflow"))?;
    let length = u32::try_from(length).map_err(|_| Error::invalid("Frame length overflow"))?;
    let mut frame = Vec::with_capacity(HEADER_LEN + payload.len());
    frame.extend_from_slice(&length.to_be_bytes());
    frame.push(VERSION);
    frame.push(kind);
    frame.extend_from_slice(payload);
    Ok(frame)
}

/// 校验长度字段是否为可接受的帧长度（尚未读取版本与种类时）。
pub fn valid_length_field(length: u32) -> bool {
    let length = length as usize;
    (2..=MAX_LENGTH).contains(&length)
}

/// 校验长度、版本、种类，并返回判定后的正文长度。
pub fn validate_header(length: u32, version: u8, kind: u8) -> Result<usize, Error> {
    if !valid_length_field(length) {
        return Err(Error::invalid("Invalid frame length"));
    }
    if version != VERSION {
        return Err(Error::invalid("Unsupported frame version"));
    }
    let limit = payload_limit(kind).ok_or_else(|| Error::invalid("Unknown frame kind"))?;
    let payload = (length as usize) - 2;
    if payload > limit {
        return Err(Error::rejected(
            ErrorCode::RequestTooLarge,
            "The frame exceeds the kind limit",
        ));
    }
    Ok(payload)
}

/// 解析内存中的一整帧，限制精确到字节末尾。
pub fn decode(frame: &[u8]) -> Result<Frame, Error> {
    if frame.len() < HEADER_LEN {
        return Err(Error::invalid("Truncated frame"));
    }
    let length = u32::from_be_bytes(frame[..4].try_into().expect("four bytes"));
    let version = frame[4];
    let kind = frame[5];
    let payload_len = validate_header(length, version, kind)?;
    if frame.len() != HEADER_LEN + payload_len {
        return Err(Error::invalid("Frame length mismatch"));
    }
    Ok(Frame {
        kind,
        payload: frame[HEADER_LEN..].to_vec(),
    })
}
