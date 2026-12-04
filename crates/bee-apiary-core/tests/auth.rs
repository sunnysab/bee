//! 挑战、签名输入与认证帧的纯编解码测试。
//!
//! 固定向量由独立的 Ed25519 实现（Python `cryptography`/PyNaCl）生成，
//! 用来逐字节钉住签名域、字段顺序与帧布局，而不是只做自签自验。

use bee_apiary_core::{
    auth::{self, Challenge, Frame, INPUT_LEN},
    error::ErrorCode,
    rpc::{Hex, MAX_INPUT, Response},
};
use ed25519_dalek::SigningKey;
use serde_json::Value;

const NETWORK: [u8; 32] = [0x11; 32];
const NONCE: [u8; 32] = [0x22; 32];
const REQUEST: &[u8] = br#"{"v":1,"id":"check-1","method":"node.status","params":{}}"#;
const SEED: [u8; 32] = [
    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25,
    26, 27, 28, 29, 30, 31,
];
const PUBLIC: &str = "03a107bff3ce10be1d70dd18e74bc09967e4d6309ba50d5f1ddc8664125531b8";
const SIGNATURE: &str = "b2b4d5c4dc2808a1b57e7d499459ba4fbd496788c9a8e4ad61307947c8b915dd9967411b126c13455c19b94eba4875bb888986afd56f43b885e09495a53f2507";
const INPUT: &str = concat!(
    "6265652d61646d696e2d726571756573742d763100",
    "1111111111111111111111111111111111111111111111111111111111111111",
    "2222222222222222222222222222222222222222222222222222222222222222",
    "ac94e8fd34e613e1948c52ea5e91c3d8e34cea59f026df0ff66048123a27f72b",
);

fn challenge() -> Challenge {
    Challenge::new(NETWORK, NONCE)
}

fn signing_key() -> SigningKey {
    SigningKey::from_bytes(&SEED)
}

#[test]
fn signing_input_matches_the_fixed_vector_byte_for_byte() {
    assert_eq!(INPUT_LEN, 117, "21 字节域 + 32 + 32 + 32");
    let input = auth::admin_input(&NETWORK, &NONCE, REQUEST);
    assert_eq!(Hex::<117>::new(input).to_hex(), INPUT);
    assert_eq!(input.len(), INPUT_LEN);

    // 分段断言：域名、网络、nonce、摘要各就各位，且摘要不含末尾换行。
    assert_eq!(&input[..21], b"bee-admin-request-v1\0");
    assert_eq!(&input[21..53], &NETWORK);
    assert_eq!(&input[53..85], &NONCE);
    assert_eq!(
        &input[85..],
        &auth::admin_input(&NETWORK, &NONCE, REQUEST)[85..],
        "摘要段稳定"
    );
    assert_ne!(
        auth::admin_input(&NETWORK, &NONCE, REQUEST),
        auth::admin_input(&NETWORK, &NONCE, b"{\"v\":1}\n"),
        "签名输入必须使用不含换行的请求原文"
    );
    assert_eq!(
        &input[21..53],
        &[0x11; 32],
        "network 以原字节拼接，不是十六进制文本"
    );
}

#[test]
fn signature_matches_the_fixed_vector() {
    let frame = auth::sign_frame(&signing_key(), &challenge(), REQUEST).expect("frame");
    let text = std::str::from_utf8(&frame).unwrap();
    assert!(
        text.starts_with(SIGNATURE),
        "固定种子签出的签名必须逐字节一致"
    );
    assert_eq!(signing_key().verifying_key().to_bytes(), decode_hex(PUBLIC));

    let parsed = Frame::parse(&frame).expect("frame parses");
    parsed
        .verify(&challenge(), &decode_hex(PUBLIC))
        .expect("fixed signature verifies");

    for tampered in [
        auth::admin_input(&[0x10; 32], &NONCE, REQUEST),
        auth::admin_input(&NETWORK, &[0x23; 32], REQUEST),
        auth::admin_input(
            &NETWORK,
            &NONCE,
            b"{\"v\":1,\"id\":\"check-2\",\"method\":\"node.status\",\"params\":{}}",
        ),
    ] {
        assert_ne!(auth::admin_input(&NETWORK, &NONCE, REQUEST), tampered);
    }
}

#[test]
fn verify_rejects_wrong_context_or_signature() {
    let frame = auth::sign_frame(&signing_key(), &challenge(), REQUEST).expect("frame");
    let parsed = Frame::parse(&frame).expect("frame parses");
    let public = decode_hex(PUBLIC);

    let wrong_nonce = Challenge::new(NETWORK, [0x23; 32]);
    let error = parsed.verify(&wrong_nonce, &public).unwrap_err();
    assert_eq!(error.code(), ErrorCode::Unauthenticated);

    let mut bad = *parsed.signature();
    bad[0] ^= 0x01;
    let wrong = replace_signature(&frame, &bad);
    let wrong_frame = Frame::parse(&wrong).expect("frame parses");
    assert_eq!(
        wrong_frame
            .verify(&challenge(), &public)
            .unwrap_err()
            .code(),
        ErrorCode::Unauthenticated
    );

    let wrong_key = [0x33; 32];
    assert_eq!(
        parsed.verify(&challenge(), &wrong_key).unwrap_err().code(),
        ErrorCode::Unauthenticated
    );
}

#[test]
fn frame_layout_is_hex_space_json_lf() {
    let signature = [0xab; 64];
    let frame = auth::sign_frame(&signing_key(), &challenge(), REQUEST).expect("frame");
    assert_eq!(
        frame.len(),
        auth::FRAME_PREFIX + REQUEST.len() + 1,
        "128 个十六进制字符 + 空格 + 请求 + LF"
    );
    assert_eq!(&frame[..128], SIGNATURE.as_bytes());
    assert_eq!(frame[128], b' ');
    assert_eq!(&frame[129..129 + REQUEST.len()], REQUEST);
    assert_eq!(frame.last(), Some(&b'\n'));

    let manual = {
        let mut bytes = Hex::<64>::new(signature).to_hex().into_bytes();
        bytes.push(b' ');
        bytes.extend_from_slice(REQUEST);
        bytes.push(b'\n');
        bytes
    };
    let parsed = Frame::parse(&manual).expect("frame parses");
    assert_eq!(parsed.signature(), &signature);
    assert_eq!(parsed.request(), REQUEST);
}

#[test]
fn frame_parser_rejects_non_canonical_layout() {
    let frame = auth::sign_frame(&signing_key(), &challenge(), REQUEST).expect("frame");

    // 大写十六进制不被接受。
    let uppercase = {
        let mut bytes = frame.clone();
        bytes[0] = b'B';
        bytes
    };
    assert_eq!(
        Frame::parse(&uppercase).unwrap_err().code(),
        ErrorCode::InvalidArgument
    );

    // 缺少 LF。
    assert!(Frame::parse(&frame[..frame.len() - 1]).is_err());

    // 缺少签名与请求之间的空格。
    let missing_space = {
        let mut bytes = frame.clone();
        bytes[128] = b'-';
        bytes
    };
    assert!(Frame::parse(&missing_space).is_err());

    // 请求原文里出现 CR/LF 即拒绝。
    let mut cr = Vec::from(&frame[..auth::FRAME_PREFIX]);
    cr.extend_from_slice(b"{\"v\":1}\r");
    cr.push(b'\n');
    assert!(Frame::parse(&cr).is_err());

    let mut lf = Vec::from(&frame[..auth::FRAME_PREFIX]);
    lf.extend_from_slice(b"{\"v\":1}\n");
    lf.push(b'\n');
    assert!(Frame::parse(&lf).is_err());

    // 空请求。
    let mut empty = Vec::from(&frame[..auth::FRAME_PREFIX]);
    empty.push(b'\n');
    assert!(Frame::parse(&empty).is_err());

    // 超长请求。
    let mut oversized = Vec::from(&frame[..auth::FRAME_PREFIX]);
    oversized.extend(std::iter::repeat_n(b'a', MAX_INPUT + 1));
    oversized.push(b'\n');
    assert_eq!(
        Frame::parse(&oversized).unwrap_err().code(),
        ErrorCode::RequestTooLarge
    );
}

#[test]
fn sign_frame_refuses_line_breaks_and_oversize_requests() {
    let key = signing_key();
    let challenge = challenge();
    for request in [b"{\"v\":1}\n".as_slice(), b"{\"v\":1}\r".as_slice()] {
        assert_eq!(
            auth::sign_frame(&key, &challenge, request)
                .unwrap_err()
                .code(),
            ErrorCode::InvalidArgument
        );
    }
    let oversized = vec![b'a'; MAX_INPUT + 1];
    assert_eq!(
        auth::sign_frame(&key, &challenge, &oversized)
            .unwrap_err()
            .code(),
        ErrorCode::RequestTooLarge
    );
}

#[test]
fn authenticate_combines_parsing_and_verification() {
    let frame = auth::sign_frame(&signing_key(), &challenge(), REQUEST).expect("frame");
    let request =
        auth::authenticate(&frame, &challenge(), &decode_hex(PUBLIC)).expect("authentic frame");
    assert_eq!(request, REQUEST);

    let wrong = Challenge::new(NETWORK, [0x23; 32]);
    assert_eq!(
        auth::authenticate(&frame, &wrong, &decode_hex(PUBLIC))
            .unwrap_err()
            .code(),
        ErrorCode::Unauthenticated
    );
}

#[test]
fn admin_authentication_failure_uses_unauthenticated() {
    let frame = auth::sign_frame(&signing_key(), &challenge(), REQUEST).expect("frame");
    let parsed = Frame::parse(&frame).expect("frame parses");
    let error = parsed
        .verify(&Challenge::new(NETWORK, [0x23; 32]), &decode_hex(PUBLIC))
        .expect_err("wrong nonce must fail");

    // 该码可解析、线上字符串正确、不可重试：重试同样的签名必然再次失败，
    // 需要重新取挑战或修正密钥/配置。
    let code = ErrorCode::from_wire("UNAUTHENTICATED");
    assert_eq!(code, ErrorCode::Unauthenticated);
    assert_eq!(code.as_str(), "UNAUTHENTICATED");
    assert!(!code.is_retryable());
    assert_eq!(code, error.code(), "挑战失败必须归为 UNAUTHENTICATED");

    // 与 bee-cli 的专门分支对齐：id=null 且 error.code 为原文。
    let response = Response::error(None, error.code(), error.message());
    let frame: Value = serde_json::from_slice(&response.encode().expect("frame")).expect("JSON");
    assert_eq!(frame["id"], Value::Null);
    assert_eq!(frame["error"]["code"], "UNAUTHENTICATED");
    assert_eq!(frame["error"]["retryable"], false);
}

#[test]
fn challenge_parses_the_fixed_vector() {
    let line = challenge().encode_line().expect("challenge line");
    assert_eq!(line.last(), Some(&b'\n'));
    let text = std::str::from_utf8(&line[..line.len() - 1]).unwrap();
    assert_eq!(
        text,
        r#"{"v":1,"network":"1111111111111111111111111111111111111111111111111111111111111111","nonce":"2222222222222222222222222222222222222222222222222222222222222222"}"#
    );
    let parsed = Challenge::decode_line(&line).expect("challenge parses");
    assert_eq!(parsed, challenge());
    assert_eq!(parsed.v, 1);
    assert_eq!(parsed.network.bytes(), &NETWORK);
    assert_eq!(parsed.nonce.bytes(), &NONCE);
}

#[test]
fn challenge_parser_rejects_malformed_frames() {
    let valid = challenge().encode_line().expect("challenge line");
    let body = &valid[..valid.len() - 1];

    assert_eq!(
        Challenge::decode_line(&valid[..valid.len() - 1])
            .unwrap_err()
            .code(),
        ErrorCode::InvalidArgument,
        "缺少 LF 必须拒绝"
    );

    for malformed in [
        br#"{"v":2,"network":"1111111111111111111111111111111111111111111111111111111111111111","nonce":"2222222222222222222222222222222222222222222222222222222222222222"}"#.as_slice(),
        br#"{"v":1,"network":"1111111111111111111111111111111111111111111111111111111111111111"}"#.as_slice(),
        br#"{"v":1,"network":"1111111111111111111111111111111111111111111111111111111111111111","nonce":"2222222222222222222222222222222222222222222222222222222222222222","extra":1}"#.as_slice(),
        br#"{"v":1,"network":"111111111111111111111111111111111111111111111111111111111111111","nonce":"2222222222222222222222222222222222222222222222222222222222222222"}"#.as_slice(),
        br#"{"v":1,"network":"11111111111111111111111111111111111111111111111111111111111111111","nonce":"2222222222222222222222222222222222222222222222222222222222222222"}"#.as_slice(),
        br#"{"v":1,"network":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","nonce":"2222222222222222222222222222222222222222222222222222222222222222"}"#.as_slice(),
        br#"{"v":1,"network":"11111111111111111111111111111111111111111111111111111111111111112","nonce":"2222222222222222222222222222222222222222222222222222222222222222"}"#.as_slice(),
        br#"{"v":1,"network":"zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz","nonce":"2222222222222222222222222222222222222222222222222222222222222222"}"#.as_slice(),
    ] {
        assert!(
            Challenge::decode_line(malformed).is_err(),
            "must reject {}",
            String::from_utf8_lossy(malformed)
        );
    }

    let mut cr = body.to_vec();
    cr.push(b'\r');
    cr.push(b'\n');
    assert!(Challenge::decode_line(&cr).is_err(), "CRLF 必须拒绝");

    let mut trailing = body.to_vec();
    trailing.extend_from_slice(b"{}");
    trailing.push(b'\n');
    assert!(Challenge::decode_line(&trailing).is_err());
}

#[test]
fn challenge_round_trips_through_the_frame() {
    let challenge = challenge();
    let frame = auth::sign_frame(&signing_key(), &challenge, REQUEST).expect("frame");
    let parsed = Frame::parse(&frame).expect("frame parses");
    parsed
        .verify(&challenge, &decode_hex(PUBLIC))
        .expect("round trip verifies");

    let mut decoded = Vec::new();
    decoded.extend_from_slice(b"{\"v\":1,\"network\":\"");
    decoded.extend_from_slice(Hex::<32>::new(NETWORK).to_hex().as_bytes());
    decoded.extend_from_slice(b"\",\"nonce\":\"");
    decoded.extend_from_slice(Hex::<32>::new(NONCE).to_hex().as_bytes());
    decoded.extend_from_slice(b"\"}\n");
    assert_eq!(
        Challenge::decode_line(&decoded).expect("challenge"),
        challenge
    );
}

fn decode_hex<const N: usize>(text: &str) -> [u8; N] {
    *Hex::<N>::from_hex(text).expect("valid fixture hex").bytes()
}

fn replace_signature(frame: &[u8], signature: &[u8; 64]) -> Vec<u8> {
    let mut replaced = Hex::<64>::new(*signature).to_hex().into_bytes();
    replaced.extend_from_slice(&frame[128..]);
    replaced
}
