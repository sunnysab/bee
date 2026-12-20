//! 信封、限额、标识符与错误码的纯编解码测试。

use bee_apiary_core::{
    error::{Error, ErrorCode},
    rpc::{
        self, Decimal, Hex, Id, IdempotencyKey, MAX_ID_BYTES, MAX_INPUT, MAX_METHOD_BYTES,
        MAX_OUTPUT, Method, Page, Request, Response, ResponseBody,
    },
};
use serde_json::{Value, json};
use std::time::Duration;

fn id(value: &str) -> Id {
    Id::new(value).expect("test id is valid")
}

fn method(value: &str) -> Method {
    Method::new(value).expect("test method is valid")
}

fn request(id_text: &str, method_text: &str) -> Request {
    Request::new(id(id_text), method(method_text), json!({})).expect("test request is valid")
}

fn error_frame(value: &Value) -> &Value {
    value.get("error").expect("frame carries an error body")
}

#[test]
fn decodes_a_minimal_request_envelope() {
    let bytes = br#"{"v":1,"id":"check-1","method":"node.status","params":{}}"#;
    let request = rpc::decode_request(bytes).expect("valid request");
    assert_eq!(request.id().as_str(), "check-1");
    assert_eq!(request.method(), "node.status");
    assert_eq!(request.params(), &json!({}));
    assert_eq!(request.idempotency_key(), None);
}

#[test]
fn rejects_unknown_envelope_fields_and_keeps_the_reply_id() {
    let bytes = br#"{"v":1,"id":"check-1","method":"node.status","params":{},"extra":true}"#;
    let rejected = rpc::decode_request(bytes).expect_err("unknown field must be rejected");
    assert_eq!(rejected.code(), ErrorCode::InvalidArgument);
    assert_eq!(
        rejected.reply_id().map(Id::as_str),
        Some("check-1"),
        "合法 id 的错误回帧必须回显"
    );
}

#[test]
fn rejects_duplicate_envelope_fields() {
    let bytes = br#"{"v":1,"id":"check-1","id":"check-2","method":"node.status","params":{}}"#;
    assert!(rpc::decode_request(bytes).is_err());
}

#[test]
fn rejects_duplicate_keys_inside_params() {
    let bytes =
        br#"{"v":1,"id":"check-1","method":"acl.evaluate","params":{"subject":"a","subject":"b"}}"#;
    let rejected = rpc::decode_request(bytes).expect_err("重复参数键必须拒绝");
    assert_eq!(rejected.code(), ErrorCode::InvalidArgument);
    assert_eq!(rejected.reply_id().map(Id::as_str), Some("check-1"));

    let nested = br#"{"v":1,"id":"a","method":"members.add","params":{"op":{"x":1,"x":2}}}"#;
    assert!(rpc::decode_request(nested).is_err(), "嵌套重复键同样拒绝");

    let arrays = br#"{"v":1,"id":"a","method":"acl.rules","params":{"list":[{"k":1},{"k":2}]}}"#;
    assert!(
        rpc::decode_request(arrays).is_ok(),
        "不同数组元素的同名键不是重复"
    );
}

#[test]
fn rejects_non_object_params_and_wrong_version() {
    for bytes in [
        br#"{"v":1,"id":"a","method":"node.status","params":[]}"#.as_slice(),
        br#"{"v":1,"id":"a","method":"node.status","params":null}"#.as_slice(),
        br#"{"v":2,"id":"a","method":"node.status","params":{}}"#.as_slice(),
        br#"{"v":1,"id":"a","method":"node.status"}"#.as_slice(),
    ] {
        let rejected = rpc::decode_request(bytes).expect_err("malformed envelope must be rejected");
        assert_eq!(rejected.code(), ErrorCode::InvalidArgument);
    }
}

#[test]
fn rejects_over_long_ids_and_replies_with_null_id() {
    let long_id = "a".repeat(MAX_ID_BYTES + 1);
    let bytes = json!({"v":1,"id":long_id,"method":"node.status","params":{}})
        .to_string()
        .into_bytes();
    let rejected = rpc::decode_request(&bytes).expect_err("over-long id must be rejected");
    assert_eq!(rejected.code(), ErrorCode::InvalidArgument);
    assert_eq!(rejected.reply_id(), None, "超长 id 的错误回帧必须用 null");
    let response = Response::from(rejected);
    let frame: Value = serde_json::from_slice(&response.encode().unwrap()).unwrap();
    assert_eq!(frame["id"], Value::Null);
    assert_eq!(error_frame(&frame)["code"], "INVALID_ARGUMENT");
}

#[test]
fn id_length_is_counted_in_utf8_bytes() {
    let okay = "é".repeat(64);
    assert_eq!(okay.len(), MAX_ID_BYTES);
    assert!(Id::new(&okay).is_ok());
    assert!(Id::new("é".repeat(65)).is_err());
    assert!(Id::new("").is_err());
}

#[test]
fn rejects_over_long_methods() {
    let bytes = json!({
        "v": 1,
        "id": "check-1",
        "method": "a".repeat(MAX_METHOD_BYTES + 1),
        "params": {},
    })
    .to_string()
    .into_bytes();
    let rejected = rpc::decode_request(&bytes).expect_err("over-long method must be rejected");
    assert_eq!(rejected.code(), ErrorCode::InvalidArgument);
    assert_eq!(rejected.reply_id().map(Id::as_str), Some("check-1"));
}

#[test]
fn enforces_the_64_kib_input_limit_without_truncation() {
    let base = json!({
        "v": 1,
        "id": "big",
        "method": "node.status",
        "params": {"pad": ""},
    });
    let base_len = serde_json::to_vec(&base).unwrap().len();
    let make = |total: usize| {
        let padded = json!({
            "v": 1,
            "id": "big",
            "method": "node.status",
            "params": {"pad": "x".repeat(total - base_len)},
        });
        let bytes = serde_json::to_vec(&padded).unwrap();
        assert_eq!(bytes.len(), total);
        bytes
    };

    assert!(
        rpc::decode_request(&make(MAX_INPUT)).is_ok(),
        "恰为上限必须接受"
    );

    let rejected =
        rpc::decode_request(&make(MAX_INPUT + 1)).expect_err("超过上限必须拒绝，而不是截断");
    assert_eq!(rejected.code(), ErrorCode::RequestTooLarge);
    assert_eq!(rejected.reply_id(), None);
    let response = Response::from(rejected);
    let frame: Value = serde_json::from_slice(&response.encode().unwrap()).unwrap();
    assert_eq!(frame["id"], Value::Null);
    assert_eq!(error_frame(&frame)["code"], "REQUEST_TOO_LARGE");
}

#[test]
fn enforces_the_256_kib_output_limit_without_truncation() {
    let base = json!({"v":1,"id":"big","result":{"pad":""}});
    let base_len = serde_json::to_vec(&base).unwrap().len();
    let make = |total: usize| {
        let response = Response::result(id("big"), json!({"pad": "x".repeat(total - base_len)}));
        let bytes = response.encode().expect("恰为上限必须接受");
        assert_eq!(bytes.len(), total);
        bytes
    };

    let accepted = make(MAX_OUTPUT);
    let decoded = Response::decode(&accepted).expect("boundary response stays valid JSON");
    assert!(decoded.result_value().is_some());

    let oversized = Response::result(id("big"), json!({"pad": "x".repeat(MAX_OUTPUT)}));
    let rejected = oversized.encode().expect_err("超过上限必须拒绝");
    assert_eq!(rejected.code(), ErrorCode::ResourceExhausted);

    let bounded = oversized.encode_bounded();
    assert!(bounded.len() <= MAX_OUTPUT, "错误帧本身必须在上限内");
    let frame: Value = serde_json::from_slice(&bounded).expect("兜底帧必须是完整 JSON");
    assert_eq!(frame["id"], "big");
    assert_eq!(error_frame(&frame)["code"], "RESOURCE_EXHAUSTED");
    assert!(frame.get("result").is_none(), "绝不交付截断的结果");
}

#[test]
fn deadline_follows_the_method_contract() {
    assert_eq!(rpc::deadline("node.status"), Duration::from_secs(5));
    assert_eq!(
        rpc::deadline("management.wait_commit"),
        Duration::from_secs(35)
    );
    assert_eq!(rpc::DEADLINE, Duration::from_secs(5));
    assert_eq!(rpc::WAIT_DEADLINE, Duration::from_secs(35));

    assert_eq!(
        request("a", "management.wait_commit").deadline(),
        Duration::from_secs(35)
    );
    assert_eq!(
        request("a", "node.status").deadline(),
        Duration::from_secs(5)
    );

    assert_eq!(
        rpc::expired("management.wait_commit").code(),
        ErrorCode::WaitTimeout
    );
    assert_eq!(rpc::expired("node.status").code(), ErrorCode::ResultUnknown);
}

#[test]
fn deadlines_fire_after_exactly_five_and_thirty_five_seconds() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .start_paused(true)
        .build()
        .expect("paused test runtime");
    runtime.block_on(async {
        let start = tokio::time::Instant::now();
        let error = rpc::within_deadline("node.status", std::future::pending::<()>())
            .await
            .expect_err("普通请求必须在 5 秒后到期");
        assert_eq!(start.elapsed(), Duration::from_secs(5));
        assert_eq!(error.code(), ErrorCode::ResultUnknown);

        let start = tokio::time::Instant::now();
        let error = rpc::within_deadline("management.wait_commit", std::future::pending::<()>())
            .await
            .expect_err("等待提交必须在 35 秒后到期");
        assert_eq!(start.elapsed(), Duration::from_secs(35));
        assert_eq!(error.code(), ErrorCode::WaitTimeout);
    });
}

#[test]
fn with_timeout_bounds_a_pending_future() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .expect("test runtime");
    runtime.block_on(async {
        assert_eq!(
            rpc::with_timeout(Duration::from_millis(10), async { 7 })
                .await
                .expect("ready future fits"),
            7
        );
        let error = rpc::with_timeout(Duration::from_millis(10), std::future::pending::<()>())
            .await
            .expect_err("pending future must time out");
        assert_eq!(error.code(), ErrorCode::ResultUnknown);
        assert_eq!(
            rpc::within_deadline("management.wait_commit", async { 1 })
                .await
                .expect("ready future fits the wait deadline"),
            1
        );
    });
}

#[test]
fn idempotency_keys_are_bounded_printable_ascii() {
    assert!(IdempotencyKey::new("a".repeat(15)).is_err());
    assert!(IdempotencyKey::new("a".repeat(16)).is_ok());
    assert!(IdempotencyKey::new("a".repeat(128)).is_ok());
    assert!(IdempotencyKey::new("a".repeat(129)).is_err());

    for (key, valid) in [
        (" ".repeat(16), true),
        ("~".repeat(16), true),
        (format!("{} ", "a".repeat(15)), true),
        (format!("{}\u{1f}", "a".repeat(15)), false),
        (format!("{}\u{7f}", "a".repeat(15)), false),
        (format!("{}\u{e9}", "a".repeat(15)), false),
        (format!("{}\t", "a".repeat(15)), false),
    ] {
        assert_eq!(
            IdempotencyKey::new(&key).is_ok(),
            valid,
            "key {:?} validity",
            key.escape_debug().to_string()
        );
    }
}

#[test]
fn encoded_requests_round_trip_with_an_idempotency_key() {
    let keyed = request("check-1", "members.add")
        .with_idempotency_key(IdempotencyKey::new("0123456789abcdef").unwrap());
    let encoded = keyed.encode().unwrap();
    let text = std::str::from_utf8(&encoded).unwrap();
    assert!(text.contains(r#""idempotency_key":"0123456789abcdef""#));

    let decoded = rpc::decode_request(&encoded).expect("encoded request decodes");
    assert_eq!(decoded, keyed);

    let without_key = request("check-1", "members.add");
    let encoded = without_key.encode().unwrap();
    assert!(
        !std::str::from_utf8(&encoded)
            .unwrap()
            .contains("idempotency_key")
    );
}

#[test]
fn rejects_invalid_idempotency_keys_in_the_envelope() {
    for key in ["short", &"a".repeat(129), "0123456789abcdef\u{7f}"] {
        let bytes = json!({
            "v": 1,
            "id": "check-1",
            "method": "members.add",
            "params": {},
            "idempotency_key": key,
        })
        .to_string()
        .into_bytes();
        let rejected = rpc::decode_request(&bytes).expect_err("invalid key must be rejected");
        assert_eq!(rejected.code(), ErrorCode::InvalidArgument);
        assert_eq!(rejected.reply_id().map(Id::as_str), Some("check-1"));
    }
}

#[test]
fn decodes_pages_with_an_opaque_cursor() {
    let page: Page<Value> = serde_json::from_slice(
        br#"{"items":[{"op":"a"}],"next_cursor":"3Ab+9/=opaque","view":{"observed_at":"12"}}"#,
    )
    .expect("valid page");
    assert_eq!(page.items, vec![json!({"op":"a"})]);
    assert_eq!(page.next_cursor.as_deref(), Some("3Ab+9/=opaque"));
    assert_eq!(page.view, json!({"observed_at":"12"}));

    let empty: Page<Value> =
        serde_json::from_slice(br#"{"items":[],"next_cursor":null,"view":null}"#)
            .expect("terminal page");
    assert_eq!(empty.next_cursor, None);

    assert!(
        serde_json::from_slice::<Page<Value>>(
            br#"{"items":[],"next_cursor":null,"view":null,"extra":1}"#
        )
        .is_err(),
        "分页响应同样拒绝未知字段"
    );
    assert!(
        serde_json::from_slice::<Page<Value>>(br#"{"items":[],"next_cursor":null}"#).is_err(),
        "缺少 view 必须拒绝"
    );
}

#[test]
fn fixed_hex_identifiers_are_lowercase_and_exactly_sized() {
    let bytes = [0xde, 0xad, 0xbe, 0xef];
    let hex = Hex::<4>::new(bytes);
    assert_eq!(hex.to_hex(), "deadbeef");
    assert_eq!(serde_json::to_string(&hex).unwrap(), "\"deadbeef\"");
    assert_eq!(Hex::<4>::from_hex("deadbeef"), Some(hex));
    assert_eq!(Hex::<4>::from_hex("DEADBEEF"), None);
    assert_eq!(Hex::<4>::from_hex("deadbee"), None);
    assert_eq!(Hex::<4>::from_hex("deadbeeff"), None);
    assert_eq!(Hex::<4>::from_hex("dead beef"), None);

    let parsed: Hex<4> = serde_json::from_str("\"deadbeef\"").expect("lowercase hex");
    assert_eq!(parsed.bytes(), &bytes);
    assert!(serde_json::from_str::<Hex<4>>("\"DEADBEEF\"").is_err());
    assert!(serde_json::from_str::<Hex<4>>("\"deadbeef00\"").is_err());
}

#[test]
fn decimal_strings_are_canonical_and_never_json_numbers() {
    for value in [0u64, 1, 42, u64::MAX] {
        let decimal = Decimal::new(value);
        let text = serde_json::to_string(&decimal).unwrap();
        assert_eq!(text, format!("\"{value}\""));
        assert_eq!(serde_json::from_str::<Decimal>(&text).unwrap(), decimal);
        assert_eq!(Decimal::parse(&value.to_string()), Some(decimal));
    }

    for text in [
        "",
        "00",
        "01",
        "+1",
        "-1",
        "1 ",
        " 1",
        "1.0",
        "18446744073709551616",
    ] {
        assert_eq!(Decimal::parse(text), None, "{text:?} 不是规范十进制");
    }
    assert!(
        serde_json::from_str::<Decimal>("1").is_err(),
        "不接受 JSON number"
    );
}

#[test]
fn strict_response_decoding() {
    let ok: Response = serde_json::from_slice(br#"{"v":1,"id":"check-1","result":{"ready":true}}"#)
        .expect("valid success frame");
    assert_eq!(ok.id().map(Id::as_str), Some("check-1"));
    assert_eq!(ok.result_value(), Some(&json!({"ready":true})));

    let failed: Response = serde_json::from_slice(
        br#"{"v":1,"id":null,"error":{"code":"NOT_FOUND","reason":"NOT_FOUND","message":"missing","retryable":false}}"#,
    )
    .expect("valid error frame");
    let body = failed.error_body().expect("error body");
    assert_eq!(body.code, ErrorCode::NotFound);
    assert_eq!(body.reason(), "NOT_FOUND");
    assert!(!body.is_retryable());

    for bytes in [
        br#"{"v":1,"id":"a","result":{},"extra":1}"#.as_slice(),
        br#"{"v":1,"id":"a","result":{},"error":{"code":"INTERNAL","message":"m","retryable":false}}"#.as_slice(),
        br#"{"v":1,"id":"a"}"#.as_slice(),
        br#"{"v":1,"result":{}}"#.as_slice(),
        br#"{"v":2,"id":"a","result":{}}"#.as_slice(),
        br#"{"v":1,"id":null,"result":{}}"#.as_slice(),
        br#"{"v":1,"id":"a","error":{"code":"INTERNAL","message":"m"}}"#.as_slice(),
        br#"{"v":1,"id":"a","error":{"code":"WAIT_TIMEOUT","message":"m","retryable":true,"details":{},"extra":1}}"#.as_slice(),
    ] {
        assert!(
            Response::decode(bytes).is_err(),
            "malformed response must be rejected: {}",
            String::from_utf8_lossy(bytes)
        );
    }
}

#[test]
fn wait_timeout_preserves_operation_status() {
    let frame = json!({
        "v": 1,
        "id": "wait",
        "error": {
            "code": "WAIT_TIMEOUT",
            "reason": "WAIT_TIMEOUT",
            "message": "Commit not observed before the deadline",
            "retryable": true,
            "details": {
                "op_id": "ab".repeat(32), "state": "queued", "committed": false,
                "commit": null, "materialized": false, "business_materialized": false,
                "head": {"ready": true}
            }
        }
    });
    let response = Response::decode(&serde_json::to_vec(&frame).unwrap()).unwrap();
    let error = response.error_body().unwrap();
    assert_eq!(error.code, ErrorCode::WaitTimeout);
    assert_eq!(error.details.as_ref(), Some(&frame["error"]["details"]));
    assert_eq!(serde_json::to_value(response).unwrap(), frame);

    let mut frame = frame;
    frame["error"]["details"] = json!(null);
    let response = Response::decode(&serde_json::to_vec(&frame).unwrap()).unwrap();
    assert_eq!(serde_json::to_value(response).unwrap(), frame);
}

#[test]
fn error_body_reports_the_retryable_contract() {
    let body = rpc::ErrorBody::new(ErrorCode::WaitTimeout, "later");
    assert!(body.is_retryable());
    let body = rpc::ErrorBody::new(ErrorCode::PermissionDenied, "no");
    assert!(!body.is_retryable());

    for (code, retryable) in [
        ("RESOURCE_EXHAUSTED", false),
        ("RESOURCE_EXHAUSTED", true),
        ("FUTURE_CODE", true),
    ] {
        let reason = format!("{code}_REASON");
        let frame = json!({"code": code, "reason": reason, "message": "m", "retryable": retryable});
        let body: rpc::ErrorBody = serde_json::from_value(frame.clone()).unwrap();
        assert_eq!(body.is_retryable(), retryable, "{code}");
        assert_eq!(body.reason(), reason);
        assert_eq!(serde_json::to_value(body).unwrap(), frame);
    }
}

#[test]
fn retryable_table_is_complete_and_matches_the_server() {
    const EXPECTED: &[(&str, bool)] = &[
        ("INVALID_ARGUMENT", false),
        ("IDEMPOTENCY_CONFLICT", false),
        ("STALE_VERSION", true),
        ("WAIT_TIMEOUT", true),
        ("CURSOR_EXPIRED", true),
        ("RESOURCE_EXHAUSTED", true),
        ("RESTART_REQUIRED", false),
        ("NOT_FOUND", false),
        ("NO_UPSTREAM", false),
        ("CONFLICT", false),
        ("MANAGEMENT_UNAVAILABLE", true),
        ("UNSUPPORTED", false),
        ("PERMISSION_DENIED", false),
        ("SIGNER_UNAVAILABLE", false),
        ("INTERNAL", false),
        ("REQUEST_TOO_LARGE", false),
        ("RESULT_UNKNOWN", false),
        ("REJOIN_PUBLISH_UNCERTAIN", false),
        ("RATE_LIMITED", true),
        ("MISSING_DEPENDENCY", true),
        ("UNAUTHENTICATED", false),
        ("UPSTREAM_PROTOCOL_MISMATCH", false),
    ];
    assert_eq!(
        ErrorCode::KNOWN,
        EXPECTED,
        "错误码表必须与 bee-node 完整一致"
    );

    for (wire, retryable) in EXPECTED {
        let code = ErrorCode::from_wire(wire);
        assert!(code.is_known());
        assert_eq!(code.as_str(), *wire);
        assert_eq!(code.is_retryable(), *retryable, "{wire} retryable");
        assert_eq!(code.known_retryable(), Some(*retryable));
        let encoded = serde_json::to_string(&code).unwrap();
        assert_eq!(encoded, format!("\"{wire}\""));
        assert_eq!(serde_json::from_str::<ErrorCode>(&encoded).unwrap(), code);
    }
}

#[test]
fn unknown_error_codes_keep_the_original_text() {
    let code = ErrorCode::from_wire("FUTURE_CODE");
    assert!(!code.is_known());
    assert_eq!(code.as_str(), "FUTURE_CODE");
    assert!(!code.is_retryable());
    assert_eq!(code.known_retryable(), None);
    assert_eq!(
        serde_json::to_string(&code).unwrap(),
        "\"FUTURE_CODE\"",
        "未知码必须原样回写"
    );
    assert_eq!(
        serde_json::from_str::<ErrorCode>("\"FUTURE_CODE\"").unwrap(),
        code
    );

    let body: rpc::ErrorBody = serde_json::from_str(
        r#"{"code":"FUTURE_CODE","reason":"CUSTOM_REASON","message":"m","retryable":true}"#,
    )
    .unwrap();
    assert_eq!(body.code.as_str(), "FUTURE_CODE");
    assert_eq!(body.reason(), "CUSTOM_REASON");
    assert_eq!(serde_json::to_value(body).unwrap()["code"], "FUTURE_CODE");
}

#[test]
fn errors_map_to_structured_frames() {
    let error = Error::rejected(ErrorCode::Conflict, "state moved");
    assert_eq!(error.code(), ErrorCode::Conflict);
    assert_eq!(error.message(), "state moved");
    let response = Response::error(Some(id("check-1")), error.code(), error.message());
    assert_eq!(
        response.body(),
        &ResponseBody::Error(rpc::ErrorBody::new(ErrorCode::Conflict, "state moved"))
    );
    assert_eq!(response.id().map(Id::as_str), Some("check-1"));
}
