//! CLI 输入输出、历史请求日志与测试夹具使用的 JSON 适配。控制协议不依赖此层。
mod convert;
use bee_control_protocol::{
    DecodedOutcome, DecodedResponse, Error, ErrorCode, Message, MethodMeta,
    codec::{MAX_REQUEST, original_method, valid_id, valid_idempotency_key},
    proto,
    schema::{self, ParsedValue, parse_wire_message, schema},
};
use convert::{parsed_to_value, value_to_wire};
use serde_json::{Value, json};

fn varint(mut value: u64, out: &mut Vec<u8>) {
    while value >= 0x80 {
        out.push((value as u8) | 0x80);
        value >>= 7;
    }
    out.push(value as u8);
}

fn append_string_field(out: &mut Vec<u8>, number: i32, text: &str) {
    varint(((number as u64) << 3) | 2, out);
    varint(text.len() as u64, out);
    out.extend_from_slice(text.as_bytes());
}

fn append_bytes_field(out: &mut Vec<u8>, number: i32, bytes: &[u8]) {
    varint(((number as u64) << 3) | 2, out);
    varint(bytes.len() as u64, out);
    out.extend_from_slice(bytes);
}

/// 从逻辑参数构造协议请求。
pub fn request_from_json(id: &str, method: &str, params: &Value, key: Option<&str>) -> Result<proto::Request, Error> {
    if !valid_id(id) {
        return Err(Error::invalid("Request id must be 1-128 UTF-8 bytes"));
    }
    if let Some(key) = key
        && !valid_idempotency_key(key)
    {
        return Err(Error::invalid("Idempotency key must be 16-128 printable ASCII bytes"));
    }
    let meta = schema::method_meta(method).ok_or_else(|| Error::invalid("Unknown method"))?;
    if method == "requests.get" {
        let params = params
            .as_object()
            .filter(|p| p.len() == 3)
            .ok_or_else(|| Error::invalid("Invalid lookup"))?;
        let original = params
            .get("method")
            .and_then(Value::as_str)
            .filter(|m| *m != method)
            .ok_or_else(|| Error::invalid("Invalid original method"))?;
        let lookup_key = params
            .get("idempotency_key")
            .and_then(Value::as_str)
            .ok_or_else(|| Error::invalid("Invalid lookup key"))?;
        let operation = request_from_json(
            id,
            original,
            params
                .get("params")
                .ok_or_else(|| Error::invalid("Missing original parameters"))?,
            None,
        )?
        .operation
        .ok_or_else(|| Error::invalid("Missing operation"))?;
        let request = proto::Request {
            id: id.to_owned(),
            idempotency_key: key.map(str::to_owned),
            operation: Some(proto::request::Operation::RequestsGet(proto::RequestsGetRequest {
                idempotency_key: Some(lookup_key.to_owned()),
                original: Some(operation.try_into()?),
            })),
        };
        if request.encoded_len() > MAX_REQUEST {
            return Err(Error::rejected(
                ErrorCode::RequestTooLarge,
                "The request exceeds the input limit",
            ));
        }
        return Ok(request);
    }
    let payload = value_to_wire(schema(), meta.request_message, params)?;
    let mut wire = Vec::new();
    append_string_field(&mut wire, 1, id);
    if let Some(key) = key {
        append_string_field(&mut wire, 2, key);
    }
    append_bytes_field(&mut wire, meta.request_field as i32, &payload);
    if wire.len() > MAX_REQUEST {
        return Err(Error::rejected(
            ErrorCode::RequestTooLarge,
            "The request exceeds the input limit",
        ));
    }
    let request = proto::Request::decode(&wire[..]).map_err(|_| Error::Codec("Request encode failed".to_owned()))?;
    Ok(request)
}

/// 解析旧式 JSON 调试信封（仅用于 CLI 调试入口与测试边界），转换为协议请求。
pub fn request_from_envelope_json(value: &Value) -> Result<proto::Request, Error> {
    let object = value
        .as_object()
        .ok_or_else(|| Error::invalid("Request envelope must be an object"))?;
    for key in object.keys() {
        if !matches!(key.as_str(), "v" | "id" | "method" | "params" | "idempotency_key") {
            return Err(Error::invalid("Unknown envelope field"));
        }
    }
    if let Some(version) = object.get("v")
        && version.as_u64() != Some(1)
    {
        return Err(Error::invalid("Unsupported envelope version"));
    }
    let id = object
        .get("id")
        .and_then(Value::as_str)
        .ok_or_else(|| Error::invalid("Missing request id"))?;
    let method = object
        .get("method")
        .and_then(Value::as_str)
        .ok_or_else(|| Error::invalid("Missing method"))?;
    let params = object.get("params").ok_or_else(|| Error::invalid("Missing params"))?;
    if !params.is_object() {
        return Err(Error::invalid("Params must be an object"));
    }
    let key = match object.get("idempotency_key") {
        None => None,
        Some(Value::String(key)) => Some(key.as_str()),
        Some(_) => return Err(Error::invalid("Invalid idempotency key")),
    };
    request_from_json(id, method, params, key)
}

fn build_response_from_wire(wire: &[u8]) -> Result<proto::Response, Error> {
    proto::Response::decode(wire).map_err(|_| Error::Codec("Response encode failed".to_owned()))
}

/// 将内部 JSON 响应信封转换为协议响应；成功分支必须与请求方法匹配。
pub fn response_from_value(method: Option<&MethodMeta>, value: &Value) -> Result<proto::Response, Error> {
    let object = value
        .as_object()
        .ok_or_else(|| Error::invalid("Response must be an object"))?;
    let id = match object.get("id") {
        None | Some(Value::Null) => None,
        Some(Value::String(id)) => {
            if !valid_id(id) {
                return Err(Error::invalid("Invalid response id"));
            }
            Some(id.as_str())
        }
        Some(_) => return Err(Error::invalid("Invalid response id")),
    };
    let mut wire = Vec::new();
    if let Some(id) = id {
        append_string_field(&mut wire, 1, id);
    }
    if let Some(error) = object.get("error") {
        if object.contains_key("result") {
            return Err(Error::invalid("Response has both result and error"));
        }
        let payload = value_to_wire(schema(), "bee.control.RpcError", error)?;
        append_bytes_field(&mut wire, 2, &payload);
        return build_response_from_wire(&wire);
    }
    let Some(result) = object.get("result") else {
        return Err(Error::invalid("Response lacks result or error"));
    };
    let Some(method) = method else {
        return Err(Error::Codec("Result response requires method".to_owned()));
    };
    let Some(id) = id else {
        return Err(Error::invalid("Success response requires id"));
    };
    let _ = id;
    let payload = value_to_wire(schema(), method.result_message, result)?;
    append_bytes_field(&mut wire, method.result_field as i32, &payload);
    build_response_from_wire(&wire)
}

/// 将解码响应转换为供内部/前端使用的 JSON 信封。
pub fn decoded_response_to_value(response: &DecodedResponse) -> Value {
    let mut object = serde_json::Map::new();
    object.insert("v".to_owned(), Value::from(1u64));
    object.insert(
        "id".to_owned(),
        response
            .id
            .as_ref()
            .map(|id| Value::String(id.clone()))
            .unwrap_or(Value::Null),
    );
    match &response.outcome {
        DecodedOutcome::Result(outcome) => {
            object.insert("result".to_owned(), outcome_json(outcome).expect("已校验的响应结果"));
        }
        DecodedOutcome::Error(error) => {
            let mut body = serde_json::Map::new();
            body.insert("code".to_owned(), Value::String(error.code.as_str().to_owned()));
            body.insert("reason".to_owned(), Value::String(error.reason().to_owned()));
            body.insert("message".to_owned(), Value::String(error.message.clone()));
            body.insert("retryable".to_owned(), Value::Bool(error.is_retryable()));
            if let Some(details) = &error.details {
                body.insert(
                    "details".to_owned(),
                    message_json("bee.control.RpcErrorDetails", details).expect("已校验的错误详情"),
                );
            }
            object.insert("error".to_owned(), Value::Object(body));
        }
    }
    Value::Object(object)
}

/// 将 protobuf 操作转换为旧式参数对象。
pub fn params_json(operation: &proto::request::Operation) -> Value {
    if let proto::request::Operation::RequestsGet(lookup) = operation {
        let original = lookup.original.as_ref().expect("已校验的原始操作");
        return json!({"method":original_method(original),"idempotency_key":lookup.idempotency_key,"params":params_json(&original.clone().into())});
    }
    let mut bytes = Vec::with_capacity(operation.encoded_len() + 3);
    append_string_field(&mut bytes, 1, "x");
    operation.encode(&mut bytes);
    let parsed = parse_wire_message(schema(), "bee.control.Request", &bytes).expect("valid operation");
    let value = parsed
        .fields
        .iter()
        .find(|(number, _)| **number != 1 && **number != 2)
        .and_then(|(_, values)| values.first())
        .expect("operation exists");
    let ParsedValue::Message(value) = value else {
        unreachable!("operation is a message")
    };
    parsed_to_value(value).expect("valid operation")
}

/// 仅供前端和命令行在输出时投影消息。
pub fn message_json(name: &str, message: &impl Message) -> Result<Value, Error> {
    parsed_to_value(&parse_wire_message(schema(), name, &message.encode_to_vec())?)
}

/// 仅在调试和展示边界投影对应的消息正文。
pub fn outcome_json(outcome: &proto::response::Outcome) -> Result<Value, Error> {
    let mut bytes = Vec::with_capacity(outcome.encoded_len());
    outcome.encode(&mut bytes);
    let parsed = parse_wire_message(schema(), "bee.control.Response", &bytes)?;
    match parsed.fields.values().next().and_then(|values| values.first()) {
        Some(ParsedValue::Message(body)) => parsed_to_value(body),
        _ => Err(Error::invalid("Missing outcome")),
    }
}

/// 将 protobuf 响应转换为旧式响应信封。
pub fn response_json(response: &proto::Response) -> Value {
    let outcome = response.outcome.as_ref().expect("需要响应分支");
    let key = if matches!(outcome, proto::response::Outcome::Error(_)) {
        "error"
    } else {
        "result"
    };
    json!({"v": 1, "id": response.id, (key): outcome_json(outcome).expect("合法响应")})
}
#[cfg(test)]
mod tests {
    use super::*;
    use bee_control_protocol::{
        decode_request, decode_response, encode_request, encode_response,
        proto::{OperationState, rpc_error_details::Detail},
    };
    #[test]
    fn node_status_request_and_response_round_trip() {
        let request = request_from_json("check-1", "node.status", &json!({}), None).unwrap();
        let bytes = encode_request(&request).unwrap();
        let decoded = decode_request(&bytes).unwrap();
        assert_eq!(decoded.id, "check-1");
        assert_eq!(decoded.method.name, "node.status");
        assert_eq!(params_json(&decoded.operation), json!({}));

        let result = json!({
            "node_id": "00".repeat(32),
            "network_id": "01".repeat(6),
            "management_ready": true,
            "address_forwarding_ready": false,
            "node_ipv4": null,
            "node_ipv6": null,
            "resources": {
                "handshakes": 1, "sessions": 2, "hop_epochs": 3, "paths": 4,
                "labels": 5, "pending": 6, "reassembly_groups": 7,
                "reassembly_reserved_bytes": 8, "retained_packet_bytes": 9,
                "path_metrics": 10,
            },
        });
        let meta = bee_control_protocol::method_meta("node.status").unwrap();
        let response = response_from_value(Some(meta), &json!({"v": 1, "id": "check-1", "result": result})).unwrap();
        let encoded = encode_response(&response);
        let decoded = decode_response(&encoded, Some(meta)).unwrap();
        assert_eq!(decoded.id.as_deref(), Some("check-1"));
        assert!(matches!(
            &decoded.outcome,
            bee_control_protocol::DecodedOutcome::Result(_)
        ));
        let value = decoded_response_to_value(&decoded);
        assert_eq!(value["result"]["node_id"], json!("00".repeat(32)));
        assert_eq!(value["result"]["resources"]["path_metrics"], json!(10));

        // Wrong success branch must be rejected by the client.
        let disconnect = response_from_value(
            bee_control_protocol::method_meta("node.disconnect"),
            &json!({
                "id": "check-1",
                "result": {"peer": "02".repeat(32), "state": "requested"}
            }),
        )
        .unwrap();
        let encoded = encode_response(&disconnect);
        assert!(decode_response(&encoded, Some(meta)).is_err());
    }

    #[test]
    fn error_details_and_retryable_round_trip() {
        let meta = bee_control_protocol::method_meta("management.wait_commit").unwrap();
        let error_value = json!({
            "id": "wait-1",
            "error": {
                "code": "WAIT_TIMEOUT",
                "reason": "WAIT_TIMEOUT",
                "message": "Commit not observed before the deadline",
                "retryable": true,
                "details": null,
            }
        });
        let response = response_from_value(Some(meta), &error_value).unwrap();
        let encoded = encode_response(&response);
        let decoded = decode_response(&encoded, Some(meta)).unwrap();
        let bee_control_protocol::DecodedOutcome::Error(error) = decoded.outcome else {
            panic!("expected error");
        };
        assert_eq!(error.code, ErrorCode::WaitTimeout);
        assert!(error.is_retryable());
        assert!(matches!(error.details.unwrap().detail, Some(Detail::NullValue(_))));

        let error_value = json!({
            "id": "wait-1",
            "error": {
                "code": "WAIT_TIMEOUT",
                "reason": "WAIT_TIMEOUT",
                "message": "Commit not observed before the deadline",
                "retryable": true,
                "details": {
                    "op_id": "ab".repeat(32), "state": "queued", "committed": false,
                    "commit": null, "materialized": false, "business_materialized": false,
                    "head": {
                        "seq": "1", "commit_id": "00".repeat(32), "network": "01".repeat(6),
                        "epoch": "1", "governance_public": "02".repeat(32), "realm": null,
                        "digest": "03".repeat(32), "ready": true, "local_root": true,
                        "node_default": null, "next_author_seq": null
                    }
                }
            }
        });
        let response = response_from_value(Some(meta), &error_value).unwrap();
        let encoded = encode_response(&response);
        let decoded = decode_response(&encoded, Some(meta)).unwrap();
        let bee_control_protocol::DecodedOutcome::Error(error) = decoded.outcome else {
            panic!("expected error");
        };
        let Some(Detail::OperationStatus(status)) = error.details.unwrap().detail else {
            panic!("expected status")
        };
        assert_eq!(status.state, Some(OperationState::Queued as i32));
    }

    #[test]
    fn management_submit_preserves_legacy_null_fields() {
        let params = json!({
            "op": {
                "claims": {
                    "network": "01".repeat(6), "epoch": "1", "author_seq": "1",
                    "issued": "100", "expires": "1000",
                    "capability_proof": "00".repeat(32), "parents": []
                },
                "author_public": "02".repeat(32),
                "action": {
                    "type": "add_member",
                    "group": null,
                    "node": "03".repeat(32),
                    "expires": "1000",
                    "relay": true,
                    "data": true
                },
                "signature": "04".repeat(64)
            },
            "prepare_token": null,
        });
        let request = request_from_json("id-1", "management.submit_op", &params, Some("0123456789abcdef")).unwrap();
        let wire = encode_request(&request).unwrap();
        let decoded = decode_request(&wire).unwrap();
        assert_eq!(params_json(&decoded.operation), params);
        assert_eq!(decoded.idempotency_key.as_deref(), Some("0123456789abcdef"));
    }
}
