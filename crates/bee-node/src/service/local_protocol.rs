//! 成员本地控制的类型化分派与响应编码。
//!
//! 版本化信封、字段校验与错误体由 `bee-apiary-core` 和本地控制模块提供；这里只把
//! `local.*` 方法映射到领域操作，并在协议边界编码响应。

use crate::Node;
use crate::local_control as control;
use crate::management_rpc::{Hex, decode};
use crate::member_control::{
    BENCH_START_METHOD, BENCH_STATUS_METHOD, BenchStartParams, BenchStatusParams,
    LocalBenchStarted, LocalBenchStatus, STATISTICS_METHOD, STATUS_METHOD, STOP_METHOD,
};
use bee_apiary_core::{
    ErrorCode,
    rpc::{Id, Response, decode_request},
};
use bee_core::{Error, NodeId, Result, RpcFailure};
use serde::Serialize;
use serde_json::{Value, json};
use std::net::IpAddr;

pub(super) struct LocalRequest {
    pub id: Id,
    pub command: Command,
}

pub(super) enum Command {
    Status,
    Statistics,
    Stop,
    BenchStart(BenchStartParams),
    BenchStatus(Hex<4>),
}

pub(super) fn parse(
    bytes: &[u8],
    authorized: bool,
) -> Option<std::result::Result<LocalRequest, Value>> {
    let envelope: Value = serde_json::from_slice(bytes).ok()?;
    let method = envelope.get("method").and_then(Value::as_str)?;
    if !method.starts_with("local.") {
        return None;
    }
    Some(match decode_request(bytes) {
        Err(rejected) => {
            let (code, message) = match rejected.code() {
                ErrorCode::RequestTooLarge => {
                    ("REQUEST_TOO_LARGE", "The request exceeds the input limit")
                }
                _ => ("INVALID_ARGUMENT", "Invalid request"),
            };
            let id = rejected
                .reply_id()
                .map(|id| json!(id.as_str()))
                .unwrap_or(Value::Null);
            Err(control::error(id, code, message))
        }
        Ok(request) => {
            let id = request.id().clone();
            let id_value = json!(id.as_str());
            if request.idempotency_key().is_some() {
                return Some(Err(control::error(
                    id_value,
                    "INVALID_ARGUMENT",
                    "Unexpected idempotency key",
                )));
            }
            let empty = request
                .params()
                .as_object()
                .is_some_and(|params| params.is_empty());
            let denied =
                |id_value| control::error(id_value, "UNSUPPORTED", "Method or feature unavailable");
            let command = match request.method() {
                STATUS_METHOD => {
                    if !empty {
                        return Some(Err(control::error(
                            id_value,
                            "INVALID_ARGUMENT",
                            "Invalid request",
                        )));
                    }
                    Command::Status
                }
                STATISTICS_METHOD => {
                    if !empty {
                        return Some(Err(control::error(
                            id_value,
                            "INVALID_ARGUMENT",
                            "Invalid request",
                        )));
                    }
                    Command::Statistics
                }
                STOP_METHOD => {
                    if !authorized {
                        return Some(Err(denied(id_value)));
                    }
                    if !empty {
                        return Some(Err(control::error(
                            id_value,
                            "INVALID_ARGUMENT",
                            "Invalid request",
                        )));
                    }
                    Command::Stop
                }
                BENCH_START_METHOD => {
                    if !authorized {
                        return Some(Err(denied(id_value)));
                    }
                    match serde_json::from_value::<BenchStartParams>(request.params().clone()) {
                        Ok(params) => Command::BenchStart(params),
                        Err(_) => {
                            return Some(Err(control::error(
                                id_value,
                                "INVALID_ARGUMENT",
                                "Invalid request",
                            )));
                        }
                    }
                }
                BENCH_STATUS_METHOD => {
                    if !authorized {
                        return Some(Err(denied(id_value)));
                    }
                    match serde_json::from_value::<BenchStatusParams>(request.params().clone()) {
                        Ok(params) => Command::BenchStatus(params.run_id),
                        Err(_) => {
                            return Some(Err(control::error(
                                id_value,
                                "INVALID_ARGUMENT",
                                "Invalid request",
                            )));
                        }
                    }
                }
                _ => return Some(Err(denied(id_value))),
            };
            Ok(LocalRequest { id, command })
        }
    })
}

pub(super) fn bench_peer(
    target: &str,
    resolve: impl FnOnce(IpAddr) -> Result<NodeId>,
) -> Result<NodeId> {
    match target.parse::<IpAddr>() {
        Ok(address) => resolve(address),
        Err(_) => decode::<32>(target),
    }
}

pub(super) fn bench_start(
    node: &mut Node,
    peer: NodeId,
    channel: Option<&str>,
    now: u64,
) -> Result<LocalBenchStarted> {
    let channel = channel.map(crate::bench::channel).transpose()?;
    let started = node.bench_start(peer, channel, now)?;
    Ok(LocalBenchStarted {
        run_id: Hex(started.run_id),
        peer: Hex(started.peer),
    })
}

pub(super) fn bench_status(node: &Node, run_id: Hex<4>) -> Result<LocalBenchStatus> {
    let view = node.bench_status(u32::from_be_bytes(run_id.0))?;
    Ok(LocalBenchStatus {
        peer: Hex(view.peer),
        status: view.status,
    })
}

/// 编码版本化成功响应。
pub(super) fn success(id: &Id, result: impl Serialize) -> Result<Value> {
    let result = serde_json::to_value(result).map_err(|_| Error::Rpc(RpcFailure::Internal))?;
    let response = Response::result(id.clone(), result);
    serde_json::to_value(response).map_err(|_| Error::Rpc(RpcFailure::Internal))
}

/// 将本地控制操作错误编码为与管理 RPC 一致的错误体。
pub(super) fn failure(id: Value, error: &Error) -> Value {
    let (code, reason) = match error {
        Error::Rpc(failure) => (failure.code(), failure.reason()),
        Error::Decode(_) | Error::Identifier(_) | Error::Invalid(_) => {
            ("INVALID_ARGUMENT", "INVALID_ARGUMENT")
        }
        _ => ("INTERNAL", "INTERNAL"),
    };
    control::error_with_reason(id, code, reason, &error.to_string())
}
