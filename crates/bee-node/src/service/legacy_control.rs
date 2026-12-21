//! 旧式 `{"op":...}` 本地控制响应的编码边界。
//!
//! 领域层只返回类型化记录；这里负责旧控制协议的字段形状，随后由运行时写出。

use crate::bench::{BenchRunStart, BenchRunView};
use crate::management_rpc::{BenchMeasurementStatus, BenchRunState, GuestBundle, hex};
use bee_core::{Error, Result, RpcFailure};
use serde_json::{Value, json};

pub(super) fn bench_started(started: BenchRunStart) -> Value {
    json!({
        "event": "bench_started",
        "run_id": format!("{:08x}", u32::from_be_bytes(started.run_id)),
        "peer": hex(&started.peer),
    })
}

pub(super) fn bench_status(view: BenchRunView) -> Result<Value> {
    let run_id = format!("{:08x}", u32::from_be_bytes(view.status.run_id));
    let done = view.status.state != BenchRunState::Running;
    let mut channels = Vec::with_capacity(view.status.measurements.len());
    for measurement in view.status.measurements {
        let mut value =
            serde_json::to_value(&measurement).map_err(|_| Error::Rpc(RpcFailure::Internal))?;
        // 旧协议未完成通道的 status 保持 "failed"；类型化响应才区分 "running"。
        if measurement.status == BenchMeasurementStatus::Running {
            value["status"] = json!("failed");
        }
        channels.push(value);
    }
    Ok(json!({
        "event": "bench_status",
        "run_id": run_id,
        "peer": hex(&view.peer),
        "done": done,
        "channels": channels,
    }))
}

/// 旧协议把组内证明包装为带事件名的响应。
pub(super) fn guest_bundle(bundle: GuestBundle) -> Value {
    json!({"event": "guest_bundle", "bundle": bundle})
}

/// 旧协议把成员侧 Guest 状态包装为事件响应。Windows 不提供 Guest 运行时。
#[cfg(target_os = "linux")]
pub(super) fn guest_host_status(
    status: Option<super::guest::member::GuestHostStatus>,
) -> Result<Value> {
    match status {
        Some(status) => {
            let mut value =
                serde_json::to_value(status).map_err(|_| Error::Rpc(RpcFailure::Internal))?;
            if let Some(fields) = value.as_object_mut() {
                fields.insert("event".to_owned(), json!("guest_host_status"));
            }
            Ok(value)
        }
        None => Ok(json!({"event":"guest_host_status","enabled":false,"bindings":[]})),
    }
}
