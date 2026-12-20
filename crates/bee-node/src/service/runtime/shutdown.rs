//! 停机完成后持久化审计与请求结果，再答复控制连接。
use super::super::mgmt_api;
use super::{StopReply, wall};
use crate::management_rpc::{NodeStopState, NodeStopped};
use bee_core::{Error, Result};
use serde_json::json;

pub(super) async fn reply(stop_reply: StopReply, result: &Result<()>) -> Result<()> {
    if let Some((reply, typed)) = stop_reply {
        let value = match (typed, result) {
            (Some((id, Some((mut journal, mut trail)), key)), Ok(())) => {
                let stopped = serde_json::to_value(NodeStopped {
                    state: NodeStopState::Stopped,
                })
                .map_err(|_| Error::Invalid("MANAGEMENT_STOP_RESPONSE"))?;
                let mut saved = json!({"v":1,"id":null,"result":stopped});
                let outcome = saved.clone();
                let wall = wall().unwrap_or(0);
                let audit_enabled = trail.enabled();
                let persisted = tokio::task::spawn_blocking(move || {
                    // 审计终态先于 journal；审计不可确认时保留 intent，不释放 key。
                    let audited = trail.succeeded(wall);
                    match audited {
                        Ok(()) => (
                            true,
                            journal.run_write(|journal| journal.complete(&key, outcome)),
                        ),
                        Err(error) => (false, Err(error)),
                    }
                })
                .await;
                match persisted {
                    Ok((true, Ok(()))) => {
                        saved["id"] = id;
                        saved
                    }
                    Ok((false, _)) => {
                        // 固定文案，不含任何请求参数；安全停止已执行，审计缺口不伪装成成功。
                        eprintln!("MANAGEMENT_AUDIT_STOP_UNCONFIRMED");
                        mgmt_api::error(
                            id,
                            "RESULT_UNKNOWN",
                            "The request outcome could not be persisted",
                        )
                    }
                    _ => {
                        if audit_enabled {
                            eprintln!("MANAGEMENT_RESULT_UNKNOWN");
                        }
                        mgmt_api::error(
                            id,
                            "RESULT_UNKNOWN",
                            "The request outcome could not be persisted",
                        )
                    }
                }
            }
            (Some((id, Some((_, mut trail)), _)), Err(_)) => {
                let wall = wall().unwrap_or(0);
                let enabled = trail.enabled();
                let observed = if enabled {
                    match tokio::task::spawn_blocking(move || trail.unknown(wall)).await {
                        Ok(result) => result.map(|()| true),
                        Err(_) => Err(Error::Invalid("MANAGEMENT_AUDIT_UNAVAILABLE")),
                    }
                } else {
                    Ok(false)
                };
                mgmt_api::warn_observation(observed);
                mgmt_api::error(id, "RESULT_UNKNOWN", "Daemon shutdown outcome is unknown")
            }
            (Some((id, None, _)), _) => {
                eprintln!("MANAGEMENT_AUDIT_STOP_UNCONFIRMED");
                mgmt_api::error(id, "RESULT_UNKNOWN", "Daemon shutdown outcome is unknown")
            }
            (None, Ok(())) => json!({"event":"stopped"}),
            (None, Err(error)) => json!({"event":"command_error","reason":error.to_string()}),
        };
        let _ = reply.send(value);
    }
    Ok(())
}
