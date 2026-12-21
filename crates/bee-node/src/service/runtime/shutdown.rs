//! 停机完成后持久化审计与请求结果，再答复控制连接。
use super::super::{local_protocol, mgmt_api};
use super::{PendingStop, StopReply, wall};
use crate::management_rpc::{NodeStopState, NodeStopped};
use crate::member_control::LocalStopped;
use bee_apiary_core::rpc::Response;
use bee_core::{Error, Result, RpcFailure};
use serde_json::json;

pub(super) async fn reply(stop_reply: StopReply, result: &Result<()>) -> Result<()> {
    if let Some(pending) = stop_reply {
        let (reply, value) = match pending {
            PendingStop::Legacy(reply) => {
                let value = match result {
                    Ok(()) => json!({"event": "stopped"}),
                    Err(error) => {
                        json!({"event": "command_error", "reason": error.to_string()})
                    }
                };
                (reply, value)
            }
            PendingStop::Local { reply, id } => {
                let id_value = json!(id.as_str());
                let value = match result {
                    Ok(()) => local_protocol::success(&id, LocalStopped {}).unwrap_or_else(|_| {
                        local_protocol::failure(id_value, &Error::Rpc(RpcFailure::Internal))
                    }),
                    Err(error) => local_protocol::failure(id_value, error),
                };
                (reply, value)
            }
            PendingStop::Management(stop) => {
                let super::ManagementStop {
                    reply,
                    id,
                    journal,
                    key,
                } = *stop;
                let value = match (journal, result) {
                    (Some((mut journal, mut trail)), Ok(())) => {
                        let stopped = serde_json::to_value(NodeStopped {
                            state: NodeStopState::Stopped,
                        })
                        .map_err(|_| Error::Invalid("MANAGEMENT_STOP_RESPONSE"))?;
                        let outcome =
                            serde_json::to_value(Response::unaddressed_result(stopped.clone()))
                                .map_err(|_| Error::Invalid("MANAGEMENT_STOP_RESPONSE"))?;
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
                            Ok((true, Ok(()))) => mgmt_api::result(id, stopped),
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
                    (Some((_, mut trail)), Err(_)) => {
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
                    (None, _) => {
                        eprintln!("MANAGEMENT_AUDIT_STOP_UNCONFIRMED");
                        mgmt_api::error(id, "RESULT_UNKNOWN", "Daemon shutdown outcome is unknown")
                    }
                };
                (reply, value)
            }
        };
        let _ = reply.send(value);
    }
    Ok(())
}
