//! 停机完成后持久化审计与请求结果，再答复控制连接。
use super::super::{local_protocol, mgmt_api};
use super::wall;
use tokio::sync::oneshot;

use crate::management_rpc::{NodeStopState, NodeStopped};
use crate::member_control::LocalStopped;
use bee_control_protocol::proto::response::Outcome;
use bee_core::{Error, Result};

pub(super) enum PendingStop {
    Local {
        reply: oneshot::Sender<bee_control_protocol::proto::Response>,
        id: String,
    },
    Management(Box<mgmt_api::Stop>),
}
pub(super) type StopReply = Option<PendingStop>;

pub(super) async fn reply(stop_reply: StopReply, result: &Result<()>) -> Result<()> {
    if let Some(pending) = stop_reply {
        let (reply, value) = match pending {
            PendingStop::Local { reply, id } => {
                let value = match result {
                    Ok(()) => {
                        local_protocol::success(&id, Outcome::LocalStop(crate::control_types::wire(LocalStopped {})?))?
                    }
                    Err(error) => local_protocol::failure(id, error),
                };
                (reply, value)
            }
            PendingStop::Management(stop) => {
                let (reply, id, journal, key) = *stop;
                let value = match (journal, result) {
                    (Some((mut journal, mut trail)), Ok(())) => {
                        let stopped = crate::control_types::wire(NodeStopped {
                            state: NodeStopState::Stopped,
                        })?;
                        let response = super::super::control::result(id.clone(), Outcome::NodeStop(stopped));
                        let outcome = super::super::request_journal::Stored::from_response(&response);
                        let wall = wall().unwrap_or(0);
                        let audit_enabled = trail.enabled();
                        let persisted = tokio::task::spawn_blocking(move || {
                            // 审计终态先于 journal；审计不可确认时保留 intent，不释放 key。
                            let audited = trail.succeeded(wall);
                            match audited {
                                Ok(()) => (true, journal.run_write(|journal| journal.complete(&key, outcome))),
                                Err(error) => (false, Err(error)),
                            }
                        })
                        .await;
                        match persisted {
                            Ok((true, Ok(()))) => response,
                            Ok((false, _)) => {
                                // 固定文案，不含任何请求参数；安全停止已执行，审计缺口不伪装成成功。
                                eprintln!("MANAGEMENT_AUDIT_STOP_UNCONFIRMED");
                                mgmt_api::error(id, "RESULT_UNKNOWN", "The request outcome could not be persisted")
                            }
                            _ => {
                                if audit_enabled {
                                    eprintln!("MANAGEMENT_RESULT_UNKNOWN");
                                }
                                mgmt_api::error(id, "RESULT_UNKNOWN", "The request outcome could not be persisted")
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
