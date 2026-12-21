//! 成员本地控制的类型化分派与响应编码。
//!
//! 版本化信封、字段校验与错误体由 `bee-apiary-core` 和本地控制模块提供；这里只把
//! `local.*` 方法映射到领域操作，并在协议边界编码响应。

use crate::Node;
use crate::local_control as control;
use crate::management_rpc::{Hex, decode};
use crate::member_control as mc;
use crate::member_control::{
    BenchStartParams, BenchStatusParams, LocalBenchStarted, LocalBenchStatus,
};
use bee_apiary_core::{
    ErrorCode,
    rpc::{Id, Request, decode_request},
};
use bee_core::{Error, NodeId, Result, RpcFailure};
use serde::{Serialize, de::DeserializeOwned};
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
    ConfigSubmit(mc::ConfigSubmitParams),
    ConfigStatus,
    Stun(mc::StunParams),
    StunStatus,
    #[cfg(feature = "connectivity-dht")]
    DhtSeedsRefresh,
    #[cfg(feature = "connectivity-dht")]
    DhtSecretRotate(mc::DhtSecretRotateParams),
    Disconnect(mc::DisconnectParams),
    Definition(mc::DefinitionParams),
    Instance(mc::InstanceParams),
    Policy(mc::PolicyParams),
    Candidates(mc::CandidatesParams),
    Proxy(mc::ProxyParams),
    StopProxy(mc::ServiceParams),
    ProxyStatus(mc::ServiceParams),
    GuestResource(mc::GuestResourceParams),
    GuestGrant(mc::GuestGrantParams),
    GuestBundle(mc::GuestBundleParams),
    GuestStatus,
    ExposureLease(mc::ExposureLeaseParams),
    Expose(mc::ExposureParams),
    StopExposure(mc::ExposureParams),
    ExposureStatus(mc::ExposureParams),
    Withdraw(mc::WithdrawParams),
    Revoke(mc::RevokeParams),
}

fn decode_params<T: DeserializeOwned>(
    request: &Request,
    id: &Value,
) -> std::result::Result<T, Value> {
    serde_json::from_value(request.params().clone())
        .map_err(|_| control::error(id.clone(), "INVALID_ARGUMENT", "Invalid request"))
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
            let invalid =
                || control::error(id_value.clone(), "INVALID_ARGUMENT", "Invalid request");
            let denied = || {
                control::error(
                    id_value.clone(),
                    "UNSUPPORTED",
                    "Method or feature unavailable",
                )
            };
            let command = |variant: Command| LocalRequest {
                id: id.clone(),
                command: variant,
            };
            let method = request.method();
            if method == mc::STATUS_METHOD {
                return Some(if empty {
                    Ok(command(Command::Status))
                } else {
                    Err(invalid())
                });
            }
            if method == mc::STATISTICS_METHOD {
                return Some(if empty {
                    Ok(command(Command::Statistics))
                } else {
                    Err(invalid())
                });
            }
            if !authorized {
                return Some(Err(denied()));
            }
            let parsed = match method {
                mc::STOP_METHOD => {
                    if !empty {
                        return Some(Err(invalid()));
                    }
                    Command::Stop
                }
                mc::BENCH_START_METHOD => {
                    match decode_params::<BenchStartParams>(&request, &id_value) {
                        Ok(params) => Command::BenchStart(params),
                        Err(response) => return Some(Err(response)),
                    }
                }
                mc::BENCH_STATUS_METHOD => {
                    match decode_params::<BenchStatusParams>(&request, &id_value) {
                        Ok(params) => Command::BenchStatus(params.run_id),
                        Err(response) => return Some(Err(response)),
                    }
                }
                mc::CONFIG_SUBMIT_METHOD => match decode_params(&request, &id_value) {
                    Ok(params) => Command::ConfigSubmit(params),
                    Err(response) => return Some(Err(response)),
                },
                mc::CONFIG_STATUS_METHOD => {
                    if !empty {
                        return Some(Err(invalid()));
                    }
                    Command::ConfigStatus
                }
                mc::STUN_METHOD => match decode_params(&request, &id_value) {
                    Ok(params) => Command::Stun(params),
                    Err(response) => return Some(Err(response)),
                },
                mc::STUN_STATUS_METHOD => {
                    if !empty {
                        return Some(Err(invalid()));
                    }
                    Command::StunStatus
                }
                #[cfg(feature = "connectivity-dht")]
                mc::DHT_SEEDS_REFRESH_METHOD => {
                    if !empty {
                        return Some(Err(invalid()));
                    }
                    Command::DhtSeedsRefresh
                }
                #[cfg(feature = "connectivity-dht")]
                mc::DHT_SECRET_ROTATE_METHOD => match decode_params(&request, &id_value) {
                    Ok(params) => Command::DhtSecretRotate(params),
                    Err(response) => return Some(Err(response)),
                },
                mc::DISCONNECT_METHOD => match decode_params(&request, &id_value) {
                    Ok(params) => Command::Disconnect(params),
                    Err(response) => return Some(Err(response)),
                },
                mc::DEFINITION_METHOD => match decode_params(&request, &id_value) {
                    Ok(params) => Command::Definition(params),
                    Err(response) => return Some(Err(response)),
                },
                mc::INSTANCE_METHOD => match decode_params(&request, &id_value) {
                    Ok(params) => Command::Instance(params),
                    Err(response) => return Some(Err(response)),
                },
                mc::POLICY_METHOD => match decode_params(&request, &id_value) {
                    Ok(params) => Command::Policy(params),
                    Err(response) => return Some(Err(response)),
                },
                mc::CANDIDATES_METHOD => match decode_params(&request, &id_value) {
                    Ok(params) => Command::Candidates(params),
                    Err(response) => return Some(Err(response)),
                },
                mc::PROXY_METHOD => match decode_params(&request, &id_value) {
                    Ok(params) => Command::Proxy(params),
                    Err(response) => return Some(Err(response)),
                },
                mc::STOP_PROXY_METHOD => match decode_params(&request, &id_value) {
                    Ok(params) => Command::StopProxy(params),
                    Err(response) => return Some(Err(response)),
                },
                mc::PROXY_STATUS_METHOD => match decode_params(&request, &id_value) {
                    Ok(params) => Command::ProxyStatus(params),
                    Err(response) => return Some(Err(response)),
                },
                mc::GUEST_RESOURCE_METHOD => match decode_params(&request, &id_value) {
                    Ok(params) => Command::GuestResource(params),
                    Err(response) => return Some(Err(response)),
                },
                mc::GUEST_GRANT_METHOD => match decode_params(&request, &id_value) {
                    Ok(params) => Command::GuestGrant(params),
                    Err(response) => return Some(Err(response)),
                },
                mc::GUEST_BUNDLE_METHOD => match decode_params(&request, &id_value) {
                    Ok(params) => Command::GuestBundle(params),
                    Err(response) => return Some(Err(response)),
                },
                mc::GUEST_STATUS_METHOD => {
                    if !empty {
                        return Some(Err(invalid()));
                    }
                    Command::GuestStatus
                }
                mc::EXPOSURE_LEASE_METHOD => match decode_params(&request, &id_value) {
                    Ok(params) => Command::ExposureLease(params),
                    Err(response) => return Some(Err(response)),
                },
                mc::EXPOSE_METHOD => match decode_params(&request, &id_value) {
                    Ok(params) => Command::Expose(params),
                    Err(response) => return Some(Err(response)),
                },
                mc::STOP_EXPOSURE_METHOD => match decode_params(&request, &id_value) {
                    Ok(params) => Command::StopExposure(params),
                    Err(response) => return Some(Err(response)),
                },
                mc::EXPOSURE_STATUS_METHOD => match decode_params(&request, &id_value) {
                    Ok(params) => Command::ExposureStatus(params),
                    Err(response) => return Some(Err(response)),
                },
                mc::WITHDRAW_METHOD => match decode_params(&request, &id_value) {
                    Ok(params) => Command::Withdraw(params),
                    Err(response) => return Some(Err(response)),
                },
                mc::REVOKE_METHOD => match decode_params(&request, &id_value) {
                    Ok(params) => Command::Revoke(params),
                    Err(response) => return Some(Err(response)),
                },
                _ => return Some(Err(denied())),
            };
            Ok(command(parsed))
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

pub(super) fn config_submit(
    node: &mut Node,
    params: &mc::ConfigSubmitParams,
    wall: u64,
    now: u64,
) -> Result<mc::LocalConfigQueued> {
    let bytes = params.body.decode(bee_core::management::MAX_OP)?;
    let proposal = bee_core::management::Op::decode(&bytes)?;
    let id = proposal.id()?;
    node.submit_config(proposal, wall, now)?;
    Ok(mc::LocalConfigQueued {
        id: Hex(*id.as_bytes()),
        committed: false,
    })
}

pub(super) fn config_status(node: &Node) -> Result<mc::LocalConfigStatus> {
    let state = node.management_state().ok_or(Error::Governance(
        bee_core::management::GovernanceError::NotEnabled,
    ))?;
    let (head, head_id) = state.head();
    let addresses = node
        .address_view()
        .map(|view| {
            view.entries
                .into_iter()
                .map(|entry| mc::LocalConfigAddress {
                    id: entry.id.to_string(),
                    node: Hex(entry.node),
                    address: entry.address,
                    kind: entry.kind as u8,
                    valid_until: entry.valid_until,
                })
                .collect()
        })
        .unwrap_or_default();
    Ok(mc::LocalConfigStatus {
        head,
        head_id: head_id.to_string(),
        digest: Hex(state.digest()?),
        acl_materialized: node.management_ready(),
        address_forwarding_ready: node.managed_business_ready(),
        kernel_route_version: node.kernel_route_version(),
        business_materialized: node.kernel_route_version().is_some(),
        addresses,
    })
}

pub(super) fn stun(
    node: &mut Node,
    params: &mc::StunParams,
    now: u64,
) -> Result<mc::LocalStunStarted> {
    node.begin_stun(params.socket, params.server, now)?;
    Ok(mc::LocalStunStarted {
        socket: params.socket,
        server: params.server,
    })
}

pub(super) fn stun_status(node: &mut Node, now: u64) -> mc::LocalStunStatus {
    mc::LocalStunStatus {
        observations: node
            .stun_observations(now)
            .into_iter()
            .map(|observation| mc::LocalStunObservation {
                socket: observation.socket,
                local_addr: observation.local_addr,
                server: observation.server,
                external_addr: observation.external_addr,
                observed_at: observation.observed_at,
                expires_at: observation.expires_at,
            })
            .collect(),
    }
}

#[cfg(feature = "connectivity-dht")]
pub(super) fn dht_seeds_refresh(node: &mut Node) -> Result<mc::LocalDhtSeedsRefreshed> {
    Ok(mc::LocalDhtSeedsRefreshed {
        seeds_count: node.refresh_discovery_seeds()?,
    })
}

#[cfg(feature = "connectivity-dht")]
pub(super) fn dht_secret_rotate(
    node: &mut Node,
    params: &mc::DhtSecretRotateParams,
) -> Result<mc::LocalDhtSecretQueued> {
    node.rotate_discovery_secret(params.overlap_ms)?;
    Ok(mc::LocalDhtSecretQueued {
        overlap_ms: params.overlap_ms,
    })
}

pub(super) fn disconnect(
    node: &mut Node,
    params: &mc::DisconnectParams,
    wall: u64,
    now: u64,
) -> Result<mc::LocalDisconnected> {
    let peer = params.peer.0;
    if peer == node.id() {
        return Err(Error::Rpc(RpcFailure::InvalidArgument));
    }
    node.disconnect_mesh(peer, wall, now)?;
    Ok(mc::LocalDisconnected { peer: params.peer })
}

pub(super) fn definition(
    node: &mut Node,
    params: &mc::DefinitionParams,
    wall: u64,
    now: u64,
) -> Result<mc::LocalObject> {
    let body = params.body.decode(625)?;
    let definition = bee_core::service::registry::Definition::decode_body(&body)?;
    let id = node.submit_service_definition(definition, params.expires, wall, now)?;
    Ok(mc::LocalObject { id: Hex(id) })
}

pub(super) fn instance(
    node: &mut Node,
    params: &mc::InstanceParams,
    wall: u64,
    now: u64,
) -> Result<mc::LocalObject> {
    let body = params.body.decode(625)?;
    let instance = bee_core::service::registry::Instance::decode_body(&body)?;
    let id = node.submit_service_instance(instance, wall, now)?;
    Ok(mc::LocalObject { id: Hex(id) })
}

pub(super) fn policy(
    node: &mut Node,
    params: &mc::PolicyParams,
    wall: u64,
    now: u64,
) -> Result<mc::LocalObject> {
    let body = params.body.decode(625)?;
    let event = bee_core::service::policy::Event::decode_body(&body)?;
    let id = node.submit_policy(event, params.expires, wall, now)?;
    Ok(mc::LocalObject { id: Hex(id) })
}

pub(super) fn candidates(
    node: &mut Node,
    params: &mc::CandidatesParams,
    wall: u64,
    now: u64,
) -> Result<mc::LocalCandidates> {
    let items = node
        .service_candidates(params.service.0, wall, now)?
        .into_iter()
        .map(|candidate| mc::LocalCandidate {
            node: Hex(candidate.target),
            port: candidate.port,
            definition: Hex(candidate.definition),
            instance: Hex(candidate.instance),
        })
        .collect();
    Ok(mc::LocalCandidates { items })
}

pub(super) fn guest_resource(
    node: &Node,
    params: &mc::GuestResourceParams,
) -> mc::LocalGuestResource {
    mc::LocalGuestResource {
        id: Hex(bee_core::service::grant::guest_service_id(
            node.trust.network,
            &params.guest.0,
            &params.local_service.0,
        )),
    }
}

pub(super) fn guest_grant(
    node: &mut Node,
    params: &mc::GuestGrantParams,
    wall: u64,
    now: u64,
) -> Result<mc::LocalObject> {
    let body = params.body.decode(625)?;
    let grant = bee_core::service::grant::Grant::decode_body(&body, node.trust.network)?;
    let id = node.submit_guest_grant(grant, params.expires, wall, now)?;
    Ok(mc::LocalObject { id: Hex(id) })
}

pub(super) fn guest_bundle(
    node: &mut Node,
    params: &mc::GuestBundleParams,
    wall: u64,
    now: u64,
) -> Result<mc::LocalGuestBundle> {
    let bundle = node.guest_bundle(params.grant.0, params.index, wall, now)?;
    Ok(mc::LocalGuestBundle { bundle })
}

pub(super) fn exposure_lease(
    node: &mut Node,
    params: &mc::ExposureLeaseParams,
    wall: u64,
    now: u64,
) -> Result<mc::LocalObject> {
    let body = params.body.decode(625)?;
    let lease = bee_core::service::exposure::Lease::decode_body(&body)?;
    let id = node.submit_exposure_lease(lease, params.expires, wall, now)?;
    Ok(mc::LocalObject { id: Hex(id) })
}

pub(super) fn withdraw(
    node: &mut Node,
    params: &mc::WithdrawParams,
    wall: u64,
    now: u64,
) -> Result<mc::LocalObject> {
    let id = node.submit_service_withdrawal(params.kind, params.target.0, wall, now)?;
    Ok(mc::LocalObject { id: Hex(id) })
}

pub(super) fn revoke(
    node: &mut Node,
    params: &mc::RevokeParams,
    wall: u64,
    now: u64,
) -> Result<mc::LocalObject> {
    let id = node.submit_guest_revocation(
        bee_core::service::grant::Revocation {
            target_kind: params.kind,
            target: params.target.0,
        },
        wall,
        now,
    )?;
    Ok(mc::LocalObject { id: Hex(id) })
}

/// 编码版本化成功响应。
pub(super) fn success(id: &Id, result: impl Serialize) -> Result<Value> {
    let result = serde_json::to_value(result).map_err(|_| Error::Rpc(RpcFailure::Internal))?;
    Ok(control::result(id, result))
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
