//! 成员本地控制的类型化分派与响应编码。
//!
//! 协议层已经校验并解码请求；这里只把 `local.*` 方法映射到领域操作，并在内部边界
//! 编码响应。

use crate::Node;
use crate::control_types::wire;
use crate::local_control as control;
use crate::management_rpc::{Hex, decode};
use crate::member_control as mc;
use crate::member_control::{BenchStartParams, BenchStatusParams, LocalBenchStarted, LocalBenchStatus};
use bee_control_protocol::{codec::DecodedRequest, proto};
use bee_core::{Error, NodeId, Result, RpcFailure};
use std::net::IpAddr;

pub(super) type Id = String;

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

pub(super) fn parse_decoded(
    decoded: &DecodedRequest,
    authorized: bool,
) -> Option<std::result::Result<LocalRequest, proto::Response>> {
    use proto::request::Operation as Op;
    let operation = decoded.operation()?;
    if !matches!(
        operation,
        Op::LocalStatus(_)
            | Op::LocalStatistics(_)
            | Op::LocalStop(_)
            | Op::LocalBenchStart(_)
            | Op::LocalBenchStatus(_)
            | Op::LocalConfigSubmit(_)
            | Op::LocalConfigStatus(_)
            | Op::LocalStun(_)
            | Op::LocalStunStatus(_)
            | Op::LocalDhtSeedsRefresh(_)
            | Op::LocalDhtSecretRotate(_)
            | Op::LocalDisconnect(_)
            | Op::LocalDefinition(_)
            | Op::LocalInstance(_)
            | Op::LocalPolicy(_)
            | Op::LocalCandidates(_)
            | Op::LocalProxy(_)
            | Op::LocalStopProxy(_)
            | Op::LocalProxyStatus(_)
            | Op::LocalGuestResource(_)
            | Op::LocalGuestGrant(_)
            | Op::LocalGuestBundle(_)
            | Op::LocalGuestStatus(_)
            | Op::LocalExposureLease(_)
            | Op::LocalExpose(_)
            | Op::LocalStopExposure(_)
            | Op::LocalExposureStatus(_)
            | Op::LocalWithdraw(_)
            | Op::LocalRevoke(_)
    ) {
        return None;
    }
    let id = decoded.id.clone();
    let invalid = || control::error(id.clone(), "INVALID_ARGUMENT", "Invalid request");
    let denied = || control::error(id.clone(), "UNSUPPORTED", "Method or feature unavailable");
    if decoded.idempotency_key.is_some() {
        return Some(Err(control::error(
            id,
            "INVALID_ARGUMENT",
            "Unexpected idempotency key",
        )));
    }
    if !authorized && !matches!(operation, Op::LocalStatus(_) | Op::LocalStatistics(_)) {
        return Some(Err(denied()));
    }
    let parsed: Result<Command> = (|| {
        Ok(match operation {
            Op::LocalStatus(_) => Command::Status,
            Op::LocalStatistics(_) => Command::Statistics,
            Op::LocalStop(_) => Command::Stop,
            Op::LocalBenchStart(v) => Command::BenchStart(wire(v.clone())?),
            Op::LocalBenchStatus(v) => Command::BenchStatus(wire::<BenchStatusParams>(v.clone())?.run_id),
            Op::LocalConfigSubmit(v) => Command::ConfigSubmit(wire(v.clone())?),
            Op::LocalConfigStatus(_) => Command::ConfigStatus,
            Op::LocalStun(v) => Command::Stun(wire(v.clone())?),
            Op::LocalStunStatus(_) => Command::StunStatus,
            #[cfg(feature = "connectivity-dht")]
            Op::LocalDhtSeedsRefresh(_) => Command::DhtSeedsRefresh,
            #[cfg(feature = "connectivity-dht")]
            Op::LocalDhtSecretRotate(v) => Command::DhtSecretRotate(wire(*v)?),
            #[cfg(not(feature = "connectivity-dht"))]
            Op::LocalDhtSeedsRefresh(_) | Op::LocalDhtSecretRotate(_) => {
                return Err(Error::Rpc(RpcFailure::Unsupported));
            }
            Op::LocalDisconnect(v) => Command::Disconnect(wire(v.clone())?),
            Op::LocalDefinition(v) => Command::Definition(wire(v.clone())?),
            Op::LocalInstance(v) => Command::Instance(wire(v.clone())?),
            Op::LocalPolicy(v) => Command::Policy(wire(v.clone())?),
            Op::LocalCandidates(v) => Command::Candidates(wire(v.clone())?),
            Op::LocalProxy(v) => Command::Proxy(wire(v.clone())?),
            Op::LocalStopProxy(v) => Command::StopProxy(wire(v.clone())?),
            Op::LocalProxyStatus(v) => Command::ProxyStatus(wire(v.clone())?),
            Op::LocalGuestResource(v) => Command::GuestResource(wire(v.clone())?),
            Op::LocalGuestGrant(v) => Command::GuestGrant(wire(v.clone())?),
            Op::LocalGuestBundle(v) => Command::GuestBundle(wire(v.clone())?),
            Op::LocalGuestStatus(_) => Command::GuestStatus,
            Op::LocalExposureLease(v) => Command::ExposureLease(wire(v.clone())?),
            Op::LocalExpose(v) => Command::Expose(wire(v.clone())?),
            Op::LocalStopExposure(v) => Command::StopExposure(wire(v.clone())?),
            Op::LocalExposureStatus(v) => Command::ExposureStatus(wire(v.clone())?),
            Op::LocalWithdraw(v) => Command::Withdraw(wire(v.clone())?),
            Op::LocalRevoke(v) => Command::Revoke(wire(v.clone())?),
            _ => unreachable!(),
        })
    })();
    Some(
        parsed
            .map(|command| LocalRequest {
                id: id.clone(),
                command,
            })
            .map_err(|error| {
                if matches!(error, Error::Rpc(RpcFailure::Unsupported)) {
                    denied()
                } else {
                    invalid()
                }
            }),
    )
}

pub(super) fn bench_peer(target: &str, resolve: impl FnOnce(IpAddr) -> Result<NodeId>) -> Result<NodeId> {
    match target.parse::<IpAddr>() {
        Ok(address) => resolve(address),
        Err(_) => decode::<32>(target),
    }
}

pub(super) fn bench_start(node: &mut Node, peer: NodeId, channel: Option<&str>, now: u64) -> Result<LocalBenchStarted> {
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

#[cfg(target_os = "linux")]
pub(super) fn config_status(node: &Node) -> Result<mc::LocalConfigStatus> {
    let state = node
        .management_state()
        .ok_or(Error::Governance(bee_core::management::GovernanceError::NotEnabled))?;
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

pub(super) fn stun(node: &mut Node, params: &mc::StunParams, now: u64) -> Result<mc::LocalStunStarted> {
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

#[cfg(all(target_os = "linux", feature = "connectivity-dht"))]
pub(super) fn dht_seeds_refresh(node: &mut Node) -> Result<mc::LocalDhtSeedsRefreshed> {
    Ok(mc::LocalDhtSeedsRefreshed {
        seeds_count: node.refresh_discovery_seeds()?,
    })
}

#[cfg(all(target_os = "linux", feature = "connectivity-dht"))]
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

#[cfg(target_os = "linux")]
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

#[cfg(target_os = "linux")]
pub(super) fn instance(node: &mut Node, params: &mc::InstanceParams, wall: u64, now: u64) -> Result<mc::LocalObject> {
    let body = params.body.decode(625)?;
    let instance = bee_core::service::registry::Instance::decode_body(&body)?;
    let id = node.submit_service_instance(instance, wall, now)?;
    Ok(mc::LocalObject { id: Hex(id) })
}

#[cfg(target_os = "linux")]
pub(super) fn policy(node: &mut Node, params: &mc::PolicyParams, wall: u64, now: u64) -> Result<mc::LocalObject> {
    let body = params.body.decode(625)?;
    let event = bee_core::service::policy::Event::decode_body(&body)?;
    let id = node.submit_policy(event, params.expires, wall, now)?;
    Ok(mc::LocalObject { id: Hex(id) })
}

#[cfg(target_os = "linux")]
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

#[cfg(target_os = "linux")]
pub(super) fn guest_resource(node: &Node, params: &mc::GuestResourceParams) -> mc::LocalGuestResource {
    mc::LocalGuestResource {
        id: Hex(bee_core::service::grant::guest_service_id(
            node.trust.network,
            &params.guest.0,
            &params.local_service.0,
        )),
    }
}

#[cfg(target_os = "linux")]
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

#[cfg(target_os = "linux")]
pub(super) fn guest_bundle(
    node: &mut Node,
    params: &mc::GuestBundleParams,
    wall: u64,
    now: u64,
) -> Result<mc::LocalGuestBundle> {
    let bundle = node.guest_bundle(params.grant.0, params.index, wall, now)?;
    Ok(mc::LocalGuestBundle { bundle })
}

#[cfg(target_os = "linux")]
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

#[cfg(target_os = "linux")]
pub(super) fn withdraw(node: &mut Node, params: &mc::WithdrawParams, wall: u64, now: u64) -> Result<mc::LocalObject> {
    let id = node.submit_service_withdrawal(params.kind, params.target.0, wall, now)?;
    Ok(mc::LocalObject { id: Hex(id) })
}

#[cfg(target_os = "linux")]
pub(super) fn revoke(node: &mut Node, params: &mc::RevokeParams, wall: u64, now: u64) -> Result<mc::LocalObject> {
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

pub(super) fn success(id: &Id, outcome: proto::response::Outcome) -> Result<proto::Response> {
    Ok(control::result(id.clone(), outcome))
}

pub(super) fn failure(id: Id, error: &Error) -> proto::Response {
    let (code, reason) = match error {
        Error::Rpc(failure) => (failure.code(), failure.reason()),
        Error::Decode(_) | Error::Identifier(_) | Error::Invalid(_) => ("INVALID_ARGUMENT", "INVALID_ARGUMENT"),
        _ => ("INTERNAL", "INTERNAL"),
    };
    control::error_with_reason(id, code, reason, &error.to_string())
}
