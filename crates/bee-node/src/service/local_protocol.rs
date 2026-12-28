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

use super::run::Mode;
use crate::member_status::{MemberStatistics, MemberStatus};
use crate::status::{NodeStatusResponse, PeeringStatus};

impl Mode {
    pub(super) fn as_str(self) -> &'static str {
        match self {
            Self::Userspace => "userspace",
            Self::Host => "host",
        }
    }
}

pub(crate) fn peering_status(node: &Node, wall: u64, now: u64, target: Option<IpAddr>) -> PeeringStatus {
    let mut relations = node.peering_relation_status(wall, now);
    if let Some(ip) = target {
        let matching = node
            .peering_relation_destination(ip, wall)
            .map(|(id, _)| crate::management_rpc::hex(&id.bytes()));
        relations.retain(|relation| Some(&relation.relation) == matching.as_ref());
    }
    PeeringStatus {
        configured: !relations.is_empty(),
        relations,
    }
}

pub(super) fn local_success<T, P>(
    id: &Id,
    result: Result<T>,
    outcome: fn(P) -> bee_control_protocol::proto::response::Outcome,
) -> Result<bee_control_protocol::proto::Response>
where
    T: crate::control_types::Wire<P>,
{
    result.and_then(|value| success(id, outcome(crate::control_types::wire(value)?)))
}

pub(super) fn local_response(
    id: &Id,
    result: Result<bee_control_protocol::proto::Response>,
) -> bee_control_protocol::proto::Response {
    match result {
        Ok(response) => response,
        Err(error) => failure(id.clone(), &error),
    }
}

pub(super) struct Context<'a> {
    pub wall: u64,
    pub now: u64,
    pub mode: Mode,
    pub startup_ready: bool,
    #[cfg(target_os = "linux")]
    pub bridge: &'a super::bridge::Bridge,
    #[cfg(windows)]
    pub host: Option<&'a super::host::Host>,
}

impl Context<'_> {
    pub(super) fn route_version(&self, node: &Node) -> Option<u64> {
        #[cfg(target_os = "linux")]
        {
            node.kernel_route_version()
        }
        #[cfg(windows)]
        {
            // 已验证的计划仍须对应当前可转发的治理视图。
            let applied = self.host?.status().applied?;
            node.managed_business_ready().then_some(applied.version)
        }
    }

    pub(super) fn node_status(&self, node: &mut Node, target: Option<IpAddr>) -> Result<NodeStatusResponse> {
        let (wall, now) = (self.wall, self.now);
        let snapshot = node.status(wall);
        #[cfg(target_os = "linux")]
        let platform = node.platform_status(now);
        #[cfg(windows)]
        let platform = {
            let version = self.route_version(node);
            crate::status::PlatformStatus {
                kernel_route_version: version,
                business_materialized: Some(version.is_some()),
                ..Default::default()
            }
        };
        #[cfg(target_os = "linux")]
        let connectivity = super::connectivity::status(node, now);
        #[cfg(windows)]
        let connectivity = super::runtime::connectivity_status(node, now);
        Ok(NodeStatusResponse {
            target: None,
            node: snapshot,
            platform,
            alias: Some(node.alias.clone()),
            ready: Some(self.startup_ready),
            peers: Some(crate::status::peer_status(node)),
            management: Some(crate::status::management_status(node)),
            peering: Some(peering_status(node, wall, now, target)),
            head: Some(node.management_state().map(|state| {
                let (seq, commit_id) = state.head();
                crate::status::HeadRef { seq, commit_id }
            })),
            bind: Some(node.addresses()?),
            transport: node.transport_status.clone(),
            connectivity_summary: Some(connectivity),
            mode: Some(self.mode.as_str().to_owned()),
            #[cfg(windows)]
            tun: self.host.map(super::host::Host::status),
            #[cfg(target_os = "linux")]
            tun: None,
            members: Some(node.trust.members.len()),
            neighbors: Some(node.live(now).len()),
        })
    }

    fn member_status(&self, node: &mut Node) -> Result<MemberStatus> {
        let (wall, now) = (self.wall, self.now);
        let view = self.node_status(node, None)?;
        let paths = node.mesh_path_views(now);
        let mut status = MemberStatus::capture(node, wall, now, &paths, view)?;
        #[cfg(target_os = "linux")]
        {
            status.bridge = Some((&self.bridge.stats).into());
            status.egress = Some(node.egress_stats(now).into());
            status.multicast = node.multicast_status(now);
            status.topology = Some(super::runtime::topology_view(node, wall, now)?);
        }
        #[cfg(windows)]
        {
            status.bridge = self.host.map(|host| (&host.stats).into());
        }
        Ok(status)
    }

    // 停止回执和依赖平台服务的命令由运行循环处理。
    pub(super) fn execute(
        &self,
        node: &mut Node,
        command: Command,
        id: &Id,
        statistics_mode: &'static str,
    ) -> Result<proto::Response> {
        use proto::response::Outcome;
        let (wall, now) = (self.wall, self.now);
        match command {
            Command::Status => local_success(id, self.member_status(node), Outcome::LocalStatus),
            Command::Statistics => local_success(
                id,
                Ok(MemberStatistics::capture(node, wall, now, statistics_mode)),
                Outcome::LocalStatistics,
            ),
            Command::BenchStart(params) => {
                let peer = bench_peer(&params.target, |address| {
                    #[cfg(target_os = "linux")]
                    {
                        self.bridge.bench_resolve(node, address, now)
                    }
                    #[cfg(windows)]
                    {
                        node.bench_resolve(address, now)
                    }
                })?;
                local_success(
                    id,
                    bench_start(node, peer, params.channel.as_deref(), now),
                    Outcome::LocalBenchStart,
                )
            }
            Command::BenchStatus(run) => local_success(id, bench_status(node, run), Outcome::LocalBenchStatus),
            Command::ConfigSubmit(params) => {
                local_success(id, config_submit(node, &params, wall, now), Outcome::LocalConfigSubmit)
            }
            Command::ConfigStatus => local_success(
                id,
                config_status(node, self.route_version(node)),
                Outcome::LocalConfigStatus,
            ),
            Command::Stun(params) => local_success(id, stun(node, &params, now), Outcome::LocalStun),
            Command::StunStatus => local_success(id, Ok(stun_status(node, now)), Outcome::LocalStunStatus),
            Command::Disconnect(params) => {
                local_success(id, disconnect(node, &params, wall, now), Outcome::LocalDisconnect)
            }
            _ => Err(Error::Rpc(RpcFailure::Unsupported)),
        }
    }
}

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

pub(super) fn config_status(node: &Node, route_version: Option<u64>) -> Result<mc::LocalConfigStatus> {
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
        kernel_route_version: route_version,
        business_materialized: route_version.is_some(),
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
