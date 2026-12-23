//! 常驻成员运行时，在部署方指定的 namespace 中运行。
use bee_core::RpcFailure;
mod gateway;
mod lifecycle;
mod network;
mod running;
mod shutdown;
mod transit;
pub(crate) use self::lifecycle::startup_stage;
use self::lifecycle::{
    Signals, abandon_first_start, emit_startup, first_start, open_initialized_service, require_service_state,
    stop_signal, trace as trace_startup,
};
pub(super) use self::running::Running;
#[cfg(test)]
use self::running::exposure_proxy;
use self::running::{
    ManagedExposure, ManagedProxy, RetiringProxies, maintain_exposures, maintain_proxies, pause_proxies,
    retire_exposure,
};
use super::local_protocol::{self as local, Command, LocalRequest};
use super::{bridge::Bridge, member_config, *};
#[cfg(test)]
use crate::Limits;
use crate::management_rpc::{Hex, RoutingObservation};
use crate::member_control::{
    LocalExposed, LocalExposureStatus, LocalExposureStopped, LocalGuestStatus, LocalProxyBackend, LocalProxyStarted,
    LocalProxyStatus, LocalProxyStopped,
};
use crate::member_status::{
    AutonomyResourcesStatus, BridgeStatus, EnabledTopologyStatus, LocalNodeGossipStatus, MemberStatistics,
    MemberStatus, NodeGossipEventStatus, TopologyLinkStatus, TopologyNodeStatus, TopologyRouteStatus, TopologyStatus,
};
use crate::status::{
    PeerGatewayCandidate, PeeringHandshakeState, PeeringMapping, PeeringStatus, PeeringTargetRoute, mesh_status,
    path_metrics, scheduler_status,
};
#[cfg(test)]
use crate::status::{PeerStatus, bound_device, diagnostics, peer_status};
pub(super) type Id = String;
use bee_core::NodeId;
use gateway::GatewayResolver;
use serde_json::Value;
#[cfg(test)]
use serde_json::json;
#[cfg(test)]
use std::net::TcpListener;
use std::{
    io::{BufRead, Read},
    net::IpAddr,
    path::Path,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use tokio::sync::{mpsc, oneshot};
const MAX_JSON: usize = 64 * 1024;
pub(super) fn text<'a>(v: &'a Value, k: &str) -> Result<&'a str> {
    v.get(k)
        .and_then(Value::as_str)
        .ok_or(Error::Rpc(RpcFailure::InvalidArgument))
}
pub(super) fn number(v: &Value, k: &str) -> Result<u64> {
    v.get(k)
        .and_then(Value::as_u64)
        .ok_or(Error::Rpc(RpcFailure::InvalidArgument))
}
pub(super) fn keys(v: &Value, allowed: &[&str]) -> Result<()> {
    let o = v.as_object().ok_or(Error::Rpc(RpcFailure::InvalidArgument))?;
    if o.keys().any(|k| !allowed.contains(&k.as_str())) {
        return Err(Error::Rpc(RpcFailure::InvalidArgument));
    }
    Ok(())
}
pub(super) fn decode<const N: usize>(v: &str) -> Result<[u8; N]> {
    crate::management_rpc::decode(v).map_err(|_| Error::Rpc(RpcFailure::InvalidArgument))
}
pub(super) use crate::management_rpc::hex;
pub(super) fn wall() -> Result<u64> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| Error::Rpc(RpcFailure::Internal))?
        .as_secs())
}
pub(super) fn emit(event: NodeEvent) -> Result<()> {
    super::output::emit(event)
}

fn local_success<T, P>(
    id: &Id,
    result: Result<T>,
    outcome: fn(P) -> bee_control_protocol::proto::response::Outcome,
) -> Result<bee_control_protocol::proto::Response>
where
    T: crate::control_types::Wire<P>,
{
    result.and_then(|value| local::success(id, outcome(crate::control_types::wire(value)?)))
}

fn local_response(
    id: &Id,
    result: Result<bee_control_protocol::proto::Response>,
) -> bee_control_protocol::proto::Response {
    match result {
        Ok(response) => response,
        Err(error) => local::failure(id.clone(), &error),
    }
}

pub(super) fn commands() -> mpsc::Receiver<Option<Vec<u8>>> {
    let (tx, rx) = mpsc::channel(16);
    std::thread::spawn(move || {
        let stdin = std::io::stdin();
        let mut input = stdin.lock();
        loop {
            let mut b = Vec::new();
            match input.by_ref().take(MAX_JSON as u64 + 1).read_until(b'\n', &mut b) {
                Ok(0) | Err(_) => {
                    let _ = tx.blocking_send(None);
                    break;
                }
                Ok(_) if b.len() > MAX_JSON => {
                    let _ = tx.blocking_send(None);
                    break;
                }
                Ok(_) => {
                    if tx.blocking_send(Some(b)).is_err() {
                        break;
                    }
                }
            }
        }
    });
    rx
}

/// Wait for readiness, a command, or maintenance. A received command is retained
/// until the next bounded command batch; cancelling this wait never drops bytes.
pub(super) async fn wait(
    commands: &mut mpsc::Receiver<Option<Vec<u8>>>,
    commands_enabled: bool,
    delay: Duration,
    poll: impl FnMut(&mut std::task::Context<'_>) -> std::task::Poll<std::io::Result<()>>,
) -> Result<Option<Option<Vec<u8>>>> {
    tokio::select! {
        command = commands.recv(), if commands_enabled => Ok(Some(command.flatten())),
        ready = std::future::poll_fn(poll) => { ready?; Ok(None) },
        _ = tokio::time::sleep(delay) => Ok(None),
    }
}

/// Read-only connectivity facts for the local status command. Every value is read from state that
/// already exists: no packet, Trust, Path, Hop epoch or metric is created by asking.
/// Read-only view of the signed topology the controller plans from. Nothing is dialed or created.
pub(super) fn topology_view(node: &Node, wall: u64, now: u64) -> Result<TopologyStatus> {
    let Some(enrollment) = node.enrollment.as_ref() else {
        return Ok(TopologyStatus::Disabled { enabled: false });
    };
    let graph = enrollment.autonomy.topology.snapshot(&enrollment.members, wall, now);
    let autonomy = node.autonomy_resources().map(|r| AutonomyResourcesStatus {
        dials: r.dials,
        hints: r.hints,
        candidate_peers: r.candidate_peers,
        node_slots: r.node_slots,
        link_slots: r.link_slots,
        bootstrap_seeds: r.bootstrap_seeds,
        accepted: r.accepted,
        sent: r.sent,
    });
    let node_event = |event: &crate::autonomy::NodeGossipEvent| NodeGossipEventStatus {
        message_id: event.message_id.map(Hex),
        origin: event.origin,
        neighbor: event.neighbor,
        sequence: event.sequence,
        at_ms: event.at_ms,
        stage: event.stage.to_owned(),
        error: event.error.map(str::to_owned),
    };
    let local_sequence = node.current_local_publication(now);
    let pending = local_sequence
        .into_iter()
        .flat_map(|_| node.local_node_gossip_pending())
        .map(|peer| Hex(*peer))
        .collect();
    Ok(TopologyStatus::Enabled(Box::new(EnabledTopologyStatus {
        autonomy,
        recent_node_gossip: node.node_gossip_events().map(node_event).collect::<Vec<_>>(),
        local_node_gossip: LocalNodeGossipStatus {
            sequence: local_sequence,
            pending,
            peers: node
                .local_node_gossip_events(local_sequence)
                .map(node_event)
                .collect::<Vec<_>>(),
        },
        nodes: graph
            .nodes
            .iter()
            .map(|(id, view)| TopologyNodeStatus {
                node: *id,
                relay: view.relay,
            })
            .collect(),
        links: graph
            .links
            .iter()
            .map(|link| TopologyLinkStatus {
                a: link.a,
                b: link.b,
                transport: link.transport.name().to_owned(),
            })
            .collect(),
        routes: node
            .path_runtime
            .routes
            .iter()
            .map(|(peer, next)| TopologyRouteStatus {
                peer: *peer,
                next: *next,
            })
            .collect(),
        routing: routing_view(node),
    })))
}

fn member_status(node: &mut Node, bridge: &Bridge, wall: u64, now: u64) -> Result<MemberStatus> {
    let paths = node.mesh_path_views(now);
    let connectivity = super::connectivity::status(node, now);
    let peering = peering_status(node, wall, now, None);
    let mut status = MemberStatus::capture(node, wall, now, &paths, peering)?;
    status.bridge = Some(BridgeStatus::from(&bridge.stats));
    status.egress = Some(node.egress_stats(now).into());
    status.multicast = node.multicast_status(now);
    status.kernel_relay = Some(node.kernel_status(bee_platform::dco::Mode::Relay, now));
    status.kernel_endpoint = Some(node.kernel_status(bee_platform::dco::Mode::Endpoint, now));
    status.kernel_dataplane = node.kernel_statistics();
    status.connectivity = Some(connectivity);
    status.topology = Some(topology_view(node, wall, now)?);
    Ok(status)
}

/// 路由广告的只读观察：候选、选择、冲突、期限与物化状态；未启用时为 `null`。
pub(super) fn routing_view(node: &Node) -> Option<RoutingObservation> {
    node.routing_observation().map(RoutingObservation::from)
}

/// Native data-plane readiness. The lab controller already owns target intents, BFS control
/// routes (including relayed hops), the session handshake, the planner and path installation, so
/// the native loop drives it instead of rebuilding a worse subset of it.
const ESTABLISH_RETRY_MS: u64 = 2000;
const ESTABLISH_PEERS: usize = 8;

#[derive(Default)]
struct EstablishState {
    /// Next time a not-yet-reachable member is registered as an intent, per peer.
    retry: std::collections::BTreeMap<NodeId, u64>,
}

fn establish(node: &mut Node, wall: u64, now: u64, state: &mut EstablishState) -> Vec<NodeEvent> {
    state
        .retry
        .retain(|peer, _| node.trust.members.get(peer).is_some_and(|member| member.data));
    // Every permitted DATA member is an intent; the controller decides direct or relayed hops
    // from the signed topology it has actually observed.
    // Skip already-registered peers BEFORE applying the cap: taking the first N and then
    // filtering would starve every member beyond the cap forever.
    let candidates: Vec<NodeId> = node
        .trust
        .members
        .iter()
        .filter(|(peer, member)| **peer != node.id() && member.data)
        .map(|(peer, _)| *peer)
        .filter(|peer| !node.mesh_target_registered(*peer))
        .take(ESTABLISH_PEERS)
        .collect();
    let mut events = Vec::new();
    for peer in candidates {
        if now < state.retry.get(&peer).copied().unwrap_or(0) {
            continue;
        }
        state.retry.insert(peer, now.saturating_add(ESTABLISH_RETRY_MS));
        events.push(match node.connect_mesh(peer) {
            Ok(()) => NodeEvent::TargetRegistered { peer: hex(&peer) },
            Err(error) => NodeEvent::TargetError {
                peer: hex(&peer),
                detail: error.to_string(),
            },
        });
    }
    if let Err(error) = node.controller_tick(wall, now) {
        events.push(NodeEvent::ControllerError {
            detail: error.to_string(),
        });
    }
    events
}

pub use super::run::{Mode, RunOptions};

/// 在当前 network namespace 前台运行成员，直到收到控制停止或信号。
pub fn run(options: RunOptions<'_>) -> Result<()> {
    crate::runtime::handle().block_on(async {
        let signals = Signals::new()?;
        let result = trace_startup(
            options.trace_startup,
            serve(options.config, options.policy, signals, options.mode),
        )
        .await;
        let _ = super::output::flush().await;
        result
    })
}

async fn serve(config_path: &Path, permit_path: Option<&Path>, signals: Signals, mode: Mode) -> Result<()> {
    if matches!(mode, Mode::Host) {
        startup_stage("begin");
    }
    let mut cfg = member_config::Config::load(config_path, permit_path, mode)?;
    super::output::set_log_level(cfg.log_level);
    let dataplane = cfg
        .dataplane
        .map(|(role, preference)| preference.select(role, cfg.binds[0].is_ipv6()))
        .transpose()?;
    let host = match mode {
        Mode::Host => Some(bee_platform::host::load(cfg.host_config.as_deref())?),
        Mode::Userspace => None,
    };
    let mut runtime_directory = super::control::prepare_runtime_directory(&cfg.control_socket)?;
    let mut inputs =
        super::control::Server::bind_pair(&cfg.control_socket, cfg.admin_socket.as_deref().zip(cfg.admin_access))?;
    if let Some(directory) = &mut runtime_directory {
        directory.mark_bound();
    }
    let directory = cfg.directory.clone();
    let marker = if cfg.initialize { first_start(&directory)? } else { None };
    if cfg.initialize && marker.is_none() {
        cfg.initialize = false;
        cfg.management.initialize = false;
        cfg.enrollment.management.initialize = false;
        if let Some((_, initialize)) = &mut cfg.authority {
            *initialize = false;
        }
    }
    let mut initialized = false;
    let mut stop_reply = None;
    let result = serve_config(
        cfg,
        dataplane,
        signals,
        &mut inputs,
        &mut stop_reply,
        host,
        &mut initialized,
    )
    .await
    .map_err(|error| abandon_first_start(&directory, marker, initialized, error));
    let result = result.and(inputs.quiesce().await);
    shutdown::reply(stop_reply, &result).await?;
    let closed = inputs.close().await;
    result.and(closed)
}

pub(super) struct ManagementStop {
    pub reply: oneshot::Sender<bee_control_protocol::proto::Response>,
    pub id: String,
    pub journal: Option<(super::request_journal::Journal, super::mgmt_api::Trail)>,
    pub key: String,
}
enum LocalOutcome {
    Immediate(bee_control_protocol::proto::Response),
    Deferred(Result<bee_control_protocol::proto::Response>),
}

pub(super) enum PendingStop {
    Local {
        reply: oneshot::Sender<bee_control_protocol::proto::Response>,
        id: Id,
    },
    Management(Box<ManagementStop>),
}
type StopReply = Option<PendingStop>;

fn configure_member_peering(
    node: &mut Node,
    mappings: Vec<member_config::PeeringMapping>,
    resolver: &mut GatewayResolver,
    state_dir: &Path,
    start: Instant,
) -> Result<()> {
    if mappings.is_empty() {
        return Ok(());
    }
    let mut gateways = Vec::new();
    let mut routes = Vec::with_capacity(mappings.len());
    for mapping in mappings {
        if let Some(gateway) = mapping.gateway {
            if gateway.trust.remote() != mapping.remote || gateway.trust.context() != mapping.context {
                return Err(Error::Invalid("BAD_PEERING_CONFIGURATION"));
            }
            if let Some(endpoint) = mapping.dns_endpoint {
                resolver.register(node, mapping.context, endpoint);
            }
            gateways.push(gateway);
        }
        if !mapping.alternatives.is_empty() {
            let mut candidates = vec![(mapping.local_gateway, mapping.context)];
            candidates.extend(mapping.alternatives);
            node.peering.gateway_groups.insert(
                mapping.context,
                crate::peering::GatewayGroup {
                    candidates,
                    selected: None,
                    recovering: None,
                },
            );
        }
        routes.push(crate::peering::PeeringRoute {
            context: mapping.context,
            local_gateway: mapping.local_gateway,
            export_prefixes: mapping.export_prefixes,
            import_prefixes: mapping.import_prefixes,
        });
    }
    if !gateways.is_empty() {
        let enrollment = node
            .enrollment
            .as_ref()
            .ok_or(Error::Rpc(RpcFailure::PeeringLocalTicketDenied))?;
        let ticket = enrollment.own.clone();
        let roots = enrollment.roots.clone();
        node.configure_peering(
            gateways,
            ticket,
            &roots,
            state_dir,
            wall()?,
            start.elapsed().as_millis() as u64,
        )?;
    }
    node.configure_peering_routes(routes)
}

// 手签链路只接受同一委派、主体、Ticket 和地址租约的续期。自动签发链路不读此文件。
pub(crate) fn refresh_grant_file(
    node: &mut Node,
    context: bee_core::PeerContextId,
    file: &Path,
    wall: u64,
) -> Result<()> {
    use bee_core::peering::{MEMBER_GRANT_MAX_BYTES, MemberGrant};
    let Some(link) = node.peering.dynamic_links.get(&context.bytes()) else {
        return Ok(());
    };
    let current = &link.local_grant;
    if current.expires > wall.saturating_add(60) {
        return Ok(());
    }
    let grant = MemberGrant::decode(&crate::fs::read_protected(file, MEMBER_GRANT_MAX_BYTES)?)?;
    if grant == *current {
        return Ok(());
    }
    if grant.sequence <= current.sequence || grant.expires <= current.expires {
        return Err(Error::Rpc(RpcFailure::PeeringStaleGrant));
    }
    let expected = MemberGrant {
        sequence: grant.sequence,
        not_before: grant.not_before,
        expires: grant.expires,
        signature: grant.signature,
        ..current.clone()
    };
    if grant != expected {
        return Err(Error::Rpc(RpcFailure::PeeringGrantUntrusted));
    }
    grant.verify_signature_at(wall)?;
    node.replace_local_peering_grant(context, grant)
}

// 同一成员可能用一个启动凭据配置多条链路。每次轮换只发布首张已验证的新版凭据。
fn publish_rotation_grant(path: &Path, previous: [u8; 32], grant: &bee_core::peering::MemberGrant) -> Result<()> {
    use bee_core::peering::{MEMBER_GRANT_MAX_BYTES, MemberGrant};
    let bytes = crate::fs::read_protected(path, MEMBER_GRANT_MAX_BYTES)?;
    let old = MemberGrant::decode(&bytes)?;
    if old.declaration == grant.declaration {
        return Ok(());
    }
    if old.declaration != previous
        || old.subject != grant.subject
        || old.issuer != grant.issuer
        || old.audience != grant.audience
    {
        return Err(Error::Rpc(RpcFailure::PeeringStaleGrant));
    }
    super::reload::replace_file(path, &bytes, &grant.encode()?)?
        .directory_sync
        .map_err(|error| bee_core::UncertainOperation::PeeringGrantPublish.caused_by_path(path, error))
}

pub(crate) fn peering_status(node: &Node, wall: u64, now: u64, target: Option<IpAddr>) -> PeeringStatus {
    let preferred = target.and_then(|ip| node.peering_import(ip));
    let mappings = node
        .peering_mappings()
        .map(|(route, installed)| {
            let status = node.peering_link_status(route.context, wall, now);
            let mut mapping = PeeringMapping {
                role: status.role,
                handshake: status.handshake,
                last_rejection: status.last_rejection,
                traffic: status.traffic.map(|traffic| traffic.status()),
                control: status.control.map(|control| control.status()),
                ..PeeringMapping::member(route)
            };
            if let Some(ip) = target.filter(|ip| route.import_prefixes.iter().any(|p| p.contains(*ip))) {
                mapping.target_route = Some(if !route.imports(ip) {
                    PeeringTargetRoute::InvalidHost
                } else if !installed {
                    PeeringTargetRoute::Pending
                } else if preferred.is_some_and(|r| r.context == route.context) {
                    PeeringTargetRoute::Preferred
                } else {
                    PeeringTargetRoute::Alternate
                });
            }
            if let Some(dns) = node.peering.gateway_dns.get(&route.context) {
                mapping.dns = Some(dns.status());
            }
            if status.handshake == PeeringHandshakeState::Established {
                mapping.pmtu = node.peering_mtu_status(route.context, now);
            }
            if let Some(group) = node.peering.gateway_groups.get(&route.context) {
                mapping.selected_gateway = Some(group.selected.map(|(gateway, _)| gateway));
                mapping.selected_context = Some(group.selected.map(|(_, context)| context.bytes()));
                mapping.recovering_gateway = Some(group.recovering.as_ref().map(|pending| pending.gateway));
                mapping.gateway_candidates = Some(
                    group
                        .candidates
                        .iter()
                        .map(|(gateway, context)| PeerGatewayCandidate {
                            gateway: *gateway,
                            context: context.bytes(),
                            advertised: node.gateway_advertised(*gateway, *context, wall, now),
                            path_ready: node.mesh_path_ready(*gateway, now),
                        })
                        .collect(),
                );
            }
            if let Some(link) = node.peering.dynamic_links.get(&route.context.bytes()) {
                mapping.declaration = Some(link.rotation_status(wall, now));
                if let Some(keepalive) = link.keepalive_status() {
                    mapping.keepalive = Some(keepalive);
                }
                if let Some(transit) = link.transit_status(wall) {
                    mapping.transit = Some(transit);
                }
            }
            mapping
        })
        .collect::<Vec<_>>();
    let relay = node.peering_relay_status(wall, now);
    let relations = node.peering_relation_status(wall, now);
    PeeringStatus {
        configured: !mappings.is_empty() || relay.configured > 0 || !relations.is_empty(),
        mappings,
        relations,
        relay,
    }
}

fn host_tun_mtu(raw: Option<usize>, ipv6: bool) -> usize {
    let mtu = raw.unwrap_or(bee_core::packetizer::DEFAULT_INNER_MTU);
    if ipv6 {
        mtu.max(bee_core::packetizer::DEFAULT_INNER_MTU)
    } else {
        mtu
    }
}

async fn serve_config(
    cfg: member_config::Config,
    dataplane: Option<crate::dco::Selection>,
    mut signals: Signals,
    inputs: &mut super::control::Server,
    stop_reply: &mut StopReply,
    host: Option<bee_platform::host::policy::Config>,
    initialized: &mut bool,
) -> Result<()> {
    let host_mode = host.is_some();
    let journal_enabled = cfg.admin_access.is_some();
    let member_config::Config {
        source,
        packet_acl,
        identity,
        alias,
        peers,
        auto_claim,
        enrollment,
        mut binds,
        automatic_binds,
        literal_binds,
        family_preference,
        interfaces,
        bind_interfaces,
        bind_plan,
        initial_candidates,
        bind_waits,
        dynamic_binds,
        access,
        adoption,
        limits: declared_limits,
        directory,
        initialize,
        initial,
        tcp: tcp_config,
        mut connectivity,
        statistics_mode,
        statistics_endpoint,
        path_mode,
        path_policy,
        governance,
        aggregate,
        egress,
        multicast,
        multicast_runtime,
        exposure_enabled,
        authority,
        admin_audit,
        admin_audit_rotate_segments,
        admin_audit_dir,
        management,
        routing,
        peering,
        peering_dynamic,
        peering_grants,
        signer,
        bootstraps,
        guest_bind,
        dns: dns_bind,
        ..
    } = cfg;
    let host_ipv6 = host.as_ref().is_some_and(|policy| {
        policy.supports_ipv6(routing.is_some() || !peering.is_empty() || !peering_dynamic.is_empty())
    });
    // Service 成对文件与成员状态一起必需：恢复时在成员日志与 floor 都已校验、但尚未重写或
    // 预留序号时先拒绝，避免“先预留成员序号、再发现 Service 状态缺失”。
    let startup = crate::enrollment::Startup {
        initialize,
        check: (!initialize).then_some(require_service_state as fn(&Path) -> Result<()>),
    };
    let mut node = if dynamic_binds {
        Node::bind_member_dynamic(
            identity,
            enrollment,
            &binds,
            declared_limits,
            (initial, 0),
            crate::enrollment::Access {
                policy: access,
                adoption,
            },
            startup,
        )?
    } else {
        Node::bind_member_policy(
            identity,
            enrollment,
            &binds,
            declared_limits,
            (initial, 0),
            crate::enrollment::Access {
                policy: access,
                adoption,
            },
            startup,
        )?
    };
    let peering_floor = management.state_file.with_extension("peering-floor");
    let peering_control = management.state_file.with_extension("peering-control");
    node.attach_peering_floor_file(&peering_floor)?;
    // 仅用户态 host 成员独占的 UDP 监听可改变收包格式；DCO 和许可路径保留原语义。
    node.native_io.gro_opt_in = host_mode && dataplane.is_none() && node.native_io.native.is_none();
    node.set_initial_path_policy(path_policy.unwrap_or_default(), governance)?;
    node.path_runtime.family_preferences = if dynamic_binds && bind_interfaces.is_empty() {
        vec![family_preference]
    } else {
        bind_interfaces
            .iter()
            .map(|name| {
                name.as_ref()
                    .and_then(|name| interfaces.get(name))
                    .copied()
                    .unwrap_or(family_preference)
            })
            .collect()
    };
    let mut dynamic_bindings =
        dynamic_binds.then(|| network::DynamicBindings::new(bind_plan, &initial_candidates, bind_waits));
    if let Some(bindings) = &dynamic_bindings {
        bindings.publish_status(&mut node);
    }
    node.alias = alias;
    node.peer_names = peers;
    node.set_local_packet_acl(packet_acl.iter().map(Into::into).collect());
    // 路由广告只在显式声明时启用。只有会接收广告（从而记录版本下限）的声明才需要
    // 持久化文件，纯发布方缺省时不创建任何状态。
    if let Some(routing) = routing {
        let receives =
            routing.accept.accept_subnets || routing.accept.exit_node.is_some() || !routing.grants.is_empty();
        let store = receives
            .then(|| bee_platform::floors::FloorStore::open(directory.join("routing.floors")))
            .transpose()?;
        node.enable_routing(routing, store, 0)?;
    }
    let mut rpc = super::mgmt_api::Dispatcher::new(
        Some(super::reload::Reload::new(source, bind_interfaces.clone())?),
        exposure_enabled,
        statistics_mode,
        directory.clone(),
    )?;
    if journal_enabled {
        rpc.install_journal(super::request_journal::Journal::open(
            &directory,
            node.trust.network,
            node.id(),
        )?);
    }
    if let Some((signer, initialize)) = authority {
        rpc.install_authority(super::admin_artifacts::Authority::open(
            &directory,
            node.trust.network,
            signer,
            initialize,
        )?);
    }
    if admin_audit {
        // 未声明位置时使用 Linux 默认的审计目录，显式 admin_audit_dir 覆盖它。
        // 直属父目录由打开审计时的既有检查校验：open 要求它已存在、由服务 UID 拥有
        // 且无组/其他权限，这里既不建父链也不改权限。
        let (parent, name) = match admin_audit_dir {
            Some((parent, name)) => (parent, name),
            None => (
                std::path::PathBuf::from("/var/log/bee"),
                std::ffi::OsString::from("management-audit"),
            ),
        };
        let network = node.trust.network;
        let owner = node.id();
        let audit = tokio::task::spawn_blocking(move || {
            super::audit::Audit::open(&parent, &name, network, owner, admin_audit_rotate_segments)
        })
        .await
        .map_err(|_| Error::Invalid("MANAGEMENT_AUDIT_UNAVAILABLE"))??;
        rpc.install_audit(audit);
    }
    if host_mode {
        node.enable_host_guard();
        if let Some(config) = &tcp_config {
            node.set_host_endpoints(config.host_endpoints())?;
        }
    }
    let host_start = Instant::now();
    let mut service_closed = false;
    let mut connectivity_closed = false;
    let mut dns: Option<super::dns::DnsServer> = None;
    let mut stopped_event = None;
    let outcome: Result<()> = async {
    node.set_statistics_enabled(statistics_mode != "off");
    #[cfg(feature = "otel")]
    let _exporter = statistics_endpoint.as_deref()
        .map(|endpoint| {
            crate::telemetry::otel::Exporter::start(node.statistics_registry(), endpoint)
        })
        .transpose()?;
    #[cfg(not(feature = "otel"))]
    let _ = statistics_endpoint;
    if node.management_state().is_none() {
        node.enable_management(management, None, initial, 0)?;
    }
    if let Some(policy) = auto_claim {
        node.set_auto_claim_policy(policy)?;
    }
    if let Some(signer) = signer {
        node.attach_management_signer(signer)?;
    }
    let mut issuer_files = Vec::new();
    if let Some(spec) = peering_grants {
        node.enable_peering_grants(spec.signer, spec.delegations, spec.initialize, initial)?;
        issuer_files = spec.files;
    }
    node.attach_peering_control_file(&peering_control, initial)?;
    node.require_bridge_forwarding(host_mode && dataplane.is_none())?;
    if let Some(config) = aggregate {
        node.configure_aggregate(config)?;
    }
    node.configure_egress(egress)?;
    let multicast_port = multicast_runtime.as_ref().map(|config| config.port);
    if let Some(config) = multicast_runtime {
        node.configure_multicast(config)?;
    }
    node.set_path_mode(path_mode)?;
    let service_dir = directory.join("service");
    node.enable_service_plane(&service_dir, initialize, initial, 0)?;
    let mut last_host_mtu = None;
    let mut grant_files = Vec::new();
    let mut rotation_files = Vec::new();
    let mut gateway_resolver = GatewayResolver::default();
    let (mut bridge, mut guest) = open_initialized_service(&mut node, &directory, initialize, guest_bind, initialized, |node, guest| {
        for (ticket, endpoints) in bootstraps {
            node.add_bootstrap(ticket, endpoints, initial, 0)?;
        }
        if let Some(selection) = dataplane {
            let selection = selection.for_member_policy(node.member_firewall_configured());
            match selection.mode {
                bee_platform::dco::Mode::Relay => {
                    node.enable_member_relay(selection.relay_backend())?
                }
                bee_platform::dco::Mode::Endpoint if selection.kernel() => {
                    node.set_endpoint_backend(true, initial, 0)?
                }
                bee_platform::dco::Mode::Endpoint => {}
            }
            node.dataplane = Some(selection);
        }
        configure_member_peering(node, peering, &mut gateway_resolver, &service_dir, host_start)?;
        let mut links = Vec::with_capacity(peering_dynamic.len());
        let mut renewals = Vec::with_capacity(peering_dynamic.len());
        for spec in peering_dynamic {
            let trust = node.authorize_dynamic_peering(
                spec.expectation,
                spec.remote_root,
                spec.declaration,
                &spec.observations,
                initial,
            )?;
            let mut config = crate::peering::DynamicLinkConfig {
                local_grant: spec.grant,
                transit_grants: spec.transit_grants,
                local_declaration: spec.renewal.as_ref().map(|(_, delegation, _)| {
                    std::sync::Arc::new(delegation.declaration.clone())
                }),
                trust,
                endpoints: spec.endpoints,
                export_prefixes: spec.export_prefixes,
                import_prefixes: spec.import_prefixes,
            };
            let withdrawals = transit::restore(node, &service_dir, &mut config, initial)?;
            if let Some(endpoint) = spec.dns_endpoint {
                let context = node.dynamic_link_id(&config.local_grant, &config.trust)?.context()?;
                gateway_resolver.register(node, context, endpoint);
            }
            links.push(config);
            renewals.push((spec.renewal, spec.grant_file, spec.import_files, withdrawals));
        }
        for (context, (renewal, file, (declaration, observations, expectation), withdrawals)) in node.register_dynamic_links(links)?.into_iter().zip(renewals) {
            let link = node.peering.dynamic_links.get_mut(&context.bytes()).expect("registered link");
            for notice in withdrawals {
                link.install_remote_withdrawal(notice)?;
            }
            link.governance.transit_dirty = false;
            if let Some((authority, delegation, local_file)) = renewal {
                node.enable_link_grant_renewal(context, authority, delegation, initial)?;
                let link = node.peering.dynamic_links.get_mut(&context.bytes()).expect("registered link");
                link.watch_import(declaration, observations, expectation);
                rotation_files.push((context, local_file, file, link.local_grant.declaration));
            } else {
                grant_files.push((context, file));
            }
        }
        let guest_policy = guest.as_ref().and(host.as_ref()).cloned();
        let bridge = match host {
            Some(policy) => {
                let mtu = if node.transports.tcp_only {
                    bee_core::packetizer::DEFAULT_INNER_MTU
                } else {
                    host_tun_mtu(crate::bind::discover().ok()
                        .and_then(|current| crate::bind::member_tun_mtu(&current, &binds, &bind_interfaces, &policy.tun_name)), host_ipv6)
                };
                let (tun, routes, tun_index) = bee_platform::host::open(policy, mtu)?;
                startup_stage("tun_open");
                last_host_mtu = Some(mtu);
                node.exclude_tun_pmtu(tun_index);
                node.transports.tun_mtu = tun.mtu();
                Bridge::host(tun, routes)
            }
            None => Bridge::default(),
        };
        let guest = guest.map(|(bind, budget)| {
            let policy = guest_policy.ok_or(Error::Guest(bee_core::GuestError::HostRequiresHostMode))?;
            super::guest::member::Member::open(node, bind, budget, policy)
        }).transpose()?;
        Ok((bridge, guest))
    })?;
    bridge.set_local_multicast(multicast);
    bridge.set_multicast_port(multicast_port);
    let tun_name = bridge.tun_name().map(str::to_owned);
    // 自有 TUN 属于硬禁止档：显式声明也不能把它当作出口。
    if let Some(name) = &tun_name
        && (bind_interfaces.iter().flatten().any(|bound| bound == name)
            || dynamic_bindings
                .as_ref()
                .is_some_and(|bindings| bindings.declares_interface(name)))
    {
        return Err(Error::Invalid("BIND_USES_OWN_TUN"));
    }
    let mut dns_published = super::dns::DnsPublisher::default();
    if let Some(address) = dns_bind {
        let server = super::dns::DnsServer::bind(address, super::dns::DnsZone::default()).await?;
        dns_published.publish(&node, &server, []);
        dns = Some(server);
    }
    if connectivity.needs_management() {
        let deadline = host_start + Duration::from_secs(5);
        let prepared: Result<bool> = async {
            loop {
                if Instant::now() >= deadline {
                    return Err(Error::ServiceRuntime(bee_core::ServiceRuntimeError::StartupTimeout));
                }
                let now = host_start.elapsed().as_millis() as u64;
                let wall = wall()?;
                node.poll(wall, now)?;
                if let Some(server) = &dns {
                    dns_published.publish(&node, server, []);
                }
                if let Some(permit) = &node.native_io.native { permit.check()?; }
                if bridge.prepare(&mut node, now)? {
                    if let Some(server) = &dns {
                        dns_published.publish(&node, server, []);
                    }
                    return Ok(true);
                }
                tokio::select! {
                    _ = stop_signal(&mut signals) => return Ok(false),
                    ready = node.ready() => ready?,
                    ready = std::future::poll_fn(|cx| bridge.poll_ready(cx)) => ready?,
                    _ = tokio::time::sleep(Duration::from_millis(5)) => {},
                }
            }
        }.await;
        if !prepared? {
            return bridge.close_host();
        }
    }
    let mut queued_command = None;
    let mut deferred_response: Option<(Result<bee_control_protocol::proto::Response>, Id, oneshot::Sender<bee_control_protocol::proto::Response>)> = None;
    let start = host_start;
    let mut proxies = std::collections::BTreeMap::<[u8; 16], ManagedProxy>::new();
    let mut exposures = std::collections::BTreeMap::<[u8; 16], ManagedExposure>::new();
    let mut retiring = RetiringProxies::default();
    let mut establishing = EstablishState::default();
    let mut udp_buffer = vec![[0; 65536]; crate::native::UDP_BATCH];
    let mut next_proxy_refresh = 0;
    let mut next_bind_refresh = 0;
    let mut network_changes = (!node.transports.tcp_only
        && (binds.iter().any(|a| !a.ip().is_loopback()) || dynamic_bindings.is_some()))
        .then(network::Changes::listen);
    let watch_binds = host_mode
        || network_changes.is_some()
        || dynamic_bindings.is_some()
        || bind_interfaces.iter().any(Option::is_some);
    let mut transit_writer = transit::Writer::default();
    let mut next_grant_refresh = 0;
    let mut next_rotation = 0;
    let mut stop = false;
    let mut transport = match tcp_config {
        None => None,
        Some(config) => match super::transport::Transport::open(&node, config) {
            Ok(transport) => Some(transport),
            Err(error) => {
                // A partially opened transport closes the shared capability before retirement.
                if let Some(permit) = &node.native_io.native {
                    permit.close();
                }
                let _ = node.poll(initial, 0);
                return Err(error);
            }
        },
    };
    let result: Result<()> = async {    // Defer optional I/O until transports open, and keep failed starts inside backend cleanup.
    let now = start.elapsed().as_millis() as u64;
    if host_mode && !node.transports.tcp_only && node.native_io.native.is_none() {
        node.crypto = std::sync::Arc::new(crate::crypto::Workers::new()?);
    }
    connectivity.start(&mut node, now)?;
    let publish_startup = |event: &str, node: &Node, wall| -> Result<()> {
        lifecycle::publish_ready(
            host_mode,
            event,
            node,
            tun_name.as_deref(),
            path_mode.as_str(),
            wall,
        )
    };
    let startup_wall = wall()?;
    let mut peering_route_seen = false;
    let mut ready = emit_startup(host_mode, &mut node, |node| bridge.prepare(node, now), |node, event| publish_startup(event, node, startup_wall))?;

        while !stop {
            inputs.check().await?;
            tokio::select! { biased; _ = stop_signal(&mut signals) => break, _ = std::future::ready(()) => {} }
            retiring.reap(false).await?;
            let now = start.elapsed().as_millis() as u64;
            let wall = wall()?;
            gateway_resolver.tick(&mut node, now);
            if now >= next_rotation && (!rotation_files.is_empty() || !issuer_files.is_empty()) && node.management_ready() {
                next_rotation = now.saturating_add(1000);
                if let Err(error) = node.refresh_issuer(&issuer_files, wall) { node.record_drop(error); }
                for (context, local, file, digest) in &mut rotation_files {
                    if let Err(error) = node.refresh_import(*context, wall) { node.record_drop(error); }
                    if let Err(error) = node.refresh_renewal(*context, local, wall) { node.record_drop(error); }
                    if let Some(link) = node.peering.dynamic_links.get(&context.bytes())
                        && link.local_grant.declaration != *digest {
                        match publish_rotation_grant(file, *digest, &link.local_grant) {
                            Ok(()) => *digest = link.local_grant.declaration,
                            Err(error) => node.record_drop(error),
                        }
                    }
                }
            }
            if now >= next_grant_refresh {
                transit_writer.flush(&mut node, &service_dir, false).await?;
                next_grant_refresh = now.saturating_add(5_000);
                for (context, file) in &grant_files {
                    if let Err(error) = refresh_grant_file(&mut node, *context, file, wall) {
                        node.record_drop(error);
                    }
                }
            }
            if watch_binds && now >= next_bind_refresh {
                next_bind_refresh = now.saturating_add(1_000);
                let current = crate::bind::discover();
                let (links_changed, active_binds, active_names) =
                    if let Some(bindings) = dynamic_bindings.as_mut() {
                        let changed = if let Ok(interfaces) = &current {
                            bindings.refresh(&mut node, interfaces, transport.is_none(), wall, now)
                        } else {
                            if bindings.has_interface_declaration() {
                                node.set_bind_stale(true);
                            }
                            bindings.publish_status(&mut node);
                            false
                        };
                        (changed, bindings.addresses(), bindings.names())
                    } else {
                        let changed = current.as_ref().is_ok_and(|interfaces| {
                            network::Bindings {
                                addresses: &mut binds,
                                names: &bind_interfaces,
                                automatic: automatic_binds,
                                literals: &literal_binds,
                            }
                            .refresh(&mut node, interfaces, transport.is_none(), wall, now)
                        });
                        (changed, binds.clone(), bind_interfaces.clone())
                    };
                if current.is_err()
                    && (bind_interfaces.iter().any(Option::is_some)
                        || dynamic_bindings
                            .as_ref()
                            .is_some_and(network::DynamicBindings::has_interface_declaration))
                {
                    node.set_bind_stale(true);
                }
                if links_changed {
                    #[cfg(feature = "connectivity-mapping")]
                    connectivity.refresh_mapping(&mut node, &active_binds, now);
                    node.invalidate_local_publication();
                    #[cfg(feature = "connectivity-dht")]
                    node.discovery_revoke_announcement();
                }
                if network_changes.as_mut().is_some_and(|watch| watch.poll(links_changed, wall, now)) {
                    node.transports.reset_path_mtu(now);
                    connectivity.network_changed(&mut node);
                    gateway_resolver.network_changed(now);
                    if let Err(error) = node.probe_all(wall, now) {
                        node.record_drop(error);
                    }
                }
                if !node.transports.tcp_only && let Some(name) = bridge.tun_name() {
                    let requested = host_tun_mtu(current.as_ref().ok()
                        .and_then(|current| crate::bind::member_tun_mtu(current, &active_binds, &active_names, name)), host_ipv6);
                    if last_host_mtu != Some(requested) {
                        node.transports.tun_mtu = bridge.refresh_owned_mtu(requested)?;
                        last_host_mtu = Some(requested);
                    }
                }
            }
            // A probe with no answer must not block the next attempt forever: the lab controller
            // expires half-open handshakes itself, and a native loop has no other mechanism.
            if node.expire_initial_handshakes(now) > 0 {
                let _ = emit(NodeEvent::HandshakeExpired);
            }
            if let Err(error) = node.poll_with_buffer(wall, now, &mut udp_buffer) {
                let recover = dynamic_bindings
                    .is_some()
                    .then(|| network::socket_error_refresh(&error))
                    .flatten();
                if let Some(refresh) = recover {
                    node.record_drop(error);
                    if refresh {
                        next_bind_refresh = 0;
                    }
                } else {
                    return Err(error);
                }
            }
            if let Some(server) = &dns {
                dns_published.publish(&node, server, running::dns_listeners(&node, &proxies));
            }
            #[cfg(feature = "connectivity-mapping")]
            connectivity.poll_mapping(&mut node, now).await;
            connectivity.poll(&mut node, now)?;
            node.check_host_routes()?;
            if node.native_io.native.as_ref().is_some_and(|permit| permit.check().is_err()) {
                return Err(Error::ServiceRuntime(bee_core::ServiceRuntimeError::NativeCapabilityClosed));
            }
            if node.management_pending() || node.service_pending() {
                pause_proxies(&proxies, &exposures);
                next_proxy_refresh = now;
            }
            // 已有连接、授权和路由已由本批 poll 更新。先收发业务包，再建立新连接。
            if transport.is_some() {
                node.transport_policy().check_alive()?;
            }
            if host_mode && !peering_route_seen && !node.peering_routes().is_empty() {
                startup_stage("peering_route_available");
                peering_route_seen = true;
            }
            if let Err(error) = bridge.pump(&mut node, wall, now) {
                let recover = dynamic_bindings
                    .is_some()
                    .then(|| network::socket_error_refresh(&error))
                    .flatten();
                if let Some(refresh) = recover {
                    node.record_drop(error);
                    if refresh {
                        next_bind_refresh = 0;
                    }
                } else {
                    return Err(error);
                }
            }
            if node.multicast_enabled() {
                node.multicast_tick(wall, now)?;
            }
            node.drain_egress(wall, now)?;
            for event in establish(&mut node, wall, now, &mut establishing) {
                // A closed stdout must not stop the next establishment attempt.
                let _ = emit(event);
            }
            if let Some(transport) = &mut transport {
                transport.tick(&mut node, wall, now)?;
            }
            node.poll_publications(wall, now)?;
            if !ready && node.kernel_route_version().is_some()
                && [false, true].into_iter().any(|v6| node.business_ip(node.id(), v6, wall).is_some())
            {
                node.resume_initial_requests(None, now);
                publish_startup("ready", &node, wall)?;
                ready = true;
            }
            rpc.tick(&mut node, wall, now).await;
            let mut context = super::mgmt_api::Context { node: &mut node, connectivity: &mut connectivity, wall, now,
                bridge: &bridge,
                running: Running::new(&mut proxies, &mut exposures, &mut retiring, host_mode, guest.as_ref()) };
            if let Some((reply, id, journal, key)) = rpc.poll_journal(&mut context).await {
                *stop_reply = Some(PendingStop::Management(Box::new(ManagementStop { reply, id, journal, key })));
                break;
            }
            node.bench_tick(now);
            if let Some(active) = &mut guest && let Err(error) = active.pump(&mut node, wall, now) {
                if let Err(cleanup) = active.close(&mut node, wall, now) {
                    let _ = emit(NodeEvent::GuestCleanupFailed {
                        reason: cleanup.to_string(),
                    });
                }
                guest = None;
                let _ = emit(NodeEvent::GuestHostDisabled {
                    reason: error.to_string(),
                });
            }
            if !node.management_pending() && !node.service_pending() && now >= next_proxy_refresh {
                maintain_proxies(&mut node, &mut proxies, wall, now);
                maintain_exposures(&mut node, &mut exposures, wall, now, &mut retiring);
                next_proxy_refresh = now.saturating_add(100);
            }

            if !node.service_pending()
                && let Some((response, id, reply)) = deferred_response.take()
            {
                let durable = node
                    .service_plane
                    .as_ref()
                    .map(|plane| plane.store.ensure_healthy())
                    .unwrap_or(Ok(()));
                let _ = reply.send(local_response(&id, durable.and(response)));
            }
            for _ in 0..16 {
                if node.service_pending() || deferred_response.is_some() { break; }
                let input = match queued_command.take().map(Ok).unwrap_or_else(|| inputs.receiver.try_recv()) {
                    Ok(Some(input)) => input,
                    Err(mpsc::error::TryRecvError::Empty) => break,
                    _ => return Err(Error::ServiceRuntime(bee_core::ServiceRuntimeError::ListenerStopped)),
                };
                let super::control::Request { decoded, reply, admin, mut subscription, trusted } = input;
                // 订阅连接的内部动作先于请求分派：它只由本机已认证连接构造，
                // 外部请求没有对应分支。已登记的后续拉取在这里消费；首帧登记继续走
                // 下面的 typed 分派，由 `handle` 建位置并用同一授权视图回帧。
                if matches!(
                    &subscription,
                    Some(super::control::Subscription::Next { .. })
                ) {
                    let Some(
                        next @ super::control::Subscription::Next { number, .. },
                    ) = subscription.take()
                    else {
                        continue;
                    };
                    {
                        let mut context = super::mgmt_api::Context { node: &mut node, connectivity: &mut connectivity, wall, now,
                            bridge: &bridge,
                            running: Running::new(&mut proxies, &mut exposures, &mut retiring, host_mode, guest.as_ref()) };
                        rpc.subscription(number, next, reply, &mut context);
                    }
                    continue;
                }
                let Some(decoded) = decoded else {
                    continue;
                };
                if let Some(parsed) = local::parse_decoded(&decoded, trusted || admin.is_some()) {
                    match parsed {
                        Err(response) => { let _ = reply.send(response); }
                        Ok(LocalRequest { id, command }) => {
                            let outcome = match command {
                                Command::Status => LocalOutcome::Immediate(local_response(
                                    &id,
                                    local_success(
                                        &id,
                                        member_status(&mut node, &bridge, wall, now),
                                     bee_control_protocol::proto::response::Outcome::LocalStatus),
                                )),
                                Command::Statistics => {
                                    let value = MemberStatistics::capture(&mut node, wall, now, statistics_mode);
                                    LocalOutcome::Immediate(local_response(&id, local_success(&id, Ok(value), bee_control_protocol::proto::response::Outcome::LocalStatistics)))
                                }
                                Command::Stop => {
                                    *stop_reply = Some(PendingStop::Local { reply, id });
                                    stop = true;
                                    break;
                                }
                                Command::BenchStart(params) => {
                                    let result = local::bench_peer(
                                        &params.target,
                                        |address| bridge.bench_resolve(&node, address, now),
                                    )
                                    .and_then(|peer| {
                                        local::bench_start(
                                            &mut node,
                                            peer,
                                            params.channel.as_deref(),
                                            now,
                                        )
                                    });
                                    LocalOutcome::Immediate(local_response(
                                        &id,
                                        local_success(&id, result, bee_control_protocol::proto::response::Outcome::LocalBenchStart),
                                    ))
                                }
                                Command::BenchStatus(run_id) => {
                                    let result = local::bench_status(&node, run_id);
                                    LocalOutcome::Immediate(local_response(
                                        &id,
                                        local_success(&id, result, bee_control_protocol::proto::response::Outcome::LocalBenchStatus),
                                    ))
                                }
                                Command::ConfigSubmit(params) => LocalOutcome::Deferred(local_success(
                                    &id,
                                    local::config_submit(&mut node, &params, wall, now),
                                 bee_control_protocol::proto::response::Outcome::LocalConfigSubmit)),
                                Command::ConfigStatus => LocalOutcome::Deferred(local_success(
                                    &id,
                                    local::config_status(&node),
                                 bee_control_protocol::proto::response::Outcome::LocalConfigStatus)),
                                Command::Stun(params) => LocalOutcome::Deferred(local_success(
                                    &id,
                                    local::stun(&mut node, &params, now),
                                 bee_control_protocol::proto::response::Outcome::LocalStun)),
                                Command::StunStatus => LocalOutcome::Deferred(local_success(
                                    &id,
                                    Ok(local::stun_status(&mut node, now)),
                                 bee_control_protocol::proto::response::Outcome::LocalStunStatus)),
                                #[cfg(feature = "connectivity-dht")]
                                Command::DhtSeedsRefresh => LocalOutcome::Deferred(local_success(
                                    &id,
                                    local::dht_seeds_refresh(&mut node),
                                 bee_control_protocol::proto::response::Outcome::LocalDhtSeedsRefresh)),
                                #[cfg(feature = "connectivity-dht")]
                                Command::DhtSecretRotate(params) => LocalOutcome::Deferred(local_success(
                                    &id,
                                    local::dht_secret_rotate(&mut node, &params),
                                 bee_control_protocol::proto::response::Outcome::LocalDhtSecretRotate)),
                                Command::Disconnect(params) => LocalOutcome::Deferred(local_success(
                                    &id,
                                    local::disconnect(&mut node, &params, wall, now),
                                 bee_control_protocol::proto::response::Outcome::LocalDisconnect)),
                                Command::Definition(params) => LocalOutcome::Deferred(local_success(
                                    &id,
                                    local::definition(&mut node, &params, wall, now),
                                 bee_control_protocol::proto::response::Outcome::LocalDefinition)),
                                Command::Instance(params) => LocalOutcome::Deferred(local_success(
                                    &id,
                                    local::instance(&mut node, &params, wall, now),
                                 bee_control_protocol::proto::response::Outcome::LocalInstance)),
                                Command::Policy(params) => LocalOutcome::Deferred(local_success(
                                    &id,
                                    local::policy(&mut node, &params, wall, now),
                                 bee_control_protocol::proto::response::Outcome::LocalPolicy)),
                                Command::Candidates(params) => LocalOutcome::Deferred(local_success(
                                    &id,
                                    local::candidates(&mut node, &params, wall, now),
                                 bee_control_protocol::proto::response::Outcome::LocalCandidates)),
                                Command::Proxy(params) => {
                                    let mut running = Running::new(
                                        &mut proxies,
                                        &mut exposures,
                                        &mut retiring,
                                        host_mode,
                                        guest.as_ref(),
                                    );
                                    let result = running
                                        .bind_proxy(&mut node, params.service.0, params.ipv6, wall, now)
                                        .map(|listen| LocalProxyStarted {
                                            listen,
                                            service: params.service,
                                        });
                                    LocalOutcome::Deferred(local_success(&id, result, bee_control_protocol::proto::response::Outcome::LocalProxy))
                                }
                                Command::StopProxy(params) => {
                                    let mut running = Running::new(
                                        &mut proxies,
                                        &mut exposures,
                                        &mut retiring,
                                        host_mode,
                                        guest.as_ref(),
                                    );
                                    let result = if running.stop_proxy(params.service.0) {
                                        Ok(LocalProxyStopped {
                                            service: params.service,
                                        })
                                    } else {
                                        Err(Error::Rpc(RpcFailure::NotFound))
                                    };
                                    LocalOutcome::Deferred(local_success(&id, result, bee_control_protocol::proto::response::Outcome::LocalStopProxy))
                                }
                                Command::ProxyStatus(params) => {
                                    let result = proxies
                                        .get(&params.service.0)
                                        .map(|entry| {
                                            let stats = entry.proxy.stats();
                                            LocalProxyStatus {
                                                active: stats.active,
                                                bytes: stats.bytes,
                                                accepted: stats.accepted,
                                                rejected: stats.rejected,
                                                selections: stats.backend_selections,
                                                healthy: stats.healthy_backends,
                                                backends: stats
                                                    .backends
                                                    .into_iter()
                                                    .map(|backend| LocalProxyBackend {
                                                        addr: backend.addr,
                                                        healthy: backend.healthy,
                                                        selected: backend.selected,
                                                    })
                                                    .collect(),
                                            }
                                        })
                                        .ok_or(Error::Rpc(RpcFailure::NotFound));
                                    LocalOutcome::Deferred(local_success(&id, result, bee_control_protocol::proto::response::Outcome::LocalProxyStatus))
                                }
                                Command::GuestResource(params) => LocalOutcome::Deferred(
                                    local_success(&id, Ok(local::guest_resource(&node, &params)), bee_control_protocol::proto::response::Outcome::LocalGuestResource),
                                ),
                                Command::GuestGrant(params) => LocalOutcome::Deferred(local_success(
                                    &id,
                                    local::guest_grant(&mut node, &params, wall, now),
                                 bee_control_protocol::proto::response::Outcome::LocalGuestGrant)),
                                Command::GuestBundle(params) => LocalOutcome::Deferred(local_success(
                                    &id,
                                    local::guest_bundle(&mut node, &params, wall, now),
                                 bee_control_protocol::proto::response::Outcome::LocalGuestBundle)),
                                Command::GuestStatus => {
                                    let status = guest
                                        .as_ref()
                                        .map(|active| active.status())
                                        .unwrap_or_else(|| LocalGuestStatus::Disabled {
                                            enabled: false,
                                            bindings: Vec::new(),
                                        });
                                    LocalOutcome::Deferred(local_success(&id, Ok(status), bee_control_protocol::proto::response::Outcome::LocalGuestStatus))
                                }
                                Command::ExposureLease(params) => LocalOutcome::Deferred(local_success(
                                    &id,
                                    local::exposure_lease(&mut node, &params, wall, now),
                                 bee_control_protocol::proto::response::Outcome::LocalExposureLease)),
                                Command::Expose(params) => {
                                    let result = if !exposure_enabled {
                                        Err(Error::Service(bee_core::ServiceError::ExposureDisabled))
                                    } else {
                                        let mut running = Running::new(
                                            &mut proxies,
                                            &mut exposures,
                                            &mut retiring,
                                            host_mode,
                                            guest.as_ref(),
                                        );
                                        running
                                            .bind_exposure(&mut node, params.exposure.0, None, wall, now)
                                            .map(|listen| LocalExposed {
                                                exposure: params.exposure,
                                                listen,
                                            })
                                    };
                                    LocalOutcome::Deferred(local_success(&id, result, bee_control_protocol::proto::response::Outcome::LocalExpose))
                                }
                                Command::ExposureStatus(params) => {
                                    let status = exposures.get(&params.exposure.0).map_or(
                                        LocalExposureStatus::Stopped {
                                            listening: false,
                                            active: 0,
                                        },
                                        |entry| {
                                            let stats = entry.proxy.stats();
                                            LocalExposureStatus::Listening {
                                                listening: true,
                                                active: stats.active,
                                                accepted: stats.accepted,
                                                rejected: stats.rejected,
                                                bytes: stats.bytes,
                                                selections: stats.backend_selections,
                                            }
                                        },
                                    );
                                    LocalOutcome::Deferred(local_success(&id, Ok(status), bee_control_protocol::proto::response::Outcome::LocalExposureStatus))
                                }
                                Command::StopExposure(params) => {
                                    let result = if retire_exposure(
                                        &mut exposures,
                                        &mut retiring,
                                        params.exposure.0,
                                    ) {
                                        Ok(LocalExposureStopped {})
                                    } else {
                                        Err(Error::Rpc(RpcFailure::NotFound))
                                    };
                                    LocalOutcome::Deferred(local_success(&id, result, bee_control_protocol::proto::response::Outcome::LocalStopExposure))
                                }
                                Command::Withdraw(params) => LocalOutcome::Deferred(local_success(
                                    &id,
                                    local::withdraw(&mut node, &params, wall, now),
                                 bee_control_protocol::proto::response::Outcome::LocalWithdraw)),
                                Command::Revoke(params) => LocalOutcome::Deferred(local_success(
                                    &id,
                                    local::revoke(&mut node, &params, wall, now),
                                 bee_control_protocol::proto::response::Outcome::LocalRevoke)),
                            };
                            match outcome {
                                LocalOutcome::Immediate(response) => {
                                    let _ = reply.send(response);
                                }
                                LocalOutcome::Deferred(result) => {
                                    if node.management_pending() || node.service_pending() {
                                        pause_proxies(&proxies, &exposures);
                                        next_proxy_refresh = now;
                                    }
                                    if node.service_pending() {
                                         if matches!(&result, Err(Error::Rpc(RpcFailure::ServiceCommitBusy))) {
                                            queued_command = Some(Some(super::control::Request {
                                                decoded: Some(decoded),
                                                reply,
                                                admin,
                                                trusted,
                                                subscription: None,
                                            }));
                                        } else {
                                            deferred_response = Some((result, id, reply));
                                        }
                                        break;
                                    }
                                    let _ = reply.send(local_response(&id, result));
                                }
                            }
                        }
                    }
                    continue;
                }
                if let Some(request) = super::mgmt_api::parse_decoded(&decoded, admin.is_some()) {
                    match request {
                        Err(response) => { let _ = reply.send(response); }
                        Ok(request) => {
                            let mut context = super::mgmt_api::Context { node: &mut node, connectivity: &mut connectivity, wall, now,
                                bridge: &bridge,
                                running: Running::new(&mut proxies, &mut exposures, &mut retiring, host_mode, guest.as_ref()) };
                            if let Some((reply, id, journal, key)) = rpc.handle(request, reply, admin, subscription, &mut context) {
                                *stop_reply = Some(PendingStop::Management(Box::new(ManagementStop { reply, id, journal, key })));
                                stop = true;
                                break;
                            }
                        }
                    }
                    continue;
                }
                let _ = reply.send(super::control::error(
                    None::<String>,
                    "INVALID_ARGUMENT",
                    "Invalid request",
                ));
            }
            if stop { break; }
            let commands_enabled = queued_command.is_none() && deferred_response.is_none() && !node.service_pending();
            let mut delay = if node.bench.running() {
                bridge.maintenance_delay().min(Duration::from_millis(10))
            } else {
                bridge.maintenance_delay()
            };
            if let Some(egress) = node.egress_delay(now) {
                delay = delay.min(egress);
            };
            if node.multicast_enabled() {
                delay = delay.min(Duration::from_millis(50));
            }
            if let Some(server) = &dns {
                dns_published.publish(&node, server, running::dns_listeners(&node, &proxies));
            }
            let next_command = tokio::select! {
                biased;
                _ = stop_signal(&mut signals) => { break; },
                command = inputs.receiver.recv(), if commands_enabled => Some(command.flatten()),
                ready = std::future::poll_fn(|cx| {
                let mut readiness = crate::runtime::Readiness::default();
                readiness.add(node.poll_ready(cx).map(|result| result.map_err(|error| std::io::Error::other(error.to_string()))));
                if network_changes.as_mut().is_some_and(|watch| watch.notified(cx, now, &mut node)) {
                    next_bind_refresh = 0;
                    readiness.add(std::task::Poll::Ready(Ok(())));
                }
                readiness.add(bridge.poll_ready(cx));
                if let Some(transport) = &mut transport {
                    readiness.add(transport.poll_ready(cx));
                }
                if let Some(guest) = &mut guest {
                    readiness.add(guest.poll_ready(cx));
                }
                readiness.finish()
                }) => { ready?; None },
                // 每批都有固定的工作量上限；就绪的业务 I/O 优先，未就绪时直接推进测速。
                _ = tokio::task::yield_now(), if bridge.delivery_pending() || node.bench.sending() || node.egress_ready_now(now) => None,
                _ = tokio::time::sleep(delay) => None,
            };
            if next_command.is_some() { queued_command = next_command; }
        }
        Ok(())
    }.await;
    let relay_cleanup = node.stop_kernel_relay(wall().unwrap_or(initial), start.elapsed().as_millis() as u64);
    let endpoint_cleanup = node.stop_kernel_endpoint(wall().unwrap_or(initial), start.elapsed().as_millis() as u64);
    // 先结束本节点所有计算任务，再释放运输与主机设备。
    node.crypto = Default::default();
    let dns_cleanup = match dns.take() {
        Some(server) => server.shutdown().await.map_err(Error::from),
        None => Ok(()),
    };
    rpc.cancel_waiters();
    inputs.stop_accepting();
    rpc.shutdown_journal().await;
    let reload_cleanup = rpc.shutdown_reload().await;
    // TCP teardown closes the shared Native permit; release owned backends before that.
    let connectivity_cleanup = super::connectivity::shutdown(&mut node).await;
    connectivity_closed = true;
    let guest_cleanup = guest.as_mut().map_or(Ok(()), |active| {
        active.close(&mut node, wall().unwrap_or(initial), start.elapsed().as_millis() as u64)
    });
    let host_cleanup = bridge.close_host();
    if let Some(transport) = &mut transport {
        transport.close_async().await;
        // Retire native Node state only after every owned connect result and task is gone.
        let _ = node.poll(
            wall().unwrap_or(initial),
            start.elapsed().as_millis() as u64,
        );
    }
    for entry in exposures.values() { entry.proxy.cancel(); }
    for entry in proxies.values() { entry.proxy.cancel(); }
    let mut proxy_cleanup = Ok(());
    for entry in exposures.values() { proxy_cleanup = proxy_cleanup.and(entry.proxy.close_async().await.map_err(Error::from)); }
    for entry in proxies.values() { proxy_cleanup = proxy_cleanup.and(entry.proxy.close_async().await.map_err(Error::from)); }
    drop(exposures);
    drop(proxies);
    proxy_cleanup = proxy_cleanup.and(retiring.reap(true).await);
    let transit_cleanup = transit_writer.flush(&mut node, &service_dir, true).await;
    let service_cleanup = node.shutdown_service().await.and(transit_cleanup);
    service_closed = true;
    if let Some((response, id, reply)) = deferred_response {
        let response = match &service_cleanup {
            Ok(()) => response,
            Err(_) => Err(Error::Rpc(RpcFailure::ServicePersistenceFailed)),
        };
        let _ = reply.send(local_response(&id, response));
    }
    result.and(dns_cleanup)?;
    relay_cleanup?;
    endpoint_cleanup?;
    reload_cleanup?;
    connectivity_cleanup?;
    host_cleanup?;
    guest_cleanup?;
    proxy_cleanup?;
    service_cleanup?;
    let now = start.elapsed().as_millis() as u64;
    stopped_event = Some(NodeEvent::StoppedDetailed(Box::new(
        crate::service::event::StoppedDetails {
            scheduler: scheduler_status(&node, now, &node.mesh_path_views(now)),
            path_metrics_total: node.resources().path_metrics,
            path_metrics_report_limit: 64,
            path_metrics: path_metrics(&node),
            bridge: bridge.stats.clone(),
            egress: node.egress_stats(now),
            multicast: node.multicast_status(now),
            mesh: mesh_status(&node),
        },
    )));
    Ok(())
    }.await;
    let dns_cleanup = match dns.take() {
        Some(server) => server.shutdown().await.map_err(Error::from),
        None => Ok(()),
    };
    inputs.stop_accepting();
    rpc.shutdown_journal().await;
    let reload_cleanup = rpc.shutdown_reload().await;
    // Also run on failures during startup after service state has been opened.
    let cleanup = if service_closed {
        Ok(())
    } else {
        node.shutdown_service().await
    };
    let connectivity_cleanup = if connectivity_closed {
        Ok(())
    } else {
        super::connectivity::shutdown(&mut node).await
    };
    if let Some(permit) = &node.native_io.native {
        permit.close();
        let _ = node.poll(wall().unwrap_or(initial), 0);
    }
    let management_cleanup = node.shutdown_management().await;
    outcome
        .and(reload_cleanup)
        .and(cleanup)
        .and(connectivity_cleanup)
        .and(management_cleanup)
        .and(dns_cleanup)?;
    if let Some(event) = stopped_event {
        let _ = emit(event);
    }
    Ok(())
}

#[cfg(test)]
#[path = "runtime_api_tests.rs"]
mod api_tests;
#[cfg(test)]
mod tests {
    use super::{
        lifecycle::{first_start_marker, rollback_first_start},
        member_config::{parse_aggregate, parse_path_mode},
        *,
    };
    use crate::fs::read_protected as protected;
    use crate::member_control::EncodedBody;
    use bee_core::membership::{TICKET_LEN, TicketClaims};
    use bee_local_config::identity;
    use std::path::PathBuf;

    fn run_userspace(config: &Path, policy: Option<&Path>) -> Result<()> {
        run(RunOptions {
            config,
            policy,
            mode: Mode::Userspace,
            trace_startup: false,
        })
    }

    #[test]
    fn host_tun_mtu_respects_inner_family_and_unknown_capacity() {
        assert_eq!(host_tun_mtu(Some(1208), false), 1208);
        assert_eq!(host_tun_mtu(Some(1188), true), 1280);
        assert_eq!(host_tun_mtu(Some(1428), true), 1428);
        assert_eq!(host_tun_mtu(None, false), 1280);
    }

    #[test]
    fn scheduler_device_uses_actual_udp_socket_binding() {
        use bee_core::transport::TransportKind::{Tcp4, Udp4};
        use std::os::fd::AsRawFd;
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let local = socket.local_addr().unwrap();
        assert_eq!(bound_device(Some(&socket), Udp4, local), None);
        assert_eq!(bound_device(None, Udp4, local), None);
        // SAFETY: socket 和 NUL 结尾的设备名在调用期间有效。
        let result = unsafe {
            libc::setsockopt(
                socket.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_BINDTODEVICE,
                c"lo".as_ptr().cast(),
                3,
            )
        };
        if result == 0 {
            assert_eq!(bound_device(Some(&socket), Udp4, local).as_deref(), Some("lo"));
            assert_eq!(bound_device(Some(&socket), Udp4, "0.0.0.0:1".parse().unwrap()), None);
            assert_eq!(bound_device(Some(&socket), Tcp4, local), None);
        }
    }

    #[test]
    fn scheduler_mode_is_explicit_and_does_not_enable_aggregation() {
        use bee_path::manager::ScheduleMode;
        let config = member_config::fixture_value;
        assert_eq!(parse_path_mode(None).unwrap(), ScheduleMode::Failover);
        assert_eq!(
            parse_path_mode(Some(&config(json!("flow_balance")))).unwrap(),
            ScheduleMode::FlowBalance
        );
        assert_eq!(
            parse_path_mode(Some(&config(json!("aggregate")))).unwrap(),
            ScheduleMode::Aggregate
        );
        assert!(parse_aggregate(None, ScheduleMode::Aggregate).is_err());
        assert!(parse_aggregate(None, ScheduleMode::Failover).unwrap().is_none());
        for invalid in [json!(true), json!(""), json!(null)] {
            assert!(parse_path_mode(Some(&config(invalid))).is_err());
        }
        let aggregate = config(json!({"source":"172.29.1.1","destination":"172.29.1.2",
            "source_port":20000,"destination_port":8080,
            "capacity_bps":[1500000,1500000],"latency_us":[10000,10000]}));
        assert_eq!(
            parse_aggregate(Some(&aggregate), ScheduleMode::Aggregate)
                .unwrap()
                .unwrap()
                .flow
                .protocol,
            6
        );
        assert!(parse_aggregate(Some(&aggregate), ScheduleMode::FlowBalance).is_err());
        let mut bad_config = aggregate.clone();
        bad_config["latency_us"] = config(json!([100]));
        assert!(parse_aggregate(Some(&bad_config), ScheduleMode::Aggregate).is_err());
        bad_config = aggregate;
        bad_config["source_port"] = config(json!(65536));
        assert!(parse_aggregate(Some(&bad_config), ScheduleMode::Aggregate).is_err());
    }
    #[test]
    fn fixed_ids_commands_and_body_sizes_are_bounded() {
        assert!(decode::<16>(&"ab".repeat(16)).is_ok());
        for h in ["AB".repeat(16), "ff".repeat(17), "zz".repeat(16)] {
            assert!(decode::<16>(&h).is_err());
        }
        assert!(keys(&json!({"op":"status","extra":1}), &["op"]).is_err());
        assert!(EncodedBody("f".to_owned()).decode(625).is_err());
        assert!(EncodedBody("ab".repeat(626)).decode(625).is_err());
    }
    // Re-sign the live UDP4 adjacency for the other transports to exercise the status
    // JSON contract without setting up native carriers.
    fn seed_status_links(lab: &mut crate::autonomy::tests::Lab, wall: u64, now: u64) {
        use bee_core::{
            topology::{Body, Record},
            transport::TransportKind::*,
        };
        let [peer, local] = lab.nodes.as_mut_slice() else {
            unreachable!("two-node status lab");
        };
        let enrollment = local.enrollment.as_mut().unwrap();
        let topology = &mut enrollment.autonomy.topology;
        for record in topology.records(wall, now) {
            if !matches!(
                record.body,
                Body::Link {
                    transport: Udp4,
                    up: true,
                    ..
                }
            ) {
                continue;
            }
            let signer = if record.id() == peer.id() {
                &peer.identity
            } else {
                &local.identity
            };
            for kind in [Udp6, Tcp4, Tcp6] {
                let mut body = record.body.clone();
                let Body::Link { transport, .. } = &mut body else {
                    unreachable!("selected an up link");
                };
                *transport = kind;
                let link = Record::sign(body, signer, record.network, record.sequence, wall, wall + 20).unwrap();
                topology.insert(link, &enrollment.members, wall, now).unwrap();
            }
        }
    }

    #[test]
    fn status_diagnostics_report_only_real_neighbors_and_emit_nothing() {
        let mut lab = crate::autonomy::tests::Lab::new(2);
        // Before any handshake nothing may be reported as a ready Neighbor, Hop epoch or Path.
        assert!(
            diagnostics(&lab.nodes[0], 0, &lab.nodes[0].mesh_path_views(0))
                .unwrap()
                .neighbors
                .is_empty()
        );
        let view = diagnostics(&lab.nodes[1], 0, &lab.nodes[1].mesh_path_views(0)).unwrap();
        // A configured bootstrap is known, not yet authenticated or return-validated.
        let seeded = &view.neighbors;
        assert_eq!(seeded.len(), 1);
        assert!(!seeded[0].hop_epoch_installed);
        assert_eq!(seeded[0].live_validated_tuples, 0);
        assert_eq!(view.tcp_carriers, 0);
        assert_eq!(view.resources.hop_epochs, 0);
        assert_eq!(view.resources.paths, 0);
        lab.pump(0, 5000);
        seed_status_links(&mut lab, 1005, 5000);
        let remote = lab.nodes[0].id();
        lab.nodes[1].peer_names.insert(remote, "work".to_owned());
        assert!(peer_status(&lab.nodes[1]).contains(&PeerStatus {
            node: remote,
            name: Some("work".into()),
        }));
        let node = &lab.nodes[1];
        let sent = (
            node.stats.udp_sent_frames,
            node.stats.tcp_sent_frames,
            node.stats.stun_requests,
        );
        let (members, paths, sessions) = (
            node.trust.members.len(),
            node.path_runtime.paths.path_count(),
            node.session_count(),
        );
        let view = diagnostics(node, 5000, &node.mesh_path_views(5000)).unwrap();
        let TopologyStatus::Enabled(topology) = topology_view(node, 1005, 5000).unwrap() else {
            panic!("topology should be enabled");
        };
        let mut peers = [hex(&lab.nodes[0].id()), hex(&node.id())];
        peers.sort();
        assert_eq!(topology.links.len(), 4);
        for (link, transport) in topology.links.iter().zip(["udp4", "udp6", "tcp4", "tcp6"]) {
            assert_eq!(hex(&link.a), peers[0]);
            assert_eq!(hex(&link.b), peers[1]);
            assert_eq!(link.transport, transport);
        }
        assert_eq!(node.stats.udp_sent_frames, sent.0, "a status read must not send");
        assert_eq!(node.stats.tcp_sent_frames, sent.1);
        assert_eq!(node.stats.stun_requests, sent.2);
        assert_eq!(node.trust.members.len(), members);
        assert_eq!(node.path_runtime.paths.path_count(), paths);
        assert_eq!(node.session_count(), sessions);
        assert_eq!(view.bind, node.addresses().unwrap());
        let reported = &view.neighbors;
        assert_eq!(
            reported.iter().map(|n| hex(&n.peer)).collect::<Vec<_>>(),
            node.transports
                .neighbors
                .keys()
                .map(|peer| hex(peer))
                .collect::<Vec<_>>()
        );
        for (reported, (peer, neighbor)) in reported.iter().zip(&node.transports.neighbors) {
            assert_eq!(reported.hop_epoch_installed, node.neighbor_epoch(*peer).is_some());
            assert_eq!(
                reported.live_validated_tuples,
                neighbor.validated.values().filter(|until| **until > 5000).count()
            );
        }
        assert!(reported.iter().any(|n| n.hop_epoch_installed));
        assert!(reported.iter().any(|n| n.live_validated_tuples > 0));
    }
    #[test]
    fn exposure_rejects_lab_public_and_mismatched_native_context_before_io() {
        use bee_core::service::exposure::Lease;
        let mut nodes = crate::experiment::setup_hop(2, &[], false).unwrap();
        let plan = super::super::exposure::Plan {
            object: [1; 32],
            lease: Lease {
                id: [2; 16],
                service: [3; 16],
                listen: "192.0.2.1:49001".parse().unwrap(),
                sources: vec![],
                connection_limit: 1,
                rate: 1024,
                policy_head: [4; 32],
                public_bind: true,
            },
            backends: vec!["127.0.0.1:49002".parse().unwrap()],
            deadline: 1000,
            expires: 1000,
        };
        assert!(matches!(
            exposure_proxy(&nodes[0], &plan),
            Err(Error::Service(
                bee_core::ServiceError::ServiceExposureRealNetworkPermitRequired
            ))
        ));
        let unrelated = crate::permit::tests::with_synthetic_native(&mut nodes[1], &[], |node| {
            node.native_io.native.as_ref().unwrap().clone()
        });
        nodes[0].native_io.native = Some(unrelated);
        assert!(matches!(
            exposure_proxy(&nodes[0], &plan),
            Err(Error::Service(bee_core::ServiceError::ExposureNativeContextMismatch))
        ));
        nodes[0].native_io.native = None;
        crate::permit::tests::with_synthetic_native(&mut nodes[0], &[], |node| {
            let network = node.trust.network;
            node.trust.network = [0; 6];
            assert!(matches!(
                exposure_proxy(node, &plan),
                Err(Error::Service(bee_core::ServiceError::ExposureNativeContextMismatch))
            ));
            node.trust.network = network;
            node.native_io.native.as_ref().unwrap().close();
            assert!(matches!(
                exposure_proxy(node, &plan),
                Err(Error::Io(error)) if error.kind() == std::io::ErrorKind::PermissionDenied
            ));
        });
    }
    struct Dir(PathBuf);
    impl Dir {
        fn new() -> Self {
            let n = u64::from_be_bytes(bee_core::random().unwrap());
            let name = format!("m-{n:x}");
            let path = std::env::temp_dir().join(name);
            std::fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
            Self(path)
        }
    }
    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    fn write_protected(path: &Path, bytes: &[u8]) {
        std::fs::write(path, bytes).unwrap();
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    #[test]
    fn protected_rejects_fifo_without_writer_and_keeps_regular_file_readable() {
        let dir = Dir::new();
        std::fs::set_permissions(&dir.0, std::fs::Permissions::from_mode(0o700)).unwrap();
        let file = dir.0.join("ticket");
        write_protected(&file, b"protected test data");
        assert_eq!(protected(&file, TICKET_LEN).unwrap(), b"protected test data");
        let fifo = dir.0.join("fifo");
        let name = std::ffi::CString::new(fifo.as_os_str().as_encoded_bytes()).unwrap();
        // SAFETY: name is a live NUL-terminated path inside the test-owned directory.
        assert_eq!(unsafe { libc::mkfifo(name.as_ptr(), 0o600) }, 0);
        std::fs::set_permissions(&fifo, std::fs::Permissions::from_mode(0o600)).unwrap();
        let started = Instant::now();
        assert!(matches!(
            protected(&fifo, TICKET_LEN),
            Err(Error::Decode(bee_core::DecodeError::InvalidValue {
                field: "protected file",
                reason: "not a protected regular file or exceeds the size limit",
            }))
        ));
        assert!(started.elapsed() < Duration::from_secs(1));
        assert_eq!(protected(&file, TICKET_LEN).unwrap(), b"protected test data");
    }
    fn member_peering_fixture(dir: &Dir) -> (Value, Value) {
        let local = identity::create(&dir.0.join("node.id")).unwrap();
        let root = Identity::generate().unwrap();
        let remote_root = Identity::generate().unwrap();
        let remote_gateway = Identity::generate().unwrap();
        let now = wall().unwrap();
        let ticket = Ticket::sign(
            TicketClaims {
                network: [7; 6],
                subject: local.public(),
                revision: 1,
                not_before: now.saturating_sub(1),
                expires: now + 600,
                data: true,
                relay: true,
                revoked: false,
            },
            &root,
        )
        .unwrap();
        write_protected(&dir.0.join("node.ticket"), &ticket.encode().unwrap());
        let config = json!({
            "identity_file": dir.0.join("node.id"), "ticket_file": dir.0.join("node.ticket"),
            "roots": [hex(&root.public())], "state_dir": dir.0,
            "bind": ["127.0.0.1:0"], "bootstraps": [], "initialize": true,
            "control_socket": dir.0.join("control.sock"),
            "management": {"state_file": dir.0.join("management.state"),
                "root": hex(&root.public()), "epoch": 1, "realm": hex(&[1; 16])},
        });
        let mapping = json!({
            "local_gateway": hex(&local.id()), "remote_gateway": hex(&remote_gateway.id()),
            "remote_network": hex(&[8; 6]), "remote_authority": hex(&remote_root.public()),
            "endpoints": ["127.0.0.2:51820"],
            "export_prefixes": ["10.2.0.0/24"], "import_prefixes": ["10.1.0.0/24"],
        });
        (config, mapping)
    }

    fn write_member_peering_fixture(dir: &Dir, config: &Value) -> PathBuf {
        let path = dir.0.join("member.toml");
        write_protected(&path, toml_edit::ser::to_string(config).unwrap().as_bytes());
        path
    }

    #[test]
    fn offline_member_starts_without_physical_listener_and_stops() {
        let dir = Dir::new();
        let (mut config, _) = member_peering_fixture(&dir);
        config["bind"] = json!(["203.0.113.254:51830"]);
        let path = write_member_peering_fixture(&dir, &config);
        let socket = dir.0.join("control.sock");
        crate::runtime::handle().block_on(async {
            use tokio::signal::unix::{SignalKind, signal};
            let signals = Signals {
                interrupt: signal(SignalKind::interrupt()).unwrap(),
                terminate: signal(SignalKind::terminate()).unwrap(),
            };
            let client = async {
                while !socket.exists() {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
                let status = crate::local_control::fixture::client(
                    &socket,
                    r#"{"v":1,"id":"offline","method":"node.status","params":{}}"#,
                )
                .await
                .unwrap();
                let result = &status["result"];
                assert_eq!(result["transport"]["state"], "offline");
                assert_eq!(result["transport"]["waiting"][0]["reason"], "BIND_ADDRESS_UNAVAILABLE");
                assert_eq!(result["bind"], json!([]));
                let stopped = crate::local_control::fixture::client(
                    &socket,
                    r#"{"v":1,"id":"stop","method":"local.stop","params":{}}"#,
                )
                .await
                .unwrap();
                assert_eq!(stopped["result"], json!({}));
                result.clone()
            };
            let (daemon, _) = tokio::time::timeout(Duration::from_secs(5), async {
                tokio::join!(serve(&path, None, signals, Mode::Userspace), client)
            })
            .await
            .unwrap();
            daemon.unwrap();
        });
    }

    fn userspace_peering_status(dir: &Dir, config: &Value) -> Value {
        let path = write_member_peering_fixture(dir, config);
        let socket = dir.0.join("control.sock");
        crate::runtime::handle().block_on(async {
            use tokio::signal::unix::{SignalKind, signal};
            let signals = Signals {
                interrupt: signal(SignalKind::interrupt()).unwrap(),
                terminate: signal(SignalKind::terminate()).unwrap(),
            };
            let client = async {
                while !socket.exists() {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
                let status = crate::local_control::fixture::client(
                    &socket,
                    r#"{"v":1,"id":"status","method":"local.status","params":{}}"#,
                )
                .await
                .unwrap()["result"]
                    .clone();
                let typed = crate::local_control::fixture::client(
                    &socket,
                    r#"{"v":1,"id":"peering","method":"node.status","params":{}}"#,
                )
                .await
                .unwrap();
                assert_eq!(typed["result"]["peering"], status["peering"]);
                assert_eq!(typed["result"]["peers"], status["peers"]);
                // 两次查询之间计数可变，检查公开字段和类型。
                let resources = &typed["result"]["resources"];
                for key in status["diagnostics"]["resources"].as_object().unwrap().keys() {
                    assert!(resources[key].is_u64(), "{key}");
                }
                crate::local_control::fixture::client(
                    &socket,
                    r#"{"v":1,"id":"stop","method":"local.stop","params":{}}"#,
                )
                .await
                .unwrap();
                status
            };
            let (daemon, status) = tokio::time::timeout(Duration::from_secs(5), async {
                tokio::join!(serve(&path, None, signals, Mode::Userspace), client)
            })
            .await
            .unwrap();
            daemon.unwrap();
            status
        })
    }

    #[test]
    fn userspace_start_without_peering_keeps_the_peering_store_absent() {
        let dir = Dir::new();
        let (mut config, _) = member_peering_fixture(&dir);
        config["peers"] = json!({"01".repeat(32): "work"});
        let status = userspace_peering_status(&dir, &config);
        assert_eq!(status["peering"], json!({"configured":false,"mappings":[]}));
        assert_eq!(status["members"], 1);
        assert!(
            !dir.0
                .join("service")
                .read_dir()
                .unwrap()
                .any(|entry| { entry.unwrap().file_name().as_encoded_bytes().starts_with(b"peering-") })
        );
    }

    #[test]
    fn userspace_start_configures_gateway_from_enrollment_and_private_service_state() {
        let dir = Dir::new();
        let (mut config, mut mapping) = member_peering_fixture(&dir);
        let remote_udp = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        remote_udp.set_read_timeout(Some(Duration::from_secs(1))).unwrap();
        mapping["endpoints"] = json!([remote_udp.local_addr().unwrap()]);
        let local_gateway = decode(mapping["local_gateway"].as_str().unwrap()).unwrap();
        let remote_gateway = decode(mapping["remote_gateway"].as_str().unwrap()).unwrap();
        let local_root = decode(config["roots"][0].as_str().unwrap()).unwrap();
        let peer_trust =
            bee_core::peering::PeeringTrust::new(([8; 6], remote_gateway), ([7; 6], local_gateway), local_root)
                .unwrap();
        let context = peer_trust.context();
        let remote_authority = mapping["remote_authority"].as_str().unwrap().to_owned();
        config["peering"] = json!([mapping]);
        let status = userspace_peering_status(&dir, &config);
        let entry = &status["peering"]["mappings"][0];
        assert_eq!(entry["role"], "gateway");
        assert_eq!(entry["context"], hex(&context.bytes()));
        assert_eq!(entry["handshake"], "handshaking");
        assert_eq!(entry.get("last_rejection"), Some(&Value::Null));
        assert_eq!(
            entry["control"],
            json!({
                "sessions_established":0,"continuous_rekeys":0,"keepalive_sent":0,"keepalive_acked":0
            })
        );
        assert_eq!(
            entry["traffic"],
            json!({
                "tx_frames":0,"tx_bytes":0,"rx_frames":0,"rx_bytes":0,
                "tx_packets":0,"tx_fragmented_packets":0,"rx_packets":0,"rx_reassembled_packets":0,
                "relay_tx_frames":0,"relay_tx_bytes":0,"relay_rx_frames":0,"relay_rx_bytes":0
            })
        );
        let lock = format!("peering-1-{}{remote_authority}.lock", hex(&context.bytes()));
        assert!(dir.0.join("service").join(&lock).is_file());
        assert!(!dir.0.join(lock).exists());
        let mut datagram = [0; bee_wire::envelope::UDP_MAX];
        let length = remote_udp.recv(&mut datagram).unwrap();
        let signal = peer_trust
            .decode_control(&datagram[..length], None, wall().unwrap())
            .unwrap();
        assert!(matches!(
            signal.payload(),
            bee_core::control::Payload::Signal { step: 1, .. }
        ));
        assert_eq!(
            signal.ticket().encode().unwrap(),
            protected(&dir.0.join("node.ticket"), TICKET_LEN).unwrap()
        );
    }

    #[test]
    fn userspace_start_keeps_member_mapping_without_opening_a_peering_session() {
        let dir = Dir::new();
        let (mut config, mut mapping) = member_peering_fixture(&dir);
        mapping["local_gateway"] = json!(hex(&Identity::generate().unwrap().id()));
        let fields = mapping.as_object_mut().unwrap();
        fields.remove("endpoints");
        fields.remove("remote_authority");
        config["peering"] = json!([mapping]);
        let status = userspace_peering_status(&dir, &config);
        let entry = &status["peering"]["mappings"][0];
        assert_eq!(entry["role"], "member");
        assert_eq!(entry["local_gateway"], config["peering"][0]["local_gateway"]);
        assert_eq!(entry["handshake"], "not_applicable");
        assert_eq!(entry.get("last_rejection"), Some(&Value::Null));
        assert_eq!(entry.get("traffic"), Some(&Value::Null));
    }

    #[test]
    fn contradictory_peering_and_userspace_tun_options_fail_before_start() {
        let dir = Dir::new();
        let (mut config, mut mapping) = member_peering_fixture(&dir);
        let valid = mapping.clone();
        mapping["import_prefixes"] = mapping["export_prefixes"].clone();
        config["peering"] = json!([mapping]);
        let path = write_member_peering_fixture(&dir, &config);
        let error = run_userspace(&path, None).unwrap_err().to_string();
        assert!(error.contains("PEERING_PREFIX_INVALID_OR_OVERLAPPING"), "{error}");
        config["peering"] = json!([valid]);
        config["guest_bind"] = json!("127.0.0.1:0");
        let path = write_member_peering_fixture(&dir, &config);
        let error = run_userspace(&path, None).unwrap_err().to_string();
        assert!(error.contains("GUEST_HOST_REQUIRES_HOST_MODE"), "{error}");
        config.as_object_mut().unwrap().remove("guest_bind");
        config["routing"] = json!({"publish":[{
            "prefix":"192.0.2.0/24", "group":"lan", "mode":"exclusive", "masquerade":true,
        }]});
        let path = write_member_peering_fixture(&dir, &config);
        let error = run_userspace(&path, None).unwrap_err().to_string();
        assert!(error.contains("GATEWAY_REQUIRES_HOST_MODE"), "{error}");
        assert!(!dir.0.join("member.sequence").exists());
        assert!(!dir.0.join("control.sock").exists());
    }

    /// No pins and no permit both fail closed before any durable or OS resource exists. Only file
    /// metadata, JSON parsing and the permit loader run here: no namespace, capability or socket.
    #[test]
    fn a_missing_native_permit_fails_before_any_member_artifact() {
        let dir = Dir::new();
        let local = identity::create(&dir.0.join("node.id")).unwrap();
        let authority = Identity::generate().unwrap();
        let now = wall().unwrap();
        let ticket = Ticket::sign(
            TicketClaims {
                network: [7; 6],
                subject: local.public(),
                revision: 1,
                not_before: now.saturating_sub(1),
                expires: now.saturating_add(3599),
                relay: true,
                data: true,
                revoked: false,
            },
            &authority,
        )
        .unwrap();
        write_protected(&dir.0.join("node.ticket"), &ticket.encode().unwrap());
        let state = dir.0.join("state");
        std::fs::create_dir(&state).unwrap();
        std::fs::set_permissions(&state, std::fs::Permissions::from_mode(0o700)).unwrap();
        let config = json!({
            "identity_file": dir.0.join("node.id"),
            "ticket_file": dir.0.join("node.ticket"),
            "roots": [hex(&authority.public())],
            "state_dir": state,
            "bind": ["127.0.0.1:0"],
            "bootstraps": [],
            "initialize": true,
            "control_socket": dir.0.join("control.sock"),
            "management": {
                "state_file": state.join("management.state"),
                "root": hex(&authority.public()), "epoch": 1, "realm": hex(&[1; 16]),
            },
        });
        write_protected(
            &dir.0.join("member.toml"),
            toml_edit::ser::to_string(&config).unwrap().as_bytes(),
        );
        // A declared permit path always produces one verified permit or an error, so a missing
        // file is a refusal and never a silent fall back to the direct policy.
        let error = run_userspace(&dir.0.join("member.toml"), Some(&dir.0.join("missing.permit")))
            .expect_err("native entry without a usable permit must fail");
        assert!(
            matches!(&error, Error::Invalid("NATIVE_FILE_OPEN")),
            "unexpected permit error {error}"
        );
        // Neither the durable member journal nor the service plane directory was created.
        assert!(!state.join("member.sequence").exists());
        assert!(!state.join("member.sequence.auth").exists());
        assert!(!state.join("service").exists());
    }

    /// 普通入口的 `initialize=false` 是恢复语义：成员日志、授权 floor 与 Service 必需的成对文件
    /// 都只读既有文件，五类缺失均只拒绝且不造序号日志、不补 floor、不预留序号；真实 daemon 重启
    /// 由集成脚本覆盖。只判定必需文件缺失，不声称整套恢复原子性。
    #[test]
    fn restore_entry_never_creates_member_state_or_service_pair() {
        let dir = Dir::new();
        let local = identity::create(&dir.0.join("node.id")).unwrap();
        let authority = Identity::generate().unwrap();
        let now = wall().unwrap();
        let ticket = Ticket::sign(
            TicketClaims {
                network: [7; 6],
                subject: local.public(),
                revision: 1,
                not_before: now.saturating_sub(1),
                expires: now.saturating_add(3599),
                relay: true,
                data: true,
                revoked: false,
            },
            &authority,
        )
        .unwrap();
        write_protected(&dir.0.join("node.ticket"), &ticket.encode().unwrap());
        let state = dir.0.join("state");
        std::fs::create_dir(&state).unwrap();
        std::fs::set_permissions(&state, std::fs::Permissions::from_mode(0o700)).unwrap();
        let management = bee_local_config::management_store::Config {
            state_file: dir.0.join("management.state"),
            governance_public: authority.public(),
            epoch: 1,
            realm: [1; 16].try_into().unwrap(),
            initialize: true,
        };
        let config = json!({
            "identity_file": dir.0.join("node.id"),
            "ticket_file": dir.0.join("node.ticket"),
            "roots": [hex(&authority.public())],
            "state_dir": state,
            "bind": ["127.0.0.1:0"],
            "bootstraps": [],
            "initialize": false,
            "control_socket": dir.0.join("control.sock"),
            "management": {"state_file": management.state_file,
                "root": hex(&authority.public()), "epoch": 1, "realm": hex(&[1; 16])},
        });
        let path = dir.0.join("member.toml");
        write_protected(&path, toml_edit::ser::to_string(&config).unwrap().as_bytes());
        let sequence = state.join("member.sequence");
        let authorization = state.join("member.sequence.auth");
        let service = state.join("service");

        // 一、空目录：缺成员序号日志，先于授权 floor 与 Service 检查拒绝。
        assert!(matches!(
            run_userspace(&path, None),
            Err(Error::Store(bee_core::StoreError::SequenceJournalRequired))
        ));
        assert_eq!(std::fs::read_dir(&state).unwrap().count(), 0);

        // 二、只有 pristine 序号日志：仍需拒绝，且不补造授权 floor、不预留序号。
        drop(
            bee_local_config::journal::Journal::open_member(&sequence, [7; 6], local.id(), true, &management).unwrap(),
        );
        let pristine = std::fs::read(&sequence).unwrap();
        assert!(matches!(
            run_userspace(&path, None),
            Err(Error::Store(bee_core::StoreError::AuthorizationStoreRequired))
        ));
        assert!(!authorization.exists());
        assert_eq!(std::fs::read(&sequence).unwrap(), pristine);
        assert!(!service.exists());

        // 成员状态齐全，分别测试缺少服务目录、序号日志或事实存储时的拒绝。
        // 先用 SDK 新建入口准备一套完整成员状态。
        drop(
            crate::Node::bind_member(
                identity::load(&dir.0.join("node.id")).unwrap(),
                crate::enrollment::Config {
                    ticket,
                    authorities: vec![authority.public()],
                    sequence_file: sequence.clone(),
                    management,
                },
                &["127.0.0.1:0".parse().unwrap()],
                Limits::default(),
                now,
                0,
            )
            .unwrap(),
        );
        let snapshot = std::fs::read(&sequence).unwrap();
        let floor = std::fs::read(&authorization).unwrap();
        // 拒绝必须发生在授权 floor 重写与成员序号预留之前：两份字节都不变。
        let assert_member_state_unchanged = |case: &str| {
            assert_eq!(std::fs::read(&sequence).unwrap(), snapshot, "{case} 时不得预留成员序号");
            assert_eq!(
                std::fs::read(&authorization).unwrap(),
                floor,
                "{case} 时不得重写授权 floor"
            );
        };
        assert!(!service.exists());
        assert!(matches!(
            run_userspace(&path, None),
            Err(Error::Invalid("SERVICE_STATE_REQUIRED"))
        ));
        assert_member_state_unchanged("缺 service 目录");
        std::fs::create_dir(&service).unwrap();
        std::fs::set_permissions(&service, std::fs::Permissions::from_mode(0o700)).unwrap();
        for present in ["service.sequence", "service.state"] {
            for name in ["service.sequence", "service.state"] {
                if name == present {
                    write_protected(&service.join(name), b"test-owned service file");
                } else {
                    let _ = std::fs::remove_file(service.join(name));
                }
            }
            assert!(matches!(
                run_userspace(&path, None),
                Err(Error::Invalid("SERVICE_STATE_REQUIRED"))
            ));
            assert_member_state_unchanged(&format!("缺 {present}"));
            std::fs::remove_file(service.join(present)).unwrap();
        }
    }

    #[test]
    fn a_tcp_declaration_is_validated_before_any_member_artifact() {
        let dir = Dir::new();
        let path = dir.0.join("member.toml");
        // An empty carrier declaration is well formed, so the next refusal is the missing member
        // configuration itself rather than a carrier error.
        write_protected(&path, b"[tcp]\nlisten = []\ndial = []\n");
        assert!(run_userspace(&path, None).is_err());
        assert!(!dir.0.join("member.sequence").exists());
        assert!(!dir.0.join("service").exists());
        // A wildcard listener is refused on its own shape, before any member state exists.
        write_protected(&path, b"[tcp]\nlisten = [\"0.0.0.0:49001\"]\ndial = []\n");
        assert!(run_userspace(&path, None).is_err());
        assert!(!dir.0.join("member.sequence").exists());
    }
    #[test]
    fn invalid_connectivity_fails_before_member_artifacts() {
        let dir = Dir::new();
        let path = dir.0.join("member.toml");
        for (bytes, field) in [
            (
                &b"[connectivity]\nunknown = true\n"[..],
                "UNKNOWN_MEMBER_CONFIG_FIELD: $.connectivity.unknown",
            ),
            (
                &b"[connectivity]\nstun = [{socket = \"private value\", server = \"127.0.0.1:3478\"}]\n"[..],
                "$.connectivity.stun[0].socket",
            ),
        ] {
            write_protected(&path, bytes);
            let error = run_userspace(&path, None).unwrap_err().to_string();
            assert!(error.ends_with(field), "{error}");
            assert!(!error.contains("private value"));
            assert!(!dir.0.join("member.sequence").exists());
            assert!(!dir.0.join("service").exists());
        }
    }

    #[cfg(feature = "connectivity-dht")]
    #[test]
    fn dht_diagnostics_accept_mode_and_seed_ids_before_reporting_invalid_fields() {
        let dir = Dir::new();
        let path = dir.0.join("member.toml");
        let seed_id = "11".repeat(32);
        for (invalid, expected) in [
            (
                "read_only = 'private value'",
                "BAD_SERVICE_CONFIG_OR_COMMAND: $.connectivity.dht.read_only",
            ),
            (
                "zzz_unknown = true",
                "UNKNOWN_MEMBER_CONFIG_FIELD: $.connectivity.dht.zzz_unknown",
            ),
        ] {
            let config = format!(
                "[connectivity.dht]\nmode = 'lookup'\nseed_ids = ['{seed_id}']\nsecret_file = '/tmp/discovery'\nseeds_file = '/tmp/seeds'\nbootstrap = []\n{invalid}\n"
            );
            write_protected(&path, config.as_bytes());
            let error = run_userspace(&path, None).unwrap_err().to_string();
            assert!(error.ends_with(expected), "{error}");
            assert!(!error.contains("private value"), "{error}");
            assert!(!dir.0.join("member.sequence").exists());
            assert!(!dir.0.join("service").exists());
        }
    }

    #[test]
    fn malformed_member_config_precedes_control_socket_and_state_creation() {
        let dir = Dir::new();
        std::fs::set_permissions(&dir.0, std::fs::Permissions::from_mode(0o700)).unwrap();
        let identity_path = dir.0.join("node.id");
        let local = identity::create(&identity_path).unwrap();
        let authority = Identity::generate().unwrap();
        let initial = wall().unwrap();
        let ticket = Ticket::sign(
            TicketClaims {
                network: [7; 6],
                subject: local.public(),
                revision: 1,
                not_before: initial.saturating_sub(1),
                expires: initial.saturating_add(3599),
                relay: true,
                data: true,
                revoked: false,
            },
            &authority,
        )
        .unwrap();
        let ticket_path = dir.0.join("node.ticket");
        write_protected(&ticket_path, &ticket.encode().unwrap());
        let peer = Identity::generate().unwrap();
        let peer_ticket = Ticket::sign(
            TicketClaims {
                subject: peer.public(),
                ..ticket.claims.clone()
            },
            &authority,
        )
        .unwrap();
        let peer_ticket_path = dir.0.join("peer.ticket");
        write_protected(&peer_ticket_path, &peer_ticket.encode().unwrap());
        let state = dir.0.join("state");
        std::fs::create_dir(&state).unwrap();
        std::fs::set_permissions(&state, std::fs::Permissions::from_mode(0o700)).unwrap();
        let control_socket = dir.0.join("member.sock");
        let config_path = dir.0.join("member.toml");
        let config = json!({
            "identity_file": identity_path,
            "ticket_file": ticket_path,
            "roots": [hex(&authority.public())],
            "state_dir": state,
            "bind": ["127.0.0.1:0"],
            "bootstraps": [],
            "initialize": true,
            "control_socket": control_socket,
            "management": {
                "state_file": state.join("management.state"),
                "root": hex(&authority.public()), "epoch": 1, "realm": hex(&[1; 16]),
            },
        });
        #[cfg(feature = "connectivity-dht")]
        let config = {
            let mut config = config;
            // 路径格式合法。配置被拒绝时不得尝试获取发现密钥的锁。
            config["connectivity"] = json!({"dht": {
                "secret_file": dir.0.join("discovery"), "bootstrap": ["127.0.0.1:6881"],
            }});
            config
        };
        for (key, value, field) in [
            // Removed legacy keys are rejected rather than selecting an unmanaged mode.
            (
                "scope",
                json!("private invalid scope"),
                "UNKNOWN_MEMBER_CONFIG_FIELD: $.scope",
            ),
            (
                // One more than the largest declared bind set, so the count rule is the refusal.
                "bind",
                json!(["127.0.0.1:0", "[::1]:0", "127.0.0.2:0", "127.0.0.3:0", "127.0.0.4:0",]),
                "$.bind",
            ),
            #[cfg(feature = "otel")]
            (
                "statistics",
                json!({"mode":"otel", "endpoint":"https://127.0.0.1:4318"}),
                "OTEL_BAD_ENDPOINT: $.statistics.endpoint",
            ),
            ("bootstraps", json!({}), "$.bootstraps"),
            (
                "bootstraps",
                json!([{"ticket_file": ticket_path, "endpoints": ["private invalid endpoint"]}]),
                "$.bootstraps[0].endpoints[0]",
            ),
            (
                "bootstraps",
                json!([{"ticket_file": peer_ticket_path, "endpoints": [
                    "127.0.0.1:40001", "127.0.0.1:40002", "127.0.0.1:40003",
                    "127.0.0.1:40004", "127.0.0.1:40005",
                ]}]),
                "$.bootstraps[0].endpoints",
            ),
            (
                "bootstraps",
                json!([{"ticket_file": peer_ticket_path, "endpoints": ["127.0.0.1:0"]}]),
                "BAD_OR_DUPLICATE_ENDPOINT: $.bootstraps[0].endpoints[0]",
            ),
            (
                "bootstraps",
                json!([{"ticket_file": ticket_path, "endpoints": ["127.0.0.1:40001"]}]),
                "SELF_BOOTSTRAP_TICKET: $.bootstraps[0].ticket_file",
            ),
            (
                "bootstraps",
                json!([
                    {"ticket_file": peer_ticket_path, "endpoints": ["127.0.0.1:40001"]},
                    {"ticket_file": peer_ticket_path, "endpoints": ["127.0.0.1:40002"]},
                ]),
                "BOOTSTRAP_ALREADY_CONFIGURED: $.bootstraps[1].ticket_file",
            ),
            (
                "bind",
                json!(["127.0.0.1:47817", "127.0.0.1:47817"]),
                "BAD_BIND_ADDRESSES: $.bind[1]",
            ),
            ("guest_bind", json!("private invalid address"), "$.guest_bind"),
        ] {
            let mut invalid = config.clone();
            invalid[key] = value;
            write_protected(&config_path, toml_edit::ser::to_string(&invalid).unwrap().as_bytes());
            let error = run_userspace(&config_path, None).unwrap_err().to_string();
            assert!(error.ends_with(field), "{key}: {error}");
            assert!(!error.contains("private invalid"));
            assert!(!control_socket.exists());
            assert_eq!(std::fs::read_dir(&state).unwrap().count(), 0);
            // 用同名文件区分「从未尝试绑定」和「绑定后清理」。
            write_protected(&control_socket, b"do not replace");
            let error = run_userspace(&config_path, None).unwrap_err().to_string();
            assert!(error.ends_with(field), "{key}: {error}");
            assert_eq!(std::fs::read(&control_socket).unwrap(), b"do not replace");
            assert_eq!(std::fs::read_dir(&state).unwrap().count(), 0);
            std::fs::remove_file(&control_socket).unwrap();
            #[cfg(feature = "connectivity-dht")]
            assert!(!dir.0.join("discovery.lock").exists());
        }
        let mut invalid = config;
        invalid["bind"] = json!(["0.0.0.0:0"]);
        write_protected(&config_path, toml_edit::ser::to_string(&invalid).unwrap().as_bytes());
        let error = run_userspace(&config_path, None).unwrap_err().to_string();
        // A wildcard is not a unicast bind, even without a loopback restriction.
        assert!(error.ends_with("BAD_BIND_ADDRESSES: $.bind[0]"), "{error}");
        assert!(!control_socket.exists());
        assert_eq!(std::fs::read_dir(&state).unwrap().count(), 0);

        // The permit-less guest control plane stays on loopback, so a wildcard and an ordinary
        // off-host unicast address are both refused at their own configuration location.
        for guest in ["0.0.0.0:40001", "192.0.2.10:40001"] {
            invalid["bind"] = json!(["127.0.0.1:0"]);
            invalid["guest_bind"] = json!(guest);
            write_protected(&config_path, toml_edit::ser::to_string(&invalid).unwrap().as_bytes());
            let error = run_userspace(&config_path, None).unwrap_err().to_string();
            assert!(
                error.ends_with("GUEST_HOST_REQUIRES_HOST_MODE: $.guest_bind"),
                "{error}"
            );
            assert!(!control_socket.exists());
            assert_eq!(std::fs::read_dir(&state).unwrap().count(), 0);
        }
    }

    #[test]
    fn a_revalidated_allow_head_renews_the_same_pinned_backend() {
        use std::{io::Write, net::TcpStream};
        let backend = TcpListener::bind("127.0.0.1:0").unwrap();
        let target = backend.local_addr().unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let proxy = super::super::tcp::Proxy::start(listener, super::super::tcp::Limits::default()).unwrap();
        let plan = super::super::proxy::Plan {
            listen: address,
            backends: vec![target],
            policy_head: Some([1; 32]),
        };
        proxy
            .authorize(plan.backends.clone(), Instant::now() + Duration::from_secs(3))
            .unwrap();
        let mut client = TcpStream::connect(address).unwrap();
        client.write_all(b"before").unwrap();
        for _ in 0..100 {
            if proxy.stats().backend_selections == 1 {
                break;
            }
            std::thread::sleep(Duration::from_millis(2));
        }
        assert_eq!(proxy.stats().backends[0].selected, 1);
        proxy.pause();
        let mut managed = ManagedProxy {
            family6: false,
            proxy,
            plan: plan.clone(),
        };
        let mut refreshed = plan;
        refreshed.policy_head = Some([2; 32]);
        managed.apply(refreshed.clone(), Instant::now() + Duration::from_secs(3));
        assert_eq!(managed.plan, refreshed);
        assert_eq!(
            managed.proxy.stats().backends[0].selected,
            1,
            "renew must not replace the backend generation"
        );
        assert_eq!(managed.proxy.stats().active, 1);
    }

    #[test]
    fn rejected_reauthorization_cannot_renew_the_old_backend_table() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let proxy = super::super::tcp::Proxy::start(listener, super::super::tcp::Limits::default()).unwrap();
        let backend = "127.0.0.1:23456".parse().unwrap();
        let plan = super::super::proxy::Plan {
            listen: "198.18.1.1:8443".parse().unwrap(),
            backends: vec![backend],
            policy_head: None,
        };
        proxy
            .authorize(plan.backends.clone(), Instant::now() + Duration::from_secs(2))
            .unwrap();
        let mut managed = ManagedProxy {
            family6: false,
            proxy,
            plan: plan.clone(),
        };
        let mut rejected = plan.clone();
        rejected.backends = vec!["0.0.0.0:23456".parse().unwrap()];
        managed.apply(rejected.clone(), Instant::now() + Duration::from_secs(2));
        assert_eq!(managed.plan, plan);
        assert!(managed.proxy.stats().backends.is_empty());
        managed.apply(rejected, Instant::now() + Duration::from_secs(2));
        assert!(managed.proxy.stats().backends.is_empty());
    }
    /// A real loopback UDP responder, not a NAT: only the existing `(socket, local, server)`
    /// pending may claim the answer, and no member state may change around it.
    #[cfg(feature = "connectivity-dht")]
    #[test]
    fn seeds_refresh_control_rejects_extra_fields_and_disabled_discovery() {
        let mut lab = crate::autonomy::tests::Lab::new(1);
        let node = &mut lab.nodes[0];
        let extra: Value =
            serde_json::from_slice(br#"{"v":1,"id":"x","method":"local.dht_seeds_refresh","params":{"seeds":[]}}"#)
                .unwrap();
        assert!(bee_control_json::request_from_envelope_json(&extra).is_err());
        assert!(matches!(
            super::local_protocol::dht_seeds_refresh(node),
            Err(bee_core::Error::Discovery(bee_core::DiscoveryError::Disabled))
        ));
    }

    #[test]
    fn stun_command_reports_local_observations_without_member_state() {
        use bee_wire::stun as wire_stun;
        use std::{io::ErrorKind, net::UdpSocket, thread};
        let mut lab = crate::autonomy::tests::Lab::new(1);
        let node = &mut lab.nodes[0];
        let local = node.addresses().unwrap()[0];
        // No observation exists, and asking does not create one or send anything.
        assert!(super::local_protocol::stun_status(node, 0).observations.is_empty());
        assert_eq!(node.stats.stun_requests, 0);
        let server = UdpSocket::bind("127.0.0.1:0").unwrap();
        server.set_nonblocking(true).unwrap();
        let address = server.local_addr().unwrap();
        // Exact keys, a real index, a literal address and the socket's own family are required.
        for refused in [
            json!({"socket":0,"server":address.to_string(),"ipv6":false}),
            json!({"socket":0,"server":"localhost:3478"}),
            json!({"socket":0}),
        ] {
            assert!(serde_json::from_value::<crate::member_control::StunParams>(refused).is_err());
        }
        for params in [
            crate::member_control::StunParams {
                socket: 2,
                server: address,
            },
            crate::member_control::StunParams {
                socket: 0,
                server: "[::1]:3478".parse().unwrap(),
            },
        ] {
            assert!(super::local_protocol::stun(node, &params, 0).is_err());
        }
        assert_eq!(node.stats.stun_requests, 0);
        let (members, neighbors, paths, sessions) = (
            node.trust.members.len(),
            node.transports.neighbors.len(),
            node.path_runtime.paths.path_count(),
            node.session_count(),
        );
        let started = super::local_protocol::stun(
            node,
            &crate::member_control::StunParams {
                socket: 0,
                server: address,
            },
            0,
        )
        .unwrap();
        // The reply names only the real socket and server, never the transaction or a verdict.
        assert_eq!(started.socket, 0);
        assert_eq!(started.server, address);
        assert_eq!(node.stats.stun_requests, 1);
        // Loopback delivery may trail the completed send, so wait for the real datagram.
        let mut buffer = [0; 64];
        let (length, from) = (0..400)
            .find_map(|_| match server.recv_from(&mut buffer) {
                Ok(received) => Some(received),
                Err(error) if error.kind() == ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(2));
                    None
                }
                Err(error) => panic!("{error}"),
            })
            .expect("no request arrived on the loopback responder");
        // The request left the Node's already-bound socket and no other one was opened.
        assert_eq!(length, wire_stun::REQUEST_LEN);
        assert_eq!(from, local);
        assert_eq!(buffer[..2], [0x00, 0x01]);
        assert_eq!(buffer[4..8], wire_stun::MAGIC);
        let transaction: [u8; 12] = buffer[8..20].try_into().unwrap();
        server
            .send_to(&wire_stun::binding_success(&transaction, from), from)
            .unwrap();
        let mut observed = false;
        for _ in 0..400 {
            // Wall 1000 is the lab ticket window; the monotonic clock stays at the request.
            node.poll(1000, 0).unwrap();
            if !node.stun_observations(0).is_empty() {
                observed = true;
                break;
            }
            thread::sleep(Duration::from_millis(2));
        }
        assert!(observed, "the loopback reply was never delivered");
        let status = super::local_protocol::stun_status(node, 0);
        assert_eq!(status.observations.len(), 1);
        let entry = &status.observations[0];
        // Exactly the local facts recorded from the received tuple, and no copied transaction id.
        assert_eq!(entry.socket, 0);
        assert_eq!(entry.local_addr, local);
        assert_eq!(entry.server, address);
        assert_eq!(entry.external_addr, from);
        assert_eq!(entry.observed_at, 0);
        assert!(entry.expires_at > 0);
        // 首次采集只记录出口。休眠后墙钟前进，短时间内的多次变化合并。
        let mut changes = network::Changes::default();
        assert!(!changes.poll(true, 1000, 0));
        assert!(!changes.poll(false, 1001, 1000));
        assert!(changes.poll(false, 1032, 2000));
        let mut config = connectivity::Config::default();
        config.set_stun(vec![(0, address)]);
        config.network_changed(node);
        assert!(node.stun_observations(2000).is_empty());
        assert!(!changes.poll(true, 1033, 3000));
        assert!(!changes.poll(true, 1034, 4000));
        assert!(changes.poll(false, 1037, 7000));
        assert!(!changes.poll(false, 1042, 12000));
        // Reading and observing stay outside membership, Neighbors, routes, paths and business.
        assert_eq!(
            (
                node.trust.members.len(),
                node.transports.neighbors.len(),
                node.path_runtime.paths.path_count(),
                node.session_count()
            ),
            (members, neighbors, paths, sessions)
        );
        assert!(node.transports.neighbors.is_empty() && node.path_runtime.routes.is_empty());
        assert_eq!(
            (
                node.stats.sent_data,
                node.stats.wire_sent_data,
                node.stats.forwarded,
                node.stats.delivered
            ),
            (0, 0, 0, 0)
        );
    }
    /// The native loop must turn an authenticated Neighbor into a business Session and one direct
    /// Path, and every attempt of either kind stays rate-limited per peer.
    /// More permitted members than one pass may register: the cap must skip peers that are
    /// already registered instead of consuming the budget on them, or the tail starves forever.
    #[test]
    fn intent_registration_reaches_members_beyond_the_per_pass_cap() {
        let mut lab = crate::autonomy::tests::Lab::new(2);
        let peer = lab.nodes[0].id();
        let mut state = EstablishState::default();
        // Pretend the cap is already consumed by this single peer.
        lab.nodes[1].connect_mesh(peer).unwrap();
        assert!(lab.nodes[1].mesh_target_registered(peer));
        let events: Vec<_> = establish(&mut lab.nodes[1], 1000, 0, &mut state)
            .into_iter()
            .map(|event| event.to_value())
            .collect();
        assert!(
            events
                .iter()
                .all(|event| event["event"].as_str() != Some("target_registered")),
            "an already registered peer must not be re-registered: {events:?}"
        );
    }

    /// One unanswered initial probe must not block the peer forever: the native loop has no
    /// controller, so an expired half-open handshake has to be discarded by the loop itself.
    #[test]
    fn native_loop_expires_an_unanswered_initial_handshake() {
        let mut lab = crate::autonomy::tests::Lab::new(2);
        // Establish the real neighbor first, so the session dial below is authorized.
        lab.pump(0, 4_000);
        let peer = lab.nodes[0].id();
        assert!(lab.nodes[1].neighbor_epoch(peer).is_some());
        // Only an end-to-end half-open is this function's business, which is what the loop leaves
        // behind when its session attempt gets no answer.
        let opened = lab.nodes[1].begin_session(peer, 1000, 5_000);
        assert!(opened.is_ok(), "{opened:?}");
        assert_eq!(lab.nodes[1].resources().handshakes, 1);
        // Inside the half-open TTL nothing is discarded.
        assert_eq!(lab.nodes[1].expire_initial_handshakes(5_000), 0);
        assert_eq!(lab.nodes[1].resources().handshakes, 1);
        // Past it the stale entry goes, so a later attempt may start a fresh transcript.
        let expired_at = 5_000 + crate::HALF_OPEN_TTL_MS;
        assert_eq!(lab.nodes[1].expire_initial_handshakes(expired_at), 1);
        assert_eq!(lab.nodes[1].resources().handshakes, 0);
        // The expired dial is one timeout in the fixed-shape registry, and only that one.
        assert_eq!(
            lab.nodes[1]
                .statistics_snapshot(crate::experiment::WALL, expired_at)
                .counters[crate::telemetry::Counter::DialTimeouts as usize],
            1
        );
        assert_eq!(lab.nodes[1].expire_initial_handshakes(expired_at), 0);
    }

    /// A NeighborAuth half-open belongs to discovery, not to this expiry: clearing it here would
    /// fight the retry accounting that is supposed to re-drive it.
    #[test]
    fn native_loop_leaves_neighbor_auth_half_opens_alone() {
        let mut lab = crate::autonomy::tests::Lab::new(2);
        lab.pump(0, 4_000);
        let peer = lab.nodes[0].id();
        let address = lab.nodes[0].addresses().unwrap()[0];
        lab.nodes[1].begin_neighbor_at(peer, address, 1000, 5_000).unwrap();
        let opened = lab.nodes[1].resources().handshakes;
        assert!(opened >= 1);
        assert_eq!(
            lab.nodes[1].expire_initial_handshakes(5_000 + crate::HALF_OPEN_TTL_MS),
            0
        );
        assert_eq!(lab.nodes[1].resources().handshakes, opened);
    }

    /// The native loop must hand reachability to the existing controller rather than install its
    /// own direct-only path: one intent per permitted member, then a controller tick that owns the
    /// session, the planner and path installation.
    #[test]
    fn native_loop_registers_member_intents_and_drives_the_controller() {
        let mut lab = crate::autonomy::tests::Lab::new(2);
        let mut state = EstablishState::default();
        let peer = lab.nodes[0].id();
        // Intent is registered before any topology is known; no Path is created by asking.
        assert!(!lab.nodes[1].mesh_target_registered(peer));
        let first: Vec<_> = establish(&mut lab.nodes[1], 1000, 0, &mut state)
            .into_iter()
            .map(|event| event.to_value())
            .collect();
        assert!(
            first
                .iter()
                .any(|event| event["event"].as_str() == Some("target_registered")),
            "{first:?}"
        );
        assert!(lab.nodes[1].mesh_target_registered(peer));
        assert_eq!(lab.nodes[1].resources().paths, 0);
        assert_eq!(state.retry.get(&peer).copied(), Some(2000));
        // Registration is idempotent and gated for the whole window.
        assert!(
            establish(&mut lab.nodes[1], 1000, 1999, &mut state)
                .iter()
                .map(|event| event.to_value())
                .all(|event| event["event"].as_str() != Some("target_registered"))
        );
        // Once the signed topology is real, the controller completes the session and a path.
        lab.pump(1000, 6_000);
        assert!(lab.nodes[1].mesh_target_registered(peer));
        for now in (6_000..=12_000).step_by(200) {
            establish(&mut lab.nodes[1], 1000, now, &mut state);
            lab.pump(now, now);
        }
        assert!(lab.nodes[1].session_epoch(peer).is_some());
        assert!(lab.nodes[1].resources().paths > 0);
    }

    /// 首次初始化与恢复靠与状态同目录的标记区分；不需要网络、TUN 或 root。
    #[test]
    fn service_first_start_requires_a_marker() {
        let directory = std::env::temp_dir().join(format!(
            "bee-service-first-start-{}-{:x}",
            std::process::id(),
            u64::from_be_bytes(bee_core::random().unwrap())
        ));
        std::fs::DirBuilder::new().mode(0o700).create(&directory).unwrap();
        std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o700)).unwrap();
        let service = directory.join("service");
        let marker = service.join(".first-start");
        // 第一次启动建立 service 目录和标记，同一个标记不会让下一次成为新的初始化。
        assert!(!service.exists());
        let created = first_start_marker(&directory).unwrap().expect("marker");
        assert!(marker.is_file());
        assert_eq!(std::fs::metadata(&marker).unwrap().permissions().mode() & 0o077, 0);
        // 返回的 dev/ino 就是刚建的那个文件，回滚只认这一份。
        let metadata = std::fs::metadata(&marker).unwrap();
        assert_eq!(created, (metadata.dev(), metadata.ino()));
        assert!(first_start_marker(&directory).unwrap().is_none());
        // 只删标记会让下一次重新成为首次启动；整份状态一起丢失才是安全的重来方式。
        std::fs::remove_file(&marker).unwrap();
        let recreated = first_start_marker(&directory).unwrap().expect("marker");
        assert!(first_start_marker(&directory).unwrap().is_none());
        // 首次初始化失败时撤掉本次建立的标记：同一个文件被删除，原错误原样返回。
        let error = rollback_first_start(&directory, Some(recreated), Error::Invalid("X"));
        assert!(matches!(error, Error::Invalid("X")));
        assert!(!marker.exists());
        // 标记已被并发者删除重建时保留新标记，只报告而不误删。替换用的文件先与标记同时存在，
        // 这样它的 inode 一定和本次建立的标记不同。
        let created = first_start_marker(&directory).unwrap().expect("marker");
        let replaced = service.join("replaced");
        std::fs::write(&replaced, b"concurrent").unwrap();
        std::fs::remove_file(&marker).unwrap();
        std::fs::rename(&replaced, &marker).unwrap();
        let error = rollback_first_start(&directory, Some(created), Error::Invalid("X"));
        assert!(matches!(error, Error::Invalid("X")));
        assert_eq!(std::fs::read(&marker).unwrap(), b"concurrent");
        // 没有本次建立的标记可撤时不动任何文件。
        let error = rollback_first_start(&directory, None, Error::Invalid("X"));
        assert!(matches!(error, Error::Invalid("X")));
        assert_eq!(std::fs::read(&marker).unwrap(), b"concurrent");
        std::fs::remove_file(&marker).unwrap();
        // 符号链接和其它类型都不是"已经初始化过"的证据，恢复入口保持原来的拒绝。
        let target = directory.join("outside");
        std::fs::write(&target, b"unrelated").unwrap();
        std::os::unix::fs::symlink(&target, &marker).unwrap();
        assert!(matches!(
            first_start_marker(&directory),
            Err(Error::Invalid("UNSAFE_FIRST_START_MARKER"))
        ));
        assert!(matches!(
            first_start(&directory),
            Err(Error::ServiceRuntime(
                bee_core::ServiceRuntimeError::MemberRestoreRequired
            ))
        ));
        assert_eq!(std::fs::read(&target).unwrap(), b"unrelated");
        std::fs::remove_file(&marker).unwrap();
        // 同一判定仍然拒绝被放宽权限的 service 目录。
        std::fs::set_permissions(&service, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert!(matches!(
            first_start_marker(&directory),
            Err(Error::Invalid("UNSAFE_SERVICE_DIRECTORY"))
        ));
        std::fs::remove_dir_all(&directory).unwrap();
    }

    /// 已经到过 ready 的退出不撤标记，未 ready 的失败仍然撤掉本次建立的标记。
    #[test]
    fn service_first_start_keeps_the_marker_after_ready() {
        let directory = std::env::temp_dir().join(format!(
            "bee-service-first-start-{}-{:x}",
            std::process::id(),
            u64::from_be_bytes(bee_core::random().unwrap())
        ));
        std::fs::DirBuilder::new().mode(0o700).create(&directory).unwrap();
        std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o700)).unwrap();
        let marker = directory.join("service").join(".first-start");
        let created = first_start_marker(&directory).unwrap().expect("marker");
        // 服务已经发出 ready：状态就是初始化过的，撤掉标记会让下一次启动重回初始化模式，
        // 所以只把原错误交还调用方，标记与它记录的 dev/ino 一并保留。
        let error = abandon_first_start(&directory, Some(created), true, Error::Invalid("X"));
        assert!(matches!(error, Error::Invalid("X")));
        assert!(marker.is_file());
        assert!(first_start_marker(&directory).unwrap().is_none());
        // 还没到 ready 就失败时仍然撤掉本次建立的标记，一次性失败不会把后续启动钉在恢复语义上。
        std::fs::remove_file(&marker).unwrap();
        let created = first_start_marker(&directory).unwrap().expect("marker");
        let error = abandon_first_start(&directory, Some(created), false, Error::Invalid("X"));
        assert!(matches!(error, Error::Invalid("X")));
        assert!(!marker.exists());
        std::fs::remove_dir_all(&directory).unwrap();
    }
    #[test]
    fn host_startup_does_not_emit_ready_when_first_route_confirmation_fails() {
        let mut lab = crate::autonomy::tests::Lab::new(2);
        let node = &mut lab.nodes[0];
        let mut events = Vec::new();
        let failure = emit_startup(
            true,
            node,
            |_| Err(Error::Host(bee_core::HostError::RouteConflict)),
            |_, event| {
                events.push(event.to_owned());
                Ok(())
            },
        );
        assert!(matches!(failure, Err(Error::Host(bee_core::HostError::RouteConflict))));
        assert!(events.is_empty());
        for (host, result, event) in [(true, false, "started"), (true, true, "ready"), (false, false, "ready")] {
            assert_eq!(
                emit_startup(
                    host,
                    node,
                    |_| Ok(result),
                    |_, got| {
                        assert_eq!(got, event);
                        Ok(())
                    }
                )
                .unwrap(),
                event == "ready"
            );
        }
    }

    #[test]
    fn guest_device_failure_keeps_first_start_marker_and_reopens_ledger() {
        let directory = Dir::new();
        std::fs::set_permissions(&directory.0, std::fs::Permissions::from_mode(0o700)).unwrap();
        let marker = first_start_marker(&directory.0).unwrap().unwrap();
        let mut lab = crate::autonomy::tests::Lab::new(2);
        let node = &mut lab.nodes[0];
        let mut initialized = false;
        let bind = Some("127.0.0.1:0".parse().unwrap());
        let result = open_initialized_service(node, &directory.0, true, bind, &mut initialized, |_, guest| {
            assert!(guest.is_some());
            Err::<(), _>(Error::Invalid("GUEST_DEVICE_TEST_FAILURE"))
        });
        let error = abandon_first_start(&directory.0, Some(marker), initialized, result.unwrap_err());
        assert!(matches!(error, Error::Invalid("GUEST_DEVICE_TEST_FAILURE")));
        assert!(first_start_marker(&directory.0).unwrap().is_none());
        open_initialized_service(node, &directory.0, false, bind, &mut initialized, |_, guest| {
            assert!(guest.is_some());
            Ok(())
        })
        .unwrap();
    }

    #[test]
    fn member_control_socket_also_accepts_a_private_directory_outside_run_bee() {
        let dir = Dir::new();
        std::fs::set_permissions(&dir.0, std::fs::Permissions::from_mode(0o700)).unwrap();
        let socket = dir.0.join("control.sock");
        assert!(
            super::super::control::prepare_runtime_directory(&socket)
                .unwrap()
                .is_none()
        );
    }
}
