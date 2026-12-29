//! 两端成员共用的调度与退出路径。每批先推进数据面，再有界消费控制请求。
use super::*;
use crate::local_control as control;
use crate::service::{
    connectivity, dns,
    local_protocol::{self as local, Command, LocalRequest, local_response},
};
use tokio::sync::{mpsc, oneshot};
#[cfg(target_os = "linux")]
pub(super) struct Platform<'a> {
    pub(super) signals: Signals,
    pub(super) rpc: &'a mut crate::service::mgmt_api::Dispatcher,
    pub(super) bridge: Bridge,
    pub(super) guest: Option<crate::service::guest::member::Member>,
    pub(super) transport: Option<crate::service::transport::Transport>,
    pub(super) dynamic_bindings: Option<network::DynamicBindings>,
    pub(super) binds: Vec<std::net::SocketAddr>,
    pub(super) bind_interfaces: Vec<Option<String>>,
    pub(super) automatic: bool,
    pub(super) literals: Vec<std::net::SocketAddr>,
    pub(super) host_ipv6: bool,
    pub(super) last_host_mtu: Option<usize>,
    pub(super) tun_name: Option<String>,
    pub(super) path_mode: bee_path::manager::ScheduleMode,
    pub(super) exposure_enabled: bool,
    pub(super) initial: u64,
    pub(super) service_closed: &'a mut bool,
    pub(super) connectivity_closed: &'a mut bool,
    pub(super) stopped_event: &'a mut Option<NodeEvent>,
}
#[cfg(windows)]
pub(super) struct Platform<'a> {
    pub(super) exposure_enabled: bool,
    pub(super) rpc: &'a mut crate::service::mgmt_api::Dispatcher,
    pub(super) service_stop: Option<oneshot::Receiver<()>>,
    pub(super) console_stop: Option<oneshot::Receiver<()>>,
    pub(super) service_ready: Option<Box<dyn FnOnce()>>,
    pub(super) stopping: Option<fn()>,
    pub(super) tunnel: Option<bee_platform::tun::TunnelIdentity>,
    pub(super) host: &'a mut Option<Host>,
    pub(super) bindings: WindowsBindings,
}
pub(super) struct Member<'a> {
    pub(super) node: &'a mut Node,
    pub(super) connectivity: &'a mut connectivity::Config,
    pub(super) inputs: &'a mut control::Server,
    pub(super) stop_reply: &'a mut StopReply,
    pub(super) dns: &'a mut Option<dns::DnsServer>,
    pub(super) dns_published: dns::DnsPublisher,
    #[cfg(target_os = "linux")]
    pub(super) start: Instant,
    pub(super) mode: Mode,
    pub(super) statistics_mode: &'static str,
    pub(super) platform: Platform<'a>,
}
pub(super) const ESTABLISH_RETRY_MS: u64 = 2_000;

pub(super) fn mesh_targets(node: &Node) -> Vec<bee_core::NodeId> {
    // 先排除已登记的成员再截断，否则排在预算之后的成员会一直得不到机会。
    node.trust
        .members
        .iter()
        .filter(|(peer, member)| **peer != node.id() && member.data && !node.mesh_target_registered(**peer))
        .map(|(peer, _)| *peer)
        .take(8)
        .collect()
}

async fn poll_connectivity(node: &mut Node, connectivity: &mut connectivity::Config, now: u64) -> Result<()> {
    #[cfg(feature = "connectivity-mapping")]
    connectivity.poll_mapping(node, now).await;
    connectivity.poll(node, now)
}
enum LocalOutcome {
    Immediate(bee_control_protocol::proto::Response),
    Deferred(Result<bee_control_protocol::proto::Response>),
}

struct Services<'a> {
    proxies: &'a mut std::collections::BTreeMap<[u8; 16], ManagedProxy>,
    exposures: &'a mut std::collections::BTreeMap<[u8; 16], ManagedExposure>,
    retiring: &'a mut RetiringProxies,
    #[cfg(target_os = "linux")]
    guest: Option<&'a crate::service::guest::member::Member>,
    exposure_enabled: bool,
}
fn dispatch(
    node: &mut Node,
    command: Command,
    id: &String,
    context: &local::Context<'_>,
    statistics_mode: &'static str,
    services: Services<'_>,
) -> LocalOutcome {
    let Services {
        proxies,
        exposures,
        retiring,
        #[cfg(target_os = "linux")]
        guest,
        exposure_enabled,
    } = services;
    let (wall, now, host_mode) = (context.wall, context.now, context.mode == Mode::Host);
    match command {
        #[cfg(feature = "connectivity-dht")]
        Command::DhtSeedsRefresh => LocalOutcome::Deferred(local::local_success(
            id,
            local::dht_seeds_refresh(node),
            bee_control_protocol::proto::response::Outcome::LocalDhtSeedsRefresh,
        )),
        #[cfg(feature = "connectivity-dht")]
        Command::DhtSecretRotate(params) => LocalOutcome::Deferred(local::local_success(
            id,
            local::dht_secret_rotate(node, &params),
            bee_control_protocol::proto::response::Outcome::LocalDhtSecretRotate,
        )),

        Command::Definition(params) => LocalOutcome::Deferred(local_success(
            id,
            local::definition(node, &params, wall, now),
            bee_control_protocol::proto::response::Outcome::LocalDefinition,
        )),

        Command::Instance(params) => LocalOutcome::Deferred(local_success(
            id,
            local::instance(node, &params, wall, now),
            bee_control_protocol::proto::response::Outcome::LocalInstance,
        )),

        Command::Policy(params) => LocalOutcome::Deferred(local_success(
            id,
            local::policy(node, &params, wall, now),
            bee_control_protocol::proto::response::Outcome::LocalPolicy,
        )),

        Command::Candidates(params) => LocalOutcome::Deferred(local_success(
            id,
            local::candidates(node, &params, wall, now),
            bee_control_protocol::proto::response::Outcome::LocalCandidates,
        )),

        Command::Proxy(params) => {
            let mut running = Running::new(
                proxies,
                exposures,
                retiring,
                host_mode,
                #[cfg(target_os = "linux")]
                guest,
            );
            let result = running
                .bind_proxy(node, params.service.0, params.ipv6, wall, now)
                .map(|listen| LocalProxyStarted {
                    listen,
                    service: params.service,
                });
            LocalOutcome::Deferred(local_success(
                id,
                result,
                bee_control_protocol::proto::response::Outcome::LocalProxy,
            ))
        }

        Command::StopProxy(params) => {
            let mut running = Running::new(
                proxies,
                exposures,
                retiring,
                host_mode,
                #[cfg(target_os = "linux")]
                guest,
            );
            let result = if running.stop_proxy(params.service.0) {
                Ok(LocalProxyStopped {
                    service: params.service,
                })
            } else {
                Err(Error::Rpc(RpcFailure::NotFound))
            };
            LocalOutcome::Deferred(local_success(
                id,
                result,
                bee_control_protocol::proto::response::Outcome::LocalStopProxy,
            ))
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
            LocalOutcome::Deferred(local_success(
                id,
                result,
                bee_control_protocol::proto::response::Outcome::LocalProxyStatus,
            ))
        }

        Command::ExposureLease(params) => LocalOutcome::Deferred(local_success(
            id,
            local::exposure_lease(node, &params, wall, now),
            bee_control_protocol::proto::response::Outcome::LocalExposureLease,
        )),

        Command::Expose(params) => {
            let result = if !exposure_enabled {
                Err(Error::Service(bee_core::ServiceError::ExposureDisabled))
            } else {
                let mut running = Running::new(
                    proxies,
                    exposures,
                    retiring,
                    host_mode,
                    #[cfg(target_os = "linux")]
                    guest,
                );
                running
                    .bind_exposure(node, params.exposure.0, None, wall, now)
                    .map(|listen| LocalExposed {
                        exposure: params.exposure,
                        listen,
                    })
            };
            LocalOutcome::Deferred(local_success(
                id,
                result,
                bee_control_protocol::proto::response::Outcome::LocalExpose,
            ))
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
            LocalOutcome::Deferred(local_success(
                id,
                Ok(status),
                bee_control_protocol::proto::response::Outcome::LocalExposureStatus,
            ))
        }

        Command::StopExposure(params) => {
            let result = if retire_exposure(exposures, retiring, params.exposure.0) {
                Ok(LocalExposureStopped {})
            } else {
                Err(Error::Rpc(RpcFailure::NotFound))
            };
            LocalOutcome::Deferred(local_success(
                id,
                result,
                bee_control_protocol::proto::response::Outcome::LocalStopExposure,
            ))
        }

        Command::Withdraw(params) => LocalOutcome::Deferred(local_success(
            id,
            local::withdraw(node, &params, wall, now),
            bee_control_protocol::proto::response::Outcome::LocalWithdraw,
        )),

        Command::Revoke(params) => LocalOutcome::Deferred(local_success(
            id,
            local::revoke(node, &params, wall, now),
            bee_control_protocol::proto::response::Outcome::LocalRevoke,
        )),

        command => {
            let immediate = matches!(
                command,
                Command::Status | Command::Statistics | Command::BenchStart(_) | Command::BenchStatus(_)
            );
            let result = context.execute(node, command, id, statistics_mode);
            if immediate {
                LocalOutcome::Immediate(local_response(id, result))
            } else {
                LocalOutcome::Deferred(result)
            }
        }
    }
}
#[cfg(windows)]
async fn wait_stop(service: &mut Option<oneshot::Receiver<()>>, console: &mut Option<oneshot::Receiver<()>>) {
    tokio::select! {
        biased;
        _ = wait_signal(service) => (),
        _ = wait_signal(console) => (),
    }
}

pub(super) async fn run(member: Member<'_>) -> Result<()> {
    let Member {
        node,
        connectivity,
        inputs,
        stop_reply,
        dns,
        mut dns_published,
        #[cfg(target_os = "linux")]
        start,
        mode,
        statistics_mode,
        platform,
    } = member;
    #[cfg(target_os = "linux")]
    let Platform {
        mut signals,
        rpc,
        mut bridge,
        mut guest,
        mut transport,
        mut dynamic_bindings,
        mut binds,
        bind_interfaces,
        automatic,
        literals,
        host_ipv6,
        mut last_host_mtu,
        tun_name,
        path_mode,
        exposure_enabled,
        initial,
        service_closed,
        connectivity_closed,
        stopped_event,
    } = platform;
    #[cfg(windows)]
    let Platform {
        exposure_enabled,
        rpc,
        mut service_stop,
        mut console_stop,
        mut service_ready,
        stopping,
        tunnel,
        host,
        mut bindings,
    } = platform;
    let host_mode = mode == Mode::Host;
    let mut queued_command = None;
    let mut deferred_response: Option<(
        Result<bee_control_protocol::proto::Response>,
        String,
        oneshot::Sender<bee_control_protocol::proto::Response>,
    )> = None;
    let mut proxies = std::collections::BTreeMap::<[u8; 16], ManagedProxy>::new();
    let mut exposures = std::collections::BTreeMap::<[u8; 16], ManagedExposure>::new();
    let mut retiring = RetiringProxies::default();
    #[cfg(target_os = "linux")]
    let mut establishing = EstablishState::default();
    #[cfg(target_os = "linux")]
    let mut udp_buffer = vec![[0; 65536]; crate::native::UDP_BATCH];
    let mut next_proxy_refresh = 0;
    #[cfg(target_os = "linux")]
    let mut next_bind_refresh = 0;
    #[cfg(target_os = "linux")]
    let mut host_udp_budget: Option<usize> = None;
    #[cfg(target_os = "linux")]
    let mut network_changes = (!node.transports.tcp_only
        && (binds.iter().any(|a| !a.ip().is_loopback()) || dynamic_bindings.is_some()))
    .then(network::Changes::listen);
    #[cfg(target_os = "linux")]
    let watch_binds = host_mode
        || network_changes.is_some()
        || dynamic_bindings.is_some()
        || bind_interfaces.iter().any(Option::is_some);
    #[cfg(windows)]
    let mut next_targets = 0;
    let work = async {
        #[cfg(target_os = "linux")]
        let now = start.elapsed().as_millis() as u64;
        #[cfg(target_os = "linux")]
        if host_mode && !node.transports.tcp_only && node.native_io.native.is_none() {
            node.crypto = std::sync::Arc::new(crate::crypto::Workers::new()?);
        }
        #[cfg(windows)]
        let start;
        #[cfg(windows)]
        {
            if let Some(identity) = tunnel {
                let opened = host.insert(Host::open(identity).await?);
                opened.attach(node)?;
            }
            match crate::permit::interface::snapshot() {
                Ok(adapters) => {
                    bindings.refresh(node, connectivity, &adapters, 0)?;
                }
                Err(error) if crate::permit::interface::is_snapshot_unavailable(&error) => {}
                Err(error) => return Err(error),
            }
            start = Instant::now();
            // 挂载 TUN 后管理视图要求路由确认。准备阶段不收发隧道业务包。
            if connectivity.needs_management()
                && let Some(host) = host.as_mut()
            {
                loop {
                    tokio::select! {
                        biased;
                        _ = wait_stop(&mut service_stop, &mut console_stop) => return Ok(()),
                        _ = std::future::ready(()) => {}
                    }
                    if start.elapsed() >= Duration::from_secs(5) {
                        return Err(Error::ServiceRuntime(bee_core::ServiceRuntimeError::StartupTimeout));
                    }
                    let now = start.elapsed().as_millis() as u64;
                    let wall = wall()?;
                    node.poll(wall, now)?;
                    if host.prepare_routes(node, wall, now)?.is_some() {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
            }
        }
        #[cfg(windows)]
        let now = start.elapsed().as_millis() as u64;
        connectivity.start(node, now)?;
        #[cfg(target_os = "linux")]
        let publish_startup = |event: &str, node: &Node, wall| -> Result<()> {
            lifecycle::publish_ready(host_mode, event, node, tun_name.as_deref(), path_mode.as_str(), wall)
        };
        #[cfg(target_os = "linux")]
        let startup_wall = wall()?;
        #[cfg(target_os = "linux")]
        let mut ready = emit_startup(
            host_mode,
            node,
            |node| bridge.prepare(node, startup_wall, now),
            |node, event| publish_startup(event, node, startup_wall),
        )?;
        #[cfg(windows)]
        let ready = {
            let notification = emit(NodeEvent::WindowsReady {
                node: hex(&node.id()),
                public: hex(&node.identity.public()),
                network: hex(&node.trust.network),
                bind: node.addresses()?,
                mode: mode.as_str(),
                tun: host.as_ref().map(Host::status),
            });
            // 命名管道请求只在前台事件和可选服务通知均完成后分发。
            notification.map(|()| {
                if let Some(ready) = service_ready.take() {
                    ready();
                }
                true
            })?
        };
        'round: loop {
            inputs.check().await?;
            #[cfg(target_os = "linux")]
            tokio::select! { biased; _ = stop_signal(&mut signals) => break, _ = std::future::ready(()) => {} }
            #[cfg(windows)]
            tokio::select! {
                biased;
                _ = wait_stop(&mut service_stop, &mut console_stop) => break,
                _ = std::future::ready(()) => {}
            }
            retiring.reap(false).await?;
            let now = start.elapsed().as_millis() as u64;
            let wall = wall()?;
            #[cfg(target_os = "linux")]
            {
                if watch_binds && now >= next_bind_refresh {
                    next_bind_refresh = now.saturating_add(1_000);
                    let current = crate::bind::discover();
                    let (links_changed, active_binds, active_names) = if let Some(bindings) = dynamic_bindings.as_mut()
                    {
                        let changed = if let Ok(interfaces) = &current {
                            bindings.refresh(node, interfaces, transport.is_none(), wall, now)
                        } else {
                            if bindings.has_interface_declaration() {
                                node.set_bind_stale(true);
                            }
                            bindings.publish_status(node);
                            false
                        };
                        (changed, bindings.addresses(), bindings.names())
                    } else {
                        let changed = current.as_ref().is_ok_and(|interfaces| {
                            network::Bindings {
                                addresses: &mut binds,
                                names: &bind_interfaces,
                                automatic,
                                literals: &literals,
                            }
                            .refresh(node, interfaces, transport.is_none(), wall, now)
                        });
                        (changed, binds.clone(), bind_interfaces.clone())
                    };
                    if links_changed {
                        rpc.update_bind_interfaces(&active_names);
                    }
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
                        connectivity.refresh_mapping(node, &active_binds, now);
                        node.invalidate_local_publication();
                        #[cfg(feature = "connectivity-dht")]
                        node.discovery_revoke_announcement();
                    }
                    if network_changes
                        .as_mut()
                        .is_some_and(|watch| watch.poll(links_changed, wall, now))
                    {
                        node.transports.reset_path_mtu(now);
                        connectivity.network_changed(node);
                        if let Err(error) = node.probe_all(wall, now) {
                            node.record_drop(error);
                        }
                    }
                    #[cfg(target_os = "linux")]
                    if let Ok(interfaces) = &current {
                        let _ = node
                            .transports
                            .refresh_udp_links(interfaces, &active_binds, &active_names, now);
                    }
                    host_udp_budget = current.as_ref().ok().and_then(|interfaces| {
                        tun_name.as_deref().and_then(|name| {
                            crate::bind::member_udp_budget(interfaces, &active_binds, &active_names, name)
                        })
                    });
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
            }
            #[cfg(windows)]
            {
                match crate::permit::interface::snapshot() {
                    Ok(adapters) => {
                        if let Err(error) = bindings.refresh(node, connectivity, &adapters, now) {
                            node.record_drop(error);
                        }
                    }
                    Err(error) if crate::permit::interface::is_snapshot_unavailable(&error) => {}
                    Err(error) => return Err(error),
                }
                poll_connectivity(node, connectivity, now).await?;
                if let Err(error) = node.poll(wall, now) {
                    if WindowsBindings::recoverable(&error) {
                        node.record_drop(error);
                    } else {
                        return Err(error);
                    }
                }
            }
            if node.management_pending() || node.service_pending() {
                pause_proxies(&proxies, &exposures);
                next_proxy_refresh = now;
            }
            if let Some(server) = dns.as_ref() {
                let listeners = running::dns_listeners(node, &proxies);
                dns_published.publish(node, server, listeners);
            }
            #[cfg(target_os = "linux")]
            {
                poll_connectivity(node, connectivity, now).await?;
                node.check_host_routes()?;
                if node
                    .native_io
                    .native
                    .as_ref()
                    .is_some_and(|permit| permit.check().is_err())
                {
                    return Err(Error::ServiceRuntime(
                        bee_core::ServiceRuntimeError::NativeCapabilityClosed,
                    ));
                }
                if !node.transports.tcp_only && bridge.tun_name().is_some() {
                    let overhead = node.peering_tun_overhead(wall);
                    let requested = host_tun_mtu(
                        crate::bind::member_tun_mtu_from_budget(host_udp_budget, overhead),
                        host_ipv6,
                    );
                    if last_host_mtu != Some(requested) {
                        node.transports.tun_mtu = bridge.refresh_owned_mtu(requested)?;
                        last_host_mtu = Some(requested);
                    }
                }
                // 已有连接、授权和路由已由本批 poll 更新。先收发业务包，再建立新连接。
                if transport.is_some() {
                    node.transport_policy().check_alive()?;
                }
                if let Err(error) = bridge.pump(node, wall, now) {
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
                for event in establish(node, wall, now, &mut establishing) {
                    // A closed stdout must not stop the next establishment attempt.
                    let _ = emit(event);
                }
                if let Some(transport) = &mut transport {
                    transport.tick(node, wall, now)?;
                }
                node.poll_publications(wall, now)?;
                if !ready
                    && node.kernel_route_version().is_some()
                    && [false, true]
                        .into_iter()
                        .any(|v6| node.business_ip(node.id(), v6, wall).is_some())
                {
                    node.resume_initial_requests(None, now);
                    publish_startup("ready", node, wall)?;
                    ready = true;
                }
                rpc.tick(node, wall, now).await;
                let mut context = crate::service::mgmt_api::Context {
                    node,
                    connectivity,
                    wall,
                    now,
                    bridge: &bridge,
                    running: Running::new(&mut proxies, &mut exposures, &mut retiring, host_mode, guest.as_ref())
                        .with_startup_ready(ready),
                };
                if let Some(stop) = rpc.poll_journal(&mut context).await {
                    *stop_reply = Some(PendingStop::Management(Box::new(stop)));
                    break;
                }
            }
            #[cfg(windows)]
            {
                let view = local::Context {
                    wall,
                    now,
                    mode,
                    startup_ready: ready,
                    host: host.as_ref(),
                };
                rpc.tick(node, wall, now, view.route_version(node), connectivity).await;
                let mut context = crate::service::mgmt_api::Context {
                    node,
                    connectivity,
                    wall,
                    now,
                    running: Running::new(&mut proxies, &mut exposures, &mut retiring, host_mode)
                        .with_startup_ready(ready),
                    view,
                };
                if let Some(stop) = rpc.poll_journal(&mut context).await {
                    *stop_reply = Some(PendingStop::Management(Box::new(stop)));
                    break;
                }
            }
            // 管理日志完成后可能刚提交新的治理或服务对象，不能等下一轮轮询才发现。
            if node.management_pending() || node.service_pending() {
                pause_proxies(&proxies, &exposures);
                next_proxy_refresh = now;
            }
            #[cfg(windows)]
            if let Some(host) = host.as_mut() {
                host.pump(node, wall, now)?;
            }

            node.bench_tick(now);
            #[cfg(windows)]
            if now >= next_targets {
                next_targets = now.saturating_add(ESTABLISH_RETRY_MS);
                for peer in mesh_targets(node) {
                    if let Err(error) = node.connect_mesh(peer) {
                        node.record_drop(error);
                    }
                }
            }
            {
                #[cfg(target_os = "linux")]
                if let Some(active) = &mut guest
                    && let Err(error) = active.pump(node, wall, now)
                {
                    if let Err(cleanup) = active.close(node, wall, now) {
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
                    maintain_proxies(node, &mut proxies, wall, now);
                    maintain_exposures(node, &mut exposures, wall, now, &mut retiring);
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
            }
            // 写入未落盘前不越过队首，也不让控制请求饿死业务收发。
            for _ in 0..16 {
                // SCM 或控制台可能在上一条命令执行期间请求停止，不再分派后续写操作。
                #[cfg(windows)]
                tokio::select! {
                    biased;
                    _ = wait_stop(&mut service_stop, &mut console_stop) => break 'round,
                    _ = std::future::ready(()) => {}
                }
                if node.service_pending() || deferred_response.is_some() {
                    break;
                }
                let input = match queued_command
                    .take()
                    .map(Ok)
                    .unwrap_or_else(|| inputs.receiver.try_recv())
                {
                    Ok(Some(input)) => input,
                    Err(mpsc::error::TryRecvError::Empty) => break,
                    _ => return Err(Error::ServiceRuntime(bee_core::ServiceRuntimeError::ListenerStopped)),
                };
                let control::Request {
                    decoded,
                    reply,
                    trusted,
                    admin,
                    mut subscription,
                    ..
                } = input;

                // 订阅连接的内部动作先于请求分派：它只由本机已认证连接构造，
                // 外部请求没有对应分支。已登记的后续拉取在这里消费；首帧登记继续走
                // 下面的 typed 分派，由 `handle` 建位置并用同一授权视图回帧。
                if matches!(&subscription, Some(crate::local_control::Subscription::Next { .. })) {
                    let Some(next @ crate::local_control::Subscription::Next { number, .. }) = subscription.take()
                    else {
                        continue;
                    };
                    {
                        let mut context = crate::service::mgmt_api::Context {
                            node,
                            connectivity,
                            wall,
                            now,
                            #[cfg(target_os = "linux")]
                            bridge: &bridge,
                            running: Running::new(
                                &mut proxies,
                                &mut exposures,
                                &mut retiring,
                                host_mode,
                                #[cfg(target_os = "linux")]
                                guest.as_ref(),
                            )
                            .with_startup_ready(ready),
                            #[cfg(windows)]
                            view: local::Context {
                                wall,
                                now,
                                mode,
                                startup_ready: ready,
                                host: host.as_ref(),
                            },
                        };
                        rpc.subscription(number, next, reply, &mut context);
                    }
                    continue;
                }
                let Some(decoded) = decoded else {
                    continue;
                };
                #[cfg(target_os = "linux")]
                let trusted_local = trusted || admin.is_some();
                #[cfg(windows)]
                let trusted_local = trusted;
                let context = local::Context {
                    wall,
                    now,
                    mode,
                    startup_ready: ready,
                    #[cfg(target_os = "linux")]
                    bridge: &bridge,
                    #[cfg(windows)]
                    host: host.as_ref(),
                };
                if let Some(parsed) = local::parse_decoded(&decoded, trusted_local) {
                    match parsed {
                        Err(response) => {
                            let _ = reply.send(response);
                        }
                        Ok(LocalRequest { id, command }) => {
                            if matches!(command, Command::Stop) {
                                *stop_reply = Some(PendingStop::Local { reply, id });
                                break 'round;
                            }
                            let outcome = dispatch(
                                node,
                                command,
                                &id,
                                &context,
                                statistics_mode,
                                Services {
                                    proxies: &mut proxies,
                                    exposures: &mut exposures,
                                    retiring: &mut retiring,
                                    #[cfg(target_os = "linux")]
                                    guest: guest.as_ref(),
                                    exposure_enabled,
                                },
                            );
                            match outcome {
                                LocalOutcome::Immediate(response) => {
                                    let _ = reply.send(response);
                                }
                                LocalOutcome::Deferred(result) => {
                                    {
                                        if node.management_pending() || node.service_pending() {
                                            pause_proxies(&proxies, &exposures);
                                            next_proxy_refresh = now;
                                        }
                                        if node.service_pending() {
                                            if matches!(&result, Err(Error::Rpc(RpcFailure::ServiceCommitBusy))) {
                                                queued_command = Some(Some(crate::local_control::Request {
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
                                    }
                                    let _ = reply.send(local_response(&id, result));
                                }
                            }
                        }
                    }
                    continue;
                }

                {
                    if let Some(request) = crate::service::mgmt_api::parse_decoded(&decoded, admin.is_some()) {
                        match request {
                            Err(response) => {
                                let _ = reply.send(response);
                            }
                            Ok(request) => {
                                let mut context = crate::service::mgmt_api::Context {
                                    node,
                                    connectivity,
                                    wall,
                                    now,
                                    #[cfg(target_os = "linux")]
                                    bridge: &bridge,
                                    running: Running::new(
                                        &mut proxies,
                                        &mut exposures,
                                        &mut retiring,
                                        host_mode,
                                        #[cfg(target_os = "linux")]
                                        guest.as_ref(),
                                    )
                                    .with_startup_ready(ready),
                                    #[cfg(windows)]
                                    view: context,
                                };
                                let stop = rpc.handle(request, reply, admin, subscription, &mut context);
                                if let Some(stop) = stop {
                                    *stop_reply = Some(PendingStop::Management(Box::new(stop)));
                                    break 'round;
                                }
                            }
                        }
                        continue;
                    }
                    let _ = reply.send(crate::local_control::error(
                        None::<String>,
                        "INVALID_ARGUMENT",
                        "Invalid request",
                    ));
                }
            }
            let commands_enabled = queued_command.is_none() && deferred_response.is_none() && !node.service_pending();
            #[cfg(target_os = "linux")]
            let delay = {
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
                if let Some(server) = dns.as_ref() {
                    dns_published.publish(node, server, running::dns_listeners(node, &proxies));
                }
                delay
            };
            #[cfg(windows)]
            let delay = Duration::from_millis(if node.bench.running() { 10 } else { 50 });
            #[cfg(target_os = "linux")]
            let pending = bridge.delivery_pending() || node.bench.sending() || node.egress_ready_now(now);
            #[cfg(windows)]
            let pending = node.bench.sending() || host.is_some() && !node.inbox.is_empty();
            #[cfg(target_os = "linux")]
            let io = std::future::poll_fn(|cx| {
                let mut readiness = crate::runtime::Readiness::default();
                readiness.add(
                    node.poll_ready(cx)
                        .map(|result| result.map_err(|error| std::io::Error::other(error.to_string()))),
                );
                if network_changes
                    .as_mut()
                    .is_some_and(|watch| watch.notified(cx, now, node))
                {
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
            });
            #[cfg(windows)]
            let io = async {
                tokio::select! {
                    biased;
                    ready = async {
                        match host.as_ref() {
                            Some(host) => host.ready().await,
                            None => std::future::pending().await,
                        }
                    } => ready,
                    ready = node.ready() => ready,
                }
            };
            #[cfg(target_os = "linux")]
            let stop = stop_signal(&mut signals);
            #[cfg(windows)]
            let stop = wait_stop(&mut service_stop, &mut console_stop);
            tokio::select! {
                biased;
                _ = stop => break,
                command = inputs.receiver.recv(), if commands_enabled => queued_command = Some(command.flatten()),
                ready = io => ready?,
                _ = tokio::task::yield_now(), if pending => {},
                _ = tokio::time::sleep(delay) => {},
            }
        }
        Ok(())
    };
    let result: Result<()> = work.await;
    for entry in exposures.values() {
        entry.proxy.cancel();
    }
    for entry in proxies.values() {
        entry.proxy.cancel();
    }
    #[cfg(windows)]
    if stop_reply.is_some()
        && let Some(stopping) = stopping
    {
        stopping();
    }

    // 预取的请求已离开接收队列，停止入口时不会再被队列清理逻辑看见。
    #[cfg(windows)]
    if let Some(request) = queued_command.take().flatten() {
        request.reject_stopping();
    }
    // 不在清理中短路：先停止入口及发布，再释放发现后端，最后由所有者关闭节点和设备。
    #[cfg(windows)]
    let control_cleanup = inputs.quiesce().await;
    #[cfg(target_os = "linux")]
    let relay_cleanup = node.stop_kernel_relay(wall().unwrap_or(initial), start.elapsed().as_millis() as u64);
    #[cfg(target_os = "linux")]
    let endpoint_cleanup = node.stop_kernel_endpoint(wall().unwrap_or(initial), start.elapsed().as_millis() as u64);
    #[cfg(target_os = "linux")]
    {
        // 先结束本节点所有计算任务，再释放运输与主机设备。
        node.crypto = Default::default();
    }
    let dns_cleanup = match dns.take() {
        Some(server) => server.shutdown().await.map_err(Error::from),
        None => Ok(()),
    };
    #[cfg(windows)]
    if host.is_some() {
        node.withdraw_address_forwarding();
    }
    rpc.cancel_waiters();
    let reload_cleanup = {
        #[cfg(target_os = "linux")]
        inputs.stop_accepting();
        rpc.shutdown_journal().await;
        rpc.shutdown_reload().await
    };
    let connectivity_cleanup = connectivity::shutdown(node).await;
    #[cfg(all(windows, feature = "connectivity-mapping"))]
    let connectivity_cleanup = connectivity_cleanup.and(connectivity.finish_rebind().await);
    let mut proxy_cleanup = Ok(());
    for entry in exposures.values() {
        proxy_cleanup = proxy_cleanup.and(entry.proxy.close_async().await.map_err(Error::from));
    }
    for entry in proxies.values() {
        proxy_cleanup = proxy_cleanup.and(entry.proxy.close_async().await.map_err(Error::from));
    }
    drop(exposures);
    drop(proxies);
    proxy_cleanup = proxy_cleanup.and(retiring.reap(true).await);
    let service_cleanup = node.shutdown_service().await;
    #[cfg(target_os = "linux")]
    {
        *service_closed = true;
    }
    if let Some((response, id, reply)) = deferred_response {
        let response = match &service_cleanup {
            Ok(()) => response,
            Err(_) => Err(Error::Rpc(RpcFailure::ServicePersistenceFailed)),
        };
        let _ = reply.send(local_response(&id, response));
    }
    #[cfg(windows)]
    return [
        control_cleanup,
        dns_cleanup,
        reload_cleanup,
        connectivity_cleanup,
        proxy_cleanup,
        service_cleanup,
    ]
    .into_iter()
    .fold(result, combine);
    #[cfg(target_os = "linux")]
    {
        *connectivity_closed = true;
        let guest_cleanup = guest.as_mut().map_or(Ok(()), |active| {
            active.close(node, wall().unwrap_or(initial), start.elapsed().as_millis() as u64)
        });
        let host_cleanup = bridge.close_host();
        if let Some(transport) = &mut transport {
            transport.close_async().await;
            // Retire native Node state only after every owned connect result and task is gone.
            let _ = node.poll(wall().unwrap_or(initial), start.elapsed().as_millis() as u64);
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
        *stopped_event = Some(NodeEvent::StoppedDetailed(Box::new(
            crate::service::event::StoppedDetails {
                scheduler: scheduler_status(node, now, &node.mesh_path_views(now)),
                path_metrics_total: node.resources().path_metrics,
                path_metrics_report_limit: 64,
                path_metrics: path_metrics(node),
                bridge: bridge.stats.clone(),
                egress: node.egress_stats(now),
                multicast: node.multicast_status(now),
                mesh: mesh_status(node),
            },
        )));
        Ok(())
    }
}
