//! Windows 的成员配置、前台循环和命名管道入口。
use super::host::{self, Host};
use super::{NodeEvent, PublishedEvent};
use crate::{Limits, Node, enrollment, local_control as control};
use bee_core::{
    DecodeError, Error, Result, RpcFailure,
    membership::{TICKET_LEN, Ticket},
    policy::DirectPolicy,
};
use bee_local_config::identity;
use bee_local_config::toml_config::ConfigValue;
use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    collections::BTreeSet,
    io,
    net::{IpAddr, SocketAddr},
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use crate::management_rpc::{Hex, Identifier, decode, hex};

const BAD_CONFIG: Error = Error::Decode(DecodeError::InvalidValue {
    field: "member configuration",
    reason: "invalid or unsupported configuration",
});

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    identity_file: PathBuf,
    ticket_file: PathBuf,
    roots: Vec<Hex<32>>,
    state_dir: PathBuf,
    bind: Vec<SocketAddr>,
    control_socket: PathBuf,
    log_level: Option<String>,
    statistics: Option<ConfigValue>,
    dns: Option<DnsConfig>,
    admin_socket: Option<PathBuf>,
    admin_public: Option<Hex<32>>,
    initialize: bool,
    management: Governance,
    bootstraps: Vec<Bootstrap>,
    #[serde(default)]
    peering: Vec<crate::peering::MemberMapping>,
    #[serde(default)]
    connectivity: Connectivity,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DnsConfig {
    listen: SocketAddr,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Governance {
    state_file: PathBuf,
    root: Hex<32>,
    epoch: u64,
    realm: Identifier<bee_core::management::RealmId>,
    initialize: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Bootstrap {
    ticket_file: PathBuf,
    endpoints: Vec<SocketAddr>,
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct Connectivity {
    #[serde(default)]
    stun: Vec<StunTarget>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StunTarget {
    socket: usize,
    server: SocketAddr,
}

fn protected(path: &Path, max: usize) -> Result<Vec<u8>> {
    bee_local_config::protected(path, max).map_err(|error| match error {
        bee_local_config::ConfigError::Io(error) => error.into(),
        bee_local_config::ConfigError::Invalid(_) => BAD_CONFIG,
    })
}

/// Fixed-address Direct UDP listeners on Windows. Each declared bind keeps its slot index so a
/// missing address never changes another declaration's STUN or peer source.
struct WindowsBindings {
    declared: Vec<SocketAddr>,
    active: Vec<bool>,
    identities: Vec<Option<(String, u32)>>,
    failures: std::collections::BTreeMap<usize, (u8, u64, String)>,
}

impl WindowsBindings {
    fn new(declared: Vec<SocketAddr>) -> Self {
        Self {
            active: vec![false; declared.len()],
            identities: vec![None; declared.len()],
            declared,
            failures: std::collections::BTreeMap::new(),
        }
    }

    fn identity(
        address: SocketAddr,
        adapters: &[bee_interface::WindowsAdapter],
    ) -> Option<Option<(String, u32)>> {
        if address.ip().is_loopback() {
            return Some(None);
        }
        let mut matching = adapters.iter().filter(|adapter| {
            adapter.up
                && adapter.addresses.iter().any(|current| {
                    current.ip == address.ip()
                        && !current.flags.tentative
                        && !current.flags.duplicate
                        && !current.flags.deprecated
                })
        });
        let adapter = matching.next()?;
        if matching.next().is_some() {
            return None;
        }
        let index = if address.is_ipv4() {
            adapter.ipv4_index
        } else {
            adapter.ipv6_index
        }?;
        Some(Some((adapter.stable_id.clone(), index)))
    }

    fn recoverable(error: &Error) -> bool {
        crate::permit::interface::is_snapshot_unavailable(error)
            || matches!(
                error,
                Error::Rpc(RpcFailure::WindowsInterfaceChanged | RpcFailure::WindowsInterfaceBind)
                    | Error::Invalid(
                        "NATIVE_RESULT_UNCERTAIN"
                            | "WINDOWS_INTERFACE_ADDRESS"
                            | "WINDOWS_INTERFACE_IDENTITY"
                            | "WINDOWS_INTERFACE_INDEX"
                            | "WINDOWS_INTERFACE_SCOPE"
                    )
            )
    }

    fn publish(&self, node: &mut Node) {
        let active = self.active.iter().filter(|active| **active).count();
        let mut waiting = Vec::new();
        for (index, present) in self.active.iter().enumerate() {
            if *present {
                continue;
            }
            let reason = self
                .failures
                .get(&index)
                .map(|(_, _, reason)| reason.clone())
                .unwrap_or_else(|| "BIND_ADDRESS_UNAVAILABLE".to_owned());
            waiting.push(crate::status::TransportWaitResponse {
                declaration: Some(index),
                reason,
            });
        }
        let state = if active == 0 {
            "offline"
        } else if waiting.is_empty() {
            "available"
        } else {
            "partial"
        };
        node.transport_status = Some(crate::status::TransportStatusResponse {
            state: state.to_owned(),
            waiting,
        });
    }

    fn backoff(now: u64, attempts: u8) -> u64 {
        const DELAYS: [u64; 6] = [1, 2, 4, 8, 16, 30];
        let delay = DELAYS[usize::from(attempts.saturating_sub(1)).min(DELAYS.len() - 1)];
        now.saturating_add(delay.saturating_mul(1000))
    }

    fn refresh(
        &mut self,
        node: &mut Node,
        adapters: &[bee_interface::WindowsAdapter],
        now: u64,
    ) -> Result<()> {
        for index in 0..self.declared.len() {
            let address = self.declared[index];
            let current = Self::identity(address, adapters);
            let present = current.is_some();
            let current_identity = current.flatten();
            if self.active[index] && (!present || self.identities[index] != current_identity) {
                let _ = node.retire_direct_socket(index, now);
                self.active[index] = false;
                self.identities[index] = None;
            } else if !self.active[index]
                && let Some(identity) = current_identity
            {
                if self
                    .failures
                    .get(&index)
                    .is_some_and(|(_, next, _)| now < *next)
                {
                    continue;
                }
                let result = (|| -> Result<()> {
                    let socket = std::net::UdpSocket::bind(address)?;
                    node.install_direct_socket(index, crate::runtime::Io::new(socket))?;
                    Ok(())
                })();
                match result {
                    Ok(()) => {
                        self.active[index] = true;
                        self.identities[index] = Some(identity);
                        self.failures.remove(&index);
                    }
                    Err(error) => {
                        let reason = error.to_string();
                        node.record_drop(error);
                        let entry = self.failures.entry(index).or_insert((0, 0, String::new()));
                        entry.0 = entry.0.saturating_add(1);
                        entry.1 = Self::backoff(now, entry.0);
                        entry.2 = reason;
                    }
                }
            }
        }
        self.publish(node);
        Ok(())
    }
}

fn load_config(path: &Path) -> Result<Config> {
    let bytes = protected(path, 64 * 1024)?;
    let document = bee_local_config::toml_config::document(&bytes).map_err(|_| BAD_CONFIG)?;
    let config: Config = toml_edit::de::from_document(document).map_err(|error| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("BAD_MEMBER_CONFIG: {error}"),
        )
    })?;
    if config
        .dns
        .as_ref()
        .is_some_and(|dns| !dns.listen.ip().is_loopback() || dns.listen.port() == 0)
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "BAD_DNS_LISTEN: dns.listen 必须使用回环地址和非零端口",
        )
        .into());
    }
    if config.initialize || config.management.initialize {
        return Err(Error::Invalid("WINDOWS_MEMBER_JOIN_REQUIRED"));
    }
    if !config.state_dir.is_absolute()
        || config.management.state_file.parent() != Some(config.state_dir.as_path())
        || config.admin_socket.is_some() != config.admin_public.is_some()
        || config.bind.is_empty()
        || config.bind.len() > crate::MAX_BIND_ADDRESSES
        || config.bootstraps.len() > 4
        || config.connectivity.stun.len() > 8
    {
        return Err(BAD_CONFIG);
    }
    Ok(config)
}

fn wall() -> Result<u64> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| Error::Rpc(bee_core::RpcFailure::ProvisionClock))?
        .as_secs())
}

fn ticket(path: &Path) -> Result<Ticket> {
    Ticket::decode(&protected(path, TICKET_LEN)?)
}

fn emit(event: NodeEvent) -> Result<()> {
    super::output::write_event(&PublishedEvent::new(event, None))?;
    Ok(())
}

pub use super::run::{Mode, RunOptions};

pub(super) struct ServiceControl {
    pub stop: tokio::sync::oneshot::Receiver<()>,
    pub ready: Box<dyn FnOnce()>,
}

impl Mode {
    fn as_str(self) -> &'static str {
        match self {
            Self::Userspace => "userspace",
            Self::Host => "host",
        }
    }
}

/// 启动 Windows 前台成员，宿主模式需要管理员权限。
pub fn run(options: RunOptions<'_>) -> Result<()> {
    let RunOptions {
        config: config_path,
        mode,
    } = options;
    if mode == Mode::Host {
        host::require_admin()?;
    }
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(serve(config_path, mode, None))
}

pub(super) fn run_service(config_path: &Path, service: ServiceControl) -> Result<()> {
    host::require_admin()?;
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(serve(config_path, Mode::Host, Some(service)))
}

async fn wait_signal(receiver: &mut Option<tokio::sync::oneshot::Receiver<()>>) {
    match receiver {
        Some(receiver) => {
            let _ = receiver.await;
        }
        None => std::future::pending::<()>().await,
    }
}

async fn serve(config_path: &Path, mode: Mode, service: Option<ServiceControl>) -> Result<()> {
    let (mut service_stop, mut service_ready) = match service {
        Some(ServiceControl { stop, ready }) => (Some(stop), Some(ready)),
        None => (None, None),
    };
    let mut console_stop = if service_stop.is_none() {
        let mut ctrl_c = tokio::signal::windows::ctrl_c()?;
        let mut ctrl_break = tokio::signal::windows::ctrl_break()?;
        let (sender, receiver) = tokio::sync::oneshot::channel();
        tokio::spawn(async move {
            tokio::select! {
                _ = ctrl_c.recv() => {}
                _ = ctrl_break.recv() => {}
            }
            let _ = sender.send(());
        });
        Some(receiver)
    } else {
        None
    };
    let config = load_config(config_path)?;
    let statistics = crate::telemetry::config::parse(config.statistics.as_ref())?;
    let level = super::output::log_level(config.log_level.as_deref().unwrap_or("info"))
        .ok_or(BAD_CONFIG)?;
    super::output::set_log_level(level);
    if mode == Mode::Host
        && config
            .bind
            .iter()
            .any(|address| address.ip().is_unspecified())
    {
        return Err(Error::Invalid("WINDOWS_HOST_UNDERLAY_REQUIRED"));
    }
    let device = identity::load(&config.identity_file)?;
    let own = ticket(&config.ticket_file)?;
    let network = own.claims.network;
    let authorities: Vec<_> = config.roots.into_iter().map(Into::into).collect();
    // 等待旧设备释放期间不占用控制入口，也不提前冻结票据校验时钟。
    let tunnel = if mode == Mode::Host {
        tokio::select! {
            _ = wait_signal(&mut service_stop) => return Ok(()),
            _ = wait_signal(&mut console_stop) => return Ok(()),
            identity = Host::prepare(network, device.id(), &config.state_dir) => Some(identity?),
        }
    } else {
        None
    };
    let initial = wall()?;
    let mut bootstrap_ids = BTreeSet::new();
    let mut bootstrap_endpoints = BTreeSet::new();
    let mut bootstraps = Vec::with_capacity(config.bootstraps.len());
    for bootstrap in config.bootstraps {
        let ticket = ticket(&bootstrap.ticket_file)?;
        ticket.verify(network, &authorities, initial)?;
        if ticket.claims.revoked
            || ticket.claims.subject == device.public()
            || !bootstrap_ids.insert(ticket.claims.subject)
            || !(1..=crate::MAX_NEIGHBOR_ENDPOINTS).contains(&bootstrap.endpoints.len())
            || bootstrap.endpoints.iter().any(|address| {
                !bee_core::transport::is_unicast_target(*address)
                    || config.bind.contains(address)
                    || !bootstrap_endpoints.insert(*address)
            })
        {
            return Err(DecodeError::InvalidValue {
                field: "bootstrap",
                reason: "invalid, duplicate, revoked, or local bootstrap",
            }
            .into());
        }
        bootstraps.push((ticket, bootstrap.endpoints));
    }
    let admin = config.admin_public.map(|public| control::AdminAccess {
        network,
        public: public.into(),
    });
    let mut server = control::Server::bind_pair(
        &config.control_socket,
        config.admin_socket.as_deref().zip(admin),
    )?;
    let declared_binds = config.bind.clone();
    let mut bindings = WindowsBindings::new(declared_binds);
    let mut node = Node::bind_member_dynamic(
        device,
        enrollment::Config {
            ticket: own,
            authorities,
            sequence_file: config.state_dir.join("member.sequence"),
            management: bee_local_config::management_store::Config {
                state_file: config.management.state_file,
                governance_public: config.management.root.into(),
                epoch: config.management.epoch,
                realm: config.management.realm.into(),
                initialize: false,
            },
        },
        &[],
        Limits::default(),
        (initial, 0),
        enrollment::Access {
            policy: Arc::new(DirectPolicy::default()),
        },
        enrollment::Startup {
            initialize: false,
            check: None,
        },
    )?;
    let mut stun = Vec::with_capacity(config.connectivity.stun.len());
    for StunTarget { socket, server } in config.connectivity.stun {
        if !bee_core::transport::is_unicast_target(server)
            || server.ip().to_canonical() != server.ip()
            || config.bind.contains(&server)
            || bootstrap_endpoints.contains(&server)
            || stun.contains(&(socket, server))
        {
            return Err(Error::Decode(DecodeError::InvalidValue {
                field: "STUN server",
                reason: "invalid, duplicate, or incompatible endpoint",
            }));
        }
        let declared =
            config
                .bind
                .get(socket)
                .copied()
                .ok_or(Error::Decode(DecodeError::InvalidValue {
                    field: "STUN server",
                    reason: "invalid, duplicate, or incompatible endpoint",
                }))?;
        if server.port() == 0
            || server.ip().is_unspecified()
            || server.ip().is_multicast()
            || declared.is_ipv6() != server.is_ipv6()
            || node
                .transport_policy()
                .check_endpoint(bee_core::native::Protocol::Udp, server)
                .is_err()
        {
            return Err(Error::Decode(DecodeError::InvalidValue {
                field: "STUN server",
                reason: "invalid, duplicate, or incompatible endpoint",
            }));
        }
        stun.push((socket, server));
    }
    if !config.peering.is_empty() {
        if mode != Mode::Host {
            return Err(Error::Invalid("WINDOWS_PEERING_REQUIRES_HOST"));
        }
        node.configure_member_mappings(
            config.peering,
            config
                .bind
                .iter()
                .copied()
                .chain(bootstrap_endpoints)
                .chain(stun.iter().map(|&(_, server)| server)),
        )?;
    }
    for (ticket, addresses) in bootstraps {
        node.add_bootstrap(ticket, addresses, initial, 0)?;
    }
    node.set_statistics_enabled(statistics.mode() != "off");
    #[cfg(feature = "otel")]
    let _exporter = statistics
        .endpoint()
        .map(|endpoint| {
            crate::telemetry::otel::Exporter::start(node.statistics_registry(), endpoint)
        })
        .transpose()?;
    #[cfg(not(feature = "otel"))]
    let _ = statistics.endpoint();
    let mut dns_published = super::dns::DnsPublisher::default();
    let dns = if let Some(config) = config.dns {
        let server =
            super::dns::DnsServer::bind(config.listen, super::dns::DnsZone::default()).await?;
        dns_published.publish(&node, &server, []);
        Some(server)
    } else {
        None
    };
    let mut host = tunnel
        .map(|identity| Host::open(&mut node, identity))
        .transpose()?;
    match crate::permit::interface::snapshot() {
        Ok(adapters) => {
            bindings.refresh(&mut node, &adapters, 0)?;
        }
        Err(error) if crate::permit::interface::is_snapshot_unavailable(&error) => {}
        Err(error) => return Err(error),
    }
    emit(NodeEvent::WindowsReady {
        node: hex(&node.id()),
        public: hex(&node.identity.public()),
        network: hex(&network),
        bind: node.addresses()?,
        mode: mode.as_str(),
        tun: host.as_ref().map(Host::status),
    })?;
    if let Some(ready) = service_ready.take() {
        ready();
    }

    let start = Instant::now();
    enum WindowsStop {
        Legacy(tokio::sync::oneshot::Sender<Value>),
        Local {
            reply: tokio::sync::oneshot::Sender<Value>,
            id: bee_apiary_core::rpc::Id,
        },
    }
    let mut stop_reply: Option<WindowsStop> = None;
    let result: Result<()> = async {
        let mut next_targets = 0;
        let mut next_stun = 0;
        loop {
            server.check().await?;
            let now = start.elapsed().as_millis() as u64;
            let wall = wall()?;
            let delay = Duration::from_millis(if node.bench.running() { 10 } else { 50 });
            tokio::select! {
                biased;
                _ = wait_signal(&mut service_stop) => break,
                _ = wait_signal(&mut console_stop) => break,
                request = server.receiver.recv() => {
                    let Some(Some(request)) = request else {
                        return Err(Error::ServiceRuntime(bee_core::ServiceRuntimeError::ListenerStopped));
                    };
                    if let Some(local) =
                        super::local_protocol::parse(&request.bytes, request.trusted)
                    {
                        match local {
                            Err(response) => {
                                let _ = request.reply.send(response);
                            }
                            Ok(local) => match local.command {
                                super::local_protocol::Command::Status => {
                                    let result = status_view(&mut node, wall, now, mode, host.as_ref())
                                        .and_then(|value| super::local_protocol::success(&local.id, value));
                                    let response = result.unwrap_or_else(|error| {
                                        super::local_protocol::failure(json!(local.id.as_str()), &error)
                                    });
                                    let _ = request.reply.send(response);
                                }
                                super::local_protocol::Command::Statistics => {
                                    let value = crate::member_status::MemberStatistics::capture(
                                        &mut node,
                                        wall,
                                        now,
                                        statistics.mode(),
                                    );
                                    let response = super::local_protocol::success(&local.id, value)
                                        .unwrap_or_else(|error| {
                                            super::local_protocol::failure(json!(local.id.as_str()), &error)
                                        });
                                    let _ = request.reply.send(response);
                                }
                                super::local_protocol::Command::Stop => {
                                    stop_reply = Some(WindowsStop::Local {
                                        reply: request.reply,
                                        id: local.id,
                                    });
                                    break;
                                }
                                super::local_protocol::Command::BenchStart(params) => {
                                    let result = super::local_protocol::bench_peer(
                                        &params.target,
                                        |address| node.bench_resolve(address, now),
                                    )
                                    .and_then(|peer| {
                                        super::local_protocol::bench_start(
                                            &mut node,
                                            peer,
                                            params.channel.as_deref(),
                                            now,
                                        )
                                    })
                                    .and_then(|value| {
                                        super::local_protocol::success(&local.id, value)
                                    });
                                    let response = result.unwrap_or_else(|error| {
                                        super::local_protocol::failure(
                                            json!(local.id.as_str()),
                                            &error,
                                        )
                                    });
                                    let _ = request.reply.send(response);
                                }
                                super::local_protocol::Command::BenchStatus(run_id) => {
                                    let result = super::local_protocol::bench_status(
                                        &node, run_id,
                                    )
                                    .and_then(|value| {
                                        super::local_protocol::success(&local.id, value)
                                    });
                                    let response = result.unwrap_or_else(|error| {
                                        super::local_protocol::failure(
                                            json!(local.id.as_str()),
                                            &error,
                                        )
                                    });
                                    let _ = request.reply.send(response);
                                }
                            },
                        }
                        continue;
                    }
                    match command(
                        &mut node,
                        &request,
                        wall,
                        now,
                        mode,
                        host.as_ref(),
                        statistics.mode(),
                    ) {
                        Some(response) => { let _ = request.reply.send(response); }
                        None => { stop_reply = Some(WindowsStop::Legacy(request.reply)); break; }
                    }
                }
                ready = async {
                    match host.as_ref() {
                        Some(host) => host.ready().await,
                        None => std::future::pending().await,
                    }
                } => { ready?; },
                ready = node.ready() => { ready?; },
                _ = tokio::task::yield_now(), if node.bench.sending() || host.is_some() && !node.inbox.is_empty() => {},
                _ = tokio::time::sleep(delay) => {},
            }
            let now = start.elapsed().as_millis() as u64;
            let wall = self::wall()?;
            match crate::permit::interface::snapshot() {
                Ok(adapters) => {
                    if let Err(error) = bindings.refresh(&mut node, &adapters, now) {
                        node.record_drop(error);
                    }
                }
                Err(error) if crate::permit::interface::is_snapshot_unavailable(&error) => {}
                Err(error) => return Err(error),
            }
            node.poll_stun_servers(&stun, &mut next_stun, now);
            if let Err(error) = node.poll(wall, now) {
                if WindowsBindings::recoverable(&error) {
                    node.record_drop(error);
                } else {
                    return Err(error);
                }
            }
            if let Some(server) = &dns {
                dns_published.publish(&node, server, []);
            }
            if let Some(host) = &mut host {
                host.pump(&mut node, now)?;
            }
            node.bench_tick(now);
            if now >= next_targets {
                next_targets = now.saturating_add(2_000);
                let targets: Vec<_> = node
                    .trust
                    .members
                    .iter()
                    .filter(|(peer, member)| {
                        **peer != node.id() && member.data && !node.mesh_target_registered(**peer)
                    })
                    .map(|(peer, _)| *peer)
                    .take(8)
                    .collect();
                for peer in targets {
                    if let Err(error) = node.connect_mesh(peer) {
                        node.record_drop(error);
                    }
                }
            }
        }
        Ok(())
    }
    .await;
    let dns_result = match dns {
        Some(server) => server.shutdown().await.map_err(Error::from),
        None => Ok(()),
    };
    let result = result
        .and(dns_result)
        .and(server.quiesce().await)
        .and(host.map_or(Ok(()), |host| host.close(&mut node)))
        .and(node.shutdown_management().await);
    drop(node);
    if let Some(pending) = stop_reply {
        match pending {
            WindowsStop::Legacy(reply) => {
                let value = match &result {
                    Ok(()) => json!({"event":"stopped"}),
                    Err(error) => json!({"event":"command_error","reason":error.to_string()}),
                };
                let _ = reply.send(value);
            }
            WindowsStop::Local { reply, id } => {
                let id_value = json!(id.as_str());
                let value = match &result {
                    Ok(()) => {
                        super::local_protocol::success(&id, crate::member_control::LocalStopped {})
                            .unwrap_or_else(|_| {
                                super::local_protocol::failure(
                                    id_value,
                                    &Error::Rpc(RpcFailure::Internal),
                                )
                            })
                    }
                    Err(error) => super::local_protocol::failure(id_value, error),
                };
                let _ = reply.send(value);
            }
        }
    }
    result.and(server.close().await)?;
    let _ = super::output::flush().await;
    emit(NodeEvent::Stopped)
}

fn status_view(
    node: &mut Node,
    wall: u64,
    now: u64,
    mode: Mode,
    host: Option<&Host>,
) -> Result<crate::member_status::MemberStatus> {
    let dht = crate::status::DhtStatus::Unsupported(crate::status::DhtUnsupported {
        enabled: false,
        feature_available: false,
    });
    let connectivity_summary = crate::status::connectivity_summary(node, now, dht, None);
    let paths = node.mesh_path_views(now);
    let mappings = node
        .peering_routes()
        .iter()
        .map(crate::status::PeeringMapping::member)
        .collect::<Vec<_>>();
    let peering = crate::status::PeeringStatus {
        configured: !mappings.is_empty(),
        mappings,
        relay: Default::default(),
    };
    let node_status = node.status(wall);
    let mut status = crate::member_status::MemberStatus::capture(node, wall, now, &paths, peering)?;
    status.node_id = Some(Hex(node_status.node_id));
    status.network_id = Some(Hex(node_status.network_id));
    status.management_ready = Some(node_status.management_ready);
    status.address_forwarding_ready = Some(node_status.address_forwarding_ready);
    status.ipv4 = node_status.ipv4;
    status.ipv6 = node_status.ipv6;
    status.resources = Some(node_status.resources);
    status.mode = Some(mode.as_str().to_owned());
    status.tun = host.map(Host::status);
    status.bind = Some(node.addresses()?);
    status.management = Some(crate::status::management_status(node));
    status.connectivity_summary = Some(connectivity_summary);
    if let Some(state) = node.management_state() {
        let (seq, commit_id) = state.head();
        status.head = Some(crate::management_rpc::HeadRef { seq, commit_id });
    }
    status.neighbors = Some(node.live(now).len());
    Ok(status)
}

fn command(
    node: &mut Node,
    request: &control::Request,
    wall: u64,
    now: u64,
    mode: Mode,
    host: Option<&Host>,
    statistics_mode: &'static str,
) -> Option<Value> {
    let invalid = || json!({"event":"command_error","reason":"BAD_SERVICE_CONFIG_OR_COMMAND"});
    let Ok(value) = serde_json::from_slice::<Value>(&request.bytes) else {
        return Some(invalid());
    };
    if value == json!({"op":"statistics"}) {
        let value =
            crate::member_status::MemberStatistics::capture(node, wall, now, statistics_mode);
        let mut response = match serde_json::to_value(value) {
            Ok(response) => response,
            Err(_) => return Some(invalid()),
        };
        response["event"] = json!("statistics");
        return Some(response);
    }
    if value == json!({"op":"stop"}) && request.admin.is_none() {
        if request.trusted {
            return None;
        }
        return Some(json!({"event":"command_error","reason":"UNSUPPORTED"}));
    }
    if request.admin.is_none()
        && matches!(
            value.get("op").and_then(Value::as_str),
            Some("bench_start" | "bench_status")
        )
    {
        if !request.trusted {
            return Some(json!({"event":"command_error","reason":"UNSUPPORTED"}));
        }
        let response = serde_json::from_value::<BenchCommand>(value)
            .map_err(|_| BAD_CONFIG)
            .and_then(|command| match command {
                BenchCommand::Start { target, channel } => {
                    let peer = match target.parse::<IpAddr>() {
                        Ok(address) => node.bench_resolve(address, now)?,
                        Err(_) => decode::<32>(&target)?,
                    };
                    node.bench_start(
                        peer,
                        channel.as_deref().map(crate::bench::channel).transpose()?,
                        now,
                    )
                    .map(crate::service::legacy_control::bench_started)
                }
                BenchCommand::Status { run_id } => node
                    .bench_status(u32::from_be_bytes(decode::<4>(&run_id)?))
                    .and_then(crate::service::legacy_control::bench_status),
            });
        return Some(
            response.unwrap_or_else(
                |error| json!({"event":"command_error","reason":error.to_string()}),
            ),
        );
    }
    let mut status = || -> Result<Value> {
        serde_json::to_value(status_view(node, wall, now, mode, host)?)
            .map_err(|_| Error::Rpc(RpcFailure::Internal))
    };
    if value == json!({"op":"status"}) {
        return Some(match status() {
            Ok(mut status) => {
                status["event"] = json!("status");
                status
            }
            Err(error) => json!({"event":"command_error","reason":error.to_string()}),
        });
    }
    let Some(id) = value.get("id").filter(|v| {
        v.as_str()
            .is_some_and(|id| !id.is_empty() && id.len() <= 128)
    }) else {
        return Some(invalid());
    };
    let reply = |result: Result<Value>| match result {
        Ok(result) => control::result(id.clone(), result),
        Err(error) => {
            control::error_with_reason(id.clone(), "INTERNAL", "INTERNAL", &error.to_string())
        }
    };
    Some(
        if value == json!({"v":1,"id":id,"method":"node.status","params":{}}) {
            reply(status())
        } else if value == json!({"v":1,"id":id,"method":"observability.statistics","params":{}}) {
            reply(
                crate::management_rpc::observability_statistics(
                    statistics_mode,
                    node.statistics_registry().snapshot(wall, now),
                )
                .and_then(|response| {
                    serde_json::to_value(response)
                        .map_err(|_| Error::Rpc(bee_core::RpcFailure::Internal))
                }),
            )
        } else if value["v"] == 1
            && matches!(
                value["method"].as_str(),
                Some("events.subscribe" | "management.wait_commit")
            )
        {
            control::error(
                id.clone(),
                "UNSUPPORTED",
                "Streaming and commit waits are unavailable on Windows",
            )
        } else {
            control::error(
                id.clone(),
                "INVALID_ARGUMENT",
                "Unsupported member control request",
            )
        },
    )
}

#[derive(Deserialize)]
#[serde(tag = "op", deny_unknown_fields)]
enum BenchCommand {
    #[serde(rename = "bench_start")]
    Start {
        target: String,
        channel: Option<String>,
    },
    #[serde(rename = "bench_status")]
    Status { run_id: String },
}
