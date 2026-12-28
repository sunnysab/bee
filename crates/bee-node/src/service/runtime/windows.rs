//! Windows 的成员配置、前台循环和命名管道入口。
use super::connectivity;
use super::host::{self, Host};
use super::{NodeEvent, PublishedEvent};
use crate::{Limits, Node, enrollment, local_control as control};
use bee_control_protocol::codec::DecodedRequest;
use bee_control_protocol::proto::{self, response::Outcome};
use bee_core::{
    DecodeError, Error, Result, RpcFailure,
    membership::{TICKET_LEN, Ticket},
    policy::DirectPolicy,
};
use bee_local_config::identity;
use bee_local_config::network_registry;
use bee_local_config::toml_config::ConfigValue;
use serde::Deserialize;
use std::{
    collections::BTreeSet,
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use tokio::sync::oneshot;

use super::member_plan::{self, BAD_STUN, Field, MemberPlan, Source, StunSource};
use crate::management_rpc::{Hex, Identifier, hex};
const BAD_CONFIG: Error = Error::Decode(DecodeError::InvalidValue {
    field: "member configuration",
    reason: "invalid or unsupported configuration",
});

struct Config {
    identity_file: PathBuf,
    ticket_file: PathBuf,
    roots: Vec<Hex<32>>,
    state_dir: PathBuf,
    bind: Vec<WindowsBind>,
    control_socket: PathBuf,
    admin_socket: Option<PathBuf>,
    admin_public: Option<Hex<32>>,
    initialize: bool,
    management: Governance,
    bootstraps: Vec<Bootstrap>,
}
struct Governance {
    state_file: PathBuf,
    root: Hex<32>,
    epoch: u64,
    realm: Identifier<bee_core::management::RealmId>,
    initialize: bool,
}

struct Bootstrap {
    ticket_file: PathBuf,
    endpoints: Vec<SocketAddr>,
}

// 反序列化错误可能携带原值。仅向上层返回字段位置和固定错误码。
fn decode_field<T: serde::de::DeserializeOwned>(field: Field<'_>) -> Result<T> {
    bee_local_config::toml_config::deserialize_value(field.value).map_err(|_| field.error("BAD_MEMBER_CONFIG"))
}

fn declarations(cfg: &Field<'_>) -> Result<Config> {
    cfg.keys(&[
        "identity_file",
        "ticket_file",
        "roots",
        "state_dir",
        "bind",
        "control_socket",
        "admin_socket",
        "admin_public",
        "initialize",
        "management",
        "bootstraps",
        "log_level",
        "statistics",
        "dns",
        "connectivity",
    ])?;
    let initialize = decode_field(cfg.child("initialize"))?;
    let management = cfg.child("management");
    management.keys(&["state_file", "root", "epoch", "realm", "initialize"])?;
    let management = Governance {
        state_file: decode_field(management.child("state_file"))?,
        root: decode_field(management.child("root"))?,
        epoch: decode_field(management.child("epoch"))?,
        realm: decode_field(management.child("realm"))?,
        initialize: decode_field(management.child("initialize"))?,
    };
    let mut bootstraps = Vec::new();
    for bootstrap in cfg.child("bootstraps").array(0..=4)? {
        bootstrap.keys(&["ticket_file", "endpoints"])?;
        bootstraps.push(Bootstrap {
            ticket_file: decode_field(bootstrap.child("ticket_file"))?,
            endpoints: decode_field(bootstrap.child("endpoints"))?,
        });
    }
    Ok(Config {
        identity_file: decode_field(cfg.child("identity_file"))?,
        ticket_file: decode_field(cfg.child("ticket_file"))?,
        roots: decode_field(cfg.child("roots"))?,
        state_dir: decode_field(cfg.child("state_dir"))?,
        bind: decode_field(cfg.child("bind"))?,
        control_socket: decode_field(cfg.child("control_socket"))?,
        admin_socket: cfg.optional("admin_socket").map(decode_field).transpose()?,
        admin_public: cfg.optional("admin_public").map(decode_field).transpose()?,
        initialize,
        management,
        bootstraps,
    })
}

fn protected(path: &Path, max: usize) -> Result<Vec<u8>> {
    bee_local_config::protected(path, max).map_err(|error| match error {
        bee_local_config::ConfigError::Io(error) => error.into(),
        bee_local_config::ConfigError::Invalid(_) => BAD_CONFIG,
    })
}

#[derive(Clone, Deserialize, PartialEq, Eq)]
#[serde(try_from = "String")]
enum WindowsBind {
    Address(SocketAddr),
    Interface { name: String, port: u16 },
}

impl TryFrom<String> for WindowsBind {
    type Error = &'static str;

    fn try_from(value: String) -> std::result::Result<Self, Self::Error> {
        if let Ok(address) = value.parse() {
            return Ok(Self::Address(address));
        }
        let (name, port) = value.rsplit_once(':').ok_or("expected interface:port")?;
        if name.trim().is_empty() || name.contains(':') || name.parse::<std::net::IpAddr>().is_ok() {
            return Err("invalid interface name");
        }
        let port = port.parse().ok().filter(|p| *p != 0).ok_or("invalid UDP port")?;
        Ok(Self::Interface {
            name: name.to_owned(),
            port,
        })
    }
}

impl WindowsBind {
    fn resolve(&self, adapters: &[bee_interface::WindowsAdapter]) -> Option<SocketAddr> {
        let Self::Interface { name, port } = self else {
            return self.literal();
        };
        let mut matching = adapters.iter().filter(|a| a.up && a.name == *name);
        let adapter = matching.next()?;
        if matching.next().is_some() {
            return None;
        }
        // 每个声明占用一个固定槽位。优先稳定 IPv4，避免地址枚举顺序变化导致反复重绑。
        let ip = adapter
            .addresses
            .iter()
            .filter(|a| !a.flags.tentative && !a.flags.duplicate && !a.flags.deprecated)
            .filter(|a| !a.ip.is_loopback() && !a.ip.is_unspecified() && !a.ip.is_multicast())
            .filter(|a| match a.ip {
                std::net::IpAddr::V4(ip) => !ip.is_link_local() && !ip.is_broadcast(),
                std::net::IpAddr::V6(ip) => {
                    !a.flags.temporary && !ip.is_unicast_link_local() && ip.to_ipv4_mapped().is_none()
                }
            })
            .map(|a| a.ip)
            .min()?;
        Some(SocketAddr::new(ip, *port))
    }

    fn literal(&self) -> Option<SocketAddr> {
        match self {
            Self::Address(address) => Some(*address),
            Self::Interface { .. } => None,
        }
    }
}

type ActiveBind = (SocketAddr, Option<(String, u32)>);

/// 保持声明槽位不变，地址、适配器身份或索引变化时只替换对应套接字。
struct WindowsBindings {
    declared: Vec<WindowsBind>,
    active: Vec<Option<ActiveBind>>,
    failures: std::collections::BTreeMap<usize, (u8, u64, String)>,
}

impl WindowsBindings {
    fn new(declared: Vec<WindowsBind>) -> Self {
        Self {
            active: vec![None; declared.len()],
            declared,
            failures: std::collections::BTreeMap::new(),
        }
    }

    fn identity(address: SocketAddr, adapters: &[bee_interface::WindowsAdapter]) -> Option<Option<(String, u32)>> {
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
        let active = self.active.iter().flatten().count();
        let mut waiting = Vec::new();
        for (index, present) in self.active.iter().enumerate() {
            if present.is_some() {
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
        _connectivity: &mut connectivity::Config,
        adapters: &[bee_interface::WindowsAdapter],
        now: u64,
    ) -> Result<()> {
        let mut changed = false;
        for index in 0..self.declared.len() {
            let current = self.declared[index]
                .resolve(adapters)
                .and_then(|address| Self::identity(address, adapters).map(|identity| (address, identity)));
            if self.active[index] == current {
                continue;
            }
            if self.active[index].take().is_some() {
                changed = true;
                #[cfg(feature = "connectivity-mapping")]
                _connectivity.retire_mapping(node, index, now);
                let _ = node.retire_direct_socket(index, now);
            }
            if let Some((address, identity)) = current {
                if self.failures.get(&index).is_some_and(|(_, next, _)| now < *next) {
                    continue;
                }
                let result = (|| -> Result<()> {
                    let socket = std::net::UdpSocket::bind(address)?;
                    node.install_direct_socket(index, crate::runtime::Io::new(socket))?;
                    Ok(())
                })();
                match result {
                    Ok(()) => {
                        changed = true;
                        self.active[index] = Some((address, identity));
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
        if changed {
            #[cfg(feature = "connectivity-dht")]
            node.refresh_discovery_source();
        }
        self.publish(node);
        Ok(())
    }
}

struct WindowsPlan {
    config: Config,
    level: u8,
    statistics: crate::telemetry::config::Config,
    dns: Option<SocketAddr>,
    connectivity: connectivity::Config,
}

fn parse_config(source: &Source) -> Result<WindowsPlan> {
    let cfg = Field {
        value: &source.value,
        path: "$".into(),
    };
    let config = declarations(&cfg)?;
    let mut connectivity = connectivity::Config::parse_backends(source.value.get("connectivity"))?;
    #[cfg(any(feature = "connectivity-dht", feature = "connectivity-mapping"))]
    connectivity.validate_source(config.bind.len(), |index| {
        config.bind.get(index).and_then(WindowsBind::literal)
    })?;
    let dns = member_plan::dns_config(cfg.optional("dns"))?;
    if config.initialize || config.management.initialize {
        return Err(Error::Invalid("WINDOWS_MEMBER_JOIN_REQUIRED"));
    }
    if !config.state_dir.is_absolute()
        || config.management.state_file.parent() != Some(config.state_dir.as_path())
        || config.admin_socket.is_some() != config.admin_public.is_some()
        || config.bind.is_empty()
        || config.bind.len() > crate::MAX_BIND_ADDRESSES
    {
        return Err(BAD_CONFIG);
    }
    let mut bootstrap_endpoints = BTreeSet::new();
    for bootstrap in &config.bootstraps {
        if !(1..=crate::MAX_NEIGHBOR_ENDPOINTS).contains(&bootstrap.endpoints.len())
            || bootstrap.endpoints.iter().any(|address| {
                !bee_core::transport::is_unicast_target(*address)
                    || config.bind.contains(&WindowsBind::Address(*address))
                    || !bootstrap_endpoints.insert(*address)
            })
        {
            return Err(DecodeError::InvalidValue {
                field: "bootstrap",
                reason: "invalid, duplicate, revoked, or local bootstrap",
            }
            .into());
        }
    }
    let statistics = crate::telemetry::config::parse(source.value.get("statistics"))?;
    let plan = MemberPlan {
        log_level: member_plan::log_level(&cfg).map_err(|_| BAD_CONFIG)?,
        dns,
        stun_entries: member_plan::parse_stun(&cfg.child("connectivity"))?,
    };
    let mut targets = Vec::with_capacity(plan.stun_entries.len());
    for entry in plan.stun_entries {
        let socket = match entry.source {
            StunSource::Socket(index, _socket_field) => index,
            StunSource::Automatic => return Err(entry.entry.child("socket").invalid()),
            StunSource::Interface(name, field) => {
                return Err(if name.is_empty() {
                    field.invalid()
                } else {
                    field.error("UNKNOWN_MEMBER_CONFIG_FIELD")
                });
            }
        };
        let member_plan::StunEntry {
            server,
            server_field: _server_field,
            ..
        } = entry;
        let declared = config.bind.get(socket).ok_or(BAD_STUN)?;
        if !bee_core::transport::is_unicast_target(server)
            || server.ip().to_canonical() != server.ip()
            || config.bind.contains(&WindowsBind::Address(server))
            || bootstrap_endpoints.contains(&server)
            || server.port() == 0
            || server.ip().is_unspecified()
            || server.ip().is_multicast()
            || declared
                .literal()
                .is_some_and(|address| address.is_ipv6() != server.is_ipv6())
        {
            return Err(BAD_STUN);
        }
        targets.push((socket, server));
    }
    connectivity.set_stun(targets);
    Ok(WindowsPlan {
        config,
        level: plan.log_level,
        statistics,
        dns: plan.dns,
        connectivity,
    })
}

/// 只检查成员声明，不打开管道、设备或受保护材料。
pub fn inspect_member_config(path: &Path, bytes: &[u8]) -> Result<ConfigValue> {
    member_plan::with_source(path, bytes, |source| {
        parse_config(&source)?;
        Ok(source.value)
    })
}

fn load_config(path: &Path) -> Result<WindowsPlan> {
    let bytes = protected(path, member_plan::MAX_CONFIG_BYTES)?;
    member_plan::with_source(path, &bytes, |source| parse_config(&source))
}

pub(super) fn wall() -> Result<u64> {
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
    pub stop: oneshot::Receiver<()>,
    pub ready: Box<dyn FnOnce()>,
    pub starting: fn(u32),
    pub stopping: fn(),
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

async fn wait_signal(receiver: &mut Option<oneshot::Receiver<()>>) {
    match receiver {
        Some(receiver) => {
            let _ = receiver.await;
        }
        None => std::future::pending::<()>().await,
    }
}

async fn serve(config_path: &Path, mode: Mode, service: Option<ServiceControl>) -> Result<()> {
    let (mut service_stop, mut service_ready, starting, stopping) = match service {
        Some(ServiceControl {
            stop,
            ready,
            starting,
            stopping,
        }) => (Some(stop), Some(ready), Some(starting), Some(stopping)),
        None => (None, None, None, None),
    };
    let mut console_stop = if service_stop.is_none() {
        let mut ctrl_c = tokio::signal::windows::ctrl_c()?;
        let mut ctrl_break = tokio::signal::windows::ctrl_break()?;
        let (sender, receiver) = oneshot::channel();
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
    let WindowsPlan {
        config,
        level,
        statistics,
        dns,
        mut connectivity,
    } = load_config(config_path)?;
    super::output::set_log_level(level);
    if mode == Mode::Host
        && config
            .bind
            .iter()
            .filter_map(WindowsBind::literal)
            .any(|a| a.ip().is_unspecified())
    {
        return Err(Error::Invalid("WINDOWS_HOST_UNDERLAY_REQUIRED"));
    }
    let device = identity::load(&config.identity_file)?;
    let own = ticket(&config.ticket_file)?;
    let network = own.claims.network;
    let authorities: Vec<_> = config.roots.into_iter().map(Into::into).collect();
    // 等待旧设备释放期间不占用控制入口，也不提前冻结票据校验时钟。
    let profile_name = network_registry::name_for_member_config(config_path).unwrap_or_default();
    let tunnel = if mode == Mode::Host {
        let prepare = Host::prepare(network, device.id(), &config.state_dir, &profile_name);
        tokio::pin!(prepare);
        let mut checkpoint = 1;
        let identity = loop {
            tokio::select! {
                _ = wait_signal(&mut service_stop) => return Ok(()),
                _ = wait_signal(&mut console_stop) => return Ok(()),
                identity = &mut prepare => break identity?,
                _ = tokio::time::sleep(Duration::from_secs(5)), if starting.is_some() => {
                    checkpoint += 1;
                    if let Some(progress) = starting {
                        progress(checkpoint);
                    }
                }
            }
        };
        if let Some(progress) = starting {
            progress(checkpoint + 1);
        }
        Some(identity)
    } else {
        None
    };
    let initial = wall()?;
    let mut bootstrap_ids = BTreeSet::new();
    let mut bootstraps = Vec::with_capacity(config.bootstraps.len());
    for bootstrap in config.bootstraps {
        let ticket = ticket(&bootstrap.ticket_file)?;
        ticket.verify(network, &authorities, initial)?;
        if ticket.claims.revoked
            || ticket.claims.subject == device.public()
            || !bootstrap_ids.insert(ticket.claims.subject)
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
    let mut server = control::Server::bind_pair(&config.control_socket, config.admin_socket.as_deref().zip(admin))?;
    let declared_binds = config.bind.clone();
    let mut bindings = WindowsBindings::new(declared_binds);
    let peering_floor = config.management.state_file.with_extension("peering-floor");
    let peering_control = config.management.state_file.with_extension("peering-control");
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
    node.attach_peering_floor_file(&peering_floor)?;
    node.attach_peering_control_file(&peering_control, initial)?;
    for &(_, server) in connectivity.stun_targets() {
        if node
            .transport_policy()
            .check_endpoint(bee_core::native::Protocol::Udp, server)
            .is_err()
        {
            return Err(BAD_STUN);
        }
    }
    for (ticket, addresses) in bootstraps {
        node.add_bootstrap(ticket, addresses, initial, 0)?;
    }
    node.set_statistics_enabled(statistics.mode() != "off");
    #[cfg(feature = "otel")]
    let _exporter = statistics
        .endpoint()
        .map(|endpoint| crate::telemetry::otel::Exporter::start(node.statistics_registry(), endpoint))
        .transpose()?;
    #[cfg(not(feature = "otel"))]
    let _ = statistics.endpoint();
    let mut dns_published = super::dns::DnsPublisher::default();
    let dns = if let Some(listen) = dns {
        let server = super::dns::DnsServer::bind(listen, super::dns::DnsZone::default()).await?;
        dns_published.publish(&node, &server, []);
        Some(server)
    } else {
        None
    };
    let mut host = None;
    enum WindowsStop {
        Local {
            reply: oneshot::Sender<proto::Response>,
            id: String,
        },
    }
    let mut stop_reply: Option<WindowsStop> = None;
    let result: Result<()> = async {
        if let Some(identity) = tunnel {
            let opened = host.insert(Host::open(identity).await?);
            opened.attach(&mut node)?;
        }
    match crate::permit::interface::snapshot() {
        Ok(adapters) => {
            bindings.refresh(&mut node, &mut connectivity, &adapters, 0)?;
        }
        Err(error) if crate::permit::interface::is_snapshot_unavailable(&error) => {}
        Err(error) => return Err(error),
    }
    connectivity.start(&mut node, 0)?;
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
        let mut next_targets = 0;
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
                    let Some(Some(control::Request {
                        decoded,
                        reply,
                        trusted,
                        ..
                    })) = request
                    else {
                        return Err(Error::ServiceRuntime(bee_core::ServiceRuntimeError::ListenerStopped));
                    };
                    let Some(decoded) = decoded else {
                        continue;
                    };
                    if let Some(local) =
                        super::local_protocol::parse_decoded(&decoded, trusted)
                    {
                        match local {
                            Err(response) => {
                                let _ = reply.send(response);
                            }
                            Ok(local) => match local.command {
                                super::local_protocol::Command::Status => {
                                    let result = status_view(&mut node, wall, now, mode, host.as_ref())
                                        .and_then(|value| super::local_protocol::success(&local.id, Outcome::LocalStatus(crate::control_types::wire(value)?)));
                                    let response = result.unwrap_or_else(|error| {
                                        super::local_protocol::failure(
                                            local.id.clone(),
                                            &error,
                                        )
                                    });
                                    let _ = reply.send(response);
                                }
                                super::local_protocol::Command::Statistics => {
                                    let value = crate::member_status::MemberStatistics::capture(
                                        &mut node,
                                        wall,
                                        now,
                                        statistics.mode(),
                                    );
                                    let response = crate::control_types::wire(value).and_then(|value| super::local_protocol::success(&local.id, Outcome::LocalStatistics(value)))
                                        .unwrap_or_else(|error| {
                                            super::local_protocol::failure(
                                                local.id.clone(),
                                                &error,
                                            )
                                        });
                                    let _ = reply.send(response);
                                }
                                super::local_protocol::Command::Stop => {
                                    if let Some(stopping) = stopping {
                                        stopping();
                                    }
                                    stop_reply = Some(WindowsStop::Local {
                                        reply,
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
                                        super::local_protocol::success(&local.id, Outcome::LocalBenchStart(crate::control_types::wire(value)?))
                                    });
                                    let response = result.unwrap_or_else(|error| {
                                        super::local_protocol::failure(
                                            local.id.clone(),
                                            &error,
                                        )
                                    });
                                    let _ = reply.send(response);
                                }
                                super::local_protocol::Command::BenchStatus(run_id) => {
                                    let result = super::local_protocol::bench_status(
                                        &node, run_id,
                                    )
                                    .and_then(|value| {
                                        super::local_protocol::success(&local.id, Outcome::LocalBenchStatus(crate::control_types::wire(value)?))
                                    });
                                    let response = result.unwrap_or_else(|error| {
                                        super::local_protocol::failure(
                                            local.id.clone(),
                                            &error,
                                        )
                                    });
                                    let _ = reply.send(response);
                                }
                                _ => {
                                    let error = Error::Rpc(RpcFailure::Unsupported);
                                    let _ = reply.send(super::local_protocol::failure(
                                        local.id.clone(),
                                        &error,
                                    ));
                                }
                            },
                        }
                        continue;
                    }
                    let response = command(
                        &mut node,
                        &decoded,
                        wall,
                        now,
                        mode,
                        host.as_ref(),
                        statistics.mode(),
                    );
                    let _ = reply.send(response);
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
                    if let Err(error) = bindings.refresh(&mut node, &mut connectivity, &adapters, now) {
                        node.record_drop(error);
                    }
                }
                Err(error) if crate::permit::interface::is_snapshot_unavailable(&error) => {}
                Err(error) => return Err(error),
            }
            #[cfg(feature = "connectivity-mapping")]
            connectivity.poll_mapping(&mut node, now).await;
            connectivity.poll(&mut node, now)?;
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
                host.pump(&mut node, wall, now)?;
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
    let control_result = server.quiesce().await;
    let dns_result = match dns {
        Some(server) => server.shutdown().await.map_err(Error::from),
        None => Ok(()),
    };
    if host.is_some() {
        node.withdraw_address_forwarding();
    }
    let discovery_result = connectivity::shutdown(&mut node).await;
    #[cfg(feature = "connectivity-mapping")]
    let discovery_result = discovery_result.and(connectivity.finish_rebind().await);
    let management_result = node.shutdown_management().await;
    drop(node);
    let host_result = match host {
        Some(host) => host.close().await,
        None => Ok(()),
    };
    let combine = |result: Result<()>, cleanup: Result<()>| match (result, cleanup) {
        (Err(error), Err(close)) => Err(Error::Io(std::io::Error::other(format!("{error}; cleanup: {close}")))),
        (Err(error), _) | (_, Err(error)) => Err(error),
        _ => Ok(()),
    };
    let result = [
        control_result,
        dns_result,
        discovery_result,
        management_result,
        host_result,
    ]
    .into_iter()
    .fold(result, combine);
    if let Some(pending) = stop_reply {
        match pending {
            WindowsStop::Local { reply, id } => {
                let value = match &result {
                    Ok(()) => {
                        super::local_protocol::success(&id, Outcome::LocalStop(proto::Empty {})).unwrap_or_else(|_| {
                            super::local_protocol::failure(id.clone(), &Error::Rpc(RpcFailure::Internal))
                        })
                    }
                    Err(error) => super::local_protocol::failure(id, error),
                };
                let _ = reply.send(value);
            }
        }
    }
    combine(result, server.close().await)?;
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
    let connectivity_summary = connectivity::status(node, now);
    let paths = node.mesh_path_views(now);
    let relations = node.peering_relation_status(wall, now);
    let peering = crate::status::PeeringStatus {
        configured: !relations.is_empty(),
        relations,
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
    status.bridge = host.map(|host| crate::member_status::BridgeStatus::from(&host.stats));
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
    request: &DecodedRequest,
    wall: u64,
    now: u64,
    mode: Mode,
    host: Option<&Host>,
    statistics_mode: &'static str,
) -> bee_control_protocol::proto::Response {
    use bee_control_protocol::proto::{self as p, request::Operation as Op, response::Outcome};
    let id = request.id.clone();
    let result: Result<Outcome> = if request.idempotency_key.is_none()
        && let Some(Op::NodeStatus(p)) = request.operation()
    {
        status_view(node, wall, now, mode, host).and_then(|mut status| {
            let (target, service) = super::first_packet::parse_target(p).ok_or(Error::Invalid("BAD_REQUEST"))?;
            let diagnosis = target.map(|ip| {
                let source = if ip.is_ipv4() {
                    status.ipv4.map(Into::into)
                } else {
                    status.ipv6.map(Into::into)
                };
                let mut result =
                    super::first_packet::target_status(node, ip, service, source, wall, now, |_, addresses, ip| {
                        addresses.get(&ip).copied()
                    });
                if let Some(host) = host {
                    host.target_queues(ip, service, &mut result);
                }
                if let Some(peering) = &mut status.peering {
                    peering
                        .relations
                        .retain(|r| Some(&r.relation) == result.relation.as_ref());
                }
                result.into()
            });
            let v: p::MemberStatus = crate::control_types::wire(status)?;
            Ok(Outcome::NodeStatus(p::NodeStatusResult {
                target: diagnosis,
                node_id: v.node_id,
                network_id: v.network_id,
                management_ready: v.management_ready,
                address_forwarding_ready: v.address_forwarding_ready,
                node_ipv4: v.node_ipv4,
                node_ipv6: v.node_ipv6,
                resources: v.resources,
                kernel_endpoint: v.kernel_endpoint,
                kernel_relay: v.kernel_relay,
                kernel_dataplane: v.kernel_dataplane,
                kernel_route_version: None,
                business_materialized: None,
                alias: v.alias,
                ready: None,
                peers: Some(p::PeerStatusList { items: v.peers }),
                management: v.management,
                peering: v.peering,
                head: v.head.map(|value| p::OptionalHead { value: Some(value) }),
                bind: v.bind,
                transport: v.transport,
                connectivity_summary: v.connectivity_summary,
                mode: v.mode,
                tun: v.tun,
                members: v.members,
                neighbors: v.neighbors,
            }))
        })
    } else if request.idempotency_key.is_none() && matches!(request.operation(), Some(Op::ObservabilityStatistics(_))) {
        crate::management_rpc::observability_statistics(statistics_mode, node.statistics_registry().snapshot(wall, now))
            .and_then(|v| Ok(Outcome::ObservabilityStatistics(crate::control_types::wire(v)?)))
    } else if matches!(
        request.operation(),
        Some(Op::EventsSubscribe(_) | Op::ManagementWaitCommit(_))
    ) {
        return control::error(
            id,
            "UNSUPPORTED",
            "Streaming and commit waits are unavailable on Windows",
        );
    } else {
        return control::error(id, "INVALID_ARGUMENT", "Unsupported member control request");
    };
    match result {
        Ok(outcome) => control::result(id, outcome),
        Err(error) => control::error_with_reason(id, "INTERNAL", "INTERNAL", &error.to_string()),
    }
}
