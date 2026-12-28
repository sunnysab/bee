//! Windows 的成员配置、前台启动和命名管道入口。
#[path = "driver.rs"]
mod driver;
#[path = "running.rs"]
mod running;
use self::running::{
    ManagedExposure, ManagedProxy, RetiringProxies, maintain_exposures, maintain_proxies, pause_proxies,
    retire_exposure,
};
use super::connectivity;
use super::host::{self, Host};
use super::local_protocol::local_success;
use super::{NodeEvent, PublishedEvent};
use crate::member_control::{
    LocalExposed, LocalExposureStatus, LocalExposureStopped, LocalProxyBackend, LocalProxyStarted, LocalProxyStatus,
    LocalProxyStopped,
};
use crate::{Limits, Node, enrollment, local_control as control};
pub(super) use running::Running;

#[path = "shutdown.rs"]
mod shutdown;
use bee_core::{
    DecodeError, Error, Result, RpcFailure,
    membership::{TICKET_LEN, Ticket},
    policy::DirectPolicy,
};
use bee_local_config::identity;
use bee_local_config::network_registry;
use bee_local_config::toml_config::ConfigValue;
use serde::Deserialize;
use shutdown::{PendingStop, StopReply};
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
    admin_public: Option<[u8; 32]>,
    admin_local_operator: bool,
    audit: Option<(PathBuf, Option<usize>)>,
    exposure_enabled: bool,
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
        "admin_public_key",
        "admin_local_operator",
        "admin_audit",
        "admin_audit_rotate_segments",
        "admin_audit_dir",
        "exposure_enabled",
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
    let (admin_public, admin_local_operator) = cfg.admin_settings()?;
    let enabled = cfg
        .optional("admin_audit")
        .map(decode_field::<bool>)
        .transpose()?
        .unwrap_or(false);
    let segments = cfg
        .optional("admin_audit_rotate_segments")
        .map(decode_field::<usize>)
        .transpose()?;
    let directory = cfg
        .optional("admin_audit_dir")
        .map(decode_field::<PathBuf>)
        .transpose()?;
    let audit = if enabled {
        if admin_public.is_none() {
            return Err(Error::Invalid("ADMIN_AUDIT_REQUIRES_ADMIN_KEY"));
        }
        if segments.is_some_and(|count| !(2..=super::audit::MAX_SEGMENTS).contains(&count)) {
            return Err(BAD_CONFIG);
        }
        let path = match directory {
            Some(path) => path,
            None => decode_field::<PathBuf>(cfg.child("state_dir"))?.join("management-audit"),
        };
        if !bee_local_config::valid_private_path(&path) || path.file_name().is_none() {
            return Err(BAD_CONFIG);
        }
        Some((path, segments))
    } else {
        if segments.is_some() {
            return Err(Error::Invalid("ADMIN_AUDIT_ROTATE_REQUIRES_AUDIT"));
        }
        if directory.is_some() {
            return Err(Error::Invalid("ADMIN_AUDIT_DIR_REQUIRES_AUDIT"));
        }
        None
    };
    Ok(Config {
        audit,
        identity_file: decode_field(cfg.child("identity_file"))?,
        ticket_file: decode_field(cfg.child("ticket_file"))?,
        roots: decode_field(cfg.child("roots"))?,
        state_dir: decode_field(cfg.child("state_dir"))?,
        bind: decode_field(cfg.child("bind"))?,
        control_socket: decode_field(cfg.child("control_socket"))?,
        admin_socket: cfg.optional("admin_socket").map(decode_field).transpose()?,
        admin_public,
        admin_local_operator,
        exposure_enabled: cfg
            .optional("exposure_enabled")
            .map(decode_field)
            .transpose()?
            .unwrap_or(false),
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

fn parse_config(value: &ConfigValue) -> Result<WindowsPlan> {
    let cfg = Field {
        value: value,
        path: "$".into(),
    };
    let config = declarations(&cfg)?;
    let mut connectivity = connectivity::Config::parse_backends(value.get("connectivity"))?;
    #[cfg(any(feature = "connectivity-dht", feature = "connectivity-mapping"))]
    connectivity.validate_source(|index| config.bind.get(index).map(WindowsBind::literal))?;
    let dns = member_plan::dns_config(cfg.optional("dns"))?;
    if config.initialize || config.management.initialize {
        return Err(Error::Invalid("WINDOWS_MEMBER_JOIN_REQUIRED"));
    }
    if !config.state_dir.is_absolute()
        || config.management.state_file.parent() != Some(config.state_dir.as_path())
        || config.bind.is_empty()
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
    let statistics = crate::telemetry::config::parse(value.get("statistics"))?;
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
        parse_config(&source.value)?;
        Ok(source.value)
    })
}

pub(super) type Bootstraps = Vec<(Ticket, Vec<SocketAddr>)>;

pub(super) fn hot_options(
    value: &ConfigValue,
    reload_bootstraps: bool,
) -> Result<(connectivity::Config, Option<Bootstraps>)> {
    let plan = parse_config(value)?;
    let pins = reload_bootstraps
        .then(|| {
            plan.config
                .bootstraps
                .into_iter()
                .map(|entry| Ok((ticket(&entry.ticket_file)?, entry.endpoints)))
                .collect::<Result<_>>()
        })
        .transpose()?;
    Ok((plan.connectivity, pins))
}

fn load_config(path: &Path) -> Result<(WindowsPlan, Source)> {
    let bytes = protected(path, member_plan::MAX_CONFIG_BYTES)?;
    member_plan::with_source(path, &bytes, |source| Ok((parse_config(&source.value)?, source)))
}

/// 仅用于明确确认从未启用过服务面的旧 Windows 成员。不得用来修复遗失的历史。
pub fn initialize_service_state(path: &Path) -> Result<()> {
    let (plan, _) = load_config(path)?;
    let config = plan.config;
    let device = identity::load(&config.identity_file)?;
    let own = ticket(&config.ticket_file)?;
    let network = own.claims.network;
    let authorities: Vec<_> = config.roots.into_iter().map(Into::into).collect();
    own.verify(network, &authorities, wall()?)?;
    if own.claims.revoked || own.claims.subject != device.public() {
        return Err(Error::Rpc(RpcFailure::SelfTicketMismatch));
    }
    let management = bee_local_config::management_store::Config {
        state_file: config.management.state_file,
        governance_public: config.management.root.into(),
        epoch: config.management.epoch,
        realm: config.management.realm.into(),
        initialize: false,
    };
    let _member = bee_local_config::journal::Journal::open_member(
        &config.state_dir.join("member.sequence"),
        network,
        device.id(),
        false,
        &management,
    )?;
    bee_local_config::service_store::initialize_rejoin(
        &config.state_dir.join("service"),
        network,
        device.id(),
        &authorities,
    )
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

fn combine(result: Result<()>, cleanup: Result<()>) -> Result<()> {
    match (result, cleanup) {
        (Err(error), Err(close)) => Err(Error::Io(std::io::Error::other(format!("{error}; cleanup: {close}")))),
        (Err(error), _) | (_, Err(error)) => Err(error),
        _ => Ok(()),
    }
}
async fn serve(config_path: &Path, mode: Mode, service: Option<ServiceControl>) -> Result<()> {
    let (mut service_stop, service_ready, starting, stopping) = match service {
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
    let (
        WindowsPlan {
            config,
            level,
            statistics,
            dns,
            mut connectivity,
        },
        source,
    ) = load_config(config_path)?;
    if config.exposure_enabled && mode != Mode::Host {
        return Err(Error::Invalid("EXPOSURE_REQUIRES_HOST_MODE"));
    }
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
        public,
        local_operator: config.admin_local_operator,
    });

    let declared_binds = config.bind.clone();
    let bindings = WindowsBindings::new(declared_binds);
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
    let service_directory = config.state_dir.join("service");
    let mut rpc = super::mgmt_api::Dispatcher::new(
        Some(super::reload::Reload::new(source)?),
        config.exposure_enabled,
        statistics.mode(),
    )?;
    if admin.is_some() {
        let owner = node.id();
        let (journal, audit) = tokio::task::spawn_blocking(move || -> Result<_> {
            let journal = super::request_journal::Journal::open(&config.state_dir, network, owner)?;
            let audit = config
                .audit
                .map(|(path, segments)| {
                    super::audit::Audit::open(
                        path.parent().ok_or(BAD_CONFIG)?,
                        path.file_name().ok_or(BAD_CONFIG)?,
                        network,
                        owner,
                        segments,
                    )
                })
                .transpose()?;
            Ok((journal, audit))
        })
        .await
        .map_err(|_| Error::Invalid("MANAGEMENT_STORAGE_UNAVAILABLE"))??;
        rpc.install_journal(journal);
        if let Some(audit) = audit {
            rpc.install_audit(audit);
        }
    }
    node.enable_service_plane(&service_directory, false, wall()?, 0)?;
    let mut server = control::Server::bind_pair(&config.control_socket, config.admin_socket.as_deref().zip(admin))?;
    node.set_statistics_enabled(statistics.mode() != "off");
    #[cfg(feature = "otel")]
    let _exporter = statistics
        .endpoint()
        .map(|endpoint| crate::telemetry::otel::Exporter::start(node.statistics_registry(), endpoint))
        .transpose()?;
    #[cfg(not(feature = "otel"))]
    let _ = statistics.endpoint();
    let mut dns_published = super::dns::DnsPublisher::default();
    let mut dns = if let Some(listen) = dns {
        let server = super::dns::DnsServer::bind(listen, super::dns::DnsZone::default()).await?;
        dns_published.publish(&node, &server, []);
        Some(server)
    } else {
        None
    };
    let mut host = None;
    let mut stop_reply = None;
    let result = driver::run(driver::Member {
        node: &mut node,
        connectivity: &mut connectivity,
        inputs: &mut server,
        stop_reply: &mut stop_reply,
        dns: &mut dns,
        dns_published,
        mode,
        statistics_mode: statistics.mode(),
        platform: driver::Platform {
            exposure_enabled: config.exposure_enabled,
            rpc: &mut rpc,
            service_stop,
            console_stop,
            service_ready,
            stopping,
            tunnel,
            host: &mut host,
            bindings,
        },
    })
    .await;
    let management_result = node.shutdown_management().await;
    drop(node);
    let host_result = match host {
        Some(host) => host.close().await,
        None => Ok(()),
    };
    let result = combine(combine(result, management_result), host_result);
    let receipt = shutdown::reply(stop_reply, &result).await;
    combine(combine(result, receipt), server.close().await)?;
    let _ = super::output::flush().await;
    emit(NodeEvent::Stopped)
}

pub(super) fn connectivity_status(node: &mut Node, now: u64) -> crate::status::ConnectivitySummary {
    connectivity::status(node, now)
}
