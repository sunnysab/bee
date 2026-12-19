//! Windows 的成员配置、前台循环和命名管道入口。
use super::host::{self, Host};
use crate::{Limits, Node, enrollment, local_control as control};
use bee_core::{
    Error, Result,
    membership::{TICKET_LEN, Ticket},
    policy::DirectPolicy,
};
use bee_local_config::identity;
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

const BAD_CONFIG: Error = Error::Invalid("BAD_MEMBER_CONFIG");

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
    statistics: Option<Value>,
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

fn load_config(path: &Path) -> Result<Config> {
    let bytes = protected(path, 64 * 1024)?;
    let value = bee_local_config::toml_config::value_tree(&bytes).map_err(|_| BAD_CONFIG)?;
    let config: Config = serde_json::from_value(value).map_err(|error| {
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

fn emit(value: Value) -> Result<()> {
    super::output::write_event(&value)?;
    Ok(())
}

pub use super::run::{Mode, RunOptions};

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
        .block_on(serve(config_path, mode))
}

async fn serve(config_path: &Path, mode: Mode) -> Result<()> {
    let mut ctrl_c = tokio::signal::windows::ctrl_c()?;
    let mut ctrl_break = tokio::signal::windows::ctrl_break()?;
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
            _ = ctrl_c.recv() => return Ok(()),
            _ = ctrl_break.recv() => return Ok(()),
            identity = Host::prepare(network, device.id()) => Some(identity?),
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
            return Err(Error::Invalid("BAD_BOOTSTRAP"));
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
    let mut node = Node::bind_member_policy(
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
        &config.bind,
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
            return Err(Error::Invalid("BAD_STUN_SERVER"));
        }
        node.validate_stun_target(socket, server)?;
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
    emit(
        json!({"event":"ready","node":hex(&node.id()),"public":hex(&node.identity.public()),
        "network":hex(&network),"bind":node.addresses()?,"mode":mode.as_str(),"tun":host.as_ref().map(Host::status)}),
    )?;

    let start = Instant::now();
    let mut stop_reply = None;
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
                _ = ctrl_c.recv() => break,
                _ = ctrl_break.recv() => break,
                request = server.receiver.recv() => {
                    let Some(Some(request)) = request else {
                        return Err(Error::ServiceRuntime(bee_core::ServiceRuntimeError::ListenerStopped));
                    };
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
                        None => { stop_reply = Some(request.reply); break; }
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
            node.poll_stun_servers(&stun, &mut next_stun, now);
            node.poll(wall, now)?;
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
    if let Some(reply) = stop_reply {
        let value = match &result {
            Ok(()) => json!({"event":"stopped"}),
            Err(error) => json!({"event":"command_error","reason":error.to_string()}),
        };
        let _ = reply.send(value);
    }
    result.and(server.close().await)?;
    let _ = super::output::flush().await;
    emit(json!({"event":"stopped"}))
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
        let mut response = crate::telemetry::statistics_event(
            statistics_mode,
            node.statistics_snapshot(wall, now),
        );
        response["relay_punch_events"] = json!([]);
        return Some(response);
    }
    if value == json!({"op":"stop"}) && request.admin.is_none() {
        return None;
    }
    if request.admin.is_none()
        && matches!(
            value.get("op").and_then(Value::as_str),
            Some("bench_start" | "bench_status")
        )
    {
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
                }
                BenchCommand::Status { run_id } => {
                    node.bench_status(u32::from_be_bytes(decode::<4>(&run_id)?))
                }
            });
        return Some(
            response.unwrap_or_else(
                |error| json!({"event":"command_error","reason":error.to_string()}),
            ),
        );
    }
    let mut status = || -> Result<Value> {
        let paths = node.mesh_path_views(now);
        let mut status = json!(node.status(wall));
        status["alias"] = json!(node.alias);
        let peers = crate::status::peer_status(node);
        status["governance_dns"] = json!(crate::status::governance_dns(node, &peers, wall, now));
        status["peers"] = json!(peers);
        status["bridge"] = json!({});
        status["mesh"] = crate::status::mesh_status(node);
        status["capability"] = crate::status::capability_status(node);
        status["scheduler"] = crate::status::scheduler_status(node, now, &paths);
        status["path_metrics"] = json!(crate::status::path_metrics(node));
        status["path_metrics_total"] = json!(node.resources().path_metrics);
        status["path_metrics_report_limit"] = json!(64);
        status["path_metrics_transport_order"] = json!(bee_core::transport::TransportKind::NAMES);
        status["path_quality_source"] = json!("host_confirmed_application_probe");
        status["diagnostics"] = crate::status::diagnostics(node, now, &paths)?;
        status["mode"] = json!(mode.as_str());
        status["tun"] = json!(host.map(Host::status));
        status["bind"] = json!(node.addresses()?);
        status["members"] = json!(node.member_count());
        status["management"] = json!(crate::status::management_status(node));
        let mappings = node
            .peering_routes()
            .iter()
            .map(crate::status::PeeringMapping::member)
            .collect::<Vec<_>>();
        status["peering"] = json!(crate::status::PeeringStatus {
            configured: !mappings.is_empty(),
            mappings,
        });
        let dht = crate::status::DhtStatus::Unsupported(crate::status::DhtUnsupported {
            enabled: false,
            feature_available: false,
        });
        status["connectivity_summary"] =
            json!(crate::status::connectivity_summary(node, now, dht, None));
        if let Some(state) = node.management_state() {
            let (seq, commit_id) = state.head();
            status["head"] = json!(crate::status::HeadRef { seq, commit_id });
        }
        status["neighbors"] = json!(node.live(now).len());
        Ok(status)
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
        Ok(result) => json!({"v":1,"id":id,"result":result}),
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
