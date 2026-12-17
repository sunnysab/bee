//! Formal member entry wiring; optional backends keep their existing authority and ownership.
use crate::Node;
#[cfg(feature = "connectivity-dht")]
use crate::status::DhtAvailable;
use crate::status::{
    ConnectivitySummary, DhtStatus, DirectProbeEventStatus, MappingObservationStatus,
    MappingSampleStatus, MappingSummaryStatus, PunchAnnouncementRejectionStatus,
    StunObservationStatus,
};
use bee_core::{Error, Result};
use serde_json::Value;
#[cfg(any(test, feature = "connectivity-mapping"))]
use serde_json::json;
use std::net::SocketAddr;

#[derive(Default)]
pub(super) struct Config {
    stun: Vec<(usize, SocketAddr)>,
    next_stun: u64,
    #[cfg(feature = "connectivity-mapping")]
    mapping: Option<Mapping>,
    #[cfg(feature = "connectivity-mapping")]
    rebinding: Option<MappingRebind>,
    #[cfg(feature = "connectivity-dht")]
    dht: Option<Dht>,
}

#[cfg(feature = "connectivity-mapping")]
struct MappingRebind {
    socket: usize,
    gateway: crate::connectivity::mapping::Gateway,
    interface: String,
    cleanup: Option<tokio::task::JoinHandle<Result<()>>>,
    retry_at: u64,
}

/// One port-mapping request: either a fully pinned binding or a discovered gateway.
#[cfg(feature = "connectivity-mapping")]
struct Mapping {
    gateway: MappingGateway,
    source_socket: Option<usize>,
}

#[cfg(feature = "connectivity-mapping")]
enum MappingGateway {
    /// Every fact is declared, so the request leaves over exactly this egress.
    Binding(portmapper::GatewayBinding),
    /// The gateway is discovered; the local address and device come from the bound socket.
    Discovered {
        gateway: crate::connectivity::mapping::Gateway,
        interface: Option<String>,
    },
}

#[cfg(feature = "connectivity-dht")]
struct Dht {
    secret_file: std::path::PathBuf,
    seeds_file: Option<std::path::PathBuf>,
    seed_ids: Option<Vec<crate::NodeId>>,
    bootstrap: Vec<std::net::SocketAddrV4>,
    bootstrap_names: Vec<String>,
    options: crate::connectivity::discovery::DhtOptions,
    announce: bool,
    /// Optional index of the local IPv4 socket the discovery source is bound on.
    ///
    /// A host with both a public and a management address has two IPv4 sockets; naming one keeps
    /// the DHT source unambiguous. Absent, a single IPv4 socket is chosen automatically.
    source_socket: Option<usize>,
}

fn bad() -> Error {
    Error::Invalid("BAD_CONNECTIVITY_CONFIG")
}
fn keys(value: &Value, allowed: &[&str]) -> Result<()> {
    let object = value.as_object().ok_or_else(bad)?;
    if object.keys().any(|key| !allowed.contains(&key.as_str())) {
        return Err(bad());
    }
    Ok(())
}
#[cfg(any(feature = "connectivity-mapping", feature = "connectivity-dht"))]
fn text<'a>(value: &'a Value, key: &str) -> Result<&'a str> {
    value.get(key).and_then(Value::as_str).ok_or_else(bad)
}
#[cfg(any(feature = "connectivity-mapping", feature = "connectivity-dht"))]
fn source_socket(config: &Value) -> Result<Option<usize>> {
    config
        .get("source_socket")
        .map(|value| {
            value
                .as_u64()
                .and_then(|index| usize::try_from(index).ok())
                .filter(|index| *index < crate::MAX_BIND_ADDRESSES)
                .ok_or_else(bad)
        })
        .transpose()
}

#[cfg(feature = "connectivity-dht")]
fn flag(value: &Value, key: &str) -> Result<bool> {
    match value.get(key) {
        None => Ok(false),
        Some(Value::Bool(value)) => Ok(*value),
        _ => Err(bad()),
    }
}

impl Config {
    #[cfg(test)]
    pub(super) fn parse(value: Option<&Value>) -> Result<Self> {
        let mut config = Self::parse_backends(value)?;
        let binds = vec!["127.0.0.1:1".parse().expect("valid address"); crate::MAX_BIND_ADDRESSES];
        let interfaces = vec![None; binds.len()];
        config.stun = super::member_config::resolve_stun(value, &binds, &interfaces)?;
        Ok(config)
    }

    pub(super) fn set_stun(&mut self, stun: Vec<(usize, SocketAddr)>) {
        self.stun = stun;
    }

    pub(super) fn parse_backends(value: Option<&Value>) -> Result<Self> {
        let Some(value) = value else {
            return Ok(Self::default());
        };
        keys(value, &["stun", "mapping", "dht"])?;
        let config = Self::default();
        #[cfg(any(feature = "connectivity-mapping", feature = "connectivity-dht"))]
        let mut config = config;
        if let Some(mapping) = value.get("mapping") {
            #[cfg(not(feature = "connectivity-mapping"))]
            {
                let _ = mapping;
                return Err(Error::Rpc(
                    bee_core::RpcFailure::ConnectivityMappingFeatureDisabled,
                ));
            }
            #[cfg(feature = "connectivity-mapping")]
            {
                let gateway = if mapping.get("gateway").is_some() {
                    keys(mapping, &["gateway", "interface", "source_socket"])?;
                    let gateway = match text(mapping, "gateway")? {
                        "auto" => crate::connectivity::mapping::Gateway::Auto,
                        value => crate::connectivity::mapping::Gateway::Explicit(
                            value.parse().map_err(|_| bad())?,
                        ),
                    };
                    let interface = mapping
                        .get("interface")
                        .map(|value| value.as_str().map(str::to_owned).ok_or_else(bad))
                        .transpose()?;
                    MappingGateway::Discovered { gateway, interface }
                } else {
                    keys(
                        mapping,
                        &["local_addr", "gateway_addr", "interface", "source_socket"],
                    )?;
                    let binding = portmapper::GatewayBinding {
                        local_addr: text(mapping, "local_addr")?.parse().map_err(|_| bad())?,
                        gateway_addr: text(mapping, "gateway_addr")?.parse().map_err(|_| bad())?,
                        interface: text(mapping, "interface")?.to_owned(),
                    };
                    binding.validate().map_err(|_| bad())?;
                    MappingGateway::Binding(binding)
                };
                config.mapping = Some(Mapping {
                    gateway,
                    source_socket: source_socket(mapping)?,
                });
            }
        }
        if let Some(dht) = value.get("dht") {
            #[cfg(not(feature = "connectivity-dht"))]
            {
                let _ = dht;
                return Err(Error::Rpc(
                    bee_core::RpcFailure::ConnectivityDhtFeatureDisabled,
                ));
            }
            #[cfg(feature = "connectivity-dht")]
            {
                keys(
                    dht,
                    &[
                        "mode",
                        "secret_file",
                        "seeds_file",
                        "seed_ids",
                        "bootstrap",
                        "announce",
                        "source_socket",
                        "read_only",
                        "listen_port",
                        "public_ip",
                        "public_endpoint",
                    ],
                )?;
                let mode = dht
                    .get("mode")
                    .map(|value| value.as_str().ok_or_else(bad))
                    .transpose()?;
                let announce = match mode {
                    None => flag(dht, "announce")?,
                    Some("off" | "lookup") => false,
                    Some("announce") => true,
                    _ => return Err(bad()),
                };
                let source_socket = source_socket(dht)?;
                let secret_file = std::path::PathBuf::from(text(dht, "secret_file")?);
                if !secret_file.is_absolute() {
                    return Err(bad());
                }
                // 可选。声明后启动只允许该文件里的票据作种子；未声明时沿用全部受信成员。
                let mut seeds_file = None;
                if let Some(value) = dht.get("seeds_file") {
                    let path = std::path::PathBuf::from(value.as_str().ok_or_else(bad)?);
                    if !path.is_absolute() {
                        return Err(bad());
                    }
                    seeds_file = Some(path);
                }
                let seed_ids = dht
                    .get("seed_ids")
                    .map(|ids| {
                        let ids: Vec<crate::management_rpc::Hex<32>> =
                            serde_json::from_value(ids.clone()).map_err(|_| bad())?;
                        let ids: Vec<_> = ids.into_iter().map(|id| id.0).collect();
                        if seeds_file.is_none()
                            || !(1..=4).contains(&ids.len())
                            || ids.contains(&[0; 32])
                            || ids.windows(2).any(|pair| pair[0] >= pair[1])
                        {
                            return Err(bad());
                        }
                        Ok(ids)
                    })
                    .transpose()?;
                use crate::connectivity::discovery::DhtOptions;
                let read_only = dht
                    .get("read_only")
                    .map(|v| v.as_bool().ok_or_else(bad))
                    .transpose()?;
                let listen_port = dht
                    .get("listen_port")
                    .map(|v| {
                        v.as_u64()
                            .and_then(|v| u16::try_from(v).ok())
                            .filter(|v| *v != 0)
                            .ok_or_else(bad)
                    })
                    .transpose()?;
                let public_ip = dht
                    .get("public_ip")
                    .map(|v| {
                        v.as_str()
                            .ok_or_else(bad)?
                            .parse::<std::net::Ipv4Addr>()
                            .map_err(|_| bad())
                    })
                    .transpose()?;
                if public_ip.is_some_and(|ip| {
                    !bee_core::transport::is_unicast_target(std::net::SocketAddr::V4(
                        std::net::SocketAddrV4::new(ip, 1),
                    ))
                }) {
                    return Err(bad());
                }
                let public_endpoint = dht
                    .get("public_endpoint")
                    .map(|value| {
                        let endpoint = value
                            .as_str()
                            .ok_or_else(bad)?
                            .parse::<std::net::SocketAddrV4>()
                            .map_err(|_| bad())?;
                        if !bee_core::transport::is_unicast_target(endpoint.into()) {
                            return Err(bad());
                        }
                        Ok(endpoint)
                    })
                    .transpose()?;
                let options = DhtOptions {
                    read_only,
                    listen_port,
                    public_ip,
                    public_endpoint,
                    dynamic_seeds: seeds_file.is_none(),
                };
                let bootstrap = dht
                    .get("bootstrap")
                    .and_then(Value::as_array)
                    .ok_or_else(bad)?;
                if (bootstrap.is_empty() && read_only == Some(true))
                    || bootstrap.len() > crate::connectivity::dht::MAX_BOOTSTRAP
                {
                    return Err(bad());
                }
                let mut literals = Vec::new();
                let mut names = Vec::new();
                for entry in bootstrap {
                    let entry = entry.as_str().ok_or_else(bad)?;
                    if let Ok(address) = entry.parse::<std::net::SocketAddrV4>() {
                        if !bee_core::transport::is_unicast_target(address.into()) {
                            return Err(bad());
                        }
                        literals.push(address);
                    } else {
                        let (host, port) = entry.rsplit_once(':').ok_or_else(bad)?;
                        if host.is_empty()
                            || host
                                .bytes()
                                .any(|b| b.is_ascii_whitespace() || b == b':' || b == 0)
                            || !port.parse::<u16>().is_ok_and(|port| port != 0)
                            || host.parse::<std::net::IpAddr>().is_ok()
                        {
                            return Err(bad());
                        }
                        names.push(entry.to_owned());
                    }
                }
                if mode == Some("off") {
                    return Ok(config);
                }
                config.dht = Some(Dht {
                    secret_file,
                    seeds_file,
                    seed_ids,
                    bootstrap: literals,
                    bootstrap_names: names,
                    options,
                    announce,
                    source_socket,
                });
            }
        }
        Ok(config)
    }

    pub(super) fn preflight_reload(
        &self,
        node: &Node,
        dht_changed: bool,
        stun_changed: bool,
        clock: (u64, u64),
    ) -> Result<()> {
        if stun_changed {
            for &(socket, server) in &self.stun {
                node.validate_stun_target(socket, server)?;
            }
        }
        #[cfg(feature = "connectivity-dht")]
        if dht_changed
            && let Some(dht) = self.dht.as_ref()
            && let Some(path) = dht.seeds_file.as_ref()
        {
            let mut seeds =
                crate::connectivity::DiscoverySeeds::load(path, node.trust.network, node.id())?;
            if let Some(ids) = &dht.seed_ids {
                seeds.select(ids)?;
                node.preflight_discovery_seeds(&seeds, clock.0, clock.1)?;
            }
        }
        let _ = (dht_changed, clock);
        Ok(())
    }

    pub(super) fn take_reload(
        &mut self,
        candidate: &mut Self,
        changes: ReloadFields,
        node: &mut Node,
    ) {
        if changes.stun {
            for &(socket, server) in &self.stun {
                if !candidate.stun.contains(&(socket, server)) {
                    node.withdraw_stun_target(socket, server);
                }
            }
            self.stun = std::mem::take(&mut candidate.stun);
            // Retain the cadence so a reload cannot bypass existing probe bounds.
        }
        candidate.stun.clear();
        #[cfg(feature = "connectivity-mapping")]
        if changes.mapping {
            // 热更新接管原客户端的关闭确认，旧配置不能再发起请求。
            self.rebinding = None;
        } else {
            candidate.mapping = None;
        }
        #[cfg(feature = "connectivity-dht")]
        if !changes.dht {
            candidate.dht = None;
        }
    }

    pub(super) fn needs_management(&self) -> bool {
        #[cfg(feature = "connectivity-mapping")]
        let mapping = self.mapping.is_some();
        #[cfg(not(feature = "connectivity-mapping"))]
        let mapping = false;
        #[cfg(feature = "connectivity-dht")]
        let dht = self.dht.is_some();
        #[cfg(not(feature = "connectivity-dht"))]
        let dht = false;
        mapping || dht
    }

    pub(super) fn start(&mut self, node: &mut Node, now: u64) -> Result<()> {
        #[cfg(feature = "connectivity-mapping")]
        if let Some(Mapping {
            gateway,
            source_socket,
        }) = self.mapping.take()
        {
            let handle = tokio::runtime::Handle::current();
            match gateway {
                MappingGateway::Binding(binding) => {
                    node.enable_port_mapping_with_source(binding, source_socket, &handle)?;
                }
                MappingGateway::Discovered { gateway, interface } => {
                    node.enable_direct_port_mapping_with_source(
                        gateway,
                        interface.as_deref(),
                        source_socket,
                        &handle,
                    )?;
                }
            }
        }
        #[cfg(feature = "connectivity-dht")]
        if let Some(dht) = self.dht.take() {
            use crate::connectivity::{DiscoverySecret, DiscoverySeeds, discovery};
            let Dht {
                secret_file,
                seeds_file,
                seed_ids,
                bootstrap,
                bootstrap_names,
                options,
                announce,
                source_socket,
            } = dht;
            // All members must receive the same protected discovery secret; never invent one here.
            drop(DiscoverySecret::load(&secret_file, node.trust.network)?);
            let config = discovery::Config {
                secret: secret_file,
                source_socket,
                // 声明了 `seeds_file` 时由文件票据填充，见下面的两个分支。
                seeds: Vec::new(),
                bootstrap,
                bootstrap_names,
                options,
                announce,
            };
            let runtime = tokio::runtime::Handle::current();
            match seeds_file {
                // 声明了 `seeds_file`：钉子只来自文件，加载失败直接向上返回，不回退到全部成员。
                Some(path) => {
                    let mut seeds = DiscoverySeeds::load(&path, node.trust.network, node.id())?;
                    if let Some(ids) = seed_ids {
                        seeds.select(&ids)?;
                    }
                    let wall = crate::service::runtime::wall()?;
                    node.enable_discovery_with_seeds(seeds, config, &runtime, wall, now)?;
                }
                // 未声明 `seeds_file` 时沿用旧行为：每个受信成员都可能被当作种子。
                None => {
                    let seeds = node
                        .trust
                        .members
                        .keys()
                        .copied()
                        .filter(|id| *id != node.id())
                        .take(discovery::MAX_POLL_SEEDS)
                        .collect();
                    node.enable_discovery(discovery::Config { seeds, ..config }, &runtime)?;
                }
            }
        }
        self.poll(node, now)
    }

    #[cfg(feature = "connectivity-mapping")]
    pub(super) fn refresh_mapping(&mut self, node: &mut Node, binds: &[SocketAddr], now: u64) {
        if let Some((socket, gateway, interface)) = node
            .port_mapping
            .as_ref()
            .and_then(|mapping| mapping.moved_source(binds))
        {
            // 同步撤销旧公告，后台等待网关清理，期间 Mesh 继续转发。
            self.rebinding = Some(MappingRebind {
                socket,
                gateway,
                interface,
                cleanup: Some(tokio::spawn(node.disable_port_mapping())),
                retry_at: now,
            });
        }
    }

    #[cfg(feature = "connectivity-mapping")]
    pub(super) async fn poll_mapping(&mut self, node: &mut Node, now: u64) {
        let Some(request) = &mut self.rebinding else {
            return;
        };
        match node.mapping_rebind_allowed(now) {
            Ok(true) => {}
            Ok(false) => return,
            Err(error) => {
                self.rebinding = None;
                super::output::emit_level(
                    "warn",
                    || json!({"event":"mapping_rebind_cancelled","error":error.to_string()}),
                );
                return;
            }
        }
        if request
            .cleanup
            .as_ref()
            .is_some_and(|task| !task.is_finished())
        {
            return;
        }
        if let Some(cleanup) = request.cleanup.take()
            && !matches!(cleanup.await, Ok(Ok(())))
        {
            self.rebinding = None;
            super::output::emit_level(
                "warn",
                || json!({"event":"mapping_rebind_cancelled","error":"PORT_MAPPING_SHUTDOWN_FAILED"}),
            );
            return;
        }
        if now < request.retry_at || !node.transports.udp_available(request.socket) {
            return;
        }
        let result = node.enable_direct_port_mapping_with_source(
            request.gateway,
            Some(&request.interface),
            Some(request.socket),
            &tokio::runtime::Handle::current(),
        );
        if matches!(
            result,
            Err(Error::Invalid(
                "PORT_MAPPING_NO_GATEWAY"
                    | "PORT_MAPPING_NO_INTERFACE"
                    | "PORT_MAPPING_BAD_BINDING"
                    | "PORT_MAPPING_POLICY_PENDING"
            ))
        ) {
            request.retry_at = now.saturating_add(5_000);
        } else {
            self.rebinding = None;
        }
        if let Err(error) = result {
            super::output::emit_level(
                "warn",
                || json!({"event":"mapping_rebind_failed","error":error.to_string(),"retry":self.rebinding.is_some()}),
            );
        }
    }

    pub(super) fn network_changed(&mut self, node: &mut Node) {
        for &(socket, server) in &self.stun {
            node.withdraw_stun_target(socket, server);
        }
        self.next_stun = 0;
    }

    pub(super) fn poll(&mut self, node: &mut Node, now: u64) -> Result<()> {
        if now < self.next_stun {
            return Ok(());
        }
        self.next_stun = now.saturating_add(20_000);
        for &(socket, server) in &self.stun {
            if node.transports.udp_available(socket)
                && let Err(error) = node.begin_stun(socket, server, now)
            {
                node.record_drop(error);
            }
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Default)]
pub(super) struct ReloadFields {
    pub stun: bool,
    pub mapping: bool,
    pub dht: bool,
}

pub(super) fn stop_changed(
    node: &mut Node,
    fields: ReloadFields,
) -> impl std::future::Future<Output = Result<()>> + use<> {
    #[cfg(feature = "connectivity-dht")]
    let dht = fields.dht.then(|| node.disable_discovery());
    #[cfg(feature = "connectivity-mapping")]
    let mapping = fields.mapping.then(|| node.disable_port_mapping());
    let _ = (node, fields.dht, fields.mapping);
    async move {
        let result = Ok(());
        #[cfg(feature = "connectivity-dht")]
        let result = if let Some(dht) = dht {
            dht.await
        } else {
            result
        };
        #[cfg(feature = "connectivity-mapping")]
        let result = if let Some(mapping) = mapping {
            result.and(mapping.await)
        } else {
            result
        };
        result
    }
}

pub(super) async fn shutdown(node: &mut Node) -> Result<()> {
    #[cfg(feature = "connectivity-dht")]
    let discovery = node.disable_discovery();
    #[cfg(not(feature = "connectivity-dht"))]
    let discovery: Result<()> = Ok(());
    #[cfg(feature = "connectivity-mapping")]
    let mapping = node.disable_port_mapping();
    #[cfg(not(feature = "connectivity-mapping"))]
    let mapping: Result<()> = {
        let _ = node;
        Ok(())
    };
    #[cfg(feature = "connectivity-dht")]
    let discovery = discovery.await;
    #[cfg(feature = "connectivity-mapping")]
    let mapping = mapping.await;
    discovery.and(mapping)
}

pub(super) fn status(node: &mut Node, now: u64) -> ConnectivitySummary {
    #[cfg(feature = "connectivity-dht")]
    let dht = {
        let snapshot = node.discovery_diagnostics();
        DhtStatus::Available(DhtAvailable {
            enabled: node.discovery_enabled(),
            read_only: node.discovery_read_only(),
            cleanup_pending: node.discovery_cleanup_pending(),
            local: node.discovery_local_addr(),
            announce_enabled: node.discovery_announce_enabled(),
            sequence: snapshot.as_ref().map(|s| s.sequence),
            generation: snapshot.as_ref().map(|s| s.generation),
            hints_count: snapshot.as_ref().map(|s| s.hints_count),
            last_error: snapshot.as_ref().and_then(|s| s.error).map(str::to_owned),
            last_announce_error: snapshot
                .as_ref()
                .and_then(|s| s.announce_error)
                .map(str::to_owned),
        })
    };
    #[cfg(not(feature = "connectivity-dht"))]
    let dht = DhtStatus::Unsupported(crate::status::DhtUnsupported {
        enabled: false,
        feature_available: false,
    });
    #[cfg(feature = "connectivity-mapping")]
    let mapping = node
        .port_mapping_observation()
        .map(|fact| MappingObservationStatus {
            socket: fact.socket,
            local: fact.local,
            external: fact.external,
            generation: fact.generation,
            observed_at: fact.observed_ms,
            expires_at: fact.validation_deadline_ms,
            public_reachability_proven: false,
        });
    #[cfg(not(feature = "connectivity-mapping"))]
    let mapping: Option<MappingObservationStatus> = None;
    ConnectivitySummary {
        dht,
        mapping,
        mapping_samples: node
            .mapping_summaries(now)
            .into_iter()
            .map(|summary| MappingSummaryStatus {
                socket: summary.socket,
                generation: summary.generation,
                local: summary.local,
                state: summary.state.to_owned(),
                distinct_target_ips: summary.distinct_target_ips,
                distinct_target_endpoints: summary.distinct_target_endpoints,
                samples: summary
                    .samples
                    .into_iter()
                    .map(|sample| MappingSampleStatus {
                        source: sample.source.to_owned(),
                        observer: sample.observer,
                        target: sample.target,
                        external: sample.external,
                        observed_at: sample.observed_at,
                        expires_at: sample.expires_at,
                    })
                    .collect(),
            })
            .collect(),
        punch: node.punch_status(now),
        punch_announcement_rejections: node
            .punch_announcement_rejections()
            .into_iter()
            .map(|event| PunchAnnouncementRejectionStatus {
                at_ms: event.at_ms,
                peer: event.peer,
                ingress: event.ingress,
                source: event.source,
                message_id: event.message_id,
                phase: event.phase,
                referenced_sequence: event.referenced_sequence,
                directory_sequence: event.directory_sequence,
                directory_candidates: event.directory_candidates,
                node_sequence: event.node_sequence,
                node_udp_candidates: event.node_udp_candidates,
            })
            .collect(),
        direct_probe_events: node
            .direct_probe_events()
            .map(|event| DirectProbeEventStatus {
                peer: event.peer,
                message_id: event.message_id,
                phase: event.phase,
                socket: event.socket,
                at_ms: event.at_ms,
                stage: event.stage.to_owned(),
                verified: event.verified,
                error: event.error.map(str::to_owned),
            })
            .collect(),
        stun: node
            .stun_observations(now)
            .into_iter()
            .map(|fact| StunObservationStatus {
                socket: fact.socket,
                generation: fact.generation,
                local: fact.local_addr,
                server: fact.server,
                external: fact.external_addr,
                observed_at: fact.observed_at,
                expires_at: fact.expires_at,
            })
            .collect(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn defaults_are_off_and_config_is_bounded() {
        assert!(Config::parse(None).unwrap().stun.is_empty());
        for value in [
            json!(null),
            json!({"unknown":true}),
            json!({"stun":null}),
            json!({"stun":[{"socket":0,"server":"not-an-address"}]}),
            json!({"stun":[{"socket":-1,"server":"127.0.0.1:3478"}]}),
            json!({"stun":[{"socket":0,"server":"127.0.0.1:3478","extra":true}]}),
            json!({"stun":vec![json!({"socket":0,"server":"127.0.0.1:3478"});9]}),
        ] {
            assert!(Config::parse(Some(&value)).is_err(), "{value}");
        }
        let value = json!({"stun":[{"socket":0,"server":"127.0.0.1:3478"}]});
        assert_eq!(Config::parse(Some(&value)).unwrap().stun.len(), 1);
    }

    #[test]
    fn configured_stun_refreshes_only_on_the_existing_mesh_socket() {
        let server = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        server.set_nonblocking(true).unwrap();
        let value =
            json!({"stun":[{"socket":0,"server":server.local_addr().unwrap().to_string()}]});
        let mut config = Config::parse(Some(&value)).unwrap();
        let mut lab = crate::autonomy::tests::Lab::new(1);
        let node = &mut lab.nodes[0];
        let local = node.addresses().unwrap()[0];
        config.start(node, 0).unwrap();
        let mut bytes = [0; 128];
        assert_eq!(server.recv_from(&mut bytes).unwrap().1, local);
        config.poll(node, 19_999).unwrap();
        assert_eq!(node.stats.stun_requests, 1);
        assert!(server.recv_from(&mut bytes).is_err());
        node.poll(1020, 20_000).unwrap();
        config.poll(node, 20_000).unwrap();
        assert_eq!(server.recv_from(&mut bytes).unwrap().1, local);
        assert_eq!(node.stats.stun_requests, 2);
        let previous = bytes;
        config.network_changed(node);
        config.poll(node, 21_000).unwrap();
        assert_eq!(server.recv_from(&mut bytes).unwrap().1, local);
        assert_ne!(bytes[8..20], previous[8..20]);
        assert_eq!(node.stats.stun_requests, 3);
        assert_eq!(node.resources().paths, 0);
        assert_eq!(node.session_count(), 0);
    }

    #[test]
    fn interface_stun_tracks_each_real_socket_independently() {
        use bee_core::identity::{Identity, Trust};
        use std::{thread, time::Duration};

        let identity = Identity::generate().unwrap();
        let mut trust = Trust::new([0x11; 6]);
        trust.add(identity.public(), true, true);
        let binds: Vec<SocketAddr> = ["127.0.0.1:0", "127.0.0.2:0", "127.0.0.3:0"]
            .into_iter()
            .map(|address| address.parse().unwrap())
            .collect();
        let mut node = Node::bind(identity, trust, &binds).unwrap();
        let locals = node.addresses().unwrap();
        let server = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        server
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let server_address = server.local_addr().unwrap();
        let value = json!({"stun":[{"interface":"same","server":server_address.to_string()}]});
        let interfaces = vec![
            Some("same".into()),
            Some("same".into()),
            Some("other".into()),
        ];
        let pairs =
            super::super::member_config::resolve_stun(Some(&value), &locals, &interfaces).unwrap();
        assert_eq!(pairs, vec![(0, server_address), (1, server_address)]);
        let mut config = Config::parse_backends(Some(&value)).unwrap();
        config.set_stun(pairs);
        for (now, answering) in [(0, 0), (20_000, 1)] {
            if now != 0 {
                node.poll(1_800_000_000, now).unwrap();
            }
            config.poll(&mut node, now).unwrap();
            let mut sources = Vec::new();
            for _ in 0..2 {
                let mut request = [0; 64];
                let (len, source) = server.recv_from(&mut request).unwrap();
                assert_eq!(len, bee_wire::stun::REQUEST_LEN);
                sources.push(source);
                if source == locals[answering] {
                    let transaction: [u8; 12] = request[8..20].try_into().unwrap();
                    server
                        .send_to(
                            &bee_wire::stun::binding_success(&transaction, source),
                            source,
                        )
                        .unwrap();
                }
            }
            sources.sort();
            let mut expected = vec![locals[0], locals[1]];
            expected.sort();
            assert_eq!(sources, expected);
            for _ in 0..400 {
                node.poll(1_800_000_000, now).unwrap();
                if node.stun_observations(now).iter().any(|observation| {
                    observation.socket == answering as u32 && observation.observed_at == now
                }) {
                    break;
                }
                thread::sleep(Duration::from_millis(2));
            }
            let observations = node.stun_observations(now);
            assert!(
                observations
                    .iter()
                    .any(|observation| observation.socket == answering as u32
                        && observation.server == server_address
                        && observation.observed_at == now)
            );
            assert!(
                !observations
                    .iter()
                    .any(|observation| observation.socket == 2)
            );
            if now == 0 {
                assert_eq!(observations.len(), 1);
            } else {
                assert!(
                    observations
                        .iter()
                        .any(|observation| observation.socket == 0 && observation.observed_at == 0)
                );
                assert_eq!(observations.len(), 2);
            }
        }
    }

    #[cfg(feature = "connectivity-mapping")]
    #[test]
    fn mapping_config_pins_the_existing_gateway_binding() {
        let value = json!({"mapping":{"local_addr":"192.168.1.2","gateway_addr":"192.168.1.1","interface":"eth0"}});
        let config = Config::parse(Some(&value)).unwrap();
        match config.mapping.unwrap().gateway {
            MappingGateway::Binding(binding) => assert_eq!(binding.interface, "eth0"),
            MappingGateway::Discovered { .. } => panic!("a fully pinned declaration stays pinned"),
        }
        let mut invalid = value;
        invalid["mapping"]["local_addr"] = json!("0.0.0.0");
        assert!(Config::parse(Some(&invalid)).is_err());
    }

    #[cfg(feature = "connectivity-mapping")]
    #[test]
    fn a_deployment_may_name_only_the_gateway_or_discover_it() {
        // The small form names a gateway and leaves the local address and device to the socket.
        let config = Config::parse(Some(
            &json!({"mapping":{"gateway":"192.168.1.1","interface":"eth0"}}),
        ))
        .unwrap();
        let mapping = config.mapping.unwrap();
        assert!(mapping.source_socket.is_none());
        match mapping.gateway {
            MappingGateway::Discovered { gateway, interface } => {
                assert_eq!(
                    gateway,
                    crate::connectivity::mapping::Gateway::Explicit("192.168.1.1".parse().unwrap())
                );
                assert_eq!(interface.as_deref(), Some("eth0"));
            }
            MappingGateway::Binding(_) => {
                panic!("a gateway-only declaration is not a pinned binding")
            }
        }
        // `auto` reads the host's default route instead of a declared address.
        let config = Config::parse(Some(&json!({"mapping":{"gateway":"auto"}}))).unwrap();
        match config.mapping.unwrap().gateway {
            MappingGateway::Discovered { gateway, interface } => {
                assert_eq!(gateway, crate::connectivity::mapping::Gateway::Auto);
                assert!(interface.is_none());
            }
            MappingGateway::Binding(_) => panic!("`auto` never produces a pinned binding"),
        }
        for invalid in [
            json!({"mapping":{"gateway":"not-an-address"}}),
            json!({"mapping":{"gateway":"auto","interface":7}}),
            json!({"mapping":{"gateway":"auto","extra":true}}),
        ] {
            assert!(Config::parse(Some(&invalid)).is_err(), "{invalid}");
        }
    }

    #[cfg(feature = "connectivity-mapping")]
    #[test]
    fn mapping_socket_index_is_bounded_in_both_config_forms() {
        for mapping in [
            json!({"gateway": "192.168.1.1", "interface": "eth0"}),
            json!({"local_addr": "192.168.1.2", "gateway_addr": "192.168.1.1", "interface": "eth0"}),
        ] {
            let mut value = json!({"mapping": mapping});
            let index = crate::MAX_BIND_ADDRESSES - 1;
            value["mapping"]["source_socket"] = json!(index);
            let mapping = Config::parse(Some(&value)).unwrap().mapping.unwrap();
            assert_eq!(mapping.source_socket, Some(index));
            for invalid in [
                json!(crate::MAX_BIND_ADDRESSES),
                json!(-1),
                json!("1"),
                json!(null),
            ] {
                value["mapping"]["source_socket"] = invalid;
                assert!(Config::parse(Some(&value)).is_err(), "{value}");
            }
        }
    }

    #[cfg(feature = "connectivity-dht")]
    #[test]
    fn fixed_dht_routers_are_not_member_endpoints() -> Result<()> {
        let routers = ["192.0.2.30:47821", "192.0.2.31:47821"];
        let value = json!({"dht": {
            "bootstrap": routers,
            "secret_file": "/tmp/dht-secret",
            "seeds_file": "/tmp/dht-seeds",
            "mode": "announce",
            "source_socket": 0
        }});
        let dht = Config::parse(Some(&value))?.dht.unwrap();
        assert_eq!(
            dht.bootstrap,
            routers.map(|addr| addr.parse::<std::net::SocketAddrV4>().unwrap())
        );
        assert!(dht.bootstrap_names.is_empty());
        assert!(dht.announce);
        assert_eq!(dht.source_socket, Some(0));
        assert!(!dht.options.dynamic_seeds);
        assert_eq!(dht.options.public_endpoint, None);
        Ok(())
    }

    #[cfg(feature = "connectivity-dht")]
    #[test]
    fn dht_config_uses_symmetric_peers_unless_read_only() {
        let mut value = json!({"dht":{"secret_file":"/tmp/dht-secret","bootstrap":[]}});
        let parse = |value: &Value| Config::parse(Some(value)).map(|config| config.dht.unwrap());
        let parsed = parse(&value).unwrap();
        assert!(parsed.bootstrap.is_empty());
        assert_eq!(parsed.options.read_only, None);

        value["dht"]["read_only"] = json!(false);
        value["dht"]["listen_port"] = json!(6881);
        value["dht"]["public_ip"] = json!("127.0.0.1");
        let parsed = parse(&value).unwrap();
        assert!(parsed.bootstrap.is_empty());
        assert_eq!(parsed.options.read_only, Some(false));
        assert_eq!(parsed.options.listen_port, Some(6881));
        assert_eq!(
            parsed.options.public_ip,
            Some(std::net::Ipv4Addr::LOCALHOST)
        );
        for (key, bad_value) in [
            ("role", json!("client")),
            ("role", json!("server")),
            ("read_only", json!("false")),
            ("read_only", json!(0)),
            ("read_only", json!(null)),
            ("listen_port", json!(0)),
            ("public_ip", json!("0.0.0.0")),
        ] {
            let mut invalid = value.clone();
            invalid["dht"][key] = bad_value;
            assert!(
                matches!(
                    parse(&invalid),
                    Err(Error::Invalid("BAD_CONNECTIVITY_CONFIG"))
                ),
                "{invalid}"
            );
        }
        value["dht"]["read_only"] = json!(true);
        assert!(parse(&value).is_err());
        value["dht"]["bootstrap"] = json!(["127.0.0.1:6882"]);
        assert_eq!(parse(&value).unwrap().options.read_only, Some(true));
    }

    #[cfg(feature = "connectivity-dht")]
    #[test]
    fn dht_status_reports_effective_participation() -> Result<()> {
        use crate::connectivity::discovery::{Config, DhtOptions};
        use std::os::unix::fs::DirBuilderExt;

        let mut lab = crate::autonomy::tests::Lab::new(1);
        let private = lab.dir.join("private");
        std::fs::DirBuilder::new().mode(0o700).create(&private)?;
        let secret = private.join("discovery");
        let node = &mut lab.nodes[0];
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()?;
        crate::connectivity::DiscoverySecret::create(&secret, node.trust.network)?;
        let witness = std::net::UdpSocket::bind("127.0.0.1:0")?;
        let SocketAddr::V4(witness_addr) = witness.local_addr()? else {
            unreachable!("bound an IPv4 socket");
        };
        let sample = |node: &mut Node, expected: Option<bool>| {
            let status = status(node, 0);
            let crate::status::DhtStatus::Available(dht) = &status.dht else {
                panic!("DHT feature must be available in this test")
            };
            assert_eq!(dht.read_only, expected);
            let dht = serde_json::to_value(&status.dht).unwrap();
            assert!(dht.get("role").is_none());
            assert_eq!(node.discovery_read_only(), expected);
        };
        let config = |read_only, bootstrap| Config {
            secret: secret.clone(),
            seeds: Vec::new(),
            bootstrap,
            bootstrap_names: Vec::new(),
            options: DhtOptions {
                read_only,
                ..Default::default()
            },
            source_socket: None,
            announce: false,
        };
        sample(node, None);
        assert!(matches!(
            node.enable_discovery(config(Some(true), vec![]), runtime.handle()),
            Err(Error::Invalid("DHT_BOOTSTRAP_LIMIT"))
        ));
        for (read_only, bootstrap, expected) in [
            (None, vec![], false),
            (Some(false), vec![], false),
            (Some(true), vec![witness_addr], true),
        ] {
            node.enable_discovery(config(read_only, bootstrap), runtime.handle())?;
            sample(node, Some(expected));
            runtime.block_on(node.disable_discovery())?;
            sample(node, None);
        }
        Ok(())
    }

    #[cfg(feature = "connectivity-dht")]
    #[test]
    fn dht_requires_an_explicit_protected_secret_and_accepts_names() {
        let value = json!({"dht":{"secret_file":"/tmp/bee-discovery-test-record","bootstrap":["127.0.0.1:6881"]}});
        let config = Config::parse(Some(&value)).unwrap();
        let parsed = config.dht.unwrap();
        assert!(!parsed.announce);
        // A single IPv4 socket is found automatically, so the index stays unset by default.
        assert!(parsed.source_socket.is_none());
        let mut invalid = value.clone();
        invalid["dht"]["secret_file"] = json!("relative-record");
        assert!(Config::parse(Some(&invalid)).is_err());
        let mut named = value.clone();
        named["dht"]["bootstrap"] = json!(["example.invalid:6881"]);
        assert_eq!(
            Config::parse(Some(&named))
                .unwrap()
                .dht
                .unwrap()
                .bootstrap_names,
            ["example.invalid:6881"]
        );
        for entry in [
            "example.invalid:0",
            ":6881",
            "example.invalid",
            "[::1]:6881",
        ] {
            named["dht"]["bootstrap"] = json!([entry]);
            assert!(Config::parse(Some(&named)).is_err(), "{entry}");
        }
        let mut endpoint = value.clone();
        endpoint["dht"]["public_endpoint"] = json!("8.8.8.8:4000");
        assert_eq!(
            Config::parse(Some(&endpoint))
                .unwrap()
                .dht
                .unwrap()
                .options
                .public_endpoint
                .unwrap()
                .to_string(),
            "8.8.8.8:4000"
        );
        for invalid in ["0.0.0.0:4000", "8.8.8.8:0", "[::1]:4000", "invalid"] {
            endpoint["dht"]["public_endpoint"] = json!(invalid);
            assert!(Config::parse(Some(&endpoint)).is_err(), "{invalid}");
        }
        // 可选 seeds_file：绝对路径接受，相对路径拒绝（与 secret_file 同规则）。
        let mut with_seeds = json!({"dht":{"secret_file":"/tmp/bee-discovery-test-record","seeds_file":"/tmp/bee-discovery-test-seeds","bootstrap":["127.0.0.1:6881"]}});
        let parsed = Config::parse(Some(&with_seeds)).unwrap().dht.unwrap();
        assert_eq!(
            parsed.seeds_file.as_deref(),
            Some(std::path::Path::new("/tmp/bee-discovery-test-seeds"))
        );
        with_seeds["dht"]["seeds_file"] = json!("relative-seeds");
        assert!(Config::parse(Some(&with_seeds)).is_err());
        // A host with a public and a management address names the socket the source binds on.
        let mut indexed = value.clone();
        indexed["dht"]["source_socket"] = json!(1);
        assert_eq!(
            Config::parse(Some(&indexed))
                .unwrap()
                .dht
                .unwrap()
                .source_socket,
            Some(1)
        );
        // Every declared index has to name one of this member's own bound sockets.
        for invalid in [
            json!(-1),
            json!("0"),
            json!(1.5),
            json!(crate::MAX_BIND_ADDRESSES),
        ] {
            let mut wrong = value.clone();
            wrong["dht"]["source_socket"] = invalid.clone();
            assert!(Config::parse(Some(&wrong)).is_err(), "{invalid}");
        }
        let mut last = value;
        last["dht"]["source_socket"] = json!(crate::MAX_BIND_ADDRESSES - 1);
        assert!(Config::parse(Some(&last)).is_ok());
    }

    #[cfg(not(feature = "connectivity-mapping"))]
    #[test]
    fn unavailable_mapping_is_not_silently_ignored() {
        assert!(matches!(
            Config::parse(Some(&json!({"mapping":{}}))),
            Err(Error::Rpc(
                bee_core::RpcFailure::ConnectivityMappingFeatureDisabled
            ))
        ));
    }

    #[cfg(not(feature = "connectivity-dht"))]
    #[test]
    fn unavailable_dht_is_not_silently_ignored() {
        assert!(matches!(
            Config::parse(Some(&json!({"dht":{}}))),
            Err(Error::Rpc(
                bee_core::RpcFailure::ConnectivityDhtFeatureDisabled
            ))
        ));
    }

    // 声明了 `seeds_file` 后，缺失或损坏的文件必须直接失败，不得回退到全部受信成员。
    #[cfg(feature = "connectivity-dht")]
    #[test]
    fn a_declared_seed_file_never_falls_back_to_all_members() {
        use crate::connectivity::{DiscoverySecret, DiscoverySeeds};
        use std::os::unix::fs::PermissionsExt;
        // 断言失败也要清干净，所以目录跟着作用域走。
        struct Dir(std::path::PathBuf);
        impl Drop for Dir {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }
        let mut lab = crate::autonomy::tests::Lab::new(2);
        let network = lab.nodes[0].trust.network;
        let owner = lab.nodes[0].id();
        let dir = std::env::temp_dir().join(format!(
            "bee-dht-seeds-{}-{:x}",
            std::process::id(),
            u64::from_be_bytes(bee_core::random().unwrap())
        ));
        std::fs::create_dir(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        let scratch = Dir(dir);
        let dir = &scratch.0;
        let secret = dir.join("secret");
        // `Config::start` 先加载 secret：这里必须是真实可加载的 SECR 记录，否则失败原因不是 seeds。
        drop(DiscoverySecret::create(&secret, network).unwrap());
        drop(DiscoverySecret::load(&secret, network).unwrap());
        // 同一台主机上的一份合法票据文件，说明下面的负例失败于文件本身而不是平台或 secret。
        let seeds = dir.join("seeds");
        let ticket = lab.nodes[1].enrollment.as_ref().unwrap().own.clone();
        drop(DiscoverySeeds::create(&seeds, network, owner, &[ticket]).unwrap());
        drop(DiscoverySeeds::load(&seeds, network, owner).unwrap());
        let config = |seeds_file: &std::path::Path| {
            Config::parse(Some(&json!({"dht":{
                "secret_file":secret.to_str().unwrap(),
                "seeds_file":seeds_file.to_str().unwrap(),
                "bootstrap":["127.0.0.1:6881"],
            }})))
            .unwrap()
        };
        // `start` 用 `Handle::current()` 取执行器；先进入共享执行器，负例才能走到 seeds 分支。
        let runtime = crate::runtime::handle();
        let _entered = runtime.enter();
        // 缺文件：错误必须来自 seeds 的打开动作，而不是 secret 加载或回退后的成员选择。
        let mut missing = config(&dir.join("absent"));
        let error = missing.start(&mut lab.nodes[0], 0).unwrap_err();
        assert!(
            matches!(error, Error::Io(ref io) if io.kind() == std::io::ErrorKind::NotFound),
            "{error}"
        );
        assert!(!lab.nodes[0].discovery_enabled());
        // secret 明知仍然可加载，所以上面的 NotFound 只可能来自 seeds 阶段，而不是 secret 阶段。
        assert!(secret.exists() && !dir.join("absent").exists());
        drop(DiscoverySecret::load(&secret, network).unwrap());
        // 保留合法魔数，再用不匹配任何 count 的长度稳定触发长度校验。
        let corrupt = dir.join("corrupt");
        let mut bytes = [0; 512];
        bytes[..4].copy_from_slice(b"SEED");
        std::fs::write(&corrupt, bytes).unwrap();
        std::fs::set_permissions(&corrupt, std::fs::Permissions::from_mode(0o600)).unwrap();
        let mut broken = config(&corrupt);
        let error = broken.start(&mut lab.nodes[0], 0).unwrap_err();
        assert!(
            matches!(error, Error::Invalid("BAD_DISCOVERY_SEEDS_LENGTH")),
            "{error}"
        );
        assert!(!lab.nodes[0].discovery_enabled());
    }
}
