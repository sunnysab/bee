//! Formal member entry wiring; optional backends keep their existing authority and ownership.
use crate::Node;
use mesh_core::{Error, Result};
use serde_json::{Value, json};
use std::net::SocketAddr;

#[derive(Default)]
pub(super) struct Config {
    stun: Vec<(usize, SocketAddr)>,
    next_stun: u64,
    #[cfg(feature = "connectivity-mapping")]
    mapping: Option<portmapper::GatewayBinding>,
    #[cfg(feature = "connectivity-dht")]
    dht: Option<Dht>,
}

#[cfg(feature = "connectivity-dht")]
struct Dht {
    secret_file: std::path::PathBuf,
    seeds_file: Option<std::path::PathBuf>,
    bootstrap: Vec<std::net::SocketAddrV4>,
    announce: bool,
    allow_unverified_announce: bool,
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
fn socket(value: &Value) -> Result<usize> {
    usize::try_from(
        value
            .get("socket")
            .and_then(Value::as_u64)
            .ok_or_else(bad)?,
    )
    .map_err(|_| bad())
}
fn text<'a>(value: &'a Value, key: &str) -> Result<&'a str> {
    value.get(key).and_then(Value::as_str).ok_or_else(bad)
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
    pub(super) fn parse(value: Option<&Value>) -> Result<Self> {
        let Some(value) = value else {
            return Ok(Self::default());
        };
        keys(value, &["stun", "mapping", "dht"])?;
        let mut config = Self::default();
        if let Some(servers) = value.get("stun") {
            let servers = servers.as_array().ok_or_else(bad)?;
            if servers.len() > 8 {
                return Err(bad());
            }
            for server in servers {
                keys(server, &["socket", "server"])?;
                let pair = (
                    socket(server)?,
                    text(server, "server")?.parse().map_err(|_| bad())?,
                );
                if config.stun.contains(&pair) {
                    return Err(bad());
                }
                config.stun.push(pair);
            }
        }
        if let Some(mapping) = value.get("mapping") {
            #[cfg(not(feature = "connectivity-mapping"))]
            {
                let _ = mapping;
                return Err(Error::Invalid("CONNECTIVITY_MAPPING_FEATURE_DISABLED"));
            }
            #[cfg(feature = "connectivity-mapping")]
            {
                keys(mapping, &["local_addr", "gateway_addr", "interface"])?;
                let binding = portmapper::GatewayBinding {
                    local_addr: text(mapping, "local_addr")?.parse().map_err(|_| bad())?,
                    gateway_addr: text(mapping, "gateway_addr")?.parse().map_err(|_| bad())?,
                    interface: text(mapping, "interface")?.to_owned(),
                };
                binding.validate().map_err(|_| bad())?;
                config.mapping = Some(binding);
            }
        }
        if let Some(dht) = value.get("dht") {
            #[cfg(not(feature = "connectivity-dht"))]
            {
                let _ = dht;
                return Err(Error::Invalid("CONNECTIVITY_DHT_FEATURE_DISABLED"));
            }
            #[cfg(feature = "connectivity-dht")]
            {
                keys(
                    dht,
                    &[
                        "secret_file",
                        "seeds_file",
                        "bootstrap",
                        "announce",
                        "allow_unverified_announce",
                    ],
                )?;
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
                let bootstrap = dht
                    .get("bootstrap")
                    .and_then(Value::as_array)
                    .ok_or_else(bad)?;
                if bootstrap.is_empty() || bootstrap.len() > 4 {
                    return Err(bad());
                }
                let bootstrap = bootstrap
                    .iter()
                    .map(|entry| entry.as_str().ok_or_else(bad)?.parse().map_err(|_| bad()))
                    .collect::<Result<Vec<_>>>()?;
                config.dht = Some(Dht {
                    secret_file,
                    seeds_file,
                    bootstrap,
                    announce: flag(dht, "announce")?,
                    allow_unverified_announce: flag(dht, "allow_unverified_announce")?,
                });
            }
        }
        Ok(config)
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
        if let Some(binding) = self.mapping.take() {
            node.enable_port_mapping(binding, &tokio::runtime::Handle::current())?;
        }
        #[cfg(feature = "connectivity-dht")]
        if let Some(dht) = self.dht.take() {
            use crate::connectivity::{DiscoverySecret, DiscoverySeeds, discovery};
            let Dht {
                secret_file,
                seeds_file,
                bootstrap,
                announce,
                allow_unverified_announce,
            } = dht;
            // All members must receive the same protected discovery secret; never invent one here.
            drop(DiscoverySecret::load(&secret_file, node.trust.network)?);
            let config = discovery::Config {
                secret: secret_file,
                // 声明了 `seeds_file` 时由文件票据填充，见下面的两个分支。
                seeds: Vec::new(),
                bootstrap,
                bootstrap_names: Vec::new(),
                announce,
                allow_unverified_announce,
            };
            let runtime = tokio::runtime::Handle::current();
            match seeds_file {
                // 声明了 `seeds_file`：钉子只来自文件，加载失败直接向上返回，不回退到全部成员。
                Some(path) => {
                    let seeds = DiscoverySeeds::load(&path, node.trust.network, node.id())?;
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
                        .collect();
                    node.enable_discovery(discovery::Config { seeds, ..config }, &runtime)?;
                }
            }
        }
        self.poll(node, now)
    }

    pub(super) fn poll(&mut self, node: &mut Node, now: u64) -> Result<()> {
        if now < self.next_stun {
            return Ok(());
        }
        self.next_stun = now.saturating_add(20_000);
        for &(socket, server) in &self.stun {
            node.begin_stun(socket, server, now)?;
        }
        Ok(())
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

pub(super) fn status(node: &mut Node, now: u64) -> Value {
    #[cfg(feature = "connectivity-dht")]
    let discovery = json!({"enabled":node.discovery_enabled(),
        "cleanup_pending":node.discovery_cleanup_pending(), "local":node.discovery_local_addr()});
    #[cfg(not(feature = "connectivity-dht"))]
    let discovery = json!({"enabled":false,"feature_available":false});
    #[cfg(feature = "connectivity-mapping")]
    let mapping = node.port_mapping_observation().map(|fact| {
        json!({
            "socket":fact.socket,"local":fact.local,"external":fact.external,
            "generation":fact.generation,"observed_at":fact.observed_ms,
            "expires_at":fact.validation_deadline_ms,"public_reachability_proven":false,
        })
    });
    #[cfg(not(feature = "connectivity-mapping"))]
    let mapping: Option<Value> = None;
    json!({"dht":discovery,"mapping":mapping,
        "mapping_samples":node.mapping_summaries(now),
        "punch":node.punch_status(now),
        "punch_announcement_rejections":node.punch_announcement_rejections(),
        "direct_probe_events":node.direct_probe_events().collect::<Vec<_>>(),
        "stun":node.stun_observations(now).into_iter().map(|fact|json!({
            "socket":fact.socket,"generation":fact.generation,"local":fact.local_addr,"server":fact.server,
            "external":fact.external_addr,"observed_at":fact.observed_at,"expires_at":fact.expires_at,
        })).collect::<Vec<_>>()})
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
        assert_eq!(node.resources().paths, 0);
        assert_eq!(node.session_count(), 0);
    }

    #[cfg(feature = "connectivity-mapping")]
    #[test]
    fn mapping_config_pins_the_existing_gateway_binding() {
        let value = json!({"mapping":{"local_addr":"192.168.1.2","gateway_addr":"192.168.1.1","interface":"eth0"}});
        let config = Config::parse(Some(&value)).unwrap();
        assert_eq!(config.mapping.unwrap().interface, "eth0");
        let mut invalid = value;
        invalid["mapping"]["local_addr"] = json!("0.0.0.0");
        assert!(Config::parse(Some(&invalid)).is_err());
    }

    #[cfg(feature = "connectivity-dht")]
    #[test]
    fn dht_requires_an_explicit_protected_secret_and_literal_routers() {
        let value = json!({"dht":{"secret_file":"/tmp/bee-discovery-test-record","bootstrap":["127.0.0.1:6881"]}});
        let config = Config::parse(Some(&value)).unwrap();
        assert!(!config.dht.unwrap().announce);
        let mut invalid = value.clone();
        invalid["dht"]["secret_file"] = json!("relative-record");
        assert!(Config::parse(Some(&invalid)).is_err());
        let mut invalid = value;
        invalid["dht"]["bootstrap"] = json!(["example.invalid:6881"]);
        assert!(Config::parse(Some(&invalid)).is_err());
    }

    #[cfg(not(feature = "connectivity-mapping"))]
    #[test]
    fn unavailable_mapping_is_not_silently_ignored() {
        assert!(matches!(
            Config::parse(Some(&json!({"mapping":{}}))),
            Err(Error::Invalid("CONNECTIVITY_MAPPING_FEATURE_DISABLED"))
        ));
    }

    #[cfg(not(feature = "connectivity-dht"))]
    #[test]
    fn unavailable_dht_is_not_silently_ignored() {
        assert!(matches!(
            Config::parse(Some(&json!({"dht":{}}))),
            Err(Error::Invalid("CONNECTIVITY_DHT_FEATURE_DISABLED"))
        ));
    }
}
