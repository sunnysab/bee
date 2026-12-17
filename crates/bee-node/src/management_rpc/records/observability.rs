use super::*;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StatisticsMode {
    Off,
    Builtin,
    Otel,
}

impl StatisticsMode {
    pub fn parse(name: &str) -> Option<Self> {
        match name {
            "off" => Some(Self::Off),
            "builtin" => Some(Self::Builtin),
            "otel" => Some(Self::Otel),
            _ => None,
        }
    }
}

/// Result of `observability.statistics`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObservabilityStatistics {
    pub mode: StatisticsMode,
    pub snapshot: crate::telemetry::Snapshot,
    pub counter_names: Vec<String>,
    pub gauge_names: Vec<String>,
    pub histogram_bounds_us: Vec<u64>,
    #[serde(with = "transport_name_vec")]
    pub transport_order: Vec<TransportKind>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ObservabilityNodeSource {
    Local,
    LocalGovernance,
}

/// One row of `observability.nodes`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObservabilityNodeRecord {
    #[serde(with = "hex_bytes")]
    pub node_id: NodeId,
    #[serde(with = "hex_bytes")]
    pub network: NetworkId,
    #[serde(default, with = "optional_decimal_text")]
    pub epoch: Option<u64>,
    #[serde(default, with = "optional_decimal_text")]
    pub head_seq: Option<u64>,
    #[serde(default, with = "optional_identifier_text")]
    pub head_id: Option<CommitId>,
    #[serde(default, with = "optional_hex_bytes")]
    pub digest: Option<[u8; 32]>,
    pub ready: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub address_forwarding_ready: Option<bool>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "optional_decimal_text"
    )]
    pub kernel_route_version: Option<u64>,
    pub business_materialized: Option<bool>,
    pub source: ObservabilityNodeSource,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub member: Option<MemberRecord>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PathKind {
    Direct,
    Relay,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PathPolicyOrigin {
    Local,
    Governance,
    GovernanceDowngraded,
    LocalAndGovernance,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PathPolicyRoute {
    PreferDirect,
    PreferRelay,
    DirectOnly,
    RelayOnly,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PathPolicyFamily {
    Any,
    Ipv4Only,
    Ipv6Only,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum OuterFamily {
    Ipv4,
    Ipv6,
}

/// One row of `observability.paths` and one entry of `active_paths`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObservabilityPathRecord {
    #[serde(with = "hex_bytes")]
    pub path: [u8; 16],
    #[serde(with = "hex_bytes")]
    pub peer: NodeId,
    #[serde(with = "hex_bytes")]
    pub next_hop: NodeId,
    pub kind: PathKind,
    #[serde(with = "transport_name")]
    pub transport: TransportKind,
    pub scheduler_mode: Option<String>,
    pub local: SocketAddr,
    pub remote: SocketAddr,
    pub rule_origin: Option<PathPolicyOrigin>,
    pub route_constraint: Option<PathPolicyRoute>,
    pub family_constraint: PathPolicyFamily,
    pub outer_family: OuterFamily,
    pub fallback_reason: Option<String>,
    pub generation: u32,
    pub expires_at_ms: u64,
    #[serde(default)]
    pub rtt_us: Option<u64>,
}

/// One row of `observability.neighbors`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObservabilityNeighborRecord {
    #[serde(with = "hex_bytes")]
    pub node: NodeId,
    pub alias: Option<String>,
    pub node_ipv4: Option<Ipv4Addr>,
    pub node_ipv6: Option<Ipv6Addr>,
    pub endpoints: Vec<SocketAddr>,
    pub neighbor: bool,
    pub active_paths: Vec<ObservabilityPathRecord>,
}

/// One row of `observability.topology`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ObservabilityTopologyRecord {
    Node {
        #[serde(with = "hex_bytes")]
        node: NodeId,
        relay: bool,
    },
    Link {
        #[serde(with = "hex_bytes")]
        a: NodeId,
        #[serde(with = "hex_bytes")]
        b: NodeId,
        #[serde(with = "transport_name")]
        transport: TransportKind,
    },
    Route {
        #[serde(with = "hex_bytes")]
        peer: NodeId,
        #[serde(with = "hex_bytes")]
        next: NodeId,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RoutingAdvertiseMode {
    Exclusive,
    Failover,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RoutingRouteStatus {
    Active,
    ConflictSuppressed,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RoutingAdvertisementRecord {
    pub prefix: String,
    pub group: String,
    #[serde(with = "hex_bytes")]
    pub advertiser: NodeId,
    pub mode: RoutingAdvertiseMode,
    pub metric: u16,
    pub masquerade: bool,
    pub sequence: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RoutingRouteRecord {
    #[serde(flatten)]
    pub advertisement: RoutingAdvertisementRecord,
    pub status: RoutingRouteStatus,
    #[serde(with = "node_id_vec")]
    pub standbys: Vec<NodeId>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RoutingConflictRecord {
    pub prefix: String,
    pub groups: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RoutingExpiryRecord {
    pub prefix: String,
    pub group: String,
    #[serde(with = "hex_bytes")]
    pub advertiser: NodeId,
    pub expires: u64,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RoutingRefused {
    pub signature: u64,
    pub unauthorized: u64,
    pub stale: u64,
    pub versioned: u64,
    pub expired: u64,
    pub capacity: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RoutingObservation {
    pub version: u64,
    pub materialized: u64,
    pub now_ms: u64,
    #[serde(default, with = "optional_hex_bytes")]
    pub exit_node: Option<NodeId>,
    pub exit_allow_lan: bool,
    pub blocked_prefixes: Vec<String>,
    pub candidates: Vec<RoutingAdvertisementRecord>,
    pub routes: Vec<RoutingRouteRecord>,
    pub conflicts: Vec<RoutingConflictRecord>,
    pub expiries: Vec<RoutingExpiryRecord>,
    pub withdrawn: usize,
    pub refused: RoutingRefused,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObservabilityRoutingRecord {
    #[serde(default)]
    pub routing: Option<RoutingObservation>,
}

fn routing_advertisement(
    advertisement: &bee_core::routing::RouteAdvertisement,
) -> RoutingAdvertisementRecord {
    RoutingAdvertisementRecord {
        prefix: format!(
            "{}/{}",
            advertisement.prefix.addr(),
            advertisement.prefix.prefix_len()
        ),
        group: advertisement.group.as_str().to_owned(),
        advertiser: advertisement.advertiser,
        mode: match advertisement.mode {
            bee_core::routing::AdvertiseMode::Exclusive => RoutingAdvertiseMode::Exclusive,
            bee_core::routing::AdvertiseMode::Failover => RoutingAdvertiseMode::Failover,
        },
        metric: advertisement.metric,
        masquerade: advertisement.masquerade,
        sequence: advertisement.sequence,
    }
}

impl From<bee_core::routing::Observation> for RoutingObservation {
    fn from(view: bee_core::routing::Observation) -> Self {
        let refused = |name: &str| *view.refused.get(name).unwrap_or(&0);
        Self {
            version: view.version,
            materialized: view.materialized,
            now_ms: view.now_ms,
            exit_node: view.exit_node,
            exit_allow_lan: view.exit_allow_lan,
            blocked_prefixes: view
                .blocked_prefixes
                .iter()
                .map(|prefix| format!("{}/{}", prefix.addr(), prefix.prefix_len()))
                .collect(),
            candidates: view.candidates.iter().map(routing_advertisement).collect(),
            routes: view
                .routes
                .iter()
                .map(|route| RoutingRouteRecord {
                    advertisement: routing_advertisement(&route.advertisement),
                    status: match route.status {
                        bee_core::routing::RouteStatus::Active => RoutingRouteStatus::Active,
                        bee_core::routing::RouteStatus::ConflictSuppressed => {
                            RoutingRouteStatus::ConflictSuppressed
                        }
                    },
                    standbys: route.standbys.clone(),
                })
                .collect(),
            conflicts: view
                .conflicts
                .iter()
                .map(|conflict| RoutingConflictRecord {
                    prefix: format!(
                        "{}/{}",
                        conflict.prefix.addr(),
                        conflict.prefix.prefix_len()
                    ),
                    groups: conflict
                        .groups
                        .iter()
                        .map(|group| group.as_str().to_owned())
                        .collect(),
                })
                .collect(),
            expiries: view
                .expiries
                .iter()
                .map(|(advertisement, expires)| RoutingExpiryRecord {
                    prefix: format!(
                        "{}/{}",
                        advertisement.prefix.addr(),
                        advertisement.prefix.prefix_len()
                    ),
                    group: advertisement.group.as_str().to_owned(),
                    advertiser: advertisement.advertiser,
                    expires: *expires,
                })
                .collect(),
            withdrawn: view.withdrawn,
            refused: RoutingRefused {
                signature: refused("signature"),
                unauthorized: refused("unauthorized"),
                stale: refused("stale"),
                versioned: refused("versioned"),
                expired: refused("expired"),
                capacity: refused("capacity"),
            },
        }
    }
}
