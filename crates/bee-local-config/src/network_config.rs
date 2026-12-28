//! 网络声明的 TOML 编解码。领域模型、纯校验与变更规划由 `bee-core` 提供。
use bee_core::{
    DecodeError, Error, NetworkId, Result,
    encoding::hex,
    management::*,
    network_config::{Cidr, NetworkConfig, PacketAclSpec, read_declarations, sort_packets},
};
use serde::{Deserialize, Serialize, de};
use sha2::{Digest, Sha256};
use std::{collections::BTreeMap, net::IpAddr, str::FromStr};
use toml_edit::{ArrayOfTables, DocumentMut, Item, Table, value};

mod policies;
const BAD: Error = Error::Decode(DecodeError::InvalidValue {
    field: "network configuration",
    reason: "invalid field or value",
});

struct Hex<const N: usize>([u8; N]);

impl<'de, const N: usize> Deserialize<'de> for Hex<N> {
    fn deserialize<D: de::Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        let bad = || de::Error::custom("invalid identifier");
        let id = bee_core::encoding::decode_mixed(&text).ok_or_else(bad)?;
        if id == [0; N] {
            return Err(bad());
        }
        Ok(Self(id))
    }
}

#[derive(Deserialize)]
#[serde(untagged)]
enum NumberText {
    Number(u64),
    Text(String),
}

fn decimal<T: FromStr>(text: &str) -> Option<T> {
    (!text.is_empty() && text.bytes().all(|b| b.is_ascii_digit()))
        .then(|| text.parse().ok())
        .flatten()
}

impl NumberText {
    fn number(&self) -> Option<u64> {
        match self {
            Self::Number(n) => Some(*n),
            Self::Text(s) => decimal(s),
        }
    }
}

struct Unsigned(u64);
struct Term(u64);

impl<'de> Deserialize<'de> for Unsigned {
    fn deserialize<D: de::Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        NumberText::deserialize(d)?
            .number()
            .map(Self)
            .ok_or_else(|| de::Error::custom("invalid unsigned integer"))
    }
}

impl<'de> Deserialize<'de> for Term {
    fn deserialize<D: de::Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        let raw = NumberText::deserialize(d)?;
        if matches!(&raw, NumberText::Text(text) if text == "permanent") {
            return Ok(Self(PERMANENT));
        }
        raw.number()
            .filter(|n| *n != 0)
            .map(Self)
            .ok_or_else(|| de::Error::custom("invalid validity time"))
    }
}

#[derive(Deserialize, Serialize)]
#[serde(remote = "Effect", rename_all = "snake_case")]
enum EffectName {
    Allow,
    Deny,
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum NodeDefaultName {
    Allow,
    Deny,
}

impl From<NodeDefaultName> for Effect {
    fn from(value: NodeDefaultName) -> Self {
        match value {
            NodeDefaultName::Allow => Self::Allow,
            NodeDefaultName::Deny => Self::Deny,
        }
    }
}

#[derive(Deserialize)]
#[serde(remote = "PoolKind", rename_all = "snake_case")]
enum PoolKindName {
    Member,
    Guest,
}

#[derive(Deserialize)]
#[serde(remote = "AddressClaimKind", rename_all = "snake_case")]
enum AddressClaimKindName {
    Static,
    Dynamic,
    Guest,
    Vip,
    Pinned,
}

#[derive(Deserialize)]
#[serde(remote = "DhtMode", rename_all = "snake_case")]
enum DhtModeName {
    Off,
    Lookup,
    Announce,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawNodeName {
    node: Hex<32>,
    name: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawServiceName {
    service: Hex<16>,
    name: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawDnsAlias {
    name: String,
    target: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawNetwork {
    #[serde(rename = "access_file")]
    _access_file: Option<String>,
    governance_root: Option<Hex<32>>,
    #[serde(default)]
    declaration_versions: bool,
    firewall_scope: Option<policies::RawScope>,
    peering_access_scope: Option<policies::RawScope>,
    peering_discovery_scope: Option<policies::RawScope>,
    peering_resources_scope: Option<policies::RawScope>,
    peering_relay_scope: Option<policies::RawScope>,
    peering_relations_scope: Option<policies::RawScope>,
    #[serde(default)]
    policy_versions: BTreeMap<String, Hex<32>>,
    #[serde(default)]
    removed_access: Vec<policies::RemovedAccess>,
    #[serde(default)]
    path_policies: Vec<policies::RawPutPathPolicy>,
    #[serde(default)]
    firewall: Vec<policies::RawFirewallRule>,
    #[serde(default)]
    peering_relations: Vec<policies::RawPeeringRelation>,
    #[serde(default)]
    peering_discovery: Vec<policies::RawPeeringDiscoveryPolicy>,
    #[serde(default)]
    peering_access: Vec<policies::RawPeeringAccessRule>,
    #[serde(default)]
    peering_relay: Vec<policies::RawPeeringRelayPolicy>,
    #[serde(default)]
    peering_resources: Vec<policies::RawPeeringResourcesPolicy>,

    network: Hex<6>,
    epoch: Unsigned,
    realm: Option<Identifier<RealmId>>,
    name: Option<String>,
    description: Option<String>,
    node_default: Option<NodeDefaultName>,
    dns_domain: Option<String>,
    #[serde(default)]
    node_names: Vec<RawNodeName>,
    #[serde(default)]
    service_names: Vec<RawServiceName>,
    #[serde(default)]
    dns_aliases: Vec<RawDnsAlias>,
    #[serde(default)]
    members: Vec<RawMember>,
    #[serde(default)]
    acl: Vec<RawAcl>,
    #[serde(default)]
    packet_acl: Vec<PacketAclSpec>,
    #[serde(default)]
    ip_pools: Vec<RawPool>,
    #[serde(default)]
    ip_reservations: Vec<RawReservation>,
    #[serde(default)]
    guest_addresses: Vec<RawGuestAddress>,
    #[serde(default)]
    guest_policies: Vec<RawGuest>,
    #[serde(default)]
    connectivity_policies: Vec<RawConnectivity>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawMember {
    node: Hex<32>,
    expires: Term,
    relay: bool,
    data: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawAcl {
    rule: Option<Identifier<RuleId>>,
    id: Option<String>,
    subject: IdentityRef,
    target_node: Option<IdentityRef>,
    resource: Option<Identifier<ResourceId>>,
    #[serde(with = "EffectName")]
    effect: Effect,
    valid_until: Term,
}

/// 名称只用于编辑提示，授权永远绑定随名称给出的固定身份。
#[derive(Deserialize)]
#[serde(untagged, deny_unknown_fields)]
enum IdentityRef {
    Id(Hex<32>),
    Named { name: String, node: Hex<32> },
}
impl IdentityRef {
    fn resolve(self) -> Result<[u8; 32]> {
        match self {
            Self::Id(id) => Ok(id.0),
            Self::Named { name, node } => {
                Action::SetNodeName {
                    node: node.0,
                    name: Some(name),
                }
                .encode()?;
                Ok(node.0)
            }
        }
    }
}

impl RawAcl {
    fn resolve(self) -> Result<PutAclRule> {
        let rule = match (self.rule, self.id) {
            (Some(rule), None) => rule.0,
            (None, Some(id))
                if (1..=128).contains(&id.len())
                    && id
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.')) =>
            {
                let mut hash = Sha256::new();
                hash.update(b"bee-network-config-rule-v1\0");
                hash.update(id.as_bytes());
                let mut bytes = [0; 16];
                bytes.copy_from_slice(&hash.finalize()[..16]);
                RuleId::try_from(bytes)?
            }
            _ => {
                return Err(DecodeError::InvalidValue {
                    field: "acl.rule",
                    reason: "specify exactly one valid rule or id",
                }
                .into());
            }
        };
        let resource = match (self.target_node, self.resource) {
            (Some(node), None) => node_resource(&node.resolve()?),
            (None, Some(resource)) => resource.0,
            _ => {
                return Err(DecodeError::InvalidValue {
                    field: "acl target",
                    reason: "specify exactly one target_node or resource",
                }
                .into());
            }
        };
        Ok(PutAclRule {
            rule,
            subject: self.subject.resolve()?,
            resource,
            effect: self.effect,
            valid_until: self.valid_until.0,
        })
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawPool {
    pool: Identifier<PoolId>,
    realm: Identifier<RealmId>,
    cidr: Cidr,
    #[serde(with = "PoolKindName")]
    kind: PoolKind,
    lease_secs: u32,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawReservation {
    claim: Identifier<AddressClaimId>,
    realm: Identifier<RealmId>,
    pool: Identifier<PoolId>,
    node: Hex<32>,
    address: IpAddr,
    #[serde(with = "AddressClaimKindName")]
    kind: AddressClaimKind,
    generation: Unsigned,
    valid_until: Term,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawGuestAddress {
    claim: Identifier<AddressClaimId>,
    realm: Identifier<RealmId>,
    pool: Identifier<PoolId>,
    guest_public: Hex<32>,
    guest_address: Option<IpAddr>,
    generation: Unsigned,
    valid_until: Term,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawGuest {
    resource: Identifier<ResourceId>,
    enabled: bool,
    max_lease_secs: u32,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawConnectivity {
    node: Hex<32>,
    mapping_allow: bool,
    #[serde(with = "DhtModeName")]
    dht_allow: DhtMode,
}

mod diagnostic;
pub use diagnostic::DeclarationError;
use diagnostic::{Checked, Source};
use std::path::Path;

fn index<K: Ord, T>(
    source: &Source,
    section: &str,
    rows: impl IntoIterator<Item = T>,
    key: impl Fn(&T) -> K,
) -> Checked<BTreeMap<K, T>> {
    let mut map = BTreeMap::new();
    for (i, row) in rows.into_iter().enumerate() {
        if map.insert(key(&row), row).is_some() {
            return Err(source.row(
                section,
                i,
                "",
                "duplicate entry",
                DecodeError::InvalidValue {
                    field: "network configuration",
                    reason: "duplicate entry",
                }
                .into(),
            ));
        }
    }
    Ok(map)
}

/// 判断 serde 错误信息是否来自未知字段。
pub fn unknown_field(message: &str) -> bool {
    message.starts_with("unknown field ")
}

macro_rules! access_fields {
    ($($key:ident),* $(,)?) => {
        const ACCESS: &[&str] = &[$(stringify!($key)),*];
        impl RawNetwork {
            fn take_access(&mut self, policy: Self) { $(self.$key = policy.$key;)* }
        }
    };
}
access_fields! {
    firewall_scope,
    peering_access_scope,
    peering_discovery_scope,
    peering_resources_scope,
    peering_relay_scope,
    path_policies,
    firewall,
    peering_discovery,
    peering_access,
    peering_relay,
    peering_resources,
    node_default,
    acl,
    packet_acl,
    guest_policies,
    connectivity_policies,
}

/// 只拆分已验证的单文件。调用者负责在新位置以不覆盖的方式发布两个文件。
pub fn split(bytes: &[u8], access_file: &str) -> Result<(String, String)> {
    let source = document(bytes)?;
    let original = decode(&source, None).map_err(|e| e.cause)?;
    split_validated(source.doc.into_mut(), original, access_file)
}
fn split_validated(mut network: DocumentMut, original: NetworkConfig, access_file: &str) -> Result<(String, String)> {
    if access_file.trim().is_empty() {
        return Err(BAD);
    }
    let mut access = DocumentMut::new();
    for key in ["network", "epoch"] {
        access[key] = network[key].clone();
    }
    for &key in ACCESS {
        if let Some(item) = network.remove(key) {
            access[key] = item;
        }
    }
    network["access_file"] = value(access_file);
    let network = network.to_string();
    let access = access.to_string();
    if merge(document(network.as_bytes())?, document(access.as_bytes())?).map_err(|e| e.cause)? != original {
        return Err(BAD);
    }
    Ok((network, access))
}

fn merge(network: Source, access: Source) -> Checked<NetworkConfig> {
    decode(&network, Some(&access))
}

#[cfg(any(target_os = "linux", windows))]
pub fn migrate(path: &Path, access_file: &str) -> Checked<(String, String)> {
    let source = Source::read(path)?;
    let mut original = decode(&source, None)?;
    let mut doc = source.doc.clone().into_mut();
    if original
        .ip_reservations
        .values()
        .any(|r| r.kind != AddressClaimKind::Static)
    {
        let rows = doc
            .get_mut("ip_reservations")
            .and_then(Item::as_array_of_tables_mut)
            .ok_or_else(|| source.error("ip_reservations", "migration requires an array of tables", BAD))?;
        rows.retain(|row| row.get("kind").and_then(Item::as_str) == Some("static"));
        original
            .ip_reservations
            .retain(|_, r| r.kind == AddressClaimKind::Static);
        if rows.is_empty() {
            doc.remove("ip_reservations");
        }
    }
    split_validated(doc, original, access_file)
        .map_err(|e| source.error("$", "cannot split declaration into equivalent files", e))
}

#[cfg(any(target_os = "linux", windows))]
pub fn load(path: &Path) -> Checked<NetworkConfig> {
    let network = Source::read(path)?;
    let Some(reference) = network.doc.get("access_file") else {
        return decode(&network, None);
    };
    let reference = reference
        .as_str()
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| network.error("access_file", "expected a nonempty path", BAD))?;
    let path = path.with_file_name(reference);
    let access = Source::read(&path).map_err(|mut err| {
        if let Some((line, col)) = network.error("access_file", "reference", BAD).position {
            err.referenced_from = Some((network.path.clone(), line, col));
        }
        err
    })?;
    merge(network, access)
}
fn document(bytes: &[u8]) -> Result<Source> {
    Source::parse(Path::new(""), bytes).map_err(|e| e.cause)
}
pub fn parse(bytes: &[u8]) -> Result<NetworkConfig> {
    decode(&document(bytes)?, None).map_err(|e| e.cause)
}
fn decode(network: &Source, access: Option<&Source>) -> Checked<NetworkConfig> {
    let source = |key: &str| access.filter(|_| ACCESS.contains(&key)).unwrap_or(network);
    let mut raw = network.raw()?;
    if let Some(access) = access {
        if let Some(&key) = ACCESS.iter().find(|&&key| network.doc.contains_key(key)) {
            return Err(network.error(
                key,
                "cannot combine inline policies with access_file",
                Error::Invalid("NETWORK_CONFIG_ACCESS_CONFLICT"),
            ));
        }
        let policy = access.raw()?;
        for (key, _) in access.doc.iter() {
            if !matches!(key, "network" | "epoch") && !ACCESS.contains(&key) {
                return Err(access.error(
                    key,
                    "only network, epoch and access policies are allowed",
                    Error::Invalid("NETWORK_CONFIG_ACCESS_FIELD"),
                ));
            }
        }
        if !ACCESS.iter().any(|key| access.doc.contains_key(key)) {
            return Err(access.error(
                "$",
                "expected at least one access section",
                Error::Invalid("NETWORK_CONFIG_ACCESS_EMPTY"),
            ));
        }
        if raw.network.0 != policy.network.0 || raw.epoch.0 != policy.epoch.0 {
            return Err(access.error(
                if raw.network.0 != policy.network.0 {
                    "network"
                } else {
                    "epoch"
                },
                "must match the network declaration",
                Error::Invalid("NETWORK_CONFIG_CONTEXT_MISMATCH"),
            ));
        }
        raw.take_access(policy);
    } else if network.doc.contains_key("access_file") {
        return Err(network.error("access_file", "expected a standalone declaration", BAD));
    }
    let mut clear = [
        "path_policies",
        "firewall",
        "peering_relations",
        "peering_discovery",
        "peering_access",
        "peering_relay",
        "peering_resources",
        "node_names",
        "service_names",
        "dns_aliases",
        "members",
        "acl",
        "packet_acl",
        "ip_pools",
        "ip_reservations",
        "guest_addresses",
        "guest_policies",
        "connectivity_policies",
    ]
    .into_iter()
    .filter(|key| {
        source(key)
            .doc
            .get(key)
            .and_then(Item::as_array)
            .is_some_and(|a| a.is_empty())
    })
    .collect();
    let policies = policies::decode(&mut raw, &source, &mut clear)?;
    // 单条规则已由 PacketAclSpec 反序列化校验；在排序前保留重复项的原始行号。
    let mut packet_ids = std::collections::BTreeSet::new();
    for (i, packet) in raw.packet_acl.iter().enumerate() {
        if !packet_ids.insert(packet.rule) {
            let reason = "duplicate rule identifier";
            return Err(source("packet_acl").row(
                "packet_acl",
                i,
                "rule",
                reason,
                DecodeError::InvalidValue {
                    field: "packet ACL rules",
                    reason,
                }
                .into(),
            ));
        }
    }
    let mut config = NetworkConfig {
        policies,
        clear,
        network: raw.network.0,
        epoch: raw.epoch.0,
        realm: raw.realm.map(|id| id.0),
        name: raw.name,
        description: raw.description,
        node_default: raw.node_default.map(Effect::from),
        dns_domain: raw.dns_domain,
        node_names: index(source("node_names"), "node_names", raw.node_names, |r| r.node.0)?
            .into_iter()
            .map(|(id, r)| (id, r.name))
            .collect(),
        service_names: index(source("service_names"), "service_names", raw.service_names, |r| {
            r.service.0
        })?
        .into_iter()
        .map(|(id, r)| (id, r.name))
        .collect(),
        dns_aliases: index(source("dns_aliases"), "dns_aliases", raw.dns_aliases, |r| {
            r.name.clone()
        })?
        .into_iter()
        .map(|(name, r)| (name, r.target))
        .collect(),
        members: index(
            source("members"),
            "members",
            raw.members.into_iter().map(|m| AddMember {
                group: None,
                node: m.node.0,
                expires: m.expires.0,
                relay: m.relay,
                data: m.data,
            }),
            |m| m.node,
        )?,
        acl: index(
            source("acl"),
            "acl",
            raw.acl
                .into_iter()
                .enumerate()
                .map(|(i, row)| {
                    row.resolve().map_err(|e| {
                        let (field, reason) = match &e {
                            Error::Decode(DecodeError::InvalidValue {
                                field: "acl.rule",
                                reason,
                            }) => ("rule", *reason),
                            Error::Decode(DecodeError::InvalidValue {
                                field: "acl target",
                                reason,
                            }) => ("target_node", *reason),
                            _ => ("", "invalid ACL identity"),
                        };
                        source("acl").row("acl", i, field, reason, e)
                    })
                })
                .collect::<Checked<Vec<_>>>()?,
            |r| r.rule,
        )?,
        packet_acl: raw.packet_acl,
        ip_pools: index(
            source("ip_pools"),
            "ip_pools",
            raw.ip_pools.into_iter().map(|p| SetIpPool {
                pool: p.pool.0,
                realm: p.realm.0,
                address: p.cidr.address(),
                prefix_len: p.cidr.prefix_len(),
                kind: p.kind,
                lease_secs: p.lease_secs,
            }),
            |p| p.pool,
        )?,
        ip_reservations: index(
            source("ip_reservations"),
            "ip_reservations",
            raw.ip_reservations.into_iter().map(|c| ReserveAddress {
                claim: c.claim.0,
                realm: c.realm.0,
                pool: c.pool.0,
                node: c.node.0,
                address: c.address,
                kind: c.kind,
                generation: c.generation.0,
                valid_until: c.valid_until.0,
            }),
            |c| c.claim,
        )?,
        guest_addresses: index(
            source("guest_addresses"),
            "guest_addresses",
            raw.guest_addresses.into_iter().map(|g| SetGuestAddress {
                claim: g.claim.0,
                realm: g.realm.0,
                pool: g.pool.0,
                guest_public: g.guest_public.0,
                guest_address: g.guest_address,
                generation: g.generation.0,
                valid_until: g.valid_until.0,
            }),
            |g| g.claim,
        )?,
        guest_policies: index(
            source("guest_policies"),
            "guest_policies",
            raw.guest_policies.into_iter().map(|p| SetGuestPolicy {
                resource: p.resource.0,
                enabled: p.enabled,
                max_lease_secs: p.max_lease_secs,
            }),
            |p| p.resource,
        )?,
        connectivity_policies: index(
            source("connectivity_policies"),
            "connectivity_policies",
            raw.connectivity_policies.into_iter().map(|p| SetConnectivityPolicy {
                node: p.node.0,
                mapping_allow: p.mapping_allow,
                dht_allow: p.dht_allow,
            }),
            |p| p.node,
        )?,
    };
    config.validate().map_err(|e| {
        let (field, reason) = match &e {
            Error::Decode(DecodeError::ZeroField { field }) => (*field, "must not be zero"),
            Error::Decode(DecodeError::InvalidValue {
                field: "network configuration name",
                ..
            }) => (
                "name",
                "expected 1-64 ASCII letters, digits, dots, underscores or hyphens; no leading hyphen",
            ),
            _ => ("$", "invalid combination of declaration fields"),
        };
        source(field).error(field, reason, e)
    })?;
    sort_packets(&mut config.packet_acl);
    Ok(config)
}

fn unsigned(n: u64) -> Item {
    i64::try_from(n).map_or_else(|_| value(n.to_string()), value)
}

fn term(n: u64) -> Item {
    if n == PERMANENT {
        value("permanent")
    } else {
        unsigned(n)
    }
}

fn effect_name(effect: Effect) -> &'static str {
    match effect {
        Effect::Allow => "allow",
        Effect::Deny => "deny",
    }
}

fn row<const N: usize>(fields: [(&str, Item); N]) -> Table {
    fields.into_iter().map(|(key, val)| (key.to_owned(), val)).collect()
}

fn comment_prefix(comment: &str) -> String {
    comment.lines().map(|line| format!("# {line}\n")).collect()
}

fn comment_section(table: &mut Table, comment: &str) {
    table.decor_mut().set_prefix(comment_prefix(comment));
}

fn comment_field(table: &mut Table, name: &str, comment: &str) -> std::result::Result<(), ()> {
    let mut item = table.key_mut(name).ok_or(())?;
    item.leaf_decor_mut().set_prefix(comment_prefix(comment));
    Ok(())
}

fn section(doc: &mut DocumentMut, key: &str, comment: &str, rows: impl IntoIterator<Item = Table>) -> Result<()> {
    let mut tables: ArrayOfTables = rows.into_iter().collect();
    if let Some(first) = tables.get_mut(0) {
        comment_section(first, &format!("\n{comment}"));
        doc[key] = Item::ArrayOfTables(tables);
    } else {
        doc[key] = value(toml_edit::Array::new());
        comment_field(doc.as_table_mut(), key, comment).map_err(|_| BAD)?;
    }
    Ok(())
}

/// Export committed declarations, including expired terms and inactive connectivity policies.
/// Document metadata such as the name is not stored in governance and cannot be exported.
pub fn export_network_toml(state: &State, network: NetworkId, epoch: u64, realm: Option<RealmId>) -> Result<String> {
    export_declarations(state.declarations()?, network, epoch, realm)
}

/// 在线导出和停机恢复使用同一格式。网络和纪元须与读取的治理上下文一致。
pub fn export_declarations(
    view: Declarations<'_>,
    network: NetworkId,
    epoch: u64,
    realm: Option<RealmId>,
) -> Result<String> {
    let c = read_declarations(&view, network, epoch)?;
    render_declarations(c, network, epoch, realm)
}

/// 仅用于向更高纪元的新空链重建，保留治理根、业务对象和空链并发条件。
pub fn export_for_rotation(
    view: Declarations<'_>,
    network: NetworkId,
    epoch: u64,
    target: u64,
    realm: Option<RealmId>,
) -> Result<String> {
    if target <= epoch {
        return Err(Error::Invalid("MANAGEMENT_EPOCH_NOT_ADVANCED"));
    }
    let mut c = read_declarations(&view, network, epoch)?;
    c.policies.versions.clear();
    c.policies.removed_access.clear();
    render_declarations(c, network, target, realm)
}

fn render_declarations(c: NetworkConfig, network: NetworkId, epoch: u64, realm: Option<RealmId>) -> Result<String> {
    let mut doc = DocumentMut::new();
    doc["network"] = value(hex(&network));
    doc["epoch"] = unsigned(epoch);
    if let Some(realm) = realm {
        doc["realm"] = value(realm.to_string());
    }
    if let Some(effect) = c.node_default {
        doc["node_default"] = value(effect_name(effect));
        comment_field(
            doc.as_table_mut(),
            "node_default",
            "节点间默认策略；显式节点 ACL 优先。",
        )
        .map_err(|_| BAD)?;
    }
    if let Some(domain) = &c.dns_domain {
        doc["dns_domain"] = value(domain.as_str());
    }
    comment_field(doc.as_table_mut(), "network",
        "Bee 网络治理声明。只有根确认的签名治理提交才会同步；此文件不会自动分发。\n监听地址、身份和票据路径、引导节点、STUN 服务器及控制套接字只写在本机 node.toml。",
    ).map_err(|_| BAD)?;
    section(
        &mut doc,
        "node_names",
        "节点名称绑定到成员身份，地址取自当前治理视图。",
        c.node_names
            .iter()
            .map(|(node, name)| row([("node", value(hex(node))), ("name", value(name.as_str()))])),
    )?;
    section(
        &mut doc,
        "service_names",
        "服务名称绑定到服务 ID，不指定后端地址。",
        c.service_names
            .iter()
            .map(|(service, name)| row([("service", value(hex(service))), ("name", value(name.as_str()))])),
    )?;
    section(
        &mut doc,
        "dns_aliases",
        "区内 CNAME 别名及其目标短名。",
        c.dns_aliases
            .iter()
            .map(|(name, target)| row([("name", value(name.as_str())), ("target", value(target.as_str()))])),
    )?;
    section(
        &mut doc,
        "members",
        "成员资格、过期时间和转发／数据权限。",
        c.members.values().map(|m| {
            row([
                ("node", value(hex(&m.node))),
                ("expires", term(m.expires)),
                ("relay", value(m.relay)),
                ("data", value(m.data)),
            ])
        }),
    )?;
    section(
        &mut doc,
        "acl",
        "节点与资源的治理 ACL。节点目标导出为对应的资源 ID。",
        c.acl.values().map(|r| {
            row([
                ("rule", value(r.rule.to_string())),
                ("subject", value(hex(&r.subject))),
                ("resource", value(r.resource.to_string())),
                ("effect", value(effect_name(r.effect))),
                ("valid_until", term(r.valid_until)),
            ])
        }),
    )?;
    let packet_rows = c
        .packet_acl
        .iter()
        .map(|p| {
            toml_edit::ser::to_document(p)
                .map(DocumentMut::into_table)
                .map_err(|_| BAD)
        })
        .collect::<Result<Vec<_>>>()?;
    section(
        &mut doc,
        "packet_acl",
        "随治理提交同步的网络包过滤规则；本机规则只能进一步限制。",
        packet_rows,
    )?;
    section(
        &mut doc,
        "ip_pools",
        "地址池使用无主机位的网络前缀；省略既有地址池不会删除它。",
        c.ip_pools.values().map(|p| {
            row([
                ("pool", value(p.pool.to_string())),
                ("realm", value(p.realm.to_string())),
                ("cidr", value(format!("{}/{}", p.address, p.prefix_len))),
                (
                    "kind",
                    value(match p.kind {
                        PoolKind::Member => "member",
                        PoolKind::Guest => "guest",
                    }),
                ),
                ("lease_secs", value(i64::from(p.lease_secs))),
            ])
        }),
    )?;
    section(
        &mut doc,
        "ip_reservations",
        "网络地址保留记录；仅显式管理本集合时移除缺少的静态记录，自动地址由运行时保留。",
        c.ip_reservations.values().map(|c| {
            row([
                ("claim", value(c.claim.to_string())),
                ("realm", value(c.realm.to_string())),
                ("pool", value(c.pool.to_string())),
                ("node", value(hex(&c.node))),
                ("address", value(c.address.to_string())),
                (
                    "kind",
                    value(match c.kind {
                        AddressClaimKind::Static => "static",
                        AddressClaimKind::Dynamic => "dynamic",
                        AddressClaimKind::Guest => "guest",
                        AddressClaimKind::Vip => "vip",
                        AddressClaimKind::Pinned => "pinned",
                    }),
                ),
                ("generation", unsigned(c.generation)),
                ("valid_until", term(c.valid_until)),
            ])
        }),
    )?;
    section(
        &mut doc,
        "guest_addresses",
        "按节点身份的访客地址声明；未指定 guest_address 时由获授权成员在池内选址。",
        c.guest_addresses.values().map(|g| {
            let mut table = Table::new();
            table.insert("claim", value(g.claim.to_string()));
            table.insert("realm", value(g.realm.to_string()));
            table.insert("pool", value(g.pool.to_string()));
            table.insert("guest_public", value(hex(&g.guest_public)));
            if let Some(address) = g.guest_address {
                table.insert("guest_address", value(address.to_string()));
            }
            table.insert("generation", unsigned(g.generation));
            table.insert("valid_until", term(g.valid_until));
            table
        }),
    )?;
    section(
        &mut doc,
        "guest_policies",
        "按资源配置访客租约；仅显式管理本集合时禁用缺少的策略。",
        c.guest_policies.values().map(|p| {
            row([
                ("resource", value(p.resource.to_string())),
                ("enabled", value(p.enabled)),
                ("max_lease_secs", value(i64::from(p.max_lease_secs))),
            ])
        }),
    )?;
    section(
        &mut doc,
        "connectivity_policies",
        "治理允许的映射和 DHT 模式；本机仍需明确启用。",
        c.connectivity_policies.values().map(|p| {
            row([
                ("node", value(hex(&p.node))),
                ("mapping_allow", value(p.mapping_allow)),
                (
                    "dht_allow",
                    value(match p.dht_allow {
                        DhtMode::Off => "off",
                        DhtMode::Lookup => "lookup",
                        DhtMode::Announce => "announce",
                    }),
                ),
            ])
        }),
    )?;
    policies::export(&mut doc, &c.policies)?;
    let text = doc.to_string();
    if text.len() > NetworkConfig::MAX_BYTES {
        return Err(Error::Capacity(bee_core::CapacityError::NetworkConfig));
    }
    Ok(text)
}

#[cfg(test)]
mod tests;
