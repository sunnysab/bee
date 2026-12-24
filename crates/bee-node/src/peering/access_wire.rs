//! 自动访问凭据交换：根签发者携带本侧授权凭据请求对端独立评估并返回对向凭据。
//!
//! 两端都先按本地规则验证具体请求，才把对向签发的短期凭据写入运行态。

use crate::Node;
#[cfg(all(target_os = "linux", feature = "connectivity-dht"))]
use bee_core::peering::authorization::DELEGATION_PURPOSE_DISCOVERY;
use bee_core::{
    Error, Result, RpcFailure,
    management::{DISCOVERY_FIELD_CANDIDATES, DISCOVERY_FIELD_MEMBERS, DISCOVERY_FIELD_SERVICES, DhtMode, PERMANENT},
    peering::{
        authorization::{
            AccessDecision, AccessDirection, AccessRequest, DELEGATION_PURPOSE_ACCESS, DELEGATION_PURPOSE_MEMBER,
            PeeringAccessCredential, PeeringAccessQuery, PeeringFlowKey, PeeringMemberInfo, PeeringRelationId,
            PortRect, effective_access_ports, evaluate_access, intersect_port_rects, select_effective_ports,
        },
        service::PEERING_SERVICE_ENDPOINT_LIMIT,
    },
};
#[cfg(all(target_os = "linux", feature = "connectivity-dht"))]
use std::collections::BTreeMap;
#[cfg(all(target_os = "linux", feature = "connectivity-dht"))]
use std::net::{IpAddr, SocketAddrV4};
use std::{net::SocketAddr, path::PathBuf};

const QUERY_PREFIX: &[u8; 4] = b"PAQ1";
const CREDENTIAL_PREFIX: &[u8; 4] = b"PAC1";
const QUERY_TTL_SECS: u64 = 30;
const UDP_ACCESS_MAX: usize = 1200;
const ACCESS_REQUEST_THROTTLE_SECS: u64 = 2;
const ACCESS_CREDENTIAL_RENEW_BEFORE_SECS: u64 = 10;
#[cfg(all(target_os = "linux", feature = "connectivity-dht"))]
const RELATION_DHT_ANNOUNCE_TTL_MS: u64 = 10_000;
#[cfg(all(target_os = "linux", feature = "connectivity-dht"))]
const RELATION_DHT_HEARTBEAT_MS: u64 = 2_000;
#[cfg(all(target_os = "linux", feature = "connectivity-dht"))]
const ENTRY_CONFIRM_BATCH: usize = 4;
#[cfg(all(target_os = "linux", feature = "connectivity-dht"))]
const ENTRY_CONFIRM_PENDING_LIMIT: usize = 256;
#[cfg(all(target_os = "linux", feature = "connectivity-dht"))]
const ENTRY_CONFIRM_TTL_SECS: u64 = 5;

#[cfg(all(target_os = "linux", feature = "connectivity-dht"))]
fn intersect_dht_mode(configured: DhtMode, local: DhtMode) -> DhtMode {
    match (configured, local) {
        (DhtMode::Off, _) | (_, DhtMode::Off) => DhtMode::Off,
        (DhtMode::Announce, DhtMode::Announce) => DhtMode::Announce,
        _ => DhtMode::Lookup,
    }
}

#[cfg(all(target_os = "linux", feature = "connectivity-dht"))]
fn relation_key_error_code(error: &Error) -> &'static str {
    match error {
        Error::Invalid("PEERING_RELATION_KEY_PERMISSIONS") => "DHT_KEY_PERMISSIONS",
        Error::Invalid("PEERING_RELATION_KEY_NOT_FILE") => "DHT_KEY_NOT_FILE",
        Error::Invalid("PEERING_RELATION_KEY_LENGTH") => "DHT_KEY_LENGTH",
        _ => "DHT_KEY_UNREADABLE",
    }
}

struct PeeringAccessPlan {
    local_network: bee_core::NetworkId,
    generation: u64,
    member_group: Option<u32>,
    ports: PortRect,
    version: u64,
    expiry: u64,
}

fn bounded_expiry(wall: u64, rule_expires: u64, relation_expires: u64) -> u64 {
    let ttl = wall.saturating_add(QUERY_TTL_SECS);
    let mut expiry = ttl;
    if rule_expires != PERMANENT {
        expiry = expiry.min(rule_expires);
    }
    if relation_expires != PERMANENT {
        expiry = expiry.min(relation_expires);
    }
    expiry
}

#[cfg(any(target_os = "linux", windows))]
impl Node {
    /// 登记关系发现入口；后续周期调度据此刷新受限目录和访问凭据。
    pub fn peering_set_bootstrap_endpoint(
        &mut self,
        relation: PeeringRelationId,
        socket: usize,
        endpoint: SocketAddr,
        wall: u64,
    ) -> Result<()> {
        let _ = self.privacy_relation_remote(relation, wall)?;
        let generations = self.peering_endpoint_generations();
        self.peering.enforcement.endpoints.prune(relation, wall, &generations);
        self.peering
            .enforcement
            .endpoints
            .set_fixed(relation, socket, endpoint)?;
        self.persist_peering_control()?;
        Ok(())
    }

    /// 精确移除一条关系固定入口声明；其他来源的同一地址不受影响。
    pub fn peering_remove_bootstrap_endpoint(
        &mut self,
        relation: PeeringRelationId,
        socket: usize,
        endpoint: SocketAddr,
        wall: u64,
    ) -> Result<bool> {
        let _ = self.privacy_relation_remote(relation, wall)?;
        let changed = self
            .peering
            .enforcement
            .endpoints
            .remove_fixed(relation, socket, endpoint);
        if changed {
            self.persist_peering_control()?;
        }
        Ok(changed)
    }

    /// 登记或更新一条关系的本机 DHT 绑定；返回绑定是否发生变化。
    #[allow(clippy::too_many_arguments)]
    pub fn peering_set_dht_binding(
        &mut self,
        relation: PeeringRelationId,
        socket: usize,
        mode: DhtMode,
        key_file: Option<PathBuf>,
        key_generation: Option<u64>,
        bootstrap: Vec<String>,
        wall: u64,
    ) -> Result<bool> {
        let _ = self.privacy_relation_remote(relation, wall)?;
        if socket >= crate::MAX_BIND_ADDRESSES {
            return Err(Error::Invalid("PEERING_DHT_SOCKET"));
        }
        if !bootstrap.is_empty() {
            super::endpoints::validate_dht_bootstrap(&bootstrap)?;
        }
        let existing = self.peering.enforcement.relation_dht_bindings.get(&relation).cloned();
        let (key_file, key_generation) = match mode {
            DhtMode::Off => match &existing {
                Some(binding) => (binding.key_file.clone(), binding.key_generation),
                None => (PathBuf::new(), 0),
            },
            _ => {
                let key_file = match key_file {
                    Some(path) => {
                        if path.as_os_str().is_empty() {
                            return Err(Error::Invalid("PEERING_DHT_KEY_FILE"));
                        }
                        path
                    }
                    None => match existing.as_ref() {
                        Some(binding) if !binding.key_file.as_os_str().is_empty() => binding.key_file.clone(),
                        _ => return Err(Error::Invalid("PEERING_DHT_KEY_FILE")),
                    },
                };
                let key_generation = match key_generation {
                    Some(0) => return Err(Error::Invalid("PEERING_DHT_KEY_GENERATION")),
                    Some(generation) => generation,
                    None => match existing.as_ref() {
                        Some(binding) if binding.key_generation != 0 => binding.key_generation,
                        _ => return Err(Error::Invalid("PEERING_DHT_KEY_GENERATION")),
                    },
                };
                (key_file, key_generation)
            }
        };
        let bootstrap = if bootstrap.is_empty() {
            existing
                .as_ref()
                .map(|binding| binding.bootstrap.clone())
                .unwrap_or_default()
        } else {
            bootstrap
        };
        if mode != DhtMode::Off && !key_file.is_absolute() {
            return Err(Error::Invalid("PEERING_DHT_KEY_FILE"));
        }
        let binding = super::endpoints::RelationDhtBinding {
            socket,
            mode,
            key_file,
            key_generation,
            bootstrap,
        };
        if existing.as_ref() == Some(&binding) {
            return Ok(false);
        }
        self.peering.enforcement.relation_dht_bindings.insert(relation, binding);
        self.persist_peering_control()?;
        Ok(true)
    }

    /// 周期执行：刷新受限目录，并按本机角色签发或向本网签发服务申请材料。
    pub(crate) fn peering_material_tick(&mut self, wall: u64, now: u64) -> Result<()> {
        let (relations, inactive) = {
            let Some(state) = self.management_state() else {
                return Ok(());
            };
            let local_network = state.network();
            let local_root = state.root();
            let mut relations = Vec::new();
            let mut inactive = Vec::new();
            for entry in state.peering_relations() {
                let Some(relation) = entry.relation.id(local_network, local_root).ok() else {
                    continue;
                };
                if entry.relation.active_at(wall) {
                    relations.push(relation);
                } else if !entry.relation.enabled || wall >= entry.relation.expires {
                    inactive.push(relation);
                }
            }
            (relations, inactive)
        };
        let mut cleaned_credentials = false;
        for relation in inactive {
            cleaned_credentials |= self.peering.enforcement.clear_relation_runtime(relation);
        }
        if cleaned_credentials {
            self.persist_peering_control()?;
        }
        #[cfg(all(target_os = "linux", feature = "connectivity-dht"))]
        self.peering_relation_dht_tick(&relations, wall, now)?;
        let fields = DISCOVERY_FIELD_MEMBERS | DISCOVERY_FIELD_SERVICES | DISCOVERY_FIELD_CANDIDATES;
        self.peering_forward_tick(wall, now)?;
        let generations = self.peering_endpoint_generations();
        for relation in relations {
            self.peering.enforcement.endpoints.prune(relation, wall, &generations);
            #[cfg(all(target_os = "linux", feature = "connectivity-dht"))]
            self.peering_relation_confirm_tick(relation, wall, &generations)?;
            self.peering.enforcement.relation_wire.prune(wall);
            self.peering_ensure_member_credential(relation, wall, now)?;
            self.privacy_relay_tick(relation, wall)?;
            self.peering_paths_tick(relation, wall, now)?;
            if self
                .peering
                .enforcement
                .relation_wire
                .local_credential(relation, wall)
                .is_some()
                && let Some((peer, socket, endpoint)) =
                    self.peering
                        .enforcement
                        .relation_wire
                        .renewal_candidate(relation, self.id(), wall)
            {
                self.peering_relation_connect(relation, peer, socket, endpoint, wall)?;
                return Ok(());
            }
            self.peering_renew_active_flows(relation, wall, now)?;
            let cached = self.peering_directory_cached(relation, wall);
            let refreshed = self.peering.enforcement.directory_refreshed.get(&relation).copied();
            let refresh_due = cached.is_none() || refreshed.is_none_or(|at| wall.saturating_sub(at) >= 45);
            if refresh_due {
                if self
                    .peering
                    .enforcement
                    .directory_requested
                    .get(&relation)
                    .is_some_and(|sent| wall.saturating_sub(*sent) < 5)
                {
                    continue;
                }
                if self.peering_can_issue(relation, wall) {
                    let endpoints = self.peering.enforcement.endpoints.select_sendable(
                        relation,
                        wall,
                        &generations,
                        PEERING_SERVICE_ENDPOINT_LIMIT,
                    );
                    if !endpoints.is_empty() {
                        self.peering_directory_query_endpoints(relation, fields, false, None, endpoints, wall)?;
                        continue;
                    }
                }
                self.peering_request_directory_query(relation, fields, false, None, wall, now)?;
                continue;
            }
            let Some(_) = cached else {
                continue;
            };
            if self.privacy_relay_auto_start(relation, wall, now)?.is_some() {
                return Ok(());
            }
        }
        Ok(())
    }

    #[cfg(all(target_os = "linux", feature = "connectivity-dht"))]
    fn peering_relation_dht_tick(&mut self, relations: &[PeeringRelationId], wall: u64, now: u64) -> Result<()> {
        struct RelationDhtInput {
            relation: PeeringRelationId,
            local_network: bee_core::NetworkId,
            remote_network: bee_core::NetworkId,
            configured: DhtMode,
        }
        let inputs = {
            let Some(state) = self.management_state() else {
                return Ok(());
            };
            let local_network = state.network();
            let local_root = state.root();
            let mut inputs = Vec::new();
            for &relation in relations {
                let Some(entry) = state
                    .peering_relation(&relation.bytes())
                    .filter(|entry| entry.relation.active_at(wall))
                else {
                    continue;
                };
                if entry.relation.id(local_network, local_root).ok() != Some(relation) {
                    continue;
                }
                let configured = state
                    .peering_discovery(&relation.bytes())
                    .filter(|entry| entry.policy.enabled && entry.policy.valid_until > wall)
                    .map_or(DhtMode::Off, |entry| entry.policy.dht);
                inputs.push(RelationDhtInput {
                    relation,
                    local_network,
                    remote_network: entry.relation.remote_network,
                    configured,
                });
            }
            inputs
        };

        let mut effective_modes = BTreeMap::new();
        let mut configs = Vec::new();
        let native_blocked = self.native_io.native.is_some();

        for input in inputs {
            let relation = input.relation;
            let previous_effective = self
                .peering
                .enforcement
                .relation_dht_effective
                .get(&relation)
                .map_or(DhtMode::Off, |previous| previous.effective);
            let binding = self.peering.enforcement.relation_dht_bindings.get(&relation).cloned();
            let local_mode = binding.as_ref().map_or(DhtMode::Off, |binding| binding.mode);
            let mut effective = intersect_dht_mode(input.configured, local_mode);
            let mut blocked_reason: Option<&'static str> = None;

            if input.configured == DhtMode::Off && local_mode == DhtMode::Off {
                effective = DhtMode::Off;
            } else if native_blocked {
                blocked_reason = Some("DHT_NATIVE_UNSUPPORTED");
                effective = DhtMode::Off;
            } else if input.configured == DhtMode::Off {
                blocked_reason = Some("DHT_POLICY_DENIED");
                effective = DhtMode::Off;
            } else if local_mode == DhtMode::Off {
                blocked_reason = Some("DHT_LOCAL_OFF");
                effective = DhtMode::Off;
            } else if !self.peering_can_issue_purpose(relation, DELEGATION_PURPOSE_DISCOVERY, wall) {
                blocked_reason = Some("DHT_ISSUER_NOT_DELEGATED");
                effective = DhtMode::Off;
            }

            let mut local_ip = None;
            if effective != DhtMode::Off {
                let address = binding.as_ref().and_then(|binding| {
                    self.transports
                        .udp_local(binding.socket)
                        .ok()
                        .and_then(|address| match address {
                            SocketAddr::V4(address) => Some(*address.ip()),
                            SocketAddr::V6(_) => None,
                        })
                });
                match address {
                    Some(address) => local_ip = Some(address),
                    None => {
                        blocked_reason = Some("DHT_SOCKET_UNAVAILABLE");
                        effective = DhtMode::Off;
                    }
                }
            }

            let mut key = None;
            let mut announce_external = None;
            let mut announce_ready = false;

            if effective != DhtMode::Off
                && let Some(binding) = binding.as_ref()
                && local_ip.is_some()
            {
                let cached_matches = self
                    .peering
                    .enforcement
                    .relation_dht_keys
                    .get(&relation)
                    .is_some_and(|cached| {
                        cached.key_file == binding.key_file && cached.key_generation == binding.key_generation
                    });
                let loaded = if cached_matches {
                    self.peering
                        .enforcement
                        .relation_dht_keys
                        .get(&relation)
                        .map(|cached| cached.key)
                } else {
                    if self.peering.enforcement.relation_dht_keys.remove(&relation).is_some() {
                        self.peering.enforcement.endpoints.clear_dht(relation);
                        self.peering
                            .enforcement
                            .entry_confirmations
                            .retain(|(pending_relation, _, _), _| *pending_relation != relation);
                    }
                    match super::relation_dht::load_relation_key(&binding.key_file) {
                        Ok(key) => {
                            self.peering.enforcement.relation_dht_keys.insert(
                                relation,
                                super::relation_dht::RelationDhtKey {
                                    key_file: binding.key_file.clone(),
                                    key_generation: binding.key_generation,
                                    key,
                                },
                            );
                            Some(key)
                        }
                        Err(error) => {
                            blocked_reason = Some(relation_key_error_code(&error));
                            effective = DhtMode::Off;
                            None
                        }
                    }
                };
                if let Some(loaded_key) = loaded {
                    if effective == DhtMode::Announce {
                        match self.peering_relation_external(binding.socket, now) {
                            Some((external, deadline))
                                if deadline > now && bee_core::native::public_dht_target(external) =>
                            {
                                announce_ready = true;
                                announce_external = Some(external);
                            }
                            _ => {
                                effective = DhtMode::Lookup;
                                blocked_reason = Some("DHT_WAN_UNVERIFIED");
                                announce_ready = false;
                                announce_external = None;
                            }
                        }
                    }
                    key = Some(loaded_key);
                }
            }

            if effective == DhtMode::Off && previous_effective != DhtMode::Off {
                self.peering.enforcement.endpoints.clear_dht(relation);
                self.peering
                    .enforcement
                    .entry_confirmations
                    .retain(|(pending_relation, _, _), _| *pending_relation != relation);
            }
            effective_modes.insert(
                relation,
                super::relation_dht::RelationDhtEffective {
                    configured: input.configured,
                    local: local_mode,
                    effective,
                    blocked_reason,
                    announce_ready,
                },
            );

            if effective != DhtMode::Off
                && let (Some(binding), Some(local_ip), Some(key)) = (binding.as_ref(), local_ip, key)
            {
                configs.push(super::relation_dht::RelationDhtBindingConfig {
                    relation,
                    socket: binding.socket,
                    local_ip,
                    local_network: input.local_network,
                    remote_network: input.remote_network,
                    key,
                    key_generation: binding.key_generation,
                    lookup: true,
                    announce: announce_ready && announce_external.is_some(),
                    announce_external,
                    announce_ttl_ms: RELATION_DHT_ANNOUNCE_TTL_MS,
                    bootstrap: binding.bootstrap.clone(),
                });
            }
        }

        self.peering.enforcement.relation_dht_effective = effective_modes;

        if configs.is_empty() {
            if let Some(worker) = self.peering.enforcement.relation_dht.take() {
                drop(worker);
                self.peering.enforcement.relation_dht_sent.clear();
                self.peering.enforcement.relation_dht_status.clear();
            }
            return Ok(());
        }

        if self.peering.enforcement.relation_dht.is_none() {
            self.peering.enforcement.relation_dht = Some(super::relation_dht::RelationDht::start()?);
            self.peering.enforcement.relation_dht_sent.clear();
        }
        if configs != self.peering.enforcement.relation_dht_sent
            || now.saturating_sub(self.peering.enforcement.relation_dht_sent_at) >= RELATION_DHT_HEARTBEAT_MS
        {
            if let Some(worker) = &self.peering.enforcement.relation_dht {
                worker.update(configs.clone());
            }
            self.peering.enforcement.relation_dht_sent = configs;
            self.peering.enforcement.relation_dht_sent_at = now;
        }

        let (results, statuses) = match self.peering.enforcement.relation_dht.as_ref() {
            Some(worker) => (worker.take_results(), worker.statuses()),
            None => (Vec::new(), BTreeMap::new()),
        };
        self.peering.enforcement.relation_dht_status = statuses;

        let current = self
            .peering
            .enforcement
            .relation_dht_sent
            .iter()
            .map(|config| (config.relation, (config.key_generation, config.socket)))
            .collect::<BTreeMap<_, _>>();
        let generations = self.peering_endpoint_generations();
        let protected = self.peering_dht_protected_addresses();
        for result in results {
            if result.error.is_some() {
                continue;
            }
            let Some(&(key_generation, socket)) = current.get(&result.relation) else {
                continue;
            };
            if result.key_generation != key_generation {
                continue;
            }
            let Some(generation) = generations.get(socket).copied().flatten() else {
                continue;
            };
            for address in result.addresses {
                if address.port() == 0 {
                    continue;
                }
                let ip = IpAddr::V4(*address.ip());
                if bee_core::routing::reserved_destination(ip) || protected.contains(&ip) {
                    continue;
                }
                let _ = self.peering.enforcement.endpoints.add_dht(
                    result.relation,
                    socket,
                    SocketAddr::V4(address),
                    generation,
                    wall.saturating_add(super::relation_dht::RELATION_DHT_HINT_TTL_MS / 1000),
                    wall,
                );
            }
        }
        Ok(())
    }

    #[cfg(all(target_os = "linux", feature = "connectivity-dht"))]
    fn peering_relation_confirm_tick(
        &mut self,
        relation: PeeringRelationId,
        wall: u64,
        generations: &[Option<u64>],
    ) -> Result<()> {
        self.peering
            .enforcement
            .entry_confirmations
            .retain(|_, pending| pending.expires_at > wall);
        if self
            .peering
            .enforcement
            .relation_dht_effective
            .get(&relation)
            .is_none_or(|effective| effective.effective == DhtMode::Off)
        {
            return Ok(());
        }
        let Some(binding) = self.peering.enforcement.relation_dht_bindings.get(&relation).cloned() else {
            return Ok(());
        };
        if binding.mode == DhtMode::Off {
            return Ok(());
        }
        let Some(cached) = self.peering.enforcement.relation_dht_keys.get(&relation) else {
            return Ok(());
        };
        if cached.key_file != binding.key_file || cached.key_generation != binding.key_generation {
            return Ok(());
        }
        let key = cached.key;
        let key_generation = binding.key_generation;
        let Some(remote_network) = self.management_state().and_then(|state| {
            state
                .peering_relation(&relation.bytes())
                .filter(|entry| entry.relation.active_at(wall))
                .map(|entry| entry.relation.remote_network)
        }) else {
            return Ok(());
        };
        let tag = super::relation_dht::relation_dht_tag(&key, relation, remote_network, key_generation);
        let candidates =
            self.peering
                .enforcement
                .endpoints
                .select_unconfirmed(relation, wall, generations, ENTRY_CONFIRM_BATCH);
        for (socket, address) in candidates {
            if self
                .peering
                .enforcement
                .entry_confirmations
                .contains_key(&(relation, socket, address))
            {
                continue;
            }
            if self.peering.enforcement.entry_confirmations.len() >= ENTRY_CONFIRM_PENDING_LIMIT {
                break;
            }
            let nonce = bee_core::random::<16>()?;
            let request = super::relation_dht::EntryConfirmRequest::new(tag, nonce);
            let encoded = request.encode();
            let Ok(sent) = self.send_udp_checked(socket, None, address, &encoded) else {
                continue;
            };
            if sent != encoded.len() {
                continue;
            }
            self.peering
                .enforcement
                .endpoints
                .note_confirm_sent(relation, socket, address, wall);
            self.peering.enforcement.entry_confirmations.insert(
                (relation, socket, address),
                super::relation_dht::EntryConfirmation {
                    tag,
                    nonce,
                    key_generation,
                    expires_at: wall.saturating_add(ENTRY_CONFIRM_TTL_SECS),
                },
            );
        }
        Ok(())
    }

    #[cfg(all(target_os = "linux", feature = "connectivity-dht"))]
    pub(crate) fn peering_entry_confirm_datagram(
        &mut self,
        socket_index: usize,
        address: SocketAddr,
        bytes: &[u8],
        wall: u64,
        now: u64,
    ) -> Result<()> {
        let _ = now;
        if bytes.starts_with(b"PEV1") {
            let request = super::relation_dht::EntryConfirmRequest::decode(bytes)?;
            if request.tag == [0u8; 8] {
                return Ok(());
            }
            let reply = {
                let Some(state) = self.management_state() else {
                    return Ok(());
                };
                let local_network = state.network();
                let local_root = state.root();
                let mut key = None;
                for (&relation, binding) in &self.peering.enforcement.relation_dht_bindings {
                    if binding.mode != DhtMode::Announce {
                        continue;
                    }
                    let Some(entry) = state
                        .peering_relation(&relation.bytes())
                        .filter(|entry| entry.relation.active_at(wall))
                    else {
                        continue;
                    };
                    if entry.relation.id(local_network, local_root).ok() != Some(relation) {
                        continue;
                    }
                    let Some(policy) = state
                        .peering_discovery(&relation.bytes())
                        .filter(|entry| entry.policy.enabled && entry.policy.valid_until > wall)
                        .map(|entry| &entry.policy)
                    else {
                        continue;
                    };
                    if policy.dht != DhtMode::Announce {
                        continue;
                    }
                    if !self.peering_can_issue_purpose(relation, DELEGATION_PURPOSE_DISCOVERY, wall) {
                        continue;
                    }
                    let Some(cached) = self.peering.enforcement.relation_dht_keys.get(&relation) else {
                        continue;
                    };
                    if cached.key_file != binding.key_file || cached.key_generation != binding.key_generation {
                        continue;
                    }
                    if super::relation_dht::relation_dht_tag(
                        &cached.key,
                        relation,
                        local_network,
                        binding.key_generation,
                    ) == request.tag
                    {
                        key = Some(cached.key);
                        break;
                    }
                }
                key.map(|key| request.reply(&key).encode())
            };
            let Some(encoded) = reply else {
                return Ok(());
            };
            if self.send_udp_checked(socket_index, None, address, &encoded)? != encoded.len() {
                return Err(Error::Invalid("ENTRY_CONFIRM_REPLY_SHORT_WRITE"));
            }
            return Ok(());
        }
        if bytes.starts_with(b"PER1") {
            let reply = super::relation_dht::EntryConfirmReply::decode(bytes)?;
            let matched = {
                let mut matched = None;
                for ((relation, socket, pending_address), pending) in &self.peering.enforcement.entry_confirmations {
                    if *socket != socket_index
                        || *pending_address != address
                        || pending.expires_at <= wall
                        || pending.tag != reply.tag
                    {
                        continue;
                    }
                    let Some(cached) = self.peering.enforcement.relation_dht_keys.get(relation) else {
                        continue;
                    };
                    if cached.key_generation != pending.key_generation {
                        continue;
                    }
                    let request = super::relation_dht::EntryConfirmRequest::new(pending.tag, pending.nonce);
                    if reply.verify_for(&cached.key, &request) {
                        matched = Some(*relation);
                        break;
                    }
                }
                matched
            };
            let Some(relation) = matched else {
                return Ok(());
            };
            self.peering
                .enforcement
                .entry_confirmations
                .remove(&(relation, socket_index, address));
            let generation = self
                .transports
                .sockets
                .get(socket_index)
                .map(|socket| socket.generation());
            if let Some(generation) = generation
                && self
                    .peering
                    .enforcement
                    .endpoints
                    .confirm(relation, socket_index, address, generation, wall)
            {
                self.peering.enforcement.directory_refreshed.remove(&relation);
            }
            return Ok(());
        }
        Ok(())
    }

    #[cfg(all(target_os = "linux", feature = "connectivity-dht"))]
    fn peering_dht_protected_addresses(&self) -> std::collections::BTreeSet<IpAddr> {
        let mut addresses = std::collections::BTreeSet::new();
        #[cfg(target_os = "linux")]
        if let Ok(endpoints) = self.host_endpoints() {
            addresses.extend(endpoints);
        }
        for socket in &self.transports.sockets {
            if let Ok(local) = socket.local_addr() {
                addresses.insert(local.ip());
            }
        }
        for neighbor in self.transports.neighbors.values() {
            addresses.extend(neighbor.configured.iter().map(|address| address.ip()));
            addresses.extend(neighbor.endpoints.iter().map(|address| address.ip()));
            addresses.extend(neighbor.validated.keys().map(|(_, address)| address.ip()));
        }
        for ((_, address), edge) in &self.transports.tcp {
            addresses.insert(address.ip());
            if let Ok(local) = edge.carrier.local_addr() {
                addresses.insert(local.ip());
            }
            if let Ok(peer) = edge.carrier.peer_addr() {
                addresses.insert(peer.ip());
            }
        }
        addresses.extend(self.candidates.values().map(|(address, _)| address.ip()));
        addresses.extend(self.transports.rebind_tuples.keys().map(|(_, address)| address.ip()));
        addresses.extend(self.transports.rebind_selected.values().map(|address| address.ip()));
        if let Some(state) = self.management_state() {
            addresses.extend(state.claims().into_iter().map(|claim| claim.address));
        }
        if let Some(view) = self.address_view() {
            addresses.extend(view.entries.into_iter().map(|entry| entry.address));
        }
        addresses
    }

    /// 返回本机该 IPv4 socket 当前可用的外部 Mesh 入口及本地单调期限。
    #[cfg(all(target_os = "linux", feature = "connectivity-dht"))]
    pub(crate) fn peering_relation_external(&mut self, socket: usize, now: u64) -> Option<(SocketAddrV4, u64)> {
        if self.native_io.native.is_some() {
            return None;
        }
        let SocketAddr::V4(local) = self.transports.udp_local(socket).ok()? else {
            return None;
        };
        let generation = self.transports.sockets.get(socket)?.generation();
        #[cfg(all(target_os = "linux", feature = "connectivity-mapping"))]
        if let Some(observation) = self.port_mapping_observation()
            && observation.socket == socket
            && observation.local == local
            && observation.validation_deadline_ms > now
            && bee_core::native::public_dht_target(observation.external)
        {
            return Some((observation.external, observation.validation_deadline_ms));
        }
        let observations = self
            .stun_observations(now)
            .into_iter()
            .filter(|fact| {
                fact.socket as usize == socket
                    && fact.generation == generation
                    && fact.local_addr == SocketAddr::V4(local)
                    && fact.expires_at > now
            })
            .collect::<Vec<_>>();
        let SocketAddr::V4(external) = crate::stun::consistent_mapping(&observations)? else {
            return None;
        };
        if external.port() != local.port() || !bee_core::native::public_dht_target(external) {
            return None;
        }
        let deadline = observations.iter().map(|fact| fact.expires_at).min()?;
        Some((external, deadline))
    }

    fn peering_access_plan(
        &mut self,
        relation: PeeringRelationId,
        request: AccessRequest,
        wall: u64,
    ) -> Result<PeeringAccessPlan> {
        if request.relation != relation
            || request.direction != AccessDirection::LocalToRemote
            || request.initiator != self.id()
        {
            return Err(Error::Rpc(RpcFailure::PeeringGrantOutOfScope));
        }
        request.validate()?;
        let directory = self.peering_directory_cached(relation, wall);
        let target_group = directory
            .as_ref()
            .and_then(|record| record.members.iter().find(|member| member.node == request.target))
            .map(|member| member.group)
            .ok_or(Error::Rpc(RpcFailure::PolicyUnavailable))?;
        let target_info = PeeringMemberInfo {
            node: request.target,
            group: target_group,
            active: true,
        };
        let state = self
            .management_state()
            .ok_or(Error::Rpc(RpcFailure::PolicyUnavailable))?;
        let relation_entry = state
            .peering_relation(&relation.bytes())
            .filter(|entry| entry.relation.active_at(wall))
            .map(|entry| &entry.relation)
            .ok_or(Error::Rpc(RpcFailure::PolicyUnavailable))?;
        if relation_entry.id(state.network(), state.root()).ok() != Some(relation) {
            return Err(Error::Rpc(RpcFailure::PolicyUnavailable));
        }
        let member = state
            .member(&self.id(), wall)
            .filter(|member| member.data)
            .ok_or(Error::Rpc(RpcFailure::PeeringMemberInactive))?;
        let initiator_info = PeeringMemberInfo {
            node: self.id(),
            group: member.group.map(|group| group.get()),
            active: true,
        };
        let rules = state
            .peering_access_rules(&relation.bytes())
            .map(|entry| &entry.rule)
            .collect::<Vec<_>>();
        let AccessDecision::Allowed {
            version,
            expires: rule_expires,
            ..
        } = evaluate_access(rules.iter().copied(), &request, &initiator_info, &target_info, wall)
        else {
            return Err(Error::Rpc(RpcFailure::PeeringDenied));
        };
        if !self.peering.enforcement.floors.permits(
            relation,
            state.network(),
            bee_core::peering::authorization::RevocationPurpose::Access,
            relation_entry.generation,
            version,
        ) {
            return Err(Error::Rpc(RpcFailure::PeeringRevoked));
        }
        let expiry = bounded_expiry(wall, rule_expires, relation_entry.expires).min(member.expires);
        let effective = effective_access_ports(rules.iter().copied(), &request, &initiator_info, &target_info, wall);
        let ports = select_effective_ports(&effective, request.source_port, request.destination_port)
            .ok_or(Error::Rpc(RpcFailure::PeeringDenied))?;
        Ok(PeeringAccessPlan {
            local_network: state.network(),
            generation: relation_entry.generation,
            member_group: member.group.map(|group| group.get()),
            ports,
            version,
            expiry,
        })
    }

    pub(crate) fn peering_signed_access_query_bytes(
        &mut self,
        relation: PeeringRelationId,
        request: AccessRequest,
        wall: u64,
    ) -> Result<Vec<u8>> {
        let plan = self.peering_access_plan(relation, request, wall)?;
        let credential = PeeringAccessCredential::new(
            relation,
            plan.local_network,
            &request,
            plan.generation,
            plan.version,
            wall,
            plan.expiry,
        )?
        .with_ports(plan.ports.source, plan.ports.destination)?
        .with_subject_group(plan.member_group)?;
        let credential = self.sign_peering_access_credential(credential, relation, wall)?;
        let credential_bytes = credential.encode()?;
        let query = PeeringAccessQuery::new(relation, request, credential_bytes)?;
        let encoded = query.encode()?;
        if encoded.len() > UDP_ACCESS_MAX {
            return Err(Error::Rpc(RpcFailure::RequestTooLarge));
        }
        Ok(encoded)
    }

    /// 按本侧访问策略签发本侧凭据，并向已发现的远端入口请求对端凭据。
    #[allow(clippy::too_many_arguments)]
    pub fn peering_request_access_credential(
        &mut self,
        relation: PeeringRelationId,
        request: AccessRequest,
        socket: usize,
        endpoint: SocketAddr,
        wall: u64,
    ) -> Result<PeeringAccessQuery> {
        let encoded = self.peering_signed_access_query_bytes(relation, request, wall)?;
        let query = PeeringAccessQuery::decode(&encoded)?;
        if self.send_udp_checked(socket, None, endpoint, &encoded)? != encoded.len() {
            return Err(Error::Invalid("ACCESS_QUERY_SHORT_WRITE"));
        }
        Ok(query)
    }

    pub(crate) fn peering_access_credential_current(&self, request: &AccessRequest, wall: u64, margin: u64) -> bool {
        let Some(state) = self.management_state() else {
            return false;
        };
        let Some(entry) = state
            .peering_relation(&request.relation.bytes())
            .filter(|entry| entry.relation.active_at(wall))
        else {
            return false;
        };
        let remote_network = entry.relation.remote_network;
        let generation = entry.relation.generation;
        self.peering
            .enforcement
            .credentials_for(request.relation, remote_network, generation)
            .any(|credential| {
                credential.expires > wall.saturating_add(margin)
                    && credential.matches_request(request, wall)
                    && self.peering.enforcement.floors.permits(
                        request.relation,
                        remote_network,
                        bee_core::peering::authorization::RevocationPurpose::Access,
                        credential.generation,
                        credential.policy_version,
                    )
            })
    }

    pub(crate) fn peering_ensure_member_credential(
        &mut self,
        relation: PeeringRelationId,
        wall: u64,
        now: u64,
    ) -> Result<()> {
        let stale = self
            .peering
            .enforcement
            .relation_wire
            .local_credential_for_refresh(relation)
            .is_some_and(|credential| !self.peering_member_credential_current(relation, credential, wall));
        if self
            .peering
            .enforcement
            .relation_wire
            .needs_member_credential(relation, wall)
            || stale
        {
            if self.peering_can_issue_purpose(relation, DELEGATION_PURPOSE_MEMBER, wall) {
                let (data, relay) = self
                    .management_state()
                    .and_then(|state| state.member(&self.id(), wall))
                    .map(|member| (member.data, member.relay))
                    .unwrap_or((true, false));
                self.peering_prepare_member_credential(relation, None, data, relay, wall)?;
            } else {
                self.peering_request_member_credential(relation, wall, now)?;
            }
        }
        Ok(())
    }

    fn peering_ensure_access_credential(
        &mut self,
        request: AccessRequest,
        socket: usize,
        endpoint: SocketAddr,
        wall: u64,
        now: u64,
        margin: u64,
    ) -> Result<()> {
        if self.peering_access_credential_current(&request, wall, margin) {
            return Ok(());
        }
        if self
            .peering
            .enforcement
            .access_requested
            .get(&request)
            .is_some_and(|at| wall.saturating_sub(*at) < ACCESS_REQUEST_THROTTLE_SECS)
        {
            return Ok(());
        }
        self.peering.enforcement.access_requested.insert(request, wall);
        if self.peering_can_issue_purpose(request.relation, DELEGATION_PURPOSE_ACCESS, wall) {
            self.peering_request_access_credential(request.relation, request, socket, endpoint, wall)?;
        } else {
            self.peering_request_access_credential_from_service(
                request.relation,
                request,
                socket,
                endpoint,
                None,
                wall,
                now,
            )?;
        }
        Ok(())
    }

    /// 由实际业务触发关系内授权与建链；返回时材料可能仍在异步签发或握手途中。
    pub(crate) fn peering_relation_demand(&mut self, request: AccessRequest, wall: u64, now: u64) -> Result<()> {
        let relation = request.relation;
        let reply = self
            .peering
            .enforcement
            .flows
            .has_active_reply(PeeringFlowKey::from_request(&request), wall);
        if !reply {
            self.peering_access_plan(relation, request, wall)?;
        }
        let Some((socket, endpoint)) = self.peering_relation_peer_endpoint(relation, request.target, wall) else {
            return Err(Error::Rpc(RpcFailure::PeeringNotReady));
        };
        self.peering_ensure_member_credential(relation, wall, now)?;
        if !reply {
            self.peering_ensure_access_credential(request, socket, endpoint, wall, now, 5)?;
        }
        if self
            .peering
            .enforcement
            .relation_wire
            .local_credential(relation, wall)
            .is_some()
            && !self.peering_relation_session_ready(relation, request.target, wall)
            && let Err(error) = self.peering_relation_connect(relation, request.target, socket, endpoint, wall)
            && !matches!(error, Error::Rpc(RpcFailure::Conflict))
        {
            return Err(error);
        }
        Ok(())
    }

    /// 会话存在但当前业务缺少有效访问凭据时返回 false，由调用方排队并触发按需申请。
    pub(crate) fn peering_relation_prepare_flow(
        &mut self,
        request: AccessRequest,
        wall: u64,
        now: u64,
    ) -> Result<bool> {
        if self.peering_access_credential_current(&request, wall, 5)
            || self
                .peering
                .enforcement
                .flows
                .has_active_reply(PeeringFlowKey::from_request(&request), wall)
        {
            return Ok(true);
        }
        self.peering_relation_demand(request, wall, now)?;
        Ok(false)
    }

    fn peering_renew_active_flows(&mut self, relation: PeeringRelationId, wall: u64, now: u64) -> Result<()> {
        let flows = self.peering.enforcement.flows.keys().copied().collect::<Vec<_>>();
        if flows.iter().all(|flow| flow.relation != relation) {
            return Ok(());
        }
        let (local_network, remote_network, generation, expires_cap) = {
            let Some(state) = self.management_state() else {
                return Ok(());
            };
            let Some(entry) = state
                .peering_relation(&relation.bytes())
                .filter(|entry| entry.relation.active_at(wall))
            else {
                return Ok(());
            };
            let Some(member) = state.member(&self.id(), wall).filter(|member| member.data) else {
                return Ok(());
            };
            let mut expires_cap = entry.relation.expires.min(member.expires);
            if let Some(resources) = state.peering_resources(&relation.bytes()) {
                let policy = &resources.policy;
                if !policy.enabled || policy.valid_until <= wall {
                    self.peering.enforcement.flows.remove_relation(relation);
                    return Ok(());
                }
                expires_cap = expires_cap.min(policy.valid_until);
            }
            (
                state.network(),
                entry.relation.remote_network,
                entry.relation.generation,
                expires_cap,
            )
        };
        for flow in flows {
            if flow.relation != relation {
                continue;
            }
            let Some(active) = self.peering.enforcement.flows.active_flow(flow, wall) else {
                continue;
            };
            if active.closing || active.expires > wall.saturating_add(ACCESS_CREDENTIAL_RENEW_BEFORE_SECS) {
                continue;
            }
            let local_is_initiator = flow.initiator == self.id();
            let peer = if local_is_initiator {
                flow.target
            } else {
                flow.initiator
            };
            let request = AccessRequest {
                relation,
                direction: AccessDirection::LocalToRemote,
                initiator: flow.initiator,
                target: flow.target,
                initiator_address: flow.source,
                target_address: flow.destination,
                protocol: flow.protocol,
                source_port: flow.source_port,
                destination_port: flow.destination_port,
            };
            if local_is_initiator
                && !self.peering_access_credential_current(&request, wall, ACCESS_CREDENTIAL_RENEW_BEFORE_SECS)
            {
                if let Some((socket, endpoint)) = self.peering_relation_peer_endpoint(relation, peer, wall) {
                    let _ = self.peering_ensure_access_credential(
                        request,
                        socket,
                        endpoint,
                        wall,
                        now,
                        ACCESS_CREDENTIAL_RENEW_BEFORE_SECS,
                    );
                }
                continue;
            }
            let Ok((rule, version, expires)) = self.peering_authorize_flow(
                relation,
                peer,
                self.id(),
                request,
                local_is_initiator,
                generation,
                local_network,
                remote_network,
                expires_cap,
                wall,
            ) else {
                continue;
            };
            if expires <= wall {
                continue;
            }
            let _ = self.peering.enforcement.flows.renew(
                flow,
                rule,
                generation,
                version,
                expires,
                active.association_expires,
                false,
                wall,
            );
        }
        Ok(())
    }

    /// 用已签发的本侧 PAC1 构造并发送查询；服务返回凭据后由成员自行发出。
    pub(crate) fn peering_send_access_query(
        &mut self,
        relation: PeeringRelationId,
        request: AccessRequest,
        credential_bytes: Vec<u8>,
        socket: usize,
        endpoint: SocketAddr,
    ) -> Result<PeeringAccessQuery> {
        let query = PeeringAccessQuery::new(relation, request, credential_bytes)?;
        let encoded = query.encode()?;
        if encoded.len() > UDP_ACCESS_MAX {
            return Err(Error::Rpc(RpcFailure::RequestTooLarge));
        }
        if self.send_udp_checked(socket, None, endpoint, &encoded)? != encoded.len() {
            return Err(Error::Invalid("ACCESS_QUERY_SHORT_WRITE"));
        }
        Ok(query)
    }

    pub(crate) fn access_wire_datagram(
        &mut self,
        socket_index: usize,
        address: SocketAddr,
        bytes: &[u8],
        wall: u64,
    ) -> Result<()> {
        if bytes.starts_with(QUERY_PREFIX) {
            self.access_query_datagram(socket_index, address, bytes, wall)
        } else if bytes.starts_with(CREDENTIAL_PREFIX) {
            self.access_credential_datagram(bytes, wall)
        } else {
            Err(Error::Decode(bee_core::DecodeError::InvalidValue {
                field: "access frame",
                reason: "unknown frame magic",
            }))
        }
    }

    pub(crate) fn peering_access_query_response(&mut self, bytes: &[u8], wall: u64) -> Result<Vec<u8>> {
        let query = PeeringAccessQuery::decode(bytes)?;
        let relation = query.relation;
        let (remote_network, remote_root) = self.privacy_relation_remote(relation, wall)?;
        let supplied_credential = query.verify_for_responder(remote_root, remote_network, relation, wall)?;
        let subject_group = supplied_credential.subject_group;
        let (response, supplied) = {
            let state = self
                .management_state()
                .ok_or(Error::Rpc(RpcFailure::PolicyUnavailable))?;
            let relation_entry = state
                .peering_relation(&relation.bytes())
                .filter(|entry| entry.relation.active_at(wall))
                .map(|entry| &entry.relation)
                .ok_or(Error::Rpc(RpcFailure::PolicyUnavailable))?;
            if relation_entry.id(state.network(), state.root()).ok() != Some(relation) {
                return Err(Error::Rpc(RpcFailure::PolicyUnavailable));
            }
            let target = state
                .member(&query.request.target, wall)
                .filter(|member| member.data)
                .ok_or(Error::Rpc(RpcFailure::PeeringMemberInactive))?;
            let target_info = PeeringMemberInfo {
                node: query.request.target,
                group: target.group.map(|group| group.get()),
                active: true,
            };
            let initiator_info = PeeringMemberInfo {
                node: query.request.initiator,
                group: subject_group,
                active: true,
            };
            let mut local_request = query.request;
            local_request.direction = AccessDirection::RemoteToLocal;
            let rules = state
                .peering_access_rules(&relation.bytes())
                .map(|entry| &entry.rule)
                .collect::<Vec<_>>();
            let AccessDecision::Allowed {
                version,
                expires: rule_expires,
                ..
            } = evaluate_access(
                rules.iter().copied(),
                &local_request,
                &initiator_info,
                &target_info,
                wall,
            )
            else {
                return Err(Error::Rpc(RpcFailure::PeeringDenied));
            };
            let expiry = bounded_expiry(wall, rule_expires, relation_entry.expires).min(target.expires);
            let effective = effective_access_ports(
                rules.iter().copied(),
                &local_request,
                &initiator_info,
                &target_info,
                wall,
            );
            let local_ports =
                select_effective_ports(&effective, query.request.source_port, query.request.destination_port)
                    .ok_or(Error::Rpc(RpcFailure::PeeringDenied))?;
            let supplied_ports = PortRect {
                source: supplied_credential.source_ports,
                destination: supplied_credential.destination_ports,
            };
            // 对端凭据与本侧有效范围的交集；任何一侧的具体拒绝都不会被另一侧概括允许覆盖。
            let ports =
                intersect_port_rects(local_ports, supplied_ports).ok_or(Error::Rpc(RpcFailure::PeeringDenied))?;
            let credential = PeeringAccessCredential::new(
                relation,
                state.network(),
                &query.request,
                relation_entry.generation,
                version,
                wall,
                expiry,
            )?
            .with_ports(ports.source, ports.destination)?
            .with_subject_group(subject_group)?;
            let credential = self.sign_peering_access_credential(credential, relation, wall)?;
            (credential, query.credential.clone())
        };
        // 只有本侧规则也允许该具体请求时才安装对侧凭据，避免保留无法交付的材料。
        self.install_peering_access_credential(&supplied, remote_network, relation, remote_root, wall)?;
        let encoded = response.encode()?;
        if encoded.len() > UDP_ACCESS_MAX {
            return Err(Error::Rpc(RpcFailure::RequestTooLarge));
        }
        Ok(encoded)
    }

    fn access_query_datagram(
        &mut self,
        socket_index: usize,
        address: SocketAddr,
        bytes: &[u8],
        wall: u64,
    ) -> Result<()> {
        let encoded = self.peering_access_query_response(bytes, wall)?;
        if self.send_udp_checked(socket_index, None, address, &encoded)? != encoded.len() {
            return Err(Error::Invalid("ACCESS_CREDENTIAL_SHORT_WRITE"));
        }
        Ok(())
    }

    pub(crate) fn access_credential_datagram(&mut self, bytes: &[u8], wall: u64) -> Result<()> {
        let credential = PeeringAccessCredential::decode(bytes)?;
        let relation = credential.relation;
        let (remote_network, remote_root) = self.privacy_relation_remote(relation, wall)?;
        self.install_peering_access_credential(bytes, remote_network, relation, remote_root, wall)
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use crate::{service::bridge::Bridge, test_support::TempDir};
    use bee_core::{
        NodeId,
        identity::Identity,
        management::{
            self as gov, Action, DISCOVERY_FIELD_CANDIDATES, DISCOVERY_FIELD_MEMBERS, Op, OperationClaims, PERMANENT,
            PeeringAccessRule, PeeringMemberSelector, PortRange,
        },
        membership::{Ticket, TicketClaims},
        peering::authorization::{
            AccessDirection, DELEGATION_PURPOSE_ACCESS, DELEGATION_PURPOSE_DISCOVERY, DELEGATION_PURPOSE_MEMBER,
            PeeringIssuerDelegation,
        },
    };
    use std::{
        net::SocketAddr,
        time::{Duration, Instant},
    };

    const WALL: u64 = crate::peering::test_support::WALL;

    fn ticket(issuer: &Identity, network: [u8; 6], subject: &Identity) -> Ticket {
        Ticket::sign(
            TicketClaims {
                network,
                subject: subject.public(),
                revision: 1,
                not_before: WALL,
                expires: u64::MAX,
                relay: true,
                data: true,
                revoked: false,
            },
            issuer,
        )
        .unwrap()
    }

    fn apply_actions(node: &mut Node, root: &Identity, actions: Vec<Action>) {
        let state = std::sync::Arc::make_mut(&mut node.access_gate.management_view.as_mut().unwrap().state);
        for action in actions {
            let op = Op::signed(
                root,
                OperationClaims {
                    network: state.network(),
                    epoch: state.epoch(),
                    author_seq: state.next_root_sequence().unwrap(),
                    issued: WALL,
                    expires: PERMANENT,
                    capability_proof: gov::OpId::NONE,
                    parents: Vec::new(),
                },
                action,
            )
            .unwrap();
            let commit = state.prepare(op, root, WALL).unwrap();
            state.accept(commit).unwrap();
        }
    }

    fn receive(node: &mut Node) -> (SocketAddr, Vec<u8>) {
        let mut buffer = vec![0u8; 4096];
        let deadline = Instant::now() + Duration::from_secs(2);
        loop {
            match node.recv_udp_checked(0, &mut buffer) {
                Ok((length, remote)) => return (remote, buffer[..length].to_vec()),
                Err(Error::Io(error)) if error.kind() == std::io::ErrorKind::WouldBlock => {
                    assert!(Instant::now() < deadline, "access UDP receive timed out");
                    std::thread::sleep(Duration::from_millis(1));
                }
                Err(error) => panic!("access UDP receive failed: {error:?}"),
            }
        }
    }

    #[track_caller]
    fn deliver(node: &mut Node, remote: SocketAddr, bytes: Vec<u8>) {
        let mut bytes = bytes;
        node.datagram_at(0, remote, &mut bytes, WALL, 0, true).unwrap();
    }

    #[track_caller]
    fn deliver_at(node: &mut Node, remote: SocketAddr, bytes: Vec<u8>, wall: u64) {
        let mut bytes = bytes;
        node.datagram_at(0, remote, &mut bytes, wall, 0, true).unwrap();
    }

    #[track_caller]
    fn deliver_at_now(node: &mut Node, remote: SocketAddr, bytes: Vec<u8>, wall: u64, now: u64) {
        let mut bytes = bytes;
        node.datagram_at(0, remote, &mut bytes, wall, now, true).unwrap();
    }

    fn tcp_packet_v6(
        source: [u8; 16],
        destination: [u8; 16],
        source_port: u16,
        destination_port: u16,
        flags: u8,
        seq: u32,
        ack: u32,
    ) -> Vec<u8> {
        let mut packet = vec![0u8; 60];
        packet[0] = 0x60;
        packet[4..6].copy_from_slice(&20u16.to_be_bytes());
        packet[6] = 6;
        packet[7] = 64;
        packet[8..24].copy_from_slice(&source);
        packet[24..40].copy_from_slice(&destination);
        packet[40..42].copy_from_slice(&source_port.to_be_bytes());
        packet[42..44].copy_from_slice(&destination_port.to_be_bytes());
        packet[44..48].copy_from_slice(&seq.to_be_bytes());
        packet[48..52].copy_from_slice(&ack.to_be_bytes());
        packet[52] = 0x50;
        packet[53] = flags;
        packet[54..56].copy_from_slice(&65535u16.to_be_bytes());
        packet
    }

    fn tcp_packet(
        source: [u8; 4],
        destination: [u8; 4],
        source_port: u16,
        destination_port: u16,
        flags: u8,
        seq: u32,
        ack: u32,
    ) -> Vec<u8> {
        let mut packet = vec![0u8; 40];
        packet[0] = 0x45;
        packet[2..4].copy_from_slice(&40u16.to_be_bytes());
        packet[8] = 64;
        packet[9] = 6;
        packet[12..16].copy_from_slice(&source);
        packet[16..20].copy_from_slice(&destination);
        packet[20..22].copy_from_slice(&source_port.to_be_bytes());
        packet[22..24].copy_from_slice(&destination_port.to_be_bytes());
        packet[24..28].copy_from_slice(&seq.to_be_bytes());
        packet[28..32].copy_from_slice(&ack.to_be_bytes());
        packet[32] = 0x50;
        packet[33] = flags;
        packet[34..36].copy_from_slice(&65535u16.to_be_bytes());
        packet
    }

    #[test]
    fn access_material_exchange_installs_both_sides_credentials() {
        let dir = TempDir::new("bee-access-wire");
        let root_a = Identity::generate().unwrap();
        let root_b = Identity::generate().unwrap();
        let a_identity = Identity::generate().unwrap();
        let b_identity = Identity::generate().unwrap();
        let a_ticket = ticket(&root_a, [1; 6], &a_identity);
        let b_ticket = ticket(&root_b, [2; 6], &b_identity);
        let mut a = crate::peering::test_support::bind_member(dir.path(), a_identity, &a_ticket, root_a.public(), "a");
        let mut b = crate::peering::test_support::bind_member(dir.path(), b_identity, &b_ticket, root_b.public(), "b");
        let relation = PeeringRelationId::derive([1; 6], &root_a.public(), [2; 6], &root_b.public()).unwrap();
        let a_id = a.id();
        let b_id = b.id();
        let member = |node: NodeId| {
            Action::AddMember(gov::AddMember {
                group: None,
                node,
                expires: PERMANENT,
                relay: true,
                data: true,
            })
        };
        let relation_action = |remote_network, remote_root| {
            Action::PutPeeringRelation(gov::PeeringRelation {
                remote_network,
                remote_root,
                generation: 1,
                not_before: WALL - 1,
                expires: WALL + 300,
                expected_op: gov::OpId::NONE,
                enabled: true,
            })
        };
        let address_setup = |network: u8, node: NodeId, host: u8, pool_byte: u8| {
            let pool: [u8; 16] = [pool_byte; 16];
            let realm: [u8; 16] = [1; 16];
            (
                Action::SetIpPool(gov::SetIpPool {
                    pool: pool.try_into().unwrap(),
                    realm: realm.try_into().unwrap(),
                    address: [10, network, 0, 0].into(),
                    prefix_len: 24,
                    kind: gov::PoolKind::Member,
                    lease_secs: 3600,
                }),
                Action::ReserveAddress(gov::ReserveAddress {
                    claim: gov::AddressClaimId::new([host; 32]).unwrap(),
                    realm: realm.try_into().unwrap(),
                    pool: pool.try_into().unwrap(),
                    node,
                    address: [10, network, 0, host].into(),
                    kind: gov::AddressClaimKind::Static,
                    generation: 1,
                    valid_until: PERMANENT,
                }),
            )
        };
        let access_action = |direction, subject: NodeId, target: NodeId, relation: PeeringRelationId| {
            Action::PutPeeringAccessRule(PeeringAccessRule {
                rule: [9; 16].try_into().unwrap(),
                relation,
                direction,
                effect: gov::Effect::Allow,
                subject: PeeringMemberSelector::Fixed(subject),
                target: PeeringMemberSelector::Fixed(target),
                source: None,
                destination: None,
                protocol: 6,
                source_ports: PortRange::ANY,
                destination_ports: PortRange::new(8443, 8443).unwrap(),
                version: 1,
                valid_until: WALL + 200,
                expected_op: gov::OpId::NONE,
            })
        };
        let (a_pool, a_reserve) = address_setup(1, a_id, 1, 1);
        let a_actions = vec![
            a_pool,
            member(a_id),
            a_reserve,
            relation_action([2; 6], root_b.public()),
            access_action(AccessDirection::LocalToRemote, a_id, b_id, relation),
        ];
        apply_actions(&mut a, &root_a, a_actions);
        let (b_pool, b_reserve) = address_setup(2, b_id, 1, 2);
        let b_actions = vec![
            b_pool,
            member(b_id),
            b_reserve,
            relation_action([1; 6], root_a.public()),
            Action::PutPeeringDiscovery(gov::PeeringDiscoveryPolicy {
                relation,
                version: 1,
                visibility: gov::DiscoveryVisibility::OnDemand,
                audience: PeeringMemberSelector::Fixed(a_id),
                targets: PeeringMemberSelector::Dynamic {
                    group: None,
                    include_future: true,
                },
                fields: DISCOVERY_FIELD_MEMBERS | DISCOVERY_FIELD_CANDIDATES,
                valid_until: WALL + 200,
                expected_op: gov::OpId::NONE,
                enabled: true,
                dht: gov::DhtMode::Off,
            }),
            access_action(AccessDirection::RemoteToLocal, a_id, b_id, relation),
        ];
        apply_actions(&mut b, &root_b, b_actions);
        let purposes = DELEGATION_PURPOSE_ACCESS | DELEGATION_PURPOSE_DISCOVERY | DELEGATION_PURPOSE_MEMBER;
        let delegation_a = PeeringIssuerDelegation::sign(
            &root_a,
            [1; 6],
            relation,
            a.identity.public(),
            purposes,
            WALL - 1,
            WALL + 200,
        )
        .unwrap();
        let delegation_b = PeeringIssuerDelegation::sign(
            &root_b,
            [2; 6],
            relation,
            b.identity.public(),
            purposes,
            WALL - 1,
            WALL + 200,
        )
        .unwrap();
        a.install_peering_issuer_delegation(&delegation_a.encode(), WALL)
            .unwrap();
        b.install_peering_issuer_delegation(&delegation_b.encode(), WALL)
            .unwrap();
        let b_address = b.transports.udp_local(0).unwrap();
        a.peering_set_bootstrap_endpoint(relation, 0, b_address, WALL).unwrap();
        a.peering_material_tick(WALL, 0).unwrap();
        let (remote, directory_query) = receive(&mut b);
        assert!(directory_query.starts_with(b"PDQ1"));
        deliver(&mut b, remote, directory_query);
        let (from_b, directory_record) = receive(&mut a);
        assert!(directory_record.starts_with(b"PDR1"));
        deliver(&mut a, from_b, directory_record);
        assert!(a.peering_directory_cached(relation, WALL + 1).is_some());

        let request = AccessRequest {
            relation,
            direction: AccessDirection::LocalToRemote,
            initiator: a_id,
            target: b_id,
            initiator_address: "10.1.0.1".parse().unwrap(),
            target_address: "10.2.0.1".parse().unwrap(),
            protocol: 6,
            source_port: 30000,
            destination_port: 8443,
        };
        b.peering_material_tick(WALL, 0).unwrap();
        a.peering_relation_demand(request, WALL, 0).unwrap();
        let (remote, encoded_query) = receive(&mut b);
        assert!(encoded_query.starts_with(b"PAQ1"));
        deliver(&mut b, remote, encoded_query);
        let (from_b, response) = receive(&mut a);
        assert!(response.starts_with(b"PAC1"));
        deliver(&mut a, from_b, response);

        let a_credentials: Vec<_> = a.peering.enforcement.credentials.values().collect();
        let b_credentials: Vec<_> = b.peering.enforcement.credentials.values().collect();
        assert_eq!(a_credentials.len(), 1);
        assert_eq!(b_credentials.len(), 1);
        assert_eq!(a_credentials[0].issuing_network, [2; 6]);
        assert_eq!(b_credentials[0].issuing_network, [1; 6]);
        assert!(a_credentials[0].matches_request(&request, WALL + 1));
        assert!(b_credentials[0].matches_request(&request, WALL + 1));
        assert_eq!(a_credentials[0].source_ports, PortRange::ANY);
        assert_eq!(b_credentials[0].source_ports, PortRange::ANY);
        assert_eq!(a_credentials[0].destination_ports, PortRange::new(8443, 8443).unwrap());

        let (remote, first) = receive(&mut b);
        assert!(first.starts_with(b"RLH1"));
        deliver(&mut b, remote, first);
        let (from_b, second) = receive(&mut a);
        assert!(second.starts_with(b"RLH1"));
        deliver(&mut a, from_b, second);
        let (remote, third) = receive(&mut b);
        assert!(third.starts_with(b"RLH1"));
        deliver(&mut b, remote, third);
        assert!(a.peering_relation_session_ready(relation, b_id, WALL));
        assert!(b.peering_relation_session_ready(relation, a_id, WALL));

        let (a_device, a_tun) = bee_platform::tun::Tun::test_pair().unwrap();
        let (b_device, b_tun) = bee_platform::tun::Tun::test_pair().unwrap();
        a_tun.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        b_tun.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let mut a_bridge = Bridge::host(
            a_device,
            bee_platform::routes::Routes::new(std::process::id(), 1, "test").unwrap(),
        );
        let mut b_bridge = Bridge::host(
            b_device,
            bee_platform::routes::Routes::new(std::process::id(), 2, "test").unwrap(),
        );
        let syn = tcp_packet([10, 1, 0, 1], [10, 2, 0, 1], 30000, 8443, 0x02, 10, 0);
        a_bridge.test_relation_send(&mut a, &syn, (WALL, 0)).unwrap();
        let (remote, frame) = receive(&mut b);
        assert!(frame.starts_with(b"RLT1"));
        assert!(!frame.windows(16).any(|window| window == &syn[..16]));
        deliver(&mut b, remote, frame);
        b_bridge.test_relation_receive(&mut b, (WALL, 0)).unwrap();
        let mut packet_buf = [0u8; 1500];
        let length = b_tun.recv(&mut packet_buf).unwrap();
        assert_eq!(&packet_buf[..length], syn.as_slice());
        let syn_ack = tcp_packet([10, 2, 0, 1], [10, 1, 0, 1], 8443, 30000, 0x12, 50, 11);
        b_bridge.test_relation_send(&mut b, &syn_ack, (WALL, 0)).unwrap();
        let (from_b, frame) = receive(&mut a);
        deliver(&mut a, from_b, frame);
        a_bridge.test_relation_receive(&mut a, (WALL, 0)).unwrap();
        let length = a_tun.recv(&mut packet_buf).unwrap();
        assert_eq!(&packet_buf[..length], syn_ack.as_slice());

        // 凭据在旧会话到期前轮换：NodeID 较小一侧发起重叠握手，完成后新会话继续承载业务。
        a.peering_prepare_member_credential(relation, None, true, true, WALL + 5)
            .unwrap();
        b.peering_prepare_member_credential(relation, None, true, true, WALL + 5)
            .unwrap();
        {
            let (first, second) = if a_id < b_id {
                (&mut a, &mut b)
            } else {
                (&mut b, &mut a)
            };
            first.peering_material_tick(WALL + 5, 0).unwrap();
            second.peering_material_tick(WALL + 5, 0).unwrap();
            let wall = WALL + 5;
            let (remote, message) = receive(second);
            assert!(message.starts_with(b"RLH1"));
            deliver_at(second, remote, message, wall);
            let (remote, message) = receive(first);
            assert!(message.starts_with(b"RLH1"));
            deliver_at(first, remote, message, wall);
            let (remote, message) = receive(second);
            assert!(message.starts_with(b"RLH1"));
            deliver_at(second, remote, message, wall);
            assert!(first.peering_relation_session_ready(relation, second.id(), WALL + 5));
            assert!(second.peering_relation_session_ready(relation, first.id(), WALL + 5));
        }
        let syn_renewed = tcp_packet([10, 1, 0, 1], [10, 2, 0, 1], 30001, 8443, 0x02, 10, 100);
        a_bridge
            .test_relation_send(&mut a, &syn_renewed, (WALL + 20, 0))
            .unwrap();
        let (remote, frame) = receive(&mut b);
        deliver_at(&mut b, remote, frame, WALL + 20);
        b_bridge.test_relation_receive(&mut b, (WALL + 20, 0)).unwrap();
        let length = b_tun.recv(&mut packet_buf).unwrap();
        assert_eq!(&packet_buf[..length], syn_renewed.as_slice());
    }

    #[test]
    fn access_credential_ports_exclude_local_deny_exceptions_on_both_sides() {
        let dir = TempDir::new("bee-access-exceptions");
        let root_a = Identity::generate().unwrap();
        let root_b = Identity::generate().unwrap();
        let a_identity = Identity::generate().unwrap();
        let b_identity = Identity::generate().unwrap();
        let a_ticket = ticket(&root_a, [1; 6], &a_identity);
        let b_ticket = ticket(&root_b, [2; 6], &b_identity);
        let mut a = crate::peering::test_support::bind_member(dir.path(), a_identity, &a_ticket, root_a.public(), "a");
        let mut b = crate::peering::test_support::bind_member(dir.path(), b_identity, &b_ticket, root_b.public(), "b");
        let relation = PeeringRelationId::derive([1; 6], &root_a.public(), [2; 6], &root_b.public()).unwrap();
        let a_id = a.id();
        let b_id = b.id();
        let member = |node: NodeId| {
            Action::AddMember(gov::AddMember {
                group: None,
                node,
                expires: PERMANENT,
                relay: true,
                data: true,
            })
        };
        let relation_action = |remote_network, remote_root| {
            Action::PutPeeringRelation(gov::PeeringRelation {
                remote_network,
                remote_root,
                generation: 1,
                not_before: WALL - 1,
                expires: WALL + 300,
                expected_op: gov::OpId::NONE,
                enabled: true,
            })
        };
        let rule = |id: [u8; 16], direction, effect, ports: PortRange| {
            Action::PutPeeringAccessRule(PeeringAccessRule {
                rule: id.try_into().unwrap(),
                relation,
                direction,
                effect,
                subject: PeeringMemberSelector::Fixed(a_id),
                target: PeeringMemberSelector::Fixed(b_id),
                source: None,
                destination: None,
                protocol: 6,
                source_ports: PortRange::ANY,
                destination_ports: ports,
                version: 1,
                valid_until: WALL + 200,
                expected_op: gov::OpId::NONE,
            })
        };
        apply_actions(
            &mut a,
            &root_a,
            vec![
                member(a_id),
                relation_action([2; 6], root_b.public()),
                rule(
                    [1; 16],
                    AccessDirection::LocalToRemote,
                    gov::Effect::Allow,
                    PortRange::ANY,
                ),
                rule(
                    [2; 16],
                    AccessDirection::LocalToRemote,
                    gov::Effect::Deny,
                    PortRange::new(22, 22).unwrap(),
                ),
            ],
        );
        apply_actions(
            &mut b,
            &root_b,
            vec![
                member(b_id),
                relation_action([1; 6], root_a.public()),
                rule(
                    [3; 16],
                    AccessDirection::RemoteToLocal,
                    gov::Effect::Allow,
                    PortRange::ANY,
                ),
                Action::PutPeeringDiscovery(gov::PeeringDiscoveryPolicy {
                    relation,
                    version: 1,
                    visibility: gov::DiscoveryVisibility::OnDemand,
                    audience: PeeringMemberSelector::Fixed(a_id),
                    targets: PeeringMemberSelector::Dynamic {
                        group: None,
                        include_future: true,
                    },
                    fields: DISCOVERY_FIELD_MEMBERS | DISCOVERY_FIELD_CANDIDATES,
                    valid_until: WALL + 200,
                    expected_op: gov::OpId::NONE,
                    enabled: true,
                    dht: gov::DhtMode::Off,
                }),
            ],
        );
        let purposes = DELEGATION_PURPOSE_ACCESS | DELEGATION_PURPOSE_DISCOVERY | DELEGATION_PURPOSE_MEMBER;
        let delegation_a = PeeringIssuerDelegation::sign(
            &root_a,
            [1; 6],
            relation,
            a.identity.public(),
            purposes,
            WALL - 1,
            WALL + 200,
        )
        .unwrap();
        let delegation_b = PeeringIssuerDelegation::sign(
            &root_b,
            [2; 6],
            relation,
            b.identity.public(),
            purposes,
            WALL - 1,
            WALL + 200,
        )
        .unwrap();
        a.install_peering_issuer_delegation(&delegation_a.encode(), WALL)
            .unwrap();
        b.install_peering_issuer_delegation(&delegation_b.encode(), WALL)
            .unwrap();
        let b_address = b.transports.udp_local(0).unwrap();
        a.peering_set_bootstrap_endpoint(relation, 0, b_address, WALL).unwrap();
        a.peering_material_tick(WALL, 0).unwrap();
        let (remote, directory_query) = receive(&mut b);
        assert!(directory_query.starts_with(b"PDQ1"));
        deliver(&mut b, remote, directory_query);
        let (from_b, directory_record) = receive(&mut a);
        assert!(directory_record.starts_with(b"PDR1"));
        deliver(&mut a, from_b, directory_record);
        let request = |port: u16| AccessRequest {
            relation,
            direction: AccessDirection::LocalToRemote,
            initiator: a_id,
            target: b_id,
            initiator_address: "10.1.0.1".parse().unwrap(),
            target_address: "10.2.0.1".parse().unwrap(),
            protocol: 6,
            source_port: 30000,
            destination_port: port,
        };
        // 本侧显式拒绝的端口不能签发凭据。
        assert!(
            a.peering_request_access_credential(relation, request(22), 0, b_address, WALL)
                .is_err()
        );
        a.peering_request_access_credential(relation, request(443), 0, b_address, WALL)
            .unwrap();
        let (remote, encoded_query) = receive(&mut b);
        assert!(encoded_query.starts_with(b"PAQ1"));
        deliver(&mut b, remote, encoded_query);
        let (from_b, response) = receive(&mut a);
        assert!(response.starts_with(b"PAC1"));
        deliver(&mut a, from_b, response);
        let b_issued = a
            .peering
            .enforcement
            .credentials
            .values()
            .next()
            .expect("responder credential");
        assert!(b_issued.matches_request(&request(443), WALL + 1));
        assert!(!b_issued.destination_ports.contains(22));
        assert_eq!(b_issued.destination_ports, PortRange::new(23, 65535).unwrap());
        let a_issued = b
            .peering
            .enforcement
            .credentials
            .values()
            .next()
            .expect("requester credential");
        assert!(a_issued.matches_request(&request(443), WALL + 1));
        assert!(!a_issued.destination_ports.contains(22));
        assert_eq!(a_issued.destination_ports, PortRange::new(23, 65535).unwrap());
    }

    #[test]
    fn relation_cold_start_queues_first_packet_until_on_demand_setup_completes() {
        let dir = TempDir::new("bee-access-demand");
        let root_a = Identity::generate().unwrap();
        let root_b = Identity::generate().unwrap();
        let a_identity = Identity::generate().unwrap();
        let b_identity = Identity::generate().unwrap();
        let a_ticket = ticket(&root_a, [1; 6], &a_identity);
        let b_ticket = ticket(&root_b, [2; 6], &b_identity);
        let mut a = crate::peering::test_support::bind_member(dir.path(), a_identity, &a_ticket, root_a.public(), "a");
        let mut b = crate::peering::test_support::bind_member(dir.path(), b_identity, &b_ticket, root_b.public(), "b");
        let relation = PeeringRelationId::derive([1; 6], &root_a.public(), [2; 6], &root_b.public()).unwrap();
        let a_id = a.id();
        let b_id = b.id();
        let member = |node: NodeId| {
            Action::AddMember(gov::AddMember {
                group: None,
                node,
                expires: PERMANENT,
                relay: true,
                data: true,
            })
        };
        let relation_action = |remote_network, remote_root| {
            Action::PutPeeringRelation(gov::PeeringRelation {
                remote_network,
                remote_root,
                generation: 1,
                not_before: WALL - 1,
                expires: WALL + 300,
                expected_op: gov::OpId::NONE,
                enabled: true,
            })
        };
        let address_actions = |network: u8, node: NodeId, pool_byte: u8| {
            let pool: [u8; 16] = [pool_byte; 16];
            vec![
                Action::SetIpPool(gov::SetIpPool {
                    pool: pool.try_into().unwrap(),
                    realm: [1; 16].try_into().unwrap(),
                    address: [10, network, 0, 0].into(),
                    prefix_len: 24,
                    kind: gov::PoolKind::Member,
                    lease_secs: 3600,
                }),
                Action::ReserveAddress(gov::ReserveAddress {
                    claim: gov::AddressClaimId::new([1; 32]).unwrap(),
                    realm: [1; 16].try_into().unwrap(),
                    pool: pool.try_into().unwrap(),
                    node,
                    address: [10, network, 0, 1].into(),
                    kind: gov::AddressClaimKind::Static,
                    generation: 1,
                    valid_until: PERMANENT,
                }),
            ]
        };
        let rule = |direction, subject, target| {
            Action::PutPeeringAccessRule(PeeringAccessRule {
                rule: [9; 16].try_into().unwrap(),
                relation,
                direction,
                effect: gov::Effect::Allow,
                subject: PeeringMemberSelector::Fixed(subject),
                target: PeeringMemberSelector::Fixed(target),
                source: None,
                destination: None,
                protocol: 6,
                source_ports: PortRange::ANY,
                destination_ports: PortRange::new(8443, 8443).unwrap(),
                version: 1,
                valid_until: WALL + 200,
                expected_op: gov::OpId::NONE,
            })
        };
        let mut a_actions = vec![member(a_id), relation_action([2; 6], root_b.public())];
        a_actions.extend(address_actions(1, a_id, 1));
        a_actions.push(rule(AccessDirection::LocalToRemote, a_id, b_id));
        apply_actions(&mut a, &root_a, a_actions);
        let mut b_actions = vec![
            member(b_id),
            relation_action([1; 6], root_a.public()),
            Action::PutPeeringDiscovery(gov::PeeringDiscoveryPolicy {
                relation,
                version: 1,
                visibility: gov::DiscoveryVisibility::OnDemand,
                audience: PeeringMemberSelector::Fixed(a_id),
                targets: PeeringMemberSelector::Dynamic {
                    group: None,
                    include_future: true,
                },
                fields: DISCOVERY_FIELD_MEMBERS | DISCOVERY_FIELD_CANDIDATES,
                valid_until: WALL + 200,
                expected_op: gov::OpId::NONE,
                enabled: true,
                dht: gov::DhtMode::Off,
            }),
            rule(AccessDirection::RemoteToLocal, a_id, b_id),
        ];
        b_actions.extend(address_actions(2, b_id, 2));
        apply_actions(&mut b, &root_b, b_actions);
        let purposes = DELEGATION_PURPOSE_ACCESS | DELEGATION_PURPOSE_DISCOVERY | DELEGATION_PURPOSE_MEMBER;
        for (node, root, network) in [(&mut a, &root_a, [1; 6]), (&mut b, &root_b, [2; 6])] {
            let delegation = PeeringIssuerDelegation::sign(
                root,
                network,
                relation,
                node.identity.public(),
                purposes,
                WALL - 1,
                WALL + 200,
            )
            .unwrap();
            node.install_peering_issuer_delegation(&delegation.encode(), WALL)
                .unwrap();
        }
        let b_address = b.transports.udp_local(0).unwrap();
        a.peering_set_bootstrap_endpoint(relation, 0, b_address, WALL).unwrap();
        let (a_device, a_tun) = bee_platform::tun::Tun::test_pair().unwrap();
        let (b_device, b_tun) = bee_platform::tun::Tun::test_pair().unwrap();
        b_tun.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let mut a_bridge = Bridge::host(
            a_device,
            bee_platform::routes::Routes::new(std::process::id(), 1, "test").unwrap(),
        );
        let mut b_bridge = Bridge::host(
            b_device,
            bee_platform::routes::Routes::new(std::process::id(), 2, "test").unwrap(),
        );
        let syn = tcp_packet([10, 1, 0, 1], [10, 2, 0, 1], 30000, 8443, 0x02, 10, 0);
        // 尚无目录和访问凭据时，首个业务包触发最小发现查询并进入有界等待队列。
        a_bridge.test_discovery_submit(&mut a, &syn, (WALL, 0)).unwrap();
        assert_eq!(a_bridge.stats.discovery_queue.pending, 1);
        let (remote, directory_query) = receive(&mut b);
        assert!(directory_query.starts_with(b"PDQ1"));
        deliver(&mut b, remote, directory_query);
        let (from_b, directory_record) = receive(&mut a);
        assert!(directory_record.starts_with(b"PDR1"));
        deliver(&mut a, from_b, directory_record);
        assert!(a.peering_directory_cached(relation, WALL + 1).is_some());
        b.peering_material_tick(WALL, 0).unwrap();
        // 目录就绪但尚无业务需求前，不提前签发访问凭据或建立关系会话。
        assert!(a.peering.enforcement.credentials.is_empty());
        assert!(!a.peering_relation_session_ready(relation, b_id, WALL));
        a_bridge.test_discovery_flush(&mut a, (WALL, 0));
        assert_eq!(a_bridge.stats.discovery_queue.pending, 0);
        assert_eq!(a_bridge.stats.relation_queue.pending, 1);

        let (remote, encoded_query) = receive(&mut b);
        assert!(encoded_query.starts_with(b"PAQ1"));
        deliver(&mut b, remote, encoded_query);
        let (from_b, response) = receive(&mut a);
        assert!(response.starts_with(b"PAC1"));
        deliver(&mut a, from_b, response);
        let (remote, first) = receive(&mut b);
        assert!(first.starts_with(b"RLH1"));
        deliver(&mut b, remote, first);
        let (from_b, second) = receive(&mut a);
        assert!(second.starts_with(b"RLH1"));
        deliver(&mut a, from_b, second);
        let (remote, third) = receive(&mut b);
        assert!(third.starts_with(b"RLH1"));
        deliver(&mut b, remote, third);
        assert!(a.peering_relation_session_ready(relation, b_id, WALL));
        assert!(b.peering_relation_session_ready(relation, a_id, WALL));

        a_bridge.test_relation_flush(&mut a, (WALL, 0));
        assert_eq!(a_bridge.stats.relation_queue.pending, 0);
        assert_eq!(a_bridge.stats.relation_queue.sent, 1);
        let (remote, frame) = receive(&mut b);
        assert!(frame.starts_with(b"RLT1"));
        deliver(&mut b, remote, frame);
        b_bridge.test_relation_receive(&mut b, (WALL, 0)).unwrap();
        let mut packet_buf = [0u8; 1500];
        let length = b_tun.recv(&mut packet_buf).unwrap();
        assert_eq!(&packet_buf[..length], syn.as_slice());

        // 访问凭据到期前按活跃流续签；连续续签让空闲 TCP 关联跨过旧凭据截止时间。
        a.peering_material_tick(WALL + 20, 0).unwrap();
        let (remote, encoded_query) = receive(&mut b);
        assert!(encoded_query.starts_with(b"PAQ1"));
        deliver_at(&mut b, remote, encoded_query, WALL + 20);
        let (from_b, response) = receive(&mut a);
        assert!(response.starts_with(b"PAC1"));
        deliver_at(&mut a, from_b, response, WALL + 20);
        a.peering_material_tick(WALL + 21, 0).unwrap();
        b.peering_material_tick(WALL + 21, 0).unwrap();
        let data = tcp_packet([10, 1, 0, 1], [10, 2, 0, 1], 30000, 8443, 0x18, 20, 11);
        a_bridge.test_relation_send(&mut a, &data, (WALL + 40, 0)).unwrap();
        let (remote, frame) = receive(&mut b);
        deliver_at(&mut b, remote, frame, WALL + 40);
        b_bridge.test_relation_receive(&mut b, (WALL + 40, 0)).unwrap();
        let length = b_tun.recv(&mut packet_buf).unwrap();
        assert_eq!(&packet_buf[..length], data.as_slice());

        // 加密探测给出真实 RTT、丢包和可承载 MTU，公共控制器据此过滤过大报文。
        a.peering_paths_tick(relation, WALL + 41, 1_000).unwrap();
        let (remote, probe) = receive(&mut b);
        assert!(probe.starts_with(b"RLT1"));
        deliver_at_now(&mut b, remote, probe, WALL + 41, 0);
        let (from_b, response) = receive(&mut a);
        assert!(response.starts_with(b"RLT1"));
        deliver_at_now(&mut a, from_b, response, WALL + 41, 1_500);
        let metrics = a
            .peering_path_metrics(relation, b_id, crate::peering::path::PathKind::Direct)
            .expect("direct path metrics");
        assert_eq!(metrics.probes_sent, 1);
        assert_eq!(metrics.probes_recv, 1);
        assert_eq!(metrics.rtt_us, Some(500_000));
        assert_eq!(metrics.loss_ppm, Some(0));
        let expected_mtu = crate::peering::path::clamp_probe_packet_size(a.transports.tun_mtu, u16::MAX);
        assert_eq!(metrics.mtu, Some(expected_mtu));

        // 第二次探测不返回，超时后计入丢包；路径仍可用但指标上升。
        a.peering_paths_tick(relation, WALL + 42, 2_000).unwrap();
        let (_, probe) = receive(&mut b);
        assert!(probe.starts_with(b"RLT1"));
        a.peering_paths_tick(relation, WALL + 45, 5_000).unwrap();
        let metrics = a
            .peering_path_metrics(relation, b_id, crate::peering::path::PathKind::Direct)
            .unwrap();
        assert_eq!(metrics.probes_lost, 1);
        assert_eq!(metrics.loss_ppm, Some(500_000));
        let flow = bee_path::manager::FlowKey {
            source: "10.1.0.1".parse().unwrap(),
            destination: "10.2.0.1".parse().unwrap(),
            source_port: 30002,
            destination_port: 8443,
            protocol: 6,
        };
        let selected = a
            .peering_path_select(flow.destination, flow, 1000, WALL + 45, 5_000)
            .unwrap()
            .expect("direct path selected");
        assert_eq!(selected.1.kind, crate::peering::path::PathKind::Direct);
        let oversized = usize::from(expected_mtu) + 100;
        let oversized_selected = a
            .peering_path_select(flow.destination, flow, oversized, WALL + 45, 5_000)
            .unwrap();
        assert!(
            oversized_selected.is_none(),
            "packets above measured path MTU must not use this path: {oversized_selected:?} mtu={expected_mtu}"
        );
        drop(a_tun);
    }

    fn build_forward_state(root: &Identity, network: [u8; 6], actions: Vec<Action>) -> gov::State {
        let mut state = gov::State::new(network, root.public(), 1).unwrap();
        for action in actions {
            let op = gov::Op::signed(
                root,
                gov::OperationClaims {
                    network,
                    epoch: 1,
                    author_seq: state.next_root_sequence().unwrap(),
                    issued: WALL,
                    expires: PERMANENT,
                    capability_proof: gov::OpId::NONE,
                    parents: Vec::new(),
                },
                action,
            )
            .unwrap();
            let commit = state.prepare(op, root, WALL).unwrap();
            state.accept(commit).unwrap();
        }
        state
    }

    fn bind_with_state(
        dir: &std::path::Path,
        identity: Identity,
        ticket: &Ticket,
        root: &Identity,
        network: [u8; 6],
        state: gov::State,
        name: &str,
    ) -> Node {
        let mut management = bee_local_config::management_store::Config {
            state_file: dir.join(format!("{name}.management")),
            governance_public: root.public(),
            realm: [1; 16].try_into().unwrap(),
            epoch: 1,
            initialize: true,
        };
        bee_local_config::management_store::initialize_rejoin(&management, network, identity.id(), state).unwrap();
        management.initialize = false;
        Node::bind_member(
            identity,
            crate::enrollment::Config {
                ticket: ticket.clone(),
                authorities: vec![root.public()],
                management,
                sequence_file: dir.join(name),
            },
            &["127.0.0.1:0".parse().unwrap()],
            crate::Limits::default(),
            WALL,
            0,
        )
        .unwrap()
    }

    #[test]
    fn forwarded_cross_network_access_uses_real_intermediate_and_preserves_identity() {
        let dir = TempDir::new("bee-access-forward");
        let root_a = Identity::generate().unwrap();
        let root_b = Identity::generate().unwrap();
        let a1_identity = Identity::generate().unwrap();
        let a2_identity = Identity::generate().unwrap();
        let b1_identity = Identity::generate().unwrap();
        let a1_ticket = ticket(&root_a, [1; 6], &a1_identity);
        let a2_ticket = ticket(&root_a, [1; 6], &a2_identity);
        let b1_ticket = ticket(&root_b, [2; 6], &b1_identity);
        let a1_id = a1_identity.id();
        let a2_id = a2_identity.id();
        let b1_id = b1_identity.id();
        let relation = PeeringRelationId::derive([1; 6], &root_a.public(), [2; 6], &root_b.public()).unwrap();
        let member = |node: NodeId, relay: bool| {
            Action::AddMember(gov::AddMember {
                group: None,
                node,
                expires: PERMANENT,
                relay,
                data: true,
            })
        };
        let reserve = |network: u8, node: NodeId, host: u8, id: u8| {
            (
                Action::SetIpPool(gov::SetIpPool {
                    pool: [id; 16].try_into().unwrap(),
                    realm: [1; 16].try_into().unwrap(),
                    address: [10, network, 0, 0].into(),
                    prefix_len: 24,
                    kind: gov::PoolKind::Member,
                    lease_secs: 3600,
                }),
                Action::ReserveAddress(gov::ReserveAddress {
                    claim: gov::AddressClaimId::new([host; 32]).unwrap(),
                    realm: [1; 16].try_into().unwrap(),
                    pool: [id; 16].try_into().unwrap(),
                    node,
                    address: [10, network, 0, host].into(),
                    kind: gov::AddressClaimKind::Static,
                    generation: 1,
                    valid_until: PERMANENT,
                }),
            )
        };
        let relation_action = |remote_network, remote_root| {
            Action::PutPeeringRelation(gov::PeeringRelation {
                remote_network,
                remote_root,
                generation: 1,
                not_before: WALL - 1,
                expires: WALL + 300,
                expected_op: gov::OpId::NONE,
                enabled: true,
            })
        };
        let discovery = || {
            Action::PutPeeringDiscovery(gov::PeeringDiscoveryPolicy {
                relation,
                version: 1,
                visibility: gov::DiscoveryVisibility::OnDemand,
                audience: PeeringMemberSelector::Dynamic {
                    group: None,
                    include_future: true,
                },
                targets: PeeringMemberSelector::Dynamic {
                    group: None,
                    include_future: true,
                },
                fields: DISCOVERY_FIELD_MEMBERS | DISCOVERY_FIELD_CANDIDATES,
                valid_until: WALL + 200,
                expected_op: gov::OpId::NONE,
                enabled: true,
                dht: gov::DhtMode::Off,
            })
        };
        let resources = || {
            Action::PutPeeringResources(gov::PeeringResourcesPolicy {
                relation,
                version: 1,
                access_forward: true,
                relay_forward: true,
                max_sessions: 8,
                max_circuits: 8,
                max_pending: 8,
                max_queued_bytes: 65536,
                max_bytes_per_sec: 65536,
                valid_until: WALL + 200,
                expected_op: gov::OpId::NONE,
                enabled: true,
            })
        };
        let access = |direction, subject, target| {
            Action::PutPeeringAccessRule(PeeringAccessRule {
                rule: [7; 16].try_into().unwrap(),
                relation,
                direction,
                effect: gov::Effect::Allow,
                subject: PeeringMemberSelector::Fixed(subject),
                target: PeeringMemberSelector::Fixed(target),
                source: None,
                destination: None,
                protocol: 6,
                source_ports: PortRange::ANY,
                destination_ports: PortRange::new(8443, 8443).unwrap(),
                version: 1,
                valid_until: WALL + 200,
                expected_op: gov::OpId::NONE,
            })
        };
        let reserve_v6 = |network: [u8; 8], node: NodeId, host: u8, pool_id: u8, claim_id: u8| {
            (
                Action::SetIpPool(gov::SetIpPool {
                    pool: [pool_id; 16].try_into().unwrap(),
                    realm: [1; 16].try_into().unwrap(),
                    address: [
                        network[0], network[1], network[2], network[3], network[4], network[5], network[6], network[7],
                        0, 0, 0, 0, 0, 0, 0, 0,
                    ]
                    .into(),
                    prefix_len: 64,
                    kind: gov::PoolKind::Member,
                    lease_secs: 3600,
                }),
                Action::ReserveAddress(gov::ReserveAddress {
                    claim: gov::AddressClaimId::new([claim_id; 32]).unwrap(),
                    realm: [1; 16].try_into().unwrap(),
                    pool: [pool_id; 16].try_into().unwrap(),
                    node,
                    address: [
                        network[0], network[1], network[2], network[3], network[4], network[5], network[6], network[7],
                        0, 0, 0, 0, 0, 0, 0, host,
                    ]
                    .into(),
                    kind: gov::AddressClaimKind::Static,
                    generation: 1,
                    valid_until: PERMANENT,
                }),
            )
        };
        let ipv6_a = [0xfd, 0x10, 0, 0, 0, 0, 0, 0];
        let ipv6_b = [0xfd, 0x20, 0, 0, 0, 0, 0, 0];
        let (a_v6_pool, a1_v6_addr) = reserve_v6(ipv6_a, a1_id, 1, 0x11, 0x11);
        let (_, a2_v6_addr) = reserve_v6(ipv6_a, a2_id, 2, 0x11, 0x12);
        let (a_pool, a1_addr) = reserve(1, a1_id, 1, 1);
        let (_, a2_addr) = reserve(1, a2_id, 2, 1);
        let a_actions = vec![
            a_pool,
            a_v6_pool.clone(),
            member(a1_id, false),
            member(a2_id, true),
            a1_addr,
            a2_addr,
            a1_v6_addr,
            a2_v6_addr,
            Action::PutAclRule(gov::PutAclRule {
                rule: [3; 16].try_into().unwrap(),
                subject: a1_id,
                resource: gov::node_resource(&a2_id),
                effect: gov::Effect::Allow,
                valid_until: PERMANENT,
            }),
            Action::PutAclRule(gov::PutAclRule {
                rule: [4; 16].try_into().unwrap(),
                subject: a2_id,
                resource: gov::node_resource(&a1_id),
                effect: gov::Effect::Allow,
                valid_until: PERMANENT,
            }),
            relation_action([2; 6], root_b.public()),
            access(AccessDirection::LocalToRemote, a1_id, b1_id),
            discovery(),
            resources(),
        ];
        let state_a = build_forward_state(&root_a, [1; 6], a_actions);
        let mut a1 = bind_with_state(
            dir.path(),
            a1_identity,
            &a1_ticket,
            &root_a,
            [1; 6],
            state_a.clone(),
            "a1",
        );
        let mut a2 = bind_with_state(dir.path(), a2_identity, &a2_ticket, &root_a, [1; 6], state_a, "a2");
        let (b_v6_pool, b1_v6_addr) = reserve_v6(ipv6_b, b1_id, 1, 0x22, 0x21);
        let (b_pool, b1_addr) = reserve(2, b1_id, 1, 2);
        let b_actions = vec![
            b_pool,
            b_v6_pool,
            member(b1_id, true),
            b1_addr,
            b1_v6_addr,
            relation_action([1; 6], root_a.public()),
            access(AccessDirection::RemoteToLocal, a1_id, b1_id),
            discovery(),
            resources(),
        ];
        let state_b = build_forward_state(&root_b, [2; 6], b_actions);
        let mut b1 = bind_with_state(dir.path(), b1_identity, &b1_ticket, &root_b, [2; 6], state_b, "b1");
        let purposes = DELEGATION_PURPOSE_ACCESS | DELEGATION_PURPOSE_DISCOVERY | DELEGATION_PURPOSE_MEMBER;
        for (node, root, network) in [
            (&mut a1, &root_a, [1; 6]),
            (&mut a2, &root_a, [1; 6]),
            (&mut b1, &root_b, [2; 6]),
        ] {
            let delegation = PeeringIssuerDelegation::sign(
                root,
                network,
                relation,
                node.identity.public(),
                purposes,
                WALL - 1,
                WALL + 200,
            )
            .unwrap();
            node.install_peering_issuer_delegation(&delegation.encode(), WALL)
                .unwrap();
        }
        let b1_udp = b1.transports.udp_local(0).unwrap();
        let a1_udp = a1.transports.udp_local(0).unwrap();
        a1.peering_set_bootstrap_endpoint(relation, 0, b1_udp, WALL).unwrap();
        a2.peering_set_bootstrap_endpoint(relation, 0, b1_udp, WALL).unwrap();
        b1.peering_set_bootstrap_endpoint(relation, 0, a1_udp, WALL).unwrap();
        let a1_addresses = a1.addresses().unwrap();
        let a2_addresses = a2.addresses().unwrap();
        a1.add_bootstrap(a2_ticket, a2_addresses, WALL, 0).unwrap();
        a2.add_bootstrap(a1_ticket, a1_addresses, WALL, 0).unwrap();
        a1.connect_mesh(a2_id).unwrap();
        a2.connect_mesh(a1_id).unwrap();
        let (a1_device, a1_tun) = bee_platform::tun::Tun::test_pair().unwrap();
        let (a2_device, _a2_tun) = bee_platform::tun::Tun::test_pair().unwrap();
        let (b1_device, b1_tun) = bee_platform::tun::Tun::test_pair().unwrap();
        a1_tun.set_read_timeout(Some(Duration::from_millis(10))).unwrap();
        b1_tun.set_read_timeout(Some(Duration::from_millis(10))).unwrap();
        let mut a1_bridge = Bridge::host(
            a1_device,
            bee_platform::routes::Routes::new(std::process::id(), 11, "test").unwrap(),
        );
        let mut a2_bridge = Bridge::host(
            a2_device,
            bee_platform::routes::Routes::new(std::process::id(), 12, "test").unwrap(),
        );
        let mut b1_bridge = Bridge::host(
            b1_device,
            bee_platform::routes::Routes::new(std::process::id(), 13, "test").unwrap(),
        );
        let pump = |a1: &mut Node,
                    a2: &mut Node,
                    b1: &mut Node,
                    a1_bridge: &mut Bridge,
                    a2_bridge: &mut Bridge,
                    b1_bridge: &mut Bridge,
                    start: u64,
                    end: u64| {
            for now in (start..=end).step_by(25) {
                let wall = WALL + now / 1000;
                for _ in 0..3 {
                    for node in [&mut *a1, &mut *a2, &mut *b1] {
                        if let Err(error) = node.poll(wall, now) {
                            panic!("poll failed at {now}: {error:?}");
                        }
                    }
                    a2_bridge.test_member_receive(a2, (wall, now));
                    a1_bridge.test_member_receive(a1, (wall, now));
                    b1_bridge.test_member_receive(b1, (wall, now));
                    b1_bridge.test_relation_receive(b1, (wall, now)).unwrap();
                    a1_bridge.test_relation_receive(a1, (wall, now)).unwrap();
                    a1_bridge.test_member_receive(a1, (wall, now));
                }
                std::thread::sleep(Duration::from_millis(1));
            }
        };
        pump(
            &mut a1,
            &mut a2,
            &mut b1,
            &mut a1_bridge,
            &mut a2_bridge,
            &mut b1_bridge,
            0,
            3_000,
        );
        pump(
            &mut a1,
            &mut a2,
            &mut b1,
            &mut a1_bridge,
            &mut a2_bridge,
            &mut b1_bridge,
            3_025,
            12_000,
        );
        assert!(a1.peering_directory_cached(relation, WALL).is_some());
        assert!(a2.peering_directory_cached(relation, WALL).is_some());
        assert!(b1.peering_directory_cached(relation, WALL).is_some());
        assert!(a1.mesh_path_ready(a2_id, 12_000));
        assert!(
            a1.enrollment
                .as_ref()
                .unwrap()
                .autonomy
                .topology
                .node_features(&a2_id, WALL, 12_000)
                .is_some_and(|features| features & crate::peering::FORWARD_FEATURE != 0)
        );
        let syn = tcp_packet([10, 1, 0, 1], [10, 2, 0, 1], 30000, 8443, 0x02, 10, 0);
        let request = AccessRequest {
            relation,
            direction: AccessDirection::LocalToRemote,
            initiator: a1_id,
            target: b1_id,
            initiator_address: "10.1.0.1".parse().unwrap(),
            target_address: "10.2.0.1".parse().unwrap(),
            protocol: 6,
            source_port: 30000,
            destination_port: 8443,
        };
        let mut now = 12_025u64;
        let mut wall_now = WALL + now / 1000;
        let first = a1_bridge.test_relation_forward_send(&mut a1, &syn, (wall_now, now));
        assert!(matches!(first, Err(Error::Rpc(RpcFailure::PeeringNotReady))));
        let deadline = Instant::now() + Duration::from_secs(8);
        while !a1.peering_access_credential_current(&request, wall_now, 0) {
            pump(
                &mut a1,
                &mut a2,
                &mut b1,
                &mut a1_bridge,
                &mut a2_bridge,
                &mut b1_bridge,
                now,
                now + 25,
            );
            now += 50;
            wall_now = WALL + now / 1000;
            assert!(Instant::now() < deadline, "forwarded access credential did not install");
        }
        pump(
            &mut a1,
            &mut a2,
            &mut b1,
            &mut a1_bridge,
            &mut a2_bridge,
            &mut b1_bridge,
            now,
            now + 500,
        );
        now += 500;
        wall_now = WALL + now / 1000;
        a1_bridge
            .test_relation_forward_send(&mut a1, &syn, (wall_now, now))
            .unwrap();
        let mut buffer = [0u8; 1500];
        let mut delivered = None;
        let deadline = Instant::now() + Duration::from_secs(8);
        while Instant::now() < deadline {
            pump(
                &mut a1,
                &mut a2,
                &mut b1,
                &mut a1_bridge,
                &mut a2_bridge,
                &mut b1_bridge,
                now,
                now + 25,
            );
            now += 25;
            wall_now = WALL + now / 1000;
            if let Ok(length) = b1_tun.recv(&mut buffer) {
                delivered = Some(buffer[..length].to_vec());
                break;
            }
        }
        assert_eq!(delivered.as_deref(), Some(syn.as_slice()));
        let syn_ack = tcp_packet([10, 2, 0, 1], [10, 1, 0, 1], 8443, 30000, 0x12, 50, 11);
        b1_bridge
            .test_relation_forward_send(&mut b1, &syn_ack, (wall_now, now))
            .unwrap();
        let mut reply = None;
        let deadline = Instant::now() + Duration::from_secs(8);
        while Instant::now() < deadline {
            pump(
                &mut a1,
                &mut a2,
                &mut b1,
                &mut a1_bridge,
                &mut a2_bridge,
                &mut b1_bridge,
                now,
                now + 25,
            );
            now += 25;
            if let Ok(length) = a1_tun.recv(&mut buffer) {
                reply = Some(buffer[..length].to_vec());
                break;
            }
        }
        assert_eq!(reply.as_deref(), Some(syn_ack.as_slice()));
        assert!(a1.peering.enforcement.credentials.values().all(|credential| {
            credential.issuing_network == [2; 6] && credential.subject == a1_id && credential.target == b1_id
        }));
        assert!(
            a1.peering
                .enforcement
                .flows
                .keys()
                .any(|flow| { flow.relation == relation && flow.initiator == a1_id && flow.target == b1_id })
        );
        let syn_v6 = tcp_packet_v6(
            [0xfd, 0x10, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
            [0xfd, 0x20, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
            31000,
            8443,
            0x02,
            20,
            0,
        );
        let request_v6 = AccessRequest {
            relation,
            direction: AccessDirection::LocalToRemote,
            initiator: a1_id,
            target: b1_id,
            initiator_address: "fd10::1".parse().unwrap(),
            target_address: "fd20::1".parse().unwrap(),
            protocol: 6,
            source_port: 31000,
            destination_port: 8443,
        };
        let first_v6 = a1_bridge.test_relation_forward_send(&mut a1, &syn_v6, (wall_now, now));
        assert!(matches!(first_v6, Err(Error::Rpc(RpcFailure::PeeringNotReady))));
        let deadline = Instant::now() + Duration::from_secs(8);
        while !a1.peering_access_credential_current(&request_v6, wall_now, 0) {
            pump(
                &mut a1,
                &mut a2,
                &mut b1,
                &mut a1_bridge,
                &mut a2_bridge,
                &mut b1_bridge,
                now,
                now + 25,
            );
            now += 50;
            wall_now = WALL + now / 1000;
            assert!(
                Instant::now() < deadline,
                "forwarded IPv6 access credential did not install"
            );
        }
        pump(
            &mut a1,
            &mut a2,
            &mut b1,
            &mut a1_bridge,
            &mut a2_bridge,
            &mut b1_bridge,
            now,
            now + 500,
        );
        now += 500;
        wall_now = WALL + now / 1000;
        a1_bridge
            .test_relation_forward_send(&mut a1, &syn_v6, (wall_now, now))
            .unwrap();
        let mut delivered_v6 = None;
        let deadline = Instant::now() + Duration::from_secs(8);
        while Instant::now() < deadline {
            pump(
                &mut a1,
                &mut a2,
                &mut b1,
                &mut a1_bridge,
                &mut a2_bridge,
                &mut b1_bridge,
                now,
                now + 25,
            );
            now += 25;
            wall_now = WALL + now / 1000;
            if let Ok(length) = b1_tun.recv(&mut buffer) {
                delivered_v6 = Some(buffer[..length].to_vec());
                break;
            }
        }
        assert_eq!(delivered_v6.as_deref(), Some(syn_v6.as_slice()));
        let syn_v6_ack = tcp_packet_v6(
            [0xfd, 0x20, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
            [0xfd, 0x10, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
            8443,
            31000,
            0x12,
            60,
            21,
        );
        b1_bridge
            .test_relation_forward_send(&mut b1, &syn_v6_ack, (wall_now, now))
            .unwrap();
        let mut reply_v6 = None;
        let deadline = Instant::now() + Duration::from_secs(8);
        while Instant::now() < deadline {
            pump(
                &mut a1,
                &mut a2,
                &mut b1,
                &mut a1_bridge,
                &mut a2_bridge,
                &mut b1_bridge,
                now,
                now + 25,
            );
            now += 25;
            wall_now = WALL + now / 1000;
            if let Ok(length) = a1_tun.recv(&mut buffer) {
                reply_v6 = Some(buffer[..length].to_vec());
                break;
            }
        }
        assert_eq!(reply_v6.as_deref(), Some(syn_v6_ack.as_slice()));
        let status = a1.peering_relation_status(wall_now, now);
        let status = status
            .iter()
            .find(|entry| entry.relation == crate::management_rpc::hex(&relation.bytes()))
            .expect("relation status");
        assert!(status.active);
        assert!(status.selected_path);
        assert!(status.active_flows >= 1);
        assert!(status.ready_paths >= 1);
        assert!(status.peer_access_credentials >= 1);
        assert!(status.local_member_credential);
        assert!(status.has_directory);
        assert!(status.remote_members >= 1);
        assert!(status.forwarded_frames >= 1);
        assert!(status.target_delivered.is_none());
        assert!(!status.missing.contains(&"member_session".to_owned()));
        assert!(!status.missing.contains(&"path_unavailable".to_owned()));
        assert!(!status.missing.contains(&"peer_access_credential".to_owned()));
    }
}
