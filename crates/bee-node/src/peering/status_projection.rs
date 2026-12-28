//! 关系与用途状态投影：只汇总已验证授权、材料、会话、路径和计量事实，不推断业务成功。

use crate::Node;
use bee_core::peering::authorization::RevocationPurpose;

#[cfg(any(target_os = "linux", windows))]
pub(super) fn purpose_status(
    relation: &bee_core::management::PeeringRelation,
    policy: Option<(bool, u64, u64, u64)>,
    wall: u64,
) -> crate::status::PeeringPurposeStatus {
    let (enabled, version, expires, rules) = policy.unwrap_or((false, 0, 0, 0));
    let state = if !relation.enabled {
        "relation_revoked"
    } else if wall >= relation.expires {
        "relation_expired"
    } else if wall < relation.not_before {
        "relation_not_yet_active"
    } else if policy.is_none() {
        "policy_missing"
    } else if !enabled {
        "policy_disabled"
    } else if wall >= expires {
        "policy_expired"
    } else {
        "approved"
    };
    crate::status::PeeringPurposeStatus {
        approved: state == "approved",
        state: state.to_owned(),
        reason: (state != "approved").then(|| state.to_owned()),
        version,
        expires,
        rules,
    }
}

#[cfg(any(target_os = "linux", windows))]
#[allow(clippy::too_many_arguments)]
pub(super) fn missing_reasons(
    member_sessions: u64,
    has_forwarded_route: bool,
    path_available: bool,
    relay_approved: bool,
    has_credential: bool,
    has_registration: bool,
    local_member_credential: bool,
) -> Vec<String> {
    let mut missing = Vec::new();
    if member_sessions == 0 && !has_forwarded_route {
        missing.push("member_session".to_owned());
    }
    if !path_available {
        missing.push("path_unavailable".to_owned());
    }
    if !local_member_credential {
        missing.push("member_credential".to_owned());
    }
    if !has_credential {
        missing.push("peer_access_credential".to_owned());
    }
    if relay_approved && member_sessions == 0 && !has_registration {
        missing.push("privacy_relay_credential".to_owned());
        missing.push("relay_registration".to_owned());
    }
    missing
}

#[cfg(any(target_os = "linux", windows))]
fn dht_mode_name(mode: bee_core::management::DhtMode) -> &'static str {
    match mode {
        bee_core::management::DhtMode::Off => "off",
        bee_core::management::DhtMode::Lookup => "lookup",
        bee_core::management::DhtMode::Announce => "announce",
    }
}

#[cfg(any(target_os = "linux", windows))]
impl Node {
    fn peering_dht_family(
        &self,
        _id: bee_core::peering::authorization::PeeringRelationId,
        ipv6: bool,
        socket: Option<usize>,
        fallback: Option<&str>,
    ) -> crate::status::PeeringDhtFamilyStatus {
        let mut family = crate::status::PeeringDhtFamilyStatus {
            socket: socket.map(|index| index as u64),
            state: "unbound".into(),
            effective_mode: "off".into(),
            ..Default::default()
        };
        let Some(socket) = socket else { return family };
        family.source = self
            .transports
            .udp_local(socket)
            .ok()
            .filter(|address| address.is_ipv6() == ipv6)
            .map(|address| address.ip().to_string());
        family.blocked_reason = fallback.map(str::to_owned);
        #[cfg(all(any(target_os = "linux", windows), feature = "connectivity-dht"))]
        if let Some(entry) = self
            .peering
            .enforcement
            .relation_dht_effective
            .get(&_id)
            .and_then(|entry| entry.families[usize::from(ipv6)])
            .filter(|entry| entry.socket == socket)
        {
            family.effective_mode = dht_mode_name(entry.effective).to_owned();
            family.blocked_reason = entry.blocked_reason.map(str::to_owned);
            family.has_announce_proof = entry.effective == bee_core::management::DhtMode::Announce;
            if let Some(live) = self
                .peering
                .enforcement
                .relation_dht_status
                .get(&(_id, ipv6))
                .filter(|live| {
                    live.generation == entry.generation && entry.effective != bee_core::management::DhtMode::Off
                })
            {
                family.local = live.local.map(|address| address.to_string());
                family.bootstrap_ready = live.bootstrap_ready;
                family.retry_in_ms = live.retry_in_ms;
                family.last_lookup_error = live.last_lookup_error.map(str::to_owned);
                family.last_lookup_age_ms = live.last_lookup_age_ms;
                family.lookup_results = u64::from(live.lookup_results);
                family.last_announce_error = live.last_announce_error.map(str::to_owned);
                family.last_announce_age_ms = live.last_announce_age_ms;
                family.announced_external = live.announced_external.map(|address| address.to_string());
                family.announce_renewals = u64::from(live.announce_renewals);
            }
        }
        family.state = match family.effective_mode.as_str() {
            "off" if family.blocked_reason.is_some() => "blocked",
            "off" => "off",
            _ if family.retry_in_ms.is_some() => "retrying",
            _ if !family.bootstrap_ready => "starting",
            _ if family.blocked_reason.is_some() => "degraded",
            _ => "ready",
        }
        .into();
        family
    }

    pub(crate) fn peering_relation_status(&self, wall: u64, now: u64) -> Vec<crate::status::PeeringRelationStatus> {
        use bee_core::management::RelayPolicyRole;
        let Some(state) = self.management_state() else {
            return Vec::new();
        };
        let endpoint_generations = self.peering_endpoint_generations();
        state
            .peering_relations()
            .filter_map(|entry| {
                let relation = &entry.relation;
                let id = relation.id(state.network(), state.root()).ok()?;
                let key = id.bytes();
                let discovery = purpose_status(
                    relation,
                    state.peering_discovery(&key).map(|entry| {
                        let p = &entry.policy;
                        (p.enabled, p.version, p.valid_until, 0)
                    }),
                    wall,
                );
                let rules: Vec<_> = state.peering_access_rules(&key).collect();
                let active_rules = rules.iter().filter(|entry| entry.rule.valid_until > wall).count() as u64;
                let access_policy = (!rules.is_empty()).then(|| {
                    (
                        true,
                        rules.iter().map(|entry| entry.rule.version).max().unwrap_or(0),
                        rules.iter().map(|entry| entry.rule.valid_until).max().unwrap_or(0),
                        active_rules,
                    )
                });
                let access = purpose_status(relation, access_policy, wall);
                let relay_policy = [RelayPolicyRole::Borrow, RelayPolicyRole::Provide]
                    .into_iter()
                    .filter_map(|role| state.peering_relay_policy(&key, role))
                    .map(|entry| &entry.policy)
                    .max_by_key(|policy| {
                        (
                            policy.enabled && policy.valid_until > wall,
                            policy.enabled,
                            policy.version,
                        )
                    })
                    .map(|p| (p.enabled, p.version, p.valid_until, 0));
                let relay = purpose_status(relation, relay_policy, wall);
                let resources = purpose_status(
                    relation,
                    state.peering_resources(&key).map(|entry| {
                        let p = &entry.policy;
                        (p.enabled, p.version, p.valid_until, 0)
                    }),
                    wall,
                );
                let configured_dht = state
                    .peering_discovery(&key)
                    .map(|entry| {
                        let policy = &entry.policy;
                        if policy.enabled && policy.valid_until > wall {
                            policy.dht
                        } else {
                            bee_core::management::DhtMode::Off
                        }
                    })
                    .unwrap_or(bee_core::management::DhtMode::Off);
                use bee_core::management::DhtMode;
                let binding = self.peering.enforcement.relation_dht_bindings.get(&id);
                let local_dht = binding.map_or(DhtMode::Off, |binding| binding.mode);
                #[cfg(all(any(target_os = "linux", windows), feature = "connectivity-dht"))]
                let (effective_dht, blocked_reason) = self
                    .peering
                    .enforcement
                    .relation_dht_effective
                    .get(&id)
                    .map_or((DhtMode::Off, None), |entry| (entry.effective, entry.blocked_reason));
                #[cfg(not(all(any(target_os = "linux", windows), feature = "connectivity-dht")))]
                let (effective_dht, blocked_reason) = (
                    DhtMode::Off,
                    (configured_dht != DhtMode::Off || local_dht != DhtMode::Off).then_some("DHT_UNSUPPORTED"),
                );
                let ipv4 = self.peering_dht_family(id, false, binding.and_then(|b| b.ipv4_socket), blocked_reason);
                let ipv6 = self.peering_dht_family(id, true, binding.and_then(|b| b.ipv6_socket), blocked_reason);
                let families = [&ipv4, &ipv6];
                let partial = families.iter().any(|family| family.bootstrap_ready)
                    && families
                        .iter()
                        .any(|family| family.socket.is_some() && family.state != "ready");
                let endpoint_stats = self
                    .peering
                    .enforcement
                    .endpoints
                    .stats(id, wall, &endpoint_generations);
                let dht = crate::status::PeeringDhtStatus {
                    configured_mode: dht_mode_name(configured_dht).to_owned(),
                    local_mode: dht_mode_name(local_dht).to_owned(),
                    effective_mode: dht_mode_name(effective_dht).to_owned(),
                    blocked_reason: blocked_reason.map(str::to_owned),
                    fixed_endpoints: endpoint_stats.fixed as u64,
                    dht_candidates: endpoint_stats.dht as u64,
                    service_candidates: endpoint_stats.service as u64,
                    confirmed_candidates: endpoint_stats.dht_confirmed as u64,
                    ipv4,
                    ipv6,
                    partial,
                };
                let peer_access_credentials = self
                    .peering
                    .enforcement
                    .credentials
                    .values()
                    .filter(|credential| {
                        credential.relation == id
                            && credential.expires > wall
                            && self.peering.enforcement.floors.permits(
                                id,
                                credential.issuing_network,
                                RevocationPurpose::Access,
                                credential.generation,
                                credential.policy_version,
                            )
                    })
                    .count() as u64;
                let has_credential = peer_access_credentials > 0;
                let has_registration = self
                    .peering
                    .enforcement
                    .registrations
                    .values()
                    .any(|(relation, expires)| *relation == id && *expires > wall)
                    || self.peering.enforcement.privacy.has_active_holder(id, wall);
                let relation_sessions = self.peering.enforcement.relation_wire.active_sessions(id, wall);
                let privacy_member_sessions = self.peering.enforcement.privacy_member.active_sessions(id, wall);
                let forward_routes = self.peering.enforcement.relation_wire.forward_route_count(id, wall);
                let peer_candidates = self.peering.enforcement.relation_wire.peer_candidate_count(id, wall);
                let local_member_credential = self
                    .peering
                    .enforcement
                    .relation_wire
                    .local_member_credential(id, wall)
                    .is_some();
                let (ready_paths, forwarded_ready_paths, path_sent_bytes) =
                    self.peering_relation_path_status(id, wall, now);
                let active_flows = self
                    .peering
                    .enforcement
                    .flows
                    .keys()
                    .filter(|key| {
                        key.relation == id && self.peering.enforcement.flows.active_flow(**key, wall).is_some()
                    })
                    .count() as u64;
                let member_sessions = relation_sessions + privacy_member_sessions;
                let path_available = ready_paths > 0
                    || forward_routes > 0
                    || relation_sessions > 0
                    || privacy_member_sessions > 0
                    || forwarded_ready_paths > 0;
                let selected_path = active_flows > 0 || path_sent_bytes > 0;
                let (has_directory, remote_members, _) = self.peering_directory_summary(id, wall);
                let missing = missing_reasons(
                    member_sessions,
                    forward_routes > 0 || forwarded_ready_paths > 0,
                    path_available,
                    relay.approved,
                    has_credential,
                    has_registration,
                    local_member_credential,
                );
                let (forwarded_frames, forwarded_bytes) =
                    self.peering.enforcement.forwarded.get(&id).copied().unwrap_or_default();
                Some(crate::status::PeeringRelationStatus {
                    relation: crate::management_rpc::hex(&key),
                    remote_network: crate::management_rpc::hex(&relation.remote_network),
                    remote_root: crate::management_rpc::hex(&relation.remote_root),
                    generation: relation.generation,
                    active: relation.active_at(wall),
                    expires: relation.expires,
                    discovery,
                    access,
                    relay,
                    resources,
                    dht,
                    member_sessions,
                    relation_sessions,
                    privacy_member_sessions,
                    forward_routes,
                    ready_paths,
                    active_flows,
                    remote_members,
                    peer_candidates,
                    has_directory,
                    local_member_credential,
                    peer_access_credentials,
                    selected_path,
                    forwarded_frames,
                    forwarded_bytes,
                    target_delivered: None,
                    missing,
                })
            })
            .collect()
    }
}
