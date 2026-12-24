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
                let local_dht = self
                    .peering
                    .enforcement
                    .relation_dht_bindings
                    .get(&id)
                    .map(|binding| binding.mode)
                    .unwrap_or(bee_core::management::DhtMode::Off);
                #[cfg(all(target_os = "linux", feature = "connectivity-dht"))]
                let (
                    effective_dht,
                    blocked_reason,
                    has_announce_proof,
                    bootstrap_ready,
                    last_lookup_error,
                    last_lookup_age_ms,
                    last_announce_error,
                    announced_external,
                    announce_renewals,
                ) = {
                    let effective = self.peering.enforcement.relation_dht_effective.get(&id);
                    let status = self.peering.enforcement.relation_dht_status.get(&id);
                    (
                        effective
                            .map(|entry| entry.effective)
                            .unwrap_or(bee_core::management::DhtMode::Off),
                        effective.and_then(|entry| entry.blocked_reason),
                        effective.is_some_and(|entry| entry.announce_ready),
                        status.is_some_and(|entry| entry.bootstrap_ready),
                        status.and_then(|entry| entry.last_lookup_error),
                        status.and_then(|entry| entry.last_lookup_age_ms),
                        status.and_then(|entry| entry.last_announce_error),
                        status.and_then(|entry| entry.announced_external),
                        status.map_or(0, |entry| u64::from(entry.announce_renewals)),
                    )
                };
                #[cfg(not(all(target_os = "linux", feature = "connectivity-dht")))]
                let (
                    effective_dht,
                    blocked_reason,
                    has_announce_proof,
                    bootstrap_ready,
                    last_lookup_error,
                    last_lookup_age_ms,
                    last_announce_error,
                    announced_external,
                    announce_renewals,
                ) = (
                    bee_core::management::DhtMode::Off,
                    (configured_dht != bee_core::management::DhtMode::Off
                        || local_dht != bee_core::management::DhtMode::Off)
                        .then_some("DHT_UNSUPPORTED"),
                    false,
                    false,
                    None,
                    None,
                    None,
                    None::<std::net::SocketAddrV4>,
                    0u64,
                );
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
                    bootstrap_ready,
                    has_announce_proof,
                    fixed_endpoints: endpoint_stats.fixed as u64,
                    dht_candidates: endpoint_stats.dht as u64,
                    service_candidates: endpoint_stats.service as u64,
                    confirmed_candidates: endpoint_stats.dht_confirmed as u64,
                    last_lookup_error: last_lookup_error.map(str::to_owned),
                    last_lookup_age_ms,
                    last_announce_error: last_announce_error.map(str::to_owned),
                    announced_external: announced_external.map(|address| address.to_string()),
                    announce_renewals,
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
