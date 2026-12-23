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
    gateway_sessions: u64,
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
    if relay_approved && gateway_sessions > 0 && member_sessions == 0 && !has_registration {
        missing.push("privacy_relay_credential".to_owned());
        missing.push("relay_registration".to_owned());
    }
    missing
}

#[cfg(any(target_os = "linux", windows))]
impl Node {
    pub(crate) fn peering_relation_status(&self, wall: u64, now: u64) -> Vec<crate::status::PeeringRelationStatus> {
        use bee_core::management::RelayPolicyRole;
        let Some(state) = self.management_state() else {
            return Vec::new();
        };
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
                let mut legacy_member_sessions = 0u64;
                let mut legacy_gateway_sessions = 0u64;
                let mut legacy_selected = false;
                #[cfg(target_os = "linux")]
                {
                    for link in self.peering.dynamic_links.values() {
                        let declaration = &link.trust.declaration;
                        let remote_matches = (declaration.publisher == relation.remote_network
                            && declaration.publisher_root == relation.remote_root)
                            || (declaration.recipient == relation.remote_network
                                && declaration.recipient_root == relation.remote_root);
                        if !remote_matches {
                            continue;
                        }
                        let status = link.status(self, wall, now);
                        if status.handshake != crate::status::PeeringHandshakeState::Established {
                            continue;
                        }
                        match status.role {
                            crate::status::PeeringRole::Member => legacy_member_sessions += 1,
                            crate::status::PeeringRole::Gateway => legacy_gateway_sessions += 1,
                        }
                        legacy_selected |= link
                            .route
                            .as_ref()
                            .is_some_and(|route| self.peering_forwarding_session(route.context, wall, now).is_ok());
                    }
                    for peer in self.peering.peers.values() {
                        if peer.config.trust.remote().0 == relation.remote_network
                            && self
                                .peering_link_status(peer.config.trust.context(), wall, now)
                                .handshake
                                == crate::status::PeeringHandshakeState::Established
                        {
                            legacy_gateway_sessions += 1;
                            legacy_selected |= self
                                .peering_mappings()
                                .any(|(route, installed)| installed && route.context == peer.config.trust.context());
                        }
                    }
                }
                #[cfg(windows)]
                {
                    for link in self.peering.dynamic_links.values() {
                        let declaration = &link.trust.declaration;
                        let remote_matches = (declaration.publisher == relation.remote_network
                            && declaration.publisher_root == relation.remote_root)
                            || (declaration.recipient == relation.remote_network
                                && declaration.recipient_root == relation.remote_root);
                        if !remote_matches
                            || !link
                                .active
                                .as_ref()
                                .is_some_and(|entry| self.live_dynamic_forwarding(entry, wall, now))
                        {
                            continue;
                        }
                        match link.id.local_role {
                            bee_core::peering::Role::Member => legacy_member_sessions += 1,
                            bee_core::peering::Role::Gateway => legacy_gateway_sessions += 1,
                        }
                        legacy_selected |= link.route.is_some();
                    }
                    if let Ok((ticket, _)) = self.live_local_peering(wall, now) {
                        for peer in self.peering.peers.values() {
                            if peer.config.trust.remote().0 == relation.remote_network
                                && peer.active.as_ref().is_some_and(|channel| {
                                    channel.live(&peer.config.trust, ticket.claims.revision, wall, now)
                                })
                            {
                                legacy_gateway_sessions += 1;
                                legacy_selected |= self
                                    .peering
                                    .routes
                                    .iter()
                                    .any(|route| route.context == peer.config.trust.context());
                            }
                        }
                    }
                }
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
                let member_sessions = relation_sessions + privacy_member_sessions + legacy_member_sessions;
                let gateway_sessions = legacy_gateway_sessions;
                let path_available = ready_paths > 0
                    || forward_routes > 0
                    || relation_sessions > 0
                    || privacy_member_sessions > 0
                    || forwarded_ready_paths > 0
                    || legacy_selected;
                let selected_path = active_flows > 0 || path_sent_bytes > 0 || legacy_selected;
                let (has_directory, remote_members, _) = self.peering_directory_summary(id, wall);
                let missing = missing_reasons(
                    member_sessions,
                    gateway_sessions,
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
                    member_sessions,
                    gateway_sessions,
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
