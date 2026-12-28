//! 自动访问凭据交换：根签发者携带本侧授权凭据请求对端独立评估并返回对向凭据。
//!
//! 两端都先按本地规则验证具体请求，才把对向签发的短期凭据写入运行态。

use super::service::AccessQueryRoute;
use crate::Node;
use bee_core::{
    Error, Result, RpcFailure,
    management::{DISCOVERY_FIELD_CANDIDATES, DISCOVERY_FIELD_MEMBERS, DISCOVERY_FIELD_SERVICES, PERMANENT},
    peering::{
        authorization::{
            AccessDecision, AccessDirection, AccessRequest, DELEGATION_PURPOSE_ACCESS, DELEGATION_PURPOSE_MEMBER,
            PROTOCOL_TCP, PROTOCOL_UDP, PeeringAccessCredential, PeeringAccessQuery, PeeringFlowKey, PeeringRelationId,
            PeeringSubject, PeeringSubjectInfo, PortRange, PortRect, effective_access_ports_subject,
            evaluate_access_subject, intersect_port_rects, select_effective_ports,
        },
        service::PEERING_SERVICE_ENDPOINT_LIMIT,
    },
};
use bee_path::manager::FlowKey as PathFlowKey;
use std::net::SocketAddr;

const QUERY_PREFIX: &[u8; 4] = b"PAQ1";
const CREDENTIAL_PREFIX: &[u8; 4] = b"PAC1";
const UDP_ACCESS_MAX: usize = 1200;
const ACCESS_CREDENTIAL_RENEW_BEFORE_SECS: u64 = 10;

pub(super) struct PeeringAccessPlan {
    local_network: bee_core::NetworkId,
    generation: u64,
    member_group: Option<u32>,
    initiator_subject: PeeringSubject,
    target_subject: PeeringSubject,
    ports: PortRect,
    version: u64,
    expiry: u64,
}

pub(crate) struct PeeringAccessVerdict {
    pub(crate) rule: bee_core::management::RuleId,
    pub(crate) version: u64,
    /// 访问凭据本身的短 TTL 截止时间。
    pub(crate) expires: u64,
    /// 当前规则/关系的截止时间，供已有流续期和缓存使用。
    pub(crate) rule_expires: u64,
    pub(crate) ports: PortRect,
}

fn access_path_flow(request: &AccessRequest) -> PathFlowKey {
    PathFlowKey {
        source: request.initiator_address,
        destination: request.target_address,
        source_port: request.source_port,
        destination_port: request.destination_port,
        protocol: request.protocol,
    }
}

fn direct_reachability_failure(error: &Error) -> bool {
    matches!(
        error,
        Error::Io(_)
            | Error::Transport(
                bee_core::TransportError::PartialDatagram
                    | bee_core::TransportError::PeeringMtuExceeded
                    | bee_core::TransportError::PathMtuExceeded
                    | bee_core::TransportError::MtuTooSmall
                    | bee_core::TransportError::PeeringMtuUnsupported
                    | bee_core::TransportError::AggregateMtuUnsupported
            )
    )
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
        self.apply_set_bootstrap_endpoint(relation, socket, endpoint, wall)?;
        self.persist_peering_control()
    }

    pub(crate) fn apply_set_bootstrap_endpoint(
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
        let changed = self.apply_remove_bootstrap_endpoint(relation, socket, endpoint, wall)?;
        self.persist_peering_control()?;
        Ok(changed)
    }

    pub(crate) fn apply_remove_bootstrap_endpoint(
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
        Ok(changed)
    }

    /// 周期执行：刷新受限目录，并按本机角色签发或向本网签发服务申请材料。
    /// 单条关系的成功提前结束或局部错误只影响该关系，不阻塞其他关系与本轮回程清理。
    pub(crate) fn peering_material_tick(&mut self, wall: u64, now: u64) -> Result<()> {
        self.peering.enforcement.access_requested.prune(now);
        self.peering.enforcement.relation_wire.prune(wall);
        let (relations, inactive) = {
            let Some(state) = self.management_state() else {
                self.peering_directory_return_tick(wall, now);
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
            #[cfg(any(target_os = "linux", windows))]
            self.peering.forward.revoke_relation(relation);
        }
        if cleaned_credentials {
            self.persist_peering_control()?;
        }
        #[cfg(any(target_os = "linux", windows))]
        self.peering_relation_prune_inactive_relayed_flows(wall);
        let mut first_error = None;
        #[cfg(all(any(target_os = "linux", windows), feature = "connectivity-dht"))]
        if let Err(error) = self.peering_relation_dht_tick(&relations, wall, now) {
            first_error = Some(error);
        }
        let fields = DISCOVERY_FIELD_MEMBERS | DISCOVERY_FIELD_SERVICES | DISCOVERY_FIELD_CANDIDATES;
        self.peering_forward_tick(wall, now)?;
        let generations = self.peering_endpoint_generations();
        let local_id = self.id();
        self.peering_relation_prune_stale_sessions(&generations);
        let mut tcp = std::collections::BTreeSet::new();
        let mut renewals = std::collections::BTreeMap::<_, Vec<_>>::new();
        self.peering
            .enforcement
            .flows
            .visit_active(wall, |flow, expires, closing| {
                if !closing {
                    if flow.protocol == PROTOCOL_TCP {
                        tcp.insert(flow.relation);
                    }
                    if expires <= wall.saturating_add(ACCESS_CREDENTIAL_RENEW_BEFORE_SECS) {
                        renewals.entry(flow.relation).or_default().push(*flow);
                    }
                }
            });
        for relation in relations {
            let outcome =
                (|| -> Result<()> {
                    self.peering.enforcement.endpoints.prune(relation, wall, &generations);
                    #[cfg(all(any(target_os = "linux", windows), feature = "connectivity-dht"))]
                    self.peering_relation_confirm_tick(relation, wall, &generations)?;
                    self.peering_ensure_member_credential(relation, wall, now)?;
                    self.privacy_relay_tick(relation, wall)?;
                    self.peering_paths_tick(relation, wall, now)?;
                    self.peering_retry_relayed_direct(relation, wall);
                    let gateway_tcp_active = tcp.contains(&relation);
                    if self
                        .peering
                        .enforcement
                        .relation_wire
                        .local_credential(relation, wall)
                        .is_some()
                        && let Some((peer, socket, endpoint)) = self
                            .peering
                            .enforcement
                            .relation_wire
                            .renewal_candidate(relation, local_id, wall, &generations, gateway_tcp_active)
                    {
                        self.peering_relation_connect(relation, peer, socket, endpoint, wall)?;
                        return Ok(());
                    }
                    if let Some(flows) = renewals.remove(&relation) {
                        self.peering_renew_active_flows(relation, flows, wall, now)?;
                    }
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
                            return Ok(());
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
                                return Ok(());
                            }
                        }
                        self.peering_request_directory_query(relation, fields, false, None, wall, now)?;
                        return Ok(());
                    }
                    let Some(_) = cached else {
                        return Ok(());
                    };
                    if self.privacy_relay_auto_start(relation, wall, now)?.is_some() {
                        return Ok(());
                    }
                    Ok(())
                })();
            if let Err(error) = outcome
                && first_error.is_none()
            {
                first_error = Some(error);
            }
        }
        self.peering_directory_return_tick(wall, now);
        if let Some(error) = first_error {
            return Err(error);
        }
        Ok(())
    }

    /// 当前治理规则与撤销水位的同源判定；建流、续期和最终投递都必须调用同一个入口。
    pub(crate) fn peering_authorize_access_request(
        &self,
        relation: PeeringRelationId,
        request: &AccessRequest,
        initiator: &PeeringSubjectInfo,
        target: &PeeringSubjectInfo,
        wall: u64,
    ) -> Result<PeeringAccessVerdict> {
        request.validate()?;
        let state = self
            .management_state()
            .ok_or(Error::Rpc(RpcFailure::PolicyUnavailable))?;
        let relation_entry = state
            .peering_relation(&relation.bytes())
            .filter(|entry| entry.relation.active_at(wall))
            .map(|entry| &entry.relation)
            .ok_or(Error::Rpc(RpcFailure::PolicyUnavailable))?;
        let local_network = state.network();
        if relation_entry.id(local_network, state.root()).ok() != Some(relation) {
            return Err(Error::Rpc(RpcFailure::PolicyUnavailable));
        }
        let rules = state
            .peering_access_rules(&relation.bytes())
            .map(|entry| &entry.rule)
            .collect::<Vec<_>>();
        let AccessDecision::Allowed {
            rule,
            version,
            expires: rule_expires,
            ..
        } = evaluate_access_subject(rules.iter().copied(), request, initiator, target, wall)
        else {
            return Err(Error::Rpc(RpcFailure::PeeringDenied));
        };
        let minimum = self
            .peering
            .enforcement
            .floors
            .minimum_version(
                relation,
                local_network,
                relation_entry.generation,
                &[bee_core::peering::authorization::RevocationPurpose::Access],
            )
            .ok_or(Error::Rpc(RpcFailure::PeeringRevoked))?;
        let version = minimum.max(version);
        let mut expires = wall.saturating_add(30).min(relation_entry.expires);
        if rule_expires != PERMANENT {
            expires = expires.min(rule_expires);
        }
        let rule_expires = if rule_expires == PERMANENT {
            relation_entry.expires
        } else {
            rule_expires.min(relation_entry.expires)
        };
        let effective = effective_access_ports_subject(rules.iter().copied(), request, initiator, target, wall);
        let ports = select_effective_ports(&effective, request.source_port, request.destination_port)
            .ok_or(Error::Rpc(RpcFailure::PeeringDenied))?;
        Ok(PeeringAccessVerdict {
            rule,
            version,
            expires,
            rule_expires,
            ports,
        })
    }

    /// 只看本侧新流发起策略，不把请求中的源端口占位值用于判定。
    pub(crate) fn peering_initiate_access(&self, request: &AccessRequest, wall: u64) -> Option<bool> {
        let relation = request.relation;
        let state = self.management_state()?;
        let entry = &state.peering_relation(&relation.bytes())?.relation;
        if !entry.active_at(wall) || entry.id(state.network(), state.root()).ok() != Some(relation) {
            return None;
        }
        let remote = self.peek_directory_target(relation, request.target, request.target_address, wall)?;
        let Some(member) = state.member(&self.id(), wall).filter(|m| m.data) else {
            return Some(false);
        };
        if self
            .peering_member_address_deadline(self.id(), request.initiator_address, wall)
            .is_none()
            || self
                .peering
                .enforcement
                .floors
                .minimum_version(
                    relation,
                    state.network(),
                    entry.generation,
                    &[bee_core::peering::authorization::RevocationPurpose::Access],
                )
                .is_none()
        {
            return Some(false);
        }
        let initiator = PeeringSubjectInfo {
            subject: PeeringSubject::Member(self.id()),
            group: member.group.map(|group| group.get()),
            active: true,
        };
        let target = PeeringSubjectInfo {
            subject: remote.subject,
            group: remote.group,
            active: true,
        };
        let effective = effective_access_ports_subject(
            state.peering_access_rules(&relation.bytes()).map(|entry| &entry.rule),
            request,
            &initiator,
            &target,
            wall,
        );
        let mut ranges: Vec<_> = effective
            .into_iter()
            .filter(|rect| rect.destination.contains(request.destination_port) && rect.source.end > 0)
            .map(|rect| rect.source)
            .collect();
        ranges.sort_unstable_by_key(|range| range.start);
        let mut end = 0u16;
        for range in ranges {
            if range.start > end.saturating_add(1) {
                return None;
            }
            end = end.max(range.end);
        }
        match end {
            0 => Some(false),
            u16::MAX => Some(true),
            _ => None,
        }
    }

    pub(super) fn peering_access_plan(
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
        let (target_member, directory_expires) = self
            .peering_directory_target_member(relation, request.target, request.target_address, wall)
            .ok_or(Error::Rpc(RpcFailure::PolicyUnavailable))?;
        let target_group = target_member.group;
        let target_subject = target_member.subject;
        let target_info = PeeringSubjectInfo {
            subject: target_subject,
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
        let initiator_subject = PeeringSubject::Member(self.id());
        let initiator_info = PeeringSubjectInfo {
            subject: initiator_subject,
            group: member.group.map(|group| group.get()),
            active: true,
        };
        let verdict = self.peering_authorize_access_request(relation, &request, &initiator_info, &target_info, wall)?;
        let source_expires = self
            .peering_member_address_deadline(self.id(), request.initiator_address, wall)
            .ok_or(Error::Rpc(RpcFailure::PeeringDenied))?;
        let expiry = verdict
            .expires
            .min(member.expires)
            .min(directory_expires)
            .min(source_expires);
        let ports = verdict.ports;
        // Guest 目标按具体流签发最小端口凭据，使新 TCP 连接重新申请带对应源端口的
        // 入站会话，而不是复用宽端口凭据却落不到 Guest 的逐流会话表。
        let ports = if target_subject.is_guest() && matches!(request.protocol, PROTOCOL_TCP | PROTOCOL_UDP) {
            let concrete = PortRect {
                source: PortRange::new(request.source_port, request.source_port)?,
                destination: PortRange::new(request.destination_port, request.destination_port)?,
            };
            intersect_port_rects(ports, concrete).ok_or(Error::Rpc(RpcFailure::PeeringDenied))?
        } else {
            ports
        };
        Ok(PeeringAccessPlan {
            local_network: state.network(),
            generation: relation_entry.generation,
            member_group: member.group.map(|group| group.get()),
            initiator_subject,
            target_subject,
            ports,
            version: verdict.version,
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
        .with_subjects(plan.initiator_subject, plan.target_subject)?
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
            return Err(Error::Transport(bee_core::TransportError::PartialDatagram));
        }
        Ok(query)
    }

    pub(crate) fn peering_access_credential_current(&self, request: &AccessRequest, wall: u64, margin: u64) -> bool {
        self.peering_credential_matches(request, wall, margin, false)
    }

    /// 服务级查询只确认至少一个源端口有凭据，不代表任意新流可放行。
    pub(crate) fn peering_credential_matches(
        &self,
        request: &AccessRequest,
        wall: u64,
        margin: u64,
        any_source_port: bool,
    ) -> bool {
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
                let mut candidate = *request;
                if any_source_port {
                    candidate.source_port = credential.source_ports.start;
                }
                credential.expires > wall.saturating_add(margin)
                    && credential.matches_request(&candidate, wall)
                    && credential.check_member_signer(request.target).is_ok()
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
            self.refresh_member_proof(relation, wall, now)?;
            if self.peering_can_issue_purpose(relation, DELEGATION_PURPOSE_MEMBER, wall) {
                let (data, relay) = self
                    .management_state()
                    .and_then(|state| state.member(&self.id(), wall))
                    .map(|member| (member.data, member.relay))
                    .unwrap_or((true, false));
                let relay = relay
                    && (self.management_signer().is_some()
                        || self
                            .peering_issuer_delegation(relation)
                            .and_then(|d| d.scope)
                            .is_none_or(|scope| scope.relay));
                self.peering_prepare_member_credential(relation, data, relay, wall)?;
            } else {
                self.peering_request_member_credential(relation, wall, now)?;
            }
        }
        Ok(())
    }

    fn peering_ensure_access_credential_relayed(
        &mut self,
        request: AccessRequest,
        wall: u64,
        now: u64,
        margin: u64,
    ) -> Result<()> {
        if self.peering_access_credential_current(&request, wall, margin) {
            return Ok(());
        }
        let path_flow = access_path_flow(&request);
        let pinned = self.peering_relation_relay_flow_gateway(request.relation, &path_flow, wall);
        let session = self.peering_relation_relay_session(request.relation, request.target, wall);
        let gateway = match (pinned, session) {
            (Some(gateway), Some((current, _))) if gateway == current => gateway,
            (Some(_), _) => return Err(Error::Rpc(RpcFailure::PeeringNotReady)),
            (None, Some((gateway, _))) => gateway,
            (None, None) => return Ok(()),
        };
        if !self.peering.enforcement.access_requested.begin(request, now)? {
            return Ok(());
        }
        self.peering_ensure_member_credential(request.relation, wall, now)?;
        if self.peering_can_issue_purpose(request.relation, DELEGATION_PURPOSE_ACCESS, wall) {
            let query = self.peering_signed_access_query_bytes(request.relation, request, wall)?;
            self.peering_relation_relay_send_plaintext(request.relation, request.target, gateway, &query, wall, now)
        } else {
            self.peering_request_access_credential_from_service(
                request.relation,
                request,
                AccessQueryRoute::Relayed(gateway),
                wall,
                now,
            )
        }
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
        if !self.peering.enforcement.access_requested.begin(request, now)? {
            return Ok(());
        }
        if self.peering_can_issue_purpose(request.relation, DELEGATION_PURPOSE_ACCESS, wall) {
            self.peering_request_access_credential(request.relation, request, socket, endpoint, wall)?;
        } else {
            self.peering_request_access_credential_from_service(
                request.relation,
                request,
                AccessQueryRoute::Direct { socket, endpoint },
                wall,
                now,
            )?;
        }
        Ok(())
    }

    fn peering_relation_demand_relayed(
        &mut self,
        request: AccessRequest,
        wall: u64,
        now: u64,
        reply: bool,
    ) -> Result<()> {
        let relation = request.relation;
        self.peering_ensure_member_credential(relation, wall, now)?;
        match self.peering_relation_relay_ensure(relation, request.target, request.target_address, wall, now) {
            Ok(()) | Err(Error::Rpc(RpcFailure::PeeringNotReady)) => {}
            Err(error) => return Err(error),
        }
        if !reply {
            self.peering_ensure_access_credential_relayed(request, wall, now, 5)?;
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
            if !reply {
                let _ = self.peering_directory_query_destination(request.target_address, wall);
            }
            return self.peering_relation_demand_relayed(request, wall, now, reply);
        };
        let session_ready = self.peering_relation_session_ready(relation, request.target, wall);
        if self.peering_direct_unhealthy(relation, request.target)
            || !session_ready
                && (self.peering_relation_direct_stalled(relation, request.target, wall)
                    || self
                        .peering_relation_relay_session(relation, request.target, wall)
                        .is_some())
        {
            return self.peering_relation_demand_relayed(request, wall, now, reply);
        }
        self.peering_ensure_member_credential(relation, wall, now)?;
        if !reply && let Err(error) = self.peering_ensure_access_credential(request, socket, endpoint, wall, now, 5) {
            if direct_reachability_failure(&error) {
                self.peering.enforcement.access_requested.remove(&request);
                return self.peering_relation_demand_relayed(request, wall, now, reply);
            }
            return Err(error);
        }
        if !session_ready
            && self
                .peering
                .enforcement
                .relation_wire
                .local_credential(relation, wall)
                .is_some()
        {
            self.peering_relation_note_direct_attempt(relation, request.target, wall);
            match self.peering_relation_connect(relation, request.target, socket, endpoint, wall) {
                Ok(()) | Err(Error::Rpc(RpcFailure::Conflict)) => {}
                Err(error) if direct_reachability_failure(&error) => {
                    self.peering.enforcement.access_requested.remove(&request);
                    return self.peering_relation_demand_relayed(request, wall, now, reply);
                }
                Err(error) => return Err(error),
            }
        }
        if session_ready {
            self.peering_relation_clear_direct_attempt(relation, request.target);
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
        let credential = self.peering_access_credential_current(&request, wall, 5);
        let reply = self
            .peering
            .enforcement
            .flows
            .has_active_reply(PeeringFlowKey::from_request(&request), wall);
        if credential || reply {
            return Ok(true);
        }
        self.peering_relation_demand(request, wall, now)?;
        Ok(false)
    }

    fn peering_renew_active_flows(
        &mut self,
        relation: PeeringRelationId,
        flows: Vec<PeeringFlowKey>,
        wall: u64,
        now: u64,
    ) -> Result<()> {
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
            let credential_current =
                self.peering_access_credential_current(&request, wall, ACCESS_CREDENTIAL_RENEW_BEFORE_SECS);
            if local_is_initiator && !credential_current {
                if flow.protocol == PROTOCOL_TCP {
                    let refresh_target =
                        match self.peering_directory_target_member(relation, flow.target, flow.destination, wall) {
                            Some((member, expires)) => {
                                member.subject.is_guest()
                                    && expires <= wall.saturating_add(ACCESS_CREDENTIAL_RENEW_BEFORE_SECS)
                            }
                            None => true,
                        };
                    if refresh_target {
                        let _ = self.peering_directory_query_destination(flow.destination, wall);
                    }
                }
                let path_flow = PathFlowKey {
                    source: flow.source,
                    destination: flow.destination,
                    source_port: flow.source_port,
                    destination_port: flow.destination_port,
                    protocol: flow.protocol,
                };
                if self
                    .peering_relation_relay_flow_gateway(relation, &path_flow, wall)
                    .is_some()
                {
                    let _ = self.peering_ensure_access_credential_relayed(
                        request,
                        wall,
                        now,
                        ACCESS_CREDENTIAL_RENEW_BEFORE_SECS,
                    );
                } else if let Some((socket, endpoint)) = self.peering_relation_peer_endpoint(relation, peer, wall) {
                    let _ = self.peering_ensure_access_credential(
                        request,
                        socket,
                        endpoint,
                        wall,
                        now,
                        ACCESS_CREDENTIAL_RENEW_BEFORE_SECS,
                    );
                } else {
                    let _ = self.peering_directory_query_destination(flow.destination, wall);
                    let _ = self.peering_ensure_access_credential_relayed(
                        request,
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
            if self
                .peering
                .enforcement
                .flows
                .renew(
                    flow,
                    rule,
                    generation,
                    version,
                    expires,
                    active.association_expires,
                    false,
                    wall,
                )
                .is_ok()
            {
                self.peering_relation_refresh_relayed_flow_pin(
                    relation,
                    flow,
                    expires.min(active.association_expires),
                    wall,
                );
            }
        }
        Ok(())
    }

    /// 用已签发的本侧 PAC1 构造并发送查询；服务返回凭据后由成员自行发出。
    pub(crate) fn peering_send_access_query_relayed(
        &mut self,
        relation: PeeringRelationId,
        request: AccessRequest,
        credential_bytes: Vec<u8>,
        gateway: bee_core::NodeId,
        wall: u64,
        now: u64,
    ) -> Result<()> {
        let query = PeeringAccessQuery::new(relation, request, credential_bytes)?;
        let encoded = query.encode()?;
        if encoded.len() > UDP_ACCESS_MAX {
            return Err(Error::Rpc(RpcFailure::RequestTooLarge));
        }
        self.peering_relation_relay_send_plaintext(relation, request.target, gateway, &encoded, wall, now)
    }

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
            return Err(Error::Transport(bee_core::TransportError::PartialDatagram));
        }
        Ok(query)
    }

    pub(crate) fn access_wire_datagram(
        &mut self,
        socket_index: usize,
        address: SocketAddr,
        bytes: &[u8],
        wall: u64,
        now: u64,
    ) -> Result<()> {
        #[cfg(any(target_os = "linux", windows))]
        {
            let local = self.transports.udp_local(socket_index)?;
            if self.guest_gateway_peer_datagram(local, address, bytes, wall, now)? {
                return Ok(());
            }
        }
        let _ = now;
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
        let local_network = self
            .management_state()
            .ok_or(Error::Rpc(RpcFailure::PolicyUnavailable))?
            .network();
        let supplied_credential =
            query.verify_for_responder_context(remote_root, remote_network, relation, local_network, wall)?;
        if self.management_signer().is_none()
            && self
                .peering_issuer_delegation(relation)
                .is_some_and(|d| d.scope.is_some())
            && query.request.target != self.id()
        {
            return Err(Error::Rpc(RpcFailure::PeeringGrantOutOfScope));
        }
        let subject_group = supplied_credential.subject_group;
        let initiator_subject = supplied_credential.subject_identity;
        let response = {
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
            let target_subject = PeeringSubject::Member(query.request.target);
            if supplied_credential.target_identity != target_subject
                || supplied_credential.subject_identity.id() != query.request.initiator
                || supplied_credential.target_identity.id() != query.request.target
            {
                return Err(Error::Rpc(RpcFailure::PeeringDenied));
            }
            let target_group = target.group.map(|group| group.get());
            let target_info = PeeringSubjectInfo {
                subject: target_subject,
                group: target_group,
                active: true,
            };
            let initiator_info = PeeringSubjectInfo {
                subject: initiator_subject,
                group: subject_group,
                active: true,
            };
            let mut local_request = query.request;
            local_request.direction = AccessDirection::RemoteToLocal;
            let verdict =
                self.peering_authorize_access_request(relation, &local_request, &initiator_info, &target_info, wall)?;
            let address_expires = self
                .peering_member_address_deadline(query.request.target, query.request.target_address, wall)
                .ok_or(Error::Rpc(RpcFailure::PeeringDenied))?;
            let expiry = verdict
                .expires
                .min(target.expires)
                .min(address_expires)
                .min(supplied_credential.expires);
            let local_ports = verdict.ports;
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
                verdict.version,
                wall,
                expiry,
            )?
            .with_subjects(initiator_subject, target_subject)?
            .with_ports(ports.source, ports.destination)?
            .with_subject_group(subject_group)?;
            self.sign_peering_access_credential(credential, relation, wall)?
        };
        // 只有本侧规则也允许该具体请求时才安装对侧凭据，避免保留无法交付的材料。
        self.accept_access_credential(
            supplied_credential,
            remote_network,
            relation,
            remote_root,
            wall,
            super::enforcement::CredentialSource::Negotiated,
        )?;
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
            return Err(Error::Transport(bee_core::TransportError::PartialDatagram));
        }
        Ok(())
    }

    pub(crate) fn access_credential_datagram(&mut self, bytes: &[u8], wall: u64) -> Result<()> {
        let credential = PeeringAccessCredential::decode(bytes)?;
        let relation = credential.relation;
        let (remote_network, remote_root) = self.privacy_relation_remote(relation, wall)?;
        self.accept_access_credential(
            credential,
            remote_network,
            relation,
            remote_root,
            wall,
            super::enforcement::CredentialSource::Negotiated,
        )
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

    fn address_setup(network: u8, node: NodeId, host: u8, pool_byte: u8) -> (Action, Action) {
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
    }

    fn install_member_proof(node: &mut Node, root: &Identity, network: u8, relation: PeeringRelationId) {
        let scope = bee_core::peering::authorization::MemberScope {
            generation: 1,
            version: 1,
            group: None,
            relay: true,
            ipv4: Some([10, network, 0, 1].into()),
            ipv6: None,
        };
        let proof = PeeringIssuerDelegation::sign_member(
            root,
            [network; 6],
            relation,
            node.identity.public(),
            scope,
            WALL - 1,
            WALL + 200,
        )
        .unwrap();
        node.install_peering_issuer_delegation(&proof.encode(), WALL).unwrap();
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
        install_member_proof(&mut a, &root_a, 1, relation);
        install_member_proof(&mut b, &root_b, 2, relation);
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
        a.peering_prepare_member_credential(relation, true, true, WALL + 5)
            .unwrap();
        b.peering_prepare_member_credential(relation, true, true, WALL + 5)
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
        let (a_pool, a_reserve) = address_setup(1, a_id, 1, 1);
        let (b_pool, b_reserve) = address_setup(2, b_id, 1, 2);
        apply_actions(
            &mut a,
            &root_a,
            vec![
                a_pool,
                member(a_id),
                a_reserve,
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
                b_pool,
                member(b_id),
                b_reserve,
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
        install_member_proof(&mut a, &root_a, 1, relation);
        install_member_proof(&mut b, &root_b, 2, relation);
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
        a_bridge.test_discovery_submit(&mut a, &syn, (WALL, 10)).unwrap();
        assert_eq!(a_bridge.stats.discovery_queue.pending, 1);
        let (remote, directory_query) = receive(&mut b);
        assert!(directory_query.starts_with(b"PDQ1"));
        deliver_at_now(&mut b, remote, directory_query, WALL, 20);
        let (from_b, directory_record) = receive(&mut a);
        assert!(directory_record.starts_with(b"PDR1"));
        deliver_at_now(&mut a, from_b, directory_record, WALL, 60);
        assert!(a.peering_directory_cached(relation, WALL + 1).is_some());
        b.peering_material_tick(WALL, 90).unwrap();
        // 目录就绪但尚无业务需求前，不提前签发访问凭据或建立关系会话。
        assert!(a.peering.enforcement.credentials.is_empty());
        assert!(!a.peering_relation_session_ready(relation, b_id, WALL));
        a_bridge.test_discovery_flush(&mut a, (WALL, 110));
        assert_eq!(a_bridge.stats.discovery_queue.pending, 0);
        assert_eq!(a_bridge.stats.relation_queue.pending, 1);

        let (remote, encoded_query) = receive(&mut b);
        assert!(encoded_query.starts_with(b"PAQ1"));
        deliver_at_now(&mut b, remote, encoded_query, WALL, 120);
        let (from_b, response) = receive(&mut a);
        assert!(response.starts_with(b"PAC1"));
        deliver_at_now(&mut a, from_b, response, WALL, 150);
        let (remote, first) = receive(&mut b);
        assert!(first.starts_with(b"RLH1"));
        deliver_at_now(&mut b, remote, first, WALL, 190);
        let (from_b, second) = receive(&mut a);
        assert!(second.starts_with(b"RLH1"));
        deliver_at_now(&mut a, from_b, second, WALL, 220);
        let (remote, third) = receive(&mut b);
        assert!(third.starts_with(b"RLH1"));
        deliver_at_now(&mut b, remote, third, WALL, 250);
        assert!(a.peering_relation_session_ready(relation, b_id, WALL));
        assert!(b.peering_relation_session_ready(relation, a_id, WALL));

        a_bridge.test_relation_flush(&mut a, (WALL, 310));
        assert_eq!(a_bridge.stats.relation_queue.total_wait_ms, 300);
        assert_eq!(a_bridge.stats.queued_packets, 0);
        assert_eq!(a_bridge.stats.queued_retained_bytes, 0);
        assert_eq!(a_bridge.stats.relation_queue.pending, 0);
        assert_eq!(a_bridge.stats.relation_queue.sent, 1);
        let (remote, frame) = receive(&mut b);
        assert!(frame.starts_with(b"RLT1"));
        deliver_at_now(&mut b, remote, frame, WALL, 320);
        b_bridge.test_relation_receive(&mut b, (WALL, 330)).unwrap();
        let mut packet_buf = [0u8; 1500];
        let length = b_tun.recv(&mut packet_buf).unwrap();
        assert_eq!(&packet_buf[..length], syn.as_slice());

        // 访问凭据到期前按活跃流续签；连续续签让空闲 TCP 关联跨过旧凭据截止时间。
        a.peering_material_tick(WALL + 20, 500).unwrap();
        let (remote, encoded_query) = receive(&mut b);
        assert!(encoded_query.starts_with(b"PAQ1"));
        deliver_at_now(&mut b, remote, encoded_query, WALL + 20, 500);
        let (from_b, response) = receive(&mut a);
        assert!(response.starts_with(b"PAC1"));
        deliver_at_now(&mut a, from_b, response, WALL + 20, 500);
        a.peering_material_tick(WALL + 21, 600).unwrap();
        b.peering_material_tick(WALL + 21, 600).unwrap();
        let data = tcp_packet([10, 1, 0, 1], [10, 2, 0, 1], 30000, 8443, 0x18, 20, 11);
        a_bridge.test_relation_send(&mut a, &data, (WALL + 40, 800)).unwrap();
        let (remote, frame) = receive(&mut b);
        deliver_at_now(&mut b, remote, frame, WALL + 40, 800);
        b_bridge.test_relation_receive(&mut b, (WALL + 40, 800)).unwrap();
        let length = b_tun.recv(&mut packet_buf).unwrap();
        assert_eq!(&packet_buf[..length], data.as_slice());

        // 加密探测给出真实 RTT、丢包和可承载 MTU，公共控制器据此过滤过大报文。
        a.peering_paths_tick(relation, WALL + 41, 1_000).unwrap();
        let (remote, probe) = receive(&mut b);
        assert!(probe.starts_with(b"RLT1"));
        deliver_at_now(&mut b, remote, probe, WALL + 41, 1_100);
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
        let expected_mtu = a.peering_probe_packet_size(0, bee_core::packetizer::RELATION_TRANSPORT_OVERHEAD, u16::MAX);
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
        let oversized_selected = a.peering_path_select(flow.destination, flow, oversized, WALL + 45, 5_000);
        assert!(
            matches!(
                oversized_selected,
                Err(bee_core::Error::Transport(bee_core::TransportError::PathMtuExceeded))
            ),
            "packets above measured path MTU must fail fast: {oversized_selected:?} mtu={expected_mtu}"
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
