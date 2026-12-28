//! 本网授权签发服务：服务端处理成员材料申请，客户端向服务节点申请并安装材料。
//!
//! 治理根根据已提交的成员和地址事实签发自用证明。服务委派只能按用途提供短期材料，
//! 不能签发新的委派。申请由成员身份签名，接收时按本地关系、撤销水位和期限复核。

use crate::Node;
use crate::management::sync::Message;
use bee_core::{
    Error, NodeId, Result, RpcFailure,
    identity::Identity,
    management::{DISCOVERY_FIELDS_ALL, RelayPolicyRole},
    peering::{
        authorization::{
            AccessDecision, AccessDirection, AccessRequest, DELEGATION_PURPOSE_ACCESS, DELEGATION_PURPOSE_DISCOVERY,
            DELEGATION_PURPOSE_MEMBER, DELEGATION_PURPOSE_RELAY, PeeringAccessCredential, PeeringMemberInfo,
            PeeringRelationId, PeeringSubject, PeeringSubjectInfo, RevocationPurpose, effective_access_ports_subject,
            evaluate_access_subject, select_effective_ports,
        },
        discovery::DirectoryQuery,
        privacy_relay::RelayCredential,
        relation_link::PeeringMemberCredential,
        service::{
            AccessIntent, DirectoryIntent, PEERING_SERVICE_BAD_REQUEST, PEERING_SERVICE_DENIED,
            PEERING_SERVICE_ENDPOINT_LIMIT, PEERING_SERVICE_OK, PEERING_SERVICE_RATE_LIMITED,
            PEERING_SERVICE_UNAVAILABLE, PeeringServiceKind, PeeringServiceRendezvous, PeeringServiceRequest,
            PeeringServiceResponse, RelayIntent,
        },
    },
};
use std::collections::BTreeMap;
use std::net::SocketAddr;

const PENDING_LIMIT: usize = 32;
const PENDING_TTL_SECS: u64 = 15;
const SERVICE_RETRY_SECS: u64 = 5;
const PEER_WINDOW_SECS: u64 = 5;
const PEER_REQUEST_LIMIT: u32 = 32;
const PEER_TABLE_LIMIT: usize = 64;
const SERVICE_PEER_FANOUT: usize = 8;

pub(crate) enum AccessQueryRoute {
    Direct { socket: usize, endpoint: SocketAddr },
    Forwarded(NodeId),
    Relayed(NodeId),
}

#[derive(Default)]
pub(crate) struct ServiceState {
    pending: BTreeMap<[u8; 16], PendingRequest>,
    peer_requests: BTreeMap<NodeId, (u64, u32)>,
    last_request: BTreeMap<(PeeringRelationId, PeeringServiceKind, Vec<u8>), u64>,
}

pub(crate) enum PendingServiceContext {
    Member,
    Access {
        request: AccessRequest,
        route: AccessQueryRoute,
    },
    Relay {
        provider: NodeId,
        socket: usize,
        endpoint: SocketAddr,
        holder: Box<Identity>,
    },
    Directory {
        intent: DirectoryIntent,
    },
}

struct PendingRequest {
    kind: PeeringServiceKind,
    relation: PeeringRelationId,
    body: Vec<u8>,
    expires: u64,
    context: PendingServiceContext,
}

impl ServiceState {
    fn prune(&mut self, wall: u64) {
        self.pending.retain(|_, pending| pending.expires > wall);
        self.peer_requests
            .retain(|_, (started, _)| wall.saturating_sub(*started) < PEER_WINDOW_SECS);
        self.last_request.retain(|_, at| wall.saturating_sub(*at) < 60);
    }

    fn pending_for(&self, relation: PeeringRelationId, kind: PeeringServiceKind, wall: u64) -> bool {
        self.pending
            .values()
            .any(|pending| pending.relation == relation && pending.kind == kind && pending.expires > wall)
    }

    pub(crate) fn revoke_relation(&mut self, relation: PeeringRelationId) {
        self.pending.retain(|_, pending| pending.relation != relation);
        self.last_request.retain(|(entry, _, _), _| *entry != relation);
    }

    pub(crate) fn revoke_pending(&mut self, relation: PeeringRelationId) {
        self.pending.retain(|_, pending| pending.relation != relation);
        self.last_request.retain(|(entry, _, _), _| *entry != relation);
    }
}

#[cfg(any(target_os = "linux", windows))]
fn service_error_status(error: &Error) -> u8 {
    match error {
        Error::Rpc(
            RpcFailure::PeeringDenied
            | RpcFailure::PeeringMemberInactive
            | RpcFailure::PeeringRelayDenied
            | RpcFailure::PeeringGrantOutOfScope
            | RpcFailure::PeeringRevoked
            | RpcFailure::PeeringSessionExpired
            | RpcFailure::PeeringIssuerNotDelegated
            | RpcFailure::PeeringDelegationExpired,
        ) => PEERING_SERVICE_DENIED,
        Error::Rpc(
            RpcFailure::PolicyUnavailable
            | RpcFailure::PeeringBadView
            | RpcFailure::NotFound
            | RpcFailure::ManagementUnavailable,
        ) => PEERING_SERVICE_UNAVAILABLE,
        Error::Rpc(RpcFailure::RateLimited | RpcFailure::ResourceExhausted | RpcFailure::ManagementQueueFull) => {
            PEERING_SERVICE_RATE_LIMITED
        }
        _ => PEERING_SERVICE_BAD_REQUEST,
    }
}

#[cfg(any(target_os = "linux", windows))]
impl super::enforcement::EnforcementState {
    /// 处理已认证成员在管理控制路径上提交的签发请求；失败按受限分类返回。
    pub(crate) fn answer_peering_service_request(
        &mut self,
        issuer: super::issuer::ServiceIssuer<'_>,
        generations: &[Option<u64>],
        peer: NodeId,
        request: &PeeringServiceRequest,
        wall: u64,
    ) -> Result<PeeringServiceResponse> {
        if request.requester != peer {
            return Err(Error::Rpc(RpcFailure::NotAuthorized));
        }
        request.validate()?;
        let issuer = issuer.with_delegation(self.issuer_delegations.get(&request.relation));
        if issuer.member_only() {
            return Ok(PeeringServiceResponse::error(request.kind, PEERING_SERVICE_DENIED));
        }
        self.service.prune(wall);
        let (started, count) = self.service.peer_requests.get(&peer).copied().unwrap_or((wall, 0));
        let (started, count) = if wall.saturating_sub(started) >= PEER_WINDOW_SECS {
            (wall, 0)
        } else {
            (started, count)
        };
        if count >= PEER_REQUEST_LIMIT
            || !self.service.peer_requests.contains_key(&peer) && self.service.peer_requests.len() >= PEER_TABLE_LIMIT
        {
            return Ok(PeeringServiceResponse::error(
                request.kind,
                PEERING_SERVICE_RATE_LIMITED,
            ));
        }
        self.service.peer_requests.insert(peer, (started, count + 1));
        let service = Issuance {
            issuer,
            floors: &self.floors,
        };
        let result = match request.kind {
            PeeringServiceKind::MemberCredential => {
                service.issue_service_member_credential(&self.endpoints, generations, peer, request, wall)
            }
            PeeringServiceKind::AccessCredential => {
                service.issue_service_access_credential(&mut self.directory, peer, request, wall)
            }
            PeeringServiceKind::RelayCredential => service.issue_service_relay_credential(peer, request, wall),
            PeeringServiceKind::DirectoryQuery => {
                service.issue_service_directory_query(&mut self.endpoints, generations, peer, request, wall)
            }
        };
        match result {
            Ok((material, endpoints)) => {
                let rendezvous = self.privacy.rendezvous_controls.get(&request.relation).map(|control| {
                    let key: [u8; 32] = *control.key.to_bytes();
                    PeeringServiceRendezvous {
                        endpoint: control.service_address,
                        key,
                    }
                });
                PeeringServiceResponse::ok(request.kind, material, endpoints)?.with_rendezvous(rendezvous)
            }
            Err(error) => Ok(PeeringServiceResponse::error(
                request.kind,
                service_error_status(&error),
            )),
        }
    }
}
#[cfg(any(target_os = "linux", windows))]
struct Issuance<'a> {
    issuer: super::issuer::ServiceIssuer<'a>,
    floors: &'a bee_core::peering::authorization::PeeringAuthorizationFloor,
}
#[cfg(any(target_os = "linux", windows))]
impl Issuance<'_> {
    fn issue_service_member_credential(
        &self,
        endpoints: &super::endpoints::EndpointStore,
        generations: &[Option<u64>],
        requester: NodeId,
        request: &PeeringServiceRequest,
        wall: u64,
    ) -> Result<(Vec<u8>, Vec<SocketAddr>)> {
        let relation = request.relation;
        if !self.issuer.can_issue(DELEGATION_PURPOSE_MEMBER) {
            return Err(Error::Rpc(RpcFailure::PeeringIssuerNotDelegated));
        }
        let holder_noise = request.member_noise()?;
        if let Some(proof) = self.issuer.issue_member_proof(self.floors, request.requester_public)? {
            let endpoints = endpoints
                .select_publishable(relation, wall, generations, PEERING_SERVICE_ENDPOINT_LIMIT)
                .into_iter()
                .map(|(_, endpoint)| endpoint)
                .collect();
            return Ok((proof.encode(), endpoints));
        }
        let (network, generation, group, data, relay, expires) = {
            let state = self.issuer.state();
            let entry = state
                .peering_relation(&relation.bytes())
                .filter(|entry| entry.relation.active_at(wall))
                .ok_or(Error::Rpc(RpcFailure::PeeringDenied))?;
            if entry.relation.id(state.network(), state.root()).ok() != Some(relation) {
                return Err(Error::Rpc(RpcFailure::PeeringDenied));
            }
            let member = state
                .member(&requester, wall)
                .filter(|member| member.data || member.relay)
                .ok_or(Error::Rpc(RpcFailure::PeeringMemberInactive))?;
            let deadline = self.issuer.deadline(DELEGATION_PURPOSE_MEMBER)?;
            let expires = wall
                .saturating_add(60)
                .min(entry.relation.expires)
                .min(member.expires)
                .min(deadline);
            if expires <= wall {
                return Err(Error::Rpc(RpcFailure::PeeringSessionExpired));
            }
            (
                state.network(),
                entry.relation.generation,
                member.group.map(|group| group.get()),
                member.data,
                member.relay,
                expires,
            )
        };
        let mut purposes = Vec::new();
        if data {
            purposes.push(RevocationPurpose::Access);
        }
        if relay {
            purposes.push(RevocationPurpose::Relay);
        }
        let version = self
            .floors
            .minimum_version(relation, network, generation, &purposes)
            .ok_or(Error::Rpc(RpcFailure::PeeringRevoked))?;
        let credential = PeeringMemberCredential::new_public(
            relation,
            network,
            requester,
            request.requester_public,
            holder_noise,
            group,
            data,
            relay,
            generation,
            version,
            wall,
            expires,
        )?;
        let credential = self.issuer.sign_member_credential(credential)?;
        Ok((credential.encode()?, Vec::new()))
    }

    fn issue_service_access_credential(
        &self,
        directory: &mut bee_core::peering::discovery::DirectoryCache<bee_core::peering::discovery::DirectoryRecord>,
        requester: NodeId,
        request: &PeeringServiceRequest,
        wall: u64,
    ) -> Result<(Vec<u8>, Vec<SocketAddr>)> {
        let relation = request.relation;
        let intent = request.access_intent()?;
        if !self.issuer.can_issue(DELEGATION_PURPOSE_ACCESS) {
            return Err(Error::Rpc(RpcFailure::PeeringIssuerNotDelegated));
        }
        use bee_core::peering::{authorization::PeeringPurpose, discovery::DirectoryCacheKey};
        let state = self.issuer.state();
        let entry = state
            .peering_relation(&relation.bytes())
            .ok_or(Error::Rpc(RpcFailure::PeeringBadView))?;
        if !entry.relation.active_at(wall) {
            directory.clear_relation(relation);
            return Err(Error::Rpc(RpcFailure::PeeringBadView));
        }
        let key = DirectoryCacheKey {
            relation,
            relation_generation: entry.relation.generation,
            relation_op: entry.op,
            requester: self.issuer.local_id(),
            purpose: PeeringPurpose::Discovery,
            policy_op: state
                .peering_discovery(&relation.bytes())
                .map_or(bee_core::management::OpId::NONE, |p| p.op),
        };
        let record = directory
            .get(&key, wall)
            .flatten()
            .ok_or(Error::Rpc(RpcFailure::PeeringBadView))?;
        let target_entry = record
            .members
            .iter()
            .find(|member| member.node == intent.target && member.addresses.contains(&intent.target_address))
            .ok_or(Error::Rpc(RpcFailure::PeeringDenied))?;
        let target_group = target_entry.group;
        let target_subject = target_entry.subject;
        if target_subject.id() != intent.target {
            return Err(Error::Rpc(RpcFailure::PeeringDenied));
        }
        let credential = {
            let state = self.issuer.state();
            let entry = state
                .peering_relation(&relation.bytes())
                .filter(|entry| entry.relation.active_at(wall))
                .ok_or(Error::Rpc(RpcFailure::PeeringDenied))?;
            if entry.relation.id(state.network(), state.root()).ok() != Some(relation) {
                return Err(Error::Rpc(RpcFailure::PeeringDenied));
            }
            let member = state
                .member(&requester, wall)
                .filter(|member| member.data)
                .ok_or(Error::Rpc(RpcFailure::PeeringMemberInactive))?;
            let source_expires = state
                .iter_claims()
                .find(|claim| {
                    claim.node == requester
                        && claim.address == intent.source_address
                        && claim.kind != bee_core::management::AddressClaimKind::Guest
                        && claim.valid_until > wall
                })
                .ok_or(Error::Rpc(RpcFailure::PeeringDenied))?
                .valid_until;
            let access_request = AccessRequest {
                relation,
                direction: AccessDirection::LocalToRemote,
                initiator: requester,
                target: intent.target,
                initiator_address: intent.source_address,
                target_address: intent.target_address,
                protocol: intent.protocol,
                source_port: intent.source_port,
                destination_port: intent.destination_port,
            };
            let initiator_subject = PeeringSubject::Member(requester);
            let initiator_info = PeeringSubjectInfo {
                subject: initiator_subject,
                group: member.group.map(|group| group.get()),
                active: true,
            };
            let target_info = PeeringSubjectInfo {
                subject: target_subject,
                group: target_group,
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
            } = evaluate_access_subject(
                rules.iter().copied(),
                &access_request,
                &initiator_info,
                &target_info,
                wall,
            )
            else {
                return Err(Error::Rpc(RpcFailure::PeeringDenied));
            };
            let effective = effective_access_ports_subject(
                rules.iter().copied(),
                &access_request,
                &initiator_info,
                &target_info,
                wall,
            );
            let ports = select_effective_ports(&effective, intent.source_port, intent.destination_port)
                .ok_or(Error::Rpc(RpcFailure::PeeringDenied))?;
            let deadline = self.issuer.deadline(DELEGATION_PURPOSE_ACCESS)?;
            let expires = wall
                .saturating_add(60)
                .min(rule_expires)
                .min(entry.relation.expires)
                .min(member.expires)
                .min(source_expires)
                .min(record.expires)
                .min(deadline);
            if expires <= wall {
                return Err(Error::Rpc(RpcFailure::PeeringSessionExpired));
            }
            let minimum = self
                .floors
                .minimum_version(
                    relation,
                    state.network(),
                    entry.relation.generation,
                    &[RevocationPurpose::Access],
                )
                .ok_or(Error::Rpc(RpcFailure::PeeringRevoked))?;
            let version = version.max(minimum);
            PeeringAccessCredential::new(
                relation,
                state.network(),
                &access_request,
                entry.relation.generation,
                version,
                wall,
                expires,
            )?
            .with_subjects(initiator_subject, target_subject)?
            .with_ports(ports.source, ports.destination)?
            .with_subject_group(member.group.map(|group| group.get()))?
        };
        let credential = self.issuer.sign_access_credential(credential)?;
        Ok((credential.encode()?, Vec::new()))
    }

    fn issue_service_relay_credential(
        &self,
        requester: NodeId,
        request: &PeeringServiceRequest,
        wall: u64,
    ) -> Result<(Vec<u8>, Vec<SocketAddr>)> {
        let relation = request.relation;
        let intent = request.relay_intent()?;
        if !self.issuer.can_issue(DELEGATION_PURPOSE_RELAY) {
            return Err(Error::Rpc(RpcFailure::PeeringIssuerNotDelegated));
        }
        let credential = {
            let state = self.issuer.state();
            let entry = state
                .peering_relation(&relation.bytes())
                .filter(|entry| entry.relation.active_at(wall))
                .ok_or(Error::Rpc(RpcFailure::PeeringDenied))?;
            if entry.relation.id(state.network(), state.root()).ok() != Some(relation) {
                return Err(Error::Rpc(RpcFailure::PeeringDenied));
            }
            let member = state
                .member(&requester, wall)
                .filter(|member| member.relay)
                .ok_or(Error::Rpc(RpcFailure::PeeringRelayDenied))?;
            let member_info = PeeringMemberInfo {
                node: requester,
                group: member.group.map(|group| group.get()),
                active: true,
            };
            let provider_info = PeeringMemberInfo {
                node: intent.provider,
                group: None,
                active: true,
            };
            let borrow = state
                .peering_relay_policy(&relation.bytes(), RelayPolicyRole::Borrow)
                .map(|entry| &entry.policy)
                .filter(|policy| {
                    policy.enabled
                        && (policy.valid_until == u64::MAX || policy.valid_until > wall)
                        && policy.members.matches(&member_info)
                        && policy.providers.matches(&provider_info)
                })
                .ok_or(Error::Rpc(RpcFailure::PeeringRelayDenied))?;
            let resources = state
                .peering_resources(&relation.bytes())
                .map(|entry| &entry.policy)
                .filter(|policy| {
                    policy.enabled
                        && policy.relay_forward
                        && (policy.valid_until == u64::MAX || policy.valid_until > wall)
                })
                .ok_or(Error::Rpc(RpcFailure::PeeringRelayDenied))?;
            let max_circuits = borrow.max_circuits.min(resources.max_circuits);
            let max_pending = borrow.max_pending.min(resources.max_pending);
            let max_bytes_per_sec = borrow.max_bytes_per_sec.min(resources.max_bytes_per_sec);
            if max_circuits == 0 || max_bytes_per_sec == 0 {
                return Err(Error::Rpc(RpcFailure::PeeringRelayDenied));
            }
            let deadline = self.issuer.deadline(DELEGATION_PURPOSE_RELAY)?;
            let expires = wall
                .saturating_add(120)
                .min(borrow.valid_until)
                .min(resources.valid_until)
                .min(member.expires)
                .min(entry.relation.expires)
                .min(deadline);
            if expires <= wall {
                return Err(Error::Rpc(RpcFailure::PeeringRelayDenied));
            }
            let minimum = self
                .floors
                .minimum_version(
                    relation,
                    state.network(),
                    entry.relation.generation,
                    &[RevocationPurpose::Relay],
                )
                .ok_or(Error::Rpc(RpcFailure::PeeringRevoked))?;
            let version = borrow.version.max(minimum);
            RelayCredential::new_public(
                relation,
                state.network(),
                intent.provider,
                intent.holder_public,
                intent.holder_noise,
                entry.relation.generation,
                version,
                max_circuits,
                max_pending,
                max_bytes_per_sec,
                wall,
                expires,
            )?
        };
        let credential = self.issuer.sign_relay_credential(credential)?;
        Ok((credential.encode()?, Vec::new()))
    }

    fn issue_service_directory_query(
        &self,
        endpoints: &mut super::endpoints::EndpointStore,
        generations: &[Option<u64>],
        requester: NodeId,
        request: &PeeringServiceRequest,
        wall: u64,
    ) -> Result<(Vec<u8>, Vec<SocketAddr>)> {
        let relation = request.relation;
        let intent = request.directory_intent()?;
        if !self.issuer.can_issue(DELEGATION_PURPOSE_DISCOVERY) {
            return Err(Error::Rpc(RpcFailure::PeeringIssuerNotDelegated));
        }
        if intent.fields == 0 || intent.fields & !DISCOVERY_FIELDS_ALL != 0 {
            return Err(Error::Rpc(RpcFailure::InvalidArgument));
        }

        endpoints.prune(relation, wall, generations);
        let (network, group, expires, endpoints) = {
            let state = self.issuer.state();
            let entry = state
                .peering_relation(&relation.bytes())
                .filter(|entry| entry.relation.active_at(wall))
                .ok_or(Error::Rpc(RpcFailure::PeeringDenied))?;
            if entry.relation.id(state.network(), state.root()).ok() != Some(relation) {
                return Err(Error::Rpc(RpcFailure::PeeringDenied));
            }
            let member = state
                .member(&requester, wall)
                .filter(|member| member.data)
                .ok_or(Error::Rpc(RpcFailure::PeeringMemberInactive))?;
            let deadline = self.issuer.deadline(DELEGATION_PURPOSE_DISCOVERY)?;
            let expires = wall
                .saturating_add(60)
                .min(entry.relation.expires)
                .min(member.expires)
                .min(deadline);
            if expires <= wall {
                return Err(Error::Rpc(RpcFailure::PeeringSessionExpired));
            }
            let endpoints = endpoints
                .select_publishable(relation, wall, generations, PEERING_SERVICE_ENDPOINT_LIMIT)
                .into_iter()
                .map(|(_, endpoint)| endpoint)
                .collect::<Vec<_>>();
            if endpoints.is_empty() {
                return Err(Error::Rpc(RpcFailure::PeeringBadView));
            }
            (
                state.network(),
                member.group.map(|group| group.get()),
                expires,
                endpoints,
            )
        };
        let query = DirectoryQuery::new(
            relation,
            network,
            requester,
            group,
            intent.fields,
            intent.list,
            intent.target,
            wall,
            expires,
        )?;
        let query = self.issuer.sign_directory_query(query)?;
        Ok((query.encode()?, endpoints))
    }
}
#[cfg(any(target_os = "linux", windows))]
impl Node {
    /// 向当前可用的管理直邻广播受签名的材料申请；同一关系与用途合并挂起请求。
    fn peering_service_send(
        &mut self,
        relation: PeeringRelationId,
        request: PeeringServiceRequest,
        context: PendingServiceContext,
        wall: u64,
        now: u64,
    ) -> Result<Option<[u8; 16]>> {
        let kind = request.kind;
        let body = request.body.clone();
        let request_key = (relation, kind, body.clone());
        self.peering.enforcement.service.prune(wall);
        if self
            .peering
            .enforcement
            .service
            .last_request
            .get(&request_key)
            .is_some_and(|at| wall.saturating_sub(*at) < SERVICE_RETRY_SECS)
        {
            return Ok(None);
        }
        let encoded = request.encode()?;
        let peers = self.peering_service_peers(wall, now);
        if peers.is_empty() {
            return Ok(None);
        }
        // 同一关系、用途与请求内容只保留最新一次尝试；旧响应被忽略，失败或错误响应不会阻止重试。
        self.peering
            .enforcement
            .service
            .pending
            .retain(|_, pending| pending.relation != relation || pending.kind != kind || pending.body != body);
        if self.peering.enforcement.service.pending.len() >= PENDING_LIMIT {
            return Ok(None);
        }
        let mut request_id = bee_core::random::<16>()?;
        while request_id == [0; 16] || self.peering.enforcement.service.pending.contains_key(&request_id) {
            request_id = bee_core::random::<16>()?;
        }
        self.peering.enforcement.service.pending.insert(
            request_id,
            PendingRequest {
                kind,
                relation,
                body,
                expires: wall.saturating_add(PENDING_TTL_SECS),
                context,
            },
        );
        let mut queued = false;
        for peer in peers.iter().copied().take(SERVICE_PEER_FANOUT) {
            let message = Message::PeeringServiceRequest {
                request_id,
                request: encoded.clone(),
            };
            if self.queue_peering_service_message(peer, message).is_ok() {
                queued = true;
            }
        }
        if !queued {
            self.peering.enforcement.service.pending.remove(&request_id);
            return Ok(None);
        }
        self.peering.enforcement.service.last_request.insert(request_key, wall);
        Ok(Some(request_id))
    }

    /// 选择可发送签发请求的直邻：已声明治理同步能力，或邻居记录尚未同步但已认证的成员。
    fn peering_service_peers(&self, wall: u64, now: u64) -> Vec<NodeId> {
        let Some(enrollment) = self.enrollment.as_ref() else {
            return Vec::new();
        };
        self.session_engine
            .hop_preferred
            .keys()
            .filter(|peer| {
                self.check_member_lease(**peer, now, false).is_ok()
                    && match enrollment.autonomy.topology.node_features(peer, wall, now) {
                        Some(features) => features & crate::management::FEATURE != 0,
                        None => true,
                    }
            })
            .copied()
            .take(SERVICE_PEER_FANOUT)
            .collect()
    }

    pub(crate) fn peering_request_member_credential(
        &mut self,
        relation: PeeringRelationId,
        wall: u64,
        now: u64,
    ) -> Result<()> {
        let request = PeeringServiceRequest::member(&self.identity, relation)?;
        let _ = self.peering_service_send(relation, request, PendingServiceContext::Member, wall, now)?;
        Ok(())
    }

    pub(crate) fn peering_request_directory_query(
        &mut self,
        relation: PeeringRelationId,
        fields: u8,
        list: bool,
        target: Option<NodeId>,
        wall: u64,
        now: u64,
    ) -> Result<()> {
        let intent = DirectoryIntent { fields, list, target };
        let request = PeeringServiceRequest::directory(&self.identity, relation, &intent)?;
        let _ = self.peering_service_send(
            relation,
            request,
            PendingServiceContext::Directory { intent },
            wall,
            now,
        )?;
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn peering_request_access_credential_from_service(
        &mut self,
        relation: PeeringRelationId,
        request: AccessRequest,
        route: AccessQueryRoute,
        wall: u64,
        now: u64,
    ) -> Result<()> {
        let intent = AccessIntent {
            source_address: request.initiator_address,
            target: request.target,
            target_address: request.target_address,
            protocol: request.protocol,
            source_port: request.source_port,
            destination_port: request.destination_port,
        };
        let service_request = PeeringServiceRequest::access(&self.identity, relation, &intent)?;
        let _ = self.peering_service_send(
            relation,
            service_request,
            PendingServiceContext::Access { request, route },
            wall,
            now,
        )?;
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn peering_request_relay_credential(
        &mut self,
        relation: PeeringRelationId,
        provider: NodeId,
        socket: usize,
        endpoint: SocketAddr,
        wall: u64,
        now: u64,
    ) -> Result<bool> {
        if self
            .peering
            .enforcement
            .service
            .pending_for(relation, PeeringServiceKind::RelayCredential, wall)
        {
            return Ok(false);
        }
        let holder = Identity::generate()?;
        let intent = RelayIntent {
            provider,
            holder_public: holder.public(),
            holder_noise: holder.noise_public(),
        };
        let request = PeeringServiceRequest::relay(&self.identity, relation, &intent)?;
        let sent = self
            .peering_service_send(
                relation,
                request,
                PendingServiceContext::Relay {
                    provider,
                    socket,
                    endpoint,
                    holder: Box::new(holder),
                },
                wall,
                now,
            )?
            .is_some();
        Ok(sent)
    }

    fn accept_service_endpoints(
        &mut self,
        relation: PeeringRelationId,
        endpoints: &[SocketAddr],
        wall: u64,
    ) -> Vec<(usize, SocketAddr)> {
        let mut targets = Vec::with_capacity(endpoints.len());
        for endpoint in endpoints.iter().copied() {
            let Some((socket, _)) = self.transports.udp_local_for_family(endpoint.is_ipv6()) else {
                continue;
            };
            let Some(socket_io) = self.transports.sockets.get(socket) else {
                continue;
            };
            let generation = socket_io.generation();
            let expires = wall.saturating_add(super::endpoints::SERVICE_HINT_TTL_SECS);
            if self
                .peering
                .enforcement
                .endpoints
                .add_service(relation, socket, endpoint, generation, expires, wall)
                .is_err()
            {
                continue;
            }
            targets.push((socket, endpoint));
        }
        targets
    }
}
#[cfg(any(target_os = "linux", windows))]
pub(crate) struct ServiceEffect {
    relation: PeeringRelationId,
    action: ServiceAction,
}
#[cfg(any(target_os = "linux", windows))]
enum ServiceAction {
    Member {
        relay: Option<bool>,
        response: PeeringServiceResponse,
    },
    Access {
        request: AccessRequest,
        route: AccessQueryRoute,
        material: Vec<u8>,
    },
    Relay {
        holder: Box<Identity>,
        credential: Box<RelayCredential>,
        socket: usize,
        endpoint: SocketAddr,
    },
    Directory {
        query: Box<DirectoryQuery>,
        response: PeeringServiceResponse,
    },
}
#[cfg(any(target_os = "linux", windows))]
impl ServiceState {
    pub(crate) fn receive_peering_service_response(
        &mut self,
        request_id: [u8; 16],
        encoded: &[u8],
        wall: u64,
    ) -> Result<Option<MatchedResponse>> {
        let response = PeeringServiceResponse::decode(encoded)?;
        self.prune(wall);
        let Some(pending) = self.pending.get(&request_id) else {
            return Ok(None);
        };
        if pending.kind != response.kind || response.status != PEERING_SERVICE_OK {
            return Ok(None);
        }
        let pending = self.pending.remove(&request_id).expect("checked pending request");
        Ok(Some(MatchedResponse { pending, response }))
    }
}
#[cfg(any(target_os = "linux", windows))]
pub(crate) struct MatchedResponse {
    pending: PendingRequest,
    response: PeeringServiceResponse,
}
#[cfg(any(target_os = "linux", windows))]
impl MatchedResponse {
    pub(crate) fn validate(
        self,
        state: &bee_core::management::State,
        local: NodeId,
        floors: &bee_core::peering::authorization::PeeringAuthorizationFloor,
        delegations: &BTreeMap<PeeringRelationId, bee_core::peering::authorization::PeeringIssuerDelegation>,
        wall: u64,
    ) -> Result<ServiceEffect> {
        let Self { pending, response } = self;
        let relation = pending.relation;
        let action = match pending.context {
            PendingServiceContext::Member => {
                let relay = if response.material.starts_with(b"PID1") {
                    let proof = bee_core::peering::authorization::PeeringIssuerDelegation::decode(&response.material)?;
                    let scope = proof.scope.ok_or(Error::Rpc(RpcFailure::PeeringGrantOutOfScope))?;

                    if proof.relation != relation {
                        return Err(Error::Rpc(RpcFailure::PeeringDenied));
                    }
                    if let Some(current) = delegations.get(&relation)
                        && current.expires > wall
                        && current.scope.is_none_or(|old| {
                            (old.generation, old.version, current.not_before)
                                > (scope.generation, scope.version, proof.not_before)
                        })
                    {
                        return Err(Error::Rpc(RpcFailure::PeeringStaleGrant));
                    }
                    Some(scope.relay)
                } else {
                    let credential = PeeringMemberCredential::decode(&response.material)?;
                    if credential.relation != relation {
                        return Err(Error::Rpc(RpcFailure::PeeringDenied));
                    }
                    None
                };
                ServiceAction::Member { relay, response }
            }
            PendingServiceContext::Access { request, route } => {
                let credential = PeeringAccessCredential::decode(&response.material)?;
                let (network, root, generation) = {
                    let entry = state
                        .peering_relation(&relation.bytes())
                        .filter(|entry| entry.relation.active_at(wall))
                        .ok_or(Error::Rpc(RpcFailure::PeeringDenied))?;
                    (state.network(), state.root(), entry.relation.generation)
                };
                credential.verify_for_network(network, relation, root, wall)?;
                credential.check_member_signer(local)?;
                if credential.subject != local
                    || credential.generation != generation
                    || !credential.matches_request(&request, wall)
                    || !floors.permits(
                        relation,
                        network,
                        RevocationPurpose::Access,
                        credential.generation,
                        credential.policy_version,
                    )
                {
                    return Err(Error::Rpc(RpcFailure::PeeringDenied));
                }
                ServiceAction::Access {
                    request,
                    route,
                    material: response.material,
                }
            }
            PendingServiceContext::Relay {
                provider,
                socket,
                endpoint,
                holder,
            } => {
                let credential = RelayCredential::decode(&response.material)?;
                let (network, root) = (state.network(), state.root());
                if credential.provider != provider
                    || credential.holder_public != holder.public()
                    || credential.holder_noise != holder.noise_public()
                {
                    return Err(Error::Rpc(RpcFailure::PeeringRelayDenied));
                }
                credential.verify_for_provider(root, network, relation, provider, wall)?;
                ServiceAction::Relay {
                    holder,
                    credential: Box::new(credential),
                    socket,
                    endpoint,
                }
            }
            PendingServiceContext::Directory { intent } => {
                let query = DirectoryQuery::decode(&response.material)?;
                let network = state.network();
                if query.relation != relation
                    || query.requester != local
                    || query.requester_network != network
                    || query.fields != intent.fields
                    || query.list != intent.list
                    || query.target != intent.target
                {
                    return Err(Error::Rpc(RpcFailure::PeeringDenied));
                }
                if response.endpoints.is_empty() {
                    return Err(Error::Rpc(RpcFailure::PeeringBadView));
                }
                ServiceAction::Directory {
                    query: Box::new(query),
                    response,
                }
            }
        };
        Ok(ServiceEffect { relation, action })
    }
}
#[cfg(any(target_os = "linux", windows))]
impl ServiceEffect {
    /// 安装和发包需要节点调度；材料仍由各自的安装入口复核。
    pub(crate) fn apply(self, node: &mut Node, wall: u64, now: u64) -> Result<()> {
        let Self { relation, action } = self;
        match action {
            ServiceAction::Member { relay, response } => {
                if let Some(relay) = relay {
                    node.install_peering_issuer_delegation(&response.material, wall)?;
                    node.peering_prepare_member_credential(relation, true, relay, wall)?;
                    node.accept_service_endpoints(relation, &response.endpoints, wall);
                } else {
                    node.install_peering_member_credential(&response.material, wall)?;
                }
                if let Some(hint) = response.rendezvous {
                    node.peering_apply_service_rendezvous(relation, hint, wall)?;
                }
            }
            ServiceAction::Access {
                request,
                route,
                material,
            } => match route {
                AccessQueryRoute::Forwarded(forwarder) => {
                    node.peering_forward_send_access_query(relation, request, material, forwarder, wall, now)?;
                }
                AccessQueryRoute::Relayed(gateway) => {
                    node.peering_send_access_query_relayed(relation, request, material, gateway, wall, now)?;
                }
                AccessQueryRoute::Direct { socket, endpoint } => {
                    let _ = node.peering_send_access_query(relation, request, material, socket, endpoint)?;
                }
            },
            ServiceAction::Relay {
                holder,
                credential,
                socket,
                endpoint,
            } => {
                node.privacy_relay_start(&holder, &credential, socket, endpoint, wall, now)?;
            }
            ServiceAction::Directory { query, response } => {
                let targets = node.accept_service_endpoints(relation, &response.endpoints, wall);
                node.peering_send_directory_query(relation, &query, targets, wall)?;
                if let Some(hint) = response.rendezvous {
                    node.peering_apply_service_rendezvous(relation, hint, wall)?;
                }
            }
        }
        Ok(())
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use crate::autonomy::tests::Lab;
    use crate::service::bridge::Bridge;
    use bee_core::{
        management::{
            self as gov, Action, DISCOVERY_FIELD_CANDIDATES, DISCOVERY_FIELD_MEMBERS, Op, OpId, OperationClaims,
            PERMANENT, PeeringAccessRule, PeeringMemberSelector, PortRange,
        },
        membership::{Ticket, TicketClaims},
        peering::{
            authorization::{AccessDirection, PeeringAccessQuery, PeeringIssuerDelegation, PeeringPurpose},
            discovery::{DirectoryCacheKey, DirectoryCandidate, DirectoryMember, DirectoryRecord},
        },
    };
    use std::{
        net::IpAddr,
        time::{Duration, Instant},
    };

    const WALL: u64 = 1_000;
    const REMOTE_NETWORK: [u8; 6] = [8; 6];
    const PROVIDER: NodeId = [9; 32];
    const REMOTE_TARGET: NodeId = [0x22; 32];

    fn key_for(node: &mut Node, relation: PeeringRelationId) -> DirectoryCacheKey {
        let requester = node.id();
        let state = node.management_state().unwrap();
        let entry = state.peering_relation(&relation.bytes()).unwrap();
        let policy_op = state
            .peering_discovery(&relation.bytes())
            .map_or(OpId::NONE, |entry| entry.op);
        DirectoryCacheKey {
            relation,
            relation_generation: entry.relation.generation,
            relation_op: entry.op,
            requester,
            purpose: PeeringPurpose::Discovery,
            policy_op,
        }
    }

    fn tcp_packet(
        source: [u8; 4],
        destination: [u8; 4],
        source_port: u16,
        destination_port: u16,
        flags: u8,
        sequence: u32,
        acknowledgement: u32,
    ) -> Vec<u8> {
        let mut packet = vec![0u8; 40];
        packet[0] = 0x45;
        packet[2..4].copy_from_slice(&40u16.to_be_bytes());
        packet[9] = 6;
        packet[12..16].copy_from_slice(&source);
        packet[16..20].copy_from_slice(&destination);
        packet[20..22].copy_from_slice(&source_port.to_be_bytes());
        packet[22..24].copy_from_slice(&destination_port.to_be_bytes());
        packet[24..28].copy_from_slice(&sequence.to_be_bytes());
        packet[28..32].copy_from_slice(&acknowledgement.to_be_bytes());
        packet[32] = 0x50;
        packet[33] = flags;
        packet[34..36].copy_from_slice(&65535u16.to_be_bytes());
        let mut sum: u32 = packet[..20]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|word| u32::from(u16::from_be_bytes(*word)))
            .sum();
        while sum > u32::from(u16::MAX) {
            sum = (sum & u32::from(u16::MAX)) + (sum >> 16);
        }
        packet[10..12].copy_from_slice(&(!(sum as u16)).to_be_bytes());
        packet
    }

    fn tcp_packet_v6(
        source: [u8; 16],
        destination: [u8; 16],
        source_port: u16,
        destination_port: u16,
        flags: u8,
        sequence: u32,
        acknowledgement: u32,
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
        packet[44..48].copy_from_slice(&sequence.to_be_bytes());
        packet[48..52].copy_from_slice(&acknowledgement.to_be_bytes());
        packet[52] = 0x50;
        packet[53] = flags;
        packet[54..56].copy_from_slice(&65535u16.to_be_bytes());
        packet
    }

    fn directory_record(
        relation: PeeringRelationId,
        requester: NodeId,
        provider_endpoint: SocketAddr,
    ) -> DirectoryRecord {
        DirectoryRecord {
            relation,
            publisher_network: REMOTE_NETWORK,
            requester,
            requester_identity: bee_core::peering::authorization::PeeringSubject::Member(requester),
            version: 1,
            fields: DISCOVERY_FIELD_MEMBERS | DISCOVERY_FIELD_CANDIDATES,
            members: vec![DirectoryMember {
                node: REMOTE_TARGET,
                subject: bee_core::peering::authorization::PeeringSubject::Member(REMOTE_TARGET),
                group: None,
                addresses: vec!["10.2.0.1".parse().unwrap()],
                services: Vec::new(),
            }],
            services: Vec::new(),
            candidates: vec![DirectoryCandidate {
                node: PROVIDER,
                endpoint: provider_endpoint,
            }],
            not_before: WALL - 1,
            expires: WALL + 200,
            issuer: [0; 32],
            delegation: None,
            signature: [0; 64],
        }
    }

    #[test]
    fn revoke_pending_clears_queued_requests_and_retry_state() {
        let relation = PeeringRelationId::from_bytes([4; 32]).unwrap();
        let mut state = ServiceState::default();
        state.pending.insert(
            [1; 16],
            PendingRequest {
                kind: PeeringServiceKind::MemberCredential,
                relation,
                body: Vec::new(),
                expires: 100,
                context: PendingServiceContext::Member,
            },
        );
        state
            .last_request
            .insert((relation, PeeringServiceKind::MemberCredential, Vec::new()), 10);
        state.revoke_pending(relation);
        assert!(state.pending.is_empty());
        assert!(state.last_request.is_empty());
    }

    #[test]
    fn service_issues_signed_material_from_committed_governance_only() {
        let remote_root = Identity::generate().unwrap();
        let mut lab = Lab::with_prepared_management(2, true, crate::Limits::default(), |root, identities, dir| {
            let relation =
                PeeringRelationId::derive([7; 6], &root.public(), REMOTE_NETWORK, &remote_root.public()).unwrap();
            let member = identities[1].id();
            let state = Lab::management_state(
                root,
                identities,
                true,
                vec![
                    Action::PutPeeringRelation(gov::PeeringRelation {
                        remote_network: REMOTE_NETWORK,
                        remote_root: remote_root.public(),
                        generation: 1,
                        not_before: WALL - 1,
                        expires: WALL + 400,
                        expected_op: OpId::NONE,
                        enabled: true,
                    }),
                    Action::PutPeeringRelayPolicy(gov::PeeringRelayPolicy {
                        relation,
                        role: gov::RelayPolicyRole::Borrow,
                        version: 1,
                        members: PeeringMemberSelector::Fixed(member),
                        providers: PeeringMemberSelector::Fixed(PROVIDER),
                        max_circuits: 4,
                        max_pending: 2,
                        max_queued_bytes: 4096,
                        max_bytes_per_sec: 4096,
                        valid_until: WALL + 300,
                        expected_op: OpId::NONE,
                        enabled: true,
                    }),
                    Action::PutPeeringResources(gov::PeeringResourcesPolicy {
                        relation,
                        version: 1,
                        access_forward: true,
                        relay_forward: true,
                        max_sessions: 4,
                        max_circuits: 4,
                        max_pending: 2,
                        max_queued_bytes: 4096,
                        max_bytes_per_sec: 4096,
                        valid_until: WALL + 300,
                        expected_op: OpId::NONE,
                        enabled: true,
                    }),
                    Action::PutPeeringAccessRule(PeeringAccessRule {
                        rule: [1; 16].try_into().unwrap(),
                        relation,
                        direction: AccessDirection::LocalToRemote,
                        effect: gov::Effect::Allow,
                        subject: PeeringMemberSelector::Fixed(member),
                        target: PeeringMemberSelector::Fixed(REMOTE_TARGET),
                        source: None,
                        destination: None,
                        protocol: 6,
                        source_ports: PortRange::ANY,
                        destination_ports: PortRange::ANY,
                        version: 1,
                        valid_until: WALL + 300,
                        expected_op: OpId::NONE,
                    }),
                ],
            );
            Lab::management_configs(root, identities, dir, &state)
        });
        let relation =
            PeeringRelationId::derive([7; 6], &lab.root.public(), REMOTE_NETWORK, &remote_root.public()).unwrap();
        let service_public = lab.nodes[0].identity.public();
        let member_id = lab.nodes[1].id();
        let member_public = lab.nodes[1].identity.public();
        let member_noise = lab.nodes[1].identity.noise_public();
        let purposes = DELEGATION_PURPOSE_MEMBER
            | DELEGATION_PURPOSE_ACCESS
            | DELEGATION_PURPOSE_DISCOVERY
            | DELEGATION_PURPOSE_RELAY;
        let delegation =
            PeeringIssuerDelegation::sign(&lab.root, [7; 6], relation, service_public, purposes, WALL, WALL + 300)
                .unwrap();
        lab.nodes[0]
            .install_peering_issuer_delegation(&delegation.encode(), WALL + 1)
            .unwrap();
        let endpoint: SocketAddr = "127.0.0.1:9999".parse().unwrap();
        let second: SocketAddr = "127.0.0.1:9998".parse().unwrap();
        lab.nodes[0]
            .peering
            .enforcement
            .endpoints
            .set_fixed(relation, 0, endpoint)
            .unwrap();
        lab.nodes[0]
            .peering
            .enforcement
            .endpoints
            .set_fixed(relation, 0, second)
            .unwrap();
        let service_id = lab.nodes[0].id();
        let key = key_for(&mut lab.nodes[0], relation);
        lab.nodes[0]
            .peering
            .enforcement
            .directory
            .insert(
                key,
                Some(directory_record(relation, service_id, endpoint)),
                WALL + 200,
                WALL + 1,
            )
            .unwrap();
        let wall = WALL + 10;

        // 成员凭据由服务身份签发，绑定真实成员公钥与其 Noise 公钥。
        let request = PeeringServiceRequest::member(&lab.nodes[1].identity, relation).unwrap();
        let response = lab.nodes[0].answer_service_for_test(member_id, &request, wall).unwrap();
        assert_eq!(response.status, PEERING_SERVICE_OK);
        let member_credential = PeeringMemberCredential::decode(&response.material).unwrap();
        assert_eq!(member_credential.issuer, service_public);
        assert!(member_credential.delegation.is_some());
        assert_eq!(member_credential.member, member_id);
        assert_eq!(member_credential.holder_public, member_public);
        member_credential
            .verify_for_peer(
                lab.root.public(),
                [7; 6],
                relation,
                member_id,
                &member_noise,
                wall,
                false,
            )
            .unwrap();

        // 临时中继凭据只绑定临时公钥、提供者和额度；提供者看不到成员长期身份。
        let holder = Identity::generate().unwrap();
        let intent = RelayIntent {
            provider: PROVIDER,
            holder_public: holder.public(),
            holder_noise: holder.noise_public(),
        };
        let request = PeeringServiceRequest::relay(&lab.nodes[1].identity, relation, &intent).unwrap();
        let response = lab.nodes[0].answer_service_for_test(member_id, &request, wall).unwrap();
        assert_eq!(response.status, PEERING_SERVICE_OK);
        assert!(!response.material.windows(32).any(|window| {
            window == member_id.as_slice() || window == member_public.as_slice() || window == member_noise.as_slice()
        }));
        let relay = RelayCredential::decode(&response.material).unwrap();
        assert_eq!(relay.issuer, service_public);
        assert_eq!(relay.provider, PROVIDER);
        assert_eq!(relay.holder_public, holder.public());
        assert!(
            relay
                .delegation
                .as_ref()
                .is_some_and(|value| value.issuer == service_public)
        );
        relay
            .verify_for_provider(lab.root.public(), [7; 6], relation, PROVIDER, wall)
            .unwrap();

        // 访问凭据只覆盖已提交规则与真实地址声明；服务不信任请求自填的主体或地址。
        let intent = AccessIntent {
            source_address: "10.0.0.2".parse().unwrap(),
            target: REMOTE_TARGET,
            target_address: "10.2.0.1".parse().unwrap(),
            protocol: 6,
            source_port: 40000,
            destination_port: 443,
        };
        let request = PeeringServiceRequest::access(&lab.nodes[1].identity, relation, &intent).unwrap();
        let response = lab.nodes[0].answer_service_for_test(member_id, &request, wall).unwrap();
        assert_eq!(response.status, PEERING_SERVICE_OK);
        let access = PeeringAccessCredential::decode(&response.material).unwrap();
        assert_eq!(access.issuer, service_public);
        assert_eq!(access.subject, member_id);
        assert_eq!(access.target, REMOTE_TARGET);
        access
            .verify_for_network([7; 6], relation, lab.root.public(), wall)
            .unwrap();
        let mut bad = intent.clone();
        bad.source_address = "10.0.0.1".parse().unwrap();
        let request = PeeringServiceRequest::access(&lab.nodes[1].identity, relation, &bad).unwrap();
        let response = lab.nodes[0].answer_service_for_test(member_id, &request, wall).unwrap();
        assert_eq!(response.status, PEERING_SERVICE_DENIED);

        // 目录查询由服务代签并携带本网配置的远端入口。
        let intent = DirectoryIntent {
            fields: DISCOVERY_FIELD_MEMBERS | DISCOVERY_FIELD_CANDIDATES,
            list: true,
            target: None,
        };
        let request = PeeringServiceRequest::directory(&lab.nodes[1].identity, relation, &intent).unwrap();
        let response = lab.nodes[0].answer_service_for_test(member_id, &request, wall).unwrap();
        assert_eq!(response.status, PEERING_SERVICE_OK);
        assert_eq!(response.endpoints, vec![second, endpoint]);
        let query = DirectoryQuery::decode(&response.material).unwrap();
        assert_eq!(query.requester, member_id);
        assert_eq!(query.issuer, service_public);
        assert_eq!(query.fields, intent.fields);
    }

    #[test]
    fn ordinary_member_obtains_member_credential_from_service_over_management() {
        let remote_root = Identity::generate().unwrap();
        let mut lab = Lab::with_prepared_management(2, true, crate::Limits::default(), |root, identities, dir| {
            let relation =
                PeeringRelationId::derive([7; 6], &root.public(), REMOTE_NETWORK, &remote_root.public()).unwrap();
            let member = identities[1].id();
            let state = Lab::management_state(
                root,
                identities,
                true,
                vec![
                    Action::PutPeeringRelation(gov::PeeringRelation {
                        remote_network: REMOTE_NETWORK,
                        remote_root: remote_root.public(),
                        generation: 1,
                        not_before: WALL - 1,
                        expires: WALL + 400,
                        expected_op: OpId::NONE,
                        enabled: true,
                    }),
                    Action::PutPeeringRelayPolicy(gov::PeeringRelayPolicy {
                        relation,
                        role: gov::RelayPolicyRole::Borrow,
                        version: 1,
                        members: PeeringMemberSelector::Fixed(member),
                        providers: PeeringMemberSelector::Fixed(PROVIDER),
                        max_circuits: 4,
                        max_pending: 2,
                        max_queued_bytes: 4096,
                        max_bytes_per_sec: 4096,
                        valid_until: WALL + 300,
                        expected_op: OpId::NONE,
                        enabled: true,
                    }),
                    Action::PutPeeringResources(gov::PeeringResourcesPolicy {
                        relation,
                        version: 1,
                        access_forward: true,
                        relay_forward: true,
                        max_sessions: 4,
                        max_circuits: 4,
                        max_pending: 2,
                        max_queued_bytes: 4096,
                        max_bytes_per_sec: 4096,
                        valid_until: WALL + 300,
                        expected_op: OpId::NONE,
                        enabled: true,
                    }),
                ],
            );
            Lab::management_configs(root, identities, dir, &state)
        });
        let relation =
            PeeringRelationId::derive([7; 6], &lab.root.public(), REMOTE_NETWORK, &remote_root.public()).unwrap();
        let service_public = lab.nodes[0].identity.public();
        let member_id = lab.nodes[1].id();
        let member_public = lab.nodes[1].identity.public();
        let delegation = PeeringIssuerDelegation::sign(
            &lab.root,
            [7; 6],
            relation,
            service_public,
            DELEGATION_PURPOSE_MEMBER | DELEGATION_PURPOSE_RELAY,
            WALL,
            WALL + 300,
        )
        .unwrap();
        lab.nodes[0]
            .install_peering_issuer_delegation(&delegation.encode(), WALL + 1)
            .unwrap();
        let rendezvous_key = [7u8; 32];
        let rendezvous_address = lab.nodes[0].transports.udp_local(0).unwrap();
        lab.nodes[0]
            .privacy_relay_set_rendezvous_endpoint(relation, rendezvous_address, 0, rendezvous_key, WALL + 1)
            .unwrap();
        lab.pump(0, 10_000);
        assert!(
            lab.nodes[1]
                .session_engine
                .hop_preferred
                .contains_key(&lab.nodes[0].id())
        );
        let provider_socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        provider_socket
            .set_read_timeout(Some(std::time::Duration::from_secs(2)))
            .unwrap();
        let provider_address = provider_socket.local_addr().unwrap();
        let key = key_for(&mut lab.nodes[1], relation);
        lab.nodes[1]
            .peering
            .enforcement
            .directory
            .insert(
                key,
                Some(directory_record(relation, member_id, provider_address)),
                WALL + 200,
                WALL + 10,
            )
            .unwrap();
        let record = directory_record(relation, member_id, provider_address);
        lab.nodes[1].peering.enforcement.relation_wire.index_directory(
            &record,
            Some(0),
            Some(0),
            WALL,
            &std::collections::BTreeSet::new(),
        );
        lab.nodes[1]
            .peering
            .enforcement
            .directory_refreshed
            .insert(relation, WALL + 10);
        lab.nodes[1].peering_material_tick(WALL + 10, 10_000).unwrap();
        lab.pump(10_000, 10_200);
        let credential = lab.nodes[1]
            .peering
            .enforcement
            .relation_wire
            .local_credential(relation, WALL + 10)
            .expect("service-issued member credential");
        assert_eq!(credential.issuer, service_public);
        assert!(credential.delegation.is_some());
        assert_eq!(credential.member, member_id);
        assert_eq!(
            lab.nodes[1]
                .peering
                .enforcement
                .privacy
                .rendezvous_controls
                .get(&relation)
                .map(|control| (control.service_address, *control.key.to_bytes())),
            Some((rendezvous_address, rendezvous_key))
        );
        assert!(
            lab.nodes[1]
                .peering
                .enforcement
                .privacy
                .holder_expiry(relation, WALL + 10)
                .is_some()
        );
        let mut buffer = [0u8; 2048];
        let mut registration_bytes = None;
        for _ in 0..4 {
            let (length, _) = provider_socket.recv_from(&mut buffer).unwrap();
            if buffer[..length].starts_with(b"PRG1") {
                registration_bytes = Some(buffer[..length].to_vec());
                break;
            }
        }
        let registration_bytes = registration_bytes.expect("relay registration frame");
        let registration = bee_core::peering::privacy_relay::RelayRegistration::decode(&registration_bytes).unwrap();
        assert_eq!(registration.credential.issuer, service_public);
        assert!(registration.credential.delegation.is_some());
        assert!(!registration_bytes.windows(32).any(|window| {
            window == member_id.as_slice()
                || window == member_public.as_slice()
                || window == lab.nodes[1].identity.noise_public().as_slice()
        }));
        registration
            .credential
            .verify_for_provider(lab.root.public(), [7; 6], relation, PROVIDER, WALL + 10)
            .unwrap();
    }

    #[test]
    fn member_fails_over_between_service_peers_when_one_returns_error() {
        let remote_root = Identity::generate().unwrap();
        let mut lab = Lab::with_prepared_management(3, true, crate::Limits::default(), |root, identities, dir| {
            let state = Lab::management_state(
                root,
                identities,
                true,
                vec![Action::PutPeeringRelation(gov::PeeringRelation {
                    remote_network: REMOTE_NETWORK,
                    remote_root: remote_root.public(),
                    generation: 1,
                    not_before: WALL - 1,
                    expires: WALL + 400,
                    expected_op: OpId::NONE,
                    enabled: true,
                })],
            );
            Lab::management_configs(root, identities, dir, &state)
        });
        let relation =
            PeeringRelationId::derive([7; 6], &lab.root.public(), REMOTE_NETWORK, &remote_root.public()).unwrap();
        let mut root_bytes = Vec::new();
        lab.root.write_private(&mut root_bytes).unwrap();
        let signer = Identity::read_private(&mut root_bytes.as_slice()).unwrap();
        lab.nodes[1].attach_management_signer(signer).unwrap();
        assert!(lab.nodes[0].peering_issuer_delegation(relation).is_none());
        lab.pump(0, 10_000);
        for service in [&lab.nodes[0], &lab.nodes[1]] {
            assert!(lab.nodes[2].session_engine.hop_preferred.contains_key(&service.id()));
        }
        assert_eq!(lab.nodes[2].peering_service_peers(WALL + 10, 10_000).len(), 2);
        let credential = lab.nodes[2]
            .peering
            .enforcement
            .relation_wire
            .local_credential(relation, WALL + 10)
            .expect("member credential issued locally after receiving the root proof");
        assert_eq!(credential.issuer, lab.nodes[2].identity.public());
        assert_eq!(credential.member, lab.nodes[2].id());
        let proof = credential.delegation.as_ref().unwrap();
        assert_eq!(lab.nodes[2].peering_issuer_delegation(relation), Some(proof));
        let scope = proof.scope.unwrap();
        assert_eq!(scope.ipv4, Some([10, 0, 0, 3].into()));
        assert_eq!(scope.ipv6, Some("fd00::3".parse().unwrap()));
        assert_eq!(proof.expires, WALL + 400);
    }

    #[test]
    fn ordinary_member_requests_access_credential_from_service_and_sends_query() {
        let remote_root = Identity::generate().unwrap();
        let mut lab = Lab::with_prepared_management(2, true, crate::Limits::default(), |root, identities, dir| {
            let relation =
                PeeringRelationId::derive([7; 6], &root.public(), REMOTE_NETWORK, &remote_root.public()).unwrap();
            let member = identities[1].id();
            let state = Lab::management_state(
                root,
                identities,
                true,
                vec![
                    Action::PutPeeringRelation(gov::PeeringRelation {
                        remote_network: REMOTE_NETWORK,
                        remote_root: remote_root.public(),
                        generation: 1,
                        not_before: WALL - 1,
                        expires: WALL + 400,
                        expected_op: OpId::NONE,
                        enabled: true,
                    }),
                    Action::PutPeeringResources(gov::PeeringResourcesPolicy {
                        relation,
                        version: 1,
                        access_forward: true,
                        relay_forward: false,
                        max_sessions: 4,
                        max_circuits: 4,
                        max_pending: 2,
                        max_queued_bytes: 4096,
                        max_bytes_per_sec: 4096,
                        valid_until: WALL + 300,
                        expected_op: OpId::NONE,
                        enabled: true,
                    }),
                    Action::PutPeeringAccessRule(gov::PeeringAccessRule {
                        rule: [9; 16].try_into().unwrap(),
                        relation,
                        direction: AccessDirection::LocalToRemote,
                        effect: gov::Effect::Allow,
                        subject: PeeringMemberSelector::Fixed(member),
                        target: PeeringMemberSelector::Fixed(REMOTE_TARGET),
                        source: None,
                        destination: None,
                        protocol: 6,
                        source_ports: PortRange::ANY,
                        destination_ports: PortRange::new(443, 443).unwrap(),
                        version: 1,
                        valid_until: WALL + 300,
                        expected_op: OpId::NONE,
                    }),
                ],
            );
            Lab::management_configs(root, identities, dir, &state)
        });
        let relation =
            PeeringRelationId::derive([7; 6], &lab.root.public(), REMOTE_NETWORK, &remote_root.public()).unwrap();
        let service_public = lab.nodes[0].identity.public();
        let service_id = lab.nodes[0].id();
        let delegation = PeeringIssuerDelegation::sign(
            &lab.root,
            [7; 6],
            relation,
            service_public,
            DELEGATION_PURPOSE_ACCESS,
            WALL,
            WALL + 300,
        )
        .unwrap();
        lab.nodes[0]
            .install_peering_issuer_delegation(&delegation.encode(), WALL + 1)
            .unwrap();
        let provider_socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        provider_socket
            .set_read_timeout(Some(std::time::Duration::from_secs(2)))
            .unwrap();
        let endpoint = provider_socket.local_addr().unwrap();
        let key = key_for(&mut lab.nodes[0], relation);
        lab.nodes[0]
            .peering
            .enforcement
            .directory
            .insert(
                key,
                Some(directory_record(relation, service_id, endpoint)),
                WALL + 200,
                WALL + 1,
            )
            .unwrap();
        lab.pump(0, 10_000);
        assert!(lab.nodes[1].session_engine.hop_preferred.contains_key(&service_id));
        let request = AccessRequest {
            relation,
            direction: AccessDirection::LocalToRemote,
            initiator: lab.nodes[1].id(),
            target: REMOTE_TARGET,
            initiator_address: "10.0.0.2".parse().unwrap(),
            target_address: "10.2.0.1".parse().unwrap(),
            protocol: 6,
            source_port: 40000,
            destination_port: 443,
        };
        lab.nodes[1]
            .peering_request_access_credential_from_service(
                relation,
                request,
                AccessQueryRoute::Direct { socket: 0, endpoint },
                WALL + 10,
                10_000,
            )
            .unwrap();
        lab.pump(10_000, 10_200);
        let mut buffer = [0u8; 2048];
        let (length, _) = provider_socket.recv_from(&mut buffer).unwrap();
        assert!(buffer[..length].starts_with(b"PAQ1"));
        let query = PeeringAccessQuery::decode(&buffer[..length]).unwrap();
        assert_eq!(query.relation, relation);
        assert_eq!(query.request, request);
        let credential = query
            .verify_for_responder(lab.root.public(), [7; 6], relation, WALL + 10)
            .unwrap();
        assert_eq!(credential.issuer, service_public);
        assert_eq!(credential.subject, lab.nodes[1].id());
        assert_eq!(credential.target, REMOTE_TARGET);
    }

    #[test]
    fn ordinary_members_complete_privacy_relay_application_traffic() {
        let remote_root = Identity::generate().unwrap();
        let provider_identity = Identity::generate().unwrap();
        let provider_id = provider_identity.id();
        let mut lab = Lab::with_prepared_management(3, true, crate::Limits::default(), |root, identities, dir| {
            let relation = PeeringRelationId::derive([7; 6], &root.public(), [2; 6], &remote_root.public()).unwrap();
            let state = Lab::management_state(
                root,
                identities,
                true,
                vec![
                    Action::PutPeeringRelation(gov::PeeringRelation {
                        remote_network: [2; 6],
                        remote_root: remote_root.public(),
                        generation: 1,
                        not_before: WALL - 1,
                        expires: WALL + 400,
                        expected_op: OpId::NONE,
                        enabled: true,
                    }),
                    Action::PutPeeringRelayPolicy(gov::PeeringRelayPolicy {
                        relation,
                        role: gov::RelayPolicyRole::Borrow,
                        version: 1,
                        members: PeeringMemberSelector::Dynamic {
                            group: None,
                            include_future: true,
                        },
                        providers: PeeringMemberSelector::Fixed(provider_id),
                        max_circuits: 4,
                        max_pending: 2,
                        max_queued_bytes: 1_000_000,
                        max_bytes_per_sec: 1_000_000,
                        valid_until: WALL + 300,
                        expected_op: OpId::NONE,
                        enabled: true,
                    }),
                    Action::PutPeeringResources(gov::PeeringResourcesPolicy {
                        relation,
                        version: 1,
                        access_forward: false,
                        relay_forward: true,
                        max_sessions: 4,
                        max_circuits: 4,
                        max_pending: 2,
                        max_queued_bytes: 1_000_000,
                        max_bytes_per_sec: 1_000_000,
                        valid_until: WALL + 300,
                        expected_op: OpId::NONE,
                        enabled: true,
                    }),
                ],
            );
            Lab::management_configs(root, identities, dir, &state)
        });
        let relation = PeeringRelationId::derive([7; 6], &lab.root.public(), [2; 6], &remote_root.public()).unwrap();
        let service_id = lab.nodes[0].id();
        let x_id = lab.nodes[1].id();
        let y_id = lab.nodes[2].id();
        let service_public = lab.nodes[0].identity.public();
        assert!(lab.nodes[1].peering_issuer_delegation(relation).is_none());
        assert!(lab.nodes[2].peering_issuer_delegation(relation).is_none());

        let provider_ticket = Ticket::sign(
            TicketClaims {
                network: [2; 6],
                subject: provider_identity.public(),
                revision: 1,
                not_before: WALL,
                expires: u64::MAX,
                relay: true,
                data: true,
                revoked: false,
            },
            &remote_root,
        )
        .unwrap();
        let mut provider_state = gov::State::new([2; 6], remote_root.public(), 1).unwrap();
        let provider_actions = vec![
            Action::AddMember(gov::AddMember {
                group: None,
                node: provider_id,
                expires: PERMANENT,
                relay: true,
                data: true,
            }),
            Action::PutPeeringRelation(gov::PeeringRelation {
                remote_network: [7; 6],
                remote_root: lab.root.public(),
                generation: 1,
                not_before: WALL - 1,
                expires: WALL + 400,
                expected_op: OpId::NONE,
                enabled: true,
            }),
            Action::PutPeeringRelayPolicy(gov::PeeringRelayPolicy {
                relation,
                role: gov::RelayPolicyRole::Provide,
                version: 1,
                members: PeeringMemberSelector::Dynamic {
                    group: None,
                    include_future: true,
                },
                providers: PeeringMemberSelector::Fixed(provider_id),
                max_circuits: 4,
                max_pending: 2,
                max_queued_bytes: 1_000_000,
                max_bytes_per_sec: 1_000_000,
                valid_until: WALL + 300,
                expected_op: OpId::NONE,
                enabled: true,
            }),
            Action::PutPeeringResources(gov::PeeringResourcesPolicy {
                relation,
                version: 1,
                access_forward: false,
                relay_forward: true,
                max_sessions: 4,
                max_circuits: 4,
                max_pending: 2,
                max_queued_bytes: 1_000_000,
                max_bytes_per_sec: 1_000_000,
                valid_until: WALL + 300,
                expected_op: OpId::NONE,
                enabled: true,
            }),
        ];
        for action in provider_actions {
            let op = Op::signed(
                &remote_root,
                OperationClaims {
                    network: [2; 6],
                    epoch: 1,
                    author_seq: provider_state.next_root_sequence().unwrap(),
                    issued: WALL,
                    expires: PERMANENT,
                    capability_proof: OpId::NONE,
                    parents: Vec::new(),
                },
                action,
            )
            .unwrap();
            let commit = provider_state.prepare(op, &remote_root, WALL).unwrap();
            provider_state.accept(commit).unwrap();
        }
        let provider_sequence = lab.dir.join("provider");
        let mut provider_management = bee_local_config::management_store::Config {
            state_file: provider_sequence.with_extension("management"),
            governance_public: remote_root.public(),
            realm: [1; 16].try_into().unwrap(),
            epoch: 1,
            initialize: true,
        };
        bee_local_config::management_store::initialize_rejoin(
            &provider_management,
            [2; 6],
            provider_id,
            provider_state,
        )
        .unwrap();
        provider_management.initialize = false;
        let provider_config = crate::enrollment::Config {
            ticket: provider_ticket,
            authorities: vec![remote_root.public()],
            management: provider_management,
            sequence_file: provider_sequence,
        };
        let mut provider = Node::bind_member(
            provider_identity,
            provider_config,
            &["127.0.0.1:0".parse().unwrap()],
            crate::Limits::default(),
            WALL,
            0,
        )
        .unwrap();

        let delegation = PeeringIssuerDelegation::sign(
            &lab.root,
            [7; 6],
            relation,
            service_public,
            DELEGATION_PURPOSE_MEMBER | DELEGATION_PURPOSE_RELAY,
            WALL,
            WALL + 300,
        )
        .unwrap();
        lab.nodes[0]
            .install_peering_issuer_delegation(&delegation.encode(), WALL + 1)
            .unwrap();
        let rendezvous_key = [5u8; 32];
        let rendezvous_address = lab.nodes[0].transports.udp_local(0).unwrap();
        lab.nodes[0]
            .privacy_relay_set_rendezvous_endpoint(relation, rendezvous_address, 0, rendezvous_key, WALL + 1)
            .unwrap();
        lab.pump(0, 10_000);
        assert!(lab.nodes[1].session_engine.hop_preferred.contains_key(&service_id));
        assert!(lab.nodes[2].session_engine.hop_preferred.contains_key(&service_id));

        let provider_address = provider.transports.udp_local(0).unwrap();
        for index in [1usize, 2] {
            let requester = lab.nodes[index].id();
            let record = DirectoryRecord {
                relation,
                publisher_network: [2; 6],
                requester,
                requester_identity: bee_core::peering::authorization::PeeringSubject::Member(requester),
                version: 1,
                fields: DISCOVERY_FIELD_CANDIDATES,
                members: Vec::new(),
                services: Vec::new(),
                candidates: vec![DirectoryCandidate {
                    node: provider_id,
                    endpoint: provider_address,
                }],
                not_before: WALL - 1,
                expires: WALL + 300,
                issuer: [0; 32],
                delegation: None,
                signature: [0; 64],
            };
            let key = key_for(&mut lab.nodes[index], relation);
            lab.nodes[index]
                .peering
                .enforcement
                .directory
                .insert(key, Some(record.clone()), WALL + 300, WALL + 10)
                .unwrap();
            lab.nodes[index].peering.enforcement.relation_wire.index_directory(
                &record,
                Some(0),
                Some(0),
                WALL,
                &std::collections::BTreeSet::new(),
            );
            lab.nodes[index]
                .peering
                .enforcement
                .directory_refreshed
                .insert(relation, WALL + 10);
        }

        let pump_both = |lab: &mut Lab, provider: &mut Node, start: u64, end: u64| {
            for now in (start..=end).step_by(25) {
                lab.pump(now, now);
                let wall = WALL + now / 1000;
                provider.poll(wall, now).unwrap();
                lab.pump(now, now);
                provider.poll(wall, now).unwrap();
                std::thread::sleep(Duration::from_millis(1));
            }
        };
        let mut now = 10_000u64;
        lab.nodes[1].peering_material_tick(WALL + 10, now).unwrap();
        lab.nodes[2].peering_material_tick(WALL + 10, now).unwrap();
        pump_both(&mut lab, &mut provider, now, now + 1_000);
        now += 1_000;
        let credential = lab.nodes[1]
            .peering
            .enforcement
            .relation_wire
            .local_credential(relation, WALL + 11)
            .expect("service-issued member credential");
        assert_eq!(credential.issuer, service_public);
        assert!(credential.delegation.is_some());

        let deadline = Instant::now() + Duration::from_secs(8);
        while !(lab.nodes[1]
            .peering
            .enforcement
            .privacy
            .established_holder(relation, WALL + now / 1000)
            && lab.nodes[2]
                .peering
                .enforcement
                .privacy
                .established_holder(relation, WALL + now / 1000))
        {
            assert!(Instant::now() < deadline, "privacy relay holder did not establish");
            pump_both(&mut lab, &mut provider, now, now + 25);
            now += 50;
        }
        let wall = WALL + now / 1000;
        lab.nodes[2].privacy_relay_tick(relation, wall).unwrap();
        pump_both(&mut lab, &mut provider, now, now + 100);
        now += 100;
        let wall = WALL + now / 1000;
        assert!(lab.nodes[1].privacy_relay_request_member(y_id, wall).unwrap());
        pump_both(&mut lab, &mut provider, now, now + 100);
        now += 100;
        let wall = WALL + now / 1000;
        lab.nodes[1].privacy_relay_tick(relation, wall).unwrap();
        while !(lab.nodes[1].privacy_relay_member_ready(y_id, WALL + now / 1000)
            && lab.nodes[2].privacy_relay_member_ready(x_id, WALL + now / 1000))
        {
            assert!(Instant::now() < deadline, "privacy member session did not establish");
            pump_both(&mut lab, &mut provider, now, now + 25);
            now += 50;
        }
        let wall = WALL + now / 1000;
        lab.nodes[1].peering_material_tick(wall, now).unwrap();
        lab.nodes[2].peering_material_tick(wall, now).unwrap();
        let y_address: IpAddr = "10.0.0.3".parse().unwrap();
        assert_eq!(lab.nodes[1].privacy_relay_member_route(y_address, wall), Some(y_id));

        let (x_device, x_tun) = bee_platform::tun::Tun::test_pair().unwrap();
        let (y_device, y_tun) = bee_platform::tun::Tun::test_pair().unwrap();
        y_tun.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        x_tun.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let mut x_bridge = Bridge::host(
            x_device,
            bee_platform::routes::Routes::new(std::process::id(), 21, "test").unwrap(),
        );
        let mut y_bridge = Bridge::host(
            y_device,
            bee_platform::routes::Routes::new(std::process::id(), 22, "test").unwrap(),
        );
        let syn = tcp_packet([10, 0, 0, 2], [10, 0, 0, 3], 30000, 8443, 0x02, 10, 0);
        x_bridge
            .test_privacy_relay_send(&mut lab.nodes[1], &syn, (wall, now))
            .unwrap();
        pump_both(&mut lab, &mut provider, now, now + 1_000);
        now += 1_000;
        let wall = WALL + now / 1000;
        y_bridge
            .test_privacy_relay_receive(&mut lab.nodes[2], (wall, now))
            .unwrap();
        let mut buffer = [0u8; 1500];
        let length = y_tun.recv(&mut buffer).unwrap();
        assert_eq!(&buffer[..length], syn.as_slice());
        let syn_ack = tcp_packet([10, 0, 0, 3], [10, 0, 0, 2], 8443, 30000, 0x12, 50, 11);
        y_bridge
            .test_privacy_relay_send(&mut lab.nodes[2], &syn_ack, (wall, now))
            .unwrap();
        pump_both(&mut lab, &mut provider, now, now + 1_000);
        now += 1_000;
        let wall = WALL + now / 1000;
        x_bridge
            .test_privacy_relay_receive(&mut lab.nodes[1], (wall, now))
            .unwrap();
        let length = x_tun.recv(&mut buffer).unwrap();
        assert_eq!(&buffer[..length], syn_ack.as_slice());

        let y_address_v6: IpAddr = "fd00::3".parse().unwrap();
        assert_eq!(lab.nodes[1].privacy_relay_member_route(y_address_v6, wall), Some(y_id));
        let syn_v6 = tcp_packet_v6(
            [0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2],
            [0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 3],
            30001,
            8443,
            0x02,
            20,
            0,
        );
        x_bridge
            .test_privacy_relay_send(&mut lab.nodes[1], &syn_v6, (wall, now))
            .unwrap();
        pump_both(&mut lab, &mut provider, now, now + 1_000);
        now += 1_000;
        let wall = WALL + now / 1000;
        y_bridge
            .test_privacy_relay_receive(&mut lab.nodes[2], (wall, now))
            .unwrap();
        let length = y_tun.recv(&mut buffer).unwrap();
        assert_eq!(&buffer[..length], syn_v6.as_slice());
        let syn_v6_ack = tcp_packet_v6(
            [0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 3],
            [0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2],
            8443,
            30001,
            0x12,
            60,
            21,
        );
        y_bridge
            .test_privacy_relay_send(&mut lab.nodes[2], &syn_v6_ack, (wall, now))
            .unwrap();
        pump_both(&mut lab, &mut provider, now, now + 1_000);
        now += 1_000;
        let wall = WALL + now / 1000;
        x_bridge
            .test_privacy_relay_receive(&mut lab.nodes[1], (wall, now))
            .unwrap();
        let length = x_tun.recv(&mut buffer).unwrap();
        assert_eq!(&buffer[..length], syn_v6_ack.as_slice());

        let provider_status = serde_json::to_string(&provider.peering_relation_status(wall, now)).unwrap();
        let x_hex = crate::management_rpc::hex(&x_id);
        let y_hex = crate::management_rpc::hex(&y_id);
        let x_public_hex = crate::management_rpc::hex(&lab.nodes[1].identity.public());
        let y_public_hex = crate::management_rpc::hex(&lab.nodes[2].identity.public());
        for secret in [&x_hex, &y_hex, &x_public_hex, &y_public_hex] {
            assert!(!provider_status.contains(secret));
        }
        let status = provider.peering_relation_status(wall, now);
        let relation_status = status
            .iter()
            .find(|entry| entry.relation == crate::management_rpc::hex(&relation.bytes()))
            .expect("provider relation status");
        assert!(relation_status.forwarded_frames >= 4);
        assert!(
            relation_status.forwarded_bytes >= (syn.len() + syn_ack.len() + syn_v6.len() + syn_v6_ack.len()) as u64
        );
    }

    #[test]
    fn member_receives_multiple_directory_entries_and_rendezvous_from_service() {
        let remote_root = Identity::generate().unwrap();
        let mut lab = Lab::with_prepared_management(2, true, crate::Limits::default(), |root, identities, dir| {
            let state = Lab::management_state(
                root,
                identities,
                true,
                vec![Action::PutPeeringRelation(gov::PeeringRelation {
                    remote_network: REMOTE_NETWORK,
                    remote_root: remote_root.public(),
                    generation: 1,
                    not_before: WALL - 1,
                    expires: WALL + 400,
                    expected_op: OpId::NONE,
                    enabled: true,
                })],
            );
            Lab::management_configs(root, identities, dir, &state)
        });
        let relation =
            PeeringRelationId::derive([7; 6], &lab.root.public(), REMOTE_NETWORK, &remote_root.public()).unwrap();
        let service_public = lab.nodes[0].identity.public();
        let delegation = PeeringIssuerDelegation::sign(
            &lab.root,
            [7; 6],
            relation,
            service_public,
            DELEGATION_PURPOSE_DISCOVERY | DELEGATION_PURPOSE_MEMBER,
            WALL,
            WALL + 300,
        )
        .unwrap();
        lab.nodes[0]
            .install_peering_issuer_delegation(&delegation.encode(), WALL + 1)
            .unwrap();
        let first = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let second = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        for socket in [&first, &second] {
            socket
                .set_read_timeout(Some(std::time::Duration::from_secs(2)))
                .unwrap();
        }
        lab.nodes[0]
            .peering
            .enforcement
            .endpoints
            .set_fixed(relation, 0, first.local_addr().unwrap())
            .unwrap();
        lab.nodes[0]
            .peering
            .enforcement
            .endpoints
            .set_fixed(relation, 0, second.local_addr().unwrap())
            .unwrap();
        let rendezvous_key = [6u8; 32];
        let rendezvous_address = lab.nodes[0].transports.udp_local(0).unwrap();
        lab.nodes[0]
            .privacy_relay_set_rendezvous_endpoint(relation, rendezvous_address, 0, rendezvous_key, WALL + 1)
            .unwrap();
        lab.pump(0, 10_000);
        assert!(
            lab.nodes[1]
                .session_engine
                .hop_preferred
                .contains_key(&lab.nodes[0].id())
        );
        lab.nodes[1]
            .peering_request_directory_query(relation, DISCOVERY_FIELD_MEMBERS, true, None, WALL + 10, 10_000)
            .unwrap();
        lab.pump(10_000, 10_200);
        let mut buffer = [0u8; 2048];
        for socket in [&first, &second] {
            let (length, _) = socket.recv_from(&mut buffer).unwrap();
            assert!(buffer[..length].starts_with(b"PDQ1"));
        }
        let generations = lab.nodes[1].peering_endpoint_generations();
        let stats = lab.nodes[1]
            .peering
            .enforcement
            .endpoints
            .stats(relation, WALL + 10, &generations);
        assert_eq!(stats.service, 2);
        assert_eq!(stats.sendable, 2);
        assert!(lab.nodes[1].peering.enforcement.endpoints.fixed(relation).is_empty());
        assert_eq!(
            lab.nodes[1]
                .peering
                .enforcement
                .privacy
                .rendezvous_controls
                .get(&relation)
                .map(|control| (control.service_address, *control.key.to_bytes())),
            Some((rendezvous_address, rendezvous_key))
        );
    }
}
