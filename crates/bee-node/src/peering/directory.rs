//! 受限跨网目录查询：签名请求、按受众裁剪的签名回复以及本地缓存。
//!
//! 查询和回复都以 UDP 原始帧承载；查询者资格、可见字段和枚举权限由两端治理策略分别核验。

use crate::Node;
use bee_core::{
    Error, NodeId, Result, RpcFailure,
    management::{DISCOVERY_FIELD_CANDIDATES, DISCOVERY_FIELD_MEMBERS, Effect, OpId, PERMANENT},
    peering::{
        authorization::{
            AccessDirection, PeeringMemberSelector, PeeringPurpose, PeeringRelationId, PeeringSubject,
            PeeringSubjectInfo,
        },
        discovery::{
            DirectoryCacheKey, DirectoryCandidate, DirectoryMember, DirectoryQuery, DirectoryRecord, DirectoryTarget,
            DiscoveryOutcome, build_directory_view_with_extra, evaluate_discovery_subject,
        },
    },
};
use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::net::SocketAddr;

mod return_path;
pub(crate) use return_path::{ReturnAuthorization, ReturnPathState};

const QUERY_PREFIX: &[u8; 4] = b"PDQ1";
const RECORD_PREFIX: &[u8; 4] = b"PDR1";
const QUERY_TTL_SECS: u64 = 60;
const RECORD_TTL_SECS: u64 = 60;
const UDP_DIRECTORY_MAX: usize = 1200;

fn member_subject_may_match(selector: PeeringMemberSelector, requester: NodeId) -> bool {
    match selector {
        PeeringMemberSelector::Fixed(node) => node == requester,
        PeeringMemberSelector::Dynamic { .. } => true,
        PeeringMemberSelector::Guest(_) | PeeringMemberSelector::GuestAny => false,
    }
}

/// Governance authorization ceiling for the local Guest publication opt-in.
/// An exact Guest is publishable only when an active Allow rule targets that
/// exact Guest for the requesting Member without relying on an unverified group.
/// Any active Deny that could cover this Member/Guest wins, regardless of the
/// local allowlist.
fn guest_publication_authorization(
    state: &bee_core::management::State,
    relation: PeeringRelationId,
    requester: &PeeringSubject,
    guest: NodeId,
    guest_addresses: &[IpAddr],
    wall: u64,
) -> Option<u64> {
    let PeeringSubject::Member(requester_id) = requester else {
        return None;
    };
    let requester_info = PeeringSubjectInfo::member(*requester_id, None, true);
    let mut allow_expires: Option<u64> = None;
    for entry in state.peering_access_rules(&relation.bytes()) {
        let rule = &entry.rule;
        if rule.relation != relation || rule.direction != AccessDirection::RemoteToLocal {
            continue;
        }
        if rule.valid_until != PERMANENT && wall >= rule.valid_until {
            continue;
        }
        if rule.effect == Effect::Deny {
            let target_covers = matches!(
                rule.target,
                PeeringMemberSelector::Guest(id) if id == guest
            ) || matches!(rule.target, PeeringMemberSelector::GuestAny);
            let destination_covers = rule
                .destination
                .is_none_or(|prefix| guest_addresses.iter().any(|address| prefix.contains(*address)));
            if target_covers
                && destination_covers
                && member_subject_may_match(rule.subject, requester_info.subject.id())
            {
                return None;
            }
            continue;
        }
        if rule.effect != Effect::Allow
            || !matches!(rule.target, PeeringMemberSelector::Guest(id) if id == guest)
            || !rule.subject.matches_subject(&requester_info.subject, None, true)
        {
            continue;
        }
        if rule
            .destination
            .is_some_and(|prefix| !guest_addresses.iter().any(|address| prefix.contains(*address)))
        {
            continue;
        }
        allow_expires = Some(match allow_expires {
            Some(current) => current.max(rule.valid_until),
            None => rule.valid_until,
        });
    }
    allow_expires
}

struct DirectoryReply {
    relation: PeeringRelationId,
    encoded: Option<Vec<u8>>,
    return_peer: Option<(bee_core::NodeId, Option<u32>, u64)>,
}

impl DirectoryReply {
    fn empty(relation: PeeringRelationId) -> Self {
        Self {
            relation,
            encoded: None,
            return_peer: None,
        }
    }
}

#[cfg(any(target_os = "linux", windows))]
impl Node {
    /// Replace the gateway-local exact Guest publication allowlist.
    /// This is only an opt-in filter; it never grants access or overrides governance.
    pub fn set_guest_publications(
        &mut self,
        entries: impl IntoIterator<Item = (PeeringRelationId, NodeId, u64)>,
    ) -> Result<()> {
        let mut publications: BTreeMap<PeeringRelationId, BTreeMap<NodeId, u64>> = BTreeMap::new();
        for (relation, guest, valid_until) in entries {
            if relation.bytes() == [0; 32] || guest == [0; 32] || valid_until == 0 {
                return Err(Error::Invalid("BAD_GUEST_PUBLICATION"));
            }
            publications.entry(relation).or_default().insert(guest, valid_until);
        }
        self.peering.enforcement.guest_publications = publications;
        Ok(())
    }

    /// 由本网治理根签发受限目录查询并发送到对端入口。
    #[allow(clippy::too_many_arguments)]
    pub fn peering_directory_query(
        &mut self,
        relation: PeeringRelationId,
        fields: u8,
        list: bool,
        target: Option<bee_core::NodeId>,
        socket: usize,
        endpoint: SocketAddr,
        wall: u64,
    ) -> Result<DirectoryQuery> {
        self.peering_directory_query_endpoints(relation, fields, list, target, vec![(socket, endpoint)], wall)
    }

    /// 对同一份受限查询只签名一次，再发送到关系配置的全部入口。
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn peering_directory_query_endpoints(
        &mut self,
        relation: PeeringRelationId,
        fields: u8,
        list: bool,
        target: Option<bee_core::NodeId>,
        endpoints: Vec<(usize, SocketAddr)>,
        wall: u64,
    ) -> Result<DirectoryQuery> {
        self.peering_directory_query_endpoints_target(
            relation,
            fields,
            list,
            target.map(DirectoryTarget::Node),
            endpoints,
            wall,
        )
    }

    /// 对同一份受限查询只签名一次，再发送到关系配置的全部入口。
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn peering_directory_query_endpoints_target(
        &mut self,
        relation: PeeringRelationId,
        fields: u8,
        list: bool,
        target: Option<DirectoryTarget>,
        endpoints: Vec<(usize, SocketAddr)>,
        wall: u64,
    ) -> Result<DirectoryQuery> {
        let (requester_network, requester, group, expires) = {
            let state = self
                .management_state()
                .ok_or(Error::Rpc(RpcFailure::PolicyUnavailable))?;
            let entry = state
                .peering_relation(&relation.bytes())
                .filter(|entry| entry.relation.active_at(wall))
                .ok_or(Error::Rpc(RpcFailure::PolicyUnavailable))?;
            let value = &entry.relation;
            if value.id(state.network(), state.root()).ok() != Some(relation) {
                return Err(Error::Rpc(RpcFailure::PolicyUnavailable));
            }
            let member = state
                .member(&self.id(), wall)
                .ok_or(Error::Rpc(RpcFailure::PolicyUnavailable))?;
            let expires = wall
                .saturating_add(QUERY_TTL_SECS)
                .min(entry.relation.expires)
                .min(member.expires);
            if expires <= wall {
                return Err(Error::Rpc(RpcFailure::PeeringSessionExpired));
            }
            (
                state.network(),
                self.id(),
                member.group.map(|group| group.get()),
                expires,
            )
        };
        let query = DirectoryQuery::new_subject(
            relation,
            requester_network,
            PeeringSubject::Member(requester),
            group,
            fields,
            list,
            target,
            wall,
            expires,
        )?;
        let query = self.sign_peering_directory_query(query, relation, wall)?;
        self.peering_send_directory_query(relation, &query, endpoints, wall)?;
        Ok(query)
    }

    /// 当 TUN 收到尚无关系路由的包时，向所有活动关系发出地址目标查询。
    /// 只有本机具备发现签发能力时才可立即发出；回复由调用方按目标补充索引，不替换完整目录。
    pub(crate) fn peering_directory_query_destination(&mut self, destination: IpAddr, wall: u64) -> Result<()> {
        let relations = {
            let Some(state) = self.management_state() else {
                return Ok(());
            };
            let network = state.network();
            let root = state.root();
            state
                .peering_relations()
                .filter(|entry| entry.relation.active_at(wall))
                .filter_map(|entry| entry.relation.id(network, root).ok())
                .collect::<Vec<_>>()
        };
        let generations = self.peering_endpoint_generations();
        for relation in relations {
            self.peering
                .enforcement
                .directory_targets
                .entry(relation)
                .or_default()
                .retain(|_, expiry| *expiry > wall);
            if self
                .peering
                .enforcement
                .directory_targets
                .get(&relation)
                .is_some_and(|targets| targets.contains_key(&destination))
            {
                continue;
            }
            let can_issue = self.peering_can_issue(relation, wall);
            if !can_issue {
                continue;
            }
            let endpoints = self.peering.enforcement.endpoints.select_sendable_for_guest(
                relation,
                wall,
                &generations,
                bee_core::peering::service::PEERING_SERVICE_ENDPOINT_LIMIT,
            );
            if endpoints.is_empty() {
                continue;
            }
            self.peering
                .enforcement
                .directory_targets
                .entry(relation)
                .or_default()
                .insert(destination, wall.saturating_add(QUERY_TTL_SECS));
            let sent = self.peering_directory_query_endpoints_target(
                relation,
                DISCOVERY_FIELD_MEMBERS | DISCOVERY_FIELD_CANDIDATES,
                false,
                Some(DirectoryTarget::Address(destination)),
                endpoints,
                wall,
            );
            if let Err(error) = sent {
                self.peering.enforcement.directory_targets.remove(&relation);
                return Err(error);
            }
        }
        Ok(())
    }

    /// 向关系的全部已配置入口发送同一份已签名查询；至少一个入口写入成功才视为已请求。
    pub(crate) fn peering_send_directory_query(
        &mut self,
        relation: PeeringRelationId,
        query: &DirectoryQuery,
        endpoints: Vec<(usize, SocketAddr)>,
        wall: u64,
    ) -> Result<usize> {
        if endpoints.is_empty() {
            return Err(Error::Rpc(RpcFailure::PeeringBadView));
        }
        let encoded = query.encode()?;
        let mut sent = 0usize;
        let mut last_error = None;
        for (socket, endpoint) in endpoints
            .into_iter()
            .take(bee_core::peering::service::PEERING_SERVICE_ENDPOINT_LIMIT)
        {
            // 所有尝试（包含失败和短写）都要更新候选排序。
            self.peering
                .enforcement
                .endpoints
                .note_attempt(relation, socket, endpoint, wall);
            match self.send_udp_checked(socket, None, endpoint, &encoded) {
                Ok(length) if length == encoded.len() => sent += 1,
                Ok(_) => last_error = Some(Error::Invalid("DIRECTORY_QUERY_SHORT_WRITE")),
                Err(error) => last_error = Some(error),
            }
        }
        if sent == 0 {
            return Err(last_error.unwrap_or(Error::Rpc(RpcFailure::PeeringBadView)));
        }
        self.peering.enforcement.directory_requested.insert(relation, wall);
        Ok(sent)
    }

    /// 将签发服务随响应下发的会合材料应用到本机；地址族不匹配时忽略而不阻断其他材料。
    pub(crate) fn peering_apply_service_rendezvous(
        &mut self,
        relation: PeeringRelationId,
        hint: bee_core::peering::service::PeeringServiceRendezvous,
        wall: u64,
    ) -> Result<bool> {
        let Some((socket, _)) = self.transports.udp_local_for_family(hint.endpoint.is_ipv6()) else {
            return Ok(false);
        };
        let unchanged = self
            .peering
            .enforcement
            .privacy
            .rendezvous_controls
            .get(&relation)
            .is_some_and(|control| {
                control.service_address == hint.endpoint
                    && control.socket == socket
                    && *control.key.to_bytes() == hint.key
            });
        if unchanged {
            return Ok(false);
        }
        self.privacy_relay_set_rendezvous_endpoint(relation, hint.endpoint, socket, hint.key, wall)?;
        Ok(true)
    }

    pub(crate) fn peering_directory_summary(&self, relation: PeeringRelationId, wall: u64) -> (bool, u64, u64) {
        let Some(state) = self.management_state() else {
            return (false, 0, 0);
        };
        let Some(entry) = state
            .peering_relation(&relation.bytes())
            .filter(|entry| entry.relation.active_at(wall))
        else {
            return (false, 0, 0);
        };
        let key = DirectoryCacheKey {
            relation,
            relation_generation: entry.relation.generation,
            relation_op: entry.op,
            requester: self.id(),
            purpose: PeeringPurpose::Discovery,
            policy_op: state
                .peering_discovery(&relation.bytes())
                .map_or(OpId::NONE, |entry| entry.op),
        };
        match self.peering.enforcement.directory.peek(&key, wall) {
            Some(Some(record)) => (true, record.members.len() as u64, record.candidates.len() as u64),
            _ => (false, 0, 0),
        }
    }

    pub fn peering_directory_cached(&mut self, relation: PeeringRelationId, wall: u64) -> Option<DirectoryRecord> {
        let (active, relation_generation, relation_op, policy_op) = {
            let state = self.management_state()?;
            let relation_entry = state.peering_relation(&relation.bytes())?;
            let policy_op = state
                .peering_discovery(&relation.bytes())
                .map_or(OpId::NONE, |entry| entry.op);
            (
                relation_entry.relation.active_at(wall),
                relation_entry.relation.generation,
                relation_entry.op,
                policy_op,
            )
        };
        if !active {
            self.peering.enforcement.directory.clear_relation(relation);
            return None;
        }
        let key = DirectoryCacheKey {
            relation,
            relation_generation,
            relation_op,
            requester: self.id(),
            purpose: PeeringPurpose::Discovery,
            policy_op,
        };
        match self.peering.enforcement.directory.get(&key, wall) {
            Some(Some(record)) => Some(record.clone()),
            _ => None,
        }
    }

    /// 诊断不清理缓存，也不刷新目录。
    pub(super) fn peek_directory_target(
        &self,
        relation: PeeringRelationId,
        target: NodeId,
        address: IpAddr,
        wall: u64,
    ) -> Option<&DirectoryMember> {
        let state = self.management_state()?;
        let entry = state.peering_relation(&relation.bytes())?;
        let key = DirectoryCacheKey {
            relation,
            relation_generation: entry.relation.generation,
            relation_op: entry.op,
            requester: self.id(),
            purpose: PeeringPurpose::Discovery,
            policy_op: state
                .peering_discovery(&relation.bytes())
                .map_or(OpId::NONE, |entry| entry.op),
        };
        let enforcement = &self.peering.enforcement;
        if let Some(Some(record)) = enforcement.directory.peek(&key, wall)
            && let Some(member) = record
                .members
                .iter()
                .find(|m| m.node == target && m.subject.id() == target)
        {
            return member.addresses.contains(&address).then_some(member);
        }
        let (member, expires) = enforcement.directory_target_members.get(&(relation, address))?;
        (*expires > wall
            && member.node == target
            && member.subject.id() == target
            && member.addresses.contains(&address))
        .then_some(member)
    }

    pub(crate) fn peering_directory_target_member(
        &mut self,
        relation: PeeringRelationId,
        target: NodeId,
        address: IpAddr,
        wall: u64,
    ) -> Option<(DirectoryMember, u64)> {
        if let Some(record) = self.peering_directory_cached(relation, wall)
            && let Some(member) = record
                .members
                .iter()
                .find(|member| member.node == target && member.subject.id() == target)
        {
            return member
                .addresses
                .contains(&address)
                .then(|| (member.clone(), record.expires));
        }
        self.peering
            .enforcement
            .directory_target_members
            .retain(|(relation_entry, _), (_, expires)| *relation_entry != relation || *expires > wall);
        self.peering
            .enforcement
            .directory_target_members
            .get(&(relation, address))
            .filter(|(member, expires)| {
                *expires > wall
                    && member.node == target
                    && member.subject.id() == target
                    && member.addresses.contains(&address)
            })
            .map(|(member, expires)| (member.clone(), *expires))
    }

    /// 返回经验证目录记录的成员组事实：外层 `None` 表示没有可用记录或未列出该成员（未知），
    /// `Some(None)` 表示记录确认该成员未分组，`Some(Some(group))` 表示明确分组。
    /// 规则仅负责匹配，不能作为成员组事实的来源。
    pub(crate) fn peering_directory_member_group(
        &mut self,
        relation: PeeringRelationId,
        node: bee_core::NodeId,
        wall: u64,
    ) -> Option<Option<u32>> {
        let (active, relation_generation, relation_op, policy_op) = {
            let state = self.management_state()?;
            let relation_entry = state.peering_relation(&relation.bytes())?;
            let policy_op = state
                .peering_discovery(&relation.bytes())
                .map_or(OpId::NONE, |entry| entry.op);
            (
                relation_entry.relation.active_at(wall),
                relation_entry.relation.generation,
                relation_entry.op,
                policy_op,
            )
        };
        if !active {
            return None;
        }
        let key = DirectoryCacheKey {
            relation,
            relation_generation,
            relation_op,
            requester: self.id(),
            purpose: PeeringPurpose::Discovery,
            policy_op,
        };
        self.peering
            .enforcement
            .directory
            .get(&key, wall)
            .flatten()
            .and_then(|record| record.members.iter().find(|member| member.node == node))
            .map(|member| member.group)
            .or_else(|| {
                self.peering
                    .enforcement
                    .directory_target_members
                    .iter()
                    .find_map(|((id, _), (member, expiry))| {
                        (*id == relation && *expiry > wall && member.node == node).then_some(member.group)
                    })
            })
    }

    pub(crate) fn directory_datagram(
        &mut self,
        socket_index: usize,
        address: SocketAddr,
        bytes: &[u8],
        wall: u64,
        now: u64,
    ) -> Result<()> {
        #[cfg(any(target_os = "linux", windows))]
        if bytes.starts_with(RECORD_PREFIX) {
            let local = self.transports.udp_local(socket_index)?;
            if self.guest_gateway_peer_datagram(local, address, bytes, wall, now)? {
                return Ok(());
            }
        }
        if bytes.starts_with(QUERY_PREFIX) {
            self.directory_query_datagram(socket_index, address, bytes, wall, now)
        } else if bytes.starts_with(RECORD_PREFIX) {
            self.directory_record_datagram_from(Some((socket_index, address)), bytes, wall)
        } else {
            Err(Error::Decode(bee_core::DecodeError::InvalidValue {
                field: "directory datagram",
                reason: "unknown frame magic",
            }))
        }
    }

    pub(crate) fn peering_directory_query_response(
        &mut self,
        bytes: &[u8],
        wall: u64,
        now: u64,
    ) -> Result<Option<Vec<u8>>> {
        Ok(self.peering_directory_query_response_inner(bytes, wall, now)?.encoded)
    }

    fn check_directory_scope(
        &self,
        delegation: Option<&bee_core::peering::authorization::PeeringIssuerDelegation>,
    ) -> Result<()> {
        let Some((d, scope)) = delegation.and_then(|d| d.scope.map(|scope| (d, scope))) else {
            return Ok(());
        };
        let state = self
            .management_state()
            .ok_or(Error::Rpc(RpcFailure::PolicyUnavailable))?;
        if !state
            .peering_relation(&d.relation.bytes())
            .is_some_and(|entry| entry.relation.generation == scope.generation)
            || !self.peering.enforcement.floors.permits(
                d.relation,
                d.network,
                bee_core::peering::authorization::RevocationPurpose::Access,
                scope.generation,
                scope.version,
            )
        {
            return Err(Error::Rpc(RpcFailure::PeeringRevoked));
        }
        Ok(())
    }
    fn peering_directory_query_response_inner(&mut self, bytes: &[u8], wall: u64, now: u64) -> Result<DirectoryReply> {
        let query = DirectoryQuery::decode(bytes)?;
        let relation = query.relation;
        let (remote_network, remote_root) = self.privacy_relation_remote(relation, wall)?;
        query.verify_for_responder(remote_root, remote_network, relation, wall)?;
        self.check_directory_scope(query.delegation.as_ref())?;
        // 只发布本关系 DHT 绑定 socket 上、当前有效且具备外部证明的地址；不跨 socket 或跨关系复用。
        #[cfg(all(any(target_os = "linux", windows), feature = "connectivity-dht"))]
        let announce_external = {
            let families = self
                .peering
                .enforcement
                .relation_dht_effective
                .get(&relation)
                .map_or([None, None], |state| state.families);
            families
                .into_iter()
                .flatten()
                .filter_map(|family| {
                    let binding = self.peering.enforcement.relation_dht_bindings.get(&relation)?;
                    if family.effective != bee_core::management::DhtMode::Announce
                        || binding.mode != bee_core::management::DhtMode::Announce
                        || family.socket_generation != Some(self.transports.sockets.get(family.socket)?.generation())
                    {
                        return None;
                    }
                    let selected = if self.transports.udp_local(family.socket).ok()?.is_ipv6() {
                        binding.ipv6_socket
                    } else {
                        binding.ipv4_socket
                    };
                    if selected != Some(family.socket) {
                        return None;
                    }
                    self.peering_relation_external(family.socket, now)
                })
                .filter(|(external, deadline)| *deadline > now && bee_core::native::public_dht_target(*external))
                .map(|(external, _)| external)
                .collect::<Vec<_>>()
        };
        #[cfg(not(all(any(target_os = "linux", windows), feature = "connectivity-dht")))]
        let announce_external: Vec<SocketAddr> = {
            let _ = now;
            Vec::new()
        };
        let (response, return_peer) = {
            let state = self
                .management_state()
                .ok_or(Error::Rpc(RpcFailure::PolicyUnavailable))?;
            let relation_entry = state
                .peering_relation(&relation.bytes())
                .map(|entry| &entry.relation)
                .ok_or(Error::Rpc(RpcFailure::PolicyUnavailable))?;
            if relation_entry.id(state.network(), state.root()).ok() != Some(relation) {
                return Err(Error::Rpc(RpcFailure::PolicyUnavailable));
            }
            let policy_entry = state.peering_discovery(&relation.bytes());
            let policy = policy_entry.map(|entry| &entry.policy);
            let outcome = evaluate_discovery_subject(
                relation_entry,
                policy,
                &query.requester_subject_info(),
                wall,
                query.list,
                query.fields,
            );
            let DiscoveryOutcome::Allowed { fields, .. } = outcome else {
                // 未授权、枚举禁止和未知目标不返回差异化证据。
                return Ok(DirectoryReply::empty(relation));
            };
            let policy = policy.ok_or(Error::Rpc(RpcFailure::PolicyUnavailable))?;
            let selector = query.target_selector();
            if query.requester_identity.is_guest() && selector.is_none() {
                return Ok(DirectoryReply::empty(relation));
            }
            let return_peer = (fields & DISCOVERY_FIELD_CANDIDATES != 0 && query.requester_identity.is_member())
                .then_some((query.requester, query.group, query.expires));
            let claims = state.claims();
            let dynamic = self.address_view();
            let mut candidates = self
                .addresses()
                .unwrap_or_default()
                .into_iter()
                .map(|endpoint| DirectoryCandidate {
                    node: self.id(),
                    endpoint,
                })
                .collect::<Vec<_>>();
            if fields & DISCOVERY_FIELD_CANDIDATES != 0 {
                for endpoint in announce_external {
                    if !candidates.iter().any(|candidate| candidate.endpoint == endpoint) {
                        candidates.push(DirectoryCandidate {
                            node: self.id(),
                            endpoint,
                        });
                    }
                }
                let member_endpoints = candidates
                    .iter()
                    .map(|candidate| candidate.endpoint)
                    .collect::<Vec<_>>();
                candidates.extend(self.guest_gateway_candidates(wall, &member_endpoints));
            }
            let mut members = Vec::new();
            for configured in state.configured_members() {
                let Some(active) = state.member(&configured.node, wall) else {
                    continue;
                };
                let node = configured.node;
                let mut addresses = claims
                    .iter()
                    .filter(|claim| claim.node == node && claim.valid_until > wall)
                    .map(|claim| claim.address)
                    .collect::<Vec<_>>();
                if let Some(view) = &dynamic {
                    for entry in &view.entries {
                        if entry.node == node
                            && entry.phase == bee_core::ipam::Phase::Active
                            && entry.valid_until > wall
                            && entry.kind != bee_core::management::AddressClaimKind::Guest
                        {
                            addresses.push(entry.address);
                        }
                    }
                }
                members.push(DirectoryMember {
                    node,
                    subject: bee_core::peering::authorization::PeeringSubject::Member(node),
                    group: active.group.map(|group| group.get()),
                    addresses,
                    services: Vec::new(),
                });
            }
            let network = state.network();
            let guest_entries = self.active_guest_entries(wall);
            let mut guests: BTreeMap<bee_core::peering::authorization::PeeringSubject, Vec<IpAddr>> = BTreeMap::new();
            for declaration in state.guest_addresses() {
                if declaration.valid_until <= wall {
                    continue;
                }
                let Ok(subject) =
                    bee_core::peering::authorization::PeeringSubject::guest(network, declaration.guest_public)
                else {
                    continue;
                };
                if dynamic.is_none() {
                    continue;
                }
                let proof =
                    bee_core::ipam::guest_address_proof(network, &declaration.guest_public, declaration.pool).ok();
                let owner = bee_core::identity::node_id(&declaration.guest_public);
                let addresses = guests.entry(subject).or_default();
                for entry in &guest_entries {
                    if entry.kind != bee_core::management::AddressClaimKind::Guest
                        || entry.phase != bee_core::ipam::Phase::Active
                        || entry.valid_until <= wall
                        || entry.node != owner
                        || entry.pool != declaration.pool
                        || proof.is_some_and(|proof| entry.authority_proof != proof)
                        || declaration.guest_address.is_some_and(|fixed| entry.address != fixed)
                    {
                        continue;
                    }
                    if !addresses.contains(&entry.address) {
                        addresses.push(entry.address);
                    }
                }
            }
            for (subject, addresses) in guests {
                if addresses.is_empty() {
                    continue;
                }
                members.push(DirectoryMember {
                    node: subject.id(),
                    subject,
                    group: None,
                    addresses,
                    services: Vec::new(),
                });
            }
            // 成员证明只覆盖本人。先过滤再匹配查询，避免借查询结果探知未获授权的其他成员。
            if self.management_signer().is_none()
                && let Some(scope) = self.peering_issuer_delegation(relation).and_then(|d| d.scope)
            {
                members.retain(|member| member.subject == PeeringSubject::Member(self.id()));
                for member in &mut members {
                    member.addresses.retain(|address| scope.owns(*address));
                }
                candidates.retain(|candidate| candidate.node == self.id());
            }
            let has_selector = selector.is_some();
            let requested_node = match selector {
                None => None,
                Some(bee_core::peering::discovery::DirectoryTarget::Node(node)) => members
                    .iter()
                    .find(|member| member.node == node)
                    .map(|member| member.node),
                Some(bee_core::peering::discovery::DirectoryTarget::Address(address)) => {
                    let mut matches = members.iter().filter(|member| member.addresses.contains(&address));
                    match (matches.next(), matches.next()) {
                        (Some(member), None) => Some(member.node),
                        _ => None,
                    }
                }
                Some(bee_core::peering::discovery::DirectoryTarget::Name(name)) => {
                    let normalized = name.trim_end_matches('.').to_ascii_lowercase();
                    members.iter().find_map(|member| {
                        let local = state
                            .node_names()
                            .get(&member.node)
                            .is_some_and(|local| local.trim_end_matches('.').eq_ignore_ascii_case(&normalized));
                        local.then_some(member.node)
                    })
                }
            };
            if has_selector && requested_node.is_none() {
                return Ok(DirectoryReply::empty(relation));
            }
            let mut extra_guests = BTreeSet::new();
            let mut extra_expiry = None;
            if !query.list
                && query.requester_identity.is_member()
                && let Some(node) = requested_node
                && let Some(member) = members
                    .iter()
                    .find(|member| member.node == node && member.subject.is_guest())
                && let Some(local_expiry) = self
                    .peering
                    .enforcement
                    .guest_publications
                    .get(&relation)
                    .and_then(|guests| guests.get(&node))
                    .copied()
                    .filter(|expiry| *expiry == PERMANENT || *expiry > wall)
                && let Some(rule_expiry) = guest_publication_authorization(
                    state,
                    relation,
                    &query.requester_identity,
                    node,
                    &member.addresses,
                    wall,
                )
            {
                let expiry = local_expiry.min(rule_expiry);
                if expiry > wall {
                    extra_guests.insert(node);
                    extra_expiry = Some(expiry);
                }
            }
            let Some(mut view) = build_directory_view_with_extra(
                relation,
                policy,
                outcome,
                requested_node,
                members,
                candidates,
                &extra_guests,
            )?
            else {
                return Ok(DirectoryReply::empty(relation));
            };
            view.requester = query.requester;
            view.requester_identity = query.requester_identity;
            let mut expires = wall
                .saturating_add(RECORD_TTL_SECS)
                .min(policy.valid_until)
                .min(relation_entry.expires);
            if let Some(until) = extra_expiry {
                expires = expires.min(until);
            }
            let record = DirectoryRecord::from_view(&view, state.network(), wall, expires)?;
            (self.sign_peering_directory_record(record, relation, wall)?, return_peer)
        };
        let encoded = response.encode()?;
        if encoded.len() > UDP_DIRECTORY_MAX {
            return Err(Error::Rpc(RpcFailure::ResourceExhausted));
        }
        Ok(DirectoryReply {
            relation,
            encoded: Some(encoded),
            return_peer,
        })
    }

    fn directory_query_datagram(
        &mut self,
        socket_index: usize,
        address: SocketAddr,
        bytes: &[u8],
        wall: u64,
        now: u64,
    ) -> Result<()> {
        let DirectoryReply {
            relation,
            encoded,
            return_peer,
        } = self.peering_directory_query_response_inner(bytes, wall, now)?;
        let Some(encoded) = encoded else {
            return Ok(());
        };
        if self.send_udp_checked(socket_index, None, address, &encoded)? != encoded.len() {
            return Err(Error::Invalid("DIRECTORY_RESPONSE_SHORT_WRITE"));
        }
        if let Some((peer, peer_group, query_expires)) = return_peer {
            self.peering_observe_return_candidate(
                relation,
                peer,
                peer_group,
                socket_index,
                address,
                wall,
                now,
                query_expires,
            );
        }
        Ok(())
    }

    /// 转发路径收到的目录记录没有可用于传输提示的本机到达地址；只有成员身份握手完成后才更新入口验证时间。
    pub(crate) fn directory_record_datagram(&mut self, bytes: &[u8], wall: u64) -> Result<()> {
        self.directory_record_datagram_from(None, bytes, wall)
    }

    fn directory_record_datagram_from(
        &mut self,
        arrival: Option<(usize, SocketAddr)>,
        bytes: &[u8],
        wall: u64,
    ) -> Result<()> {
        let record = DirectoryRecord::decode(bytes)?;
        let relation = record.relation;
        let (remote_network, remote_root) = self.privacy_relation_remote(relation, wall)?;
        record.verify_for_requester(remote_root, remote_network, relation, self.id(), wall)?;
        self.check_directory_scope(record.delegation.as_ref())?;
        let scoped = record.delegation.as_ref().is_some_and(|d| d.scope.is_some());
        // 成员可证明自己的虚拟地址，但不能指示接收方拨号到任意第三方端点。
        // 保留签名原文供缓存核验，传输索引仅采纳本次直接收到回复的地址。
        let mut observed;
        let transport_record = if scoped {
            observed = record.clone();
            observed
                .candidates
                .retain(|candidate| arrival.is_some_and(|(_, endpoint)| candidate.endpoint == endpoint));
            &observed
        } else {
            &record
        };
        let matched_targets = self
            .peering
            .enforcement
            .directory_targets
            .get_mut(&relation)
            .map(|targets| {
                targets.retain(|_, expiry| *expiry > wall);
                targets
                    .iter()
                    .filter(|(address, _)| record.members.iter().any(|member| member.addresses.contains(address)))
                    .map(|(address, _)| *address)
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();
        let cached = self.peering_directory_cached(relation, wall);
        // 单个成员的目录不能淘汰同关系中其他成员的记录，或替换签发服务的全网视图。
        let supplemental = if scoped {
            cached.as_ref().is_some_and(|current| {
                current.issuer != record.issuer || current.delegation.as_ref().is_none_or(|d| d.scope.is_none())
            })
        } else {
            !matched_targets.is_empty()
                && cached.as_ref().is_none_or(|cached| {
                    !cached
                        .members
                        .iter()
                        .all(|cached_member| record.members.iter().any(|member| member.node == cached_member.node))
                })
        };
        let socket_v4 = self.transports.udp_local_for_family(false).map(|(socket, _)| socket);
        let socket_v6 = self.transports.udp_local_for_family(true).map(|(socket, _)| socket);
        let mut protected = self.peering_relation_protected_addresses();
        protected.extend(
            transport_record
                .candidates
                .iter()
                .map(|candidate| candidate.endpoint.ip()),
        );
        let rejected = record
            .members
            .iter()
            .flat_map(|member| member.addresses.iter())
            .filter(|address| bee_core::routing::reserved_destination(**address) || protected.contains(address))
            .count();
        if rejected > 0 {
            self.record_drop_count(Error::Rpc(RpcFailure::PeeringUnderlayPrefixConflict), rejected as u64);
        }
        if supplemental {
            if let Some(targets) = self.peering.enforcement.directory_targets.get_mut(&relation) {
                for address in matched_targets {
                    targets.remove(&address);
                }
            }
            self.peering
                .enforcement
                .directory_target_members
                .retain(|(relation_entry, _), (_, expires)| *relation_entry != relation || *expires > wall);
            for member in &record.members {
                for address in &member.addresses {
                    self.peering
                        .enforcement
                        .directory_target_members
                        .insert((relation, *address), (member.clone(), record.expires));
                }
            }
            self.peering.enforcement.relation_wire.index_directory_targeted(
                transport_record,
                socket_v4,
                socket_v6,
                wall,
                &protected,
            );
        } else {
            let policy_op = self
                .management_state()
                .and_then(|state| state.peering_discovery(&relation.bytes()))
                .map_or(OpId::NONE, |entry| entry.op);
            let (relation_generation, relation_op) = {
                let state = self
                    .management_state()
                    .ok_or(Error::Rpc(RpcFailure::PolicyUnavailable))?;
                let entry = state
                    .peering_relation(&relation.bytes())
                    .ok_or(Error::Rpc(RpcFailure::PolicyUnavailable))?;
                (entry.relation.generation, entry.op)
            };
            let key = DirectoryCacheKey {
                relation,
                relation_generation,
                relation_op,
                requester: self.id(),
                purpose: PeeringPurpose::Discovery,
                policy_op,
            };
            self.peering
                .enforcement
                .directory
                .insert(key, Some(record.clone()), record.expires, wall)?;
            self.peering.enforcement.directory_refreshed.insert(relation, wall);
            self.peering.enforcement.relation_wire.index_directory(
                transport_record,
                socket_v4,
                socket_v6,
                wall,
                &protected,
            );
        }
        let observed_node = record
            .candidates
            .first()
            .map(|candidate| candidate.node)
            .filter(|node| record.candidates.iter().all(|candidate| candidate.node == *node))
            .filter(|node| {
                record
                    .members
                    .iter()
                    .any(|member| member.node == *node && !member.subject.is_guest())
            });
        if let (Some((socket, address)), Some(node)) = (arrival, observed_node) {
            let observed_is_local = self
                .addresses()
                .is_ok_and(|addresses| addresses.iter().any(|local| local.ip() == address.ip()))
                || self
                    .management_state()
                    .is_some_and(|state| state.claims().iter().any(|claim| claim.address == address.ip()))
                || self
                    .address_view()
                    .is_some_and(|view| view.entries.iter().any(|entry| entry.address == address.ip()));
            if !bee_core::routing::reserved_destination(address.ip()) && !observed_is_local {
                // 仅记录为单一成员的首选传输提示；不记入口验证，不构成已认证回程，仍需 RLH1 握手。
                self.peering.enforcement.relation_wire.observe_peer_endpoint(
                    relation,
                    node,
                    socket,
                    address,
                    record.expires,
                    wall,
                );
            }
        }
        Ok(())
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use crate::test_support::TempDir;
    use bee_core::{
        NodeId,
        identity::Identity,
        management::{
            self as gov, Action, DISCOVERY_FIELD_MEMBERS, Op, OperationClaims, PERMANENT, PeeringMemberSelector,
        },
        membership::{Ticket, TicketClaims},
        peering::authorization::PeeringRelationId,
    };
    use std::{
        net::SocketAddr,
        time::{Duration, Instant},
    };

    const WALL: u64 = crate::peering::test_support::WALL;

    fn duplicate_identity(identity: &Identity) -> Identity {
        let mut bytes = Vec::new();
        identity.write_private(&mut bytes).unwrap();
        let mut cursor = bytes.as_slice();
        Identity::read_private(&mut cursor).unwrap()
    }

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
                    assert!(Instant::now() < deadline, "directory UDP receive timed out");
                    std::thread::sleep(Duration::from_millis(1));
                }
                Err(error) => panic!("directory UDP receive failed: {error:?}"),
            }
        }
    }

    fn deliver(node: &mut Node, remote: SocketAddr, bytes: Vec<u8>) {
        let mut bytes = bytes;
        node.datagram_at(0, remote, &mut bytes, WALL, 0, true).unwrap();
    }

    #[test]
    fn signed_directory_query_returns_filtered_members_and_caches_record() {
        let dir = TempDir::new("bee-directory-query");
        let root_a = Identity::generate().unwrap();
        let root_b = Identity::generate().unwrap();
        let a_identity = Identity::generate().unwrap();
        let b_identity = Identity::generate().unwrap();
        let a_ticket = ticket(&root_a, [1; 6], &a_identity);
        let b_ticket = ticket(&root_b, [2; 6], &b_identity);
        let mut a = crate::peering::test_support::bind_member(dir.path(), a_identity, &a_ticket, root_a.public(), "a");
        let mut b = crate::peering::test_support::bind_member(dir.path(), b_identity, &b_ticket, root_b.public(), "b");
        a.attach_management_signer(duplicate_identity(&root_a)).unwrap();
        b.attach_management_signer(duplicate_identity(&root_b)).unwrap();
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
                expires: WALL + 5,
                expected_op: gov::OpId::NONE,
                enabled: true,
            })
        };
        apply_actions(
            &mut a,
            &root_a,
            vec![member(a_id), relation_action([2; 6], root_b.public())],
        );
        apply_actions(
            &mut b,
            &root_b,
            vec![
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
                    fields: DISCOVERY_FIELD_MEMBERS,
                    valid_until: WALL + 200,
                    expected_op: gov::OpId::NONE,
                    enabled: true,
                    dht: gov::DhtMode::Off,
                }),
            ],
        );
        let b_address = b.transports.udp_local(0).unwrap();
        let query = a
            .peering_directory_query(relation, DISCOVERY_FIELD_MEMBERS, false, None, 0, b_address, WALL)
            .unwrap();
        assert_eq!(query.requester, a_id);
        let (remote, encoded_query) = receive(&mut b);
        assert!(encoded_query.starts_with(b"PDQ1"));
        deliver(&mut b, remote, encoded_query);
        let (from_b, encoded_record) = receive(&mut a);
        assert!(encoded_record.starts_with(b"PDR1"));
        deliver(&mut a, from_b, encoded_record);
        let record = a
            .peering_directory_cached(relation, WALL + 1)
            .expect("verified directory record");
        assert_eq!(record.publisher_network, [2; 6]);
        assert_eq!(record.requester, a_id);
        assert_eq!(record.fields, DISCOVERY_FIELD_MEMBERS);
        assert!(record.members.iter().any(|member| member.node == b_id));
        assert!(record.members.iter().all(|member| member.node != a_id));
        assert!(
            b.peering_directory_cached(relation, WALL + 1).is_none(),
            "responder does not cache its own outbound reply"
        );
        assert!(a.peering_directory_cached(relation, WALL + 6).is_none());
    }

    #[test]
    fn directory_index_rejects_protected_and_ambiguous_remote_addresses() {
        let dir = TempDir::new("bee-directory-address-conflict");
        let root = Identity::generate().unwrap();
        let identity = Identity::generate().unwrap();
        let node_ticket = ticket(&root, [1; 6], &identity);
        let mut node =
            crate::peering::test_support::bind_member(dir.path(), identity, &node_ticket, root.public(), "conflict");
        let own_id = node.id();
        let realm: [u8; 16] = [1; 16];
        let pool: [u8; 16] = [1; 16];
        apply_actions(
            &mut node,
            &root,
            vec![
                Action::SetIpPool(gov::SetIpPool {
                    pool: pool.try_into().unwrap(),
                    realm: realm.try_into().unwrap(),
                    address: "10.1.0.0".parse().unwrap(),
                    prefix_len: 24,
                    kind: gov::PoolKind::Member,
                    lease_secs: 3600,
                }),
                Action::AddMember(gov::AddMember {
                    group: None,
                    node: own_id,
                    expires: PERMANENT,
                    relay: true,
                    data: true,
                }),
                Action::ReserveAddress(gov::ReserveAddress {
                    claim: gov::AddressClaimId::new([1; 32]).unwrap(),
                    realm: realm.try_into().unwrap(),
                    pool: pool.try_into().unwrap(),
                    node: own_id,
                    address: "10.1.0.1".parse().unwrap(),
                    kind: gov::AddressClaimKind::Static,
                    generation: 1,
                    valid_until: PERMANENT,
                }),
            ],
        );
        let relation = PeeringRelationId::from_bytes([8; 32]).unwrap();
        let node1 = [11; 32];
        let node2 = [12; 32];
        let node3 = [13; 32];
        let record = bee_core::peering::discovery::DirectoryRecord {
            relation,
            publisher_network: [2; 6],
            requester: own_id,
            requester_identity: bee_core::peering::authorization::PeeringSubject::Member(own_id),
            version: 1,
            fields: DISCOVERY_FIELD_MEMBERS,
            members: vec![
                bee_core::peering::discovery::DirectoryMember {
                    node: node1,
                    subject: bee_core::peering::authorization::PeeringSubject::Member(node1),
                    group: None,
                    addresses: vec![
                        "10.1.0.1".parse().unwrap(),
                        "10.9.0.2".parse().unwrap(),
                        "127.0.0.1".parse().unwrap(),
                    ],
                    services: Vec::new(),
                },
                bee_core::peering::discovery::DirectoryMember {
                    node: node2,
                    subject: bee_core::peering::authorization::PeeringSubject::Member(node2),
                    group: None,
                    addresses: vec!["10.9.0.2".parse().unwrap()],
                    services: Vec::new(),
                },
                bee_core::peering::discovery::DirectoryMember {
                    node: node3,
                    subject: bee_core::peering::authorization::PeeringSubject::Member(node3),
                    group: None,
                    addresses: vec!["10.9.0.3".parse().unwrap()],
                    services: Vec::new(),
                },
            ],
            services: Vec::new(),
            candidates: Vec::new(),
            not_before: WALL,
            expires: WALL + 50,
            issuer: [0; 32],
            delegation: None,
            signature: [0; 64],
        };
        let protected = node.peering_relation_protected_addresses();
        node.peering
            .enforcement
            .relation_wire
            .index_directory(&record, None, None, WALL, &protected);
        assert!(
            node.peering_relation_destination("10.1.0.1".parse().unwrap(), WALL + 1)
                .is_none()
        );
        assert!(
            node.peering_relation_destination("127.0.0.1".parse().unwrap(), WALL + 1)
                .is_none()
        );
        assert!(
            node.peering_relation_destination("10.9.0.2".parse().unwrap(), WALL + 1)
                .is_none()
        );
        assert!(node.peering_relation_address_conflict("10.9.0.2".parse().unwrap(), WALL + 1));
        assert_eq!(
            node.peering_relation_destination("10.9.0.3".parse().unwrap(), WALL + 1),
            Some((relation, node3))
        );
        let (routes, conflicts) = node.peering_relation_host_routes(WALL + 1);
        assert!(conflicts >= 1);
        assert_eq!(routes.len(), 1);
        assert_eq!(routes[0].addr(), "10.9.0.3".parse::<std::net::IpAddr>().unwrap());
        assert_eq!(routes[0].prefix_len(), 32);
    }
}
