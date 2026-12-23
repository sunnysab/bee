//! 自动访问凭据交换：根签发者携带本侧授权凭据请求对端独立评估并返回对向凭据。
//!
//! 两端都先按本地规则验证具体请求，才把对向签发的短期凭据写入运行态。

use crate::Node;
use bee_core::{
    Error, Result, RpcFailure,
    management::{DISCOVERY_FIELD_CANDIDATES, DISCOVERY_FIELD_MEMBERS, DISCOVERY_FIELD_SERVICES, PERMANENT},
    peering::authorization::{
        AccessDecision, AccessDirection, AccessRequest, DELEGATION_PURPOSE_ACCESS, DELEGATION_PURPOSE_MEMBER,
        PROTOCOL_ANY, PROTOCOL_TCP, PROTOCOL_UDP, PeeringAccessCredential, PeeringAccessQuery, PeeringMemberInfo,
        PeeringRelationId, PortRect, effective_access_ports, evaluate_access, intersect_port_rects,
        select_effective_ports,
    },
};
use std::net::SocketAddr;

const QUERY_PREFIX: &[u8; 4] = b"PAQ1";
const CREDENTIAL_PREFIX: &[u8; 4] = b"PAC1";
const QUERY_TTL_SECS: u64 = 30;
const UDP_ACCESS_MAX: usize = 1200;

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
        self.peering
            .enforcement
            .directory_endpoints
            .insert(relation, (socket, endpoint));
        self.persist_peering_control()?;
        Ok(())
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
        let fields = DISCOVERY_FIELD_MEMBERS | DISCOVERY_FIELD_SERVICES | DISCOVERY_FIELD_CANDIDATES;
        for relation in relations {
            self.peering.enforcement.relation_wire.prune(wall);
            let member_credential_stale = self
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
                || member_credential_stale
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
            self.privacy_relay_tick(relation, wall)?;
            let cached = self.peering_directory_cached(relation, wall);
            let refreshed = self.peering.enforcement.directory_refreshed.get(&relation).copied();
            let refresh_due = cached.is_none() || refreshed.is_none_or(|at| wall.saturating_sub(at) >= 45);
            if refresh_due {
                if self.peering.enforcement.directory_requested.get(&relation) == Some(&wall) {
                    continue;
                }
                if self.peering_can_issue(relation, wall) {
                    let Some((socket, endpoint)) = self.peering.enforcement.directory_endpoints.get(&relation).copied()
                    else {
                        continue;
                    };
                    self.peering_directory_query(relation, fields, false, None, socket, endpoint, wall)?;
                } else {
                    self.peering_request_directory_query(relation, fields, false, None, wall, now)?;
                }
                continue;
            }
            let Some(record) = cached else {
                continue;
            };
            if self.privacy_relay_auto_start(relation, wall, now)?.is_some() {
                return Ok(());
            }
            if self.peering.enforcement.access_requested.get(&relation) != Some(&wall)
                && let Some(request) = self.next_access_request(relation, &record, wall)?
            {
                let target_endpoint = record
                    .candidates
                    .iter()
                    .find(|candidate| candidate.node == request.target)
                    .map(|candidate| candidate.endpoint)
                    .or_else(|| {
                        self.peering
                            .enforcement
                            .directory_endpoints
                            .get(&relation)
                            .map(|(_, endpoint)| *endpoint)
                    })
                    .ok_or(Error::Rpc(RpcFailure::PeeringBadView))?;
                if self.peering_can_issue_purpose(relation, DELEGATION_PURPOSE_ACCESS, wall) {
                    let socket = self
                        .peering
                        .enforcement
                        .directory_endpoints
                        .get(&relation)
                        .map_or(0, |(socket, _)| *socket);
                    self.peering_request_access_credential(relation, request, socket, target_endpoint, wall)?;
                } else {
                    self.peering_request_access_credential_from_service(
                        relation,
                        request,
                        0,
                        target_endpoint,
                        wall,
                        now,
                    )?;
                }
                self.peering.enforcement.access_requested.insert(relation, wall);
                return Ok(());
            }
            if self
                .peering
                .enforcement
                .relation_wire
                .local_credential(relation, wall)
                .is_some()
                && let Some((peer, candidate_socket, candidate_endpoint)) = self
                    .peering
                    .enforcement
                    .relation_wire
                    .next_relation_candidate(relation, self.id(), wall)
            {
                self.peering_relation_connect(relation, peer, candidate_socket, candidate_endpoint, wall)?;
                return Ok(());
            }
        }
        Ok(())
    }

    fn next_access_request(
        &mut self,
        relation: PeeringRelationId,
        record: &bee_core::peering::discovery::DirectoryRecord,
        wall: u64,
    ) -> Result<Option<AccessRequest>> {
        let (addresses, remote_network, local_info, rules) = {
            let state = self
                .management_state()
                .ok_or(Error::Rpc(RpcFailure::PolicyUnavailable))?;
            let relation_entry = state
                .peering_relation(&relation.bytes())
                .filter(|entry| entry.relation.active_at(wall))
                .ok_or(Error::Rpc(RpcFailure::PolicyUnavailable))?;
            let member = state
                .member(&self.id(), wall)
                .filter(|member| member.data)
                .ok_or(Error::Rpc(RpcFailure::PeeringMemberInactive))?;
            let addresses = state
                .claims()
                .into_iter()
                .filter(|claim| claim.node == self.id() && claim.valid_until > wall)
                .map(|claim| claim.address)
                .collect::<Vec<_>>();
            if addresses.is_empty() {
                return Ok(None);
            }
            let rules = state
                .peering_access_rules(&relation.bytes())
                .filter(|entry| {
                    entry.rule.direction == AccessDirection::LocalToRemote
                        && (entry.rule.valid_until == PERMANENT || entry.rule.valid_until > wall)
                })
                .map(|entry| entry.rule.clone())
                .collect::<Vec<_>>();
            let local_info = PeeringMemberInfo {
                node: self.id(),
                group: member.group.map(|group| group.get()),
                active: true,
            };
            (addresses, relation_entry.relation.remote_network, local_info, rules)
        };
        for member in &record.members {
            let target_info = PeeringMemberInfo {
                node: member.node,
                group: member.group,
                active: true,
            };
            for rule in &rules {
                if rule.effect != bee_core::management::Effect::Allow || !rule.target.matches(&target_info) {
                    continue;
                }
                let protocols: Vec<u8> = match rule.protocol {
                    PROTOCOL_ANY => vec![PROTOCOL_TCP, PROTOCOL_UDP],
                    value => vec![value],
                };
                for protocol in protocols {
                    for target_address in &member.addresses {
                        let Some(source_address) = addresses.iter().copied().find(|address| {
                            address.is_ipv4() == target_address.is_ipv4()
                                && rule.source.is_none_or(|prefix| prefix.contains(*address))
                                && rule.destination.is_none_or(|prefix| prefix.contains(*target_address))
                        }) else {
                            continue;
                        };
                        let (source_port, destination_port) = if matches!(protocol, PROTOCOL_TCP | PROTOCOL_UDP) {
                            (rule.source_ports.start, rule.destination_ports.start)
                        } else {
                            (0, 0)
                        };
                        let request = AccessRequest {
                            relation,
                            direction: AccessDirection::LocalToRemote,
                            initiator: self.id(),
                            target: member.node,
                            initiator_address: source_address,
                            target_address: *target_address,
                            protocol,
                            source_port,
                            destination_port,
                        };
                        let decision = evaluate_access(rules.iter(), &request, &local_info, &target_info, wall);
                        if !decision.allowed() {
                            continue;
                        }
                        let already_installed = self.peering.enforcement.credentials.values().any(|credential| {
                            credential.issuing_network == remote_network
                                && credential.expires > wall.saturating_add(15)
                                && credential.matches_request(&request, wall)
                                && self.peering.enforcement.floors.permits(
                                    relation,
                                    remote_network,
                                    bee_core::peering::authorization::RevocationPurpose::Access,
                                    credential.generation,
                                    credential.policy_version,
                                )
                        });
                        if !already_installed {
                            return Ok(Some(request));
                        }
                    }
                }
            }
        }
        Ok(None)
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
        if request.relation != relation
            || request.direction != AccessDirection::LocalToRemote
            || request.initiator != self.id()
        {
            return Err(Error::Rpc(RpcFailure::PeeringGrantOutOfScope));
        }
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
        let (local_network, generation, member, ports, version, expiry) = {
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
            let expiry = bounded_expiry(wall, rule_expires, relation_entry.expires).min(member.expires);
            let effective =
                effective_access_ports(rules.iter().copied(), &request, &initiator_info, &target_info, wall);
            let ports = select_effective_ports(&effective, request.source_port, request.destination_port)
                .ok_or(Error::Rpc(RpcFailure::PeeringDenied))?;
            (
                state.network(),
                relation_entry.generation,
                member.group.map(|group| group.get()),
                ports,
                version,
                expiry,
            )
        };
        let credential =
            PeeringAccessCredential::new(relation, local_network, &request, generation, version, wall, expiry)?
                .with_ports(ports.source, ports.destination)?
                .with_subject_group(member)?;
        let credential = self.sign_peering_access_credential(credential, relation, wall)?;
        let credential_bytes = credential.encode()?;
        self.peering_send_access_query(relation, request, credential_bytes, socket, endpoint)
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

    fn access_query_datagram(
        &mut self,
        socket_index: usize,
        address: SocketAddr,
        bytes: &[u8],
        wall: u64,
    ) -> Result<()> {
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
        if self.send_udp_checked(socket_index, None, address, &encoded)? != encoded.len() {
            return Err(Error::Invalid("ACCESS_CREDENTIAL_SHORT_WRITE"));
        }
        Ok(())
    }

    fn access_credential_datagram(&mut self, bytes: &[u8], wall: u64) -> Result<()> {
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

    const WALL: u64 = crate::peering::tests::WALL;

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
        let mut a = crate::peering::tests::bind_member(dir.path(), a_identity, &a_ticket, root_a.public(), "a");
        let mut b = crate::peering::tests::bind_member(dir.path(), b_identity, &b_ticket, root_b.public(), "b");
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

        a.peering_material_tick(WALL, 0).unwrap();
        let (remote, encoded_query) = receive(&mut b);
        assert!(encoded_query.starts_with(b"PAQ1"));
        deliver(&mut b, remote, encoded_query);
        let (from_b, response) = receive(&mut a);
        assert!(response.starts_with(b"PAC1"));
        deliver(&mut a, from_b, response);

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

        b.peering_material_tick(WALL, 0).unwrap();
        a.peering_material_tick(WALL, 0).unwrap();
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
        let mut a = crate::peering::tests::bind_member(dir.path(), a_identity, &a_ticket, root_a.public(), "a");
        let mut b = crate::peering::tests::bind_member(dir.path(), b_identity, &b_ticket, root_b.public(), "b");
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
}
