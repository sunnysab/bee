//! 隐私中继通道内的同网成员会话：内层成员身份认证、加密 IP 承载与本地检查。

use crate::Node;
use bee_core::{
    Error, NetworkId, NodeId, Result, RpcFailure,
    packet::PacketView,
    peering::{
        authorization::PeeringRelationId,
        privacy_relay::{CircuitId, RelayId},
        relation_link::{
            MemberHandshakeFrame, PeeringMemberCredential, RelationHandshake, RelationProbe, RelationTransport,
            RelationTransportFrame,
        },
    },
};
use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    net::{IpAddr, SocketAddr},
};

pub(crate) struct PrivacyMemberEvent {
    pub relation: PeeringRelationId,
    pub relay_id: RelayId,
    pub provider_address: SocketAddr,
    pub socket: usize,
    pub circuit: CircuitId,
    pub payload: Vec<u8>,
}

const PRIVACY_MEMBER_PENDING_LIMIT: usize = 256;
const PRIVACY_MEMBER_EVENT_LIMIT: usize = 1024;
const PRIVACY_MEMBER_INBOX_LIMIT: usize = 1024;

#[derive(Default)]
pub(crate) struct PrivacyMemberState {
    events: VecDeque<PrivacyMemberEvent>,
    pending: BTreeMap<(RelayId, SocketAddr, usize, CircuitId), MemberPending>,
    sessions: BTreeMap<(NodeId, PeeringRelationId), MemberSession>,
    inbox: VecDeque<(PeeringRelationId, NodeId, Vec<u8>)>,
}

enum MemberRole {
    Initiator,
    Responder,
}

struct MemberPending {
    handshake: RelationHandshake,
    role: MemberRole,
    /// 发起方预先知道目标成员；响应方在加密凭据到达前不知道发起者身份。
    peer: Option<NodeId>,
    local_expires: u64,
    started: u64,
}

struct MemberSession {
    peer: NodeId,
    relation: PeeringRelationId,
    local_credential: PeeringMemberCredential,
    peer_credential: PeeringMemberCredential,
    relay_id: RelayId,
    provider_address: SocketAddr,
    socket: usize,
    circuit: CircuitId,
    transport: RelationTransport,
    expires: u64,
}

impl PrivacyMemberState {
    pub(crate) fn has_pending(&self) -> bool {
        !self.inbox.is_empty()
    }

    pub(crate) fn active_sessions(&self, relation: PeeringRelationId, wall: u64) -> u64 {
        self.sessions
            .values()
            .filter(|session| session.relation == relation && session.expires > wall)
            .count() as u64
    }

    pub(crate) fn active_sockets(&self, wall: u64) -> BTreeSet<usize> {
        self.sessions
            .values()
            .filter(|session| session.expires > wall)
            .map(|session| session.socket)
            .collect()
    }

    pub(crate) fn session_descriptors(
        &self,
        relation: PeeringRelationId,
        wall: u64,
    ) -> Vec<(NodeId, usize, SocketAddr, u64)> {
        self.sessions
            .values()
            .filter(|session| session.relation == relation && session.expires > wall)
            .map(|session| (session.peer, session.socket, session.provider_address, session.expires))
            .collect()
    }

    pub(crate) fn push_event(&mut self, event: PrivacyMemberEvent) {
        if self.events.len() < PRIVACY_MEMBER_EVENT_LIMIT {
            self.events.push_back(event);
        }
    }

    pub(crate) fn close_circuit(
        &mut self,
        relay_id: RelayId,
        provider_address: SocketAddr,
        socket: usize,
        circuit: CircuitId,
    ) {
        self.sessions.retain(|_, session| {
            !(session.relay_id == relay_id
                && session.provider_address == provider_address
                && session.socket == socket
                && session.circuit == circuit)
        });
        self.pending
            .retain(|(entry_relay, address, entry_socket, entry_circuit), _| {
                !(*entry_relay == relay_id
                    && *address == provider_address
                    && *entry_socket == socket
                    && *entry_circuit == circuit)
            });
    }

    pub(crate) fn revoke_relation(&mut self, relation: PeeringRelationId) {
        self.events.retain(|event| event.relation != relation);
        self.inbox.retain(|(entry, _, _)| *entry != relation);
        self.pending
            .retain(|_, pending| pending.handshake.relation() != relation);
        self.sessions
            .retain(|(_, entry), session| *entry != relation || session.relation != relation);
    }

    fn prune(&mut self, wall: u64) {
        self.pending
            .retain(|_, pending| pending.started.saturating_add(10) > wall);
        self.sessions.retain(|_, session| session.expires > wall);
    }
}

#[cfg(any(target_os = "linux", windows))]
impl Node {
    fn privacy_member_relation(&self, relation: PeeringRelationId, wall: u64) -> Result<(NetworkId, [u8; 32], u64)> {
        let state = self
            .management_state()
            .ok_or(Error::Rpc(RpcFailure::PolicyUnavailable))?;
        let entry = state
            .peering_relation(&relation.bytes())
            .filter(|entry| entry.relation.active_at(wall))
            .ok_or(Error::Rpc(RpcFailure::PolicyUnavailable))?;
        if entry.relation.id(state.network(), state.root()).ok() != Some(relation) {
            return Err(Error::Rpc(RpcFailure::PolicyUnavailable));
        }
        Ok((state.network(), state.root(), entry.relation.expires))
    }

    pub(crate) fn privacy_member_eligible(&self, node: NodeId, wall: u64) -> bool {
        self.management_state()
            .is_some_and(|state| state.member(&node, wall).is_some_and(|member| member.relay))
    }

    fn privacy_member_session_capacity(&self, relation: PeeringRelationId, peer: NodeId, wall: u64) -> Result<()> {
        let Some(state) = self.management_state() else {
            return Ok(());
        };
        let Some(entry) = state.peering_resources(&relation.bytes()) else {
            return Ok(());
        };
        let policy = &entry.policy;
        if !policy.enabled || (policy.valid_until != u64::MAX && policy.valid_until <= wall) {
            return Err(Error::Rpc(RpcFailure::RateLimited));
        }
        let active = self
            .peering
            .enforcement
            .privacy_member
            .sessions
            .iter()
            .filter(|((entry_peer, entry_relation), session)| {
                *entry_relation == relation && *entry_peer != peer && session.expires > wall
            })
            .count();
        if active >= usize::from(policy.max_sessions) {
            return Err(Error::Rpc(RpcFailure::RateLimited));
        }
        Ok(())
    }

    fn privacy_member_local(&self, relation: PeeringRelationId, wall: u64) -> Result<PeeringMemberCredential> {
        if !self.privacy_member_eligible(self.id(), wall) {
            return Err(Error::Rpc(RpcFailure::PeeringMemberInactive));
        }
        let credential = self
            .peering
            .enforcement
            .relation_wire
            .local_credential(relation, wall)
            .filter(|credential| credential.relay)
            .ok_or(Error::Rpc(RpcFailure::PeeringMemberInactive))?;
        if !self.peering_member_credential_permits_relay(relation, credential.issuing_network, &credential) {
            return Err(Error::Rpc(RpcFailure::PeeringRevoked));
        }
        Ok(credential)
    }

    /// 已建立隐私通道后，通过该通道向同网对端发起内层关系成员 Noise 握手。
    #[allow(clippy::too_many_arguments)]
    pub fn privacy_relay_member_connect(
        &mut self,
        relay_id: RelayId,
        provider_address: SocketAddr,
        socket: usize,
        circuit: CircuitId,
        relation: PeeringRelationId,
        peer: NodeId,
        wall: u64,
        now: u64,
    ) -> Result<()> {
        if peer == self.id() || peer == [0; 32] {
            return Err(Error::Rpc(RpcFailure::PeeringRelayDenied));
        }
        let _ = self.privacy_member_relation(relation, wall)?;
        if !self.privacy_member_eligible(self.id(), wall) || !self.privacy_member_eligible(peer, wall) {
            return Err(Error::Rpc(RpcFailure::PeeringMemberInactive));
        }
        let local = self.privacy_member_local(relation, wall)?;
        let key = (relay_id, provider_address, socket, circuit);
        {
            let state = &mut self.peering.enforcement.privacy_member;
            state.prune(wall);
            if state.pending.contains_key(&key)
                || state
                    .sessions
                    .get(&(peer, relation))
                    .is_some_and(|session| session.expires > wall)
            {
                return Err(Error::Rpc(RpcFailure::Conflict));
            }
            if state.pending.len() >= PRIVACY_MEMBER_PENDING_LIMIT {
                return Err(Error::Rpc(RpcFailure::ResourceExhausted));
            }
        }
        let mut handshake = RelationHandshake::member_initiator(&self.identity, relation, peer)?;
        let message = handshake.write(None, wall)?;
        let frame = MemberHandshakeFrame { relation, message }.encode()?;
        self.privacy_relay_send(relay_id, provider_address, socket, circuit, &frame, wall, now)?;
        self.peering.enforcement.privacy_member.pending.insert(
            key,
            MemberPending {
                handshake,
                role: MemberRole::Initiator,
                peer: Some(peer),
                local_expires: local.expires,
                started: wall,
            },
        );
        Ok(())
    }

    pub fn privacy_relay_member_ready(&self, peer: NodeId, wall: u64) -> bool {
        self.peering
            .enforcement
            .privacy_member
            .sessions
            .iter()
            .any(|((session_peer, _), session)| *session_peer == peer && session.expires > wall)
    }

    pub fn privacy_relay_member_destination(
        &self,
        destination: IpAddr,
        wall: u64,
    ) -> Option<(PeeringRelationId, NodeId)> {
        let mut members = BTreeSet::new();
        if let Some(state) = self.management_state() {
            for claim in state.claims() {
                if claim.node != self.id() && claim.address == destination && claim.valid_until > wall {
                    members.insert(claim.node);
                }
            }
        }
        if let Some(view) = self.address_view() {
            for entry in view.entries {
                if entry.node != self.id()
                    && entry.address == destination
                    && matches!(entry.phase, bee_core::ipam::Phase::Active)
                    && entry.valid_until > wall
                {
                    members.insert(entry.node);
                }
            }
        }
        if members.len() != 1 {
            return None;
        }
        let peer = *members.iter().next().expect("single member");
        self.peering
            .enforcement
            .privacy_member
            .sessions
            .iter()
            .find(|((entry_peer, _), session)| *entry_peer == peer && session.expires > wall)
            .map(|((_, relation), _)| (*relation, peer))
    }

    pub fn privacy_relay_member_route(&self, destination: IpAddr, wall: u64) -> Option<NodeId> {
        self.privacy_relay_member_destination(destination, wall)
            .map(|(_, peer)| peer)
    }

    pub(crate) fn privacy_member_send_probe(
        &mut self,
        relation: PeeringRelationId,
        peer: NodeId,
        nonce: u64,
        packet_size: u16,
        wall: u64,
        now: u64,
    ) -> Result<Option<u16>> {
        self.peering.enforcement.privacy_member.prune(wall);
        let Some((relay_id, provider_address, socket, circuit, local_credential, peer_credential)) = self
            .peering
            .enforcement
            .privacy_member
            .sessions
            .get(&(peer, relation))
            .filter(|session| session.expires > wall)
            .map(|session| {
                (
                    session.relay_id,
                    session.provider_address,
                    session.socket,
                    session.circuit,
                    session.local_credential.clone(),
                    session.peer_credential.clone(),
                )
            })
        else {
            return Ok(None);
        };
        if !self.privacy_member_eligible(self.id(), wall) || !self.privacy_member_eligible(peer, wall) {
            return Err(Error::Rpc(RpcFailure::PeeringMemberInactive));
        }
        if !self.peering_member_credential_permits_relay(relation, local_credential.issuing_network, &local_credential)
            || !self.peering_member_credential_permits_relay(
                relation,
                peer_credential.issuing_network,
                &peer_credential,
            )
        {
            return Err(Error::Rpc(RpcFailure::PeeringRevoked));
        }
        let packet_size =
            self.peering_probe_packet_size(socket, bee_core::packetizer::PRIVACY_RELAY_INNER_OVERHEAD, packet_size);
        let request = crate::peering::path::probe_request(nonce, packet_size)?;
        let frame = {
            let session = self
                .peering
                .enforcement
                .privacy_member
                .sessions
                .get_mut(&(peer, relation))
                .filter(|session| session.expires > wall)
                .ok_or(Error::Rpc(RpcFailure::PeeringNotReady))?;
            let sealed = session.transport.seal(&request)?;
            RelationTransportFrame {
                relation,
                nonce: sealed.nonce,
                ciphertext: sealed.ciphertext,
            }
            .encode()?
        };
        self.privacy_relay_send(relay_id, provider_address, socket, circuit, &frame, wall, now)?;
        Ok(Some(packet_size))
    }

    /// 通过已建立的隐私成员通道发送本网完整 IP 包。
    pub fn privacy_relay_member_send_ip(&mut self, peer: NodeId, packet: &[u8], wall: u64, now: u64) -> Result<()> {
        let ip = PacketView::parse(packet)?;
        if !self.peering_relation_owns_address(ip.source(), wall) {
            return Err(Error::Rpc(RpcFailure::PeeringMemberEgressDenied));
        }
        if !self.privacy_member_eligible(self.id(), wall) || !self.privacy_member_eligible(peer, wall) {
            return Err(Error::Rpc(RpcFailure::PeeringMemberInactive));
        }
        self.check_management_access(peer, true, Some(now))?;
        self.check_packet_acl(peer, true, packet, Some(now))?;
        self.peering.enforcement.privacy_member.prune(wall);
        let session_key = self
            .peering
            .enforcement
            .privacy_member
            .sessions
            .iter()
            .find(|((entry_peer, _), session)| *entry_peer == peer && session.expires > wall)
            .map(|(key, _)| *key)
            .ok_or(Error::Rpc(RpcFailure::PeeringNotReady))?;
        {
            let session = self
                .peering
                .enforcement
                .privacy_member
                .sessions
                .get(&session_key)
                .ok_or(Error::Rpc(RpcFailure::PeeringNotReady))?;
            if !self.peering_member_credential_permits_relay(
                session_key.1,
                session.local_credential.issuing_network,
                &session.local_credential,
            ) || !self.peering_member_credential_permits_relay(
                session_key.1,
                session.peer_credential.issuing_network,
                &session.peer_credential,
            ) {
                return Err(Error::Rpc(RpcFailure::PeeringRevoked));
            }
        }
        let (relay_id, provider_address, socket, circuit) = {
            let session = self
                .peering
                .enforcement
                .privacy_member
                .sessions
                .get(&session_key)
                .ok_or(Error::Rpc(RpcFailure::PeeringNotReady))?;
            (
                session.relay_id,
                session.provider_address,
                session.socket,
                session.circuit,
            )
        };
        self.peering_wire_frame_fits(socket, packet.len(), bee_core::packetizer::PRIVACY_RELAY_INNER_OVERHEAD)?;
        let frame = {
            let session = self
                .peering
                .enforcement
                .privacy_member
                .sessions
                .get_mut(&session_key)
                .ok_or(Error::Rpc(RpcFailure::PeeringNotReady))?;
            let sealed = session.transport.seal(packet)?;
            RelationTransportFrame {
                relation: session_key.1,
                nonce: sealed.nonce,
                ciphertext: sealed.ciphertext,
            }
            .encode()?
        };
        self.privacy_relay_send(relay_id, provider_address, socket, circuit, &frame, wall, now)?;
        let relation = session_key.1;
        self.peering_forwarded(Some(relation), packet.len());
        Ok(())
    }

    pub(crate) fn privacy_relay_member_take(&mut self) -> Option<(PeeringRelationId, NodeId, Vec<u8>)> {
        self.peering.enforcement.privacy_member.inbox.pop_front()
    }

    pub(crate) fn privacy_relay_member_requeue(&mut self, relation: PeeringRelationId, peer: NodeId, packet: Vec<u8>) {
        self.peering
            .enforcement
            .privacy_member
            .inbox
            .push_front((relation, peer, packet));
    }

    pub(crate) fn privacy_member_process(&mut self, wall: u64, now: u64) -> Result<()> {
        self.peering.enforcement.privacy_member.prune(wall);
        while let Some(event) = self.peering.enforcement.privacy_member.events.pop_front() {
            if MemberHandshakeFrame::is_frame(&event.payload) {
                if let Some(response) = self.privacy_member_handshake(&event, wall)? {
                    self.privacy_relay_send(
                        event.relay_id,
                        event.provider_address,
                        event.socket,
                        event.circuit,
                        &response,
                        wall,
                        now,
                    )?;
                }
            } else if event.payload.starts_with(b"RLT1") {
                self.privacy_member_transport(&event, wall, now)?;
            }
        }
        Ok(())
    }

    fn privacy_member_handshake(&mut self, event: &PrivacyMemberEvent, wall: u64) -> Result<Option<Vec<u8>>> {
        let frame = MemberHandshakeFrame::decode(&event.payload)?;
        let relation = frame.relation;
        if relation != event.relation {
            return Err(Error::Rpc(RpcFailure::PeeringRelayDenied));
        }
        let (network, root, relation_expires) = self.privacy_member_relation(relation, wall)?;
        let local_credential = self.privacy_member_local(relation, wall)?;
        let key = (event.relay_id, event.provider_address, event.socket, event.circuit);
        let pending = self
            .peering
            .enforcement
            .privacy_member
            .pending
            .remove(&key)
            .filter(|pending| pending.started.saturating_add(10) > wall);
        if let Some(pending) = pending {
            let mut handshake = pending.handshake;
            let peer = handshake
                .read_member(&frame.message, root, network, relation, wall)?
                .ok_or(Error::Rpc(RpcFailure::PeeringRelayDenied))?;
            if let Some(expected) = pending.peer
                && peer != expected
            {
                return Err(Error::Rpc(RpcFailure::PeeringRelayDenied));
            }
            {
                let state = self
                    .management_state()
                    .ok_or(Error::Rpc(RpcFailure::PolicyUnavailable))?;
                state
                    .member(&peer, wall)
                    .filter(|member| member.relay)
                    .ok_or(Error::Rpc(RpcFailure::PeeringMemberInactive))?;
            }
            let peer_credential = handshake
                .peer_credential()
                .ok_or(Error::Rpc(RpcFailure::PeeringRelayDenied))?
                .clone();
            if !self.peering_member_credential_permits_floors(
                relation,
                peer_credential.issuing_network,
                &peer_credential,
            ) || !self.peering_member_credential_permits_floors(
                relation,
                local_credential.issuing_network,
                &local_credential,
            ) {
                return Err(Error::Rpc(RpcFailure::PeeringRevoked));
            }
            let expires = pending.local_expires.min(peer_credential.expires).min(relation_expires);
            if expires <= wall {
                return Err(Error::Rpc(RpcFailure::PeeringSessionExpired));
            }
            return match pending.role {
                MemberRole::Initiator => {
                    if pending.peer != Some(peer) {
                        return Err(Error::Rpc(RpcFailure::PeeringRelayDenied));
                    }
                    let message = handshake.write(Some(&local_credential), wall)?;
                    let response = MemberHandshakeFrame { relation, message }.encode()?;
                    let transport = handshake.finish()?;
                    self.privacy_member_session_capacity(relation, peer, wall)?;
                    self.peering.enforcement.privacy_member.sessions.insert(
                        (peer, relation),
                        MemberSession {
                            peer,
                            relation,
                            local_credential,
                            peer_credential,
                            relay_id: event.relay_id,
                            provider_address: event.provider_address,
                            socket: event.socket,
                            circuit: event.circuit,
                            transport,
                            expires,
                        },
                    );
                    Ok(Some(response))
                }
                MemberRole::Responder => {
                    if pending.peer.is_some() {
                        return Err(Error::Rpc(RpcFailure::PeeringRelayDenied));
                    }
                    let transport = handshake.finish()?;
                    self.privacy_member_session_capacity(relation, peer, wall)?;
                    self.peering.enforcement.privacy_member.sessions.insert(
                        (peer, relation),
                        MemberSession {
                            peer,
                            relation,
                            local_credential,
                            peer_credential,
                            relay_id: event.relay_id,
                            provider_address: event.provider_address,
                            socket: event.socket,
                            circuit: event.circuit,
                            transport,
                            expires,
                        },
                    );
                    Ok(None)
                }
            };
        }
        let mut handshake = RelationHandshake::member_responder(&self.identity, relation)?;
        if handshake
            .read_member(&frame.message, root, network, relation, wall)?
            .is_some()
        {
            return Err(Error::Rpc(RpcFailure::PeeringRelayDenied));
        }
        let message = handshake.write(Some(&local_credential), wall)?;
        let response = MemberHandshakeFrame { relation, message }.encode()?;
        self.peering.enforcement.privacy_member.prune(wall);
        if self.peering.enforcement.privacy_member.pending.len() >= PRIVACY_MEMBER_PENDING_LIMIT {
            return Err(Error::Rpc(RpcFailure::ResourceExhausted));
        }
        self.peering.enforcement.privacy_member.pending.insert(
            key,
            MemberPending {
                handshake,
                role: MemberRole::Responder,
                peer: None,
                local_expires: local_credential.expires,
                started: wall,
            },
        );
        Ok(Some(response))
    }

    fn privacy_member_transport(&mut self, event: &PrivacyMemberEvent, wall: u64, now: u64) -> Result<()> {
        let frame = RelationTransportFrame::decode(&event.payload)?;
        let relation = frame.relation;
        if relation != event.relation {
            return Err(Error::Rpc(RpcFailure::PeeringRelayDenied));
        }
        let _ = self.privacy_member_relation(relation, wall)?;
        let session_key = self
            .peering
            .enforcement
            .privacy_member
            .sessions
            .iter()
            .find(|((_, entry_relation), session)| {
                *entry_relation == relation
                    && session.relay_id == event.relay_id
                    && session.provider_address == event.provider_address
                    && session.socket == event.socket
                    && session.circuit == event.circuit
            })
            .map(|(key, _)| *key)
            .ok_or(Error::Rpc(RpcFailure::PeeringRelayDenied))?;
        let (peer, plaintext, local_credential, peer_credential) = {
            let session = self
                .peering
                .enforcement
                .privacy_member
                .sessions
                .get_mut(&session_key)
                .ok_or(Error::Rpc(RpcFailure::PeeringRelayDenied))?;
            if session.expires <= wall {
                return Err(Error::Rpc(RpcFailure::PeeringSessionExpired));
            }
            let plaintext = session.transport.open(frame.nonce, &frame.ciphertext)?;
            (
                session.peer,
                plaintext,
                session.local_credential.clone(),
                session.peer_credential.clone(),
            )
        };
        if !self.privacy_member_eligible(self.id(), wall) || !self.privacy_member_eligible(peer, wall) {
            return Err(Error::Rpc(RpcFailure::PeeringMemberInactive));
        }
        if !self.peering_member_credential_permits_relay(relation, local_credential.issuing_network, &local_credential)
            || !self.peering_member_credential_permits_relay(
                relation,
                peer_credential.issuing_network,
                &peer_credential,
            )
        {
            return Err(Error::Rpc(RpcFailure::PeeringRevoked));
        }
        if RelationProbe::is_probe(&plaintext) {
            let probe = RelationProbe::decode(&plaintext)?;
            if probe.response {
                self.peering_path_probe_response(
                    relation,
                    peer,
                    crate::peering::path::PathKind::PrivacyRelay,
                    probe.nonce,
                    probe.packet_size,
                    now,
                );
                return Ok(());
            }
            let packet_size = self.peering_probe_packet_size(
                event.socket,
                bee_core::packetizer::PRIVACY_RELAY_INNER_OVERHEAD,
                probe.packet_size,
            );
            let response = crate::peering::path::probe_response(probe.nonce, packet_size)?;
            let frame = {
                let session = self
                    .peering
                    .enforcement
                    .privacy_member
                    .sessions
                    .get_mut(&session_key)
                    .ok_or(Error::Rpc(RpcFailure::PeeringRelayDenied))?;
                let sealed = session.transport.seal(&response)?;
                RelationTransportFrame {
                    relation,
                    nonce: sealed.nonce,
                    ciphertext: sealed.ciphertext,
                }
                .encode()?
            };
            self.privacy_relay_send(
                event.relay_id,
                event.provider_address,
                event.socket,
                event.circuit,
                &frame,
                wall,
                now,
            )?;
            return Ok(());
        }
        let ip = PacketView::parse(&plaintext)?;
        let transport = ip.tun_transport()?;
        if !self.peering_relation_owns_address(ip.destination(), wall) {
            return Err(Error::Rpc(RpcFailure::PeeringMemberIngressDenied));
        }
        self.check_management_access(peer, false, Some(now))?;
        self.check_packet_acl(peer, false, &plaintext, Some(now))?;
        if ip.protocol() == 6 {
            let (_, destination_port) = transport
                .ports()
                .ok_or(Error::Rpc(RpcFailure::PeeringMemberIngressDenied))?;
            if !self.service_external_tcp_allowed(destination_port, wall, now)? {
                return Err(Error::Rpc(RpcFailure::ServiceAclDenied));
            }
        }
        if self.peering.enforcement.privacy_member.inbox.len() >= PRIVACY_MEMBER_INBOX_LIMIT {
            return Err(Error::Rpc(RpcFailure::RateLimited));
        }
        self.peering_forwarded(Some(relation), plaintext.len());
        self.peering
            .enforcement
            .privacy_member
            .inbox
            .push_back((relation, peer, plaintext));
        Ok(())
    }
}
