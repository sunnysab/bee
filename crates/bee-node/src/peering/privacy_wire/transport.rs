//! 隐私中继的 传输与握手分派。
use super::*;

#[cfg(any(target_os = "linux", windows))]
impl Node {
    pub(super) fn privacy_send_responses(&mut self, responses: Vec<(usize, SocketAddr, Vec<u8>)>) -> Result<()> {
        for (socket, address, bytes) in responses {
            if self.send_udp_checked(socket, None, address, &bytes)? != bytes.len() {
                return Err(Error::Invalid("PRIVACY_RELAY_SHORT_WRITE"));
            }
        }
        Ok(())
    }
    pub(crate) fn privacy_relay_datagram(
        &mut self,
        socket_index: usize,
        address: SocketAddr,
        bytes: &[u8],
        wall: u64,
        now: u64,
    ) -> Result<()> {
        self.peering.enforcement.privacy.prune(wall);
        let mut responses = Vec::new();
        if bytes.starts_with(REGISTRATION_MAGIC) {
            self.privacy_relay_registration(socket_index, address, bytes, wall)?;
        } else if bytes.starts_with(HANDSHAKE_MAGIC) {
            self.privacy_relay_handshake(socket_index, address, bytes, wall, &mut responses)?;
        } else if bytes.starts_with(TRANSPORT_MAGIC) {
            self.privacy_relay_transport(socket_index, address, bytes, wall, &mut responses)?;
        } else {
            return Err(Error::Decode(bee_core::DecodeError::InvalidValue {
                field: "privacy relay frame",
                reason: "unknown frame magic",
            }));
        }
        let _ = now;
        self.privacy_send_responses(responses)?;
        #[cfg(any(target_os = "linux", windows))]
        self.privacy_member_process(wall, now)?;
        Ok(())
    }
    pub(super) fn privacy_relay_registration(
        &mut self,
        socket_index: usize,
        address: SocketAddr,
        bytes: &[u8],
        wall: u64,
    ) -> Result<()> {
        let registration = RelayRegistration::decode(bytes)?;
        let relay_id = registration.credential.relay_id;
        let nonce = registration.nonce;
        let credential = &registration.credential;
        let relation = credential.relation;
        let (remote_network, remote_root) = self.privacy_relation_remote(relation, wall)?;
        if credential.issuing_network != remote_network {
            return Err(Error::Rpc(RpcFailure::PeeringRelayDenied));
        }
        let replay = self
            .peering
            .enforcement
            .privacy
            .registration_nonces
            .get(&relay_id)
            .copied()
            == Some(nonce);
        if replay
            && self
                .peering
                .enforcement
                .privacy
                .registration_sources
                .get(&relay_id)
                .copied()
                != Some((socket_index, address))
        {
            return Err(Error::Rpc(RpcFailure::PeeringRelayDenied));
        }
        self.install_peering_relay_registration(&registration, &remote_root, remote_network, relation, wall)?;
        {
            let privacy = &mut self.peering.enforcement.privacy;
            privacy.registrations.insert(relay_id, (relation, credential.expires));
            privacy.registration_nonces.insert(relay_id, nonce);
            privacy.note_registration(relay_id, socket_index, address, wall);
        }
        Ok(())
    }
    pub(super) fn privacy_relay_handshake(
        &mut self,
        socket_index: usize,
        address: SocketAddr,
        bytes: &[u8],
        wall: u64,
        responses: &mut Vec<(usize, SocketAddr, Vec<u8>)>,
    ) -> Result<()> {
        let frame = PrivacyRelayHandshakeFrame::decode(bytes)?;
        let relay_id = frame.relay_id;
        let holder_key = (relay_id, address, socket_index);
        if self
            .peering
            .enforcement
            .privacy
            .holder_pending
            .contains_key(&holder_key)
        {
            let pending = self
                .peering
                .enforcement
                .privacy
                .holder_pending
                .remove(&holder_key)
                .expect("checked pending");
            let _ = self.privacy_relation_remote(pending.relation, wall)?;
            if !self.privacy_relay_borrow_allowed(pending.relation, pending.provider, wall) {
                return Err(Error::Rpc(RpcFailure::PeeringRelayDenied));
            }
            let mut handshake = pending.handshake;
            handshake.read(&frame.message, wall)?;
            let third = handshake.write(None, wall)?;
            let third_frame = PrivacyRelayHandshakeFrame {
                relay_id,
                message: third,
            }
            .encode()?;
            let transport = handshake.finish()?;
            let session = HolderSession {
                transport,
                relay_id,
                relation: pending.relation,
                provider: pending.provider,
                provider_address: address,
                socket: socket_index,
                expires: pending.expires,
                channels: BTreeMap::new(),
                pending_target: None,
            };
            responses.push((socket_index, address, third_frame));
            self.peering.enforcement.privacy.holders.insert(holder_key, session);
            return Ok(());
        }

        let pending_key = (relay_id, address);
        let phase = self
            .peering
            .enforcement
            .privacy
            .provider_pending
            .get(&pending_key)
            .map(|pending| pending.phase)
            .unwrap_or(0);
        match phase {
            0 => {
                let registration_source = self
                    .peering
                    .enforcement
                    .privacy
                    .registration_sources
                    .get(&relay_id)
                    .copied()
                    .filter(|(socket, source)| *socket == socket_index && *source == address)
                    .ok_or(Error::Rpc(RpcFailure::PeeringRelayDenied))?;
                let _ = registration_source;
                if self.peering.enforcement.registry.lookup(relay_id, wall).is_none() {
                    return Err(Error::Rpc(RpcFailure::PeeringRelayDenied));
                }
                let credential = self
                    .peering
                    .enforcement
                    .relay_credentials
                    .get(&relay_id)
                    .cloned()
                    .ok_or(Error::Rpc(RpcFailure::PeeringRelayDenied))?;
                let relation = credential.relation;
                let (remote_network, remote_root) = self.privacy_relation_remote(relation, wall)?;
                if credential.issuing_network != remote_network || !self.privacy_relay_provide_allowed(relation, wall) {
                    return Err(Error::Rpc(RpcFailure::PeeringRelayDenied));
                }
                let mut handshake = PrivacyRelayHandshake::provider(
                    &self.identity,
                    &credential,
                    remote_root,
                    remote_network,
                    relation,
                    wall,
                )?;
                handshake.read(&frame.message, wall)?;
                let second = handshake.write(Some(&self.identity), wall)?;
                let second_frame = PrivacyRelayHandshakeFrame {
                    relay_id,
                    message: second,
                }
                .encode()?;
                responses.push((socket_index, address, second_frame));
                self.peering.enforcement.privacy.provider_pending.insert(
                    pending_key,
                    ProviderPending {
                        handshake,
                        relation,
                        phase: 1,
                        started: wall,
                    },
                );
                Ok(())
            }
            1 => {
                let relation = self
                    .peering
                    .enforcement
                    .privacy
                    .provider_pending
                    .get(&pending_key)
                    .map(|pending| pending.relation)
                    .ok_or(Error::Rpc(RpcFailure::PeeringRelayDenied))?;
                let _ = self.privacy_relation_remote(relation, wall)?;
                if !self.privacy_relay_provide_allowed(relation, wall) {
                    return Err(Error::Rpc(RpcFailure::PeeringRelayDenied));
                }
                let pending = self
                    .peering
                    .enforcement
                    .privacy
                    .provider_pending
                    .remove(&pending_key)
                    .expect("checked pending");
                let mut handshake = pending.handshake;
                handshake.read(&frame.message, wall)?;
                let transport = handshake.finish()?;
                let registered = self
                    .peering
                    .enforcement
                    .registry
                    .lookup(relay_id, wall)
                    .cloned()
                    .ok_or(Error::Rpc(RpcFailure::PeeringRelayDenied))?;
                if registered.relation != pending.relation {
                    return Err(Error::Rpc(RpcFailure::PeeringRelayDenied));
                }
                let key = relay_session_key(&transport.binding());
                let (max_sessions, max_queued_bytes) = self
                    .management_state()
                    .and_then(|state| state.peering_resources(&pending.relation.bytes()))
                    .map(|entry| (usize::from(entry.policy.max_sessions), entry.policy.max_queued_bytes))
                    .ok_or(Error::Rpc(RpcFailure::PeeringRelayDenied))?;
                let active_sessions = self
                    .peering
                    .enforcement
                    .privacy
                    .providers
                    .values()
                    .filter(|session| session.relation == registered.relation && session.expires > wall)
                    .count();
                if active_sessions >= max_sessions {
                    return Err(Error::Rpc(RpcFailure::RateLimited));
                }
                let session = RelaySession {
                    key,
                    relay_id,
                    relation: registered.relation,
                    max_circuits: registered.max_circuits,
                    max_pending: registered.max_pending,
                    max_bytes_per_sec: registered.max_bytes_per_sec,
                    expires: registered.expires,
                };
                self.peering.enforcement.channels.register_session(session, wall)?;
                self.peering.enforcement.privacy.session_relays.insert(key, relay_id);
                self.peering.enforcement.privacy.providers.insert(
                    relay_id,
                    ProviderSession {
                        transport,
                        key,
                        relation: registered.relation,
                        socket: socket_index,
                        address,
                        expires: registered.expires,
                        max_circuits: registered.max_circuits,
                        max_pending: registered.max_pending,
                        max_bytes_per_sec: registered.max_bytes_per_sec,
                        max_queued_bytes,
                    },
                );
                Ok(())
            }
            _ => Err(Error::Invalid("PRIVACY_RELAY_HANDSHAKE_PHASE")),
        }
    }
    pub(super) fn privacy_relay_transport(
        &mut self,
        socket_index: usize,
        address: SocketAddr,
        bytes: &[u8],
        wall: u64,
        responses: &mut Vec<(usize, SocketAddr, Vec<u8>)>,
    ) -> Result<()> {
        let frame = PrivacyRelayTransportFrame::decode(bytes)?;
        let relay_id = frame.relay_id;
        let holder_key = (relay_id, address, socket_index);
        if self.peering.enforcement.privacy.holders.contains_key(&holder_key) {
            return self.privacy_relay_holder_transport(holder_key, &frame.ciphertext, wall, responses);
        }
        let provider_key = (relay_id, socket_index, address);
        if self
            .peering
            .enforcement
            .privacy
            .providers
            .get(&relay_id)
            .is_some_and(|session| {
                (session.socket, session.address) == (provider_key.1, provider_key.2) && session.expires > wall
            })
        {
            return self.privacy_relay_provider_transport(provider_key, &frame.ciphertext, wall, responses);
        }
        Err(Error::Rpc(RpcFailure::PeeringRelayDenied))
    }
    pub(super) fn privacy_relay_holder_transport(
        &mut self,
        holder_key: (RelayId, SocketAddr, usize),
        ciphertext: &[u8],
        wall: u64,
        responses: &mut Vec<(usize, SocketAddr, Vec<u8>)>,
    ) -> Result<()> {
        let (relation, provider) = self
            .peering
            .enforcement
            .privacy
            .holders
            .get(&holder_key)
            .map(|session| (session.relation, session.provider))
            .ok_or(Error::Rpc(RpcFailure::PeeringRelayDenied))?;
        let _ = self.privacy_relation_remote(relation, wall)?;
        if !self.privacy_relay_borrow_allowed(relation, provider, wall) {
            return Err(Error::Rpc(RpcFailure::PeeringRelayDenied));
        }
        let session = self
            .peering
            .enforcement
            .privacy
            .holders
            .get_mut(&holder_key)
            .ok_or(Error::Rpc(RpcFailure::PeeringRelayDenied))?;
        if session.expires <= wall {
            return Err(Error::Rpc(RpcFailure::PeeringSessionExpired));
        }
        let relation = session.relation;
        let relay_id = session.relay_id;
        let provider_address = session.provider_address;
        let socket = session.socket;
        let plaintext = session.transport.open(ciphertext)?;
        let inner = RelayInner::decode(&plaintext)?;
        let mut accepted_target = None;
        match inner {
            RelayInner::ConnectResult { accepted, circuit } => {
                let target = session.pending_target.take();
                match (accepted, circuit) {
                    (true, Some(circuit)) => {
                        let target = target.ok_or(Error::Rpc(RpcFailure::PeeringRelayDenied))?;
                        session.channels.insert(circuit, target);
                        accepted_target = Some((circuit, target));
                    }
                    (false, None) => {}
                    _ => return Err(Error::Rpc(RpcFailure::PeeringRelayDenied)),
                }
            }
            RelayInner::ChannelReady { peer, circuit } => {
                if peer == relay_id {
                    return Err(Error::Rpc(RpcFailure::PeeringRelayDenied));
                }
                session.channels.insert(circuit, peer);
            }
            RelayInner::Data { circuit, payload } => {
                let peer = *session
                    .channels
                    .get(&circuit)
                    .ok_or(Error::Rpc(RpcFailure::PeeringRelayDenied))?;
                if payload.starts_with(b"RLM1") || payload.starts_with(b"RLT1") {
                    self.peering.enforcement.privacy_member.push_event(
                        crate::peering::privacy_member::PrivacyMemberEvent {
                            relation,
                            relay_id: holder_key.0,
                            provider_address: holder_key.1,
                            socket: holder_key.2,
                            circuit,
                            payload,
                        },
                    );
                } else {
                    if self.peering.enforcement.privacy.delivered.len() >= PRIVACY_DELIVERED_LIMIT {
                        return Err(Error::Rpc(RpcFailure::RateLimited));
                    }
                    self.peering
                        .enforcement
                        .privacy
                        .delivered
                        .push_back((peer, circuit, payload));
                }
            }
            RelayInner::Close { circuit } => {
                session.channels.remove(&circuit);
                self.peering.enforcement.privacy_member.close_circuit(
                    holder_key.0,
                    holder_key.1,
                    holder_key.2,
                    circuit,
                );
            }
            RelayInner::ConnectAsk { requester } => {
                if requester == relay_id {
                    return Err(Error::Rpc(RpcFailure::PeeringRelayDenied));
                }
                let frame = seal_inner(
                    relay_id,
                    &mut session.transport,
                    RelayInner::ConnectAccept {
                        requester,
                        accept: true,
                    },
                )?;
                responses.push((socket, provider_address, frame));
            }
            _ => return Err(Error::Rpc(RpcFailure::PeeringRelayDenied)),
        }
        if let Some((circuit, target)) = accepted_target {
            let connect_key = (relay_id, target);
            if let Some((relation, peer)) = self.peering.enforcement.privacy.connect_members.remove(&connect_key) {
                self.privacy_relay_member_connect(
                    relay_id,
                    provider_address,
                    socket,
                    circuit,
                    relation,
                    peer,
                    wall,
                    0,
                )?;
            }
        }
        Ok(())
    }
}
