//! 隐私中继的 提供端通道与数据转发。
use super::*;

#[cfg(any(target_os = "linux", windows))]
impl Node {
    pub(super) fn privacy_relay_provider_transport(
        &mut self,
        provider_key: (RelayId, usize, SocketAddr),
        ciphertext: &[u8],
        wall: u64,
        responses: &mut Vec<(usize, SocketAddr, Vec<u8>)>,
    ) -> Result<()> {
        let (relay_id, _, _) = provider_key;
        let relation = self
            .peering
            .enforcement
            .privacy
            .providers
            .get(&relay_id)
            .map(|session| session.relation)
            .ok_or(Error::Rpc(RpcFailure::PeeringRelayDenied))?;
        let _ = self.privacy_relation_remote(relation, wall)?;
        if !self.privacy_relay_provide_allowed(relation, wall) {
            return Err(Error::Rpc(RpcFailure::PeeringRelayDenied));
        }
        let plaintext = {
            let session = self
                .peering
                .enforcement
                .privacy
                .providers
                .get_mut(&relay_id)
                .ok_or(Error::Rpc(RpcFailure::PeeringRelayDenied))?;
            if session.expires <= wall {
                return Err(Error::Rpc(RpcFailure::PeeringSessionExpired));
            }
            session.transport.open(ciphertext)?
        };
        let inner = RelayInner::decode(&plaintext)?;
        match inner {
            RelayInner::Connect { target } => self.privacy_relay_connect_request(relay_id, target, wall, responses),
            RelayInner::ConnectAccept { requester, accept } => {
                self.privacy_relay_connect_response(relay_id, requester, accept, wall, responses)
            }
            RelayInner::Data { circuit, payload } => {
                self.privacy_relay_forward_data(relay_id, circuit, payload, wall, responses)
            }
            RelayInner::Close { circuit } => self.privacy_relay_close_provider(relay_id, circuit, wall, responses),
            _ => Err(Error::Rpc(RpcFailure::PeeringRelayDenied)),
        }
    }
    pub(super) fn privacy_relay_live_policy(
        &self,
        relation: PeeringRelationId,
        wall: u64,
    ) -> Result<(u64, u16, u16, u64)> {
        let state = self
            .management_state()
            .ok_or(Error::Rpc(RpcFailure::PolicyUnavailable))?;
        let policy = state
            .peering_resources(&relation.bytes())
            .map(|entry| &entry.policy)
            .filter(|policy| {
                policy.enabled
                    && policy.relay_forward
                    && (policy.valid_until == u64::MAX || wall < policy.valid_until)
                    && policy.max_circuits > 0
                    && policy.max_bytes_per_sec > 0
            })
            .ok_or(Error::Rpc(RpcFailure::PeeringRelayDenied))?;
        Ok((
            u64::from(policy.max_bytes_per_sec),
            policy.max_circuits,
            policy.max_pending,
            u64::from(policy.max_queued_bytes),
        ))
    }
    pub(super) fn privacy_relay_charge_relation(
        &mut self,
        relation: PeeringRelationId,
        bytes: usize,
        wall: u64,
    ) -> Result<()> {
        let (max_bytes, _, _, max_queued) = self.privacy_relay_live_policy(relation, wall)?;
        if bytes == 0 || bytes as u64 > max_queued {
            return Err(Error::Rpc(RpcFailure::RateLimited));
        }
        let windows = &mut self.peering.enforcement.privacy.relation_windows;
        let window = windows.entry(relation).or_insert((wall, 0));
        if wall.saturating_sub(window.0) >= 1 {
            window.0 = wall;
            window.1 = 0;
        }
        if window.1.saturating_add(bytes as u64) > max_bytes {
            return Err(Error::Rpc(RpcFailure::RateLimited));
        }
        window.1 = window.1.saturating_add(bytes as u64);
        Ok(())
    }
    pub(super) fn privacy_relay_channel_capacity(&self, relation: PeeringRelationId, wall: u64) -> Result<()> {
        let (_, max_circuits, _, _) = self.privacy_relay_live_policy(relation, wall)?;
        let active = self.peering.enforcement.channels.relation_channel_count(relation, wall);
        if active >= max_circuits as usize {
            return Err(Error::Rpc(RpcFailure::RateLimited));
        }
        Ok(())
    }
    pub(super) fn privacy_relay_connect_request(
        &mut self,
        requester: RelayId,
        target: RelayId,
        wall: u64,
        responses: &mut Vec<(usize, SocketAddr, Vec<u8>)>,
    ) -> Result<()> {
        self.peering.enforcement.privacy.prune(wall);
        if requester == target {
            return Err(Error::Rpc(RpcFailure::PeeringRelayDenied));
        }
        let (relation, max_pending) = {
            let source = self
                .peering
                .enforcement
                .privacy
                .providers
                .get(&requester)
                .ok_or(Error::Rpc(RpcFailure::PeeringNotReady))?;
            (source.relation, source.max_pending)
        };
        let (_, _, max_pending_limit, _) = self.privacy_relay_live_policy(relation, wall)?;
        let relation_pending_limit = max_pending_limit as usize;
        let enforcement = &mut self.peering.enforcement;
        let target_session = enforcement
            .privacy
            .providers
            .get(&target)
            .ok_or(Error::Rpc(RpcFailure::PeeringRelayDenied))?;
        if target_session.relation != relation || target_session.expires <= wall {
            return Err(Error::Rpc(RpcFailure::PeeringRelayDenied));
        }
        let active_pending = enforcement
            .privacy
            .pending_connects
            .keys()
            .filter(|(requester_id, _)| *requester_id == requester)
            .count();
        let relation_pending = enforcement
            .privacy
            .pending_connects
            .values()
            .filter(|(entry, _)| *entry == relation)
            .count();
        if active_pending >= usize::from(max_pending.max(1)) || relation_pending >= relation_pending_limit {
            return Err(Error::Rpc(RpcFailure::RateLimited));
        }
        let pending_key = (requester, target);
        if enforcement.privacy.pending_connects.contains_key(&pending_key) {
            return Err(Error::Rpc(RpcFailure::Conflict));
        }
        enforcement
            .privacy
            .pending_connects
            .insert(pending_key, (relation, wall));
        let target_socket = target_session.socket;
        let target_address = target_session.address;
        let frame = {
            let target_session = enforcement
                .privacy
                .providers
                .get_mut(&target)
                .expect("checked target session");
            seal_inner(
                target,
                &mut target_session.transport,
                RelayInner::ConnectAsk { requester },
            )?
        };
        responses.push((target_socket, target_address, frame));
        Ok(())
    }
    pub(super) fn privacy_relay_connect_response(
        &mut self,
        target: RelayId,
        requester: RelayId,
        accept: bool,
        wall: u64,
        responses: &mut Vec<(usize, SocketAddr, Vec<u8>)>,
    ) -> Result<()> {
        let pending_key = (requester, target);
        let relation = {
            let enforcement = &mut self.peering.enforcement;
            enforcement.privacy.prune(wall);
            enforcement
                .privacy
                .pending_connects
                .remove(&pending_key)
                .ok_or(Error::Rpc(RpcFailure::PeeringRelayDenied))?
                .0
        };
        if accept {
            self.privacy_relay_channel_capacity(relation, wall)?;
        }
        let enforcement = &mut self.peering.enforcement;
        let source = enforcement
            .privacy
            .providers
            .get(&requester)
            .ok_or(Error::Rpc(RpcFailure::PeeringRelayDenied))?;
        if source.relation != relation || source.expires <= wall {
            return Err(Error::Rpc(RpcFailure::PeeringRelayDenied));
        }
        if !accept {
            let frame = {
                let source = enforcement
                    .privacy
                    .providers
                    .get_mut(&requester)
                    .expect("checked source session");
                seal_inner(
                    requester,
                    &mut source.transport,
                    RelayInner::ConnectResult {
                        accepted: false,
                        circuit: None,
                    },
                )?
            };
            let source = &enforcement.privacy.providers[&requester];
            responses.push((source.socket, source.address, frame));
            return Ok(());
        }
        let target_session = enforcement
            .privacy
            .providers
            .get(&target)
            .ok_or(Error::Rpc(RpcFailure::PeeringRelayDenied))?;
        if target_session.relation != relation || target_session.expires <= wall {
            return Err(Error::Rpc(RpcFailure::PeeringRelayDenied));
        }
        let source_key = source.key;
        let target_key = target_session.key;
        let quota = channel_quota(source, target_session);
        let expires = source.expires.min(target_session.expires);
        let source_circuit = enforcement.channels.allocate_circuit(source_key, wall)?;
        let target_circuit = enforcement.channels.allocate_circuit(target_key, wall)?;
        let source_endpoint = RelayEndpoint {
            session: source_key,
            circuit: source_circuit,
        };
        let target_endpoint = RelayEndpoint {
            session: target_key,
            circuit: target_circuit,
        };
        let channel =
            enforcement
                .channels
                .bind_channel(relation, source_endpoint, target_endpoint, expires, wall, &quota)?;
        let _ = channel;
        enforcement
            .privacy
            .channel_quotas
            .insert((requester, source_circuit), quota);
        enforcement
            .privacy
            .channel_quotas
            .insert((target, target_circuit), quota);
        enforcement
            .privacy
            .endpoints
            .insert((requester, source_circuit), (target, target_circuit));
        enforcement
            .privacy
            .endpoints
            .insert((target, target_circuit), (requester, source_circuit));
        let source_frame = {
            let source = enforcement
                .privacy
                .providers
                .get_mut(&requester)
                .ok_or(Error::Rpc(RpcFailure::PeeringRelayDenied))?;
            seal_inner(
                requester,
                &mut source.transport,
                RelayInner::ConnectResult {
                    accepted: true,
                    circuit: Some(source_circuit),
                },
            )?
        };
        let target_frame = {
            let target_session = enforcement
                .privacy
                .providers
                .get_mut(&target)
                .expect("checked target session");
            seal_inner(
                target,
                &mut target_session.transport,
                RelayInner::ChannelReady {
                    peer: requester,
                    circuit: target_circuit,
                },
            )?
        };
        let source = &enforcement.privacy.providers[&requester];
        responses.push((source.socket, source.address, source_frame));
        let target_session = &enforcement.privacy.providers[&target];
        responses.push((target_session.socket, target_session.address, target_frame));
        Ok(())
    }
    pub(super) fn privacy_relay_forward_data(
        &mut self,
        from_relay: RelayId,
        circuit: CircuitId,
        payload: Vec<u8>,
        wall: u64,
        responses: &mut Vec<(usize, SocketAddr, Vec<u8>)>,
    ) -> Result<()> {
        let relation = self
            .peering
            .enforcement
            .privacy
            .providers
            .get(&from_relay)
            .map(|session| session.relation)
            .ok_or(Error::Rpc(RpcFailure::PeeringNotReady))?;
        let payload_len = payload.len();
        self.privacy_relay_charge_relation(relation, payload_len, wall)?;
        let enforcement = &mut self.peering.enforcement;
        enforcement.privacy.prune(wall);
        let (from_key, relation) = {
            let session = enforcement
                .privacy
                .providers
                .get(&from_relay)
                .ok_or(Error::Rpc(RpcFailure::PeeringNotReady))?;
            (session.key, session.relation)
        };
        let quota = enforcement
            .privacy
            .channel_quotas
            .get(&(from_relay, circuit))
            .copied()
            .ok_or(Error::Rpc(RpcFailure::PeeringRelayDenied))?;
        #[cfg(test)]
        enforcement
            .privacy
            .forwarded_plaintexts
            .push((relation, payload.clone()));
        let forward = enforcement.channels.forward(
            RelayEndpoint {
                session: from_key,
                circuit,
            },
            payload_len,
            wall,
            &quota,
        )?;
        let target_relay = *enforcement
            .privacy
            .session_relays
            .get(&forward.target.session)
            .ok_or(Error::Rpc(RpcFailure::PeeringRelayDenied))?;
        {
            let counters = enforcement.forwarded.entry(relation).or_default();
            counters.0 = counters.0.saturating_add(1);
            counters.1 = counters.1.saturating_add(payload_len as u64);
        }
        let target_session = enforcement
            .privacy
            .providers
            .get_mut(&target_relay)
            .ok_or(Error::Rpc(RpcFailure::PeeringRelayDenied))?;
        let frame = seal_inner(
            target_relay,
            &mut target_session.transport,
            RelayInner::Data {
                circuit: forward.target.circuit,
                payload,
            },
        )?;
        let socket = target_session.socket;
        let address = target_session.address;
        let _ = forward;
        responses.push((socket, address, frame));
        Ok(())
    }
    pub(super) fn privacy_relay_close_provider(
        &mut self,
        from_relay: RelayId,
        circuit: CircuitId,
        wall: u64,
        responses: &mut Vec<(usize, SocketAddr, Vec<u8>)>,
    ) -> Result<()> {
        let enforcement = &mut self.peering.enforcement;
        let (from_key, _) = {
            let session = enforcement
                .privacy
                .providers
                .get(&from_relay)
                .ok_or(Error::Rpc(RpcFailure::PeeringNotReady))?;
            (session.key, session.relation)
        };
        let endpoint = RelayEndpoint {
            session: from_key,
            circuit,
        };
        let Some(forward) = enforcement.channels.close_local(endpoint) else {
            return Err(Error::Rpc(RpcFailure::PeeringRelayDenied));
        };
        let target_relay = *enforcement
            .privacy
            .session_relays
            .get(&forward.target.session)
            .ok_or(Error::Rpc(RpcFailure::PeeringRelayDenied))?;
        enforcement.privacy.endpoints.remove(&(from_relay, circuit));
        enforcement
            .privacy
            .endpoints
            .remove(&(target_relay, forward.target.circuit));
        enforcement.privacy.channel_quotas.remove(&(from_relay, circuit));
        enforcement
            .privacy
            .channel_quotas
            .remove(&(target_relay, forward.target.circuit));
        let frame = {
            let target_session = enforcement
                .privacy
                .providers
                .get_mut(&target_relay)
                .ok_or(Error::Rpc(RpcFailure::PeeringRelayDenied))?;
            seal_inner(
                target_relay,
                &mut target_session.transport,
                RelayInner::Close {
                    circuit: forward.target.circuit,
                },
            )?
        };
        let target_session = &enforcement.privacy.providers[&target_relay];
        responses.push((target_session.socket, target_session.address, frame));
        let _ = wall;
        Ok(())
    }
}
