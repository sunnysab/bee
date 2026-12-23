//! 隐私中继的 会合材料发布与查询。
use super::*;

#[cfg(any(target_os = "linux", windows))]
impl Node {
    #[cfg(any(target_os = "linux", windows))]
    pub(super) fn privacy_rendezvous_credential(
        &self,
        relation: PeeringRelationId,
        wall: u64,
    ) -> Result<PeeringMemberCredential> {
        let credential = self
            .peering
            .enforcement
            .relation_wire
            .local_credential(relation, wall)
            .filter(|credential| credential.relay)
            .ok_or(Error::Rpc(RpcFailure::PeeringMemberInactive))?;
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
        let member = state
            .member(&self.id(), wall)
            .ok_or(Error::Rpc(RpcFailure::PeeringMemberInactive))?;
        if !credential.relay || !member.relay {
            return Err(Error::Rpc(RpcFailure::PeeringMemberInactive));
        }
        if !self.peering_member_credential_permits_relay(relation, credential.issuing_network, &credential) {
            return Err(Error::Rpc(RpcFailure::PeeringRevoked));
        }
        Ok(credential)
    }
    #[cfg(any(target_os = "linux", windows))]
    pub(super) fn privacy_rendezvous_send_request(
        &mut self,
        service_address: SocketAddr,
        socket: usize,
        relation: PeeringRelationId,
        index: RendezvousId,
        operation: RendezvousOperation,
        wall: u64,
    ) -> Result<()> {
        let credential = self.privacy_rendezvous_credential(relation, wall)?;
        let request =
            RendezvousRequest::new(credential.encode()?, relation, index, wall, operation)?.sign(&self.identity)?;
        let encoded = request.encode()?;
        if self.send_udp_checked(socket, None, service_address, &encoded)? != encoded.len() {
            return Err(Error::Invalid("RENDEZVOUS_REQUEST_SHORT_WRITE"));
        }
        let pending = &mut self.peering.enforcement.privacy.rendezvous_pending;
        let key = (relation, index);
        if !pending.contains_key(&key) && pending.len() >= 1024 {
            return Err(Error::Rpc(RpcFailure::ResourceExhausted));
        }
        pending.insert(key, (socket, service_address, wall));
        Ok(())
    }
    #[cfg(any(target_os = "linux", windows))]
    pub fn privacy_relay_rendezvous_put(
        &mut self,
        service_address: SocketAddr,
        socket: usize,
        relation: PeeringRelationId,
        sealed: SealedRendezvous,
        wall: u64,
    ) -> Result<()> {
        let index = sealed.index;
        self.privacy_rendezvous_send_request(
            service_address,
            socket,
            relation,
            index,
            RendezvousOperation::Put(sealed),
            wall,
        )
    }
    #[cfg(any(target_os = "linux", windows))]
    pub fn privacy_relay_rendezvous_get(
        &mut self,
        service_address: SocketAddr,
        socket: usize,
        relation: PeeringRelationId,
        index: RendezvousId,
        wall: u64,
    ) -> Result<()> {
        self.privacy_rendezvous_send_request(service_address, socket, relation, index, RendezvousOperation::Get, wall)
    }
    #[cfg(any(target_os = "linux", windows))]
    pub fn privacy_relay_rendezvous_delete(
        &mut self,
        service_address: SocketAddr,
        socket: usize,
        relation: PeeringRelationId,
        index: RendezvousId,
        wall: u64,
    ) -> Result<()> {
        self.privacy_rendezvous_send_request(
            service_address,
            socket,
            relation,
            index,
            RendezvousOperation::Delete,
            wall,
        )
    }
    /// 登记本关系的会合服务地址和本网共享会合密钥；后续调度自动发布位置并按需查询成员。
    pub fn privacy_relay_set_rendezvous_endpoint(
        &mut self,
        relation: PeeringRelationId,
        service_address: SocketAddr,
        socket: usize,
        key: [u8; 32],
        wall: u64,
    ) -> Result<()> {
        if key.iter().all(|byte| *byte == 0) || service_address.port() == 0 {
            return Err(Error::Rpc(RpcFailure::InvalidArgument));
        }
        let local = self.transports.udp_local(socket)?;
        if local.is_ipv6() != service_address.is_ipv6() {
            return Err(Error::Path(bee_core::PathError::SocketFamilyMismatch));
        }
        let _ = self.privacy_relation_remote(relation, wall)?;
        let key = RendezvousKey::from_slice(&key)?;
        self.peering.enforcement.privacy.rendezvous_controls.insert(
            relation,
            RendezvousControl {
                service_address,
                socket,
                key,
                last_published: None,
            },
        );
        self.peering
            .enforcement
            .privacy
            .rendezvous_fetches
            .retain(|(entry, _), _| *entry != relation);
        self.persist_peering_control()?;
        Ok(())
    }
    /// 将本机已认证的临时转发位置加密后发布到在线会合服务。
    #[allow(clippy::too_many_arguments)]
    pub fn privacy_relay_rendezvous_publish_location(
        &mut self,
        service_address: SocketAddr,
        socket: usize,
        relation: PeeringRelationId,
        key: &RendezvousKey,
        index: RendezvousId,
        provider: NodeId,
        relay_id: RelayId,
        wall: u64,
    ) -> Result<()> {
        let active = self.peering.enforcement.privacy.holders.values().any(|session| {
            session.relation == relation
                && session.relay_id == relay_id
                && session.provider == provider
                && session.expires > wall
        });
        if !active {
            return Err(Error::Rpc(RpcFailure::PeeringNotReady));
        }
        let location = RendezvousLocation { provider, relay_id }.encode()?;
        let sealed = key.seal(relation, index, wall.saturating_add(60), &location)?;
        self.privacy_relay_rendezvous_put(service_address, socket, relation, sealed, wall)
    }
    /// 取出已返回的会合密文，按本机会合密钥解密并解析临时转发位置。
    #[cfg(any(target_os = "linux", windows))]
    pub fn privacy_relay_rendezvous_take_location(
        &mut self,
        relation: PeeringRelationId,
        index: RendezvousId,
        key: &RendezvousKey,
        wall: u64,
    ) -> Result<Option<RendezvousLocation>> {
        let Some(result) = self.privacy_relay_rendezvous_take_result(relation, index) else {
            return Ok(None);
        };
        let Some(sealed) = result else {
            return Ok(None);
        };
        let plaintext = key.open(relation, &sealed, wall)?;
        Ok(Some(RendezvousLocation::decode(&plaintext)?))
    }
    #[cfg(any(target_os = "linux", windows))]
    pub fn privacy_relay_rendezvous_take_result(
        &mut self,
        relation: PeeringRelationId,
        index: RendezvousId,
    ) -> Option<Option<SealedRendezvous>> {
        self.peering
            .enforcement
            .privacy
            .rendezvous_results
            .remove(&(relation, index))
    }
    #[cfg(any(target_os = "linux", windows))]
    pub(crate) fn privacy_rendezvous_datagram(
        &mut self,
        socket_index: usize,
        address: SocketAddr,
        bytes: &[u8],
        wall: u64,
    ) -> Result<()> {
        if bytes.starts_with(RENDEZVOUS_REQUEST_MAGIC) {
            self.privacy_rendezvous_service(socket_index, address, bytes, wall)
        } else if bytes.starts_with(RENDEZVOUS_RESPONSE_MAGIC) {
            let response = RendezvousResponse::decode(bytes)?;
            let key = (response.relation, response.index);
            let Some((expected_socket, expected_address, _)) =
                self.peering.enforcement.privacy.rendezvous_pending.get(&key).copied()
            else {
                return Ok(());
            };
            if expected_socket != socket_index || expected_address != address {
                return Ok(());
            }
            self.peering.enforcement.privacy.rendezvous_pending.remove(&key);
            let value = match response.status {
                RendezvousStatus::Hit(sealed) => Some(sealed),
                RendezvousStatus::Miss
                | RendezvousStatus::Stored
                | RendezvousStatus::Deleted
                | RendezvousStatus::Denied => None,
            };
            if self.peering.enforcement.privacy.rendezvous_results.len() < 1024
                || self.peering.enforcement.privacy.rendezvous_results.contains_key(&key)
            {
                self.peering.enforcement.privacy.rendezvous_results.insert(key, value);
            }
            Ok(())
        } else {
            Err(Error::Decode(bee_core::DecodeError::InvalidValue {
                field: "rendezvous frame",
                reason: "unknown frame magic",
            }))
        }
    }
    #[cfg(any(target_os = "linux", windows))]
    pub(super) fn privacy_rendezvous_service(
        &mut self,
        socket_index: usize,
        address: SocketAddr,
        bytes: &[u8],
        wall: u64,
    ) -> Result<()> {
        let request = RendezvousRequest::decode(bytes)?;
        if request.issued > wall.saturating_add(120) || wall > request.issued.saturating_add(120) {
            return Err(Error::Rpc(RpcFailure::PeeringRelayDenied));
        }
        let credential = PeeringMemberCredential::decode(&request.credential)?;
        if credential.relation != request.relation {
            return Err(Error::Rpc(RpcFailure::PeeringRelayDenied));
        }
        {
            let state = self
                .management_state()
                .ok_or(Error::Rpc(RpcFailure::PolicyUnavailable))?;
            let entry = state
                .peering_relation(&request.relation.bytes())
                .filter(|entry| entry.relation.active_at(wall))
                .ok_or(Error::Rpc(RpcFailure::PolicyUnavailable))?;
            let member = state
                .member(&credential.member, wall)
                .ok_or(Error::Rpc(RpcFailure::PeeringRelayDenied))?;
            let service = state
                .member(&self.id(), wall)
                .ok_or(Error::Rpc(RpcFailure::PeeringRelayDenied))?;
            if credential.issuing_network != state.network()
                || entry.relation.id(state.network(), state.root()).ok() != Some(request.relation)
                || !(service.data || service.relay)
                || !credential.relay
                || !member.relay
            {
                return Err(Error::Rpc(RpcFailure::PeeringRelayDenied));
            }
            credential.verify_for_peer(
                state.root(),
                state.network(),
                request.relation,
                credential.member,
                &credential.holder_noise,
                wall,
                false,
            )?;
        }
        if !self.peering_member_credential_permits_relay(request.relation, credential.issuing_network, &credential) {
            return Err(Error::Rpc(RpcFailure::PeeringRevoked));
        }
        request.verify_signature(credential.holder_public)?;
        let status = match request.operation {
            RendezvousOperation::Get => {
                match self.privacy_relay_rendezvous_lookup(request.relation, request.index, wall) {
                    Some(sealed) => RendezvousStatus::Hit(sealed),
                    None => RendezvousStatus::Miss,
                }
            }
            RendezvousOperation::Put(sealed) => {
                if sealed.index != request.index {
                    return Err(Error::Rpc(RpcFailure::PeeringRelayDenied));
                }
                self.peering
                    .enforcement
                    .privacy
                    .rendezvous
                    .replace(request.relation, sealed, wall)?;
                RendezvousStatus::Stored
            }
            RendezvousOperation::Delete => {
                if self.privacy_relay_rendezvous_remove(request.relation, request.index) {
                    RendezvousStatus::Deleted
                } else {
                    RendezvousStatus::Miss
                }
            }
        };
        let response = RendezvousResponse {
            relation: request.relation,
            index: request.index,
            status,
        }
        .encode()?;
        if self.send_udp_checked(socket_index, None, address, &response)? != response.len() {
            return Err(Error::Invalid("RENDEZVOUS_RESPONSE_SHORT_WRITE"));
        }
        Ok(())
    }
}
