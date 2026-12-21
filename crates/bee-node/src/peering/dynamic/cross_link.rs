//! 跨网链路会话的存活判定、查询与收发。
use super::*;
use crate::peering::FRAME_BUDGET;

impl Node {
    #[cfg(target_os = "linux")]
    pub(super) fn live_dynamic_cross_link(
        &self,
        entry: &DynamicPeeringEntry,
        wall: u64,
        now: u64,
    ) -> bool {
        entry.remote_ready.is_some()
            && entry.session.local_boot().is_some()
            && entry.session.peer_boot().is_some()
            && self.dynamic_local_boot() == entry.session.local_boot()
            && !entry.endpoint.tcp
            && !self.transports.tcp_only
            && self.native_io.check_alive().is_ok()
            && self.check_management_available().is_ok()
            && self
                .enrollment
                .as_ref()
                .is_some_and(|enrollment| enrollment.members.get(&self.id(), wall, now).is_ok())
            && self.check_member_lease(self.id(), now, true).is_ok()
            && self.live_dynamic_forwarding(entry, wall, now)
            && entry
                .trust
                .check_grant(self, &entry.session.grant, wall, now)
                .is_ok()
            && self
                .transports
                .udp_local(entry.endpoint.socket)
                .is_ok_and(|local| local.is_ipv6() == entry.endpoint.address.is_ipv6())
            && self
                .native_io
                .transport_policy()
                .check_peer(
                    bee_core::native::Protocol::Udp,
                    entry.instance.link.remote_node,
                    entry.endpoint.address,
                )
                .is_ok()
    }

    #[cfg(target_os = "linux")]
    pub(super) fn dynamic_cross_link_fact(
        &self,
        entry: &DynamicPeeringEntry,
    ) -> Option<CrossLinkSession> {
        let local_boot = entry.session.local_boot()?;
        let peer_boot = entry.session.peer_boot()?;
        // pair 已对排序后的完整网络根公钥作域分离哈希；截短值仅标识这一对根，不授予权限。
        let pair = entry.instance.link.pair.bytes();
        let peering: [u8; 16] = pair[..16].try_into().expect("fixed length");
        let proof = entry.session.proof();
        if peering == [0; 16] || proof == [0; 32] {
            return None;
        }
        let deadline = self
            .path_runtime
            .paths
            .labels
            .get(entry.local_label)
            .map_or(entry.expires_at_ms, |binding| {
                entry.expires_at_ms.min(binding.lease_until_ms())
            });
        Some(CrossLinkSession {
            local: entry.instance.link.local_node,
            peer: entry.instance.link.remote_node,
            peer_network: entry.instance.link.remote_network,
            local_boot,
            peer_boot,
            peering,
            transport: entry.endpoint.kind(),
            proof,
            expires: entry.credential_expires,
            deadline,
        })
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn cross_link_sessions(&mut self, wall: u64, now: u64) -> Vec<CrossLinkSession> {
        self.reap_dynamic_peering_sessions(wall, now);
        self.peering
            .dynamic_sessions()
            .filter(|entry| self.live_dynamic_cross_link(entry, wall, now))
            .filter_map(|entry| self.dynamic_cross_link_fact(entry))
            .collect()
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn send_cross_link(
        &mut self,
        session: &CrossLinkSession,
        bytes: &[u8],
        wall: u64,
        now: u64,
    ) -> Result<()> {
        self.check_native()?;
        self.reap_dynamic_peering_sessions(wall, now);
        let entry = self
            .peering
            .dynamic_sessions()
            .filter(|entry| self.live_dynamic_cross_link(entry, wall, now))
            .find(|entry| {
                self.dynamic_cross_link_fact(entry)
                    .is_some_and(|actual| same_cross_link(&actual, session))
            })
            .ok_or(Error::Rpc(RpcFailure::PeeringNotReady))?;
        let endpoint = entry.endpoint;
        let instance = entry.instance;
        let budget =
            usize::from(FRAME_BUDGET.min(entry.remote_ready.expect("ready").budget)).min(UDP_MAX);
        let frame = self.signer.encode_cross_link(
            &self.identity,
            instance.link.context()?.bytes(),
            instance.link.remote_node,
            &bee_wire::control::CrossLink {
                handshake: instance.handshake_id,
                epoch: instance.epoch,
                record: bytes,
            },
            wall,
        )?;
        if frame.len() > budget {
            return Err(Error::Transport(
                bee_core::TransportError::PeeringMtuExceeded,
            ));
        }
        self.send_dynamic_peering(endpoint, instance.link, &frame, now)
    }

    #[cfg(target_os = "linux")]
    pub(in crate::peering) fn receive_dynamic_cross_link(
        &mut self,
        endpoint: Endpoint,
        local: SocketAddr,
        bytes: &[u8],
        wall: u64,
        now: u64,
    ) -> Result<()> {
        self.check_native()?;
        if endpoint.tcp || self.transports.tcp_only {
            return Err(Error::Rpc(RpcFailure::PeeringIngressForbidden));
        }
        let frame = SignedFrame::decode(bytes, UDP_MAX)?;
        if frame.header.message_type != bee_wire::control::CROSS_LINK_CODE {
            return Err(Error::Invalid("BAD_PEERING_CONTROL"));
        }
        let payload = bee_wire::control::decode_cross_link(frame.payload)?;
        self.reap_dynamic_peering_sessions(wall, now);
        let key = *frame.network;
        // 最终 READY 已验证后，同批记录须先通过来源与签名检查，才能触发激活。
        let pending_ready = self.peering.dynamic_links.get(&key).is_some_and(|link| {
            link.id.local_role == Role::Gateway
                && matches!(&link.attempt, Some(DynamicAttempt::Pending(entry))
                    if entry.remote_ready.is_some()
                        && entry.endpoint == endpoint
                        && entry.instance.handshake_id == payload.handshake
                        && entry.instance.epoch == payload.epoch)
        });
        if pending_ready {
            let link = &self.peering.dynamic_links[&key];
            let Some(DynamicAttempt::Pending(entry)) = &link.attempt else {
                unreachable!()
            };
            entry.check_pending(self, wall, now)?;
            let budget = usize::from(FRAME_BUDGET.min(entry.remote_ready.expect("ready").budget))
                .min(UDP_MAX);
            if bytes.len() > budget {
                return Err(bee_core::DecodeError::OutOfRange {
                    field: "peering datagram length",
                    actual: bytes.len() as u64,
                }
                .into());
            }
            self.native_io.check_ingress(
                local,
                endpoint.address,
                Some(link.id.remote_node),
                Some(endpoint.kind()),
            )?;
            self.native_io.transport_policy().check_peer(
                bee_core::native::Protocol::Udp,
                link.id.remote_node,
                endpoint.address,
            )?;
            self.admission.signature(now)?;
            verify_dynamic_control(&frame, link.id, &entry.trust, wall)?;
            self.activate_dynamic_channel(key, wall, now)
                .inspect_err(|error| self.peering.record_dynamic_rejection(&key, error))?;
        }
        let link = self
            .peering
            .dynamic_links
            .get(frame.network)
            .ok_or(Error::Rpc(RpcFailure::PeeringNotConfigured))?;
        let entry = link
            .active
            .as_ref()
            .filter(|entry| self.live_dynamic_cross_link(entry, wall, now))
            .ok_or(Error::Rpc(RpcFailure::PeeringNotReady))?;
        let budget =
            usize::from(FRAME_BUDGET.min(entry.remote_ready.expect("ready").budget)).min(UDP_MAX);
        if bytes.len() > budget
            || endpoint != entry.endpoint
            || payload.handshake != entry.instance.handshake_id
            || payload.epoch != entry.instance.epoch
        {
            return Err(Error::Rpc(RpcFailure::PeeringIngressNotAuthenticated));
        }
        self.native_io.check_ingress(
            local,
            endpoint.address,
            Some(link.id.remote_node),
            Some(endpoint.kind()),
        )?;
        self.native_io.transport_policy().check_peer(
            bee_core::native::Protocol::Udp,
            link.id.remote_node,
            endpoint.address,
        )?;
        if !pending_ready {
            self.admission.signature(now)?;
            verify_dynamic_control(&frame, link.id, &entry.trust, wall)?;
        }
        let session = self
            .dynamic_cross_link_fact(entry)
            .ok_or(Error::Rpc(RpcFailure::PeeringBootUnavailable))?;
        self.receive_cross_link(&session, payload.record, wall, now)
    }
}
