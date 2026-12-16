//! 跨网只复用邻居的探测算法和线格式。认证、路径和确认记录归当前跨网会话所有。
use super::{Endpoint, Error, FRAME_BUDGET, Node, NodeId, Result};
use crate::{
    PmtuKey,
    native_io::UdpPayload,
    neighbor_transports::{Dplpmtud, PeeringMtu, PmtuPurpose},
};
use bee_core::session::NeighborSession;
use bee_wire::pmtu::{Kind, Packet};
use std::{collections::BTreeMap, net::SocketAddr};

struct Path<'a> {
    key: PmtuKey,
    hop: &'a NeighborSession,
    ceiling: u16,
}

impl Node {
    pub(super) fn peering_key(
        &self,
        peer: NodeId,
        endpoint: Endpoint,
        hop: &NeighborSession,
    ) -> Option<PmtuKey> {
        if endpoint.tcp || self.transports.tcp_only {
            return None;
        }
        Some(PmtuKey {
            peer,
            endpoint,
            socket_generation: self.transports.sockets.get(endpoint.socket)?.generation(),
            hop_epoch: hop.send.epoch(),
        })
    }

    fn peering_paths(&self, wall: u64, now: u64) -> impl Iterator<Item = Path<'_>> {
        let revision = self
            .live_local_peering(wall, now)
            .ok()
            .map(|(t, _)| t.claims.revision);
        let gateways = self.peering.peers.values().filter_map(move |peer| {
            let ch = peer.active.as_ref()?;
            if !ch.live(&peer.config.trust, revision?, wall, now) || peer.rebind_pending {
                return None;
            }
            let hop = &ch.keys.hop;
            Some(Path {
                key: self.peering_key(peer.config.trust.remote().1, ch.endpoint, hop)?,
                hop,
                ceiling: ch.remote_ready?.budget,
            })
        });
        gateways.chain(self.peering.dynamic_sessions().filter_map(move |ch| {
            if !self.live_dynamic_forwarding(ch, wall, now) {
                return None;
            }
            let hop = &ch.session.hop;
            Some(Path {
                key: self.peering_key(ch.instance.link.remote_node, ch.endpoint, hop)?,
                hop,
                ceiling: ch.remote_ready?.budget,
            })
        }))
    }

    pub(super) fn peering_budget(&self, key: PmtuKey, ceiling: u16, now: u64) -> Result<usize> {
        let ceiling = ceiling.min(self.transports.link_limit(key.endpoint.socket));
        if ceiling < FRAME_BUDGET {
            return Err(Error::Invalid("MTU_TOO_SMALL"));
        }
        let Some(state) = self
            .transports
            .peering_mtu
            .get(&key)
            .filter(|_| self.transports.pmtu_platform_ready(key.endpoint.socket))
        else {
            return Ok(usize::from(FRAME_BUDGET));
        };
        let cap = state.cap(now).min(ceiling);
        if cap < FRAME_BUDGET {
            return Err(Error::Invalid("MTU_TOO_SMALL"));
        }
        let confirmed = state
            .discovery
            .usable_confirmation(now)
            .map_or(FRAME_BUDGET, |(size, _)| size);
        Ok(usize::from(confirmed.min(cap)))
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn peering_mtu_status(
        &self,
        context: bee_core::PeerContextId,
        now: u64,
    ) -> Option<serde_json::Value> {
        let (peer, endpoint, hop, ceiling) =
            if let Some(peer) = self.peering.peers.get(&context.bytes()) {
                let ch = peer.active.as_ref()?;
                (
                    peer.config.trust.remote().1,
                    ch.endpoint,
                    &ch.keys.hop,
                    ch.remote_ready?.budget,
                )
            } else {
                let ch = self.peering.dynamic_session(context)?;
                (
                    ch.instance.link.remote_node,
                    ch.endpoint,
                    &ch.session.hop,
                    ch.remote_ready?.budget,
                )
            };
        let key = self.peering_key(peer, endpoint, hop)?;
        let path = self.transports.peering_mtu.get(&key);
        let state = path.map(|p| &p.discovery);
        let confirmed = state.and_then(|s| s.usable_confirmation(now));
        Some(serde_json::json!({
            "direction": "tx",
            "family": if endpoint.address.is_ipv6() {"ipv6"} else {"ipv4"},
            "state": if !self.transports.pmtu_platform_ready(endpoint.socket) {"disabled/platform"}
                else if ceiling <= FRAME_BUDGET {"disabled/capability"}
                else {state.map_or("base", |s| s.phase.name())},
            "peer_max_bytes": ceiling,
            "local_max_bytes": self.transports.link_limit(endpoint.socket),
            "frame_budget": self.peering_budget(key, ceiling, now).ok(),
            "confirmed_frame_bytes": confirmed.map(|(size, _)| size),
            "valid_for_ms": confirmed.map(|(_, until)| until - now),
            "observed_cap_bytes": path.and_then(|p| p.limit).filter(|(_, until)| now < *until).map(|(limit, _)| limit),
            "probe_size_bytes": state.and_then(|s| s.pending.map(|flight| flight.size)),
            "last_event": state.map(|s| s.last_event),
        }))
    }

    pub(super) fn send_peering_frame(
        &mut self,
        key: PmtuKey,
        payload: UdpPayload<'_>,
        now: u64,
    ) -> Result<()> {
        let endpoint = key.endpoint;
        let bytes = payload.bytes();
        let sent = self.send_udp_frame(endpoint.socket, Some(key.peer), endpoint.address, payload);
        #[cfg(target_os = "linux")]
        if let Err(Error::Io(e)) = &sent {
            let failed = (e.raw_os_error() == Some(libc::EMSGSIZE)).then_some((key, bytes.len()));
            self.drain_udp_errors(endpoint.socket, now, failed);
        }
        #[cfg(not(target_os = "linux"))]
        let _ = now;
        if sent? != bytes.len() {
            return Err(Error::Invalid("PARTIAL_DATAGRAM"));
        }
        #[cfg(target_os = "linux")]
        if bytes.len() > usize::from(FRAME_BUDGET) {
            self.transports.remember_udp_send(key, bytes, now);
        }
        self.stats.udp_sent_frames += 1;
        self.telemetry.tx(endpoint.kind(), bytes.len(), true);
        Ok(())
    }

    pub(crate) fn poll_peering_mtu(&mut self, wall: u64, now: u64) {
        if now < self.peering.next_mtu_tick {
            return;
        }
        self.peering.next_mtu_tick = now.saturating_add(1_000);
        let active: BTreeMap<_, _> = self
            .peering_paths(wall, now)
            .filter(|p| {
                p.ceiling > FRAME_BUDGET
                    && self.transports.pmtu_platform_ready(p.key.endpoint.socket)
            })
            .map(|p| (p.key, (p.ceiling, p.hop.send.clone())))
            .collect();
        self.transports
            .peering_mtu
            .retain(|key, _| active.contains_key(key));
        for (key, (cap, send)) in active {
            let cap = cap.min(self.transports.link_limit(key.endpoint.socket));
            let state = self
                .transports
                .peering_mtu
                .entry(key)
                .or_insert_with(|| PeeringMtu {
                    discovery: Dplpmtud::new(key, cap, now),
                    limit: None,
                });
            let cap = state.cap(now);
            let Some((size, purpose)) = state.discovery.intent(now, cap) else {
                continue;
            };
            if !self.transports.pmtu_requests.take(1, now) {
                continue;
            }
            let Ok(nonce) = bee_core::random::<16>() else {
                continue;
            };
            let Ok(mut request) = Packet::request(nonce, size, key.hop_epoch, [0; 16]) else {
                continue;
            };
            let (body, mac) = request.split_at_mut(usize::from(size) - bee_wire::pmtu::MAC_LEN);
            mac.copy_from_slice(&send.pmtu_tag(body));
            if self.send_peering_probe(key, &request, now).is_ok() {
                self.transports
                    .peering_mtu
                    .get_mut(&key)
                    .expect("active path")
                    .discovery
                    .sent(nonce, size, purpose, now);
            }
        }
    }

    fn send_peering_probe(&mut self, key: PmtuKey, bytes: &[u8], now: u64) -> Result<()> {
        if !self.output.take(bytes.len(), now) {
            return Err(Error::Invalid("PEERING_OUTPUT_DENIED"));
        }
        self.send_peering_frame(key, UdpPayload::Metered(bytes), now)
    }

    pub(super) fn peering_probe(
        &mut self,
        arrival: Endpoint,
        local: SocketAddr,
        bytes: &[u8],
        wall: u64,
        now: u64,
    ) -> Option<Result<()>> {
        let packet = Packet::decode(bytes).ok()?;
        let path = self
            .peering_paths(wall, now)
            .find(|path| path.key.endpoint == arrival && &path.key.hop_epoch == packet.epoch())?;
        let key = path.key;
        #[cfg(target_os = "linux")]
        if let Err(error) = self.native_io.check_ingress(
            local,
            arrival.address,
            Some(key.peer),
            Some(arrival.kind()),
        ) {
            return Some(Err(error));
        }
        #[cfg(not(target_os = "linux"))]
        let _ = local;
        if let Err(error) = self
            .transport_policy()
            .check_peer(bee_core::native::Protocol::Udp, key.peer, arrival.address)
            .and_then(|()| {
                path.hop
                    .receive
                    .verify_pmtu(packet.authenticated_bytes(), packet.mac())
            })
        {
            return Some(Err(error));
        }
        let nonce = *packet.nonce();
        let size = packet.measured_len();
        Some(match packet.kind() {
            Kind::Request => {
                let send = path.hop.send.clone();
                Packet::ack(nonce, size, key.hop_epoch, [0; 16])
                    .map_err(Error::from)
                    .and_then(|mut reply| {
                        let (body, mac) = reply.split_at_mut(bee_wire::pmtu::HEADER_LEN);
                        mac.copy_from_slice(&send.pmtu_tag(body));
                        self.send_peering_probe(key, &reply, now)
                    })
            }
            Kind::Ack => {
                let Some(state) = self.transports.peering_mtu.get_mut(&key) else {
                    return Some(Err(Error::Invalid("UNSOLICITED_PMTU_ACK")));
                };
                let discovery = &mut state.discovery;
                let base = discovery
                    .pending
                    .is_some_and(|p| p.purpose == PmtuPurpose::Base);
                if !discovery.ack(nonce, size, now) {
                    return Some(Err(Error::Invalid("UNSOLICITED_PMTU_ACK")));
                }
                if base {
                    discovery.next_at = now;
                    self.peering.next_mtu_tick = now;
                }
                Ok(())
            }
        })
    }
}
