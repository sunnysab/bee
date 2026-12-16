//! Node integration for route advertisements and persisted version floors.
//!
//! The protocol state and authorization rules live in `bee-core::routing`. This module only
//! connects that state to membership, node timers and the local floor file.
use crate::Node;
use bee_core::{
    Error, NodeId, Result,
    control::Payload,
    routing::{
        AdvertiseGroup, CidrPrefix, Config, FloorRow, ForwardingDecision, MAX_FLOORS, Observation,
        PeerHealth, Routes, RoutingNextHop, RoutingPlan,
    },
};
use std::{
    collections::BTreeMap,
    fs::OpenOptions,
    io::{Read, Write},
    net::IpAddr,
    os::unix::fs::OpenOptionsExt,
    path::PathBuf,
};

const FLOOR_MAGIC: &[u8; 4] = b"RTFL";
const FLOOR_VERSION: u8 = 1;
const FLOOR_ROW: usize = 1 + 1 + 16 + 1 + 32 + 32 + 8 + 1;
const FLOOR_MAX_BYTES: usize = 9 + MAX_FLOORS * FLOOR_ROW;

/// Persisted version floors, so a restart cannot resurrect an older advertisement.
pub struct Store {
    path: PathBuf,
}

impl Store {
    pub fn open(path: impl Into<PathBuf>) -> Result<Self> {
        let path = path.into();
        if path.as_os_str().is_empty() {
            return Err(Error::Invalid("ROUTE_BAD_STORE_PATH"));
        }
        Ok(Self { path })
    }

    /// A missing file is an empty history, never an error.
    pub fn load(&self) -> Result<Vec<FloorRow>> {
        let mut file = match OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&self.path)
        {
            Ok(file) => file,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(error) => return Err(error.into()),
        };
        let mut bytes = Vec::new();
        Read::by_ref(&mut file)
            .take(FLOOR_MAX_BYTES as u64 + 1)
            .read_to_end(&mut bytes)?;
        if bytes.len() > FLOOR_MAX_BYTES || bytes.len() < 9 {
            return Err(Error::Invalid("ROUTE_FLOOR_STORE_CORRUPT"));
        }
        if &bytes[..4] != FLOOR_MAGIC || bytes[4] != FLOOR_VERSION {
            return Err(Error::Invalid("ROUTE_FLOOR_STORE_CORRUPT"));
        }
        let count = u32::from_be_bytes(bytes[5..9].try_into().expect("fixed count"));
        if count as usize > MAX_FLOORS || bytes.len() != 9 + count as usize * FLOOR_ROW {
            return Err(Error::Invalid("ROUTE_FLOOR_STORE_CORRUPT"));
        }
        let mut rows = Vec::with_capacity(count as usize);
        for index in 0..count as usize {
            let row = &bytes[9 + index * FLOOR_ROW..9 + (index + 1) * FLOOR_ROW];
            let address = match row[0] {
                4 => IpAddr::V4(std::net::Ipv4Addr::from(
                    <[u8; 4]>::try_from(&row[2..6]).expect("fixed address"),
                )),
                6 => IpAddr::V6(std::net::Ipv6Addr::from(
                    <[u8; 16]>::try_from(&row[2..18]).expect("fixed address"),
                )),
                _ => return Err(Error::Invalid("ROUTE_FLOOR_STORE_CORRUPT")),
            };
            let len = row[1];
            let group_len = usize::from(row[18]);
            if !(1..=32).contains(&group_len) {
                return Err(Error::Invalid("ROUTE_FLOOR_STORE_CORRUPT"));
            }
            let group = std::str::from_utf8(&row[19..19 + group_len])
                .map_err(|_| Error::Invalid("ROUTE_FLOOR_STORE_CORRUPT"))?;
            // One row keeps fixed columns, so the padding after the group is never a name.
            let advertiser: NodeId = row[51..83].try_into().expect("fixed advertiser");
            let sequence = u64::from_be_bytes(row[83..91].try_into().expect("fixed sequence"));
            let withdrawn = row[91] & 1 != 0;
            rows.push((
                (
                    CidrPrefix::new(address, len)?,
                    AdvertiseGroup::new(group)?,
                    advertiser,
                ),
                sequence,
                withdrawn,
            ));
        }
        Ok(rows)
    }

    /// Whole-image rewrite; the length check in `load` refuses a partial image.
    pub fn save(&self, rows: impl IntoIterator<Item = FloorRow>) -> Result<()> {
        let mut body = Vec::new();
        let mut count = 0u32;
        for (key, sequence, withdrawn) in rows {
            if count as usize >= MAX_FLOORS {
                break;
            }
            let mut row = Vec::with_capacity(FLOOR_ROW);
            row.push(match key.0.addr() {
                IpAddr::V4(_) => 4,
                IpAddr::V6(_) => 6,
            });
            row.push(key.0.prefix_len());
            match key.0.addr() {
                IpAddr::V4(ip) => row.extend(ip.octets()),
                IpAddr::V6(ip) => row.extend(ip.octets()),
            }
            // The fixed IPv6 address column keeps every row one width.
            row.resize(2 + 16, 0);
            let group = key.1.as_str().as_bytes();
            row.push(group.len() as u8);
            row.extend(group);
            // The group column is fixed width so one row keeps one length.
            row.resize(19 + 32, 0);
            row.extend(key.2);
            row.extend(sequence.to_be_bytes());
            row.push(u8::from(withdrawn));
            debug_assert_eq!(row.len(), FLOOR_ROW);
            body.extend(row);
            count += 1;
        }
        let mut bytes = Vec::with_capacity(9 + body.len());
        bytes.extend(FLOOR_MAGIC);
        bytes.push(FLOOR_VERSION);
        bytes.extend(count.to_be_bytes());
        bytes.extend(body);

        let mut temp = self.path.clone().into_os_string();
        temp.push(".tmp");
        let temp = PathBuf::from(temp);
        let mut file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&temp)?;
        file.write_all(&bytes)?;
        file.sync_all()?;
        std::fs::rename(&temp, &self.path)?;
        Ok(())
    }
}
impl Node {
    /// Turn on route advertisement handling for this node.
    ///
    /// `store` is opened by the caller only when the declaration can actually record a version
    /// floor, so a node without a `[routing]` declaration never creates a state file.
    pub(crate) fn enable_routing(
        &mut self,
        config: Config,
        store: Option<Store>,
        now: u64,
    ) -> Result<()> {
        if self.routing.is_some() {
            return Err(Error::Invalid("ROUTE_ALREADY_ENABLED"));
        }
        let mut routing = Routes::new(config, self.trust.network, self.boot_id(), now)?;
        if let Some(store) = &store {
            routing.restore_floors(store.load()?);
        }
        self.routing = Some(routing);
        self.routing_store = store;
        self.routing_observe(now);
        self.persist_routing_floors()
    }

    /// Advertisements this node publishes, at most once per configured period.
    pub(crate) fn routing_tick(&mut self, wall: u64, now: u64) -> Result<()> {
        if self.routing.is_none() {
            return Ok(());
        }
        // 本机失去成员资格时必须先签名撤销自己发布的前缀，而不是让它们自然过期。
        let publishing = self.check_member_lease(self.id(), now, false).is_ok();
        let routing = self.routing.as_mut().expect("checked");
        routing.expire(wall, now)?;
        let records = if publishing {
            routing.publish(&self.identity, wall, now)?
        } else {
            routing.withdraw_local(&self.identity, wall)?
        };
        let targets: Vec<_> = self.links(now).into_keys().collect();
        for record in records {
            for peer in &targets {
                // Route advertisements are per-neighbour unicast: a flooding carrier would let
                // a third party relay bytes this node never signed for that recipient.
                let result = self.send_new(
                    *peer,
                    *peer,
                    &Payload::Route {
                        record: record.clone(),
                    },
                    wall,
                    now,
                );
                if result.is_err() {
                    self.stats.control_errors += 1;
                }
            }
        }
        self.routing_observe(now);
        if let Some(routing) = self.routing.as_mut() {
            routing.mark_materialized();
        }
        // 版本下限只在真正变化后写入，且不在逐条接收路径上触碰磁盘。
        self.persist_routing_floors()
    }

    /// Refresh member addresses and neighbour health, then recompute.
    pub(crate) fn routing_observe(&mut self, now: u64) {
        let members: BTreeMap<IpAddr, NodeId> = self
            .address_view()
            .map(|view| {
                view.entries
                    .into_iter()
                    .filter(|entry| entry.kind != bee_core::management::AddressClaimKind::Guest)
                    .map(|entry| (entry.address, entry.node))
                    .collect()
            })
            .unwrap_or_default();
        self.routing_observe_members(members, now);
    }

    /// Reuse an address view the caller already materialized, so one pump allocates it once.
    pub(crate) fn routing_observe_members(&mut self, members: BTreeMap<IpAddr, NodeId>, now: u64) {
        if self.routing.is_none() {
            return;
        }
        let health: Vec<_> = self
            .live(now)
            .into_iter()
            .map(|node| PeerHealth {
                node,
                reachable: true,
                rtt_us: None,
            })
            .collect();
        if let Some(routing) = self.routing.as_mut() {
            routing.observe(members, health, now);
            // A revoked member's advertisements stop resolving immediately, and the retained
            // floor keeps a replay of the withdrawn record from coming back.
            routing.prune(&self.trust, now);
        }
    }

    /// Receive one signed advertisement from a direct neighbour.
    pub(crate) fn receive_route_record(
        &mut self,
        _ingress: NodeId,
        record: &[u8],
        wall: u64,
        now: u64,
    ) -> Result<()> {
        let routing = self
            .routing
            .as_mut()
            .ok_or(Error::Invalid("ROUTING_NOT_ENABLED"))?;
        routing.receive(record, &self.trust, wall, now)?;
        self.routing_observe(now);
        if let Some(routing) = self.routing.as_mut() {
            routing.mark_materialized();
        }
        Ok(())
    }

    /// Whether one inbound packet may be delivered although its source is not the direct
    /// sender's own member address.
    ///
    /// Only a subnet or exit return to a flow this node recently sent may bypass the member
    /// source check, and the deliverer must be the very peer that advertised the route. That
    /// keeps an exit from injecting a public source address this node never talked to.
    pub(crate) fn routing_authorizes_ingress(
        &self,
        ingress: NodeId,
        source: IpAddr,
        destination: IpAddr,
        now: u64,
    ) -> bool {
        self.routing
            .as_ref()
            .is_some_and(|routing| routing.authorizes_return(ingress, source, destination, now))
    }

    /// Record one packet sent through a subnet or an exit default so its return is expected.
    pub(crate) fn routing_note_egress(
        &mut self,
        next: NodeId,
        source: IpAddr,
        destination: IpAddr,
        now: u64,
    ) {
        let Some(routing) = self.routing.as_mut() else {
            return;
        };
        match routing.lookup(destination) {
            ForwardingDecision::Subnet(ad) | ForwardingDecision::ExitNode(ad)
                if ad.advertiser == next =>
            {
                routing.note_return(source, destination, next, now);
            }
            _ => {}
        }
    }

    /// Authorized forwarding decision for one outbound destination.
    pub(crate) fn routing_next_hop(&self, destination: IpAddr) -> Option<RoutingNextHop> {
        self.routing.as_ref()?.next_hop(destination)
    }

    /// Route-level authorization for one packet whose direct member checks may be relaxed.
    ///
    /// A route never replaces the member check for a direct delivery between two member
    /// addresses: only a subnet or exit transit, in the direction the route authorizes, may.
    /// The four relaxed shapes are exactly these, and nothing else qualifies:
    ///
    /// | direction | source | destination | authorized by |
    /// | --- | --- | --- | --- |
    /// | out | a local address | an active routed prefix | that route's next hop is `peer` |
    /// | in (flow) | an active routed prefix | a local address | a return window opened by our own egress to `peer` |
    /// | in (gateway) | `peer`'s own member address | a prefix this node publishes | local `publish` |
    /// | out (gateway) | a prefix this node publishes | `peer`'s own member address | local `publish` |
    ///
    /// The two gateway rows are the subnet work a publishing node exists for. Both require the
    /// *local* publish config, so a remote advertisement's `masquerade` bit can never widen them,
    /// and both name the peer's own member address on the far side, so no third party can use
    /// them to inject a source it does not own.
    pub(crate) fn routing_authorizes_packet(
        &self,
        peer: NodeId,
        outgoing: bool,
        packet: &[u8],
        now: Option<u64>,
    ) -> bool {
        if self.routing.is_none() {
            return false;
        }
        let Ok((source, destination)) = packet_addresses(packet) else {
            return false;
        };
        let Some(view) = self.address_view() else {
            return false;
        };
        let own = self.id();
        let local = |ip: IpAddr| {
            view.entries
                .iter()
                .any(|entry| entry.address == ip && entry.node == own)
        };
        let peer_owns = |ip: IpAddr| {
            view.entries
                .iter()
                .any(|entry| entry.address == ip && entry.node == peer)
        };
        let routing = self.routing.as_ref().expect("checked routing");
        if outgoing {
            if !local(source) {
                // Gateway: the underlay replied, and the answer goes back to the member that asked.
                return routing.authorizes_gateway_return(
                    source,
                    destination,
                    &local,
                    &peer_owns,
                );
            }
            if local(destination) {
                return false;
            }
            match self.routing_next_hop(destination) {
                Some(RoutingNextHop::Peer(next)) => next == peer,
                Some(RoutingNextHop::LanBypass) | Some(RoutingNextHop::Rejected) | None => false,
            }
        } else {
            if !local(destination) {
                // Gateway: a member asked for something inside a prefix this node publishes.
                return routing.authorizes_gateway_transit(
                    source,
                    destination,
                    &local,
                    &peer_owns,
                );
            }
            if local(source) {
                return false;
            }
            // A missing clock cannot place the packet inside a return window, so it fails closed.
            now.is_some_and(|now| self.routing_authorizes_ingress(peer, source, destination, now))
        }
    }

    /// Immutable observation for the management API.
    pub fn routing_observation(&self) -> Option<Observation> {
        self.routing.as_ref().map(Routes::observation)
    }

    /// What this routing version contributes to the overlay link, or `None` when routing is off.
    ///
    /// `None` means the node has no routing module at all, so it neither steers nor masquerades
    /// and installs only the member host routes the address view already carries. A node with
    /// routing enabled always gets a plan: a pure client has an empty `masquerade`/`forward` and
    /// only the active prefixes to steer. The returned prefixes are only those the resolution
    /// currently marks active; a route that lost to a conflict or whose advertiser is unreachable
    /// is never installed.
    pub(crate) fn routing_plan(&self) -> Option<&RoutingPlan> {
        self.routing.as_ref().map(Routes::routing_plan)
    }

    /// Whether `destination` is inside a prefix this node publishes, so the kernel forwards it
    /// to the underlay instead of delivering it locally. `false` for a non-gateway.
    pub(crate) fn routing_publishes(&self, destination: IpAddr) -> Option<CidrPrefix> {
        self.routing
            .as_ref()
            .and_then(|routing| routing.routing_publishes(destination))
    }

    /// Current resolution version; queues compare it before sending.
    pub(crate) fn routing_version(&self) -> u64 {
        self.routing.as_ref().map_or(0, Routes::version)
    }

    /// Whether route advertisements are configured for this node.
    pub(crate) fn routing_enabled(&self) -> bool {
        self.routing.is_some()
    }

    pub(crate) fn boot_id(&self) -> [u8; 16] {
        self.enrollment
            .as_ref()
            .map_or_else(|| [1; 16], |state| state.autonomy.boot_id())
    }

    /// Persist the version floors this receiver must not forget across a restart.
    pub(crate) fn persist_routing_floors(&mut self) -> Result<()> {
        let (Some(routing), Some(store)) = (self.routing.as_mut(), self.routing_store.as_ref())
        else {
            return Ok(());
        };
        if !routing.take_dirty() || routing.floors().next().is_none() {
            return Ok(());
        }
        store.save(routing.floors())
    }
}

pub(crate) fn packet_addresses(packet: &[u8]) -> Result<(IpAddr, IpAddr)> {
    bee_core::session::validate_ip(packet)?;
    Ok(if packet[0] >> 4 == 4 {
        (
            IpAddr::V4(std::net::Ipv4Addr::new(
                packet[12], packet[13], packet[14], packet[15],
            )),
            IpAddr::V4(std::net::Ipv4Addr::new(
                packet[16], packet[17], packet[18], packet[19],
            )),
        )
    } else {
        (
            IpAddr::V6(std::net::Ipv6Addr::from(
                <[u8; 16]>::try_from(&packet[8..24]).expect("validated IP"),
            )),
            IpAddr::V6(std::net::Ipv6Addr::from(
                <[u8; 16]>::try_from(&packet[24..40]).expect("validated IP"),
            )),
        )
    })
}

#[cfg(test)]
mod tests;
