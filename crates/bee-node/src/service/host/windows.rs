//! 只接入本机成员地址；Windows host 不提供 LAN 转发、NAT 或 Guest。
#[path = "windows/device.rs"]
mod device;
#[path = "windows/routes.rs"]
mod routes;

use self::{device::Device, routes::Routes};
use crate::{
    Node,
    platform::{AddressPlan, Applied},
    service::flow::ip_flow,
};
use bee_core::{EpochId, Error, NodeId, Result, management::ClaimKind};
use bee_path::manager::FlowKey;
use serde_json::{Value, json};
use std::{collections::BTreeMap, future::pending, io, net::IpAddr};

const MTU: usize = bee_core::packetizer::DEFAULT_INNER_MTU;
const BATCH: usize = 32;
const PATH_WAIT_MS: u64 = 5_000;
const MAX_WAITING_PACKETS: usize = 32;
const MAX_WAITING_BYTES: usize = 32 * 1024;

struct WaitingPacket {
    deadline: u64,
    view_version: u64,
    peer: NodeId,
    epoch: Option<EpochId>,
    flow: FlowKey,
    packet: Vec<u8>,
}

pub(super) use device::require_admin;

pub(super) struct Host {
    device: Device,
    routes: Routes,
    plan: AddressPlan,
    applied: Option<Applied>,
    next_check: u64,
    dad_deadline: u64,
    ring_full: u64,
    waiting: Vec<WaitingPacket>,
    waiting_bytes: usize,
}

impl Host {
    pub fn open(node: &mut Node) -> Result<Self> {
        let device = Device::create()?;
        routes::configure(&device)?;
        node.native_io.protect_windows_host(device.index)?;
        node.require_address_forwarding()?;
        Ok(Self {
            device,
            routes: Routes::default(),
            plan: AddressPlan::default(),
            applied: None,
            next_check: 0,
            dad_deadline: 0,
            ring_full: 0,
            waiting: Vec::new(),
            waiting_bytes: 0,
        })
    }

    pub fn status(&self) -> Value {
        json!({"name":self.device.name,"index":self.device.index,"mtu":MTU,
            "ring_full_drops":self.ring_full,
            "waiting_packets":self.waiting.len(),"waiting_bytes":self.waiting_bytes,
            "applied":self.applied.map(|a| json!({"version":a.version,"generation":a.generation}))})
    }

    pub async fn ready(&self) -> Result<()> {
        if self.applied.is_none() || self.plan.addresses.is_empty() {
            return pending().await;
        }
        Ok(self.device.ready().await?)
    }

    pub fn close(mut self, node: &mut Node) -> Result<()> {
        node.withdraw_address_forwarding();
        Ok(self.routes.fence(&self.device)?)
    }

    fn discard_waiting(&mut self, node: &mut Node) {
        node.record_drop_count(
            Error::Invalid("MANAGEMENT_STALE_ROUTE_VIEW"),
            self.waiting.len() as u64,
        );
        self.waiting.clear();
        self.waiting_bytes = 0;
    }

    fn materialize(
        &mut self,
        node: &mut Node,
        mut plan: AddressPlan,
        view_version: u64,
        now: u64,
    ) -> Result<bool> {
        if self.plan.version == 0 || self.plan != plan {
            self.discard_waiting(node);
            plan.version = self
                .plan
                .version
                .checked_add(1)
                .ok_or(Error::Invalid("WINDOWS_HOST_ROUTE_VERSION"))?;
            node.withdraw_address_forwarding();
            self.applied = None;
            self.routes.apply(&self.device, &plan)?;
            self.plan = plan;
            self.dad_deadline = now.saturating_add(5_000);
            self.next_check = now;
        }
        if now >= self.next_check {
            self.applied = self
                .routes
                .verify(&self.device, &self.plan)
                .inspect_err(|_| node.withdraw_address_forwarding())?;
            self.next_check = now.saturating_add(if self.applied.is_some() { 1_000 } else { 50 });
            if self.applied.is_none() && now >= self.dad_deadline {
                return Err(Error::Invalid("WINDOWS_HOST_DAD_TIMEOUT"));
            }
        }
        let applied = self
            .applied
            .is_some_and(|a| a.matches(self.plan.version, self.device.generation));
        if applied {
            node.confirm_address_forwarding(view_version)?;
        } else {
            node.withdraw_address_forwarding();
        }
        Ok(applied)
    }

    pub fn pump(&mut self, node: &mut Node, now: u64) -> Result<()> {
        let Some(view) = node.address_view() else {
            self.discard_waiting(node);
            node.withdraw_address_forwarding();
            if self.applied.is_some()
                || !self.plan.addresses.is_empty()
                || !self.plan.routes.is_empty()
            {
                self.applied = None;
                self.routes.fence(&self.device)?;
                self.plan.version = self
                    .plan
                    .version
                    .checked_add(1)
                    .ok_or(Error::Invalid("WINDOWS_HOST_ROUTE_VERSION"))?;
                self.plan.addresses.clear();
                self.plan.routes.clear();
                self.next_check = 0;
            }
            node.inbox.clear();
            return Ok(());
        };
        let own = node.id();
        let peers: BTreeMap<IpAddr, NodeId> = view
            .entries
            .into_iter()
            .filter(|entry| entry.kind != ClaimKind::Guest)
            .map(|entry| (entry.address, entry.node))
            .collect();
        if peers.keys().any(|ip| match ip {
            IpAddr::V4(ip) => !ip.is_private(),
            IpAddr::V6(ip) => !ip.is_unique_local(),
        }) {
            node.withdraw_address_forwarding();
            return Err(Error::Invalid("WINDOWS_HOST_NON_PRIVATE_ADDRESS"));
        }
        let mut plan = AddressPlan::new(
            self.plan.version,
            peers
                .iter()
                .filter_map(|(&ip, &peer)| (own == peer).then_some(ip)),
            [],
        );
        let ipv4 = plan.addresses.iter().any(IpAddr::is_ipv4);
        let ipv6 = plan.addresses.iter().any(IpAddr::is_ipv6);
        plan.routes = peers
            .iter()
            .filter(|&(&ip, &peer)| peer != own && if ip.is_ipv4() { ipv4 } else { ipv6 })
            .map(|(&ip, _)| routes::host_prefix(ip))
            .collect();
        if !self.materialize(node, plan, view.version, now)? {
            self.discard_waiting(node);
            node.inbox.clear();
            return Ok(());
        }
        self.flush_waiting(node, &peers, view.version, now);
        self.deliver(node, &peers)?;
        if !self.plan.addresses.is_empty() {
            for _ in 0..BATCH {
                let Some(packet) = self.device.read()? else {
                    break;
                };
                let result = (|| {
                    let flow = ip_flow(&packet)?;
                    let peer = peers
                        .get(&flow.destination)
                        .copied()
                        .filter(|peer| *peer != own)
                        .ok_or(Error::Invalid("WINDOWS_HOST_DESTINATION"))?;
                    if packet.len() > MTU || !self.plan.addresses.contains(&flow.source) {
                        return Err(Error::Invalid("WINDOWS_HOST_SOURCE_OR_MTU"));
                    }
                    node.connect_mesh(peer)?;
                    if !node.is_aggregate_flow(flow) && !node.mesh_path_ready(peer, now) {
                        node.check_management_access(peer, true, Some(now))?;
                        let bytes = self.waiting_bytes + packet.capacity();
                        if self.waiting.len() >= MAX_WAITING_PACKETS || bytes > MAX_WAITING_BYTES {
                            return Err(Error::Invalid("PATH_RESOURCE_LIMITED"));
                        }
                        self.waiting.push(WaitingPacket {
                            deadline: now.saturating_add(PATH_WAIT_MS),
                            view_version: view.version,
                            peer,
                            epoch: node.session_epoch(peer),
                            flow,
                            packet,
                        });
                        self.waiting_bytes = bytes;
                        return Ok(());
                    }
                    node.send_mesh(peer, flow, &packet, 8, now)?;
                    Ok(())
                })();
                if let Err(error) = result {
                    node.record_drop(error);
                }
            }
        }
        Ok(())
    }

    fn flush_waiting(
        &mut self,
        node: &mut Node,
        peers: &BTreeMap<IpAddr, NodeId>,
        view_version: u64,
        now: u64,
    ) {
        self.waiting_bytes = 0;
        self.waiting.retain_mut(|queued| {
            let peer = queued.peer;
            let flow = queued.flow;
            let epoch = node.session_epoch(peer);
            if now >= queued.deadline {
                node.record_drop(Error::Invalid("WINDOWS_HOST_PATH_TIMEOUT"));
                return false;
            }
            if queued.view_version != view_version
                || !self.plan.addresses.contains(&flow.source)
                || peers.get(&flow.destination) != Some(&peer)
                || !node.mesh_target_registered(peer)
                || node.is_aggregate_flow(flow)
                || queued.epoch.is_some() && queued.epoch != epoch
            {
                node.record_drop(Error::Invalid("WINDOWS_HOST_STALE_PACKET"));
                return false;
            }
            if let Err(error) = node.check_management_access(peer, true, Some(now)) {
                node.record_drop(error);
                return false;
            }
            queued.epoch = epoch;
            if epoch.is_none() || !node.mesh_path_ready(peer, now) {
                self.waiting_bytes += queued.packet.capacity();
                return true;
            }
            // 进入发送流程后即使报错也不能重发。
            if let Err(error) = node.send_mesh(peer, flow, &queued.packet, 8, now) {
                node.record_drop(error);
            }
            false
        });
    }

    fn deliver(&mut self, node: &mut Node, peers: &BTreeMap<IpAddr, NodeId>) -> Result<()> {
        for _ in 0..BATCH {
            let Some(received) = node.receive_ip() else {
                break;
            };
            let valid = received.packet.len() <= MTU
                && ip_flow(&received.packet).is_ok_and(|flow| {
                    peers.get(&flow.source) == Some(&received.peer)
                        && self.plan.addresses.contains(&flow.destination)
                });
            if !valid {
                node.record_drop(Error::Invalid("WINDOWS_HOST_DESTINATION_OR_MTU"));
                continue;
            }
            match self.device.write(&received.packet) {
                Ok(()) => {}
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    self.ring_full = self.ring_full.saturating_add(1);
                    node.record_drop(Error::Invalid("WINDOWS_HOST_RING_FULL"));
                }
                Err(error) => return Err(error.into()),
            }
        }
        Ok(())
    }
}
