//! Linux 出口变化与同接口 UDP 监听更新。
use crate::status::{TransportStatusResponse, TransportWaitResponse};
use crate::{Node, bind, bind_plan, native, runtime::Io};
use bee_platform::routes::watch::RouteWatch;
use std::{
    collections::{BTreeMap, BTreeSet},
    io,
    net::{IpAddr, SocketAddr as Endpoint, UdpSocket},
    task::{Context, Poll},
};

pub(super) struct Bindings<'a> {
    pub addresses: &'a mut [Endpoint],
    pub names: &'a [Option<String>],
    pub automatic: bool,
    pub literals: &'a [Endpoint],
}

impl Bindings<'_> {
    pub(super) fn refresh(
        &mut self,
        node: &mut Node,
        interfaces: &bind::Interfaces,
        udp_only: bool,
        wall: u64,
        now: u64,
    ) -> bool {
        let mut stale = false;
        let mut replaced = Vec::new();
        for (index, name) in self.names.iter().enumerate() {
            let Some(name) = name.as_deref() else {
                continue;
            };
            let old = self.addresses[index];
            let Ok(selected) = bind::select(interfaces, Some(name), old.port()) else {
                stale = true;
                continue;
            };
            if selected.iter().any(|(_, addr)| *addr == old) {
                continue;
            }
            let Some(link) = interfaces.iter().find(|link| link.name == name) else {
                stale = true;
                continue;
            };
            // 固定地址、受管监听及网关端口映射不能随接口声明一起迁移。
            if !udp_only
                || node.native_io.native.is_some()
                || node.dataplane.is_some()
                || self.literals.contains(&old)
                || (self.automatic && !bee_interface::is_eligible(link))
            {
                stale = true;
                continue;
            }
            #[cfg(feature = "connectivity-mapping")]
            if node
                .port_mapping
                .as_ref()
                .is_some_and(|map| map.pins_source(index))
            {
                stale = true;
                continue;
            }
            let mut candidates = selected
                .into_iter()
                .map(|(_, addr)| addr)
                .filter(|addr| addr.is_ipv4() == old.is_ipv4() && !self.addresses.contains(addr));
            let (Some(next), None) = (candidates.next(), candidates.next()) else {
                stale = true;
                continue;
            };
            if let Err(error) = replace_socket(node, index, link, next, now) {
                node.record_drop(error);
                stale = true;
                continue;
            }
            self.addresses[index] = next;
            replaced.push(index);
        }
        if self.names.iter().any(Option::is_some) {
            node.set_bind_stale(stale);
        }
        let changed =
            node.transports
                .refresh_udp_links(interfaces, self.addresses, self.names, now);
        #[cfg(feature = "connectivity-dht")]
        if !replaced.is_empty() {
            node.refresh_discovery_source();
        }
        for &index in &replaced {
            node.reauthenticate_local_socket(index, wall, now);
        }
        changed || !replaced.is_empty()
    }
}

fn replace_socket(
    node: &mut Node,
    index: usize,
    link: &bee_interface::InterfaceInfo,
    address: Endpoint,
    now: u64,
) -> bee_core::Result<()> {
    if node.transports.tuple_owner(address).is_some() || node.peering.occupies(address) {
        return Err(bee_core::Error::Rpc(bee_core::RpcFailure::SelfEndpointHint));
    }
    node.native_io.check_alive()?;
    node.transport_policy()
        .check_bind(bee_core::native::Protocol::Udp, address)?;
    let socket = UdpSocket::bind(address)?;
    native::bind_mesh_device(&socket, &link.name, link.index)?;
    native::configure_mesh_buffers(&socket);
    let socket = Io::new(socket);
    let ready = bee_platform::udp::configure_pmtu(&socket)
        .is_ok()
        .then_some(socket.generation());
    node.replace_direct_socket(index, socket)?;
    node.transports.pmtu_socket_ready[index] = ready;
    node.transports
        .forget_udp_pmtu(|key| key.endpoint.socket == index);
    node.transports
        .peering_mtu
        .retain(|key, _| key.endpoint.socket != index);
    node.peering.local_address_changed(index, now);
    Ok(())
}

/// A live listener together with the declaration and physical device that own it.
#[derive(Clone)]
struct BindingRecord {
    address: Endpoint,
    interface: Option<String>,
    declaration: Option<usize>,
    link_index: Option<u32>,
}

#[derive(Clone)]
struct BindingFailure {
    attempts: u8,
    next_at: u64,
    reason: String,
}

/// Long-lived listener declarations reconciled with the current interface snapshot.
/// This is the only owner of slot-to-declaration mapping in the member runtime.
pub(super) struct DynamicBindings {
    plan: bind_plan::BindPlan,
    records: Vec<Option<BindingRecord>>,
    waits: Vec<(Option<usize>, bind_plan::BindWait)>,
    failures: BTreeMap<(Option<usize>, Endpoint), BindingFailure>,
}

impl DynamicBindings {
    pub(super) fn new(
        plan: bind_plan::BindPlan,
        initial: &[bind_plan::BindCandidate],
        waits: Vec<(Option<usize>, bind_plan::BindWait)>,
    ) -> Self {
        let records = initial
            .iter()
            .map(|candidate| {
                Some(BindingRecord {
                    address: candidate.address,
                    interface: candidate.interface.clone(),
                    declaration: candidate.declaration,
                    link_index: None,
                })
            })
            .collect();
        Self {
            plan,
            records,
            waits,
            failures: BTreeMap::new(),
        }
    }

    /// Visible listener addresses in stable slot order.
    pub(super) fn addresses(&self) -> Vec<Endpoint> {
        self.records
            .iter()
            .flatten()
            .map(|record| record.address)
            .collect()
    }

    pub(super) fn names(&self) -> Vec<Option<String>> {
        self.records
            .iter()
            .flatten()
            .map(|record| record.interface.clone())
            .collect()
    }

    pub(super) fn declares_interface(&self, name: &str) -> bool {
        self.plan.declarations.iter().any(|declaration| {
            matches!(
                declaration,
                bind_plan::BindDeclaration::Interface { name: candidate, .. } if candidate == name
            )
        })
    }

    pub(super) fn has_interface_declaration(&self) -> bool {
        self.plan
            .declarations
            .iter()
            .any(|declaration| matches!(declaration, bind_plan::BindDeclaration::Interface { .. }))
    }

    pub(super) fn publish_status(&self, node: &mut Node) {
        let active = self.records.iter().flatten().count();
        let mut waiting: Vec<(Option<usize>, String)> = self
            .waits
            .iter()
            .map(|(declaration, wait)| (*declaration, wait.code().to_owned()))
            .collect();
        for ((declaration, address), failure) in &self.failures {
            if !self
                .records
                .iter()
                .flatten()
                .any(|record| record.address == *address)
                && !waiting.iter().any(|(existing, _)| existing == declaration)
            {
                waiting.push((*declaration, failure.reason.clone()));
            }
        }
        let state = if active == 0 {
            "offline"
        } else if waiting.is_empty() {
            "available"
        } else {
            "partial"
        };
        node.transport_status = Some(TransportStatusResponse {
            state: state.to_owned(),
            waiting: waiting
                .into_iter()
                .map(|(declaration, reason)| TransportWaitResponse {
                    declaration,
                    reason,
                })
                .collect(),
        });
    }

    fn backoff(now: u64, attempts: u8) -> u64 {
        const DELAYS: [u64; 6] = [1, 2, 4, 8, 16, 30];
        let delay = DELAYS[usize::from(attempts.saturating_sub(1)).min(DELAYS.len() - 1)];
        now.saturating_add(delay.saturating_mul(1000))
    }

    /// Reconcile current slots with one interface snapshot. Existing healthy slots keep their
    /// generation; removed slots are retired without moving any other slot.
    pub(super) fn refresh(
        &mut self,
        node: &mut Node,
        interfaces: &bind::Interfaces,
        udp_only: bool,
        _wall: u64,
        now: u64,
    ) -> bool {
        if !udp_only || node.native_io.native.is_some() || node.dataplane.is_some() {
            node.set_bind_stale(true);
            self.publish_status(node);
            return false;
        }
        let resolved = match bind_plan::resolve(&self.plan, interfaces) {
            Ok(resolved) => resolved,
            Err(error) => {
                node.record_drop(error);
                if self.has_interface_declaration() {
                    node.set_bind_stale(true);
                }
                self.publish_status(node);
                return false;
            }
        };
        let mut waits = resolved.waits;
        let mut desired = Vec::new();
        for candidate in resolved.candidates {
            let literal = candidate.interface.is_none()
                && matches!(
                    candidate
                        .declaration
                        .and_then(|index| self.plan.declarations.get(index)),
                    Some(bind_plan::BindDeclaration::Address(_))
                );
            if literal
                && !candidate.address.ip().is_loopback()
                && !interfaces.iter().any(|interface| {
                    interface.up
                        && !interface.loopback
                        && interface
                            .addresses
                            .iter()
                            .any(|address| address.ip == candidate.address.ip())
                })
            {
                waits.push((
                    candidate.declaration,
                    bind_plan::BindWait::AddressUnavailable,
                ));
                continue;
            }
            desired.push(candidate);
        }

        let mut records = self.records.clone();
        let mut desired_slot: Vec<Option<usize>> = vec![None; desired.len()];
        let mut kept: Vec<bool> = vec![false; records.len()];
        let mut old_used = vec![false; records.len()];

        // Exact declaration/address/device matches keep their socket generation.
        for slot in 0..records.len() {
            let Some(record) = records[slot].clone() else {
                continue;
            };
            let Some(index) = desired.iter().enumerate().position(|(index, candidate)| {
                desired_slot[index].is_none()
                    && candidate.address == record.address
                    && candidate.interface == record.interface
                    && candidate.declaration == record.declaration
            }) else {
                continue;
            };
            let candidate = &desired[index];
            let expected = candidate
                .interface
                .as_ref()
                .and_then(|name| interfaces.iter().find(|interface| &interface.name == name))
                .map(|interface| interface.index);
            desired_slot[index] = Some(slot);
            old_used[slot] = true;
            match (record.interface.as_ref(), record.link_index, expected) {
                (Some(_), Some(old), Some(current)) if old != current => {}
                (Some(_), None, Some(_)) => {
                    if let Some(stored) = records[slot].as_mut() {
                        stored.link_index = expected;
                    }
                    kept[slot] = true;
                }
                (Some(_), _, Some(_)) => kept[slot] = true,
                (None, _, _) => kept[slot] = true,
                (Some(_), _, None) => {}
            }
        }

        // A changed address on the same declaration reuses its slot when the match is unique.
        for index in 0..desired.len() {
            if desired_slot[index].is_some() {
                continue;
            }
            let candidate = &desired[index];
            if let Some(declaration) = candidate.declaration {
                let mut matches = records.iter().enumerate().filter_map(|(slot, record)| {
                    let record = record.as_ref()?;
                    (!old_used[slot]
                        && record.declaration == Some(declaration)
                        && record.interface == candidate.interface
                        && record.address.is_ipv4() == candidate.address.is_ipv4())
                    .then_some(slot)
                });
                if let (Some(slot), None) = (matches.next(), matches.next()) {
                    desired_slot[index] = Some(slot);
                    old_used[slot] = true;
                }
            }
        }

        // Retire every old listener that is no longer represented, plus replacements.
        let retained: BTreeSet<usize> = desired_slot.iter().flatten().copied().collect();
        let mut retire = BTreeSet::new();
        for (slot, record) in records.iter().enumerate() {
            if record.is_some()
                && (!retained.contains(&slot) || !kept.get(slot).copied().unwrap_or(false))
            {
                retire.insert(slot);
            }
        }
        // Kept replacements are included above; remaining desired entries need a slot.
        let mut changed = !retire.is_empty();
        for slot in retire {
            if records.get(slot).and_then(Option::as_ref).is_some() {
                let _ = node.retire_direct_socket(slot, now);
                records[slot] = None;
            }
        }

        for index in 0..desired.len() {
            if desired_slot[index].is_some() {
                continue;
            }
            let reserved: BTreeSet<usize> = desired_slot.iter().flatten().copied().collect();
            let slot = (0..records.len())
                .find(|slot| records[*slot].is_none() && !reserved.contains(slot))
                .unwrap_or(records.len());
            if slot == records.len() {
                if slot >= crate::MAX_BIND_ADDRESSES {
                    continue;
                }
                records.push(None);
            }
            desired_slot[index] = Some(slot);
        }

        for (index, candidate) in desired.iter().enumerate() {
            let Some(slot) = desired_slot[index] else {
                continue;
            };
            if kept.get(slot).copied().unwrap_or(false) {
                continue;
            }
            let key = (candidate.declaration, candidate.address);
            if self
                .failures
                .get(&key)
                .is_some_and(|failure| now < failure.next_at)
            {
                continue;
            }
            let link = candidate
                .interface
                .as_ref()
                .and_then(|name| interfaces.iter().find(|interface| &interface.name == name))
                .map(|interface| (interface.index, interface.name.clone()));
            if candidate.interface.is_some() && link.is_none() {
                continue;
            }
            match install_binding(node, slot, candidate, link.as_ref(), now) {
                Ok(()) => {
                    self.failures.remove(&key);
                    records[slot] = Some(BindingRecord {
                        address: candidate.address,
                        interface: candidate.interface.clone(),
                        declaration: candidate.declaration,
                        link_index: link.as_ref().map(|(index, _)| *index),
                    });
                    changed = true;
                }
                Err(error) => {
                    let reason = error.code().to_owned();
                    node.record_drop(error);
                    let failure = self.failures.entry(key).or_insert(BindingFailure {
                        attempts: 0,
                        next_at: 0,
                        reason: String::new(),
                    });
                    failure.attempts = failure.attempts.saturating_add(1);
                    failure.next_at = Self::backoff(now, failure.attempts);
                    failure.reason = reason;
                    if self.has_interface_declaration() {
                        node.set_bind_stale(true);
                    }
                }
            }
        }

        self.records = records;
        self.waits = waits;
        let addresses: Vec<_> = self
            .records
            .iter()
            .flatten()
            .map(|record| record.address)
            .collect();
        let names: Vec<_> = self
            .records
            .iter()
            .flatten()
            .map(|record| record.interface.clone())
            .collect();
        let links_changed = node
            .transports
            .refresh_udp_links(interfaces, &addresses, &names, now);
        if self.has_interface_declaration() {
            node.set_bind_stale(!self.waits.is_empty() || !self.failures.is_empty());
        }
        self.publish_status(node);
        changed || links_changed
    }
}

fn install_binding(
    node: &mut Node,
    slot: usize,
    candidate: &bind_plan::BindCandidate,
    link: Option<&(u32, String)>,
    now: u64,
) -> bee_core::Result<()> {
    if node.transports.tuple_owner(candidate.address).is_some()
        || node.peering.occupies(candidate.address)
    {
        return Err(bee_core::Error::Rpc(bee_core::RpcFailure::SelfEndpointHint));
    }
    node.transport_policy()
        .check_bind(bee_core::native::Protocol::Udp, candidate.address)?;
    let socket = UdpSocket::bind(candidate.address)?;
    if let Some((index, name)) = link {
        native::bind_mesh_device(&socket, name, *index)?;
    }
    native::configure_mesh_buffers(&socket);
    let socket = Io::new(socket);
    let ready = bee_platform::udp::configure_pmtu(&socket)
        .is_ok()
        .then_some(socket.generation());
    let old = node.install_direct_socket(slot, socket)?;
    drop(old);
    if node.transports.pmtu_socket_ready.len() <= slot {
        node.transports.pmtu_socket_ready.resize(slot + 1, None);
    }
    node.transports.pmtu_socket_ready[slot] = ready;
    node.peering.local_address_changed(slot, now);
    Ok(())
}

/// Classify a socket I/O failure for the dynamic Direct UDP member. Returns whether the
/// failure requires a fresh interface snapshot. Unknown or policy failures stay fatal.
pub(super) fn socket_error_refresh(error: &bee_core::Error) -> Option<bool> {
    let bee_core::Error::Io(error) = error else {
        return None;
    };
    match error.raw_os_error()? {
        libc::ENETDOWN | libc::ENODEV | libc::EADDRNOTAVAIL => Some(true),
        libc::ENETUNREACH | libc::EHOSTUNREACH | libc::ENOBUFS | libc::ENOMEM => Some(false),
        _ => None,
    }
}

#[derive(Default)]
pub(super) struct Changes {
    routes: Option<RouteWatch>,
    next_event: u64,
    clock_offset: Option<u64>,
    refresh_after: u64,
    pending: bool,
}

impl Changes {
    pub(super) fn listen() -> Self {
        let routes = RouteWatch::listen().map_err(watch_error).ok();
        Self {
            routes,
            ..Self::default()
        }
    }

    // 合并突发通知。运行时每轮最多休眠 20 ms，限频期间仍有定时维护。
    pub(super) fn notified(&mut self, cx: &mut Context<'_>, now: u64, node: &mut Node) -> bool {
        if now < self.next_event {
            return false;
        }
        let Some(socket) = &mut self.routes else {
            return false;
        };
        let result = match socket.poll(cx) {
            Poll::Pending => return false,
            Poll::Ready(Err(error)) => Err(error),
            Poll::Ready(Ok(events)) => {
                self.pending |= events.pending;
                if !events.reachable.is_empty() {
                    advance_neighbor_retries(node, &events.reachable, now);
                }
                Ok(events.refresh)
            }
        };
        self.next_event = now.saturating_add(50);
        result.unwrap_or_else(|error| {
            watch_error(error);
            self.routes = None;
            self.pending = true;
            true
        })
    }

    pub(super) fn poll(&mut self, links_changed: bool, wall: u64, now: u64) -> bool {
        // Linux 的单调时钟不计休眠。墙钟前跳也只会触发重新确认，不参与授权计时。
        let offset = wall.saturating_sub(now / 1000);
        let previous = self.clock_offset.replace(offset);
        let resumed = previous.is_some_and(|last| offset > last.saturating_add(1));
        self.pending |= (links_changed && previous.is_some()) || resumed;
        if !self.pending || now < self.refresh_after {
            return false;
        }
        self.pending = false;
        self.refresh_after = now.saturating_add(5000);
        true
    }
}

fn watch_error(error: io::Error) {
    crate::service::output::emit_level(
        "warn",
        || serde_json::json!({"event": "route_watch_unavailable", "error": error.to_string()}),
    );
}

// 仅提前已经进入最后一次退避的握手。内核邻居状态不提供身份或路径证明。
fn advance_neighbor_retries(node: &mut Node, reachable: &BTreeSet<(u32, IpAddr)>, now: u64) {
    for retry in node.pending.values_mut() {
        let Some(generation) = retry.udp_generation else {
            continue;
        };
        if retry.attempt != crate::RETRIES.len() - 1 || retry.next_at <= now {
            continue;
        }
        let Some(socket) = node.transports.sockets.get(retry.packet.socket) else {
            continue;
        };
        if socket.generation() == generation
            && let Some(index) = bee_platform::udp::bound_interface(socket)
            && reachable.contains(&(index, retry.packet.address.ip()))
        {
            // 给刚完成地址解析、由内核排队送出的上一包留出首轮应答时间。
            retry.next_at = retry.next_at.min(now.saturating_add(crate::RETRIES[0]));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Identity, Limits, Trust};
    use bee_core::policy::DirectPolicy;
    use std::sync::Arc;

    fn empty_node() -> Node {
        let identity = Identity::generate().unwrap();
        let mut trust = Trust::new([1; 6]);
        trust.add(identity.public(), true, true);
        Node::bind_policy_dynamic(
            identity,
            trust,
            &[],
            true,
            Limits::default(),
            Arc::new(DirectPolicy::default()),
            None,
        )
        .unwrap()
    }

    #[test]
    fn empty_member_installs_first_listener_without_renumbering() {
        let mut node = empty_node();
        let plan = bind_plan::BindPlan::automatic(
            false,
            vec![bind_plan::BindDeclaration::Address(
                "127.0.0.1:0".parse().unwrap(),
            )],
        );
        let mut bindings = DynamicBindings::new(plan, &[], Vec::new());
        assert!(bindings.refresh(&mut node, &bind::Interfaces::new(), true, 0, 0));
        assert_eq!(node.addresses().unwrap().len(), 1);
        assert_eq!(node.transport_status.as_ref().unwrap().state, "available");
        let generation = node.transports.sockets.get(0).unwrap().generation();
        assert!(!bindings.refresh(&mut node, &bind::Interfaces::new(), true, 0, 1000));
        assert_eq!(
            node.transports.sockets.get(0).unwrap().generation(),
            generation
        );
    }

    #[test]
    fn missing_fixed_address_keeps_member_offline_without_placeholder_socket() {
        let mut node = empty_node();
        let plan = bind_plan::BindPlan::automatic(
            false,
            vec![bind_plan::BindDeclaration::Address(
                "192.0.2.1:9".parse().unwrap(),
            )],
        );
        let mut bindings = DynamicBindings::new(plan, &[], Vec::new());
        assert!(!bindings.refresh(&mut node, &bind::Interfaces::new(), true, 0, 0));
        assert!(node.addresses().unwrap().is_empty());
        let status = node.transport_status.as_ref().unwrap();
        assert_eq!(status.state, "offline");
        assert_eq!(status.waiting[0].reason, "BIND_ADDRESS_UNAVAILABLE");
    }
}
