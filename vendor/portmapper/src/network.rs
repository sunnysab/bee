//! Linux kernel events for one immutable mapping binding.
use std::{
    future::Future,
    net::IpAddr,
    sync::{Arc, atomic::AtomicU8},
};

use netwatch::interfaces::State;
use tokio::sync::watch;
use tokio_util::task::{AbortOnDropHandle, TaskTracker};

#[cfg(any(target_os = "linux", windows, test))]
use crate::ACTIVE;
use crate::{GatewayBinding, GatewayRoute};

/// Cumulative invalidation fence. `u64::MAX` is terminal and never valid.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BindingState {
    /// Advances before checking a changed kernel configuration, even if it recovers immediately.
    pub revision: u64,
    /// Whether the exact trusted binding was confirmed against fresh kernel state.
    pub valid: bool,
}

impl BindingState {
    pub(crate) fn invalidate(&mut self) {
        self.revision = self.revision.saturating_add(1);
        self.valid = false;
    }
}

/// One listener owned by the service; dropping it closes the subscription and cancels validation.
#[derive(Debug)]
pub(crate) struct Listener {
    _task: AbortOnDropHandle<()>,
}

impl Listener {
    pub(crate) fn spawn(future: impl Future<Output = ()> + Send + 'static, tasks: Option<&TaskTracker>) -> Self {
        let task = match tasks {
            Some(tasks) => tokio::spawn(tasks.track_future(future)),
            None => tokio::spawn(future),
        };
        Self {
            _task: AbortOnDropHandle::new(task),
        }
    }

    #[cfg(test)]
    pub(crate) fn from_test_task(task: tokio::task::JoinHandle<()>) -> Self {
        Self {
            _task: AbortOnDropHandle::new(task),
        }
    }

    pub(crate) async fn stop(self) {
        self._task.abort_handle().abort();
        let _ = self._task.await;
    }
}

fn record_event(state: &watch::Sender<BindingState>, event: std::io::Result<u64>) -> bool {
    match event {
        Ok(0) => {}
        Ok(count) => state.send_modify(|state| {
            state.revision = state.revision.saturating_add(count);
            state.valid = false;
        }),
        Err(error) => {
            tracing::debug!(%error, "kernel network event stream failed closed");
            state.send_replace(BindingState {
                revision: u64::MAX,
                valid: false,
            });
        }
    }
    state.borrow().revision != u64::MAX
}

// Unexpected task exit must revoke readers even if the service is busy releasing a lease.
struct RevokeOnDrop(watch::Sender<BindingState>);
impl Drop for RevokeOnDrop {
    fn drop(&mut self) {
        self.0.send_modify(BindingState::invalidate);
    }
}

/// Checks the exact interface/address and gateway route, never choosing another WAN.
fn matches(binding: &GatewayBinding, state: &State, routes: &str, route: GatewayRoute) -> bool {
    let Some(interface) = state.interfaces.get(&binding.interface) else {
        return false;
    };
    if !interface.is_up() {
        return false;
    }
    if binding.interface == "lo" {
        return loopback_addresses(binding, interface.addrs());
    }
    if !interface
        .addrs()
        .any(|address| address.addr() == IpAddr::V4(binding.local_addr))
    {
        return false;
    }
    if let GatewayRoute::Pinned = route {
        return route_is_on_link(binding, routes);
    }
    let mut defaults = 0;
    let mut matching = false;
    for line in routes.lines().skip(1) {
        let fields: Vec<_> = line.split_ascii_whitespace().collect();
        if fields.len() < 11 {
            return false;
        }
        if fields[1] != "00000000" || fields[7] != "00000000" {
            continue;
        }
        let (Ok(gateway), Ok(flags)) = (u32::from_str_radix(fields[2], 16), u32::from_str_radix(fields[3], 16)) else {
            return false;
        };
        if flags & 1 == 0 {
            continue;
        }
        if flags & 0x200 != 0 {
            return false;
        } // RTF_REJECT is not a usable default route.
        defaults += 1;
        matching = fields[0] == binding.interface
            && flags & 2 != 0
            && std::net::Ipv4Addr::from(gateway.to_ne_bytes()) == binding.gateway_addr;
    }
    defaults == 1 && matching
}

/// Check whether the thread's route table reaches the declared gateway directly on its device.
/// This performs no network I/O and does not grant authority to use that device or gateway.
#[cfg(not(windows))]
pub fn gateway_on_link(binding: &GatewayBinding) -> bool {
    use std::io::Read;

    let Ok(file) = std::fs::File::open("/proc/thread-self/net/route") else {
        return false;
    };
    let mut routes = String::new();
    if file.take(65_537).read_to_string(&mut routes).is_err() || routes.len() > 65_536 {
        return false;
    }
    route_is_on_link(binding, &routes)
}

// With the socket pinned to a device, consider only that device's routes to the gateway.
// A more specific reject or indirect route must not be masked by a broad connected subnet.
fn route_is_on_link(binding: &GatewayBinding, routes: &str) -> bool {
    let target = u32::from(binding.gateway_addr);
    let mut best = None;
    let mut on_link = false;
    for line in routes.lines().skip(1) {
        let fields: Vec<_> = line.split_ascii_whitespace().collect();
        if fields.len() < 11 {
            return false;
        }
        if fields[0] != binding.interface {
            continue;
        }
        let hex = |index: usize| u32::from_str_radix(fields[index], 16);
        let (Ok(destination), Ok(gateway), Ok(flags), Ok(metric), Ok(mask)) =
            (hex(1), hex(2), hex(3), fields[6].parse::<u32>(), hex(7))
        else {
            return false;
        };
        let mask = mask.swap_bytes();
        if flags & 1 == 0 || target & mask != destination.swap_bytes() & mask {
            continue;
        }
        let rank = (mask.count_ones(), std::cmp::Reverse(metric));
        let direct = mask != 0 && gateway == 0 && flags & (0x200 | 2) == 0;
        match best {
            Some(old) if rank < old => {}
            Some(old) if rank == old => on_link &= direct,
            _ => {
                best = Some(rank);
                on_link = direct;
            }
        }
    }
    on_link
}

fn loopback_addresses(binding: &GatewayBinding, addresses: impl Iterator<Item = netwatch::interfaces::IpNet>) -> bool {
    let both_loopback = binding.local_addr.is_loopback() && binding.gateway_addr.is_loopback();
    if binding.local_addr.is_loopback() != binding.gateway_addr.is_loopback() {
        return false;
    }
    let mut local = false;
    let mut gateway = false;
    for address in addresses {
        if let netwatch::interfaces::IpNet::V4(net) = address {
            if both_loopback && net.contains(&binding.local_addr) && net.contains(&binding.gateway_addr) {
                return true;
            }
            local |= net.addr() == binding.local_addr;
            gateway |= net.addr() == binding.gateway_addr;
        }
    }
    !both_loopback && local && gateway
}

async fn validate(binding: &GatewayBinding, route: GatewayRoute) -> bool {
    use tokio::io::AsyncReadExt;
    // Bound the kernel text snapshot, including pathological route tables.
    let Ok(file) = tokio::fs::File::open("/proc/net/route").await else {
        return false;
    };
    let mut routes = String::new();
    if file.take(65_537).read_to_string(&mut routes).await.is_err() || routes.len() > 65_536 {
        return false;
    }
    matches(binding, &State::new().await, &routes, route)
}

#[cfg(target_os = "linux")]
mod linux {
    use super::*;
    use netlink_packet_core::{NLM_F_DUMP, NLM_F_DUMP_INTR, NLM_F_REQUEST, NetlinkMessage, NetlinkPayload};
    use netlink_packet_route::{
        AddressFamily, RouteNetlinkMessage,
        link::{LinkAttribute, LinkFlags, LinkLayerType, LinkMessage},
        route::{RouteAddress, RouteAttribute, RouteMessage, RouteType},
        rule::{RuleAction, RuleAttribute, RuleMessage},
    };
    use netlink_sys::{Socket, SocketAddr, protocols::NETLINK_ROUTE};
    use std::{
        io::{self, ErrorKind},
        sync::atomic::Ordering,
    };
    use tokio::{
        io::unix::AsyncFd,
        time::{Duration, Instant},
    };

    const BUFFER_SIZE: usize = 65_536;
    const CHECK_DELAY: Duration = Duration::from_millis(250);
    const DUMP_TIMEOUT: Duration = Duration::from_secs(1);

    fn invalid() -> io::Error {
        io::Error::new(ErrorKind::InvalidData, "unsupported or invalid kernel network state")
    }

    /// 识别三条无条件 IPv4 内核规则，不猜测规则选择条件。
    pub(super) fn default_rule(rule: &RuleMessage) -> io::Result<u8> {
        let header = &rule.header;
        if header.family != AddressFamily::Inet
            || header.dst_len != 0
            || header.src_len != 0
            || header.tos != 0
            || header.action != RuleAction::ToTable
            || !header.flags.is_empty()
        {
            return Err(invalid());
        }
        let mut priority = None;
        let mut table = None;
        for attribute in &rule.attributes {
            match attribute {
                RuleAttribute::Table(value) if table.is_none() => table = Some(*value),
                RuleAttribute::Priority(value) if priority.is_none() => priority = Some(*value),
                RuleAttribute::Protocol(_) => {} // provenance, not a rule selector
                // The kernel serializes disabled prefix suppression as this exact sentinel.
                RuleAttribute::SuppressPrefixLen(u32::MAX) => {}
                _ => return Err(invalid()),
            }
        }
        let table = table.unwrap_or(u32::from(header.table));
        if u32::from(header.table) != table {
            return Err(invalid());
        }
        match (table, priority.unwrap_or(0)) {
            (255, 0) => Ok(1),
            (254, 32_766) => Ok(2),
            (253, 32_767) => Ok(4),
            _ => Err(invalid()),
        }
    }

    struct Dump {
        sequence: u32,
        revision: u64,
        rules: u8,
        bytes: usize,
        messages: usize,
        done: bool,
        deadline: Instant,
        link: Option<u32>,
        local: Option<(std::net::Ipv4Addr, u32, bool)>,
        local_ok: bool,
    }

    fn decode(bytes: &[u8], sender: u32, multicast: bool, mut dump: Option<&mut Dump>) -> io::Result<u64> {
        if sender != 0 || bytes.is_empty() {
            return Err(invalid());
        }
        let mut offset = 0;
        let mut count = 0;
        while offset < bytes.len() {
            let remaining = &bytes[offset..];
            if remaining.len() < 16 {
                return Err(invalid());
            }
            let length = u32::from_ne_bytes(remaining[..4].try_into().expect("four bytes")) as usize;
            if length < 16 || length > remaining.len() {
                return Err(invalid());
            }
            let message =
                NetlinkMessage::<RouteNetlinkMessage>::deserialize(&remaining[..length]).map_err(|_| invalid())?;
            if multicast {
                match message.payload {
                    NetlinkPayload::InnerMessage(_) => count += 1,
                    NetlinkPayload::Noop => {}
                    _ => return Err(invalid()),
                }
            } else {
                let dump = dump.as_deref_mut().ok_or_else(invalid)?;
                if message.header.sequence_number != dump.sequence
                    || dump.done
                    || message.header.flags & NLM_F_DUMP_INTR != 0
                {
                    return Err(invalid());
                }
                dump.bytes += length;
                dump.messages += 1;
                if dump.bytes > BUFFER_SIZE || dump.messages > 128 {
                    return Err(invalid());
                }
                match message.payload {
                    NetlinkPayload::InnerMessage(RouteNetlinkMessage::NewLink(link)) if dump.link.is_some() => {
                        dump.local_ok = loopback_link(&link, dump.link.expect("link query"));
                        dump.done = true;
                    }
                    NetlinkPayload::Error(_) if dump.link.is_some() => {
                        dump.local_ok = false;
                        dump.done = true;
                    }
                    NetlinkPayload::InnerMessage(RouteNetlinkMessage::NewRoute(route)) if dump.local.is_some() => {
                        let (target, index, _) = dump.local.expect("local query");
                        dump.local_ok = local_route(&route, target, index);
                        dump.done = true;
                    }
                    NetlinkPayload::Error(_) if dump.local.is_some() => {
                        dump.local_ok = false;
                        dump.done = true;
                    }
                    NetlinkPayload::InnerMessage(RouteNetlinkMessage::NewRule(rule))
                        if dump.local.is_none() && dump.link.is_none() =>
                    {
                        match default_rule(&rule) {
                            Ok(bit) if dump.rules == bit - 1 => dump.rules |= bit,
                            Ok(_) => return Err(invalid()),
                            Err(_) => {
                                // 无条件 local 查询必须先于所有策略规则。
                                // 未知规则也必须具有明确的正优先级。
                                let mut priorities = rule.attributes.iter().filter_map(|attr| {
                                    if let RuleAttribute::Priority(value) = attr {
                                        Some(*value)
                                    } else {
                                        None
                                    }
                                });
                                if dump.rules & 1 == 0
                                    || rule.header.family != AddressFamily::Inet
                                    || !matches!(priorities.next(), Some(value) if value > 0)
                                    || priorities.next().is_some()
                                {
                                    return Err(invalid());
                                }
                            }
                        }
                    }
                    NetlinkPayload::Done(done) if done.code == 0 && dump.rules == 7 => dump.done = true,
                    _ => return Err(invalid()),
                }
            }
            let aligned = (length + 3) & !3;
            if aligned > remaining.len() && length != remaining.len() {
                return Err(invalid());
            }
            offset += aligned.min(remaining.len());
        }
        Ok(count)
    }

    #[cfg(test)]
    pub(super) fn event_count(bytes: &[u8], sender: u32) -> io::Result<u64> {
        decode(bytes, sender, true, None)
    }

    async fn receive(fd: &AsyncFd<Socket>, buffer: &mut [u8]) -> io::Result<(usize, u32, bool)> {
        loop {
            let mut ready = fd.readable().await?;
            match ready.try_io(|fd| fd.get_ref().recv_from(&mut &mut buffer[..], libc::MSG_TRUNC)) {
                Ok(Ok((length, sender))) if length <= buffer.len() => {
                    return Ok((length, sender.port_number(), sender.multicast_groups() != 0));
                }
                Ok(Ok(_)) => return Err(invalid()),
                Ok(Err(error)) => return Err(error),
                Err(_) => {}
            }
        }
    }

    fn request_rules(fd: &AsyncFd<Socket>, sequence: u32, revision: u64) -> io::Result<Dump> {
        let mut rule = RuleMessage::default();
        rule.header.family = AddressFamily::Inet;
        let mut message = NetlinkMessage::from(RouteNetlinkMessage::GetRule(rule));
        message.header.sequence_number = sequence;
        message.header.flags = NLM_F_REQUEST | NLM_F_DUMP;
        message.finalize();
        let mut bytes = vec![0; message.header.length as usize];
        message.serialize(&mut bytes);
        if fd.get_ref().send_to(&bytes, &SocketAddr::new(0, 0), 0)? != bytes.len() {
            return Err(invalid());
        }
        Ok(Dump {
            sequence,
            revision,
            rules: 0,
            bytes: 0,
            messages: 0,
            done: false,
            deadline: Instant::now() + DUMP_TIMEOUT,
            link: None,
            local: None,
            local_ok: true,
        })
    }

    fn loopback_link(link: &LinkMessage, index: u32) -> bool {
        let mut names = link.attributes.iter().filter_map(|attribute| match attribute {
            LinkAttribute::IfName(name) => Some(name.as_str()),
            _ => None,
        });
        index != 0
            && link.header.index == index
            && link.header.link_layer_type == LinkLayerType::Loopback
            && link.header.flags.contains(LinkFlags::Up | LinkFlags::Loopback)
            && names.next() == Some("lo")
            && names.next().is_none()
    }

    fn request_link(fd: &AsyncFd<Socket>, sequence: u32, previous: Dump) -> io::Result<Dump> {
        if Instant::now() >= previous.deadline {
            return Err(io::Error::new(ErrorKind::TimedOut, "kernel link query timed out"));
        }
        let name = c"lo";
        // SAFETY: the C string is NUL-terminated and lives through the read-only call.
        let index = unsafe { libc::if_nametoindex(name.as_ptr()) };
        if index == 0 {
            return Err(invalid());
        }
        let mut link = LinkMessage::default();
        link.header.index = index;
        let mut message = NetlinkMessage::from(RouteNetlinkMessage::GetLink(link));
        message.header.sequence_number = sequence;
        message.header.flags = NLM_F_REQUEST;
        message.finalize();
        let mut bytes = vec![0; message.header.length as usize];
        message.serialize(&mut bytes);
        if fd.get_ref().send_to(&bytes, &SocketAddr::new(0, 0), 0)? != bytes.len() {
            return Err(invalid());
        }
        Ok(Dump {
            sequence,
            revision: previous.revision,
            rules: 7,
            bytes: previous.bytes,
            messages: previous.messages,
            done: false,
            deadline: previous.deadline,
            link: Some(index),
            local: None,
            local_ok: false,
        })
    }

    fn local_route(route: &RouteMessage, target: std::net::Ipv4Addr, index: u32) -> bool {
        route.header.address_family == AddressFamily::Inet
            && route.header.kind == RouteType::Local
            && route.header.destination_prefix_length == 32
            && route
                .attributes
                .contains(&RouteAttribute::Destination(RouteAddress::Inet(target)))
            && route.attributes.contains(&RouteAttribute::Oif(index))
            && !route.attributes.iter().any(|attr| {
                matches!(
                    attr,
                    RouteAttribute::Gateway(_) | RouteAttribute::MultiPath(_) | RouteAttribute::Via(_)
                )
            })
    }

    fn request_local(
        fd: &AsyncFd<Socket>,
        sequence: u32,
        previous: Dump,
        binding: &GatewayBinding,
        second: bool,
    ) -> io::Result<Dump> {
        if Instant::now() >= previous.deadline {
            return Err(io::Error::new(
                ErrorKind::TimedOut,
                "kernel local route query timed out",
            ));
        }
        let index = previous
            .link
            .or_else(|| previous.local.map(|(_, index, _)| index))
            .ok_or_else(invalid)?;
        let target = if second {
            binding.gateway_addr
        } else {
            binding.local_addr
        };
        let mut route = RouteMessage::default();
        route.header.address_family = AddressFamily::Inet;
        route.header.destination_prefix_length = 32;
        route
            .attributes
            .push(RouteAttribute::Destination(RouteAddress::Inet(target)));
        let mut message = NetlinkMessage::from(RouteNetlinkMessage::GetRoute(route));
        message.header.sequence_number = sequence;
        message.header.flags = NLM_F_REQUEST;
        message.finalize();
        let mut bytes = vec![0; message.header.length as usize];
        message.serialize(&mut bytes);
        if fd.get_ref().send_to(&bytes, &SocketAddr::new(0, 0), 0)? != bytes.len() {
            return Err(invalid());
        }
        Ok(Dump {
            sequence,
            revision: previous.revision,
            rules: 7,
            bytes: previous.bytes,
            messages: previous.messages,
            done: false,
            deadline: previous.deadline,
            link: None,
            local: Some((target, index, second)),
            local_ok: false,
        })
    }

    fn direct_gateway_route(route: &RouteMessage, target: std::net::Ipv4Addr, index: u32) -> bool {
        route.header.address_family == AddressFamily::Inet
            && route.header.kind == RouteType::Unicast
            && route.header.destination_prefix_length == 32
            && route
                .attributes
                .contains(&RouteAttribute::Destination(RouteAddress::Inet(target)))
            && route.attributes.contains(&RouteAttribute::Oif(index))
            && !route.attributes.iter().any(|attr| {
                matches!(
                    attr,
                    RouteAttribute::Gateway(_)
                        | RouteAttribute::MultiPath(_)
                        | RouteAttribute::Via(_)
                        | RouteAttribute::Encap(_)
                )
            })
    }

    #[test]
    fn direct_gateway_lookup_rejects_other_devices_and_indirect_routes() {
        let gateway = std::net::Ipv4Addr::new(192, 168, 2, 1);
        let mut route = RouteMessage::default();
        route.header.address_family = AddressFamily::Inet;
        route.header.kind = RouteType::Unicast;
        route.header.destination_prefix_length = 32;
        route.attributes.extend([
            RouteAttribute::Destination(RouteAddress::Inet(gateway)),
            RouteAttribute::Oif(7),
        ]);
        assert!(direct_gateway_route(&route, gateway, 7));
        assert!(!direct_gateway_route(&route, gateway, 8));
        assert!(!direct_gateway_route(&route, std::net::Ipv4Addr::LOCALHOST, 7));
        route.header.kind = RouteType::Unreachable;
        assert!(!direct_gateway_route(&route, gateway, 7));
        route.header.kind = RouteType::Unicast;
        route
            .attributes
            .push(RouteAttribute::Gateway(RouteAddress::Inet(std::net::Ipv4Addr::new(
                192, 168, 2, 254,
            ))));
        assert!(!direct_gateway_route(&route, gateway, 7));
    }

    /// Verify the actual route for ordinary sockets, which bind this address and device.
    /// Unrelated policy rules (for example, a VPN's rules) need not invalidate the binding.
    async fn lookup_gateway(binding: &GatewayBinding) -> io::Result<bool> {
        let name = std::ffi::CString::new(binding.interface.as_str()).map_err(|_| invalid())?;
        // SAFETY: the name is NUL-terminated and remains live for the read-only lookup.
        let index = unsafe { libc::if_nametoindex(name.as_ptr()) };
        if index == 0 {
            return Ok(false);
        }
        let mut socket = Socket::new(NETLINK_ROUTE)?;
        socket.set_non_blocking(true)?;
        socket.bind_auto()?;
        // SAFETY: this lookup owns the descriptor exclusively and drops its registration first.
        let fd = unsafe { AsyncFd::register(socket) }.map_err(io::Error::from)?;
        let mut route = RouteMessage::default();
        route.header.address_family = AddressFamily::Inet;
        route.header.destination_prefix_length = 32;
        route.header.source_prefix_length = 32;
        route.attributes.extend([
            RouteAttribute::Destination(RouteAddress::Inet(binding.gateway_addr)),
            RouteAttribute::Source(RouteAddress::Inet(binding.local_addr)),
            RouteAttribute::Oif(index),
            RouteAttribute::IpProto(libc::IPPROTO_UDP as u8),
            RouteAttribute::Dport(5351), // PCP and NAT-PMP
        ]);
        let mut request = NetlinkMessage::from(RouteNetlinkMessage::GetRoute(route));
        request.header.sequence_number = 1;
        request.header.flags = NLM_F_REQUEST;
        request.finalize();
        let mut bytes = vec![0; request.header.length as usize];
        request.serialize(&mut bytes);
        if fd.get_ref().send_to(&bytes, &SocketAddr::new(0, 0), 0)? != bytes.len() {
            return Ok(false);
        }
        let mut reply = [0; 4096];
        let (size, sender, multicast) = receive(&fd, &mut reply).await?;
        let message = NetlinkMessage::<RouteNetlinkMessage>::deserialize(&reply[..size]).map_err(|_| invalid())?;
        Ok(sender == 0
            && !multicast
            && message.header.sequence_number == 1
            && usize::try_from(message.header.length).ok() == Some(size)
            && matches!(message.payload, NetlinkPayload::InnerMessage(RouteNetlinkMessage::NewRoute(route))
                if direct_gateway_route(&route, binding.gateway_addr, index)))
    }

    async fn validate_binding(
        binding: &GatewayBinding,
        route: GatewayRoute,
        probe: bool,
        local_ok: bool,
        revision: u64,
    ) -> (u64, bool) {
        let valid = local_ok
            && (!probe
                || matches!(
                    tokio::time::timeout(DUMP_TIMEOUT, lookup_gateway(binding)).await,
                    Ok(Ok(true))
                ))
            && validate(binding, route).await;
        (revision, valid)
    }

    fn complete_validation(state: &watch::Sender<BindingState>, active: &AtomicU8, revision: u64, valid: bool) {
        state.send_modify(|state| {
            if state.revision == revision && active.load(Ordering::Acquire) == ACTIVE {
                state.valid = valid && revision != u64::MAX;
            }
        });
    }

    pub(crate) fn start(
        binding: Arc<GatewayBinding>,
        route: GatewayRoute,
        state: watch::Sender<BindingState>,
        active: Arc<AtomicU8>,
        tasks: Option<&TaskTracker>,
        direct_io: bool,
    ) -> io::Result<Listener> {
        if state.borrow().revision == u64::MAX || active.load(Ordering::Acquire) != ACTIVE {
            return Err(invalid());
        }
        let mut socket = Socket::new(NETLINK_ROUTE)?;
        socket.set_non_blocking(true)?;
        socket.set_no_enobufs(false)?;
        socket.set_rx_buf_sz(262_144i32)?;
        let groups = [
            libc::RTNLGRP_LINK,
            libc::RTNLGRP_IPV4_IFADDR,
            libc::RTNLGRP_IPV4_ROUTE,
            libc::RTNLGRP_IPV4_RULE,
        ]
        .into_iter()
        .fold(0, |mask, group| mask | (1u32 << (group - 1)));
        socket.bind(&SocketAddr::new(0, groups))?;
        // SAFETY: this task exclusively owns the Socket, never clones/replaces/closes its fd,
        // and drops AsyncFd before the Socket. All access below is through shared get_ref().
        let fd = unsafe { AsyncFd::register(socket) }.map_err(io::Error::from)?;
        let revoke = RevokeOnDrop(state.clone());
        let future = async move {
            let _revoke = revoke;
            let binding = binding.as_ref();
            let mut buffer = vec![0; BUFFER_SIZE];
            let mut check_at = Some(Instant::now());
            let mut dump: Option<Dump> = None;
            // Keep polling the same validation across unrelated netlink wakeups.
            let mut checking = std::pin::pin!(None);
            let mut sequence = 0u32;
            loop {
                if active.load(Ordering::Acquire) != ACTIVE {
                    break;
                }
                if dump.as_ref().is_some_and(|dump| Instant::now() >= dump.deadline) {
                    record_event(
                        &state,
                        Err(io::Error::new(ErrorKind::TimedOut, "kernel rule dump timed out")),
                    );
                    break;
                }
                let timer = dump.as_ref().map(|dump| dump.deadline).or(check_at);
                tokio::select! {
                    biased;
                    event = receive(&fd, &mut buffer) => {
                        let event = event.and_then(|(length, sender, multicast)| decode(&buffer[..length], sender, multicast, dump.as_mut()));
                        let changed = !matches!(&event, Ok(0));
                        if !record_event(&state, event) { break; }
                        if changed {
                            checking.set(None);
                            check_at = Some(Instant::now() + CHECK_DELAY);
                        }
                        if dump.as_ref().is_some_and(|dump| dump.done) {
                            let finished = dump.take().expect("finished dump");
                            if finished.revision == state.borrow().revision && active.load(Ordering::Acquire) == ACTIVE {
                                let next_link = binding.interface == "lo" && finished.link.is_none() && finished.local.is_none();
                                let next_local = if finished.link.is_some() && finished.local_ok { Some(false) }
                                    else if finished.local.is_some_and(|(_, _, second)| !second) && finished.local_ok { Some(true) }
                                    else { None };
                                if next_link || next_local.is_some() {
                                    let Some(next) = sequence.checked_add(1) else { record_event(&state, Err(invalid())); break; };
                                    sequence = next;
                                    let request = if next_link {
                                        request_link(&fd, sequence, finished)
                                    } else {
                                        request_local(&fd, sequence, finished, binding, next_local.expect("local query"))
                                    };
                                    match request {
                                        Ok(request) => dump = Some(request),
                                        Err(error) => { record_event(&state, Err(error)); break; }
                                    }
                                } else {
                                    let Dump { revision, local_ok, .. } = finished;
                                    checking.set(Some(validate_binding(binding, route, false, local_ok, revision)));
                                }
                                check_at = None;
                            } else {
                                check_at = Some(Instant::now() + CHECK_DELAY);
                            }
                        }
                        // One bounded datagram per turn; event pressure cannot starve stop/control.
                        tokio::task::yield_now().await;
                    }
                    _ = async {
                        match timer { Some(at) => tokio::time::sleep_until(at).await, None => std::future::pending().await }
                    } => {
                        if dump.is_some() {
                            record_event(&state, Err(io::Error::new(ErrorKind::TimedOut, "kernel rule dump timed out")));
                            break;
                        }
                        let Some(next) = sequence.checked_add(1) else { record_event(&state, Err(invalid())); break; };
                        sequence = next;
                        let revision = state.borrow().revision;
                        if direct_io && binding.interface != "lo" {
                            checking.set(Some(validate_binding(binding, route, true, true, revision)));
                            check_at = None;
                            continue;
                        }
                        match request_rules(&fd, sequence, revision) {
                            Ok(request) => dump = Some(request),
                            Err(error) => { record_event(&state, Err(error)); break; }
                        }
                        check_at = None;
                    }
                    (revision, valid) = (crate::util::MaybeFuture { inner: checking.as_mut().as_pin_mut() }) => {
                        checking.set(None);
                        complete_validation(&state, &active, revision, valid);
                    }
                }
            }
        };
        Ok(Listener::spawn(future, tasks))
    }

    #[cfg(test)]
    #[tokio::test]
    async fn shutdown_is_terminal_while_run_waits_for_the_old_listener() {
        use crate::{Client, Config, Control, INACTIVE, Protocol, STOPPED, Service, ServiceHandle};
        use std::{future::Future, num::NonZeroU16, task::Poll};
        let binding = crate::binding_tests::bound_lo(
            std::net::Ipv4Addr::new(127, 0, 0, 132),
            std::net::Ipv4Addr::new(127, 0, 0, 133),
        );
        let server = crate::binding_tests::stub(binding.gateway_addr).await;
        let (tx, rx) = tokio::sync::mpsc::channel(8);
        let (control, control_rx) = watch::channel(Control::Run);
        let (stop, stop_rx) = watch::channel(false);
        let (mut service, watcher, info) = Service::new(
            Config {
                enable_upnp: false,
                enable_pcp: false,
                enable_nat_pmp: true,
                protocol: Protocol::Udp,
            },
            Some(Arc::new(binding.clone())),
            rx,
            Some(control_rx),
            Some(stop_rx),
            Default::default(),
        );
        let state = service.binding_tx.clone();
        let active = service.active.clone();
        let (cleanup, cleaning) = tokio::sync::oneshot::channel();
        let client = Client {
            port_mapping: watcher,
            mapping_info: info,
            binding_state: state.subscribe(),
            mapping_snapshot: service.snapshot_tx.subscribe(),
            service_tx: tx,
            metrics: service.metrics.clone(),
            service: Arc::new(ServiceHandle {
                _abort_on_drop: None,
                join: tokio::sync::Mutex::new(Some(tokio::spawn(async move {
                    cleaning.await.unwrap();
                }))),
                shutdown_failed: Default::default(),
                release_failed: Default::default(),
                tasks: service.tasks.clone(),
                stop: Some(stop),
                control: Some(control),
                active: active.clone(),
            }),
        };
        // An already running synchronous task cannot finish its abort/join until the channel opens.
        let (entered, entering) = tokio::sync::oneshot::channel();
        let (release, blocked) = std::sync::mpsc::channel();
        service.listener = Some(Listener {
            _task: AbortOnDropHandle::new(tokio::task::spawn_blocking(move || {
                entered.send(()).unwrap();
                blocked.recv().unwrap();
            })),
        });
        service.network_managed = true;
        entering.await.unwrap();
        let queued_guard = service.request_guard().unwrap();
        service.local_port = NonZeroU16::new(45_132);
        client.deactivate();
        client.update_local_port(NonZeroU16::new(45_132).unwrap());
        let mut run = Box::pin(service.update_local_port(NonZeroU16::new(45_132)));
        std::future::poll_fn(|cx| {
            assert!(run.as_mut().poll(cx).is_pending());
            Poll::Ready(())
        })
        .await;
        assert_eq!(active.load(Ordering::Acquire), INACTIVE);
        let mut shutdown = Box::pin(client.shutdown());
        std::future::poll_fn(|cx| {
            assert!(shutdown.as_mut().poll(cx).is_pending());
            Poll::Ready(())
        })
        .await;
        let revision = state.borrow().revision;
        assert_eq!(active.load(Ordering::Acquire), STOPPED);
        complete_validation(&state, &active, revision, true);
        assert!(
            !state.borrow().valid && !client.binding_state().valid,
            "both futures are still pending"
        );
        assert!(
            crate::nat_pmp::probe_available(
                binding.local_addr,
                binding.gateway_addr,
                Some(&binding),
                Some(&queued_guard)
            )
            .await
            .is_err()
        );
        let mut pending_bytes = [0; 32];
        assert!(
            server.try_recv_from(&mut pending_bytes).is_err(),
            "no RPC while Run and shutdown are both pending"
        );
        release.send(()).unwrap();
        run.await;
        assert_eq!(
            active.load(Ordering::Acquire),
            STOPPED,
            "Run cannot overwrite permanent shutdown"
        );
        complete_validation(&state, &active, revision, true);
        assert!(
            !state.borrow().valid && !client.binding_state().valid,
            "shutdown has not completed"
        );
        service.binding_revision = revision;
        let guard = service.request_guard().unwrap();
        assert!(
            crate::nat_pmp::probe_available(binding.local_addr, binding.gateway_addr, Some(&binding), Some(&guard))
                .await
                .is_err()
        );
        service.get_mapping(None);
        assert!(service.mapping_task.is_none() && service.probing_task.is_none());
        let mut bytes = [0; 32];
        assert!(
            server.try_recv_from(&mut bytes).is_err(),
            "no new mapping RPC during teardown"
        );
        client.deactivate();
        assert_eq!(
            active.load(Ordering::Acquire),
            STOPPED,
            "deactivate cannot downgrade terminal state"
        );
        cleanup.send(()).unwrap();
        shutdown.await.unwrap();
        service.shutdown().await;
    }

    #[cfg(test)]
    #[test]
    fn old_validation_cannot_authorize_a_new_or_inactive_epoch() {
        let (tx, _) = watch::channel(BindingState {
            revision: 4,
            valid: false,
        });
        let active = Arc::new(AtomicU8::new(ACTIVE));
        let (validated, ready) = std::sync::mpsc::channel();
        let (resume, resumed) = std::sync::mpsc::channel();
        let worker_tx = tx.clone();
        let worker_active = active.clone();
        let worker = std::thread::spawn(move || {
            let revision = worker_tx.borrow().revision;
            validated.send(()).unwrap();
            resumed.recv().unwrap();
            complete_validation(&worker_tx, &worker_active, revision, true);
        });
        ready.recv().unwrap();
        tx.send_modify(BindingState::invalidate);
        resume.send(()).unwrap();
        worker.join().unwrap();
        assert_eq!(
            *tx.borrow(),
            BindingState {
                revision: 5,
                valid: false
            }
        );
        active.store(crate::INACTIVE, Ordering::Release);
        complete_validation(&tx, &active, 5, true);
        assert!(!tx.borrow().valid);
        active.store(crate::STOPPED, Ordering::Release);
        assert!(
            active
                .compare_exchange(crate::INACTIVE, ACTIVE, Ordering::AcqRel, Ordering::Acquire)
                .is_err()
        );
        complete_validation(&tx, &active, 5, true);
        assert!(!tx.borrow().valid);
    }

    #[cfg(test)]
    #[test]
    fn loopback_link_requires_exact_kernel_identity_and_flags() {
        let mut link = LinkMessage::default();
        link.header.index = 1;
        link.header.link_layer_type = LinkLayerType::Loopback;
        link.header.flags = LinkFlags::Up | LinkFlags::Loopback;
        link.attributes.push(LinkAttribute::IfName("lo".into()));
        assert!(loopback_link(&link, 1));
        assert!(!loopback_link(&link, 0));
        assert!(!loopback_link(&link, 2));
        for flags in [LinkFlags::empty(), LinkFlags::Up, LinkFlags::Loopback] {
            let mut bad = link.clone();
            bad.header.flags = flags;
            assert!(!loopback_link(&bad, 1));
        }
        let mut bad = link.clone();
        bad.header.link_layer_type = LinkLayerType::Ether;
        assert!(!loopback_link(&bad, 1));
        bad = link.clone();
        bad.attributes = vec![LinkAttribute::IfName("other".into())];
        assert!(!loopback_link(&bad, 1));
        bad = link.clone();
        bad.attributes.push(LinkAttribute::IfName("lo".into()));
        assert!(!loopback_link(&bad, 1));
        bad.attributes.clear();
        assert!(!loopback_link(&bad, 1));
    }

    #[cfg(test)]
    #[test]
    fn link_reply_checks_sender_sequence_and_shared_budgets() {
        let mut link = LinkMessage::default();
        link.header.index = 1;
        link.header.link_layer_type = LinkLayerType::Loopback;
        link.header.flags = LinkFlags::Up | LinkFlags::Loopback;
        link.attributes.push(LinkAttribute::IfName("lo".into()));
        let mut message = NetlinkMessage::from(RouteNetlinkMessage::NewLink(link));
        message.header.sequence_number = 2;
        message.finalize();
        let mut bytes = vec![0; message.header.length as usize];
        message.serialize(&mut bytes);
        let mut dump = Dump {
            sequence: 2,
            revision: 4,
            rules: 7,
            bytes: 0,
            messages: 0,
            done: false,
            deadline: Instant::now() + DUMP_TIMEOUT,
            link: Some(1),
            local: None,
            local_ok: false,
        };
        assert!(decode(&bytes, 1, false, Some(&mut dump)).is_err());
        dump.sequence = 3;
        assert!(decode(&bytes, 0, false, Some(&mut dump)).is_err());
        dump.sequence = 2;
        dump.messages = 128;
        assert!(decode(&bytes, 0, false, Some(&mut dump)).is_err());
        dump.messages = 0;
        dump.bytes = BUFFER_SIZE;
        assert!(decode(&bytes, 0, false, Some(&mut dump)).is_err());
        dump.bytes = 0;
        assert_eq!(decode(&bytes, 0, false, Some(&mut dump)).unwrap(), 0);
        assert!(dump.done && dump.local_ok);
    }

    #[cfg(test)]
    #[test]
    fn local_query_requires_a_real_local_route_for_the_exact_address_and_device() {
        let target = std::net::Ipv4Addr::new(127, 0, 0, 123);
        let mut route = RouteMessage::default();
        route.header.address_family = AddressFamily::Inet;
        route.header.destination_prefix_length = 32;
        route.header.kind = RouteType::Local;
        route.attributes = vec![
            RouteAttribute::Destination(RouteAddress::Inet(target)),
            RouteAttribute::Oif(1),
        ];
        assert!(local_route(&route, target, 1));
        route.header.kind = RouteType::Unicast;
        assert!(
            !local_route(&route, target, 1),
            "a retained address cannot replace deleted local routing"
        );
        route.header.kind = RouteType::Local;
        assert!(!local_route(&route, target, 2));
        assert!(!local_route(&route, std::net::Ipv4Addr::LOCALHOST, 1));
        use netlink_packet_route::route::RouteVia;
        for attribute in [
            RouteAttribute::Gateway(RouteAddress::Inet(target)),
            RouteAttribute::MultiPath(vec![]),
            RouteAttribute::Via(RouteVia::Inet(target)),
        ] {
            route.attributes.push(attribute);
            assert!(!local_route(&route, target, 1));
            route.attributes.pop();
        }
    }

    #[cfg(test)]
    #[test]
    fn canonical_kernel_rule_dump_and_single_local_replies_are_accepted() {
        // Captured from the owned canonical-lo reference; sockaddr pid=0, header pid=307673.
        fn bytes(hex: &str) -> Vec<u8> {
            assert_eq!(hex.len() % 2, 0);
            let (pairs, _) = hex.as_bytes().as_chunks::<2>();
            pairs
                .iter()
                .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
                .collect()
        }
        let mut dump = Dump {
            sequence: 1,
            revision: 4,
            rules: 0,
            bytes: 0,
            messages: 0,
            done: false,
            deadline: Instant::now() + DUMP_TIMEOUT,
            link: None,
            local: None,
            local_ok: true,
        };
        let rules = bytes(
            "340000002000020001000000d9b1040002000000ff0000010000000008000f00ff00000008000e00ffffffff05001500020000003c0000002000020001000000d9b1040002000000fe0000010000000008000f00fe00000008000e00ffffffff050015000200000008000600fe7f00003c0000002000020001000000d9b1040002000000fd0000010000000008000f00fd00000008000e00ffffffff050015000200000008000600ff7f0000140000000300020001000000d9b1040000000000",
        );
        assert_eq!(rules.len(), 192);
        assert!(
            decode(&rules, 307_673, false, Some(&mut dump)).is_err(),
            "userspace sender is not kernel"
        );
        assert_eq!(decode(&rules, 0, false, Some(&mut dump)).unwrap(), 0);
        assert!(
            dump.done && dump.rules == 7,
            "disabled prefix suppression is not policy routing"
        );
        for (sequence, reply) in [
            (
                2,
                "680000001800000002000000d9b1040002202000fe0000020002008008000f00fe000000080001007f000001080002007f0000010800040001000000080019000000000024000c000200000000000000000000000000000000000000000000000000000000000000",
            ),
            (
                3,
                "680000001800000003000000d9b1040002202000fe0000020002008008000f00fe000000080001007f000001080002007f0000020800040001000000080019000000000024000c000200000000000000000000000000000000000000000000000000000000000000",
            ),
        ] {
            dump.sequence = sequence;
            dump.done = false;
            dump.local = Some((std::net::Ipv4Addr::LOCALHOST, 1, sequence == 3));
            dump.local_ok = false;
            let reply = bytes(reply);
            assert_eq!(reply.len(), 104);
            assert_eq!(decode(&reply, 0, false, Some(&mut dump)).unwrap(), 0);
            assert!(
                dump.done && dump.local_ok,
                "single RTN_LOCAL completes without multipart Done, table/scope need not be local/Host"
            );
        }
    }

    #[cfg(test)]
    #[test]
    fn rule_dump_allows_policies_only_after_the_local_rule() {
        fn packet(payload: NetlinkPayload<RouteNetlinkMessage>) -> Vec<u8> {
            let mut message = NetlinkMessage::new(Default::default(), payload);
            message.header.sequence_number = 1;
            message.finalize();
            let mut bytes = vec![0; message.header.length as usize];
            message.serialize(&mut bytes);
            bytes
        }
        fn rule(table: u8, priority: u32, policy: bool) -> Vec<u8> {
            let mut rule = RuleMessage::default();
            rule.header.family = AddressFamily::Inet;
            rule.header.action = RuleAction::ToTable;
            rule.header.table = table;
            rule.attributes.push(RuleAttribute::Priority(priority));
            if policy {
                rule.attributes.push(RuleAttribute::FwMark(1));
            }
            packet(RouteNetlinkMessage::NewRule(rule).into())
        }
        fn dump() -> Dump {
            Dump {
                sequence: 1,
                revision: 1,
                rules: 0,
                bytes: 0,
                messages: 0,
                done: false,
                deadline: Instant::now() + DUMP_TIMEOUT,
                link: None,
                local: None,
                local_ok: true,
            }
        }
        let local = rule(255, 0, false);
        let main = rule(254, 32_766, false);
        let default = rule(253, 32_767, false);
        let policy = rule(52, 220, true);
        let done = packet(NetlinkPayload::Done(Default::default()));

        let mut valid = dump();
        for message in [&local, &policy, &main, &default, &done] {
            assert!(decode(message, 0, false, Some(&mut valid)).is_ok());
        }
        assert!(valid.done);

        assert!(decode(&policy, 0, false, Some(&mut dump())).is_err());
        let mut zero_priority = dump();
        assert!(decode(&local, 0, false, Some(&mut zero_priority)).is_ok());
        assert!(decode(&rule(52, 0, true), 0, false, Some(&mut zero_priority)).is_err());
        let mut duplicate = dump();
        assert!(decode(&local, 0, false, Some(&mut duplicate)).is_ok());
        assert!(decode(&local, 0, false, Some(&mut duplicate)).is_err());
        let mut out_of_order = dump();
        assert!(decode(&local, 0, false, Some(&mut out_of_order)).is_ok());
        assert!(decode(&default, 0, false, Some(&mut out_of_order)).is_err());
        let mut missing = dump();
        assert!(decode(&local, 0, false, Some(&mut missing)).is_ok());
        assert!(decode(&policy, 0, false, Some(&mut missing)).is_ok());
        assert!(decode(&done, 0, false, Some(&mut missing)).is_err());
    }

    #[cfg(test)]
    #[test]
    fn rule_dump_requires_complete_defaults_and_rejects_wrong_sequence_and_overflow() {
        fn packet(payload: NetlinkPayload<RouteNetlinkMessage>, sequence: u32) -> Vec<u8> {
            let mut message = NetlinkMessage::new(Default::default(), payload);
            message.header.sequence_number = sequence;
            message.finalize();
            let mut bytes = vec![0; message.header.length as usize];
            message.serialize(&mut bytes);
            bytes
        }
        let mut dump = Dump {
            sequence: 1,
            revision: 4,
            rules: 0,
            bytes: 0,
            messages: 0,
            done: false,
            deadline: Instant::now() + DUMP_TIMEOUT,
            link: None,
            local: None,
            local_ok: true,
        };
        for (table, priority) in [(255, 0), (254, 32_766), (253, 32_767)] {
            let mut rule = RuleMessage::default();
            rule.header.family = AddressFamily::Inet;
            rule.header.action = RuleAction::ToTable;
            rule.header.table = table;
            rule.attributes.push(RuleAttribute::Priority(priority));
            let bytes = packet(RouteNetlinkMessage::NewRule(rule).into(), 1);
            assert_eq!(decode(&bytes, 0, false, Some(&mut dump)).unwrap(), 0);
        }
        let done = packet(NetlinkPayload::Done(Default::default()), 1);
        assert!(decode(&done, 0, false, Some(&mut dump)).is_ok());
        assert!(dump.done);
        dump.done = false;
        dump.sequence = 2;
        assert!(decode(&done, 0, false, Some(&mut dump)).is_err());
        dump.sequence = 1;
        dump.bytes = BUFFER_SIZE;
        assert!(decode(&done, 0, false, Some(&mut dump)).is_err());
        dump.bytes = 0;
        dump.rules = 3;
        assert!(
            decode(&done, 0, false, Some(&mut dump)).is_err(),
            "missing default rule is not a complete snapshot"
        );
    }
}

#[cfg(test)]
#[path = "network_events_tests.rs"]
mod tests;

#[cfg(target_os = "linux")]
pub(crate) use linux::start;

#[cfg(windows)]
fn windows_binding(binding: &GatewayBinding, route: GatewayRoute) -> Option<(String, u32)> {
    let owner = bee_interface::windows_ipv4_owner(binding.local_addr).ok()?;
    let index = owner.ipv4_index?;
    if owner.name != binding.interface || binding.local_addr == binding.gateway_addr {
        return None;
    }
    let pinned = matches!(route, GatewayRoute::Pinned).then_some(binding.gateway_addr);
    let gateway = bee_interface::windows_gateway(index, pinned).ok()?;
    (gateway == binding.gateway_addr).then_some((owner.stable_id, index))
}

/// 同一网卡上的显式 IPv4 网关必须直连。
#[cfg(windows)]
pub fn gateway_on_link(binding: &GatewayBinding) -> bool {
    windows_binding(binding, GatewayRoute::Pinned).is_some()
}

// 独立于节点轮询复核绑定。只要出口或其身份发生变化就先撤销旧版本。
#[cfg(windows)]
pub(crate) fn start(
    binding: Arc<GatewayBinding>,
    route: GatewayRoute,
    state: watch::Sender<BindingState>,
    active: Arc<AtomicU8>,
    tasks: Option<&TaskTracker>,
    _direct_io: bool,
) -> std::io::Result<Listener> {
    use std::sync::atomic::Ordering;
    let revoke = RevokeOnDrop(state.clone());
    Ok(Listener::spawn(
        async move {
            let _revoke = revoke;
            let mut previous = None;
            while active.load(Ordering::Acquire) == ACTIVE {
                let target = binding.clone();
                let revision = state.borrow().revision;
                if revision == u64::MAX {
                    break;
                }
                let current = tokio::task::spawn_blocking(move || windows_binding(&target, route))
                    .await
                    .ok()
                    .flatten();
                if active.load(Ordering::Acquire) != ACTIVE {
                    break;
                }
                state.send_if_modified(|value| {
                    if value.revision != revision {
                        return false;
                    }
                    if current.is_none() && revision == 0 || value.valid && current != previous {
                        value.invalidate();
                    } else if !value.valid && current.is_some() {
                        value.valid = true;
                    } else {
                        return false;
                    }
                    true
                });
                previous = current;
                tokio::time::sleep(std::time::Duration::from_millis(500)).await;
            }
        },
        tasks,
    ))
}

#[cfg(not(any(target_os = "linux", windows)))]
pub(crate) fn start(
    _binding: Arc<GatewayBinding>,
    _route: GatewayRoute,
    _state: watch::Sender<BindingState>,
    _active: Arc<AtomicU8>,
    _tasks: Option<&TaskTracker>,
    _direct_io: bool,
) -> std::io::Result<Listener> {
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "bound network events require Linux",
    ))
}
